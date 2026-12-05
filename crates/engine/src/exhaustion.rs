//! Quota and spend exhaustion workflow.
//!
//! When admission fails, choose pause, a safer effort, a same-billing
//! alternative, a wait until reset, or a blocked report. Never cycle to
//! another key or billing account to evade quota. Cancellation stays valid
//! on the resulting task state, and wait reasons remain user-visible.

use arma_domain::{
    BillingIdentity, ModelRoute, ReasoningEffort, TaskAction, TaskBlockReason, TaskLifecycleError,
    TaskState, UtcTimestamp,
};

/// Why the current dispatch cannot proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExhaustionCause {
    CapacityInsufficient,
    Deferred { until: Option<UtcTimestamp> },
    ReserveProtected,
    BudgetExceeded,
    SpendUnauthorized,
}

/// User-visible explanation for waiting or blocking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitReason {
    SharedQuotaExhausted {
        billing: BillingIdentity,
        bucket: String,
    },
    RateLimited {
        until: Option<UtcTimestamp>,
    },
    PremiumReserveProtected,
    BudgetExhausted,
    SpendUnauthorized,
    NoSafeAlternative,
    WaitingForReset {
        until: UtcTimestamp,
    },
}

/// Candidate continuation on a verified alternative route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlternativeRoute {
    pub route: ModelRoute,
    /// Must match the exhausted payer. Other accounts are ignored.
    pub billing: BillingIdentity,
    pub effort: Option<ReasoningEffort>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExhaustionAction {
    Pause,
    LowerEffort {
        effort: ReasoningEffort,
    },
    Reroute {
        route: ModelRoute,
        effort: Option<ReasoningEffort>,
    },
    Wait {
        until: UtcTimestamp,
        reason: WaitReason,
    },
    Block {
        reason: WaitReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExhaustionPlan {
    pub action: ExhaustionAction,
    /// Always present for Wait, Block, and Pause.
    pub wait_reason: Option<WaitReason>,
    /// Lifecycle transition when the task must stop. Absent for continue-with-change.
    pub task_action: Option<TaskAction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExhaustionPolicy {
    /// Prefer pausing over an immediate block when no wait deadline exists.
    pub prefer_pause: bool,
}

impl Default for ExhaustionPolicy {
    fn default() -> Self {
        Self { prefer_pause: true }
    }
}

/// Inputs for one exhaustion decision. Alternatives are screened for billing
/// identity; foreign payers never win.
#[derive(Debug, Clone, Copy)]
pub struct ExhaustionRequest<'a> {
    pub cause: ExhaustionCause,
    pub billing: &'a BillingIdentity,
    pub bucket: &'a str,
    pub now: UtcTimestamp,
    pub reset_at: Option<UtcTimestamp>,
    pub safer_efforts: &'a [ReasoningEffort],
    pub alternatives: &'a [AlternativeRoute],
    pub policy: ExhaustionPolicy,
}

/// Decide the next safe step without cycling accounts or inventing capacity.
pub fn plan_exhaustion(request: ExhaustionRequest<'_>) -> ExhaustionPlan {
    let default_reason = wait_reason_for(request.cause, request.billing, request.bucket);

    if let ExhaustionCause::Deferred { until: Some(until) } = request.cause
        && until > request.now
    {
        return wait_plan(until, WaitReason::RateLimited { until: Some(until) });
    }

    if let Some(effort) = request.safer_efforts.first() {
        return ExhaustionPlan {
            action: ExhaustionAction::LowerEffort {
                effort: effort.clone(),
            },
            wait_reason: None,
            task_action: None,
        };
    }

    if let Some(alternative) = request
        .alternatives
        .iter()
        .find(|candidate| &candidate.billing == request.billing)
    {
        return ExhaustionPlan {
            action: ExhaustionAction::Reroute {
                route: alternative.route.clone(),
                effort: alternative.effort.clone(),
            },
            wait_reason: None,
            task_action: None,
        };
    }

    if let Some(until) = request.reset_at.filter(|at| *at > request.now) {
        return wait_plan(until, WaitReason::WaitingForReset { until });
    }

    if request.policy.prefer_pause {
        return ExhaustionPlan {
            action: ExhaustionAction::Pause,
            wait_reason: Some(default_reason),
            task_action: Some(TaskAction::Pause),
        };
    }

    let reason = match default_reason {
        WaitReason::RateLimited { until: None } => WaitReason::NoSafeAlternative,
        other => other,
    };
    ExhaustionPlan {
        action: ExhaustionAction::Block {
            reason: reason.clone(),
        },
        wait_reason: Some(reason),
        task_action: Some(TaskAction::Block(TaskBlockReason::CapacityExhausted)),
    }
}

/// Apply a stopping task action when the plan has one. Cancellation remains
/// valid on Active, Paused, and Blocked outcomes.
pub fn apply_exhaustion(
    state: &mut TaskState,
    plan: &ExhaustionPlan,
) -> Result<(), TaskLifecycleError> {
    if let Some(action) = plan.task_action {
        state.apply(action)?;
    }
    Ok(())
}

fn wait_plan(until: UtcTimestamp, reason: WaitReason) -> ExhaustionPlan {
    ExhaustionPlan {
        action: ExhaustionAction::Wait {
            until,
            reason: reason.clone(),
        },
        wait_reason: Some(reason),
        task_action: Some(TaskAction::WaitForCapacity),
    }
}

fn wait_reason_for(cause: ExhaustionCause, billing: &BillingIdentity, bucket: &str) -> WaitReason {
    match cause {
        ExhaustionCause::CapacityInsufficient => WaitReason::SharedQuotaExhausted {
            billing: billing.clone(),
            bucket: bucket.into(),
        },
        ExhaustionCause::Deferred { until } => WaitReason::RateLimited { until },
        ExhaustionCause::ReserveProtected => WaitReason::PremiumReserveProtected,
        ExhaustionCause::BudgetExceeded => WaitReason::BudgetExhausted,
        ExhaustionCause::SpendUnauthorized => WaitReason::SpendUnauthorized,
    }
}
