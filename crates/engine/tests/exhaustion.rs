use arma_domain::*;
use arma_engine::exhaustion::{
    AlternativeRoute, ExhaustionAction, ExhaustionCause, ExhaustionPolicy, ExhaustionRequest,
    WaitReason, apply_exhaustion, plan_exhaustion,
};

fn billing(account: u128) -> BillingIdentity {
    BillingIdentity {
        account_id: BillingAccountId::generate(),
        provider_id: ProviderId(format!("provider-{account}")),
    }
}

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("alias".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn ready_task() -> TaskState {
    let mut task = TaskState::default();
    task.apply(TaskAction::Plan).unwrap();
    task.apply(TaskAction::MarkReady).unwrap();
    task
}

fn request<'a>(
    cause: ExhaustionCause,
    payer: &'a BillingIdentity,
    safer: &'a [ReasoningEffort],
    alternatives: &'a [AlternativeRoute],
    reset_at: Option<UtcTimestamp>,
    prefer_pause: bool,
) -> ExhaustionRequest<'a> {
    ExhaustionRequest {
        cause,
        billing: payer,
        bucket: "requests",
        now: UtcTimestamp::from_unix_millis(1_000),
        reset_at,
        safer_efforts: safer,
        alternatives,
        policy: ExhaustionPolicy { prefer_pause },
    }
}

#[test]
fn deferred_deadline_waits_with_a_visible_reason_and_stays_cancellable() {
    let payer = billing(1);
    let until = UtcTimestamp::from_unix_millis(5_000);
    let plan = plan_exhaustion(request(
        ExhaustionCause::Deferred { until: Some(until) },
        &payer,
        &[],
        &[],
        None,
        true,
    ));
    assert_eq!(
        plan.action,
        ExhaustionAction::Wait {
            until,
            reason: WaitReason::RateLimited { until: Some(until) }
        }
    );
    assert_eq!(
        plan.wait_reason,
        Some(WaitReason::RateLimited { until: Some(until) })
    );

    let mut task = ready_task();
    apply_exhaustion(&mut task, &plan).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::WaitingForCapacity));
    task.apply(TaskAction::Cancel).unwrap();
    assert_eq!(task, TaskState::Cancelled);
}

#[test]
fn foreign_billing_alternatives_are_ignored_so_accounts_cannot_cycle() {
    let payer = billing(1);
    let foreign = billing(2);
    let safer = [ReasoningEffort("low".into())];
    // Safer effort wins first when present.
    let plan = plan_exhaustion(request(
        ExhaustionCause::CapacityInsufficient,
        &payer,
        &safer,
        &[AlternativeRoute {
            route: route("other-account-model"),
            billing: foreign.clone(),
            effort: None,
        }],
        None,
        true,
    ));
    assert!(matches!(
        plan.action,
        ExhaustionAction::LowerEffort { effort } if effort.0 == "low"
    ));

    let alternatives = [
        AlternativeRoute {
            route: route("evil-cycle"),
            billing: foreign,
            effort: None,
        },
        AlternativeRoute {
            route: route("same-payer-free"),
            billing: payer.clone(),
            effort: Some(ReasoningEffort("medium".into())),
        },
    ];
    let plan = plan_exhaustion(request(
        ExhaustionCause::CapacityInsufficient,
        &payer,
        &[],
        &alternatives,
        None,
        true,
    ));
    match plan.action {
        ExhaustionAction::Reroute { route, effort } => {
            assert_eq!(route.model_id.0, "same-payer-free");
            assert_eq!(effort.unwrap().0, "medium");
        }
        other => panic!("expected same-billing reroute, got {other:?}"),
    }
    assert!(plan.task_action.is_none());
}

#[test]
fn only_foreign_alternatives_cannot_evade_quota_and_block_preserves_reason() {
    let payer = billing(1);
    let foreign = billing(2);
    let plan = plan_exhaustion(request(
        ExhaustionCause::CapacityInsufficient,
        &payer,
        &[],
        &[AlternativeRoute {
            route: route("other-key"),
            billing: foreign,
            effort: None,
        }],
        None,
        false,
    ));
    let expected = WaitReason::SharedQuotaExhausted {
        billing: payer.clone(),
        bucket: "requests".into(),
    };
    assert_eq!(
        plan.action,
        ExhaustionAction::Block {
            reason: expected.clone()
        }
    );
    assert_eq!(plan.wait_reason, Some(expected));
    assert_eq!(
        plan.task_action,
        Some(TaskAction::Block(TaskBlockReason::CapacityExhausted))
    );

    let mut task = ready_task();
    apply_exhaustion(&mut task, &plan).unwrap();
    assert!(matches!(
        task,
        TaskState::Blocked {
            checkpoint: TaskPhase::Ready,
            reason: TaskBlockReason::CapacityExhausted
        }
    ));
    let reason = plan.wait_reason.clone();
    task.apply(TaskAction::Cancel).unwrap();
    assert_eq!(task, TaskState::Cancelled);
    assert!(
        reason.is_some(),
        "user-visible wait reason must survive cancel"
    );
}

#[test]
fn reset_deadline_is_preferred_over_pause_when_no_safe_route_exists() {
    let payer = billing(1);
    let reset = UtcTimestamp::from_unix_millis(9_000);
    let plan = plan_exhaustion(request(
        ExhaustionCause::BudgetExceeded,
        &payer,
        &[],
        &[],
        Some(reset),
        true,
    ));
    assert_eq!(
        plan.action,
        ExhaustionAction::Wait {
            until: reset,
            reason: WaitReason::WaitingForReset { until: reset }
        }
    );
    let mut task = ready_task();
    apply_exhaustion(&mut task, &plan).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::WaitingForCapacity));
    assert_eq!(
        plan.wait_reason,
        Some(WaitReason::WaitingForReset { until: reset })
    );
}

#[test]
fn pause_keeps_the_wait_reason_and_accepts_cancel() {
    let payer = billing(1);
    let plan = plan_exhaustion(request(
        ExhaustionCause::ReserveProtected,
        &payer,
        &[],
        &[],
        None,
        true,
    ));
    assert_eq!(plan.action, ExhaustionAction::Pause);
    assert_eq!(plan.wait_reason, Some(WaitReason::PremiumReserveProtected));
    let mut task = ready_task();
    apply_exhaustion(&mut task, &plan).unwrap();
    assert!(matches!(
        task,
        TaskState::Paused {
            checkpoint: TaskPhase::Ready
        }
    ));
    task.apply(TaskAction::Cancel).unwrap();
    assert_eq!(task, TaskState::Cancelled);
}
