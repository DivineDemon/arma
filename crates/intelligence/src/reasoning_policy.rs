//! Risk-aware initial reasoning policy and per-turn escalation.
//!
//! Proposes a [`LogicalEffort`] from the task profile, role, confidence, and
//! budget ceiling, then resolves it against the model's native surface. Exact
//! native tokens are preferred. When the preferred level is unsupported, the
//! policy walks down to the highest offered level at or below the request and
//! records that handling. It never invents an unoffered higher tier.

use arma_domain::{Confidence, Role};
use serde::{Deserialize, Serialize};

use crate::{
    Complexity, LogicalEffort, NativeReasoningSurface, NormalizedReasoning, RiskLevel, TaskProfile,
    TaskType, Uncertainty, normalize_reasoning, reasoning_normalize::ReasoningNormalizeError,
};

/// Budget ceiling for logical effort. Omitted means no policy ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct ReasoningBudget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_effort: Option<LogicalEffort>,
}

/// Inputs for one initial or escalated reasoning decision.
#[derive(Debug, Clone)]
pub struct ReasoningPolicyRequest<'a> {
    pub profile: &'a TaskProfile,
    pub role: Role,
    pub surface: &'a NativeReasoningSurface,
    pub budget: ReasoningBudget,
    /// Prior logical choice for this turn sequence. Absent ⇒ initial select.
    pub current: Option<LogicalEffort>,
    /// When true with a current value, step up one logical tier before resolve.
    pub escalate: bool,
}

/// Recorded reasoning decision for audit and turn state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningPolicyDecision {
    pub logical: LogicalEffort,
    pub normalized: NormalizedReasoning,
    /// Stable reasons in decision order.
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalated_from: Option<LogicalEffort>,
    /// Set when the preferred logical level was unsupported and a lower offered
    /// level was selected instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgraded_from: Option<LogicalEffort>,
}

/// Why the policy could not produce a native effort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReasoningPolicyError {
    Normalize(ReasoningNormalizeError),
    /// Preferred and every lower logical level failed against the surface.
    Unsupported {
        preferred: LogicalEffort,
        offered: Vec<String>,
        reasons: Vec<String>,
    },
}

/// Select or escalate reasoning effort for one role turn.
pub fn select_reasoning(
    request: &ReasoningPolicyRequest<'_>,
) -> Result<ReasoningPolicyDecision, ReasoningPolicyError> {
    let mut reasons = Vec::new();
    let (logical, escalated_from) = if request.escalate {
        match request.current {
            None => {
                let initial =
                    propose_initial(request.profile, request.role, request.budget, &mut reasons);
                reasons.push("escalate requested without current; using initial proposal".into());
                (initial, None)
            }
            Some(current) => match current.escalate() {
                Some(next) => {
                    let capped = apply_budget(next, request.budget, &mut reasons);
                    reasons.push(format!(
                        "escalated from {} to {}",
                        current.as_str(),
                        capped.as_str()
                    ));
                    (capped, Some(current))
                }
                None => {
                    reasons.push(format!(
                        "already at maximum logical effort {}",
                        current.as_str()
                    ));
                    (apply_budget(current, request.budget, &mut reasons), None)
                }
            },
        }
    } else if let Some(current) = request.current {
        reasons.push(format!(
            "retaining current logical effort {}",
            current.as_str()
        ));
        (apply_budget(current, request.budget, &mut reasons), None)
    } else {
        (
            propose_initial(request.profile, request.role, request.budget, &mut reasons),
            None,
        )
    };

    resolve(logical, request.surface, reasons, escalated_from)
}

/// Propose the initial logical effort without contacting a model surface.
pub fn propose_initial(
    profile: &TaskProfile,
    role: Role,
    budget: ReasoningBudget,
    reasons: &mut Vec<String>,
) -> LogicalEffort {
    let mut level = base_from_profile(profile, reasons);
    level = apply_role(level, role, profile, reasons);
    apply_budget(level, budget, reasons)
}

fn base_from_profile(profile: &TaskProfile, reasons: &mut Vec<String>) -> LogicalEffort {
    if profile.is_escalated()
        || profile.uncertainty == Uncertainty::High
        || profile.uncertainty == Uncertainty::Conflicting
        || profile.confidence == Confidence::Low
        || profile.risk == RiskLevel::Unassessed
        || profile.complexity == Complexity::Unassessed
    {
        reasons.push("unassessed or uncertain profile floors effort at medium".into());
        return LogicalEffort::Medium;
    }

    let mut level = match profile.task_type {
        TaskType::Mechanical | TaskType::Docs | TaskType::Test
            if profile.complexity == Complexity::Trivial && profile.risk == RiskLevel::Low =>
        {
            reasons.push("mechanical/trivial/low-risk selects low".into());
            LogicalEffort::Low
        }
        TaskType::Feature | TaskType::Refactor
            if matches!(
                profile.complexity,
                Complexity::Moderate | Complexity::Trivial
            ) && matches!(profile.risk, RiskLevel::Low | RiskLevel::Elevated) =>
        {
            reasons.push("moderate feature/refactor selects medium".into());
            LogicalEffort::Medium
        }
        _ => match (profile.complexity, profile.risk) {
            (Complexity::Trivial, RiskLevel::Low) => {
                reasons.push("trivial low-risk selects low".into());
                LogicalEffort::Low
            }
            (_, RiskLevel::Critical) => {
                reasons.push("critical risk selects high".into());
                LogicalEffort::High
            }
            (Complexity::High, _) | (_, RiskLevel::High) => {
                reasons.push("high complexity or high risk selects high".into());
                LogicalEffort::High
            }
            (Complexity::Moderate, _) | (_, RiskLevel::Elevated) => {
                reasons.push("moderate complexity or elevated risk selects medium".into());
                LogicalEffort::Medium
            }
            _ => {
                reasons.push("default profile selects medium".into());
                LogicalEffort::Medium
            }
        },
    };

    if profile.risk == RiskLevel::Critical
        && (profile.confidence != Confidence::High
            || profile.uncertainty != Uncertainty::Low
            || matches!(
                profile.task_type,
                TaskType::Migration | TaskType::Architecture | TaskType::Unknown
            ))
    {
        level = LogicalEffort::XHigh;
        reasons.push(
            "critical risk with residual uncertainty or hard task type warrants xhigh".into(),
        );
    }

    level
}

fn apply_role(
    level: LogicalEffort,
    role: Role,
    profile: &TaskProfile,
    reasons: &mut Vec<String>,
) -> LogicalEffort {
    let bumped = match role {
        Role::Reviewer | Role::CouncilChair => {
            reasons.push(format!(
                "role {} bumps effort one tier for verification",
                role_name(role)
            ));
            level.escalate().unwrap_or(level)
        }
        Role::Lead
            if profile.risk == RiskLevel::Critical || profile.complexity == Complexity::High =>
        {
            reasons.push("lead on high/critical work bumps effort one tier".into());
            level.escalate().unwrap_or(level)
        }
        Role::Researcher if level.rank() < LogicalEffort::Medium.rank() => {
            reasons.push("researcher floors effort at medium".into());
            LogicalEffort::Medium
        }
        _ => level,
    };
    // Critical + reviewer/chair should reach xhigh when base was high.
    if profile.risk == RiskLevel::Critical
        && matches!(role, Role::Reviewer | Role::CouncilChair | Role::Lead)
        && bumped.rank() < LogicalEffort::XHigh.rank()
    {
        reasons.push("critical verification role warrants xhigh".into());
        return LogicalEffort::XHigh;
    }
    bumped
}

fn apply_budget(
    level: LogicalEffort,
    budget: ReasoningBudget,
    reasons: &mut Vec<String>,
) -> LogicalEffort {
    match budget.max_effort {
        Some(max) if level.rank() > max.rank() => {
            reasons.push(format!(
                "budget ceiling caps {} at {}",
                level.as_str(),
                max.as_str()
            ));
            max
        }
        _ => level,
    }
}

fn resolve(
    preferred: LogicalEffort,
    surface: &NativeReasoningSurface,
    mut reasons: Vec<String>,
    escalated_from: Option<LogicalEffort>,
) -> Result<ReasoningPolicyDecision, ReasoningPolicyError> {
    match normalize_reasoning(Some(preferred), surface) {
        Ok(normalized) => {
            reasons.push(format!(
                "normalized {} to {}",
                preferred.as_str(),
                describe_normalized(&normalized)
            ));
            Ok(ReasoningPolicyDecision {
                logical: preferred,
                normalized,
                reasons,
                escalated_from,
                downgraded_from: None,
            })
        }
        Err(ReasoningNormalizeError::Unsupported { .. })
        | Err(ReasoningNormalizeError::NotAdjustable { .. })
        | Err(ReasoningNormalizeError::UnverifiedEffortList { .. }) => {
            reasons.push(format!(
                "preferred {} unsupported on surface; searching lower offered levels",
                preferred.as_str()
            ));
            downgrade(preferred, surface, reasons, escalated_from)
        }
        Err(other) => Err(ReasoningPolicyError::Normalize(other)),
    }
}

fn downgrade(
    preferred: LogicalEffort,
    surface: &NativeReasoningSurface,
    mut reasons: Vec<String>,
    escalated_from: Option<LogicalEffort>,
) -> Result<ReasoningPolicyDecision, ReasoningPolicyError> {
    let mut candidates: Vec<LogicalEffort> = surface
        .offered
        .iter()
        .filter_map(|effort| LogicalEffort::parse(&effort.0))
        .filter(|level| level.rank() <= preferred.rank() && *level != LogicalEffort::None)
        .collect();
    candidates.sort_by_key(|level| std::cmp::Reverse(level.rank()));
    candidates.dedup();

    for candidate in candidates {
        if let Ok(normalized) = normalize_reasoning(Some(candidate), surface) {
            reasons.push(format!(
                "handled unsupported {} by selecting offered {}",
                preferred.as_str(),
                candidate.as_str()
            ));
            return Ok(ReasoningPolicyDecision {
                logical: candidate,
                normalized,
                reasons,
                escalated_from,
                downgraded_from: Some(preferred),
            });
        }
    }

    // Non-adjustable surface with no requestable effort: allow NoAdjustable only
    // when the policy asked for the lowest practical tier.
    if let Ok(NormalizedReasoning::NoAdjustable) = normalize_reasoning(None, surface)
        && preferred.rank() <= LogicalEffort::Low.rank()
    {
        reasons.push("surface is not adjustable; omitting effort parameter".into());
        return Ok(ReasoningPolicyDecision {
            logical: preferred,
            normalized: NormalizedReasoning::NoAdjustable,
            reasons,
            escalated_from,
            downgraded_from: Some(preferred),
        });
    }

    Err(ReasoningPolicyError::Unsupported {
        preferred,
        offered: surface
            .offered
            .iter()
            .map(|effort| effort.0.clone())
            .collect(),
        reasons,
    })
}

fn describe_normalized(value: &NormalizedReasoning) -> String {
    match value {
        NormalizedReasoning::Exact { native } | NormalizedReasoning::Default { native } => {
            native.0.clone()
        }
        NormalizedReasoning::NoAdjustable => "no_adjustable".into(),
    }
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Classifier => "classifier",
        Role::RequirementsPlanner => "requirements_planner",
        Role::AcceptancePlanner => "acceptance_planner",
        Role::Executor => "executor",
        Role::Lead => "lead",
        Role::Reviewer => "reviewer",
        Role::Researcher => "researcher",
        Role::CouncilChair => "council_chair",
        Role::Curator => "curator",
        Role::Learner => "learner",
    }
}
