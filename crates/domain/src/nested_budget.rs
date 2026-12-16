//! Nested team and swarm envelopes under one account.
//!
//! A child allocation has to fit the budget its parent still holds. Token,
//! spend, and attempt totals are consumable. Wall-clock is a ceiling. Model
//! and effort quotes are caller-ordered; the first quote that fits the child
//! allocation is the one that may be admitted. Depth, subteam size, and the
//! shared recursion cap are checked before any hold is taken.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{BudgetDimension, ModelRoute, ReasoningEffort, ReservationId, Role, TeamBudget};

/// Who is drawing the parent envelope. The account row is the root, not a nest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrchestrationKind {
    Account,
    Team,
    Swarm,
}

/// Structural limits for team subteams. Depth also bounds swarm nesting.
///
/// `max_depth` counts reporting edges from the account. A direct child is depth 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubteamLimits {
    pub max_members: u64,
    pub max_depth: u64,
}

/// One model and effort whose conservative cost is known before admission.
///
/// Candidates are already in the caller's preference order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteQuote {
    pub role: Role,
    pub route: ModelRoute,
    pub effort: Option<ReasoningEffort>,
    pub cost: TeamBudget,
}

/// Why a nested team or swarm admit cannot proceed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NestedBudgetError {
    #[error("child exceeds the retained {dimension} budget")]
    OverBudget { dimension: BudgetDimension },
    #[error("nesting exceeds the shared recursion cap")]
    RecursionCap,
    #[error("subteam exceeds the depth limit")]
    SubteamDepth,
    #[error("subteam exceeds the size limit")]
    SubteamSize,
    #[error("an admitted team or swarm must include at least one member")]
    EmptyNest,
    #[error("no model and effort quote fits the retained envelope")]
    RouteExceedsEnvelope,
}

/// Account ceiling opened once and shared by every team and swarm under it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedAccountOpen {
    pub id: ReservationId,
    pub budget: TeamBudget,
    pub recursion_cap: u64,
    pub limits: SubteamLimits,
    pub tokens: crate::ScopedQuotaBucketKey,
    pub spend: crate::ScopedQuotaBucketKey,
    pub admission: crate::QuotaAdmissionClass,
}

/// One team subteam or swarm draw against a parent envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrchestrationAdmit {
    pub id: ReservationId,
    pub parent: ReservationId,
    pub kind: OrchestrationKind,
    pub budget: TeamBudget,
    pub members: u64,
    /// Preference order. The first quote whose cost fits `budget` is selected.
    pub routes: Vec<RouteQuote>,
}

/// Hold recorded for a successful admit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationGrant {
    pub id: ReservationId,
    pub kind: OrchestrationKind,
    pub depth: u64,
    pub route: RouteQuote,
    /// Child remainder after reserving the selected route for its own call.
    pub retained: TeamBudget,
    /// Parent remainder after this child's full allocation.
    pub parent_retained: TeamBudget,
    pub recursion_free: u64,
}

/// Current remainder of one envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationView {
    pub kind: OrchestrationKind,
    pub budget: TeamBudget,
    pub held: TeamBudget,
    pub recursion_free: u64,
    pub recursion_cap: u64,
    pub depth: u64,
    pub members: u64,
    pub limits: SubteamLimits,
    pub route: Option<RouteQuote>,
}

/// Debit consumable resources and keep the parent's wall-clock ceiling.
pub fn fit_nested(parent: TeamBudget, child: TeamBudget) -> Result<TeamBudget, NestedBudgetError> {
    parent
        .remaining_after(child)
        .map_err(|dimension| NestedBudgetError::OverBudget { dimension })
}

/// First quote in preference order whose cost fits `envelope`.
pub fn route_under_envelope(
    envelope: TeamBudget,
    candidates: &[RouteQuote],
) -> Result<&RouteQuote, NestedBudgetError> {
    candidates
        .iter()
        .find(|quote| fit_nested(envelope, quote.cost).is_ok())
        .ok_or(NestedBudgetError::RouteExceedsEnvelope)
}

/// Depth, size, and the shared recursion pool. `depth` is the child depth.
///
/// Each member consumes one recursion slot. Team size is capped separately.
/// Swarm size is bounded by the recursion cap and the parent budget.
pub fn check_subteam_limits(
    kind: OrchestrationKind,
    depth: u64,
    members: u64,
    recursion_free: u64,
    limits: SubteamLimits,
) -> Result<(), NestedBudgetError> {
    if kind == OrchestrationKind::Account || depth == 0 || depth > limits.max_depth {
        return Err(NestedBudgetError::SubteamDepth);
    }
    if members == 0 {
        return Err(NestedBudgetError::EmptyNest);
    }
    if kind == OrchestrationKind::Team && members > limits.max_members {
        return Err(NestedBudgetError::SubteamSize);
    }
    if members > recursion_free {
        return Err(NestedBudgetError::RecursionCap);
    }
    Ok(())
}
