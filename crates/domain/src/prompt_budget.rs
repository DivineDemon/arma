//! Prompt budget planner: reserve reasoning, output, and predicted tool-result
//! capacity against a per-model context window, provider auto-compaction
//! threshold, and absolute headroom.
//!
//! Conservative dispatch uses the hard-safe fraction of effective capacity.
//! Occupied context that is unknown cannot prove fit and fails closed.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ContextEstimate, EvidenceSource, Measurement, ModelRoute, Provenance, UtcTimestamp};

/// Per-model and provider capacity inputs for one budget plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptCapacityBounds {
    pub context_window_tokens: NonZeroU64,
    /// Provider may auto-compact or hard-fail below the advertised window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_compaction_threshold_tokens: Option<NonZeroU64>,
    /// Absolute tokens withheld after the effective window is chosen.
    pub headroom_tokens: u64,
}

/// Occupancy thresholds as basis points of effective capacity.
///
/// Defaults match the plan's initial policy: warn 70%, prepare 80%, hard safe 90%.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptBudgetThresholds {
    pub warn_basis_points: u16,
    pub prepare_basis_points: u16,
    pub hard_safe_basis_points: u16,
}

impl PromptBudgetThresholds {
    pub const DEFAULT: Self = Self {
        warn_basis_points: 7_000,
        prepare_basis_points: 8_000,
        hard_safe_basis_points: 9_000,
    };
}

impl Default for PromptBudgetThresholds {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Absolute token reserves that must remain free after the prompt lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PromptReserves {
    pub reasoning_tokens: u64,
    pub output_tokens: u64,
    pub predicted_tool_result_tokens: u64,
}

impl PromptReserves {
    /// Sum of every reserve dimension.
    pub fn total(self) -> Result<u64, PromptBudgetError> {
        self.reasoning_tokens
            .checked_add(self.output_tokens)
            .and_then(|value| value.checked_add(self.predicted_tool_result_tokens))
            .ok_or(PromptBudgetError::Overflow)
    }
}

/// Fit classification relative to warn / prepare / hard-safe thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptFitLevel {
    Fits,
    Warn,
    PrepareRollover,
    /// Projected occupancy exceeds the conservative hard-safe limit.
    Blocked,
}

/// Planned prompt budget for one dispatch candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptBudgetPlan {
    pub route: ModelRoute,
    /// `min(window, auto-compaction) - headroom`.
    pub effective_capacity_tokens: u64,
    /// Hard-safe fraction of effective capacity. Dispatch requires
    /// `projected_tokens <= conservative_limit_tokens`.
    pub conservative_limit_tokens: u64,
    pub reserves: PromptReserves,
    pub reserved_tokens: u64,
    pub occupied: Measurement<u64>,
    /// Occupied planning value plus all reserves.
    pub projected_tokens: u64,
    pub fit: PromptFitLevel,
    pub dispatch_allowed: bool,
    pub provenance: Provenance,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum PromptBudgetError {
    #[error("budget plan contains inconsistent limits, counts or decision")]
    InconsistentPlan,
    #[error("occupied context is unknown; cannot prove fit")]
    UnknownOccupied,
    #[error("prompt budget arithmetic overflowed")]
    Overflow,
    #[error("threshold basis points must be ordered and at most 10000")]
    InvalidThresholds,
    #[error("dispatch blocked: projected {projected} tokens exceed conservative limit {limit}")]
    DispatchBlocked { projected: u64, limit: u64 },
}

/// Inputs for one prompt budget plan.
pub struct PromptBudgetRequest<'a> {
    pub estimate: &'a ContextEstimate,
    pub capacity: PromptCapacityBounds,
    pub reserves: PromptReserves,
    pub thresholds: PromptBudgetThresholds,
    pub observed_at: UtcTimestamp,
}

/// Build a prompt budget plan. Oversized conservative projections mark
/// [`PromptFitLevel::Blocked`] and set `dispatch_allowed` false.
pub fn plan_prompt_budget(
    request: PromptBudgetRequest<'_>,
) -> Result<PromptBudgetPlan, PromptBudgetError> {
    validate_thresholds(request.thresholds)?;
    let occupied_tokens = planning_tokens(&request.estimate.occupied)?;
    let reserved_tokens = request.reserves.total()?;
    let projected_tokens = occupied_tokens
        .checked_add(reserved_tokens)
        .ok_or(PromptBudgetError::Overflow)?;
    let effective_capacity_tokens = effective_capacity(request.capacity);
    let warn_limit = percent_of(
        effective_capacity_tokens,
        request.thresholds.warn_basis_points,
    )?;
    let prepare_limit = percent_of(
        effective_capacity_tokens,
        request.thresholds.prepare_basis_points,
    )?;
    let conservative_limit_tokens = percent_of(
        effective_capacity_tokens,
        request.thresholds.hard_safe_basis_points,
    )?;

    let fit = if projected_tokens > conservative_limit_tokens {
        PromptFitLevel::Blocked
    } else if projected_tokens > prepare_limit {
        PromptFitLevel::PrepareRollover
    } else if projected_tokens > warn_limit {
        PromptFitLevel::Warn
    } else {
        PromptFitLevel::Fits
    };
    let dispatch_allowed = fit != PromptFitLevel::Blocked;

    Ok(PromptBudgetPlan {
        route: request.estimate.route.clone(),
        effective_capacity_tokens,
        conservative_limit_tokens,
        reserves: request.reserves,
        reserved_tokens,
        occupied: request.estimate.occupied.clone(),
        projected_tokens,
        fit,
        dispatch_allowed,
        provenance: Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "prompt budget plan".into(),
            observed_at: request.observed_at,
        },
    })
}

/// Fail closed when the plan's conservative limit would be exceeded.
pub fn authorize_prompt_dispatch(plan: &PromptBudgetPlan) -> Result<(), PromptBudgetError> {
    let reserved = plan.reserves.total()?;
    let projected = planning_tokens(&plan.occupied)?
        .checked_add(reserved)
        .ok_or(PromptBudgetError::Overflow)?;
    if reserved != plan.reserved_tokens
        || projected != plan.projected_tokens
        || plan.conservative_limit_tokens > plan.effective_capacity_tokens
        || plan.dispatch_allowed != (plan.fit != PromptFitLevel::Blocked)
        || plan.dispatch_allowed != (projected <= plan.conservative_limit_tokens)
    {
        return Err(PromptBudgetError::InconsistentPlan);
    }
    if plan.dispatch_allowed {
        Ok(())
    } else {
        Err(PromptBudgetError::DispatchBlocked {
            projected: plan.projected_tokens,
            limit: plan.conservative_limit_tokens,
        })
    }
}

fn validate_thresholds(thresholds: PromptBudgetThresholds) -> Result<(), PromptBudgetError> {
    if thresholds.warn_basis_points > thresholds.prepare_basis_points
        || thresholds.prepare_basis_points > thresholds.hard_safe_basis_points
        || thresholds.hard_safe_basis_points > 10_000
    {
        return Err(PromptBudgetError::InvalidThresholds);
    }
    Ok(())
}

fn effective_capacity(capacity: PromptCapacityBounds) -> u64 {
    let window = capacity.context_window_tokens.get();
    let compacted = capacity
        .auto_compaction_threshold_tokens
        .map_or(window, NonZeroU64::get);
    window
        .min(compacted)
        .saturating_sub(capacity.headroom_tokens)
}

fn percent_of(capacity: u64, basis_points: u16) -> Result<u64, PromptBudgetError> {
    let tokens = u128::from(capacity) * u128::from(basis_points) / 10_000;
    u64::try_from(tokens).map_err(|_| PromptBudgetError::Overflow)
}

fn planning_tokens(occupied: &Measurement<u64>) -> Result<u64, PromptBudgetError> {
    match occupied {
        Measurement::Exact { value } | Measurement::Estimated { value, .. } => Ok(*value),
        Measurement::Unknown => Err(PromptBudgetError::UnknownOccupied),
    }
}
