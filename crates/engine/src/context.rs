//! Context admission for one task lineage, including across route changes.

use arma_domain::{
    ContextEstimate, ModelRoute, PromptBudgetError, PromptBudgetPlan, PromptBudgetRequest,
    PromptBudgetThresholds, PromptCapacityBounds, PromptFitLevel, PromptReserves, SessionId,
    authorize_prompt_dispatch, digest_payload, plan_prompt_budget,
};
use thiserror::Error;

pub struct ContextCandidate<'a> {
    pub route: &'a ModelRoute,
    pub session: Option<SessionId>,
    /// Exact request body for direct models and exact user prompt for native agents.
    pub payload: &'a [u8],
    pub min_output_tokens: u64,
}

pub struct ContextForecast {
    /// Projected occupancy once this candidate lands, including any retained native context.
    pub estimate: ContextEstimate,
    pub capacity: PromptCapacityBounds,
    pub reserves: PromptReserves,
    pub thresholds: PromptBudgetThresholds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextSignal {
    Fits,
    Warn,
    PrepareRollover,
    /// The prompt fits on its own, but the next step needs more headroom.
    Rollover,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextStatus {
    pub route: ModelRoute,
    pub capacity: Option<PromptCapacityBounds>,
    pub projected_tokens: Option<u64>,
    pub signal: ContextSignal,
}

#[derive(Debug)]
pub struct ContextEvent {
    pub previous: Option<ContextStatus>,
    pub current: ContextStatus,
    pub plan: Option<PromptBudgetPlan>,
    pub estimate: Option<ContextEstimate>,
}

#[derive(Debug, Error)]
pub enum ContextDispatchError {
    #[error("context forecast is unavailable")]
    Unavailable,
    #[error("context forecast belongs to a different route or payload")]
    ForecastMismatch,
    #[error(transparent)]
    Budget(#[from] PromptBudgetError),
}

/// The coordinator supplies current route limits and accounting for each candidate.
/// Reuse the guard within a task lineage to observe threshold and capacity changes.
pub struct ContextGuard<F, E> {
    forecast: F,
    observe: E,
    previous: Option<ContextStatus>,
}

impl<F, E> ContextGuard<F, E>
where
    F: FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
    E: FnMut(ContextEvent),
{
    pub fn new(forecast: F, observe: E) -> Self {
        Self {
            forecast,
            observe,
            previous: None,
        }
    }

    pub fn check(&mut self, candidate: ContextCandidate<'_>) -> Result<(), ContextDispatchError> {
        self.assess(candidate).1
    }

    pub(crate) fn assess(
        &mut self,
        candidate: ContextCandidate<'_>,
    ) -> (ContextSignal, Result<(), ContextDispatchError>) {
        let route = candidate.route;
        let min_output_tokens = candidate.min_output_tokens;
        let native = candidate.session.is_some();
        let digest = digest_payload(candidate.payload);
        let forecast = (self.forecast)(candidate);
        let result = forecast
            .as_ref()
            .ok_or(ContextDispatchError::Unavailable)
            .and_then(|forecast| {
                let expected = if native {
                    forecast
                        .estimate
                        .native_prompt_digest
                        .or(forecast.estimate.payload_digest)
                } else {
                    forecast.estimate.payload_digest
                };
                if &forecast.estimate.route != route
                    || expected.is_some_and(|expected| expected != digest)
                {
                    return Err(ContextDispatchError::ForecastMismatch);
                }
                let mut reserves = forecast.reserves;
                reserves.output_tokens = reserves.output_tokens.max(min_output_tokens);
                Ok(plan_prompt_budget(PromptBudgetRequest {
                    estimate: &forecast.estimate,
                    capacity: forecast.capacity,
                    reserves,
                    thresholds: forecast.thresholds,
                    observed_at: forecast.estimate.provenance.observed_at,
                })?)
            });
        let signal = match &result {
            Ok(plan) => match plan.fit {
                PromptFitLevel::Fits => ContextSignal::Fits,
                PromptFitLevel::Warn => ContextSignal::Warn,
                PromptFitLevel::PrepareRollover => ContextSignal::PrepareRollover,
                PromptFitLevel::Blocked
                    if plan.projected_tokens - plan.reserved_tokens
                        <= plan.conservative_limit_tokens =>
                {
                    ContextSignal::Rollover
                }
                PromptFitLevel::Blocked => ContextSignal::Blocked,
            },
            Err(_) => ContextSignal::Blocked,
        };
        let current = ContextStatus {
            route: route.clone(),
            capacity: forecast.as_ref().map(|value| value.capacity),
            projected_tokens: result.as_ref().ok().map(|plan| plan.projected_tokens),
            signal,
        };
        let (plan, authorization) = match result {
            Ok(plan) => {
                let authorization =
                    authorize_prompt_dispatch(&plan).map_err(ContextDispatchError::from);
                (Some(plan), authorization)
            }
            Err(error) => (None, Err(error)),
        };
        (self.observe)(ContextEvent {
            previous: self.previous.replace(current.clone()),
            current,
            plan,
            estimate: forecast.map(|value| value.estimate),
        });
        (signal, authorization)
    }
}
