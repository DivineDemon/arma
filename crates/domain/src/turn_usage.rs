//! Streaming per-turn context and usage tracking.
//!
//! Cumulative session totals and current-window occupancy are separate
//! horizons and must never be mixed. Cache and hidden reasoning stay distinct
//! dimensions. Billing observations are keyed by canonical
//! [`BillingIdentity`] with an attribution weight so route aliases do not
//! invent extra spend.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AttemptId, BillingIdentity, ContextEvidence, EvidenceSource, EvidenceUnit, Measurement,
    ModelRoute, Observation, Provenance, Quantity, SessionId, UsageEvidence, UsageScope,
    UtcTimestamp,
};

/// What a streaming sample measures relative to the turn/session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageHorizon {
    /// Tokens currently occupying the active model context window.
    CurrentWindow,
    /// Lifetime or session totals. Not current occupancy.
    SessionCumulative,
    /// Charge attributed to this attempt only.
    Attempt,
}

/// Counted dimension within a horizon. Cache and hidden reasoning never fold
/// into occupied context unless the provider reports [`Self::OccupiedTokens`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageDimension {
    InputTokens,
    OutputTokens,
    CacheReadTokens,
    CacheWriteTokens,
    ReasoningTokens,
    /// Provider-hidden reasoning occupancy; never treated as visible output.
    HiddenReasoningTokens,
    /// Tokens currently occupying context. Valid only on
    /// [`UsageHorizon::CurrentWindow`].
    OccupiedTokens,
    PicoUsd,
}

/// One sparse streaming update from a provider adapter or local estimator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamUsageUpdate {
    pub route: ModelRoute,
    pub billing: BillingIdentity,
    pub session: SessionId,
    pub attempt: AttemptId,
    pub horizon: UsageHorizon,
    pub dimension: UsageDimension,
    pub observation: Observation<u64>,
    /// Attribution weight in millionths (`1_000_000` = fully this account).
    pub billing_weight_millionths: u32,
}

/// Account-weighted billing observation. Amounts stay unscaled; the weight is
/// recorded separately so aliases cannot invent precision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountWeightedBilling {
    pub billing: BillingIdentity,
    pub horizon: UsageHorizon,
    pub unit: EvidenceUnit,
    pub observation: Observation<u64>,
    pub billing_weight_millionths: u32,
}

/// Separated counters for one horizon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HorizonUsageView {
    pub input_tokens: Measurement<u64>,
    pub output_tokens: Measurement<u64>,
    pub cache_read_tokens: Measurement<u64>,
    pub cache_write_tokens: Measurement<u64>,
    pub reasoning_tokens: Measurement<u64>,
    pub hidden_reasoning_tokens: Measurement<u64>,
    pub occupied_tokens: Measurement<u64>,
    pub pico_usd: Measurement<u64>,
}

impl Default for HorizonUsageView {
    fn default() -> Self {
        Self {
            input_tokens: Measurement::Unknown,
            output_tokens: Measurement::Unknown,
            cache_read_tokens: Measurement::Unknown,
            cache_write_tokens: Measurement::Unknown,
            reasoning_tokens: Measurement::Unknown,
            hidden_reasoning_tokens: Measurement::Unknown,
            occupied_tokens: Measurement::Unknown,
            pico_usd: Measurement::Unknown,
        }
    }
}

/// Live tracker for one turn stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnContextUsageTracker {
    route: ModelRoute,
    billing_identity: BillingIdentity,
    session: SessionId,
    attempt: AttemptId,
    current_window: HorizonUsageView,
    session_cumulative: HorizonUsageView,
    attempt_usage: HorizonUsageView,
    weighted_billing: BTreeMap<BillingKey, AccountWeightedBilling>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BillingKey {
    billing: BillingIdentity,
    horizon: UsageHorizon,
    dimension: UsageDimension,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TurnUsageError {
    #[error("usage update session or attempt does not match the tracker")]
    IdentityMismatch,
    #[error("occupied tokens are only valid on the current-window horizon")]
    OccupiedOutsideCurrentWindow,
    #[error("billing weight millionths must be between 1 and 1_000_000")]
    InvalidBillingWeight,
    #[error("cannot derive current-window occupancy from session-cumulative totals")]
    MixedHorizons,
    #[error("unknown measurement cannot replace a known sample")]
    UnknownOverwrite,
}

impl TurnContextUsageTracker {
    pub fn new(
        route: ModelRoute,
        billing_identity: BillingIdentity,
        session: SessionId,
        attempt: AttemptId,
    ) -> Self {
        Self {
            route,
            billing_identity,
            session,
            attempt,
            current_window: HorizonUsageView::default(),
            session_cumulative: HorizonUsageView::default(),
            attempt_usage: HorizonUsageView::default(),
            weighted_billing: BTreeMap::new(),
        }
    }

    pub fn route(&self) -> &ModelRoute {
        &self.route
    }

    pub fn billing_identity(&self) -> &BillingIdentity {
        &self.billing_identity
    }

    pub fn current_window(&self) -> &HorizonUsageView {
        &self.current_window
    }

    pub fn session_cumulative(&self) -> &HorizonUsageView {
        &self.session_cumulative
    }

    pub fn attempt_usage(&self) -> &HorizonUsageView {
        &self.attempt_usage
    }

    /// Tokens currently occupying context. Never reads cumulative totals.
    pub fn occupied_tokens(&self) -> &Measurement<u64> {
        &self.current_window.occupied_tokens
    }

    pub fn billing_observations(&self) -> Vec<&AccountWeightedBilling> {
        self.weighted_billing.values().collect()
    }

    /// Apply one sparse streaming sample. Horizons stay isolated.
    pub fn observe(&mut self, update: StreamUsageUpdate) -> Result<(), TurnUsageError> {
        if update.session != self.session || update.attempt != self.attempt {
            return Err(TurnUsageError::IdentityMismatch);
        }
        if update.billing_weight_millionths == 0 || update.billing_weight_millionths > 1_000_000 {
            return Err(TurnUsageError::InvalidBillingWeight);
        }
        if update.dimension == UsageDimension::OccupiedTokens
            && update.horizon != UsageHorizon::CurrentWindow
        {
            return Err(TurnUsageError::OccupiedOutsideCurrentWindow);
        }

        // Occupancy belongs to the active model window. A switch invalidates
        // all of its dimensions until samples for the new route arrive.
        if update.horizon != UsageHorizon::CurrentWindow
            && matches!(update.observation.measurement, Measurement::Unknown)
        {
            return Err(TurnUsageError::UnknownOverwrite);
        }
        if self.route != update.route {
            self.current_window = HorizonUsageView::default();
        }
        let view = match update.horizon {
            UsageHorizon::CurrentWindow => &mut self.current_window,
            UsageHorizon::SessionCumulative => &mut self.session_cumulative,
            UsageHorizon::Attempt => &mut self.attempt_usage,
        };
        merge_dimension(view, update.dimension, &update.observation, update.horizon)?;

        if matches!(
            update.dimension,
            UsageDimension::PicoUsd
                | UsageDimension::InputTokens
                | UsageDimension::OutputTokens
                | UsageDimension::CacheReadTokens
                | UsageDimension::CacheWriteTokens
                | UsageDimension::ReasoningTokens
        ) {
            self.merge_billing(&update)?;
        }
        // Keep the tracker's primary route as the latest observed route without
        // inventing a second billing identity from an alias.
        self.route = update.route;
        Ok(())
    }

    /// Project attempt and session-cumulative samples into [`UsageEvidence`].
    /// Current-window occupancy is omitted here; use [`Self::context_evidence`].
    pub fn usage_evidence(&self) -> Vec<UsageEvidence> {
        let mut out = Vec::new();
        push_horizon_evidence(
            &mut out,
            &self.route,
            UsageScope::Attempt { id: self.attempt },
            &self.attempt_usage,
        );
        push_horizon_evidence(
            &mut out,
            &self.route,
            UsageScope::SessionCumulative { id: self.session },
            &self.session_cumulative,
        );
        out
    }

    /// Current-window occupancy as context evidence. Cumulative totals are not
    /// consulted.
    pub fn context_evidence(&self, observed_at: UtcTimestamp) -> ContextEvidence {
        ContextEvidence {
            route: self.route.clone(),
            session_id: self.session,
            occupied_tokens: self.current_window.occupied_tokens.clone(),
            window_tokens: Measurement::Unknown,
            provenance: Provenance {
                source: EvidenceSource::LocallyDerived,
                method: "turn context usage tracker".into(),
                observed_at,
            },
        }
    }

    fn merge_billing(&mut self, update: &StreamUsageUpdate) -> Result<(), TurnUsageError> {
        let key = BillingKey {
            billing: update.billing.clone(),
            horizon: update.horizon,
            dimension: update.dimension,
        };
        match self.weighted_billing.get_mut(&key) {
            Some(existing) => {
                existing.observation =
                    merge_observation(&existing.observation, &update.observation, update.horizon)?;
                // Keep the stricter (lower) weight when aliases disagree.
                existing.billing_weight_millionths = existing
                    .billing_weight_millionths
                    .min(update.billing_weight_millionths);
            }
            None => {
                self.weighted_billing.insert(
                    key,
                    AccountWeightedBilling {
                        billing: update.billing.clone(),
                        horizon: update.horizon,
                        unit: evidence_unit(update.dimension),
                        observation: update.observation.clone(),
                        billing_weight_millionths: update.billing_weight_millionths,
                    },
                );
            }
        }
        Ok(())
    }
}

/// Refuse to treat session-cumulative totals as current-window occupancy.
pub fn occupied_from_cumulative(
    _cumulative: &HorizonUsageView,
) -> Result<Measurement<u64>, TurnUsageError> {
    Err(TurnUsageError::MixedHorizons)
}

fn merge_dimension(
    view: &mut HorizonUsageView,
    dimension: UsageDimension,
    observation: &Observation<u64>,
    horizon: UsageHorizon,
) -> Result<(), TurnUsageError> {
    let slot = match dimension {
        UsageDimension::InputTokens => &mut view.input_tokens,
        UsageDimension::OutputTokens => &mut view.output_tokens,
        UsageDimension::CacheReadTokens => &mut view.cache_read_tokens,
        UsageDimension::CacheWriteTokens => &mut view.cache_write_tokens,
        UsageDimension::ReasoningTokens => &mut view.reasoning_tokens,
        UsageDimension::HiddenReasoningTokens => &mut view.hidden_reasoning_tokens,
        UsageDimension::OccupiedTokens => &mut view.occupied_tokens,
        UsageDimension::PicoUsd => &mut view.pico_usd,
    };
    *slot = merge_measurement(slot, &observation.measurement, horizon)?;
    Ok(())
}

fn merge_measurement(
    previous: &Measurement<u64>,
    next: &Measurement<u64>,
    horizon: UsageHorizon,
) -> Result<Measurement<u64>, TurnUsageError> {
    if horizon == UsageHorizon::CurrentWindow {
        return Ok(next.clone());
    }
    match (previous, next) {
        (_, Measurement::Unknown) => Err(TurnUsageError::UnknownOverwrite),
        (Measurement::Unknown, next) => Ok(next.clone()),
        (Measurement::Exact { value: previous }, Measurement::Exact { value: next }) => {
            Ok(Measurement::Exact {
                value: match horizon {
                    // Cumulative snapshots are monotonic totals.
                    UsageHorizon::SessionCumulative => (*previous).max(*next),
                    // Current window and attempt may replace (compaction / sparse fill).
                    UsageHorizon::CurrentWindow | UsageHorizon::Attempt => *next,
                },
            })
        }
        (
            Measurement::Estimated {
                value: previous,
                confidence: previous_confidence,
            },
            Measurement::Estimated {
                value: next,
                confidence: next_confidence,
            },
        ) => Ok(Measurement::Estimated {
            value: match horizon {
                UsageHorizon::SessionCumulative => (*previous).max(*next),
                UsageHorizon::CurrentWindow | UsageHorizon::Attempt => *next,
            },
            confidence: weaker(*previous_confidence, *next_confidence),
        }),
        // Prefer exact when both are present.
        (Measurement::Estimated { .. }, exact @ Measurement::Exact { .. }) => Ok(exact.clone()),
        (exact @ Measurement::Exact { .. }, Measurement::Estimated { .. }) => Ok(exact.clone()),
    }
}

fn merge_observation(
    previous: &Observation<u64>,
    next: &Observation<u64>,
    horizon: UsageHorizon,
) -> Result<Observation<u64>, TurnUsageError> {
    Ok(Observation {
        measurement: merge_measurement(&previous.measurement, &next.measurement, horizon)?,
        provenance: next.provenance.clone(),
    })
}

fn push_horizon_evidence(
    out: &mut Vec<UsageEvidence>,
    route: &ModelRoute,
    scope: UsageScope,
    view: &HorizonUsageView,
) {
    for (measurement, unit) in [
        (&view.input_tokens, EvidenceUnit::InputTokens),
        (&view.output_tokens, EvidenceUnit::OutputTokens),
        (&view.cache_read_tokens, EvidenceUnit::CacheReadTokens),
        (&view.cache_write_tokens, EvidenceUnit::CacheWriteTokens),
        (&view.reasoning_tokens, EvidenceUnit::ReasoningTokens),
        (
            &view.hidden_reasoning_tokens,
            EvidenceUnit::Opaque {
                label: "hidden_reasoning_tokens".into(),
            },
        ),
        (&view.pico_usd, EvidenceUnit::PicoUsd),
    ] {
        let Some(amount) = known_amount(measurement) else {
            continue;
        };
        let quantity = Quantity {
            amount,
            unit: unit.clone(),
        };
        out.push(UsageEvidence {
            route: route.clone(),
            scope,
            usage: Observation {
                measurement: match measurement {
                    Measurement::Exact { .. } => Measurement::Exact { value: quantity },
                    Measurement::Estimated { confidence, .. } => Measurement::Estimated {
                        value: quantity,
                        confidence: *confidence,
                    },
                    Measurement::Unknown => continue,
                },
                provenance: Provenance {
                    source: EvidenceSource::LocallyDerived,
                    method: "turn context usage tracker".into(),
                    observed_at: UtcTimestamp::from_unix_millis(0),
                },
            },
        });
    }
}

fn known_amount(measurement: &Measurement<u64>) -> Option<u64> {
    match measurement {
        Measurement::Exact { value } | Measurement::Estimated { value, .. } => Some(*value),
        Measurement::Unknown => None,
    }
}

fn evidence_unit(dimension: UsageDimension) -> EvidenceUnit {
    match dimension {
        UsageDimension::InputTokens => EvidenceUnit::InputTokens,
        UsageDimension::OutputTokens => EvidenceUnit::OutputTokens,
        UsageDimension::CacheReadTokens => EvidenceUnit::CacheReadTokens,
        UsageDimension::CacheWriteTokens => EvidenceUnit::CacheWriteTokens,
        UsageDimension::ReasoningTokens => EvidenceUnit::ReasoningTokens,
        UsageDimension::HiddenReasoningTokens => EvidenceUnit::Opaque {
            label: "hidden_reasoning_tokens".into(),
        },
        UsageDimension::OccupiedTokens => EvidenceUnit::Opaque {
            label: "occupied_tokens".into(),
        },
        UsageDimension::PicoUsd => EvidenceUnit::PicoUsd,
    }
}

fn weaker(left: crate::Confidence, right: crate::Confidence) -> crate::Confidence {
    use crate::Confidence::*;
    match (left, right) {
        (Low, _) | (_, Low) => Low,
        (Medium, _) | (_, Medium) => Medium,
        (High, High) => High,
    }
}
