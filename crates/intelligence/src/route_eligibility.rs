//! Live route eligibility against catalog, registry, price, capability, and fit.
//!
//! Hard policy (P13.01) still applies quality floors and role overrides first.
//! This module answers whether a candidate is currently dispatchable on the
//! live catalog revision: present and listed, recorded in the identity
//! registry, priced under spend policy, within account quota, capable of the
//! projected task, and not a stale unknown observation.

use arma_domain::{
    ModelCompatibilityError, ModelRequirements, ModelRoute, SpendLimit, UtcTimestamp,
};

use crate::catalog_history::{
    CatalogHistory, DispatchDecision, DispatchDenial, HistoryError, SnapshotPin, SnapshotVersion,
};
use crate::catalog_refresh::CatalogScope;
use crate::default_catalog_stale_after_ms;
use crate::free_eligibility::{
    FreeDenial, FreeInputs, FreeOnlyDecision, FreeOnlyDenial, decision_at,
};
use crate::identity::{IdentityRegistry, RouteIdentity};

/// Inputs for one eligibility pass over a candidate set.
#[derive(Debug, Clone)]
pub struct EligibilityFilter {
    pub spend: SpendLimit,
    /// Remaining pico-USD under the active cap. Unused when free-only.
    pub remaining_pico_usd: u64,
    /// True when the account still has quota capacity for this dispatch.
    pub account_quota_ok: bool,
    pub requirements: ModelRequirements,
    pub now: UtcTimestamp,
    /// Observation age above this is stale.
    pub stale_after_ms: u64,
}

impl EligibilityFilter {
    pub fn with_defaults(
        spend: SpendLimit,
        requirements: ModelRequirements,
        now: UtcTimestamp,
    ) -> Self {
        Self {
            spend,
            remaining_pico_usd: u64::MAX,
            account_quota_ok: true,
            requirements,
            now,
            stale_after_ms: default_catalog_stale_after_ms(),
        }
    }
}

/// One candidate under evaluation.
#[derive(Debug, Clone)]
pub struct EligibilityCandidate {
    pub route: RouteIdentity,
    pub inputs: Option<FreeInputs>,
    /// Verified payable upper bound when the route is not free.
    pub upper_bound_pico_usd: Option<u64>,
}

/// Why a live route is not eligible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EligibilityDenial {
    Catalog(DispatchDenial),
    Registry(FreeOnlyDenial),
    /// Native capability or projected context fit failed.
    Unsupported {
        detail: String,
    },
    /// Payable route under free-only, or bound exceeds remaining quota.
    Paid {
        detail: String,
    },
    /// Price evidence is unknown (not merely nonzero).
    UnknownPrice,
    /// Stale catalog observation with unknown required metadata.
    StaleUnknown {
        age_ms: u64,
    },
    /// Account quota capacity is exhausted.
    QuotaExhausted,
}

/// Eligible survivor with the catalog version that admitted it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibleLiveRoute {
    pub route: RouteIdentity,
    pub catalog_version: SnapshotVersion,
    pub model_route: ModelRoute,
}

/// Per-candidate outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibilityVerdict {
    pub route: RouteIdentity,
    pub outcome: Result<EligibleLiveRoute, EligibilityDenial>,
}

/// Filter candidates against the live catalog and registry.
///
/// Order: scope → catalog presence → registry/price → quota → stale unknown →
/// native capability and projected context fit. Paid and unknown-price routes
/// never pass under free-only.
pub fn filter_live_routes(
    history: &CatalogHistory,
    scope: &CatalogScope,
    registry: &IdentityRegistry,
    filter: &EligibilityFilter,
    candidates: &[EligibilityCandidate],
) -> Result<Vec<EligibilityVerdict>, HistoryError> {
    let pin = history.pin(scope)?;
    let mut verdicts = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        verdicts.push(EligibilityVerdict {
            route: candidate.route.clone(),
            outcome: evaluate_one(history, scope, registry, &pin, filter, candidate),
        });
    }
    Ok(verdicts)
}

/// Survivors only, in input order.
pub fn eligible_live_routes(
    history: &CatalogHistory,
    scope: &CatalogScope,
    registry: &IdentityRegistry,
    filter: &EligibilityFilter,
    candidates: &[EligibilityCandidate],
) -> Result<Vec<EligibleLiveRoute>, HistoryError> {
    Ok(
        filter_live_routes(history, scope, registry, filter, candidates)?
            .into_iter()
            .filter_map(|verdict| verdict.outcome.ok())
            .collect(),
    )
}

fn evaluate_one(
    history: &CatalogHistory,
    scope: &CatalogScope,
    registry: &IdentityRegistry,
    pin: &SnapshotPin,
    filter: &EligibilityFilter,
    candidate: &EligibilityCandidate,
) -> Result<EligibleLiveRoute, EligibilityDenial> {
    if candidate.route.provider_id != scope.provider_id
        || candidate.route.account_id != scope.account_id
    {
        return Err(EligibilityDenial::Registry(FreeOnlyDenial::ScopeMismatch));
    }

    match history
        .admit_dispatch(scope, &candidate.route.model_id)
        .map_err(|_| EligibilityDenial::Catalog(DispatchDenial::Removed))?
    {
        DispatchDecision::Eligible { .. } => {}
        DispatchDecision::Ineligible { cause, .. } => {
            return Err(EligibilityDenial::Catalog(cause));
        }
    }

    if !filter.account_quota_ok {
        return Err(EligibilityDenial::QuotaExhausted);
    }

    let free_decision = decision_at(
        pin,
        registry,
        &candidate.route,
        candidate.inputs.as_ref(),
        filter.now,
    );
    let version = match (&filter.spend, free_decision) {
        (_, FreeOnlyDecision::Admit { version }) => version,
        (
            SpendLimit::FreeOnly,
            FreeOnlyDecision::Deny {
                reason:
                    FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
                    | FreeOnlyDenial::Classification(FreeDenial::BilledUsage),
                ..
            },
        ) => {
            return Err(EligibilityDenial::Paid {
                detail: "route is payable under free-only policy".into(),
            });
        }
        (
            SpendLimit::Capped { .. },
            FreeOnlyDecision::Deny {
                reason:
                    FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
                    | FreeOnlyDenial::Classification(FreeDenial::BilledUsage),
                ..
            },
        ) => {
            let Some(bound) = candidate.upper_bound_pico_usd else {
                return Err(EligibilityDenial::Paid {
                    detail: "payable route missing verified upper bound".into(),
                });
            };
            if bound > filter.remaining_pico_usd {
                return Err(EligibilityDenial::Paid {
                    detail: format!(
                        "upper bound {bound} exceeds remaining pico-USD {}",
                        filter.remaining_pico_usd
                    ),
                });
            }
            pin.version()
        }
        (_, FreeOnlyDecision::Deny { reason, .. }) => return Err(map_free_denial(reason)),
    };

    finish_fit(pin, &candidate.route, version, filter)
}

fn finish_fit(
    pin: &SnapshotPin,
    route: &RouteIdentity,
    version: SnapshotVersion,
    filter: &EligibilityFilter,
) -> Result<EligibleLiveRoute, EligibilityDenial> {
    let model = pin
        .listed_model(&route.model_id)
        .map_err(EligibilityDenial::Catalog)?;

    if let Some(age_ms) = model.observation_age_ms(filter.now)
        && age_ms > filter.stale_after_ms
        && required_metadata_unknown(model, &filter.requirements)
    {
        return Err(EligibilityDenial::StaleUnknown { age_ms });
    }

    if let Err(error) = model.validate_task(&filter.requirements) {
        return Err(EligibilityDenial::Unsupported {
            detail: unsupported_detail(error),
        });
    }

    Ok(EligibleLiveRoute {
        route: route.clone(),
        catalog_version: version,
        model_route: model.route.clone(),
    })
}

fn required_metadata_unknown(
    model: &arma_domain::ModelDescriptor,
    requirements: &ModelRequirements,
) -> bool {
    let needs_caps = !requirements.capabilities.is_empty();
    let needs_window = requirements.input_tokens > 0 || requirements.output_tokens > 0;
    (needs_caps && model.capabilities.is_none())
        || (needs_window && model.context_window_tokens.is_none())
        || model.prices.is_none()
}

fn map_free_denial(reason: FreeOnlyDenial) -> EligibilityDenial {
    match reason {
        FreeOnlyDenial::Catalog(cause) => EligibilityDenial::Catalog(cause),
        FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
        | FreeOnlyDenial::Classification(FreeDenial::BilledUsage) => EligibilityDenial::Paid {
            detail: "route is payable under free-only policy".into(),
        },
        FreeOnlyDenial::Classification(FreeDenial::UnknownPrice) => EligibilityDenial::UnknownPrice,
        other => EligibilityDenial::Registry(other),
    }
}

fn unsupported_detail(error: ModelCompatibilityError) -> String {
    error.to_string()
}
