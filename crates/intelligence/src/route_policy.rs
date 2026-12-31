//! Routing objective and hard constraints for model selection.
//!
//! Hard constraints filter candidates before any ranking. Price, expected
//! cost, and free-first preference reorder only the survivors. A cheaper
//! route that fails quality, permissions, data policy, spend, health, or a
//! role override is never revived by ranking.

use std::collections::BTreeSet;

use arma_domain::{
    Capability, EvidenceSource, Modality, ModelCompatibilityError, ModelDescriptor,
    ModelRequirements, ModelRoute, PriceQuote, ProviderAccountId, ProviderId, Role, RolePolicy,
    SpendLimit, UtcTimestamp,
};
use serde::{Deserialize, Serialize};

use crate::RiskLevel;
use crate::free_eligibility::{price_is_fresh, quote_upper_bound};
use crate::spend_authorization::capped_remaining_pico_usd;

/// What the router optimizes among routes that already passed hard constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingObjective {
    /// Prefer free/subscription and lower known pico-USD cost without relaxing floors.
    CostEfficientAmongFeasible,
}

impl RoutingObjective {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CostEfficientAmongFeasible => "cost_efficient_among_feasible",
        }
    }
}

/// Minimum quality/risk capability a route must advertise for the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualityFloor {
    /// Task risk the selected route must be rated to handle.
    pub min_risk: RiskLevel,
}

/// Context, tool, and modality fit derived from [`ModelRequirements`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FitConstraints {
    pub requirements: ModelRequirementsView,
}

/// Serde-friendly view of [`ModelRequirements`] for policy fixtures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequirementsView {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub input_modalities: Vec<Modality>,
    pub output_modalities: Vec<Modality>,
    pub capabilities: Vec<Capability>,
    pub reasoning_effort: Option<arma_domain::ReasoningEffort>,
}

impl From<&ModelRequirementsView> for ModelRequirements {
    fn from(view: &ModelRequirementsView) -> Self {
        Self {
            input_tokens: view.input_tokens,
            output_tokens: view.output_tokens,
            input_modalities: view.input_modalities.clone(),
            output_modalities: view.output_modalities.clone(),
            capabilities: view.capabilities.clone(),
            reasoning_effort: view.reasoning_effort.clone(),
        }
    }
}

impl From<&ModelRequirements> for ModelRequirementsView {
    fn from(req: &ModelRequirements) -> Self {
        Self {
            input_tokens: req.input_tokens,
            output_tokens: req.output_tokens,
            input_modalities: req.input_modalities.clone(),
            output_modalities: req.output_modalities.clone(),
            capabilities: req.capabilities.clone(),
            reasoning_effort: req.reasoning_effort.clone(),
        }
    }
}

/// Where task context may be sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum DataPolicy {
    /// Any candidate provider may receive context.
    Unrestricted {},
    /// Only listed providers may receive context.
    AllowProviders { providers: BTreeSet<ProviderId> },
    /// Listed providers must not receive context.
    DenyProviders { providers: BTreeSet<ProviderId> },
}

impl DataPolicy {
    pub fn allows(&self, provider: &ProviderId) -> bool {
        match self {
            Self::Unrestricted {} => true,
            Self::AllowProviders { providers } => providers.contains(provider),
            Self::DenyProviders { providers } => !providers.contains(provider),
        }
    }
}

/// Accounts authorized for this routing decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountAuthorization {
    pub allowed_accounts: BTreeSet<ProviderAccountId>,
}

impl AccountAuthorization {
    pub fn admits(&self, account: &ProviderAccountId) -> bool {
        self.allowed_accounts.contains(account)
    }
}

/// Free/spend/quota ceiling for this selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendConstraint {
    pub spend: SpendLimit,
    /// Remaining pico-USD under the strictest active cap. Unused when free-only.
    pub remaining_pico_usd: u64,
}

/// Soft wall-clock remaining for the work. Routes slower than this fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeadlineConstraint {
    pub remaining_ms: u64,
}

/// Reject routes whose circuit is open or otherwise blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthConstraint {
    pub reject_blocked: bool,
}

/// Hard constraints applied before ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardConstraints {
    pub quality_floor: QualityFloor,
    pub fit: FitConstraints,
    pub data_policy: DataPolicy,
    pub account: AccountAuthorization,
    pub spend: SpendConstraint,
    pub deadline: Option<DeadlineConstraint>,
    pub health: HealthConstraint,
    /// When set, only the preferred route and its configured fallbacks may pass.
    pub role_override: Option<RolePolicy>,
    /// Evaluation clock used to enforce pricing freshness (stale/future prices fail closed).
    pub clock: PolicyClock,
}

/// Caller-supplied facts about one route candidate. Price is advisory for ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteCandidate {
    pub descriptor: ModelDescriptor,
    /// Highest task risk this route is rated to handle.
    pub risk_capability: RiskLevel,
    /// Whether the account is currently authorized for this dispatch.
    pub account_authorized: bool,
    /// Known pico-USD cost signal for ranking. `None` means unknown (sorts last).
    pub known_pico_usd: Option<u64>,
    /// True when the route is free/subscription-allowance for ranking preference.
    pub free: bool,
    /// True when health telemetry blocks this route (open circuit).
    pub health_blocked: bool,
    /// Estimated end-to-end latency for deadline checks.
    pub estimated_latency_ms: Option<u64>,
    /// Upper bound for a payable dispatch, when known.
    pub upper_bound_pico_usd: Option<u64>,
}

/// Why a candidate failed a hard constraint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HardConstraintDenial {
    QualityFloor {
        required: RiskLevel,
        capability: RiskLevel,
    },
    Fit {
        detail: String,
    },
    DataPolicy {
        provider: ProviderId,
    },
    AccountUnauthorized {
        account: ProviderAccountId,
    },
    Spend {
        detail: String,
    },
    Deadline {
        remaining_ms: u64,
        estimated_latency_ms: u64,
    },
    HealthBlocked,
    RoleOverride {
        role: Role,
    },
}

/// Candidate that survived every hard constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibleRoute {
    pub candidate: RouteCandidate,
}

/// Full hard-constraint pass result for one candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConstraintVerdict {
    pub route: ModelRoute,
    pub outcome: Result<(), HardConstraintDenial>,
}

/// Apply hard constraints. Ranking must not see rejected candidates.
pub fn apply_hard_constraints(
    constraints: &HardConstraints,
    candidates: &[RouteCandidate],
) -> Vec<ConstraintVerdict> {
    candidates
        .iter()
        .map(|candidate| ConstraintVerdict {
            route: candidate.descriptor.route.clone(),
            outcome: check_candidate(constraints, candidate),
        })
        .collect()
}

/// Survivors only, in input order.
pub fn eligible_routes(
    constraints: &HardConstraints,
    candidates: &[RouteCandidate],
) -> Vec<EligibleRoute> {
    candidates
        .iter()
        .filter(|candidate| check_candidate(constraints, candidate).is_ok())
        .map(|candidate| EligibleRoute {
            candidate: candidate.clone(),
        })
        .collect()
}

fn check_candidate(
    constraints: &HardConstraints,
    candidate: &RouteCandidate,
) -> Result<(), HardConstraintDenial> {
    let route = &candidate.descriptor.route;

    if let Some(policy) = &constraints.role_override {
        let allowed = policy
            .preferred_route
            .as_ref()
            .is_some_and(|preferred| preferred == route)
            || policy.fallback_routes.iter().any(|item| item == route);
        if !allowed {
            return Err(HardConstraintDenial::RoleOverride { role: policy.role });
        }
    }

    if !candidate
        .risk_capability
        .satisfies_floor(constraints.quality_floor.min_risk)
    {
        return Err(HardConstraintDenial::QualityFloor {
            required: constraints.quality_floor.min_risk,
            capability: candidate.risk_capability,
        });
    }

    let requirements = ModelRequirements::from(&constraints.fit.requirements);
    if let Err(error) = candidate.descriptor.validate_task(&requirements) {
        return Err(HardConstraintDenial::Fit {
            detail: fit_detail(error),
        });
    }

    if !constraints.data_policy.allows(&route.provider_id) {
        return Err(HardConstraintDenial::DataPolicy {
            provider: route.provider_id.clone(),
        });
    }

    if !candidate.account_authorized || !constraints.account.admits(&route.account_id) {
        return Err(HardConstraintDenial::AccountUnauthorized {
            account: route.account_id,
        });
    }

    check_spend(
        constraints.spend,
        constraints.clock,
        candidate,
        &requirements,
    )?;

    if constraints.health.reject_blocked && candidate.health_blocked {
        return Err(HardConstraintDenial::HealthBlocked);
    }

    if let Some(deadline) = constraints.deadline {
        match candidate.estimated_latency_ms {
            Some(latency) if latency > deadline.remaining_ms => {
                return Err(HardConstraintDenial::Deadline {
                    remaining_ms: deadline.remaining_ms,
                    estimated_latency_ms: latency,
                });
            }
            None => {
                return Err(HardConstraintDenial::Deadline {
                    remaining_ms: deadline.remaining_ms,
                    estimated_latency_ms: u64::MAX,
                });
            }
            Some(_) => {}
        }
    }

    Ok(())
}

enum DescriptorPricing<'a> {
    Absent,
    Verified(&'a [PriceQuote]),
    Unverified,
}

fn pricing_provenance_verified(candidate: &RouteCandidate, clock: Option<PolicyClock>) -> bool {
    let Some(provenance) = &candidate.descriptor.provenance else {
        return false;
    };
    if provenance.source != EvidenceSource::ProviderReported
        || provenance.method.trim().is_empty()
        || provenance.method.chars().any(char::is_control)
    {
        return false;
    }
    if let Some(clock) = clock
        && !price_is_fresh(provenance.observed_at, clock.now)
    {
        return false;
    }
    true
}

fn descriptor_pricing(
    candidate: &RouteCandidate,
    clock: Option<PolicyClock>,
) -> DescriptorPricing<'_> {
    let Some(prices) = candidate.descriptor.prices.as_deref() else {
        return DescriptorPricing::Absent;
    };
    if !pricing_provenance_verified(candidate, clock) {
        return DescriptorPricing::Unverified;
    }
    DescriptorPricing::Verified(prices)
}

/// A route is free only when every independent price signal agrees that it
/// costs nothing, with provider-reported (and fresh when `clock` is supplied)
/// provenance and explicit zero quotes.
fn candidate_is_free(candidate: &RouteCandidate, clock: Option<PolicyClock>) -> bool {
    if !candidate.free
        || candidate.known_pico_usd != Some(0)
        || !matches!(candidate.upper_bound_pico_usd, None | Some(0))
        || !pricing_provenance_verified(candidate, clock)
    {
        return false;
    }
    match descriptor_pricing(candidate, clock) {
        DescriptorPricing::Verified(prices) => quote_upper_bound(prices, 1, 1) == Some(0),
        DescriptorPricing::Absent | DescriptorPricing::Unverified => false,
    }
}

fn check_spend(
    spend: SpendConstraint,
    clock: PolicyClock,
    candidate: &RouteCandidate,
    requirements: &ModelRequirements,
) -> Result<(), HardConstraintDenial> {
    let free = candidate_is_free(candidate, Some(clock));
    match spend.spend {
        SpendLimit::FreeOnly => {
            if free {
                Ok(())
            } else {
                Err(HardConstraintDenial::Spend {
                    detail: "free-only policy rejects payable, stale, or unknown-price routes"
                        .into(),
                })
            }
        }
        SpendLimit::Capped { .. } => {
            if free {
                return Ok(());
            }
            let supplied = candidate.upper_bound_pico_usd;
            if supplied == Some(0) {
                return Err(HardConstraintDenial::Spend {
                    detail: "zero upper bound cannot authorize payable or billed spend".into(),
                });
            }
            let derived = match descriptor_pricing(candidate, Some(clock)) {
                DescriptorPricing::Absent => {
                    return Err(HardConstraintDenial::Spend {
                        detail: "pricing quotes are required to authorize spend".into(),
                    });
                }
                DescriptorPricing::Unverified => {
                    return Err(HardConstraintDenial::Spend {
                        detail: "pricing evidence is missing, stale, or not provider-reported"
                            .into(),
                    });
                }
                DescriptorPricing::Verified(prices) => quote_upper_bound(
                    prices,
                    requirements.input_tokens,
                    requirements.output_tokens,
                )
                .ok_or_else(|| HardConstraintDenial::Spend {
                    detail: "pricing quotes cannot bound this request".into(),
                })?,
            };
            let required = match supplied {
                Some(supplied) => supplied.max(derived),
                None => derived,
            };
            if required == 0 {
                return Err(HardConstraintDenial::Spend {
                    detail: "verified zero upper bound cannot authorize payable or billed spend"
                        .into(),
                });
            }
            let remaining = capped_remaining_pico_usd(spend.spend, spend.remaining_pico_usd);
            if required > remaining {
                return Err(HardConstraintDenial::Spend {
                    detail: format!(
                        "upper bound {required} exceeds remaining pico-USD {remaining}"
                    ),
                });
            }
            Ok(())
        }
    }
}

fn fit_detail(error: ModelCompatibilityError) -> String {
    error.to_string()
}

/// Rank eligible routes under the objective. Never accepts a hard-rejected route.
///
/// Under [`RoutingObjective::CostEfficientAmongFeasible`]: free routes first,
/// then ascending known pico-USD, unknown cost last. Ties keep input order.
pub fn rank_eligible(
    objective: RoutingObjective,
    eligible: &[EligibleRoute],
) -> Vec<EligibleRoute> {
    let mut ranked = eligible.to_vec();
    match objective {
        RoutingObjective::CostEfficientAmongFeasible => {
            ranked.sort_by(|left, right| {
                let left_c = &left.candidate;
                let right_c = &right.candidate;
                candidate_is_free(right_c, None)
                    .cmp(&candidate_is_free(left_c, None))
                    .then_with(|| match (left_c.known_pico_usd, right_c.known_pico_usd) {
                        (Some(a), Some(b)) => a.cmp(&b),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    })
            });
        }
    }
    ranked
}

/// Select under hard constraints first, then the objective. Price cannot revive rejects.
pub fn select_route(
    objective: RoutingObjective,
    constraints: &HardConstraints,
    candidates: &[RouteCandidate],
) -> Option<EligibleRoute> {
    let eligible = eligible_routes(constraints, candidates);
    rank_eligible(objective, &eligible).into_iter().next()
}

/// Policy version stamp for explanation records (P13.12).
pub fn policy_version() -> &'static str {
    "route-policy/v1"
}

/// Clock marker so callers can pin evaluation time without reading wall clocks here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyClock {
    pub now: UtcTimestamp,
}
