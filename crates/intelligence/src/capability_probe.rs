//! Capped capability probes for one route revision.
//!
//! A probe sends at most [`ProbePolicy::SAMPLE_CAP`] sample requests, one
//! each for tool calling, reasoning, and schema behavior. The registry caches
//! the finding and its confidence on that revision. A later probe inside the
//! cooldown returns the cache and does not send another sample. A newer
//! revision does not inherit the cache.
//!
//! Free-only funds are the default. A route is probed in that mode only when
//! [`crate::classify_free`] admits it. A free label, a derived zero, an
//! unknown price, a missing entitlement, and a paid or unknown fallback are
//! not probed. Budgeted funds can probe a known payable route only after the
//! caller opts in and the remaining budget covers every capped sample.
//! Unknown price and missing entitlement are not authorization. Subscription
//! allowance is the included entitlement; billed API usage is not.
//!
//! Partial behavioral findings and confidence are retained in the probe cache.
//! This module does not open a connection. The caller supplies a
//! [`CapabilitySampler`]. Tests use an in-memory sampler and a virtual clock.

use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use arma_domain::{Confidence, EvidenceSource, PriceQuote, PriceUnit, Provenance, UtcTimestamp};
use thiserror::Error;

use crate::capability_overlay::{OverlayError, validate_identity};
use crate::catalog_history::{CatalogHistory, DispatchDenial, HistoryError};
use crate::catalog_refresh::CatalogScope;
use crate::free_eligibility::{
    FreeDenial, FreeInputs, FreeOnlyDenial, admitted_price, classify_free, entitlement_denial,
    promotion_denial,
};
use crate::identity::{IdentityRegistry, RouteIdentity};

const BEHAVIORS: [ProbeBehavior; 3] = [
    ProbeBehavior::ToolCalling,
    ProbeBehavior::Reasoning,
    ProbeBehavior::Schema,
];

const PROBE_METHOD: &str = "capability-probe";

/// Behavior one sample request can establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeBehavior {
    /// The route emits a usable tool call.
    ToolCalling,
    /// The route honors a reasoning variant.
    Reasoning,
    /// The route returns output that matches a schema.
    Schema,
}

/// How one sample came out. This is not a closed capability set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleOutcome {
    Demonstrated,
    Unavailable,
    Inconclusive,
}

/// Why the sampler did not return an outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleFault {
    /// No request was sent.
    NotSent,
    /// A request may have been sent. The behavior is unknown.
    Attempted,
}

/// One bounded sample. The sampler must not exceed the token caps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleRequest {
    pub route: RouteIdentity,
    pub behavior: ProbeBehavior,
    pub max_input_tokens: u32,
    pub max_output_tokens: u32,
}

/// In-memory or adapter-backed sampler. This crate never calls a provider.
pub trait CapabilitySampler {
    fn sample(&mut self, request: &SampleRequest) -> Result<SampleOutcome, SampleFault>;
}

/// Cached result of one behavior inside a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehaviorFinding {
    pub behavior: ProbeBehavior,
    pub result: BehaviorResult,
}

/// What the probe established for one behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehaviorResult {
    /// The sample cap was already spent, or no request was sent.
    NotSampled,
    Demonstrated,
    Unavailable,
    Inconclusive,
}

/// Cached probe for one route revision, including its confidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRecord {
    pub identity: RouteIdentity,
    pub findings: Vec<BehaviorFinding>,
    /// A cheap probe is at most medium confidence, and only when every
    /// behavior is conclusive. It is never high confidence.
    pub confidence: Confidence,
    pub samples_sent: u32,
    pub probed_at: UtcTimestamp,
    pub provenance: Provenance,
}

/// Whether this call sent samples or returned the cached record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheUse {
    Measured,
    Cached,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct ProbeReport {
    pub record: ProbeRecord,
    /// Samples sent by this call. A cached call sends zero.
    pub samples_sent: u32,
    pub cache: CacheUse,
}

/// Limits for one probe. The sample and token caps cannot be raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePolicy {
    max_samples: u32,
    cooldown: Duration,
    cooldown_ms: i64,
    max_input_tokens: u32,
    max_output_tokens: u32,
}

impl ProbePolicy {
    /// One sample for each probed behavior.
    pub const SAMPLE_CAP: u32 = 3;
    /// Input and output tokens a single sample may request.
    pub const TOKEN_CAP: u32 = 256;
    /// Long enough that a 15-minute catalog refresh does not probe again.
    pub const DEFAULT_COOLDOWN: Duration = Duration::from_secs(6 * 60 * 60);

    pub fn cheap() -> Self {
        Self::try_new(Self::SAMPLE_CAP, Self::DEFAULT_COOLDOWN, 64, 32)
            .expect("default probe policy is within the caps")
    }

    pub fn try_new(
        max_samples: u32,
        cooldown: Duration,
        max_input_tokens: u32,
        max_output_tokens: u32,
    ) -> Result<Self, ProbePolicyError> {
        if !(1..=Self::SAMPLE_CAP).contains(&max_samples) {
            return Err(ProbePolicyError::SampleCap);
        }
        let cooldown_ms = i64::try_from(cooldown.as_millis())
            .ok()
            .filter(|ms| *ms > 0);
        let Some(cooldown_ms) = cooldown_ms else {
            return Err(ProbePolicyError::Cooldown);
        };
        if !(1..=Self::TOKEN_CAP).contains(&max_input_tokens)
            || !(1..=Self::TOKEN_CAP).contains(&max_output_tokens)
        {
            return Err(ProbePolicyError::TokenCap);
        }
        Ok(Self {
            max_samples,
            cooldown,
            cooldown_ms,
            max_input_tokens,
            max_output_tokens,
        })
    }

    pub fn max_samples(self) -> u32 {
        self.max_samples
    }

    pub fn cooldown(self) -> Duration {
        self.cooldown
    }

    pub fn max_input_tokens(self) -> u32 {
        self.max_input_tokens
    }

    pub fn max_output_tokens(self) -> u32 {
        self.max_output_tokens
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProbePolicyError {
    #[error("a capability probe allows 1 to 3 sample requests")]
    SampleCap,
    #[error(
        "capability probe cooldown must be a positive duration that fits in millisecond timestamps"
    )]
    Cooldown,
    #[error("capability probe token caps must be between 1 and 256")]
    TokenCap,
}

/// Who may pay for a probe. Free-only is the default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeFunds {
    kind: FundsKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FundsKind {
    FreeOnly,
    Budgeted {
        opt_in: bool,
        remaining_pico_usd: u64,
    },
}

impl ProbeFunds {
    pub fn free_only() -> Self {
        Self {
            kind: FundsKind::FreeOnly,
        }
    }

    /// A budget with opt-in still false. Payable routes are not probed.
    pub fn budgeted(remaining_pico_usd: u64) -> Self {
        Self {
            kind: FundsKind::Budgeted {
                opt_in: false,
                remaining_pico_usd,
            },
        }
    }

    /// Opt in to probes that can spend, up to the remaining pico-USD budget.
    pub fn budgeted_opt_in(remaining_pico_usd: u64) -> Self {
        Self {
            kind: FundsKind::Budgeted {
                opt_in: true,
                remaining_pico_usd,
            },
        }
    }

    pub fn remaining_pico_usd(&self) -> Option<u64> {
        match self.kind {
            FundsKind::FreeOnly => None,
            FundsKind::Budgeted {
                remaining_pico_usd, ..
            } => Some(remaining_pico_usd),
        }
    }
}

impl Default for ProbeFunds {
    fn default() -> Self {
        Self::free_only()
    }
}

/// Catalog and registry a probe reads. The probe does not publish either one.
#[derive(Clone, Copy)]
pub struct ProbeCatalog<'a> {
    pub history: &'a CatalogHistory,
    pub scope: &'a CatalogScope,
    pub registry: &'a IdentityRegistry,
    pub now: UtcTimestamp,
}

/// One route's probe inputs. `inputs` is passed to [`classify_free`].
pub struct ProbeContext<'a> {
    pub catalog: ProbeCatalog<'a>,
    pub inputs: Option<&'a FreeInputs>,
}

#[derive(Debug)]
pub struct CapabilityProbes {
    policy: ProbePolicy,
    funds: ProbeFunds,
    records: HashMap<RouteIdentity, ProbeRecord>,
}

impl CapabilityProbes {
    pub fn new(policy: ProbePolicy) -> Self {
        Self::with_funds(policy, ProbeFunds::free_only())
    }

    pub fn with_funds(policy: ProbePolicy, funds: ProbeFunds) -> Self {
        Self {
            policy,
            funds,
            records: HashMap::new(),
        }
    }

    pub fn policy(&self) -> ProbePolicy {
        self.policy
    }

    pub fn funds(&self) -> &ProbeFunds {
        &self.funds
    }

    pub fn cached(&self, identity: &RouteIdentity) -> Option<&ProbeRecord> {
        self.records.get(identity)
    }

    /// Candidates this funds mode may sample, in candidate order.
    ///
    /// Free-only mode keeps a route only when [`classify_free`] admits it.
    /// Paid and unknown-price aliases are dropped, including fallbacks.
    /// Budgeted mode can also keep a known payable route when opt-in is set
    /// and the current remaining budget covers the capped samples. This check
    /// does not reserve funds.
    pub fn allowed_routes(
        &self,
        catalog: &ProbeCatalog<'_>,
        candidates: &[RouteIdentity],
        inputs: &HashMap<RouteIdentity, FreeInputs>,
    ) -> Result<Vec<RouteIdentity>, ProbeError> {
        let mut allowed = Vec::new();
        let mut seen = HashSet::new();
        for route in candidates {
            if !seen.insert(route.clone()) {
                continue;
            }
            let gate = Gate {
                route,
                catalog: *catalog,
                inputs: inputs.get(route),
            };
            match self.authorize(&gate, self.policy.max_samples) {
                Ok(_) => allowed.push(route.clone()),
                Err(ProbeError::Denied(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(allowed)
    }

    /// Probe `route`, or return the cached finding when the cooldown is open.
    ///
    /// A cached report is not catalog admission and does not send a sample.
    pub fn probe(
        &mut self,
        route: &RouteIdentity,
        context: ProbeContext<'_>,
        sampler: &mut dyn CapabilitySampler,
    ) -> Result<ProbeReport, ProbeError> {
        validate_identity(route)?;
        if route.provider_id != context.catalog.scope.provider_id
            || route.account_id != context.catalog.scope.account_id
        {
            return Err(ProbeError::Denied(ProbeDenial::ScopeMismatch));
        }
        if let Some(record) = self.records.get(route)
            && self.within_cooldown(record.probed_at, context.catalog.now)
        {
            return Ok(ProbeReport {
                record: record.clone(),
                samples_sent: 0,
                cache: CacheUse::Cached,
            });
        }

        let gate = Gate {
            route,
            catalog: context.catalog,
            inputs: context.inputs,
        };
        let (findings, samples_sent) = self.sample(&gate, sampler)?;
        let record = ProbeRecord {
            identity: route.clone(),
            confidence: mark_confidence(&findings),
            findings,
            samples_sent,
            probed_at: context.catalog.now,
            provenance: Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: PROBE_METHOD.into(),
                observed_at: context.catalog.now,
            },
        };
        debug_assert_ne!(record.confidence, Confidence::High);
        self.records.insert(route.clone(), record.clone());
        Ok(ProbeReport {
            record,
            samples_sent,
            cache: CacheUse::Measured,
        })
    }

    fn within_cooldown(&self, probed_at: UtcTimestamp, now: UtcTimestamp) -> bool {
        if now < probed_at {
            return false;
        }
        match probed_at.unix_millis().checked_add(self.policy.cooldown_ms) {
            Some(ready) => now.unix_millis() < ready,
            None => true,
        }
    }

    fn authorize(&self, gate: &Gate<'_>, samples: u32) -> Result<u64, ProbeError> {
        if gate.route.provider_id != gate.catalog.scope.provider_id
            || gate.route.account_id != gate.catalog.scope.account_id
        {
            return Err(ProbeError::Denied(ProbeDenial::ScopeMismatch));
        }
        let snapshot = gate.catalog.history.pin(gate.catalog.scope)?;
        let now = gate.catalog.now;
        let price = admitted_price(&snapshot, gate.catalog.registry, gate.route, now).map_err(
            |reason| {
                ProbeError::Denied(match reason {
                    FreeOnlyDenial::ScopeMismatch => ProbeDenial::ScopeMismatch,
                    FreeOnlyDenial::Catalog(cause) => ProbeDenial::Catalog(cause),
                    FreeOnlyDenial::Unrecorded => ProbeDenial::Unrecorded,
                    FreeOnlyDenial::Superseded => ProbeDenial::Superseded,
                    FreeOnlyDenial::Classification(cause) => ProbeDenial::NotAuthorized(cause),
                })
            },
        )?;
        let Some(denial) = classify_free(price, gate.inputs, now).denial else {
            return Ok(0);
        };
        // A payable price is the first free-only denial. Opting into spending
        // still requires independent account and promotional evidence.
        if payable_denial(denial)
            && matches!(self.funds.kind, FundsKind::Budgeted { opt_in: true, .. })
        {
            let inputs = gate
                .inputs
                .ok_or(ProbeError::Denied(ProbeDenial::NotAuthorized(
                    FreeDenial::MissingEntitlement,
                )))?;
            if let Some(cause) = entitlement_denial(&inputs.entitlement, now)
                .filter(|cause| *cause != FreeDenial::BilledUsage)
                .or_else(|| promotion_denial(&inputs.promotion, now))
            {
                return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(cause)));
            }
        }
        self.authorize_spend(
            price.and_then(|quote| quote.value.as_deref()),
            denial,
            samples,
        )
    }

    fn authorize_spend(
        &self,
        quotes: Option<&[PriceQuote]>,
        denial: FreeDenial,
        samples: u32,
    ) -> Result<u64, ProbeError> {
        let FundsKind::Budgeted {
            opt_in,
            remaining_pico_usd,
        } = self.funds.kind
        else {
            return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(denial)));
        };
        if !payable_denial(denial) {
            return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(denial)));
        }
        if !opt_in {
            return Err(ProbeError::Denied(ProbeDenial::FundsOptInRequired {
                cause: denial,
            }));
        }
        let per_sample = match denial {
            FreeDenial::BilledUsage => {
                return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(denial)));
            }
            FreeDenial::PayablePrice => sample_price(quotes, self.policy)?,
            FreeDenial::UnknownPrice
            | FreeDenial::MissingEntitlement
            | FreeDenial::UnknownEntitlement
            | FreeDenial::UnknownPromotion
            | FreeDenial::ExpiredPromotion => {
                return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(denial)));
            }
        };
        if per_sample == 0 {
            return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(denial)));
        }
        let total = per_sample
            .checked_mul(u64::from(samples))
            .ok_or(ProbeError::Denied(ProbeDenial::CostOverflow))?;
        if total > remaining_pico_usd {
            return Err(ProbeError::Denied(ProbeDenial::BudgetExceeded {
                required_pico_usd: total,
                remaining_pico_usd,
            }));
        }
        Ok(per_sample)
    }

    fn sample(
        &mut self,
        gate: &Gate<'_>,
        sampler: &mut dyn CapabilitySampler,
    ) -> Result<(Vec<BehaviorFinding>, u32), ProbeError> {
        let mut findings = Vec::with_capacity(BEHAVIORS.len());
        let mut samples_sent = 0_u32;
        for behavior in BEHAVIORS.iter().take(self.policy.max_samples as usize) {
            let per_sample = match self.authorize(gate, self.policy.max_samples - samples_sent) {
                Ok(cost) => cost,
                Err(ProbeError::Denied(_)) if samples_sent > 0 => break,
                Err(error) => return Err(error),
            };
            let request = SampleRequest {
                route: gate.route.clone(),
                behavior: *behavior,
                max_input_tokens: self.policy.max_input_tokens,
                max_output_tokens: self.policy.max_output_tokens,
            };
            match sampler.sample(&request) {
                Ok(outcome) => {
                    self.debit(per_sample)?;
                    samples_sent = samples_sent.saturating_add(1);
                    findings.push(BehaviorFinding {
                        behavior: *behavior,
                        result: outcome.into(),
                    });
                }
                Err(SampleFault::NotSent) if samples_sent == 0 => {
                    return Err(ProbeError::Sampler(SampleFault::NotSent));
                }
                Err(SampleFault::NotSent) => break,
                Err(SampleFault::Attempted) => {
                    self.debit(per_sample)?;
                    samples_sent = samples_sent.saturating_add(1);
                    findings.push(BehaviorFinding {
                        behavior: *behavior,
                        result: BehaviorResult::Inconclusive,
                    });
                    break;
                }
            }
        }
        for behavior in BEHAVIORS.iter().skip(findings.len()) {
            findings.push(BehaviorFinding {
                behavior: *behavior,
                result: BehaviorResult::NotSampled,
            });
        }
        if samples_sent == 0 {
            return Err(ProbeError::Sampler(SampleFault::NotSent));
        }
        Ok((findings, samples_sent))
    }

    fn debit(&mut self, amount: u64) -> Result<(), ProbeError> {
        if amount == 0 {
            return Ok(());
        }
        let FundsKind::Budgeted {
            remaining_pico_usd, ..
        } = &mut self.funds.kind
        else {
            return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(
                FreeDenial::PayablePrice,
            )));
        };
        *remaining_pico_usd = remaining_pico_usd
            .checked_sub(amount)
            .ok_or(ProbeError::Denied(ProbeDenial::BudgetExceeded {
                required_pico_usd: amount,
                remaining_pico_usd: *remaining_pico_usd,
            }))?;
        Ok(())
    }
}

struct Gate<'a> {
    route: &'a RouteIdentity,
    catalog: ProbeCatalog<'a>,
    inputs: Option<&'a FreeInputs>,
}

fn payable_denial(denial: FreeDenial) -> bool {
    matches!(denial, FreeDenial::PayablePrice | FreeDenial::BilledUsage)
}

fn mark_confidence(findings: &[BehaviorFinding]) -> Confidence {
    let conclusive = findings.len() == BEHAVIORS.len()
        && findings.iter().all(|finding| {
            matches!(
                finding.result,
                BehaviorResult::Demonstrated | BehaviorResult::Unavailable
            )
        });
    if conclusive {
        Confidence::Medium
    } else {
        Confidence::Low
    }
}

fn sample_price(quotes: Option<&[PriceQuote]>, policy: ProbePolicy) -> Result<u64, ProbeError> {
    let Some(quotes) = quotes else {
        return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(
            FreeDenial::UnknownPrice,
        )));
    };
    let mut input = None;
    let mut output = None;
    let mut request = None;
    for quote in quotes {
        match quote.unit {
            PriceUnit::InputToken if input.is_none() => input = Some(quote.pico_usd),
            PriceUnit::OutputToken if output.is_none() => output = Some(quote.pico_usd),
            PriceUnit::Request if request.is_none() => request = Some(quote.pico_usd),
            PriceUnit::CacheReadToken | PriceUnit::CacheWriteToken | PriceUnit::Image
                if quote.pico_usd == 0 => {}
            PriceUnit::InputToken
            | PriceUnit::OutputToken
            | PriceUnit::Request
            | PriceUnit::CacheReadToken
            | PriceUnit::CacheWriteToken
            | PriceUnit::Image => {
                return Err(ProbeError::Denied(ProbeDenial::UnmodeledPrice));
            }
        }
    }
    let request = request.unwrap_or(0);
    let (Some(input), Some(output)) = (input, output) else {
        return Err(ProbeError::Denied(ProbeDenial::NotAuthorized(
            FreeDenial::UnknownPrice,
        )));
    };
    let input_cost = input
        .checked_mul(u64::from(policy.max_input_tokens))
        .ok_or(ProbeError::Denied(ProbeDenial::CostOverflow))?;
    let output_cost = output
        .checked_mul(u64::from(policy.max_output_tokens))
        .ok_or(ProbeError::Denied(ProbeDenial::CostOverflow))?;
    input_cost
        .checked_add(output_cost)
        .and_then(|sum| sum.checked_add(request))
        .ok_or(ProbeError::Denied(ProbeDenial::CostOverflow))
}

impl From<SampleOutcome> for BehaviorResult {
    fn from(outcome: SampleOutcome) -> Self {
        match outcome {
            SampleOutcome::Demonstrated => Self::Demonstrated,
            SampleOutcome::Unavailable => Self::Unavailable,
            SampleOutcome::Inconclusive => Self::Inconclusive,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProbeError {
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    Overlay(#[from] OverlayError),
    #[error("capability probe was not authorized")]
    Denied(ProbeDenial),
    #[error("capability sampler did not return an outcome")]
    Sampler(SampleFault),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeDenial {
    Catalog(DispatchDenial),
    ScopeMismatch,
    Unrecorded,
    Superseded,
    /// Free-only mode, or the price and entitlement are not a known charge.
    NotAuthorized(FreeDenial),
    /// The route could spend and the caller has not opted in.
    FundsOptInRequired {
        cause: FreeDenial,
    },
    /// A nonzero price uses a unit this probe does not send.
    UnmodeledPrice,
    BudgetExceeded {
        required_pico_usd: u64,
        remaining_pico_usd: u64,
    },
    CostOverflow,
}
