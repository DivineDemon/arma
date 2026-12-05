//! Health and latency telemetry for one route revision.
//!
//! Success, error, and latency observations stay on the route that produced
//! them. A newer revision does not inherit them. Success and error weights
//! decay with a half-life so an old outcome loses force. The caller supplies
//! the time, including a virtual clock. This module does not sleep and does
//! not read the system clock.
//!
//! Rate-limit and overload observations can open a circuit. A generic error
//! is counted, and it does not open the circuit: a context or policy failure
//! is not evidence that the route is unavailable. While the circuit is open,
//! only that route is blocked. After the open window the route is half-open.
//! The next rate-limit or overload opens it again. The configured number of
//! successes closes it. Half-open allows a trial. This module does not send
//! that trial, and it does not send a capability probe.
//!
//! A route with no observation is missing. Missing is not a success and it
//! is not a zero latency. A route whose newest observation is older than the
//! stale window is stale. Stale is not a success either. An open circuit that
//! has also become stale still blocks that route until the open window ends.
//!
//! Health is not eligibility. Recording a success does not write a price, an
//! entitlement, or an eligibility fact. [`crate::classify_free`] and
//! [`crate::CatalogHistory::admit_dispatch`] stay the gates they already are.
//! A healthy paid route is not free. A removed model stays ineligible.
//!
//! A latency sample is a local measurement in milliseconds. It is submitted
//! to the identity registry, so a harness sample outranks an advertised or
//! derived latency, a newer sample of the same rank wins, and a known sample
//! wins over an unknown at the same rank and time. An outcome with no latency
//! does not submit an unknown and does not invent a zero. The catalog refresh
//! scheduler is a different clock. This circuit does not replace it.

use std::{collections::HashMap, time::Duration};

use arma_domain::{EvidenceSource, Measurement, Provenance, UtcTimestamp};
use thiserror::Error;

use crate::catalog_history::{CatalogHistory, DispatchDecision, HistoryError};
use crate::catalog_refresh::CatalogScope;
use crate::identity::{Fact, IdentityError, IdentityRegistry, RouteIdentity, RouteObservation};

const LATENCY_METHOD: &str = "health-telemetry";
const WEIGHT: u128 = HealthReport::FRESH_MILLIONTHS as u128;

/// `2^(-1/2^k)` for `k = 1..=8`, in Q32. Decay between whole half-lives uses
/// these eight steps, so a gap shorter than 1/256 of the half-life keeps the
/// previous weight. A whole half-life is an exact shift.
const EXP2_NEG_Q32: [u32; 8] = [
    3_037_000_500,
    3_611_622_603,
    3_938_502_376,
    4_112_874_773,
    4_202_935_003,
    4_248_701_965,
    4_271_771_996,
    4_283_353_945,
];

/// One observed outcome. The caller classifies the provider signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    Success {
        latency: Option<Duration>,
    },
    /// Counted in the error weight. Does not open the circuit.
    Error {
        latency: Option<Duration>,
    },
    RateLimited {
        latency: Option<Duration>,
    },
    Overloaded {
        latency: Option<Duration>,
    },
}

impl RouteOutcome {
    fn latency(self) -> Option<Duration> {
        match self {
            Self::Success { latency }
            | Self::Error { latency }
            | Self::RateLimited { latency }
            | Self::Overloaded { latency } => latency,
        }
    }

    fn class(self) -> OutcomeClass {
        match self {
            Self::Success { .. } => OutcomeClass::Success,
            Self::Error { .. } => OutcomeClass::Error,
            Self::RateLimited { .. } => OutcomeClass::RateLimited,
            Self::Overloaded { .. } => OutcomeClass::Overloaded,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutcomeClass {
    Success,
    Error,
    RateLimited,
    Overloaded,
}

impl OutcomeClass {
    fn is_protective(self) -> bool {
        matches!(self, Self::RateLimited | Self::Overloaded)
    }

    fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

/// How recent the newest observation is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthFreshness {
    /// No observation has been recorded for this revision.
    Missing,
    Current {
        observed_at: UtcTimestamp,
    },
    /// The newest observation is older than the configured window.
    Stale {
        observed_at: UtcTimestamp,
    },
}

/// Circuit for one route revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open { until: UtcTimestamp },
    HalfOpen,
}

/// Decayed statistics and the circuit at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthReport {
    pub route: RouteIdentity,
    pub freshness: HealthFreshness,
    pub circuit: CircuitState,
    /// Successes recorded during the current half-open trial. Zero otherwise.
    pub half_open_successes: u32,
    /// Decayed success weight. One fresh success is [`Self::FRESH_MILLIONTHS`].
    pub success_millionths: u64,
    /// Decayed error weight, including rate-limit and overload outcomes.
    pub error_millionths: u64,
    /// Newest latency sample from this recorder, in milliseconds.
    /// `None` means no sample. It is not zero.
    pub latency_ms: Option<u64>,
}

impl HealthReport {
    /// Weight of one outcome at the moment it is recorded.
    pub const FRESH_MILLIONTHS: u64 = 1_000_000;

    /// The circuit is open, so this route should not be dispatched.
    pub fn blocks(&self) -> bool {
        matches!(self.circuit, CircuitState::Open { .. })
    }

    /// A current closed route whose successes still outweigh its errors.
    ///
    /// Missing, stale, open, half-open, and error-heavy routes are not
    /// successes. A true result is still not free-only eligibility.
    pub fn is_success(&self) -> bool {
        matches!(self.freshness, HealthFreshness::Current { .. })
            && matches!(self.circuit, CircuitState::Closed)
            && self.success_millionths > self.error_millionths
    }
}

/// Catalog presence and health together. Neither field makes the route free.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct RoutePosture {
    pub health: HealthReport,
    pub catalog: DispatchDecision,
    /// The latest snapshot lists the model and this route's circuit is not open.
    /// A removed model stays false. A healthy paid route can be true here and
    /// still fail [`crate::classify_free`].
    pub dispatchable: bool,
}

/// Windows and trip thresholds. Durations must be positive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthPolicy {
    half_life: Duration,
    half_life_ms: i64,
    stale_after: Duration,
    stale_after_ms: i64,
    open_for: Duration,
    open_for_ms: i64,
    open_after: u32,
    close_after: u32,
}

impl HealthPolicy {
    pub const DEFAULT_HALF_LIFE: Duration = Duration::from_secs(60);
    pub const DEFAULT_STALE_AFTER: Duration = Duration::from_secs(5 * 60);
    pub const DEFAULT_OPEN_FOR: Duration = Duration::from_secs(30);
    /// Fresh rate-limit or overload outcomes that open a closed circuit.
    pub const DEFAULT_OPEN_AFTER: u32 = 2;
    /// Successes that close a half-open circuit.
    pub const DEFAULT_CLOSE_AFTER: u32 = 1;

    pub fn standard() -> Self {
        Self::try_new(
            Self::DEFAULT_HALF_LIFE,
            Self::DEFAULT_STALE_AFTER,
            Self::DEFAULT_OPEN_FOR,
            Self::DEFAULT_OPEN_AFTER,
            Self::DEFAULT_CLOSE_AFTER,
        )
        .expect("default health policy is valid")
    }

    pub fn try_new(
        half_life: Duration,
        stale_after: Duration,
        open_for: Duration,
        open_after: u32,
        close_after: u32,
    ) -> Result<Self, HealthPolicyError> {
        let Some(half_life_ms) = duration_millis(half_life) else {
            return Err(HealthPolicyError::HalfLife);
        };
        let Some(stale_after_ms) = duration_millis(stale_after) else {
            return Err(HealthPolicyError::StaleWindow);
        };
        let Some(open_for_ms) = duration_millis(open_for) else {
            return Err(HealthPolicyError::OpenWindow);
        };
        if open_after == 0 {
            return Err(HealthPolicyError::OpenAfter);
        }
        if close_after == 0 {
            return Err(HealthPolicyError::CloseAfter);
        }
        Ok(Self {
            half_life,
            half_life_ms,
            stale_after,
            stale_after_ms,
            open_for,
            open_for_ms,
            open_after,
            close_after,
        })
    }

    pub fn half_life(self) -> Duration {
        self.half_life
    }

    pub fn stale_after(self) -> Duration {
        self.stale_after
    }

    pub fn open_for(self) -> Duration {
        self.open_for
    }

    pub fn open_after(self) -> u32 {
        self.open_after
    }

    pub fn close_after(self) -> u32 {
        self.close_after
    }

    fn open_threshold(self) -> u128 {
        u128::from(self.open_after) * WEIGHT
    }

    fn deadline(self, now: UtcTimestamp) -> Result<UtcTimestamp, HealthError> {
        now.unix_millis()
            .checked_add(self.open_for_ms)
            .map(UtcTimestamp::from_unix_millis)
            .ok_or(HealthError::Overflow)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HealthPolicyError {
    #[error(
        "health statistic half-life must be a positive duration that fits in millisecond timestamps"
    )]
    HalfLife,
    #[error("health stale window must be a positive duration that fits in millisecond timestamps")]
    StaleWindow,
    #[error("circuit open window must be a positive duration that fits in millisecond timestamps")]
    OpenWindow,
    #[error("a circuit opens only after at least one rate-limit or overload")]
    OpenAfter,
    #[error("a half-open circuit closes only after at least one success")]
    CloseAfter,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HealthError {
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error("route is outside this catalog scope")]
    ScopeMismatch,
    #[error("health observation time moved backward")]
    ClockRewind {
        last: UtcTimestamp,
        now: UtcTimestamp,
    },
    #[error("health weight or timestamp overflowed")]
    Overflow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoredCircuit {
    Closed,
    Open { until: UtcTimestamp },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteTelemetry {
    last_observed_at: UtcTimestamp,
    success: u128,
    error: u128,
    protective: u128,
    latency_ms: Option<u64>,
    circuit: StoredCircuit,
    half_open_successes: u32,
}

/// In-memory health for route revisions. The catalog refresh scheduler is not
/// involved, and recording an outcome does not probe the route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthTelemetry {
    policy: HealthPolicy,
    routes: HashMap<RouteIdentity, RouteTelemetry>,
}

impl HealthTelemetry {
    pub fn new(policy: HealthPolicy) -> Self {
        Self {
            policy,
            routes: HashMap::new(),
        }
    }

    pub fn policy(&self) -> HealthPolicy {
        self.policy
    }

    /// Record `outcome` at `now` and, when it carries a latency, submit that
    /// sample to `registry`.
    ///
    /// A clock that moves backward leaves both stores unchanged. A latency
    /// conflict also leaves this recorder unchanged.
    pub fn record(
        &mut self,
        registry: &mut IdentityRegistry,
        route: &RouteIdentity,
        outcome: RouteOutcome,
        now: UtcTimestamp,
    ) -> Result<HealthReport, HealthError> {
        validate_route(route)?;
        let latency_ms = outcome.latency().map(latency_millis).transpose()?;
        let next = apply(
            self.routes.get(route).copied(),
            outcome.class(),
            latency_ms,
            now,
            &self.policy,
        )?;
        if let Some(millis) = latency_ms {
            publish_latency(registry, route, millis, now)?;
        }
        self.routes.insert(route.clone(), next);
        self.report(route, now)
    }

    /// Statistics and circuit at `now`, decayed from the last observation.
    ///
    /// This does not change stored state. Time alone moves an open circuit to
    /// half-open once `now` reaches its deadline.
    pub fn status(
        &self,
        route: &RouteIdentity,
        now: UtcTimestamp,
    ) -> Result<HealthReport, HealthError> {
        self.report(route, now)
    }

    /// Catalog presence plus health. Free-only classification is not applied.
    pub fn posture(
        &self,
        history: &CatalogHistory,
        scope: &CatalogScope,
        route: &RouteIdentity,
        now: UtcTimestamp,
    ) -> Result<RoutePosture, HealthError> {
        if route.provider_id != scope.provider_id || route.account_id != scope.account_id {
            return Err(HealthError::ScopeMismatch);
        }
        let catalog = history.admit_dispatch(scope, &route.model_id)?;
        let health = self.report(route, now)?;
        let dispatchable = matches!(catalog, DispatchDecision::Eligible { .. }) && !health.blocks();
        Ok(RoutePosture {
            health,
            catalog,
            dispatchable,
        })
    }

    fn report(
        &self,
        route: &RouteIdentity,
        now: UtcTimestamp,
    ) -> Result<HealthReport, HealthError> {
        let Some(state) = self.routes.get(route) else {
            return Ok(HealthReport {
                route: route.clone(),
                freshness: HealthFreshness::Missing,
                circuit: CircuitState::Closed,
                half_open_successes: 0,
                success_millionths: 0,
                error_millionths: 0,
                latency_ms: None,
            });
        };
        let age = elapsed_millis(state.last_observed_at, now)?;
        let half_life = millis_u128(self.policy.half_life_ms)?;
        let stale_after = millis_u128(self.policy.stale_after_ms)?;
        let freshness = if age > stale_after {
            HealthFreshness::Stale {
                observed_at: state.last_observed_at,
            }
        } else {
            HealthFreshness::Current {
                observed_at: state.last_observed_at,
            }
        };
        Ok(HealthReport {
            route: route.clone(),
            freshness,
            circuit: effective_circuit(state.circuit, now),
            half_open_successes: state.half_open_successes,
            success_millionths: millionths(decay_weight(state.success, age, half_life)?)?,
            error_millionths: millionths(decay_weight(state.error, age, half_life)?)?,
            latency_ms: state.latency_ms,
        })
    }
}

fn apply(
    previous: Option<RouteTelemetry>,
    class: OutcomeClass,
    latency_ms: Option<u64>,
    now: UtcTimestamp,
    policy: &HealthPolicy,
) -> Result<RouteTelemetry, HealthError> {
    let (success, error, protective, circuit, trials, prior_latency) = match previous {
        None => (0, 0, 0, StoredCircuit::Closed, 0, None),
        Some(prior) => {
            let age = elapsed_millis(prior.last_observed_at, now)?;
            let half_life = millis_u128(policy.half_life_ms)?;
            (
                decay_weight(prior.success, age, half_life)?,
                decay_weight(prior.error, age, half_life)?,
                decay_weight(prior.protective, age, half_life)?,
                prior.circuit,
                prior.half_open_successes,
                prior.latency_ms,
            )
        }
    };
    let (success, error, protective) = add_outcome(success, error, protective, class)?;
    let (circuit, half_open_successes) =
        transition(circuit, class, protective, trials, now, policy)?;
    Ok(RouteTelemetry {
        last_observed_at: now,
        success,
        error,
        protective,
        latency_ms: latency_ms.or(prior_latency),
        circuit,
        half_open_successes,
    })
}

fn add_outcome(
    mut success: u128,
    mut error: u128,
    mut protective: u128,
    class: OutcomeClass,
) -> Result<(u128, u128, u128), HealthError> {
    match class {
        OutcomeClass::Success => success = add_weight(success)?,
        OutcomeClass::Error => error = add_weight(error)?,
        OutcomeClass::RateLimited | OutcomeClass::Overloaded => {
            error = add_weight(error)?;
            protective = add_weight(protective)?;
        }
    }
    Ok((success, error, protective))
}

fn transition(
    stored: StoredCircuit,
    class: OutcomeClass,
    protective: u128,
    trials: u32,
    now: UtcTimestamp,
    policy: &HealthPolicy,
) -> Result<(StoredCircuit, u32), HealthError> {
    let effective = effective_circuit(stored, now);
    let reopen = match effective {
        CircuitState::Closed => class.is_protective() && protective >= policy.open_threshold(),
        CircuitState::Open { .. } | CircuitState::HalfOpen => class.is_protective(),
    };
    if reopen {
        return Ok((
            StoredCircuit::Open {
                until: policy.deadline(now)?,
            },
            0,
        ));
    }
    if matches!(effective, CircuitState::HalfOpen) && class.is_success() {
        let trials = trials.saturating_add(1);
        if trials >= policy.close_after() {
            return Ok((StoredCircuit::Closed, 0));
        }
        return Ok((stored, trials));
    }
    Ok((stored, trials))
}

fn effective_circuit(stored: StoredCircuit, now: UtcTimestamp) -> CircuitState {
    match stored {
        StoredCircuit::Closed => CircuitState::Closed,
        StoredCircuit::Open { until } => {
            if now.unix_millis() >= until.unix_millis() {
                CircuitState::HalfOpen
            } else {
                CircuitState::Open { until }
            }
        }
    }
}

fn publish_latency(
    registry: &mut IdentityRegistry,
    route: &RouteIdentity,
    millis: u64,
    now: UtcTimestamp,
) -> Result<(), HealthError> {
    registry.observe(RouteObservation {
        identity: route.clone(),
        billing: None,
        latency: Fact::Known {
            value: Measurement::Exact { value: millis },
            provenance: Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: LATENCY_METHOD.into(),
                observed_at: now,
            },
        },
        pricing: Fact::Absent,
        eligibility: Fact::Absent,
        observed_at: now,
    })?;
    Ok(())
}

fn validate_route(route: &RouteIdentity) -> Result<(), HealthError> {
    require_token(&route.provider_id.0, "provider")?;
    require_token(&route.upstream.0, "upstream")?;
    require_token(&route.model_id.0, "model")?;
    require_token(&route.revision.0, "revision")?;
    Ok(())
}

fn require_token(value: &str, field: &'static str) -> Result<(), HealthError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        Err(IdentityError::InvalidComponent { field }.into())
    } else {
        Ok(())
    }
}

fn latency_millis(latency: Duration) -> Result<u64, HealthError> {
    u64::try_from(latency.as_millis()).map_err(|_| HealthError::Overflow)
}

fn add_weight(weight: u128) -> Result<u128, HealthError> {
    weight.checked_add(WEIGHT).ok_or(HealthError::Overflow)
}

fn millionths(weight: u128) -> Result<u64, HealthError> {
    u64::try_from(weight).map_err(|_| HealthError::Overflow)
}

fn millis_u128(value: i64) -> Result<u128, HealthError> {
    u128::try_from(value).map_err(|_| HealthError::Overflow)
}

fn elapsed_millis(last: UtcTimestamp, now: UtcTimestamp) -> Result<u128, HealthError> {
    let delta = now
        .unix_millis()
        .checked_sub(last.unix_millis())
        .ok_or(HealthError::Overflow)?;
    if delta < 0 {
        return Err(HealthError::ClockRewind { last, now });
    }
    u128::try_from(delta).map_err(|_| HealthError::Overflow)
}

fn duration_millis(duration: Duration) -> Option<i64> {
    i64::try_from(duration.as_millis())
        .ok()
        .filter(|millis| *millis > 0)
}

/// Multiply `weight` by `2^(-elapsed/half_life)`.
fn decay_weight(weight: u128, elapsed_ms: u128, half_life_ms: u128) -> Result<u128, HealthError> {
    if weight == 0 || elapsed_ms == 0 || half_life_ms == 0 {
        return Ok(weight);
    }
    let whole = elapsed_ms / half_life_ms;
    let Some(places) = u32::try_from(whole).ok().filter(|places| *places < 128) else {
        return Ok(0);
    };
    let mut weight = weight >> places;
    let mut remainder = elapsed_ms % half_life_ms;
    let mut threshold = half_life_ms;
    for factor in EXP2_NEG_Q32 {
        threshold /= 2;
        if threshold == 0 {
            break;
        }
        if remainder >= threshold {
            weight = scale_q32(weight, factor)?;
            remainder -= threshold;
        }
    }
    Ok(weight)
}

fn scale_q32(weight: u128, factor: u32) -> Result<u128, HealthError> {
    let factor = u128::from(factor);
    let high = weight >> 32;
    let low = weight & 0xFFFF_FFFF;
    let high_scaled = high.checked_mul(factor).ok_or(HealthError::Overflow)?;
    let low_scaled = (low * factor) >> 32;
    high_scaled
        .checked_add(low_scaled)
        .ok_or(HealthError::Overflow)
}
