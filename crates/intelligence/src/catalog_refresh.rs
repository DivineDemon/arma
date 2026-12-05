//! When a catalog scope may be read again, and which validator to send.
//!
//! A [`CatalogFetcher`] callback covers a synchronous source. Pass asynchronous
//! catalog methods to [`CatalogRefreshScheduler::refresh_async`] through a
//! callback that maps the provider response to [`FetchBody`] or [`FetchFault`].
//! For OpenCode and OpenRouter, use the returned `snapshot` field. For
//! Antigravity, clone the snapshot returned by `AntigravityCatalog::snapshot`.
//! Drive startup and availability changes with [`RefreshTrigger::Startup`] and
//! [`RefreshTrigger::OnDemand`], and arm the host timer using
//! [`CatalogRefreshScheduler::due_at`] for [`RefreshTrigger::Ttl`].
//!
//! The fetcher is one catalog read for the scope. It must not probe inference
//! on every model. A successful body is kept so the next request can send its
//! validator (`If-None-Match` when the provider supports conditional reads).
//! Replacing that single body is as far as this scheduler goes. Snapshot
//! diffs, version history, and change events are recorded by
//! [`CatalogHistory`](crate::CatalogHistory) from the previous body returned
//! with [`FetchEffect::Stored`].

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
    sync::{Mutex, MutexGuard},
    time::Duration,
};

use arma_domain::{CatalogSnapshot, ModelDescriptor, ProviderAccountId, ProviderId};
use thiserror::Error;

/// One catalog refresh lane.
///
/// Provider and account match [`CatalogSnapshot`]. `partition` separates
/// project-scoped catalogs, such as an OpenCode workspace. An empty partition
/// is the account-wide catalog.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CatalogScope {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub partition: String,
}

/// Why the caller wants a catalog read.
///
/// Model-not-found and availability changes use [`RefreshTrigger::OnDemand`].
/// They share the in-flight read and the outage backoff with every other trigger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshTrigger {
    /// Read on first use. A later startup waits for the normal interval.
    Startup,
    /// Read now, unless a read is already in flight or an outage backoff is open.
    OnDemand,
    /// Read when the interval, including jitter, has elapsed.
    Ttl,
}

/// Schedule for one catalog lane.
///
/// The default interval is 15 minutes. Jitter spreads it by up to ten percent
/// so scopes do not all refresh on one tick. Backoff starts at 30 seconds and
/// doubles until it reaches 15 minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshPolicy {
    /// Delay between successful reads, before jitter.
    pub interval: Duration,
    /// Maximum absolute jitter applied to [`Self::interval`]. Zero disables it.
    pub max_jitter: Duration,
    /// First delay after an outage.
    pub initial_backoff: Duration,
    /// Upper bound for the exponential backoff delay.
    pub max_backoff: Duration,
    /// Factor applied to the previous backoff delay. At least 2.
    pub multiplier: u32,
}

impl RefreshPolicy {
    pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(15 * 60);
    pub const DEFAULT_MAX_JITTER: Duration = Duration::from_secs(90);
    pub const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_secs(30);
    pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(15 * 60);
    pub const DEFAULT_MULTIPLIER: u32 = 2;
}

impl Default for RefreshPolicy {
    fn default() -> Self {
        Self {
            interval: Self::DEFAULT_INTERVAL,
            max_jitter: Self::DEFAULT_MAX_JITTER,
            initial_backoff: Self::DEFAULT_INITIAL_BACKOFF,
            max_backoff: Self::DEFAULT_MAX_BACKOFF,
            multiplier: Self::DEFAULT_MULTIPLIER,
        }
    }
}

/// Opaque entity tag from the last catalog response.
///
/// Send [`Self::as_str`] as `If-None-Match` when the provider supports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheValidator {
    etag: String,
}

impl CacheValidator {
    pub fn new(etag: impl Into<String>) -> Result<Self, SchedulerError> {
        let etag = etag.into();
        if etag.is_empty() || etag.chars().any(char::is_control) {
            return Err(SchedulerError::InvalidValidator);
        }
        Ok(Self { etag })
    }

    pub fn as_str(&self) -> &str {
        &self.etag
    }
}

/// Conditional catalog read. There is no per-model work in this request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub scope: CatalogScope,
    pub trigger: RefreshTrigger,
    /// Prior validator. `None` on the first successful read.
    pub validator: Option<CacheValidator>,
}

/// Catalog source result. `NotModified` is the no-op when the body is unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchBody {
    Modified {
        snapshot: CatalogSnapshot,
        validator: Option<CacheValidator>,
    },
    NotModified {
        /// Replaces the stored validator when the provider returned a new tag.
        validator: Option<CacheValidator>,
    },
}

/// Failure of one catalog read. Permanent failures are not retried on the timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchFault {
    Outage,
    Permanent,
}

/// Synchronous catalog source. Asynchronous adapters use
/// [`CatalogRefreshScheduler::refresh_async`].
pub trait CatalogFetcher {
    fn fetch(&mut self, request: &FetchRequest) -> Result<FetchBody, FetchFault>;
}

impl<F> CatalogFetcher for F
where
    F: FnMut(&FetchRequest) -> Result<FetchBody, FetchFault>,
{
    fn fetch(&mut self, request: &FetchRequest) -> Result<FetchBody, FetchFault> {
        self(request)
    }
}

/// Latest accepted catalog for a scope.
///
/// This scheduler stores one body per scope and does not publish a change
/// event. [`CatalogHistory`](crate::CatalogHistory) diffs this body against
/// the previous snapshot returned by [`FetchEffect::Stored`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldCatalog {
    pub snapshot: CatalogSnapshot,
    pub validator: Option<CacheValidator>,
    /// Virtual time of the last modified response or not-modified confirmation.
    pub confirmed_at: Duration,
}

/// What one settled read did to the retained catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum FetchEffect {
    /// `previous` is the body this read replaced, when one was stored.
    Stored { previous: Option<CatalogSnapshot> },
    /// The source confirmed the stored body. The snapshot is unchanged.
    Unchanged,
    /// The source was unreachable. No trigger may fetch before `retry_at`.
    Outage { attempt: u32, retry_at: Duration },
    /// The source rejected the read. Only an on-demand trigger may try again.
    Permanent,
}

/// Result of a refresh that may not have called the source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum RefreshReport {
    Fetched(FetchEffect),
    Joined { flight_id: u64 },
    Waiting { due_at: Duration },
    Parked,
}

/// Decision for one trigger at a virtual instant.
#[derive(Debug)]
#[must_use]
pub enum Admission<'a> {
    /// This caller is the only in-flight read for the scope.
    ///
    /// Settle the permit after the catalog method returns. Dropping it releases
    /// the lane and does not count as an outage.
    Granted(RefreshPermit<'a>),
    /// A read for this scope is already in flight.
    Joined { flight_id: u64 },
    /// The interval or the outage backoff has not elapsed.
    Waiting { due_at: Duration },
    /// A permanent failure is waiting for an on-demand retry.
    Parked,
}

impl<'a> Admission<'a> {
    fn into_permit(self) -> Result<RefreshPermit<'a>, RefreshReport> {
        match self {
            Self::Granted(permit) => Ok(permit),
            Self::Joined { flight_id } => Err(RefreshReport::Joined { flight_id }),
            Self::Waiting { due_at } => Err(RefreshReport::Waiting { due_at }),
            Self::Parked => Err(RefreshReport::Parked),
        }
    }
}

/// Owner of the single in-flight catalog read for a scope.
pub struct RefreshPermit<'a> {
    scheduler: &'a CatalogRefreshScheduler,
    scope: CatalogScope,
    flight_id: u64,
    request: FetchRequest,
    settled: bool,
}

impl RefreshPermit<'_> {
    pub fn scope(&self) -> &CatalogScope {
        &self.scope
    }

    pub fn flight_id(&self) -> u64 {
        self.flight_id
    }

    pub fn request(&self) -> &FetchRequest {
        &self.request
    }

    /// Record the catalog method's result at virtual time `now`.
    pub fn settle(
        mut self,
        now: Duration,
        result: Result<FetchBody, FetchFault>,
    ) -> Result<FetchEffect, SchedulerError> {
        self.settled = true;
        self.scheduler
            .finish(&self.scope, self.flight_id, now, result)
    }
}

impl Drop for RefreshPermit<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.scheduler.abandon(&self.scope, self.flight_id);
        }
    }
}

impl fmt::Debug for RefreshPermit<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RefreshPermit")
            .field("scope", &self.scope)
            .field("flight_id", &self.flight_id)
            .field("request", &self.request)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SchedulerError {
    #[error("refresh policy is invalid: {reason}")]
    InvalidPolicy { reason: &'static str },
    #[error("catalog scope `{field}` is empty or contains control characters")]
    InvalidScope { field: &'static str },
    #[error("cache validator is empty or contains control characters")]
    InvalidValidator,
    #[error("refresh permit does not match an in-flight catalog read")]
    StalePermit,
    #[error("catalog snapshot does not match the refresh scope")]
    MismatchedSnapshot,
    #[error("catalog snapshot repeats model `{model}`")]
    DuplicateModel { model: String },
    #[error("catalog model route does not match the snapshot")]
    MismatchedRoute,
    #[error("catalog model id is empty or contains control characters")]
    InvalidModel,
    #[error("a conditional response arrived before any catalog body")]
    NotModifiedWithoutBody,
    #[error("the virtual schedule overflowed")]
    Overflow,
}

/// Why a catalog body cannot be stored or published.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BodyError {
    MismatchedSnapshot,
    DuplicateModel { model: String },
    MismatchedRoute,
    InvalidModel,
}

impl From<BodyError> for SchedulerError {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::MismatchedSnapshot => Self::MismatchedSnapshot,
            BodyError::DuplicateModel { model } => Self::DuplicateModel { model },
            BodyError::MismatchedRoute => Self::MismatchedRoute,
            BodyError::InvalidModel => Self::InvalidModel,
        }
    }
}

/// Per-scope catalog refresh gate.
///
/// At most one read is in flight for a scope. Startup, on-demand, and TTL
/// triggers join that read instead of starting another. An outage moves the
/// next legal read out by an exponential delay. The lock is not held while the
/// caller reads the catalog.
#[derive(Debug)]
pub struct CatalogRefreshScheduler {
    inner: Mutex<Inner>,
}

#[derive(Debug)]
struct Inner {
    policy: RefreshPolicy,
    scopes: HashMap<CatalogScope, ScopeState>,
    next_flight: u64,
}

#[derive(Debug)]
struct ScopeState {
    held: Option<HeldCatalog>,
    due_at: Duration,
    outages: u32,
    flight: Option<u64>,
    successes: u64,
    phase: Phase,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Fresh,
    Healthy,
    Backoff,
    Parked,
}

impl Default for ScopeState {
    fn default() -> Self {
        Self {
            held: None,
            due_at: Duration::ZERO,
            outages: 0,
            flight: None,
            successes: 0,
            phase: Phase::Fresh,
        }
    }
}

enum Gate {
    Grant,
    Join(u64),
    Wait(Duration),
    Parked,
}

impl CatalogRefreshScheduler {
    pub fn try_new(policy: RefreshPolicy) -> Result<Self, SchedulerError> {
        validate_policy(&policy)?;
        Ok(Self {
            inner: Mutex::new(Inner {
                policy,
                scopes: HashMap::new(),
                next_flight: 1,
            }),
        })
    }

    /// Admit one read, call `fetcher` only when this caller owns it, and settle.
    pub fn refresh(
        &self,
        scope: &CatalogScope,
        trigger: RefreshTrigger,
        now: Duration,
        fetcher: &mut impl CatalogFetcher,
    ) -> Result<RefreshReport, SchedulerError> {
        let permit = match self.admit(scope, trigger, now)?.into_permit() {
            Ok(permit) => permit,
            Err(report) => return Ok(report),
        };
        let result = fetcher.fetch(permit.request());
        permit.settle(now, result).map(RefreshReport::Fetched)
    }

    /// Run one asynchronous catalog read using the same gate as [`Self::refresh`].
    /// The elapsed clock is sampled at admission and again at completion so
    /// read time does not consume the next TTL interval or outage backoff.
    /// A conditional source can read the validator from the callback request.
    /// Dropping the future releases the in-flight permit.
    pub async fn refresh_async(
        &self,
        scope: &CatalogScope,
        trigger: RefreshTrigger,
        elapsed: impl Fn() -> Duration,
        fetch: impl AsyncFnOnce(&FetchRequest) -> Result<FetchBody, FetchFault>,
    ) -> Result<RefreshReport, SchedulerError> {
        let permit = match self.admit(scope, trigger, elapsed())?.into_permit() {
            Ok(permit) => permit,
            Err(report) => return Ok(report),
        };
        let result = fetch(permit.request()).await;
        permit.settle(elapsed(), result).map(RefreshReport::Fetched)
    }

    pub fn admit(
        &self,
        scope: &CatalogScope,
        trigger: RefreshTrigger,
        now: Duration,
    ) -> Result<Admission<'_>, SchedulerError> {
        validate_scope(scope)?;
        let mut inner = self.lock();
        let gate = {
            let state = inner.scopes.entry(scope.clone()).or_default();
            gate_for(state, trigger, now)
        };
        let Gate::Grant = gate else {
            return Ok(idle_admission(gate));
        };
        let Some(next_flight) = inner.next_flight.checked_add(1) else {
            return Err(SchedulerError::Overflow);
        };
        let flight_id = inner.next_flight;
        inner.next_flight = next_flight;
        let state = inner
            .scopes
            .get_mut(scope)
            .ok_or(SchedulerError::StalePermit)?;
        state.flight = Some(flight_id);
        let request = FetchRequest {
            scope: scope.clone(),
            trigger,
            validator: state.held.as_ref().and_then(|held| held.validator.clone()),
        };
        Ok(Admission::Granted(RefreshPermit {
            scheduler: self,
            scope: scope.clone(),
            flight_id,
            request,
            settled: false,
        }))
    }

    /// Virtual time of the next automatic read. `None` when the scope is unknown
    /// or parked after a permanent failure.
    pub fn due_at(&self, scope: &CatalogScope) -> Option<Duration> {
        let inner = self.lock();
        let state = inner.scopes.get(scope)?;
        match state.phase {
            Phase::Parked => None,
            Phase::Fresh | Phase::Healthy | Phase::Backoff => Some(state.due_at),
        }
    }

    pub fn is_backing_off(&self, scope: &CatalogScope) -> bool {
        self.lock()
            .scopes
            .get(scope)
            .is_some_and(|state| state.phase == Phase::Backoff)
    }

    pub fn current(&self, scope: &CatalogScope) -> Option<HeldCatalog> {
        self.lock()
            .scopes
            .get(scope)
            .and_then(|state| state.held.clone())
    }

    fn finish(
        &self,
        scope: &CatalogScope,
        flight_id: u64,
        now: Duration,
        result: Result<FetchBody, FetchFault>,
    ) -> Result<FetchEffect, SchedulerError> {
        let mut inner = self.lock();
        let policy = inner.policy;
        let state = match inner.scopes.get_mut(scope) {
            Some(state) if state.flight == Some(flight_id) => state,
            _ => return Err(SchedulerError::StalePermit),
        };
        state.flight = None;
        match result {
            Ok(FetchBody::Modified {
                snapshot,
                validator,
            }) => {
                // Reject a body history cannot publish before it replaces the
                // previous snapshot. Otherwise the next predecessor check sticks.
                if let Err(error) = index_snapshot(scope, &snapshot) {
                    return Err(error.into());
                }
                let previous = state.held.as_ref().map(|held| held.snapshot.clone());
                state.held = Some(HeldCatalog {
                    snapshot,
                    validator,
                    confirmed_at: now,
                });
                schedule_healthy(policy, scope, state, now);
                Ok(FetchEffect::Stored { previous })
            }
            Ok(FetchBody::NotModified { validator }) => {
                {
                    let Some(held) = state.held.as_mut() else {
                        return Err(SchedulerError::NotModifiedWithoutBody);
                    };
                    if let Some(validator) = validator {
                        held.validator = Some(validator);
                    }
                    held.confirmed_at = now;
                }
                schedule_healthy(policy, scope, state, now);
                Ok(FetchEffect::Unchanged)
            }
            Err(FetchFault::Outage) => schedule_outage(policy, state, now),
            Err(FetchFault::Permanent) => {
                state.outages = 0;
                state.phase = Phase::Parked;
                Ok(FetchEffect::Permanent)
            }
        }
    }

    fn abandon(&self, scope: &CatalogScope, flight_id: u64) {
        let mut inner = self.lock();
        if let Some(state) = inner.scopes.get_mut(scope)
            && state.flight == Some(flight_id)
        {
            state.flight = None;
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic in a critical section must not wedge later refreshes.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

fn idle_admission(gate: Gate) -> Admission<'static> {
    match gate {
        Gate::Join(flight_id) => Admission::Joined { flight_id },
        Gate::Wait(due_at) => Admission::Waiting { due_at },
        Gate::Parked => Admission::Parked,
        Gate::Grant => unreachable!("a granted read is handled by the caller"),
    }
}

fn gate_for(state: &ScopeState, trigger: RefreshTrigger, now: Duration) -> Gate {
    if let Some(flight_id) = state.flight {
        return Gate::Join(flight_id);
    }
    match state.phase {
        Phase::Fresh => Gate::Grant,
        Phase::Parked if trigger == RefreshTrigger::OnDemand => Gate::Grant,
        Phase::Parked => Gate::Parked,
        Phase::Backoff if now < state.due_at => Gate::Wait(state.due_at),
        Phase::Backoff => Gate::Grant,
        Phase::Healthy if trigger == RefreshTrigger::OnDemand || now >= state.due_at => Gate::Grant,
        Phase::Healthy => Gate::Wait(state.due_at),
    }
}

fn schedule_healthy(
    policy: RefreshPolicy,
    scope: &CatalogScope,
    state: &mut ScopeState,
    now: Duration,
) {
    let generation = state.successes.saturating_add(1);
    let delay = healthy_delay(scope, generation, &policy);
    state.successes = generation;
    state.outages = 0;
    match now.checked_add(delay) {
        Some(due_at) => {
            state.phase = Phase::Healthy;
            state.due_at = due_at;
        }
        None => {
            // The body is already retained. Stop the timer rather than spin.
            state.phase = Phase::Parked;
        }
    }
}

fn schedule_outage(
    policy: RefreshPolicy,
    state: &mut ScopeState,
    now: Duration,
) -> Result<FetchEffect, SchedulerError> {
    state.outages = state.outages.saturating_add(1);
    let delay = backoff_delay(state.outages, &policy);
    let Some(retry_at) = now.checked_add(delay) else {
        state.phase = Phase::Parked;
        state.outages = 0;
        return Err(SchedulerError::Overflow);
    };
    state.phase = Phase::Backoff;
    state.due_at = retry_at;
    Ok(FetchEffect::Outage {
        attempt: state.outages,
        retry_at,
    })
}

fn healthy_delay(scope: &CatalogScope, generation: u64, policy: &RefreshPolicy) -> Duration {
    if policy.max_jitter.is_zero() {
        return policy.interval;
    }
    let delta = jitter_delta(scope, generation, policy.max_jitter);
    add_nanos(policy.interval, delta).unwrap_or(policy.interval)
}

fn backoff_delay(attempt: u32, policy: &RefreshPolicy) -> Duration {
    let mut delay = policy.initial_backoff;
    for _ in 1..attempt {
        if delay >= policy.max_backoff {
            return policy.max_backoff;
        }
        let next = delay.saturating_mul(policy.multiplier);
        if next <= delay || next >= policy.max_backoff {
            return policy.max_backoff;
        }
        delay = next;
    }
    delay
}

fn jitter_delta(scope: &CatalogScope, generation: u64, max_jitter: Duration) -> i128 {
    let Ok(span) = i128::try_from(max_jitter.as_nanos()) else {
        return 0;
    };
    if span == 0 {
        return 0;
    }
    let Some(window) = span.checked_mul(2).and_then(|value| value.checked_add(1)) else {
        return 0;
    };
    let Ok(window) = u128::try_from(window) else {
        return 0;
    };
    let pick = mix(scope, generation) % window;
    let Ok(pick) = i128::try_from(pick) else {
        return 0;
    };
    pick - span
}

fn mix(scope: &CatalogScope, generation: u64) -> u128 {
    let mut hash = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d_u128;
    let account = scope.account_id.to_string();
    for byte in scope
        .provider_id
        .0
        .bytes()
        .chain([0xff])
        .chain(account.bytes())
        .chain([0xff])
        .chain(scope.partition.bytes())
        .chain([0xff])
        .chain(generation.to_le_bytes())
    {
        hash = hash
            .wrapping_mul(0x0000_0100_0000_01b3)
            .wrapping_add(u128::from(byte));
    }
    hash
}

fn add_nanos(base: Duration, delta: i128) -> Option<Duration> {
    let base = i128::try_from(base.as_nanos()).ok()?;
    let sum = base.checked_add(delta)?;
    let sum = u64::try_from(sum).ok()?;
    Some(Duration::from_nanos(sum))
}

fn validate_policy(policy: &RefreshPolicy) -> Result<(), SchedulerError> {
    if policy.interval.is_zero() {
        return Err(invalid_policy("interval must be greater than zero"));
    }
    if policy.max_jitter >= policy.interval
        || policy.interval.checked_add(policy.max_jitter).is_none()
    {
        return Err(invalid_policy("jitter must be shorter than the interval"));
    }
    if policy.initial_backoff.is_zero() {
        return Err(invalid_policy("initial backoff must be greater than zero"));
    }
    if policy.max_backoff < policy.initial_backoff {
        return Err(invalid_policy(
            "max backoff must be at least the initial backoff",
        ));
    }
    if policy.multiplier < 2 {
        return Err(invalid_policy("backoff multiplier must be at least 2"));
    }
    Ok(())
}

fn invalid_policy(reason: &'static str) -> SchedulerError {
    SchedulerError::InvalidPolicy { reason }
}

pub(crate) fn index_snapshot<'a>(
    scope: &CatalogScope,
    snapshot: &'a CatalogSnapshot,
) -> Result<BTreeMap<String, &'a ModelDescriptor>, BodyError> {
    if snapshot.provider_id != scope.provider_id || snapshot.account_id != scope.account_id {
        return Err(BodyError::MismatchedSnapshot);
    }
    index_models(snapshot)
}

pub(crate) fn index_models(
    snapshot: &CatalogSnapshot,
) -> Result<BTreeMap<String, &ModelDescriptor>, BodyError> {
    let mut indexed = BTreeMap::new();
    for model in &snapshot.models {
        if model.route.provider_id != snapshot.provider_id
            || model.route.account_id != snapshot.account_id
        {
            return Err(BodyError::MismatchedRoute);
        }
        if model.route.model_id.0.is_empty() || model.route.model_id.0.chars().any(char::is_control)
        {
            return Err(BodyError::InvalidModel);
        }
        if indexed
            .insert(model.route.model_id.0.clone(), model)
            .is_some()
        {
            return Err(BodyError::DuplicateModel {
                model: model.route.model_id.0.clone(),
            });
        }
    }
    Ok(indexed)
}

fn validate_scope(scope: &CatalogScope) -> Result<(), SchedulerError> {
    require_component(&scope.provider_id.0, "provider", false)?;
    require_component(&scope.partition, "partition", true)
}

fn require_component(
    value: &str,
    field: &'static str,
    allow_empty: bool,
) -> Result<(), SchedulerError> {
    if (!allow_empty && value.is_empty()) || value.chars().any(char::is_control) {
        Err(SchedulerError::InvalidScope { field })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, time::Duration};

    use arma_domain::{ProviderAccountId, ProviderId};

    use super::{
        CatalogRefreshScheduler, CatalogScope, RefreshPolicy, SchedulerError, healthy_delay,
    };

    fn scope(partition: &str) -> CatalogScope {
        CatalogScope {
            provider_id: ProviderId("openrouter".into()),
            account_id: account(),
            partition: partition.into(),
        }
    }

    fn account() -> ProviderAccountId {
        "00000000-0000-4000-8000-0000000000c1".parse().unwrap()
    }

    fn jittered() -> RefreshPolicy {
        RefreshPolicy {
            interval: Duration::from_secs(900),
            max_jitter: Duration::from_secs(90),
            ..RefreshPolicy::default()
        }
    }

    #[test]
    fn default_policy_is_fifteen_minutes() {
        let policy = RefreshPolicy::default();
        assert_eq!(policy.interval, Duration::from_secs(15 * 60));
        assert_eq!(policy.max_jitter, Duration::from_secs(90));
        assert_eq!(policy.initial_backoff, Duration::from_secs(30));
        assert_eq!(policy.max_backoff, policy.interval);
        assert_eq!(policy.multiplier, 2);
        CatalogRefreshScheduler::try_new(policy).unwrap();
    }

    #[test]
    fn rejects_invalid_policy() {
        let cases = [
            RefreshPolicy {
                interval: Duration::ZERO,
                ..RefreshPolicy::default()
            },
            RefreshPolicy {
                max_jitter: RefreshPolicy::DEFAULT_INTERVAL,
                ..RefreshPolicy::default()
            },
            RefreshPolicy {
                initial_backoff: Duration::ZERO,
                ..RefreshPolicy::default()
            },
            RefreshPolicy {
                initial_backoff: Duration::from_secs(2),
                max_backoff: Duration::from_secs(1),
                ..RefreshPolicy::default()
            },
            RefreshPolicy {
                multiplier: 0,
                ..RefreshPolicy::default()
            },
            RefreshPolicy {
                multiplier: 1,
                ..RefreshPolicy::default()
            },
            RefreshPolicy {
                interval: Duration::MAX,
                max_jitter: Duration::from_nanos(1),
                ..RefreshPolicy::default()
            },
        ];
        for policy in cases {
            assert!(matches!(
                CatalogRefreshScheduler::try_new(policy),
                Err(SchedulerError::InvalidPolicy { .. })
            ));
        }
    }

    #[test]
    fn jitter_is_deterministic_bounded_and_not_uniform() {
        let policy = jittered();
        let low = Duration::from_secs(810);
        let high = Duration::from_secs(990);
        let same = healthy_delay(&scope(""), 1, &policy);
        assert_eq!(same, healthy_delay(&scope(""), 1, &policy));
        assert!(same >= low && same <= high);

        let mut delays = HashSet::new();
        let mut saw_shift = false;
        for index in 0..8 {
            for generation in 1..6 {
                let delay =
                    healthy_delay(&scope(&format!("workspace-{index}")), generation, &policy);
                assert!(delay >= low && delay <= high, "{delay:?} outside jitter");
                saw_shift |= delay != policy.interval;
                delays.insert(delay);
            }
        }
        assert!(saw_shift);
        assert!(delays.len() > 1);
        assert_eq!(
            healthy_delay(
                &scope(""),
                3,
                &RefreshPolicy {
                    max_jitter: Duration::ZERO,
                    ..policy
                }
            ),
            policy.interval
        );
    }
}
