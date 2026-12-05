//! Live model and status projections for a later router.
//!
//! There is no router in this crate. A projection answers a query and records
//! the changes that query would already show. It does not rank routes, authorize
//! spend, reserve quota, refresh a catalog, or send a probe.
//!
//! The query reports three facts for one route revision. Catalog presence comes
//! from the gate inside [`admit_free_only`](crate::admit_free_only). Free-only
//! eligibility is that same decision, so it uses [`classify_free`](crate::classify_free)
//! only after the model is still listed. Health is the circuit and freshness
//! from [`HealthTelemetry`](crate::HealthTelemetry). An open circuit or a stale
//! observation is visible here and is not a price. It does not make a free
//! route paid, or a paid route free.
//!
//! [`StatusProjection::query`] reads the current stores. It does not wait for a
//! notification. [`StatusProjection::sync`] writes its baseline and only then
//! appends notifications, so a removed model is already ineligible when the
//! caller observes the removal. The same inputs produce the same eligibility
//! updates. Routes are ordered by provider, account, upstream, model, and
//! revision.
//!
//! A notice is appended when the route is first seen, when free-only admission
//! or the denial reason changes, or when the visible circuit, freshness, trial
//! count, or latency changes. A newer catalog version alone does not. A route
//! that stays admitted, or stays denied for the same reason, keeps its previous
//! notice. Removal and restoration stay two ordered records.
//!
//! Health-only notices and eligibility notices are retained separately. The
//! newest 16 of each kind are kept. A notice that changes eligibility is kept
//! in the eligibility window, so later circuit updates do not evict a removal
//! or the restoration that follows it. This module does not read the system
//! clock. The caller supplies the time, including a virtual clock.

use std::collections::BTreeMap;

use arma_domain::UtcTimestamp;
use thiserror::Error;

use crate::catalog_history::{
    CatalogHistory, DispatchDecision, DispatchDenial, HistoryError, SnapshotPin,
};
use crate::catalog_refresh::CatalogScope;
use crate::free_eligibility::{FreeInputs, FreeOnlyDecision, FreeOnlyDenial, decision_at};
use crate::health::{CircuitState, HealthError, HealthFreshness, HealthReport, HealthTelemetry};
use crate::identity::{IdentityRegistry, RouteIdentity};

const RETAINED_ELIGIBILITY_NOTICES: usize = 16;
const RETAINED_HEALTH_NOTICES: usize = 16;

/// Facts a later router can read for one route revision.
///
/// The three fields stay independent. Catalog removal wins before price
/// classification. Health never writes either of the other two.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct RouteStatus {
    pub route: RouteIdentity,
    /// Presence in the latest snapshot.
    pub catalog: DispatchDecision,
    /// Free-only decision. A free label is not enough to be [`Self::is_free`].
    pub free: FreeOnlyDecision,
    /// Circuit and freshness for this revision only.
    pub health: HealthReport,
}

impl RouteStatus {
    /// The catalog still lists the model and [`crate::classify_free`] admits it.
    pub fn is_free(&self) -> bool {
        matches!(self.free, FreeOnlyDecision::Admit { .. })
    }
}

/// One ordered change since the previous [`StatusProjection::sync`].
///
/// `sequence` starts at 1 and increases by one for each appended notice.
/// Trimmed notices are not reused or renumbered.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct StatusNotification {
    pub sequence: u64,
    pub route: RouteIdentity,
    /// Free-only decision before this sync. `None` on the first observation.
    pub previous_free: Option<FreeOnlyDecision>,
    pub status: RouteStatus,
    pub eligibility_changed: bool,
    pub health_changed: bool,
}

impl StatusNotification {
    /// The free-only decision became admission, including the first time it is seen.
    ///
    /// A restored model produces this only when [`crate::classify_free`] still
    /// admits it. A paid or unknown price does not.
    pub fn is_eligible_update(&self) -> bool {
        self.eligibility_changed && self.status.is_free()
    }

    /// A route that was free is now absent from the latest snapshot.
    pub fn is_free_removal(&self) -> bool {
        self.eligibility_changed
            && matches!(self.previous_free, Some(FreeOnlyDecision::Admit { .. }))
            && matches!(
                self.status.free,
                FreeOnlyDecision::Deny {
                    reason: FreeOnlyDenial::Catalog(DispatchDenial::Removed),
                    ..
                }
            )
    }

    /// A removed free route was listed again and [`crate::classify_free`] admits it.
    pub fn is_free_restoration(&self) -> bool {
        self.is_eligible_update()
            && matches!(
                self.previous_free,
                Some(FreeOnlyDecision::Deny {
                    reason: FreeOnlyDenial::Catalog(DispatchDenial::Removed),
                    ..
                })
            )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StatusError {
    #[error(transparent)]
    History(#[from] HistoryError),
    #[error(transparent)]
    Health(#[from] HealthError),
    #[error("route is outside this catalog scope")]
    ScopeMismatch,
    #[error("route identity component `{field}` is empty or contains control characters")]
    InvalidRoute { field: &'static str },
    #[error("this route is not watched")]
    Unwatched,
    #[error("notification sequence overflowed")]
    Overflow,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RouteKey {
    provider: String,
    account: arma_domain::ProviderAccountId,
    upstream: String,
    model: String,
    revision: String,
}

impl RouteKey {
    fn from_route(route: &RouteIdentity) -> Self {
        Self {
            provider: route.provider_id.0.clone(),
            account: route.account_id,
            upstream: route.upstream.0.clone(),
            model: route.model_id.0.clone(),
            revision: route.revision.0.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WatchedRoute {
    route: RouteIdentity,
    inputs: FreeInputs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FreshnessClass {
    Missing,
    Current,
    Stale,
}

/// Circuit, freshness, trial count, and latency. Decayed weights are not a
/// change: they move whenever the caller asks at a later time.
fn visible_health(
    report: &HealthReport,
) -> (
    FreshnessClass,
    Option<UtcTimestamp>,
    CircuitState,
    u32,
    Option<u64>,
) {
    let (class, observed_at) = match report.freshness {
        HealthFreshness::Missing => (FreshnessClass::Missing, None),
        HealthFreshness::Current { observed_at } => (FreshnessClass::Current, Some(observed_at)),
        HealthFreshness::Stale { observed_at } => (FreshnessClass::Stale, Some(observed_at)),
    };
    (
        class,
        observed_at,
        report.circuit,
        report.half_open_successes,
        report.latency_ms,
    )
}

#[derive(Debug, Clone)]
pub struct StatusProjection {
    scope: CatalogScope,
    watched: BTreeMap<RouteKey, WatchedRoute>,
    /// Baseline written by the last successful sync. Query does not read it.
    views: BTreeMap<RouteKey, RouteStatus>,
    notifications: Vec<StatusNotification>,
    next_sequence: u64,
}

impl StatusProjection {
    pub fn new(scope: CatalogScope) -> Self {
        Self {
            scope,
            watched: BTreeMap::new(),
            views: BTreeMap::new(),
            notifications: Vec::new(),
            next_sequence: 1,
        }
    }

    /// Watch `route`, or replace the free-only evidence already stored for it.
    ///
    /// Replacing evidence does not emit a notification. The next [`Self::sync`]
    /// emits one when the free-only decision changed. A newer revision is a
    /// different route and does not inherit this evidence.
    pub fn watch(&mut self, route: RouteIdentity, inputs: FreeInputs) -> Result<(), StatusError> {
        validate_route(&self.scope, &route)?;
        let key = RouteKey::from_route(&route);
        self.watched.insert(key, WatchedRoute { route, inputs });
        Ok(())
    }

    /// Current presence, free-only eligibility, and health.
    ///
    /// This reads the catalog, registry, watched evidence, and health telemetry
    /// now. A removal already published is ineligible here before [`Self::sync`]
    /// appends the notice for it.
    pub fn query(
        &self,
        history: &CatalogHistory,
        registry: &IdentityRegistry,
        health: &HealthTelemetry,
        route: &RouteIdentity,
        now: UtcTimestamp,
    ) -> Result<RouteStatus, StatusError> {
        validate_route(&self.scope, route)?;
        let watched = self
            .watched
            .get(&RouteKey::from_route(route))
            .ok_or(StatusError::Unwatched)?;
        project_route(
            &history.pin(&self.scope)?,
            registry,
            health,
            &watched.route,
            Some(&watched.inputs),
            now,
        )
    }

    /// Record eligibility and health changes since the previous sync.
    ///
    /// The baseline is replaced before any notice is appended. A clock that
    /// moves backward, or a catalog that was never published, leaves both the
    /// baseline and the log unchanged.
    pub fn sync(
        &mut self,
        history: &CatalogHistory,
        registry: &IdentityRegistry,
        health: &HealthTelemetry,
        now: UtcTimestamp,
    ) -> Result<(), StatusError> {
        let computed = self.compute(history, registry, health, now)?;
        let mut next_sequence = self.next_sequence;
        let mut appended = Vec::new();
        for (key, status) in &computed {
            let previous = self.views.get(key);
            let previous_free = previous.map(|prior| prior.free);
            let eligibility_changed = match previous_free {
                None => true,
                Some(previous) => free_outcome(previous) != free_outcome(status.free),
            };
            let health_changed = previous.is_none_or(|prior| {
                visible_health(&prior.health) != visible_health(&status.health)
            });
            if !eligibility_changed && !health_changed {
                continue;
            }
            let sequence = next_sequence;
            next_sequence = next_sequence.checked_add(1).ok_or(StatusError::Overflow)?;
            appended.push(StatusNotification {
                sequence,
                route: status.route.clone(),
                previous_free,
                status: status.clone(),
                eligibility_changed,
                health_changed,
            });
        }
        for (key, status) in computed {
            self.views.insert(key, status);
        }
        self.notifications.extend(appended);
        self.next_sequence = next_sequence;
        trim(&mut self.notifications);
        Ok(())
    }

    /// Retained notices, oldest first.
    pub fn notifications(&self) -> &[StatusNotification] {
        &self.notifications
    }

    fn compute(
        &self,
        history: &CatalogHistory,
        registry: &IdentityRegistry,
        health: &HealthTelemetry,
        now: UtcTimestamp,
    ) -> Result<Vec<(RouteKey, RouteStatus)>, StatusError> {
        let mut computed = Vec::with_capacity(self.watched.len());
        let snapshot = history.pin(&self.scope)?;
        for (key, watched) in &self.watched {
            let status = project_route(
                &snapshot,
                registry,
                health,
                &watched.route,
                Some(&watched.inputs),
                now,
            )?;
            computed.push((key.clone(), status));
        }
        Ok(computed)
    }
}

fn project_route(
    snapshot: &SnapshotPin,
    registry: &IdentityRegistry,
    health: &HealthTelemetry,
    route: &RouteIdentity,
    inputs: Option<&FreeInputs>,
    now: UtcTimestamp,
) -> Result<RouteStatus, StatusError> {
    // One catalog read. Presence and the free-only decision share that version,
    // so a removal cannot be paired with an older eligible snapshot.
    let free = decision_at(snapshot, registry, route, inputs, now);
    let catalog = catalog_presence(free)?;
    let health = health.status(route, now)?;
    Ok(RouteStatus {
        route: route.clone(),
        catalog,
        free,
        health,
    })
}

/// Admission, or the denial reason. The snapshot version is not part of it.
fn free_outcome(decision: FreeOnlyDecision) -> Option<FreeOnlyDenial> {
    match decision {
        FreeOnlyDecision::Admit { .. } => None,
        FreeOnlyDecision::Deny { reason, .. } => Some(reason),
    }
}

fn catalog_presence(decision: FreeOnlyDecision) -> Result<DispatchDecision, StatusError> {
    match decision {
        FreeOnlyDecision::Admit { version } => Ok(DispatchDecision::Eligible { version }),
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::ScopeMismatch,
            ..
        } => Err(StatusError::ScopeMismatch),
        FreeOnlyDecision::Deny {
            version: Some(version),
            reason: FreeOnlyDenial::Catalog(cause),
        } => Ok(DispatchDecision::Ineligible { version, cause }),
        FreeOnlyDecision::Deny {
            version: Some(version),
            reason:
                FreeOnlyDenial::Classification(_)
                | FreeOnlyDenial::Unrecorded
                | FreeOnlyDenial::Superseded,
        } => Ok(DispatchDecision::Eligible { version }),
        FreeOnlyDecision::Deny { version: None, .. } => {
            Err(StatusError::History(HistoryError::Unpublished))
        }
    }
}

fn validate_route(scope: &CatalogScope, route: &RouteIdentity) -> Result<(), StatusError> {
    require_token(&route.provider_id.0, "provider")?;
    require_token(&route.upstream.0, "upstream")?;
    require_token(&route.model_id.0, "model")?;
    require_token(&route.revision.0, "revision")?;
    if route.provider_id != scope.provider_id || route.account_id != scope.account_id {
        return Err(StatusError::ScopeMismatch);
    }
    Ok(())
}

fn require_token(value: &str, field: &'static str) -> Result<(), StatusError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        Err(StatusError::InvalidRoute { field })
    } else {
        Ok(())
    }
}

fn trim(notifications: &mut Vec<StatusNotification>) {
    let mut eligibility_left = RETAINED_ELIGIBILITY_NOTICES;
    let mut health_left = RETAINED_HEALTH_NOTICES;
    let mut keep = Vec::with_capacity(notifications.len());
    for notice in notifications.iter().rev() {
        let retained = if notice.eligibility_changed {
            let retained = eligibility_left > 0;
            if retained {
                eligibility_left -= 1;
            }
            retained
        } else {
            let retained = health_left > 0;
            if retained {
                health_left -= 1;
            }
            retained
        };
        keep.push(retained);
    }
    keep.reverse();
    let mut keep = keep.into_iter();
    notifications.retain(|_| keep.next().unwrap_or(false));
}
