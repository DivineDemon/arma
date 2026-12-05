//! Versioned catalog snapshots, diffs, and the dispatch gate.
//!
//! [`CatalogRefreshScheduler`](crate::CatalogRefreshScheduler) keeps one body
//! per scope. When that body is replaced, [`FetchEffect::Stored`] returns the
//! previous snapshot. [`CatalogHistory::record_refresh`] publishes that
//! replacement as the next atomic version.
//!
//! A [`SnapshotPin`] holds one version still. A later publish does not change
//! it. Dispatch does not use that pin. [`CatalogHistory::admit_dispatch`]
//! reads the latest version, so a model removed by the publish that just
//! returned is already ineligible.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};

use arma_domain::{CatalogSnapshot, ModelAvailability, ModelDescriptor, ModelId, ModelRoute};
use thiserror::Error;

use crate::catalog_refresh::{self, BodyError};
use crate::{CatalogScope, FetchEffect, HeldCatalog};

/// Newest published snapshots kept for each scope.
///
/// A pin on an older version is kept in addition to this window. It does not
/// evict a version that is still inside it.
const RETAINED_VERSIONS: usize = 16;
/// Change events kept for consumers that read the log after the publish.
const RETAINED_EVENTS: usize = 16;

/// Monotonic catalog version for one scope. The first publish is 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SnapshotVersion(u64);

impl SnapshotVersion {
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A model route added, removed, or changed between two published snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogDiff {
    pub added: Vec<ModelRoute>,
    pub removed: Vec<ModelRoute>,
    pub changed: Vec<ModelRoute>,
}

impl CatalogDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// One published replacement of a scope's catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogChange {
    pub scope: CatalogScope,
    pub version: SnapshotVersion,
    pub previous: Option<SnapshotVersion>,
    pub diff: CatalogDiff,
}

/// Result of publishing a refresh body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum PublishOutcome {
    Published(CatalogChange),
    /// The model set matches the version already published.
    Unchanged {
        version: SnapshotVersion,
    },
}

/// Why the latest snapshot cannot accept this model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchDenial {
    /// The latest snapshot does not list this model.
    Removed,
    /// The latest snapshot lists this model as unavailable.
    Unavailable,
    /// The latest snapshot lists this model without availability evidence.
    Unconfirmed,
}

/// Catalog eligibility for the next dispatch.
///
/// This is presence in the latest snapshot. Price, entitlement, and
/// promotion classification are [`crate::classify_free`]. They do not change
/// this gate. A capability overlay does not change it either.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum DispatchDecision {
    Eligible {
        version: SnapshotVersion,
    },
    Ineligible {
        version: SnapshotVersion,
        cause: DispatchDenial,
    },
}

impl DispatchDecision {
    pub fn version(&self) -> SnapshotVersion {
        match *self {
            Self::Eligible { version } | Self::Ineligible { version, .. } => version,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HistoryError {
    #[error("catalog scope `{field}` is empty or contains control characters")]
    InvalidScope { field: &'static str },
    #[error("catalog snapshot does not match the refresh scope")]
    MismatchedSnapshot,
    #[error("catalog snapshot repeats model `{model}`")]
    DuplicateModel { model: String },
    #[error("catalog model route does not match the snapshot")]
    MismatchedRoute,
    #[error("catalog model id is empty or contains control characters")]
    InvalidModel,
    #[error("published catalog does not match the snapshot this refresh replaced")]
    PredecessorMismatch,
    #[error("the first catalog snapshot has no predecessor")]
    UnexpectedPredecessor,
    #[error("a later catalog snapshot must name the snapshot it replaced")]
    PredecessorRequired,
    #[error("snapshot version overflowed")]
    Overflow,
    #[error("this scope has no published catalog")]
    Unpublished,
    #[error("snapshot version {version} is no longer retained")]
    VersionUnavailable { version: u64 },
}

/// Shared catalog history. Cloning shares the same snapshots and pins.
#[derive(Clone, Debug, Default)]
pub struct CatalogHistory {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, Default)]
struct Inner {
    scopes: HashMap<CatalogScope, ScopeHistory>,
}

#[derive(Debug, Default)]
struct ScopeHistory {
    versions: VecDeque<Arc<PublishedCatalog>>,
    pin_counts: HashMap<u64, usize>,
    events: VecDeque<CatalogChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublishedCatalog {
    version: SnapshotVersion,
    snapshot: CatalogSnapshot,
}

/// Stable view of one published version.
///
/// Dropping the pin releases that version. Dispatch eligibility always uses
/// the latest version, including while this pin is still held.
#[derive(Debug)]
pub struct SnapshotPin {
    history: Arc<Mutex<Inner>>,
    scope: CatalogScope,
    published: Arc<PublishedCatalog>,
}

impl SnapshotPin {
    pub fn version(&self) -> SnapshotVersion {
        self.published.version
    }

    pub fn scope(&self) -> &CatalogScope {
        &self.scope
    }

    pub(crate) fn listed_model(&self, id: &ModelId) -> Result<&ModelDescriptor, DispatchDenial> {
        listed_model(&self.published.snapshot, id)
    }

    pub fn snapshot(&self) -> &CatalogSnapshot {
        &self.published.snapshot
    }
}

impl Drop for SnapshotPin {
    fn drop(&mut self) {
        let mut inner = lock(&self.history);
        let Some(scope) = inner.scopes.get_mut(&self.scope) else {
            return;
        };
        let version = self.published.version.get();
        let Some(count) = scope.pin_counts.get_mut(&version) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            scope.pin_counts.remove(&version);
        }
        gc_versions(scope);
    }
}

impl CatalogHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish a body the scheduler stored.
    ///
    /// `previous` is the snapshot [`FetchEffect::Stored`] returned. The first
    /// body for a scope has no predecessor. An identical model set does not
    /// allocate a new version.
    pub fn publish(
        &self,
        scope: &CatalogScope,
        snapshot: CatalogSnapshot,
        previous: Option<CatalogSnapshot>,
    ) -> Result<PublishOutcome, HistoryError> {
        validate_scope(scope)?;
        let indexed = index_snapshot(scope, &snapshot)?;
        let mut inner = self.lock();
        let state = inner.scopes.entry(scope.clone()).or_default();
        if let Some(outcome) = unchanged_outcome(state, &snapshot, previous.as_ref())? {
            return Ok(outcome);
        }
        check_predecessor(state, previous.as_ref())?;
        let previous_version = state.versions.back().map(|published| published.version);
        let next_number = previous_version.map(|version| version.get()).unwrap_or(0);
        let Some(next_number) = next_number.checked_add(1) else {
            return Err(HistoryError::Overflow);
        };
        let version = SnapshotVersion(next_number);
        let diff = diff_models(
            state.versions.back().map(|published| &published.snapshot),
            &indexed,
        );
        let published = Arc::new(PublishedCatalog { version, snapshot });
        state.versions.push_back(Arc::clone(&published));
        let change = CatalogChange {
            scope: scope.clone(),
            version,
            previous: previous_version,
            diff,
        };
        state.events.push_back(change.clone());
        gc_events(state);
        gc_versions(state);
        Ok(PublishOutcome::Published(change))
    }

    /// Apply one settled refresh. Only a stored replacement is published.
    pub fn record_refresh(
        &self,
        scope: &CatalogScope,
        held: &HeldCatalog,
        effect: &FetchEffect,
    ) -> Result<Option<PublishOutcome>, HistoryError> {
        match effect {
            FetchEffect::Stored { previous } => self
                .publish(scope, held.snapshot.clone(), previous.clone())
                .map(Some),
            FetchEffect::Unchanged | FetchEffect::Outage { .. } | FetchEffect::Permanent => {
                Ok(None)
            }
        }
    }

    /// Pin the latest published version.
    pub fn pin(&self, scope: &CatalogScope) -> Result<SnapshotPin, HistoryError> {
        validate_scope(scope)?;
        let mut inner = self.lock();
        let state = inner
            .scopes
            .get_mut(scope)
            .ok_or(HistoryError::Unpublished)?;
        let published = Arc::clone(state.versions.back().ok_or(HistoryError::Unpublished)?);
        hold_pin(state, published.version)?;
        Ok(SnapshotPin {
            history: Arc::clone(&self.inner),
            scope: scope.clone(),
            published,
        })
    }

    /// Pin a retained version. Versions drop once they fall outside the
    /// retention window and no pin holds them.
    pub fn pin_version(
        &self,
        scope: &CatalogScope,
        version: SnapshotVersion,
    ) -> Result<SnapshotPin, HistoryError> {
        validate_scope(scope)?;
        let mut inner = self.lock();
        let state = inner
            .scopes
            .get_mut(scope)
            .ok_or(HistoryError::Unpublished)?;
        let published = state
            .versions
            .iter()
            .find(|published| published.version == version)
            .cloned()
            .ok_or(HistoryError::VersionUnavailable {
                version: version.get(),
            })?;
        hold_pin(state, version)?;
        Ok(SnapshotPin {
            history: Arc::clone(&self.inner),
            scope: scope.clone(),
            published,
        })
    }

    /// Retained versions, oldest first.
    pub fn versions(&self, scope: &CatalogScope) -> Result<Vec<SnapshotVersion>, HistoryError> {
        validate_scope(scope)?;
        let inner = self.lock();
        let Some(state) = inner.scopes.get(scope) else {
            return Ok(Vec::new());
        };
        Ok(state
            .versions
            .iter()
            .map(|published| published.version)
            .collect())
    }

    /// Retained change events, oldest first.
    pub fn changes(&self, scope: &CatalogScope) -> Result<Vec<CatalogChange>, HistoryError> {
        validate_scope(scope)?;
        let inner = self.lock();
        Ok(inner
            .scopes
            .get(scope)
            .map(|state| state.events.iter().cloned().collect())
            .unwrap_or_default())
    }

    /// Judge `model` against the latest snapshot.
    ///
    /// A model absent from that snapshot is ineligible. Publish updates the
    /// latest snapshot before it returns, so the next dispatch observes a
    /// removal.
    pub fn admit_dispatch(
        &self,
        scope: &CatalogScope,
        model_id: &ModelId,
    ) -> Result<DispatchDecision, HistoryError> {
        validate_scope(scope)?;
        require_model_id(model_id)?;
        let inner = self.lock();
        let state = inner.scopes.get(scope).ok_or(HistoryError::Unpublished)?;
        let published = state.versions.back().ok_or(HistoryError::Unpublished)?;
        Ok(judge(published, model_id))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
    }
}

fn lock(inner: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn unchanged_outcome(
    state: &ScopeHistory,
    snapshot: &CatalogSnapshot,
    previous: Option<&CatalogSnapshot>,
) -> Result<Option<PublishOutcome>, HistoryError> {
    let Some(latest) = state.versions.back() else {
        return Ok(None);
    };
    if !same_models(&latest.snapshot, snapshot) {
        return Ok(None);
    }
    let retry = match previous {
        None => state.versions.len() == 1,
        Some(previous) => {
            same_models(&latest.snapshot, previous)
                || state
                    .versions
                    .iter()
                    .rev()
                    .nth(1)
                    .is_some_and(|prior| same_models(&prior.snapshot, previous))
        }
    };
    if !retry {
        // Identical content with the wrong predecessor is still a broken chain.
        check_predecessor(state, previous)?;
    }
    Ok(Some(PublishOutcome::Unchanged {
        version: latest.version,
    }))
}

fn check_predecessor(
    state: &ScopeHistory,
    previous: Option<&CatalogSnapshot>,
) -> Result<(), HistoryError> {
    match (state.versions.back(), previous) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(HistoryError::UnexpectedPredecessor),
        (Some(_), None) => Err(HistoryError::PredecessorRequired),
        (Some(latest), Some(previous)) if same_models(&latest.snapshot, previous) => Ok(()),
        (Some(_), Some(_)) => Err(HistoryError::PredecessorMismatch),
    }
}

fn hold_pin(state: &mut ScopeHistory, version: SnapshotVersion) -> Result<(), HistoryError> {
    let count = state.pin_counts.entry(version.get()).or_insert(0);
    *count = count.checked_add(1).ok_or(HistoryError::Overflow)?;
    Ok(())
}

fn judge(published: &PublishedCatalog, model_id: &ModelId) -> DispatchDecision {
    let version = published.version;
    match listed_model(&published.snapshot, model_id) {
        Ok(_) => DispatchDecision::Eligible { version },
        Err(cause) => DispatchDecision::Ineligible { version, cause },
    }
}

fn listed_model<'a>(
    snapshot: &'a CatalogSnapshot,
    model_id: &ModelId,
) -> Result<&'a ModelDescriptor, DispatchDenial> {
    let model = snapshot
        .models
        .iter()
        .find(|model| &model.route.model_id == model_id)
        .ok_or(DispatchDenial::Removed)?;
    match model.availability {
        Some(ModelAvailability::Listed) => Ok(model),
        Some(ModelAvailability::Unavailable) => Err(DispatchDenial::Unavailable),
        None => Err(DispatchDenial::Unconfirmed),
    }
}

fn diff_models(
    previous: Option<&CatalogSnapshot>,
    next: &BTreeMap<String, &ModelDescriptor>,
) -> CatalogDiff {
    let prior = previous.map(|snapshot| {
        snapshot
            .models
            .iter()
            .map(|model| (model.route.model_id.0.as_str(), model))
            .collect::<BTreeMap<_, _>>()
    });
    let prior = prior.as_ref();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (id, descriptor) in next {
        match prior.and_then(|models| models.get(id.as_str())) {
            None => added.push(descriptor.route.clone()),
            Some(prior_descriptor) if *prior_descriptor != *descriptor => {
                changed.push(descriptor.route.clone());
            }
            Some(_) => {}
        }
    }
    if let Some(prior) = prior {
        for (id, descriptor) in prior {
            if !next.contains_key(*id) {
                removed.push(descriptor.route.clone());
            }
        }
    }
    CatalogDiff {
        added,
        removed,
        changed,
    }
}

fn same_models(left: &CatalogSnapshot, right: &CatalogSnapshot) -> bool {
    if left.provider_id != right.provider_id
        || left.account_id != right.account_id
        || left.models.len() != right.models.len()
    {
        return false;
    }
    let mut left_models = left.models.iter().collect::<Vec<_>>();
    let mut right_models = right.models.iter().collect::<Vec<_>>();
    left_models.sort_by(|left, right| left.route.model_id.0.cmp(&right.route.model_id.0));
    right_models.sort_by(|left, right| left.route.model_id.0.cmp(&right.route.model_id.0));
    left_models == right_models
}

fn index_snapshot<'a>(
    scope: &CatalogScope,
    snapshot: &'a CatalogSnapshot,
) -> Result<BTreeMap<String, &'a ModelDescriptor>, HistoryError> {
    catalog_refresh::index_snapshot(scope, snapshot).map_err(HistoryError::from)
}

impl From<BodyError> for HistoryError {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::MismatchedSnapshot => Self::MismatchedSnapshot,
            BodyError::DuplicateModel { model } => Self::DuplicateModel { model },
            BodyError::MismatchedRoute => Self::MismatchedRoute,
            BodyError::InvalidModel => Self::InvalidModel,
        }
    }
}

fn gc_versions(state: &mut ScopeHistory) {
    while state.versions.len() > RETAINED_VERSIONS {
        let window_start = state.versions.len() - RETAINED_VERSIONS;
        let pin_counts = &state.pin_counts;
        let Some(index) = state
            .versions
            .iter()
            .take(window_start)
            .position(|published| {
                pin_counts
                    .get(&published.version.get())
                    .is_none_or(|count| *count == 0)
            })
        else {
            break;
        };
        state.versions.remove(index);
    }
}

fn gc_events(state: &mut ScopeHistory) {
    while state.events.len() > RETAINED_EVENTS {
        state.events.pop_front();
    }
}

fn validate_scope(scope: &CatalogScope) -> Result<(), HistoryError> {
    require_component(&scope.provider_id.0, "provider", false)?;
    require_component(&scope.partition, "partition", true)
}

fn require_component(
    value: &str,
    field: &'static str,
    allow_empty: bool,
) -> Result<(), HistoryError> {
    if (!allow_empty && value.is_empty()) || value.chars().any(char::is_control) {
        Err(HistoryError::InvalidScope { field })
    } else {
        Ok(())
    }
}

fn require_model_id(model_id: &ModelId) -> Result<(), HistoryError> {
    if model_id.0.is_empty() || model_id.0.chars().any(char::is_control) {
        Err(HistoryError::InvalidModel)
    } else {
        Ok(())
    }
}
