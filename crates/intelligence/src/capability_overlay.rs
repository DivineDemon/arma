//! Provider capability overlay for one route revision.
//!
//! Each statement records the capabilities a source observed, the evidence
//! source, and the owner of that statement. Provider-reported observations
//! outrank local measurements, which outrank local derivations. A provider
//! owner outranks the harness when both ranks are otherwise equal. An
//! explicit unknown from a stronger statement clears a weaker known set. A
//! newer revision does not inherit the previous revision's capabilities.
//!
//! A user override is a separate selection. It is accepted only when every
//! requested capability is inside the winning known set. Unknown evidence
//! and capabilities outside that set are rejected. The stored observation,
//! including its provenance and owner, is left unchanged either way. The
//! selection does not become the observation, so it cannot hide a stronger
//! statement or turn missing evidence into support.
//!
//! This registry does not probe providers or decide catalog presence.
//! [`crate::CatalogHistory::admit_dispatch`] remains the presence gate, and
//! [`crate::classify_free`] does not read capability overrides. Probe confidence is stored in the probe cache.

use std::{cmp::Ordering, collections::HashMap};

use arma_domain::{Capability, EvidenceSource, ModelDescriptor, Provenance, UtcTimestamp};
use thiserror::Error;

use crate::{MergeEffect, RouteIdentity};

/// Who stands behind a capability statement.
///
/// A user selection is not an owner of an observation. It is stored beside
/// the winning statement and cannot replace it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityOwner {
    /// The provider that served this route reported the capabilities.
    Provider,
    /// The harness measured or derived the capabilities.
    Harness,
}

/// One source's closed capability statement for a route revision.
///
/// `supported: None` is an explicit unknown. `Some` empty means the source
/// knows that none of the catalog capabilities are supported. Absence of a
/// statement is neither of those and is not support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityStatement {
    pub identity: RouteIdentity,
    pub supported: Option<Vec<Capability>>,
    pub provenance: Provenance,
    pub owner: CapabilityOwner,
}

/// A user selection that survived validation against the winning observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserOverride {
    /// Subset of the known supported set at the time it was accepted.
    pub supported: Vec<Capability>,
    pub status: OverrideStatus,
}

/// Whether a stored selection still agrees with the winning observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideStatus {
    /// Every selected capability is in the current known set.
    Applied,
    /// A later stronger statement no longer makes this selection possible.
    /// The selection remains stored and does not alter the observation.
    Suppressed,
}

/// Support according to the winning observation alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilitySupport {
    /// No statement has been recorded for this revision.
    Unobserved,
    /// The winning statement explicitly does not know.
    Unknown,
    Supported,
    /// The winning statement lists a closed set that omits this capability.
    Unsupported,
}

/// Why a user selection cannot be accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpossibleOverride {
    /// This revision has no capability statement.
    Unobserved,
    /// The winning statement is an explicit unknown.
    UnknownCapabilities,
    /// The selection names a capability outside the known supported set.
    OutsideObservedSet,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OverlayError {
    #[error("route identity component `{field}` is empty or contains control characters")]
    InvalidComponent { field: &'static str },
    #[error("provenance method is empty or contains control characters")]
    InvalidProvenance,
    #[error("a capability list repeats {capability:?}")]
    DuplicateCapability { capability: Capability },
    #[error("capability owner does not match the evidence source")]
    OwnershipMismatch,
    #[error("observation contradicts the stored capabilities at the same rank and time")]
    Conflict,
    #[error("capability override is impossible against the observed metadata")]
    Impossible { reason: ImpossibleOverride },
    #[error("model descriptor route does not match this capability identity")]
    RouteMismatch,
    #[error("model descriptor has no provenance for its capabilities")]
    MissingProvenance,
}

#[derive(Debug, Default)]
pub struct CapabilityOverlay {
    observed: HashMap<RouteIdentity, CapabilityStatement>,
    overrides: HashMap<RouteIdentity, UserOverride>,
}

impl CapabilityOverlay {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a capability statement for its route revision.
    ///
    /// A weaker or older statement does not replace the stored observation.
    /// An explicit unknown from a stronger statement does.
    pub fn observe(&mut self, statement: CapabilityStatement) -> Result<MergeEffect, OverlayError> {
        let incoming = validate_statement(statement)?;
        self.merge(incoming)
    }

    /// Record the descriptor's capability field for this revision.
    ///
    /// `None` stays an explicit unknown. The descriptor route must name the
    /// same provider, account, and model. Provenance is required so the
    /// overlay does not invent a source.
    pub fn observe_descriptor(
        &mut self,
        identity: RouteIdentity,
        descriptor: &ModelDescriptor,
        owner: CapabilityOwner,
    ) -> Result<MergeEffect, OverlayError> {
        if descriptor.route.provider_id != identity.provider_id
            || descriptor.route.account_id != identity.account_id
            || descriptor.route.model_id != identity.model_id
        {
            return Err(OverlayError::RouteMismatch);
        }
        let provenance = descriptor
            .provenance
            .clone()
            .ok_or(OverlayError::MissingProvenance)?;
        self.observe(CapabilityStatement {
            identity,
            supported: descriptor.capabilities.clone(),
            provenance,
            owner,
        })
    }

    /// Accept a user selection when it is possible against the winning statement.
    ///
    /// The selection must name only capabilities in the known supported set.
    /// An unknown or missing statement cannot be turned into support. On
    /// success the stored observation is not rewritten.
    pub fn apply_override(
        &mut self,
        identity: RouteIdentity,
        mut supported: Vec<Capability>,
    ) -> Result<(), OverlayError> {
        validate_identity(&identity)?;
        normalize_capabilities(&mut supported)?;
        let Some(statement) = self.observed.get(&identity) else {
            return Err(OverlayError::Impossible {
                reason: ImpossibleOverride::Unobserved,
            });
        };
        if statement.supported.is_none() {
            return Err(OverlayError::Impossible {
                reason: ImpossibleOverride::UnknownCapabilities,
            });
        }
        if !selection_possible(statement, &supported) {
            return Err(OverlayError::Impossible {
                reason: ImpossibleOverride::OutsideObservedSet,
            });
        }
        self.overrides.insert(
            identity,
            UserOverride {
                supported,
                status: OverrideStatus::Applied,
            },
        );
        Ok(())
    }

    /// Winning observation for this revision, without any user selection.
    pub fn observed(&self, identity: &RouteIdentity) -> Option<&CapabilityStatement> {
        self.observed.get(identity)
    }

    /// User selection for this revision, including one a later statement suppressed.
    pub fn user_override(&self, identity: &RouteIdentity) -> Option<&UserOverride> {
        self.overrides.get(identity)
    }

    /// Whether the winning observation supports `capability`.
    ///
    /// A user selection is ignored. Missing and unknown evidence are not support.
    pub fn support(&self, identity: &RouteIdentity, capability: Capability) -> CapabilitySupport {
        let Some(statement) = self.observed.get(identity) else {
            return CapabilitySupport::Unobserved;
        };
        let Some(supported) = statement.supported.as_deref() else {
            return CapabilitySupport::Unknown;
        };
        if supported.contains(&capability) {
            CapabilitySupport::Supported
        } else {
            CapabilitySupport::Unsupported
        }
    }

    fn merge(&mut self, incoming: CapabilityStatement) -> Result<MergeEffect, OverlayError> {
        let identity = incoming.identity.clone();
        let new_revision = !self.observed.contains_key(&identity);
        if let Some(current) = self.observed.get(&identity) {
            match statement_rank(&incoming).cmp(&statement_rank(current)) {
                Ordering::Less => return Ok(MergeEffect::Unchanged),
                Ordering::Equal if current.supported != incoming.supported => {
                    return Err(OverlayError::Conflict);
                }
                Ordering::Equal if current.provenance.method <= incoming.provenance.method => {
                    return Ok(MergeEffect::Unchanged);
                }
                Ordering::Equal | Ordering::Greater => {}
            }
        }
        self.observed.insert(identity.clone(), incoming);
        self.reconcile_override(&identity);
        Ok(if new_revision {
            MergeEffect::Inserted
        } else {
            MergeEffect::Updated
        })
    }

    fn reconcile_override(&mut self, identity: &RouteIdentity) {
        let Some(user_override) = self.overrides.get_mut(identity) else {
            return;
        };
        let possible = self
            .observed
            .get(identity)
            .is_some_and(|statement| selection_possible(statement, &user_override.supported));
        user_override.status = if possible {
            OverrideStatus::Applied
        } else {
            OverrideStatus::Suppressed
        };
    }
}

fn validate_statement(
    mut statement: CapabilityStatement,
) -> Result<CapabilityStatement, OverlayError> {
    validate_identity(&statement.identity)?;
    validate_provenance(&statement.provenance)?;
    if !owner_matches(statement.owner, statement.provenance.source) {
        return Err(OverlayError::OwnershipMismatch);
    }
    if let Some(supported) = statement.supported.as_mut() {
        normalize_capabilities(supported)?;
    }
    Ok(statement)
}

pub(crate) fn validate_identity(identity: &RouteIdentity) -> Result<(), OverlayError> {
    require_token(&identity.provider_id.0, "provider")?;
    require_token(&identity.upstream.0, "upstream")?;
    require_token(&identity.model_id.0, "model")?;
    require_token(&identity.revision.0, "revision")?;
    Ok(())
}

fn require_token(value: &str, field: &'static str) -> Result<(), OverlayError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        Err(OverlayError::InvalidComponent { field })
    } else {
        Ok(())
    }
}

fn validate_provenance(provenance: &Provenance) -> Result<(), OverlayError> {
    require_token(&provenance.method, "provenance").map_err(|_| OverlayError::InvalidProvenance)
}

fn owner_matches(owner: CapabilityOwner, source: EvidenceSource) -> bool {
    matches!(
        (owner, source),
        (CapabilityOwner::Provider, EvidenceSource::ProviderReported)
            | (
                CapabilityOwner::Harness,
                EvidenceSource::LocallyMeasured | EvidenceSource::LocallyDerived
            )
    )
}

fn normalize_capabilities(capabilities: &mut [Capability]) -> Result<(), OverlayError> {
    capabilities.sort_by_key(capability_index);
    for pair in capabilities.windows(2) {
        if pair[0] == pair[1] {
            return Err(OverlayError::DuplicateCapability {
                capability: pair[0],
            });
        }
    }
    Ok(())
}

fn capability_index(capability: &Capability) -> u8 {
    match capability {
        Capability::ToolCalls => 0,
        Capability::StructuredOutput => 1,
        Capability::NativeSessionResume => 2,
        Capability::UsageReporting => 3,
        Capability::QuotaReporting => 4,
    }
}

/// Provider reports outrank measurements, which outrank derivations.
/// At the same source rank, the provider owner outranks the harness, and a
/// newer observation then wins.
fn statement_rank(statement: &CapabilityStatement) -> (u8, u8, UtcTimestamp) {
    (
        source_rank(statement.provenance.source),
        owner_rank(statement.owner),
        statement.provenance.observed_at,
    )
}

fn source_rank(source: EvidenceSource) -> u8 {
    match source {
        EvidenceSource::ProviderReported => 3,
        EvidenceSource::LocallyMeasured => 2,
        EvidenceSource::LocallyDerived => 1,
    }
}

fn owner_rank(owner: CapabilityOwner) -> u8 {
    match owner {
        CapabilityOwner::Provider => 2,
        CapabilityOwner::Harness => 1,
    }
}

fn selection_possible(statement: &CapabilityStatement, requested: &[Capability]) -> bool {
    statement.supported.as_deref().is_some_and(|supported| {
        requested
            .iter()
            .all(|capability| supported.contains(capability))
    })
}
