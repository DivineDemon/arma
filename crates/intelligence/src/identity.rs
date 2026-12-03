//! Composite route identity and canonical metadata merge.
//!
//! A route is `provider / account / upstream / model / revision`. Latency,
//! pricing, and eligibility belong to that whole key. A shared billing
//! identity groups aliases for quota attribution and does not copy those
//! facts between routes or revisions.

use std::collections::HashMap;

use arma_domain::{
    BillingIdentity, EvidenceSource, Measurement, ModelId, PriceQuote, PriceUnit, Provenance,
    ProviderAccountId, ProviderId, UtcTimestamp,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Upstream that serves this route. This is not the harness provider and not
/// the billing account.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UpstreamId(pub String);

/// Opaque catalog revision. Ordering uses admission time, not this string.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CatalogRevision(pub String);

/// Provider, account, upstream, model, and revision.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteIdentity {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub upstream: UpstreamId,
    pub model_id: ModelId,
    pub revision: CatalogRevision,
}

impl RouteIdentity {
    pub fn stem(&self) -> RouteStem {
        RouteStem {
            provider_id: self.provider_id.clone(),
            account_id: self.account_id,
            upstream: self.upstream.clone(),
            model_id: self.model_id.clone(),
        }
    }
}

/// Route identity without the revision.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RouteStem {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub upstream: UpstreamId,
    pub model_id: ModelId,
}

/// One source's statement about a metadata field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fact<T> {
    /// The observation does not mention the field.
    Absent,
    /// The source looked and does not know the value.
    Unknown {
        provenance: Provenance,
    },
    Known {
        value: T,
        provenance: Provenance,
    },
}

/// Recorded eligibility. Classification from prices belongs to a later task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Eligibility {
    Eligible,
    Ineligible { cause: Ineligibility },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ineligibility {
    Price,
    Entitlement,
    Unavailable,
    Policy,
}

/// A value together with the observation that won the merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Annotated<T> {
    /// `None` means the winning source explicitly does not know.
    pub value: Option<T>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalMetadata {
    pub identity: RouteIdentity,
    /// Coordinator binding. Unresolved routes join no billing group.
    pub billing: Option<BillingIdentity>,
    pub latency: Option<Annotated<Measurement<u64>>>,
    pub pricing: Option<Annotated<Vec<PriceQuote>>>,
    pub eligibility: Option<Annotated<Eligibility>>,
    /// Admission time of this revision. Field updates do not move it.
    pub admitted_at: UtcTimestamp,
}

/// One catalog or probe observation for a single route revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteObservation {
    pub identity: RouteIdentity,
    pub billing: Option<BillingIdentity>,
    pub latency: Fact<Measurement<u64>>,
    pub pricing: Fact<Vec<PriceQuote>>,
    pub eligibility: Fact<Eligibility>,
    /// Used as the revision admission time on the first observation.
    pub observed_at: UtcTimestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeEffect {
    Inserted,
    Updated,
    Unchanged,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentityError {
    #[error("route identity component `{field}` is empty or contains control characters")]
    InvalidComponent { field: &'static str },
    #[error("observation contradicts the stored {field} at the same rank and time")]
    Conflict { field: &'static str },
    #[error("this route revision already has a different billing identity")]
    BillingConflict,
    #[error("two revisions of this route were admitted at the same time")]
    AmbiguousRevision,
    #[error("a known price observation repeats a unit")]
    DuplicatePriceUnit,
    #[error("a known price observation needs at least one quote")]
    EmptyPrice,
    #[error("provenance method is empty or contains control characters")]
    InvalidProvenance,
}

#[derive(Debug, Default)]
pub struct IdentityRegistry {
    routes: HashMap<RouteIdentity, CanonicalMetadata>,
    stems: HashMap<RouteStem, Vec<RouteIdentity>>,
}

impl IdentityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(
        &mut self,
        mut observation: RouteObservation,
    ) -> Result<MergeEffect, IdentityError> {
        observation.validate()?;
        let new_revision = !self.routes.contains_key(&observation.identity);
        if new_revision {
            self.ensure_unique_admission(&observation)?;
        }

        let mut next = self
            .routes
            .get(&observation.identity)
            .cloned()
            .unwrap_or_else(|| CanonicalMetadata {
                identity: observation.identity.clone(),
                billing: None,
                latency: None,
                pricing: None,
                eligibility: None,
                admitted_at: observation.observed_at,
            });
        let mut changed = false;
        changed |= merge_billing(&mut next.billing, observation.billing)?;
        changed |= merge_latency(&mut next.latency, observation.latency)?;
        changed |= merge_authoritative(&mut next.pricing, observation.pricing, "pricing")?;
        changed |= merge_authoritative(
            &mut next.eligibility,
            observation.eligibility,
            "eligibility",
        )?;

        if new_revision {
            self.stems
                .entry(observation.identity.stem())
                .or_default()
                .push(observation.identity.clone());
            self.routes.insert(observation.identity, next);
            Ok(MergeEffect::Inserted)
        } else if changed {
            self.routes.insert(observation.identity, next);
            Ok(MergeEffect::Updated)
        } else {
            Ok(MergeEffect::Unchanged)
        }
    }

    pub fn get(&self, identity: &RouteIdentity) -> Option<&CanonicalMetadata> {
        self.routes.get(identity)
    }

    /// Newest admitted revision of this route. Older revisions stay queryable
    /// and do not donate metadata to the current one.
    pub fn current(&self, stem: &RouteStem) -> Option<&CanonicalMetadata> {
        self.stems.get(stem).and_then(|identities| {
            identities
                .iter()
                .filter_map(|identity| self.routes.get(identity))
                .max_by_key(|route| route.admitted_at)
        })
    }

    /// Live aliases whose current revision resolves to this billing identity.
    /// Historical revisions and unresolved routes are excluded.
    pub fn billing_group(&self, billing: &BillingIdentity) -> Vec<&CanonicalMetadata> {
        let mut members: Vec<&CanonicalMetadata> = self
            .stems
            .keys()
            .filter_map(|stem| self.current(stem))
            .filter(|route| route.billing.as_ref() == Some(billing))
            .collect();
        members.sort_by_key(|route| {
            (
                route.identity.provider_id.0.clone(),
                route.identity.account_id.to_string(),
                route.identity.upstream.0.clone(),
                route.identity.model_id.0.clone(),
                route.identity.revision.0.clone(),
            )
        });
        members
    }

    fn ensure_unique_admission(&self, observation: &RouteObservation) -> Result<(), IdentityError> {
        let Some(identities) = self.stems.get(&observation.identity.stem()) else {
            return Ok(());
        };
        if identities.iter().any(|identity| {
            self.routes
                .get(identity)
                .is_some_and(|route| route.admitted_at == observation.observed_at)
        }) {
            return Err(IdentityError::AmbiguousRevision);
        }
        Ok(())
    }
}

impl RouteObservation {
    fn validate(&mut self) -> Result<(), IdentityError> {
        require_token(&self.identity.provider_id.0, "provider")?;
        require_token(&self.identity.upstream.0, "upstream")?;
        require_token(&self.identity.model_id.0, "model")?;
        require_token(&self.identity.revision.0, "revision")?;
        if let Some(billing) = &self.billing {
            require_token(&billing.provider_id.0, "billing_provider")?;
        }
        normalize_latency(&mut self.latency)?;
        normalize_pricing(&mut self.pricing)?;
        validate_fact_provenance(&self.eligibility)?;
        Ok(())
    }
}

fn require_token(value: &str, field: &'static str) -> Result<(), IdentityError> {
    if value.is_empty() || value.chars().any(char::is_control) {
        Err(IdentityError::InvalidComponent { field })
    } else {
        Ok(())
    }
}

fn validate_provenance(provenance: &Provenance) -> Result<(), IdentityError> {
    require_token(&provenance.method, "provenance").map_err(|_| IdentityError::InvalidProvenance)
}

fn validate_fact_provenance<T>(fact: &Fact<T>) -> Result<(), IdentityError> {
    match fact {
        Fact::Absent => Ok(()),
        Fact::Unknown { provenance } | Fact::Known { provenance, .. } => {
            validate_provenance(provenance)
        }
    }
}

fn normalize_latency(fact: &mut Fact<Measurement<u64>>) -> Result<(), IdentityError> {
    if let Fact::Known {
        value: Measurement::Unknown,
        provenance,
    } = fact
    {
        validate_provenance(provenance)?;
        *fact = Fact::Unknown {
            provenance: provenance.clone(),
        };
        return Ok(());
    }
    validate_fact_provenance(fact)
}

fn normalize_pricing(fact: &mut Fact<Vec<PriceQuote>>) -> Result<(), IdentityError> {
    let Fact::Known { value, provenance } = fact else {
        return validate_fact_provenance(fact);
    };
    validate_provenance(provenance)?;
    if value.is_empty() {
        return Err(IdentityError::EmptyPrice);
    }
    value.sort_by_key(|quote| price_unit_index(quote.unit));
    if value.windows(2).any(|pair| pair[0].unit == pair[1].unit) {
        return Err(IdentityError::DuplicatePriceUnit);
    }
    Ok(())
}

fn price_unit_index(unit: PriceUnit) -> u8 {
    match unit {
        PriceUnit::InputToken => 0,
        PriceUnit::OutputToken => 1,
        PriceUnit::CacheReadToken => 2,
        PriceUnit::CacheWriteToken => 3,
        PriceUnit::Request => 4,
        PriceUnit::Image => 5,
    }
}

/// Provider reports outrank local measurements, which outrank derivations.
/// A higher-ranked or newer explicit unknown clears a weaker known price or
/// eligibility so a derived zero cannot survive a provider refresh.
fn authority_rank(source: EvidenceSource) -> u8 {
    match source {
        EvidenceSource::ProviderReported => 3,
        EvidenceSource::LocallyMeasured => 2,
        EvidenceSource::LocallyDerived => 1,
    }
}

/// A harness sample outranks an advertised or derived latency. An explicit
/// unknown never erases a known sample.
fn latency_rank(source: EvidenceSource) -> u8 {
    match source {
        EvidenceSource::LocallyMeasured => 3,
        EvidenceSource::ProviderReported => 2,
        EvidenceSource::LocallyDerived => 1,
    }
}

fn merge_billing(
    current: &mut Option<BillingIdentity>,
    incoming: Option<BillingIdentity>,
) -> Result<bool, IdentityError> {
    let Some(incoming) = incoming else {
        return Ok(false);
    };
    match current {
        None => {
            *current = Some(incoming);
            Ok(true)
        }
        Some(existing) if existing == &incoming => Ok(false),
        Some(_) => Err(IdentityError::BillingConflict),
    }
}

fn merge_authoritative<T: PartialEq>(
    slot: &mut Option<Annotated<T>>,
    incoming: Fact<T>,
    field: &'static str,
) -> Result<bool, IdentityError> {
    let (incoming_value, provenance) = match incoming {
        Fact::Absent => return Ok(false),
        Fact::Unknown { provenance } => (None, provenance),
        Fact::Known { value, provenance } => (Some(value), provenance),
    };
    let Some(current) = slot.as_ref() else {
        *slot = Some(Annotated {
            value: incoming_value,
            provenance,
        });
        return Ok(true);
    };
    match compare_rank(
        authority_rank(provenance.source),
        &provenance,
        authority_rank(current.provenance.source),
        &current.provenance,
    ) {
        RankOrder::Lose => Ok(false),
        RankOrder::Tie if current.value == incoming_value => Ok(false),
        RankOrder::Tie => Err(IdentityError::Conflict { field }),
        RankOrder::Win => {
            *slot = Some(Annotated {
                value: incoming_value,
                provenance,
            });
            Ok(true)
        }
    }
}

fn merge_latency(
    slot: &mut Option<Annotated<Measurement<u64>>>,
    incoming: Fact<Measurement<u64>>,
) -> Result<bool, IdentityError> {
    let (incoming_value, provenance) = match incoming {
        Fact::Absent => return Ok(false),
        Fact::Unknown { provenance } => (None, provenance),
        Fact::Known { value, provenance } => (Some(value), provenance),
    };
    let Some(current) = slot.as_ref() else {
        *slot = Some(Annotated {
            value: incoming_value,
            provenance,
        });
        return Ok(true);
    };
    if incoming_value.is_none() {
        return Ok(false);
    }
    // A weaker or older claim must not replace an explicit unknown sample.
    // At the same rank and time, a known sample fills that unknown.
    if current.value.is_none() {
        return match compare_rank(
            latency_rank(provenance.source),
            &provenance,
            latency_rank(current.provenance.source),
            &current.provenance,
        ) {
            RankOrder::Lose => Ok(false),
            RankOrder::Win | RankOrder::Tie => {
                *slot = Some(Annotated {
                    value: incoming_value,
                    provenance,
                });
                Ok(true)
            }
        };
    }
    match compare_rank(
        latency_rank(provenance.source),
        &provenance,
        latency_rank(current.provenance.source),
        &current.provenance,
    ) {
        RankOrder::Lose => Ok(false),
        RankOrder::Tie if current.value == incoming_value => Ok(false),
        RankOrder::Tie => Err(IdentityError::Conflict { field: "latency" }),
        RankOrder::Win => {
            *slot = Some(Annotated {
                value: incoming_value,
                provenance,
            });
            Ok(true)
        }
    }
}

enum RankOrder {
    Win,
    Lose,
    Tie,
}

fn compare_rank(
    incoming_rank: u8,
    incoming: &Provenance,
    current_rank: u8,
    current: &Provenance,
) -> RankOrder {
    if incoming_rank > current_rank {
        RankOrder::Win
    } else if incoming_rank < current_rank {
        RankOrder::Lose
    } else if incoming.observed_at > current.observed_at {
        RankOrder::Win
    } else if incoming.observed_at < current.observed_at {
        RankOrder::Lose
    } else {
        RankOrder::Tie
    }
}
