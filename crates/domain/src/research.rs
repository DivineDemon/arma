//! Structured research citations for council evidence.
//!
//! [`assess_research`] records a source locator, observation time, optional
//! commit or version, optional quoted excerpt, and optional code-artifact
//! digest. It hashes the claim and the evidence payload separately. Readable
//! observations that agree become [`DecisionEvidence`]. An inaccessible source
//! stays uncertain. Readable observations that share a claim and disagree stay
//! uncertain, and neither finding is selected.
//!
//! This is not the intelligence crate's `ResearchFinding` helper, and it does
//! not run a model. Scoring is [`crate::assess_evidence_grades`]. Material
//! ADR persistence is [`crate::ArchitectureDecision`]. Proposal isolation is
//! [`crate::assess_proposal_round`]. Cross-examination is
//! [`crate::assess_cross_examination`].
//!
//! # Canonical hashes
//!
//! Both hashes are SHA-256. The claim hash is the trimmed UTF-8 claim and
//! nothing else. The evidence hash is `serde_json::to_vec` of
//! [`ResearchEvidenceCanon`]: compact JSON, struct field order, no skipped
//! keys. That order is alphabetical. The claim text, citation id, and
//! disposition are not in the evidence document. An artifact is identified by
//! its lowercase digest hex and byte length. Provenance and media type are
//! not hashed.
//!
//! The same claim means the same claim hash after trim. Disagreement is a
//! different trimmed `observed` string. It is not an inferred entailment.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ArtifactRef, DecisionEvidence, DecisionEvidenceId, EvidenceKind, ResearchCitationId,
    SchemaVersion, Sha256Digest, UtcTimestamp,
    canon::{CanonJsonHasher, hex_encode, sha256_bytes, write_object_opt},
};

/// Whether the tool read the source.
///
/// Empty struct variants keep unknown keys closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceAccess {
    Read {},
    Inaccessible { reason: String },
}

impl SourceAccess {
    pub fn is_read(&self) -> bool {
        matches!(self, Self::Read {})
    }
}

/// Inclusive quote bounds in `locator`. The body is not fetched here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchExcerpt {
    pub start: u64,
    pub end: u64,
    pub quote: String,
}

/// One observation supplied to the research tool.
///
/// `claim` is the proposition. `observed` is what this source was seen to say
/// about it. There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchObservation {
    /// Source URL or path.
    pub locator: String,
    pub observed_at: UtcTimestamp,
    /// Commit or version, when known.
    pub revision: Option<String>,
    pub excerpt: Option<ResearchExcerpt>,
    /// Exact retained code or document bytes, when the tool has them.
    pub artifact: Option<ArtifactRef>,
    pub claim: String,
    /// Statement read from the source. Blank when the source was not read.
    pub observed: String,
    pub access: SourceAccess,
}

/// Not proof. A conflict does not pick a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UncertaintyCause {
    Inaccessible {
        reason: String,
    },
    /// Other readable citations of this claim, in input order.
    Conflict {
        counterparts: Vec<ResearchCitationId>,
    },
}

/// Whether a citation may support a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResearchDisposition {
    Supporting {},
    Uncertain { cause: UncertaintyCause },
}

impl ResearchDisposition {
    /// True only for a readable, uncontradicted citation.
    pub fn admits_as_proof(&self) -> bool {
        matches!(self, Self::Supporting {})
    }
}

/// A recorded citation. Hashes follow the module's canonical rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchCitation {
    pub id: ResearchCitationId,
    pub locator: String,
    pub observed_at: UtcTimestamp,
    pub revision: Option<String>,
    pub excerpt: Option<ResearchExcerpt>,
    pub artifact: Option<ArtifactRef>,
    pub claim: String,
    pub observed: String,
    pub access: SourceAccess,
    pub claim_hash: Sha256Digest,
    pub evidence_hash: Sha256Digest,
    pub disposition: ResearchDisposition,
}

impl ResearchCitation {
    /// Evidence document that [`hash_evidence`] digests for this citation.
    pub fn evidence_canon(&self) -> ResearchEvidenceCanon {
        evidence_canon(
            &self.locator,
            self.observed_at,
            self.revision.as_deref(),
            self.excerpt.as_ref(),
            self.artifact.as_ref(),
            &self.observed,
            &self.access,
        )
    }

    /// Admissible decision evidence. Empty when the citation is uncertain.
    pub fn to_decision_evidence(&self) -> Vec<DecisionEvidence> {
        if !self.disposition.admits_as_proof() {
            return Vec::new();
        }
        let mut evidence = Vec::new();
        evidence.push(DecisionEvidence {
            id: self.derived_evidence_id(1),
            source: EvidenceKind::PrimarySource {
                locator: self.locator.clone(),
                observed_at: self.observed_at,
            },
            claim: self.claim.clone(),
        });
        if let Some(revision) = &self.revision {
            evidence.push(DecisionEvidence {
                id: self.derived_evidence_id(2),
                source: EvidenceKind::CommitOrVersion {
                    revision: revision.clone(),
                },
                claim: self.claim.clone(),
            });
        }
        if let Some(excerpt) = &self.excerpt {
            evidence.push(DecisionEvidence {
                id: self.derived_evidence_id(3),
                source: EvidenceKind::QuotedExcerpt {
                    locator: self.locator.clone(),
                    start: excerpt.start,
                    end: excerpt.end,
                    quote: excerpt.quote.clone(),
                },
                claim: self.claim.clone(),
            });
        }
        if let Some(artifact) = &self.artifact {
            evidence.push(DecisionEvidence {
                id: self.derived_evidence_id(4),
                source: EvidenceKind::ArtifactDigest {
                    artifact: artifact.clone(),
                },
                claim: self.claim.clone(),
            });
        }
        evidence
    }

    fn derived_evidence_id(&self, tag: u8) -> DecisionEvidenceId {
        let mut buf = Vec::with_capacity(42);
        buf.extend_from_slice(b"research:decision_evidence:");
        buf.extend_from_slice(self.id.to_string().as_bytes());
        buf.push(tag);
        let digest = sha256_bytes(&buf);
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&digest.0[..16]);
        DecisionEvidenceId::from_digest_prefix(prefix)
    }
}

/// Readable observations of one claim that do not agree.
///
/// `findings` keeps input order. That order is not a ranking, and the record
/// has no preferred finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchConflict {
    pub claim: String,
    pub claim_hash: Sha256Digest,
    pub citations: Vec<ResearchCitationId>,
    pub findings: Vec<String>,
}

/// Citations in input order, plus any claim whose readable findings disagree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchReport {
    pub schema_version: SchemaVersion,
    pub citations: Vec<ResearchCitation>,
    pub conflicts: Vec<ResearchConflict>,
}

impl ResearchReport {
    /// Decision evidence from supporting citations only, in input order.
    pub fn supporting_evidence(&self) -> Vec<DecisionEvidence> {
        self.citations
            .iter()
            .flat_map(ResearchCitation::to_decision_evidence)
            .collect()
    }
}

/// Canonical evidence payload. JSON object order is this field order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchEvidenceCanon {
    pub access: ResearchAccessCanon,
    pub artifact: Option<ResearchArtifactCanon>,
    pub excerpt: Option<ResearchExcerptCanon>,
    pub locator: String,
    pub observed: String,
    pub observed_at_unix_ms: i64,
    pub revision: Option<String>,
}

/// `status` is `read` or `inaccessible`. `reason` is empty when the source was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchAccessCanon {
    pub reason: String,
    pub status: String,
}

/// Code artifact identity inside the evidence hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchArtifactCanon {
    pub byte_length: u64,
    pub digest_hex: String,
}

/// Inclusive excerpt inside the evidence hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchExcerptCanon {
    pub end: u64,
    pub quote: String,
    pub start: u64,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ResearchError {
    #[error("research observation {0} has a blank locator")]
    BlankLocator(usize),
    #[error("research observation {0} has a blank claim")]
    BlankClaim(usize),
    #[error("research observation {0} recorded a blank finding from a source it read")]
    BlankObserved(usize),
    #[error("research observation {0} has a blank revision")]
    BlankRevision(usize),
    #[error("research observation {0} has a blank inaccessible reason")]
    BlankAccessReason(usize),
    #[error("research observation {0} has an excerpt end before its start")]
    ExcerptBounds(usize),
    #[error("research observation {0} has a blank excerpt quote")]
    BlankQuote(usize),
}

/// SHA-256 of the trimmed UTF-8 claim.
pub fn hash_claim(claim: &str) -> Sha256Digest {
    sha256(claim.trim().as_bytes())
}

/// SHA-256 of the compact canonical JSON for `canon`.
pub fn hash_evidence(canon: &ResearchEvidenceCanon) -> Sha256Digest {
    let mut h = CanonJsonHasher::new();
    h.write_object(|h, first| {
        h.write_key(first, "access");
        h.write_object(|h, first| {
            h.write_key(first, "reason");
            h.write_str(&canon.access.reason);
            h.write_key(first, "status");
            h.write_str(&canon.access.status);
        });
        h.write_key(first, "artifact");
        write_object_opt(h, canon.artifact.as_ref(), |h, art| {
            h.write_object(|h, first| {
                h.write_key(first, "byte_length");
                h.write_u64(art.byte_length);
                h.write_key(first, "digest_hex");
                h.write_str(&art.digest_hex);
            });
        });
        h.write_key(first, "excerpt");
        write_object_opt(h, canon.excerpt.as_ref(), |h, ex| {
            h.write_object(|h, first| {
                h.write_key(first, "end");
                h.write_u64(ex.end);
                h.write_key(first, "quote");
                h.write_str(&ex.quote);
                h.write_key(first, "start");
                h.write_u64(ex.start);
            });
        });
        h.write_key(first, "locator");
        h.write_str(&canon.locator);
        h.write_key(first, "observed");
        h.write_str(&canon.observed);
        h.write_key(first, "observed_at_unix_ms");
        h.write_i64(canon.observed_at_unix_ms);
        h.write_key(first, "revision");
        h.write_opt_str(canon.revision.as_deref());
    });
    h.finish()
}

/// Validate observations and mark inaccessible or contradictory claims uncertain.
///
/// Citation ids are derived deterministically from observation index, claim
/// hash, and evidence hash. Repeated assessments of identical observations
/// produce byte-identical reports and ids.
pub fn assess_research(
    observations: &[ResearchObservation],
) -> Result<ResearchReport, ResearchError> {
    let mut prepared = Vec::with_capacity(observations.len());
    for (index, observation) in observations.iter().enumerate() {
        prepared.push(prepare(index, observation)?);
    }

    let mut claim_order = Vec::new();
    let mut groups: BTreeMap<Sha256Digest, Vec<usize>> = BTreeMap::new();
    for (index, citation) in prepared.iter().enumerate() {
        if citation.access.is_read() {
            let group = groups.entry(citation.claim_hash).or_default();
            if group.is_empty() {
                claim_order.push(citation.claim_hash);
            }
            group.push(index);
        }
    }

    let mut conflicts = Vec::new();
    let mut conflicted = vec![false; prepared.len()];
    for claim_hash in claim_order {
        let indices = &groups[&claim_hash];
        let first = &prepared[indices[0]].observed;
        if indices
            .iter()
            .all(|&index| prepared[index].observed == *first)
        {
            continue;
        }
        for &index in indices {
            conflicted[index] = true;
        }
        let mut findings = Vec::new();
        for &index in indices {
            let observed = &prepared[index].observed;
            if !findings.iter().any(|finding: &String| finding == observed) {
                findings.push(observed.clone());
            }
        }
        conflicts.push(ResearchConflict {
            claim: prepared[indices[0]].claim.clone(),
            claim_hash,
            citations: indices.iter().map(|&index| prepared[index].id).collect(),
            findings,
        });
    }

    let dispositions: Vec<ResearchDisposition> = prepared
        .iter()
        .enumerate()
        .map(|(index, citation)| disposition_for(citation, index, &conflicted, &prepared))
        .collect();
    let citations = prepared
        .into_iter()
        .zip(dispositions)
        .map(|(citation, disposition)| finish(citation, disposition))
        .collect();

    Ok(ResearchReport {
        schema_version: SchemaVersion::V1,
        citations,
        conflicts,
    })
}

fn finish(citation: Prepared, disposition: ResearchDisposition) -> ResearchCitation {
    ResearchCitation {
        id: citation.id,
        locator: citation.locator,
        observed_at: citation.observed_at,
        revision: citation.revision,
        excerpt: citation.excerpt,
        artifact: citation.artifact,
        claim: citation.claim,
        observed: citation.observed,
        access: citation.access,
        claim_hash: citation.claim_hash,
        evidence_hash: citation.evidence_hash,
        disposition,
    }
}

struct Prepared {
    id: ResearchCitationId,
    locator: String,
    observed_at: UtcTimestamp,
    revision: Option<String>,
    excerpt: Option<ResearchExcerpt>,
    artifact: Option<ArtifactRef>,
    claim: String,
    observed: String,
    access: SourceAccess,
    claim_hash: Sha256Digest,
    evidence_hash: Sha256Digest,
}

fn prepare(index: usize, observation: &ResearchObservation) -> Result<Prepared, ResearchError> {
    let locator = observation.locator.trim();
    if locator.is_empty() {
        return Err(ResearchError::BlankLocator(index));
    }
    let claim = observation.claim.trim();
    if claim.is_empty() {
        return Err(ResearchError::BlankClaim(index));
    }
    let revision = match &observation.revision {
        Some(revision) => {
            let revision = revision.trim();
            if revision.is_empty() {
                return Err(ResearchError::BlankRevision(index));
            }
            Some(revision.to_owned())
        }
        None => None,
    };
    let excerpt = match &observation.excerpt {
        Some(excerpt) => {
            if excerpt.end < excerpt.start {
                return Err(ResearchError::ExcerptBounds(index));
            }
            let quote = excerpt.quote.trim();
            if quote.is_empty() {
                return Err(ResearchError::BlankQuote(index));
            }
            Some(ResearchExcerpt {
                start: excerpt.start,
                end: excerpt.end,
                quote: quote.to_owned(),
            })
        }
        None => None,
    };
    let access = match &observation.access {
        SourceAccess::Read {} => SourceAccess::Read {},
        SourceAccess::Inaccessible { reason } => {
            let reason = reason.trim();
            if reason.is_empty() {
                return Err(ResearchError::BlankAccessReason(index));
            }
            SourceAccess::Inaccessible {
                reason: reason.to_owned(),
            }
        }
    };
    let observed = observation.observed.trim();
    if access.is_read() && observed.is_empty() {
        return Err(ResearchError::BlankObserved(index));
    }
    let observed = observed.to_owned();
    let locator = locator.to_owned();
    let claim = claim.to_owned();
    let canon = evidence_canon(
        &locator,
        observation.observed_at,
        revision.as_deref(),
        excerpt.as_ref(),
        observation.artifact.as_ref(),
        &observed,
        &access,
    );
    let claim_hash = hash_claim(&claim);
    let evidence_hash = hash_evidence(&canon);
    let mut id_input = Vec::with_capacity(96);
    id_input.extend_from_slice(b"research:citation:");
    id_input.extend_from_slice(&(index as u64).to_be_bytes());
    id_input.extend_from_slice(&claim_hash.0);
    id_input.extend_from_slice(&evidence_hash.0);
    let id_digest = sha256_bytes(&id_input);
    let mut id_prefix = [0u8; 16];
    id_prefix.copy_from_slice(&id_digest.0[..16]);
    Ok(Prepared {
        id: ResearchCitationId::from_digest_prefix(id_prefix),
        locator,
        observed_at: observation.observed_at,
        revision,
        excerpt,
        artifact: observation.artifact.clone(),
        claim,
        observed,
        access,
        claim_hash,
        evidence_hash,
    })
}

fn disposition_for(
    citation: &Prepared,
    index: usize,
    conflicted: &[bool],
    prepared: &[Prepared],
) -> ResearchDisposition {
    match &citation.access {
        SourceAccess::Inaccessible { reason } => ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Inaccessible {
                reason: reason.clone(),
            },
        },
        SourceAccess::Read {} if conflicted[index] => {
            let counterparts = prepared
                .iter()
                .enumerate()
                .filter(|(other, candidate)| {
                    *other != index
                        && conflicted[*other]
                        && candidate.claim_hash == citation.claim_hash
                        && candidate.access.is_read()
                })
                .map(|(_, candidate)| candidate.id)
                .collect();
            ResearchDisposition::Uncertain {
                cause: UncertaintyCause::Conflict { counterparts },
            }
        }
        SourceAccess::Read {} => ResearchDisposition::Supporting {},
    }
}

fn evidence_canon(
    locator: &str,
    observed_at: UtcTimestamp,
    revision: Option<&str>,
    excerpt: Option<&ResearchExcerpt>,
    artifact: Option<&ArtifactRef>,
    observed: &str,
    access: &SourceAccess,
) -> ResearchEvidenceCanon {
    let (status, reason) = match access {
        SourceAccess::Read {} => ("read", String::new()),
        SourceAccess::Inaccessible { reason } => ("inaccessible", reason.clone()),
    };
    ResearchEvidenceCanon {
        access: ResearchAccessCanon {
            reason,
            status: status.to_owned(),
        },
        artifact: artifact.map(|artifact| ResearchArtifactCanon {
            byte_length: artifact.byte_length,
            digest_hex: hex_encode(&artifact.digest.0),
        }),
        excerpt: excerpt.map(|excerpt| ResearchExcerptCanon {
            end: excerpt.end,
            quote: excerpt.quote.clone(),
            start: excerpt.start,
        }),
        locator: locator.to_owned(),
        observed: observed.to_owned(),
        observed_at_unix_ms: observed_at.unix_millis(),
        revision: revision.map(str::to_owned),
    }
}

fn sha256(bytes: &[u8]) -> Sha256Digest {
    sha256_bytes(bytes)
}
