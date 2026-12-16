//! Material architecture decision persisted as an immutable journal event.
//!
//! [`ArchitectureDecision`] records the choice, the reason, every alternative,
//! the sources, the rejected options, and the residual risk. It also pins the
//! policy version and artifact digest that were in force at admission. The
//! store writes the journal event. This type does not. A later decision names
//! the earlier id in [`ArchitectureDecision::supersedes`] and leaves that
//! earlier payload unchanged. A later audit of this record is
//! [`crate::assess_convene_later`]. That audit proposes the successor. It does
//! not edit this value.
//!
//! This is not the thin journal [`crate::DecisionRecord`] and it is not the
//! council [`crate::DecisionIntake`]. The record has no field for private
//! reasoning. [`ArchitectureDecision::validate`] checks the shape of a new
//! admission. It does not decide whether the predecessor exists or whether
//! that policy version is active. Those checks belong to the store.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Alternative, AlternativeId, DecisionEvidence, DecisionEvidenceId, DecisionId, EvidenceKind,
    RootTaskId, SchemaVersion, Sha256Digest,
};

/// An option that was considered and not chosen, with the public reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedOption {
    pub alternative: AlternativeId,
    pub reason: String,
}

/// Risk that remains after the choice. It is not a confidence score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResidualRisk {
    pub statement: String,
}

/// One material choice and the policy under which it was made.
///
/// Field order is the v1 journal contract. Readers audit this payload after
/// later policy activations and later code changes. They do not recompute it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureDecision {
    pub schema_version: SchemaVersion,
    pub id: DecisionId,
    pub root_task_id: RootTaskId,
    /// Policy version that was active when this choice was admitted.
    pub policy_version: NonZeroU32,
    /// Digest of that policy artifact. A later artifact at this version does
    /// not satisfy an audit of this record.
    pub policy_digest: Sha256Digest,
    pub chosen: AlternativeId,
    pub reason: String,
    pub alternatives: Vec<Alternative>,
    pub sources: Vec<DecisionEvidence>,
    pub rejected: Vec<RejectedOption>,
    pub residual_risk: ResidualRisk,
    /// Earlier decision this choice replaces. That record is not edited.
    pub supersedes: Option<DecisionId>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ArchitectureDecisionError {
    #[error("architecture decision schema {0:?} is unsupported")]
    UnsupportedSchema(SchemaVersion),
    #[error("architecture decision reason is blank")]
    BlankReason,
    #[error("an architecture decision needs at least two alternatives")]
    TooFewAlternatives,
    #[error("alternative {0} is listed more than once")]
    DuplicateAlternative(AlternativeId),
    #[error("alternative {0} has a blank name or summary")]
    BlankAlternative(AlternativeId),
    #[error("alternative name {0:?} is repeated")]
    DuplicateAlternativeName(String),
    #[error("chosen alternative {0} is not under consideration")]
    UnknownChoice(AlternativeId),
    #[error("chosen alternative {0} is also rejected")]
    RejectedChoice(AlternativeId),
    #[error("rejected alternative {0} is not under consideration")]
    UnknownRejected(AlternativeId),
    #[error("rejected alternative {0} is listed more than once")]
    DuplicateRejected(AlternativeId),
    #[error("rejected alternative {0} has a blank reason")]
    BlankRejectedReason(AlternativeId),
    #[error("alternative {0} has no rejection reason")]
    MissingRejected(AlternativeId),
    #[error("architecture decision cites no source")]
    MissingSources,
    #[error("source {0} is listed more than once")]
    DuplicateSource(DecisionEvidenceId),
    #[error("source {0} is blank")]
    BlankSource(DecisionEvidenceId),
    #[error("source {0} has an invalid excerpt")]
    InvalidExcerpt(DecisionEvidenceId),
    #[error("residual risk is blank")]
    BlankResidualRisk,
    #[error("architecture decision {0} supersedes itself")]
    SupersedesSelf(DecisionId),
}

impl ArchitectureDecision {
    /// Check a new admission. The store still has to pin an active policy and
    /// an existing predecessor. Those facts are not on this value.
    pub fn validate(&self) -> Result<(), ArchitectureDecisionError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(ArchitectureDecisionError::UnsupportedSchema(
                self.schema_version,
            ));
        }
        if blank(&self.reason) {
            return Err(ArchitectureDecisionError::BlankReason);
        }
        let alternatives = validate_alternatives(&self.alternatives)?;
        if !alternatives.contains(&self.chosen) {
            return Err(ArchitectureDecisionError::UnknownChoice(self.chosen));
        }
        validate_rejected(&self.rejected, &alternatives, self.chosen)?;
        validate_sources(&self.sources)?;
        if blank(&self.residual_risk.statement) {
            return Err(ArchitectureDecisionError::BlankResidualRisk);
        }
        if self.supersedes == Some(self.id) {
            return Err(ArchitectureDecisionError::SupersedesSelf(self.id));
        }
        Ok(())
    }
}

fn validate_alternatives(
    alternatives: &[Alternative],
) -> Result<BTreeSet<AlternativeId>, ArchitectureDecisionError> {
    if alternatives.len() < 2 {
        return Err(ArchitectureDecisionError::TooFewAlternatives);
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for alternative in alternatives {
        if !ids.insert(alternative.id) {
            return Err(ArchitectureDecisionError::DuplicateAlternative(
                alternative.id,
            ));
        }
        if blank(&alternative.name) || blank(&alternative.summary) {
            return Err(ArchitectureDecisionError::BlankAlternative(alternative.id));
        }
        if !names.insert(alternative.name.as_str()) {
            return Err(ArchitectureDecisionError::DuplicateAlternativeName(
                alternative.name.clone(),
            ));
        }
    }
    Ok(ids)
}

fn validate_rejected(
    rejected: &[RejectedOption],
    alternatives: &BTreeSet<AlternativeId>,
    chosen: AlternativeId,
) -> Result<(), ArchitectureDecisionError> {
    let mut seen = BTreeSet::new();
    for option in rejected {
        if option.alternative == chosen {
            return Err(ArchitectureDecisionError::RejectedChoice(chosen));
        }
        if !alternatives.contains(&option.alternative) {
            return Err(ArchitectureDecisionError::UnknownRejected(
                option.alternative,
            ));
        }
        if !seen.insert(option.alternative) {
            return Err(ArchitectureDecisionError::DuplicateRejected(
                option.alternative,
            ));
        }
        if blank(&option.reason) {
            return Err(ArchitectureDecisionError::BlankRejectedReason(
                option.alternative,
            ));
        }
    }
    for id in alternatives {
        if *id != chosen && !seen.contains(id) {
            return Err(ArchitectureDecisionError::MissingRejected(*id));
        }
    }
    Ok(())
}

fn validate_sources(sources: &[DecisionEvidence]) -> Result<(), ArchitectureDecisionError> {
    if sources.is_empty() {
        return Err(ArchitectureDecisionError::MissingSources);
    }
    let mut ids = BTreeSet::new();
    for source in sources {
        if !ids.insert(source.id) {
            return Err(ArchitectureDecisionError::DuplicateSource(source.id));
        }
        validate_source(source)?;
    }
    Ok(())
}

fn validate_source(source: &DecisionEvidence) -> Result<(), ArchitectureDecisionError> {
    if blank(&source.claim) {
        return Err(ArchitectureDecisionError::BlankSource(source.id));
    }
    let valid = match &source.source {
        EvidenceKind::PrimarySource { locator, .. } => !blank(locator),
        EvidenceKind::CommitOrVersion { revision } => !blank(revision),
        EvidenceKind::QuotedExcerpt {
            locator,
            start,
            end,
            quote,
        } => {
            if end < start {
                return Err(ArchitectureDecisionError::InvalidExcerpt(source.id));
            }
            !blank(locator) && !blank(quote)
        }
        EvidenceKind::ArtifactDigest { .. } => true,
        EvidenceKind::Benchmark { name, .. } => !blank(name),
    };
    if valid {
        Ok(())
    } else {
        Err(ArchitectureDecisionError::BlankSource(source.id))
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
