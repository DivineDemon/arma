//! High-level council output: a sourced answer, and no code writes unless the
//! objective authorized them.
//!
//! [`assess_council_output`] checks a question, architecture, or research
//! answer against the harness objective. The objective carries the output mode
//! and the [`CodeChangeGrant`]. The answer record has no grant field, so the
//! council cannot authorize its own writes.
//!
//! A successful answer names at least one citation that resolves to supplied
//! decision evidence, a supporting research citation, counterevidence, or an
//! artifact digest on those records. An uncertain research citation cannot
//! support the answer. [`crate::Confidence`] is recorded and is not proof.
//! [`CouncilOutputReport::admits_as_proof`] is always false, including for
//! [`crate::Confidence::High`].
//!
//! [`CodeChangeGrant::ReadOnly`] admits no workspace writes. Any proposed
//! write is [`CouncilOutputError::UnauthorizedWrite`] and is absent from the
//! report. [`CodeChangeGrant::Authorized`] admits only the proposed writes,
//! with blank, unsafe, and duplicate paths rejected. An admitted path is a
//! canonical workspace-relative path without absolute roots, `.` or `..`
//! components, empty components, backslashes, drive prefixes, or control
//! characters. This function does not apply those writes and does not write
//! the journal [`crate::DecisionRecord`].
//! Material ADR persistence is [`crate::ArchitectureDecision`]. The records
//! have no field for private
//! reasoning.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ChairCitation, Confidence, Counterevidence, CounterevidenceId, DecisionEvidence,
    DecisionEvidenceId, DecisionId, EvidenceKind, ResearchCitation, ResearchCitationId, RootTaskId,
    SchemaVersion, Sha256Digest,
};

/// What the high-level council was asked to produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilOutputMode {
    Question,
    Architecture,
    Research,
}

/// Whether the root objective permits workspace writes.
///
/// The harness sets this on [`CouncilObjective`]. It is not a field of
/// [`CouncilOutput`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeChangeGrant {
    /// Answer only. A proposed write is unauthorized.
    ReadOnly,
    /// The objective put code changes in scope.
    Authorized,
}

/// A workspace change the council proposes. It is not applied here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedWrite {
    pub path: String,
    pub kind: WriteKind,
    pub digest: Sha256Digest,
    pub byte_length: u64,
}

/// Kind of proposed workspace change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteKind {
    Create,
    Modify,
    Delete,
}

/// Harness objective for one high-level council answer.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilObjective {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub decision_id: DecisionId,
    pub mode: CouncilOutputMode,
    /// Public objective text. Not a reasoning transcript.
    pub objective: String,
    pub code_changes: CodeChangeGrant,
}

/// Draft answer and any writes the council wants applied.
///
/// There is no field for private reasoning and no field that grants writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilOutput {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub decision_id: DecisionId,
    pub mode: CouncilOutputMode,
    /// Public answer. Not a reasoning transcript.
    pub answer: String,
    /// Bound on the answer. It cannot satisfy a missing citation.
    pub confidence: Confidence,
    pub citations: Vec<ChairCitation>,
    pub evidence: Vec<DecisionEvidence>,
    pub research: Vec<ResearchCitation>,
    pub counterevidence: Vec<Counterevidence>,
    pub proposed_writes: Vec<ProposedWrite>,
}

/// Validated high-level answer. Confidence does not prove it.
///
/// [`Self::admitted_writes`] is the only set a caller may apply. It is empty
/// when the objective is [`CodeChangeGrant::ReadOnly`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilOutputReport {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub decision_id: DecisionId,
    pub mode: CouncilOutputMode,
    pub objective: String,
    pub answer: String,
    pub confidence: Confidence,
    /// Always false. [`Confidence`] does not prove the answer.
    pub admits_as_proof: bool,
    pub citations: Vec<ChairCitation>,
    pub code_changes: CodeChangeGrant,
    pub admitted_writes: Vec<ProposedWrite>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CouncilOutputError {
    #[error("unsupported council output schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("answer decision {answer} does not match objective decision {objective}")]
    DecisionMismatch {
        objective: DecisionId,
        answer: DecisionId,
    },
    #[error("answer task {answer} does not match objective task {objective}")]
    TaskMismatch {
        objective: RootTaskId,
        answer: RootTaskId,
    },
    #[error("answer mode {answer:?} does not match objective mode {objective:?}")]
    ModeMismatch {
        objective: CouncilOutputMode,
        answer: CouncilOutputMode,
    },
    #[error("council objective is blank")]
    BlankObjective,
    #[error("council answer is blank")]
    BlankAnswer,
    #[error("evidence {0} is listed more than once")]
    DuplicateEvidence(DecisionEvidenceId),
    #[error("evidence {0} has a blank claim")]
    BlankEvidenceClaim(DecisionEvidenceId),
    #[error("research citation {0} is listed more than once")]
    DuplicateResearchCitation(ResearchCitationId),
    #[error("research citation {0} has a blank locator or claim")]
    BlankResearchCitation(ResearchCitationId),
    #[error("counterevidence {0} is listed more than once")]
    DuplicateCounterevidence(CounterevidenceId),
    #[error("counterevidence {0} has a blank statement or locator")]
    BlankCounterevidence(CounterevidenceId),
    #[error("answer cites no source")]
    MissingCitations,
    #[error("citation is listed more than once")]
    DuplicateCitation,
    #[error("citation names unknown evidence {0}")]
    UnknownEvidence(DecisionEvidenceId),
    #[error("citation names unknown research citation {0}")]
    UnknownResearchCitation(ResearchCitationId),
    #[error("research citation {0} is uncertain and cannot support the answer")]
    ResearchCitationNotSupporting(ResearchCitationId),
    #[error("citation names unknown counterevidence {0}")]
    UnknownCounterevidence(CounterevidenceId),
    #[error("citation names artifact digest {digest:?} that is not on a supplied source")]
    UnknownArtifact { digest: Sha256Digest },
    #[error("read-only objective rejects write to {path}")]
    UnauthorizedWrite { path: String },
    #[error("proposed write path is blank")]
    BlankWritePath,
    #[error("proposed write path {0:?} is not a safe workspace-relative path")]
    InvalidWritePath(String),
    #[error("proposed write path {0} is listed more than once")]
    DuplicateWritePath(String),
}

struct Catalog {
    evidence: BTreeSet<DecisionEvidenceId>,
    research: BTreeMap<ResearchCitationId, bool>,
    counterevidence: BTreeSet<CounterevidenceId>,
    digests: HashSet<[u8; 32]>,
}

/// Validate a high-level council answer and the writes it may apply.
///
/// The same objective and output yield the same report. This does not write
/// files. Under [`CodeChangeGrant::ReadOnly`] the report's admitted writes
/// are empty, and a proposed write is an error rather than an applied change.
pub fn assess_council_output(
    objective: &CouncilObjective,
    output: &CouncilOutput,
) -> Result<CouncilOutputReport, CouncilOutputError> {
    if objective.schema_version != SchemaVersion::V1 {
        return Err(CouncilOutputError::UnsupportedSchema(
            objective.schema_version,
        ));
    }
    if output.schema_version != SchemaVersion::V1 {
        return Err(CouncilOutputError::UnsupportedSchema(output.schema_version));
    }
    if objective.decision_id != output.decision_id {
        return Err(CouncilOutputError::DecisionMismatch {
            objective: objective.decision_id,
            answer: output.decision_id,
        });
    }
    if objective.root_task_id != output.root_task_id {
        return Err(CouncilOutputError::TaskMismatch {
            objective: objective.root_task_id,
            answer: output.root_task_id,
        });
    }
    if objective.mode != output.mode {
        return Err(CouncilOutputError::ModeMismatch {
            objective: objective.mode,
            answer: output.mode,
        });
    }
    if blank(&objective.objective) {
        return Err(CouncilOutputError::BlankObjective);
    }
    if blank(&output.answer) {
        return Err(CouncilOutputError::BlankAnswer);
    }
    let catalog = validate_catalog(output)?;
    validate_citations(&output.citations, &catalog)?;
    let admitted_writes = validate_writes(objective.code_changes, &output.proposed_writes)?;

    Ok(CouncilOutputReport {
        schema_version: SchemaVersion::V1,
        root_task_id: objective.root_task_id,
        decision_id: objective.decision_id,
        mode: objective.mode,
        objective: objective.objective.trim().to_owned(),
        answer: output.answer.trim().to_owned(),
        confidence: output.confidence,
        admits_as_proof: false,
        citations: output.citations.clone(),
        code_changes: objective.code_changes,
        admitted_writes,
    })
}

fn validate_catalog(output: &CouncilOutput) -> Result<Catalog, CouncilOutputError> {
    let mut evidence = BTreeSet::new();
    let mut digests = HashSet::new();
    for item in &output.evidence {
        if !evidence.insert(item.id) {
            return Err(CouncilOutputError::DuplicateEvidence(item.id));
        }
        if blank(&item.claim) {
            return Err(CouncilOutputError::BlankEvidenceClaim(item.id));
        }
        if let Some(digest) = evidence_digest(&item.source) {
            digests.insert(digest.0);
        }
    }

    let mut research = BTreeMap::new();
    for citation in &output.research {
        let admits = citation.disposition.admits_as_proof();
        if research.insert(citation.id, admits).is_some() {
            return Err(CouncilOutputError::DuplicateResearchCitation(citation.id));
        }
        if blank(&citation.locator) || blank(&citation.claim) {
            return Err(CouncilOutputError::BlankResearchCitation(citation.id));
        }
        if admits && let Some(artifact) = &citation.artifact {
            digests.insert(artifact.digest.0);
        }
    }

    let mut counterevidence = BTreeSet::new();
    for item in &output.counterevidence {
        if !counterevidence.insert(item.id) {
            return Err(CouncilOutputError::DuplicateCounterevidence(item.id));
        }
        if blank(&item.statement) || blank(&item.source.locator) {
            return Err(CouncilOutputError::BlankCounterevidence(item.id));
        }
        if let Some(digest) = item.source.digest {
            digests.insert(digest.0);
        }
    }

    Ok(Catalog {
        evidence,
        research,
        counterevidence,
        digests,
    })
}

fn validate_citations(
    citations: &[ChairCitation],
    catalog: &Catalog,
) -> Result<(), CouncilOutputError> {
    if citations.is_empty() {
        return Err(CouncilOutputError::MissingCitations);
    }
    let mut seen = HashSet::new();
    for citation in citations {
        if !seen.insert(*citation) {
            return Err(CouncilOutputError::DuplicateCitation);
        }
        match *citation {
            ChairCitation::DecisionEvidence { id } => {
                if !catalog.evidence.contains(&id) {
                    return Err(CouncilOutputError::UnknownEvidence(id));
                }
            }
            ChairCitation::ResearchCitation { id } => match catalog.research.get(&id).copied() {
                None => return Err(CouncilOutputError::UnknownResearchCitation(id)),
                Some(false) => {
                    return Err(CouncilOutputError::ResearchCitationNotSupporting(id));
                }
                Some(true) => {}
            },
            ChairCitation::Counterevidence { id } => {
                if !catalog.counterevidence.contains(&id) {
                    return Err(CouncilOutputError::UnknownCounterevidence(id));
                }
            }
            ChairCitation::ArtifactDigest { digest } => {
                if !catalog.digests.contains(&digest.0) {
                    return Err(CouncilOutputError::UnknownArtifact { digest });
                }
            }
        }
    }
    Ok(())
}

fn validate_writes(
    grant: CodeChangeGrant,
    writes: &[ProposedWrite],
) -> Result<Vec<ProposedWrite>, CouncilOutputError> {
    if grant == CodeChangeGrant::ReadOnly {
        if let Some(write) = writes.first() {
            return Err(CouncilOutputError::UnauthorizedWrite {
                path: write.path.clone(),
            });
        }
        return Ok(Vec::new());
    }

    let mut seen = BTreeSet::new();
    let mut admitted = Vec::with_capacity(writes.len());
    for write in writes {
        let path = canonical_write_path(&write.path)?;
        if !seen.insert(path.to_lowercase()) {
            return Err(CouncilOutputError::DuplicateWritePath(path));
        }
        admitted.push(ProposedWrite {
            path,
            kind: write.kind,
            digest: write.digest,
            byte_length: write.byte_length,
        });
    }
    Ok(admitted)
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_windows_reserved_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn canonical_write_path(raw: &str) -> Result<String, CouncilOutputError> {
    let path = raw.trim();
    if path.is_empty() {
        return Err(CouncilOutputError::BlankWritePath);
    }
    // Reject any control/BiDi character, including NUL and newlines. Backslashes
    // and colons are rejected so Windows separators, drive prefixes, and
    // alternate data streams cannot change the meaning of a path.
    if path
        .chars()
        .any(|c| char::is_control(c) || is_bidi_control(c))
        || path.contains('\\')
        || path.contains(':')
        || path.starts_with('/')
    {
        return Err(CouncilOutputError::InvalidWritePath(raw.to_owned()));
    }
    for component in path.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.trim() != component
            || component.ends_with('.')
            || component.ends_with(' ')
            || is_windows_reserved_name(component)
        {
            return Err(CouncilOutputError::InvalidWritePath(raw.to_owned()));
        }
        let lower = component.to_lowercase();
        if lower == ".git" || lower == ".arma" || lower == ".env" || lower.starts_with(".env.") {
            return Err(CouncilOutputError::InvalidWritePath(raw.to_owned()));
        }
    }
    Ok(path.to_owned())
}

fn evidence_digest(source: &EvidenceKind) -> Option<Sha256Digest> {
    match source {
        EvidenceKind::ArtifactDigest { artifact } => Some(artifact.digest),
        EvidenceKind::Benchmark {
            artifact: Some(artifact),
            ..
        } => Some(artifact.digest),
        _ => None,
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
