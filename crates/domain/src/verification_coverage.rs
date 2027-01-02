//! Coverage trace for one root.
//!
//! [`judge_coverage_trace`] rebuilds requirement → criterion → verifier →
//! exact evidence and assigns the final status. A stored status is not an
//! input. The request lists the requirements that must be covered. Each
//! requirement names the exact source bytes that state it. Each criterion
//! cites one of those requirements. Each verifier is the command for one
//! criterion.
//!
//! A requirement is covered only when every criterion that cites it is
//! covered, and it has at least one. A criterion is covered only when its
//! evidence reproduces that requirement's source, the verifier's command, and
//! an artifact, bound together at the request revision, and the command
//! exited 0. The report row then carries that source, command, and artifact
//! link. Paths and command tokens are trimmed. Source bytes and artifact
//! bytes stay exact, so a trailing newline is a different source.
//!
//! A missing criterion, verifier, or evidence row is a coverage gap. A model
//! claim, an unchecked pass, and a manual note are gaps. Tampered hashes, a
//! stale revision, and an evidence digest that does not match the captured
//! bytes are gaps and carry no link. A source or command that does not match
//! its pin is a gap; only the parts that did reproduce are linked. A non-zero
//! exit keeps the full link and is a failure, not coverage. Any gap or
//! failure blocks the root. A covered sibling does not close it.
//!
//! The report does not copy requirement text, source bytes, artifact bytes,
//! or notes. This module does not open files or run commands. Acceptance
//! assertions are [`crate::judge_acceptance`]. Command planning is
//! [`crate::judge_verification_run`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AcceptanceCriterionId, RootTaskId, SchemaVersion, Sha256Digest, content_sha256};

/// Where the requirement text is pinned.
///
/// `bytes` are exact. `path` is trimmed. The line span is 1-based and inclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementSource {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub bytes: String,
}

/// One requirement the root must cover.
///
/// `id` is a slug. The trimmed statement must occur in `source.bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRequirement {
    pub id: String,
    pub statement: String,
    pub source: RequirementSource,
}

/// One criterion that cites a requirement in the same request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageCriterion {
    pub criterion_id: AcceptanceCriterionId,
    pub requirement_id: String,
    pub statement: String,
}

/// The command that verifies one criterion.
///
/// `program` is one executable, not a shell line. Arguments keep their order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageVerifier {
    pub id: String,
    pub criterion_id: AcceptanceCriterionId,
    pub program: String,
    pub args: Vec<String>,
}

/// Request the trace is judged from. There is no field for a stored status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageTraceRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub requirements: Vec<CoverageRequirement>,
    pub criteria: Vec<CoverageCriterion>,
    pub verifiers: Vec<CoverageVerifier>,
}

/// Exact source, command, and artifact bytes offered for one criterion.
///
/// Claimed hashes must match these bytes. `evidence` is [`bind_coverage_evidence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactEvidence {
    pub source_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub source_bytes: String,
    pub program: String,
    pub args: Vec<String>,
    pub artifact_path: String,
    pub artifact_bytes: String,
    pub exit_code: i32,
    pub claimed_source_sha256: Sha256Digest,
    pub claimed_command_sha256: Sha256Digest,
    pub claimed_artifact_sha256: Sha256Digest,
    pub evidence: Sha256Digest,
}

/// Proof offered for one criterion.
///
/// A model claim, an unchecked pass, and a manual note do not cover it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoverageProof {
    ModelClaim {},
    UncheckedPass {},
    ManualNote { note: String },
    Exact { capture: Box<ExactEvidence> },
}

/// One captured proof for a criterion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageEvidence {
    pub criterion_id: AcceptanceCriterionId,
    pub verifier_id: String,
    pub observed_revision: String,
    pub proof: CoverageProof,
}

/// Captured proof for the request's revision. There is no stored status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub evidence: Vec<CoverageEvidence>,
}

/// Bytes that [`bind_coverage_evidence`] hashes.
///
/// Source bytes and artifact bytes are exact. Revision, ids, paths, the
/// program, and arguments are trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageBind {
    pub revision: String,
    pub requirement_id: String,
    pub criterion_id: AcceptanceCriterionId,
    pub verifier_id: String,
    pub source_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub source_bytes: String,
    pub program: String,
    pub args: Vec<String>,
    pub artifact_path: String,
    pub artifact_bytes: String,
    pub exit_code: i32,
}

/// Why the chain does not cover the row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapReason {
    MissingCriterion,
    MissingVerifier,
    MissingEvidence,
    ModelClaim,
    UncheckedPass,
    ManualNote,
    Tampered,
    StaleRevision,
    UnboundEvidence,
    SourceMismatch,
    CommandMismatch,
}

/// Final status of one requirement or criterion.
///
/// Only [`Self::Covered`] is coverage. [`Self::Failed`] means the link
/// reproduced and the verifier exited non-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TraceStatus {
    Covered {},
    Failed {},
    Gap { reason: GapReason },
}

impl TraceStatus {
    pub const fn is_covered(self) -> bool {
        matches!(self, Self::Covered {})
    }

    pub const fn blocks_completion(self) -> bool {
        !self.is_covered()
    }
}

/// Reproducible location of the requirement source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLink {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub revision: String,
    pub sha256: Sha256Digest,
}

/// Reproducible verifier command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandLink {
    pub program: String,
    pub args: Vec<String>,
    pub sha256: Sha256Digest,
}

/// Reproducible evidence artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactLink {
    pub path: String,
    pub sha256: Sha256Digest,
}

/// One criterion in the trace, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionTrace {
    pub criterion_id: AcceptanceCriterionId,
    pub requirement_id: String,
    pub verifier_id: Option<String>,
    pub source: Option<SourceLink>,
    pub command: Option<CommandLink>,
    pub artifact: Option<ArtifactLink>,
    pub status: TraceStatus,
}

/// One requirement in the trace, in request order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementTrace {
    pub requirement_id: String,
    /// Criteria that cite this requirement, in request order.
    pub criterion_ids: Vec<AcceptanceCriterionId>,
    pub status: TraceStatus,
}

/// Whether every requirement and every criterion is covered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageCompletion {
    Accepted,
    Blocked,
}

impl CoverageCompletion {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Verdict derived again from the request and the captured evidence.
///
/// There is no field for private reasoning. Source bytes, artifact bytes, and
/// notes stay in the submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageTraceReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub requirements: Vec<RequirementTrace>,
    pub criteria: Vec<CriterionTrace>,
    pub completion: CoverageCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CoverageError {
    #[error("unsupported coverage schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("coverage revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("coverage trace has no requirements")]
    EmptyRequirements,
    #[error("requirement id {0:?} is blank or not a slug")]
    InvalidRequirementId(String),
    #[error("duplicate requirement {0}")]
    DuplicateRequirement(String),
    #[error("requirement {0} has a blank statement")]
    BlankStatement(String),
    #[error("requirement {0} is not present in its source")]
    StatementNotInSource(String),
    #[error("requirement {0} has empty source bytes")]
    EmptySource(String),
    #[error("source span {start}..{end} is not a line range")]
    InvalidSpan { start: u32, end: u32 },
    #[error("source path is blank")]
    BlankSourcePath,
    #[error("duplicate coverage criterion {0}")]
    DuplicateCriterion(AcceptanceCriterionId),
    #[error("criterion {criterion} cites unknown requirement {requirement}")]
    UnknownRequirement {
        criterion: AcceptanceCriterionId,
        requirement: String,
    },
    #[error("criterion {0} has a blank statement")]
    BlankCriterionStatement(AcceptanceCriterionId),
    #[error("verifier id {0:?} is blank or not a slug")]
    InvalidVerifierId(String),
    #[error("duplicate verifier {0}")]
    DuplicateVerifier(String),
    #[error("criterion {0} has more than one verifier")]
    DuplicateVerifierForCriterion(AcceptanceCriterionId),
    #[error("verifier cites unknown criterion {0}")]
    UnknownCriterion(AcceptanceCriterionId),
    #[error("verifier command is blank")]
    BlankCommand,
    #[error("verifier command has a blank argument")]
    BlankArgument,
    #[error("evidence cites unknown criterion {0}")]
    UnknownEvidence(AcceptanceCriterionId),
    #[error("criterion {0} was evidenced more than once")]
    DuplicateEvidence(AcceptanceCriterionId),
    #[error("criterion {0} has evidence but no verifier")]
    UnexpectedEvidence(AcceptanceCriterionId),
    #[error("criterion {criterion} cites unknown verifier {verifier}")]
    UnknownVerifier {
        criterion: AcceptanceCriterionId,
        verifier: String,
    },
    #[error("criterion {criterion} evidence verifier {verifier} does not match its verifier")]
    VerifierMismatch {
        criterion: AcceptanceCriterionId,
        verifier: String,
    },
    #[error("artifact path is blank")]
    BlankArtifactPath,
    #[error("failed to serialize canonical verification coverage evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of a verifier command.
///
/// The program and each argument are trimmed. A blank token is rejected.
/// Field order of the canonical command is part of the digest.
pub fn command_sha256(program: &str, args: &[String]) -> Result<Sha256Digest, CoverageError> {
    let (program, args) = normalize_command(program, args)?;
    digest_canon(&CommandCanon {
        program: &program,
        args: &args,
    })
}

/// SHA-256 of one coverage link at this revision.
///
/// Source bytes and artifact bytes are hashed exactly. Revision, ids, paths,
/// the program, and arguments are trimmed. A different requirement, criterion,
/// command, span, artifact, or exit code does not verify against the previous
/// digest.
pub fn bind_coverage_evidence(input: &CoverageBind) -> Result<Sha256Digest, CoverageError> {
    let linked = linked_parts(input)?;
    digest_canon(&CoverageCanon {
        revision: &linked.revision,
        requirement_id: &linked.requirement_id,
        criterion_id: input.criterion_id,
        verifier_id: &linked.verifier_id,
        source_path: &linked.source_path,
        start_line: input.start_line,
        end_line: input.end_line,
        source_sha256: linked.source_sha256,
        program: &linked.program,
        args: &linked.args,
        command_sha256: linked.command_sha256,
        artifact_path: &linked.artifact_path,
        artifact_sha256: linked.artifact_sha256,
        exit_code: input.exit_code,
    })
}

/// Judge the coverage chain from `request` again.
///
/// A stored verdict is not an input. A gap or a failed verifier blocks the
/// root. Covered evidence does not cover a sibling requirement or criterion.
pub fn judge_coverage_trace(
    request: &CoverageTraceRequest,
    submission: &CoverageSubmission,
) -> Result<CoverageTraceReport, CoverageError> {
    let normalized = normalize_request(request)?;
    if submission.schema_version != SchemaVersion::V1 {
        return Err(CoverageError::UnsupportedSchema(submission.schema_version));
    }
    if submission.root_task_id != normalized.root_task_id {
        return Err(CoverageError::RootMismatch {
            request: normalized.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let submitted = required_text(&submission.revision).ok_or(CoverageError::BlankRevision)?;
    if submitted != normalized.revision {
        return Err(CoverageError::RevisionMismatch {
            request: normalized.revision,
            submission: submitted,
        });
    }
    let evidence = index_evidence(&normalized, &submission.evidence)?;
    let mut criteria = Vec::with_capacity(normalized.criteria.len());
    for criterion in &normalized.criteria {
        let proof = evidence.get(&criterion.id).copied();
        criteria.push(judge_criterion(&normalized, criterion, proof)?);
    }
    let requirements = normalized
        .requirements
        .iter()
        .map(|requirement| requirement_trace(requirement, &criteria))
        .collect::<Vec<_>>();
    let completion = completion_of(&requirements, &criteria);
    Ok(CoverageTraceReport {
        root_task_id: normalized.root_task_id,
        revision: normalized.revision,
        requirements,
        criteria,
        completion,
    })
}

struct PinnedSource {
    path: String,
    start_line: u32,
    end_line: u32,
    bytes: String,
    sha256: Sha256Digest,
}

struct NormalizedRequirement {
    id: String,
    source: PinnedSource,
    criteria: Vec<usize>,
}

struct NormalizedVerifier {
    id: String,
    program: String,
    args: Vec<String>,
    command_sha256: Sha256Digest,
}

struct NormalizedCriterion {
    id: AcceptanceCriterionId,
    requirement_index: usize,
    verifier: Option<NormalizedVerifier>,
}

struct NormalizedRequest {
    root_task_id: RootTaskId,
    revision: String,
    requirements: Vec<NormalizedRequirement>,
    criteria: Vec<NormalizedCriterion>,
    verifier_ids: BTreeSet<String>,
}

struct LinkedParts {
    revision: String,
    requirement_id: String,
    verifier_id: String,
    source_path: String,
    source_sha256: Sha256Digest,
    program: String,
    args: Vec<String>,
    command_sha256: Sha256Digest,
    artifact_path: String,
    artifact_sha256: Sha256Digest,
}

struct NormalizedExact {
    source_path: String,
    start_line: u32,
    end_line: u32,
    source_bytes: String,
    source_sha256: Sha256Digest,
    program: String,
    args: Vec<String>,
    command_sha256: Sha256Digest,
    artifact_path: String,
    artifact_bytes: String,
    artifact_sha256: Sha256Digest,
    exit_code: i32,
    claimed_source_sha256: Sha256Digest,
    claimed_command_sha256: Sha256Digest,
    claimed_artifact_sha256: Sha256Digest,
    evidence: Sha256Digest,
}

fn normalize_request(request: &CoverageTraceRequest) -> Result<NormalizedRequest, CoverageError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(CoverageError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(CoverageError::BlankRevision)?;
    let (mut requirements, requirement_index) = normalize_requirements(&request.requirements)?;
    let mut criteria = normalize_criteria(&request.criteria, &requirement_index)?;
    let verifier_ids = attach_verifiers(&request.verifiers, &mut criteria)?;
    for (index, criterion) in criteria.iter().enumerate() {
        requirements[criterion.requirement_index]
            .criteria
            .push(index);
    }
    Ok(NormalizedRequest {
        root_task_id: request.root_task_id,
        revision,
        requirements,
        criteria,
        verifier_ids,
    })
}

fn normalize_requirements(
    requirements: &[CoverageRequirement],
) -> Result<(Vec<NormalizedRequirement>, BTreeMap<String, usize>), CoverageError> {
    if requirements.is_empty() {
        return Err(CoverageError::EmptyRequirements);
    }
    let mut normalized = Vec::with_capacity(requirements.len());
    let mut index = BTreeMap::new();
    for requirement in requirements {
        let id = slug(&requirement.id).ok_or_else(|| {
            CoverageError::InvalidRequirementId(requirement.id.trim().to_string())
        })?;
        if index.insert(id.clone(), normalized.len()).is_some() {
            return Err(CoverageError::DuplicateRequirement(id));
        }
        let statement = required_text(&requirement.statement)
            .ok_or_else(|| CoverageError::BlankStatement(id.clone()))?;
        let source = pin_source(&id, &statement, &requirement.source)?;
        normalized.push(NormalizedRequirement {
            id,
            source,
            criteria: Vec::new(),
        });
    }
    Ok((normalized, index))
}

fn pin_source(
    requirement_id: &str,
    statement: &str,
    source: &RequirementSource,
) -> Result<PinnedSource, CoverageError> {
    let path = required_text(&source.path).ok_or(CoverageError::BlankSourcePath)?;
    require_span(source.start_line, source.end_line)?;
    if source.bytes.is_empty() {
        return Err(CoverageError::EmptySource(requirement_id.to_string()));
    }
    if !source.bytes.contains(statement) {
        return Err(CoverageError::StatementNotInSource(
            requirement_id.to_string(),
        ));
    }
    Ok(PinnedSource {
        path,
        start_line: source.start_line,
        end_line: source.end_line,
        sha256: content_sha256(source.bytes.as_bytes()),
        bytes: source.bytes.clone(),
    })
}

fn normalize_criteria(
    criteria: &[CoverageCriterion],
    requirements: &BTreeMap<String, usize>,
) -> Result<Vec<NormalizedCriterion>, CoverageError> {
    let mut normalized = Vec::with_capacity(criteria.len());
    let mut seen = BTreeSet::new();
    for criterion in criteria {
        if !seen.insert(criterion.criterion_id) {
            return Err(CoverageError::DuplicateCriterion(criterion.criterion_id));
        }
        if required_text(&criterion.statement).is_none() {
            return Err(CoverageError::BlankCriterionStatement(
                criterion.criterion_id,
            ));
        }
        let requirement_id =
            slug(&criterion.requirement_id).ok_or_else(|| CoverageError::UnknownRequirement {
                criterion: criterion.criterion_id,
                requirement: criterion.requirement_id.trim().to_string(),
            })?;
        let Some(&requirement_index) = requirements.get(&requirement_id) else {
            return Err(CoverageError::UnknownRequirement {
                criterion: criterion.criterion_id,
                requirement: requirement_id,
            });
        };
        normalized.push(NormalizedCriterion {
            id: criterion.criterion_id,
            requirement_index,
            verifier: None,
        });
    }
    Ok(normalized)
}

fn attach_verifiers(
    verifiers: &[CoverageVerifier],
    criteria: &mut [NormalizedCriterion],
) -> Result<BTreeSet<String>, CoverageError> {
    let mut positions = BTreeMap::new();
    for (index, criterion) in criteria.iter().enumerate() {
        positions.insert(criterion.id, index);
    }
    let mut ids = BTreeSet::new();
    for verifier in verifiers {
        let id = slug(&verifier.id)
            .ok_or_else(|| CoverageError::InvalidVerifierId(verifier.id.trim().to_string()))?;
        if !ids.insert(id.clone()) {
            return Err(CoverageError::DuplicateVerifier(id));
        }
        let Some(&index) = positions.get(&verifier.criterion_id) else {
            return Err(CoverageError::UnknownCriterion(verifier.criterion_id));
        };
        if criteria[index].verifier.is_some() {
            return Err(CoverageError::DuplicateVerifierForCriterion(
                verifier.criterion_id,
            ));
        }
        let (program, args) = normalize_command(&verifier.program, &verifier.args)?;
        let command_sha256 = digest_canon(&CommandCanon {
            program: &program,
            args: &args,
        });
        criteria[index].verifier = Some(NormalizedVerifier {
            id,
            program,
            args,
            command_sha256: command_sha256?,
        });
    }
    Ok(ids)
}

fn index_evidence<'a>(
    request: &NormalizedRequest,
    evidence: &'a [CoverageEvidence],
) -> Result<BTreeMap<AcceptanceCriterionId, &'a CoverageEvidence>, CoverageError> {
    let mut by_id = BTreeMap::new();
    let criteria = request
        .criteria
        .iter()
        .map(|criterion| (criterion.id, criterion))
        .collect::<BTreeMap<_, _>>();
    for row in evidence {
        let Some(criterion) = criteria.get(&row.criterion_id) else {
            return Err(CoverageError::UnknownEvidence(row.criterion_id));
        };
        if by_id.insert(row.criterion_id, row).is_some() {
            return Err(CoverageError::DuplicateEvidence(row.criterion_id));
        }
        let Some(verifier) = &criterion.verifier else {
            return Err(CoverageError::UnexpectedEvidence(row.criterion_id));
        };
        let verifier_id = slug(&row.verifier_id)
            .ok_or_else(|| CoverageError::InvalidVerifierId(row.verifier_id.trim().to_string()))?;
        if verifier.id != verifier_id {
            if request.verifier_ids.contains(&verifier_id) {
                return Err(CoverageError::VerifierMismatch {
                    criterion: row.criterion_id,
                    verifier: verifier_id,
                });
            }
            return Err(CoverageError::UnknownVerifier {
                criterion: row.criterion_id,
                verifier: verifier_id,
            });
        }
        if let CoverageProof::Exact { capture } = &row.proof {
            normalize_exact(capture)?;
        }
    }
    Ok(by_id)
}

fn judge_criterion(
    request: &NormalizedRequest,
    criterion: &NormalizedCriterion,
    evidence: Option<&CoverageEvidence>,
) -> Result<CriterionTrace, CoverageError> {
    let requirement = &request.requirements[criterion.requirement_index];
    let Some(verifier) = &criterion.verifier else {
        return Ok(gap_row(
            criterion,
            requirement,
            None,
            GapReason::MissingVerifier,
        ));
    };
    let Some(evidence) = evidence else {
        return Ok(gap_row(
            criterion,
            requirement,
            Some(verifier.id.clone()),
            GapReason::MissingEvidence,
        ));
    };
    match &evidence.proof {
        CoverageProof::ModelClaim {} => Ok(gap_row(
            criterion,
            requirement,
            Some(verifier.id.clone()),
            GapReason::ModelClaim,
        )),
        CoverageProof::UncheckedPass {} => Ok(gap_row(
            criterion,
            requirement,
            Some(verifier.id.clone()),
            GapReason::UncheckedPass,
        )),
        CoverageProof::ManualNote { .. } => Ok(gap_row(
            criterion,
            requirement,
            Some(verifier.id.clone()),
            GapReason::ManualNote,
        )),
        CoverageProof::Exact { capture } => judge_exact(
            criterion,
            requirement,
            verifier,
            &evidence.observed_revision,
            capture,
            &request.revision,
        ),
    }
}

fn judge_exact(
    criterion: &NormalizedCriterion,
    requirement: &NormalizedRequirement,
    verifier: &NormalizedVerifier,
    observed_revision: &str,
    capture: &ExactEvidence,
    revision: &str,
) -> Result<CriterionTrace, CoverageError> {
    let exact = normalize_exact(capture)?;
    let verifier_id = Some(verifier.id.clone());
    if hashes_tampered(&exact) {
        return Ok(gap_row(
            criterion,
            requirement,
            verifier_id,
            GapReason::Tampered,
        ));
    }
    if observed_revision.trim() != revision {
        return Ok(gap_row(
            criterion,
            requirement,
            verifier_id,
            GapReason::StaleRevision,
        ));
    }
    let bound = bind_coverage_evidence(&CoverageBind {
        revision: revision.to_string(),
        requirement_id: requirement.id.clone(),
        criterion_id: criterion.id,
        verifier_id: verifier.id.clone(),
        source_path: exact.source_path.clone(),
        start_line: exact.start_line,
        end_line: exact.end_line,
        source_bytes: exact.source_bytes.clone(),
        program: exact.program.clone(),
        args: exact.args.clone(),
        artifact_path: exact.artifact_path.clone(),
        artifact_bytes: exact.artifact_bytes.clone(),
        exit_code: exact.exit_code,
    })?;
    if exact.evidence != bound {
        return Ok(gap_row(
            criterion,
            requirement,
            verifier_id,
            GapReason::UnboundEvidence,
        ));
    }
    Ok(linked_row(
        criterion,
        requirement,
        verifier,
        &exact,
        revision,
    ))
}

fn hashes_tampered(exact: &NormalizedExact) -> bool {
    exact.claimed_source_sha256 != exact.source_sha256
        || exact.claimed_command_sha256 != exact.command_sha256
        || exact.claimed_artifact_sha256 != exact.artifact_sha256
}

fn linked_row(
    criterion: &NormalizedCriterion,
    requirement: &NormalizedRequirement,
    verifier: &NormalizedVerifier,
    exact: &NormalizedExact,
    revision: &str,
) -> CriterionTrace {
    let source_ok = exact.source_path == requirement.source.path
        && exact.start_line == requirement.source.start_line
        && exact.end_line == requirement.source.end_line
        && exact.source_bytes == requirement.source.bytes;
    let command_ok = exact.program == verifier.program && exact.args == verifier.args;
    let source = source_ok.then(|| SourceLink {
        path: requirement.source.path.clone(),
        start_line: requirement.source.start_line,
        end_line: requirement.source.end_line,
        revision: revision.to_string(),
        sha256: requirement.source.sha256,
    });
    let command = command_ok.then(|| CommandLink {
        program: verifier.program.clone(),
        args: verifier.args.clone(),
        sha256: verifier.command_sha256,
    });
    let artifact = Some(ArtifactLink {
        path: exact.artifact_path.clone(),
        sha256: exact.artifact_sha256,
    });
    let status = if !source_ok {
        TraceStatus::Gap {
            reason: GapReason::SourceMismatch,
        }
    } else if !command_ok {
        TraceStatus::Gap {
            reason: GapReason::CommandMismatch,
        }
    } else if exact.exit_code != 0 {
        TraceStatus::Failed {}
    } else {
        TraceStatus::Covered {}
    };
    CriterionTrace {
        criterion_id: criterion.id,
        requirement_id: requirement.id.clone(),
        verifier_id: Some(verifier.id.clone()),
        source,
        command,
        artifact,
        status,
    }
}

fn gap_row(
    criterion: &NormalizedCriterion,
    requirement: &NormalizedRequirement,
    verifier_id: Option<String>,
    reason: GapReason,
) -> CriterionTrace {
    CriterionTrace {
        criterion_id: criterion.id,
        requirement_id: requirement.id.clone(),
        verifier_id,
        source: None,
        command: None,
        artifact: None,
        status: TraceStatus::Gap { reason },
    }
}

fn normalize_exact(capture: &ExactEvidence) -> Result<NormalizedExact, CoverageError> {
    let source_path = required_text(&capture.source_path).ok_or(CoverageError::BlankSourcePath)?;
    require_span(capture.start_line, capture.end_line)?;
    let (program, args) = normalize_command(&capture.program, &capture.args)?;
    let artifact_path =
        required_text(&capture.artifact_path).ok_or(CoverageError::BlankArtifactPath)?;
    let command_sha256 = digest_canon(&CommandCanon {
        program: &program,
        args: &args,
    });
    Ok(NormalizedExact {
        source_path,
        start_line: capture.start_line,
        end_line: capture.end_line,
        source_sha256: content_sha256(capture.source_bytes.as_bytes()),
        source_bytes: capture.source_bytes.clone(),
        program,
        args,
        command_sha256: command_sha256?,
        artifact_path,
        artifact_sha256: content_sha256(capture.artifact_bytes.as_bytes()),
        artifact_bytes: capture.artifact_bytes.clone(),
        exit_code: capture.exit_code,
        claimed_source_sha256: capture.claimed_source_sha256,
        claimed_command_sha256: capture.claimed_command_sha256,
        claimed_artifact_sha256: capture.claimed_artifact_sha256,
        evidence: capture.evidence,
    })
}

fn requirement_trace(
    requirement: &NormalizedRequirement,
    criteria: &[CriterionTrace],
) -> RequirementTrace {
    let cited = requirement
        .criteria
        .iter()
        .map(|index| &criteria[*index])
        .collect::<Vec<_>>();
    let criterion_ids = cited.iter().map(|row| row.criterion_id).collect();
    RequirementTrace {
        requirement_id: requirement.id.clone(),
        criterion_ids,
        status: requirement_status(&cited),
    }
}

fn requirement_status(criteria: &[&CriterionTrace]) -> TraceStatus {
    if criteria.is_empty() {
        return TraceStatus::Gap {
            reason: GapReason::MissingCriterion,
        };
    }
    let mut failed = false;
    let mut gap = None;
    for criterion in criteria {
        match criterion.status {
            TraceStatus::Gap { reason } if gap.is_none() => gap = Some(reason),
            TraceStatus::Gap { .. } => {}
            TraceStatus::Failed {} => failed = true,
            TraceStatus::Covered {} => {}
        }
    }
    if let Some(reason) = gap {
        TraceStatus::Gap { reason }
    } else if failed {
        TraceStatus::Failed {}
    } else {
        TraceStatus::Covered {}
    }
}

fn completion_of(
    requirements: &[RequirementTrace],
    criteria: &[CriterionTrace],
) -> CoverageCompletion {
    let covered = requirements.iter().all(|row| row.status.is_covered())
        && criteria.iter().all(|row| row.status.is_covered());
    if covered {
        CoverageCompletion::Accepted
    } else {
        CoverageCompletion::Blocked
    }
}

fn linked_parts(input: &CoverageBind) -> Result<LinkedParts, CoverageError> {
    let revision = required_text(&input.revision).ok_or(CoverageError::BlankRevision)?;
    let requirement_id = slug(&input.requirement_id).ok_or_else(|| {
        CoverageError::InvalidRequirementId(input.requirement_id.trim().to_string())
    })?;
    let verifier_id = slug(&input.verifier_id)
        .ok_or_else(|| CoverageError::InvalidVerifierId(input.verifier_id.trim().to_string()))?;
    let source_path = required_text(&input.source_path).ok_or(CoverageError::BlankSourcePath)?;
    require_span(input.start_line, input.end_line)?;
    let (program, args) = normalize_command(&input.program, &input.args)?;
    let artifact_path =
        required_text(&input.artifact_path).ok_or(CoverageError::BlankArtifactPath)?;
    let command_sha256 = digest_canon(&CommandCanon {
        program: &program,
        args: &args,
    });
    Ok(LinkedParts {
        revision,
        requirement_id,
        verifier_id,
        source_path,
        source_sha256: content_sha256(input.source_bytes.as_bytes()),
        program,
        command_sha256: command_sha256?,
        args,
        artifact_path,
        artifact_sha256: content_sha256(input.artifact_bytes.as_bytes()),
    })
}

fn normalize_command(
    program: &str,
    args: &[String],
) -> Result<(String, Vec<String>), CoverageError> {
    let Some(program) = required_text(program) else {
        return Err(CoverageError::BlankCommand);
    };
    let mut normalized = Vec::with_capacity(args.len());
    for arg in args {
        let Some(arg) = required_text(arg) else {
            return Err(CoverageError::BlankArgument);
        };
        normalized.push(arg);
    }
    Ok((program, normalized))
}

fn require_span(start: u32, end: u32) -> Result<(), CoverageError> {
    if start == 0 || end < start {
        Err(CoverageError::InvalidSpan { start, end })
    } else {
        Ok(())
    }
}

fn slug(value: &str) -> Option<String> {
    let value = value.trim();
    let mut chars = value.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphanumeric()
        || value.ends_with('-')
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return None;
    }
    Some(value.to_string())
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn digest_canon(canon: &impl Serialize) -> Result<Sha256Digest, CoverageError> {
    crate::canon::canonical_sha256(canon)
        .map_err(|error| CoverageError::CanonicalSerialization(error.to_string()))
}

/// Field order is part of the command digest.
#[derive(Serialize)]
struct CommandCanon<'a> {
    program: &'a str,
    args: &'a [String],
}

/// Field order is part of the evidence digest.
#[derive(Serialize)]
struct CoverageCanon<'a> {
    revision: &'a str,
    requirement_id: &'a str,
    criterion_id: AcceptanceCriterionId,
    verifier_id: &'a str,
    source_path: &'a str,
    start_line: u32,
    end_line: u32,
    source_sha256: Sha256Digest,
    program: &'a str,
    args: &'a [String],
    command_sha256: Sha256Digest,
    artifact_path: &'a str,
    artifact_sha256: Sha256Digest,
    exit_code: i32,
}
