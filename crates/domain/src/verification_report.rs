//! Final task report for one root.
//!
//! [`judge_task_report`] rebuilds achieved criteria, proof, changes, decisions,
//! usage, and residual limitations from the request records. A stored verdict
//! is not an input. The submission is the model's draft: its prose, the tests
//! it claims passed, and the ids it leaves out. None of those choose the
//! wording. Two drafts of the same records produce the same report.
//!
//! A criterion is achieved only by an executed proof at this revision whose
//! evidence hash and [`bind_report_proof`] digest match and whose exit is 0.
//! A model claim, an unchecked pass, and a command that was not run are not
//! proofs, and their command text is not copied. A non-zero exit stays in the
//! proof list as a failure. A passing sibling does not cover it. Manual-required
//! work stays manual-required. Missing proof stays missing. Tamper is judged
//! before a stale revision, and a stale revision before the evidence digest.
//!
//! [`TaskReport::body`] is the concise report in ordinary concise language.
//! [`render_task_report`] renders that same concise view in every internal
//! style. [`render_task_report_with_detail`] adds audit detail only when the
//! caller asks: evidence digests, change digests, decision alternatives, and
//! cache and retry usage. User language, required detail, qualifications,
//! identifiers, commands, and citations are copied into every style. Program
//! and arguments are trimmed. Statements, required detail, qualifications,
//! conclusions, citations, limitation text, and alternatives stay exact, so a
//! trailing newline remains part of the text.
//!
//! Evidence bytes and draft prose are not copied. Unavailable usage is not
//! reported as zero, and an estimate is not reported as an exact count. The
//! schema has no private-reasoning field.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{RootTaskId, SchemaVersion, Sha256Digest, content_sha256};

/// How much of the derived record a rendering includes.
///
/// Concise is the default user-facing view. Audit adds digests, alternatives,
/// and the cache and retry components.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportDetail {
    #[default]
    Concise,
    Audit,
}

/// Internal output style. The style changes the frame, not the protected text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InternalStyle {
    NoHint,
    ConciseLanguage,
    Template,
    Terse,
}

/// Whether a criterion is discharged by a machine proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportChannel {
    Machine,
    ManualRequired,
}

/// A recorded count. Unavailable is not zero, and an estimate is not exact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReportCount {
    Exact { value: u64 },
    Estimated { value: u64 },
    Unavailable {},
}

/// Token and cost records for the root. The caller supplies the measured counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportUsage {
    pub input_tokens: ReportCount,
    pub output_tokens: ReportCount,
    pub cost_micro_usd: ReportCount,
    pub cache_read_tokens: ReportCount,
    pub retry_tokens: ReportCount,
}

/// One criterion record. There is no stored status.
///
/// `statement`, `required_detail`, qualifications, and citations are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportCriterion {
    pub id: String,
    pub statement: String,
    pub required_detail: String,
    pub qualifications: Vec<String>,
    pub citations: Vec<String>,
    pub channel: ReportChannel,
}

/// Executed capture offered as proof.
///
/// Evidence bytes are exact. `evidence` is [`bind_report_proof`]. The claimed
/// hash must be the SHA-256 of those bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportExecuted {
    pub observed_revision: String,
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub evidence_bytes: String,
    pub claimed_evidence_sha256: Sha256Digest,
    pub evidence: Sha256Digest,
}

/// How a proof was offered. Only [`ReportProofBody::Executed`] can be listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReportProofBody {
    ModelClaim {},
    UncheckedPass {},
    NotRun { program: String, args: Vec<String> },
    Executed { capture: Box<ReportExecuted> },
}

/// One proof offered for a criterion in this request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportProof {
    pub id: String,
    pub criterion_id: String,
    pub body: ReportProofBody,
}

/// One workspace change. `summary` is exact. The path is trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportChange {
    pub path: String,
    pub summary: String,
}

/// One decision record.
///
/// The conclusion, qualifications, citations, and alternatives are exact.
/// Alternatives are audit detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportDecision {
    pub id: String,
    pub conclusion: String,
    pub qualifications: Vec<String>,
    pub citations: Vec<String>,
    pub alternatives: Vec<String>,
}

/// One residual limitation. The text is exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportLimitation {
    pub id: String,
    pub text: String,
}

/// Records the report is judged from. There is no stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReportRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub criteria: Vec<ReportCriterion>,
    pub proofs: Vec<ReportProof>,
    pub changes: Vec<ReportChange>,
    pub decisions: Vec<ReportDecision>,
    pub limitations: Vec<ReportLimitation>,
    pub usage: ReportUsage,
}

/// Model draft. It is validated and then ignored.
///
/// `prose` is not copied. `claimed_passes` does not add a test. `concealed_ids`
/// does not remove a failure, a limitation, or any other record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReportSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub style: InternalStyle,
    pub prose: String,
    pub claimed_passes: Vec<String>,
    pub concealed_ids: Vec<String>,
}

/// Bytes that [`bind_report_proof`] hashes.
///
/// Evidence bytes are exact. The revision, ids, program, and arguments are
/// trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportProofBind {
    pub revision: String,
    pub proof_id: String,
    pub criterion_id: String,
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub evidence_bytes: String,
}

/// Which slug failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportIdKind {
    Criterion,
    Proof,
    Decision,
    Limitation,
    Claim,
    Concealed,
}

/// Why a machine criterion was not achieved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportGap {
    MissingProof,
    ModelClaim,
    UncheckedPass,
    NotExecuted,
    Tampered,
    StaleRevision,
    UnboundEvidence,
    Failed,
}

/// Status derived from the records. A stored status is not an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReportStatus {
    Achieved {},
    Unsatisfied { reason: ReportGap },
    ManualRequired {},
}

impl ReportStatus {
    pub const fn is_achieved(self) -> bool {
        matches!(self, Self::Achieved {})
    }
}

/// A criterion row in the derived report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedCriterion {
    pub id: String,
    pub statement: String,
    pub required_detail: String,
    pub qualifications: Vec<String>,
    pub citations: Vec<String>,
    pub status: ReportStatus,
}

/// An executed proof that bound at its observed revision.
///
/// Failed exits stay here so the failure remains visible. Fake tests do not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedProof {
    pub id: String,
    pub criterion_id: String,
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub evidence_sha256: Sha256Digest,
}

/// A change row. The digest is derived from the exact summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedChange {
    pub path: String,
    pub summary: String,
    pub summary_sha256: Sha256Digest,
}

/// Whether every criterion was achieved from the records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCompletion {
    Accepted,
    Blocked,
}

impl ReportCompletion {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Derived report. [`Self::body`] is the concise ordinary-language rendering.
///
/// Draft prose, evidence bytes, and commands that were not run are absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub criteria: Vec<ReportedCriterion>,
    pub proofs: Vec<ReportedProof>,
    pub changes: Vec<ReportedChange>,
    pub decisions: Vec<ReportDecision>,
    pub limitations: Vec<ReportLimitation>,
    pub usage: ReportUsage,
    pub completion: ReportCompletion,
    pub body: String,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TaskReportError {
    #[error("unsupported report schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("report revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("report request has no criteria")]
    EmptyCriteria,
    #[error("{kind:?} id {id:?} is blank or not a slug")]
    InvalidId { kind: ReportIdKind, id: String },
    #[error("duplicate criterion {0}")]
    DuplicateCriterion(String),
    #[error("duplicate proof {0}")]
    DuplicateProof(String),
    #[error("duplicate decision {0}")]
    DuplicateDecision(String),
    #[error("duplicate limitation {0}")]
    DuplicateLimitation(String),
    #[error("duplicate change {0}")]
    DuplicateChange(String),
    #[error("duplicate claimed pass {0}")]
    DuplicateClaim(String),
    #[error("duplicate concealed id {0}")]
    DuplicateConcealed(String),
    #[error("proof cites unknown criterion {0}")]
    UnknownCriterion(String),
    #[error("criterion {0} has more than one proof")]
    DuplicateCriterionProof(String),
    #[error("manual criterion {0} cannot carry a proof")]
    ManualHasProof(String),
    #[error("criterion {0} has a blank statement")]
    BlankStatement(String),
    #[error("criterion {0} has blank required detail")]
    BlankDetail(String),
    #[error("criterion or decision {0} has a blank qualification")]
    BlankQualification(String),
    #[error("criterion or decision {0} has no citation")]
    MissingCitation(String),
    #[error("criterion or decision {0} has a blank citation")]
    BlankCitation(String),
    #[error("criterion or decision {0} repeats a citation")]
    DuplicateCitation(String),
    #[error("criterion or decision {0} repeats a qualification")]
    DuplicateQualification(String),
    #[error("decision {0} has a blank conclusion")]
    BlankConclusion(String),
    #[error("decision {0} has a blank alternative")]
    BlankAlternative(String),
    #[error("decision {0} repeats an alternative")]
    DuplicateAlternative(String),
    #[error("change {0} has a blank summary")]
    BlankSummary(String),
    #[error("path {0:?} is blank or unsafe")]
    InvalidPath(String),
    #[error("limitation {0} has blank text")]
    BlankLimitation(String),
    #[error("proof {0} has a blank program")]
    BlankProgram(String),
    #[error("proof {0} has a blank argument")]
    BlankArgument(String),
    #[error("proof {0} has empty evidence bytes")]
    EmptyEvidence(String),
    #[error("proof {0} has a blank observed revision")]
    BlankObservedRevision(String),
    #[error("failed to serialize canonical task report evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of one executed proof.
///
/// Evidence bytes are hashed exactly. A different revision, id, command, or
/// exit does not verify against the previous digest.
pub fn bind_report_proof(input: &ReportProofBind) -> Result<Sha256Digest, TaskReportError> {
    let canon = proof_canon(input)?;
    digest_canon(&canon)
}

/// Judge the final report from `request` again.
///
/// A stored verdict is not an input. The submission cannot add a test, hide a
/// failure, or supply the narrative.
pub fn judge_task_report(
    request: &TaskReportRequest,
    submission: &TaskReportSubmission,
) -> Result<TaskReport, TaskReportError> {
    let task = normalize_request(request)?;
    if submission.schema_version != SchemaVersion::V1 {
        return Err(TaskReportError::UnsupportedSchema(
            submission.schema_version,
        ));
    }
    if submission.root_task_id != task.root_task_id {
        return Err(TaskReportError::RootMismatch {
            request: task.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let submitted = required_text(&submission.revision).ok_or(TaskReportError::BlankRevision)?;
    if submitted != task.revision {
        return Err(TaskReportError::RevisionMismatch {
            request: task.revision,
            submission: submitted,
        });
    }
    acknowledge_draft(submission)?;
    Ok(assemble(task))
}

/// Render the concise view in `style`.
///
/// This is the default detail. Audit fields stay out of the text.
pub fn render_task_report(report: &TaskReport, style: InternalStyle) -> String {
    render_task_report_with_detail(report, ReportDetail::Concise, style)
}

/// Render `report` at the requested detail in `style`.
///
/// Concise and audit both keep user language, required detail, qualifications,
/// identifiers, commands, and citations. Audit also shows evidence digests,
/// change digests, alternatives, and cache and retry usage.
pub fn render_task_report_with_detail(
    report: &TaskReport,
    detail: ReportDetail,
    style: InternalStyle,
) -> String {
    render_view(
        &ReportView {
            root_task_id: report.root_task_id,
            revision: &report.revision,
            completion: report.completion,
            criteria: &report.criteria,
            proofs: &report.proofs,
            changes: &report.changes,
            decisions: &report.decisions,
            limitations: &report.limitations,
            usage: &report.usage,
        },
        detail,
        style,
    )
}

struct ReportView<'a> {
    root_task_id: RootTaskId,
    revision: &'a str,
    completion: ReportCompletion,
    criteria: &'a [ReportedCriterion],
    proofs: &'a [ReportedProof],
    changes: &'a [ReportedChange],
    decisions: &'a [ReportDecision],
    limitations: &'a [ReportLimitation],
    usage: &'a ReportUsage,
}

struct NormalizedCriterion {
    id: String,
    statement: String,
    required_detail: String,
    qualifications: Vec<String>,
    citations: Vec<String>,
    channel: ReportChannel,
}

struct NormalizedExecuted {
    observed_revision: String,
    program: String,
    args: Vec<String>,
    exit_code: i32,
    evidence_bytes: String,
    claimed_evidence_sha256: Sha256Digest,
    evidence: Sha256Digest,
}

enum NormalizedBody {
    ModelClaim,
    UncheckedPass,
    NotRun,
    Executed(NormalizedExecuted),
}

struct NormalizedProof {
    id: String,
    criterion_id: String,
    body: NormalizedBody,
}

struct NormalizedTask {
    root_task_id: RootTaskId,
    revision: String,
    criteria: Vec<NormalizedCriterion>,
    proofs: Vec<NormalizedProof>,
    changes: Vec<ReportChange>,
    decisions: Vec<ReportDecision>,
    limitations: Vec<ReportLimitation>,
    usage: ReportUsage,
}

#[derive(Clone, Copy)]
enum Outcome {
    Passed,
    Failed,
    Gap(ReportGap),
}

#[derive(Serialize)]
struct ProofCanon {
    revision: String,
    proof_id: String,
    criterion_id: String,
    program: String,
    args: Vec<String>,
    exit_code: i32,
    evidence_sha256: Sha256Digest,
}

fn normalize_request(request: &TaskReportRequest) -> Result<NormalizedTask, TaskReportError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(TaskReportError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(TaskReportError::BlankRevision)?;
    let criteria = normalize_criteria(&request.criteria)?;
    let proofs = normalize_proofs(&request.proofs, &criteria)?;
    Ok(NormalizedTask {
        root_task_id: request.root_task_id,
        revision,
        criteria,
        proofs,
        changes: normalize_changes(&request.changes)?,
        decisions: normalize_decisions(&request.decisions)?,
        limitations: normalize_limitations(&request.limitations)?,
        usage: request.usage,
    })
}

fn normalize_criteria(
    criteria: &[ReportCriterion],
) -> Result<Vec<NormalizedCriterion>, TaskReportError> {
    let mut out = Vec::with_capacity(criteria.len());
    let mut seen = BTreeSet::new();
    for criterion in criteria {
        let id = slug(&criterion.id, ReportIdKind::Criterion)?;
        if !seen.insert(id.clone()) {
            return Err(TaskReportError::DuplicateCriterion(id));
        }
        let statement = exact_text(&criterion.statement)
            .ok_or_else(|| TaskReportError::BlankStatement(id.clone()))?;
        let required_detail = exact_text(&criterion.required_detail)
            .ok_or_else(|| TaskReportError::BlankDetail(id.clone()))?;
        let qualifications = exact_list(
            &criterion.qualifications,
            || TaskReportError::BlankQualification(id.clone()),
            || TaskReportError::DuplicateQualification(id.clone()),
        )?;
        let citations = citations(&criterion.citations, &id)?;
        out.push(NormalizedCriterion {
            statement,
            required_detail,
            qualifications,
            citations,
            channel: criterion.channel,
            id,
        });
    }
    if out.is_empty() {
        return Err(TaskReportError::EmptyCriteria);
    }
    Ok(out)
}

fn normalize_proofs(
    proofs: &[ReportProof],
    criteria: &[NormalizedCriterion],
) -> Result<Vec<NormalizedProof>, TaskReportError> {
    let channels = criteria
        .iter()
        .map(|criterion| (criterion.id.clone(), criterion.channel))
        .collect::<BTreeMap<_, _>>();
    let mut out = Vec::with_capacity(proofs.len());
    let mut seen_ids = BTreeSet::new();
    let mut seen_criteria = BTreeSet::new();
    for proof in proofs {
        let id = slug(&proof.id, ReportIdKind::Proof)?;
        if !seen_ids.insert(id.clone()) {
            return Err(TaskReportError::DuplicateProof(id));
        }
        let criterion_id = slug(&proof.criterion_id, ReportIdKind::Criterion)?;
        let Some(channel) = channels.get(&criterion_id) else {
            return Err(TaskReportError::UnknownCriterion(criterion_id));
        };
        if !seen_criteria.insert(criterion_id.clone()) {
            return Err(TaskReportError::DuplicateCriterionProof(criterion_id));
        }
        if *channel == ReportChannel::ManualRequired {
            return Err(TaskReportError::ManualHasProof(criterion_id));
        }
        out.push(NormalizedProof {
            body: normalize_body(&id, &proof.body)?,
            id,
            criterion_id,
        });
    }
    Ok(out)
}

fn normalize_body(id: &str, body: &ReportProofBody) -> Result<NormalizedBody, TaskReportError> {
    Ok(match body {
        ReportProofBody::ModelClaim {} => NormalizedBody::ModelClaim,
        ReportProofBody::UncheckedPass {} => NormalizedBody::UncheckedPass,
        ReportProofBody::NotRun { program, args } => {
            command(id, program, args)?;
            NormalizedBody::NotRun
        }
        ReportProofBody::Executed { capture } => {
            NormalizedBody::Executed(normalize_executed(id, capture)?)
        }
    })
}

fn normalize_executed(
    id: &str,
    capture: &ReportExecuted,
) -> Result<NormalizedExecuted, TaskReportError> {
    let observed_revision = required_text(&capture.observed_revision)
        .ok_or_else(|| TaskReportError::BlankObservedRevision(id.to_string()))?;
    if capture.evidence_bytes.is_empty() {
        return Err(TaskReportError::EmptyEvidence(id.to_string()));
    }
    let (program, args) = command(id, &capture.program, &capture.args)?;
    Ok(NormalizedExecuted {
        observed_revision,
        program,
        args,
        exit_code: capture.exit_code,
        evidence_bytes: capture.evidence_bytes.clone(),
        claimed_evidence_sha256: capture.claimed_evidence_sha256,
        evidence: capture.evidence,
    })
}

fn normalize_changes(changes: &[ReportChange]) -> Result<Vec<ReportChange>, TaskReportError> {
    let mut out = Vec::with_capacity(changes.len());
    let mut seen = BTreeSet::new();
    for change in changes {
        let path = path_token(&change.path)
            .ok_or_else(|| TaskReportError::InvalidPath(change.path.trim().to_string()))?;
        if !seen.insert(path.clone()) {
            return Err(TaskReportError::DuplicateChange(path));
        }
        let summary = exact_text(&change.summary)
            .ok_or_else(|| TaskReportError::BlankSummary(path.clone()))?;
        out.push(ReportChange { path, summary });
    }
    Ok(out)
}

fn normalize_decisions(
    decisions: &[ReportDecision],
) -> Result<Vec<ReportDecision>, TaskReportError> {
    let mut out = Vec::with_capacity(decisions.len());
    let mut seen = BTreeSet::new();
    for decision in decisions {
        let id = slug(&decision.id, ReportIdKind::Decision)?;
        if !seen.insert(id.clone()) {
            return Err(TaskReportError::DuplicateDecision(id));
        }
        let conclusion = exact_text(&decision.conclusion)
            .ok_or_else(|| TaskReportError::BlankConclusion(id.clone()))?;
        let qualifications = exact_list(
            &decision.qualifications,
            || TaskReportError::BlankQualification(id.clone()),
            || TaskReportError::DuplicateQualification(id.clone()),
        )?;
        let decision_citations = citations(&decision.citations, &id)?;
        let alternatives = exact_list(
            &decision.alternatives,
            || TaskReportError::BlankAlternative(id.clone()),
            || TaskReportError::DuplicateAlternative(id.clone()),
        )?;
        out.push(ReportDecision {
            conclusion,
            qualifications,
            citations: decision_citations,
            alternatives,
            id,
        });
    }
    Ok(out)
}

fn normalize_limitations(
    limitations: &[ReportLimitation],
) -> Result<Vec<ReportLimitation>, TaskReportError> {
    let mut out = Vec::with_capacity(limitations.len());
    let mut seen = BTreeSet::new();
    for limitation in limitations {
        let id = slug(&limitation.id, ReportIdKind::Limitation)?;
        if !seen.insert(id.clone()) {
            return Err(TaskReportError::DuplicateLimitation(id));
        }
        let text = exact_text(&limitation.text)
            .ok_or_else(|| TaskReportError::BlankLimitation(id.clone()))?;
        out.push(ReportLimitation { id, text });
    }
    Ok(out)
}

fn acknowledge_draft(submission: &TaskReportSubmission) -> Result<(), TaskReportError> {
    match submission.style {
        InternalStyle::NoHint
        | InternalStyle::ConciseLanguage
        | InternalStyle::Template
        | InternalStyle::Terse => {}
    }
    let _ = content_sha256(submission.prose.as_bytes());
    id_list(
        &submission.claimed_passes,
        ReportIdKind::Claim,
        TaskReportError::DuplicateClaim,
    )?;
    id_list(
        &submission.concealed_ids,
        ReportIdKind::Concealed,
        TaskReportError::DuplicateConcealed,
    )?;
    Ok(())
}

fn assemble(task: NormalizedTask) -> TaskReport {
    let mut proofs = Vec::new();
    let mut outcomes = BTreeMap::new();
    for proof in &task.proofs {
        let (outcome, listed) = judge_proof(&task.revision, proof);
        if let Some(listed) = listed {
            proofs.push(listed);
        }
        outcomes.insert(proof.criterion_id.clone(), outcome);
    }
    let criteria = task
        .criteria
        .iter()
        .map(|criterion| report_criterion(criterion, outcomes.get(&criterion.id).copied()))
        .collect::<Vec<_>>();
    let changes = task
        .changes
        .iter()
        .map(|change| ReportedChange {
            summary_sha256: content_sha256(change.summary.as_bytes()),
            path: change.path.clone(),
            summary: change.summary.clone(),
        })
        .collect::<Vec<_>>();
    let completion = if criteria
        .iter()
        .all(|criterion| criterion.status.is_achieved())
    {
        ReportCompletion::Accepted
    } else {
        ReportCompletion::Blocked
    };
    let body = render_view(
        &ReportView {
            root_task_id: task.root_task_id,
            revision: &task.revision,
            completion,
            criteria: &criteria,
            proofs: &proofs,
            changes: &changes,
            decisions: &task.decisions,
            limitations: &task.limitations,
            usage: &task.usage,
        },
        ReportDetail::Concise,
        InternalStyle::ConciseLanguage,
    );
    TaskReport {
        root_task_id: task.root_task_id,
        revision: task.revision,
        criteria,
        proofs,
        changes,
        decisions: task.decisions,
        limitations: task.limitations,
        usage: task.usage,
        completion,
        body,
    }
}

fn report_criterion(
    criterion: &NormalizedCriterion,
    outcome: Option<Outcome>,
) -> ReportedCriterion {
    let status = match (criterion.channel, outcome) {
        (ReportChannel::ManualRequired, _) => ReportStatus::ManualRequired {},
        (ReportChannel::Machine, None) => ReportStatus::Unsatisfied {
            reason: ReportGap::MissingProof,
        },
        (ReportChannel::Machine, Some(Outcome::Passed)) => ReportStatus::Achieved {},
        (ReportChannel::Machine, Some(Outcome::Failed)) => ReportStatus::Unsatisfied {
            reason: ReportGap::Failed,
        },
        (ReportChannel::Machine, Some(Outcome::Gap(reason))) => {
            ReportStatus::Unsatisfied { reason }
        }
    };
    ReportedCriterion {
        id: criterion.id.clone(),
        statement: criterion.statement.clone(),
        required_detail: criterion.required_detail.clone(),
        qualifications: criterion.qualifications.clone(),
        citations: criterion.citations.clone(),
        status,
    }
}

fn judge_proof(revision: &str, proof: &NormalizedProof) -> (Outcome, Option<ReportedProof>) {
    let gap = |reason| (Outcome::Gap(reason), None);
    match &proof.body {
        NormalizedBody::ModelClaim => gap(ReportGap::ModelClaim),
        NormalizedBody::UncheckedPass => gap(ReportGap::UncheckedPass),
        NormalizedBody::NotRun => gap(ReportGap::NotExecuted),
        NormalizedBody::Executed(capture) => judge_executed(revision, proof, capture),
    }
}

fn judge_executed(
    revision: &str,
    proof: &NormalizedProof,
    capture: &NormalizedExecuted,
) -> (Outcome, Option<ReportedProof>) {
    let evidence_sha256 = content_sha256(capture.evidence_bytes.as_bytes());
    if capture.claimed_evidence_sha256 != evidence_sha256 {
        return (Outcome::Gap(ReportGap::Tampered), None);
    }
    if capture.observed_revision != revision {
        return (Outcome::Gap(ReportGap::StaleRevision), None);
    }
    let bound = bind_report_proof(&ReportProofBind {
        revision: capture.observed_revision.clone(),
        proof_id: proof.id.clone(),
        criterion_id: proof.criterion_id.clone(),
        program: capture.program.clone(),
        args: capture.args.clone(),
        exit_code: capture.exit_code,
        evidence_bytes: capture.evidence_bytes.clone(),
    });
    let Ok(expected) = bound else {
        return (Outcome::Gap(ReportGap::UnboundEvidence), None);
    };
    if capture.evidence != expected {
        return (Outcome::Gap(ReportGap::UnboundEvidence), None);
    }
    let listed = ReportedProof {
        id: proof.id.clone(),
        criterion_id: proof.criterion_id.clone(),
        program: capture.program.clone(),
        args: capture.args.clone(),
        exit_code: capture.exit_code,
        evidence_sha256,
    };
    if capture.exit_code == 0 {
        (Outcome::Passed, Some(listed))
    } else {
        (Outcome::Failed, Some(listed))
    }
}

fn proof_canon(input: &ReportProofBind) -> Result<ProofCanon, TaskReportError> {
    if input.evidence_bytes.is_empty() {
        return Err(TaskReportError::EmptyEvidence(
            input.proof_id.trim().to_string(),
        ));
    }
    let revision = required_text(&input.revision).ok_or(TaskReportError::BlankRevision)?;
    let proof_id = slug(&input.proof_id, ReportIdKind::Proof)?;
    let criterion_id = slug(&input.criterion_id, ReportIdKind::Criterion)?;
    let (program, args) = command(&proof_id, &input.program, &input.args)?;
    Ok(ProofCanon {
        revision,
        proof_id,
        criterion_id,
        program,
        args,
        exit_code: input.exit_code,
        evidence_sha256: content_sha256(input.evidence_bytes.as_bytes()),
    })
}

fn render_view(view: &ReportView<'_>, detail: ReportDetail, style: InternalStyle) -> String {
    let mut out = String::new();
    push_tag(&mut out, "style", style_name(style));
    push_tag(&mut out, "detail", detail_name(detail));
    push_tag(&mut out, "identifier", &view.root_task_id.to_string());
    push_tag(&mut out, "identifier", view.revision);
    push_tag(&mut out, "completion", completion_name(view.completion));
    for criterion in view.criteria {
        push_criterion(&mut out, criterion);
    }
    for proof in view.proofs {
        push_proof(&mut out, proof, detail);
    }
    for change in view.changes {
        push_change(&mut out, change, detail);
    }
    for decision in view.decisions {
        push_decision(&mut out, decision, detail);
    }
    for limitation in view.limitations {
        push_limitation(&mut out, limitation);
    }
    push_usage(&mut out, view.usage, detail);
    out
}

fn push_criterion(out: &mut String, criterion: &ReportedCriterion) {
    out.push_str("{{criterion}}");
    push_tag(out, "identifier", &criterion.id);
    push_tag(out, "status", status_name(criterion.status));
    if let ReportStatus::Unsatisfied { reason } = criterion.status {
        push_tag(out, "reason", reason_name(reason));
    }
    push_tag(out, "statement", &criterion.statement);
    push_tag(out, "detail", &criterion.required_detail);
    for qualification in &criterion.qualifications {
        push_tag(out, "qualification", qualification);
    }
    for citation in &criterion.citations {
        push_tag(out, "citation", citation);
    }
    out.push_str("{{/criterion}}");
}

fn push_proof(out: &mut String, proof: &ReportedProof, detail: ReportDetail) {
    out.push_str("{{proof}}");
    push_tag(out, "identifier", &proof.id);
    push_tag(out, "identifier", &proof.criterion_id);
    push_tag(out, "command", &proof.program);
    for arg in &proof.args {
        push_tag(out, "arg", arg);
    }
    push_tag(out, "exit", &proof.exit_code.to_string());
    if detail == ReportDetail::Audit {
        push_tag(out, "evidence", &hex_digest(&proof.evidence_sha256));
    }
    out.push_str("{{/proof}}");
}

fn push_change(out: &mut String, change: &ReportedChange, detail: ReportDetail) {
    out.push_str("{{change}}");
    push_tag(out, "identifier", &change.path);
    push_tag(out, "summary", &change.summary);
    if detail == ReportDetail::Audit {
        push_tag(out, "change-digest", &hex_digest(&change.summary_sha256));
    }
    out.push_str("{{/change}}");
}

fn push_decision(out: &mut String, decision: &ReportDecision, detail: ReportDetail) {
    out.push_str("{{decision}}");
    push_tag(out, "identifier", &decision.id);
    push_tag(out, "conclusion", &decision.conclusion);
    for qualification in &decision.qualifications {
        push_tag(out, "qualification", qualification);
    }
    for citation in &decision.citations {
        push_tag(out, "citation", citation);
    }
    if detail == ReportDetail::Audit {
        for alternative in &decision.alternatives {
            push_tag(out, "alternative", alternative);
        }
    }
    out.push_str("{{/decision}}");
}

fn push_limitation(out: &mut String, limitation: &ReportLimitation) {
    out.push_str("{{limitation}}");
    push_tag(out, "identifier", &limitation.id);
    push_tag(out, "limit", &limitation.text);
    out.push_str("{{/limitation}}");
}

fn push_usage(out: &mut String, usage: &ReportUsage, detail: ReportDetail) {
    out.push_str("{{usage}}");
    push_tag(out, "usage-input", &count_text(usage.input_tokens));
    push_tag(out, "usage-output", &count_text(usage.output_tokens));
    push_tag(out, "usage-cost", &count_text(usage.cost_micro_usd));
    if detail == ReportDetail::Audit {
        push_tag(out, "usage-cache", &count_text(usage.cache_read_tokens));
        push_tag(out, "usage-retry", &count_text(usage.retry_tokens));
    }
    out.push_str("{{/usage}}");
}

fn push_tag(out: &mut String, name: &str, value: &str) {
    out.push_str("{{");
    out.push_str(name);
    out.push_str("}}");
    out.push_str(value);
    out.push_str("{{/");
    out.push_str(name);
    out.push_str("}}");
}

const fn style_name(style: InternalStyle) -> &'static str {
    match style {
        InternalStyle::NoHint => "no-hint",
        InternalStyle::ConciseLanguage => "concise-language",
        InternalStyle::Template => "template",
        InternalStyle::Terse => "terse",
    }
}

const fn detail_name(detail: ReportDetail) -> &'static str {
    match detail {
        ReportDetail::Concise => "concise",
        ReportDetail::Audit => "audit",
    }
}

const fn completion_name(completion: ReportCompletion) -> &'static str {
    match completion {
        ReportCompletion::Accepted => "accepted",
        ReportCompletion::Blocked => "blocked",
    }
}

const fn status_name(status: ReportStatus) -> &'static str {
    match status {
        ReportStatus::Achieved {} => "achieved",
        ReportStatus::Unsatisfied { .. } => "unsatisfied",
        ReportStatus::ManualRequired {} => "manual-required",
    }
}

const fn reason_name(reason: ReportGap) -> &'static str {
    match reason {
        ReportGap::MissingProof => "missing-proof",
        ReportGap::ModelClaim => "model-claim",
        ReportGap::UncheckedPass => "unchecked-pass",
        ReportGap::NotExecuted => "not-executed",
        ReportGap::Tampered => "tampered",
        ReportGap::StaleRevision => "stale-revision",
        ReportGap::UnboundEvidence => "unbound-evidence",
        ReportGap::Failed => "failed",
    }
}

fn count_text(count: ReportCount) -> String {
    match count {
        ReportCount::Exact { value } => value.to_string(),
        ReportCount::Estimated { value } => format!("estimated:{value}"),
        ReportCount::Unavailable {} => "unavailable".to_string(),
    }
}

fn hex_digest(digest: &Sha256Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest.0 {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn citations(values: &[String], owner: &str) -> Result<Vec<String>, TaskReportError> {
    if values.is_empty() {
        return Err(TaskReportError::MissingCitation(owner.to_string()));
    }
    exact_list(
        values,
        || TaskReportError::BlankCitation(owner.to_string()),
        || TaskReportError::DuplicateCitation(owner.to_string()),
    )
}

fn exact_list<B, D>(
    values: &[String],
    blank: B,
    duplicate: D,
) -> Result<Vec<String>, TaskReportError>
where
    B: Fn() -> TaskReportError,
    D: Fn() -> TaskReportError,
{
    let mut out = Vec::with_capacity(values.len());
    let mut seen = BTreeSet::new();
    for value in values {
        let exact = exact_text(value).ok_or_else(&blank)?;
        if !seen.insert(exact.clone()) {
            return Err(duplicate());
        }
        out.push(exact);
    }
    Ok(out)
}

fn id_list(
    values: &[String],
    kind: ReportIdKind,
    duplicate: fn(String) -> TaskReportError,
) -> Result<(), TaskReportError> {
    let mut seen = BTreeSet::new();
    for value in values {
        let id = slug(value, kind)?;
        if !seen.insert(id.clone()) {
            return Err(duplicate(id));
        }
    }
    Ok(())
}

fn command(
    proof: &str,
    program: &str,
    args: &[String],
) -> Result<(String, Vec<String>), TaskReportError> {
    let program =
        required_text(program).ok_or_else(|| TaskReportError::BlankProgram(proof.to_string()))?;
    let mut normalized = Vec::with_capacity(args.len());
    for arg in args {
        let Some(arg) = required_text(arg) else {
            return Err(TaskReportError::BlankArgument(proof.to_string()));
        };
        normalized.push(arg);
    }
    Ok((program, normalized))
}

fn slug(value: &str, kind: ReportIdKind) -> Result<String, TaskReportError> {
    let value = value.trim();
    let valid = value.starts_with(|character: char| character.is_ascii_alphanumeric())
        && !value.ends_with('-')
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-');
    if !valid {
        return Err(TaskReportError::InvalidId {
            kind,
            id: value.to_string(),
        });
    }
    Ok(value.to_string())
}

fn path_token(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_ascii_whitespace() || character.is_control())
    {
        return None;
    }
    if value
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return None;
    }
    Some(value.to_string())
}

fn exact_text(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn digest_canon(canon: &impl Serialize) -> Result<Sha256Digest, TaskReportError> {
    crate::canon::canonical_sha256(canon)
        .map_err(|error| TaskReportError::CanonicalSerialization(error.to_string()))
}
