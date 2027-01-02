//! Risk-triggered review for one root.
//!
//! [`judge_verification_review`] derives the review again from the request.
//! A stored verdict is not an input. The required-review floor comes from
//! [`crate::resolve_verification_policy`]: elevated, high, critical, or
//! unassessed risk, a critical or security obligation, and migration,
//! architecture, or unknown work require a brief review before costly work
//! and a separate final review. A brief that proposes an interface also
//! requires a scoped source review. A low-risk mechanical, docs, test,
//! feature, or refactor with ordinary obligations does not.
//!
//! The brief review sees the brief alone. It finds every assumption id that
//! an interface, a proposed change, or the relied-on list cites and that the
//! brief does not state. Source bytes are not an input to that check.
//! The scoped review sees the brief and the designated sources. An interface
//! is infeasible when its designated source contains
//! [`UNSUPPORTED_INTERFACE_MARKER`] followed by the symbol, or does not
//! contain the symbol. A source the brief did not designate cannot make the
//! interface feasible.
//!
//! The final review is a different reviewer with fresh context. Its materials
//! are the requirements, the diff, and the evidence. It covers correctness,
//! security, architecture, maintainability, and regressions. A seeded defect
//! in the diff stays a defect when the author claims a pass. A passing exit
//! does not clear an unrelated behavior, an unrelated edit, or avoidable
//! complexity measured against the stated intent.
//!
//! Scope, isolation, cost, and the required-review floor are separate. A
//! required stage records at least [`REQUIRED_REVIEW_TOKEN_FLOOR`] token, and
//! the budget can pay one token for every required stage. Spend above the
//! budget breaks the cost floor. Author discussion, prior conclusions, peer
//! answers, and author confidence are not fresh context. The author is not
//! an independent reviewer.
//!
//! [`bind_review_brief`] and [`bind_review_diff`] hash the normalized brief
//! and the diff. Paths, ids, and command tokens are trimmed. Source bytes,
//! added bytes, markers, and evidence bytes stay exact. A mismatched digest
//! does not bind. The report does not copy those bytes, assumption text, or
//! author notes. This module does not run a model.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterionId, AcceptanceObligation, AgentId, RootTaskId, SchemaVersion, Sha256Digest,
    VerificationCase, VerificationPolicyError, VerificationRisk, VerificationTaskType,
    content_sha256, resolve_verification_policy,
};

/// Minimum tokens a required review stage records.
pub const REQUIRED_REVIEW_TOKEN_FLOOR: u64 = 1;

/// Prefix that marks a symbol infeasible in a designated source.
///
/// The marker is this prefix immediately followed by the symbol.
pub const UNSUPPORTED_INTERFACE_MARKER: &str = "unsupported:";

/// Which review this packet is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStage {
    Brief,
    ScopedSource,
    Final,
}

/// What a reviewer was given. The stage's scope is an exact set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewMaterial {
    Brief,
    DesignatedSource,
    Requirements,
    Diff,
    Evidence,
    AuthorDiscussion,
    PeerAnswer,
    UndesignatedSource,
}

/// A derived or reported finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    MissingAssumption,
    InfeasibleInterface,
    SeededDefect,
    SecurityViolation,
    ArchitectureGap,
    AvoidableComplexity,
    UnrelatedEdit,
    UnrelatedBehavior,
    Regression,
}

/// Lens the final review covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewLens {
    Correctness,
    Security,
    Architecture,
    Maintainability,
    Regressions,
}

impl ReviewLens {
    pub const ALL: [Self; 5] = [
        Self::Correctness,
        Self::Security,
        Self::Architecture,
        Self::Maintainability,
        Self::Regressions,
    ];
}

/// Id family named by an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewIdKind {
    Assumption,
    Interface,
    Change,
    Source,
    Defect,
    Evidence,
    Behavior,
    Construct,
}

/// One assumption the brief states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatedAssumption {
    pub id: String,
    pub statement: String,
}

/// An interface the brief proposes. Feasibility is judged from its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefInterface {
    pub id: String,
    pub symbol: String,
    pub source_id: String,
    pub assumption_ids: Vec<String>,
}

/// One change the brief proposes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposedChange {
    pub id: String,
    pub summary: String,
    pub assumption_ids: Vec<String>,
}

/// Versioned brief. The brief-only check reads this and not the sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewBrief {
    pub intent: String,
    pub constraints: Vec<String>,
    pub acceptance_ids: Vec<AcceptanceCriterionId>,
    pub interfaces: Vec<BriefInterface>,
    pub proposed_changes: Vec<ProposedChange>,
    pub open_questions: Vec<String>,
    pub source_ids: Vec<String>,
    pub assumptions: Vec<StatedAssumption>,
    pub relied_assumptions: Vec<String>,
}

/// A source file. Only ids listed on the brief are designated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedSource {
    pub id: String,
    pub path: String,
    pub bytes: String,
}

/// A requirement the final review can violate.
///
/// `forbidden` is exact added text. It is set only on a security requirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewRequirement {
    pub criterion_id: AcceptanceCriterionId,
    pub statement: String,
    pub security: bool,
    pub forbidden: Option<String>,
}

/// Behavior, paths, and constructs the change is allowed to introduce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatedIntent {
    pub summary: String,
    pub behaviors: Vec<String>,
    pub paths: Vec<String>,
    pub required_constructs: Vec<String>,
}

/// A defect planted in the diff. The marker is exact added text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeededDefect {
    pub id: String,
    pub path: String,
    pub marker: String,
}

/// Token and cost ceiling for every review stage together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewBudget {
    pub max_tokens: u64,
    pub max_cost: u64,
}

/// Request the review is derived from. There is no stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReviewRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub task_type: VerificationTaskType,
    pub risk: VerificationRisk,
    pub obligations: Vec<AcceptanceObligation>,
    pub author_id: AgentId,
    pub brief: ReviewBrief,
    pub sources: Vec<ScopedSource>,
    pub requirements: Vec<ReviewRequirement>,
    pub intent: StatedIntent,
    pub seeded_defects: Vec<SeededDefect>,
    pub budget: ReviewBudget,
}

/// Whether the reviewer saw a fresh context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerIsolation {
    pub fresh: bool,
    pub saw_author_discussion: bool,
    pub saw_prior_conclusions: bool,
    pub saw_peer_answers: bool,
    pub saw_author_confidence: bool,
}

/// One finding the reviewer reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReportedFinding {
    pub kind: FindingKind,
    pub subject: String,
}

/// The reviewer's assessment of one lens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LensAssessment {
    pub lens: ReviewLens,
    pub clear: bool,
}

/// One submitted review stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageReview {
    pub stage: ReviewStage,
    pub reviewer_id: AgentId,
    pub tokens: u64,
    pub cost: u64,
    pub isolation: ReviewerIsolation,
    pub materials: Vec<ReviewMaterial>,
    pub findings: Vec<ReportedFinding>,
    pub lenses: Vec<LensAssessment>,
}

/// One changed region. `added` bytes are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffHunk {
    pub path: String,
    pub added: String,
    pub behaviors: Vec<String>,
    pub constructs: Vec<String>,
}

/// One captured check. `bytes` are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewEvidence {
    pub id: String,
    pub program: String,
    pub args: Vec<String>,
    pub exit_code: i32,
    pub bytes: String,
}

/// Diff and evidence [`bind_review_diff`] hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewDiffBind {
    pub revision: String,
    pub hunks: Vec<DiffHunk>,
    pub evidence: Vec<ReviewEvidence>,
}

/// Submitted reviews, diff, and evidence. There is no stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReviewSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub brief_sha256: Sha256Digest,
    pub diff_sha256: Sha256Digest,
    pub author_claims_pass: bool,
    pub hunks: Vec<DiffHunk>,
    pub evidence: Vec<ReviewEvidence>,
    pub stages: Vec<StageReview>,
}

/// Whether the claimed digest matches the normalized bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewBinding {
    pub brief: bool,
    pub diff: bool,
}

/// How far a stage got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    NotRequired,
    Clear,
    Blocked,
}

impl StageStatus {
    pub const fn is_clear(self) -> bool {
        matches!(self, Self::Clear)
    }
}

/// One stage in brief, scoped, then final order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageJudgment {
    pub stage: ReviewStage,
    pub required: bool,
    pub submitted: bool,
    pub matched: bool,
    pub isolated: bool,
    pub in_scope: bool,
    pub status: StageStatus,
}

/// A finding derived from the request and the diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedFinding {
    pub stage: ReviewStage,
    pub kind: FindingKind,
    pub subject: String,
}

/// Derived lens. `clear` means that lens has no finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LensJudgment {
    pub lens: ReviewLens,
    pub clear: bool,
}

/// Floors that hold. `true` means the floor is met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFloors {
    pub scope: bool,
    pub isolation: bool,
    pub cost: bool,
    pub required_review: bool,
}

/// Whether costly work may start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkGate {
    Open,
    Blocked,
}

impl WorkGate {
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }
}

/// Whether the root may complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewCompletion {
    Accepted,
    Blocked,
}

impl ReviewCompletion {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Verdict derived again from the request and the submission.
///
/// There is no field for private reasoning. Source bytes, added bytes,
/// evidence bytes, and assumption text stay in the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReviewReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub review_required: bool,
    pub review_reason: String,
    pub brief_sha256: Sha256Digest,
    pub diff_sha256: Sha256Digest,
    pub binding: ReviewBinding,
    pub stages: Vec<StageJudgment>,
    pub findings: Vec<DerivedFinding>,
    pub lenses: Vec<LensJudgment>,
    pub floors: ReviewFloors,
    pub author_confidence_ignored: bool,
    pub costly_work: WorkGate,
    pub completion: ReviewCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ReviewError {
    #[error("unsupported review schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("review revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error(transparent)]
    Policy(#[from] VerificationPolicyError),
    #[error("review intent is blank")]
    BlankIntent,
    #[error("review constraint is blank")]
    BlankConstraint,
    #[error("review question is blank")]
    BlankQuestion,
    #[error("duplicate acceptance id {0}")]
    DuplicateAcceptance(AcceptanceCriterionId),
    #[error("{kind:?} id {id:?} is blank or not a slug")]
    InvalidId { kind: ReviewIdKind, id: String },
    #[error("duplicate {kind:?} id {id}")]
    DuplicateId { kind: ReviewIdKind, id: String },
    #[error("assumption {0} has a blank statement")]
    BlankAssumption(String),
    #[error("interface {0} has a blank symbol")]
    BlankSymbol(String),
    #[error("interface {interface} cites undesignated source {source_id}")]
    UndesignatedInterface {
        interface: String,
        source_id: String,
    },
    #[error("change {0} has a blank summary")]
    BlankChange(String),
    #[error("brief designates unknown source {0}")]
    UnknownSource(String),
    #[error("source path is blank")]
    BlankSourcePath,
    #[error("source {0} has empty bytes")]
    EmptySource(String),
    #[error("requirement {0} has a blank statement")]
    BlankRequirement(AcceptanceCriterionId),
    #[error("duplicate review requirement {0}")]
    DuplicateRequirement(AcceptanceCriterionId),
    #[error("requirement {0} forbids text without a security obligation on that requirement")]
    ForbiddenOnOrdinary(AcceptanceCriterionId),
    #[error("requirement {0} has an empty forbidden snippet")]
    EmptyForbidden(AcceptanceCriterionId),
    #[error("stated intent is blank")]
    BlankSummary,
    #[error("intent path is blank")]
    BlankPath,
    #[error("duplicate intent path {0}")]
    DuplicatePath(String),
    #[error("seeded defect {0} has a blank path")]
    BlankDefectPath(String),
    #[error("seeded defect {0} has an empty marker")]
    EmptyMarker(String),
    #[error("duplicate review stage {0:?}")]
    DuplicateStage(ReviewStage),
    #[error("duplicate review material {0:?}")]
    DuplicateMaterial(ReviewMaterial),
    #[error("review finding subject is blank")]
    BlankFindingSubject,
    #[error("duplicate review finding {kind:?} {subject}")]
    DuplicateFinding { kind: FindingKind, subject: String },
    #[error("review stage {0:?} cannot carry lens assessments")]
    UnexpectedLenses(ReviewStage),
    #[error("duplicate review lens {0:?}")]
    DuplicateLens(ReviewLens),
    #[error("hunk path is blank")]
    BlankHunkPath,
    #[error("review evidence command is blank")]
    BlankCommand,
    #[error("review evidence command has a blank argument")]
    BlankArgument,
    #[error("failed to serialize canonical review evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of the normalized brief at this revision.
///
/// Ids, intent, constraints, questions, and statements are trimmed. Field
/// order of the canon is part of the digest. Source bytes are not.
pub fn bind_review_brief(revision: &str, brief: &ReviewBrief) -> Result<Sha256Digest, ReviewError> {
    let revision = required_text(revision).ok_or(ReviewError::BlankRevision)?;
    let brief = normalize_brief(brief)?;
    brief_digest(&revision, &brief)
}

/// SHA-256 of the diff and evidence at this revision.
///
/// Added bytes and evidence bytes are hashed exactly. Paths, ids, and command
/// tokens are trimmed. A different exit, marker, or added byte does not verify
/// against the previous digest.
pub fn bind_review_diff(input: &ReviewDiffBind) -> Result<Sha256Digest, ReviewError> {
    let revision = required_text(&input.revision).ok_or(ReviewError::BlankRevision)?;
    let diff = normalize_diff(&input.hunks, &input.evidence)?;
    diff_digest(&revision, &diff)
}

/// Judge the brief, the scoped sources, and the final review from the request.
///
/// A stored verdict is not an input. Derived findings block their gate. A
/// matching reviewer does not waive one. Author confidence does not.
pub fn judge_verification_review(
    request: &VerificationReviewRequest,
    submission: &VerificationReviewSubmission,
) -> Result<VerificationReviewReport, ReviewError> {
    let request = normalize_request(request)?;
    let submission = normalize_submission(&request, submission)?;
    let findings = derive_findings(&request, &submission.diff);
    let lenses = derive_lenses(&findings);
    let stages = judge_stages(&request, &submission, &findings, &lenses);
    let report = assemble(&request, &submission, findings, lenses, stages);
    Ok(report)
}

struct NormalizedAssumption {
    id: String,
    statement: String,
}

struct NormalizedInterface {
    id: String,
    symbol: String,
    source_id: String,
    assumption_ids: Vec<String>,
}

struct NormalizedChange {
    id: String,
    summary: String,
    assumption_ids: Vec<String>,
}

struct NormalizedBrief {
    intent: String,
    constraints: Vec<String>,
    acceptance_ids: Vec<AcceptanceCriterionId>,
    interfaces: Vec<NormalizedInterface>,
    changes: Vec<NormalizedChange>,
    questions: Vec<String>,
    source_ids: Vec<String>,
    source_set: BTreeSet<String>,
    assumptions: Vec<NormalizedAssumption>,
    assumption_ids: BTreeSet<String>,
    relied: Vec<String>,
}

struct NormalizedSource {
    bytes: String,
}

struct NormalizedRequirement {
    criterion_id: AcceptanceCriterionId,
    forbidden: Option<String>,
}

struct NormalizedIntent {
    behavior_set: BTreeSet<String>,
    path_set: BTreeSet<String>,
    construct_set: BTreeSet<String>,
}

struct NormalizedSeed {
    id: String,
    path: String,
    marker: String,
}

struct NormalizedRequest {
    root_task_id: RootTaskId,
    revision: String,
    author_id: AgentId,
    review_required: bool,
    review_reason: String,
    brief: NormalizedBrief,
    brief_sha256: Sha256Digest,
    sources: BTreeMap<String, NormalizedSource>,
    requirements: Vec<NormalizedRequirement>,
    intent: NormalizedIntent,
    seeds: Vec<NormalizedSeed>,
    budget: ReviewBudget,
    brief_required: bool,
    scoped_required: bool,
    final_required: bool,
    required_count: u64,
}

struct NormalizedHunk {
    path: String,
    added: String,
    added_sha256: Sha256Digest,
    behaviors: Vec<String>,
    constructs: Vec<String>,
}

struct NormalizedEvidence {
    id: String,
    program: String,
    args: Vec<String>,
    exit_code: i32,
    bytes_sha256: Sha256Digest,
}

struct NormalizedDiff {
    hunks: Vec<NormalizedHunk>,
    evidence: Vec<NormalizedEvidence>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FindingKey {
    kind: FindingKind,
    subject: String,
}

struct NormalizedStage {
    tokens: u64,
    cost: u64,
    isolated: bool,
    materials: BTreeSet<ReviewMaterial>,
    findings: BTreeSet<FindingKey>,
    lenses: Vec<LensAssessment>,
}

struct NormalizedSubmission {
    brief_sha256: Sha256Digest,
    diff_sha256: Sha256Digest,
    author_claims_pass: bool,
    diff: NormalizedDiff,
    diff_digest: Sha256Digest,
    stages: BTreeMap<ReviewStage, NormalizedStage>,
}

struct StageFacts {
    judgment: StageJudgment,
    valid: bool,
    tokens: u64,
    cost: u64,
}

fn normalize_request(
    request: &VerificationReviewRequest,
) -> Result<NormalizedRequest, ReviewError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(ReviewError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(ReviewError::BlankRevision)?;
    let policy = resolve_verification_policy(&VerificationCase {
        schema_version: request.schema_version,
        root_task_id: request.root_task_id,
        task_type: request.task_type,
        risk: request.risk,
        obligations: request.obligations.clone(),
    })?;
    let brief = normalize_brief(&request.brief)?;
    let sources = normalize_sources(&request.sources)?;
    require_designated_sources(&brief, &sources)?;
    let requirements = normalize_requirements(&request.requirements)?;
    let intent = normalize_intent(&request.intent)?;
    let seeds = normalize_seeds(&request.seeded_defects)?;
    let scoped_required = policy.reviewer.required && !brief.interfaces.is_empty();
    let required_count = required_stage_count(policy.reviewer.required, scoped_required);
    Ok(NormalizedRequest {
        root_task_id: request.root_task_id,
        revision: revision.clone(),
        author_id: request.author_id,
        review_required: policy.reviewer.required,
        review_reason: policy.reviewer.reason,
        brief_sha256: brief_digest(&revision, &brief)?,
        brief,
        sources,
        requirements,
        intent,
        seeds,
        budget: request.budget,
        brief_required: policy.reviewer.required,
        scoped_required,
        final_required: policy.reviewer.required,
        required_count,
    })
}

fn required_stage_count(review_required: bool, scoped_required: bool) -> u64 {
    if !review_required {
        0
    } else if scoped_required {
        3
    } else {
        2
    }
}

fn normalize_brief(brief: &ReviewBrief) -> Result<NormalizedBrief, ReviewError> {
    let intent = required_text(&brief.intent).ok_or(ReviewError::BlankIntent)?;
    let mut constraints = Vec::with_capacity(brief.constraints.len());
    for constraint in &brief.constraints {
        constraints.push(required_text(constraint).ok_or(ReviewError::BlankConstraint)?);
    }
    let acceptance_ids = unique_ids(&brief.acceptance_ids)?;
    let interfaces = normalize_interfaces(&brief.interfaces)?;
    let changes = normalize_changes(&brief.proposed_changes)?;
    let mut questions = Vec::with_capacity(brief.open_questions.len());
    for question in &brief.open_questions {
        questions.push(required_text(question).ok_or(ReviewError::BlankQuestion)?);
    }
    let source_ids = slug_list(&brief.source_ids, ReviewIdKind::Source)?;
    let (assumptions, assumption_ids) = normalize_assumptions(&brief.assumptions)?;
    let relied = slug_list(&brief.relied_assumptions, ReviewIdKind::Assumption)?;
    Ok(NormalizedBrief {
        intent,
        constraints,
        acceptance_ids,
        interfaces,
        changes,
        questions,
        source_set: source_ids.iter().cloned().collect(),
        source_ids,
        assumptions,
        assumption_ids,
        relied,
    })
}

fn normalize_assumptions(
    assumptions: &[StatedAssumption],
) -> Result<(Vec<NormalizedAssumption>, BTreeSet<String>), ReviewError> {
    let mut normalized = Vec::with_capacity(assumptions.len());
    let mut ids = BTreeSet::new();
    for assumption in assumptions {
        let id = slug(&assumption.id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Assumption,
            id: assumption.id.trim().to_string(),
        })?;
        if !ids.insert(id.clone()) {
            return Err(ReviewError::DuplicateId {
                kind: ReviewIdKind::Assumption,
                id,
            });
        }
        let statement = required_text(&assumption.statement)
            .ok_or_else(|| ReviewError::BlankAssumption(id.clone()))?;
        normalized.push(NormalizedAssumption { id, statement });
    }
    Ok((normalized, ids))
}

fn normalize_interfaces(
    interfaces: &[BriefInterface],
) -> Result<Vec<NormalizedInterface>, ReviewError> {
    let mut normalized = Vec::with_capacity(interfaces.len());
    let mut seen = BTreeSet::new();
    for interface in interfaces {
        let id = slug(&interface.id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Interface,
            id: interface.id.trim().to_string(),
        })?;
        if !seen.insert(id.clone()) {
            return Err(ReviewError::DuplicateId {
                kind: ReviewIdKind::Interface,
                id,
            });
        }
        let symbol =
            required_text(&interface.symbol).ok_or_else(|| ReviewError::BlankSymbol(id.clone()))?;
        let source_id = slug(&interface.source_id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Source,
            id: interface.source_id.trim().to_string(),
        })?;
        let assumption_ids = slug_list(&interface.assumption_ids, ReviewIdKind::Assumption)?;
        normalized.push(NormalizedInterface {
            id,
            symbol,
            source_id,
            assumption_ids,
        });
    }
    Ok(normalized)
}

fn normalize_changes(changes: &[ProposedChange]) -> Result<Vec<NormalizedChange>, ReviewError> {
    let mut normalized = Vec::with_capacity(changes.len());
    let mut seen = BTreeSet::new();
    for change in changes {
        let id = slug(&change.id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Change,
            id: change.id.trim().to_string(),
        })?;
        if !seen.insert(id.clone()) {
            return Err(ReviewError::DuplicateId {
                kind: ReviewIdKind::Change,
                id,
            });
        }
        let summary =
            required_text(&change.summary).ok_or_else(|| ReviewError::BlankChange(id.clone()))?;
        let assumption_ids = slug_list(&change.assumption_ids, ReviewIdKind::Assumption)?;
        normalized.push(NormalizedChange {
            id,
            summary,
            assumption_ids,
        });
    }
    Ok(normalized)
}

fn normalize_sources(
    sources: &[ScopedSource],
) -> Result<BTreeMap<String, NormalizedSource>, ReviewError> {
    let mut normalized = BTreeMap::new();
    for source in sources {
        let id = slug(&source.id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Source,
            id: source.id.trim().to_string(),
        })?;
        if required_text(&source.path).is_none() {
            return Err(ReviewError::BlankSourcePath);
        }
        if source.bytes.is_empty() {
            return Err(ReviewError::EmptySource(id));
        }
        if normalized
            .insert(
                id.clone(),
                NormalizedSource {
                    bytes: source.bytes.clone(),
                },
            )
            .is_some()
        {
            return Err(ReviewError::DuplicateId {
                kind: ReviewIdKind::Source,
                id,
            });
        }
    }
    Ok(normalized)
}

fn require_designated_sources(
    brief: &NormalizedBrief,
    sources: &BTreeMap<String, NormalizedSource>,
) -> Result<(), ReviewError> {
    for source_id in &brief.source_ids {
        if !sources.contains_key(source_id) {
            return Err(ReviewError::UnknownSource(source_id.clone()));
        }
    }
    for interface in &brief.interfaces {
        if !brief.source_set.contains(&interface.source_id) {
            return Err(ReviewError::UndesignatedInterface {
                interface: interface.id.clone(),
                source_id: interface.source_id.clone(),
            });
        }
    }
    Ok(())
}

fn normalize_requirements(
    requirements: &[ReviewRequirement],
) -> Result<Vec<NormalizedRequirement>, ReviewError> {
    let mut normalized = Vec::with_capacity(requirements.len());
    let mut seen = BTreeSet::new();
    for requirement in requirements {
        if !seen.insert(requirement.criterion_id) {
            return Err(ReviewError::DuplicateRequirement(requirement.criterion_id));
        }
        if required_text(&requirement.statement).is_none() {
            return Err(ReviewError::BlankRequirement(requirement.criterion_id));
        }
        let forbidden = normalize_forbidden(requirement)?;
        normalized.push(NormalizedRequirement {
            criterion_id: requirement.criterion_id,
            forbidden,
        });
    }
    Ok(normalized)
}

fn normalize_forbidden(requirement: &ReviewRequirement) -> Result<Option<String>, ReviewError> {
    let Some(forbidden) = &requirement.forbidden else {
        return Ok(None);
    };
    if forbidden.is_empty() {
        return Err(ReviewError::EmptyForbidden(requirement.criterion_id));
    }
    if !requirement.security {
        return Err(ReviewError::ForbiddenOnOrdinary(requirement.criterion_id));
    }
    Ok(Some(forbidden.clone()))
}

fn normalize_intent(intent: &StatedIntent) -> Result<NormalizedIntent, ReviewError> {
    if required_text(&intent.summary).is_none() {
        return Err(ReviewError::BlankSummary);
    }
    let behaviors = slug_list(&intent.behaviors, ReviewIdKind::Behavior)?;
    let (_, path_set) = normalize_paths(&intent.paths)?;
    let constructs = slug_list(&intent.required_constructs, ReviewIdKind::Construct)?;
    Ok(NormalizedIntent {
        behavior_set: behaviors.into_iter().collect(),
        path_set,
        construct_set: constructs.into_iter().collect(),
    })
}

fn normalize_paths(paths: &[String]) -> Result<(Vec<String>, BTreeSet<String>), ReviewError> {
    let mut normalized = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for path in paths {
        let path = required_text(path).ok_or(ReviewError::BlankPath)?;
        if !seen.insert(path.clone()) {
            return Err(ReviewError::DuplicatePath(path));
        }
        normalized.push(path);
    }
    Ok((normalized, seen))
}

fn normalize_seeds(seeds: &[SeededDefect]) -> Result<Vec<NormalizedSeed>, ReviewError> {
    let mut normalized = Vec::with_capacity(seeds.len());
    let mut seen = BTreeSet::new();
    for seed in seeds {
        let id = slug(&seed.id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Defect,
            id: seed.id.trim().to_string(),
        })?;
        if !seen.insert(id.clone()) {
            return Err(ReviewError::DuplicateId {
                kind: ReviewIdKind::Defect,
                id,
            });
        }
        let path =
            required_text(&seed.path).ok_or_else(|| ReviewError::BlankDefectPath(id.clone()))?;
        if seed.marker.is_empty() {
            return Err(ReviewError::EmptyMarker(id));
        }
        normalized.push(NormalizedSeed {
            id,
            path,
            marker: seed.marker.clone(),
        });
    }
    Ok(normalized)
}

fn normalize_submission(
    request: &NormalizedRequest,
    submission: &VerificationReviewSubmission,
) -> Result<NormalizedSubmission, ReviewError> {
    if submission.schema_version != SchemaVersion::V1 {
        return Err(ReviewError::UnsupportedSchema(submission.schema_version));
    }
    if submission.root_task_id != request.root_task_id {
        return Err(ReviewError::RootMismatch {
            request: request.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let revision = required_text(&submission.revision).ok_or(ReviewError::BlankRevision)?;
    if revision != request.revision {
        return Err(ReviewError::RevisionMismatch {
            request: request.revision.clone(),
            submission: revision,
        });
    }
    let diff = normalize_diff(&submission.hunks, &submission.evidence)?;
    let stages = normalize_stages(request.author_id, &submission.stages)?;
    Ok(NormalizedSubmission {
        brief_sha256: submission.brief_sha256,
        diff_sha256: submission.diff_sha256,
        author_claims_pass: submission.author_claims_pass,
        diff_digest: diff_digest(&request.revision, &diff)?,
        diff,
        stages,
    })
}

fn normalize_diff(
    hunks: &[DiffHunk],
    evidence: &[ReviewEvidence],
) -> Result<NormalizedDiff, ReviewError> {
    let mut normalized_hunks = Vec::with_capacity(hunks.len());
    for hunk in hunks {
        normalized_hunks.push(normalize_hunk(hunk)?);
    }
    let mut normalized_evidence = Vec::with_capacity(evidence.len());
    let mut seen = BTreeSet::new();
    for row in evidence {
        let id = slug(&row.id).ok_or_else(|| ReviewError::InvalidId {
            kind: ReviewIdKind::Evidence,
            id: row.id.trim().to_string(),
        })?;
        if !seen.insert(id.clone()) {
            return Err(ReviewError::DuplicateId {
                kind: ReviewIdKind::Evidence,
                id,
            });
        }
        let (program, args) = normalize_command(&row.program, &row.args)?;
        normalized_evidence.push(NormalizedEvidence {
            id,
            program,
            args,
            exit_code: row.exit_code,
            bytes_sha256: content_sha256(row.bytes.as_bytes()),
        });
    }
    Ok(NormalizedDiff {
        hunks: normalized_hunks,
        evidence: normalized_evidence,
    })
}

fn normalize_hunk(hunk: &DiffHunk) -> Result<NormalizedHunk, ReviewError> {
    let path = required_text(&hunk.path).ok_or(ReviewError::BlankHunkPath)?;
    let behaviors = slug_list(&hunk.behaviors, ReviewIdKind::Behavior)?;
    let constructs = slug_list(&hunk.constructs, ReviewIdKind::Construct)?;
    Ok(NormalizedHunk {
        path,
        added_sha256: content_sha256(hunk.added.as_bytes()),
        added: hunk.added.clone(),
        behaviors,
        constructs,
    })
}

fn normalize_stages(
    author_id: AgentId,
    stages: &[StageReview],
) -> Result<BTreeMap<ReviewStage, NormalizedStage>, ReviewError> {
    let mut normalized = BTreeMap::new();
    for stage in stages {
        if normalized.contains_key(&stage.stage) {
            return Err(ReviewError::DuplicateStage(stage.stage));
        }
        if stage.stage != ReviewStage::Final && !stage.lenses.is_empty() {
            return Err(ReviewError::UnexpectedLenses(stage.stage));
        }
        normalized.insert(stage.stage, normalize_stage(author_id, stage)?);
    }
    Ok(normalized)
}

fn normalize_stage(
    author_id: AgentId,
    stage: &StageReview,
) -> Result<NormalizedStage, ReviewError> {
    Ok(NormalizedStage {
        tokens: stage.tokens,
        cost: stage.cost,
        isolated: isolated(author_id, stage),
        materials: material_set(&stage.materials)?,
        findings: finding_set(&stage.findings)?,
        lenses: lens_list(&stage.lenses)?,
    })
}

fn isolated(author_id: AgentId, stage: &StageReview) -> bool {
    let isolation = &stage.isolation;
    isolation.fresh
        && stage.reviewer_id != author_id
        && !isolation.saw_author_discussion
        && !isolation.saw_prior_conclusions
        && !isolation.saw_peer_answers
        && !isolation.saw_author_confidence
}

fn material_set(materials: &[ReviewMaterial]) -> Result<BTreeSet<ReviewMaterial>, ReviewError> {
    let mut set = BTreeSet::new();
    for material in materials {
        if !set.insert(*material) {
            return Err(ReviewError::DuplicateMaterial(*material));
        }
    }
    Ok(set)
}

fn finding_set(findings: &[ReportedFinding]) -> Result<BTreeSet<FindingKey>, ReviewError> {
    let mut set = BTreeSet::new();
    for finding in findings {
        let subject = required_text(&finding.subject).ok_or(ReviewError::BlankFindingSubject)?;
        let key = FindingKey {
            kind: finding.kind,
            subject: subject.clone(),
        };
        if !set.insert(key) {
            return Err(ReviewError::DuplicateFinding {
                kind: finding.kind,
                subject,
            });
        }
    }
    Ok(set)
}

fn lens_list(lenses: &[LensAssessment]) -> Result<Vec<LensAssessment>, ReviewError> {
    let mut seen = BTreeSet::new();
    for lens in lenses {
        if !seen.insert(lens.lens) {
            return Err(ReviewError::DuplicateLens(lens.lens));
        }
    }
    Ok(lenses.to_vec())
}

fn derive_findings(request: &NormalizedRequest, diff: &NormalizedDiff) -> Vec<DerivedFinding> {
    let mut findings = missing_assumptions(&request.brief);
    findings.extend(infeasible_interfaces(&request.brief, &request.sources));
    findings.extend(final_findings(request, diff));
    findings.sort_by(|left, right| {
        (&left.stage, &left.kind, left.subject.as_str()).cmp(&(
            &right.stage,
            &right.kind,
            right.subject.as_str(),
        ))
    });
    findings
}

fn missing_assumptions(brief: &NormalizedBrief) -> Vec<DerivedFinding> {
    let mut missing = BTreeSet::new();
    for id in &brief.relied {
        note_missing(&brief.assumption_ids, id, &mut missing);
    }
    for interface in &brief.interfaces {
        for id in &interface.assumption_ids {
            note_missing(&brief.assumption_ids, id, &mut missing);
        }
    }
    for change in &brief.changes {
        for id in &change.assumption_ids {
            note_missing(&brief.assumption_ids, id, &mut missing);
        }
    }
    missing
        .into_iter()
        .map(|subject| finding(ReviewStage::Brief, FindingKind::MissingAssumption, subject))
        .collect()
}

fn note_missing(stated: &BTreeSet<String>, id: &str, missing: &mut BTreeSet<String>) {
    if !stated.contains(id) {
        missing.insert(id.to_string());
    }
}

fn infeasible_interfaces(
    brief: &NormalizedBrief,
    sources: &BTreeMap<String, NormalizedSource>,
) -> Vec<DerivedFinding> {
    brief
        .interfaces
        .iter()
        .filter(|interface| {
            let bytes = &sources[&interface.source_id].bytes;
            interface_infeasible(&interface.symbol, bytes)
        })
        .map(|interface| {
            finding(
                ReviewStage::ScopedSource,
                FindingKind::InfeasibleInterface,
                interface.id.clone(),
            )
        })
        .collect()
}

fn interface_infeasible(symbol: &str, bytes: &str) -> bool {
    let marker = format!("{UNSUPPORTED_INTERFACE_MARKER}{symbol}");
    bytes.contains(&marker) || !bytes.contains(symbol)
}

fn final_findings(request: &NormalizedRequest, diff: &NormalizedDiff) -> Vec<DerivedFinding> {
    let mut findings = Vec::new();
    for seed in &request.seeds {
        let planted = diff
            .hunks
            .iter()
            .any(|hunk| hunk.path == seed.path && hunk.added.contains(&seed.marker));
        if planted {
            findings.push(finding(
                ReviewStage::Final,
                FindingKind::SeededDefect,
                seed.id.clone(),
            ));
        }
    }
    for requirement in &request.requirements {
        let Some(forbidden) = &requirement.forbidden else {
            continue;
        };
        let violated = diff.hunks.iter().any(|hunk| hunk.added.contains(forbidden));
        if violated {
            findings.push(finding(
                ReviewStage::Final,
                FindingKind::SecurityViolation,
                requirement.criterion_id.to_string(),
            ));
        }
    }
    for interface in &request.brief.interfaces {
        let bytes = &request.sources[&interface.source_id].bytes;
        let used = diff
            .hunks
            .iter()
            .any(|hunk| hunk.added.contains(&interface.symbol));
        if interface_infeasible(&interface.symbol, bytes) && used {
            findings.push(finding(
                ReviewStage::Final,
                FindingKind::ArchitectureGap,
                interface.id.clone(),
            ));
        }
    }
    findings.extend(intent_findings(&request.intent, diff));
    for row in &diff.evidence {
        if row.exit_code != 0 {
            findings.push(finding(
                ReviewStage::Final,
                FindingKind::Regression,
                row.id.clone(),
            ));
        }
    }
    findings
}

fn intent_findings(intent: &NormalizedIntent, diff: &NormalizedDiff) -> Vec<DerivedFinding> {
    let mut edits = BTreeSet::new();
    let mut behaviors = BTreeSet::new();
    let mut constructs = BTreeSet::new();
    for hunk in &diff.hunks {
        if !intent.path_set.contains(&hunk.path) {
            edits.insert(hunk.path.clone());
        }
        for behavior in &hunk.behaviors {
            if !intent.behavior_set.contains(behavior) {
                behaviors.insert(behavior.clone());
            }
        }
        for construct in &hunk.constructs {
            if !intent.construct_set.contains(construct) {
                constructs.insert(construct.clone());
            }
        }
    }
    let mut findings = Vec::new();
    findings.extend(
        edits
            .into_iter()
            .map(|subject| finding(ReviewStage::Final, FindingKind::UnrelatedEdit, subject)),
    );
    findings.extend(
        behaviors
            .into_iter()
            .map(|subject| finding(ReviewStage::Final, FindingKind::UnrelatedBehavior, subject)),
    );
    findings.extend(constructs.into_iter().map(|subject| {
        finding(
            ReviewStage::Final,
            FindingKind::AvoidableComplexity,
            subject,
        )
    }));
    findings
}

fn finding(stage: ReviewStage, kind: FindingKind, subject: String) -> DerivedFinding {
    DerivedFinding {
        stage,
        kind,
        subject,
    }
}

fn derive_lenses(findings: &[DerivedFinding]) -> Vec<LensJudgment> {
    ReviewLens::ALL
        .into_iter()
        .map(|lens| LensJudgment {
            lens,
            clear: !findings
                .iter()
                .any(|finding| lens_of(finding.kind) == Some(lens)),
        })
        .collect()
}

fn lens_of(kind: FindingKind) -> Option<ReviewLens> {
    match kind {
        FindingKind::SeededDefect => Some(ReviewLens::Correctness),
        FindingKind::SecurityViolation => Some(ReviewLens::Security),
        FindingKind::ArchitectureGap => Some(ReviewLens::Architecture),
        FindingKind::AvoidableComplexity | FindingKind::UnrelatedEdit => {
            Some(ReviewLens::Maintainability)
        }
        FindingKind::UnrelatedBehavior | FindingKind::Regression => Some(ReviewLens::Regressions),
        FindingKind::MissingAssumption | FindingKind::InfeasibleInterface => None,
    }
}

fn judge_stages(
    request: &NormalizedRequest,
    submission: &NormalizedSubmission,
    findings: &[DerivedFinding],
    lenses: &[LensJudgment],
) -> Vec<StageFacts> {
    [
        ReviewStage::Brief,
        ReviewStage::ScopedSource,
        ReviewStage::Final,
    ]
    .into_iter()
    .map(|stage| {
        judge_stage(
            stage,
            stage_required(request, stage),
            submission.stages.get(&stage),
            &finding_keys(findings, stage),
            lenses,
            submission.diff.evidence.len(),
        )
    })
    .collect()
}

fn stage_required(request: &NormalizedRequest, stage: ReviewStage) -> bool {
    match stage {
        ReviewStage::Brief => request.brief_required,
        ReviewStage::ScopedSource => request.scoped_required,
        ReviewStage::Final => request.final_required,
    }
}

fn finding_keys(findings: &[DerivedFinding], stage: ReviewStage) -> BTreeSet<FindingKey> {
    findings
        .iter()
        .filter(|finding| finding.stage == stage)
        .map(|finding| FindingKey {
            kind: finding.kind,
            subject: finding.subject.clone(),
        })
        .collect()
}

fn judge_stage(
    stage: ReviewStage,
    required: bool,
    packet: Option<&NormalizedStage>,
    derived: &BTreeSet<FindingKey>,
    lenses: &[LensJudgment],
    evidence_len: usize,
) -> StageFacts {
    let Some(packet) = packet else {
        return absent_stage(stage, required);
    };
    let matched = packet.findings == *derived && lenses_agree(stage, &packet.lenses, lenses);
    let in_scope = packet.materials == expected_materials(stage)
        && (stage != ReviewStage::Final || evidence_len > 0);
    let funded = !required || packet.tokens >= REQUIRED_REVIEW_TOKEN_FLOOR;
    let valid = matched && packet.isolated && in_scope && funded;
    let status = if valid && derived.is_empty() {
        StageStatus::Clear
    } else {
        StageStatus::Blocked
    };
    StageFacts {
        judgment: StageJudgment {
            stage,
            required,
            submitted: true,
            matched,
            isolated: packet.isolated,
            in_scope,
            status,
        },
        valid,
        tokens: packet.tokens,
        cost: packet.cost,
    }
}

fn absent_stage(stage: ReviewStage, required: bool) -> StageFacts {
    StageFacts {
        judgment: StageJudgment {
            stage,
            required,
            submitted: false,
            matched: !required,
            isolated: true,
            in_scope: true,
            status: if required {
                StageStatus::Blocked
            } else {
                StageStatus::NotRequired
            },
        },
        valid: false,
        tokens: 0,
        cost: 0,
    }
}

fn lenses_agree(stage: ReviewStage, reported: &[LensAssessment], derived: &[LensJudgment]) -> bool {
    if stage != ReviewStage::Final {
        return true;
    }
    reported.len() == derived.len()
        && derived.iter().all(|lens| {
            reported
                .iter()
                .any(|assessment| assessment.lens == lens.lens && assessment.clear == lens.clear)
        })
}

fn expected_materials(stage: ReviewStage) -> BTreeSet<ReviewMaterial> {
    match stage {
        ReviewStage::Brief => BTreeSet::from([ReviewMaterial::Brief]),
        ReviewStage::ScopedSource => {
            BTreeSet::from([ReviewMaterial::Brief, ReviewMaterial::DesignatedSource])
        }
        ReviewStage::Final => BTreeSet::from([
            ReviewMaterial::Requirements,
            ReviewMaterial::Diff,
            ReviewMaterial::Evidence,
        ]),
    }
}

fn assemble(
    request: &NormalizedRequest,
    submission: &NormalizedSubmission,
    findings: Vec<DerivedFinding>,
    lenses: Vec<LensJudgment>,
    stages: Vec<StageFacts>,
) -> VerificationReviewReport {
    let binding = ReviewBinding {
        brief: submission.brief_sha256 == request.brief_sha256,
        diff: submission.diff_sha256 == submission.diff_digest,
    };
    let floors = floors_of(request, &stages);
    let pre_findings = findings
        .iter()
        .any(|finding| finding.stage != ReviewStage::Final);
    let pre_ok = stages.iter().take(2).all(holds);
    let costly_work = if binding.brief && floors.cost && pre_ok && !pre_findings {
        WorkGate::Open
    } else {
        WorkGate::Blocked
    };
    let submitted_ok = stages.iter().all(holds);
    let completion = if costly_work.is_open()
        && binding.diff
        && findings.is_empty()
        && floors.scope
        && floors.isolation
        && floors.required_review
        && submitted_ok
    {
        ReviewCompletion::Accepted
    } else {
        ReviewCompletion::Blocked
    };
    VerificationReviewReport {
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        review_required: request.review_required,
        review_reason: request.review_reason.clone(),
        brief_sha256: request.brief_sha256,
        diff_sha256: submission.diff_digest,
        binding,
        stages: stages.into_iter().map(|stage| stage.judgment).collect(),
        author_confidence_ignored: submission.author_claims_pass && !findings.is_empty(),
        findings,
        lenses,
        floors,
        costly_work,
        completion,
    }
}

fn floors_of(request: &NormalizedRequest, stages: &[StageFacts]) -> ReviewFloors {
    ReviewFloors {
        scope: stages
            .iter()
            .all(|stage| !stage.judgment.submitted || stage.judgment.in_scope),
        isolation: stages
            .iter()
            .all(|stage| !stage.judgment.submitted || stage.judgment.isolated),
        cost: cost_met(request, stages),
        required_review: stages
            .iter()
            .all(|stage| !stage.judgment.required || stage.valid),
    }
}

fn holds(stage: &StageFacts) -> bool {
    if stage.judgment.required {
        stage.valid
    } else if stage.judgment.submitted {
        stage.judgment.matched && stage.judgment.isolated && stage.judgment.in_scope
    } else {
        true
    }
}

fn cost_met(request: &NormalizedRequest, stages: &[StageFacts]) -> bool {
    if request.required_count > 0 && request.budget.max_tokens < request.required_count {
        return false;
    }
    let mut tokens = 0u64;
    let mut cost = 0u64;
    for stage in stages {
        if !stage.judgment.submitted {
            continue;
        }
        let Some(next_tokens) = tokens.checked_add(stage.tokens) else {
            return false;
        };
        let Some(next_cost) = cost.checked_add(stage.cost) else {
            return false;
        };
        tokens = next_tokens;
        cost = next_cost;
        if stage.judgment.required && stage.tokens < REQUIRED_REVIEW_TOKEN_FLOOR {
            return false;
        }
    }
    tokens <= request.budget.max_tokens && cost <= request.budget.max_cost
}

fn brief_digest(revision: &str, brief: &NormalizedBrief) -> Result<Sha256Digest, ReviewError> {
    let interfaces = brief
        .interfaces
        .iter()
        .map(|interface| InterfaceCanon {
            id: &interface.id,
            symbol: &interface.symbol,
            source_id: &interface.source_id,
            assumption_ids: &interface.assumption_ids,
        })
        .collect::<Vec<_>>();
    let changes = brief
        .changes
        .iter()
        .map(|change| ChangeCanon {
            id: &change.id,
            summary: &change.summary,
            assumption_ids: &change.assumption_ids,
        })
        .collect::<Vec<_>>();
    let assumptions = brief
        .assumptions
        .iter()
        .map(|assumption| AssumptionCanon {
            id: &assumption.id,
            statement: &assumption.statement,
        })
        .collect::<Vec<_>>();
    digest_canon(&BriefCanon {
        revision,
        intent: &brief.intent,
        constraints: &brief.constraints,
        acceptance_ids: &brief.acceptance_ids,
        interfaces: &interfaces,
        changes: &changes,
        questions: &brief.questions,
        source_ids: &brief.source_ids,
        assumptions: &assumptions,
        relied: &brief.relied,
    })
}

fn diff_digest(revision: &str, diff: &NormalizedDiff) -> Result<Sha256Digest, ReviewError> {
    let hunks = diff
        .hunks
        .iter()
        .map(|hunk| HunkCanon {
            path: &hunk.path,
            added_sha256: hunk.added_sha256,
            behaviors: &hunk.behaviors,
            constructs: &hunk.constructs,
        })
        .collect::<Vec<_>>();
    let evidence = diff
        .evidence
        .iter()
        .map(|row| EvidenceCanon {
            id: &row.id,
            program: &row.program,
            args: &row.args,
            exit_code: row.exit_code,
            bytes_sha256: row.bytes_sha256,
        })
        .collect::<Vec<_>>();
    digest_canon(&DiffCanon {
        revision,
        hunks: &hunks,
        evidence: &evidence,
    })
}

fn digest_canon(canon: &impl Serialize) -> Result<Sha256Digest, ReviewError> {
    crate::canon::canonical_sha256(canon)
        .map_err(|error| ReviewError::CanonicalSerialization(error.to_string()))
}

fn unique_ids(ids: &[AcceptanceCriterionId]) -> Result<Vec<AcceptanceCriterionId>, ReviewError> {
    let mut normalized = Vec::with_capacity(ids.len());
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(*id) {
            return Err(ReviewError::DuplicateAcceptance(*id));
        }
        normalized.push(*id);
    }
    Ok(normalized)
}

fn slug_list(values: &[String], kind: ReviewIdKind) -> Result<Vec<String>, ReviewError> {
    let mut normalized = Vec::with_capacity(values.len());
    let mut seen = BTreeSet::new();
    for value in values {
        let id = slug(value).ok_or_else(|| ReviewError::InvalidId {
            kind,
            id: value.trim().to_string(),
        })?;
        if !seen.insert(id.clone()) {
            return Err(ReviewError::DuplicateId { kind, id });
        }
        normalized.push(id);
    }
    Ok(normalized)
}

fn normalize_command(program: &str, args: &[String]) -> Result<(String, Vec<String>), ReviewError> {
    let Some(program) = required_text(program) else {
        return Err(ReviewError::BlankCommand);
    };
    let mut normalized = Vec::with_capacity(args.len());
    for arg in args {
        let Some(arg) = required_text(arg) else {
            return Err(ReviewError::BlankArgument);
        };
        normalized.push(arg);
    }
    Ok((program, normalized))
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

/// Field order is part of the brief digest.
#[derive(Serialize)]
struct BriefCanon<'a> {
    revision: &'a str,
    intent: &'a str,
    constraints: &'a [String],
    acceptance_ids: &'a [AcceptanceCriterionId],
    interfaces: &'a [InterfaceCanon<'a>],
    changes: &'a [ChangeCanon<'a>],
    questions: &'a [String],
    source_ids: &'a [String],
    assumptions: &'a [AssumptionCanon<'a>],
    relied: &'a [String],
}

#[derive(Serialize)]
struct InterfaceCanon<'a> {
    id: &'a str,
    symbol: &'a str,
    source_id: &'a str,
    assumption_ids: &'a [String],
}

#[derive(Serialize)]
struct ChangeCanon<'a> {
    id: &'a str,
    summary: &'a str,
    assumption_ids: &'a [String],
}

#[derive(Serialize)]
struct AssumptionCanon<'a> {
    id: &'a str,
    statement: &'a str,
}

/// Field order is part of the diff digest.
#[derive(Serialize)]
struct DiffCanon<'a> {
    revision: &'a str,
    hunks: &'a [HunkCanon<'a>],
    evidence: &'a [EvidenceCanon<'a>],
}

#[derive(Serialize)]
struct HunkCanon<'a> {
    path: &'a str,
    added_sha256: Sha256Digest,
    behaviors: &'a [String],
    constructs: &'a [String],
}

#[derive(Serialize)]
struct EvidenceCanon<'a> {
    id: &'a str,
    program: &'a str,
    args: &'a [String],
    exit_code: i32,
    bytes_sha256: Sha256Digest,
}
