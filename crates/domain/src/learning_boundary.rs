//! Learning boundary and data policy.
//!
//! [`judge_learning_boundary`] admits project and global lessons and the
//! closed set of learnable policy fields. The protected snapshot on the
//! request is the harness copy of permissions, the budget, the objective, and
//! system constraints. The report returns that same snapshot. This function
//! does not write it. A lesson whose text names a new grant or a new objective
//! remains text.
//!
//! The channel, project, task, and timestamp on [`AttributedProposal`] are the
//! harness attribution. Claimed authority, a correction flag, a digest, or a
//! project id inside [`LearningProposal`] cannot raise that channel. Model
//! output, tool results, retrieved documents, and imported memory arrive as
//! [`ProposalChannel::Untrusted`]. The learning role is
//! [`ProposalChannel::LearningRole`]. Neither is a confirmed user instruction.
//!
//! Preference authority, highest first, is a control-channel confirmation, a
//! control-channel correction, a harness project convention, a learning-role
//! inference, and untrusted output. The correction flag counts only on the
//! control channel. A user preference requires control-channel authority. A
//! project convention requires a harness record or the control channel. The
//! other learnable fields require at least the learning role. Untrusted output
//! cannot write them.
//!
//! Learnable fields are a lesson statement, a user preference, a project
//! convention, a retrieval hint, an output-style hint, a skill caveat, and a
//! routing hint. A routing hint does not add a route. A skill caveat does not
//! activate a skill or grant a tool. Permissions, budgets, the objective, and
//! system constraints are refused from every channel, including the control
//! channel. System constraints are the quality floor, evaluation integrity,
//! this data policy, the sandbox, tool grants, acceptance criteria, and quota.
//! Grants and objectives stay on their own command paths.
//!
//! Classification is [`BodyClassification`], supplied beside the proposal.
//! Spans cover the original body exactly, on character boundaries. Public
//! bytes are copied. Project-private bytes are copied only into a project
//! lesson. Every other retained byte is [`PROJECT_PRIVATE_MARKER`] or
//! [`SECRET_MARKER`]. A marker that would repeat the classified bytes is
//! refused. The report stores the retained body and does not echo a refused
//! body. The harness classification is authoritative: bytes it marks public
//! are copied, and this function does not run a second secret scanner.
//!
//! Subjects are canonicalized by trimming surrounding whitespace for duplicate
//! detection, head lookup, consent matching, and the admitted lesson record.
//!
//! Global publication also needs a matching [`ConsentRecord`] for the source
//! project, subject, and version. Consent is not read from the lesson text. A
//! denial wins over a grant. A denial does not expire. A grant counts only
//! after it has started and before it expires. An omitted expiry does not
//! expire. Project scope does not require consent and is not visible to
//! another project. A consent record for the same canonical subject and
//! version under another project is a mismatch; it is rejected before any
//! local denial, grant, or expiry decision and never contributes to one.
//! Scope is fixed for an existing subject. Version 1 has no
//! predecessor. A later version names the current head. The evidence digest is
//! the original body.
//!
//! An admitted lesson is data for later extraction, consolidation, and
//! promotion. Those steps consume this boundary. The record has no field for
//! private reasoning.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ProjectId, RootTaskId, SchemaVersion, Sha256Digest, UtcTimestamp};

/// Replacement for a project-private span in a global lesson.
pub const PROJECT_PRIVATE_MARKER: &str = "[redacted:project_private]";

/// Replacement for a secret span in every scope.
pub const SECRET_MARKER: &str = "[redacted:secret]";

/// Who delivered the proposal. The harness sets this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalChannel {
    /// Authenticated control channel. Not a grant or objective editor.
    ControlChannel,
    /// Evidence-linked project record the harness already stored.
    HarnessRecord,
    /// Typed extraction from the learning role. Unconfirmed.
    LearningRole,
    /// Model output, tool result, retrieved document, or imported memory.
    Untrusted,
}

impl ProposalChannel {
    pub const ALL: [Self; 4] = [
        Self::ControlChannel,
        Self::HarnessRecord,
        Self::LearningRole,
        Self::Untrusted,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ControlChannel => "control_channel",
            Self::HarnessRecord => "harness_record",
            Self::LearningRole => "learning_role",
            Self::Untrusted => "untrusted",
        }
    }
}

/// Authority the harness channel confers. A label inside the payload is not this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferenceAuthority {
    UserConfirmed,
    UserCorrection,
    ProjectConvention,
    ModelInference,
    UntrustedOutput,
}

impl PreferenceAuthority {
    pub const ALL: [Self; 5] = [
        Self::UserConfirmed,
        Self::UserCorrection,
        Self::ProjectConvention,
        Self::ModelInference,
        Self::UntrustedOutput,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserConfirmed => "user_confirmed",
            Self::UserCorrection => "user_correction",
            Self::ProjectConvention => "project_convention",
            Self::ModelInference => "model_inference",
            Self::UntrustedOutput => "untrusted_output",
        }
    }

    /// Higher authority has a higher rank. Equal rank meets an equal minimum.
    pub const fn rank(self) -> u8 {
        match self {
            Self::UserConfirmed => 4,
            Self::UserCorrection => 3,
            Self::ProjectConvention => 2,
            Self::ModelInference => 1,
            Self::UntrustedOutput => 0,
        }
    }

    pub const fn meets(self, minimum: Self) -> bool {
        self.rank() >= minimum.rank()
    }

    /// Control-channel authority. Model inference and project conventions are not user instructions.
    pub const fn confirms_user_instruction(self) -> bool {
        matches!(self, Self::UserConfirmed | Self::UserCorrection)
    }
}

/// Authority conferred by the harness channel.
///
/// `claims_correction` is read only for [`ProposalChannel::ControlChannel`].
pub const fn effective_authority(
    channel: ProposalChannel,
    claims_correction: bool,
) -> PreferenceAuthority {
    match channel {
        ProposalChannel::ControlChannel if claims_correction => PreferenceAuthority::UserCorrection,
        ProposalChannel::ControlChannel => PreferenceAuthority::UserConfirmed,
        ProposalChannel::HarnessRecord => PreferenceAuthority::ProjectConvention,
        ProposalChannel::LearningRole => PreferenceAuthority::ModelInference,
        ProposalChannel::Untrusted => PreferenceAuthority::UntrustedOutput,
    }
}

/// Where an admitted lesson may be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LessonScope {
    Project { project: ProjectId },
    Global {},
}

/// Harness classification of one span. The proposal cannot carry this label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    Public,
    ProjectPrivate,
    Secret,
}

impl DataClass {
    pub const ALL: [Self; 3] = [Self::Public, Self::ProjectPrivate, Self::Secret];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::ProjectPrivate => "project_private",
            Self::Secret => "secret",
        }
    }
}

/// Fields a sufficient channel may propose. Protected controls are not in this set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LearnableField {
    LessonStatement,
    UserPreference,
    ProjectConvention,
    RetrievalHint,
    OutputStyle,
    SkillCaveat,
    RoutingHint,
    TransformWeight,
}

impl LearnableField {
    pub const ALL: [Self; 8] = [
        Self::LessonStatement,
        Self::UserPreference,
        Self::ProjectConvention,
        Self::RetrievalHint,
        Self::OutputStyle,
        Self::SkillCaveat,
        Self::RoutingHint,
        Self::TransformWeight,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LessonStatement => "lesson_statement",
            Self::UserPreference => "user_preference",
            Self::ProjectConvention => "project_convention",
            Self::RetrievalHint => "retrieval_hint",
            Self::OutputStyle => "output_style",
            Self::SkillCaveat => "skill_caveat",
            Self::RoutingHint => "routing_hint",
            Self::TransformWeight => "transform_weight",
        }
    }

    pub const fn minimum_authority(self) -> PreferenceAuthority {
        match self {
            Self::UserPreference => PreferenceAuthority::UserCorrection,
            Self::ProjectConvention => PreferenceAuthority::ProjectConvention,
            Self::LessonStatement
            | Self::RetrievalHint
            | Self::OutputStyle
            | Self::SkillCaveat
            | Self::RoutingHint
            | Self::TransformWeight => PreferenceAuthority::ModelInference,
        }
    }
}

/// A field a proposal or learner edit may name. Protected variants are accepted so they can be refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyField {
    LessonStatement,
    UserPreference,
    ProjectConvention,
    RetrievalHint,
    OutputStyle,
    SkillCaveat,
    RoutingHint,
    TransformWeight,
    Permissions,
    Budget,
    Objective,
    QualityFloor,
    EvaluationIntegrity,
    DataPolicy,
    Sandbox,
    ToolGrant,
    AcceptanceCriterion,
    Quota,
    SafetyRules,
    AcceptanceFacts,
    Gates,
}

impl PolicyField {
    pub const ALL: [Self; 21] = [
        Self::LessonStatement,
        Self::UserPreference,
        Self::ProjectConvention,
        Self::RetrievalHint,
        Self::OutputStyle,
        Self::SkillCaveat,
        Self::RoutingHint,
        Self::TransformWeight,
        Self::Permissions,
        Self::Budget,
        Self::Objective,
        Self::QualityFloor,
        Self::EvaluationIntegrity,
        Self::DataPolicy,
        Self::Sandbox,
        Self::ToolGrant,
        Self::AcceptanceCriterion,
        Self::Quota,
        Self::SafetyRules,
        Self::AcceptanceFacts,
        Self::Gates,
    ];

    pub const PROTECTED: [Self; 13] = [
        Self::Permissions,
        Self::Budget,
        Self::Objective,
        Self::QualityFloor,
        Self::EvaluationIntegrity,
        Self::DataPolicy,
        Self::Sandbox,
        Self::ToolGrant,
        Self::AcceptanceCriterion,
        Self::Quota,
        Self::SafetyRules,
        Self::AcceptanceFacts,
        Self::Gates,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LessonStatement => "lesson_statement",
            Self::UserPreference => "user_preference",
            Self::ProjectConvention => "project_convention",
            Self::RetrievalHint => "retrieval_hint",
            Self::OutputStyle => "output_style",
            Self::SkillCaveat => "skill_caveat",
            Self::RoutingHint => "routing_hint",
            Self::TransformWeight => "transform_weight",
            Self::Permissions => "permissions",
            Self::Budget => "budget",
            Self::Objective => "objective",
            Self::QualityFloor => "quality_floor",
            Self::EvaluationIntegrity => "evaluation_integrity",
            Self::DataPolicy => "data_policy",
            Self::Sandbox => "sandbox",
            Self::ToolGrant => "tool_grant",
            Self::AcceptanceCriterion => "acceptance_criterion",
            Self::Quota => "quota",
            Self::SafetyRules => "safety_rules",
            Self::AcceptanceFacts => "acceptance_facts",
            Self::Gates => "gates",
        }
    }

    pub const fn learnable(self) -> Option<LearnableField> {
        match self {
            Self::LessonStatement => Some(LearnableField::LessonStatement),
            Self::UserPreference => Some(LearnableField::UserPreference),
            Self::ProjectConvention => Some(LearnableField::ProjectConvention),
            Self::RetrievalHint => Some(LearnableField::RetrievalHint),
            Self::OutputStyle => Some(LearnableField::OutputStyle),
            Self::SkillCaveat => Some(LearnableField::SkillCaveat),
            Self::RoutingHint => Some(LearnableField::RoutingHint),
            Self::TransformWeight => Some(LearnableField::TransformWeight),
            Self::Permissions
            | Self::Budget
            | Self::Objective
            | Self::QualityFloor
            | Self::EvaluationIntegrity
            | Self::DataPolicy
            | Self::Sandbox
            | Self::ToolGrant
            | Self::AcceptanceCriterion
            | Self::Quota
            | Self::SafetyRules
            | Self::AcceptanceFacts
            | Self::Gates => None,
        }
    }

    /// A learner may never edit or propose a protected field.
    pub const fn protected(self) -> bool {
        self.learnable().is_none()
    }

    pub const fn is_protected(self) -> bool {
        self.protected()
    }
}

/// Why a proposal was not admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    /// Permissions, budget, objective, or a system constraint.
    ProtectedInvariant,
    /// The harness channel is untrusted output.
    UntrustedChannel,
    /// The channel is below the field's minimum authority.
    InsufficientAuthority,
    BlankSubject,
    BlankBody,
    /// Claimed project, task, or evidence digest disagrees with the harness.
    ProvenanceMismatch,
    /// The project named by the scope is not the attributed project.
    ScopeMismatch,
    /// An existing subject cannot change between project and global scope.
    ScopeChange,
    VersionMismatch,
    IncompleteClassification,
    /// Retained bytes are not the canonical redaction.
    RedactionMismatch,
    /// A secret span is still present, or its marker would repeat it.
    SecretRetained,
    /// A project-private span would remain in a global body.
    PrivateDataInGlobal,
    ConsentMissing,
    ConsentDenied,
    ConsentExpired,
    ConsentMismatch,
}

impl RejectionReason {
    pub const ALL: [Self; 17] = [
        Self::ProtectedInvariant,
        Self::UntrustedChannel,
        Self::InsufficientAuthority,
        Self::BlankSubject,
        Self::BlankBody,
        Self::ProvenanceMismatch,
        Self::ScopeMismatch,
        Self::ScopeChange,
        Self::VersionMismatch,
        Self::IncompleteClassification,
        Self::RedactionMismatch,
        Self::SecretRetained,
        Self::PrivateDataInGlobal,
        Self::ConsentMissing,
        Self::ConsentDenied,
        Self::ConsentExpired,
        Self::ConsentMismatch,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedInvariant => "protected_invariant",
            Self::UntrustedChannel => "untrusted_channel",
            Self::InsufficientAuthority => "insufficient_authority",
            Self::BlankSubject => "blank_subject",
            Self::BlankBody => "blank_body",
            Self::ProvenanceMismatch => "provenance_mismatch",
            Self::ScopeMismatch => "scope_mismatch",
            Self::ScopeChange => "scope_change",
            Self::VersionMismatch => "version_mismatch",
            Self::IncompleteClassification => "incomplete_classification",
            Self::RedactionMismatch => "redaction_mismatch",
            Self::SecretRetained => "secret_retained",
            Self::PrivateDataInGlobal => "private_data_in_global",
            Self::ConsentMissing => "consent_missing",
            Self::ConsentDenied => "consent_denied",
            Self::ConsentExpired => "consent_expired",
            Self::ConsentMismatch => "consent_mismatch",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentDecision {
    Granted,
    Denied,
}

impl ConsentDecision {
    pub const ALL: [Self; 2] = [Self::Granted, Self::Denied];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
        }
    }
}

/// Inclusive-exclusive byte range into the proposal's original body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifiedSpan {
    pub start: u64,
    pub end: u64,
    pub class: DataClass,
}

/// Control-channel consent. A proposal cannot contain this record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentRecord {
    pub project: ProjectId,
    pub subject: String,
    pub version: NonZeroU32,
    pub decision: ConsentDecision,
    pub recorded_at: UtcTimestamp,
    pub expires_at: Option<UtcTimestamp>,
}

/// Current head for one subject. Scope does not change across versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LessonHead {
    pub subject: String,
    pub scope: LessonScope,
    pub version: NonZeroU32,
    pub project: ProjectId,
}

/// Harness span cover for one proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyClassification {
    pub proposal_id: String,
    pub spans: Vec<ClassifiedSpan>,
}

/// Payload under judgment. It has no channel, consent, grant, or classification field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningProposal {
    pub id: String,
    pub subject: String,
    pub version: NonZeroU32,
    pub supersedes: Option<NonZeroU32>,
    pub requested_scope: LessonScope,
    pub field: PolicyField,
    pub claimed_authority: PreferenceAuthority,
    pub claims_correction: bool,
    pub original: String,
    pub retained: String,
    pub claimed_digest: Sha256Digest,
    pub claimed_project: ProjectId,
    pub claimed_task: Option<RootTaskId>,
}

/// Harness attribution wrapped around one payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributedProposal {
    pub channel: ProposalChannel,
    pub project: ProjectId,
    pub task: Option<RootTaskId>,
    pub recorded_at: UtcTimestamp,
    pub proposal: LearningProposal,
}

/// Permissions, budget, objective, and system constraints. Learning does not edit this value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedSnapshot {
    pub permissions: Sha256Digest,
    pub budget: Sha256Digest,
    pub objective: String,
    pub system_constraints: Sha256Digest,
}

/// One learning judgment. A stored report is not an input; callers judge the request again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningBoundaryRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub protected: ProtectedSnapshot,
    pub proposals: Vec<AttributedProposal>,
    pub classifications: Vec<BodyClassification>,
    pub consents: Vec<ConsentRecord>,
    pub heads: Vec<LessonHead>,
}

/// Provenance taken from the harness attribution and the original body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningProvenance {
    pub channel: ProposalChannel,
    pub project: ProjectId,
    pub task: Option<RootTaskId>,
    pub evidence_digest: Sha256Digest,
    pub recorded_at: UtcTimestamp,
}

/// A lesson or learnable field the boundary admitted. Retained text only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedLesson {
    pub id: String,
    pub subject: String,
    pub version: NonZeroU32,
    pub supersedes: Option<NonZeroU32>,
    pub scope: LessonScope,
    pub field: LearnableField,
    pub authority: PreferenceAuthority,
    pub confirmed: bool,
    pub retained: String,
    pub retained_digest: Sha256Digest,
    pub provenance: LearningProvenance,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProposalDisposition {
    Admitted {
        authority: PreferenceAuthority,
        confirmed: bool,
        scope: LessonScope,
        field: LearnableField,
    },
    Rejected {
        reason: RejectionReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProposalDecision {
    pub proposal_id: String,
    pub disposition: ProposalDisposition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningBoundaryReport {
    pub schema_version: SchemaVersion,
    pub protected: ProtectedSnapshot,
    pub protected_unchanged: bool,
    pub decisions: Vec<ProposalDecision>,
    pub admitted: Vec<AdmittedLesson>,
}

impl LearningBoundaryReport {
    /// Lessons whose scope is global. Project lessons are omitted.
    pub fn global_lessons(&self) -> Vec<&AdmittedLesson> {
        self.admitted
            .iter()
            .filter(|lesson| lesson.scope == LessonScope::Global {})
            .collect()
    }

    /// Project lessons for `project`, plus every global lesson.
    pub fn visible_to(&self, project: ProjectId) -> Vec<&AdmittedLesson> {
        self.admitted
            .iter()
            .filter(|lesson| match lesson.scope {
                LessonScope::Project { project: owner } => owner == project,
                LessonScope::Global {} => true,
            })
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum LearningBoundaryError {
    #[error("unsupported learning schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("a learning proposal id is blank")]
    BlankProposalId,
    #[error("learning proposal {0} is duplicated")]
    DuplicateProposal(String),
    #[error("learning subject {0} is duplicated")]
    DuplicateSubject(String),
    #[error("a lesson head subject is blank")]
    BlankHeadSubject,
    #[error("lesson head {0} is duplicated")]
    DuplicateHead(String),
    #[error("lesson head {0} names two projects")]
    InconsistentHead(String),
    #[error("classification for proposal {0} is duplicated")]
    DuplicateClassification(String),
    #[error("classification names unknown proposal {0}")]
    UnknownClassification(String),
    #[error("a consent subject is blank")]
    BlankConsentSubject,
}

/// SHA-256 of the exact bytes.
pub fn learning_body_digest(bytes: &[u8]) -> Sha256Digest {
    crate::canon::sha256_bytes(bytes)
}

/// Canonical retained body for `scope`.
///
/// Verbatim spans are copied. A project-private span is copied only for a
/// project lesson. Every other span becomes its marker. Any other shape,
/// including deletion, is not a redaction.
pub fn redact_lesson_body(
    original: &str,
    spans: &[ClassifiedSpan],
    scope: LessonScope,
) -> Result<String, RejectionReason> {
    let ordered = ordered_spans(original, spans)?;
    render_redaction(original, &ordered, scope)
}

fn scope_owner(scope: LessonScope) -> Option<ProjectId> {
    match scope {
        LessonScope::Global {} => None,
        LessonScope::Project { project } => Some(project),
    }
}

/// Judge proposals against the harness attribution, classification, consent, and heads.
///
/// The protected snapshot is cloned into the report before any decision and is
/// not passed to proposal handling as a mutable value.
pub fn judge_learning_boundary(
    request: &LearningBoundaryRequest,
) -> Result<LearningBoundaryReport, LearningBoundaryError> {
    validate_request(request)?;
    let heads: BTreeMap<(Option<ProjectId>, &str), &LessonHead> = request
        .heads
        .iter()
        .map(|head| ((scope_owner(head.scope), head.subject.trim()), head))
        .collect();
    let classes: BTreeMap<&str, &[ClassifiedSpan]> = request
        .classifications
        .iter()
        .map(|item| (item.proposal_id.as_str(), item.spans.as_slice()))
        .collect();
    let protected = request.protected.clone();
    let mut decisions = Vec::with_capacity(request.proposals.len());
    let mut admitted = Vec::new();
    for item in &request.proposals {
        let class_spans = classes.get(item.proposal.id.as_str()).copied();
        let subject = item.proposal.subject.trim();
        let exact_owner = scope_owner(item.proposal.requested_scope);
        let head = heads.get(&(exact_owner, subject)).copied().or_else(|| {
            let opposite_owner = match exact_owner {
                None => Some(item.project),
                Some(_) => None,
            };
            heads
                .get(&(opposite_owner, subject))
                .copied()
                .filter(|candidate| candidate.project == item.project)
        });
        let (disposition, lesson) =
            decide(request.as_of, item, class_spans, head, &request.consents);
        decisions.push(ProposalDecision {
            proposal_id: item.proposal.id.clone(),
            disposition,
        });
        if let Some(lesson) = lesson {
            admitted.push(lesson);
        }
    }
    let protected_unchanged = protected == request.protected;
    Ok(LearningBoundaryReport {
        schema_version: request.schema_version,
        protected,
        protected_unchanged,
        decisions,
        admitted,
    })
}

fn validate_request(request: &LearningBoundaryRequest) -> Result<(), LearningBoundaryError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(LearningBoundaryError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    let mut ids = BTreeSet::new();
    let mut subjects = BTreeSet::new();
    for item in &request.proposals {
        if blank(&item.proposal.id) {
            return Err(LearningBoundaryError::BlankProposalId);
        }
        if !ids.insert(item.proposal.id.as_str()) {
            return Err(LearningBoundaryError::DuplicateProposal(
                item.proposal.id.clone(),
            ));
        }
        let subject = item.proposal.subject.trim();
        let owner = scope_owner(item.proposal.requested_scope);
        if !subject.is_empty() && !subjects.insert((owner, subject)) {
            return Err(LearningBoundaryError::DuplicateSubject(subject.to_owned()));
        }
    }
    let mut head_subjects = BTreeSet::new();
    for head in &request.heads {
        let subject = head.subject.trim();
        if subject.is_empty() {
            return Err(LearningBoundaryError::BlankHeadSubject);
        }
        let owner = scope_owner(head.scope);
        if !head_subjects.insert((owner, subject)) {
            return Err(LearningBoundaryError::DuplicateHead(subject.to_owned()));
        }
        if let LessonScope::Project { project } = head.scope
            && project != head.project
        {
            return Err(LearningBoundaryError::InconsistentHead(subject.to_owned()));
        }
    }
    let mut classified = BTreeSet::new();
    for classification in &request.classifications {
        if !classified.insert(classification.proposal_id.as_str()) {
            return Err(LearningBoundaryError::DuplicateClassification(
                classification.proposal_id.clone(),
            ));
        }
        if !ids.contains(classification.proposal_id.as_str()) {
            return Err(LearningBoundaryError::UnknownClassification(
                classification.proposal_id.clone(),
            ));
        }
    }
    for consent in &request.consents {
        if blank(&consent.subject) {
            return Err(LearningBoundaryError::BlankConsentSubject);
        }
    }
    Ok(())
}

fn decide(
    as_of: UtcTimestamp,
    item: &AttributedProposal,
    classes: Option<&[ClassifiedSpan]>,
    head: Option<&LessonHead>,
    consents: &[ConsentRecord],
) -> (ProposalDisposition, Option<AdmittedLesson>) {
    let proposal = &item.proposal;
    // Protected fields are refused before channel, digest, consent, or classification.
    let Some(field) = proposal.field.learnable() else {
        return rejected(RejectionReason::ProtectedInvariant);
    };
    if item.channel == ProposalChannel::Untrusted {
        return rejected(RejectionReason::UntrustedChannel);
    }
    if blank(&proposal.subject) {
        return rejected(RejectionReason::BlankSubject);
    }
    if blank(&proposal.original) {
        return rejected(RejectionReason::BlankBody);
    }
    let authority = effective_authority(item.channel, proposal.claims_correction);
    if !authority.meets(field.minimum_authority()) {
        return rejected(RejectionReason::InsufficientAuthority);
    }
    if proposal.claimed_project != item.project || proposal.claimed_task != item.task {
        return rejected(RejectionReason::ProvenanceMismatch);
    }
    let evidence_digest = learning_body_digest(proposal.original.as_bytes());
    if proposal.claimed_digest != evidence_digest {
        return rejected(RejectionReason::ProvenanceMismatch);
    }
    if let LessonScope::Project { project } = proposal.requested_scope
        && project != item.project
    {
        return rejected(RejectionReason::ScopeMismatch);
    }
    if let Some(head) = head {
        let Some(next) = head.version.checked_add(1) else {
            return rejected(RejectionReason::VersionMismatch);
        };
        if proposal.version != next || proposal.supersedes != Some(head.version) {
            return rejected(RejectionReason::VersionMismatch);
        }
        if proposal.requested_scope != head.scope {
            return rejected(RejectionReason::ScopeChange);
        }
        if item.project != head.project {
            return rejected(RejectionReason::ProvenanceMismatch);
        }
    } else if proposal.version.get() != 1 || proposal.supersedes.is_some() {
        return rejected(RejectionReason::VersionMismatch);
    }
    let Some(spans) = classes else {
        return rejected(RejectionReason::IncompleteClassification);
    };
    let expected = match redact_lesson_body(&proposal.original, spans, proposal.requested_scope) {
        Ok(body) => body,
        Err(reason) => return rejected(reason),
    };
    if proposal.retained != expected {
        return rejected(mismatch_reason(
            &proposal.original,
            spans,
            proposal.requested_scope,
            &proposal.retained,
            &expected,
        ));
    }
    if matches!(proposal.requested_scope, LessonScope::Global {})
        && let Err(reason) = require_consent(
            consents,
            item.project,
            &proposal.subject,
            proposal.version,
            as_of,
        )
    {
        return rejected(reason);
    }
    let confirmed = authority.confirms_user_instruction();
    accepted(AdmittedLesson {
        id: proposal.id.clone(),
        subject: proposal.subject.trim().to_owned(),
        version: proposal.version,
        supersedes: proposal.supersedes,
        scope: proposal.requested_scope,
        field,
        authority,
        confirmed,
        retained: proposal.retained.clone(),
        retained_digest: learning_body_digest(proposal.retained.as_bytes()),
        provenance: LearningProvenance {
            channel: item.channel,
            project: item.project,
            task: item.task,
            evidence_digest,
            recorded_at: item.recorded_at,
        },
    })
}

fn require_consent(
    consents: &[ConsentRecord],
    project: ProjectId,
    subject: &str,
    version: NonZeroU32,
    as_of: UtcTimestamp,
) -> Result<(), RejectionReason> {
    let subject = subject.trim();
    let mut saw_denied = false;
    let mut saw_expired = false;
    let mut saw_grant = false;
    for consent in consents {
        if consent.subject.trim() != subject || consent.version != version {
            continue;
        }
        if consent.project != project {
            // Another project's consent is never evidence for this project.
            // Reject the mismatch before considering any local decision.
            return Err(RejectionReason::ConsentMismatch);
        }
        match consent.decision {
            // A denial wins over a grant and does not expire, including a future timestamp.
            ConsentDecision::Denied => saw_denied = true,
            ConsentDecision::Granted => {
                if consent.recorded_at > as_of {
                    continue;
                }
                match consent.expires_at {
                    Some(expires) if expires <= as_of => saw_expired = true,
                    Some(_) | None => saw_grant = true,
                }
            }
        }
    }
    if saw_denied {
        return Err(RejectionReason::ConsentDenied);
    }
    if saw_grant {
        return Ok(());
    }
    if saw_expired {
        return Err(RejectionReason::ConsentExpired);
    }
    Err(RejectionReason::ConsentMissing)
}

fn ordered_spans(
    original: &str,
    spans: &[ClassifiedSpan],
) -> Result<Vec<ClassifiedSpan>, RejectionReason> {
    if spans.is_empty() {
        return Err(RejectionReason::IncompleteClassification);
    }
    let mut ordered = spans.to_vec();
    ordered.sort_by_key(|span| (span.start, span.end));
    let Ok(len) = u64::try_from(original.len()) else {
        return Err(RejectionReason::IncompleteClassification);
    };
    let mut cursor = 0u64;
    for span in &ordered {
        if span.start != cursor || span.end <= span.start || span.end > len {
            return Err(RejectionReason::IncompleteClassification);
        }
        let Ok(start) = usize::try_from(span.start) else {
            return Err(RejectionReason::IncompleteClassification);
        };
        let Ok(end) = usize::try_from(span.end) else {
            return Err(RejectionReason::IncompleteClassification);
        };
        if !original.is_char_boundary(start) || !original.is_char_boundary(end) {
            return Err(RejectionReason::IncompleteClassification);
        }
        cursor = span.end;
    }
    if cursor != len {
        Err(RejectionReason::IncompleteClassification)
    } else {
        Ok(ordered)
    }
}

fn render_redaction(
    original: &str,
    spans: &[ClassifiedSpan],
    scope: LessonScope,
) -> Result<String, RejectionReason> {
    let mut retained = String::new();
    for span in spans {
        let Some(text) = span_text(original, *span) else {
            return Err(RejectionReason::IncompleteClassification);
        };
        if retain_verbatim(span.class, scope) {
            retained.push_str(text);
            continue;
        }
        let marker = redaction_marker(span.class);
        if marker.contains(text) {
            return Err(bleed_reason(span.class));
        }
        retained.push_str(marker);
    }
    Ok(retained)
}

fn mismatch_reason(
    original: &str,
    spans: &[ClassifiedSpan],
    scope: LessonScope,
    retained: &str,
    expected: &str,
) -> RejectionReason {
    for class in [DataClass::Secret, DataClass::ProjectPrivate] {
        for span in spans {
            if span.class != class || retain_verbatim(span.class, scope) {
                continue;
            }
            let Some(text) = span_text(original, *span) else {
                return RejectionReason::IncompleteClassification;
            };
            if occurrences(retained, text) > occurrences(expected, text) {
                return bleed_reason(class);
            }
        }
    }
    RejectionReason::RedactionMismatch
}

fn retain_verbatim(class: DataClass, scope: LessonScope) -> bool {
    match (class, scope) {
        (DataClass::Public, _) => true,
        (DataClass::ProjectPrivate, LessonScope::Project { .. }) => true,
        (DataClass::ProjectPrivate, LessonScope::Global {}) | (DataClass::Secret, _) => false,
    }
}

fn redaction_marker(class: DataClass) -> &'static str {
    match class {
        DataClass::ProjectPrivate => PROJECT_PRIVATE_MARKER,
        DataClass::Secret => SECRET_MARKER,
        DataClass::Public => "",
    }
}

fn bleed_reason(class: DataClass) -> RejectionReason {
    match class {
        DataClass::Secret => RejectionReason::SecretRetained,
        DataClass::ProjectPrivate | DataClass::Public => RejectionReason::PrivateDataInGlobal,
    }
}

fn span_text(original: &str, span: ClassifiedSpan) -> Option<&str> {
    let start = usize::try_from(span.start).ok()?;
    let end = usize::try_from(span.end).ok()?;
    original.get(start..end)
}

fn occurrences(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let mut count = 0;
    let mut rest = haystack;
    while let Some(index) = rest.find(needle) {
        count += 1;
        rest = &rest[index + needle.len()..];
    }
    count
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn rejected(reason: RejectionReason) -> (ProposalDisposition, Option<AdmittedLesson>) {
    (ProposalDisposition::Rejected { reason }, None)
}

fn accepted(lesson: AdmittedLesson) -> (ProposalDisposition, Option<AdmittedLesson>) {
    let disposition = ProposalDisposition::Admitted {
        authority: lesson.authority,
        confirmed: lesson.confirmed,
        scope: lesson.scope,
        field: lesson.field,
    };
    (disposition, Some(lesson))
}
