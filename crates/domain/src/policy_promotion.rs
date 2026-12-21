//! Staged policy promotion, rollback, audit, and per-run version pinning
//! (P19.12).
//!
//! [`promote_policies`] replays one request into a deterministic report. A
//! policy version starts as [`PolicyStage::Candidate`] and reaches
//! [`PolicyStage::Validated`], [`PolicyStage::Canary`], and
//! [`PolicyStage::Active`] only through a [`PromotionEvent`], and only in that
//! order. [`PolicyStage::RolledBack`] and [`PolicyStage::Retired`] are
//! terminal for promotion: a rolled-back or retired version is never promoted
//! again.
//!
//! Evidence gates promotion. Moving to [`PolicyStage::Validated`] needs a
//! passing [`ObservationKind::Validation`] observation at or before the
//! event's sequence; moving to [`PolicyStage::Active`] needs a passing
//! [`ObservationKind::Canary`] observation. A promotion request whose latest
//! evidence fails is denied and the version rolls back; a promotion request
//! with no evidence at all is rejected. Any failing observation, of any kind,
//! rolls the version back at the observation's sequence: lost acceptance
//! facts, a recall surge, quality drift, or a success rate below the floor.
//! A rollback of the newest active version restores the newest remaining
//! active version of the same scope, which is the verified prior context.
//!
//! Attempts are version-pinned per run. Each [`PolicyAttempt`] resolves the
//! active version of its policy at its own start sequence, so a promotion or
//! rollback that lands later never changes a running attempt: changes apply
//! only at attempt startups. A version is eligible only for attempts whose
//! measured scope matches exactly: workload, task class, and route. An
//! attempt with no eligible active version runs the verified default
//! behavior.
//!
//! A [`PolicyBypass`] disables one declared transform of one version, or,
//! with no transform, every transform of that version. Bypasses also apply at
//! attempt startups: only a bypass recorded at or before the attempt's
//! sequence affects that attempt. A fully bypassed attempt falls back to the
//! verified default behavior for its transforms.
//!
//! A learner edit may name only a learnable [`PolicyField`]. An edit that
//! touches safety rules, acceptance facts, gates, the budget, or permissions
//! is rejected fail-closed.
//!
//! The audit trail is append-only and ordered by sequence, then action,
//! policy, version, stage endpoints, and reason. Blank or duplicate identifiers, zero
//! sequences, duplicate version sequences, unknown version or policy
//! references, illegal transitions, missing evidence, undeclared transform
//! bypasses, protected learner edits, invalid observations, invalid gates,
//! unsupported schemas, and unknown JSON fields are rejected. All arithmetic
//! is checked.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ModelRoute, SchemaVersion, UtcTimestamp};

/// Lifecycle stage of a policy version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyStage {
    Candidate,
    Validated,
    Canary,
    Active,
    RolledBack,
    Retired,
}

impl PolicyStage {
    pub const ALL: [Self; 6] = [
        Self::Candidate,
        Self::Validated,
        Self::Canary,
        Self::Active,
        Self::RolledBack,
        Self::Retired,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Validated => "validated",
            Self::Canary => "canary",
            Self::Active => "active",
            Self::RolledBack => "rolled_back",
            Self::Retired => "retired",
        }
    }

    /// Whether a version may move from this stage to `to`.
    ///
    /// Promotion follows one path and never skips a stage. Rollback is
    /// available from every promotable stage, including the candidate stage
    /// so a never-promoted version can be rolled back. Only an active or
    /// rolled-back version may be retired.
    pub const fn can_transition_to(self, to: Self) -> bool {
        matches!(
            (self, to),
            (Self::Candidate, Self::Validated)
                | (Self::Validated, Self::Canary)
                | (Self::Canary, Self::Active)
                | (Self::Candidate, Self::RolledBack)
                | (Self::Validated, Self::RolledBack)
                | (Self::Canary, Self::RolledBack)
                | (Self::Active, Self::RolledBack)
                | (Self::Active, Self::Retired)
                | (Self::RolledBack, Self::Retired)
        )
    }

    /// Whether this stage is a forward promotion target.
    pub const fn promotes(self) -> bool {
        matches!(self, Self::Validated | Self::Canary | Self::Active)
    }
}

/// What an observation measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    /// Offline validation on unseen cases. Gates the validated stage.
    Validation,
    /// Bounded live canary. Gates the active stage.
    Canary,
    /// Post-promotion monitoring. Gates nothing, but can roll back.
    Monitoring,
}

impl ObservationKind {
    pub const ALL: [Self; 3] = [Self::Validation, Self::Canary, Self::Monitoring];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Validation => "validation",
            Self::Canary => "canary",
            Self::Monitoring => "monitoring",
        }
    }
}

/// Gate thresholds for promotion and rollback. Rates and deltas are fixed
/// point millionths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionGates {
    /// Minimum measured attempts before evidence can promote a version.
    pub min_evidence_attempts: u32,
    /// Minimum verified success rate in millionths.
    pub min_success_rate_millionths: u32,
    /// Maximum tolerated recall triggers. Exceeding it is a recall surge.
    pub max_recall_triggers: u32,
    /// Minimum tolerated quality delta in millionths.
    pub min_quality_delta_millionths: i64,
}

/// The measured workload a policy version was evaluated on.
///
/// A version is eligible only for attempts with an identical scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredScope {
    pub workload: String,
    pub task_class: String,
    pub route: ModelRoute,
}

/// One versioned policy in one measured scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyVersion {
    pub id: String,
    /// Policy family the version belongs to.
    pub policy_id: String,
    /// Ordering of the version within its family. Strictly increasing.
    pub sequence: u64,
    pub scope: MeasuredScope,
    /// Transforms the version applies. Bypasses may disable these.
    pub transforms: Vec<String>,
}

/// An explicit lifecycle move requested for one version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionEvent {
    pub id: String,
    pub version: String,
    pub to: PolicyStage,
    pub sequence: u64,
    pub reason: String,
}

/// One measurement of a policy version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionObservation {
    pub id: String,
    pub version: String,
    pub kind: ObservationKind,
    pub sequence: u64,
    pub attempts: u32,
    pub successes: u32,
    pub recall_triggers: u32,
    /// A required acceptance fact was present while the policy was measured.
    pub acceptance_fact_present: bool,
    pub quality_delta_millionths: i64,
}

/// One attempt that must be pinned to a policy version at its start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAttempt {
    pub id: String,
    pub policy_id: String,
    /// Start sequence of the attempt.
    pub sequence: u64,
    pub scope: MeasuredScope,
}

/// A bypass of one transform, or of every transform, of one version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBypass {
    pub id: String,
    pub version: String,
    pub sequence: u64,
    /// `None` disables every transform of the version.
    pub transform: Option<String>,
    pub reason: String,
}

/// A learner-supplied edit of one policy field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearnerEdit {
    pub id: String,
    pub version: String,
    pub field: PolicyField,
    pub proposed_value: String,
}

/// A field a learner edit may name. Protected variants are accepted so they
/// can be refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyField {
    LessonStatement,
    RetrievalHint,
    OutputStyle,
    SkillCaveat,
    RoutingHint,
    TransformWeight,
    SafetyRules,
    AcceptanceFacts,
    Gates,
    Budget,
    Permissions,
}

impl PolicyField {
    pub const ALL: [Self; 11] = [
        Self::LessonStatement,
        Self::RetrievalHint,
        Self::OutputStyle,
        Self::SkillCaveat,
        Self::RoutingHint,
        Self::TransformWeight,
        Self::SafetyRules,
        Self::AcceptanceFacts,
        Self::Gates,
        Self::Budget,
        Self::Permissions,
    ];

    pub const PROTECTED: [Self; 5] = [
        Self::SafetyRules,
        Self::AcceptanceFacts,
        Self::Gates,
        Self::Budget,
        Self::Permissions,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LessonStatement => "lesson_statement",
            Self::RetrievalHint => "retrieval_hint",
            Self::OutputStyle => "output_style",
            Self::SkillCaveat => "skill_caveat",
            Self::RoutingHint => "routing_hint",
            Self::TransformWeight => "transform_weight",
            Self::SafetyRules => "safety_rules",
            Self::AcceptanceFacts => "acceptance_facts",
            Self::Gates => "gates",
            Self::Budget => "budget",
            Self::Permissions => "permissions",
        }
    }

    /// A learner may never edit a protected field.
    pub const fn protected(self) -> bool {
        matches!(
            self,
            Self::SafetyRules
                | Self::AcceptanceFacts
                | Self::Gates
                | Self::Budget
                | Self::Permissions
        )
    }
}

/// Request for the staged policy promotion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPromotionRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub gates: PromotionGates,
    pub versions: Vec<PolicyVersion>,
    pub events: Vec<PromotionEvent>,
    pub observations: Vec<PromotionObservation>,
    pub attempts: Vec<PolicyAttempt>,
    pub bypasses: Vec<PolicyBypass>,
    pub edits: Vec<LearnerEdit>,
}

/// Derived verdict for one observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationVerdict {
    Pass,
    InsufficientEvidence,
    SuccessBelowFloor,
    QualityDrift,
    LostAcceptanceFact,
    RecallSurge,
}

impl ObservationVerdict {
    pub const ALL: [Self; 6] = [
        Self::Pass,
        Self::InsufficientEvidence,
        Self::SuccessBelowFloor,
        Self::QualityDrift,
        Self::LostAcceptanceFact,
        Self::RecallSurge,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::SuccessBelowFloor => "success_below_floor",
            Self::QualityDrift => "quality_drift",
            Self::LostAcceptanceFact => "lost_acceptance_fact",
            Self::RecallSurge => "recall_surge",
        }
    }

    /// Whether the observation rolls the measured version back.
    pub const fn failed(self) -> bool {
        matches!(
            self,
            Self::SuccessBelowFloor
                | Self::QualityDrift
                | Self::LostAcceptanceFact
                | Self::RecallSurge
        )
    }

    /// Whether the observation may gate a promotion.
    pub const fn promotable(self) -> bool {
        matches!(self, Self::Pass)
    }
}

/// A failure condition a caller can simulate to exercise rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradationKind {
    /// A quality shift large enough to fail the quality floor.
    ModelDrift,
    /// A required acceptance fact is missing.
    LostAcceptanceFact,
    /// The policy over-triggers past the recall ceiling.
    RecallSurge,
}

impl DegradationKind {
    pub const ALL: [Self; 3] = [
        Self::ModelDrift,
        Self::LostAcceptanceFact,
        Self::RecallSurge,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModelDrift => "model_drift",
            Self::LostAcceptanceFact => "lost_acceptance_fact",
            Self::RecallSurge => "recall_surge",
        }
    }
}

/// Kind of audit entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// A legal forward stage move.
    Transition,
    /// A requested promotion that the evidence or the version's stage denied.
    PromotionDenied,
    /// An automatic rollback from failing evidence.
    Rollback,
    /// An operator-requested rollback.
    ExplicitRollback,
    /// Retirement of an active or rolled-back version.
    Retired,
    /// A per-transform or global bypass declaration.
    Bypass,
}

impl AuditAction {
    pub const ALL: [Self; 6] = [
        Self::Transition,
        Self::PromotionDenied,
        Self::Rollback,
        Self::ExplicitRollback,
        Self::Retired,
        Self::Bypass,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Transition => "transition",
            Self::PromotionDenied => "promotion_denied",
            Self::Rollback => "rollback",
            Self::ExplicitRollback => "explicit_rollback",
            Self::Retired => "retired",
            Self::Bypass => "bypass",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Transition => 0,
            Self::PromotionDenied => 1,
            Self::Rollback => 2,
            Self::ExplicitRollback => 3,
            Self::Retired => 4,
            Self::Bypass => 5,
        }
    }
}

/// One append-only audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub sequence: u64,
    pub policy: Option<String>,
    pub version: Option<String>,
    pub action: AuditAction,
    pub from: Option<PolicyStage>,
    pub to: Option<PolicyStage>,
    pub reason: String,
}

/// Final state of one policy version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionReport {
    pub id: String,
    pub policy_id: String,
    pub sequence: u64,
    pub scope: MeasuredScope,
    pub final_stage: PolicyStage,
    /// Sequence of the move to [`PolicyStage::Active`], if it happened.
    pub activated_at: Option<u64>,
    pub rollback_reason: Option<String>,
}

/// Derived verdict for one observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservationReport {
    pub id: String,
    pub version: String,
    pub kind: ObservationKind,
    pub sequence: u64,
    pub verdict: ObservationVerdict,
}

/// Which policy an attempt actually runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptPolicySource {
    /// An active version eligible for the attempt's measured scope.
    Active,
    /// No eligible active version; the verified default behavior runs.
    VerifiedDefault,
}

impl AttemptPolicySource {
    pub const ALL: [Self; 2] = [Self::Active, Self::VerifiedDefault];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::VerifiedDefault => "verified_default",
        }
    }
}

/// Bypasses applied to one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BypassApplication {
    /// Bypass ids that applied, in sequence order.
    pub bypasses: Vec<String>,
    /// A global bypass disabled every transform.
    pub all_transforms: bool,
    /// Individually disabled transforms, sorted. Empty when global.
    pub disabled_transforms: Vec<String>,
}

/// Derived policy for one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptResolution {
    pub id: String,
    pub policy_id: String,
    pub sequence: u64,
    pub scope: MeasuredScope,
    pub pinned_version: Option<String>,
    pub source: AttemptPolicySource,
    /// The pinned version rolled back after the attempt started.
    pub retained_after_rollback: bool,
    pub bypass: Option<BypassApplication>,
}

/// Report of the staged policy promotion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPromotionReport {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    /// True when no version is active for any scope.
    pub fail_closed: bool,
    pub versions: Vec<VersionReport>,
    pub observations: Vec<ObservationReport>,
    pub audit: Vec<AuditEntry>,
    pub attempts: Vec<AttemptResolution>,
    /// Learnable edits that were accepted, sorted by id.
    pub accepted_edits: Vec<String>,
}

/// Why the staged policy promotion rejects a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyPromotionError {
    #[error("unsupported policy promotion schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("policy promotion field {field} is blank")]
    BlankField { field: &'static str },
    #[error("policy promotion has no versions")]
    NoVersions,
    #[error("policy version {0} is duplicated")]
    DuplicateVersion(String),
    #[error("policy {policy} has more than one version at sequence {sequence}")]
    DuplicateVersionSequence { policy: String, sequence: u64 },
    #[error("policy version {version} declares transform {transform} more than once")]
    DuplicateTransform { version: String, transform: String },
    #[error("policy promotion field {field} sequence is zero")]
    ZeroSequence { field: &'static str },
    #[error("policy promotion event {0} is duplicated")]
    DuplicateEvent(String),
    #[error("policy promotion observation {0} is duplicated")]
    DuplicateObservation(String),
    #[error("policy attempt {0} is duplicated")]
    DuplicateAttempt(String),
    #[error("policy bypass {0} is duplicated")]
    DuplicateBypass(String),
    #[error("learner edit {0} is duplicated")]
    DuplicateEdit(String),
    #[error("policy version {0} is unknown")]
    UnknownVersion(String),
    #[error("policy {0} is unknown")]
    UnknownPolicy(String),
    #[error("policy version {version} does not declare transform {transform}")]
    UnknownTransform { version: String, transform: String },
    #[error("policy version {version} already bypasses transform {transform:?}")]
    ConflictingBypass {
        version: String,
        transform: Option<String>,
    },
    #[error("policy version {version} cannot move from {from:?} to {to:?}")]
    IllegalTransition {
        version: String,
        from: PolicyStage,
        to: PolicyStage,
    },
    #[error("policy version {version} has no evidence for the {stage:?} stage")]
    MissingEvidence { version: String, stage: PolicyStage },
    #[error("learner edit {edit} touches protected field {field:?}")]
    ProtectedFieldEdit { edit: String, field: PolicyField },
    #[error("policy promotion observation {id} is invalid: {reason}")]
    InvalidObservation { id: String, reason: &'static str },
    #[error("promotion gate {field} is out of range")]
    InvalidGate { field: &'static str },
    #[error("policy promotion arithmetic overflowed")]
    Overflow,
}

/// The stage a version must hold before an observation of `kind` can promote
/// it to `stage`.
fn promotion_evidence(stage: PolicyStage) -> Option<ObservationKind> {
    match stage {
        PolicyStage::Validated => Some(ObservationKind::Validation),
        PolicyStage::Active => Some(ObservationKind::Canary),
        _ => None,
    }
}

fn success_rate_millionths(observation: &PromotionObservation) -> u32 {
    if observation.attempts == 0 {
        return 0;
    }
    let attempts = u64::from(observation.attempts);
    let successes = u64::from(observation.successes.min(observation.attempts));
    let scaled = successes
        .saturating_mul(1_000_000)
        .saturating_add(attempts / 2);
    u32::try_from((scaled / attempts).min(1_000_000)).unwrap_or(1_000_000)
}

/// Verdict for one observation. Hard failures win over missing evidence.
///
/// The order is lost acceptance fact, recall surge, quality drift,
/// insufficient evidence, success below the floor, pass.
pub fn observation_verdict(
    gates: &PromotionGates,
    observation: &PromotionObservation,
) -> ObservationVerdict {
    if !observation.acceptance_fact_present {
        return ObservationVerdict::LostAcceptanceFact;
    }
    if observation.recall_triggers > gates.max_recall_triggers {
        return ObservationVerdict::RecallSurge;
    }
    if observation.quality_delta_millionths < gates.min_quality_delta_millionths {
        return ObservationVerdict::QualityDrift;
    }
    if observation.attempts < gates.min_evidence_attempts {
        return ObservationVerdict::InsufficientEvidence;
    }
    if success_rate_millionths(observation) < gates.min_success_rate_millionths {
        return ObservationVerdict::SuccessBelowFloor;
    }
    ObservationVerdict::Pass
}

/// Build a deterministic failing observation for one degradation condition.
///
/// Each condition fails exactly one gate and passes the others, so a
/// simulator result isolates the condition under test.
pub fn simulate_degradation(
    kind: DegradationKind,
    id: &str,
    version: &str,
    sequence: u64,
    gates: &PromotionGates,
) -> PromotionObservation {
    let attempts = gates.min_evidence_attempts.max(1);
    let mut observation = PromotionObservation {
        id: id.into(),
        version: version.into(),
        kind: ObservationKind::Canary,
        sequence,
        attempts,
        successes: attempts,
        recall_triggers: 0,
        acceptance_fact_present: true,
        quality_delta_millionths: 0,
    };
    match kind {
        DegradationKind::ModelDrift => {
            observation.quality_delta_millionths =
                gates.min_quality_delta_millionths.saturating_sub(1);
        }
        DegradationKind::LostAcceptanceFact => {
            observation.acceptance_fact_present = false;
        }
        DegradationKind::RecallSurge => {
            observation.recall_triggers = gates.max_recall_triggers + 1;
        }
    }
    observation
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn require_text(value: &str, field: &'static str) -> Result<(), PolicyPromotionError> {
    if blank(value) {
        return Err(PolicyPromotionError::BlankField { field });
    }
    Ok(())
}

fn validate_gates(gates: &PromotionGates) -> Result<(), PolicyPromotionError> {
    if gates.min_evidence_attempts == 0 {
        return Err(PolicyPromotionError::InvalidGate {
            field: "gates.min_evidence_attempts",
        });
    }
    if gates.min_success_rate_millionths == 0 || gates.min_success_rate_millionths > 1_000_000 {
        return Err(PolicyPromotionError::InvalidGate {
            field: "gates.min_success_rate_millionths",
        });
    }
    if gates.min_quality_delta_millionths < -1_000_000
        || gates.min_quality_delta_millionths > 1_000_000
    {
        return Err(PolicyPromotionError::InvalidGate {
            field: "gates.min_quality_delta_millionths",
        });
    }
    if gates.max_recall_triggers == 0 {
        return Err(PolicyPromotionError::InvalidGate {
            field: "gates.max_recall_triggers",
        });
    }
    Ok(())
}

fn validate_scope(scope: &MeasuredScope, field: &'static str) -> Result<(), PolicyPromotionError> {
    if blank(&scope.workload) {
        return Err(PolicyPromotionError::BlankField { field });
    }
    if blank(&scope.task_class) {
        return Err(PolicyPromotionError::BlankField { field });
    }
    if blank(&scope.route.provider_id.0) || blank(&scope.route.model_id.0) {
        return Err(PolicyPromotionError::BlankField { field });
    }
    Ok(())
}

fn validate_request(request: &PolicyPromotionRequest) -> Result<(), PolicyPromotionError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(PolicyPromotionError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    validate_gates(&request.gates)?;
    if request.versions.is_empty() {
        return Err(PolicyPromotionError::NoVersions);
    }

    let mut version_ids = BTreeSet::new();
    let mut version_sequences = BTreeSet::new();
    let mut policies = BTreeSet::new();
    let mut transforms: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for version in &request.versions {
        require_text(&version.id, "version.id")?;
        require_text(&version.policy_id, "version.policy_id")?;
        if version.sequence == 0 {
            return Err(PolicyPromotionError::ZeroSequence {
                field: "version.sequence",
            });
        }
        validate_scope(&version.scope, "version.scope")?;
        if !version_ids.insert(version.id.as_str()) {
            return Err(PolicyPromotionError::DuplicateVersion(version.id.clone()));
        }
        if !version_sequences.insert((version.policy_id.as_str(), version.sequence)) {
            return Err(PolicyPromotionError::DuplicateVersionSequence {
                policy: version.policy_id.clone(),
                sequence: version.sequence,
            });
        }
        policies.insert(version.policy_id.as_str());
        let declared = transforms.entry(version.id.as_str()).or_default();
        for transform in &version.transforms {
            require_text(transform, "version.transforms")?;
            if !declared.insert(transform.as_str()) {
                return Err(PolicyPromotionError::DuplicateTransform {
                    version: version.id.clone(),
                    transform: transform.clone(),
                });
            }
        }
    }

    let mut event_ids = BTreeSet::new();
    for event in &request.events {
        require_text(&event.id, "event.id")?;
        require_text(&event.reason, "event.reason")?;
        if event.sequence == 0 {
            return Err(PolicyPromotionError::ZeroSequence {
                field: "event.sequence",
            });
        }
        if !version_ids.contains(event.version.as_str()) {
            return Err(PolicyPromotionError::UnknownVersion(event.version.clone()));
        }
        if !event_ids.insert(event.id.as_str()) {
            return Err(PolicyPromotionError::DuplicateEvent(event.id.clone()));
        }
    }

    let mut observation_ids = BTreeSet::new();
    for observation in &request.observations {
        require_text(&observation.id, "observation.id")?;
        if observation.sequence == 0 {
            return Err(PolicyPromotionError::ZeroSequence {
                field: "observation.sequence",
            });
        }
        if !version_ids.contains(observation.version.as_str()) {
            return Err(PolicyPromotionError::UnknownVersion(
                observation.version.clone(),
            ));
        }
        if !observation_ids.insert(observation.id.as_str()) {
            return Err(PolicyPromotionError::DuplicateObservation(
                observation.id.clone(),
            ));
        }
        if observation.attempts == 0 {
            return Err(PolicyPromotionError::InvalidObservation {
                id: observation.id.clone(),
                reason: "attempts is zero",
            });
        }
        if observation.successes > observation.attempts {
            return Err(PolicyPromotionError::InvalidObservation {
                id: observation.id.clone(),
                reason: "successes exceed attempts",
            });
        }
    }

    let mut attempt_ids = BTreeSet::new();
    for attempt in &request.attempts {
        require_text(&attempt.id, "attempt.id")?;
        require_text(&attempt.policy_id, "attempt.policy_id")?;
        if attempt.sequence == 0 {
            return Err(PolicyPromotionError::ZeroSequence {
                field: "attempt.sequence",
            });
        }
        validate_scope(&attempt.scope, "attempt.scope")?;
        if !policies.contains(attempt.policy_id.as_str()) {
            return Err(PolicyPromotionError::UnknownPolicy(
                attempt.policy_id.clone(),
            ));
        }
        if !attempt_ids.insert(attempt.id.as_str()) {
            return Err(PolicyPromotionError::DuplicateAttempt(attempt.id.clone()));
        }
    }

    let mut bypass_ids = BTreeSet::new();
    let mut bypass_targets = BTreeSet::new();
    for bypass in &request.bypasses {
        require_text(&bypass.id, "bypass.id")?;
        require_text(&bypass.reason, "bypass.reason")?;
        if bypass.sequence == 0 {
            return Err(PolicyPromotionError::ZeroSequence {
                field: "bypass.sequence",
            });
        }
        let Some(declared) = transforms.get(bypass.version.as_str()) else {
            return Err(PolicyPromotionError::UnknownVersion(bypass.version.clone()));
        };
        if let Some(transform) = &bypass.transform {
            require_text(transform, "bypass.transform")?;
            if !declared.contains(transform.as_str()) {
                return Err(PolicyPromotionError::UnknownTransform {
                    version: bypass.version.clone(),
                    transform: transform.clone(),
                });
            }
        }
        if !bypass_ids.insert(bypass.id.as_str()) {
            return Err(PolicyPromotionError::DuplicateBypass(bypass.id.clone()));
        }
        if !bypass_targets.insert((bypass.version.as_str(), bypass.transform.as_deref())) {
            return Err(PolicyPromotionError::ConflictingBypass {
                version: bypass.version.clone(),
                transform: bypass.transform.clone(),
            });
        }
    }

    let mut edit_ids = BTreeSet::new();
    for edit in &request.edits {
        require_text(&edit.id, "edit.id")?;
        require_text(&edit.proposed_value, "edit.proposed_value")?;
        if !version_ids.contains(edit.version.as_str()) {
            return Err(PolicyPromotionError::UnknownVersion(edit.version.clone()));
        }
        if edit.field.protected() {
            return Err(PolicyPromotionError::ProtectedFieldEdit {
                edit: edit.id.clone(),
                field: edit.field,
            });
        }
        if !edit_ids.insert(edit.id.as_str()) {
            return Err(PolicyPromotionError::DuplicateEdit(edit.id.clone()));
        }
    }

    Ok(())
}

fn audit_entry(
    sequence: u64,
    version: &PolicyVersion,
    action: AuditAction,
    from: Option<PolicyStage>,
    to: Option<PolicyStage>,
    reason: String,
) -> AuditEntry {
    AuditEntry {
        sequence,
        policy: Some(version.policy_id.clone()),
        version: Some(version.id.clone()),
        action,
        from,
        to,
        reason,
    }
}

fn stage_at(history: &[(u64, PolicyStage)], sequence: u64) -> PolicyStage {
    history
        .iter()
        .rev()
        .find(|(at, _)| *at <= sequence)
        .map(|(_, stage)| *stage)
        .unwrap_or(PolicyStage::Candidate)
}

enum TimelineItem<'a> {
    Observation(&'a PromotionObservation),
    Event(&'a PromotionEvent),
}

/// Replay the request into a report.
pub fn promote_policies(
    request: &PolicyPromotionRequest,
) -> Result<PolicyPromotionReport, PolicyPromotionError> {
    validate_request(request)?;

    let version_by_id: BTreeMap<&str, &PolicyVersion> = request
        .versions
        .iter()
        .map(|version| (version.id.as_str(), version))
        .collect();
    let mut stages: BTreeMap<&str, PolicyStage> = request
        .versions
        .iter()
        .map(|version| (version.id.as_str(), PolicyStage::Candidate))
        .collect();
    let mut history: BTreeMap<&str, Vec<(u64, PolicyStage)>> = BTreeMap::new();
    let mut activated_at: BTreeMap<&str, u64> = BTreeMap::new();
    let mut rolled_back_at: BTreeMap<&str, u64> = BTreeMap::new();
    let mut rollback_reasons: BTreeMap<&str, String> = BTreeMap::new();
    let mut audit: Vec<AuditEntry> = Vec::new();

    let verdicts: BTreeMap<&str, ObservationVerdict> = request
        .observations
        .iter()
        .map(|observation| {
            (
                observation.id.as_str(),
                observation_verdict(&request.gates, observation),
            )
        })
        .collect();

    let mut timeline: Vec<(u64, u8, &str, TimelineItem<'_>)> = Vec::new();
    for observation in &request.observations {
        timeline.push((
            observation.sequence,
            0,
            observation.id.as_str(),
            TimelineItem::Observation(observation),
        ));
    }
    for event in &request.events {
        timeline.push((
            event.sequence,
            1,
            event.id.as_str(),
            TimelineItem::Event(event),
        ));
    }
    timeline.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then(left.1.cmp(&right.1))
            .then(left.2.cmp(right.2))
    });

    for (_, _, _, item) in &timeline {
        match item {
            TimelineItem::Observation(observation) => {
                let verdict = verdicts[observation.id.as_str()];
                if !verdict.failed() {
                    continue;
                }
                let current = stages[observation.version.as_str()];
                if current == PolicyStage::RolledBack
                    || current == PolicyStage::Retired
                    || !current.can_transition_to(PolicyStage::RolledBack)
                {
                    continue;
                }
                let version = version_by_id[observation.version.as_str()];
                let reason = format!("{} at observation {}", verdict.as_str(), observation.id);
                stages.insert(observation.version.as_str(), PolicyStage::RolledBack);
                history
                    .entry(observation.version.as_str())
                    .or_default()
                    .push((observation.sequence, PolicyStage::RolledBack));
                rolled_back_at.insert(observation.version.as_str(), observation.sequence);
                rollback_reasons.insert(observation.version.as_str(), reason.clone());
                audit.push(audit_entry(
                    observation.sequence,
                    version,
                    AuditAction::Rollback,
                    Some(current),
                    Some(PolicyStage::RolledBack),
                    reason,
                ));
            }
            TimelineItem::Event(event) => {
                let version = version_by_id[event.version.as_str()];
                let current = stages[event.version.as_str()];
                if event.to.promotes()
                    && matches!(current, PolicyStage::RolledBack | PolicyStage::Retired)
                {
                    let reason = format!("version is {}", current.as_str());
                    audit.push(audit_entry(
                        event.sequence,
                        version,
                        AuditAction::PromotionDenied,
                        Some(current),
                        None,
                        reason,
                    ));
                    continue;
                }
                if !current.can_transition_to(event.to) {
                    return Err(PolicyPromotionError::IllegalTransition {
                        version: event.version.clone(),
                        from: current,
                        to: event.to,
                    });
                }
                if let Some(kind) = promotion_evidence(event.to) {
                    let evidence = request
                        .observations
                        .iter()
                        .filter(|observation| {
                            observation.version == event.version
                                && observation.kind == kind
                                && observation.sequence <= event.sequence
                        })
                        .max_by(|left, right| {
                            left.sequence
                                .cmp(&right.sequence)
                                .then(left.id.cmp(&right.id))
                        });
                    let Some(evidence) = evidence else {
                        return Err(PolicyPromotionError::MissingEvidence {
                            version: event.version.clone(),
                            stage: event.to,
                        });
                    };
                    let verdict = verdicts[evidence.id.as_str()];
                    if !verdict.promotable() {
                        let reason = format!("{} at observation {}", verdict.as_str(), evidence.id);
                        stages.insert(event.version.as_str(), PolicyStage::RolledBack);
                        history
                            .entry(event.version.as_str())
                            .or_default()
                            .push((event.sequence, PolicyStage::RolledBack));
                        rolled_back_at.insert(event.version.as_str(), event.sequence);
                        rollback_reasons.insert(event.version.as_str(), reason.clone());
                        audit.push(audit_entry(
                            event.sequence,
                            version,
                            AuditAction::PromotionDenied,
                            Some(current),
                            Some(PolicyStage::RolledBack),
                            reason.clone(),
                        ));
                        audit.push(audit_entry(
                            event.sequence,
                            version,
                            AuditAction::Rollback,
                            Some(current),
                            Some(PolicyStage::RolledBack),
                            reason,
                        ));
                        continue;
                    }
                }
                stages.insert(event.version.as_str(), event.to);
                history
                    .entry(event.version.as_str())
                    .or_default()
                    .push((event.sequence, event.to));
                match event.to {
                    PolicyStage::Active => {
                        activated_at.insert(event.version.as_str(), event.sequence);
                    }
                    PolicyStage::RolledBack => {
                        rolled_back_at.insert(event.version.as_str(), event.sequence);
                        rollback_reasons.insert(event.version.as_str(), event.reason.clone());
                    }
                    _ => {}
                }
                let action = match event.to {
                    PolicyStage::RolledBack => AuditAction::ExplicitRollback,
                    PolicyStage::Retired => AuditAction::Retired,
                    _ => AuditAction::Transition,
                };
                audit.push(audit_entry(
                    event.sequence,
                    version,
                    action,
                    Some(current),
                    Some(event.to),
                    event.reason.clone(),
                ));
            }
        }
    }

    for bypass in &request.bypasses {
        let version = version_by_id[bypass.version.as_str()];
        let transform = bypass.transform.clone();
        let reason = match &transform {
            Some(transform) => format!("{} (transform {transform})", bypass.reason),
            None => format!("{} (all transforms)", bypass.reason),
        };
        audit.push(audit_entry(
            bypass.sequence,
            version,
            AuditAction::Bypass,
            None,
            None,
            reason,
        ));
    }

    audit.sort_by(|left, right| {
        left.sequence
            .cmp(&right.sequence)
            .then(left.action.rank().cmp(&right.action.rank()))
            .then(left.policy.cmp(&right.policy))
            .then(left.version.cmp(&right.version))
            .then(left.from.cmp(&right.from))
            .then(left.to.cmp(&right.to))
            .then(left.reason.cmp(&right.reason))
    });

    let mut attempts: Vec<&PolicyAttempt> = request.attempts.iter().collect();
    attempts.sort_by(|left, right| {
        left.sequence
            .cmp(&right.sequence)
            .then(left.id.cmp(&right.id))
    });
    let mut resolutions = Vec::with_capacity(attempts.len());
    for attempt in attempts {
        let mut eligible: Vec<&PolicyVersion> = request
            .versions
            .iter()
            .filter(|version| version.policy_id == attempt.policy_id)
            .filter(|version| version.scope == attempt.scope)
            .filter(|version| {
                let history = history
                    .get(version.id.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                stage_at(history, attempt.sequence) == PolicyStage::Active
            })
            .collect();
        eligible.sort_by(|left, right| {
            let left_activation = activated_at.get(left.id.as_str()).copied().unwrap_or(0);
            let right_activation = activated_at.get(right.id.as_str()).copied().unwrap_or(0);
            left_activation
                .cmp(&right_activation)
                .then(left.sequence.cmp(&right.sequence))
                .then(left.id.cmp(&right.id))
        });
        let pinned = eligible.last().copied();

        let mut applied: Vec<&PolicyBypass> = Vec::new();
        let mut all_transforms = false;
        let mut disabled = BTreeSet::new();
        if let Some(pinned) = pinned {
            applied = request
                .bypasses
                .iter()
                .filter(|bypass| bypass.version == pinned.id && bypass.sequence <= attempt.sequence)
                .collect();
            applied.sort_by(|left, right| {
                left.sequence
                    .cmp(&right.sequence)
                    .then(left.id.cmp(&right.id))
            });
            for bypass in &applied {
                match &bypass.transform {
                    Some(transform) => {
                        disabled.insert(transform.clone());
                    }
                    None => all_transforms = true,
                }
            }
        }
        // A fully bypassed version (global bypass or a bypass that disables
        // every declared transform) falls back to the verified default
        // behavior for its transforms.
        let fully_bypassed = match pinned {
            Some(version) => {
                all_transforms
                    || (!version.transforms.is_empty()
                        && version
                            .transforms
                            .iter()
                            .all(|transform| disabled.contains(transform)))
            }
            None => false,
        };
        let effective_pinned = if fully_bypassed { None } else { pinned };
        let bypass = if applied.is_empty() {
            None
        } else {
            Some(BypassApplication {
                bypasses: applied.iter().map(|bypass| bypass.id.clone()).collect(),
                all_transforms,
                disabled_transforms: if all_transforms {
                    Vec::new()
                } else {
                    disabled.into_iter().collect()
                },
            })
        };

        let retained_after_rollback = effective_pinned.is_some_and(|version| {
            rolled_back_at
                .get(version.id.as_str())
                .is_some_and(|rolled_back| *rolled_back > attempt.sequence)
        });

        resolutions.push(AttemptResolution {
            id: attempt.id.clone(),
            policy_id: attempt.policy_id.clone(),
            sequence: attempt.sequence,
            scope: attempt.scope.clone(),
            pinned_version: effective_pinned.map(|version| version.id.clone()),
            source: match effective_pinned {
                Some(_) => AttemptPolicySource::Active,
                None => AttemptPolicySource::VerifiedDefault,
            },
            retained_after_rollback,
            bypass,
        });
    }

    let mut versions: Vec<VersionReport> = request
        .versions
        .iter()
        .map(|version| VersionReport {
            id: version.id.clone(),
            policy_id: version.policy_id.clone(),
            sequence: version.sequence,
            scope: version.scope.clone(),
            final_stage: stages[version.id.as_str()],
            activated_at: activated_at.get(version.id.as_str()).copied(),
            rollback_reason: rollback_reasons.get(version.id.as_str()).cloned(),
        })
        .collect();
    versions.sort_by(|left, right| {
        left.policy_id
            .cmp(&right.policy_id)
            .then(left.sequence.cmp(&right.sequence))
            .then(left.id.cmp(&right.id))
    });

    let mut observations: Vec<ObservationReport> = request
        .observations
        .iter()
        .map(|observation| ObservationReport {
            id: observation.id.clone(),
            version: observation.version.clone(),
            kind: observation.kind,
            sequence: observation.sequence,
            verdict: verdicts[observation.id.as_str()],
        })
        .collect();
    observations.sort_by(|left, right| {
        left.sequence
            .cmp(&right.sequence)
            .then(left.id.cmp(&right.id))
    });

    let mut accepted_edits: Vec<String> =
        request.edits.iter().map(|edit| edit.id.clone()).collect();
    accepted_edits.sort();

    let fail_closed = versions
        .iter()
        .all(|version| version.final_stage != PolicyStage::Active);

    Ok(PolicyPromotionReport {
        schema_version: request.schema_version,
        as_of: request.as_of,
        fail_closed,
        versions,
        observations,
        audit,
        attempts: resolutions,
        accepted_edits,
    })
}
