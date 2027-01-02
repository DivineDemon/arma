//! Acceptance criterion evaluator.
//!
//! [`judge_acceptance`] decides each criterion from the request again. A stored
//! verdict is not an input. A machine criterion passes only when every
//! assertion matches the bound observation. When the criterion names real
//! application behavior, a passing assertion is not enough: a promoted project
//! `verify-*` skill must drive that feature through launch, doctor, drive,
//! evidence, and cleanup, and the retained evidence must show that feature
//! passed.
//!
//! Missing proof, a model claim, an unchecked pass, and a manual note are
//! unsatisfied on a reachable criterion. They never count as passed. A
//! criterion with no machine predicate and no verify-skill surface is
//! manual-required. That outcome is not a pass. A statement with a measured or
//! quoted result, or one that names a pinned skill feature, cannot use the
//! inaccessible channel. Marking a feature the skill already drives as an
//! external surface cannot either.
//!
//! The record has no field for private reasoning. Command limits and suite
//! planning stay in [`crate::judge_verification_run`]. This module does not
//! launch the application. It judges a captured skill drive.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AcceptanceCriterionId, RootTaskId, SchemaVersion, Sha256Digest, content_sha256};

const REQUIRED_SECTIONS: [VerifySection; 6] = [
    VerifySection::Launch,
    VerifySection::Doctor,
    VerifySection::Drive,
    VerifySection::Evidence,
    VerifySection::Cleanup,
    VerifySection::Helpers,
];

const DRIVE_PHASES: [VerifyPhase; 5] = [
    VerifyPhase::Launch,
    VerifyPhase::Doctor,
    VerifyPhase::Drive,
    VerifyPhase::Evidence,
    VerifyPhase::Cleanup,
];

/// Section a project verify skill must document.
///
/// The set matches the PStack verify skill: Launch, Doctor, Drive, Evidence,
/// Cleanup, and Helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifySection {
    Launch,
    Doctor,
    Drive,
    Evidence,
    Cleanup,
    Helpers,
}

/// Phase of one captured verify-skill drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPhase {
    Launch,
    Doctor,
    Drive,
    Evidence,
    Cleanup,
}

/// Surface a user would exercise.
///
/// [`Self::External`] is outside every surface a project verify skill can launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorSurface {
    Cli,
    Web,
    Api,
    Desktop,
    Mobile,
    Library,
    External,
}

/// Why no machine assertion and no verify skill can observe the outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InaccessibilityReason {
    /// Human judgment with no exact expected observation.
    HumanJudgment,
    /// Outside every surface a project verify skill can drive.
    OutsideProcess,
}

/// Comparison a machine criterion applies to one observation.
///
/// Expected text is trimmed. [`Self::Exact`] may be empty. [`Self::Contains`]
/// and [`Self::Excludes`] must be non-empty. [`Self::ExitZero`] must be `0`.
/// Observed bytes are not trimmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssertionOp {
    Exact,
    Contains,
    Excludes,
    ExitZero,
}

impl AssertionOp {
    fn holds(self, expected: &str, observed: &str, exit_code: Option<i32>) -> bool {
        match self {
            Self::Exact => observed == expected,
            Self::Contains => observed.contains(expected),
            Self::Excludes => !observed.contains(expected),
            Self::ExitZero => expected == "0" && exit_code == Some(0),
        }
    }
}

/// One machine-verifiable assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineAssertion {
    pub id: String,
    pub op: AssertionOp,
    pub expected: String,
}

/// How the criterion can be observed.
///
/// [`Self::Application`] means real application behavior is relevant.
/// [`Self::Inaccessible`] is only for an outcome no assertion and no verify
/// skill can reach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CriterionChannel {
    Machine {
        assertions: Vec<MachineAssertion>,
    },
    Application {
        feature_id: String,
        surface: BehaviorSurface,
        assertions: Vec<MachineAssertion>,
    },
    Inaccessible {
        reason: InaccessibilityReason,
    },
}

/// One acceptance criterion to evaluate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionSpec {
    pub criterion_id: AcceptanceCriterionId,
    pub statement: String,
    pub channel: CriterionChannel,
}

/// Feature a pinned verify skill claims it can drive.
///
/// [`BehaviorSurface::External`] is rejected. A skill cannot launch it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFeature {
    pub id: String,
    pub surface: BehaviorSurface,
}

/// Project-specific PStack verify skill pinned to a digest.
///
/// `name` is `verify-` plus a slug. `promoted` is false while the skill is
/// still staged. A drive discharges a criterion only when the pin is promoted
/// and every required section is present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifySkillPin {
    pub name: String,
    pub promoted: bool,
    pub sections: Vec<VerifySection>,
    pub features: Vec<PinnedFeature>,
    pub digest: Sha256Digest,
}

/// Request the evaluator judges. There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceEvaluationRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub skill: Option<VerifySkillPin>,
    pub criteria: Vec<CriterionSpec>,
}

/// One captured phase. `passed` must agree with exit code 0 to prove the phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DrivePhase {
    pub phase: VerifyPhase,
    pub exit_code: i32,
    pub passed: bool,
}

/// Bytes that [`bind_assertion_evidence`] hashes.
///
/// Observed bytes are exact. Revision, assertion id, and expected text are trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionBind {
    pub revision: String,
    pub criterion_id: AcceptanceCriterionId,
    pub assertion_id: String,
    pub op: AssertionOp,
    pub expected: String,
    pub observed: String,
    pub exit_code: Option<i32>,
}

/// One observed assertion, bound at `observed_revision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssertionResult {
    pub assertion_id: String,
    pub observed: String,
    pub exit_code: Option<i32>,
    pub observed_revision: String,
    pub claimed_observed_sha256: Sha256Digest,
    pub evidence: Sha256Digest,
}

/// Bytes that [`bind_skill_drive`] hashes.
///
/// Evidence bytes are exact. Revision, feature id, and the evidence path are trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriveBind {
    pub revision: String,
    pub criterion_id: AcceptanceCriterionId,
    pub skill_digest: Sha256Digest,
    pub feature_id: String,
    pub phases: Vec<DrivePhase>,
    pub evidence_path: String,
    pub evidence_bytes: String,
    pub evidence_survived_cleanup: bool,
}

/// One captured drive of a project verify skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDrive {
    pub skill_digest: Sha256Digest,
    pub feature_id: String,
    pub observed_revision: String,
    pub phases: Vec<DrivePhase>,
    pub evidence_path: String,
    pub evidence_bytes: String,
    pub claimed_evidence_sha256: Sha256Digest,
    pub evidence_survived_cleanup: bool,
    pub evidence: Sha256Digest,
}

/// Proof offered for one criterion.
///
/// A model claim, an unchecked pass, and a manual note are not satisfaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProofBody {
    ModelClaim {},
    UncheckedPass {},
    ManualNote {
        note: String,
    },
    Machine {
        results: Vec<AssertionResult>,
    },
    Application {
        results: Vec<AssertionResult>,
        drive: Box<SkillDrive>,
    },
}

/// Submitted proof for the request's revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionProof {
    pub criterion_id: AcceptanceCriterionId,
    pub body: ProofBody,
}

/// Captured proof for one evaluation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceProof {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub proofs: Vec<CriterionProof>,
}

/// Why a reachable criterion did not pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsatisfiedReason {
    MissingProof,
    ModelClaim,
    UncheckedPass,
    ManualNote,
    WrongProof,
    BehaviorNotChecked,
    SkillUnavailable,
    FeatureNotCovered,
    AssertionMissing,
    AssertionMismatch,
    Tampered,
    UnboundEvidence,
    StaleRevision,
    WrongSkill,
    WrongFeature,
    DriveIncomplete,
    BehaviorUnobserved,
}

/// Judgment of one criterion. Only [`Self::Satisfied`] passes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CriterionStatus {
    Satisfied {},
    Unsatisfied { reason: UnsatisfiedReason },
    ManualRequired { reason: InaccessibilityReason },
}

impl CriterionStatus {
    pub const fn is_satisfied(self) -> bool {
        matches!(self, Self::Satisfied {})
    }
}

/// One judged criterion, in request order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluatedCriterion {
    pub criterion_id: AcceptanceCriterionId,
    pub status: CriterionStatus,
}

/// Whether the root's criteria passed.
///
/// [`Self::ManualRequired`] is not acceptance. A human still has to record the
/// inaccessible outcome, and this evaluator does not record it as passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcceptanceCompletion {
    Accepted,
    Blocked,
    ManualRequired,
}

impl AcceptanceCompletion {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// The pinned skill as judged. `usable` requires promotion and every section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedSkillReport {
    pub name: String,
    pub digest: Sha256Digest,
    pub promoted: bool,
    pub sections_complete: bool,
    pub features: Vec<PinnedFeature>,
}

impl PinnedSkillReport {
    pub const fn usable(&self) -> bool {
        self.promoted && self.sections_complete
    }
}

/// Verdict derived from the request and the captured proof.
///
/// There is no field for private reasoning. Observed logs stay in the proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceEvaluationReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub skill: Option<PinnedSkillReport>,
    pub criteria: Vec<EvaluatedCriterion>,
    pub completion: AcceptanceCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum AcceptanceError {
    #[error("unsupported acceptance schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("acceptance revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("acceptance evaluation has no criteria")]
    EmptyCriteria,
    #[error("criterion {0} has a blank statement")]
    BlankStatement(AcceptanceCriterionId),
    #[error("duplicate acceptance criterion {0}")]
    DuplicateCriterion(AcceptanceCriterionId),
    #[error("criterion {0} has no machine assertion")]
    EmptyAssertions(AcceptanceCriterionId),
    #[error("criterion {0} has a blank or spaced assertion id")]
    InvalidAssertionId(AcceptanceCriterionId),
    #[error("criterion {criterion} repeats assertion {assertion}")]
    DuplicateAssertion {
        criterion: AcceptanceCriterionId,
        assertion: String,
    },
    #[error("assertion {assertion} on criterion {criterion} has an unusable expected value")]
    InvalidExpected {
        criterion: AcceptanceCriterionId,
        assertion: String,
    },
    #[error("feature id {0:?} is blank or not a slug")]
    InvalidFeatureId(String),
    #[error("criterion {0} is marked inaccessible but a machine or verify skill can observe it")]
    FalselyInaccessible(AcceptanceCriterionId),
    #[error("verify skill name is blank")]
    BlankSkillName,
    #[error("skill {0} is not a project verify skill")]
    NotVerifySkill(String),
    #[error("verify skill repeats the {0:?} section")]
    DuplicateSection(VerifySection),
    #[error("duplicate verify skill feature {0}")]
    DuplicateFeature(String),
    #[error("verify skill feature {0} uses a surface the skill cannot drive")]
    ExternalSkillFeature(String),
    #[error("proof cites unknown criterion {0}")]
    UnknownCriterion(AcceptanceCriterionId),
    #[error("criterion {0} was proved more than once")]
    DuplicateProof(AcceptanceCriterionId),
    #[error("criterion {criterion} cites unknown assertion {assertion}")]
    UnknownAssertion {
        criterion: AcceptanceCriterionId,
        assertion: String,
    },
    #[error("drive for {0} has a blank evidence path")]
    BlankEvidencePath(String),
    #[error("drive repeats the {0:?} phase")]
    DuplicatePhase(VerifyPhase),
    #[error("failed to serialize canonical acceptance evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of one assertion observation at this revision.
///
/// Observed bytes are hashed exactly. Revision, the assertion id, and the
/// expected text are trimmed. A different criterion, operation, exit code, or
/// observation does not verify against the previous digest.
pub fn bind_assertion_evidence(input: &AssertionBind) -> Result<Sha256Digest, AcceptanceError> {
    let revision = required_text(&input.revision).ok_or(AcceptanceError::BlankRevision)?;
    let assertion_id = assertion_token(input.criterion_id, &input.assertion_id)?;
    let expected = normalize_expected(input.op, &input.expected).ok_or_else(|| {
        AcceptanceError::InvalidExpected {
            criterion: input.criterion_id,
            assertion: assertion_id.clone(),
        }
    })?;
    let canon = AssertionCanon {
        revision,
        criterion_id: input.criterion_id,
        assertion_id,
        op: input.op,
        expected,
        observed_sha256: content_sha256(input.observed.as_bytes()),
        exit_code: input.exit_code,
    };
    digest_canon(&canon)
}

/// SHA-256 of one verify-skill drive at this revision.
///
/// Evidence bytes are hashed exactly. Revision, feature id, and the evidence
/// path are trimmed. The digest covers the criterion, the skill digest, the
/// phases, and whether evidence survived cleanup.
pub fn bind_skill_drive(input: &DriveBind) -> Result<Sha256Digest, AcceptanceError> {
    let checked = drive_shape(
        &input.revision,
        &input.feature_id,
        &input.evidence_path,
        &input.phases,
    )?;
    let canon = DriveCanon {
        revision: checked.revision,
        criterion_id: input.criterion_id,
        skill_digest: input.skill_digest,
        feature_id: checked.feature_id,
        phases: checked.phases,
        evidence_path: checked.evidence_path,
        evidence_sha256: content_sha256(input.evidence_bytes.as_bytes()),
        evidence_survived_cleanup: input.evidence_survived_cleanup,
    };
    digest_canon(&canon)
}

/// Judge each criterion from `request` again.
///
/// A stored verdict is not an input. Missing proof on a reachable criterion is
/// unsatisfied. Manual-required is not a pass. Application behavior passes
/// only when a usable project verify skill drives that feature and the
/// retained evidence shows it.
pub fn judge_acceptance(
    request: &AcceptanceEvaluationRequest,
    submission: &AcceptanceProof,
) -> Result<AcceptanceEvaluationReport, AcceptanceError> {
    let normalized = normalize_request(request)?;
    if submission.schema_version != SchemaVersion::V1 {
        return Err(AcceptanceError::UnsupportedSchema(
            submission.schema_version,
        ));
    }
    if submission.root_task_id != normalized.root_task_id {
        return Err(AcceptanceError::RootMismatch {
            request: normalized.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let submitted = required_text(&submission.revision).ok_or(AcceptanceError::BlankRevision)?;
    if submitted != normalized.revision {
        return Err(AcceptanceError::RevisionMismatch {
            request: normalized.revision.clone(),
            submission: submitted,
        });
    }
    let proofs = index_proofs(&normalized.criteria, &submission.proofs)?;
    let mut criteria = Vec::with_capacity(normalized.criteria.len());
    for criterion in &normalized.criteria {
        let proof = proofs
            .get(&criterion.id)
            .copied()
            .map(|index| &submission.proofs[index]);
        criteria.push(judge_one(
            criterion,
            normalized.skill.as_ref(),
            proof,
            &normalized.revision,
        )?);
    }
    let completion = completion_of(&criteria);
    Ok(AcceptanceEvaluationReport {
        root_task_id: normalized.root_task_id,
        revision: normalized.revision,
        skill: normalized.skill.as_ref().map(report_skill),
        criteria,
        completion,
    })
}

struct NormalizedSkill {
    name: String,
    digest: Sha256Digest,
    promoted: bool,
    sections_complete: bool,
    usable: bool,
    features: Vec<PinnedFeature>,
    feature_ids: BTreeSet<String>,
}

impl NormalizedSkill {
    fn covers(&self, feature_id: &str, surface: BehaviorSurface) -> bool {
        self.features
            .iter()
            .any(|feature| feature.id == feature_id && feature.surface == surface)
    }

    fn lists(&self, feature_id: &str) -> bool {
        self.feature_ids.contains(feature_id)
    }
}

enum NormalizedChannel {
    Machine {
        assertions: Vec<MachineAssertion>,
    },
    Application {
        feature_id: String,
        surface: BehaviorSurface,
        assertions: Vec<MachineAssertion>,
    },
    Inaccessible {
        reason: InaccessibilityReason,
    },
}

struct NormalizedCriterion {
    id: AcceptanceCriterionId,
    channel: NormalizedChannel,
}

impl NormalizedCriterion {
    fn assertions(&self) -> &[MachineAssertion] {
        match &self.channel {
            NormalizedChannel::Machine { assertions }
            | NormalizedChannel::Application { assertions, .. } => assertions,
            NormalizedChannel::Inaccessible { .. } => &[],
        }
    }
}

struct NormalizedRequest {
    root_task_id: RootTaskId,
    revision: String,
    skill: Option<NormalizedSkill>,
    criteria: Vec<NormalizedCriterion>,
}

struct BehaviorCase<'a> {
    criterion_id: AcceptanceCriterionId,
    feature_id: &'a str,
    surface: BehaviorSurface,
    assertions: &'a [MachineAssertion],
}

struct CheckedDrive {
    revision: String,
    feature_id: String,
    evidence_path: String,
    phases: Vec<PhaseCanon>,
}

fn normalize_request(
    request: &AcceptanceEvaluationRequest,
) -> Result<NormalizedRequest, AcceptanceError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(AcceptanceError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(AcceptanceError::BlankRevision)?;
    if request.criteria.is_empty() {
        return Err(AcceptanceError::EmptyCriteria);
    }
    let skill = request.skill.as_ref().map(normalize_skill).transpose()?;
    let mut seen = BTreeSet::new();
    let mut criteria = Vec::with_capacity(request.criteria.len());
    for spec in &request.criteria {
        if !seen.insert(spec.criterion_id) {
            return Err(AcceptanceError::DuplicateCriterion(spec.criterion_id));
        }
        criteria.push(normalize_criterion(spec, skill.as_ref())?);
    }
    Ok(NormalizedRequest {
        root_task_id: request.root_task_id,
        revision,
        skill,
        criteria,
    })
}

fn normalize_skill(skill: &VerifySkillPin) -> Result<NormalizedSkill, AcceptanceError> {
    let name = require_skill_name(&skill.name)?;
    let mut sections = BTreeSet::new();
    for section in &skill.sections {
        if !sections.insert(*section) {
            return Err(AcceptanceError::DuplicateSection(*section));
        }
    }
    let mut features = Vec::with_capacity(skill.features.len());
    let mut feature_ids = BTreeSet::new();
    for feature in &skill.features {
        let id = require_feature(&feature.id)?;
        if feature.surface == BehaviorSurface::External {
            return Err(AcceptanceError::ExternalSkillFeature(id));
        }
        if !feature_ids.insert(id.clone()) {
            return Err(AcceptanceError::DuplicateFeature(id));
        }
        features.push(PinnedFeature {
            id,
            surface: feature.surface,
        });
    }
    let sections_complete = REQUIRED_SECTIONS
        .iter()
        .all(|section| sections.contains(section));
    Ok(NormalizedSkill {
        name,
        digest: skill.digest,
        promoted: skill.promoted,
        sections_complete,
        usable: skill.promoted && sections_complete,
        features,
        feature_ids,
    })
}

fn normalize_criterion(
    spec: &CriterionSpec,
    skill: Option<&NormalizedSkill>,
) -> Result<NormalizedCriterion, AcceptanceError> {
    if required_text(&spec.statement).is_none() {
        return Err(AcceptanceError::BlankStatement(spec.criterion_id));
    }
    let channel = match &spec.channel {
        CriterionChannel::Machine { assertions } => {
            let assertions = normalize_assertions(spec.criterion_id, assertions)?;
            if assertions.is_empty() {
                return Err(AcceptanceError::EmptyAssertions(spec.criterion_id));
            }
            NormalizedChannel::Machine { assertions }
        }
        CriterionChannel::Application {
            feature_id,
            surface,
            assertions,
        } => {
            let feature_id = require_feature(feature_id)?;
            let assertions = normalize_assertions(spec.criterion_id, assertions)?;
            if *surface == BehaviorSurface::External
                && skill.is_some_and(|item| item.lists(&feature_id))
            {
                return Err(AcceptanceError::FalselyInaccessible(spec.criterion_id));
            }
            NormalizedChannel::Application {
                feature_id,
                surface: *surface,
                assertions,
            }
        }
        CriterionChannel::Inaccessible { reason } => {
            let statement = spec.statement.trim();
            if has_measure(statement) || mentions_feature(statement, skill) {
                return Err(AcceptanceError::FalselyInaccessible(spec.criterion_id));
            }
            NormalizedChannel::Inaccessible { reason: *reason }
        }
    };
    Ok(NormalizedCriterion {
        id: spec.criterion_id,
        channel,
    })
}

fn normalize_assertions(
    criterion: AcceptanceCriterionId,
    assertions: &[MachineAssertion],
) -> Result<Vec<MachineAssertion>, AcceptanceError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(assertions.len());
    for assertion in assertions {
        let id = assertion_token(criterion, &assertion.id)?;
        if !seen.insert(id.clone()) {
            return Err(AcceptanceError::DuplicateAssertion {
                criterion,
                assertion: id,
            });
        }
        let expected = normalize_expected(assertion.op, &assertion.expected).ok_or_else(|| {
            AcceptanceError::InvalidExpected {
                criterion,
                assertion: id.clone(),
            }
        })?;
        normalized.push(MachineAssertion {
            id,
            op: assertion.op,
            expected,
        });
    }
    Ok(normalized)
}

fn index_proofs(
    criteria: &[NormalizedCriterion],
    proofs: &[CriterionProof],
) -> Result<BTreeMap<AcceptanceCriterionId, usize>, AcceptanceError> {
    let by_id: BTreeMap<AcceptanceCriterionId, &NormalizedCriterion> = criteria
        .iter()
        .map(|criterion| (criterion.id, criterion))
        .collect();
    let mut index = BTreeMap::new();
    for (position, proof) in proofs.iter().enumerate() {
        let Some(criterion) = by_id.get(&proof.criterion_id).copied() else {
            return Err(AcceptanceError::UnknownCriterion(proof.criterion_id));
        };
        if index.insert(proof.criterion_id, position).is_some() {
            return Err(AcceptanceError::DuplicateProof(proof.criterion_id));
        }
        match &proof.body {
            ProofBody::ModelClaim {}
            | ProofBody::UncheckedPass {}
            | ProofBody::ManualNote { .. } => {}
            ProofBody::Machine { results } => validate_results(criterion, results)?,
            ProofBody::Application { results, drive } => {
                validate_results(criterion, results)?;
                validate_drive(drive)?;
            }
        }
    }
    Ok(index)
}

fn validate_results(
    criterion: &NormalizedCriterion,
    results: &[AssertionResult],
) -> Result<(), AcceptanceError> {
    let assertions = criterion.assertions();
    let mut seen = BTreeSet::new();
    for result in results {
        if required_text(&result.observed_revision).is_none() {
            return Err(AcceptanceError::BlankRevision);
        }
        let id = assertion_token(criterion.id, &result.assertion_id)?;
        if !seen.insert(id.clone()) {
            return Err(AcceptanceError::DuplicateAssertion {
                criterion: criterion.id,
                assertion: id,
            });
        }
        if !assertions.iter().any(|assertion| assertion.id == id) {
            return Err(AcceptanceError::UnknownAssertion {
                criterion: criterion.id,
                assertion: id,
            });
        }
    }
    Ok(())
}

fn validate_drive(drive: &SkillDrive) -> Result<(), AcceptanceError> {
    drive_shape(
        &drive.observed_revision,
        &drive.feature_id,
        &drive.evidence_path,
        &drive.phases,
    )?;
    Ok(())
}

fn judge_one(
    criterion: &NormalizedCriterion,
    skill: Option<&NormalizedSkill>,
    proof: Option<&CriterionProof>,
    revision: &str,
) -> Result<EvaluatedCriterion, AcceptanceError> {
    let status = match &criterion.channel {
        NormalizedChannel::Machine { assertions } => {
            judge_machine(criterion.id, assertions, proof, revision)?
        }
        NormalizedChannel::Application {
            feature_id,
            surface,
            assertions,
        } => {
            if *surface == BehaviorSurface::External {
                judge_external(criterion.id, assertions, proof, revision)?
            } else {
                judge_behavior(
                    BehaviorCase {
                        criterion_id: criterion.id,
                        feature_id,
                        surface: *surface,
                        assertions,
                    },
                    skill,
                    proof,
                    revision,
                )?
            }
        }
        NormalizedChannel::Inaccessible { reason } => {
            CriterionStatus::ManualRequired { reason: *reason }
        }
    };
    Ok(EvaluatedCriterion {
        criterion_id: criterion.id,
        status,
    })
}

fn judge_machine(
    criterion_id: AcceptanceCriterionId,
    assertions: &[MachineAssertion],
    proof: Option<&CriterionProof>,
    revision: &str,
) -> Result<CriterionStatus, AcceptanceError> {
    let Some(proof) = proof else {
        return Ok(unsatisfied(UnsatisfiedReason::MissingProof));
    };
    let results = match &proof.body {
        ProofBody::ModelClaim {} => return Ok(unsatisfied(UnsatisfiedReason::ModelClaim)),
        ProofBody::UncheckedPass {} => return Ok(unsatisfied(UnsatisfiedReason::UncheckedPass)),
        ProofBody::ManualNote { .. } => return Ok(unsatisfied(UnsatisfiedReason::ManualNote)),
        ProofBody::Application { .. } => return Ok(unsatisfied(UnsatisfiedReason::WrongProof)),
        ProofBody::Machine { results } => results,
    };
    Ok(satisfied_if(assertion_failure(
        criterion_id,
        assertions,
        results,
        revision,
    )?))
}

fn judge_behavior(
    case: BehaviorCase<'_>,
    skill: Option<&NormalizedSkill>,
    proof: Option<&CriterionProof>,
    revision: &str,
) -> Result<CriterionStatus, AcceptanceError> {
    let Some(skill) = skill.filter(|item| item.usable) else {
        return Ok(unsatisfied(UnsatisfiedReason::SkillUnavailable));
    };
    if !skill.covers(case.feature_id, case.surface) {
        return Ok(unsatisfied(UnsatisfiedReason::FeatureNotCovered));
    }
    let Some(proof) = proof else {
        return Ok(unsatisfied(UnsatisfiedReason::MissingProof));
    };
    match &proof.body {
        ProofBody::ModelClaim {} => Ok(unsatisfied(UnsatisfiedReason::ModelClaim)),
        ProofBody::UncheckedPass {} => Ok(unsatisfied(UnsatisfiedReason::UncheckedPass)),
        ProofBody::ManualNote { .. } => Ok(unsatisfied(UnsatisfiedReason::ManualNote)),
        ProofBody::Machine { .. } => Ok(unsatisfied(UnsatisfiedReason::BehaviorNotChecked)),
        ProofBody::Application { results, drive } => {
            if let Some(reason) =
                assertion_failure(case.criterion_id, case.assertions, results, revision)?
            {
                return Ok(unsatisfied(reason));
            }
            let reason = drive_failure(case.criterion_id, drive, skill, case.feature_id, revision)?;
            Ok(match reason {
                Some(reason) => unsatisfied(reason),
                None => CriterionStatus::Satisfied {},
            })
        }
    }
}

fn judge_external(
    criterion_id: AcceptanceCriterionId,
    assertions: &[MachineAssertion],
    proof: Option<&CriterionProof>,
    revision: &str,
) -> Result<CriterionStatus, AcceptanceError> {
    if !assertions.is_empty()
        && let Some(reason) = listed_failure(criterion_id, assertions, proof, revision)?
    {
        return Ok(unsatisfied(reason));
    }
    Ok(CriterionStatus::ManualRequired {
        reason: InaccessibilityReason::OutsideProcess,
    })
}

fn listed_failure(
    criterion_id: AcceptanceCriterionId,
    assertions: &[MachineAssertion],
    proof: Option<&CriterionProof>,
    revision: &str,
) -> Result<Option<UnsatisfiedReason>, AcceptanceError> {
    let Some(proof) = proof else {
        return Ok(Some(UnsatisfiedReason::MissingProof));
    };
    let results = match &proof.body {
        ProofBody::ModelClaim {} => return Ok(Some(UnsatisfiedReason::ModelClaim)),
        ProofBody::UncheckedPass {} => return Ok(Some(UnsatisfiedReason::UncheckedPass)),
        ProofBody::ManualNote { .. } => return Ok(Some(UnsatisfiedReason::ManualNote)),
        ProofBody::Machine { results } | ProofBody::Application { results, .. } => results,
    };
    assertion_failure(criterion_id, assertions, results, revision)
}

fn assertion_failure(
    criterion_id: AcceptanceCriterionId,
    assertions: &[MachineAssertion],
    results: &[AssertionResult],
    revision: &str,
) -> Result<Option<UnsatisfiedReason>, AcceptanceError> {
    let mut by_id = BTreeMap::new();
    for result in results {
        let id = assertion_token(criterion_id, &result.assertion_id)?;
        if by_id.insert(id.clone(), result).is_some() {
            return Err(AcceptanceError::DuplicateAssertion {
                criterion: criterion_id,
                assertion: id,
            });
        }
    }
    for assertion in assertions {
        let Some(result) = by_id.get(assertion.id.as_str()) else {
            return Ok(Some(UnsatisfiedReason::AssertionMissing));
        };
        if let Some(reason) = one_assertion(criterion_id, assertion, result, revision)? {
            return Ok(Some(reason));
        }
    }
    for id in by_id.keys() {
        if !assertions.iter().any(|assertion| assertion.id == *id) {
            return Err(AcceptanceError::UnknownAssertion {
                criterion: criterion_id,
                assertion: id.clone(),
            });
        }
    }
    Ok(None)
}

fn one_assertion(
    criterion_id: AcceptanceCriterionId,
    assertion: &MachineAssertion,
    result: &AssertionResult,
    revision: &str,
) -> Result<Option<UnsatisfiedReason>, AcceptanceError> {
    if result.claimed_observed_sha256 != content_sha256(result.observed.as_bytes()) {
        return Ok(Some(UnsatisfiedReason::Tampered));
    }
    if result.observed_revision.trim() != revision {
        return Ok(Some(UnsatisfiedReason::StaleRevision));
    }
    let bound = bind_assertion_evidence(&AssertionBind {
        revision: revision.to_string(),
        criterion_id,
        assertion_id: assertion.id.clone(),
        op: assertion.op,
        expected: assertion.expected.clone(),
        observed: result.observed.clone(),
        exit_code: result.exit_code,
    })?;
    if result.evidence != bound {
        return Ok(Some(UnsatisfiedReason::UnboundEvidence));
    }
    if !assertion
        .op
        .holds(&assertion.expected, &result.observed, result.exit_code)
    {
        return Ok(Some(UnsatisfiedReason::AssertionMismatch));
    }
    Ok(None)
}

fn drive_failure(
    criterion_id: AcceptanceCriterionId,
    drive: &SkillDrive,
    skill: &NormalizedSkill,
    feature_id: &str,
    revision: &str,
) -> Result<Option<UnsatisfiedReason>, AcceptanceError> {
    if drive.claimed_evidence_sha256 != content_sha256(drive.evidence_bytes.as_bytes()) {
        return Ok(Some(UnsatisfiedReason::Tampered));
    }
    if drive.observed_revision.trim() != revision {
        return Ok(Some(UnsatisfiedReason::StaleRevision));
    }
    let bound = bind_skill_drive(&DriveBind {
        revision: revision.to_string(),
        criterion_id,
        skill_digest: drive.skill_digest,
        feature_id: drive.feature_id.clone(),
        phases: drive.phases.clone(),
        evidence_path: drive.evidence_path.clone(),
        evidence_bytes: drive.evidence_bytes.clone(),
        evidence_survived_cleanup: drive.evidence_survived_cleanup,
    })?;
    if drive.evidence != bound {
        return Ok(Some(UnsatisfiedReason::UnboundEvidence));
    }
    if drive.skill_digest != skill.digest {
        return Ok(Some(UnsatisfiedReason::WrongSkill));
    }
    if drive.feature_id.trim() != feature_id {
        return Ok(Some(UnsatisfiedReason::WrongFeature));
    }
    if !phases_prove(&drive.phases) {
        return Ok(Some(UnsatisfiedReason::DriveIncomplete));
    }
    if !behavior_observed(drive, feature_id) {
        return Ok(Some(UnsatisfiedReason::BehaviorUnobserved));
    }
    Ok(None)
}

fn phases_prove(phases: &[DrivePhase]) -> bool {
    phases.len() == DRIVE_PHASES.len()
        && phases.iter().zip(DRIVE_PHASES).all(|(phase, expected)| {
            phase.phase == expected && phase.passed && phase.exit_code == 0
        })
}

fn behavior_observed(drive: &SkillDrive, feature_id: &str) -> bool {
    drive.evidence_survived_cleanup
        && drive.evidence_bytes.contains(feature_id)
        && drive.evidence_bytes.contains("PASS")
}

fn completion_of(rows: &[EvaluatedCriterion]) -> AcceptanceCompletion {
    if rows
        .iter()
        .any(|row| matches!(row.status, CriterionStatus::Unsatisfied { .. }))
    {
        AcceptanceCompletion::Blocked
    } else if rows
        .iter()
        .any(|row| matches!(row.status, CriterionStatus::ManualRequired { .. }))
    {
        AcceptanceCompletion::ManualRequired
    } else {
        AcceptanceCompletion::Accepted
    }
}

fn satisfied_if(reason: Option<UnsatisfiedReason>) -> CriterionStatus {
    match reason {
        Some(reason) => unsatisfied(reason),
        None => CriterionStatus::Satisfied {},
    }
}

const fn unsatisfied(reason: UnsatisfiedReason) -> CriterionStatus {
    CriterionStatus::Unsatisfied { reason }
}

fn report_skill(skill: &NormalizedSkill) -> PinnedSkillReport {
    PinnedSkillReport {
        name: skill.name.clone(),
        digest: skill.digest,
        promoted: skill.promoted,
        sections_complete: skill.sections_complete,
        features: skill.features.clone(),
    }
}

fn drive_shape(
    revision: &str,
    feature_id: &str,
    evidence_path: &str,
    phases: &[DrivePhase],
) -> Result<CheckedDrive, AcceptanceError> {
    let revision = required_text(revision).ok_or(AcceptanceError::BlankRevision)?;
    let feature_id = require_feature(feature_id)?;
    let evidence_path = required_text(evidence_path)
        .ok_or_else(|| AcceptanceError::BlankEvidencePath(feature_id.clone()))?;
    let mut seen = BTreeSet::new();
    let mut canon = Vec::with_capacity(phases.len());
    for phase in phases {
        if !seen.insert(phase.phase) {
            return Err(AcceptanceError::DuplicatePhase(phase.phase));
        }
        canon.push(PhaseCanon {
            phase: phase.phase,
            exit_code: phase.exit_code,
            passed: phase.passed,
        });
    }
    Ok(CheckedDrive {
        revision,
        feature_id,
        evidence_path,
        phases: canon,
    })
}

fn require_skill_name(value: &str) -> Result<String, AcceptanceError> {
    let Some(name) = required_text(value) else {
        return Err(AcceptanceError::BlankSkillName);
    };
    match name.strip_prefix("verify-") {
        Some(slug) if feature_slug(slug).is_some() => Ok(name),
        _ => Err(AcceptanceError::NotVerifySkill(name)),
    }
}

fn require_feature(value: &str) -> Result<String, AcceptanceError> {
    let trimmed = value.trim();
    if feature_slug(trimmed).is_none() {
        return Err(AcceptanceError::InvalidFeatureId(trimmed.to_string()));
    }
    Ok(trimmed.to_string())
}

fn feature_slug(value: &str) -> Option<&str> {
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
    Some(value)
}

fn assertion_token(
    criterion: AcceptanceCriterionId,
    value: &str,
) -> Result<String, AcceptanceError> {
    let Some(token) = required_text(value) else {
        return Err(AcceptanceError::InvalidAssertionId(criterion));
    };
    if token.chars().any(char::is_whitespace) {
        return Err(AcceptanceError::InvalidAssertionId(criterion));
    }
    Ok(token)
}

fn normalize_expected(op: AssertionOp, expected: &str) -> Option<String> {
    let expected = expected.trim();
    let valid = match op {
        AssertionOp::Exact => true,
        AssertionOp::Contains | AssertionOp::Excludes => !expected.is_empty(),
        AssertionOp::ExitZero => expected == "0",
    };
    valid.then(|| expected.to_string())
}

fn mentions_feature(statement: &str, skill: Option<&NormalizedSkill>) -> bool {
    skill.is_some_and(|item| {
        item.feature_ids
            .iter()
            .any(|id| mentions_token(statement, id))
    })
}

fn mentions_token(statement: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    statement.match_indices(token).any(|(index, _)| {
        let before = index == 0 || is_boundary(statement.as_bytes()[index - 1]);
        let after = index + token.len();
        let after_ok = after >= statement.len() || is_boundary(statement.as_bytes()[after]);
        before && after_ok
    })
}

fn is_boundary(byte: u8) -> bool {
    !byte.is_ascii_alphanumeric() && byte != b'-' && byte != b'_'
}

fn has_measure(text: &str) -> bool {
    text.chars().any(|character| character.is_ascii_digit()) || has_quoted_result(text)
}

fn has_quoted_result(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('"') else {
            return false;
        };
        if end > 0 {
            return true;
        }
        rest = &rest[end + 1..];
    }
    false
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn digest_canon(canon: &impl Serialize) -> Result<Sha256Digest, AcceptanceError> {
    crate::canon::canonical_sha256(canon)
        .map_err(|error| AcceptanceError::CanonicalSerialization(error.to_string()))
}

/// Field order is part of the evidence digest.
#[derive(Serialize)]
struct AssertionCanon {
    revision: String,
    criterion_id: AcceptanceCriterionId,
    assertion_id: String,
    op: AssertionOp,
    expected: String,
    observed_sha256: Sha256Digest,
    exit_code: Option<i32>,
}

/// Field order is part of the evidence digest.
#[derive(Serialize)]
struct DriveCanon {
    revision: String,
    criterion_id: AcceptanceCriterionId,
    skill_digest: Sha256Digest,
    feature_id: String,
    phases: Vec<PhaseCanon>,
    evidence_path: String,
    evidence_sha256: Sha256Digest,
    evidence_survived_cleanup: bool,
}

#[derive(Serialize)]
struct PhaseCanon {
    phase: VerifyPhase,
    exit_code: i32,
    passed: bool,
}
