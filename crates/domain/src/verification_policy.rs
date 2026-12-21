//! Verification policy for one root task.
//!
//! [`resolve_verification_policy`] derives required checks from the task type,
//! risk band, and acceptance obligations. [`judge_verification`] applies that
//! derived policy to submitted proof. The case is the input. A stored policy
//! is the derived record, not a list the executor can edit.
//!
//! Task-type and risk names match the classifier vocabulary (`TaskType` and
//! `RiskLevel` in the intelligence crate). This contract does not call the
//! classifier. [`VerificationRisk::Unassessed`] and
//! [`VerificationTaskType::Unknown`] are not the low-risk narrow path.
//!
//! A low-risk mechanical, docs, or test change with no critical or security
//! obligation is proportionate: it keeps a revision pin and an affected-surface
//! check, and it omits the broader suite and the independent reviewer. Critical
//! tests and security requirements stay on the policy when an obligation names
//! them, including when the task type is mechanical. The executor cannot waive
//! a required check. A model claim and a manual observation are not proof.
//! Missing, failed, and inconclusive required checks block completion. A
//! submitted failure blocks even when that check was outside the required set.
//! Omitting a check the policy did not require does not.
//!
//! The record has no field for private reasoning. Command execution is
//! [`crate::judge_verification_run`]. Acceptance criteria are
//! [`crate::judge_acceptance`]. Coverage is [`crate::judge_coverage_trace`].
//! Independent review is [`crate::judge_verification_review`]. Failure
//! classification and repair routing are [`crate::judge_failure_repair`].
//! Baseline capture before edits is [`crate::capture_verification_baseline`].
//! This module decides which proof is required and which submissions count.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AcceptanceCriterionId, RootTaskId, SchemaVersion};

/// Classifier task-type band. Security and criticality are obligation flags,
/// not extra task types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTaskType {
    Mechanical,
    Docs,
    Test,
    Feature,
    Refactor,
    Migration,
    Architecture,
    Unknown,
}

impl VerificationTaskType {
    /// Mechanical, docs, and test work. Proportionate only together with low
    /// risk and ordinary obligations.
    const fn is_narrow(self) -> bool {
        matches!(self, Self::Mechanical | Self::Docs | Self::Test)
    }

    /// Work whose shape needs a reviewer even at low risk.
    const fn needs_reviewer_at_low_risk(self) -> bool {
        matches!(self, Self::Migration | Self::Architecture | Self::Unknown)
    }
}

/// Harm band. [`Self::Unassessed`] is not low risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationRisk {
    Low,
    Elevated,
    High,
    Critical,
    Unassessed,
}

/// One acceptance obligation the policy must map onto checks.
///
/// `critical` and `security` can both be set. Either one keeps the executor
/// from treating the change as proportionate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceObligation {
    pub criterion_id: AcceptanceCriterionId,
    pub statement: String,
    pub critical: bool,
    pub security: bool,
}

/// Input the policy is derived from.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCase {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub task_type: VerificationTaskType,
    pub risk: VerificationRisk,
    pub obligations: Vec<AcceptanceObligation>,
}

/// Closed set of checks a policy can require.
///
/// Declaration order is the report order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationCheck {
    /// Workspace revision the proof is bound to.
    RevisionPin,
    /// Lint, format, or the tests that cover the touched surface.
    AffectedSurface,
    /// Executable checks for a critical obligation.
    CriticalTests,
    /// Executable checks or a security record for a security obligation.
    SecurityRequirements,
    /// Broader suite beyond the touched surface.
    RequiredSuite,
    /// Fresh reviewer who is not the author.
    IndependentReview,
}

impl VerificationCheck {
    pub const ALL: [Self; 6] = [
        Self::RevisionPin,
        Self::AffectedSurface,
        Self::CriticalTests,
        Self::SecurityRequirements,
        Self::RequiredSuite,
        Self::IndependentReview,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RevisionPin => "revision_pin",
            Self::AffectedSurface => "affected_surface",
            Self::CriticalTests => "critical_tests",
            Self::SecurityRequirements => "security_requirements",
            Self::RequiredSuite => "required_suite",
            Self::IndependentReview => "independent_review",
        }
    }

    /// Evidence classes that can satisfy this check.
    ///
    /// [`VerificationEvidenceClass::ManualObservation`] is absent from every
    /// list. A model claim is not an evidence class.
    pub const fn admissible_evidence(self) -> &'static [VerificationEvidenceClass] {
        match self {
            Self::RevisionPin => &[
                VerificationEvidenceClass::CommandRun,
                VerificationEvidenceClass::ArtifactDigest,
            ],
            Self::AffectedSurface | Self::CriticalTests | Self::RequiredSuite => &[
                VerificationEvidenceClass::CommandRun,
                VerificationEvidenceClass::CheckReport,
                VerificationEvidenceClass::ArtifactDigest,
            ],
            Self::SecurityRequirements => &[
                VerificationEvidenceClass::CommandRun,
                VerificationEvidenceClass::CheckReport,
                VerificationEvidenceClass::ArtifactDigest,
                VerificationEvidenceClass::SecurityCheck,
            ],
            Self::IndependentReview => &[VerificationEvidenceClass::IndependentReview],
        }
    }

    pub fn admits(self, class: VerificationEvidenceClass) -> bool {
        self.admissible_evidence().contains(&class)
    }

    fn position(self) -> usize {
        match self {
            Self::RevisionPin => 0,
            Self::AffectedSurface => 1,
            Self::CriticalTests => 2,
            Self::SecurityRequirements => 3,
            Self::RequiredSuite => 4,
            Self::IndependentReview => 5,
        }
    }
}

impl fmt::Display for VerificationCheck {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Proof classes a check may cite.
///
/// [`Self::ManualObservation`] is recognized so a caller can submit it, and
/// no required check admits it. A genuinely inaccessible criterion is
/// [`crate::judge_acceptance`], and that outcome is not a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationEvidenceClass {
    /// Typed command: invocation, limits, logs, exit code, and revision.
    CommandRun,
    /// Test, lint, or compiler report bound to the revision.
    CheckReport,
    /// Retained artifact digest.
    ArtifactDigest,
    /// Independent review record. Not the author's claim.
    IndependentReview,
    /// Security-scoped check or review record.
    SecurityCheck,
    /// Human observation. Not admissible proof under this policy.
    ManualObservation,
}

/// Who may set a required check aside. No actor may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverRule {
    Forbidden,
}

/// What an unsatisfied required check does to completion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailBehavior {
    /// Missing, failed, inconclusive, inadmissible, and rejected waivers block.
    BlockCompletion,
}

/// One check the derived policy requires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredCheck {
    pub check: VerificationCheck,
    pub waiver: WaiverRule,
    pub fail: FailBehavior,
    /// Classes that can satisfy `check`, in [`VerificationCheck::admissible_evidence`] order.
    pub evidence: Vec<VerificationEvidenceClass>,
}

/// Whether this case needs a fresh reviewer, and the public reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerThreshold {
    pub required: bool,
    /// Public reason. Not a reasoning transcript.
    pub reason: String,
}

impl ReviewerThreshold {
    pub const REASON_OBLIGATION: &str =
        "critical or security obligations require an independent reviewer";
    pub const REASON_UNASSESSED: &str = "unassessed risk requires an independent reviewer";
    pub const REASON_RISK: &str = "risk at or above elevated requires an independent reviewer";
    pub const REASON_TASK: &str =
        "migration, architecture, or unknown work requires an independent reviewer";
    pub const REASON_NOT_REQUIRED: &str =
        "low-risk change without critical or security obligations uses no independent reviewer";
}

/// One obligation mapped onto the checks that discharge it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionMapping {
    pub criterion_id: AcceptanceCriterionId,
    pub critical: bool,
    pub security: bool,
    /// Checks that discharge this obligation, in [`VerificationCheck`] order.
    pub checks: Vec<MappedCheck>,
}

/// A check on one obligation, with the evidence that can discharge it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappedCheck {
    pub check: VerificationCheck,
    pub waiver: WaiverRule,
    pub on_fail: FailBehavior,
    pub evidence: Vec<VerificationEvidenceClass>,
}

/// Derived verification policy. Construct it with [`resolve_verification_policy`].
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPolicy {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub task_type: VerificationTaskType,
    pub risk: VerificationRisk,
    /// Low-risk mechanical, docs, or test work with only ordinary obligations.
    pub proportionate: bool,
    pub reviewer: ReviewerThreshold,
    /// Required checks in [`VerificationCheck`] order.
    pub checks: Vec<RequiredCheck>,
    /// One mapping per obligation, in input order.
    pub mappings: Vec<CriterionMapping>,
}

impl VerificationPolicy {
    pub fn requires(&self, check: VerificationCheck) -> bool {
        self.checks.iter().any(|item| item.check == check)
    }

    pub fn mapping(&self, criterion_id: AcceptanceCriterionId) -> Option<&CriterionMapping> {
        self.mappings
            .iter()
            .find(|item| item.criterion_id == criterion_id)
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum VerificationPolicyError {
    #[error("unsupported verification schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("acceptance obligation {0} has a blank statement")]
    BlankObligation(AcceptanceCriterionId),
    #[error("duplicate acceptance obligation {0}")]
    DuplicateObligation(AcceptanceCriterionId),
}

/// Proof offered for one check.
///
/// Struct variants reject unknown fields. A model claim has no evidence class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerificationOutcome {
    Proved { class: VerificationEvidenceClass },
    ModelClaim {},
    SkippedByExecutor {},
    Failed {},
    Inconclusive {},
}

/// One submitted result. At most one submission per check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSubmission {
    pub check: VerificationCheck,
    pub outcome: VerificationOutcome,
}

/// Judgment for one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GateStatus {
    Satisfied {
        class: VerificationEvidenceClass,
    },
    /// The policy did not require this check, and the submission did not report a failure.
    NotRequired {},
    Missing {},
    Failed {},
    Inconclusive {},
    WaiverRejected {},
    Inadmissible {},
}

impl GateStatus {
    pub const fn blocks_completion(self) -> bool {
        !matches!(self, Self::Satisfied { .. } | Self::NotRequired {})
    }
}

/// One row of a gate report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckGate {
    pub check: VerificationCheck,
    pub required: bool,
    pub status: GateStatus,
}

/// Whether the submissions meet the policy derived from the case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionDecision {
    Accepted,
    Blocked,
}

/// Policy plus the judgment of each check, in [`VerificationCheck`] order.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateReport {
    pub policy: VerificationPolicy,
    /// Every check, including those the policy does not require.
    pub checks: Vec<CheckGate>,
    pub completion: CompletionDecision,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum VerificationJudgeError {
    #[error(transparent)]
    Policy(#[from] VerificationPolicyError),
    #[error("verification check {0} was submitted more than once")]
    DuplicateSubmission(VerificationCheck),
}

/// Derive the required checks, evidence classes, reviewer threshold, and
/// acceptance mapping. The same case always yields the same policy.
pub fn resolve_verification_policy(
    case: &VerificationCase,
) -> Result<VerificationPolicy, VerificationPolicyError> {
    if case.schema_version != SchemaVersion::V1 {
        return Err(VerificationPolicyError::UnsupportedSchema(
            case.schema_version,
        ));
    }
    let mut seen = BTreeSet::new();
    for obligation in &case.obligations {
        if !seen.insert(obligation.criterion_id) {
            return Err(VerificationPolicyError::DuplicateObligation(
                obligation.criterion_id,
            ));
        }
        if blank(&obligation.statement) {
            return Err(VerificationPolicyError::BlankObligation(
                obligation.criterion_id,
            ));
        }
    }

    let critical = case.obligations.iter().any(|item| item.critical);
    let security = case.obligations.iter().any(|item| item.security);
    let proportionate =
        case.task_type.is_narrow() && case.risk == VerificationRisk::Low && !critical && !security;
    let (review_required, review_reason) =
        reviewer_threshold(case.task_type, case.risk, critical, security);
    let suite = !proportionate;

    let mut checks = Vec::new();
    let mut include = [false; VerificationCheck::ALL.len()];
    for check in VerificationCheck::ALL {
        let required = match check {
            VerificationCheck::RevisionPin | VerificationCheck::AffectedSurface => true,
            VerificationCheck::CriticalTests => critical,
            VerificationCheck::SecurityRequirements => security,
            VerificationCheck::RequiredSuite => suite,
            VerificationCheck::IndependentReview => review_required,
        };
        if required {
            include[check.position()] = true;
            checks.push(required_check(check));
        }
    }

    let mappings = case
        .obligations
        .iter()
        .map(|obligation| map_obligation(obligation, &include))
        .collect();

    Ok(VerificationPolicy {
        schema_version: case.schema_version,
        root_task_id: case.root_task_id,
        task_type: case.task_type,
        risk: case.risk,
        proportionate,
        reviewer: ReviewerThreshold {
            required: review_required,
            reason: review_reason.to_string(),
        },
        checks,
        mappings,
    })
}

/// Judge submissions against the policy derived from `case`.
///
/// The check list is computed again here. A caller-built or edited policy is
/// not an input, so dropping a critical or security check has no effect.
pub fn judge_verification(
    case: &VerificationCase,
    submissions: &[CheckSubmission],
) -> Result<GateReport, VerificationJudgeError> {
    let policy = resolve_verification_policy(case)?;
    let mut chosen = [None; VerificationCheck::ALL.len()];
    for (position, submission) in submissions.iter().enumerate() {
        let slot = submission.check.position();
        if chosen[slot].is_some() {
            return Err(VerificationJudgeError::DuplicateSubmission(
                submission.check,
            ));
        }
        chosen[slot] = Some(position);
    }

    let checks = VerificationCheck::ALL
        .into_iter()
        .map(|check| {
            let required = policy.requires(check);
            let submission = chosen[check.position()].map(|position| &submissions[position]);
            CheckGate {
                check,
                required,
                status: judge_check(check, required, submission),
            }
        })
        .collect::<Vec<_>>();
    let completion = if checks.iter().any(|gate| gate.status.blocks_completion()) {
        CompletionDecision::Blocked
    } else {
        CompletionDecision::Accepted
    };
    Ok(GateReport {
        policy,
        checks,
        completion,
    })
}

fn reviewer_threshold(
    task_type: VerificationTaskType,
    risk: VerificationRisk,
    critical: bool,
    security: bool,
) -> (bool, &'static str) {
    if critical || security {
        return (true, ReviewerThreshold::REASON_OBLIGATION);
    }
    if risk == VerificationRisk::Unassessed {
        return (true, ReviewerThreshold::REASON_UNASSESSED);
    }
    if matches!(
        risk,
        VerificationRisk::Elevated | VerificationRisk::High | VerificationRisk::Critical
    ) {
        return (true, ReviewerThreshold::REASON_RISK);
    }
    if task_type.needs_reviewer_at_low_risk() {
        return (true, ReviewerThreshold::REASON_TASK);
    }
    (false, ReviewerThreshold::REASON_NOT_REQUIRED)
}

fn required_check(check: VerificationCheck) -> RequiredCheck {
    RequiredCheck {
        check,
        waiver: WaiverRule::Forbidden,
        fail: FailBehavior::BlockCompletion,
        evidence: check.admissible_evidence().to_vec(),
    }
}

fn map_obligation(obligation: &AcceptanceObligation, include: &[bool]) -> CriterionMapping {
    let checks = VerificationCheck::ALL
        .into_iter()
        .filter(|check| obligation_needs(*check, obligation, include))
        .map(mapped_check)
        .collect();
    CriterionMapping {
        criterion_id: obligation.criterion_id,
        critical: obligation.critical,
        security: obligation.security,
        checks,
    }
}

fn obligation_needs(
    check: VerificationCheck,
    obligation: &AcceptanceObligation,
    include: &[bool],
) -> bool {
    match check {
        VerificationCheck::RevisionPin | VerificationCheck::AffectedSurface => true,
        VerificationCheck::CriticalTests => obligation.critical,
        VerificationCheck::SecurityRequirements => obligation.security,
        VerificationCheck::RequiredSuite | VerificationCheck::IndependentReview => {
            include[check.position()]
        }
    }
}

fn mapped_check(check: VerificationCheck) -> MappedCheck {
    let required = required_check(check);
    MappedCheck {
        check: required.check,
        waiver: required.waiver,
        on_fail: required.fail,
        evidence: required.evidence,
    }
}

fn judge_check(
    check: VerificationCheck,
    required: bool,
    submission: Option<&CheckSubmission>,
) -> GateStatus {
    let Some(submission) = submission else {
        return if required {
            GateStatus::Missing {}
        } else {
            GateStatus::NotRequired {}
        };
    };
    match &submission.outcome {
        VerificationOutcome::SkippedByExecutor {} => {
            if required {
                GateStatus::WaiverRejected {}
            } else {
                GateStatus::NotRequired {}
            }
        }
        VerificationOutcome::Failed {} => GateStatus::Failed {},
        VerificationOutcome::Inconclusive {} => GateStatus::Inconclusive {},
        VerificationOutcome::ModelClaim {} => {
            if required {
                GateStatus::Inadmissible {}
            } else {
                GateStatus::NotRequired {}
            }
        }
        VerificationOutcome::Proved { class } => {
            if check.admits(*class) {
                GateStatus::Satisfied { class: *class }
            } else if required {
                GateStatus::Inadmissible {}
            } else {
                GateStatus::NotRequired {}
            }
        }
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::VerificationCheck;

    #[test]
    fn check_positions_follow_declaration_order() {
        for (index, check) in VerificationCheck::ALL.iter().enumerate() {
            assert_eq!(check.position(), index);
        }
    }
}
