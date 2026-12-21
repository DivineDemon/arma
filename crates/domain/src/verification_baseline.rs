//! Baseline captured before edits, and the comparison after repair.
//!
//! [`capture_verification_baseline`] records the workspace revision, environment
//! constraints, known issues, acceptance checks, and the observed checks,
//! including failures that already existed. Binding is feasible only when the
//! known issue is reproducible and the named check failed with a defect
//! signature. That binding is the pre-repair failure. A check that already
//! passed, a setup break, an inconclusive check, or an issue that is not
//! reproducible does not bind.
//!
//! [`judge_baseline_repair`] compares a later run with that record. The same
//! check and the same failure signature are a pre-existing failure. A new
//! failure, a failure of a check that passed, or a different signature is a
//! regression. Acceptance checks are read from the baseline, and a
//! pre-existing failure does not satisfy them. A bound issue is repaired only
//! when that same check passes. Setup failures stay setup failures, so a
//! broken harness is not recorded as the defect.
//!
//! Judgment covers the repair observations plus every bound check and every
//! acceptance check. The record has no field for private reasoning. Command
//! execution, resource limits, and artifact hashes are
//! [`crate::judge_verification_run`]. Machine assertions and verify-skill
//! drives are [`crate::judge_acceptance`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{AcceptanceCriterionId, RootTaskId, SchemaVersion};

/// One known issue named in a baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KnownIssueId(Uuid);

impl KnownIssueId {
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }
}

impl fmt::Display for KnownIssueId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for KnownIssueId {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

/// An environment fact observed before edits. Name and value are trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineConstraint {
    pub name: String,
    pub value: String,
}

/// A defect already known when the baseline was captured.
///
/// `reproducible` is the caller's observation that the defect can be forced.
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownIssue {
    pub id: KnownIssueId,
    pub summary: String,
    pub reproducible: bool,
}

/// What one check did when it was observed.
///
/// Empty struct variants keep unknown keys closed. [`Self::Failed`] is a
/// defect failure. [`Self::SetupBroken`] means the check did not reach the
/// defect assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservedOutcome {
    Passed {},
    Failed { signature: String },
    SetupBroken { reason: String },
    Inconclusive { reason: String },
}

impl ObservedOutcome {
    pub const fn is_failed(&self) -> bool {
        matches!(self, Self::Failed { .. })
    }
}

/// One check observed at capture or after repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedCheck {
    /// Stable check identity. Compared after trim, so the same command is the
    /// same check.
    pub check: String,
    pub outcome: ObservedOutcome,
}

/// Request to bind a failing check to a known issue before repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionBind {
    pub issue_id: KnownIssueId,
    pub check: String,
}

/// A failing check bound to a reproducible defect at the baseline revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionBinding {
    pub issue_id: KnownIssueId,
    pub check: String,
    pub signature: String,
    pub revision: String,
}

/// An acceptance check frozen into the baseline.
///
/// The criterion id is the same id a verification policy obligation uses.
/// The check is the executable observation that discharges it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCheck {
    pub criterion_id: AcceptanceCriterionId,
    pub check: String,
}

/// Facts captured before edits.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineCapture {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub environment: Vec<BaselineConstraint>,
    pub known_issues: Vec<KnownIssue>,
    pub observations: Vec<ObservedCheck>,
    pub acceptance: Vec<AcceptanceCheck>,
    pub regression_binds: Vec<RegressionBind>,
}

/// Pre-edit baseline. Construct it with [`capture_verification_baseline`].
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationBaseline {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub environment: Vec<BaselineConstraint>,
    pub known_issues: Vec<KnownIssue>,
    pub observations: Vec<ObservedCheck>,
    pub acceptance: Vec<AcceptanceCheck>,
    /// Successful binds, in request order. Each check failed at `revision`.
    pub bindings: Vec<RegressionBinding>,
}

impl VerificationBaseline {
    /// Checks that failed with a defect signature before edits.
    pub fn failed_checks(&self) -> impl Iterator<Item = &ObservedCheck> {
        self.observations
            .iter()
            .filter(|item| item.outcome.is_failed())
    }
}

/// Observations after repair. Acceptance stays on the baseline.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairObservation {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub environment: Vec<BaselineConstraint>,
    pub observations: Vec<ObservedCheck>,
}

/// How a check moved relative to the baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckClassification {
    PreExistingFailure { signature: String },
    Regression { regression: RegressionKind },
    Repaired {},
    UnchangedPass {},
    NewPass {},
    PreExistingSetup { reason: String },
    BrokenSetup { reason: String },
    PreExistingInconclusive { reason: String },
    Inconclusive { reason: String },
    NotRechecked {},
}

impl CheckClassification {
    /// Same-signature failures and identical setup or inconclusive results
    /// block only when the check is an acceptance target or a bound repair.
    /// Every other non-pass blocks.
    pub const fn blocks_completion(&self, required: bool) -> bool {
        match self {
            Self::PreExistingFailure { .. }
            | Self::PreExistingSetup { .. }
            | Self::PreExistingInconclusive { .. }
            | Self::NotRechecked {} => required,
            Self::Regression { .. } | Self::BrokenSetup { .. } | Self::Inconclusive { .. } => true,
            Self::Repaired {} | Self::UnchangedPass {} | Self::NewPass {} => false,
        }
    }
}

/// Why a failure is a regression rather than a pre-existing failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegressionKind {
    WasPassing { signature: String },
    NewCheck { signature: String },
    ChangedSignature { before: String, after: String },
    BecameFailure { signature: String },
}

/// One check in a repair report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckComparison {
    pub check: String,
    pub classification: CheckClassification,
}

/// Whether one frozen acceptance check passed after repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum AcceptanceStatus {
    Met {},
    /// The check still fails with the baseline signature.
    UnmetPreExisting {
        signature: String,
    },
    UnmetFailed {
        signature: String,
    },
    UnmetSetup {
        reason: String,
    },
    UnmetInconclusive {
        reason: String,
    },
    Missing {},
}

impl AcceptanceStatus {
    pub const fn is_met(&self) -> bool {
        matches!(self, Self::Met {})
    }
}

/// Judgment of one acceptance check, in baseline order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceJudgment {
    pub criterion_id: AcceptanceCriterionId,
    pub check: String,
    pub status: AcceptanceStatus,
}

/// Whether the bound check was the check that passed after repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecheckStatus {
    Repaired {},
    StillFailing { signature: String },
    ChangedFailure { signature: String },
    BrokenSetup { reason: String },
    Inconclusive { reason: String },
    Missing {},
}

impl RecheckStatus {
    pub const fn is_repaired(&self) -> bool {
        matches!(self, Self::Repaired {})
    }
}

/// Recheck of one binding, in baseline order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionRecheck {
    pub issue_id: KnownIssueId,
    pub check: String,
    /// Signature captured before repair.
    pub signature: String,
    pub status: RecheckStatus,
}

/// Whether the repair observations clear the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineCompletion {
    Accepted,
    Blocked,
}

/// Comparison of a repair run with the pre-edit baseline.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineRepairReport {
    pub baseline_revision: String,
    pub repair_revision: String,
    pub environment_matches: bool,
    /// Repair observations in input order, then each bound check and acceptance
    /// check that was not observed again, in baseline order.
    pub checks: Vec<CheckComparison>,
    pub acceptance: Vec<AcceptanceJudgment>,
    pub regressions_rechecked: Vec<RegressionRecheck>,
    pub completion: BaselineCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum BaselineError {
    #[error("unsupported baseline schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("baseline revision is blank")]
    BlankRevision,
    #[error("repair revision is blank")]
    BlankRepairRevision,
    #[error("environment constraint name is blank")]
    BlankConstraintName,
    #[error("environment constraint {0} has a blank value")]
    BlankConstraintValue(String),
    #[error("duplicate environment constraint {0}")]
    DuplicateConstraint(String),
    #[error("known issue {0} has a blank summary")]
    BlankIssueSummary(KnownIssueId),
    #[error("duplicate known issue {0}")]
    DuplicateIssue(KnownIssueId),
    #[error("observed check name is blank")]
    BlankCheck,
    #[error("duplicate observed check {0}")]
    DuplicateCheck(String),
    #[error("check {0} failed without a signature")]
    BlankFailureSignature(String),
    #[error("check {0} broke setup without a reason")]
    BlankSetupReason(String),
    #[error("check {0} is inconclusive without a reason")]
    BlankInconclusiveReason(String),
    #[error("regression bind cites unknown issue {0}")]
    UnknownIssue(KnownIssueId),
    #[error("issue {0} is bound more than once")]
    DuplicateBind(KnownIssueId),
    #[error("check {0} is bound to more than one issue")]
    DuplicateBindCheck(String),
    #[error("issue {0} is not reproducible, so a regression check cannot be bound")]
    NotReproducible(KnownIssueId),
    #[error("issue {issue} names check {check}, which was not observed")]
    CheckNotObserved { issue: KnownIssueId, check: String },
    #[error("check {check} already passed before repair, so it cannot bind issue {issue}")]
    AlreadyPassing { issue: KnownIssueId, check: String },
    #[error("check {check} failed during setup ({reason}), so it cannot bind issue {issue}")]
    BrokenSetup {
        issue: KnownIssueId,
        check: String,
        reason: String,
    },
    #[error("check {check} was inconclusive ({reason}), so it cannot bind issue {issue}")]
    InconclusiveCheck {
        issue: KnownIssueId,
        check: String,
        reason: String,
    },
    #[error("acceptance criterion {0} names a blank check")]
    BlankAcceptanceCheck(AcceptanceCriterionId),
    #[error("acceptance criterion {0} is listed more than once")]
    DuplicateAcceptance(AcceptanceCriterionId),
    #[error("stored baseline does not match its canonical capture")]
    InconsistentBaseline,
    #[error("baseline binding does not match the captured observation")]
    InconsistentBinding,
    #[error("repair root task {repair} does not match baseline {baseline}")]
    RootMismatch {
        baseline: RootTaskId,
        repair: RootTaskId,
    },
}

/// Record the pre-edit revision, environment, known issues, observations, and
/// any feasible regression binds.
pub fn capture_verification_baseline(
    capture: &BaselineCapture,
) -> Result<VerificationBaseline, BaselineError> {
    let normalized = normalize_capture(
        capture.schema_version,
        &capture.revision,
        &capture.environment,
        &capture.known_issues,
        &capture.observations,
        &capture.acceptance,
    )?;
    let bindings = bind_regressions(
        &capture.regression_binds,
        &index_issues(&normalized.known_issues),
        &index_checks(&normalized.observations),
        &normalized.revision,
    )?;
    Ok(VerificationBaseline {
        schema_version: SchemaVersion::V1,
        root_task_id: capture.root_task_id,
        revision: normalized.revision,
        environment: normalized.environment,
        known_issues: normalized.known_issues,
        observations: normalized.observations,
        acceptance: normalized.acceptance,
        bindings,
    })
}

/// Classify repair observations against the baseline.
///
/// The baseline is checked again here. A binding whose check did not fail
/// with the recorded signature at the recorded revision is rejected.
pub fn judge_baseline_repair(
    baseline: &VerificationBaseline,
    repair: &RepairObservation,
) -> Result<BaselineRepairReport, BaselineError> {
    if repair.schema_version != SchemaVersion::V1 {
        return Err(BaselineError::UnsupportedSchema(repair.schema_version));
    }
    audit_baseline(baseline)?;
    if repair.root_task_id != baseline.root_task_id {
        return Err(BaselineError::RootMismatch {
            baseline: baseline.root_task_id,
            repair: repair.root_task_id,
        });
    }
    let repair_revision =
        required_text(&repair.revision).ok_or(BaselineError::BlankRepairRevision)?;
    let repair_environment = normalize_constraints(&repair.environment)?;
    let repair_observations = normalize_checks(&repair.observations)?;
    let before = index_checks(&baseline.observations);
    let after = index_checks(&repair_observations);
    let required = required_checks(baseline);

    let mut seen = BTreeSet::new();
    let mut checks = Vec::new();
    for observation in &repair_observations {
        seen.insert(observation.check.clone());
        checks.push(CheckComparison {
            check: observation.check.clone(),
            classification: classify(
                before.get(observation.check.as_str()).copied(),
                &observation.outcome,
            ),
        });
    }
    for check in baseline
        .bindings
        .iter()
        .map(|binding| binding.check.as_str())
        .chain(baseline.acceptance.iter().map(|item| item.check.as_str()))
    {
        if seen.insert(check.to_string()) {
            checks.push(CheckComparison {
                check: check.to_string(),
                classification: CheckClassification::NotRechecked {},
            });
        }
    }

    let acceptance = judge_baseline_acceptance(baseline, &before, &after);
    let regressions_rechecked = judge_bindings(baseline, &after);
    let environment_matches =
        constraint_map(&baseline.environment) == constraint_map(&repair_environment);
    let blocked = !environment_matches
        || checks.iter().any(|item| {
            item.classification
                .blocks_completion(required.contains(item.check.as_str()))
        })
        || acceptance.iter().any(|item| !item.status.is_met())
        || regressions_rechecked
            .iter()
            .any(|item| !item.status.is_repaired());
    Ok(BaselineRepairReport {
        baseline_revision: baseline.revision.clone(),
        repair_revision,
        environment_matches,
        checks,
        acceptance,
        regressions_rechecked,
        completion: if blocked {
            BaselineCompletion::Blocked
        } else {
            BaselineCompletion::Accepted
        },
    })
}

struct NormalizedCapture {
    revision: String,
    environment: Vec<BaselineConstraint>,
    known_issues: Vec<KnownIssue>,
    observations: Vec<ObservedCheck>,
    acceptance: Vec<AcceptanceCheck>,
}

fn normalize_capture(
    schema_version: SchemaVersion,
    revision: &str,
    environment: &[BaselineConstraint],
    known_issues: &[KnownIssue],
    observations: &[ObservedCheck],
    acceptance: &[AcceptanceCheck],
) -> Result<NormalizedCapture, BaselineError> {
    if schema_version != SchemaVersion::V1 {
        return Err(BaselineError::UnsupportedSchema(schema_version));
    }
    Ok(NormalizedCapture {
        revision: required_text(revision).ok_or(BaselineError::BlankRevision)?,
        environment: normalize_constraints(environment)?,
        known_issues: normalize_issues(known_issues)?,
        observations: normalize_checks(observations)?,
        acceptance: normalize_acceptance(acceptance)?,
    })
}

fn audit_baseline(baseline: &VerificationBaseline) -> Result<(), BaselineError> {
    let normalized = normalize_capture(
        baseline.schema_version,
        &baseline.revision,
        &baseline.environment,
        &baseline.known_issues,
        &baseline.observations,
        &baseline.acceptance,
    )?;
    if normalized.revision != baseline.revision
        || normalized.environment != baseline.environment
        || normalized.known_issues != baseline.known_issues
        || normalized.observations != baseline.observations
        || normalized.acceptance != baseline.acceptance
    {
        return Err(BaselineError::InconsistentBaseline);
    }
    let requests = baseline
        .bindings
        .iter()
        .map(|binding| RegressionBind {
            issue_id: binding.issue_id,
            check: binding.check.clone(),
        })
        .collect::<Vec<_>>();
    let rebound = bind_regressions(
        &requests,
        &index_issues(&normalized.known_issues),
        &index_checks(&normalized.observations),
        &normalized.revision,
    )?;
    if rebound != baseline.bindings {
        return Err(BaselineError::InconsistentBinding);
    }
    Ok(())
}

fn normalize_constraints(
    items: &[BaselineConstraint],
) -> Result<Vec<BaselineConstraint>, BaselineError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(items.len());
    for item in items {
        let name = required_text(&item.name).ok_or(BaselineError::BlankConstraintName)?;
        let value = required_text(&item.value)
            .ok_or_else(|| BaselineError::BlankConstraintValue(name.clone()))?;
        if !seen.insert(name.clone()) {
            return Err(BaselineError::DuplicateConstraint(name));
        }
        normalized.push(BaselineConstraint { name, value });
    }
    Ok(normalized)
}

fn normalize_issues(items: &[KnownIssue]) -> Result<Vec<KnownIssue>, BaselineError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(items.len());
    for item in items {
        if !seen.insert(item.id) {
            return Err(BaselineError::DuplicateIssue(item.id));
        }
        let summary =
            required_text(&item.summary).ok_or(BaselineError::BlankIssueSummary(item.id))?;
        normalized.push(KnownIssue {
            id: item.id,
            summary,
            reproducible: item.reproducible,
        });
    }
    Ok(normalized)
}

fn normalize_checks(items: &[ObservedCheck]) -> Result<Vec<ObservedCheck>, BaselineError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(items.len());
    for item in items {
        let check = required_text(&item.check).ok_or(BaselineError::BlankCheck)?;
        if !seen.insert(check.clone()) {
            return Err(BaselineError::DuplicateCheck(check));
        }
        normalized.push(ObservedCheck {
            outcome: normalize_outcome(&check, &item.outcome)?,
            check,
        });
    }
    Ok(normalized)
}

fn normalize_outcome(
    check: &str,
    outcome: &ObservedOutcome,
) -> Result<ObservedOutcome, BaselineError> {
    match outcome {
        ObservedOutcome::Passed {} => Ok(ObservedOutcome::Passed {}),
        ObservedOutcome::Failed { signature } => {
            let signature = required_text(signature)
                .ok_or_else(|| BaselineError::BlankFailureSignature(check.to_string()))?;
            Ok(ObservedOutcome::Failed { signature })
        }
        ObservedOutcome::SetupBroken { reason } => {
            let reason = required_text(reason)
                .ok_or_else(|| BaselineError::BlankSetupReason(check.to_string()))?;
            Ok(ObservedOutcome::SetupBroken { reason })
        }
        ObservedOutcome::Inconclusive { reason } => {
            let reason = required_text(reason)
                .ok_or_else(|| BaselineError::BlankInconclusiveReason(check.to_string()))?;
            Ok(ObservedOutcome::Inconclusive { reason })
        }
    }
}

fn normalize_acceptance(items: &[AcceptanceCheck]) -> Result<Vec<AcceptanceCheck>, BaselineError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(items.len());
    for item in items {
        if !seen.insert(item.criterion_id) {
            return Err(BaselineError::DuplicateAcceptance(item.criterion_id));
        }
        let check = required_text(&item.check)
            .ok_or(BaselineError::BlankAcceptanceCheck(item.criterion_id))?;
        normalized.push(AcceptanceCheck {
            criterion_id: item.criterion_id,
            check,
        });
    }
    Ok(normalized)
}

fn bind_regressions(
    requests: &[RegressionBind],
    issues: &BTreeMap<KnownIssueId, &KnownIssue>,
    checks: &BTreeMap<&str, &ObservedOutcome>,
    revision: &str,
) -> Result<Vec<RegressionBinding>, BaselineError> {
    let mut seen_issues = BTreeSet::new();
    let mut seen_checks = BTreeSet::new();
    let mut bindings = Vec::with_capacity(requests.len());
    for request in requests {
        let check = required_text(&request.check).ok_or(BaselineError::BlankCheck)?;
        if !seen_issues.insert(request.issue_id) {
            return Err(BaselineError::DuplicateBind(request.issue_id));
        }
        if !seen_checks.insert(check.clone()) {
            return Err(BaselineError::DuplicateBindCheck(check));
        }
        let issue = issues
            .get(&request.issue_id)
            .copied()
            .ok_or(BaselineError::UnknownIssue(request.issue_id))?;
        if !issue.reproducible {
            return Err(BaselineError::NotReproducible(issue.id));
        }
        let outcome =
            checks
                .get(check.as_str())
                .copied()
                .ok_or_else(|| BaselineError::CheckNotObserved {
                    issue: issue.id,
                    check: check.clone(),
                })?;
        let signature = match outcome {
            ObservedOutcome::Passed {} => {
                return Err(BaselineError::AlreadyPassing {
                    issue: issue.id,
                    check,
                });
            }
            ObservedOutcome::SetupBroken { reason } => {
                return Err(BaselineError::BrokenSetup {
                    issue: issue.id,
                    check,
                    reason: (*reason).clone(),
                });
            }
            ObservedOutcome::Inconclusive { reason } => {
                return Err(BaselineError::InconclusiveCheck {
                    issue: issue.id,
                    check,
                    reason: (*reason).clone(),
                });
            }
            ObservedOutcome::Failed { signature } => (*signature).clone(),
        };
        bindings.push(RegressionBinding {
            issue_id: issue.id,
            check,
            signature,
            revision: revision.to_string(),
        });
    }
    Ok(bindings)
}

fn classify(before: Option<&ObservedOutcome>, after: &ObservedOutcome) -> CheckClassification {
    match after {
        ObservedOutcome::Passed {} => match before {
            None => CheckClassification::NewPass {},
            Some(ObservedOutcome::Passed {}) => CheckClassification::UnchangedPass {},
            Some(_) => CheckClassification::Repaired {},
        },
        ObservedOutcome::Failed { signature } => match before {
            Some(ObservedOutcome::Failed { signature: prior }) if prior == signature => {
                CheckClassification::PreExistingFailure {
                    signature: signature.clone(),
                }
            }
            Some(ObservedOutcome::Failed { signature: prior }) => CheckClassification::Regression {
                regression: RegressionKind::ChangedSignature {
                    before: prior.clone(),
                    after: signature.clone(),
                },
            },
            Some(ObservedOutcome::Passed {}) => CheckClassification::Regression {
                regression: RegressionKind::WasPassing {
                    signature: signature.clone(),
                },
            },
            None => CheckClassification::Regression {
                regression: RegressionKind::NewCheck {
                    signature: signature.clone(),
                },
            },
            Some(ObservedOutcome::SetupBroken { .. } | ObservedOutcome::Inconclusive { .. }) => {
                CheckClassification::Regression {
                    regression: RegressionKind::BecameFailure {
                        signature: signature.clone(),
                    },
                }
            }
        },
        ObservedOutcome::SetupBroken { reason } => match before {
            Some(ObservedOutcome::SetupBroken { reason: prior }) if prior == reason => {
                CheckClassification::PreExistingSetup {
                    reason: reason.clone(),
                }
            }
            _ => CheckClassification::BrokenSetup {
                reason: reason.clone(),
            },
        },
        ObservedOutcome::Inconclusive { reason } => match before {
            Some(ObservedOutcome::Inconclusive { reason: prior }) if prior == reason => {
                CheckClassification::PreExistingInconclusive {
                    reason: reason.clone(),
                }
            }
            _ => CheckClassification::Inconclusive {
                reason: reason.clone(),
            },
        },
    }
}

fn judge_baseline_acceptance(
    baseline: &VerificationBaseline,
    before: &BTreeMap<&str, &ObservedOutcome>,
    after: &BTreeMap<&str, &ObservedOutcome>,
) -> Vec<AcceptanceJudgment> {
    baseline
        .acceptance
        .iter()
        .map(|item| AcceptanceJudgment {
            criterion_id: item.criterion_id,
            check: item.check.clone(),
            status: acceptance_status(
                before.get(item.check.as_str()).copied(),
                after.get(item.check.as_str()).copied(),
            ),
        })
        .collect()
}

fn acceptance_status(
    before: Option<&ObservedOutcome>,
    after: Option<&ObservedOutcome>,
) -> AcceptanceStatus {
    match after {
        None => AcceptanceStatus::Missing {},
        Some(ObservedOutcome::Passed {}) => AcceptanceStatus::Met {},
        Some(ObservedOutcome::Failed { signature }) => match before {
            Some(ObservedOutcome::Failed { signature: prior }) if prior == signature => {
                AcceptanceStatus::UnmetPreExisting {
                    signature: signature.clone(),
                }
            }
            _ => AcceptanceStatus::UnmetFailed {
                signature: signature.clone(),
            },
        },
        Some(ObservedOutcome::SetupBroken { reason }) => AcceptanceStatus::UnmetSetup {
            reason: reason.clone(),
        },
        Some(ObservedOutcome::Inconclusive { reason }) => AcceptanceStatus::UnmetInconclusive {
            reason: reason.clone(),
        },
    }
}

fn judge_bindings(
    baseline: &VerificationBaseline,
    after: &BTreeMap<&str, &ObservedOutcome>,
) -> Vec<RegressionRecheck> {
    baseline
        .bindings
        .iter()
        .map(|binding| RegressionRecheck {
            issue_id: binding.issue_id,
            check: binding.check.clone(),
            signature: binding.signature.clone(),
            status: recheck_status(
                &binding.signature,
                after.get(binding.check.as_str()).copied(),
            ),
        })
        .collect()
}

fn recheck_status(signature: &str, after: Option<&ObservedOutcome>) -> RecheckStatus {
    match after {
        None => RecheckStatus::Missing {},
        Some(ObservedOutcome::Passed {}) => RecheckStatus::Repaired {},
        Some(ObservedOutcome::Failed {
            signature: observed,
        }) if observed == signature => RecheckStatus::StillFailing {
            signature: observed.clone(),
        },
        Some(ObservedOutcome::Failed {
            signature: observed,
        }) => RecheckStatus::ChangedFailure {
            signature: observed.clone(),
        },
        Some(ObservedOutcome::SetupBroken { reason }) => RecheckStatus::BrokenSetup {
            reason: reason.clone(),
        },
        Some(ObservedOutcome::Inconclusive { reason }) => RecheckStatus::Inconclusive {
            reason: reason.clone(),
        },
    }
}

fn required_checks(baseline: &VerificationBaseline) -> BTreeSet<&str> {
    baseline
        .bindings
        .iter()
        .map(|binding| binding.check.as_str())
        .chain(baseline.acceptance.iter().map(|item| item.check.as_str()))
        .collect()
}

fn constraint_map(items: &[BaselineConstraint]) -> BTreeMap<&str, &str> {
    items
        .iter()
        .map(|item| (item.name.as_str(), item.value.as_str()))
        .collect()
}

fn index_issues(issues: &[KnownIssue]) -> BTreeMap<KnownIssueId, &KnownIssue> {
    issues.iter().map(|issue| (issue.id, issue)).collect()
}

fn index_checks(checks: &[ObservedCheck]) -> BTreeMap<&str, &ObservedOutcome> {
    checks
        .iter()
        .map(|item| (item.check.as_str(), &item.outcome))
        .collect()
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}
