//! Iterative loop controller.
//!
//! A loop node ([`ExecutionStyle::Loop`], [`StrategyKind::IterativeLoop`])
//! runs plan, act, observe, test, diagnose, and revise. Act is one call to
//! [`execute_attempt`](crate::solo::execute_attempt), the same attempt body
//! [`execute_solo`](crate::solo::execute_solo) uses for a direct node. This
//! controller does not loop inside that call. A failed attempt finishes not
//! retryable. A retry is a new attempt id admitted through the scheduler.
//!
//! The attempt ceiling is the tightest known node, plan, or parent ceiling.
//! When every ceiling is absent, the controller uses [`DEFAULT_LOOP_ATTEMPTS`]
//! so the loop still stops. A progress fingerprint is the failed premise:
//! criterion, evidence key, required stdout, and the measured stdout digest.
//! The same fingerprint again stops the loop. The node stops on escalation
//! when it lists [`StopCondition::Escalation`], and on stagnation otherwise.
//! A new fingerprint under the ceiling revises the objective into a targeted
//! fix when the evaluator does not report a stall or regression. An already
//! dispatched grant stays running until [`crate::recovery`] reconciles it.
//!
//! [`MeasurableProgress`] scores acceptance, the preserved-edit diff, and
//! failed or inconclusive checks. The failed-premise fingerprint is the
//! hypothesis: the same digest is repeated, and a new digest supersedes it.
//! A repeated hypothesis, a flat sample, or a regression stops another
//! attempt and names [`StrategyKind::DependencyGraph`] as the alternate.
//! Model prose is not an input and cannot mark success. [`FingerprintProgress`]
//! still only compares fingerprints and leaves those measurements unset.

use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use arma_domain::{
    AcceptanceCriterionId, ArtifactRef, EvidenceSource, ExecutionStyle, Provenance, SchemaVersion,
    Sha256Digest, StopCondition, StrategyBudget, StrategyKind, StrategyNode, StrategyNodeId,
    StrategyParentCaps, StrategyPlan, UtcTimestamp, VerificationVerdict,
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Grants, PermissionPolicy, PolicyError, Subject},
    tools::{ToolContext, ToolRegistry},
};
use arma_store::{LoopAttemptAdmission, QuotaLedger, Store, StoreError, WorkerPoolBounds};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::scheduler::{self, NodeAdmission, ScheduleGrant, ScheduleOutcome, ScheduleRequest};
use crate::solo::{
    AttemptAdapter, AttemptDisposition, ExecutableCheck, ExecutableVerification, PreservedEdit,
    SoloError, SoloRequest, SoloTools, execute_attempt,
};

/// Bound used when the node, plan, and parent leave the attempt ceiling unknown.
pub const DEFAULT_LOOP_ATTEMPTS: u64 = 3;

const PHASES: [LoopPhase; 6] = [
    LoopPhase::Plan,
    LoopPhase::Act,
    LoopPhase::Observe,
    LoopPhase::Test,
    LoopPhase::Diagnose,
    LoopPhase::Revise,
];

/// One controller phase, in cycle order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopPhase {
    Plan,
    Act,
    Observe,
    Test,
    Diagnose,
    Revise,
}

/// Why the controller stopped admitting attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoopStop {
    Success,
    Stagnation,
    BudgetExhausted,
    Escalation,
    Cancel,
    /// The grant was already dispatched. Recovery reconciles it before another attempt.
    DeferredDispatched,
}

/// One failed check that identifies a premise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedPremise {
    pub criterion_id: AcceptanceCriterionId,
    pub evidence_key: String,
    pub expected_stdout: String,
    /// Digest of the bounded command's stdout. Absent when the command did not run.
    pub observed_stdout: Option<Sha256Digest>,
}

/// Identity of one failed premise. Equal digests are the same failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressFingerprint {
    pub digest: Sha256Digest,
    pub premises: Vec<FailedPremise>,
}

/// Scale for [`MeasuredSignals::acceptance_millionths`]. One million is every check passed.
pub const ACCEPTANCE_MILLIONTHS: u32 = 1_000_000;

/// Measurements [`MeasurableProgress`] fills. [`FingerprintProgress`] leaves every field unset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgressHooks {
    pub acceptance_delta_millionths: Option<i32>,
    pub regressed: Option<bool>,
    pub alternate_strategy: Option<StrategyKind>,
}

impl ProgressHooks {
    pub const fn pending() -> Self {
        Self {
            acceptance_delta_millionths: None,
            regressed: None,
            alternate_strategy: None,
        }
    }
}

/// One criterion verdict. Order follows the verification list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriterionSignal {
    pub criterion_id: AcceptanceCriterionId,
    pub verdict: VerificationVerdict,
}

/// Acceptance, diff, and error totals for one attempt. Model text is absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasuredSignals {
    /// Passed checks over the verification list, in millionths.
    pub acceptance_millionths: u32,
    pub passed: u32,
    pub failed: u32,
    pub inconclusive: u32,
    /// Failed plus inconclusive. A pass is not an error.
    pub errors: u32,
    /// Digest of preserved edit paths and content digests. Empty edits hash empty input.
    pub diff_digest: Sha256Digest,
    pub criteria: Vec<CriterionSignal>,
}

/// Why the evaluator refuses another attempt on this hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosisKind {
    /// The failed-premise fingerprint matched an earlier attempt.
    RepeatedHypothesis,
    /// Acceptance, errors, and the diff were unchanged.
    Stagnation,
    /// Acceptance fell, a pass was lost, or errors increased.
    Regression,
}

/// Diagnosis recorded when the loop should switch strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopDiagnosis {
    pub kind: DiagnosisKind,
    pub alternate_strategy: Option<StrategyKind>,
    pub detail: String,
}

/// What the controller shows a progress evaluator after one attempt.
///
/// `objective` is the act text, including any model claim. Scorers must not
/// treat it as evidence.
pub struct LoopObservation<'a> {
    pub attempt: arma_domain::AttemptId,
    pub objective: &'a str,
    pub verifications: &'a [ExecutableVerification],
    pub preserved: &'a [PreservedEdit],
    pub fingerprint: Option<&'a ProgressFingerprint>,
    pub prior_fingerprints: &'a [Sha256Digest],
    /// Signals from the previous attempt. Absent on the first sample.
    pub prior_signals: Option<&'a MeasuredSignals>,
}

/// Evaluator verdict. [`repeated`](Self::repeated) refuses another attempt.
/// [`stop`](Self::stop) is a stagnation, escalation, or budget halt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressAssessment {
    pub repeated: bool,
    pub premise_changed: bool,
    pub hooks: ProgressHooks,
    pub stop: Option<StopCondition>,
    pub signals: MeasuredSignals,
    pub diagnosis: Option<LoopDiagnosis>,
}

/// Scores an observation from checks, edits, and fingerprints.
pub trait ProgressEvaluator {
    fn assess(&self, observation: &LoopObservation<'_>) -> ProgressAssessment;
}

/// Fingerprint comparator. It does not score acceptance movement.
#[derive(Debug, Default, Clone, Copy)]
pub struct FingerprintProgress;

impl ProgressEvaluator for FingerprintProgress {
    fn assess(&self, observation: &LoopObservation<'_>) -> ProgressAssessment {
        let (repeated, premise_changed) = hypothesis_movement(observation);
        ProgressAssessment {
            repeated,
            premise_changed,
            hooks: ProgressHooks::pending(),
            stop: None,
            signals: measure_signals(observation.verifications, observation.preserved),
            diagnosis: None,
        }
    }
}

/// Scores acceptance, the edit diff, errors, and the failed-premise hypothesis.
///
/// The alternate after a stall or regression is [`StrategyKind::DependencyGraph`].
/// P14.07 plans that graph. This type never reads [`LoopObservation::objective`].
#[derive(Debug, Default, Clone, Copy)]
pub struct MeasurableProgress;

impl MeasurableProgress {
    /// Strategy named when this loop stalls or regresses.
    pub const ALTERNATE: StrategyKind = StrategyKind::DependencyGraph;
}

impl ProgressEvaluator for MeasurableProgress {
    fn assess(&self, observation: &LoopObservation<'_>) -> ProgressAssessment {
        let signals = measure_signals(observation.verifications, observation.preserved);
        let (repeated, premise_changed) = hypothesis_movement(observation);
        let compared = observation
            .prior_signals
            .map(|prior| compare_signals(prior, &signals));
        let delta = compared
            .as_ref()
            .map(|compared| compared.delta)
            .unwrap_or_else(|| millionths_i32(signals.acceptance_millionths));
        let regressed = compared.as_ref().is_some_and(|compared| compared.regressed);
        let stalled = compared.as_ref().is_some_and(|compared| {
            !compared.regressed
                && compared.delta == 0
                && !compared.errors_improved
                && !compared.diff_changed
        });
        let (diagnosis, stop) =
            if let Some(compared) = compared.as_ref().filter(|compared| compared.regressed) {
                (
                    Some(regression_diagnosis(&signals, compared)),
                    Some(StopCondition::Stagnation),
                )
            } else if repeated {
                (Some(repeated_diagnosis(&signals)), None)
            } else if stalled {
                (
                    Some(stagnation_diagnosis(&signals)),
                    Some(StopCondition::Stagnation),
                )
            } else {
                (None, None)
            };
        let alternate = diagnosis
            .as_ref()
            .and_then(|diagnosis| diagnosis.alternate_strategy);
        ProgressAssessment {
            repeated,
            premise_changed,
            hooks: ProgressHooks {
                acceptance_delta_millionths: Some(delta),
                regressed: Some(regressed),
                alternate_strategy: alternate,
            },
            stop,
            signals,
            diagnosis,
        }
    }
}

struct SignalDelta {
    delta: i32,
    regressed: bool,
    errors_improved: bool,
    diff_changed: bool,
    lost_pass: Option<AcceptanceCriterionId>,
}

/// Acceptance ratio, error counts, and the preserved-edit digest.
pub fn measure_signals(
    verifications: &[ExecutableVerification],
    preserved: &[PreservedEdit],
) -> MeasuredSignals {
    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut inconclusive = 0u32;
    let mut criteria = Vec::with_capacity(verifications.len());
    for verification in verifications {
        match verification.verdict {
            VerificationVerdict::Passed => passed += 1,
            VerificationVerdict::Failed => failed += 1,
            VerificationVerdict::Inconclusive => inconclusive += 1,
        }
        criteria.push(CriterionSignal {
            criterion_id: verification.criterion_id,
            verdict: verification.verdict,
        });
    }
    let total = verifications.len();
    MeasuredSignals {
        acceptance_millionths: acceptance_ratio(passed, total),
        passed,
        failed,
        inconclusive,
        errors: failed.saturating_add(inconclusive),
        diff_digest: diff_digest(preserved),
        criteria,
    }
}

fn acceptance_ratio(passed: u32, total: usize) -> u32 {
    let Some(total) = u32::try_from(total).ok().filter(|total| *total > 0) else {
        return 0;
    };
    let ratio =
        u64::from(passed).saturating_mul(u64::from(ACCEPTANCE_MILLIONTHS)) / u64::from(total);
    u32::try_from(ratio).unwrap_or(ACCEPTANCE_MILLIONTHS)
}

fn diff_digest(preserved: &[PreservedEdit]) -> Sha256Digest {
    let mut edits: Vec<&PreservedEdit> = preserved.iter().collect();
    edits.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.sha256.0.cmp(&right.sha256.0))
    });
    let mut payload = Vec::new();
    for edit in edits {
        write_field(&mut payload, edit.path.to_string_lossy().as_bytes());
        write_field(&mut payload, &edit.sha256.0);
    }
    Sha256Digest(Sha256::digest(payload).into())
}

fn hypothesis_movement(observation: &LoopObservation<'_>) -> (bool, bool) {
    let digest = observation
        .fingerprint
        .map(|fingerprint| fingerprint.digest);
    let repeated = digest.is_some_and(|digest| observation.prior_fingerprints.contains(&digest));
    let premise_changed = digest.is_some_and(|digest| {
        observation
            .prior_fingerprints
            .last()
            .is_some_and(|prior| *prior != digest)
    });
    (repeated, premise_changed)
}

fn compare_signals(prior: &MeasuredSignals, current: &MeasuredSignals) -> SignalDelta {
    let delta =
        millionths_i32(current.acceptance_millionths) - millionths_i32(prior.acceptance_millionths);
    let lost_pass = lost_pass(prior, current);
    let error_delta = millionths_i32(current.errors) - millionths_i32(prior.errors);
    SignalDelta {
        delta,
        regressed: delta < 0 || lost_pass.is_some() || error_delta > 0,
        errors_improved: error_delta < 0,
        diff_changed: current.diff_digest != prior.diff_digest,
        lost_pass,
    }
}

fn lost_pass(prior: &MeasuredSignals, current: &MeasuredSignals) -> Option<AcceptanceCriterionId> {
    prior.criteria.iter().find_map(|prior_criterion| {
        if prior_criterion.verdict != VerificationVerdict::Passed {
            return None;
        }
        let still_passing = current.criteria.iter().any(|current_criterion| {
            current_criterion.criterion_id == prior_criterion.criterion_id
                && current_criterion.verdict == VerificationVerdict::Passed
        });
        if still_passing {
            None
        } else {
            Some(prior_criterion.criterion_id)
        }
    })
}

fn millionths_i32(value: u32) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn repeated_diagnosis(signals: &MeasuredSignals) -> LoopDiagnosis {
    LoopDiagnosis {
        kind: DiagnosisKind::RepeatedHypothesis,
        alternate_strategy: Some(MeasurableProgress::ALTERNATE),
        detail: format!(
            "repeated failed-premise hypothesis; acceptance {} millionths; errors {}",
            signals.acceptance_millionths, signals.errors
        ),
    }
}

fn stagnation_diagnosis(signals: &MeasuredSignals) -> LoopDiagnosis {
    LoopDiagnosis {
        kind: DiagnosisKind::Stagnation,
        alternate_strategy: Some(MeasurableProgress::ALTERNATE),
        detail: format!(
            "no measurable progress; acceptance {} millionths unchanged; errors {} not reduced; workspace diff unchanged",
            signals.acceptance_millionths, signals.errors
        ),
    }
}

fn regression_diagnosis(signals: &MeasuredSignals, compared: &SignalDelta) -> LoopDiagnosis {
    let detail = if compared.delta < 0 {
        match compared.lost_pass {
            Some(criterion) => format!(
                "acceptance regressed by {} millionths to {}; criterion {criterion} no longer passes",
                -compared.delta, signals.acceptance_millionths
            ),
            None => format!(
                "acceptance regressed by {} millionths to {}; errors {}",
                -compared.delta, signals.acceptance_millionths, signals.errors
            ),
        }
    } else if let Some(criterion) = compared.lost_pass {
        format!(
            "criterion {criterion} no longer passes; acceptance {} millionths; errors {}",
            signals.acceptance_millionths, signals.errors
        )
    } else {
        format!(
            "errors increased to {}; acceptance {} millionths",
            signals.errors, signals.acceptance_millionths
        )
    };
    LoopDiagnosis {
        kind: DiagnosisKind::Regression,
        alternate_strategy: Some(MeasurableProgress::ALTERNATE),
        detail,
    }
}

/// Clock and pool for every attempt this controller admits.
pub struct LoopSchedule<'a> {
    pub parent: &'a StrategyParentCaps,
    pub pool: WorkerPoolBounds,
    pub worker: &'a str,
    pub started_at: UtcTimestamp,
    /// Lease length added to each attempt's clock.
    pub lease_ms: u64,
}

/// Tool runtime shared by every act. Grants are rebuilt per attempt because
/// the subject carries the attempt and lease.
pub struct LoopEnvironment<'a> {
    pub registry: &'a ToolRegistry,
    pub root: &'a ProjectRoot,
    pub project_id: arma_domain::ProjectId,
    pub grants: &'a dyn Fn() -> Grants,
}

/// Inputs for [`run_iterative_loop`].
pub struct LoopRequest<'a> {
    pub plan: &'a StrategyPlan,
    pub node: StrategyNodeId,
    pub first_attempt: arma_domain::AttemptId,
    pub work_unit: arma_domain::WorkUnitId,
    pub critical: bool,
    pub schedule: LoopSchedule<'a>,
    pub route: arma_domain::ModelRoute,
    pub objective: String,
    pub adapter: &'a mut dyn AttemptAdapter,
    pub environment: LoopEnvironment<'a>,
    pub checks: &'a [ExecutableCheck],
    pub cancel: &'a arma_runtime::subprocess::Cancellation,
    pub max_calls: NonZeroUsize,
    pub cancel_after_effects: Option<NonZeroUsize>,
    pub evaluator: &'a dyn ProgressEvaluator,
}

/// One finished pass through the six phases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopIteration {
    pub attempt: arma_domain::AttemptId,
    pub phases: Vec<LoopPhase>,
    pub objective: String,
    pub disposition: AttemptDisposition,
    pub fingerprint: Option<ProgressFingerprint>,
    pub repeated_premise: bool,
    pub premise_changed: bool,
    pub progress: ProgressHooks,
    /// Set when the evaluator refuses another attempt on this hypothesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<LoopDiagnosis>,
    /// Objective of the attempt revise admitted. Absent when the loop stops.
    pub revision: Option<String>,
    pub verifications: Vec<ExecutableVerification>,
    pub preserved: Vec<PreservedEdit>,
}

/// Structured result of one loop. The root stays open until
/// [`complete_root`](crate::completion::complete_root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoopResult {
    pub schema_version: SchemaVersion,
    pub node: StrategyNodeId,
    pub stop: LoopStop,
    pub iterations: Vec<LoopIteration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_artifact: Option<ArtifactRef>,
}

#[derive(Debug, Error)]
pub enum LoopError {
    #[error("node {0} is not in the strategy plan")]
    UnknownNode(StrategyNodeId),
    #[error("node {0} is not an iterative loop")]
    NotLoop(StrategyNodeId),
    #[error("iterative loop contract is incomplete")]
    Contract,
    #[error("loop schedule clock overflowed")]
    Clock,
    #[error("loop node {0} was not granted")]
    NotGranted(StrategyNodeId),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Attempt(#[from] SoloError),
    #[error(transparent)]
    Schedule(#[from] crate::scheduler::SchedulerError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Failed checks become one fingerprint. A passing attempt has none.
pub fn fingerprint_failure(
    checks: &[ExecutableCheck],
    verifications: &[ExecutableVerification],
) -> Option<ProgressFingerprint> {
    if checks.len() != verifications.len() {
        return None;
    }
    let mut premises = Vec::new();
    let mut payload = Vec::new();
    for (check, verification) in checks.iter().zip(verifications) {
        if verification.verdict != VerificationVerdict::Failed {
            continue;
        }
        let observed = verification
            .evidence
            .iter()
            .find(|artifact| artifact.provenance.method == "solo.bounded_command.stdout")
            .map(|artifact| artifact.digest);
        write_field(&mut payload, check.criterion_id.to_string().as_bytes());
        write_field(&mut payload, check.evidence_key.as_bytes());
        write_field(&mut payload, check.stdout_contains.as_bytes());
        match observed {
            Some(digest) => write_field(&mut payload, &digest.0),
            None => write_field(&mut payload, b"-"),
        }
        premises.push(FailedPremise {
            criterion_id: check.criterion_id,
            evidence_key: check.evidence_key.clone(),
            expected_stdout: check.stdout_contains.clone(),
            observed_stdout: observed,
        });
    }
    if premises.is_empty() {
        return None;
    }
    Some(ProgressFingerprint {
        digest: Sha256Digest(Sha256::digest(payload).into()),
        premises,
    })
}

/// Objective for the next act. It names the failed check and the stdout the
/// command must contain, so the next attempt is a fix for that premise.
pub fn targeted_objective(
    base: &str,
    attempt: arma_domain::AttemptId,
    checks: &[ExecutableCheck],
    verifications: &[ExecutableVerification],
) -> String {
    let mut text = format!("{base}\n");
    for (check, verification) in checks.iter().zip(verifications) {
        if verification.verdict != VerificationVerdict::Failed {
            continue;
        }
        text.push_str(&format!(
            "targeted fix: evidence `{}` for criterion `{}` failed on attempt `{}`. stdout must contain `{}`. change the edit so this check passes.\n",
            check.evidence_key, check.criterion_id, attempt, check.stdout_contains
        ));
    }
    text
}

pub(crate) fn attempt_ceiling(
    node: &StrategyBudget,
    plan: &StrategyBudget,
    parent: &StrategyParentCaps,
) -> u64 {
    [
        node.attempt_ceiling.map(NonZeroU64::get),
        plan.attempt_ceiling.map(NonZeroU64::get),
        parent.attempt_ceiling.map(NonZeroU64::get),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(DEFAULT_LOOP_ATTEMPTS)
}

/// Run a loop node until it passes, stops, or leaves a dispatched grant.
pub fn run_iterative_loop(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    mut request: LoopRequest<'_>,
) -> Result<LoopResult, LoopError> {
    let node = request
        .plan
        .nodes
        .iter()
        .find(|candidate| candidate.id == request.node)
        .ok_or(LoopError::UnknownNode(request.node))?;
    if !is_loop(node) {
        return Err(LoopError::NotLoop(node.id));
    }
    if request.objective.trim().is_empty() || request.checks.is_empty() {
        return Err(LoopError::Contract);
    }
    let ceiling = attempt_ceiling(&node.budget, &request.plan.budget, request.schedule.parent);
    let node_id = node.id;
    let root_task = request.plan.root_task_id;
    let stops = node.stop_conditions.clone();
    let registry = request.environment.registry;
    let root = request.environment.root;
    let project_id = request.environment.project_id;
    let grants = request.environment.grants;
    let plan = request.plan;
    let checks = request.checks;
    let cancel = request.cancel;
    let evaluator = request.evaluator;
    let route = request.route.clone();
    let schedule = LoopSchedule {
        parent: request.schedule.parent,
        pool: request.schedule.pool,
        worker: request.schedule.worker,
        started_at: request.schedule.started_at,
        lease_ms: request.schedule.lease_ms,
    };

    let mut attempt_id = request.first_attempt;
    let work_unit = request.work_unit;
    let critical = request.critical;
    let max_calls = request.max_calls;
    let cancel_after_effects = request.cancel_after_effects;
    let mut objective = std::mem::take(&mut request.objective);
    let adapter = &mut *request.adapter;
    let mut prior = Vec::new();
    let mut prior_signals = None;
    let mut iterations = Vec::new();
    let mut stop = LoopStop::BudgetExhausted;
    let mut observed_at = schedule.started_at;

    for index in 0..ceiling {
        let (now, expires) = attempt_clock(schedule.started_at, index, schedule.lease_ms)?;
        observed_at = now;
        let outcome = scheduler::schedule(
            store,
            reborrow(&mut ledger),
            ScheduleRequest {
                plan,
                parent: schedule.parent,
                pool: schedule.pool,
                worker: schedule.worker,
                now,
                lease_expires_at: expires,
                admissions: &[NodeAdmission {
                    node: node_id,
                    attempt: attempt_id,
                    work_unit,
                    critical,
                    reservation: None,
                }],
            },
        )?;
        let Some(grant) = take_grant(&outcome, node_id) else {
            if outcome.in_flight.contains(&node_id) {
                stop = LoopStop::DeferredDispatched;
            } else {
                return Err(LoopError::NotGranted(node_id));
            }
            break;
        };
        if grant.attempt != attempt_id {
            return Err(LoopError::NotGranted(node_id));
        }
        let subject = Subject {
            project_id,
            task_id: root_task,
            attempt_id: grant.attempt,
            lease_id: grant.lease.id,
        };
        let policy = PermissionPolicy::new(NonZeroU32::MIN, subject, grants())?;
        let attempt = execute_attempt(
            store,
            reborrow(&mut ledger),
            SoloRequest {
                plan,
                grant: &grant,
                now,
                route: route.clone(),
                objective: objective.clone(),
                adapter: &mut *adapter,
                tools: SoloTools {
                    registry,
                    context: ToolContext {
                        policy: &policy,
                        subject,
                    },
                    root,
                },
                checks,
                cancel,
                max_calls,
                cancel_after_effects,
                workspace: crate::recovery::unborn_workspace(),
                interrupt: None,
            },
        )?;
        let fingerprint = fingerprint_failure(checks, &attempt.verifications);
        let assessment = evaluator.assess(&LoopObservation {
            attempt: attempt.attempt,
            objective: &objective,
            verifications: &attempt.verifications,
            preserved: &attempt.preserved,
            fingerprint: fingerprint.as_ref(),
            prior_fingerprints: &prior,
            prior_signals: prior_signals.as_ref(),
        });
        prior_signals = Some(assessment.signals.clone());
        let mut iteration = LoopIteration {
            attempt: attempt.attempt,
            phases: PHASES.to_vec(),
            objective: objective.clone(),
            disposition: attempt.disposition,
            fingerprint: fingerprint.clone(),
            repeated_premise: assessment.repeated,
            premise_changed: assessment.premise_changed,
            progress: assessment.hooks,
            diagnosis: assessment.diagnosis.clone(),
            revision: None,
            verifications: attempt.verifications.clone(),
            preserved: attempt.preserved,
        };
        match attempt.disposition {
            AttemptDisposition::Succeeded => {
                iterations.push(iteration);
                stop = LoopStop::Success;
                break;
            }
            AttemptDisposition::Cancelled => {
                iterations.push(iteration);
                stop = LoopStop::Cancel;
                break;
            }
            AttemptDisposition::Failed => {
                if let Some(halt) = assessment.stop.and_then(evaluator_stop) {
                    iterations.push(iteration);
                    stop = halt;
                    break;
                }
                if assessment.repeated {
                    iterations.push(iteration);
                    stop = repeat_stop(&stops);
                    break;
                }
                if index + 1 >= ceiling {
                    iterations.push(iteration);
                    stop = LoopStop::BudgetExhausted;
                    break;
                }
                let mut revision =
                    targeted_objective(&objective, attempt.attempt, checks, &attempt.verifications);
                if let Some(delta) = assessment.hooks.acceptance_delta_millionths {
                    let regressed = assessment.hooks.regressed == Some(true);
                    revision.push_str(&format!(
                        "measured progress: acceptance delta {delta} millionths; errors {}; regressed {regressed}.\n",
                        assessment.signals.errors
                    ));
                }
                let next = arma_domain::AttemptId::generate();
                store.admit_next_loop_attempt(&LoopAttemptAdmission {
                    root_task_id: root_task,
                    node_id,
                    finished_attempt: attempt.attempt,
                    work_unit_id: work_unit,
                    next_attempt: next,
                    now,
                })?;
                if let Some(fingerprint) = fingerprint {
                    prior.push(fingerprint.digest);
                }
                iteration.revision = Some(revision.clone());
                iterations.push(iteration);
                objective = revision;
                attempt_id = next;
            }
        }
    }

    let mut result = LoopResult {
        schema_version: SchemaVersion::V1,
        node: node_id,
        stop,
        iterations,
        result_artifact: None,
    };
    let encoded = serde_json::to_vec(&result).map_err(StoreError::from)?;
    result.result_artifact = Some(store.put_artifact(
        encoded.as_slice(),
        "application/json",
        Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "iterative.loop_result".to_owned(),
            observed_at,
        },
    )?);
    Ok(result)
}

fn is_loop(node: &StrategyNode) -> bool {
    node.style == ExecutionStyle::Loop
        && node.strategy_kind() == Some(StrategyKind::IterativeLoop)
        && node.stop_conditions.contains(&StopCondition::Stagnation)
}

fn repeat_stop(stops: &[StopCondition]) -> LoopStop {
    if stops.contains(&StopCondition::Escalation) {
        LoopStop::Escalation
    } else {
        LoopStop::Stagnation
    }
}

fn evaluator_stop(condition: StopCondition) -> Option<LoopStop> {
    match condition {
        StopCondition::Stagnation => Some(LoopStop::Stagnation),
        StopCondition::Escalation => Some(LoopStop::Escalation),
        StopCondition::BudgetExhausted => Some(LoopStop::BudgetExhausted),
        StopCondition::Success | StopCondition::Cancel => None,
    }
}

fn take_grant(outcome: &ScheduleOutcome, node: StrategyNodeId) -> Option<ScheduleGrant> {
    outcome
        .granted
        .iter()
        .chain(outcome.resumed.iter())
        .find(|grant| grant.node == node)
        .cloned()
}

fn attempt_clock(
    start: UtcTimestamp,
    index: u64,
    lease_ms: u64,
) -> Result<(UtcTimestamp, UtcTimestamp), LoopError> {
    let step = index.checked_mul(1_000).ok_or(LoopError::Clock)?;
    let now = start
        .unix_millis()
        .checked_add(i64::try_from(step).map_err(|_| LoopError::Clock)?)
        .ok_or(LoopError::Clock)?;
    let expires = now
        .checked_add(i64::try_from(lease_ms).map_err(|_| LoopError::Clock)?)
        .ok_or(LoopError::Clock)?;
    if expires <= now {
        return Err(LoopError::Clock);
    }
    Ok((
        UtcTimestamp::from_unix_millis(now),
        UtcTimestamp::from_unix_millis(expires),
    ))
}

fn write_field(payload: &mut Vec<u8>, field: &[u8]) {
    payload.extend_from_slice(field);
    payload.push(0);
}

fn reborrow<'a>(ledger: &'a mut Option<&mut QuotaLedger>) -> Option<&'a mut QuotaLedger> {
    ledger.as_mut().map(|ledger| &mut **ledger)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget(attempts: Option<u64>) -> StrategyBudget {
        StrategyBudget {
            token_ceiling: None,
            attempt_ceiling: attempts.and_then(NonZeroU64::new),
            time_ms_ceiling: None,
            spend: arma_domain::RoleBudget::Inherit {},
        }
    }

    #[test]
    fn the_tightest_known_ceiling_bounds_the_loop() {
        let parent = StrategyParentCaps::default();
        assert_eq!(
            attempt_ceiling(&budget(None), &budget(None), &parent),
            DEFAULT_LOOP_ATTEMPTS
        );
        assert_eq!(
            attempt_ceiling(&budget(Some(2)), &budget(Some(8)), &parent),
            2
        );
        assert_eq!(attempt_ceiling(&budget(None), &budget(Some(8)), &parent), 8);
    }

    #[test]
    fn the_same_stdout_digest_is_one_premise() {
        let criterion = AcceptanceCriterionId::generate();
        let check = ExecutableCheck {
            criterion_id: criterion,
            evidence_key: "proof".into(),
            command: arma_runtime::permissions::Command {
                executable: "/bin/bash".into(),
                working_dir: "/tmp".into(),
                args: Vec::new(),
            },
            scope: arma_runtime::sandbox::Scope {
                route: arma_runtime::sandbox::Route::LocalShell,
                read: Vec::new(),
                write: Vec::new(),
                requires_network: false,
            },
            limits: arma_runtime::subprocess::Limits {
                timeout: std::time::Duration::from_secs(1),
                stdout_bytes: 32,
                stderr_bytes: 32,
            },
            stdout_contains: "loop-proof".into(),
        };
        let digest = Sha256Digest(Sha256::digest(b"wrong\n").into());
        let failed = ExecutableVerification {
            id: arma_domain::VerificationId::generate(),
            criterion_id: criterion,
            verdict: VerificationVerdict::Failed,
            evidence: vec![ArtifactRef {
                digest,
                byte_length: 6,
                media_type: "text/plain".into(),
                provenance: Provenance {
                    source: EvidenceSource::LocallyMeasured,
                    method: "solo.bounded_command.stdout".into(),
                    observed_at: UtcTimestamp::from_unix_millis(1),
                },
            }],
        };
        let first =
            fingerprint_failure(std::slice::from_ref(&check), std::slice::from_ref(&failed))
                .unwrap();
        let again =
            fingerprint_failure(std::slice::from_ref(&check), std::slice::from_ref(&failed))
                .unwrap();
        assert_eq!(first.digest, again.digest);
        let mut other = failed.clone();
        other.evidence[0].digest = Sha256Digest(Sha256::digest(b"other").into());
        let changed =
            fingerprint_failure(std::slice::from_ref(&check), std::slice::from_ref(&other))
                .unwrap();
        assert_ne!(first.digest, changed.digest);
        let passed = ExecutableVerification {
            verdict: VerificationVerdict::Passed,
            ..failed.clone()
        };
        assert!(
            fingerprint_failure(std::slice::from_ref(&check), std::slice::from_ref(&passed))
                .is_none()
        );

        let progress = FingerprintProgress;
        let repeated = progress.assess(&LoopObservation {
            attempt: arma_domain::AttemptId::generate(),
            objective: "fix",
            verifications: std::slice::from_ref(&failed),
            preserved: &[],
            fingerprint: Some(&again),
            prior_fingerprints: std::slice::from_ref(&first.digest),
            prior_signals: None,
        });
        assert!(repeated.repeated);
        assert!(!repeated.premise_changed);
        assert_eq!(repeated.hooks, ProgressHooks::pending());
        assert!(repeated.stop.is_none());
        assert!(repeated.diagnosis.is_none());
    }

    fn verification(
        criterion: AcceptanceCriterionId,
        verdict: VerificationVerdict,
    ) -> ExecutableVerification {
        ExecutableVerification {
            id: arma_domain::VerificationId::generate(),
            criterion_id: criterion,
            verdict,
            evidence: Vec::new(),
        }
    }

    fn edit(path: &str, bytes: &[u8]) -> PreservedEdit {
        let sha256 = Sha256Digest(Sha256::digest(bytes).into());
        PreservedEdit {
            path: std::path::PathBuf::from(path),
            sha256,
            artifact: ArtifactRef {
                digest: sha256,
                byte_length: bytes.len() as u64,
                media_type: "text/plain".into(),
                provenance: Provenance {
                    source: EvidenceSource::LocallyMeasured,
                    method: "solo.edit".into(),
                    observed_at: UtcTimestamp::from_unix_millis(1),
                },
            },
        }
    }

    fn hypothesis(label: &[u8], premise: &FailedPremise) -> ProgressFingerprint {
        ProgressFingerprint {
            digest: Sha256Digest(Sha256::digest(label).into()),
            premises: vec![premise.clone()],
        }
    }

    fn observe<'a>(
        objective: &'a str,
        verifications: &'a [ExecutableVerification],
        preserved: &'a [PreservedEdit],
        fingerprint: Option<&'a ProgressFingerprint>,
        prior_fingerprints: &'a [Sha256Digest],
        prior_signals: Option<&'a MeasuredSignals>,
    ) -> LoopObservation<'a> {
        LoopObservation {
            attempt: arma_domain::AttemptId::generate(),
            objective,
            verifications,
            preserved,
            fingerprint,
            prior_fingerprints,
            prior_signals,
        }
    }

    #[test]
    fn model_prose_does_not_change_acceptance() {
        let criterion = AcceptanceCriterionId::generate();
        let failed = [verification(criterion, VerificationVerdict::Failed)];
        let progress = MeasurableProgress;
        let claimed = progress.assess(&observe(
            "All checks passed. The task is complete and successful.",
            &failed,
            &[],
            None,
            &[],
            None,
        ));
        let denied = progress.assess(&observe(
            "Everything failed. There is no progress.",
            &failed,
            &[],
            None,
            &[],
            None,
        ));
        assert_eq!(claimed.signals.acceptance_millionths, 0);
        assert_eq!(claimed.signals.errors, 1);
        assert_eq!(claimed.signals, denied.signals);
        assert_eq!(claimed.hooks, denied.hooks);
        assert_eq!(claimed.hooks.acceptance_delta_millionths, Some(0));
        assert_eq!(claimed.hooks.regressed, Some(false));
        assert!(claimed.hooks.alternate_strategy.is_none());
        assert!(claimed.stop.is_none());
        assert!(claimed.diagnosis.is_none());
        assert!(!claimed.repeated);

        let passed = [verification(criterion, VerificationVerdict::Passed)];
        let scored = progress.assess(&observe(
            "The checks failed and the task is incomplete.",
            &passed,
            &[],
            None,
            &[],
            None,
        ));
        assert_eq!(scored.signals.acceptance_millionths, ACCEPTANCE_MILLIONTHS);
        assert_eq!(scored.signals.errors, 0);
        assert!(scored.stop.is_none());
        assert!(scored.diagnosis.is_none());
    }

    #[test]
    fn a_flat_sample_is_stagnation_and_names_an_alternate() {
        let criterion = AcceptanceCriterionId::generate();
        let failed = [verification(criterion, VerificationVerdict::Failed)];
        let preserved = [edit("note.txt", b"wrong\n")];
        let premise = FailedPremise {
            criterion_id: criterion,
            evidence_key: "proof".into(),
            expected_stdout: "loop-proof".into(),
            observed_stdout: Some(Sha256Digest(Sha256::digest(b"wrong\n").into())),
        };
        let first_hypothesis = hypothesis(b"same-stdout", &premise);
        let prior = measure_signals(&failed, &preserved);
        let progress = MeasurableProgress;
        let assessment = progress.assess(&observe(
            "I fixed it and every test now passes.",
            &failed,
            &preserved,
            Some(&first_hypothesis),
            std::slice::from_ref(&first_hypothesis.digest),
            Some(&prior),
        ));
        assert!(assessment.repeated);
        assert!(!assessment.premise_changed);
        assert_eq!(assessment.hooks.acceptance_delta_millionths, Some(0));
        assert_eq!(assessment.hooks.regressed, Some(false));
        assert_eq!(
            assessment.hooks.alternate_strategy,
            Some(StrategyKind::DependencyGraph)
        );
        assert!(assessment.stop.is_none());
        let diagnosis = assessment.diagnosis.expect("repeated hypothesis");
        assert_eq!(diagnosis.kind, DiagnosisKind::RepeatedHypothesis);
        assert_eq!(
            diagnosis.alternate_strategy,
            Some(MeasurableProgress::ALTERNATE)
        );
        assert!(
            diagnosis
                .detail
                .contains("repeated failed-premise hypothesis")
        );
        assert!(!diagnosis.detail.contains("every test now passes"));

        let other = hypothesis(b"other-stdout", &premise);
        let flat = progress.assess(&observe(
            "trying a different explanation",
            &failed,
            &preserved,
            Some(&other),
            std::slice::from_ref(&first_hypothesis.digest),
            Some(&prior),
        ));
        assert!(!flat.repeated);
        assert!(flat.premise_changed);
        assert_eq!(flat.stop, Some(StopCondition::Stagnation));
        assert_eq!(
            flat.hooks.alternate_strategy,
            Some(StrategyKind::DependencyGraph)
        );
        let diagnosis = flat.diagnosis.expect("flat sample");
        assert_eq!(diagnosis.kind, DiagnosisKind::Stagnation);
        assert!(diagnosis.detail.contains("workspace diff unchanged"));
    }

    #[test]
    fn a_lost_pass_is_regression_and_names_an_alternate() {
        let kept = AcceptanceCriterionId::generate();
        let lost = AcceptanceCriterionId::generate();
        let prior_checks = [
            verification(kept, VerificationVerdict::Passed),
            verification(lost, VerificationVerdict::Passed),
        ];
        let prior = measure_signals(&prior_checks, &[edit("note.txt", b"good\n")]);
        assert_eq!(prior.acceptance_millionths, ACCEPTANCE_MILLIONTHS);
        let current_checks = [
            verification(kept, VerificationVerdict::Passed),
            verification(lost, VerificationVerdict::Failed),
        ];
        let current_edit = [edit("note.txt", b"worse\n")];
        let premise = FailedPremise {
            criterion_id: lost,
            evidence_key: "proof".into(),
            expected_stdout: "loop-proof".into(),
            observed_stdout: Some(Sha256Digest(Sha256::digest(b"worse\n").into())),
        };
        let fingerprint = hypothesis(b"regressed-stdout", &premise);
        let progress = MeasurableProgress;
        let assessment = progress.assess(&observe(
            "Success. All acceptance criteria passed.",
            &current_checks,
            &current_edit,
            Some(&fingerprint),
            &[],
            Some(&prior),
        ));
        assert!(!assessment.repeated);
        assert_eq!(assessment.signals.acceptance_millionths, 500_000);
        assert_eq!(assessment.hooks.acceptance_delta_millionths, Some(-500_000));
        assert_eq!(assessment.hooks.regressed, Some(true));
        assert_eq!(assessment.stop, Some(StopCondition::Stagnation));
        assert_eq!(
            assessment.hooks.alternate_strategy,
            Some(MeasurableProgress::ALTERNATE)
        );
        let diagnosis = assessment.diagnosis.expect("regression");
        assert_eq!(diagnosis.kind, DiagnosisKind::Regression);
        assert!(diagnosis.detail.contains(&lost.to_string()));
        assert!(diagnosis.detail.contains("regressed by 500000 millionths"));
        assert!(!diagnosis.detail.contains("All acceptance criteria passed"));
    }

    #[test]
    fn a_changed_diff_with_fewer_errors_keeps_the_same_strategy() {
        let criterion = AcceptanceCriterionId::generate();
        let extra = AcceptanceCriterionId::generate();
        let prior_checks = [
            verification(criterion, VerificationVerdict::Failed),
            verification(extra, VerificationVerdict::Inconclusive),
        ];
        let prior = measure_signals(&prior_checks, &[edit("note.txt", b"old\n")]);
        let current_checks = [verification(criterion, VerificationVerdict::Failed)];
        let premise = FailedPremise {
            criterion_id: criterion,
            evidence_key: "proof".into(),
            expected_stdout: "loop-proof".into(),
            observed_stdout: Some(Sha256Digest(Sha256::digest(b"new\n").into())),
        };
        let prior_hypothesis = hypothesis(b"old-stdout", &premise);
        let current_hypothesis = hypothesis(b"new-stdout", &premise);
        let progress = MeasurableProgress;
        let assessment = progress.assess(&observe(
            "still working",
            &current_checks,
            &[edit("note.txt", b"new\n")],
            Some(&current_hypothesis),
            std::slice::from_ref(&prior_hypothesis.digest),
            Some(&prior),
        ));
        assert!(!assessment.repeated);
        assert!(assessment.premise_changed);
        assert_eq!(assessment.signals.errors, 1);
        assert!(assessment.signals.errors < prior.errors);
        assert_eq!(assessment.hooks.regressed, Some(false));
        assert!(assessment.hooks.alternate_strategy.is_none());
        assert!(assessment.stop.is_none());
        assert!(assessment.diagnosis.is_none());
        assert_eq!(assessment.hooks.acceptance_delta_millionths, Some(0));
    }
}
