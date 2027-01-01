//! One direct/solo work-unit attempt.
//!
//! [`execute_solo`] is the P14.04 driver. It takes a scheduler grant for an
//! [`ExecutionStyle::Direct`] node ([`StrategyKind::Solo`]), consumes that
//! grant, runs the selected adapter through the tool runtime, and checks the
//! node's acceptance criteria with a bounded command. The result is journaled
//! on the root task. [`complete_root`](crate::completion::complete_root) closes
//! the root; this attempt does not. Independent review,
//! risk policies, and baseline capture stay with P18.
//!
//! Cancellation after dispatch leaves committed tool effects on disk and in
//! the artifact store. The node stays running until [`finish`](crate::scheduler::finish)
//! records [`NodeScheduleState::Cancelled`]. A failure is terminal for this
//! attempt and is not retryable. A retry is a new attempt. P14.05 admits that
//! attempt and calls [`execute_attempt`] once. Progress fingerprints and
//! revision stay in the loop controller.
//!
//! A resumed grant still needs [`authorize_dispatch`](crate::scheduler::authorize_dispatch).
//! Each tool call records a flight first. An open flight is not invoked again.
//! [`crate::recovery`] skips it only when the artifact digest and workspace
//! revision agree.

use std::{
    collections::{HashSet, VecDeque},
    io::Read,
    num::{NonZeroU64, NonZeroUsize},
    path::{Path, PathBuf},
};

use arma_domain::{
    AcceptanceCriterionId, AdapterKind, ArtifactRef, EventId, EventPayload, EventSequence,
    EventStreamId, EvidenceSource, ExecutionStyle, HandoffWorkspace, IdempotencyKey, ModelRoute,
    NodeScheduleState, Provenance, QuotaSettlement, RootTaskId, RunEvent, SchemaVersion,
    Sha256Digest, StrategyKind, StrategyNode, StrategyNodeId, StrategyPlan, ToolCallId,
    UtcTimestamp, VerificationId, VerificationResult, VerificationVerdict,
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::Command,
    sandbox::{self, Route, Scope},
    subprocess::{self, Cancellation, Limits, Outcome, ProcessEvidence},
    tools::{ToolContext, ToolError, ToolRegistry, ToolRequest},
};
use arma_store::{FlightKind, FlightOpen, FlightVisible, QuotaLedger, Store, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::recovery::{
    EffectAdmission, FlightInterrupt, RecoveryError, admit_effect, effect_key, reconciled_bytes,
};
use crate::scheduler::{self, ScheduleGrant, SchedulerError};

/// Selected adapter for one solo attempt. Native and direct kinds share this
/// step shape. The adapter does not receive a transcript.
pub trait AttemptAdapter {
    fn kind(&self) -> AdapterKind;

    fn next_step(&mut self, turn: &AttemptTurn) -> Result<AttemptStep, AttemptAdapterError>;
}

/// Model and work-unit identity shown to the adapter for one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptTurn {
    pub adapter: AdapterKind,
    pub route: ModelRoute,
    pub attempt: arma_domain::AttemptId,
    pub work_unit: arma_domain::WorkUnitId,
    pub node: StrategyNodeId,
    pub objective: String,
}

/// One bounded step. [`AttemptStep::Stop`] ends the tool phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptStep {
    Tool { name: String, arguments: Vec<u8> },
    Stop,
}

/// The adapter could not produce a step. The attempt finishes failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("selected adapter failed")]
pub struct AttemptAdapterError;

/// Scripted adapter for offline attempts. Each step is consumed once.
#[derive(Debug)]
pub struct ScriptedAttemptAdapter {
    kind: AdapterKind,
    steps: VecDeque<Result<AttemptStep, AttemptAdapterError>>,
    pub turns: Vec<AttemptTurn>,
}

impl ScriptedAttemptAdapter {
    pub fn new(
        kind: AdapterKind,
        steps: impl IntoIterator<Item = Result<AttemptStep, AttemptAdapterError>>,
    ) -> Self {
        Self {
            kind,
            steps: steps.into_iter().collect(),
            turns: Vec::new(),
        }
    }

    pub fn remaining(&self) -> usize {
        self.steps.len()
    }
}

impl AttemptAdapter for ScriptedAttemptAdapter {
    fn kind(&self) -> AdapterKind {
        self.kind
    }

    fn next_step(&mut self, turn: &AttemptTurn) -> Result<AttemptStep, AttemptAdapterError> {
        self.turns.push(turn.clone());
        self.steps.pop_front().unwrap_or(Err(AttemptAdapterError))
    }
}

/// Tool runtime for the attempt. The registry must already allow the tools
/// the adapter will name.
pub struct SoloTools<'a> {
    pub registry: &'a ToolRegistry,
    pub context: ToolContext<'a>,
    pub root: &'a ProjectRoot,
}

/// One machine check. Exit zero and `stdout_contains` are both required.
/// The command runs in the P03 local-shell sandbox. A model sentence is not
/// a substitute for this check.
pub struct ExecutableCheck {
    pub criterion_id: AcceptanceCriterionId,
    pub evidence_key: String,
    pub command: Command,
    pub scope: Scope,
    pub limits: Limits,
    /// Non-empty byte sequence that must occur in the command's stdout.
    pub stdout_contains: String,
}

/// Inputs for [`execute_solo`]. `grant` is a [`ScheduleGrant`] from `granted`
/// or `resumed`.
pub struct SoloRequest<'a> {
    pub plan: &'a StrategyPlan,
    pub grant: &'a ScheduleGrant,
    pub now: UtcTimestamp,
    pub route: ModelRoute,
    pub objective: String,
    pub adapter: &'a mut dyn AttemptAdapter,
    pub tools: SoloTools<'a>,
    pub checks: &'a [ExecutableCheck],
    /// Observed between tool steps and passed into the verification command.
    pub cancel: &'a Cancellation,
    pub max_calls: NonZeroUsize,
    /// After this many committed tool effects, cancel the in-flight attempt.
    pub cancel_after_effects: Option<NonZeroUsize>,
    /// Workspace observed before this attempt's tool writes.
    pub workspace: HandoffWorkspace,
    /// When set, the matching point returns after the flight is durable.
    pub interrupt: Option<FlightInterrupt>,
}

/// How the attempt ended. A failed attempt is not retryable. A retry is a
/// new attempt admitted by the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptDisposition {
    Succeeded,
    Failed,
    Cancelled,
}

/// One criterion outcome from the base executable verification contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableVerification {
    pub id: VerificationId,
    pub criterion_id: AcceptanceCriterionId,
    pub verdict: VerificationVerdict,
    pub evidence: Vec<ArtifactRef>,
}

/// A committed tool effect that survived success, failure, or cancel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreservedEdit {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub artifact: ArtifactRef,
}

/// Pointer from a node evidence obligation to a retained artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidencePointer {
    pub key: String,
    pub criterion_id: AcceptanceCriterionId,
    pub artifact: ArtifactRef,
}

/// Structured result of one solo attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoloAttemptResult {
    pub schema_version: SchemaVersion,
    pub node: StrategyNodeId,
    pub attempt: arma_domain::AttemptId,
    pub work_unit: arma_domain::WorkUnitId,
    pub adapter: AdapterKind,
    pub route: ModelRoute,
    pub disposition: AttemptDisposition,
    pub verifications: Vec<ExecutableVerification>,
    pub evidence: Vec<EvidencePointer>,
    pub preserved: Vec<PreservedEdit>,
    /// JSON copy of this result stored before this field is filled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_artifact: Option<ArtifactRef>,
}

#[derive(Debug, Error)]
pub enum SoloError {
    #[error("node {0} is not in the strategy plan")]
    UnknownNode(StrategyNodeId),
    #[error("node {0} is not a direct solo work unit")]
    NotSolo(StrategyNodeId),
    #[error("executable verification contract does not cover the solo node")]
    Contract,
    #[error("a tool effect could not be confirmed")]
    UncertainWrite,
    #[error("the tool flight was killed before it could be reconciled")]
    Interrupted,
    #[error("an uncertain tool write was not reexecuted")]
    Unreconciled,
    #[error(transparent)]
    Schedule(#[from] SchedulerError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Completed,
    Cancelled,
    Failed,
}

struct Committed {
    path: PathBuf,
    sha256: Sha256Digest,
    bytes: Vec<u8>,
}

/// Run one solo attempt: authorize, tools, verify, journal, finish.
pub fn execute_solo(
    store: &mut Store,
    ledger: Option<&mut QuotaLedger>,
    request: SoloRequest<'_>,
) -> Result<SoloAttemptResult, SoloError> {
    let node = request
        .plan
        .nodes
        .iter()
        .find(|node| node.id == request.grant.node)
        .ok_or(SoloError::UnknownNode(request.grant.node))?;
    if node.style != ExecutionStyle::Direct || node.strategy_kind() != Some(StrategyKind::Solo) {
        return Err(SoloError::NotSolo(node.id));
    }
    execute_attempt(store, ledger, request)
}

/// One granted attempt. [`execute_solo`] keeps this to direct nodes.
/// The iterative loop calls it once per new scheduler attempt and does not
/// loop inside it.
pub(crate) fn execute_attempt(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    mut request: SoloRequest<'_>,
) -> Result<SoloAttemptResult, SoloError> {
    let node = request
        .plan
        .nodes
        .iter()
        .find(|node| node.id == request.grant.node)
        .ok_or(SoloError::UnknownNode(request.grant.node))?;
    ensure_contract(node, &request)?;
    if request.cancel.is_cancelled() {
        note_cancel(store, reborrow(&mut ledger), &request)?;
        return publish(
            store,
            &mut ledger,
            &request,
            Vec::new(),
            inconclusive_all(&request),
            false,
            AttemptDisposition::Cancelled,
        );
    }
    scheduler::authorize_dispatch(
        store,
        reborrow(&mut ledger),
        request.plan.root_task_id,
        request.grant.node,
        &request.grant.lease,
        request.now,
    )?;
    let (effects, stop) = drive(store, &mut ledger, &mut request)?;
    let (verifications, cancelled) = if stop == Stop::Completed {
        run_checks(store, &mut ledger, &request)?
    } else {
        (skipped(&request, stop), stop == Stop::Cancelled)
    };
    let disposition = if cancelled || stop == Stop::Cancelled {
        AttemptDisposition::Cancelled
    } else if stop == Stop::Completed
        && verifications
            .iter()
            .all(|check| check.verdict == VerificationVerdict::Passed)
    {
        AttemptDisposition::Succeeded
    } else {
        AttemptDisposition::Failed
    };
    publish(
        store,
        &mut ledger,
        &request,
        effects,
        verifications,
        true,
        disposition,
    )
}

fn ensure_contract(node: &StrategyNode, request: &SoloRequest<'_>) -> Result<(), SoloError> {
    if request.objective.trim().is_empty() || request.checks.is_empty() {
        return Err(SoloError::Contract);
    }
    let mut criteria = HashSet::new();
    let mut keys = HashSet::new();
    for check in request.checks {
        // One criterion may discharge more than one evidence key. A negative
        // case reuses the criterion UUID already bound on the unit.
        if !keys.insert(check.evidence_key.as_str()) {
            return Err(SoloError::Contract);
        }
        criteria.insert(check.criterion_id);
        if check.stdout_contains.is_empty()
            || check.limits.timeout.is_zero()
            || check.limits.stdout_bytes < subprocess::TRUNCATION_MARKER.len()
            || check.limits.stderr_bytes < subprocess::TRUNCATION_MARKER.len()
            || check.scope.requires_network
            || check.scope.route != Route::LocalShell
            || check.command.executable != Path::new("/bin/bash")
            || check.command.working_dir != request.tools.root.path()
        {
            return Err(SoloError::Contract);
        }
        let Some(evidence) = node
            .evidence
            .iter()
            .find(|item| item.key == check.evidence_key)
        else {
            return Err(SoloError::Contract);
        };
        if evidence.criterion_id != check.criterion_id || evidence.description.trim().is_empty() {
            return Err(SoloError::Contract);
        }
        if !node.acceptance.contains(&check.criterion_id) {
            return Err(SoloError::Contract);
        }
    }
    if node
        .acceptance
        .iter()
        .any(|criterion| !criteria.contains(criterion))
        || node
            .evidence
            .iter()
            .any(|item| !keys.contains(item.key.as_str()))
    {
        return Err(SoloError::Contract);
    }
    Ok(())
}

fn drive(
    store: &mut Store,
    ledger: &mut Option<&mut QuotaLedger>,
    request: &mut SoloRequest<'_>,
) -> Result<(Vec<Committed>, Stop), SoloError> {
    let turn = AttemptTurn {
        adapter: request.adapter.kind(),
        route: request.route.clone(),
        attempt: request.grant.attempt,
        work_unit: request.grant.work_unit,
        node: request.grant.node,
        objective: request.objective.clone(),
    };
    let mut effects = Vec::new();
    loop {
        if stop_requested(store, request)?
            || request
                .cancel_after_effects
                .is_some_and(|limit| effects.len() == limit.get())
        {
            note_cancel(store, reborrow(ledger), request)?;
            return Ok((effects, Stop::Cancelled));
        }
        let step = match request.adapter.next_step(&turn) {
            Ok(step) => step,
            Err(AttemptAdapterError) => return Ok((effects, Stop::Failed)),
        };
        match step {
            AttemptStep::Stop => return Ok((effects, Stop::Completed)),
            AttemptStep::Tool { name, arguments } => {
                if effects.len() == request.max_calls.get() {
                    return Ok((effects, Stop::Failed));
                }
                match apply_tool(store, request, &name, &arguments) {
                    Ok(Some(effect)) => effects.push(effect),
                    Ok(None) => return Ok((effects, Stop::Failed)),
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

fn apply_tool(
    store: &mut Store,
    request: &SoloRequest<'_>,
    name: &str,
    arguments: &[u8],
) -> Result<Option<Committed>, SoloError> {
    let mut material = Vec::new();
    material.extend(name.as_bytes());
    material.push(0);
    material.extend(arguments);
    let key = effect_key(&material);
    let open = FlightOpen {
        root_task_id: request.plan.root_task_id,
        node_id: request.grant.node,
        attempt_id: request.grant.attempt,
        lease_id: request.grant.lease.id,
        kind: FlightKind::Tool,
        idempotency_key: key.clone(),
        subject: name.to_owned(),
        before: request.workspace.clone(),
        now: request.now,
    };
    match admit_effect(store, &open).map_err(recover_error)? {
        EffectAdmission::Skip => {
            let write =
                reconciled_bytes(store, request.grant.attempt, &key).map_err(recover_error)?;
            return Ok(Some(Committed {
                path: PathBuf::from(write.subject),
                sha256: write.digest,
                bytes: write.bytes,
            }));
        }
        EffectAdmission::Proceed => {}
    }
    if request.interrupt == Some(FlightInterrupt::DuringTool) {
        return Err(SoloError::Interrupted);
    }
    let response = match request.tools.registry.invoke(
        ToolRequest {
            id: ToolCallId::generate(),
            name,
            schema_version: SchemaVersion::V1,
            arguments,
        },
        request.tools.context,
    ) {
        Ok(response) => response,
        Err(ToolError::InvalidResponse) => return Err(SoloError::UncertainWrite),
        Err(
            ToolError::Execution(_)
            | ToolError::InvalidArguments(_)
            | ToolError::Denied(_)
            | ToolError::UnknownTool
            | ToolError::UnsupportedVersion
            | ToolError::DuplicateCall
            | ToolError::InvalidIdentity
            | ToolError::DuplicateTool
            | ToolError::Unavailable,
        ) => return Ok(None),
    };
    let edit = parse_edit(response.result()).ok_or(SoloError::UncertainWrite)?;
    let mut file = request
        .tools
        .root
        .open_read(
            &edit.path,
            request.tools.context.policy,
            request.tools.context.subject,
        )
        .map_err(|_| SoloError::UncertainWrite)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|_| SoloError::UncertainWrite)?;
    let digest = Sha256Digest(Sha256::digest(&bytes).into());
    if digest != edit.sha256 || bytes.len() != edit.bytes {
        return Err(SoloError::UncertainWrite);
    }
    let artifact = store_bytes(
        store,
        &bytes,
        "application/octet-stream",
        "schedule.flight.tool",
        request.now,
    )?;
    store.note_flight_visible(&FlightVisible {
        attempt_id: request.grant.attempt,
        idempotency_key: key.clone(),
        subject: edit.path.to_string_lossy().into_owned(),
        digest: artifact.digest,
        byte_length: artifact.byte_length,
    })?;
    if request.interrupt == Some(FlightInterrupt::AfterToolVisible) {
        return Err(SoloError::Interrupted);
    }
    store.commit_flight(request.grant.attempt, &key)?;
    Ok(Some(Committed {
        path: edit.path,
        sha256: digest,
        bytes,
    }))
}

fn recover_error(error: RecoveryError) -> SoloError {
    match error {
        RecoveryError::Blocked => SoloError::Unreconciled,
        RecoveryError::Store(error) => SoloError::Store(error),
    }
}

#[derive(Deserialize)]
struct ParsedEdit {
    path: PathBuf,
    sha256: Sha256Digest,
    bytes: usize,
}

fn parse_edit(value: &Value) -> Option<ParsedEdit> {
    serde_json::from_value(value.clone()).ok()
}

fn run_checks(
    store: &mut Store,
    ledger: &mut Option<&mut QuotaLedger>,
    request: &SoloRequest<'_>,
) -> Result<(Vec<ExecutableVerification>, bool), SoloError> {
    let mut cancelled = false;
    let mut verifications = Vec::with_capacity(request.checks.len());
    for check in request.checks {
        if cancelled || stop_requested(store, request)? {
            if !cancelled {
                note_cancel(store, reborrow(ledger), request)?;
                cancelled = true;
            }
            verifications.push(unrun(check, VerificationVerdict::Inconclusive));
            continue;
        }
        match sandbox::run(
            &check.command,
            &check.scope,
            request.tools.root,
            request.tools.context.policy,
            request.tools.context.subject,
            check.limits,
            request.cancel,
        ) {
            Ok(evidence) if evidence.outcome == Outcome::Cancelled => {
                note_cancel(store, reborrow(ledger), request)?;
                cancelled = true;
                verifications.push(from_process(
                    store,
                    request,
                    check,
                    &evidence,
                    VerificationVerdict::Inconclusive,
                )?);
            }
            Ok(evidence) => {
                let passed = command_passed(&evidence, &check.stdout_contains);
                if !passed {
                    eprintln!(
                        "EXEC_CHECK_FAILED key={} exe={:?} exit={:?} stdout={:?} stderr={:?}",
                        check.evidence_key,
                        check.command.executable,
                        evidence.exit,
                        String::from_utf8_lossy(evidence.stdout.content())
                            .chars()
                            .take(500)
                            .collect::<String>(),
                        String::from_utf8_lossy(evidence.stderr.content())
                            .chars()
                            .take(2000)
                            .collect::<String>(),
                    );
                }
                let verdict = if passed {
                    VerificationVerdict::Passed
                } else {
                    VerificationVerdict::Failed
                };
                verifications.push(from_process(store, request, check, &evidence, verdict)?);
            }
            Err(error) => {
                eprintln!(
                    "EXEC_CHECK_SANDBOX_ERROR key={} exe={:?} read={:?} write={:?} error={error:?}",
                    check.evidence_key,
                    check.command.executable,
                    check.scope.read,
                    check.scope.write,
                );
                verifications.push(unrun(check, VerificationVerdict::Failed))
            }
        }
    }
    Ok((verifications, cancelled))
}

fn command_passed(evidence: &ProcessEvidence, needle: &str) -> bool {
    evidence.outcome == Outcome::Exited
        && evidence
            .exit
            .is_some_and(|exit| exit.code == Some(0) && exit.signal.is_none())
        && evidence
            .stdout
            .content()
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
}

fn from_process(
    store: &mut Store,
    request: &SoloRequest<'_>,
    check: &ExecutableCheck,
    evidence: &ProcessEvidence,
    verdict: VerificationVerdict,
) -> Result<ExecutableVerification, SoloError> {
    let stdout = store_bytes(
        store,
        evidence.stdout.content(),
        "text/plain",
        "solo.bounded_command.stdout",
        request.now,
    )?;
    Ok(ExecutableVerification {
        id: VerificationId::generate(),
        criterion_id: check.criterion_id,
        verdict,
        evidence: vec![stdout],
    })
}

fn unrun(check: &ExecutableCheck, verdict: VerificationVerdict) -> ExecutableVerification {
    ExecutableVerification {
        id: VerificationId::generate(),
        criterion_id: check.criterion_id,
        verdict,
        evidence: Vec::new(),
    }
}

fn skipped(request: &SoloRequest<'_>, stop: Stop) -> Vec<ExecutableVerification> {
    let verdict = if stop == Stop::Cancelled {
        VerificationVerdict::Inconclusive
    } else {
        VerificationVerdict::Failed
    };
    request
        .checks
        .iter()
        .map(|check| unrun(check, verdict))
        .collect()
}

fn inconclusive_all(request: &SoloRequest<'_>) -> Vec<ExecutableVerification> {
    skipped(request, Stop::Cancelled)
}

fn stop_requested(store: &Store, request: &SoloRequest<'_>) -> Result<bool, SoloError> {
    if request.cancel.is_cancelled() {
        return Ok(true);
    }
    Ok(store
        .schedule_grant(request.plan.root_task_id, request.grant.node)?
        .is_some_and(|grant| grant.cancel_requested))
}

fn note_cancel(
    store: &mut Store,
    ledger: Option<&mut QuotaLedger>,
    request: &SoloRequest<'_>,
) -> Result<(), SoloError> {
    scheduler::cancel(
        store,
        ledger,
        request.plan,
        request.grant.node,
        Some((request.grant.attempt, request.grant.work_unit)),
        request.now,
    )?;
    Ok(())
}

fn publish(
    store: &mut Store,
    ledger: &mut Option<&mut QuotaLedger>,
    request: &SoloRequest<'_>,
    effects: Vec<Committed>,
    mut verifications: Vec<ExecutableVerification>,
    authorized: bool,
    disposition: AttemptDisposition,
) -> Result<SoloAttemptResult, SoloError> {
    let preserved = preserve(store, request, &effects)?;
    let evidence = evidence_pointers(request, &verifications, &preserved);
    let mut result = SoloAttemptResult {
        schema_version: SchemaVersion::V1,
        node: request.grant.node,
        attempt: request.grant.attempt,
        work_unit: request.grant.work_unit,
        adapter: request.adapter.kind(),
        route: request.route.clone(),
        disposition,
        verifications: verifications.clone(),
        evidence: evidence.clone(),
        preserved: preserved.clone(),
        result_artifact: None,
    };
    let encoded = serde_json::to_vec(&result).map_err(StoreError::from)?;
    let result_artifact = store_bytes(
        store,
        &encoded,
        "application/json",
        "solo.attempt_result",
        request.now,
    )?;
    for verification in &mut verifications {
        for edit in &preserved {
            verification.evidence.push(edit.artifact.clone());
        }
        verification.evidence.push(result_artifact.clone());
    }
    result.verifications = verifications.clone();
    result.result_artifact = Some(result_artifact);
    journal(store, request, &verifications, &effects)?;
    if authorized
        && store
            .schedule_grant(request.plan.root_task_id, request.grant.node)?
            .is_some()
    {
        if let Some(reservation) = request.grant.reservation_id {
            let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
            ledger.settle(reservation, QuotaSettlement::Reported(Vec::new()))?;
        }
        scheduler::finish(
            store,
            reborrow(ledger),
            request.plan.root_task_id,
            request.grant.node,
            schedule_state(disposition),
            request.now,
        )?;
    }
    Ok(result)
}

fn schedule_state(disposition: AttemptDisposition) -> NodeScheduleState {
    match disposition {
        AttemptDisposition::Succeeded => NodeScheduleState::Succeeded,
        AttemptDisposition::Failed => NodeScheduleState::Failed,
        AttemptDisposition::Cancelled => NodeScheduleState::Cancelled,
    }
}

fn preserve(
    store: &mut Store,
    request: &SoloRequest<'_>,
    effects: &[Committed],
) -> Result<Vec<PreservedEdit>, SoloError> {
    let mut preserved = Vec::new();
    for effect in latest(effects) {
        let artifact = store_bytes(
            store,
            &effect.bytes,
            "application/octet-stream",
            "solo.preserved_edit",
            request.now,
        )?;
        preserved.push(PreservedEdit {
            path: effect.path.clone(),
            sha256: effect.sha256,
            artifact,
        });
    }
    Ok(preserved)
}

fn latest(effects: &[Committed]) -> Vec<&Committed> {
    let mut ordered: Vec<&Committed> = Vec::new();
    for effect in effects {
        if let Some(slot) = ordered.iter_mut().find(|item| item.path == effect.path) {
            *slot = effect;
        } else {
            ordered.push(effect);
        }
    }
    ordered
}

fn evidence_pointers(
    request: &SoloRequest<'_>,
    verifications: &[ExecutableVerification],
    preserved: &[PreservedEdit],
) -> Vec<EvidencePointer> {
    request
        .checks
        .iter()
        .zip(verifications)
        .filter_map(|(check, verification)| {
            let artifact = verification
                .evidence
                .iter()
                .find(|artifact| artifact.provenance.method == "solo.bounded_command.stdout")
                .cloned()
                .or_else(|| preserved.first().map(|edit| edit.artifact.clone()));
            artifact.map(|artifact| EvidencePointer {
                key: check.evidence_key.clone(),
                criterion_id: check.criterion_id,
                artifact,
            })
        })
        .collect()
}

fn journal(
    store: &mut Store,
    request: &SoloRequest<'_>,
    verifications: &[ExecutableVerification],
    effects: &[Committed],
) -> Result<(), SoloError> {
    let snapshot = workspace_snapshot(effects);
    let correlation = arma_domain::CorrelationId::generate();
    for verification in verifications {
        append_verification(
            store,
            request.plan.root_task_id,
            correlation,
            request.now,
            VerificationResult {
                id: verification.id,
                root_task_id: request.plan.root_task_id,
                criterion_id: verification.criterion_id,
                verifier_attempt_id: request.grant.attempt,
                workspace_snapshot: snapshot,
                verdict: verification.verdict,
                evidence: verification.evidence.clone(),
            },
        )?;
    }
    Ok(())
}

fn workspace_snapshot(effects: &[Committed]) -> Sha256Digest {
    let mut latest = latest(effects);
    latest.sort_by(|left, right| left.path.cmp(&right.path));
    let mut payload = Vec::new();
    for effect in latest {
        payload.extend(effect.path.to_string_lossy().as_bytes());
        payload.push(0);
        payload.extend(effect.sha256.0);
        payload.push(0);
    }
    Sha256Digest(Sha256::digest(payload).into())
}

fn store_bytes(
    store: &mut Store,
    bytes: &[u8],
    media_type: &str,
    method: &str,
    now: UtcTimestamp,
) -> Result<ArtifactRef, SoloError> {
    Ok(store.put_artifact(
        bytes,
        media_type,
        Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: method.to_owned(),
            observed_at: now,
        },
    )?)
}

fn append_verification(
    store: &mut Store,
    root: RootTaskId,
    correlation: arma_domain::CorrelationId,
    now: UtcTimestamp,
    result: VerificationResult,
) -> Result<(), SoloError> {
    let events = store.replay_stream(EventStreamId::RootTask(root))?;
    let next = events
        .last()
        .map(|event| event.sequence.get().saturating_add(1))
        .unwrap_or(1);
    let sequence = EventSequence::new(
        NonZeroU64::new(next).ok_or(StoreError::InvalidEventField("stream_sequence"))?,
    );
    store.append_event(&RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::RootTask(root),
        sequence,
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: correlation,
        occurred_at: now,
        payload: EventPayload::VerificationRecorded(result),
    })?;
    Ok(())
}

fn reborrow<'a>(ledger: &'a mut Option<&mut QuotaLedger>) -> Option<&'a mut QuotaLedger> {
    ledger.as_mut().map(|ledger| &mut **ledger)
}
