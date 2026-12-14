//! Safe model and effort switches at a settled work boundary.
//!
//! Invariants:
//! - [`WorkBoundary::InFlight`] or an unsettled turn refuses the switch before
//!   quota or the provider changes.
//! - The same provider account is reconfigured on the open native session only
//!   when the adapter implements [`SessionReconfiguration`] and accepts the
//!   destination. Every other change is a context handoff onto a successor
//!   session that records the predecessor.
//! - Capacity moves in one quota transaction. The destination hold cannot be
//!   dispatched until it is authorized, and authorization runs only after the
//!   session binding is durable.
//! - A fault before authorization reconciles the old hold. Recovery never
//!   starts a turn. A journaled successor stays fenced and is authorized
//!   without dispatch; otherwise the old route is restored and an uncommitted
//!   provider session is closed or reconfigured back.
//! - Root task, work unit, and the caller's evidence digests stay admissible
//!   across both paths.

use arma_domain::{
    ArtifactRef, Attempt, AttemptId, HandoffTarget, HandoffWorkspace, LeaseId, ModelRoute,
    NativeRollover, NativeSessionRef, QuotaReservation, ReasoningEffort, ReservationId,
    RolloverEvidence, RootTaskId, SessionId, Sha256Digest, UtcTimestamp, WorkUnitId,
    digest_payload,
};
use arma_intelligence::{EscalateDecision, RouteBinding, WorkBoundary};
use arma_providers::adapter::{AdapterError, ProviderAdapter, SessionReconfiguration};
use arma_store::{QuotaLedger, Store, StoreError, TransferReconciliation};
use thiserror::Error;

use crate::native_session::{
    ContinuationEvidence, NativeContinuationError, NativeContinuationMode,
    NativeContinuationRequest, check_native_adapter, continue_native_session,
};

/// Where the destination is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchPath {
    /// Same native session, model and effort updated in place.
    InSessionReconfigure,
    /// Fresh successor session. The predecessor is fenced after commit.
    ContextHandoff,
}

/// Crash points that leave a pending transfer for [`recover_route_switch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RouteSwitchFault {
    #[default]
    None,
    /// Quota has moved and is not dispatchable. No provider call has run.
    CrashAfterTransfer,
    /// The provider binding changed. The journal commit and authorization have not.
    CrashAfterBind,
}

/// Checkpoint inputs for the handoff path. Ignored when reconfiguration is used.
pub struct RouteHandoff<'a> {
    pub target: HandoffTarget,
    pub checkpoint: &'a ArtifactRef,
    pub workspace: &'a HandoffWorkspace,
    pub evidence: &'a [RolloverEvidence],
    pub lease: Option<LeaseId>,
}

/// Coordinator request. `current` is the undispatched hold. `destination` is
/// the hold that should exist after a successful transfer, with a new id and
/// attempt. `evidence` must remain readable after the switch.
pub struct RouteSwitchRequest<'a> {
    pub boundary: WorkBoundary,
    pub root_task: RootTaskId,
    pub work_unit: WorkUnitId,
    pub session: SessionId,
    pub native: &'a NativeSessionRef,
    pub current: QuotaReservation,
    pub destination: QuotaReservation,
    pub reasoning_from: Option<ReasoningEffort>,
    pub reasoning_to: Option<ReasoningEffort>,
    pub reasons: Vec<String>,
    pub evidence: &'a [ArtifactRef],
    pub now: UtcTimestamp,
    pub fault: RouteSwitchFault,
    pub handoff: Option<RouteHandoff<'a>>,
}

/// Durable result. `dispatch_authorized` means a later turn may claim the
/// destination hold. This function does not claim one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSwitchCommit {
    pub path: SwitchPath,
    pub root_task: RootTaskId,
    pub work_unit: WorkUnitId,
    pub session: SessionId,
    pub predecessor: Option<SessionId>,
    pub route: ModelRoute,
    pub reasoning: Option<ReasoningEffort>,
    pub reservation: ReservationId,
    pub attempt: AttemptId,
    pub evidence: Vec<Sha256Digest>,
    pub reasons: Vec<String>,
    pub dispatch_authorized: bool,
}

/// Pending switch left by a crash fault. Pass it to [`recover_route_switch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteSwitchInterrupt {
    pub path: SwitchPath,
    pub current: QuotaReservation,
    pub destination: QuotaReservation,
    pub root_task: RootTaskId,
    pub work_unit: WorkUnitId,
    pub session: SessionId,
    pub native: NativeSessionRef,
    pub reasoning_from: Option<ReasoningEffort>,
    pub reasoning_to: Option<ReasoningEffort>,
    pub reasons: Vec<String>,
    pub provider_bound: bool,
    pub opened_session: Option<SessionId>,
    pub handoff_target: Option<HandoffTarget>,
    pub next_attempt: AttemptId,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteSwitchOutcome {
    Committed(Box<RouteSwitchCommit>),
    Interrupted(Box<RouteSwitchInterrupt>),
}

/// Recovery never starts a provider turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteSwitchRecovery {
    OldRouteRestored {
        reservation: ReservationId,
        new_dispatch_authorized: bool,
    },
    Completed(Box<RouteSwitchCommit>),
}

/// Binding selected by an escalation or downgrade. Other decisions are not switches.
pub struct EscalationSwitch<'a> {
    pub binding: &'a RouteBinding,
    pub reasons: &'a [String],
}

pub fn escalation_switch(decision: &EscalateDecision) -> Option<EscalationSwitch<'_>> {
    match decision {
        EscalateDecision::Escalate { to, reasons, .. }
        | EscalateDecision::Downgrade { to, reasons, .. } => Some(EscalationSwitch {
            binding: to,
            reasons,
        }),
        EscalateDecision::Hold { .. }
        | EscalateDecision::Exhausted { .. }
        | EscalateDecision::FloorUnmet { .. } => None,
    }
}

#[derive(Debug, Error)]
pub enum RouteSwitchError {
    #[error("route switch is refused while a turn is in flight or the work boundary is unsettled")]
    InFlight,
    #[error("route and effort are unchanged")]
    Unchanged,
    #[error("destination reservation does not match the switch")]
    ReservationMismatch,
    #[error("context handoff is required and no handoff checkpoint was provided")]
    HandoffRequired,
    #[error("switch reasons must be recorded")]
    MissingReasons,
    #[error("prior evidence is not readable")]
    EvidenceLost,
    #[error("the provider binding does not match the switch")]
    Binding,
    #[error("switch journal is durable but the new route is not yet authorized")]
    Incomplete(Box<RouteSwitchInterrupt>),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error(transparent)]
    Continuation(#[from] NativeContinuationError),
}

struct BoundSwitch {
    session: SessionId,
    predecessor: Option<SessionId>,
    native: NativeSessionRef,
    prompt: String,
    evidence: Vec<RolloverEvidence>,
    checkpoint: Option<ArtifactRef>,
    workspace: Option<HandoffWorkspace>,
    target: Option<HandoffTarget>,
    lease: Option<LeaseId>,
}

/// Move the held route to `request.destination` or refuse.
///
/// A [`RouteSwitchFault`] returns [`RouteSwitchOutcome::Interrupted`] without
/// cleaning up, so a restarted coordinator can call [`recover_route_switch`].
/// Provider and journal failures reconcile the old hold before returning.
pub async fn switch_route(
    store: &mut Store,
    ledger: &mut QuotaLedger,
    adapter: &dyn ProviderAdapter,
    request: RouteSwitchRequest<'_>,
) -> Result<RouteSwitchOutcome, RouteSwitchError> {
    validate(&request)?;
    ensure_boundary(store, request.boundary, request.work_unit)?;
    check_native_adapter(adapter, &request.destination.route)?;
    ensure_evidence(store, request.evidence)?;
    let path = select_path(adapter, &request);
    if path == SwitchPath::ContextHandoff {
        let Some(handoff) = request.handoff.as_ref() else {
            return Err(RouteSwitchError::HandoffRequired);
        };
        if handoff.target.work_unit != request.work_unit
            || handoff.target.root_task != request.root_task
            || handoff.target.project != request.destination.project
        {
            return Err(RouteSwitchError::ReservationMismatch);
        }
        store.restore_native_checkpoint(
            handoff.checkpoint,
            handoff.target,
            handoff.workspace,
            request.now,
            handoff.lease,
        )?;
    }
    ledger.transfer_reservation(&request.current, &request.destination, request.now)?;
    if request.fault == RouteSwitchFault::CrashAfterTransfer {
        return Ok(RouteSwitchOutcome::Interrupted(Box::new(interrupt(
            &request, path, false, None,
        ))));
    }
    let bound = match bind(store, adapter, &request, path).await {
        Ok(bound) => bound,
        Err(error) => {
            ledger.reconcile_transfer(&request.current, &request.destination, request.now)?;
            return Err(error);
        }
    };
    if request.fault == RouteSwitchFault::CrashAfterBind {
        let opened = (path == SwitchPath::ContextHandoff).then_some(bound.session);
        return Ok(RouteSwitchOutcome::Interrupted(Box::new(interrupt(
            &request, path, true, opened,
        ))));
    }
    match finish(store, ledger, adapter, &request, path, &bound).await {
        Ok(commit) => Ok(RouteSwitchOutcome::Committed(Box::new(commit))),
        Err(error) => Err(error),
    }
}

/// Reconcile a pending switch. Does not claim or stream a turn.
pub async fn recover_route_switch(
    store: &mut Store,
    ledger: &mut QuotaLedger,
    adapter: &dyn ProviderAdapter,
    interrupt: &RouteSwitchInterrupt,
    now: UtcTimestamp,
) -> Result<RouteSwitchRecovery, RouteSwitchError> {
    if handoff_committed(store, interrupt)? {
        return Ok(RouteSwitchRecovery::Completed(Box::new(complete_handoff(
            store, ledger, interrupt, now,
        )?)));
    }
    if interrupt.path == SwitchPath::InSessionReconfigure
        && destination_authorized(ledger, interrupt)?
    {
        store.append_attempt(
            interrupt.root_task,
            Attempt {
                id: interrupt.next_attempt,
                work_unit_id: interrupt.work_unit,
                session_id: Some(interrupt.session),
                created_at: now,
            },
            now,
        )?;
        return Ok(RouteSwitchRecovery::Completed(Box::new(commit_from(
            interrupt,
            interrupt.session,
            None,
            &[],
        ))));
    }
    if interrupt.provider_bound && interrupt.path == SwitchPath::InSessionReconfigure {
        revert_reconfigure(adapter, interrupt).await?;
    }
    let close_error = match interrupt.opened_session {
        Some(session) if interrupt.path == SwitchPath::ContextHandoff => {
            adapter.close_session(session).await.err()
        }
        _ => None,
    };
    match ledger.reconcile_transfer(&interrupt.current, &interrupt.destination, now)? {
        TransferReconciliation::Restored => {}
        TransferReconciliation::AlreadyAuthorized => return Err(StoreError::QuotaConflict.into()),
    }
    if let Some(error) = close_error {
        return Err(error.into());
    }
    Ok(RouteSwitchRecovery::OldRouteRestored {
        reservation: interrupt.current.id,
        new_dispatch_authorized: false,
    })
}

fn validate(request: &RouteSwitchRequest<'_>) -> Result<(), RouteSwitchError> {
    if request
        .reasons
        .iter()
        .all(|reason| reason.trim().is_empty())
    {
        return Err(RouteSwitchError::MissingReasons);
    }
    if request.current.route == request.destination.route
        && request.reasoning_from == request.reasoning_to
    {
        return Err(RouteSwitchError::Unchanged);
    }
    if request.current.id == request.destination.id
        || request.current.project != request.destination.project
        || request.current.attempt == request.destination.attempt
        || request.current.round != request.destination.round
        || request.native.account_id != request.current.route.account_id
        || request.native.provider_id != request.current.route.provider_id
        || request.native.native_id.trim().is_empty()
    {
        return Err(RouteSwitchError::ReservationMismatch);
    }
    Ok(())
}

fn ensure_boundary(
    store: &Store,
    boundary: WorkBoundary,
    work_unit: WorkUnitId,
) -> Result<(), RouteSwitchError> {
    if boundary != WorkBoundary::SafeCheckpoint || store.has_unsettled_turn(work_unit)? {
        return Err(RouteSwitchError::InFlight);
    }
    Ok(())
}

fn ensure_evidence(store: &Store, evidence: &[ArtifactRef]) -> Result<(), RouteSwitchError> {
    for artifact in evidence {
        let bytes = store.read_artifact(artifact)?;
        if digest_payload(&bytes) != artifact.digest || bytes.len() as u64 != artifact.byte_length {
            return Err(RouteSwitchError::EvidenceLost);
        }
    }
    Ok(())
}

fn select_path(adapter: &dyn ProviderAdapter, request: &RouteSwitchRequest<'_>) -> SwitchPath {
    let same_account = request.current.route.provider_id == request.destination.route.provider_id
        && request.current.route.account_id == request.destination.route.account_id;
    if !same_account {
        return SwitchPath::ContextHandoff;
    }
    match adapter.session_reconfiguration() {
        Ok(reconfig)
            if reconfig.supports_reconfigure(
                request.session,
                &request.current.route,
                request.reasoning_from.as_ref(),
                &request.destination.route,
                request.reasoning_to.as_ref(),
            ) =>
        {
            SwitchPath::InSessionReconfigure
        }
        _ => SwitchPath::ContextHandoff,
    }
}

async fn bind(
    store: &Store,
    adapter: &dyn ProviderAdapter,
    request: &RouteSwitchRequest<'_>,
    path: SwitchPath,
) -> Result<BoundSwitch, RouteSwitchError> {
    match path {
        SwitchPath::InSessionReconfigure => bind_reconfigure(adapter, request).await,
        SwitchPath::ContextHandoff => bind_handoff(store, adapter, request).await,
    }
}

async fn bind_reconfigure(
    adapter: &dyn ProviderAdapter,
    request: &RouteSwitchRequest<'_>,
) -> Result<BoundSwitch, RouteSwitchError> {
    let reconfig: &dyn SessionReconfiguration = adapter
        .session_reconfiguration()
        .map_err(|_| RouteSwitchError::Binding)?;
    let opened = reconfig
        .reconfigure_session(
            request.session,
            request.native,
            &request.destination.route,
            request.reasoning_to.clone(),
        )
        .await?;
    let native_matches =
        opened.id == request.session && opened.native.as_ref() == Some(request.native);
    if !native_matches {
        let _ = revert_reconfigure(
            adapter,
            &interrupt(request, SwitchPath::InSessionReconfigure, true, None),
        )
        .await;
        if opened.id != request.session {
            let _ = adapter.close_session(opened.id).await;
        }
        return Err(RouteSwitchError::Binding);
    }
    Ok(BoundSwitch {
        session: request.session,
        predecessor: None,
        native: request.native.clone(),
        prompt: String::new(),
        evidence: Vec::new(),
        checkpoint: None,
        workspace: None,
        target: None,
        lease: None,
    })
}

async fn bind_handoff(
    store: &Store,
    adapter: &dyn ProviderAdapter,
    request: &RouteSwitchRequest<'_>,
) -> Result<BoundSwitch, RouteSwitchError> {
    let Some(handoff) = request.handoff.as_ref() else {
        return Err(RouteSwitchError::HandoffRequired);
    };
    let selected: Vec<ContinuationEvidence<'_>> = handoff
        .evidence
        .iter()
        .map(|item| match item {
            RolloverEvidence::HandoffArtifact { digest } => {
                ContinuationEvidence::HandoffArtifact(*digest)
            }
            RolloverEvidence::ToolResult { entry, excerpt } => ContinuationEvidence::ToolResult {
                entry: *entry,
                excerpt,
            },
        })
        .collect();
    let continuation = continue_native_session(
        store,
        adapter,
        NativeContinuationRequest {
            checkpoint: handoff.checkpoint,
            target: handoff.target,
            workspace: handoff.workspace,
            now: request.now,
            lease: handoff.lease,
            route: request.destination.route.clone(),
            reasoning: request.reasoning_to.clone(),
            mode: NativeContinuationMode::Fresh,
            evidence: &selected,
        },
    )
    .await?;
    let Some(successor) = continuation.successor().cloned() else {
        let _ = adapter.close_session(continuation.opened().id).await;
        return Err(RouteSwitchError::Binding);
    };
    let Some(native) = continuation.opened().native.clone() else {
        let _ = adapter.close_session(successor.id).await;
        return Err(RouteSwitchError::Binding);
    };
    Ok(BoundSwitch {
        session: successor.id,
        predecessor: successor.predecessor_id,
        native,
        prompt: continuation.prompt().to_string(),
        evidence: handoff.evidence.to_vec(),
        checkpoint: Some(handoff.checkpoint.clone()),
        workspace: Some(handoff.workspace.clone()),
        target: Some(handoff.target),
        lease: handoff.lease,
    })
}

async fn finish(
    store: &mut Store,
    ledger: &mut QuotaLedger,
    adapter: &dyn ProviderAdapter,
    request: &RouteSwitchRequest<'_>,
    path: SwitchPath,
    bound: &BoundSwitch,
) -> Result<RouteSwitchCommit, RouteSwitchError> {
    if path == SwitchPath::ContextHandoff {
        let (Some(checkpoint), Some(workspace), Some(target)) = (
            bound.checkpoint.clone(),
            bound.workspace.clone(),
            bound.target,
        ) else {
            return Err(RouteSwitchError::HandoffRequired);
        };
        let record = NativeRollover {
            source: target,
            handoff: checkpoint,
            successor: arma_domain::Session {
                id: bound.session,
                work_unit_id: request.work_unit,
                predecessor_id: bound.predecessor,
                created_at: request.now,
            },
            native: bound.native.clone(),
            route: request.destination.route.clone(),
            reasoning: request.reasoning_to.clone(),
            evidence: bound.evidence.clone(),
            prompt_digest: digest_payload(bound.prompt.as_bytes()),
        };
        if let Err(error) =
            store.commit_native_rollover(&record, &workspace, request.now, bound.lease)
        {
            undo_uncommitted(ledger, adapter, request, path, Some(bound.session)).await;
            return Err(error.into());
        }
    }
    let session = bound.session;
    if let Err(error) = store.append_attempt(
        request.root_task,
        Attempt {
            id: request.destination.attempt,
            work_unit_id: request.work_unit,
            session_id: Some(session),
            created_at: request.now,
        },
        request.now,
    ) {
        if path == SwitchPath::ContextHandoff && handoff_target_committed(store, bound.target)? {
            return Err(RouteSwitchError::Incomplete(Box::new(interrupt(
                request,
                path,
                true,
                Some(session),
            ))));
        }
        let opened = (path == SwitchPath::ContextHandoff).then_some(session);
        undo_uncommitted(ledger, adapter, request, path, opened).await;
        return Err(error.into());
    }
    if ledger
        .authorize_transfer(&request.destination, request.now)
        .is_err()
    {
        return Err(RouteSwitchError::Incomplete(Box::new(interrupt(
            request,
            path,
            true,
            (path == SwitchPath::ContextHandoff).then_some(session),
        ))));
    }
    Ok(commit_for(request, path, bound))
}

async fn undo_uncommitted(
    ledger: &mut QuotaLedger,
    adapter: &dyn ProviderAdapter,
    request: &RouteSwitchRequest<'_>,
    path: SwitchPath,
    opened: Option<SessionId>,
) {
    if path == SwitchPath::InSessionReconfigure {
        let _ = revert_reconfigure(adapter, &interrupt(request, path, true, None)).await;
    }
    if let Some(session) = opened {
        let _ = adapter.close_session(session).await;
    }
    let _ = ledger.reconcile_transfer(&request.current, &request.destination, request.now);
}

fn commit_for(
    request: &RouteSwitchRequest<'_>,
    path: SwitchPath,
    bound: &BoundSwitch,
) -> RouteSwitchCommit {
    RouteSwitchCommit {
        path,
        root_task: request.root_task,
        work_unit: request.work_unit,
        session: bound.session,
        predecessor: bound.predecessor,
        route: request.destination.route.clone(),
        reasoning: request.reasoning_to.clone(),
        reservation: request.destination.id,
        attempt: request.destination.attempt,
        evidence: preserved_evidence(request.evidence, &bound.evidence),
        reasons: request.reasons.clone(),
        dispatch_authorized: true,
    }
}

fn commit_from(
    interrupt: &RouteSwitchInterrupt,
    session: SessionId,
    predecessor: Option<SessionId>,
    rollover: &[RolloverEvidence],
) -> RouteSwitchCommit {
    RouteSwitchCommit {
        path: interrupt.path,
        root_task: interrupt.root_task,
        work_unit: interrupt.work_unit,
        session,
        predecessor,
        route: interrupt.destination.route.clone(),
        reasoning: interrupt.reasoning_to.clone(),
        reservation: interrupt.destination.id,
        attempt: interrupt.next_attempt,
        evidence: preserved_evidence(&[], rollover),
        reasons: interrupt.reasons.clone(),
        dispatch_authorized: true,
    }
}

fn preserved_evidence(
    artifacts: &[ArtifactRef],
    rollover: &[RolloverEvidence],
) -> Vec<Sha256Digest> {
    let mut digests: Vec<_> = artifacts.iter().map(|artifact| artifact.digest).collect();
    for item in rollover {
        match item {
            RolloverEvidence::HandoffArtifact { digest } => digests.push(*digest),
            RolloverEvidence::ToolResult { excerpt, .. } => digests.push(excerpt.excerpt_digest),
        }
    }
    digests
}

fn interrupt(
    request: &RouteSwitchRequest<'_>,
    path: SwitchPath,
    provider_bound: bool,
    opened_session: Option<SessionId>,
) -> RouteSwitchInterrupt {
    RouteSwitchInterrupt {
        path,
        current: request.current.clone(),
        destination: request.destination.clone(),
        root_task: request.root_task,
        work_unit: request.work_unit,
        session: request.session,
        native: request.native.clone(),
        reasoning_from: request.reasoning_from.clone(),
        reasoning_to: request.reasoning_to.clone(),
        reasons: request.reasons.clone(),
        provider_bound,
        opened_session,
        handoff_target: request.handoff.as_ref().map(|handoff| handoff.target),
        next_attempt: request.destination.attempt,
    }
}

fn handoff_committed(store: &Store, interrupt: &RouteSwitchInterrupt) -> Result<bool, StoreError> {
    handoff_target_committed(store, interrupt.handoff_target)
}

fn handoff_target_committed(
    store: &Store,
    target: Option<HandoffTarget>,
) -> Result<bool, StoreError> {
    Ok(match target {
        Some(target) => store.native_rollover(target)?.is_some(),
        None => false,
    })
}

fn destination_authorized(
    ledger: &QuotaLedger,
    interrupt: &RouteSwitchInterrupt,
) -> Result<bool, StoreError> {
    let Some(hold) = ledger.inspect_hold(interrupt.destination.id)? else {
        return Ok(false);
    };
    Ok(!hold.dispatched
        && !hold.settled
        && hold.valid_until_ms > 0
        && hold.request.id == interrupt.destination.id
        && hold.request.route == interrupt.destination.route)
}

fn complete_handoff(
    store: &mut Store,
    ledger: &mut QuotaLedger,
    interrupt: &RouteSwitchInterrupt,
    now: UtcTimestamp,
) -> Result<RouteSwitchCommit, RouteSwitchError> {
    let target = interrupt
        .handoff_target
        .ok_or(RouteSwitchError::HandoffRequired)?;
    let record = store
        .native_rollover(target)?
        .ok_or(RouteSwitchError::HandoffRequired)?;
    ledger.authorize_transfer(&interrupt.destination, now)?;
    store.append_attempt(
        interrupt.root_task,
        Attempt {
            id: interrupt.next_attempt,
            work_unit_id: interrupt.work_unit,
            session_id: Some(record.successor.id),
            created_at: now,
        },
        now,
    )?;
    Ok(commit_from(
        interrupt,
        record.successor.id,
        record.successor.predecessor_id,
        &record.evidence,
    ))
}

async fn revert_reconfigure(
    adapter: &dyn ProviderAdapter,
    interrupt: &RouteSwitchInterrupt,
) -> Result<(), RouteSwitchError> {
    let reconfig = adapter.session_reconfiguration()?;
    let opened = reconfig
        .reconfigure_session(
            interrupt.session,
            &interrupt.native,
            &interrupt.current.route,
            interrupt.reasoning_from.clone(),
        )
        .await?;
    if opened.id != interrupt.session || opened.native.as_ref() != Some(&interrupt.native) {
        return Err(RouteSwitchError::Binding);
    }
    Ok(())
}
