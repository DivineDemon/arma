//! Automatic native context rollover before the coordinator claims the next turn.

use arma_domain::{
    ArtifactRef, HandoffNotes, HandoffTarget, HandoffWorkspace, LeaseId, ModelRoute,
    NativeRollover, PromptBudgetError, Provenance, ReasoningEffort, RolloverEvidence, Session,
    SessionId, TurnCheckpoint, UtcTimestamp, digest_payload,
};
use arma_providers::adapter::ProviderAdapter;
use arma_store::{NativeCheckpoint, NativeRolloverCheckpoint, Store, StoreError};
use thiserror::Error;

use crate::{
    context::{
        ContextCandidate, ContextDispatchError, ContextEvent, ContextForecast, ContextGuard,
        ContextSignal,
    },
    native_session::{
        ContinuationEvidence, NativeAttachment, NativeContinuation, NativeContinuationError,
        attach_native, check_native_adapter, continuation_prompt,
    },
};

pub struct NativeRolloverRequest<'a> {
    pub source: HandoffTarget,
    /// The next action as projected on the current session, with its reserves.
    /// Its task intent must already be recorded in the canonical transcript.
    pub current: ContextCandidate<'a>,
    pub workspace: &'a HandoffWorkspace,
    pub notes: HandoffNotes,
    pub lease: Option<LeaseId>,
    pub provenance: Provenance,
    /// Route and evidence already authorized by the coordinator for this task.
    pub destination: ModelRoute,
    pub reasoning: Option<ReasoningEffort>,
    pub evidence: Vec<RolloverEvidence>,
}

pub enum RolloverDecision {
    KeepCurrent,
    Opened(Box<NativeContinuation>),
    /// Durable commit was already visible. No provider operation was repeated.
    Committed(Box<NativeRollover>),
}

pub enum RolloverRecovery {
    Ready(Box<NativeContinuation>),
    /// Recover the observed outcome or reconcile possible effects before retrying.
    Turn(Box<TurnCheckpoint>),
}

#[derive(Debug, Error)]
pub enum NativeRolloverError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Continuation(#[from] NativeContinuationError),
    #[error(transparent)]
    Context(#[from] ContextDispatchError),
    #[error("rollover forecast does not describe the native checkpoint's session and route")]
    SourceMismatch,
    #[error("recovered continuation differs from the committed prompt")]
    PromptMismatch,
}

/// The coordinator holds exclusive worktree and dispatch authority. At the
/// preparation threshold or a proven capacity overflow, try the authorized
/// fresh route and its context forecast before opening a session. The provider
/// receives no prompt until commit and ordinary turn admission have succeeded.
pub async fn rollover_native_if_needed(
    store: &mut Store,
    adapter: &dyn ProviderAdapter,
    request: NativeRolloverRequest<'_>,
    context: &mut ContextGuard<
        impl FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
        impl FnMut(ContextEvent),
    >,
) -> Result<RolloverDecision, NativeRolloverError> {
    if let Some(record) = store.native_rollover(request.source)? {
        return Ok(RolloverDecision::Committed(Box::new(record)));
    }
    let current_session = request
        .current
        .session
        .ok_or(NativeRolloverError::SourceMismatch)?;
    let current_route = request.current.route;
    let min_output_tokens = request.current.min_output_tokens;
    let (signal, admission) = context.assess(request.current);
    match admission {
        Ok(()) if signal == ContextSignal::PrepareRollover => {}
        Err(ContextDispatchError::Budget(PromptBudgetError::DispatchBlocked { .. })) => {}
        result => {
            result?;
            return Ok(RolloverDecision::KeepCurrent);
        }
    }

    check_native_adapter(adapter, &request.destination)?;
    let now = request.provenance.observed_at;
    let handoff = store.save_native_checkpoint(
        request.source,
        request.workspace.clone(),
        request.notes,
        request.provenance,
        request.lease,
    )?;
    let source = store.restore_native_checkpoint(
        &handoff,
        request.source,
        request.workspace,
        now,
        request.lease,
    )?;
    if source.turn.turn.session != current_session || &source.turn.turn.route != current_route {
        return Err(NativeRolloverError::SourceMismatch);
    }
    let successor = Session {
        id: SessionId::generate(),
        work_unit_id: request.source.work_unit,
        predecessor_id: Some(current_session),
        created_at: now,
    };
    let prompt = render_prompt(store, &source, &request.evidence)?;
    context.check(ContextCandidate {
        route: &request.destination,
        session: Some(successor.id),
        payload: prompt.as_bytes(),
        min_output_tokens,
    })?;
    let ready = commit_rollover(
        store,
        adapter,
        PreparedRollover {
            source: &source,
            handoff,
            successor,
            route: request.destination,
            reasoning: request.reasoning,
            evidence: request.evidence,
            prompt,
            lease: request.lease,
        },
    )
    .await?;
    Ok(RolloverDecision::Opened(Box::new(ready)))
}

pub(crate) struct PreparedRollover<'a> {
    pub source: &'a NativeCheckpoint,
    pub handoff: ArtifactRef,
    pub successor: Session,
    pub route: ModelRoute,
    pub reasoning: Option<ReasoningEffort>,
    pub evidence: Vec<RolloverEvidence>,
    pub prompt: String,
    pub lease: Option<LeaseId>,
}

pub(crate) async fn commit_rollover(
    store: &mut Store,
    adapter: &dyn ProviderAdapter,
    prepared: PreparedRollover<'_>,
) -> Result<NativeContinuation, NativeRolloverError> {
    let opened = attach_native(
        adapter,
        &prepared.route,
        prepared.reasoning.clone(),
        prepared.successor.id,
        NativeAttachment::Fresh(&prepared.source.native),
    )
    .await?;
    let now = prepared.successor.created_at;
    let record = NativeRollover {
        source: prepared.source.handoff.target,
        handoff: prepared.handoff,
        successor: prepared.successor,
        native: opened
            .native
            .clone()
            .ok_or(NativeContinuationError::BindingMismatch)?,
        route: prepared.route,
        reasoning: prepared.reasoning,
        evidence: prepared.evidence,
        prompt_digest: digest_payload(prepared.prompt.as_bytes()),
    };
    if let Err(error) = store.commit_native_rollover(
        &record,
        &prepared.source.handoff.workspace,
        now,
        prepared.lease,
    ) {
        let _ = adapter.close_session(opened.id).await;
        return Err(error.into());
    }
    Ok(NativeContinuation {
        opened,
        successor: None,
        route: record.route,
        prompt: prepared.prompt,
    })
}

/// On restart, attach a newly connected adapter to the recorded successor
/// before its first turn. If the provider lost the empty session, replace its
/// binding before dispatch. Once a turn has possible effects, recover that
/// turn from its dispatch checkpoint instead. The coordinator supplies current
/// worktree authority and authorizes the recorded route and evidence again.
pub async fn resume_native_rollover(
    store: &mut Store,
    adapter: &dyn ProviderAdapter,
    record: &NativeRollover,
    workspace: &HandoffWorkspace,
    now: UtcTimestamp,
) -> Result<RolloverRecovery, NativeRolloverError> {
    let current = store
        .native_rollover(record.source)?
        .ok_or(StoreError::RolloverConflict)?;
    let mut expected = record.clone();
    expected.native = current.native.clone();
    if expected != current {
        return Err(StoreError::RolloverConflict.into());
    }
    let record = &current;
    check_native_adapter(adapter, &record.route)?;
    let source = match store.restore_native_rollover(record, workspace, now)? {
        NativeRolloverCheckpoint::BeforeFirstTurn(source) => source,
        NativeRolloverCheckpoint::Turn(turn) => return Ok(RolloverRecovery::Turn(turn)),
    };
    let prompt = render_prompt(store, &source, &record.evidence)?;
    if digest_payload(prompt.as_bytes()) != record.prompt_digest {
        return Err(NativeRolloverError::PromptMismatch);
    }
    let resumed = attach_native(
        adapter,
        &record.route,
        record.reasoning.clone(),
        record.successor.id,
        NativeAttachment::Resume(&record.native),
    )
    .await;
    let opened = match resumed {
        Ok(opened) => opened,
        Err(NativeContinuationError::Adapter(_)) => {
            let opened = attach_native(
                adapter,
                &record.route,
                record.reasoning.clone(),
                record.successor.id,
                NativeAttachment::Fresh(&record.native),
            )
            .await?;
            let native = opened
                .native
                .clone()
                .ok_or(NativeContinuationError::BindingMismatch)?;
            if let Err(error) = store.rebind_native_rollover(record, native, workspace, now) {
                let _ = adapter.close_session(opened.id).await;
                return Err(error.into());
            }
            opened
        }
        Err(error) => return Err(error.into()),
    };
    Ok(RolloverRecovery::Ready(Box::new(NativeContinuation {
        opened,
        successor: None,
        route: record.route.clone(),
        prompt,
    })))
}

pub(crate) fn render_prompt(
    store: &Store,
    source: &NativeCheckpoint,
    selected: &[RolloverEvidence],
) -> Result<String, NativeContinuationError> {
    let evidence: Vec<_> = selected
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
    continuation_prompt(store, source, &evidence)
}
