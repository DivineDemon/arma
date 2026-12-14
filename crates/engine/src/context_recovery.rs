//! Recover from a native context fault at a durable turn boundary.

use arma_domain::{
    FailureKind, HandoffNotes, HandoffTarget, HandoffWorkspace, LeaseId, ModelRoute,
    NativeRollover, PromptBudgetError, Provenance, ReasoningEffort, RolloverEvidence, Session,
    SessionId, TurnCheckpoint, TurnOutcome, TurnState,
};
use arma_providers::adapter::ProviderAdapter;
use arma_store::Store;

use crate::{
    context::{
        ContextCandidate, ContextDispatchError, ContextEvent, ContextForecast, ContextGuard,
    },
    native_session::{NativeContinuation, check_native_adapter},
    rollover::{NativeRolloverError, PreparedRollover, commit_rollover, render_prompt},
};

pub struct NativeRecoveryRoute<'a> {
    pub adapter: &'a dyn ProviderAdapter,
    pub route: ModelRoute,
    pub reasoning: Option<ReasoningEffort>,
}

pub struct NativeContextRecoveryRequest<'a> {
    pub source: HandoffTarget,
    pub workspace: &'a HandoffWorkspace,
    pub notes: HandoffNotes,
    pub lease: Option<LeaseId>,
    pub provenance: Provenance,
    /// Authorized for every candidate, in priority order within each list.
    pub required: &'a [RolloverEvidence],
    pub optional: &'a [RolloverEvidence],
    /// Authorized routes in preference order, including any larger fallbacks.
    pub routes: &'a [NativeRecoveryRoute<'a>],
    pub min_output_tokens: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RecoveryCapacityRejection {
    pub route: ModelRoute,
    pub projected_tokens: u64,
    pub limit_tokens: u64,
}

pub enum NativeContextRecovery {
    NotNeeded,
    /// Reconcile the checkpoint against observed effects before retrying.
    Reconcile(Box<TurnCheckpoint>),
    PlanningRequired(Vec<RecoveryCapacityRejection>),
    Opened {
        continuation: Box<NativeContinuation>,
        deferred: Vec<RolloverEvidence>,
    },
    Committed(Box<NativeRollover>),
}

/// Rebuild the continuation from the journal and its retained artifacts. The
/// coordinator holds exclusive worktree and dispatch authority. If reconciliation
/// is required, settle the existing turn with verified evidence and retry with
/// the resulting workspace observation and notes.
pub async fn recover_native_context(
    store: &mut Store,
    request: NativeContextRecoveryRequest<'_>,
    context: &mut ContextGuard<
        impl FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
        impl FnMut(ContextEvent),
    >,
) -> Result<NativeContextRecovery, NativeRolloverError> {
    if let Some(record) = store.native_rollover(request.source)? {
        return Ok(NativeContextRecovery::Committed(Box::new(record)));
    }

    let turn = store.native_recovery_turn(request.source)?;
    let TurnState::Settled { outcome, .. } = &turn.state else {
        return Ok(NativeContextRecovery::Reconcile(Box::new(turn)));
    };
    // Older journals can carry a terminal limit without a progress marker.
    if turn.progress.native_context_issue.is_none()
        && !matches!(outcome, TurnOutcome::Failed { failure: Some(failure) }
            if failure.kind == FailureKind::ContextLimit)
    {
        return Ok(NativeContextRecovery::NotNeeded);
    }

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
    let successor = Session {
        id: SessionId::generate(),
        predecessor_id: Some(source.turn.turn.session),
        work_unit_id: request.source.work_unit,
        created_at: now,
    };
    let required_prompt = render_prompt(store, &source, request.required)?;
    let mut rejections = Vec::new();
    for destination in request.routes {
        check_native_adapter(destination.adapter, &destination.route)?;
        let mut check = |payload: &[u8]| {
            context.check(ContextCandidate {
                route: &destination.route,
                session: Some(successor.id),
                payload,
                min_output_tokens: request.min_output_tokens,
            })
        };
        match check(required_prompt.as_bytes()) {
            Ok(()) => {}
            Err(ContextDispatchError::Budget(PromptBudgetError::DispatchBlocked {
                projected,
                limit,
            })) => {
                rejections.push(RecoveryCapacityRejection {
                    route: destination.route.clone(),
                    projected_tokens: projected,
                    limit_tokens: limit,
                });
                continue;
            }
            Err(error) => return Err(error.into()),
        }

        let mut evidence = request.required.to_vec();
        let mut prompt = required_prompt;
        let mut deferred = Vec::new();
        for optional in request.optional {
            if evidence.contains(optional) {
                continue;
            }
            evidence.push(optional.clone());
            let expanded = render_prompt(store, &source, &evidence)?;
            match check(expanded.as_bytes()) {
                Ok(()) => prompt = expanded,
                Err(ContextDispatchError::Budget(PromptBudgetError::DispatchBlocked {
                    ..
                })) => {
                    evidence.pop();
                    if !deferred.contains(optional) {
                        deferred.push(optional.clone());
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }

        let continuation = commit_rollover(
            store,
            destination.adapter,
            PreparedRollover {
                source: &source,
                handoff,
                successor,
                route: destination.route.clone(),
                reasoning: destination.reasoning.clone(),
                evidence,
                prompt,
                lease: request.lease,
            },
        )
        .await?;
        return Ok(NativeContextRecovery::Opened {
            continuation: Box::new(continuation),
            deferred,
        });
    }

    Ok(NativeContextRecovery::PlanningRequired(rejections))
}
