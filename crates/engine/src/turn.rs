//! Drive one admitted provider turn and checkpoint its observable progress.

use std::{future::Future, time::Duration};

use arma_domain::{
    FinishReason, IdempotencyKey, ModelRoute, NativeContextIssue, ReservationId, Sha256Digest,
    TurnCheckpoint, TurnIdentity, TurnInterruption, TurnOutcome, TurnProgress,
};
use arma_providers::{
    adapter::{AdapterError, ProviderAdapter, TurnRequest},
    event::{ProviderEvent, ProviderEventPayload},
    failure::FailureKind,
};
use arma_store::{Store, StoreError, TurnClaim, TurnUpdate};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::{Instant, sleep_until, timeout};

use crate::context::{
    ContextCandidate, ContextDispatchError, ContextEvent, ContextForecast, ContextGuard,
};

pub struct TurnDispatch {
    pub request: TurnRequest,
    pub route: ModelRoute,
    /// The coordinator supplies the durable quota hold for this project and attempt.
    pub reservation: ReservationId,
}

#[derive(Clone, Copy)]
pub struct TurnLimits {
    pub timeout: Duration,
    pub cancel_timeout: Duration,
}

#[derive(Debug)]
pub enum TurnExecution {
    Checkpoint(Box<TurnCheckpoint>),
    /// An earlier attempt in this work unit still owns the dispatch slot.
    Blocked(IdempotencyKey),
}

#[derive(Debug, Error)]
pub enum TurnExecutionError {
    #[error(transparent)]
    Context(#[from] ContextDispatchError),
    #[error("adapter does not match the selected model route")]
    AdapterMismatch,
    #[error("invalid turn deadline")]
    InvalidDeadline,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Dispatch once. A repeated invocation returns the durable checkpoint without
/// calling the adapter or delivering events again. After an interruption, the
/// coordinator must reconcile external effects before submitting a new attempt.
pub async fn execute_turn(
    store: &mut Store,
    adapter: &dyn ProviderAdapter,
    dispatch: TurnDispatch,
    limits: TurnLimits,
    context: &mut ContextGuard<
        impl FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
        impl FnMut(ContextEvent),
    >,
    cancellation: impl Future<Output = ()>,
    mut on_event: impl FnMut(&ProviderEvent),
) -> Result<TurnExecution, TurnExecutionError> {
    let deadline = Instant::now()
        .checked_add(limits.timeout)
        .ok_or(TurnExecutionError::InvalidDeadline)?;
    let TurnDispatch {
        request,
        route,
        reservation,
    } = dispatch;
    let account = adapter.account();
    if account.id != route.account_id
        || account.provider_id != route.provider_id
        || request.model != route.model_id
    {
        return Err(TurnExecutionError::AdapterMismatch);
    }
    let key = request.idempotency_key;
    let session = request.session;
    let attempt = request.attempt;
    let claim = store.claim_turn(TurnIdentity {
        key,
        attempt,
        session,
        route: route.clone(),
        reservation,
        prompt_digest: Sha256Digest(Sha256::digest(request.prompt.as_bytes()).into()),
    })?;
    let claimed = match claim {
        TurnClaim::Claimed(claimed) => claimed,
        TurnClaim::Existing(existing) => return Ok(TurnExecution::Checkpoint(Box::new(existing))),
        TurnClaim::Blocked(key) => return Ok(TurnExecution::Blocked(key)),
    };

    let mut dispatched = false;
    let result = tokio::select! {
        biased;
        () = cancellation => Ok(DriveResult::Interrupted(TurnInterruption::CancelRequested)),
        () = sleep_until(deadline) => Ok(DriveResult::Interrupted(TurnInterruption::Timeout)),
        result = async {
            if let Err(error) = context.check(ContextCandidate {
                route: &route,
                session: Some(session),
                payload: request.prompt.as_bytes(),
                min_output_tokens: 0,
            }) {
                return Ok(DriveResult::ContextRejected(error));
            }
            if Instant::now() >= deadline {
                return Ok(DriveResult::Interrupted(TurnInterruption::Timeout));
            }
            dispatched = true;
            drive(store, adapter, request, claimed.progress.clone(), &mut on_event).await
        } => result,
    };
    if dispatched
        && !matches!(result, Ok(DriveResult::Settled(_)))
        && let Ok(cancel) = adapter.turn_cancellation()
    {
        let _ = timeout(limits.cancel_timeout, async {
            cancel.cancel(session, attempt).await
        })
        .await;
    }
    let checkpoint = match result? {
        DriveResult::ContextRejected(error) => {
            store.update_turn(
                key,
                TurnUpdate::Finish {
                    progress: claimed.progress,
                    outcome: TurnOutcome::NotExecuted,
                },
            )?;
            return Err(error.into());
        }
        DriveResult::Settled(checkpoint) => checkpoint,
        DriveResult::Interrupted(_) if !dispatched => Box::new(store.update_turn(
            key,
            TurnUpdate::Finish {
                progress: claimed.progress,
                outcome: TurnOutcome::NotExecuted,
            },
        )?),
        DriveResult::Interrupted(cause) => {
            Box::new(store.update_turn(key, TurnUpdate::Interrupt(cause))?)
        }
    };
    Ok(TurnExecution::Checkpoint(checkpoint))
}

enum DriveResult {
    ContextRejected(ContextDispatchError),
    Settled(Box<TurnCheckpoint>),
    Interrupted(TurnInterruption),
}

async fn drive(
    store: &mut Store,
    adapter: &dyn ProviderAdapter,
    request: TurnRequest,
    mut progress: TurnProgress,
    on_event: &mut impl FnMut(&ProviderEvent),
) -> Result<DriveResult, StoreError> {
    let key = request.idempotency_key;
    let mut stream = match adapter.stream_turn(request).await {
        Ok(stream) => stream,
        Err(AdapterError::Provider(failure)) => {
            progress.evidence.extend(failure.evidence.iter().cloned());
            record_native_limit(&mut progress, failure.kind);
            if failure.kind == FailureKind::UncertainOutcome {
                store.update_turn(key, TurnUpdate::Progress(progress))?;
                return Ok(DriveResult::Interrupted(
                    TurnInterruption::ProviderUncertain,
                ));
            }
            let checkpoint = store.update_turn(
                key,
                TurnUpdate::Finish {
                    progress,
                    outcome: TurnOutcome::Failed {
                        failure: Some(*failure),
                    },
                },
            )?;
            return Ok(DriveResult::Settled(Box::new(checkpoint)));
        }
        Err(_) => return Ok(DriveResult::Interrupted(TurnInterruption::LostContact)),
    };
    loop {
        let event = match stream.next().await {
            Some(Ok(event)) => event,
            Some(Err(AdapterError::Provider(failure))) => {
                progress.evidence.extend(failure.evidence.iter().cloned());
                record_native_limit(&mut progress, failure.kind);
                store.update_turn(key, TurnUpdate::Progress(progress))?;
                return Ok(DriveResult::Interrupted(TurnInterruption::LostContact));
            }
            _ => return Ok(DriveResult::Interrupted(TurnInterruption::LostContact)),
        };
        progress.sequence = Some(event.sequence);
        progress.evidence.extend(event.evidence.iter().cloned());
        if let Some(native) = &event.native {
            if let Some(session) = &native.session {
                progress.native_session = Some(session.clone());
            }
            if let Some(turn) = &native.turn {
                progress.native_turn = Some(turn.clone());
            }
        }
        let outcome = match &event.payload {
            ProviderEventPayload::ContextCompacted => {
                if progress.native_session.is_some() {
                    progress.native_context_issue = progress
                        .native_context_issue
                        .max(Some(NativeContextIssue::Compacted));
                }
                None
            }
            ProviderEventPayload::Usage { observation } => {
                progress.usage.push(observation.clone());
                None
            }
            ProviderEventPayload::Finished {
                reason: FinishReason::Cancelled,
            } => {
                store.update_turn(key, TurnUpdate::Progress(progress))?;
                on_event(&event);
                return Ok(DriveResult::Interrupted(TurnInterruption::CancelRequested));
            }
            ProviderEventPayload::Finished { reason } => Some(TurnOutcome::Finished {
                reason: reason.clone(),
            }),
            ProviderEventPayload::Error { failure, .. } => {
                if let Some(failure) = failure {
                    progress.evidence.extend(failure.evidence.iter().cloned());
                    if record_native_limit(&mut progress, failure.kind)
                        || failure.kind == FailureKind::UncertainOutcome
                    {
                        // A streamed limit can arrive after tool effects. Keep
                        // the recovery signal and require effect reconciliation.
                        store.update_turn(key, TurnUpdate::Progress(progress))?;
                        on_event(&event);
                        return Ok(DriveResult::Interrupted(
                            TurnInterruption::ProviderUncertain,
                        ));
                    }
                }
                Some(TurnOutcome::Failed {
                    failure: failure.clone(),
                })
            }
            _ => None,
        };
        if let Some(outcome) = outcome {
            // The first normalized terminal is authoritative for settlement.
            let checkpoint = store.update_turn(key, TurnUpdate::Finish { progress, outcome })?;
            on_event(&event);
            return Ok(DriveResult::Settled(Box::new(checkpoint)));
        }
        store.update_turn(key, TurnUpdate::Progress(progress.clone()))?;
        on_event(&event);
        tokio::task::yield_now().await;
    }
}

fn record_native_limit(progress: &mut TurnProgress, kind: FailureKind) -> bool {
    let limit = progress.native_session.is_some() && kind == FailureKind::ContextLimit;
    if limit {
        progress.native_context_issue = Some(NativeContextIssue::Limit);
    }
    limit
}
