use std::{num::NonZeroU64, path::Path, time::Duration};

use arma_domain::{
    EventSequence, ModelRoute, PromptComponent, PromptManifest, PromptMessageRole, PromptWireKind,
    Provenance, ProviderFailure, SchemaVersion, TokenizerRef, UtcTimestamp, artifact_for_bytes,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, timeout_at},
};

use super::{
    CodexConnection, CodexError, CodexMessage,
    lifecycle::{SessionBinding, failure, parse_notification},
    profile::WorkspaceMode,
    receive,
};
use crate::{
    adapter::{AdapterError, AdapterResult, TurnRequest},
    event::{FinishReason, NativeEventIds, ProviderEvent, ProviderEventPayload},
    failure::FailureKind,
};

/// Exact `turn/start` params used for known prompt counting.
pub fn build_turn_start_params(
    thread_id: &str,
    model: &str,
    workspace: &Path,
    mode: WorkspaceMode,
    prompt: &str,
    reasoning: Option<&str>,
) -> Value {
    let mut params = json!({
        "threadId": thread_id,
        "model": model,
        "cwd": workspace,
        "approvalPolicy": "never",
        "sandboxPolicy": mode.turn_sandbox(workspace),
        "serviceTierForTurn": "default",
        "input": [{"type":"text", "text": prompt, "textElements": []}]
    });
    if let Some(effort) = reasoning {
        params["effort"] = json!(effort);
    }
    params
}

/// Full JSON-RPC request bytes for `turn/start`, matching process transport framing input.
pub fn build_turn_start_request(id: i64, params: Value) -> Result<Vec<u8>, CodexError> {
    let request = json!({"id": id, "method": "turn/start", "params": params});
    serde_json::to_vec(&request).map_err(|_| CodexError::InvalidMethod)
}

/// Seal the Codex turn/start frame. Digest equals [`build_turn_start_request`] output.
pub fn seal_turn_start_manifest(
    route: ModelRoute,
    prompt: &str,
    payload: &[u8],
    observed_at: UtcTimestamp,
) -> PromptManifest {
    PromptManifest::seal(
        route,
        PromptWireKind::CodexJsonrpcTurnStart,
        Some("codex-turn-start".into()),
        TokenizerRef::Unknown,
        payload,
        vec![PromptComponent::Message {
            role: PromptMessageRole::User,
            content: artifact_for_bytes(
                prompt.as_bytes(),
                "text/plain",
                Provenance {
                    source: arma_domain::EvidenceSource::LocallyDerived,
                    method: "codex turn prompt".into(),
                    observed_at,
                },
            ),
        }],
        Provenance {
            source: arma_domain::EvidenceSource::LocallyDerived,
            method: "codex build_turn_start_request".into(),
            observed_at,
        },
    )
}

pub(super) type InterruptReply = oneshot::Sender<AdapterResult<()>>;

#[derive(Deserialize)]
struct StartResponse {
    turn: StartedTurn,
}

#[derive(Deserialize)]
struct StartedTurn {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TextDelta {
    thread_id: String,
    turn_id: String,
    item_id: String,
    delta: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemCompleted {
    thread_id: String,
    turn_id: String,
    item: CompletedItem,
}

#[derive(Deserialize)]
struct CompletedItem {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Completed {
    thread_id: String,
    turn: CompletedTurn,
}

#[derive(Deserialize)]
struct CompletedTurn {
    id: String,
    status: CompletionStatus,
    error: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum CompletionStatus {
    Completed,
    Interrupted,
    Failed,
    InProgress,
}

struct Interrupt {
    signal: Option<oneshot::Receiver<InterruptReply>>,
    pending: Option<(i64, InterruptReply)>,
}

pub(super) async fn drive(
    connection: &mut CodexConnection,
    binding: SessionBinding,
    request: TurnRequest,
    interrupt: oneshot::Receiver<InterruptReply>,
    output: &mpsc::Sender<AdapterResult<ProviderEvent>>,
    turn_timeout: Duration,
) -> AdapterResult<ProviderEvent> {
    let mut deadline = Instant::now()
        .checked_add(turn_timeout)
        .ok_or_else(uncertain)?;
    let mut usage = Some(super::telemetry::TurnUsage::new(
        ModelRoute {
            provider_id: binding.native.provider_id,
            account_id: binding.native.account_id,
            model_id: binding.request.model.clone(),
        },
        request.session,
    ));
    let thread = binding.native.native_id;
    let params = build_turn_start_params(
        &thread,
        &binding.request.model.0,
        &binding.workspace,
        binding.mode,
        &request.prompt,
        binding
            .request
            .reasoning
            .as_ref()
            .map(|effort| effort.0.as_str()),
    );
    let started = timeout_at(deadline, connection.call("turn/start", params))
        .await
        .map_err(|_| uncertain())?;
    let start = match started {
        Ok(result) => serde_json::from_value::<StartResponse>(result).map_err(|_| uncertain())?,
        Err(CodexError::RpcRejected(code @ (-32601 | -32602))) => {
            return event(
                1,
                &thread,
                None,
                None,
                ProviderEventPayload::Error {
                    code: Some(code.to_string()),
                    message: "Codex rejected the turn request".into(),
                    failure: None,
                },
            );
        }
        Err(_) => return Err(uncertain()),
    };
    let turn = start.turn.id;
    if turn.is_empty() {
        return Err(uncertain());
    }
    let mut sequence = 1_u64;
    publish(
        output,
        event(
            sequence,
            &thread,
            Some(&turn),
            None,
            ProviderEventPayload::Started,
        )?,
    )?;

    let mut interrupt = Interrupt {
        signal: Some(interrupt),
        pending: None,
    };
    let mut terminal = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let message = match timeout_at(
            deadline,
            interrupt.receive(connection, &thread, &turn, remaining),
        )
        .await
        {
            Ok(Ok(message)) => message,
            _ => {
                connection.transport = None;
                return terminal.ok_or_else(uncertain);
            }
        };
        match message {
            CodexMessage::Response { id, result } => {
                let (expected, reply) = interrupt.pending.take().ok_or_else(uncertain)?;
                if expected != id {
                    return Err(uncertain());
                }
                let result = match result {
                    Ok(value) if value.is_object() => Ok(()),
                    Ok(_) => Err(failure("invalid Codex interrupt response")),
                    Err(error) => Err(super::lifecycle::rpc_failure(CodexError::RpcRejected(
                        error.code,
                    ))),
                };
                let _ = reply.send(result);
                if let Some(event) = terminal {
                    return Ok(event);
                }
            }
            CodexMessage::Notification { method, params } if terminal.is_none() => {
                let (item, payload, finished) = match method.as_str() {
                    "item/agentMessage/delta" => {
                        let delta: TextDelta = parse_notification(params)?;
                        if delta.thread_id != thread || delta.turn_id != turn {
                            continue;
                        }
                        (
                            Some(delta.item_id),
                            ProviderEventPayload::TextDelta { text: delta.delta },
                            false,
                        )
                    }
                    "thread/tokenUsage/updated" => {
                        if let (Some(usage), Some(params)) = (&mut usage, &params) {
                            usage.observe(params, &thread, &turn);
                        }
                        continue;
                    }
                    "item/completed"
                        if params
                            .as_ref()
                            .and_then(|value| value.pointer("/item/type"))
                            .and_then(Value::as_str)
                            == Some("contextCompaction") =>
                    {
                        let completed: ItemCompleted = parse_notification(params)?;
                        if completed.thread_id != thread || completed.turn_id != turn {
                            continue;
                        }
                        (
                            Some(completed.item.id),
                            ProviderEventPayload::ContextCompacted,
                            false,
                        )
                    }
                    "turn/completed" => {
                        let completed: Completed = parse_notification(params)?;
                        if completed.thread_id != thread || completed.turn.id != turn {
                            continue;
                        }
                        let payload = match completed.turn.status {
                            CompletionStatus::Completed => ProviderEventPayload::Finished {
                                reason: FinishReason::Stop,
                            },
                            CompletionStatus::Interrupted => ProviderEventPayload::Finished {
                                reason: FinishReason::Cancelled,
                            },
                            CompletionStatus::Failed => ProviderEventPayload::Error {
                                code: None,
                                message: "Codex reported a failed turn".into(),
                                failure: completed
                                    .turn
                                    .error
                                    .as_ref()
                                    .and_then(|error| error.get("codexErrorInfo"))
                                    .and_then(Value::as_str)
                                    .filter(|code| *code == "contextWindowExceeded")
                                    .map(|_| {
                                        ProviderFailure::normalize(
                                            Some(FailureKind::ContextLimit),
                                            None,
                                            false,
                                            None,
                                            vec![],
                                        )
                                    }),
                            },
                            CompletionStatus::InProgress => return Err(uncertain()),
                        };
                        (None, payload, true)
                    }
                    _ => continue,
                };
                if finished && let Some(usage) = usage.take() {
                    for observation in usage.observations() {
                        sequence = sequence.checked_add(1).ok_or_else(uncertain)?;
                        publish(
                            output,
                            event(
                                sequence,
                                &thread,
                                Some(&turn),
                                None,
                                ProviderEventPayload::Usage { observation },
                            )?,
                        )?;
                    }
                }
                sequence = sequence.checked_add(1).ok_or_else(uncertain)?;
                let event = event(sequence, &thread, Some(&turn), item, payload)?;
                if finished {
                    if interrupt.pending.is_none() {
                        return Ok(event);
                    }
                    // Completion is definitive even if the interrupt reply
                    // never arrives. Bound how long we drain the remaining RPC.
                    if let Some(reply_deadline) = Instant::now().checked_add(connection.timeout) {
                        deadline = deadline.min(reply_deadline);
                    }
                    terminal = Some(event);
                } else {
                    publish(output, event)?;
                }
            }
            CodexMessage::Notification { .. } => {}
            CodexMessage::ServerRequest { .. } => {
                // This adapter does not grant server-initiated approvals.
                connection.transport = None;
                return terminal.ok_or_else(uncertain);
            }
        }
    }
}

impl Interrupt {
    async fn receive(
        &mut self,
        connection: &mut CodexConnection,
        thread: &str,
        turn: &str,
        remaining: Duration,
    ) -> Result<CodexMessage, CodexError> {
        if !connection.buffered_messages.is_empty() {
            return connection.receive_with_timeout(remaining).await;
        }
        let Some(signal) = self.signal.as_mut() else {
            return connection.receive_with_timeout(remaining).await;
        };

        let mut transport = connection.transport.take().ok_or(CodexError::Closed)?;
        let message = {
            let (sender, reader) = transport.split();
            let read = receive(reader, remaining);
            tokio::pin!(read);
            // Keep the read alive during the interrupt write. Dropping an in-flight
            // frame read could discard a fragment of the next server message.
            tokio::select! {
                biased;
                signal = signal => {
                    self.signal = None;
                    if let Ok(reply) = signal {
                        let id = connection.last_id.checked_add(1).ok_or(CodexError::RequestIdOverflow)?;
                        let request = json!({
                            "id": id, "method": "turn/interrupt",
                            "params": {"threadId": thread, "turnId": turn}
                        });
                        let (sent, message) = tokio::join!(sender.send(&request), &mut read);
                        sent?;
                        connection.last_id = id;
                        connection.pending.insert(id);
                        self.pending = Some((id, reply));
                        message?
                    } else {
                        read.await?
                    }
                }
                message = &mut read => message?,
            }
        };
        connection.correlate(&message)?;
        connection.transport = Some(transport);
        Ok(message)
    }
}

fn event(
    sequence: u64,
    thread: &str,
    turn: Option<&str>,
    item: Option<String>,
    payload: ProviderEventPayload,
) -> AdapterResult<ProviderEvent> {
    Ok(ProviderEvent {
        schema_version: SchemaVersion::V1,
        sequence: EventSequence::new(NonZeroU64::new(sequence).ok_or_else(uncertain)?),
        transport_sequence: None,
        native: Some(NativeEventIds {
            session: Some(thread.into()),
            turn: turn.map(str::to_owned),
            item,
        }),
        evidence: Vec::new(),
        payload,
    })
}

fn publish(
    output: &mpsc::Sender<AdapterResult<ProviderEvent>>,
    event: ProviderEvent,
) -> AdapterResult<()> {
    match output.try_send(Ok(event)) {
        Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => Err(uncertain()),
    }
}

pub(super) fn uncertain() -> AdapterError {
    AdapterError::Provider(Box::new(ProviderFailure::normalize(
        None,
        None,
        true,
        None,
        vec![],
    )))
}
