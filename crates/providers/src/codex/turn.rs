use std::{num::NonZeroU64, time::Duration};

use arma_domain::{EventSequence, ModelRoute, ProviderFailure, SchemaVersion};
use serde::Deserialize;
use serde_json::json;
use tokio::{
    sync::{mpsc, oneshot},
    time::{Instant, timeout_at},
};

use super::{
    CodexConnection, CodexError, CodexMessage,
    lifecycle::{SessionBinding, failure, parse_notification},
    receive,
};
use crate::{
    adapter::{AdapterError, AdapterResult, TurnRequest},
    event::{FinishReason, NativeEventIds, ProviderEvent, ProviderEventPayload},
};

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
struct Completed {
    thread_id: String,
    turn: CompletedTurn,
}

#[derive(Deserialize)]
struct CompletedTurn {
    id: String,
    status: CompletionStatus,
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
    let mut params = json!({
        "threadId": thread,
        "model": binding.request.model,
        "cwd": binding.workspace,
        "approvalPolicy": "never",
        "sandboxPolicy": binding.mode.turn_sandbox(&binding.workspace),
        "serviceTierForTurn": "default",
        "input": [{"type":"text", "text": request.prompt, "textElements": []}]
    });
    if let Some(effort) = binding.request.reasoning {
        params["effort"] = json!(effort);
    }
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
                                failure: None,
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
