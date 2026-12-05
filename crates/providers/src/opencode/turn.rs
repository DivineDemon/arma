use std::{collections::HashMap, num::NonZeroU64, time::Duration};

use arma_domain::{
    AttemptId, EventSequence, FinishReason, ModelRoute, NativeSessionRef, Observation,
    PromptComponent, PromptManifest, PromptMessageRole, PromptWireKind, Provenance, Quantity,
    SchemaVersion, SessionId, TokenizerRef, ToolCallId, UtcTimestamp, artifact_for_bytes,
};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::{
    Connection, ToolEvidenceSink, ToolOutcome,
    lifecycle::{SessionBinding, classified},
    telemetry,
};
use crate::{
    adapter::AdapterResult,
    event::{NativeEventIds, ProviderEvent, ProviderEventPayload as Payload},
    failure::{FailureKind, ProviderFailure},
    transport::{ProcessSender, WirePayload},
};

/// Exact ACP `session/prompt` JSON-RPC frame used for known prompt counting.
pub fn build_session_prompt_request(id: u64, session_id: &str, prompt: &str) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id, "method": "session/prompt",
        "params": {"sessionId": session_id, "prompt": [{"type": "text", "text": prompt}]},
    })
}

pub fn build_session_prompt_bytes(
    id: u64,
    session_id: &str,
    prompt: &str,
) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(&build_session_prompt_request(id, session_id, prompt))
}

/// Seal the OpenCode session/prompt frame. Digest equals [`build_session_prompt_bytes`].
pub fn seal_session_prompt_manifest(
    route: ModelRoute,
    prompt: &str,
    payload: &[u8],
    observed_at: UtcTimestamp,
) -> PromptManifest {
    PromptManifest::seal(
        route,
        PromptWireKind::OpencodeAcpSessionPrompt,
        Some("opencode-acp-session-prompt".into()),
        TokenizerRef::Unknown,
        payload,
        vec![PromptComponent::Message {
            role: PromptMessageRole::User,
            content: artifact_for_bytes(
                prompt.as_bytes(),
                "text/plain",
                Provenance {
                    source: arma_domain::EvidenceSource::LocallyDerived,
                    method: "opencode session prompt".into(),
                    observed_at,
                },
            ),
        }],
        Provenance {
            source: arma_domain::EvidenceSource::LocallyDerived,
            method: "opencode build_session_prompt_request".into(),
            observed_at,
        },
    )
}

pub(super) async fn drive(
    connection: &mut Connection,
    binding: &SessionBinding,
    request: crate::adapter::TurnRequest,
    mut cancel: oneshot::Receiver<()>,
    output: &mpsc::Sender<AdapterResult<ProviderEvent>>,
    evidence: &ToolEvidenceSink,
    read_timeout: Duration,
) -> AdapterResult<ProviderEvent> {
    let session = &binding.native;
    let id = connection.allocate_id().map_err(|_| uncertain())?;
    let transport = connection.transport.as_mut().ok_or_else(uncertain)?;
    let (sender, reader) = transport.split();
    sender
        .send(&build_session_prompt_request(
            id,
            &session.native_id,
            &request.prompt,
        ))
        .await
        .map_err(|_| uncertain())?;
    let mut events = Events {
        session,
        session_id: request.session,
        attempt: request.attempt,
        sequence: 0,
        output,
        evidence,
        tools: HashMap::new(),
        cost: None,
    };
    let mut listening_for_cancel = true;
    let mut cancel_requested = false;
    loop {
        // Keep an in-progress pipe read alive while sending cancellation.
        // Dropping it could discard a partially received JSON frame.
        let mut receive = std::pin::pin!(reader.receive_with_timeout(read_timeout));
        let frame = loop {
            tokio::select! {
                frame = &mut receive => break frame.map_err(|_| uncertain())?.ok_or_else(uncertain)?,
                signal = &mut cancel, if listening_for_cancel => {
                    listening_for_cancel = false;
                    if signal.is_ok() {
                        cancel_requested = true;
                        sender.send(&json!({
                            "jsonrpc": "2.0", "method": "session/cancel",
                            "params": {"sessionId": session.native_id},
                        })).await.map_err(|_| uncertain())?;
                    }
                }
            }
        };
        let WirePayload::Json(message) = frame.payload else {
            return Err(uncertain());
        };
        match message["method"].as_str() {
            Some(method) if message.get("id").is_some() => {
                deny_request(sender, method, &message, cancel_requested).await?;
            }
            Some("session/update") => events.update(&message["params"], frame.sequence).await?,
            Some(_) => {}
            None if message["id"].as_u64() == Some(id) => {
                return events.complete(binding, &message, frame.sequence).await;
            }
            None => return Err(uncertain()),
        }
    }
}

async fn deny_request(
    sender: &mut ProcessSender,
    method: &str,
    message: &Value,
    cancel_requested: bool,
) -> AdapterResult<()> {
    let id = &message["id"];
    let response = if method == "session/request_permission" {
        let reject = message["params"]["options"].as_array().and_then(|options| {
            options.iter().find_map(|option| {
                (option["kind"].as_str() == Some("reject_once"))
                    .then(|| option["optionId"].as_str())
                    .flatten()
            })
        });
        let outcome = match (cancel_requested, reject) {
            (false, Some(option_id)) => json!({"outcome": "selected", "optionId": option_id}),
            _ => json!({"outcome": "cancelled"}),
        };
        json!({"jsonrpc": "2.0", "id": id, "result": {"outcome": outcome}})
    } else {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "Client operation unavailable"}})
    };
    sender.send(&response).await.map_err(|_| uncertain())
}

struct ToolState {
    id: ToolCallId,
    completed: bool,
    content: Option<Value>,
    raw_output: Option<Value>,
}

struct Events<'a> {
    session: &'a NativeSessionRef,
    session_id: SessionId,
    attempt: AttemptId,
    sequence: u64,
    output: &'a mpsc::Sender<AdapterResult<ProviderEvent>>,
    evidence: &'a ToolEvidenceSink,
    tools: HashMap<String, ToolState>,
    cost: Option<Observation<Quantity>>,
}

impl Events<'_> {
    async fn update(&mut self, params: &Value, position: u64) -> AdapterResult<()> {
        let session = params["sessionId"].as_str().ok_or_else(uncertain)?;
        if session != self.session.native_id {
            return Ok(());
        }
        let update = &params["update"];
        let kind = update["sessionUpdate"].as_str().ok_or_else(uncertain)?;
        match kind {
            "agent_message_chunk" if update["_meta"].get("opencode/child-session").is_none() => {
                if update["content"]["type"].as_str() == Some("text") {
                    let text = update["content"]["text"]
                        .as_str()
                        .ok_or_else(uncertain)?
                        .to_owned();
                    self.started(position).await?;
                    self.publish(position, None, Payload::TextDelta { text })
                        .await?;
                }
            }
            "tool_call" | "tool_call_update" => self.tool(update, position).await?,
            "usage_update" if update["_meta"].get("opencode/child-session").is_none() => {
                if let Some(cost) = telemetry::session_cost(&update["cost"]) {
                    self.cost = Some(cost);
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn tool(&mut self, update: &Value, position: u64) -> AdapterResult<()> {
        let native = update["toolCallId"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(uncertain)?;
        self.started(position).await?;
        let id = if let Some(tool) = self.tools.get(native) {
            if tool.completed {
                return Ok(());
            }
            tool.id
        } else {
            let id = ToolCallId::generate();
            self.tools.insert(
                native.to_owned(),
                ToolState {
                    id,
                    completed: false,
                    content: None,
                    raw_output: None,
                },
            );
            let known_kinds = [
                "read",
                "edit",
                "delete",
                "move",
                "search",
                "execute",
                "think",
                "fetch",
                "switch_mode",
            ];
            let name = update["kind"]
                .as_str()
                .filter(|kind| known_kinds.contains(kind))
                .unwrap_or("other");
            self.publish(
                position,
                Some(native),
                Payload::ToolCall {
                    id,
                    native_id: Some(native.into()),
                    name: name.into(),
                    arguments: Value::Null,
                },
            )
            .await?;
            id
        };
        let tool = self.tools.get_mut(native).ok_or_else(uncertain)?;
        if let Some(content) = update.get("content").filter(|value| !value.is_null()) {
            tool.content = Some(content.clone());
        }
        if let Some(raw_output) = update.get("rawOutput").filter(|value| !value.is_null()) {
            tool.raw_output = Some(raw_output.clone());
        }
        if let Some(status @ ("completed" | "failed")) = update["status"].as_str() {
            let failed = status == "failed";
            let content = tool.content.take();
            let raw_output = tool.raw_output.take();
            tool.completed = true;
            let output = (self.evidence)(ToolOutcome {
                session: self.session,
                attempt: self.attempt,
                native_tool_id: native,
                failed,
                content: content.as_ref(),
                raw_output: raw_output.as_ref(),
            })
            .map_err(|_| uncertain())?;
            self.publish(
                position,
                Some(native),
                Payload::ToolResult { id, failed, output },
            )
            .await?;
        }
        Ok(())
    }

    async fn complete(
        &mut self,
        binding: &SessionBinding,
        message: &Value,
        position: u64,
    ) -> AdapterResult<ProviderEvent> {
        let payload = if let Some(code) = message["error"]["code"].as_i64() {
            let kind = match code {
                -32000 if self.sequence == 0 => FailureKind::AuthRequired,
                -32601 | -32602 if self.sequence == 0 => FailureKind::Permanent,
                _ => return Err(uncertain()),
            };
            Payload::Error {
                code: Some(code.to_string()),
                message: "OpenCode rejected the prompt".into(),
                failure: Some(ProviderFailure::normalize(
                    Some(kind),
                    None,
                    false,
                    None,
                    vec![],
                )),
            }
        } else {
            let reason = match message["result"]["stopReason"]
                .as_str()
                .ok_or_else(uncertain)?
            {
                "end_turn" => FinishReason::Stop,
                "cancelled" => FinishReason::Cancelled,
                "max_tokens" => FinishReason::OutputLimit,
                "refusal" => FinishReason::ContentFiltered,
                "max_turn_requests" => FinishReason::Unknown {
                    native_reason: Some("max_turn_requests".into()),
                },
                _ => FinishReason::Unknown {
                    native_reason: None,
                },
            };
            self.started(position).await?;
            for observation in
                telemetry::prompt_usage(&message["result"]["usage"], &binding.route, self.attempt)
            {
                self.publish(position, None, Payload::Usage { observation })
                    .await?;
            }
            if let Some(cost) = self.cost.take() {
                self.publish(
                    position,
                    None,
                    Payload::SessionCost {
                        session: self.session_id,
                        cost,
                    },
                )
                .await?;
            }
            Payload::Finished { reason }
        };
        self.event(position, None, payload)
    }

    async fn started(&mut self, position: u64) -> AdapterResult<()> {
        if self.sequence == 0 {
            self.publish(position, None, Payload::Started).await?;
        }
        Ok(())
    }

    async fn publish(
        &mut self,
        position: u64,
        item: Option<&str>,
        payload: Payload,
    ) -> AdapterResult<()> {
        let event = self.event(position, item, payload)?;
        self.output.send(Ok(event)).await.map_err(|_| uncertain())
    }

    fn event(
        &mut self,
        position: u64,
        item: Option<&str>,
        payload: Payload,
    ) -> AdapterResult<ProviderEvent> {
        self.sequence = self.sequence.checked_add(1).ok_or_else(uncertain)?;
        let evidence = match &payload {
            Payload::ToolResult { output, .. } => vec![output.clone()],
            _ => Vec::new(),
        };
        Ok(ProviderEvent {
            schema_version: SchemaVersion::V1,
            sequence: EventSequence::new(NonZeroU64::new(self.sequence).ok_or_else(uncertain)?),
            transport_sequence: Some(position),
            native: Some(NativeEventIds {
                session: Some(self.session.native_id.clone()),
                turn: None,
                item: item.map(str::to_owned),
            }),
            evidence,
            payload,
        })
    }
}

fn uncertain() -> crate::adapter::AdapterError {
    classified(FailureKind::UncertainOutcome)
}
