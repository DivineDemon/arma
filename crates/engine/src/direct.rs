//! Harness-owned execution of bounded, typed direct model tool calls.

use std::{
    collections::HashSet,
    num::{NonZeroU16, NonZeroU64, NonZeroUsize},
    time::Duration,
};

use arma_domain::{AttemptId, FinishReason, ModelRoute, SchemaVersion, ToolCallId};
use arma_providers::openrouter::{
    ChatCompletion, ChatError, ChatEvent, ChatMessage, ChatMetadata, ChatRequest, ChatTool,
    ChatUsage, OpenRouterClient, PublicRoutingEvidence,
};
use arma_runtime::{
    permissions::{DataClass, Denial, Effect, NetworkAccess, NetworkOperation, NetworkProtocol},
    tools::{ToolContext, ToolError, ToolRegistry, ToolRequest},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};

#[derive(Clone, Copy)]
pub struct ToolLoopLimits {
    pub duration: Duration,
    pub rounds: NonZeroUsize,
    pub calls: NonZeroUsize,
    /// Applies to accumulated model text in one round and each encoded result.
    pub output_bytes: NonZeroUsize,
}

pub struct ToolLoop<'a> {
    pub registry: &'a ToolRegistry,
    pub context: ToolContext<'a>,
    pub tools: &'a [ChatTool],
    pub limits: ToolLoopLimits,
}

pub struct OpenRouterRoute<'a> {
    pub route: &'a ModelRoute,
    pub endpoint: &'a str,
    pub workspace: Option<&'a PublicRoutingEvidence>,
    pub max_output_tokens: NonZeroU64,
    /// Supplied from current, independently verified billing evidence.
    pub upper_bound_pico_usd: Option<u64>,
}

pub struct ToolLoopOutput {
    pub text: String,
    pub rounds: Vec<RoundObservation>,
}

pub struct RoundObservation {
    pub metadata: ChatMetadata,
    pub usage: Option<ChatUsage>,
}

#[derive(Debug, Error)]
pub enum ToolLoopError {
    #[error("invalid direct model tool loop configuration")]
    InvalidConfiguration,
    #[error("direct model tool loop deadline expired")]
    Deadline,
    #[error("direct model tool loop reached its round limit")]
    RoundLimit,
    #[error("direct model tool loop reached its tool call limit")]
    CallLimit,
    #[error("direct model tool loop output exceeded its byte limit")]
    OutputLimit,
    #[error("direct model round was not admitted")]
    NotAdmitted,
    #[error("direct model requested an unadvertised tool")]
    UnadvertisedTool,
    #[error("direct model repeated a native tool call ID")]
    DuplicateCall,
    #[error("direct model returned an unusable completion")]
    Incomplete,
    #[error("tool effects could not be confirmed")]
    ToolUncertain,
    #[error("tool output was not approved for model use")]
    OutputDenied,
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error(transparent)]
    Chat(#[from] ChatError),
}

impl ToolLoop<'_> {
    /// Run one admitted attempt. The coordinator supplies the durable attempt
    /// claim and must reconcile uncertain effects before retrying.
    ///
    /// `admit` checks or reserves capacity before each model request, including
    /// continuations. `prepare_output` applies the caller's redaction and
    /// disclosure policy before a tool result is included in a prompt.
    pub async fn run_openrouter(
        self,
        client: &OpenRouterClient,
        route: OpenRouterRoute<'_>,
        messages: Vec<ChatMessage>,
        admit: impl FnMut(usize) -> bool,
        prepare_output: impl FnMut(&Value) -> Option<Value>,
    ) -> Result<ToolLoopOutput, ToolLoopError> {
        let network = NetworkAccess {
            protocol: NetworkProtocol::Https,
            host: "openrouter.ai".into(),
            port: NonZeroU16::new(443).unwrap(),
            operation: NetworkOperation::Send,
            data: DataClass::ProjectPrivate,
        };
        self.context.policy.authorize(
            self.context.subject,
            &[
                Effect::Network(&network),
                Effect::Spend {
                    account_id: route.route.account_id,
                    upper_bound_pico_usd: route.upper_bound_pico_usd,
                },
            ],
        )?;
        let model = OpenRouterModel {
            client,
            route,
            tools: self.tools,
            text_limit: self.limits.output_bytes,
        };
        self.drive(model, messages, admit, prepare_output).await
    }

    async fn drive(
        self,
        mut model: impl RoundModel,
        mut messages: Vec<ChatMessage>,
        mut admit: impl FnMut(usize) -> bool,
        mut prepare_output: impl FnMut(&Value) -> Option<Value>,
    ) -> Result<ToolLoopOutput, ToolLoopError> {
        if self.limits.duration.is_zero() || messages.is_empty() {
            return Err(ToolLoopError::InvalidConfiguration);
        }
        let deadline = Instant::now()
            .checked_add(self.limits.duration)
            .ok_or(ToolLoopError::InvalidConfiguration)?;
        let advertised: HashSet<_> = self.tools.iter().map(|tool| tool.name.as_str()).collect();
        if advertised.len() != self.tools.len() || advertised.contains("") {
            return Err(ToolLoopError::InvalidConfiguration);
        }
        let mut seen = HashSet::new();
        for message in &messages {
            if let ChatMessage::Assistant { tool_calls, .. } = message {
                for call in tool_calls {
                    if !seen.insert(call.id.clone()) {
                        return Err(ToolLoopError::DuplicateCall);
                    }
                }
            }
        }
        let mut calls_left = self.limits.calls.get();
        let mut rounds = Vec::new();

        for index in 1..=self.limits.rounds.get() {
            time_left(deadline)?;
            if !admit(index) {
                return Err(ToolLoopError::NotAdmitted);
            }
            let round = timeout_at(deadline, model.complete(&messages, time_left(deadline)?))
                .await
                .map_err(|_| ToolLoopError::Deadline)??;
            time_left(deadline)?;
            let ChatCompletion {
                finish_reason,
                tool_calls,
                usage,
                ..
            } = round.completion;
            rounds.push(RoundObservation {
                metadata: round.metadata,
                usage,
            });
            match finish_reason {
                FinishReason::Stop if tool_calls.is_empty() => {
                    return Ok(ToolLoopOutput {
                        text: round.text,
                        rounds,
                    });
                }
                FinishReason::ToolCalls if !tool_calls.is_empty() => {}
                _ => return Err(ToolLoopError::Incomplete),
            }
            if index == self.limits.rounds.get() {
                return Err(ToolLoopError::RoundLimit);
            }
            calls_left = calls_left
                .checked_sub(tool_calls.len())
                .ok_or(ToolLoopError::CallLimit)?;
            // Preflight the whole batch before allowing any of its effects.
            for call in &tool_calls {
                if !advertised.contains(call.name.as_str()) {
                    return Err(ToolLoopError::UnadvertisedTool);
                }
                if !seen.insert(call.id.clone()) {
                    return Err(ToolLoopError::DuplicateCall);
                }
            }

            let mut results = Vec::with_capacity(tool_calls.len());
            for call in &tool_calls {
                time_left(deadline)?;
                let result = self.registry.invoke(
                    ToolRequest {
                        id: scoped_call_id(self.context.subject.attempt_id, &call.id),
                        name: &call.name,
                        schema_version: SchemaVersion::V1,
                        arguments: call.arguments_json().as_bytes(),
                    },
                    self.context,
                );
                time_left(deadline)?;
                let payload = match result {
                    Ok(response) => {
                        let value =
                            prepare_output(response.result()).ok_or(ToolLoopError::OutputDenied)?;
                        json!({"ok":true, "result":value})
                    }
                    Err(error) => tool_rejection(error)?,
                };
                let content =
                    serde_json::to_string(&payload).map_err(|_| ToolLoopError::ToolUncertain)?;
                if content.len() > self.limits.output_bytes.get() {
                    return Err(ToolLoopError::OutputLimit);
                }
                results.push(ChatMessage::Tool {
                    call_id: call.id.clone(),
                    content,
                });
            }
            messages.push(ChatMessage::Assistant {
                content: (!round.text.is_empty()).then_some(round.text),
                tool_calls,
            });
            messages.extend(results);
        }
        Err(ToolLoopError::RoundLimit)
    }
}

fn scoped_call_id(attempt: AttemptId, native: &str) -> ToolCallId {
    let mut digest = Sha256::new();
    digest.update(b"arma.direct-tool-call.v1:");
    digest.update(attempt.to_string().as_bytes());
    digest.update(b":");
    digest.update(native.as_bytes());
    let digest = digest.finalize();
    let mut prefix = [0; 16];
    prefix.copy_from_slice(&digest[..16]);
    ToolCallId::from_digest_prefix(prefix)
}

fn tool_rejection(error: ToolError) -> Result<Value, ToolLoopError> {
    let code = match error {
        ToolError::Denied(_) => "denied",
        ToolError::UnknownTool => "unknown_tool",
        ToolError::UnsupportedVersion => "unsupported_version",
        ToolError::InvalidArguments => "invalid_arguments",
        ToolError::DuplicateCall => return Err(ToolLoopError::DuplicateCall),
        _ => return Err(ToolLoopError::ToolUncertain),
    };
    Ok(json!({"ok":false, "error":code}))
}

fn time_left(deadline: Instant) -> Result<Duration, ToolLoopError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(ToolLoopError::Deadline);
    }
    Ok(remaining)
}

struct Round {
    text: String,
    completion: ChatCompletion,
    metadata: ChatMetadata,
}

trait RoundModel {
    async fn complete(
        &mut self,
        messages: &[ChatMessage],
        deadline: Duration,
    ) -> Result<Round, ToolLoopError>;
}

struct OpenRouterModel<'a> {
    client: &'a OpenRouterClient,
    route: OpenRouterRoute<'a>,
    tools: &'a [ChatTool],
    text_limit: NonZeroUsize,
}

impl RoundModel for OpenRouterModel<'_> {
    async fn complete(
        &mut self,
        messages: &[ChatMessage],
        deadline: Duration,
    ) -> Result<Round, ToolLoopError> {
        let mut stream = self
            .client
            .stream_chat(ChatRequest {
                route: self.route.route,
                endpoint: self.route.endpoint,
                workspace: self.route.workspace,
                max_output_tokens: self.route.max_output_tokens,
                messages,
                tools: self.tools,
                reasoning_effort: None,
                deadline,
            })
            .await?;
        let mut text = String::new();
        while let Some(event) = stream.receive().await? {
            match event {
                ChatEvent::TextDelta(delta) => {
                    if delta.len() > self.text_limit.get() - text.len() {
                        return Err(ToolLoopError::OutputLimit);
                    }
                    text.push_str(&delta);
                }
                ChatEvent::Finished(completion) => {
                    return Ok(Round {
                        text,
                        completion: *completion,
                        metadata: stream.metadata().clone(),
                    });
                }
            }
        }
        Err(ToolLoopError::Incomplete)
    }
}

#[cfg(test)]
mod tests;
