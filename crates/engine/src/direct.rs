//! Harness-owned execution of bounded, typed direct model tool calls.

use std::{
    collections::HashSet,
    num::{NonZeroU16, NonZeroU32, NonZeroU64, NonZeroUsize},
    time::Duration,
};

use arma_domain::{
    AttemptId, EvidenceUnit, FinishReason, ModelRoute, Quantity, QuotaSettlement, ReservationId,
    Role, RolePolicy, SchemaVersion, ToolCallId, UtcTimestamp,
};
use arma_providers::openrouter::{
    ChatCompletion, ChatError, ChatEvent, ChatMessage, ChatMetadata, ChatRequest, ChatTool,
    ChatUsage, OpenRouterClient, PublicRoutingEvidence, RetryAfter, build_chat_request_body,
};
use arma_runtime::{
    permissions::{DataClass, Denial, Effect, NetworkAccess, NetworkOperation, NetworkProtocol},
    tools::{ToolContext, ToolError, ToolRegistry, ToolRequest},
};
use arma_store::{QuotaLedger, QuotaRetryAfter, QuotaRoundBounds, StoreError};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};

use crate::context::{
    ContextCandidate, ContextDispatchError, ContextEvent, ContextForecast, ContextGuard,
};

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
    #[error(transparent)]
    Context(#[from] ContextDispatchError),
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
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl ToolLoop<'_> {
    /// Run one admitted attempt. The coordinator supplies the durable attempt
    /// claim and must reconcile uncertain effects before retrying.
    ///
    /// `reserve` supplies the durable hold for each model request, including
    /// continuations. The ledger consumes each hold before inference. `prepare_output` applies the caller's redaction and
    /// disclosure policy before a tool result is included in a prompt.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_openrouter(
        self,
        client: &OpenRouterClient,
        route: OpenRouterRoute<'_>,
        messages: Vec<ChatMessage>,
        ledger: &mut QuotaLedger,
        context: &mut ContextGuard<
            impl FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
            impl FnMut(ContextEvent),
        >,
        reserve: impl FnMut(&mut QuotaLedger, NonZeroU32) -> Result<ReservationId, StoreError>,
        prepare_output: impl FnMut(&Value) -> Option<Value>,
    ) -> Result<ToolLoopOutput, ToolLoopError> {
        self.run_openrouter_with_policy(
            client,
            route,
            messages,
            ledger,
            context,
            reserve,
            prepare_output,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_openrouter_with_policy(
        self,
        client: &OpenRouterClient,
        route: OpenRouterRoute<'_>,
        messages: Vec<ChatMessage>,
        ledger: &mut QuotaLedger,
        context: &mut ContextGuard<
            impl FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
            impl FnMut(ContextEvent),
        >,
        reserve: impl FnMut(&mut QuotaLedger, NonZeroU32) -> Result<ReservationId, StoreError>,
        prepare_output: impl FnMut(&Value) -> Option<Value>,
        policy: Option<&RolePolicy>,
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
        let bounds = QuotaRoundBounds {
            output_tokens: route.max_output_tokens.get(),
            pico_usd: route.upper_bound_pico_usd.ok_or(Denial::UnknownSpend)?,
        };
        let admitted_route = route.route;
        let effort = policy
            .filter(|policy| policy.preferred_route.as_ref() == Some(admitted_route))
            .and_then(|policy| policy.reasoning_effort.as_ref());
        let model = OpenRouterModel {
            client,
            reasoning_effort: effort.map(|effort| effort.0.as_str()),
            route,
            tools: self.tools,
            text_limit: self.limits.output_bytes,
            context,
        };
        self.run_admitted(
            model,
            messages,
            ledger,
            reserve,
            prepare_output,
            admitted_route,
            bounds,
            policy.map(|policy| policy.role),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_admitted(
        self,
        model: impl RoundModel,
        messages: Vec<ChatMessage>,
        ledger: &mut QuotaLedger,
        mut reserve: impl FnMut(&mut QuotaLedger, NonZeroU32) -> Result<ReservationId, StoreError>,
        prepare_output: impl FnMut(&Value) -> Option<Value>,
        admitted_route: &ModelRoute,
        bounds: QuotaRoundBounds,
        role: Option<Role>,
    ) -> Result<ToolLoopOutput, ToolLoopError> {
        let subject = self.context.subject;
        let mut active = None;
        let result = self
            .drive(
                model,
                messages,
                |index, completed| {
                    if let Some(completion) = completed {
                        let id = active.take().ok_or(ToolLoopError::InvalidConfiguration)?;
                        if completion.finish_reason != FinishReason::Cancelled {
                            if matches!(
                                completion.finish_reason,
                                FinishReason::Stop
                                    | FinishReason::OutputLimit
                                    | FinishReason::ToolCalls
                            ) {
                                ledger.record_quota_success(
                                    id,
                                    subject.project_id,
                                    subject.attempt_id,
                                    u32::try_from(index).map_err(|_| ToolLoopError::RoundLimit)?,
                                )?;
                            }
                            ledger
                                .settle(id, QuotaSettlement::Reported(round_usage(completion)))?;
                        }
                        return Ok(());
                    }
                    let round = u32::try_from(index)
                        .ok()
                        .and_then(NonZeroU32::new)
                        .ok_or(ToolLoopError::RoundLimit)?;
                    let id = reserve(ledger, round)?;
                    ledger.authorize_role_round(
                        id,
                        subject.project_id,
                        subject.attempt_id,
                        admitted_route,
                        round,
                        bounds,
                        role,
                    )?;
                    active = Some(id);
                    Ok(())
                },
                prepare_output,
            )
            .await;
        if let (
            Some(id),
            Err(ToolLoopError::Chat(
                ChatError::Http {
                    status: 429,
                    limits,
                }
                | ChatError::Provider {
                    code: Some(429),
                    limits,
                },
            )),
        ) = (active, &result)
            && let Some(meter) = limits.source.shared_meter()
        {
            let retry = limits.retry_after.map(|hint| match hint {
                RetryAfter::Delay(delay) => {
                    QuotaRetryAfter::DelayMs(u64::try_from(delay.as_millis()).unwrap_or(u64::MAX))
                }
                RetryAfter::At(at) => QuotaRetryAfter::At(at),
            });
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
                .map(UtcTimestamp::from_unix_millis)
                .ok_or(StoreError::QuotaClock)?;
            ledger.record_shared_throttle_at(id, "openrouter", meter, now, retry)?;
        }
        result
    }

    async fn drive(
        self,
        mut model: impl RoundModel,
        mut messages: Vec<ChatMessage>,
        mut account: impl FnMut(usize, Option<&ChatCompletion>) -> Result<(), ToolLoopError>,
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
            model.check_context(&messages, time_left(deadline)?)?;
            time_left(deadline)?;
            account(index, None)?;
            let round = timeout_at(deadline, model.complete(&messages, time_left(deadline)?))
                .await
                .map_err(|_| ToolLoopError::Deadline)??;
            account(index, Some(&round.completion))?;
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

fn round_usage(completion: &ChatCompletion) -> Vec<Quantity> {
    let mut amounts = vec![Quantity {
        amount: 1,
        unit: EvidenceUnit::Requests,
    }];
    if let Some(usage) = &completion.usage {
        let cached = usage.prompt_tokens_details.as_ref();
        let output = usage.completion_tokens_details.as_ref();
        amounts.extend(
            [
                (EvidenceUnit::InputTokens, usage.prompt_tokens),
                (EvidenceUnit::OutputTokens, usage.completion_tokens),
                (
                    EvidenceUnit::CacheReadTokens,
                    cached.and_then(|details| details.cached_tokens),
                ),
                (
                    EvidenceUnit::CacheWriteTokens,
                    cached.and_then(|details| details.cache_write_tokens),
                ),
                (
                    EvidenceUnit::ReasoningTokens,
                    output.and_then(|details| details.reasoning_tokens),
                ),
                (
                    EvidenceUnit::PicoUsd,
                    usage.reported_zero_cost().then_some(0),
                ),
            ]
            .into_iter()
            .filter_map(|(unit, amount)| {
                Some(Quantity {
                    unit,
                    amount: amount?,
                })
            }),
        );
    }
    amounts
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
    match error {
        ToolError::Denied(_) => Ok(json!({"ok": false, "error": "denied"})),
        ToolError::UnknownTool => Ok(json!({"ok": false, "error": "unknown_tool"})),
        ToolError::UnsupportedVersion => Ok(json!({"ok": false, "error": "unsupported_version"})),
        ToolError::InvalidArguments(detail) => {
            Ok(json!({"ok": false, "error": "invalid_arguments", "detail": detail}))
        }
        ToolError::DuplicateCall => Err(ToolLoopError::DuplicateCall),
        _ => Err(ToolLoopError::ToolUncertain),
    }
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
    fn check_context(
        &mut self,
        messages: &[ChatMessage],
        deadline: Duration,
    ) -> Result<(), ToolLoopError>;

    async fn complete(
        &mut self,
        messages: &[ChatMessage],
        deadline: Duration,
    ) -> Result<Round, ToolLoopError>;
}

struct OpenRouterModel<'a, F, E> {
    client: &'a OpenRouterClient,
    reasoning_effort: Option<&'a str>,
    route: OpenRouterRoute<'a>,
    tools: &'a [ChatTool],
    text_limit: NonZeroUsize,
    context: &'a mut ContextGuard<F, E>,
}

impl<F, E> OpenRouterModel<'_, F, E> {
    fn request<'a>(&'a self, messages: &'a [ChatMessage], deadline: Duration) -> ChatRequest<'a> {
        ChatRequest {
            route: self.route.route,
            endpoint: self.route.endpoint,
            workspace: self.route.workspace,
            max_output_tokens: self.route.max_output_tokens,
            messages,
            tools: self.tools,
            reasoning_effort: self.reasoning_effort,
            deadline,
        }
    }
}

impl<F, E> RoundModel for OpenRouterModel<'_, F, E>
where
    F: FnMut(ContextCandidate<'_>) -> Option<ContextForecast>,
    E: FnMut(ContextEvent),
{
    fn check_context(
        &mut self,
        messages: &[ChatMessage],
        deadline: Duration,
    ) -> Result<(), ToolLoopError> {
        let payload = build_chat_request_body(&self.request(messages, deadline))?;
        self.context.check(ContextCandidate {
            route: self.route.route,
            session: None,
            payload: &payload,
            min_output_tokens: self.route.max_output_tokens.get(),
        })?;
        Ok(())
    }

    async fn complete(
        &mut self,
        messages: &[ChatMessage],
        deadline: Duration,
    ) -> Result<Round, ToolLoopError> {
        let mut stream = self
            .client
            .stream_chat(self.request(messages, deadline))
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
