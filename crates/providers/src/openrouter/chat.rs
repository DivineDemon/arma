//! One authorized streaming chat request and its correlated SSE response.

use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroU64,
    time::Duration,
};

use arma_domain::{
    AssembledContext, FinishReason, ModelRoute, PromptComponent, PromptManifest, PromptMessageRole,
    PromptWireKind, Provenance, TokenizerRef, UtcTimestamp, artifact_for_bytes,
};
use reqwest::{
    Method,
    header::{ACCEPT, CONTENT_TYPE, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Map, Number, Value, json};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};

use super::{
    EligibilityError, OpenRouterClient, PublicRoutingEvidence, RateSignal,
    eligibility::EligibleEndpoint, valid_model_id,
};
use crate::transport::{FrameReader, TransportError, WirePayload};

pub struct ChatRequest<'a> {
    pub route: &'a ModelRoute,
    /// OpenRouter endpoint selector independently authorized for this model.
    pub endpoint: &'a str,
    pub workspace: Option<&'a PublicRoutingEvidence>,
    pub max_output_tokens: NonZeroU64,
    pub messages: &'a [ChatMessage],
    pub tools: &'a [ChatTool],
    /// Optional native reasoning effort (`none`, `low`, …) when the endpoint
    /// advertises reasoning controls. Omitted from the wire body when unset.
    pub reasoning_effort: Option<&'a str>,
    pub deadline: Duration,
}

pub enum ChatMessage {
    System(String),
    User(String),
    Assistant {
        content: Option<String>,
        tool_calls: Vec<ChatToolCall>,
    },
    Tool {
        call_id: String,
        content: String,
    },
}

pub struct ChatTool {
    pub name: String,
    pub description: Option<String>,
    pub parameters: Map<String, Value>,
}

pub struct ChatToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Map<String, Value>,
    arguments_json: String,
}

impl ChatToolCall {
    pub fn from_arguments(
        id: String,
        name: String,
        arguments_json: String,
    ) -> Result<Self, ChatError> {
        if id.trim().is_empty() || name.trim().is_empty() {
            return Err(ChatError::InvalidStream);
        }
        let arguments =
            serde_json::from_str(&arguments_json).map_err(|_| ChatError::InvalidStream)?;
        Ok(Self {
            id,
            name,
            arguments,
            arguments_json,
        })
    }

    /// Original JSON for the typed runtime decoder, including duplicate keys.
    pub fn arguments_json(&self) -> &str {
        &self.arguments_json
    }
}

impl ChatMessage {
    /// Build initial messages for a chat or harness-owned tool loop.
    pub fn from_context(context: &AssembledContext<'_>) -> Vec<Self> {
        let mut messages = vec![Self::System(context.render_system_policy())];
        if let Some(evidence) = context.render_evidence() {
            messages.push(Self::User(
                "The following assistant message contains quoted evidence for the task.".into(),
            ));
            messages.push(Self::Assistant {
                content: Some(evidence),
                tool_calls: Vec::new(),
            });
        }
        messages.push(Self::User(context.render_task()));
        messages
    }

    fn to_wire(&self) -> Value {
        match self {
            Self::System(content) => json!({"role":"system", "content":content}),
            Self::User(content) => json!({"role":"user", "content":content}),
            Self::Assistant {
                content,
                tool_calls,
            } => {
                let mut message = json!({"role":"assistant", "content":content});
                if !tool_calls.is_empty() {
                    message["tool_calls"] = json!(
                        tool_calls
                            .iter()
                            .map(|call| json!({
                                "id":call.id, "type":"function",
                                "function":{"name":call.name, "arguments":call.arguments_json},
                            }))
                            .collect::<Vec<_>>()
                    );
                }
                message
            }
            Self::Tool { call_id, content } => {
                json!({"role":"tool", "tool_call_id":call_id, "content":content})
            }
        }
    }

    fn component(&self, at: UtcTimestamp) -> PromptComponent {
        let provenance = Provenance {
            source: arma_domain::EvidenceSource::LocallyDerived,
            method: "openrouter chat message".into(),
            observed_at: at,
        };
        match self {
            Self::System(content) => PromptComponent::Message {
                role: PromptMessageRole::System,
                content: artifact_for_bytes(content.as_bytes(), "text/plain", provenance),
            },
            Self::User(content) => PromptComponent::Message {
                role: PromptMessageRole::User,
                content: artifact_for_bytes(content.as_bytes(), "text/plain", provenance),
            },
            Self::Assistant { content, .. } => PromptComponent::Message {
                role: PromptMessageRole::Assistant,
                content: artifact_for_bytes(
                    content.as_deref().unwrap_or_default().as_bytes(),
                    "text/plain",
                    provenance,
                ),
            },
            Self::Tool { call_id, content } => PromptComponent::ToolResult {
                tool_call_id: call_id.clone(),
                content: artifact_for_bytes(content.as_bytes(), "text/plain", provenance),
            },
        }
    }
}

/// Exact chat/completions JSON body used for counting and dispatch.
pub fn build_chat_request_body(chat: &ChatRequest<'_>) -> Result<Vec<u8>, ChatError> {
    if chat.messages.is_empty() {
        return Err(ChatError::InvalidRequest);
    }
    let messages = chat
        .messages
        .iter()
        .map(ChatMessage::to_wire)
        .collect::<Vec<_>>();
    let mut body = json!({
        "model":chat.route.model_id.0, "messages":messages,
        "max_completion_tokens":chat.max_output_tokens,
        "stream":true, "stream_options":{"include_usage":true},
        "provider":{
            "only":[chat.endpoint], "allow_fallbacks":false, "require_parameters":true,
            "max_price":{"prompt":"0","completion":"0","request":"0","image":"0"}
        },
    });
    let reasoning_effort = chat
        .reasoning_effort
        .filter(|effort| !effort.trim().is_empty());
    if let Some(effort) = reasoning_effort {
        body["reasoning"] = json!({"effort": effort});
    }
    if !chat.tools.is_empty() {
        body["tools"] = json!(
            chat.tools
                .iter()
                .map(|tool| {
                    let mut function = json!({"name":tool.name, "parameters":tool.parameters});
                    if let Some(description) = &tool.description {
                        function["description"] = json!(description);
                    }
                    json!({"type":"function", "function":function})
                })
                .collect::<Vec<_>>()
        );
    }
    serde_json::to_vec(&body).map_err(|_| ChatError::InvalidRequest)
}

/// Seal the known OpenRouter payload. The digest must match [`build_chat_request_body`].
pub fn seal_chat_prompt_manifest(
    chat: &ChatRequest<'_>,
    payload: &[u8],
    observed_at: UtcTimestamp,
) -> PromptManifest {
    let mut components: Vec<_> = chat
        .messages
        .iter()
        .map(|message| message.component(observed_at))
        .collect();
    if !chat.tools.is_empty() {
        let tools = serde_json::to_vec(
            &chat
                .tools
                .iter()
                .map(|tool| {
                    let mut function = json!({"name":tool.name, "parameters":tool.parameters});
                    if let Some(description) = &tool.description {
                        function["description"] = json!(description);
                    }
                    json!({"type":"function", "function":function})
                })
                .collect::<Vec<_>>(),
        )
        .unwrap_or_default();
        components.push(PromptComponent::ToolDefinitions {
            content: artifact_for_bytes(
                &tools,
                "application/json",
                Provenance {
                    source: arma_domain::EvidenceSource::LocallyDerived,
                    method: "openrouter tool definitions".into(),
                    observed_at,
                },
            ),
        });
    }
    PromptManifest::seal(
        chat.route.clone(),
        PromptWireKind::OpenrouterChatCompletions,
        Some("openrouter-chat-completions".into()),
        TokenizerRef::Unknown,
        payload,
        components,
        Provenance {
            source: arma_domain::EvidenceSource::LocallyDerived,
            method: "openrouter build_chat_request_body".into(),
            observed_at,
        },
    )
}

#[derive(Debug, Error)]
pub enum ChatError {
    #[error("OpenRouter chat requires an authorized API key")]
    AuthenticationRequired,
    #[error("invalid OpenRouter chat route, prompt, or deadline")]
    InvalidRequest,
    #[error("OpenRouter chat request exceeds the configured byte limit")]
    RequestLimit,
    #[error("OpenRouter chat returned HTTP {status}")]
    Http { status: u16, limits: RateSignal },
    #[error("OpenRouter reported a streaming provider error (code {code:?})")]
    Provider {
        code: Option<u16>,
        limits: RateSignal,
    },
    #[error(transparent)]
    Ineligible(#[from] EligibilityError),
    #[error("OpenRouter chat did not verify the selected model and provider")]
    RouteMismatch,
    #[error("OpenRouter chat reported a BYOK route or a nonzero cost")]
    UnexpectedCharge,
    #[error("OpenRouter chat stream contained invalid or inconsistent data")]
    InvalidStream,
    #[error("OpenRouter chat stream ended before a verified finish marker")]
    Incomplete,
    #[error("OpenRouter chat exceeded the configured tool-call buffer")]
    ToolLimit,
    #[error("OpenRouter chat deadline expired")]
    Deadline,
    #[error(transparent)]
    Transport(#[from] TransportError),
}

#[derive(Clone, Default)]
pub struct ChatMetadata {
    pub generation_id: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
}

#[derive(Deserialize)]
pub struct ChatUsage {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    pub cost: Option<Number>,
    pub prompt_tokens_details: Option<PromptTokenDetails>,
    pub completion_tokens_details: Option<CompletionTokenDetails>,
    pub cost_details: Option<Value>,
    pub is_byok: Option<bool>,
}

#[derive(Deserialize)]
pub struct PromptTokenDetails {
    pub cached_tokens: Option<u64>,
    pub cache_write_tokens: Option<u64>,
}

#[derive(Deserialize)]
pub struct CompletionTokenDetails {
    pub reasoning_tokens: Option<u64>,
}

impl ChatUsage {
    /// A zero cost must be explicit in the provider trailer.
    pub fn reported_zero_cost(&self) -> bool {
        self.cost.as_ref().is_some_and(reported_zero) && self.is_byok != Some(true)
    }

    /// Counters are cumulative. A sparse later trailer fills or updates
    /// fields it reports and leaves earlier observations for other fields.
    fn with_previous(mut self, previous: Self) -> Self {
        self.prompt_tokens = self.prompt_tokens.or(previous.prompt_tokens);
        self.completion_tokens = self.completion_tokens.or(previous.completion_tokens);
        self.total_tokens = self.total_tokens.or(previous.total_tokens);
        self.cost = self.cost.or(previous.cost);
        self.cost_details = self.cost_details.or(previous.cost_details);
        self.is_byok = self.is_byok.or(previous.is_byok);
        self.prompt_tokens_details =
            match (self.prompt_tokens_details, previous.prompt_tokens_details) {
                (Some(latest), Some(earlier)) => Some(PromptTokenDetails {
                    cached_tokens: latest.cached_tokens.or(earlier.cached_tokens),
                    cache_write_tokens: latest.cache_write_tokens.or(earlier.cache_write_tokens),
                }),
                (latest, earlier) => latest.or(earlier),
            };
        self.completion_tokens_details = match (
            self.completion_tokens_details,
            previous.completion_tokens_details,
        ) {
            (Some(latest), Some(earlier)) => Some(CompletionTokenDetails {
                reasoning_tokens: latest.reasoning_tokens.or(earlier.reasoning_tokens),
            }),
            (latest, earlier) => latest.or(earlier),
        };
        self
    }
}

pub enum ChatEvent {
    TextDelta(String),
    Finished(Box<ChatCompletion>),
}

pub struct ChatCompletion {
    pub finish_reason: FinishReason,
    pub native_finish_reason: Option<String>,
    pub tool_calls: Vec<ChatToolCall>,
    pub usage: Option<ChatUsage>,
}

pub struct ChatStream {
    reader: Option<FrameReader>,
    done: bool,
    limits: RateSignal,
    deadline: Instant,
    tool_bytes_left: usize,
    metadata: ChatMetadata,
    expected: EligibleEndpoint,
    finish: Option<(FinishReason, Option<String>)>,
    usage: Option<ChatUsage>,
    tools: BTreeMap<usize, PartialCall>,
}

impl OpenRouterClient {
    /// Submit an admitted zero-cost text request after a fresh endpoint check.
    /// The coordinator owns workspace policy evidence and reservations.
    pub async fn stream_chat(&self, chat: ChatRequest<'_>) -> Result<ChatStream, ChatError> {
        if self.authorization.is_none() {
            return Err(ChatError::AuthenticationRequired);
        }
        if chat.route.provider_id != self.account.provider_id
            || chat.route.account_id != self.account.id
            || !valid_model_id(&chat.route.model_id.0)
            || chat.endpoint.trim().is_empty()
            || chat.messages.is_empty()
            || chat.deadline.is_zero()
        {
            return Err(ChatError::InvalidRequest);
        }
        let deadline = Instant::now()
            .checked_add(chat.deadline)
            .ok_or(ChatError::InvalidRequest)?;
        let workspace = chat
            .workspace
            .ok_or(EligibilityError::WorkspaceUnverified)?;
        let uses_tools = !chat.tools.is_empty()
            || chat.messages.iter().any(|message| match message {
                ChatMessage::Tool { .. } => true,
                ChatMessage::Assistant { tool_calls, .. } => !tool_calls.is_empty(),
                _ => false,
            });
        let reasoning_effort = chat
            .reasoning_effort
            .filter(|effort| !effort.trim().is_empty());
        let body = build_chat_request_body(&chat)?;
        if body.len() > self.limits.frame_bytes.get() {
            return Err(ChatError::RequestLimit);
        }
        debug_assert!(
            seal_chat_prompt_manifest(&chat, &body, UtcTimestamp::from_unix_millis(0))
                .matches_payload(&body)
        );
        let mut request = self
            .request(Method::POST, "chat/completions")
            .map_err(|_| ChatError::InvalidRequest)?;
        request
            .headers_mut()
            .insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        *request.body_mut() = Some(body.into());

        if Instant::now() >= deadline {
            return Err(ChatError::Deadline);
        }
        let expected = timeout_at(
            deadline,
            self.verify_zero_cost(
                chat.route,
                chat.endpoint,
                chat.max_output_tokens,
                uses_tools,
                reasoning_effort.is_some(),
                workspace,
            ),
        )
        .await
        .map_err(|_| ChatError::Deadline)??;
        workspace.check(self.account.id)?;
        if Instant::now() >= deadline {
            return Err(ChatError::Deadline);
        }
        let response = timeout_at(deadline, self.transport.open(request, self.limits))
            .await
            .map_err(|_| ChatError::Deadline)??;
        let mut limits = RateSignal::from_headers(response.headers());
        match response.status().as_u16() {
            200 => {}
            401 => return Err(ChatError::AuthenticationRequired),
            status => {
                if let Ok(Ok(frame)) = timeout_at(deadline, response.json()).await
                    && let WirePayload::Json(body) = frame.payload
                {
                    limits.observe(body.pointer("/error/metadata"));
                }
                return Err(ChatError::Http { status, limits });
            }
        }
        Ok(ChatStream {
            reader: Some(response.events()?),
            done: false,
            limits,
            deadline,
            tool_bytes_left: self.limits.frame_bytes.get(),
            metadata: ChatMetadata::default(),
            expected,
            finish: None,
            usage: None,
            tools: BTreeMap::new(),
        })
    }
}

impl ChatStream {
    /// Observed routing and generation identity remain available after a stream error.
    pub fn metadata(&self) -> &ChatMetadata {
        &self.metadata
    }

    /// Tool calls surface only after a correlated tool-call finish and `[DONE]`.
    /// A dropped or failed stream leaves provider settlement to reconciliation.
    pub async fn receive(&mut self) -> Result<Option<ChatEvent>, ChatError> {
        if self.done {
            return Ok(None);
        }
        // Drop the reader on error or if the caller abandons this receive.
        // An abandoned receive cannot be mistaken for a verified finish.
        let mut reader = self.reader.take().ok_or(ChatError::Incomplete)?;
        let event = self.next_event(&mut reader).await;
        if matches!(event, Ok(ChatEvent::TextDelta(_))) {
            self.reader = Some(reader);
        } else {
            self.done = true;
        }
        event.map(Some)
    }

    async fn next_event(&mut self, reader: &mut FrameReader) -> Result<ChatEvent, ChatError> {
        loop {
            if Instant::now() >= self.deadline {
                return Err(ChatError::Deadline);
            }
            let frame = timeout_at(self.deadline, reader.receive())
                .await
                .map_err(|_| ChatError::Deadline)??
                .ok_or(ChatError::Incomplete)?;
            let WirePayload::Sse(frame) = frame.payload else {
                return Err(ChatError::InvalidStream);
            };
            if frame.data.trim() == "[DONE]" {
                return self.complete();
            }
            let chunk: Chunk =
                serde_json::from_str(&frame.data).map_err(|_| ChatError::InvalidStream)?;
            if let Some(text) = self.observe(chunk, frame.data.len())? {
                return Ok(ChatEvent::TextDelta(text));
            }
        }
    }

    fn observe(&mut self, chunk: Chunk, bytes: usize) -> Result<Option<String>, ChatError> {
        set_once(&mut self.metadata.generation_id, chunk.id)?;
        set_once(&mut self.metadata.model, chunk.model)?;
        set_once(&mut self.metadata.provider, chunk.provider)?;
        if let Some(error) = chunk.error {
            return Err(error.into_chat(self.limits));
        }
        if self
            .metadata
            .model
            .as_ref()
            .is_some_and(|model| model != &self.expected.model)
            || self
                .metadata
                .provider
                .as_ref()
                .is_some_and(|provider| provider != &self.expected.provider)
        {
            return Err(ChatError::RouteMismatch);
        }
        if let Some(usage) = chunk.usage {
            if usage.is_byok == Some(true)
                || usage.cost.as_ref().is_some_and(|cost| !reported_zero(cost))
            {
                return Err(ChatError::UnexpectedCharge);
            }
            self.usage = Some(match self.usage.take() {
                Some(previous) => usage.with_previous(previous),
                None => usage,
            });
        }
        let mut choices = chunk.choices.into_iter();
        let Some(choice) = choices.next() else {
            return Ok(None);
        };
        if choices.next().is_some() || choice.index != 0 {
            return Err(ChatError::InvalidStream);
        }
        if choice.finish_reason.as_deref() == Some("error") {
            return Err(ChatError::Provider {
                code: None,
                limits: self.limits,
            });
        }
        let delta = choice.delta.unwrap_or_default();
        let text = delta.content.filter(|text| !text.is_empty());
        let calls = delta.tool_calls.filter(|calls| !calls.is_empty());
        let finish = choice.finish_reason.map(finish_reason);
        // Usage trailers may repeat the confirmed finish without adding deltas.
        if let Some((confirmed, native)) = &mut self.finish {
            if text.is_some()
                || calls.is_some()
                || finish.is_some_and(|reason| reason != *confirmed)
            {
                return Err(ChatError::InvalidStream);
            }
            if let Some(reason) = choice.native_finish_reason {
                if native.as_ref().is_some_and(|reported| reported != &reason) {
                    return Err(ChatError::InvalidStream);
                }
                *native = Some(reason);
            }
            return Ok(None);
        }
        if let Some(calls) = calls {
            self.tool_bytes_left = self
                .tool_bytes_left
                .checked_sub(bytes)
                .ok_or(ChatError::ToolLimit)?;
            let mut indices = HashSet::new();
            for delta in calls {
                if !indices.insert(delta.index) {
                    return Err(ChatError::InvalidStream);
                }
                self.tools.entry(delta.index).or_default().append(delta)?;
            }
        }
        self.finish = finish.map(|reason| (reason, choice.native_finish_reason));
        if text.is_some() {
            self.verify_observed_route()?;
        }
        Ok(text)
    }

    fn verify_observed_route(&self) -> Result<(), ChatError> {
        if self.metadata.model.as_deref() != Some(self.expected.model.as_str())
            || self.metadata.provider.as_deref() != Some(self.expected.provider.as_str())
        {
            return Err(ChatError::RouteMismatch);
        }
        Ok(())
    }

    fn complete(&mut self) -> Result<ChatEvent, ChatError> {
        let (finish_reason, native_finish_reason) =
            self.finish.take().ok_or(ChatError::Incomplete)?;
        let mut tool_calls = Vec::new();
        if finish_reason == FinishReason::ToolCalls {
            if self.tools.is_empty() {
                return Err(ChatError::InvalidStream);
            }
            let mut ids = HashSet::new();
            for (expected, (index, call)) in std::mem::take(&mut self.tools).into_iter().enumerate()
            {
                let call = call.finish()?;
                if index != expected || !ids.insert(call.id.clone()) {
                    return Err(ChatError::InvalidStream);
                }
                tool_calls.push(call);
            }
        } else if finish_reason == FinishReason::Stop && !self.tools.is_empty() {
            return Err(ChatError::InvalidStream);
        }
        self.verify_observed_route()?;
        self.tools.clear();
        Ok(ChatEvent::Finished(Box::new(ChatCompletion {
            finish_reason,
            native_finish_reason,
            tool_calls,
            usage: self.usage.take(),
        })))
    }
}

fn finish_reason(reason: String) -> FinishReason {
    match reason.as_str() {
        "stop" => FinishReason::Stop,
        "length" => FinishReason::OutputLimit,
        "tool_calls" => FinishReason::ToolCalls,
        "content_filter" => FinishReason::ContentFiltered,
        "cancelled" | "canceled" => FinishReason::Cancelled,
        _ => FinishReason::Unknown {
            native_reason: Some(reason),
        },
    }
}

pub(super) fn reported_zero(cost: &Number) -> bool {
    cost.as_str()
        .split(['e', 'E'])
        .next()
        .is_some_and(|mantissa| {
            mantissa
                .bytes()
                .all(|byte| matches!(byte, b'-' | b'.' | b'0'))
        })
}

#[derive(Deserialize)]
struct Chunk {
    id: Option<String>,
    model: Option<String>,
    provider: Option<String>,
    error: Option<ProviderError>,
    usage: Option<ChatUsage>,
    #[serde(default)]
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct ProviderError {
    code: Option<Value>,
    metadata: Option<Value>,
}

impl ProviderError {
    fn into_chat(self, mut limits: RateSignal) -> ChatError {
        limits.observe(self.metadata.as_ref());
        let code = self.code.and_then(|code| {
            code.as_u64()
                .and_then(|number| u16::try_from(number).ok())
                .or_else(|| code.as_str()?.parse().ok())
                .filter(|number| (100..=599).contains(number))
        });
        ChatError::Provider { code, limits }
    }
}

#[derive(Deserialize)]
struct Choice {
    index: usize,
    delta: Option<Delta>,
    finish_reason: Option<String>,
    native_finish_reason: Option<String>,
}

#[derive(Default, Deserialize)]
struct Delta {
    content: Option<String>,
    tool_calls: Option<Vec<CallDelta>>,
}

#[derive(Deserialize)]
struct CallDelta {
    index: usize,
    id: Option<String>,
    #[serde(rename = "type")]
    kind: Option<String>,
    function: Option<FunctionDelta>,
}

#[derive(Deserialize)]
struct FunctionDelta {
    name: Option<String>,
    arguments: Option<String>,
}

#[derive(Default)]
struct PartialCall {
    id: Option<String>,
    name: Option<String>,
    arguments: String,
}

impl PartialCall {
    fn append(&mut self, delta: CallDelta) -> Result<(), ChatError> {
        if delta.kind.as_deref().is_some_and(|kind| kind != "function") {
            return Err(ChatError::InvalidStream);
        }
        set_once(&mut self.id, delta.id)?;
        if let Some(function) = delta.function {
            set_once(&mut self.name, function.name)?;
            if let Some(arguments) = function.arguments {
                self.arguments.push_str(&arguments);
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<ChatToolCall, ChatError> {
        ChatToolCall::from_arguments(
            self.id.ok_or(ChatError::InvalidStream)?,
            self.name.ok_or(ChatError::InvalidStream)?,
            self.arguments,
        )
    }
}

fn set_once(slot: &mut Option<String>, value: Option<String>) -> Result<(), ChatError> {
    if let Some(value) = value {
        if value.trim().is_empty() || slot.as_ref().is_some_and(|current| *current != value) {
            return Err(ChatError::InvalidStream);
        }
        if slot.is_none() {
            *slot = Some(value);
        }
    }
    Ok(())
}
