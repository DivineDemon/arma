//! Codex app-server connection over its documented JSON-RPC dialect on stdio.

pub mod auth;
pub mod catalog;
mod lifecycle;
pub mod profile;
mod telemetry;
mod turn;

pub use lifecycle::CodexAdapter;
pub use turn::{build_turn_start_params, build_turn_start_request, seal_turn_start_manifest};

use std::{
    collections::{HashSet, VecDeque},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::time::timeout;

use crate::{
    registry::ProtocolVersion,
    transport::{
        FrameReader, ProcessFormat, ProcessTransport, TransportError, TransportLimits, WirePayload,
    },
};

const MAX_PENDING: usize = 32;
const MAX_BUFFERED_MESSAGES: usize = 16;

#[derive(Debug, Error)]
pub enum CodexError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Sandbox(#[from] arma_runtime::sandbox::SandboxError),
    #[error("Codex app-server connection is closed")]
    Closed,
    #[error("invalid Codex app-server message")]
    InvalidMessage,
    #[error("invalid Codex initialize result")]
    InvalidInitializeResult,
    #[error("Codex initialize failed with RPC error code {0}")]
    InitializeRejected(i64),
    #[error("unsupported Codex app-server release {0}")]
    IncompatibleVersion(String),
    #[error("unexpected Codex response ID")]
    UnexpectedResponse,
    #[error("unexpected Codex message during initialization")]
    UnexpectedStartupMessage,
    #[error("too many outstanding Codex requests")]
    PendingLimit,
    #[error("Codex request IDs exhausted")]
    RequestIdOverflow,
    #[error("Codex app-server reported a different account home")]
    AccountHomeMismatch,
    #[error("Codex app-server RPC failed with code {0}")]
    RpcRejected(i64),
    #[error("Codex account changed during the rate-limit read")]
    RateLimitAccountChanged,
    #[error("Codex request requires an idle connection")]
    RequestsPending,
    #[error("too many buffered Codex messages")]
    BufferLimit,
    #[error("invalid Codex request method")]
    InvalidMethod,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ServerRequestId {
    Number(i64),
    String(String),
}

/// RPC data can contain account or workspace information. Keep it out of
/// diagnostic logs and redact it before storing it as evidence.
#[derive(Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

pub enum CodexMessage {
    Response {
        /// Correlation ID returned by send_request on this connection.
        id: i64,
        result: Result<Value, RpcError>,
    },
    Notification {
        method: String,
        params: Option<Value>,
    },
    ServerRequest {
        id: ServerRequestId,
        method: String,
        params: Option<Value>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeResponse {
    user_agent: String,
    #[serde(rename = "codexHome")]
    codex_home: PathBuf,
    #[serde(rename = "platformFamily")]
    _platform_family: String,
    #[serde(rename = "platformOs")]
    _platform_os: String,
}

pub struct CodexConnection {
    rate_limits: telemetry::RateLimits,
    transport: Option<ProcessTransport>,
    containment: Option<arma_runtime::sandbox::NativeContainment>,
    protocol: ProtocolVersion,
    last_id: i64,
    pending: HashSet<i64>,
    buffered_messages: VecDeque<CodexMessage>,
    timeout: Duration,
}

impl CodexConnection {
    /// Start an authorized, account-scoped Codex command. The caller configures
    /// its executable, working directory and environment. This appends the
    /// app-server subcommand and completes initialization before returning.
    pub async fn connect(
        command: Command,
        limits: TransportLimits,
        accepted: &[ProtocolVersion],
    ) -> Result<Self, CodexError> {
        Self::connect_with_home(command, limits, accepted, None).await
    }

    async fn connect_with_home(
        mut command: Command,
        limits: TransportLimits,
        accepted: &[ProtocolVersion],
        expected_home: Option<&Path>,
    ) -> Result<Self, CodexError> {
        command.args(["app-server", "--listen", "stdio://"]);
        let transport = ProcessTransport::spawn(command, ProcessFormat::JsonLines, limits)?;
        Self::connect_transport(transport, limits, accepted, expected_home, None).await
    }

    pub(super) async fn connect_transport(
        mut transport: ProcessTransport,
        limits: TransportLimits,
        accepted: &[ProtocolVersion],
        expected_home: Option<&Path>,
        containment: Option<arma_runtime::sandbox::NativeContainment>,
    ) -> Result<Self, CodexError> {
        let (protocol, buffered_messages) = timeout(
            limits.timeout,
            initialize(&mut transport, accepted, expected_home, limits.timeout),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;
        Ok(Self {
            transport: Some(transport),
            containment,
            rate_limits: telemetry::RateLimits::default(),
            protocol,
            last_id: 1,
            pending: HashSet::new(),
            buffered_messages,
            timeout: limits.timeout,
        })
    }

    pub fn protocol(&self) -> &ProtocolVersion {
        &self.protocol
    }

    /// Runtime-minted OS containment proof when launched via
    /// [`auth::CodexAccountConnection::connect_confined`].
    pub fn containment(&self) -> Option<&arma_runtime::sandbox::NativeContainment> {
        self.containment.as_ref()
    }

    /// Submit a request without waiting for its response. A caller can pipeline
    /// requests and route out-of-order replies using their connection-local IDs.
    pub async fn send_request(&mut self, method: &str, params: Value) -> Result<i64, CodexError> {
        if method.is_empty() || matches!(method, "initialize" | "initialized") {
            return Err(CodexError::InvalidMethod);
        }
        if self.pending.len() == MAX_PENDING {
            return Err(CodexError::PendingLimit);
        }
        let id = self
            .last_id
            .checked_add(1)
            .ok_or(CodexError::RequestIdOverflow)?;
        // Own the process across I/O. Cancellation or a wire error drops the
        // transport so an ambiguous write or partial read cannot be retried.
        let mut transport = self.transport.take().ok_or(CodexError::Closed)?;
        let (sender, _) = transport.split();
        let mut request = json!({"id": id, "method": method});
        if !params.is_null() {
            request["params"] = params;
        }
        sender.send(&request).await?;
        self.last_id = id;
        self.pending.insert(id);
        self.transport = Some(transport);
        Ok(id)
    }

    /// Read the next message. EOF, malformed frames, and unsolicited or
    /// duplicate replies invalidate the connection and every outstanding ID.
    /// Restart by connecting a new process and reconciling any previous work.
    pub async fn receive(&mut self) -> Result<CodexMessage, CodexError> {
        self.receive_with_timeout(self.timeout).await
    }

    /// Override the frame-read timeout for a bounded wait such as user sign-in.
    /// A timed-out or canceled read invalidates the connection.
    pub async fn receive_with_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<CodexMessage, CodexError> {
        if self.transport.is_none() {
            return Err(CodexError::Closed);
        }
        match self.buffered_messages.pop_front() {
            Some(message) => Ok(message),
            None => self.receive_wire(timeout).await,
        }
    }

    async fn receive_wire(&mut self, timeout: Duration) -> Result<CodexMessage, CodexError> {
        let mut transport = self.transport.take().ok_or(CodexError::Closed)?;
        let message = receive(transport.split().1, timeout).await?;
        self.correlate(&message)?;
        self.transport = Some(transport);
        Ok(message)
    }

    fn correlate(&mut self, message: &CodexMessage) -> Result<(), CodexError> {
        self.rate_limits.observe(message);
        if let CodexMessage::Response { id, .. } = message
            && !self.pending.remove(id)
        {
            return Err(CodexError::UnexpectedResponse);
        }
        Ok(())
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, CodexError> {
        if self.transport.is_none() {
            return Err(CodexError::Closed);
        }
        if !self.pending.is_empty() {
            return Err(CodexError::RequestsPending);
        }
        let deadline = self.timeout;
        match timeout(deadline, self.call_until_response(method, params)).await {
            Ok(result) => result,
            Err(_) => {
                self.transport = None;
                Err(TransportError::Timeout.into())
            }
        }
    }

    async fn call_until_response(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<Value, CodexError> {
        self.send_request(method, params).await?;
        loop {
            match self.receive_wire(self.timeout).await? {
                CodexMessage::Response { result, .. } => {
                    return result.map_err(|error| CodexError::RpcRejected(error.code));
                }
                message if self.buffered_messages.len() < MAX_BUFFERED_MESSAGES => {
                    self.buffered_messages.push_back(message);
                }
                _ => {
                    self.transport = None;
                    return Err(CodexError::BufferLimit);
                }
            }
        }
    }
}

async fn initialize(
    transport: &mut ProcessTransport,
    accepted: &[ProtocolVersion],
    expected_home: Option<&Path>,
    timeout: Duration,
) -> Result<(ProtocolVersion, VecDeque<CodexMessage>), CodexError> {
    let (sender, _) = transport.split();
    sender
        .send(&json!({
            "id": 1,
            "method": "initialize",
            "params": {"clientInfo": {"name": "arma", "version": env!("CARGO_PKG_VERSION")}}
        }))
        .await?;

    let mut notifications = VecDeque::new();
    let result = loop {
        match receive(transport.split().1, timeout).await? {
            CodexMessage::Response { id: 1, result } => break result,
            CodexMessage::Response { .. } => return Err(CodexError::UnexpectedResponse),
            message @ CodexMessage::Notification { .. }
                if notifications.len() < MAX_BUFFERED_MESSAGES =>
            {
                notifications.push_back(message);
            }
            _ => return Err(CodexError::UnexpectedStartupMessage),
        }
    };
    let response: InitializeResponse =
        serde_json::from_value(result.map_err(|error| CodexError::InitializeRejected(error.code))?)
            .map_err(|_| CodexError::InvalidInitializeResult)?;

    if expected_home.is_some_and(|home| home != response.codex_home) {
        return Err(CodexError::AccountHomeMismatch);
    }

    // Codex has no separate wire-version field in InitializeResponse. Use the
    // observed server release to select an explicitly supported schema.
    let version = response
        .user_agent
        .split_ascii_whitespace()
        .next()
        .and_then(|product| product.strip_prefix("arma/"))
        .filter(|version| {
            !version.is_empty()
                && version.len() <= 64
                && version.as_bytes()[0].is_ascii_digit()
                && version
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".-+".contains(&byte))
        })
        .ok_or(CodexError::InvalidInitializeResult)?;
    let protocol = ProtocolVersion(version.into());
    if !accepted.contains(&protocol) {
        return Err(CodexError::IncompatibleVersion(protocol.0));
    }

    let (sender, _) = transport.split();
    sender.send(&json!({"method": "initialized"})).await?;
    Ok((protocol, notifications))
}

async fn receive(
    receiver: &mut FrameReader,
    timeout: Duration,
) -> Result<CodexMessage, CodexError> {
    let frame = receiver
        .receive_with_timeout(timeout)
        .await?
        .ok_or(CodexError::Closed)?;
    let WirePayload::Json(Value::Object(mut message)) = frame.payload else {
        return Err(CodexError::InvalidMessage);
    };
    // Codex omits the JSON-RPC version header. If present, validate it.
    if let Some(version) = message.remove("jsonrpc")
        && version.as_str() != Some("2.0")
    {
        return Err(CodexError::InvalidMessage);
    }
    let id = message.remove("id");
    let result = message.remove("result");
    let error = message.remove("error");
    match (message.remove("method"), id, result, error) {
        (Some(Value::String(method)), id, None, None) if !method.is_empty() => {
            let params = message.remove("params");
            match id {
                None => Ok(CodexMessage::Notification { method, params }),
                Some(id) => Ok(CodexMessage::ServerRequest {
                    id: serde_json::from_value(id).map_err(|_| CodexError::InvalidMessage)?,
                    method,
                    params,
                }),
            }
        }
        (None, Some(id), Some(result), None) => Ok(CodexMessage::Response {
            id: id.as_i64().ok_or(CodexError::InvalidMessage)?,
            result: Ok(result),
        }),
        (None, Some(id), None, Some(error)) => Ok(CodexMessage::Response {
            id: id.as_i64().ok_or(CodexError::InvalidMessage)?,
            result: Err(serde_json::from_value(error).map_err(|_| CodexError::InvalidMessage)?),
        }),
        _ => Err(CodexError::InvalidMessage),
    }
}
