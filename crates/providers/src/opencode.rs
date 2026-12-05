//! OpenCode ACP v1 connection and session setup over supervised stdio.

pub mod catalog;
mod lifecycle;
pub mod telemetry;
mod turn;

pub use lifecycle::{OpenCodeAdapter, ToolEvidenceSink, ToolOutcome};
pub use turn::{
    build_session_prompt_bytes, build_session_prompt_request, seal_session_prompt_manifest,
};

use std::{path::Path, process::Command};

use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::time::timeout;

use crate::transport::{
    ProcessFormat, ProcessTransport, TransportError, TransportLimits, WirePayload,
};

const ACP_VERSION: u16 = 1;
const SUPPORTED_RELEASES: &[&str] = &["2.4.2", "2.4.3", "2.4.4"];

#[derive(Debug, Error)]
pub enum OpenCodeError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("OpenCode requires an explicit absolute account HOME")]
    AccountHome,
    #[error("OpenCode requires an explicit absolute UTF-8 workspace directory")]
    Workspace,
    #[error("OpenCode reported an unsupported ACP version")]
    ProtocolVersion,
    #[error("OpenCode reported an unsupported agent identity or release")]
    AgentRelease,
    #[error("OpenCode sent an invalid ACP response")]
    InvalidResponse,
    #[error("OpenCode sent an ACP response for a different request")]
    UnexpectedResponseId,
    #[error("OpenCode ACP request IDs exhausted")]
    RequestIdsExhausted,
    #[error("OpenCode requires provider authentication")]
    AuthenticationRequired,
    #[error("OpenCode rejected the ACP request (code {0})")]
    Rejected(i64),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Initialization {
    pub protocol_version: u16,
    agent_info: AgentInfo,
    #[serde(default)]
    pub auth_methods: Vec<AuthMethod>,
    #[serde(default)]
    pub agent_capabilities: Option<Value>,
}

impl Initialization {
    pub fn release(&self) -> &str {
        &self.agent_info.version
    }
}

#[derive(Deserialize)]
struct AgentInfo {
    name: String,
    version: String,
}

/// Advertised login method. Its presence alone conveys no account status.
#[derive(Deserialize)]
pub struct AuthMethod {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub session_id: String,
    pub config_options: Option<Vec<Value>>,
}

pub struct OpenCodeClient {
    connection: Connection,
    initialization: Initialization,
    workspace: String,
}

impl OpenCodeClient {
    /// Append the ACP subcommand to an authorized OpenCode launch command.
    /// Supply the account's HOME, any approved environment overrides and the
    /// workspace explicitly. The transport clears the inherited environment.
    pub async fn connect(
        mut command: Command,
        limits: TransportLimits,
    ) -> Result<Self, OpenCodeError> {
        if !command
            .get_envs()
            .find(|(name, _)| *name == "HOME")
            .and_then(|(_, home)| home)
            .is_some_and(|home| Path::new(home).is_absolute())
        {
            return Err(OpenCodeError::AccountHome);
        }
        let workspace = command
            .get_current_dir()
            .filter(|path| path.is_absolute())
            .and_then(Path::to_str)
            .ok_or(OpenCodeError::Workspace)?
            .to_owned();
        command.arg("acp");
        let transport = ProcessTransport::spawn(command, ProcessFormat::JsonRpc, limits)?;
        let mut connection = Connection {
            transport: Some(transport),
            next_id: 1,
            limits,
        };
        let initialization: Initialization = connection
            .request(
                "initialize",
                json!({"protocolVersion": ACP_VERSION, "clientCapabilities": {}}),
            )
            .await?;
        if initialization.protocol_version != ACP_VERSION {
            return Err(OpenCodeError::ProtocolVersion);
        }
        if initialization.agent_info.name != "OpenCode"
            || !SUPPORTED_RELEASES.contains(&initialization.release())
        {
            return Err(OpenCodeError::AgentRelease);
        }
        Ok(Self {
            connection,
            initialization,
            workspace,
        })
    }

    pub fn initialization(&self) -> &Initialization {
        &self.initialization
    }

    pub async fn open_session(&mut self) -> Result<Session, OpenCodeError> {
        let session: Session = self
            .connection
            .request(
                "session/new",
                json!({"cwd": self.workspace, "mcpServers": []}),
            )
            .await?;
        if session.session_id.trim().is_empty() {
            self.connection.transport.take();
            return Err(OpenCodeError::InvalidResponse);
        }
        Ok(session)
    }
}

struct Connection {
    transport: Option<ProcessTransport>,
    next_id: u64,
    limits: TransportLimits,
}

impl Connection {
    fn allocate_id(&mut self) -> Result<u64, OpenCodeError> {
        let id = self.next_id;
        self.next_id = id
            .checked_add(1)
            .ok_or(OpenCodeError::RequestIdsExhausted)?;
        Ok(id)
    }

    async fn request<T: serde::de::DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<T, OpenCodeError> {
        let id = self.allocate_id()?;
        // An interrupted exchange drops the process rather than reusing a
        // connection with a partial frame or an unmatched response.
        let mut transport = self.transport.take().ok_or(TransportError::Closed)?;
        let response = timeout(
            self.limits.timeout,
            exchange(&mut transport, id, method, params),
        )
        .await
        .map_err(|_| TransportError::Timeout)??;
        let result = match response {
            Ok(value) => serde_json::from_value(value).map_err(|_| OpenCodeError::InvalidResponse),
            Err(-32000) => Err(OpenCodeError::AuthenticationRequired),
            Err(code) => Err(OpenCodeError::Rejected(code)),
        };
        if !matches!(result, Err(OpenCodeError::InvalidResponse)) {
            self.transport = Some(transport);
        }
        result
    }
}

async fn exchange(
    transport: &mut ProcessTransport,
    id: u64,
    method: &str,
    params: Value,
) -> Result<Result<Value, i64>, OpenCodeError> {
    let (sender, reader) = transport.split();
    sender
        .send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
        .await?;
    loop {
        let frame = reader.receive().await?.ok_or(TransportError::Closed)?;
        let WirePayload::Json(mut message) = frame.payload else {
            return Err(OpenCodeError::InvalidResponse);
        };
        if message.get("method").is_some() {
            if let Some(id) = message.get("id") {
                sender
                    .send(&json!({
                        "jsonrpc": "2.0", "id": id,
                        "error": {"code": -32601, "message": "Method not supported during setup"}
                    }))
                    .await?;
            }
            continue;
        }
        if message.get("id").and_then(Value::as_u64) != Some(id) {
            return Err(OpenCodeError::UnexpectedResponseId);
        }
        // The transport already validated the exclusive result/error envelope.
        if let Some(result) = message.get_mut("result") {
            return Ok(Ok(result.take()));
        }
        return message["error"]["code"]
            .as_i64()
            .map(Err)
            .ok_or(OpenCodeError::InvalidResponse);
    }
}
