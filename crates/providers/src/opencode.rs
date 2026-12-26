//! OpenCode ACP v1 connection and session setup over supervised stdio.

pub mod catalog;
mod lifecycle;
pub mod telemetry;
mod turn;

pub use lifecycle::{OpenCodeAdapter, ToolEvidenceSink, ToolOutcome};
pub use turn::{
    build_session_prompt_bytes, build_session_prompt_request, seal_session_prompt_manifest,
};

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};

use arma_runtime::{
    paths::ProjectRoot,
    permissions::{self, PermissionPolicy, Subject},
    sandbox::{
        self, NativeAgentKind, NativeAgentLaunch, NativeContainment, NativeWorkspaceAccess,
        SandboxError,
    },
};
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
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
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

/// Launch parameters for a host-sandboxed OpenCode ACP subprocess.
pub struct OpenCodeConfinedLaunch<'a> {
    pub executable: &'a Path,
    pub extra_args: &'a [String],
    pub account_home: &'a Path,
    pub workspace_access: NativeWorkspaceAccess,
    pub requires_network: bool,
    pub extra_env: &'a [(&'a str, &'a OsStr)],
    pub limits: TransportLimits,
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
    account_home: PathBuf,
    containment: Option<NativeContainment>,
}

impl OpenCodeClient {
    /// Build the exact command authorized in `Grants::execute` for
    /// [`Self::connect_confined`].
    pub fn launch_command(
        executable: &Path,
        workspace: &Path,
        extra_args: &[String],
    ) -> permissions::Command {
        let mut args = extra_args.to_vec();
        args.push("acp".into());
        permissions::Command {
            executable: executable.to_path_buf(),
            working_dir: workspace.to_path_buf(),
            args,
        }
    }

    /// Append the ACP subcommand to an authorized OpenCode launch command.
    /// Supply the account's HOME, any approved environment overrides and the
    /// workspace explicitly. The transport clears the inherited environment.
    pub async fn connect(
        mut command: Command,
        limits: TransportLimits,
    ) -> Result<Self, OpenCodeError> {
        let account_home = command
            .get_envs()
            .find(|(name, _)| *name == "HOME")
            .and_then(|(_, home)| home)
            .map(PathBuf::from)
            .filter(|home| home.is_absolute())
            .ok_or(OpenCodeError::AccountHome)?;
        let workspace = command
            .get_current_dir()
            .filter(|path| path.is_absolute())
            .and_then(Path::to_str)
            .ok_or(OpenCodeError::Workspace)?
            .to_owned();
        command.arg("acp");
        let transport = ProcessTransport::spawn(command, ProcessFormat::JsonRpc, limits)?;
        Self::initialize_transport(transport, limits, workspace, account_home, None).await
    }

    /// Launch OpenCode ACP strictly inside Arma's verified host OS sandbox,
    /// enforcing workspace isolation, disjoint `HOME`, optional scoped network
    /// egress, and unforgeable [`NativeContainment`] proof.
    pub async fn connect_confined(
        launch: &OpenCodeConfinedLaunch<'_>,
        root: &ProjectRoot,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<Self, OpenCodeError> {
        if !launch.account_home.is_absolute() {
            return Err(OpenCodeError::AccountHome);
        }
        let workspace = root
            .path()
            .to_str()
            .ok_or(OpenCodeError::Workspace)?
            .to_owned();
        let command = Self::launch_command(launch.executable, root.path(), launch.extra_args);
        let launched = sandbox::spawn_native_agent(
            &NativeAgentLaunch {
                agent: NativeAgentKind::OpenCode,
                command: &command,
                account_home: launch.account_home,
                workspace_access: launch.workspace_access,
                requires_network: launch.requires_network,
                extra_env: launch.extra_env,
            },
            root,
            policy,
            subject,
        )?;
        let account_home = launched.containment.account_home().to_path_buf();
        let transport = ProcessTransport::from_piped(
            launched.process,
            launched.stdin,
            launched.stdout,
            ProcessFormat::JsonRpc,
            launch.limits,
        )?;
        Self::initialize_transport(
            transport,
            launch.limits,
            workspace,
            account_home,
            Some(launched.containment),
        )
        .await
    }

    async fn initialize_transport(
        transport: ProcessTransport,
        limits: TransportLimits,
        workspace: String,
        account_home: PathBuf,
        containment: Option<NativeContainment>,
    ) -> Result<Self, OpenCodeError> {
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
            account_home,
            containment,
        })
    }

    pub fn initialization(&self) -> &Initialization {
        &self.initialization
    }

    pub fn workspace(&self) -> &str {
        &self.workspace
    }

    pub fn account_home(&self) -> &Path {
        &self.account_home
    }

    pub fn containment(&self) -> Option<&NativeContainment> {
        self.containment.as_ref()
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
