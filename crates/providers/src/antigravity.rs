//! Account-scoped Antigravity headless startup and NDJSON transport.

use std::{path::Path, process::Command, time::Duration};

use arma_domain::{NativeSessionRef, ProviderAccountId, ProviderId};
use arma_runtime::subprocess::PipedProcess;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use tokio::{
    io::AsyncReadExt,
    process::ChildStdout,
    time::{sleep, timeout},
};

use crate::transport::{
    ProcessFormat, ProcessTransport, TransportError, TransportLimits, WirePayload,
};

mod catalog;
mod telemetry;
mod turn;
pub use catalog::{AntigravityCatalog, CatalogError, ModelEffort};
pub use telemetry::{
    QuotaGroup, QuotaSnapshot, QuotaWindow, SessionTokenUsage, UsageQueryError, read_usage,
};
pub use turn::{
    AntigravityTurnSession, NativeExecutionEvidence, StepUpdate, TurnError, TurnResult, TurnStatus,
    seal_user_event_manifest,
};

const PROVIDER: &str = "antigravity";
const NO_CREDITS: &str = r#"{"useG1Credits":false}"#;
// Apply these per invocation so the user's saved settings are untouched.
const EXECUTION_SETTINGS: &str = r#"{"useG1Credits":false,"toolPermission":"strict","allowNonWorkspaceAccess":false,"agentMode":""}"#;
const SUPPORTED_VERSIONS: &[&str] = &["1.5.20", "1.5.22"];

#[derive(Debug, Error)]
pub enum AntigravityError {
    #[error("Antigravity requires absolute executable, account home and workspace paths")]
    InvalidPaths,
    #[error("Antigravity CLI version probe failed")]
    VersionProbe,
    #[error("unsupported Antigravity CLI release; expected 1.5.20 or 1.5.22")]
    UnsupportedVersion,
    #[error(
        "Antigravity sign-in failed or timed out; open agy interactively with the same account home, sign in, and reconnect"
    )]
    AuthenticationRequired,
    #[error("Antigravity failed to initialize its headless stream")]
    Initialization,
    #[error("Antigravity reported a different workspace")]
    WorkspaceMismatch,
    #[error("Antigravity did not confirm the strict permission preset")]
    PermissionMismatch,
    #[error("Antigravity session handoff required because native continuity could not be verified")]
    HandoffRequired,
    #[error(transparent)]
    Transport(#[from] TransportError),
}

#[derive(Deserialize)]
pub struct Initialization {
    pub conversation_id: String,
    pub init: SessionInfo,
}

#[derive(Deserialize)]
pub struct SessionInfo {
    pub cwd: String,
    pub tools: Vec<String>,
    pub permission_mode: String,
}

/// The CLI confirmed startup using the selected local profile. It does not
/// report a verified upstream account identifier, route entitlement or budget.
pub struct AntigravityConnection {
    pub account: ProviderAccountId,
    pub initialization: Initialization,
    native: NativeSessionRef,
    workspace: std::path::PathBuf,
    transport: ProcessTransport,
}

impl AntigravityConnection {
    /// Probe the authorized executable and open a stream without sending a prompt.
    /// Use a dedicated account home and an authorized workspace.
    pub async fn connect(
        account: ProviderAccountId,
        executable: &Path,
        account_home: &Path,
        workspace: &Path,
        limits: TransportLimits,
    ) -> Result<Self, AntigravityError> {
        Self::start(account, executable, account_home, workspace, limits, None).await
    }

    /// Reattach to an explicit conversation using its original account and
    /// workspace. A rejected or mismatched attachment requires handoff.
    pub async fn resume(
        account: ProviderAccountId,
        executable: &Path,
        account_home: &Path,
        workspace: &Path,
        limits: TransportLimits,
        reference: &NativeSessionRef,
    ) -> Result<Self, AntigravityError> {
        if reference.provider_id.0 != PROVIDER
            || reference.account_id != account
            || !valid_conversation_id(&reference.native_id)
        {
            return Err(AntigravityError::HandoffRequired);
        }
        match Self::start(
            account,
            executable,
            account_home,
            workspace,
            limits,
            Some(&reference.native_id),
        )
        .await
        {
            Err(
                AntigravityError::Initialization
                | AntigravityError::WorkspaceMismatch
                | AntigravityError::UnsupportedVersion,
            ) => Err(AntigravityError::HandoffRequired),
            result => result,
        }
    }

    async fn start(
        account: ProviderAccountId,
        executable: &Path,
        account_home: &Path,
        workspace: &Path,
        limits: TransportLimits,
        conversation: Option<&str>,
    ) -> Result<Self, AntigravityError> {
        let mut launch = account_command(executable, account_home, workspace)?;
        let workspace = workspace.canonicalize().map_err(TransportError::from)?;
        launch.current_dir(&workspace);
        probe_version(
            account_command(executable, account_home, &workspace)?,
            limits,
        )
        .await?;
        launch.args([
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--print-timeout",
            &format!("{}ms", limits.timeout.as_millis().max(1)),
            "--sandbox",
            "--settings",
            EXECUTION_SETTINGS,
        ]);
        if let Some(id) = conversation {
            launch.args(["--conversation", id]);
        }
        let mut transport = ProcessTransport::spawn(launch, ProcessFormat::JsonLines, limits)?;
        let frame = transport
            .split()
            .1
            .receive()
            .await?
            .ok_or(AntigravityError::Initialization)?;
        let WirePayload::Json(message) = frame.payload else {
            return Err(AntigravityError::Initialization);
        };
        let initialization = read_initialization(message)?;
        if conversation.is_some_and(|id| id != initialization.conversation_id) {
            return Err(AntigravityError::HandoffRequired);
        }
        if Path::new(&initialization.init.cwd)
            .canonicalize()
            .ok()
            .as_ref()
            != Some(&workspace)
        {
            return Err(AntigravityError::WorkspaceMismatch);
        }
        if initialization.init.permission_mode != "strict" {
            return Err(AntigravityError::PermissionMismatch);
        }
        let native = NativeSessionRef {
            provider_id: ProviderId(PROVIDER.into()),
            account_id: account,
            native_id: initialization.conversation_id.clone(),
        };
        Ok(Self {
            account,
            initialization,
            native,
            workspace,
            transport,
        })
    }

    pub fn native_session(&self) -> &NativeSessionRef {
        &self.native
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Use the managed turn driver with this verified startup attachment.
    pub fn into_turn_session(self) -> AntigravityTurnSession {
        AntigravityTurnSession::new(self.native, self.workspace, self.transport)
    }

    /// Close a startup-only probe without opening a prompt-writing path.
    pub async fn finish_probe(mut self) -> Result<(), AntigravityError> {
        let (sender, receiver) = self.transport.split();
        sender.close_input();
        if receiver.receive().await?.is_some() {
            return Err(AntigravityError::Initialization);
        }
        Ok(())
    }
}

fn valid_conversation_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && !id.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

fn account_command(
    executable: &Path,
    account_home: &Path,
    workspace: &Path,
) -> Result<Command, AntigravityError> {
    if ![executable, account_home, workspace]
        .into_iter()
        .all(Path::is_absolute)
    {
        return Err(AntigravityError::InvalidPaths);
    }
    let mut command = Command::new(executable);
    command
        .current_dir(workspace)
        .env_clear()
        .env("HOME", account_home)
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true");
    Ok(command)
}

async fn probe_version(
    mut command: Command,
    limits: TransportLimits,
) -> Result<(), AntigravityError> {
    command.arg("--version");
    let (success, bytes) = read_command(command, limits.timeout, 64)
        .await
        .map_err(|error| match error {
            TransportError::FrameLimit => AntigravityError::VersionProbe,
            _ => error.into(),
        })?;
    if !success {
        return Err(AntigravityError::VersionProbe);
    }
    if !str::from_utf8(&bytes).is_ok_and(|version| SUPPORTED_VERSIONS.contains(&version.trim())) {
        return Err(AntigravityError::UnsupportedVersion);
    }
    Ok(())
}

async fn read_command(
    command: Command,
    deadline: Duration,
    max_bytes: usize,
) -> Result<(bool, Vec<u8>), TransportError> {
    let (mut process, input, output) = PipedProcess::spawn(command)?;
    drop(input);
    let mut output = ChildStdout::from_std(output)?.take((max_bytes as u64).saturating_add(1));
    let mut bytes = Vec::new();
    timeout(deadline, async {
        output.read_to_end(&mut bytes).await?;
        if bytes.len() > max_bytes {
            return Err(TransportError::FrameLimit);
        }
        while !process.leader_exited()? {
            sleep(Duration::from_millis(10)).await;
        }
        Ok((process.terminate()?.code == Some(0), bytes))
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

fn read_initialization(message: Value) -> Result<Initialization, AntigravityError> {
    match message["event"].as_str() {
        Some("init") => {
            let initialization: Initialization =
                serde_json::from_value(message).map_err(|_| AntigravityError::Initialization)?;
            if !valid_conversation_id(&initialization.conversation_id)
                || !Path::new(&initialization.init.cwd).is_absolute()
                || initialization.init.permission_mode.trim().is_empty()
            {
                return Err(AntigravityError::Initialization);
            }
            Ok(initialization)
        }
        Some("result")
            if message["result"]["status"] == "ERROR"
                && message["result"]["error"] == "authentication failed or timed out" =>
        {
            Err(AntigravityError::AuthenticationRequired)
        }
        _ => Err(AntigravityError::Initialization),
    }
}
