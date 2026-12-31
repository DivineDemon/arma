//! Account-scoped Antigravity headless startup and NDJSON transport.

use std::{ffi::OsStr, path::Path, process::Command, time::Duration};

use arma_domain::{NativeSessionRef, ProviderAccountId, ProviderId};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{self, PermissionPolicy, Subject},
    sandbox::{
        self, NativeAgentKind, NativeAgentLaunch, NativeContainment, NativeWorkspaceAccess,
        SandboxError,
    },
    subprocess::PipedProcess,
};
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
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
}

/// Launch parameters for a host-sandboxed Antigravity CLI session.
pub struct AntigravityConfinedLaunch<'a> {
    pub account: ProviderAccountId,
    pub executable: &'a Path,
    pub account_home: &'a Path,
    pub workspace_access: NativeWorkspaceAccess,
    pub requires_network: bool,
    pub extra_env: &'a [(&'a str, &'a OsStr)],
    pub limits: TransportLimits,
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
    account_home: std::path::PathBuf,
    transport: ProcessTransport,
    containment: Option<NativeContainment>,
    workspace_access: NativeWorkspaceAccess,
}

impl AntigravityConnection {
    /// Build the exact `--version` probe command authorized in `Grants::execute`
    /// for [`Self::connect_confined`] and [`Self::resume_confined`].
    pub fn version_command(executable: &Path, workspace: &Path) -> permissions::Command {
        permissions::Command {
            executable: executable.to_path_buf(),
            working_dir: workspace.to_path_buf(),
            args: vec!["--version".into()],
        }
    }

    /// Build the exact headless `stream-json` command authorized in
    /// `Grants::execute` for [`Self::connect_confined`] and
    /// [`Self::resume_confined`].
    pub fn session_command(
        executable: &Path,
        workspace: &Path,
        limits: TransportLimits,
        conversation: Option<&str>,
    ) -> permissions::Command {
        let mut args = vec![
            "--input-format".into(),
            "stream-json".into(),
            "--output-format".into(),
            "stream-json".into(),
            "--print-timeout".into(),
            format!("{}ms", limits.timeout.as_millis().max(1)),
            "--sandbox".into(),
            "--settings".into(),
            EXECUTION_SETTINGS.into(),
        ];
        if let Some(id) = conversation {
            args.push("--conversation".into());
            args.push(id.into());
        }
        permissions::Command {
            executable: executable.to_path_buf(),
            working_dir: workspace.to_path_buf(),
            args,
        }
    }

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

    /// Launch both the `--version` probe and the headless `stream-json` session
    /// strictly inside Arma's verified host OS sandbox, carrying an unforgeable
    /// [`NativeContainment`] proof into [`AntigravityTurnSession`].
    pub async fn connect_confined(
        launch: &AntigravityConfinedLaunch<'_>,
        root: &ProjectRoot,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<Self, AntigravityError> {
        Self::start_confined(launch, root, policy, subject, None).await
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

    /// Reattach to an explicit conversation strictly inside Arma's verified host
    /// OS sandbox.
    pub async fn resume_confined(
        launch: &AntigravityConfinedLaunch<'_>,
        root: &ProjectRoot,
        policy: &PermissionPolicy,
        subject: Subject,
        reference: &NativeSessionRef,
    ) -> Result<Self, AntigravityError> {
        if reference.provider_id.0 != PROVIDER
            || reference.account_id != launch.account
            || !valid_conversation_id(&reference.native_id)
        {
            return Err(AntigravityError::HandoffRequired);
        }
        match Self::start_confined(launch, root, policy, subject, Some(&reference.native_id)).await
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
        let resolved_home = account_home
            .canonicalize()
            .unwrap_or_else(|_| account_home.to_path_buf());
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
        let transport = ProcessTransport::spawn(launch, ProcessFormat::JsonLines, limits)?;
        Self::finish_startup(
            account,
            workspace,
            resolved_home,
            transport,
            conversation,
            None,
            NativeWorkspaceAccess::ReadOnly,
        )
        .await
    }

    async fn start_confined(
        launch: &AntigravityConfinedLaunch<'_>,
        root: &ProjectRoot,
        policy: &PermissionPolicy,
        subject: Subject,
        conversation: Option<&str>,
    ) -> Result<Self, AntigravityError> {
        if ![launch.executable, launch.account_home, root.path()]
            .into_iter()
            .all(Path::is_absolute)
        {
            return Err(AntigravityError::InvalidPaths);
        }
        let workspace = root.path().to_path_buf();
        probe_version_confined(launch, root, policy, subject).await?;
        let command =
            Self::session_command(launch.executable, &workspace, launch.limits, conversation);
        let launched = sandbox::spawn_native_agent(
            &NativeAgentLaunch {
                agent: NativeAgentKind::Antigravity,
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
            ProcessFormat::JsonLines,
            launch.limits,
        )?;
        Self::finish_startup(
            launch.account,
            workspace,
            account_home,
            transport,
            conversation,
            Some(launched.containment),
            launch.workspace_access,
        )
        .await
    }

    async fn finish_startup(
        account: ProviderAccountId,
        workspace: std::path::PathBuf,
        account_home: std::path::PathBuf,
        mut transport: ProcessTransport,
        conversation: Option<&str>,
        containment: Option<NativeContainment>,
        workspace_access: NativeWorkspaceAccess,
    ) -> Result<Self, AntigravityError> {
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
            account_home,
            workspace_access,
            transport,
            containment,
        })
    }

    pub fn native_session(&self) -> &NativeSessionRef {
        &self.native
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn account_home(&self) -> &Path {
        &self.account_home
    }

    pub fn containment(&self) -> Option<&NativeContainment> {
        self.containment.as_ref()
    }

    /// Use the managed turn driver with this verified startup attachment.
    pub fn into_turn_session(self) -> AntigravityTurnSession {
        AntigravityTurnSession::new(
            self.native,
            self.workspace,
            self.account_home,
            self.transport,
            self.containment,
            self.workspace_access,
        )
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
    check_version_output(success, &bytes)
}

async fn probe_version_confined(
    launch: &AntigravityConfinedLaunch<'_>,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
) -> Result<(), AntigravityError> {
    let command = AntigravityConnection::version_command(launch.executable, root.path());
    // Version probing never needs workspace write access or network access.
    let launched = sandbox::spawn_native_agent(
        &NativeAgentLaunch {
            agent: NativeAgentKind::Antigravity,
            command: &command,
            account_home: launch.account_home,
            workspace_access: NativeWorkspaceAccess::ReadOnly,
            requires_network: false,
            extra_env: launch.extra_env,
        },
        root,
        policy,
        subject,
    )?;
    let (success, bytes) = read_piped_command(
        launched.process,
        launched.stdin,
        launched.stdout,
        launch.limits.timeout,
        64,
    )
    .await
    .map_err(|error| match error {
        TransportError::FrameLimit => AntigravityError::VersionProbe,
        _ => error.into(),
    })?;
    check_version_output(success, &bytes)
}

fn check_version_output(success: bool, bytes: &[u8]) -> Result<(), AntigravityError> {
    if !success {
        return Err(AntigravityError::VersionProbe);
    }
    if !str::from_utf8(bytes).is_ok_and(|version| SUPPORTED_VERSIONS.contains(&version.trim())) {
        return Err(AntigravityError::UnsupportedVersion);
    }
    Ok(())
}

async fn read_command(
    command: Command,
    deadline: Duration,
    max_bytes: usize,
) -> Result<(bool, Vec<u8>), TransportError> {
    let (process, input, output) = PipedProcess::spawn(command)?;
    read_piped_command(process, input, output, deadline, max_bytes).await
}

async fn read_piped_command(
    mut process: PipedProcess,
    input: std::process::ChildStdin,
    output: std::process::ChildStdout,
    deadline: Duration,
    max_bytes: usize,
) -> Result<(bool, Vec<u8>), TransportError> {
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
