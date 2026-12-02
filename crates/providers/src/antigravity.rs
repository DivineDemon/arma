//! Account-scoped Antigravity headless startup and NDJSON transport.

use std::{
    path::Path,
    process::{Command, Stdio},
};

use arma_domain::ProviderAccountId;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use tokio::{io::AsyncReadExt, time::timeout};

use crate::transport::{
    ProcessFormat, ProcessTransport, TransportError, TransportLimits, WirePayload,
};

const SUPPORTED_VERSION: &str = "1.5.20";

#[derive(Debug, Error)]
pub enum AntigravityError {
    #[error("Antigravity requires absolute executable, account home and workspace paths")]
    InvalidPaths,
    #[error("Antigravity CLI version probe failed")]
    VersionProbe,
    #[error("unsupported Antigravity CLI release; expected 1.5.20")]
    UnsupportedVersion,
    #[error(
        "Antigravity sign-in failed or timed out; open agy interactively with the same account home, sign in, and reconnect"
    )]
    AuthenticationRequired,
    #[error("Antigravity failed to initialize its headless stream")]
    Initialization,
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
        if ![executable, account_home, workspace]
            .into_iter()
            .all(Path::is_absolute)
        {
            return Err(AntigravityError::InvalidPaths);
        }
        let command = || {
            let mut command = Command::new(executable);
            command
                .current_dir(workspace)
                .env_clear()
                .env("HOME", account_home)
                .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true");
            command
        };
        probe_version(command(), limits).await?;
        let mut launch = command();
        launch.args([
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--print-timeout",
            &format!("{}ms", limits.timeout.as_millis().max(1)),
            "--settings",
            r#"{"useG1Credits":false}"#,
        ]);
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
        Ok(Self {
            account,
            initialization,
            transport,
        })
    }

    /// Return the initialized stream for an authorized caller. The session's
    /// effective permissions and spending controls must be verified before use.
    pub fn into_transport(self) -> ProcessTransport {
        self.transport
    }
}

async fn probe_version(
    mut command: Command,
    limits: TransportLimits,
) -> Result<(), AntigravityError> {
    command
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = tokio::process::Command::from(command)
        .kill_on_drop(true)
        .spawn()
        .map_err(TransportError::from)?;
    let mut output = child
        .stdout
        .take()
        .ok_or(AntigravityError::VersionProbe)?
        .take(65);
    let mut bytes = Vec::new();
    timeout(limits.timeout, async {
        output
            .read_to_end(&mut bytes)
            .await
            .map_err(TransportError::from)?;
        if bytes.len() == 65 || !child.wait().await.map_err(TransportError::from)?.success() {
            return Err(AntigravityError::VersionProbe);
        }
        Ok(())
    })
    .await
    .map_err(|_| TransportError::Timeout)??;
    if str::from_utf8(&bytes).map(str::trim) != Ok(SUPPORTED_VERSION) {
        return Err(AntigravityError::UnsupportedVersion);
    }
    Ok(())
}

fn read_initialization(message: Value) -> Result<Initialization, AntigravityError> {
    match message["event"].as_str() {
        Some("init") => {
            let initialization: Initialization =
                serde_json::from_value(message).map_err(|_| AntigravityError::Initialization)?;
            if initialization.conversation_id.trim().is_empty()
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
