//! Sandboxed `shell` builtin tool (todo 2.6).
//!
//! The tool runs a non-login bash (`--noprofile --norc -c <command>`) through
//! the host OS sandbox with a least-privilege [`Scope`] for
//! [`Route::LocalShell`]. The caller's [`ToolContext`] policy and subject
//! authorize the request; `sandbox::run` enforces `Effect::Execute(command)`
//! and the OS-level path confinement. Network stays disabled: egress remains
//! a separate explicit path.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    paths::{PathError, ProjectRoot, relative},
    permissions::Command,
    sandbox::{Route, Scope, run},
    subprocess::{Cancellation, Limits, Outcome, ProcessEvidence},
    tools::{ToolContext, ToolFailure, ToolHandler},
};

/// Maximum shell command length in bytes (the request must be non-empty).
const MAX_COMMAND_BYTES: usize = 8192;
/// Default command timeout: 5 seconds.
const DEFAULT_TIMEOUT_MS: u64 = 5_000;
/// Maximum command timeout: 30 seconds.
const MAX_TIMEOUT_MS: u64 = 30_000;
/// Maximum `stdout_bytes` cap (clamped from the request).
const MAX_STDOUT_BYTES: u64 = 64 * 1024;
/// Maximum `stderr_bytes` cap (clamped from the request).
const MAX_STDERR_BYTES: u64 = 16 * 1024;

/// Validation or confinement failure for the shell tool request.
#[derive(Debug, Error)]
pub(crate) enum ShellError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("the shell command must contain 1 to 8192 bytes")]
    InvalidCommand,
    #[error("cwd must be a project-relative path without traversal or absolute paths")]
    InvalidCwd,
}

/// Request for the `shell` tool. Unknown fields are rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShellRequest {
    command: String,
    #[serde(default)]
    cwd: Option<PathBuf>,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    stdout_bytes: Option<u64>,
    #[serde(default)]
    stderr_bytes: Option<u64>,
}

/// Result of a sandboxed shell invocation.
#[derive(Serialize)]
pub struct ShellResult {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

pub(crate) struct ShellTool(Arc<ProjectRoot>);

impl ShellTool {
    pub(crate) fn new(root: Arc<ProjectRoot>) -> Self {
        Self(root)
    }
}

impl ToolHandler for ShellTool {
    type Request = ShellRequest;
    type Response = ShellResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&[
            "command",
            "cwd",
            "timeout_ms",
            "stdout_bytes",
            "stderr_bytes",
        ])
    }

    fn invoke(
        &self,
        request: ShellRequest,
        context: ToolContext<'_>,
    ) -> Result<ShellResult, ToolFailure> {
        if request.command.is_empty() || request.command.len() > MAX_COMMAND_BYTES {
            return Err(ShellError::InvalidCommand.into());
        }
        // `cwd` is project-relative; the default is the project root.
        let cwd_rel = match request.cwd {
            None => PathBuf::new(),
            Some(cwd) => {
                if cwd.is_absolute() {
                    return Err(ShellError::InvalidCwd.into());
                }
                if cwd == Path::new(".") {
                    PathBuf::new()
                } else {
                    relative(&cwd)?
                }
            }
        };
        // Confinement check for an explicit `cwd`: it must resolve to an
        // existing directory inside the project (exclusions still apply).
        let working_dir = if cwd_rel.as_os_str().is_empty() {
            self.0.path().to_path_buf()
        } else {
            let dir = self.0.path().join(&cwd_rel);
            self.0.check_working_directory(&dir)?;
            dir
        };
        // Least-privilege scope for `Route::LocalShell`: the shell may
        // access the project-relative `cwd` subtree (read and write).
        // Scope paths must be existing project-relative paths, so a proper
        // subdirectory `cwd` yields exactly one scope entry; the default
        // `cwd` (the project root) cannot be expressed because
        // `relative()` rejects `.`.
        let scope_paths = shell_scope_paths(&cwd_rel);
        let scope = Scope {
            route: Route::LocalShell,
            read: scope_paths.clone(),
            write: scope_paths,
            requires_network: false,
        };
        // Clamp the request's limits to the safe maxima.
        let timeout_ms = request
            .timeout_ms
            .unwrap_or(DEFAULT_TIMEOUT_MS)
            .min(MAX_TIMEOUT_MS);
        let stdout_bytes = request
            .stdout_bytes
            .unwrap_or(MAX_STDOUT_BYTES)
            .min(MAX_STDOUT_BYTES) as usize;
        let stderr_bytes = request
            .stderr_bytes
            .unwrap_or(MAX_STDERR_BYTES)
            .min(MAX_STDERR_BYTES) as usize;
        let limits = Limits {
            timeout: Duration::from_millis(timeout_ms),
            stdout_bytes,
            stderr_bytes,
        };
        // Non-login shell: no profile/rc, the command string is the single
        // `-c` argument.
        let command = Command {
            executable: PathBuf::from("/bin/bash"),
            working_dir,
            args: vec![
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                request.command,
            ],
        };
        let cancel = Cancellation::default();
        let evidence = run(
            &command,
            &scope,
            &self.0,
            context.policy,
            context.subject,
            limits,
            &cancel,
        )?;
        Ok(shell_result_from_evidence(&evidence))
    }
}

/// Scope path entries for the shell's working directory. Only a proper
/// project-relative subdirectory `cwd` has an expressible scope path; the
/// project root itself has none.
fn shell_scope_paths(cwd_rel: &Path) -> Vec<PathBuf> {
    if cwd_rel.as_os_str().is_empty() {
        Vec::new()
    } else {
        vec![cwd_rel.to_path_buf()]
    }
}

/// Map [`ProcessEvidence`] into a bounded [`ShellResult`].
fn shell_result_from_evidence(evidence: &ProcessEvidence) -> ShellResult {
    let timed_out = matches!(evidence.outcome, Outcome::TimedOut);
    let truncated = evidence.stdout.truncated() || evidence.stderr.truncated();
    ShellResult {
        exit_code: evidence.exit.as_ref().and_then(|exit| exit.code),
        signal: evidence.exit.as_ref().and_then(|exit| exit.signal),
        stdout: String::from_utf8_lossy(evidence.stdout.content()).into_owned(),
        stderr: String::from_utf8_lossy(evidence.stderr.content()).into_owned(),
        timed_out,
        truncated,
    }
}
