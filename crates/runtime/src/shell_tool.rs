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
        // `cwd` is project-relative; the default (and `.`) is the root.
        let cwd_rel = normalize_shell_cwd(request.cwd.as_deref())?;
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
        // access exactly its working-directory subtree (read and write).
        // Both the project root and a proper subdirectory yield exactly
        // one scope entry; the root entry is the explicit empty-path
        // marker that `sandbox::run_internal` resolves to `root.path()`
        // (the same absolute root `ResolvedScope` the native-agent path
        // constructs directly).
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

/// Normalize a caller-supplied shell `cwd` into its project-relative form.
///
/// `None` (the default cwd) and an explicit `.` both denote the project root
/// and normalize to the empty path. Absolute paths and traversal components
/// are rejected; every other input is canonicalized through the shared
/// [`relative`] validator.
fn normalize_shell_cwd(cwd: Option<&Path>) -> Result<PathBuf, ShellError> {
    let Some(cwd) = cwd else {
        return Ok(PathBuf::new());
    };
    if cwd.is_absolute() {
        return Err(ShellError::InvalidCwd);
    }
    if cwd == Path::new(".") {
        return Ok(PathBuf::new());
    }
    Ok(relative(cwd)?)
}

/// Scope path entries for the shell's normalized working directory.
///
/// The project root is represented by exactly ONE explicit empty path entry
/// (the sandbox root marker; see [`crate::sandbox::Scope`]) rather than an
/// empty vector, which would mean "no project access" for every other
/// sandbox caller. A proper project-relative subdirectory maps to exactly
/// one entry naming that subtree.
fn shell_scope_paths(cwd_rel: &Path) -> Vec<PathBuf> {
    vec![cwd_rel.to_path_buf()]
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

#[cfg(test)]
mod shell_cwd_scope_tests {
    use super::*;

    #[test]
    fn none_and_dot_normalize_to_the_root_marker() {
        assert_eq!(normalize_shell_cwd(None).unwrap(), PathBuf::new());
        assert_eq!(
            normalize_shell_cwd(Some(Path::new("."))).unwrap(),
            PathBuf::new()
        );
    }

    #[test]
    fn explicit_empty_string_cwd_stays_fail_closed() {
        // `relative("")` has always rejected the empty path; only the
        // absent cwd and literal `.` denote the root, so preserve that.
        assert!(matches!(
            normalize_shell_cwd(Some(Path::new(""))),
            Err(ShellError::Path(_))
        ));
    }

    #[test]
    fn subdirectories_normalize_to_their_relative_path() {
        assert_eq!(
            normalize_shell_cwd(Some(Path::new("src"))).unwrap(),
            PathBuf::from("src")
        );
        assert_eq!(
            normalize_shell_cwd(Some(Path::new("src/bin"))).unwrap(),
            PathBuf::from("src/bin")
        );
        // `./sub` is normalized by `relative` just like other callers.
        assert_eq!(
            normalize_shell_cwd(Some(Path::new("./sub"))).unwrap(),
            PathBuf::from("sub")
        );
    }

    #[test]
    fn traversal_and_absolute_cwds_are_rejected() {
        assert!(matches!(
            normalize_shell_cwd(Some(Path::new("../x"))),
            Err(ShellError::Path(_))
        ));
        assert!(matches!(
            normalize_shell_cwd(Some(Path::new("/tmp"))),
            Err(ShellError::InvalidCwd)
        ));
    }

    #[test]
    fn root_maps_to_exactly_one_root_scope_entry_and_subdir_to_its_subtree() {
        let root_entry = shell_scope_paths(Path::new(""));
        assert_eq!(root_entry.len(), 1, "root needs one explicit marker entry");
        assert!(
            root_entry[0].as_os_str().is_empty(),
            "the sole root entry must be the empty root marker"
        );

        let dot_normalized = normalize_shell_cwd(Some(Path::new("."))).unwrap();
        let none_normalized = normalize_shell_cwd(None).unwrap();
        assert_eq!(
            shell_scope_paths(&dot_normalized),
            shell_scope_paths(&none_normalized),
            "`.` and `None` must produce the identical root scope"
        );

        let sub = shell_scope_paths(Path::new("sub"));
        assert_eq!(sub, vec![PathBuf::from("sub")]);
        let nested = shell_scope_paths(Path::new("sub/deep"));
        assert_eq!(nested, vec![PathBuf::from("sub/deep")]);
    }
}
