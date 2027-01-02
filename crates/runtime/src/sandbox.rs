//! Host-enforced execution sandbox for a trusted workspace owner. File scopes
//! confine existing regular files (read-only or modify-data-only) and existing
//! project directories (read-only or full create/write/unlink strictly inside
//! the scoped subtree, with protected/excluded entries denied/masked). Execution
//! is offline by default; when `Scope::requires_network` is `true`, outbound
//! traffic is confined to a host-side `PermissionPolicy`-enforcing proxy
//! ([`net_proxy`]) with isolated `CLONE_NEWNET` / Seatbelt loopback rules. The
//! owner serializes namespace changes while a child runs. The host supplies only
//! supervised stdio, worker-slot `$HOME`/`$TMPDIR` (plus minimal toolchain `PATH`
//! and proxy env when applicable), and keeps other descriptors close-on-exec.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::{ChildStdin, ChildStdout, Command, ExitCode},
};

use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use tempfile::{Builder as TempBuilder, TempDir};
use thiserror::Error;

use crate::{
    paths::{PathError, ProjectRoot},
    permissions::{self, Effect, PermissionPolicy, Subject},
    subprocess::{Cancellation, Limits, PipedProcess, ProcessEvidence, SupervisorError},
};

#[cfg(target_os = "linux")]
pub mod linux;
pub mod net_proxy;
pub mod seatbelt;

/// Maximum number of scoped project paths admitted per sandbox invocation
/// (replaces the earlier 64-path argv cap via profile/spec files).
pub const MAX_SCOPE_PATHS: usize = 4096;

/// Internal argv[1] marker allowing the standalone `arma` binary to act as its
/// own single-threaded sandbox trampoline without external helper binaries.
pub const INTERNAL_LINUX_HELPER_ARG: &str = "__arma-internal-linux-sandbox";

const DEFAULT_MAX_PROCESSES: u64 = 64;
const CARGO_MAX_PROCESSES: u64 = 128;
const NATIVE_MAX_PROCESSES: u64 = 160;
const DEFAULT_MAX_OPEN_FILES: u64 = 256;
const CARGO_MAX_OPEN_FILES: u64 = 1024;
const NATIVE_MAX_OPEN_FILES: u64 = 1024;
const NETWORK_RELAY_PROCESS_HEADROOM: u64 = 48;
const NETWORK_RELAY_FD_HEADROOM: u64 = 96;
const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const CARGO_MAX_FILE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
const NATIVE_MAX_FILE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_DATA_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const CARGO_MAX_DATA_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const NATIVE_MAX_DATA_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const NATIVE_MAX_CPU_SECONDS: u64 = 3600;

#[cfg(target_os = "macos")]
const DEFAULT_MAX_ADDRESS_SPACE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
#[cfg(target_os = "macos")]
const CARGO_MAX_ADDRESS_SPACE_BYTES: u64 = 32 * 1024 * 1024 * 1024;
#[cfg(target_os = "macos")]
const NATIVE_MAX_ADDRESS_SPACE_BYTES: u64 = 32 * 1024 * 1024 * 1024;

#[cfg(not(target_os = "macos"))]
const DEFAULT_MAX_ADDRESS_SPACE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
#[cfg(not(target_os = "macos"))]
const CARGO_MAX_ADDRESS_SPACE_BYTES: u64 = 6 * 1024 * 1024 * 1024;
// Node.js/V8 and Bun native agents reserve a 4-6 GiB virtual pointer-compression cage.
#[cfg(not(target_os = "macos"))]
const NATIVE_MAX_ADDRESS_SPACE_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Execute the single-threaded OS sandbox trampoline.
///
/// Called by the `arma-sandbox` helper binary and by `arma` when invoked with
/// [`INTERNAL_LINUX_HELPER_ARG`]. On Linux this runs the two-stage namespace +
/// Landlock + seccomp-BPF + `RLIMIT_*` trampoline (or `--macos-rlimit` when
/// tested directly); on macOS this applies locked `RLIMIT_*` ceilings before
/// `exec`ing `/usr/bin/sandbox-exec`.
pub fn run_linux_helper() -> ExitCode {
    if std::env::args_os()
        .skip(1)
        .any(|arg| arg == seatbelt::MACOS_RLIMIT_ARG)
    {
        return seatbelt::run_macos_rlimit_helper();
    }
    #[cfg(target_os = "linux")]
    {
        linux::run_helper()
    }
    #[cfg(target_os = "macos")]
    {
        seatbelt::run_macos_rlimit_helper()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "arma-sandbox: OS sandbox helper is only supported on Linux and macOS"
        );
        ExitCode::FAILURE
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    LocalShell,
    NativeAgent,
}

/// Supported native-agent runtimes confined by Arma's host OS sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativeAgentKind {
    Codex,
    OpenCode,
    Antigravity,
}

/// Workspace write posture enforced by the host OS sandbox for a native agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativeWorkspaceAccess {
    /// Project workspace is mounted/permitted strictly read-only.
    ReadOnly,
    /// Project workspace is writable while `.git`, `.arma`, protected secrets,
    /// and configured excluded subtrees remain denied/masked.
    WorkspaceWrite,
}

/// Least-privilege executable class admitted by the local sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ToolProfile {
    /// Strict `/bin/bash` (or `/usr/bin/bash`) confinement: permits only bash
    /// itself and zero other host binaries.
    Bash,
    /// Rust workspace build/test toolchain (`cargo`, `rustc`): permits
    /// read-only toolchain & linker binaries plus executing compiled artifacts
    /// strictly inside write-scoped directories and worker `$TMPDIR`.
    CargoToolchain,
    /// Local `git`: permits `git` + read-only `git-core` helpers.
    Git,
    /// Local `python3`: permits `python3` + read-only stdlib prefix.
    Python3,
    /// Confined native-agent runtime (`codex`, `opencode`, `agy`) and its
    /// model-controlled tools, bound to one workspace, one disjoint account
    /// home, and optional `PermissionPolicy`-enforced egress proxy.
    NativeAgent(NativeAgentKind),
}

/// Cross-platform `RLIMIT_*` ceilings enforced before executing the sandboxed
/// command on both Linux and macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Additional processes/threads permitted above active host UID baseline.
    pub max_processes: u64,
    /// Virtual address space ceiling in bytes (`RLIMIT_AS`).
    pub max_address_space_bytes: u64,
    /// Heap/data segment ceiling in bytes (`RLIMIT_DATA`).
    pub max_data_bytes: u64,
    /// CPU time ceiling in seconds (`RLIMIT_CPU`).
    pub max_cpu_seconds: u64,
    /// Open file descriptors ceiling (`RLIMIT_NOFILE`).
    pub max_open_files: u64,
    /// Maximum single file size in bytes (`RLIMIT_FSIZE`).
    pub max_file_size_bytes: u64,
    /// Core dump size ceiling in bytes (`RLIMIT_CORE`, always 0).
    pub max_core_bytes: u64,
}

impl ResourceLimits {
    pub(crate) fn for_limits(limits: Limits, profile: ToolProfile) -> Self {
        if matches!(profile, ToolProfile::NativeAgent(_)) {
            return Self::for_native_agent(false);
        }
        let is_cargo = profile == ToolProfile::CargoToolchain;
        Self {
            max_processes: if is_cargo {
                CARGO_MAX_PROCESSES
            } else {
                DEFAULT_MAX_PROCESSES
            },
            max_address_space_bytes: if is_cargo {
                CARGO_MAX_ADDRESS_SPACE_BYTES
            } else {
                DEFAULT_MAX_ADDRESS_SPACE_BYTES
            },
            max_data_bytes: if is_cargo {
                CARGO_MAX_DATA_BYTES
            } else {
                DEFAULT_MAX_DATA_BYTES
            },
            max_cpu_seconds: limits.timeout.as_secs().saturating_add(2).max(2),
            max_open_files: if is_cargo {
                CARGO_MAX_OPEN_FILES
            } else {
                DEFAULT_MAX_OPEN_FILES
            },
            max_file_size_bytes: if is_cargo {
                CARGO_MAX_FILE_SIZE_BYTES
            } else {
                DEFAULT_MAX_FILE_SIZE_BYTES
            },
            max_core_bytes: 0,
        }
    }

    pub(crate) fn for_native_agent(requires_network: bool) -> Self {
        Self {
            max_processes: NATIVE_MAX_PROCESSES,
            max_address_space_bytes: NATIVE_MAX_ADDRESS_SPACE_BYTES,
            max_data_bytes: NATIVE_MAX_DATA_BYTES,
            max_cpu_seconds: NATIVE_MAX_CPU_SECONDS,
            max_open_files: NATIVE_MAX_OPEN_FILES,
            max_file_size_bytes: NATIVE_MAX_FILE_SIZE_BYTES,
            max_core_bytes: 0,
        }
        .with_network_headroom(requires_network)
    }

    pub(crate) fn with_network_headroom(mut self, requires_network: bool) -> Self {
        if requires_network {
            self.max_processes = self
                .max_processes
                .saturating_add(NETWORK_RELAY_PROCESS_HEADROOM);
            self.max_open_files = self
                .max_open_files
                .saturating_add(NETWORK_RELAY_FD_HEADROOM);
        }
        self
    }
}

/// Required capabilities. Paths are project-relative and name either existing
/// regular files (writable files allow in-place data modification only) or
/// existing project directories (writable directories allow creating, writing,
/// renaming, and removing files strictly within that subtree while protected
/// and excluded paths remain denied). Writable paths must also be readable by
/// the grant.
///
/// An explicitly empty path entry (`PathBuf::new()`) is the root marker and
/// denotes the project root directory itself; it is resolved, authorized,
/// masked, and pruned exactly like a root-subdirectory scope. Empty `read` or
/// `write` *vectors* are different: they grant no project paths (callers such
/// as the engine's fingerprint-only scopes rely on that meaning).
#[derive(Debug, Clone)]
pub struct Scope {
    pub route: Route,
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub requires_network: bool,
}

/// Launch parameters for a host-confined native-agent subprocess tree.
pub struct NativeAgentLaunch<'a> {
    pub agent: NativeAgentKind,
    pub command: &'a permissions::Command,
    /// Dedicated account home directory (`CODEX_HOME` for Codex; `HOME` for
    /// OpenCode and Antigravity). Must be an existing absolute directory owned
    /// by the current user, non-world-writable, and strictly disjoint from the
    /// project workspace.
    pub account_home: &'a Path,
    pub workspace_access: NativeWorkspaceAccess,
    pub requires_network: bool,
    /// Additional non-reserved environment variables (cannot override `HOME`,
    /// `TMPDIR`, `CODEX_HOME`, `PATH`, proxy variables, or dynamic-linker hooks).
    pub extra_env: &'a [(&'a str, &'a OsStr)],
}

/// Unforgeable runtime capability proving a native-agent subprocess tree was
/// spawned inside Arma's verified OS sandbox for a specific agent, canonical
/// workspace, canonical account home, and workspace write posture.
///
/// Private fields ensure only [`spawn_native_agent`] (and
/// [`spawn_native_agent_with_linux_driver`]) can mint this attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeContainment {
    backend: Backend,
    agent: NativeAgentKind,
    workspace: PathBuf,
    account_home: PathBuf,
    workspace_access: NativeWorkspaceAccess,
    network_scoped: bool,
}

impl NativeContainment {
    pub fn backend(&self) -> Backend {
        self.backend
    }

    pub fn agent(&self) -> NativeAgentKind {
        self.agent
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn account_home(&self) -> &Path {
        &self.account_home
    }

    pub fn workspace_access(&self) -> NativeWorkspaceAccess {
        self.workspace_access
    }

    pub fn network_scoped(&self) -> bool {
        self.network_scoped
    }

    /// Verify that this runtime-minted containment proof matches the active
    /// host backend, native agent kind, canonical workspace, canonical account
    /// home, and exact workspace write posture.
    pub fn verify(
        &self,
        agent: NativeAgentKind,
        workspace: &Path,
        account_home: &Path,
        required_access: NativeWorkspaceAccess,
    ) -> Result<(), SandboxError> {
        require_native_execution()?;
        if self.agent != agent
            || self.workspace != workspace
            || self.account_home != account_home
            || self.workspace_access != required_access
        {
            return Err(SandboxError::UnsupportedScope);
        }
        Ok(())
    }
}

/// Live duplex pipes plus unforgeable OS containment attestation for a
/// sandboxed native-agent subprocess tree.
pub struct NativeAgentProcess {
    pub process: PipedProcess,
    pub stdin: ChildStdin,
    pub stdout: ChildStdout,
    pub containment: NativeContainment,
}

/// Keeps all host-side OS sandbox resources (stage/mask/profile temp dirs,
/// private scratch `$TMPDIR`/`$HOME`, seccomp memfd, and scoped [`EgressProxy`])
/// alive for the full lifetime of a [`PipedProcess`].
pub(crate) struct NativeLaunchGuard {
    _platform: LaunchGuard,
    _proxy: Option<net_proxy::EgressProxy>,
    _ephemeral_dirs: Vec<TempDir>,
}

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("native tool and credential restrictions have no verified backend")]
    NativeUnavailable,
    #[error("destination-scoped network access has no verified backend")]
    NetworkUnavailable,
    #[error("unsupported executable, working directory or file scope")]
    UnsupportedScope,
    #[error("the host has no verified execution sandbox")]
    BackendUnavailable,
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Supervisor(#[from] SupervisorError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ScopeKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ResolvedScope {
    pub(crate) path: PathBuf,
    pub(crate) kind: ScopeKind,
    pub(crate) writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MaskedEntry {
    pub(crate) path: PathBuf,
    pub(crate) is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WorkerSlotDirs {
    pub(crate) home: PathBuf,
    pub(crate) tmp: PathBuf,
}

#[derive(Debug, Clone)]
pub(crate) struct NetProxyBinding {
    pub(crate) client_proxy_port: u16,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) unix_socket_path: Option<PathBuf>,
    pub(crate) auth_token: Option<String>,
}

pub(crate) struct LaunchContext<'a> {
    pub(crate) project_root: &'a Path,
    pub(crate) tool_profile: ToolProfile,
    pub(crate) canonical_executable: &'a Path,
    pub(crate) scopes: &'a [ResolvedScope],
    pub(crate) masked: &'a [MaskedEntry],
    pub(crate) excluded_roots: &'a [PathBuf],
    pub(crate) worker_slot: Option<&'a WorkerSlotDirs>,
    pub(crate) account_home: Option<&'a Path>,
    pub(crate) requires_network: bool,
    pub(crate) net_proxy: Option<&'a NetProxyBinding>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) inherit_stdin: bool,
    pub(crate) resources: ResourceLimits,
}

/// Classify an authorized executable into its least-privilege [`ToolProfile`].
///
/// Rejects relative paths, paths containing `..` or NUL bytes, non-files,
/// world-writable binaries, binaries owned by another unprivileged local user,
/// `#!` shell shim scripts, executables located inside `project_root`, and
/// any executable outside the verified workspace tool profiles (`bash`,
/// `cargo`/`rustc`, `git`, `python3`).
pub fn classify_executable(
    executable: &Path,
    project_root: &Path,
) -> Result<(ToolProfile, PathBuf), SandboxError> {
    if !executable.is_absolute()
        || executable.components().any(|c| c == Component::ParentDir)
        || executable.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    let name = executable
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(SandboxError::UnsupportedScope)?;

    let profile = match name {
        "bash" => {
            if executable == Path::new("/bin/bash") || executable == Path::new("/usr/bin/bash") {
                ToolProfile::Bash
            } else {
                return Err(SandboxError::UnsupportedScope);
            }
        }
        "cargo" | "rustc" => ToolProfile::CargoToolchain,
        "git" => ToolProfile::Git,
        other if is_python3_name(other) => ToolProfile::Python3,
        _ => return Err(SandboxError::UnsupportedScope),
    };

    let canonical = fs::canonicalize(executable).map_err(|_| SandboxError::UnsupportedScope)?;
    if canonical.starts_with(project_root) || executable.starts_with(project_root) {
        return Err(SandboxError::UnsupportedScope);
    }
    let meta = fs::metadata(&canonical).map_err(|_| SandboxError::UnsupportedScope)?;
    let mode = meta.permissions().mode();
    let euid = geteuid().as_raw();
    if !meta.is_file()
        || (mode & 0o111) == 0
        || (mode & 0o002) != 0
        || (meta.uid() != 0 && meta.uid() != euid)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    // Reject `#!` wrapper scripts (e.g. pyenv shims relying on `/usr/bin/env`)
    // so the sandbox only executes real native tool binaries.
    let mut header = [0u8; 2];
    let mut file = File::open(&canonical).map_err(|_| SandboxError::UnsupportedScope)?;
    if file.read(&mut header).unwrap_or(0) >= 2 && &header == b"#!" {
        return Err(SandboxError::UnsupportedScope);
    }

    Ok((profile, canonical))
}

fn is_python3_name(name: &str) -> bool {
    if name == "python3" {
        return true;
    }
    let Some(rest) = name.strip_prefix("python3.") else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn resolve_verified_worker_slot(
    root: &ProjectRoot,
) -> Result<Option<WorkerSlotDirs>, SandboxError> {
    let Some((home, tmp)) = root.worker_slot_dirs() else {
        return Ok(None);
    };
    let euid = geteuid().as_raw();
    for dir in [home, tmp] {
        let meta = fs::symlink_metadata(dir).map_err(|_| SandboxError::UnsupportedScope)?;
        if !meta.is_dir()
            || meta.file_type().is_symlink()
            || meta.uid() != euid
            || (meta.permissions().mode() & 0o077) != 0
        {
            return Err(SandboxError::UnsupportedScope);
        }
    }
    Ok(Some(WorkerSlotDirs {
        home: home.to_path_buf(),
        tmp: tmp.to_path_buf(),
    }))
}

fn format_proxy_url(binding: &NetProxyBinding) -> OsString {
    match &binding.auth_token {
        Some(token) => OsString::from(format!(
            "http://arma:{token}@127.0.0.1:{}",
            binding.client_proxy_port
        )),
        None => OsString::from(format!("http://127.0.0.1:{}", binding.client_proxy_port)),
    }
}

fn build_child_environment(
    root: &ProjectRoot,
    tool_profile: ToolProfile,
    command: &permissions::Command,
    canonical_executable: &Path,
    worker_slot: Option<&WorkerSlotDirs>,
    proxy_binding: Option<&NetProxyBinding>,
) -> Vec<(&'static str, OsString)> {
    let mut env_pairs: Vec<(&'static str, OsString)> = Vec::new();
    if let Some(worker_env) = root.worker_environment() {
        for (k, v) in worker_env {
            env_pairs.push((k, v.to_os_string()));
        }
    }
    if tool_profile == ToolProfile::CargoToolchain {
        let mut path_parts: Vec<OsString> = Vec::new();
        if let Some(bin_dir) = canonical_executable.parent() {
            path_parts.push(bin_dir.as_os_str().to_os_string());
        }
        if let Some(req_bin) = command.executable.parent()
            && canonical_executable.parent() != Some(req_bin)
        {
            path_parts.push(req_bin.as_os_str().to_os_string());
        }
        path_parts.push(OsString::from("/usr/bin"));
        path_parts.push(OsString::from("/bin"));
        let mut joined = OsString::new();
        for (idx, part) in path_parts.iter().enumerate() {
            if idx > 0 {
                joined.push(":");
            }
            joined.push(part);
        }
        env_pairs.push(("PATH", joined));

        if let Some(rustup_home) = resolve_rustup_home(canonical_executable) {
            env_pairs.push(("RUSTUP_HOME", rustup_home.into_os_string()));
        }
        if let Some(slot) = worker_slot {
            env_pairs.push(("CARGO_HOME", slot.home.join(".cargo").into_os_string()));
        }
    }
    if let Some(binding) = proxy_binding {
        let proxy_url = format_proxy_url(binding);
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            env_pairs.push((key, proxy_url.clone()));
        }
        // Never allow `localhost` or `127.0.0.1` to bypass the policy proxy.
        env_pairs.push(("NO_PROXY", OsString::new()));
        env_pairs.push(("no_proxy", OsString::new()));
        if tool_profile == ToolProfile::CargoToolchain {
            env_pairs.push(("CARGO_HTTP_PROXY", proxy_url));
        }
    }
    env_pairs
}

pub(crate) fn resolve_rustup_home(canonical_executable: &Path) -> Option<PathBuf> {
    if let Some(rustup_home) = std::env::var_os("RUSTUP_HOME") {
        let path = PathBuf::from(rustup_home);
        if path.is_absolute() && path.is_dir() {
            return Some(path);
        }
    }
    // Derive `<rustup_home>` when canonical_executable is `<rustup_home>/toolchains/<tc>/bin/<tool>`.
    if let Some(toolchains_dir) = canonical_executable
        .parent()
        .and_then(|bin| bin.parent())
        .and_then(|tc| tc.parent())
        && toolchains_dir
            .file_name()
            .is_some_and(|name| name == "toolchains")
        && let Some(rustup_root) = toolchains_dir.parent()
        && rustup_root.is_dir()
    {
        return Some(rustup_root.to_path_buf());
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(".rustup");
        if candidate.is_absolute() && candidate.is_dir() {
            return Some(candidate);
        }
    }
    None
}

pub(crate) fn resolve_host_cargo_home() -> Option<PathBuf> {
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
        let path = PathBuf::from(cargo_home);
        if path.is_absolute() && path.is_dir() {
            return Some(path);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(".cargo");
        if candidate.is_absolute() && candidate.is_dir() {
            return Some(candidate);
        }
    }
    None
}

/// Remove entries strictly subsumed by an enclosing scoped directory with at
/// least equal writability (`dir.writable || !child.writable`). This ensures
/// `read: ["dir/file"], write: ["dir"]` does not accidentally downgrade
/// `dir/file` to a read-only overmount on Linux while preserving explicit
/// writable overrides (`read: ["dir"], write: ["dir/file"]`).
pub(crate) fn prune_subsumed_scopes(sorted_scopes: Vec<ResolvedScope>) -> Vec<ResolvedScope> {
    let mut kept: Vec<ResolvedScope> = Vec::with_capacity(sorted_scopes.len());
    for scope in sorted_scopes {
        let subsumed = kept.iter().any(|ancestor| {
            ancestor.kind == ScopeKind::Directory
                && scope.path != ancestor.path
                && scope.path.starts_with(&ancestor.path)
                && (ancestor.writable || !scope.writable)
        });
        if !subsumed {
            kept.push(scope);
        }
    }
    kept
}

/// Collect the protected/excluded entries to mask inside one resolved
/// directory scope. The explicitly empty relative path is the project-root
/// marker and must use the root-aware walk (which masks the expected
/// top-level `.git`/`.arma` metadata instead of treating `.git` as a nested
/// repository boundary); every other directory scope uses the subtree walk.
fn collect_masked_for_scope_dir(
    root: &ProjectRoot,
    dir_rel: &Path,
) -> Result<Vec<(PathBuf, bool)>, PathError> {
    if dir_rel.as_os_str().is_empty() {
        root.collect_masked_entries_in_root()
    } else {
        root.collect_masked_entries_in_dir(dir_rel)
    }
}

/// The public launch boundary. An unsupported backend or scope fails before
/// the requested command is dispatched.
pub fn run(
    command: &permissions::Command,
    scope: &Scope,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
    limits: Limits,
    cancellation: &Cancellation,
) -> Result<ProcessEvidence, SandboxError> {
    run_internal(
        command,
        scope,
        root,
        policy,
        subject,
        limits,
        cancellation,
        #[cfg(target_os = "linux")]
        None,
    )
}

/// Execute [`run`] against a specific [`linux::LinuxDriver`], verifying that
/// driver passes its live behavioral confinement probe before dispatch.
#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn run_with_linux_driver(
    driver: linux::LinuxDriver,
    command: &permissions::Command,
    scope: &Scope,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
    limits: Limits,
    cancellation: &Cancellation,
) -> Result<ProcessEvidence, SandboxError> {
    run_internal(
        command,
        scope,
        root,
        policy,
        subject,
        limits,
        cancellation,
        Some(driver),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_internal(
    command: &permissions::Command,
    scope: &Scope,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
    limits: Limits,
    cancellation: &Cancellation,
    #[cfg(target_os = "linux")] linux_driver_override: Option<linux::LinuxDriver>,
) -> Result<ProcessEvidence, SandboxError> {
    policy
        .authorize(subject, &[Effect::Execute(command)])
        .map_err(SupervisorError::from)?;
    let backend = select(command, scope, root)?;
    #[cfg(target_os = "linux")]
    if let Some(driver) = linux_driver_override
        && !linux::probe_driver(driver)?
    {
        return Err(SandboxError::BackendUnavailable);
    }
    let (tool_profile, canonical_executable) =
        classify_executable(&command.executable, root.path())?;
    root.check_subject_root(subject)?;
    root.check_working_directory(&command.working_dir)?;

    let mut merged: BTreeMap<PathBuf, (ScopeKind, bool)> = BTreeMap::new();
    let mut scoped_dir_rels: Vec<PathBuf> = Vec::new();
    for (paths, writable) in [(&scope.read, false), (&scope.write, true)] {
        for path in paths {
            // An explicit empty entry is the project-root directory marker
            // (see [`Scope`]); every other entry is a non-empty,
            // traversal-free project-relative path.
            let is_root_entry = path.as_os_str().is_empty();
            let rel = if is_root_entry {
                PathBuf::new()
            } else {
                crate::paths::relative(path)?
            };
            let (absolute, is_dir) = root.resolve_sandbox_scope_entry(&rel, policy, subject)?;
            if writable {
                policy
                    .authorize(subject, &[Effect::Write(&absolute)])
                    .map_err(SupervisorError::from)?;
            }
            let kind = if is_dir {
                scoped_dir_rels.push(rel);
                ScopeKind::Directory
            } else {
                ScopeKind::File
            };
            let entry = merged.entry(absolute).or_insert((kind, false));
            entry.1 |= writable;
        }
    }
    let scopes = prune_subsumed_scopes(
        merged
            .into_iter()
            .map(|(path, (kind, writable))| ResolvedScope {
                path,
                kind,
                writable,
            })
            .collect(),
    );

    scoped_dir_rels.sort();
    scoped_dir_rels.dedup();
    let mut masked_map: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for dir_rel in &scoped_dir_rels {
        for (path, is_dir) in collect_masked_for_scope_dir(root, dir_rel)? {
            let entry = masked_map.entry(path).or_insert(false);
            *entry |= is_dir;
        }
    }
    let masked: Vec<MaskedEntry> = masked_map
        .iter()
        .map(|(path, is_dir)| MaskedEntry {
            path: path.clone(),
            is_dir: *is_dir,
        })
        .collect();

    let excluded_roots = root.excluded_absolute_paths();
    let worker_slot = resolve_verified_worker_slot(root)?;
    let resources = ResourceLimits::for_limits(limits, tool_profile)
        .with_network_headroom(scope.requires_network);

    let has_project_files = !scopes.is_empty();
    let (active_proxy, proxy_binding) = if scope.requires_network {
        let effective_grants = policy
            .effective_network_grants(subject)
            .map_err(SupervisorError::from)?;
        let usable_grants: Vec<_> = effective_grants
            .into_iter()
            .filter(|grant| net_proxy::grant_usable_for_scope(grant, has_project_files))
            .collect();
        if usable_grants.is_empty() {
            return Err(SupervisorError::from(permissions::Denial::OutsideGrant(
                permissions::Operation::Network,
            ))
            .into());
        }
        #[cfg(target_os = "linux")]
        let proxy = {
            let inner_port = net_proxy::pick_inner_proxy_port(&usable_grants)?;
            net_proxy::EgressProxy::start_unix(usable_grants, has_project_files, inner_port)?
        };
        #[cfg(target_os = "macos")]
        let proxy =
            net_proxy::EgressProxy::start_tcp_authenticated(usable_grants, has_project_files)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let proxy: net_proxy::EgressProxy = return Err(SandboxError::NetworkUnavailable);

        let binding = NetProxyBinding {
            client_proxy_port: proxy.client_proxy_port(),
            unix_socket_path: proxy.unix_socket_path().map(Path::to_path_buf),
            auth_token: proxy.auth_token().map(str::to_owned),
        };
        (Some(proxy), Some(binding))
    } else {
        (None, None)
    };

    let ctx = LaunchContext {
        project_root: root.path(),
        tool_profile,
        canonical_executable: &canonical_executable,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &excluded_roots,
        worker_slot: worker_slot.as_ref(),
        account_home: None,
        requires_network: scope.requires_network,
        net_proxy: proxy_binding.as_ref(),
        inherit_stdin: false,
        resources,
    };
    #[cfg(target_os = "linux")]
    let prepared = if let Some(driver) = linux_driver_override {
        let prepared = linux::prepare_launch_with_driver(driver, command, &ctx)?;
        PreparedCommand {
            command: prepared.command,
            _guard: LaunchGuard {
                _linux: Some(prepared._guard),
            },
        }
    } else {
        backend.launch(command, &ctx)?
    };
    #[cfg(not(target_os = "linux"))]
    let prepared = backend.launch(command, &ctx)?;

    let env_owned = build_child_environment(
        root,
        tool_profile,
        command,
        &canonical_executable,
        worker_slot.as_ref(),
        proxy_binding.as_ref(),
    );
    let env_refs: Vec<(&str, &std::ffi::OsStr)> =
        env_owned.iter().map(|(k, v)| (*k, v.as_os_str())).collect();

    let has_writable_dir = scopes
        .iter()
        .any(|s| s.kind == ScopeKind::Directory && s.writable);
    let evidence = crate::subprocess::supervise_with_env(
        prepared.command,
        &command.working_dir,
        limits,
        cancellation,
        &env_refs,
    );
    drop(prepared._guard);
    drop(active_proxy);
    let evidence = evidence?;
    // Post-run protected/excluded file verification for writable directory scopes:
    // fail closed if a sandboxed process planted new protected/excluded entries,
    // symlinks, or hardlinks inside any writable scoped directory.
    if has_writable_dir {
        let mut post_masked: BTreeMap<PathBuf, bool> = BTreeMap::new();
        for dir_rel in &scoped_dir_rels {
            for (path, is_dir) in collect_masked_for_scope_dir(root, dir_rel)? {
                let entry = post_masked.entry(path).or_insert(false);
                *entry |= is_dir;
            }
        }
        for (path, is_dir) in post_masked {
            if masked_map.get(&path) != Some(&is_dir) {
                return Err(SandboxError::Path(PathError::Excluded));
            }
        }
    }
    Ok(evidence)
}

pub(crate) struct SandboxedPipedGuard {
    _platform: LaunchGuard,
    _proxy: Option<net_proxy::EgressProxy>,
}

/// Spawn a duplex-piped process (such as a sandboxed MCP stdio server) inside
/// Arma's verified OS sandbox, enforcing `PermissionPolicy` execute, path, and
/// optional egress-proxy grants. Rejects unsafe `extra_env` overrides via
/// [`validate_native_extra_env`].
pub(crate) fn spawn_sandboxed_piped(
    command: &permissions::Command,
    scope: &Scope,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
    extra_env: &[(&str, &OsStr)],
) -> Result<(PipedProcess, ChildStdin, ChildStdout), SandboxError> {
    policy
        .authorize(subject, &[Effect::Execute(command)])
        .map_err(SupervisorError::from)?;
    validate_native_extra_env(extra_env)?;
    let backend = select(command, scope, root)?;
    let (tool_profile, canonical_executable) =
        classify_executable(&command.executable, root.path())?;
    root.check_subject_root(subject)?;
    root.check_working_directory(&command.working_dir)?;

    let mut merged: BTreeMap<PathBuf, (ScopeKind, bool)> = BTreeMap::new();
    let mut scoped_dir_rels: Vec<PathBuf> = Vec::new();
    for (paths, writable) in [(&scope.read, false), (&scope.write, true)] {
        for path in paths {
            // An explicit empty entry is the project-root directory marker
            // (see [`Scope`]); every other entry is a non-empty,
            // traversal-free project-relative path.
            let is_root_entry = path.as_os_str().is_empty();
            let rel = if is_root_entry {
                PathBuf::new()
            } else {
                crate::paths::relative(path)?
            };
            let (absolute, is_dir) = root.resolve_sandbox_scope_entry(&rel, policy, subject)?;
            if writable {
                policy
                    .authorize(subject, &[Effect::Write(&absolute)])
                    .map_err(SupervisorError::from)?;
            }
            let kind = if is_dir {
                scoped_dir_rels.push(rel);
                ScopeKind::Directory
            } else {
                ScopeKind::File
            };
            let entry = merged.entry(absolute).or_insert((kind, false));
            entry.1 |= writable;
        }
    }
    let scopes = prune_subsumed_scopes(
        merged
            .into_iter()
            .map(|(path, (kind, writable))| ResolvedScope {
                path,
                kind,
                writable,
            })
            .collect(),
    );

    scoped_dir_rels.sort();
    scoped_dir_rels.dedup();
    let mut masked_map: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for dir_rel in &scoped_dir_rels {
        for (path, is_dir) in collect_masked_for_scope_dir(root, dir_rel)? {
            let entry = masked_map.entry(path).or_insert(false);
            *entry |= is_dir;
        }
    }
    let masked: Vec<MaskedEntry> = masked_map
        .iter()
        .map(|(path, is_dir)| MaskedEntry {
            path: path.clone(),
            is_dir: *is_dir,
        })
        .collect();
    let excluded_roots = root.excluded_absolute_paths();
    let worker_slot = resolve_verified_worker_slot(root)?;
    let resources = ResourceLimits::for_limits(
        Limits {
            timeout: std::time::Duration::from_secs(3600),
            stdout_bytes: 256 * 1024,
            stderr_bytes: 16 * 1024,
        },
        tool_profile,
    )
    .with_network_headroom(scope.requires_network);

    let has_project_files = !scopes.is_empty();
    let (active_proxy, proxy_binding) = if scope.requires_network {
        let effective_grants = policy
            .effective_network_grants(subject)
            .map_err(SupervisorError::from)?;
        let usable_grants: Vec<_> = effective_grants
            .into_iter()
            .filter(|grant| net_proxy::grant_usable_for_scope(grant, has_project_files))
            .collect();
        if usable_grants.is_empty() {
            return Err(SupervisorError::from(permissions::Denial::OutsideGrant(
                permissions::Operation::Network,
            ))
            .into());
        }
        #[cfg(target_os = "linux")]
        let proxy = {
            let inner_port = net_proxy::pick_inner_proxy_port(&usable_grants)?;
            net_proxy::EgressProxy::start_unix(usable_grants, has_project_files, inner_port)?
        };
        #[cfg(target_os = "macos")]
        let proxy =
            net_proxy::EgressProxy::start_tcp_authenticated(usable_grants, has_project_files)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let proxy: net_proxy::EgressProxy = return Err(SandboxError::NetworkUnavailable);

        let binding = NetProxyBinding {
            client_proxy_port: proxy.client_proxy_port(),
            unix_socket_path: proxy.unix_socket_path().map(Path::to_path_buf),
            auth_token: proxy.auth_token().map(str::to_owned),
        };
        (Some(proxy), Some(binding))
    } else {
        (None, None)
    };

    let ctx = LaunchContext {
        project_root: root.path(),
        tool_profile,
        canonical_executable: &canonical_executable,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &excluded_roots,
        worker_slot: worker_slot.as_ref(),
        account_home: None,
        requires_network: scope.requires_network,
        net_proxy: proxy_binding.as_ref(),
        inherit_stdin: true,
        resources,
    };
    let mut prepared = backend.launch(command, &ctx)?;
    let env_owned = build_child_environment(
        root,
        tool_profile,
        command,
        &canonical_executable,
        worker_slot.as_ref(),
        proxy_binding.as_ref(),
    );
    prepared.command.current_dir(&command.working_dir);
    prepared.command.env_clear();
    for (key, value) in env_owned {
        prepared.command.env(key, value);
    }
    for (key, value) in extra_env {
        prepared.command.env(key, value);
    }
    let guard = SandboxedPipedGuard {
        _platform: prepared._guard,
        _proxy: active_proxy,
    };
    let (process, stdin, stdout) =
        PipedProcess::spawn_with_guard(prepared.command, guard).map_err(SupervisorError::Spawn)?;
    Ok((process, stdin, stdout))
}

/// Launch a native-agent subprocess tree (`Codex`, `OpenCode`, or
/// `Antigravity`) inside Arma's verified per-workspace OS sandbox, returning
/// duplex stdio pipes and an unforgeable [`NativeContainment`] proof.
pub fn spawn_native_agent(
    launch: &NativeAgentLaunch<'_>,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
) -> Result<NativeAgentProcess, SandboxError> {
    spawn_native_agent_internal(
        launch,
        root,
        policy,
        subject,
        #[cfg(target_os = "linux")]
        None,
    )
}

/// Execute [`spawn_native_agent`] against a specific [`linux::LinuxDriver`],
/// verifying that driver passes its live behavioral native-containment probe
/// before dispatch.
#[cfg(target_os = "linux")]
pub fn spawn_native_agent_with_linux_driver(
    driver: linux::LinuxDriver,
    launch: &NativeAgentLaunch<'_>,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
) -> Result<NativeAgentProcess, SandboxError> {
    spawn_native_agent_internal(launch, root, policy, subject, Some(driver))
}

fn spawn_native_agent_internal(
    launch: &NativeAgentLaunch<'_>,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
    #[cfg(target_os = "linux")] linux_driver_override: Option<linux::LinuxDriver>,
) -> Result<NativeAgentProcess, SandboxError> {
    let backend = verify_native_backend().ok_or(SandboxError::NativeUnavailable)?;
    #[cfg(target_os = "linux")]
    if let Some(driver) = linux_driver_override
        && !linux::probe_native_driver(driver)?
    {
        return Err(SandboxError::NativeUnavailable);
    }

    policy
        .authorize(subject, &[Effect::Execute(launch.command)])
        .map_err(SupervisorError::from)?;
    root.check_subject_root(subject)?;
    root.check_working_directory(&launch.command.working_dir)?;

    policy
        .authorize(subject, &[Effect::Read(root.path())])
        .map_err(SupervisorError::from)?;
    if launch.workspace_access == NativeWorkspaceAccess::WorkspaceWrite {
        policy
            .authorize(subject, &[Effect::Write(root.path())])
            .map_err(SupervisorError::from)?;
    }

    let worker_slot = resolve_verified_worker_slot(root)?;
    let canon_account_home =
        validate_native_account_home(launch.account_home, root.path(), worker_slot.as_ref())?;
    policy
        .authorize(
            subject,
            &[
                Effect::Read(&canon_account_home),
                Effect::Write(&canon_account_home),
            ],
        )
        .map_err(SupervisorError::from)?;

    let canonical_executable =
        validate_native_executable(&launch.command.executable, root.path(), &canon_account_home)?;
    validate_native_extra_env(launch.extra_env)?;

    let masked: Vec<MaskedEntry> = root
        .collect_masked_entries_in_root()?
        .into_iter()
        .map(|(path, is_dir)| MaskedEntry { path, is_dir })
        .collect();
    let excluded_roots = root.excluded_absolute_paths();

    let mut ephemeral_dirs = Vec::new();
    let effective_slot = match worker_slot {
        Some(slot) => slot,
        None => {
            let tmp_dir = TempBuilder::new()
                .prefix(".arma-native-tmp-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()
                .map_err(|_| SandboxError::BackendUnavailable)?;
            let home_dir = TempBuilder::new()
                .prefix(".arma-native-home-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()
                .map_err(|_| SandboxError::BackendUnavailable)?;
            let tmp = tmp_dir
                .path()
                .canonicalize()
                .map_err(|_| SandboxError::BackendUnavailable)?;
            let home = home_dir
                .path()
                .canonicalize()
                .map_err(|_| SandboxError::BackendUnavailable)?;
            ephemeral_dirs.push(tmp_dir);
            ephemeral_dirs.push(home_dir);
            WorkerSlotDirs { home, tmp }
        }
    };

    let scopes = vec![ResolvedScope {
        path: root.path().to_path_buf(),
        kind: ScopeKind::Directory,
        writable: launch.workspace_access == NativeWorkspaceAccess::WorkspaceWrite,
    }];

    let (active_proxy, proxy_binding) = if launch.requires_network {
        let effective_grants = policy
            .effective_network_grants(subject)
            .map_err(SupervisorError::from)?;
        // A native agent always has access to workspace files, so `Send` grants
        // require `DataClass::ProjectPrivate`.
        let usable_grants: Vec<_> = effective_grants
            .into_iter()
            .filter(|grant| net_proxy::grant_usable_for_scope(grant, true))
            .collect();
        if usable_grants.is_empty() {
            return Err(SupervisorError::from(permissions::Denial::OutsideGrant(
                permissions::Operation::Network,
            ))
            .into());
        }
        #[cfg(target_os = "linux")]
        let proxy = {
            let inner_port = net_proxy::pick_inner_proxy_port(&usable_grants)?;
            net_proxy::EgressProxy::start_unix(usable_grants, true, inner_port)?
        };
        #[cfg(target_os = "macos")]
        let proxy = net_proxy::EgressProxy::start_tcp_authenticated(usable_grants, true)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let proxy: net_proxy::EgressProxy = return Err(SandboxError::NetworkUnavailable);

        let binding = NetProxyBinding {
            client_proxy_port: proxy.client_proxy_port(),
            unix_socket_path: proxy.unix_socket_path().map(Path::to_path_buf),
            auth_token: proxy.auth_token().map(str::to_owned),
        };
        (Some(proxy), Some(binding))
    } else {
        (None, None)
    };

    let tool_profile = ToolProfile::NativeAgent(launch.agent);
    let resources = ResourceLimits::for_native_agent(launch.requires_network);
    let ctx = LaunchContext {
        project_root: root.path(),
        tool_profile,
        canonical_executable: &canonical_executable,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &excluded_roots,
        worker_slot: Some(&effective_slot),
        account_home: Some(&canon_account_home),
        requires_network: launch.requires_network,
        net_proxy: proxy_binding.as_ref(),
        inherit_stdin: true,
        resources,
    };

    #[cfg(target_os = "linux")]
    let mut prepared = if let Some(driver) = linux_driver_override {
        let prepared = linux::prepare_launch_with_driver(driver, launch.command, &ctx)?;
        PreparedCommand {
            command: prepared.command,
            _guard: LaunchGuard {
                _linux: Some(prepared._guard),
            },
        }
    } else {
        backend.launch(launch.command, &ctx)?
    };
    #[cfg(not(target_os = "linux"))]
    let mut prepared = backend.launch(launch.command, &ctx)?;

    let child_env = build_native_child_environment(
        launch.agent,
        &canon_account_home,
        &effective_slot,
        &canonical_executable,
        root.path(),
        proxy_binding.as_ref(),
        launch.extra_env,
    );
    prepared.command.current_dir(&launch.command.working_dir);
    prepared.command.env_clear();
    for (key, value) in child_env {
        prepared.command.env(key, value);
    }

    let guard = NativeLaunchGuard {
        _platform: prepared._guard,
        _proxy: active_proxy,
        _ephemeral_dirs: ephemeral_dirs,
    };
    let (process, stdin, stdout) =
        PipedProcess::spawn_with_guard(prepared.command, guard).map_err(SupervisorError::Spawn)?;

    let containment = NativeContainment {
        backend,
        agent: launch.agent,
        workspace: root.path().to_path_buf(),
        account_home: canon_account_home,
        workspace_access: launch.workspace_access,
        network_scoped: launch.requires_network,
    };
    Ok(NativeAgentProcess {
        process,
        stdin,
        stdout,
        containment,
    })
}

fn validate_native_executable(
    executable: &Path,
    project_root: &Path,
    account_home: &Path,
) -> Result<PathBuf, SandboxError> {
    if !executable.is_absolute()
        || executable.components().any(|c| c == Component::ParentDir)
        || executable.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    let canonical = fs::canonicalize(executable).map_err(|_| SandboxError::UnsupportedScope)?;
    if executable.starts_with(project_root)
        || canonical.starts_with(project_root)
        || executable.starts_with(account_home)
        || canonical.starts_with(account_home)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    let meta = fs::metadata(&canonical).map_err(|_| SandboxError::UnsupportedScope)?;
    let mode = meta.permissions().mode();
    let euid = geteuid().as_raw();
    if !meta.is_file()
        || (mode & 0o111) == 0
        || (mode & 0o002) != 0
        || (meta.uid() != 0 && meta.uid() != euid)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    Ok(canonical)
}

fn validate_native_account_home(
    account_home: &Path,
    project_root: &Path,
    worker_slot: Option<&WorkerSlotDirs>,
) -> Result<PathBuf, SandboxError> {
    if !account_home.is_absolute()
        || account_home.components().any(|c| c == Component::ParentDir)
        || account_home.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    let sym_meta =
        fs::symlink_metadata(account_home).map_err(|_| SandboxError::UnsupportedScope)?;
    let mode = sym_meta.permissions().mode();
    let euid = geteuid().as_raw();
    if !sym_meta.is_dir()
        || sym_meta.file_type().is_symlink()
        || sym_meta.uid() != euid
        || (mode & 0o002) != 0
    {
        return Err(SandboxError::UnsupportedScope);
    }
    let canonical = fs::canonicalize(account_home).map_err(|_| SandboxError::UnsupportedScope)?;
    const FORBIDDEN_HOMES: &[&str] = &[
        "/",
        "/bin",
        "/sbin",
        "/usr",
        "/lib",
        "/lib64",
        "/etc",
        "/proc",
        "/dev",
        "/sys",
        "/tmp",
        "/var",
        "/var/tmp",
        "/private",
        "/private/tmp",
        "/private/etc",
        "/home",
        "/Users",
        "/root",
    ];
    if FORBIDDEN_HOMES
        .iter()
        .any(|forbidden| canonical == Path::new(forbidden))
    {
        return Err(SandboxError::UnsupportedScope);
    }
    if canonical.starts_with(project_root) || project_root.starts_with(&canonical) {
        return Err(SandboxError::UnsupportedScope);
    }
    if let Some(slot) = worker_slot {
        for slot_dir in [&slot.home, &slot.tmp] {
            if canonical.starts_with(slot_dir) || slot_dir.starts_with(&canonical) {
                return Err(SandboxError::UnsupportedScope);
            }
        }
    }
    Ok(canonical)
}

pub(crate) fn validate_native_extra_env(extra_env: &[(&str, &OsStr)]) -> Result<(), SandboxError> {
    for (key, value) in extra_env {
        if key.is_empty()
            || key.contains('=')
            || key.contains('\0')
            || value.as_encoded_bytes().contains(&0)
        {
            return Err(SandboxError::UnsupportedScope);
        }
        let upper = key.to_ascii_uppercase();
        let forbidden_exact = matches!(
            upper.as_str(),
            "HOME"
                | "TMPDIR"
                | "TMP"
                | "TEMP"
                | "CODEX_HOME"
                | "CARGO_HOME"
                | "RUSTUP_HOME"
                | "RUSTC_WRAPPER"
                | "RUSTC_WORKSPACE_WRAPPER"
                | "RUSTFLAGS"
                | "CARGO_ENCODED_RUSTFLAGS"
                | "PATH"
                | "HTTP_PROXY"
                | "HTTPS_PROXY"
                | "ALL_PROXY"
                | "NO_PROXY"
                | "CARGO_HTTP_PROXY"
                | "SSL_CERT_FILE"
                | "SSL_CERT_DIR"
                | "GIT_SSH_COMMAND"
                | "GIT_EXEC_PATH"
                | "GIT_ASKPASS"
                | "GIT_CONFIG_PARAMETERS"
                | "GIT_CONFIG_COUNT"
                | "SSH_ASKPASS"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "CDPATH"
                | "GLOBIGNORE"
                | "SHELLOPTS"
                | "BASHOPTS"
                | "PROMPT_COMMAND"
                | "IFS"
                | "GCONV_PATH"
                | "LOCPATH"
                | "NODE_OPTIONS"
                | "NODE_EXTRA_CA_CERTS"
                | "NODE_PATH"
                | "PYTHONSTARTUP"
                | "PYTHONPATH"
                | "PYTHONHOME"
                | "PYTHONUSERBASE"
                | "PERL5OPT"
                | "PERL5LIB"
                | "RUBYOPT"
                | "RUBYLIB"
                | "XDG_CONFIG_HOME"
                | "XDG_DATA_HOME"
                | "AGY_CLI_DISABLE_AUTO_UPDATE"
        );
        let forbidden_prefix = upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("BASH_FUNC_")
            || upper.starts_with("CARGO_TARGET_")
            || upper.starts_with("GIT_CONFIG_KEY_")
            || upper.starts_with("GIT_CONFIG_VALUE_");
        if forbidden_exact || forbidden_prefix {
            return Err(SandboxError::UnsupportedScope);
        }
    }
    Ok(())
}

/// Returns `true` when `prefix` is a safe standalone toolchain installation
/// prefix (such as `/usr/local`, `/opt/homebrew`, or an isolated runtime prefix)
/// rather than a system root, host home root, temp dir, project root, or
/// account home.
pub(crate) fn is_safe_native_tool_prefix(
    prefix: &Path,
    project_root: &Path,
    account_home: Option<&Path>,
) -> bool {
    if !prefix.is_absolute() || !prefix.is_dir() {
        return false;
    }
    let Ok(canon) = fs::canonicalize(prefix) else {
        return false;
    };
    const DISALLOWED: &[&str] = &[
        "/",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/proc",
        "/dev",
        "/sys",
        "/tmp",
        "/var",
        "/var/tmp",
        "/private",
        "/private/tmp",
        "/private/var",
        "/home",
        "/Users",
        "/root",
    ];
    if DISALLOWED.iter().any(|d| canon == Path::new(d)) {
        return false;
    }
    let temp_root = std::env::temp_dir();
    if canon.starts_with(&temp_root)
        || temp_root
            .canonicalize()
            .is_ok_and(|ct| canon.starts_with(&ct))
        || canon.starts_with("/tmp")
        || canon.starts_with("/var/tmp")
        || canon.starts_with("/private/tmp")
        || canon.starts_with("/private/var/folders")
    {
        return false;
    }
    if let Some(host_home) = std::env::var_os("HOME") {
        let host_home = PathBuf::from(host_home);
        if canon == host_home || host_home.canonicalize().is_ok_and(|ch| canon == ch) {
            return false;
        }
    }
    if canon.starts_with(project_root) || project_root.starts_with(&canon) {
        return false;
    }
    if let Some(home) = account_home
        && (canon.starts_with(home) || home.starts_with(&canon))
    {
        return false;
    }
    canon.join("lib").is_dir() || canon.join("lib64").is_dir() || canon.join("libexec").is_dir()
}

fn build_native_child_environment(
    agent: NativeAgentKind,
    account_home: &Path,
    slot: &WorkerSlotDirs,
    canonical_executable: &Path,
    project_root: &Path,
    proxy_binding: Option<&NetProxyBinding>,
    extra_env: &[(&str, &OsStr)],
) -> Vec<(OsString, OsString)> {
    let mut env_pairs: Vec<(OsString, OsString)> = Vec::new();
    match agent {
        NativeAgentKind::Codex => {
            env_pairs.push((OsString::from("HOME"), slot.home.as_os_str().to_os_string()));
            env_pairs.push((
                OsString::from("CODEX_HOME"),
                account_home.as_os_str().to_os_string(),
            ));
        }
        NativeAgentKind::OpenCode => {
            env_pairs.push((
                OsString::from("HOME"),
                account_home.as_os_str().to_os_string(),
            ));
        }
        NativeAgentKind::Antigravity => {
            env_pairs.push((
                OsString::from("HOME"),
                account_home.as_os_str().to_os_string(),
            ));
            env_pairs.push((
                OsString::from("AGY_CLI_DISABLE_AUTO_UPDATE"),
                OsString::from("true"),
            ));
        }
    }
    env_pairs.push((
        OsString::from("TMPDIR"),
        slot.tmp.as_os_str().to_os_string(),
    ));

    let mut path_parts: Vec<OsString> = Vec::new();
    if let Some(bin_dir) = canonical_executable.parent()
        && bin_dir.file_name() == Some(OsStr::new("bin"))
        && let Some(prefix) = bin_dir.parent()
        && is_safe_native_tool_prefix(prefix, project_root, Some(account_home))
    {
        path_parts.push(bin_dir.as_os_str().to_os_string());
    }
    if let Some(cargo_home) = resolve_host_cargo_home() {
        let cargo_bin = cargo_home.join("bin");
        if cargo_bin.is_dir() {
            path_parts.push(cargo_bin.into_os_string());
        }
    }
    if let Some(rustup_home) = resolve_rustup_home(canonical_executable) {
        env_pairs.push((OsString::from("RUSTUP_HOME"), rustup_home.into_os_string()));
    }
    for std_dir in ["/usr/local/bin", "/usr/bin", "/bin"] {
        if Path::new(std_dir).is_dir() {
            let os = OsString::from(std_dir);
            if !path_parts.contains(&os) {
                path_parts.push(os);
            }
        }
    }
    let mut joined_path = OsString::new();
    for (idx, part) in path_parts.iter().enumerate() {
        if idx > 0 {
            joined_path.push(":");
        }
        joined_path.push(part);
    }
    env_pairs.push((OsString::from("PATH"), joined_path));

    if let Some(binding) = proxy_binding {
        let proxy_url = format_proxy_url(binding);
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "http_proxy",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "CARGO_HTTP_PROXY",
        ] {
            env_pairs.push((OsString::from(key), proxy_url.clone()));
        }
        env_pairs.push((OsString::from("NO_PROXY"), OsString::new()));
        env_pairs.push((OsString::from("no_proxy"), OsString::new()));
    }

    for (key, value) in extra_env {
        env_pairs.push((OsString::from(key), (*value).to_os_string()));
    }

    env_pairs
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    MacOsSeatbelt,
    LinuxSandbox,
}

pub(crate) struct LaunchGuard {
    #[cfg(target_os = "linux")]
    _linux: Option<linux::LaunchGuard>,
    #[cfg(target_os = "macos")]
    _seatbelt: Option<seatbelt::SeatbeltGuard>,
}

struct PreparedCommand {
    command: Command,
    _guard: LaunchGuard,
}

impl Backend {
    #[cfg(target_os = "macos")]
    fn launch(
        self,
        command: &permissions::Command,
        ctx: &LaunchContext<'_>,
    ) -> Result<PreparedCommand, SandboxError> {
        match self {
            Self::MacOsSeatbelt => {
                let prepared = seatbelt::prepare_launch(command, ctx)?;
                Ok(PreparedCommand {
                    command: prepared.command,
                    _guard: LaunchGuard {
                        _seatbelt: Some(prepared._guard),
                    },
                })
            }
            Self::LinuxSandbox => Err(SandboxError::BackendUnavailable),
        }
    }

    #[cfg(target_os = "linux")]
    fn launch(
        self,
        command: &permissions::Command,
        ctx: &LaunchContext<'_>,
    ) -> Result<PreparedCommand, SandboxError> {
        match self {
            Self::LinuxSandbox => {
                let prepared = linux::prepare_launch(command, ctx)?;
                Ok(PreparedCommand {
                    command: prepared.command,
                    _guard: LaunchGuard {
                        _linux: Some(prepared._guard),
                    },
                })
            }
            Self::MacOsSeatbelt => Err(SandboxError::BackendUnavailable),
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    fn launch(
        self,
        _: &permissions::Command,
        _: &LaunchContext<'_>,
    ) -> Result<PreparedCommand, SandboxError> {
        Err(SandboxError::BackendUnavailable)
    }
}

fn verify_native_backend() -> Option<Backend> {
    static NATIVE_BACKEND: std::sync::OnceLock<Option<Backend>> = std::sync::OnceLock::new();
    *NATIVE_BACKEND.get_or_init(|| {
        #[cfg(target_os = "linux")]
        {
            let driver = linux::active_driver()?;
            if !net_proxy::is_available() {
                return None;
            }
            if linux::probe_native_driver(driver).unwrap_or(false) {
                return Some(Backend::LinuxSandbox);
            }
            None
        }
        #[cfg(target_os = "macos")]
        {
            if !net_proxy::is_available() {
                return None;
            }
            if seatbelt::probe_native().unwrap_or(false) {
                return Some(Backend::MacOsSeatbelt);
            }
            None
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            None
        }
    })
}

/// Admission for a native subprocess tree requires a verified enforcement
/// backend covering both the agent service and its model-controlled tools.
/// Runs a live behavioral containment probe at most once per harness process.
pub fn require_native_execution() -> Result<(), SandboxError> {
    verify_native_backend()
        .map(|_| ())
        .ok_or(SandboxError::NativeUnavailable)
}

/// Check route eligibility without launching the requested command. The
/// trusted backend probe runs at most once per harness process.
pub fn select(
    command: &permissions::Command,
    scope: &Scope,
    root: &ProjectRoot,
) -> Result<Backend, SandboxError> {
    if scope.route == Route::NativeAgent {
        require_native_execution()?;
        // Native agents must be launched via `spawn_native_agent(...)` with an
        // explicit disjoint account home and workspace access mode, never via
        // the one-shot `LocalShell` `sandbox::run` launcher.
        return Err(SandboxError::UnsupportedScope);
    }
    if scope.requires_network {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            if !net_proxy::is_available() {
                return Err(SandboxError::NetworkUnavailable);
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            return Err(SandboxError::NetworkUnavailable);
        }
    }
    classify_executable(&command.executable, root.path())?;
    root.check_working_directory(&command.working_dir)
        .map_err(|_| SandboxError::UnsupportedScope)?;
    if scope.read.len().saturating_add(scope.write.len()) > MAX_SCOPE_PATHS {
        return Err(SandboxError::UnsupportedScope);
    }
    #[cfg(target_os = "macos")]
    {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *AVAILABLE.get_or_init(|| seatbelt::probe().unwrap_or(false)) {
            return Ok(Backend::MacOsSeatbelt);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if linux::is_available() {
            return Ok(Backend::LinuxSandbox);
        }
    }
    Err(SandboxError::BackendUnavailable)
}

#[cfg(test)]
mod s06_env_tests {
    use super::*;

    #[test]
    fn validate_native_extra_env_blocks_linker_vcs_and_shell_injection_vars() {
        for forbidden in [
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTFLAGS",
            "CARGO_HOME",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "SSH_ASKPASS",
            "SSL_CERT_FILE",
            "NODE_EXTRA_CA_CERTS",
            "PYTHONHOME",
            "ZDOTDIR",
            "BASH_FUNC_myfn%%",
            "AGY_CLI_DISABLE_AUTO_UPDATE",
        ] {
            assert!(
                matches!(
                    validate_native_extra_env(&[(forbidden, OsStr::new("evil"))]),
                    Err(SandboxError::UnsupportedScope)
                ),
                "expected {forbidden} to be rejected"
            );
        }
        assert!(validate_native_extra_env(&[("MY_APP_MODE", OsStr::new("dev"))]).is_ok());
    }
}
