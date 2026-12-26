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
    ffi::OsString,
    fs::{self, File},
    io::Read,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode},
};

use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    paths::{PathError, ProjectRoot},
    permissions::{self, Effect, PermissionPolicy, Subject},
    subprocess::{Cancellation, Limits, ProcessEvidence, SupervisorError},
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
const DEFAULT_MAX_OPEN_FILES: u64 = 256;
const CARGO_MAX_OPEN_FILES: u64 = 1024;
const NETWORK_RELAY_PROCESS_HEADROOM: u64 = 48;
const NETWORK_RELAY_FD_HEADROOM: u64 = 96;
const DEFAULT_MAX_FILE_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const CARGO_MAX_FILE_SIZE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_MAX_DATA_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const CARGO_MAX_DATA_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[cfg(target_os = "macos")]
const DEFAULT_MAX_ADDRESS_SPACE_BYTES: u64 = 16 * 1024 * 1024 * 1024;
#[cfg(target_os = "macos")]
const CARGO_MAX_ADDRESS_SPACE_BYTES: u64 = 32 * 1024 * 1024 * 1024;

#[cfg(not(target_os = "macos"))]
const DEFAULT_MAX_ADDRESS_SPACE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
#[cfg(not(target_os = "macos"))]
const CARGO_MAX_ADDRESS_SPACE_BYTES: u64 = 6 * 1024 * 1024 * 1024;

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
pub struct Scope {
    pub route: Route,
    pub read: Vec<PathBuf>,
    pub write: Vec<PathBuf>,
    pub requires_network: bool,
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
}

pub(crate) struct LaunchContext<'a> {
    pub(crate) project_root: &'a Path,
    pub(crate) tool_profile: ToolProfile,
    pub(crate) canonical_executable: &'a Path,
    pub(crate) scopes: &'a [ResolvedScope],
    pub(crate) masked: &'a [MaskedEntry],
    pub(crate) excluded_roots: &'a [PathBuf],
    pub(crate) worker_slot: Option<&'a WorkerSlotDirs>,
    pub(crate) requires_network: bool,
    pub(crate) net_proxy: Option<&'a NetProxyBinding>,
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

fn build_child_environment(
    root: &ProjectRoot,
    tool_profile: ToolProfile,
    command: &permissions::Command,
    canonical_executable: &Path,
    worker_slot: Option<&WorkerSlotDirs>,
    proxy_port: Option<u16>,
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
    if let Some(port) = proxy_port {
        let proxy_url = OsString::from(format!("http://127.0.0.1:{port}"));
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
            let rel = crate::paths::relative(path)?;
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
        for (path, is_dir) in root.collect_masked_entries_in_dir(dir_rel)? {
            let entry = masked_map.entry(path).or_insert(false);
            *entry |= is_dir;
        }
    }
    let masked: Vec<MaskedEntry> = masked_map
        .into_iter()
        .map(|(path, is_dir)| MaskedEntry { path, is_dir })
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
        let proxy = net_proxy::EgressProxy::start_tcp(usable_grants, has_project_files)?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let proxy: net_proxy::EgressProxy = return Err(SandboxError::NetworkUnavailable);

        let binding = NetProxyBinding {
            client_proxy_port: proxy.client_proxy_port(),
            unix_socket_path: proxy.unix_socket_path().map(Path::to_path_buf),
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
        requires_network: scope.requires_network,
        net_proxy: proxy_binding.as_ref(),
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
        proxy_binding.as_ref().map(|b| b.client_proxy_port),
    );
    let env_refs: Vec<(&str, &std::ffi::OsStr)> =
        env_owned.iter().map(|(k, v)| (*k, v.as_os_str())).collect();

    let evidence = crate::subprocess::supervise_with_env(
        prepared.command,
        &command.working_dir,
        limits,
        cancellation,
        &env_refs,
    );
    drop(prepared._guard);
    drop(active_proxy);
    Ok(evidence?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    MacOsSeatbelt,
    LinuxSandbox,
}

struct LaunchGuard {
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

/// Admission for a native subprocess tree requires a verified enforcement
/// backend covering both the agent service and its model-controlled tools.
pub fn require_native_execution() -> Result<(), SandboxError> {
    Err(SandboxError::NativeUnavailable)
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
