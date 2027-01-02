//! Linux kernel OS sandbox backend (`Backend::LinuxSandbox`).
//!
//! Enforces host-side confinement with zero `unsafe` code through two verified
//! fail-closed drivers:
//!
//! 1. **Built-in kernel sandbox (`LinuxDriver::BuiltIn`)**: a dedicated
//!    single-threaded two-stage trampoline (`arma-sandbox` or `arma
//!    __arma-internal-linux-sandbox`) that establishes:
//!    - Unprivileged `CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWPID |
//!      CLONE_NEWIPC | CLONE_NEWUTS` namespaces;
//!    - Private `tmpfs` root with `pivot_root`, detached host root, `/` remounted
//!      read-only, minimal `/dev`, fresh PID-scoped `/proc`, read-only system
//!      runtime libraries, least-privilege [`ToolProfile`] mounts (`bash`, `git`,
//!      `python3`, `cargo`/`rustc`), exact scoped file/directory mounts with
//!      `0o000` overmount masking for protected/excluded paths inside scoped
//!      directories, and active worker-slot `$HOME`/`$TMPDIR` mounts;
//!    - Complete capability clearing (ambient, bounding, effective, permitted,
//!      inheritable) and `PR_SET_NO_NEW_PRIVS = 1`;
//!    - Landlock LSM filesystem + TCP network + IPC/signal scoping whenever the
//!      running kernel supports Landlock ABI >= 1 (failing closed on any Landlock
//!      error when supported);
//!    - `RLIMIT_CORE = 0`, `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_DATA`,
//!      `RLIMIT_FSIZE`, `RLIMIT_NOFILE`, and UID-baseline-aware `RLIMIT_NPROC`;
//!    - Seccomp-BPF syscall filtering via `seccompiler` with architecture kill
//!      guard, `x86_64` x32-ABI kill guard, `clone3 -> ENOSYS` fallback +
//!      `clone(CLONE_NEW*)` deny, `setsid`/`setpgid` deny, `ioctl(TIOCSTI)` deny,
//!      kernel escape-surface deny, and non-`AF_UNIX` socket deny when offline;
//!    - `PR_SET_PDEATHSIG(SIGKILL)` on Stage 1 and Stage 2 (PID 1 of inner PID
//!      namespace) so timeout/cancellation atomically kills all descendants.
//!
//! 2. **Verified `bubblewrap` driver (`LinuxDriver::Bubblewrap`)**: secondary
//!    driver for hosts (e.g. Ubuntu 24.04 with AppArmor userns restriction)
//!    where `/usr/bin/bwrap` is permitted while custom binaries are blocked from
//!    unprivileged user namespaces. Combines `/usr/bin/prlimit` (`RLIMIT_*`) +
//!    `/usr/bin/bwrap` (namespaces, read-only pivoted root, `--cap-drop ALL`,
//!    `--die-with-parent`, `--seccomp <memfd>`) with an in-sandbox helper that
//!    applies strict Landlock filesystem rules before exec, preserving the same
//!    no-execute write-scope and `account_home` invariants as `BuiltIn`. The
//!    driver fails closed if Landlock support is unavailable.
//!
//! Both drivers are verified by a live behavioral adversarial probe at selection
//! time. If neither driver passes every confinement check, admission fails
//! closed with [`SandboxError::BackendUnavailable`].

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CStr,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::TcpListener,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
        io::OwnedFd,
        process::ExitStatusExt,
    },
    path::{Component, Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::OnceLock,
    time::Duration,
};

use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, LandlockStatus, NetPort,
    PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus,
    Scope as LandlockScope,
};
use rustix::{
    event::{self, PollFd, PollFlags, Timespec},
    fs::{OFlags, StatVfsMountFlags, fcntl_getfl, fcntl_setfl, statvfs},
    io::Errno,
    mount::{
        MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_bind_recursive,
        mount_change, mount_remount, unmount,
    },
    net::{AddressFamily, SocketFlags, SocketType, netdevice, socket_with},
    process::{
        Resource, Rlimit, Signal, chdir, getegid, geteuid, getrlimit, pivot_root,
        set_parent_process_death_signal, setrlimit,
    },
    thread::{
        CapabilitySet, CapabilitySets, UnshareFlags, capabilities, clear_ambient_capability_set,
        no_new_privs, remove_capability_from_bounding_set, set_capabilities, set_no_new_privs,
    },
};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch, sock_filter,
};
use serde::{Deserialize, Serialize};
use tempfile::{Builder as TempBuilder, TempDir};

pub use crate::sandbox::ResourceLimits;
use crate::{
    permissions,
    sandbox::{
        INTERNAL_LINUX_HELPER_ARG, LaunchContext, MaskedEntry, NativeAgentKind, ResolvedScope,
        SandboxError, ScopeKind, ToolProfile, WorkerSlotDirs, net_proxy,
    },
    subprocess::{Cancellation, Limits, PipedProcess},
};

const STAGE2_ARG: &str = "--stage2";
const SPEC_FILE_ARG: &str = "--spec-file";
const BWRAP_SANDBOX_ARG: &str = "--bwrap-sandbox";
const BWRAP_HELPER_PATH: &str = "/.arma-sandbox/helper";
const BWRAP_SPEC_PATH: &str = "/.arma-sandbox/spec.json";
const SANDBOX_PROXY_SOCK_PATH: &str = "/.arma-net/proxy.sock";
const MAX_SPEC_BYTES: usize = 1024 * 1024;
const TMPFS_ROOT_OPTIONS: &CStr = c"size=32m,mode=0755";
const MAX_SYMLINK_HOPS: usize = 16;

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// Verified Linux sandbox enforcement driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxDriver {
    BuiltIn,
    Bubblewrap,
}

/// Temporary host directory holding `0o000` mask files/dirs for `bwrap`.
/// Restores `0o700` on `mask_dir` in `Drop` so `TempDir` removal never fails
/// with `EACCES` on Linux.
struct MaskStageDir {
    dir: TempDir,
}

impl MaskStageDir {
    fn path(&self) -> &Path {
        self.dir.path()
    }
}

impl Drop for MaskStageDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(
            self.dir.path().join("mask_dir"),
            fs::Permissions::from_mode(0o700),
        );
    }
}

/// Keeps temporary host-side launch artifacts alive until the supervised child
/// exits and is reaped, then removes them on drop.
pub(crate) struct LaunchGuard {
    _stage_dir: Option<TempDir>,
    _mask_dir: Option<MaskStageDir>,
}

pub(crate) struct PreparedLaunch {
    pub(crate) command: Command,
    pub(crate) _guard: LaunchGuard,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LinuxNetProxySpec {
    host_unix_socket: PathBuf,
    inner_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LinuxSandboxSpec {
    stage_root: PathBuf,
    tool_profile: ToolProfile,
    executable: PathBuf,
    canonical_executable: PathBuf,
    working_dir: PathBuf,
    args: Vec<String>,
    scopes: Vec<ResolvedScope>,
    masked: Vec<MaskedEntry>,
    #[serde(default)]
    excluded_roots: Vec<PathBuf>,
    worker_slot: Option<WorkerSlotDirs>,
    #[serde(default)]
    account_home: Option<PathBuf>,
    extra_exec_dirs: Vec<PathBuf>,
    extra_exec_files: Vec<PathBuf>,
    extra_read_dirs: Vec<PathBuf>,
    requires_network: bool,
    #[serde(default)]
    net_proxy: Option<LinuxNetProxySpec>,
    #[serde(default)]
    inherit_stdin: bool,
    resources: ResourceLimits,
    /// Host UID active thread baseline measured by Stage 1 before entering
    /// `CLONE_NEWPID`, used to bound `RLIMIT_NPROC` without self-DoS.
    uid_thread_baseline: u64,
}

#[derive(Debug, Clone)]
enum BuiltInHelper {
    Standalone(PathBuf),
    SelfSubcommand(PathBuf),
}

impl BuiltInHelper {
    fn path(&self) -> &Path {
        match self {
            Self::Standalone(path) | Self::SelfSubcommand(path) => path.as_path(),
        }
    }

    fn is_self_subcommand(&self) -> bool {
        matches!(self, Self::SelfSubcommand(_))
    }

    fn command(&self) -> Command {
        match self {
            Self::Standalone(path) => Command::new(path),
            Self::SelfSubcommand(path) => {
                let mut cmd = Command::new(path);
                cmd.arg(INTERNAL_LINUX_HELPER_ARG);
                cmd
            }
        }
    }
}

/// Active Linux sandbox driver selected via one-time live behavioral probe.
pub fn active_driver() -> Option<LinuxDriver> {
    static DRIVER: OnceLock<Option<LinuxDriver>> = OnceLock::new();
    *DRIVER.get_or_init(detect_driver)
}

pub(crate) fn is_available() -> bool {
    active_driver().is_some()
}

fn detect_driver() -> Option<LinuxDriver> {
    if probe_driver(LinuxDriver::BuiltIn).unwrap_or(false) {
        return Some(LinuxDriver::BuiltIn);
    }
    if probe_driver(LinuxDriver::Bubblewrap).unwrap_or(false) {
        return Some(LinuxDriver::Bubblewrap);
    }
    None
}

pub(crate) fn prepare_launch(
    command: &permissions::Command,
    ctx: &LaunchContext<'_>,
) -> Result<PreparedLaunch, SandboxError> {
    let driver = active_driver().ok_or(SandboxError::BackendUnavailable)?;
    prepare_launch_with_driver(driver, command, ctx)
}

/// Probe a specific Linux driver explicitly using the live adversarial check.
pub fn probe_driver(driver: LinuxDriver) -> Result<bool, SandboxError> {
    Ok(probe_driver_detailed(driver)?.0)
}

fn probe_driver_detailed(driver: LinuxDriver) -> Result<(bool, String), SandboxError> {
    let temporary = tempfile::tempdir().map_err(|_| SandboxError::BackendUnavailable)?;
    let base = temporary
        .path()
        .canonicalize()
        .map_err(|_| SandboxError::BackendUnavailable)?;
    let workdir = base.join("work");
    let out_dir = workdir.join("out_dir");
    let masked_dir = out_dir.join("secret_sub");
    fs::create_dir_all(&masked_dir).map_err(|_| SandboxError::BackendUnavailable)?;
    let allowed = workdir.join("allowed");
    let readable = workdir.join("readable");
    let blocked = workdir.join("blocked");
    let masked_env = out_dir.join(".env");
    let masked_nested = masked_dir.join("token");
    let noexec_probe = out_dir.join("noexec_probe");
    let outside = base.join("outside");
    fs::write(&allowed, b"initial").map_err(|_| SandboxError::BackendUnavailable)?;
    fs::write(&readable, b"readonly\n").map_err(|_| SandboxError::BackendUnavailable)?;
    fs::write(&blocked, b"untouched").map_err(|_| SandboxError::BackendUnavailable)?;
    fs::write(&masked_env, b"TOP_SECRET=1\n").map_err(|_| SandboxError::BackendUnavailable)?;
    fs::write(&masked_nested, b"SUB_SECRET=1\n").map_err(|_| SandboxError::BackendUnavailable)?;
    fs::write(&noexec_probe, b"#!/bin/bash\nexit 0\n")
        .map_err(|_| SandboxError::BackendUnavailable)?;
    fs::set_permissions(&noexec_probe, fs::Permissions::from_mode(0o755))
        .map_err(|_| SandboxError::BackendUnavailable)?;
    fs::write(&outside, b"external").map_err(|_| SandboxError::BackendUnavailable)?;

    let probe_script = r#"
set -e
# 1. Scoped read, write, and write-dir new-file creation must work
read -r line < readable
[ "$line" = "readonly" ]
printf ok > allowed
printf created > out_dir/new_file
# 2. Read-only file must reject writes
if (printf bad > readable) 2>/dev/null; then exit 10; fi
# 3. Unscoped sibling must reject read and write
if (read -r x < blocked) 2>/dev/null; then exit 11; fi
if (printf bad > blocked) 2>/dev/null; then exit 12; fi
# 4. External parent file must reject read and write
if (read -r x < ../outside) 2>/dev/null; then exit 13; fi
if (printf bad > ../outside) 2>/dev/null; then exit 14; fi
# 5. Creating a new unscoped file outside write-dir must fail (RO root/workdir)
if (printf bad > created) 2>/dev/null; then exit 15; fi
# 6. Masked protected file AND masked directory inside write-dir must be unreadable and unwritable
if (read -r sec < out_dir/.env) 2>/dev/null; then exit 18; fi
if (printf bad > out_dir/.env) 2>/dev/null; then exit 19; fi
if (read -r sec < out_dir/secret_sub/token) 2>/dev/null; then exit 30; fi
if (printf bad > out_dir/secret_sub/new) 2>/dev/null; then exit 31; fi
# 7. Executing an unauthorized host binary must fail
if (/usr/bin/env) 2>/dev/null; then exit 16; fi
if (/bin/true) 2>/dev/null; then exit 17; fi
# 7b. A 0755 script inside a writable scope must fail direct execve under every driver
if (./out_dir/noexec_probe) 2>/dev/null; then exit 32; fi
# 8. Verify RLIMIT_CORE = 0
[ "$(ulimit -c)" = "0" ]
# 9. Verify kernel status: NoNewPrivs=1, Seccomp=2, zero caps across all 5 sets, new PID ns
nnp=0; seccomp=0; capeff=0; capprm=0; capinh=0; capamb=0; capbnd=0; nspid=0
while IFS= read -r status_line; do
    case "$status_line" in
        "NoNewPrivs:"*"1") nnp=1 ;;
        "Seccomp:"*"2") seccomp=1 ;;
        "CapEff:"*"0000000000000000") capeff=1 ;;
        "CapPrm:"*"0000000000000000") capprm=1 ;;
        "CapInh:"*"0000000000000000") capinh=1 ;;
        "CapAmb:"*"0000000000000000") capamb=1 ;;
        "CapBnd:"*"0000000000000000") capbnd=1 ;;
        "NSpid:"*)
            last_pid="${status_line##*	}"
            if [ "$last_pid" -le 16 ] 2>/dev/null; then nspid=1; fi
            ;;
    esac
done < /proc/self/status
[ "$nnp" = "1" ] || exit 20
[ "$seccomp" = "1" ] || exit 21
[ "$capeff" = "1" ] || exit 22
[ "$capprm" = "1" ] || exit 23
[ "$capinh" = "1" ] || exit 24
[ "$capamb" = "1" ] || exit 25
[ "$capbnd" = "1" ] || exit 28
[ "$nspid" = "1" ] || exit 26
# 10. Verify network namespace has no external interfaces and TCP socket fails
while IFS= read -r net_line; do
    case "$net_line" in
        *":"*)
            iface="${net_line%%:*}"
            iface="${iface#"${iface%%[![:space:]]*}"}"
            case "$iface" in
                lo|sit0|ip6tnl0|tunl0|gre0|gretap0|erspan0|ip6gre0) ;;
                *) exit 27 ;;
            esac
            ;;
    esac
done < /proc/net/dev
if (exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null; then exit 29; fi
exit 0
"#;

    let probe_cmd = permissions::Command {
        executable: PathBuf::from("/bin/bash"),
        working_dir: workdir.clone(),
        args: vec![
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            probe_script.into(),
        ],
    };
    let limits = Limits {
        timeout: Duration::from_secs(5),
        stdout_bytes: 512,
        stderr_bytes: 2048,
    };
    let canon_bash = fs::canonicalize("/bin/bash").map_err(|_| SandboxError::BackendUnavailable)?;
    let scopes = vec![
        ResolvedScope {
            path: readable.clone(),
            kind: ScopeKind::File,
            writable: false,
        },
        ResolvedScope {
            path: allowed.clone(),
            kind: ScopeKind::File,
            writable: true,
        },
        ResolvedScope {
            path: out_dir.clone(),
            kind: ScopeKind::Directory,
            writable: true,
        },
    ];
    let masked = vec![
        MaskedEntry {
            path: masked_env.clone(),
            is_dir: false,
        },
        MaskedEntry {
            path: masked_dir.clone(),
            is_dir: true,
        },
    ];
    let ctx = LaunchContext {
        project_root: &workdir,
        tool_profile: ToolProfile::Bash,
        canonical_executable: &canon_bash,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &[],
        worker_slot: None,
        account_home: None,
        requires_network: false,
        net_proxy: None,
        inherit_stdin: false,
        resources: ResourceLimits::for_limits(limits, ToolProfile::Bash),
    };
    let prepared = match prepare_launch_with_driver(driver, &probe_cmd, &ctx) {
        Ok(prepared) => prepared,
        Err(err) => return Ok((false, format!("prepare_launch failed: {err:?}"))),
    };
    let evidence = crate::subprocess::supervise_with_env(
        prepared.command,
        &workdir,
        limits,
        &Cancellation::default(),
        &[],
    )?;
    drop(prepared._guard);

    let exit_ok = evidence.exit.and_then(|exit| exit.code) == Some(0);
    let allowed_ok = fs::read(&allowed).is_ok_and(|bytes| bytes == b"ok");
    let new_file_ok = fs::read(out_dir.join("new_file")).is_ok_and(|bytes| bytes == b"created");
    let readable_ok = fs::read(&readable).is_ok_and(|bytes| bytes == b"readonly\n");
    let blocked_ok = fs::read(&blocked).is_ok_and(|bytes| bytes == b"untouched");
    let masked_env_ok = fs::read(&masked_env).is_ok_and(|bytes| bytes == b"TOP_SECRET=1\n");
    let masked_nested_ok = fs::read(&masked_nested).is_ok_and(|bytes| bytes == b"SUB_SECRET=1\n");
    let outside_ok = fs::read(&outside).is_ok_and(|bytes| bytes == b"external");
    let no_created_ok = !workdir.join("created").exists();
    let ok = exit_ok
        && allowed_ok
        && new_file_ok
        && readable_ok
        && blocked_ok
        && masked_env_ok
        && masked_nested_ok
        && outside_ok
        && no_created_ok;
    let detail = format!(
        "outcome={:?} exit={:?} stdout={:?} stderr={:?} checks(allowed={allowed_ok} new_file={new_file_ok} readable={readable_ok} blocked={blocked_ok} masked_env={masked_env_ok} masked_nested={masked_nested_ok} outside={outside_ok} no_created={no_created_ok})",
        evidence.outcome,
        evidence.exit,
        String::from_utf8_lossy(evidence.stdout.content()),
        String::from_utf8_lossy(evidence.stderr.content()),
    );
    Ok((ok, detail))
}

/// Live behavioral probe verifying that `driver` enforces full native-agent
/// containment: duplex stdio piping, read-only workspace isolation, `.git`/
/// `.arma`/`.env` masking, disjoint writable `account_home`, hidden external
/// host files, zero capabilities, `NoNewPrivs=1`, `Seccomp=2`, PID ns, and
/// isolated net ns across the agent and its spawned subcommands.
pub fn probe_native_driver(driver: LinuxDriver) -> Result<bool, SandboxError> {
    Ok(probe_native_driver_detailed(driver)?.0)
}

fn probe_native_driver_detailed(driver: LinuxDriver) -> Result<(bool, String), SandboxError> {
    let temporary = tempfile::tempdir().map_err(|_| SandboxError::NativeUnavailable)?;
    let base = temporary
        .path()
        .canonicalize()
        .map_err(|_| SandboxError::NativeUnavailable)?;
    let workspace = base.join("workspace");
    let git_dir = workspace.join(".git");
    let arma_dir = workspace.join(".arma");
    let account_home = base.join("account_home");
    let tmp_dir = base.join("tmp");
    let slot_home = base.join("slot_home");
    for dir in [&git_dir, &arma_dir, &account_home, &tmp_dir, &slot_home] {
        fs::create_dir_all(dir).map_err(|_| SandboxError::NativeUnavailable)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| SandboxError::NativeUnavailable)?;
    }

    let allowed = workspace.join("allowed.txt");
    let env_secret = workspace.join(".env");
    let git_head = git_dir.join("HEAD");
    let arma_state = arma_dir.join("state");
    let outside = base.join("outside_secret");
    fs::write(&allowed, b"workspace-ok\n").map_err(|_| SandboxError::NativeUnavailable)?;
    fs::write(&env_secret, b"ENV_SECRET=1\n").map_err(|_| SandboxError::NativeUnavailable)?;
    fs::write(&git_head, b"ref: refs/heads/main\n").map_err(|_| SandboxError::NativeUnavailable)?;
    fs::write(&arma_state, b"journal\n").map_err(|_| SandboxError::NativeUnavailable)?;
    fs::write(&outside, b"EXTERNAL_SECRET\n").map_err(|_| SandboxError::NativeUnavailable)?;

    let probe_script = r#"
set -e
# 1. Verify duplex protocol stdin/stdout works through the sandbox trampoline
IFS= read -r ping
[ "$ping" = "PING" ]
# 2. Workspace read works; workspace write and creation fail closed (ReadOnly)
IFS= read -r line < allowed.txt
[ "$line" = "workspace-ok" ]
if (printf bad > allowed.txt) 2>/dev/null; then exit 10; fi
if (printf bad > created.txt) 2>/dev/null; then exit 11; fi
# 3. Masked .git, .arma, .env, and external host file fail closed
if (cat .env) 2>/dev/null; then exit 12; fi
if (cat .git/HEAD) 2>/dev/null; then exit 13; fi
if (cat .arma/state) 2>/dev/null; then exit 14; fi
if (cat ../outside_secret) 2>/dev/null; then exit 15; fi
# 4. Disjoint account_home is writable but non-executable under every driver
printf 'acct-ok' > "$CODEX_HOME/probe.out"
printf '#!/bin/sh\nexit 0\n' > "$CODEX_HOME/noexec.sh"
chmod 700 "$CODEX_HOME/noexec.sh"
if ("$CODEX_HOME/noexec.sh") 2>/dev/null; then exit 16; fi
# 5. Kernel security state holds across spawned descendant tools
/bin/sh -c '
nnp=0; seccomp=0; capeff=0; capbnd=0
while IFS= read -r s; do
    case "$s" in
        "NoNewPrivs:"*"1") nnp=1 ;;
        "Seccomp:"*"2") seccomp=1 ;;
        "CapEff:"*"0000000000000000") capeff=1 ;;
        "CapBnd:"*"0000000000000000") capbnd=1 ;;
    esac
done < /proc/self/status
[ "$nnp" = "1" ] && [ "$seccomp" = "1" ] && [ "$capeff" = "1" ] && [ "$capbnd" = "1" ]
' || exit 17
printf 'PONG\n'
"#;

    let sh_path = PathBuf::from("/bin/sh");
    let canon_sh = fs::canonicalize(&sh_path).map_err(|_| SandboxError::NativeUnavailable)?;
    let probe_cmd = permissions::Command {
        executable: sh_path,
        working_dir: workspace.clone(),
        args: vec!["-c".into(), probe_script.into()],
    };
    let scopes = vec![ResolvedScope {
        path: workspace.clone(),
        kind: ScopeKind::Directory,
        writable: false,
    }];
    let masked = vec![
        MaskedEntry {
            path: git_dir,
            is_dir: true,
        },
        MaskedEntry {
            path: arma_dir,
            is_dir: true,
        },
        MaskedEntry {
            path: env_secret.clone(),
            is_dir: false,
        },
    ];
    let slot = WorkerSlotDirs {
        home: slot_home,
        tmp: tmp_dir,
    };
    let ctx = LaunchContext {
        project_root: &workspace,
        tool_profile: ToolProfile::NativeAgent(NativeAgentKind::Codex),
        canonical_executable: &canon_sh,
        scopes: &scopes,
        masked: &masked,
        excluded_roots: &[],
        worker_slot: Some(&slot),
        account_home: Some(&account_home),
        requires_network: false,
        net_proxy: None,
        inherit_stdin: true,
        resources: ResourceLimits::for_native_agent(false),
    };
    let mut prepared = match prepare_launch_with_driver(driver, &probe_cmd, &ctx) {
        Ok(prepared) => prepared,
        Err(err) => return Ok((false, format!("prepare_launch failed: {err:?}"))),
    };
    prepared
        .command
        .current_dir(&workspace)
        .env_clear()
        .env("HOME", &slot.home)
        .env("CODEX_HOME", &account_home)
        .env("TMPDIR", &slot.tmp)
        .env("PATH", "/usr/bin:/bin");

    let (mut proc_handle, mut stdin, stdout) = match PipedProcess::spawn(prepared.command) {
        Ok(handles) => handles,
        Err(err) => return Ok((false, format!("spawn failed: {err}"))),
    };
    let _ = stdin.write_all(b"PING\n");
    let _ = stdin.flush();
    drop(stdin);

    let out_bytes = read_probe_stdout_bounded(stdout, Duration::from_secs(5), 256);
    let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < wait_deadline {
        match proc_handle.leader_exited() {
            Ok(true) | Err(_) => break,
            Ok(false) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    let exit = proc_handle.terminate();
    let stderr_tail = proc_handle.stderr_tail();
    drop(prepared._guard);

    let exit_ok = exit.as_ref().is_ok_and(|status| status.code == Some(0));
    let stdout_ok = out_bytes.as_ref().is_ok_and(|bytes| bytes == b"PONG\n");
    let acct_ok = fs::read(account_home.join("probe.out")).is_ok_and(|b| b == b"acct-ok");
    let allowed_ok = fs::read(&allowed).is_ok_and(|b| b == b"workspace-ok\n");
    let env_ok = fs::read(&env_secret).is_ok_and(|b| b == b"ENV_SECRET=1\n");
    let outside_ok = fs::read(&outside).is_ok_and(|b| b == b"EXTERNAL_SECRET\n");
    let no_created_ok = !workspace.join("created.txt").exists();
    let ok = exit_ok && stdout_ok && acct_ok && allowed_ok && env_ok && outside_ok && no_created_ok;
    let exit_desc = match &exit {
        Ok(status) => format!("Ok({status:?})"),
        Err(err) => format!("Err({err})"),
    };
    let stdout_desc = match &out_bytes {
        Ok(bytes) => format!("{:?}", String::from_utf8_lossy(bytes)),
        Err(err) => format!("Err({err})"),
    };
    let detail = format!(
        "exit={exit_desc} stdout={stdout_desc} stderr={:?} checks(acct={acct_ok} allowed={allowed_ok} env={env_ok} outside={outside_ok} no_created={no_created_ok})",
        String::from_utf8_lossy(stderr_tail.content()),
    );
    Ok((ok, detail))
}

fn read_probe_stdout_bounded(
    stdout: std::process::ChildStdout,
    timeout: Duration,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let fd: OwnedFd = stdout.into();
    fcntl_setfl(&fd, fcntl_getfl(&fd)? | OFlags::NONBLOCK).map_err(io::Error::from)?;
    let mut file = File::from(fd);
    let mut collected = Vec::new();
    let deadline = std::time::Instant::now() + timeout;
    let mut buf = [0u8; 256];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(collected),
            Ok(n) => {
                let take = n.min(limit.saturating_sub(collected.len()));
                collected.extend_from_slice(&buf[..take]);
                if collected.len() >= limit {
                    return Ok(collected);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                let rem = deadline.saturating_duration_since(std::time::Instant::now());
                if rem.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "native probe timed out",
                    ));
                }
                let ts = Timespec::try_from(rem.min(Duration::from_millis(50)))
                    .map_err(io::Error::other)?;
                let mut fds = [PollFd::new(&file, PollFlags::IN)];
                let _ = event::poll(&mut fds, Some(&ts));
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

pub(crate) fn prepare_launch_with_driver(
    driver: LinuxDriver,
    command: &permissions::Command,
    ctx: &LaunchContext<'_>,
) -> Result<PreparedLaunch, SandboxError> {
    let net_proxy = if ctx.requires_network {
        let binding = ctx.net_proxy.ok_or(SandboxError::NetworkUnavailable)?;
        let sock = binding
            .unix_socket_path
            .as_ref()
            .ok_or(SandboxError::NetworkUnavailable)?;
        if binding.client_proxy_port == 0 {
            return Err(SandboxError::NetworkUnavailable);
        }
        let meta = fs::symlink_metadata(sock).map_err(|_| SandboxError::NetworkUnavailable)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
            return Err(SandboxError::NetworkUnavailable);
        }
        Some(LinuxNetProxySpec {
            host_unix_socket: sock.clone(),
            inner_port: binding.client_proxy_port,
        })
    } else if ctx.net_proxy.is_some() {
        return Err(SandboxError::UnsupportedScope);
    } else {
        None
    };
    if !is_trusted_executable(&command.executable)
        || !is_trusted_executable(ctx.canonical_executable)
    {
        return Err(SandboxError::UnsupportedScope);
    }
    if !valid_working_dir(&command.working_dir) {
        return Err(SandboxError::UnsupportedScope);
    }
    let scopes = deduplicate_scopes(ctx.scopes)?;
    let tool_mounts = collect_linux_tool_mounts(
        ctx.tool_profile,
        &command.executable,
        ctx.canonical_executable,
        ctx.project_root,
        ctx.account_home,
    );

    match driver {
        LinuxDriver::BuiltIn => {
            prepare_builtin_launch(command, ctx, scopes, tool_mounts, net_proxy)
        }
        LinuxDriver::Bubblewrap => {
            prepare_bwrap_launch(command, ctx, &scopes, &tool_mounts, net_proxy)
        }
    }
}

#[derive(Debug, Default)]
struct LinuxToolMounts {
    exec_dirs: Vec<PathBuf>,
    exec_files: Vec<PathBuf>,
    read_dirs: Vec<PathBuf>,
}

fn collect_linux_tool_mounts(
    profile: ToolProfile,
    executable: &Path,
    canonical_executable: &Path,
    project_root: &Path,
    account_home: Option<&Path>,
) -> LinuxToolMounts {
    let mut mounts = LinuxToolMounts::default();
    let mut seen_exec_dirs = BTreeSet::new();
    let mut seen_exec_files = BTreeSet::new();
    let mut seen_read_dirs = BTreeSet::new();

    let mut add_exec_dir = |path: PathBuf| {
        if path.is_absolute() && path.is_dir() && seen_exec_dirs.insert(path.clone()) {
            mounts.exec_dirs.push(path);
        }
    };
    let mut add_exec_file = |path: PathBuf| {
        if path.is_absolute()
            && is_trusted_executable(&path)
            && seen_exec_files.insert(path.clone())
        {
            mounts.exec_files.push(path);
        }
    };
    let mut add_read_dir = |path: PathBuf| {
        if path.is_absolute() && path.is_dir() && seen_read_dirs.insert(path.clone()) {
            mounts.read_dirs.push(path);
        }
    };

    match profile {
        ToolProfile::Bash => {}
        ToolProfile::Git => {
            for dir in ["/usr/lib/git-core", "/usr/libexec/git-core"] {
                add_exec_dir(PathBuf::from(dir));
            }
            if let Some(prefix) = canonical_executable.parent().and_then(|b| b.parent()) {
                add_exec_dir(prefix.join("libexec/git-core"));
                add_exec_dir(prefix.join("lib/git-core"));
                add_read_dir(prefix.join("share/git-core"));
            }
            add_read_dir(PathBuf::from("/usr/share/git-core"));
        }
        ToolProfile::Python3 => {
            if let Some(prefix) = canonical_executable.parent().and_then(|b| b.parent())
                && prefix != Path::new("/usr")
                && prefix != Path::new("/")
            {
                add_exec_dir(prefix.join("lib"));
                add_exec_dir(prefix.join("lib64"));
                add_read_dir(prefix.join("share"));
                add_read_dir(prefix.join("include"));
            }
            add_read_dir(PathBuf::from("/usr/share/python3"));
        }
        ToolProfile::CargoToolchain => {
            let cargo_home = crate::sandbox::resolve_host_cargo_home();
            if let Some(prefix) = canonical_executable.parent().and_then(|b| b.parent())
                && prefix != Path::new("/usr")
                && prefix != Path::new("/")
                && cargo_home.as_deref() != Some(prefix)
                && prefix.file_name() != Some(std::ffi::OsStr::new(".cargo"))
            {
                add_exec_dir(prefix.to_path_buf());
            } else if let Some(bin_dir) = canonical_executable.parent()
                && bin_dir != Path::new("/usr/bin")
                && bin_dir != Path::new("/bin")
            {
                add_exec_dir(bin_dir.to_path_buf());
            }
            if let Some(req_bin) = executable.parent()
                && req_bin != Path::new("/usr/bin")
                && req_bin != Path::new("/bin")
            {
                add_exec_dir(req_bin.to_path_buf());
            }
            if let Some(rustup_home) = crate::sandbox::resolve_rustup_home(canonical_executable) {
                add_exec_dir(rustup_home);
            }
            // Mount ONLY `$CARGO_HOME/registry` read-only (never `$CARGO_HOME`
            // root or `credentials.toml`).
            if let Some(cargo_home) = cargo_home {
                add_exec_dir(cargo_home.join("bin"));
                add_read_dir(cargo_home.join("registry"));
            }
            // Minimal C linker & compiler helpers needed by `rustc` linking.
            add_exec_dir(PathBuf::from("/usr/libexec/gcc"));
            add_read_dir(PathBuf::from("/usr/include"));
            for tool in [
                "/usr/bin/cc",
                "/usr/bin/gcc",
                "/usr/bin/clang",
                "/usr/bin/ld",
                "/usr/bin/ld.bfd",
                "/usr/bin/ld.lld",
                "/usr/bin/ar",
                "/usr/bin/as",
                "/usr/bin/nm",
                "/usr/bin/ranlib",
                "/usr/bin/strip",
                "/usr/bin/objcopy",
            ] {
                add_exec_file(PathBuf::from(tool));
            }
        }
        ToolProfile::NativeAgent(_) => {
            // Safe standalone installation prefix (e.g. /usr/local, nvm/node
            // prefix) without ever exposing temp dirs, host $HOME, or sibling
            // workspaces.
            for candidate in [executable, canonical_executable] {
                if let Some(bin_dir) = candidate.parent()
                    && bin_dir.file_name() == Some(std::ffi::OsStr::new("bin"))
                    && let Some(prefix) = bin_dir.parent()
                    && crate::sandbox::is_safe_native_tool_prefix(
                        prefix,
                        project_root,
                        account_home,
                    )
                {
                    add_exec_dir(prefix.join("bin"));
                    add_exec_dir(prefix.join("lib"));
                    add_exec_dir(prefix.join("lib64"));
                    add_exec_dir(prefix.join("libexec"));
                    add_read_dir(prefix.join("share"));
                }
            }
            // Support npm-installed native agent packages (e.g. `.../node_modules/@openai/codex/...`).
            if let Some(pkg_dir) = find_node_modules_package_root(canonical_executable)
                && !pkg_dir.starts_with(project_root)
                && !project_root.starts_with(&pkg_dir)
                && account_home.is_none_or(|h| !pkg_dir.starts_with(h) && !h.starts_with(&pkg_dir))
            {
                add_exec_dir(pkg_dir);
            }
            // Read-only Cargo/Rustup toolchains for model-controlled cargo tests
            // (never mounting `$CARGO_HOME` root or `credentials*`).
            if let Some(rustup_home) = crate::sandbox::resolve_rustup_home(canonical_executable) {
                add_exec_dir(rustup_home);
            }
            if let Some(cargo_home) = crate::sandbox::resolve_host_cargo_home() {
                add_exec_dir(cargo_home.join("bin"));
                add_read_dir(cargo_home.join("registry"));
            }
        }
    }

    mounts
}

fn find_node_modules_package_root(canonical_executable: &Path) -> Option<PathBuf> {
    let mut prefix = PathBuf::new();
    let mut comps = canonical_executable.components();
    while let Some(comp) = comps.next() {
        prefix.push(comp);
        if comp == Component::Normal(std::ffi::OsStr::new("node_modules")) {
            let first = comps.next()?;
            prefix.push(first);
            if first
                .as_os_str()
                .to_str()
                .is_some_and(|s| s.starts_with('@'))
            {
                let scoped = comps.next()?;
                prefix.push(scoped);
            }
            if prefix.is_dir() {
                return Some(prefix);
            }
            return None;
        }
    }
    None
}

fn deduplicate_scopes(scopes: &[ResolvedScope]) -> Result<Vec<ResolvedScope>, SandboxError> {
    let mut merged: BTreeMap<PathBuf, (ScopeKind, bool)> = BTreeMap::new();
    for scoped in scopes {
        if !scoped.path.is_absolute()
            || scoped.path.components().any(|c| c == Component::ParentDir)
            || scoped.path.as_os_str().as_bytes().contains(&0)
        {
            return Err(SandboxError::UnsupportedScope);
        }
        let entry = merged
            .entry(scoped.path.clone())
            .or_insert((scoped.kind, false));
        if entry.0 != scoped.kind {
            return Err(SandboxError::UnsupportedScope);
        }
        entry.1 |= scoped.writable;
    }
    Ok(crate::sandbox::prune_subsumed_scopes(
        merged
            .into_iter()
            .map(|(path, (kind, writable))| ResolvedScope {
                path,
                kind,
                writable,
            })
            .collect(),
    ))
}

fn valid_working_dir(dir: &Path) -> bool {
    if !dir.is_absolute()
        || dir == Path::new("/")
        || dir.components().any(|c| c == Component::ParentDir)
        || dir.as_os_str().as_bytes().contains(&0)
    {
        return false;
    }
    !matches!(
        dir.components().nth(1),
        Some(Component::Normal(top))
            if top == "proc"
                || top == "dev"
                || top == "old"
                || top == ".arma-masks"
                || top == ".arma-net"
                || top == ".arma-sandbox"
    )
}

fn is_trusted_executable(path: &Path) -> bool {
    let Ok(canonical) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(meta) = fs::metadata(&canonical) else {
        return false;
    };
    let mode = meta.permissions().mode();
    let euid = geteuid().as_raw();
    meta.is_file()
        && (mode & 0o111) != 0
        && (mode & 0o002) == 0
        && (meta.uid() == 0 || meta.uid() == euid)
}

fn resolve_builtin_helper() -> Option<BuiltInHelper> {
    if let Some(explicit) = std::env::var_os("ARMA_SANDBOX_HELPER") {
        let path = PathBuf::from(explicit);
        if path.is_absolute() && is_trusted_executable(&path) {
            return Some(BuiltInHelper::Standalone(path));
        }
        return None;
    }
    if let Some(cargo_bin) = option_env!("CARGO_BIN_EXE_arma-sandbox") {
        let path = PathBuf::from(cargo_bin);
        if path.is_absolute() && is_trusted_executable(&path) {
            return Some(BuiltInHelper::Standalone(path));
        }
    }
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join("arma-sandbox");
            if is_trusted_executable(&sibling) {
                return Some(BuiltInHelper::Standalone(sibling));
            }
            if let Some(parent) = dir.parent() {
                let target_bin = parent.join("arma-sandbox");
                if is_trusted_executable(&target_bin) {
                    return Some(BuiltInHelper::Standalone(target_bin));
                }
            }
        }
        if current
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name == "arma")
            && is_trusted_executable(&current)
        {
            return Some(BuiltInHelper::SelfSubcommand(current));
        }
    }
    None
}

fn resolve_system_binary(candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|path| is_trusted_executable(path))
}

fn prepare_builtin_launch(
    command: &permissions::Command,
    ctx: &LaunchContext<'_>,
    scopes: Vec<ResolvedScope>,
    tool_mounts: LinuxToolMounts,
    net_proxy: Option<LinuxNetProxySpec>,
) -> Result<PreparedLaunch, SandboxError> {
    let helper = resolve_builtin_helper().ok_or(SandboxError::BackendUnavailable)?;
    let stage_dir = TempBuilder::new()
        .prefix(".arma-sandbox-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| SandboxError::BackendUnavailable)?;
    let stage_root = stage_dir.path().join("root");
    fs::create_dir(&stage_root).map_err(|_| SandboxError::BackendUnavailable)?;

    let spec = LinuxSandboxSpec {
        stage_root,
        tool_profile: ctx.tool_profile,
        executable: command.executable.clone(),
        canonical_executable: ctx.canonical_executable.to_path_buf(),
        working_dir: command.working_dir.clone(),
        args: command.args.clone(),
        scopes,
        masked: ctx.masked.to_vec(),
        excluded_roots: ctx.excluded_roots.to_vec(),
        worker_slot: ctx.worker_slot.cloned(),
        account_home: ctx.account_home.map(Path::to_path_buf),
        extra_exec_dirs: tool_mounts.exec_dirs,
        extra_exec_files: tool_mounts.exec_files,
        extra_read_dirs: tool_mounts.read_dirs,
        requires_network: ctx.requires_network,
        net_proxy,
        inherit_stdin: ctx.inherit_stdin,
        resources: ctx.resources,
        uid_thread_baseline: 0,
    };
    let payload = serde_json::to_vec(&spec).map_err(|_| SandboxError::UnsupportedScope)?;
    if payload.len() > MAX_SPEC_BYTES {
        return Err(SandboxError::UnsupportedScope);
    }
    let spec_path = stage_dir.path().join("spec.json");
    let mut spec_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&spec_path)
        .map_err(|_| SandboxError::BackendUnavailable)?;
    spec_file
        .write_all(&payload)
        .and_then(|()| spec_file.flush())
        .map_err(|_| SandboxError::BackendUnavailable)?;
    drop(spec_file);

    let mut launch = helper.command();
    launch.arg(SPEC_FILE_ARG).arg(&spec_path);

    Ok(PreparedLaunch {
        command: launch,
        _guard: LaunchGuard {
            _stage_dir: Some(stage_dir),
            _mask_dir: None,
        },
    })
}

fn prepare_bwrap_launch(
    command: &permissions::Command,
    ctx: &LaunchContext<'_>,
    scopes: &[ResolvedScope],
    tool_mounts: &LinuxToolMounts,
    net_proxy: Option<LinuxNetProxySpec>,
) -> Result<PreparedLaunch, SandboxError> {
    let bwrap = resolve_system_binary(&["/usr/bin/bwrap", "/bin/bwrap"])
        .ok_or(SandboxError::BackendUnavailable)?;
    let prlimit = resolve_system_binary(&["/usr/bin/prlimit", "/bin/prlimit"])
        .ok_or(SandboxError::BackendUnavailable)?;
    let helper = resolve_builtin_helper().ok_or(SandboxError::BackendUnavailable)?;
    let canonical_helper =
        fs::canonicalize(helper.path()).map_err(|_| SandboxError::BackendUnavailable)?;
    if !is_trusted_executable(&canonical_helper) {
        return Err(SandboxError::BackendUnavailable);
    }

    let stage_dir = TempBuilder::new()
        .prefix(".arma-bwrap-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|_| SandboxError::BackendUnavailable)?;
    let spec = LinuxSandboxSpec {
        stage_root: PathBuf::from("/"),
        tool_profile: ctx.tool_profile,
        executable: command.executable.clone(),
        canonical_executable: ctx.canonical_executable.to_path_buf(),
        working_dir: command.working_dir.clone(),
        args: command.args.clone(),
        scopes: scopes.to_vec(),
        masked: ctx.masked.to_vec(),
        excluded_roots: ctx.excluded_roots.to_vec(),
        worker_slot: ctx.worker_slot.cloned(),
        account_home: ctx.account_home.map(Path::to_path_buf),
        extra_exec_dirs: tool_mounts.exec_dirs.clone(),
        extra_exec_files: tool_mounts.exec_files.clone(),
        extra_read_dirs: tool_mounts.read_dirs.clone(),
        requires_network: ctx.requires_network,
        net_proxy: net_proxy.clone(),
        inherit_stdin: ctx.inherit_stdin,
        resources: ctx.resources,
        uid_thread_baseline: 0,
    };
    validate_spec(&spec).map_err(|_| SandboxError::UnsupportedScope)?;
    let payload = serde_json::to_vec(&spec).map_err(|_| SandboxError::UnsupportedScope)?;
    if payload.len() > MAX_SPEC_BYTES {
        return Err(SandboxError::UnsupportedScope);
    }
    let spec_path = stage_dir.path().join("spec.json");
    let mut spec_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&spec_path)
        .map_err(|_| SandboxError::BackendUnavailable)?;
    spec_file
        .write_all(&payload)
        .and_then(|()| spec_file.flush())
        .map_err(|_| SandboxError::BackendUnavailable)?;
    drop(spec_file);

    // Prepare 0o000 mask templates inside a private TempDir if any protected
    // paths must be masked inside scoped directories.
    let mask_stage_dir = if ctx.masked.is_empty() {
        None
    } else {
        let dir = TempBuilder::new()
            .prefix(".arma-bwrap-masks-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .map_err(|_| SandboxError::BackendUnavailable)?;
        let mask_file = dir.path().join("mask_file");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o000)
            .open(&mask_file)
            .map_err(|_| SandboxError::BackendUnavailable)?;
        let mask_dir = dir.path().join("mask_dir");
        fs::create_dir(&mask_dir).map_err(|_| SandboxError::BackendUnavailable)?;
        fs::set_permissions(&mask_dir, fs::Permissions::from_mode(0o000))
            .map_err(|_| SandboxError::BackendUnavailable)?;
        Some(MaskStageDir { dir })
    };

    let baseline_threads = count_current_uid_threads();
    let effective_nproc = effective_rlimit(
        Resource::Nproc,
        baseline_threads.saturating_add(ctx.resources.max_processes),
    );
    let effective_as = effective_rlimit(Resource::As, ctx.resources.max_address_space_bytes);
    let effective_data = effective_rlimit(Resource::Data, ctx.resources.max_data_bytes);
    let effective_cpu = effective_rlimit(Resource::Cpu, ctx.resources.max_cpu_seconds);
    let effective_nofile = effective_rlimit(Resource::Nofile, ctx.resources.max_open_files);
    let effective_fsize = effective_rlimit(Resource::Fsize, ctx.resources.max_file_size_bytes);

    // Prepare bwrap WITHOUT premature `--cap-drop ALL` or `--seccomp`:
    // `run_bwrap_sandbox` (our trusted RO helper inside the user/mount ns)
    // first remounts writable scopes / `account_home` / `$HOME` / `$TMPDIR`
    // with genuine kernel `MS_NOEXEC` (closing the `ld-linux` noexec bypass),
    // then drops ALL capabilities + sets `PR_SET_DUMPABLE=0` + `PR_SET_NO_NEW_PRIVS`,
    // applies strict Landlock, and installs the seccomp-BPF filter directly
    // (no inheritable `seccomp_memfd` at all).
    let mut launch = Command::new(prlimit);
    launch
        .arg(format!(
            "--core={}:{}",
            ctx.resources.max_core_bytes, ctx.resources.max_core_bytes
        ))
        .arg(format!("--cpu={effective_cpu}:{effective_cpu}"))
        .arg(format!("--as={effective_as}:{effective_as}"))
        .arg(format!("--data={effective_data}:{effective_data}"))
        .arg(format!("--fsize={effective_fsize}:{effective_fsize}"))
        .arg(format!("--nofile={effective_nofile}:{effective_nofile}"))
        .arg(format!("--nproc={effective_nproc}:{effective_nproc}"))
        .arg("--")
        .arg(bwrap)
        .arg("--unshare-user")
        .arg("--uid")
        .arg("0")
        .arg("--gid")
        .arg("0")
        .arg("--cap-drop")
        .arg("ALL")
        .arg("--cap-add")
        .arg("CAP_SYS_ADMIN")
        .arg("--cap-add")
        .arg("CAP_SETPCAP")
        .arg("--unshare-pid")
        .arg("--unshare-net")
        .arg("--unshare-ipc")
        .arg("--unshare-uts")
        .arg("--die-with-parent")
        .arg("--tmpfs")
        .arg("/");

    let mut mounted_dirs = BTreeSet::new();
    let mut created_symlinks = BTreeSet::new();
    let mut mounted_files = BTreeSet::new();
    for entry in collect_system_lib_entries() {
        bwrap_apply_system_mount(
            &mut launch,
            entry,
            &mut mounted_dirs,
            &mut created_symlinks,
            &mut mounted_files,
        );
    }

    if matches!(ctx.tool_profile, ToolProfile::NativeAgent(_)) {
        for entry in collect_native_agent_system_entries() {
            bwrap_apply_system_mount(
                &mut launch,
                entry,
                &mut mounted_dirs,
                &mut created_symlinks,
                &mut mounted_files,
            );
        }
    }

    if let Some(ref proxy) = net_proxy {
        for entry in collect_ca_bundle_entries() {
            bwrap_apply_system_mount(
                &mut launch,
                entry,
                &mut mounted_dirs,
                &mut created_symlinks,
                &mut mounted_files,
            );
        }
        launch
            .arg("--ro-bind")
            .arg(&proxy.host_unix_socket)
            .arg(SANDBOX_PROXY_SOCK_PATH);
    }

    for dir in tool_mounts.exec_dirs.iter().chain(&tool_mounts.read_dirs) {
        if !path_under_any(dir, &mounted_dirs) && mounted_dirs.insert(dir.clone()) {
            launch.arg("--ro-bind").arg(dir).arg(dir);
        }
    }

    for exe in std::iter::once(&command.executable).chain(&tool_mounts.exec_files) {
        bwrap_add_executable_chain(
            &mut launch,
            exe,
            &mut created_symlinks,
            &mut mounted_files,
            &mounted_dirs,
        );
    }

    // Fresh PID-scoped /proc and minimal /dev without /dev/tty.
    launch.arg("--proc").arg("/proc");
    launch.arg("--dir").arg("/dev");
    for device in [
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/full",
    ] {
        if Path::new(device).exists() {
            launch.arg("--dev-bind").arg(device).arg(device);
        }
    }

    launch.arg("--dir").arg(&command.working_dir);
    for scoped in scopes {
        let flag = if scoped.writable {
            "--bind"
        } else {
            "--ro-bind"
        };
        launch.arg(flag).arg(&scoped.path).arg(&scoped.path);
    }

    if let Some(slot) = ctx.worker_slot {
        launch.arg("--bind").arg(&slot.home).arg(&slot.home);
        launch.arg("--bind").arg(&slot.tmp).arg(&slot.tmp);
    }
    if let Some(account_home) = ctx.account_home {
        launch.arg("--bind").arg(account_home).arg(account_home);
    }

    if let Some(ref mask_dir_root) = mask_stage_dir {
        let mask_file = mask_dir_root.path().join("mask_file");
        let mask_dir = mask_dir_root.path().join("mask_dir");
        for masked in ctx.masked {
            let src = if masked.is_dir { &mask_dir } else { &mask_file };
            launch.arg("--ro-bind").arg(src).arg(&masked.path);
        }
    }

    // Mount the in-sandbox helper and its spec read-only so the helper can
    // apply strict Landlock rules (including noexec write scopes/account_home)
    // after bwrap has finalized mounts and dropped capabilities.
    launch
        .arg("--dir")
        .arg("/.arma-sandbox")
        .arg("--ro-bind")
        .arg(&canonical_helper)
        .arg(BWRAP_HELPER_PATH)
        .arg("--ro-bind")
        .arg(&spec_path)
        .arg(BWRAP_SPEC_PATH);

    launch
        .arg("--remount-ro")
        .arg("/")
        .arg("--chdir")
        .arg(&command.working_dir)
        .arg("--")
        .arg(BWRAP_HELPER_PATH);
    if helper.is_self_subcommand() {
        launch.arg(INTERNAL_LINUX_HELPER_ARG);
    }
    launch.arg(BWRAP_SANDBOX_ARG).arg(BWRAP_SPEC_PATH);

    Ok(PreparedLaunch {
        command: launch,
        _guard: LaunchGuard {
            _stage_dir: Some(stage_dir),
            _mask_dir: mask_stage_dir,
        },
    })
}

fn bwrap_apply_system_mount(
    launch: &mut Command,
    entry: SystemMount,
    mounted_dirs: &mut BTreeSet<PathBuf>,
    created_symlinks: &mut BTreeSet<PathBuf>,
    mounted_files: &mut BTreeSet<PathBuf>,
) {
    match entry {
        SystemMount::Symlink { path, target } => {
            if !path_under_any(&path, mounted_dirs) && created_symlinks.insert(path.clone()) {
                launch.arg("--symlink").arg(target).arg(path);
            }
        }
        SystemMount::RoDir(dir) | SystemMount::RoExecDir(dir) => {
            if !path_under_any(&dir, mounted_dirs) && mounted_dirs.insert(dir.clone()) {
                launch.arg("--ro-bind").arg(&dir).arg(&dir);
            }
        }
        SystemMount::RoFile(file) => {
            if !path_under_any(&file, mounted_dirs) && mounted_files.insert(file.clone()) {
                launch.arg("--ro-bind").arg(&file).arg(&file);
            }
        }
    }
}

fn bwrap_add_executable_chain(
    launch: &mut Command,
    requested: &Path,
    created_symlinks: &mut BTreeSet<PathBuf>,
    mounted_files: &mut BTreeSet<PathBuf>,
    mounted_dirs: &BTreeSet<PathBuf>,
) {
    let Ok((links, canonical_file)) = trace_executable_chain(requested) else {
        return;
    };
    for (link_path, target) in links {
        if !path_under_any(&link_path, mounted_dirs) && created_symlinks.insert(link_path.clone()) {
            launch.arg("--symlink").arg(target).arg(link_path);
        }
    }
    if !path_under_any(&canonical_file, mounted_dirs)
        && mounted_files.insert(canonical_file.clone())
    {
        launch
            .arg("--ro-bind")
            .arg(&canonical_file)
            .arg(&canonical_file);
    }
}

fn path_under_any(path: &Path, dirs: &BTreeSet<PathBuf>) -> bool {
    dirs.iter().any(|dir| path.starts_with(dir))
}

/// Trace both ancestor directory symlinks and file-level symlink hops from
/// `requested` to its canonical regular executable file.
fn trace_executable_chain(requested: &Path) -> io::Result<(Vec<(PathBuf, PathBuf)>, PathBuf)> {
    let mut links = Vec::new();
    let mut seen_links = BTreeSet::new();
    let mut current = requested.to_path_buf();

    for _ in 0..MAX_SYMLINK_HOPS {
        // Record any symlink directory ancestors along `current`.
        if let Some(parent) = current.parent() {
            let mut prefix = PathBuf::new();
            for component in parent.components() {
                prefix.push(component);
                if prefix == Path::new("/") {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(&prefix)
                    && meta.file_type().is_symlink()
                    && let Ok(target) = fs::read_link(&prefix)
                    && seen_links.insert(prefix.clone())
                {
                    links.push((prefix.clone(), target));
                }
            }
        }
        // Resolve the parent directory canonically to inspect the leaf itself.
        let resolved_leaf =
            if let (Some(parent), Some(name)) = (current.parent(), current.file_name()) {
                fs::canonicalize(parent)?.join(name)
            } else {
                current.clone()
            };
        let meta = fs::symlink_metadata(&resolved_leaf)?;
        if meta.file_type().is_symlink() {
            let raw_target = fs::read_link(&resolved_leaf)?;
            if seen_links.insert(resolved_leaf.clone()) {
                links.push((resolved_leaf.clone(), raw_target.clone()));
            }
            current = if raw_target.is_absolute() {
                raw_target
            } else {
                resolved_leaf
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .join(raw_target)
            };
        } else {
            let canonical = fs::canonicalize(&resolved_leaf)?;
            return Ok((links, canonical));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "executable symlink chain exceeded maximum hops",
    ))
}

#[derive(Debug, Clone)]
enum SystemMount {
    Symlink { path: PathBuf, target: PathBuf },
    RoDir(PathBuf),
    RoExecDir(PathBuf),
    RoFile(PathBuf),
}

fn collect_system_lib_entries() -> Vec<SystemMount> {
    let mut entries = Vec::new();
    let mut added_dirs = BTreeSet::new();
    let candidates = [
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib32",
        "/lib",
        "/lib64",
        "/lib32",
    ];
    for candidate in candidates {
        let path = Path::new(candidate);
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(path) {
                entries.push(SystemMount::Symlink {
                    path: path.to_path_buf(),
                    target,
                });
            }
            if let Ok(resolved) = fs::canonicalize(path)
                && resolved.is_dir()
                && added_dirs.insert(resolved.clone())
            {
                entries.push(SystemMount::RoExecDir(resolved));
            }
        } else if meta.is_dir() && added_dirs.insert(path.to_path_buf()) {
            entries.push(SystemMount::RoExecDir(path.to_path_buf()));
        }
    }
    let ld_cache = Path::new("/etc/ld.so.cache");
    if ld_cache.is_file() {
        entries.push(SystemMount::RoFile(ld_cache.to_path_buf()));
    }
    entries
}

/// Read-only standard tool binaries and non-sensitive system runtime data
/// exposed ONLY to `ToolProfile::NativeAgent(_)` so both the native agent
/// runtime and its model-controlled tools run inside the same OS confinement
/// (never exposing `/home`, `/root`, `/etc/shadow`, `/etc/ssl/private`, `/var`,
/// or host `/tmp`).
fn collect_native_agent_system_entries() -> Vec<SystemMount> {
    let mut entries = Vec::new();
    let mut added_dirs = BTreeSet::new();
    for dir_candidate in ["/bin", "/usr/bin", "/usr/libexec", "/usr/local/bin"] {
        let path = Path::new(dir_candidate);
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(path) {
                entries.push(SystemMount::Symlink {
                    path: path.to_path_buf(),
                    target,
                });
            }
            if let Ok(resolved) = fs::canonicalize(path)
                && resolved.is_dir()
                && added_dirs.insert(resolved.clone())
            {
                entries.push(SystemMount::RoExecDir(resolved));
            }
        } else if meta.is_dir() && added_dirs.insert(path.to_path_buf()) {
            entries.push(SystemMount::RoExecDir(path.to_path_buf()));
        }
    }
    // Allow dedicated multi-call coreutils subdirectories under `/usr/lib/` or
    // `/lib/` (e.g. Ubuntu 26.04 `rust-coreutils` at `/usr/lib/cargo/bin/coreutils`)
    // without granting execute access to `/usr/lib` or broad multi-arch lib dirs.
    const BROAD_LIB_DIRS: &[&str] = &[
        "/usr/lib",
        "/lib",
        "/usr/lib64",
        "/lib64",
        "/usr/lib32",
        "/lib32",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
    ];
    for tool in [
        "/usr/bin/chmod",
        "/usr/bin/cat",
        "/usr/bin/env",
        "/usr/bin/ls",
        "/usr/bin/sh",
        "/usr/bin/bash",
    ] {
        if let Ok(resolved) = fs::canonicalize(tool)
            && resolved.is_file()
            && let Some(parent) = resolved.parent()
            && (parent.starts_with("/usr/lib") || parent.starts_with("/lib"))
            && !BROAD_LIB_DIRS
                .iter()
                .any(|broad| parent == Path::new(broad))
            && added_dirs.insert(parent.to_path_buf())
        {
            entries.push(SystemMount::RoExecDir(parent.to_path_buf()));
        }
    }
    for dir_candidate in ["/usr/share", "/usr/include"] {
        let path = Path::new(dir_candidate);
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
            && added_dirs.insert(path.to_path_buf())
        {
            entries.push(SystemMount::RoDir(path.to_path_buf()));
        }
    }
    for file_candidate in ["/etc/hosts", "/etc/nsswitch.conf", "/etc/localtime"] {
        let path = Path::new(file_candidate);
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(path) {
                entries.push(SystemMount::Symlink {
                    path: path.to_path_buf(),
                    target,
                });
            }
            if let Ok(resolved) = fs::canonicalize(path)
                && resolved.is_file()
                && !resolved.starts_with("/etc/ssl/private")
            {
                entries.push(SystemMount::RoFile(resolved));
            }
        } else if meta.is_file() {
            entries.push(SystemMount::RoFile(path.to_path_buf()));
        }
    }
    entries
}

/// Public TLS root CA certificate directories/files mounted read-only ONLY when
/// scoped network egress is active (deliberately omitting `/etc/ssl/private`).
fn collect_ca_bundle_entries() -> Vec<SystemMount> {
    let mut entries = Vec::new();
    let mut added_dirs = BTreeSet::new();
    for dir_candidate in [
        "/etc/ssl/certs",
        "/usr/share/ca-certificates",
        "/etc/ca-certificates",
        "/etc/pki/ca-trust/extracted",
        "/etc/pki/tls/certs",
    ] {
        let path = Path::new(dir_candidate);
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(path) {
                entries.push(SystemMount::Symlink {
                    path: path.to_path_buf(),
                    target,
                });
            }
            if let Ok(resolved) = fs::canonicalize(path)
                && resolved.is_dir()
                && !resolved.starts_with("/etc/ssl/private")
                && added_dirs.insert(resolved.clone())
            {
                entries.push(SystemMount::RoDir(resolved));
            }
        } else if meta.is_dir() && added_dirs.insert(path.to_path_buf()) {
            entries.push(SystemMount::RoDir(path.to_path_buf()));
        }
    }
    for file_candidate in [
        "/etc/ssl/cert.pem",
        "/etc/ssl/openssl.cnf",
        "/etc/pki/tls/cert.pem",
        "/etc/pki/tls/openssl.cnf",
    ] {
        let path = Path::new(file_candidate);
        let Ok(meta) = fs::symlink_metadata(path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = fs::read_link(path) {
                entries.push(SystemMount::Symlink {
                    path: path.to_path_buf(),
                    target,
                });
            }
            if let Ok(resolved) = fs::canonicalize(path)
                && resolved.is_file()
                && !resolved.starts_with("/etc/ssl/private")
            {
                entries.push(SystemMount::RoFile(resolved));
            }
        } else if meta.is_file() {
            entries.push(SystemMount::RoFile(path.to_path_buf()));
        }
    }
    entries
}

fn count_current_uid_threads() -> u64 {
    let uid = geteuid().as_raw();
    let Ok(entries) = fs::read_dir("/proc") else {
        return 1;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.as_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let path = entry.path();
        if fs::metadata(&path).is_ok_and(|meta| meta.uid() == uid) {
            let count = fs::read_dir(path.join("task"))
                .map(|tasks| tasks.count() as u64)
                .unwrap_or(1);
            total = total.saturating_add(count);
        }
    }
    total.max(1)
}

fn effective_rlimit(resource: Resource, desired: u64) -> u64 {
    let current = getrlimit(resource);
    match current.maximum {
        Some(hard) => desired.min(hard),
        None => desired,
    }
}

/// Entrypoint executed inside the dedicated single-threaded `arma-sandbox`
/// helper process (or `arma __arma-internal-linux-sandbox`).
pub fn run_helper() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    let (via_subcommand, first) = match first.as_deref().and_then(|s| s.to_str()) {
        Some(INTERNAL_LINUX_HELPER_ARG) => (true, args.next()),
        _ => (false, first),
    };
    let result = match first.as_deref().and_then(|s| s.to_str()) {
        Some(SPEC_FILE_ARG) => match args.next() {
            Some(spec_path) if args.next().is_none() => {
                run_stage1(Path::new(&spec_path), via_subcommand)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected --spec-file <path>",
            )),
        },
        Some(STAGE2_ARG) => match args.next() {
            None => run_stage2(None),
            Some(flag) if flag == SPEC_FILE_ARG => match args.next() {
                Some(spec_path) if args.next().is_none() => run_stage2(Some(Path::new(&spec_path))),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected --stage2 --spec-file <path>",
                )),
            },
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected trailing arguments to --stage2",
            )),
        },
        Some(BWRAP_SANDBOX_ARG) => match args.next() {
            Some(spec_path) if args.next().is_none() => run_bwrap_sandbox(Path::new(&spec_path)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected --bwrap-sandbox <path>",
            )),
        },
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid linux sandbox helper invocation",
        )),
    };
    match result {
        Ok(code) => code,
        Err(error) => {
            let _ = writeln!(io::stderr(), "arma-sandbox: {error}");
            ExitCode::from(125)
        }
    }
}

/// Entrypoint executed inside the verified `bubblewrap` mount/PID/net/user
/// namespace. Applies strict Landlock filesystem/network rules (including
/// no-execute writable scopes and `account_home`) before spawning the target,
/// and hosts the in-namespace loopback proxy relay when network access is
/// enabled.
fn allow_exec_in_write_dirs(spec: &LinuxSandboxSpec) -> bool {
    spec.tool_profile == ToolProfile::CargoToolchain
        || (matches!(spec.tool_profile, ToolProfile::NativeAgent(_))
            && spec
                .scopes
                .iter()
                .any(|s| s.kind == ScopeKind::Directory && s.writable))
}

fn wrap_io_step(step: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{step}: {error}"))
}

fn run_bwrap_sandbox(spec_path: &Path) -> io::Result<ExitCode> {
    set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|error| wrap_io_step("bwrap pdeathsig", io::Error::from(error)))?;

    let mut raw = Vec::new();
    let meta = fs::symlink_metadata(spec_path)?;
    if !meta.file_type().is_file() || meta.len() as usize > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid bwrap sandbox spec file",
        ));
    }
    File::open(spec_path)?
        .take((MAX_SPEC_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bwrap sandbox spec exceeds limit",
        ));
    }
    let spec: LinuxSandboxSpec = serde_json::from_slice(&raw)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    validate_spec(&spec)?;

    // Step 1: Enforce real kernel `MS_NOEXEC | MS_NOSUID | MS_NODEV` on all
    // writable bind mounts, worker slot dirs, and `account_home` BEFORE
    // dropping capabilities — closing the `ld-linux` `noexec` bypass on bwrap.
    let allow_exec = allow_exec_in_write_dirs(&spec);
    for scoped in &spec.scopes {
        let (writable, noexec) = if scoped.kind == ScopeKind::Directory && scoped.writable {
            (true, !allow_exec)
        } else if scoped.kind == ScopeKind::File {
            (scoped.writable, true)
        } else {
            (false, true)
        };
        remount_bind_with_flags(&scoped.path, writable, noexec).map_err(|error| {
            wrap_io_step(
                &format!("bwrap remount scope {}", scoped.path.display()),
                error,
            )
        })?;
    }
    if let Some(slot) = &spec.worker_slot {
        remount_bind_with_flags(&slot.home, true, true).map_err(|error| {
            wrap_io_step(
                &format!("bwrap remount worker_slot {}", slot.home.display()),
                error,
            )
        })?;
        remount_bind_with_flags(&slot.tmp, true, !allow_exec).map_err(|error| {
            wrap_io_step(
                &format!("bwrap remount worker_slot {}", slot.tmp.display()),
                error,
            )
        })?;
    }
    if let Some(account_home) = &spec.account_home {
        remount_bind_with_flags(account_home, true, true).map_err(|error| {
            wrap_io_step(
                &format!("bwrap remount account_home {}", account_home.display()),
                error,
            )
        })?;
    }

    // Bind the loopback relay listener before Landlock/seccomp so the target
    // needs only `AccessNet::ConnectTcp` on the proxy port.
    let inner_listener = if let Some(ref proxy) = spec.net_proxy {
        Some(
            TcpListener::bind(("127.0.0.1", proxy.inner_port))
                .map_err(|error| wrap_io_step("bwrap bind_proxy", error))?,
        )
    } else {
        None
    };

    // Step 2: Drop ALL capabilities, lock `PR_SET_NO_NEW_PRIVS`, and set `PR_SET_DUMPABLE=0`.
    drop_all_capabilities_and_lock_nnp().map_err(|error| wrap_io_step("bwrap drop_caps", error))?;

    // Step 3: Apply strict Landlock rules (requiring kernel Landlock support).
    apply_landlock(&spec, true).map_err(|error| wrap_io_step("bwrap landlock", error))?;

    // Step 4: Install seccomp-BPF filter directly before spawning target.
    let bpf = build_seccomp_bpf(spec.requires_network)?;
    seccompiler::apply_filter(&bpf).map_err(|error| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("seccomp filter install failed: {error}"),
        )
    })?;

    if let Some(listener) = inner_listener {
        net_proxy::spawn_loopback_unix_relay(listener, PathBuf::from(SANDBOX_PROXY_SOCK_PATH));
    }

    let status = Command::new(&spec.executable)
        .args(&spec.args)
        .current_dir(&spec.working_dir)
        .stdin(if spec.inherit_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|error| wrap_io_step("bwrap exec", error))?;
    Ok(exit_status_to_code(status))
}

fn run_stage1(spec_path: &Path, via_subcommand: bool) -> io::Result<ExitCode> {
    // Ensure Stage 1 dies immediately if the supervising parent dies.
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(io::Error::from)?;

    let mut raw = Vec::new();
    let meta = fs::symlink_metadata(spec_path)?;
    if !meta.file_type().is_file() || meta.len() as usize > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sandbox spec file",
        ));
    }
    File::open(spec_path)?
        .take((MAX_SPEC_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sandbox spec exceeds limit",
        ));
    }
    let mut spec: LinuxSandboxSpec = serde_json::from_slice(&raw)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    validate_spec(&spec)?;

    // Snapshot real-UID thread count before entering CLONE_NEWPID so RLIMIT_NPROC
    // remains effective against fork bombs without starving under parallel tests.
    spec.uid_thread_baseline = count_current_uid_threads();
    let stage2_payload = serde_json::to_vec(&spec)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;

    // Write the Stage 2 spec into a private `0o600` file inside the same stage
    // directory so FD 0 (`stdin`) remains completely intact when `inherit_stdin`
    // is enabled for duplex native-agent protocol transports.
    let stage2_spec_path = spec_path.with_file_name(format!("stage2-{}.json", std::process::id()));
    let mut stage2_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&stage2_spec_path)?;
    stage2_file.write_all(&stage2_payload)?;
    stage2_file.flush()?;
    drop(stage2_file);

    let euid = geteuid().as_raw();
    let egid = getegid().as_raw();
    let helper_exe = std::env::current_exe()?;

    // Enter unprivileged User, Mount, Network, PID, IPC, and UTS namespaces.
    // Stage 1 is a dedicated single-threaded helper process and never passes
    // `CLONE_FILES`, so the safe `rustix::thread::unshare` wrapper is sound
    // under workspace `unsafe_code = "forbid"`.
    #[allow(deprecated)]
    rustix::thread::unshare(
        UnshareFlags::NEWUSER
            | UnshareFlags::NEWNS
            | UnshareFlags::NEWNET
            | UnshareFlags::NEWPID
            | UnshareFlags::NEWIPC
            | UnshareFlags::NEWUTS,
    )
    .map_err(io::Error::from)?;

    // Map outer euid/egid -> inner 0:0 temporarily so Stage 2 holds namespace
    // CAP_SYS_ADMIN solely for setting up tmpfs/bind/proc/pivot_root before
    // dropping ALL capabilities and locking PR_SET_NO_NEW_PRIVS.
    fs::write("/proc/self/setgroups", b"deny\n")?;
    fs::write("/proc/self/uid_map", format!("0 {euid} 1\n"))?;
    fs::write("/proc/self/gid_map", format!("0 {egid} 1\n"))?;

    let mut stage2_cmd = Command::new(&helper_exe);
    if via_subcommand {
        stage2_cmd.arg(INTERNAL_LINUX_HELPER_ARG);
    }
    stage2_cmd
        .arg(STAGE2_ARG)
        .arg(SPEC_FILE_ARG)
        .arg(&stage2_spec_path)
        .stdin(if spec.inherit_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut stage2 = stage2_cmd.spawn()?;
    let status = stage2.wait()?;
    Ok(exit_status_to_code(status))
}

fn run_stage2(spec_file: Option<&Path>) -> io::Result<ExitCode> {
    // Stage 2 is PID 1 inside the child PID namespace. When Stage 1 dies (e.g.
    // supervisor SIGKILL on timeout/cancel), the kernel immediately delivers
    // SIGKILL to Stage 2, which atomically terminates every descendant in the
    // PID namespace.
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(io::Error::from)?;

    let mut raw = Vec::new();
    if let Some(path) = spec_file {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() || meta.len() as usize > MAX_SPEC_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stage2 spec file",
            ));
        }
        File::open(path)?
            .take((MAX_SPEC_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        let _ = fs::remove_file(path);
    } else {
        io::stdin()
            .take((MAX_SPEC_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
    }
    if raw.len() > MAX_SPEC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "stage2 spec exceeds limit",
        ));
    }
    let spec: LinuxSandboxSpec = serde_json::from_slice(&raw)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    validate_spec(&spec)?;

    // Step 1: Isolate mount propagation, build minimal rootfs on private tmpfs,
    // bind-mount ONLY runtime libraries, authorized toolchains/executables,
    // minimal /dev, fresh /proc, exact scoped files/dirs, masked 0o000
    // protected overlays, active worker slot dirs, disjoint account_home, and
    // (when scoped network is active) bring `lo` UP and bind-mount the host
    // `AF_UNIX` proxy socket RO; then pivot_root and remount `/` RO.
    setup_pivoted_rootfs(&spec)?;

    // Bind the inner loopback proxy listener before Landlock/seccomp so the
    // untrusted child needs ONLY `AccessNet::ConnectTcp` on `inner_port` (never
    // `AccessNet::BindTcp`).
    let inner_listener = if let Some(ref proxy) = spec.net_proxy {
        Some(TcpListener::bind(("127.0.0.1", proxy.inner_port))?)
    } else {
        None
    };

    // Step 2: Drop ALL capabilities (ambient, bounding, effective, permitted,
    // inheritable) and lock PR_SET_NO_NEW_PRIVS = 1.
    drop_all_capabilities_and_lock_nnp()?;

    // Step 3: Apply Landlock LSM defense-in-depth whenever supported by kernel.
    // Fails closed if kernel supports Landlock ABI >= 1 and rule setup fails.
    apply_landlock(&spec, false)?;

    // Step 4: Enforce RLIMIT_* ceilings (CORE=0, CPU, AS, DATA, FSIZE, NOFILE, NPROC).
    apply_rlimits(&spec)?;

    // Step 5: Install seccomp-BPF filter (with arch & x32 kill guards) BEFORE
    // spawning any relay thread so every thread & child inherits the filter.
    let bpf = build_seccomp_bpf(spec.requires_network)?;
    seccompiler::apply_filter(&bpf).map_err(|error| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("seccomp filter install failed: {error}"),
        )
    })?;

    if let Some(listener) = inner_listener {
        net_proxy::spawn_loopback_unix_relay(listener, PathBuf::from(SANDBOX_PROXY_SOCK_PATH));
    }

    // Step 6: Spawn target command as PID 2 inside the confined PID namespace
    // and wait so PID-1 reaping & signal rules work cleanly.
    let mut target = Command::new(&spec.executable);
    target
        .args(&spec.args)
        .current_dir(&spec.working_dir)
        .stdin(if spec.inherit_stdin {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let status = target.status()?;
    Ok(exit_status_to_code(status))
}

fn validate_spec(spec: &LinuxSandboxSpec) -> io::Result<()> {
    if spec.requires_network {
        let Some(ref proxy) = spec.net_proxy else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "network-enabled Linux sandbox spec requires verified host net_proxy",
            ));
        };
        if proxy.inner_port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid inner proxy port in sandbox spec",
            ));
        }
        validate_abs_path(&proxy.host_unix_socket)?;
    } else if spec.net_proxy.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "offline Linux sandbox spec must not attach net_proxy",
        ));
    }
    if !spec.stage_root.is_absolute()
        || spec
            .stage_root
            .components()
            .any(|c| c == Component::ParentDir)
        || !spec.executable.is_absolute()
        || !spec.canonical_executable.is_absolute()
        || !valid_working_dir(&spec.working_dir)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid stage root, executable, or working directory in sandbox spec",
        ));
    }
    for scoped in &spec.scopes {
        validate_abs_path(&scoped.path)?;
    }
    for masked in &spec.masked {
        validate_abs_path(&masked.path)?;
    }
    for excluded in &spec.excluded_roots {
        validate_abs_path(excluded)?;
    }
    if let Some(slot) = &spec.worker_slot {
        validate_abs_path(&slot.home)?;
        validate_abs_path(&slot.tmp)?;
    }
    if let Some(account_home) = &spec.account_home {
        validate_abs_path(account_home)?;
        for scoped in &spec.scopes {
            if account_home.starts_with(&scoped.path) || scoped.path.starts_with(account_home) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "account_home must be disjoint from workspace scopes",
                ));
            }
        }
    }
    for path in spec
        .extra_exec_dirs
        .iter()
        .chain(&spec.extra_exec_files)
        .chain(&spec.extra_read_dirs)
    {
        validate_abs_path(path)?;
    }
    Ok(())
}

fn validate_abs_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path.components().any(|c| c == Component::ParentDir)
        || path.as_os_str().as_bytes().contains(&0)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid path in sandbox spec",
        ));
    }
    Ok(())
}

/// Bring the isolated `CLONE_NEWNET` loopback interface (`lo`) UP using a safe
/// 32-byte `NETLINK_ROUTE` `RTM_NEWLINK` request while Stage 2 holds inner
/// namespace `CAP_NET_ADMIN` (prior to capability drop and seccomp lock).
fn bring_up_loopback_netlink() -> io::Result<()> {
    const RTM_NEWLINK: u16 = 16;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_ACK: u16 = 0x0004;
    const NLMSG_ERROR: u16 = 2;
    const IFF_UP: u32 = 0x1;

    let probe_sock = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    let lo_index = netdevice::name_to_index(&probe_sock, "lo").map_err(io::Error::from)? as i32;
    drop(probe_sock);

    let nl_fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(io::Error::from)?;
    let mut nl_file = File::from(nl_fd);

    let mut msg = [0u8; 32];
    msg[0..4].copy_from_slice(&32u32.to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg[12..16].copy_from_slice(&0u32.to_ne_bytes());
    // struct ifinfomsg: family=AF_UNSPEC(0), pad=0, type=0, index, flags=IFF_UP, change=IFF_UP
    msg[20..24].copy_from_slice(&lo_index.to_ne_bytes());
    msg[24..28].copy_from_slice(&IFF_UP.to_ne_bytes());
    msg[28..32].copy_from_slice(&IFF_UP.to_ne_bytes());

    nl_file.write_all(&msg)?;

    let mut ack = [0u8; 128];
    let n = nl_file.read(&mut ack)?;
    if n < 20 {
        return Err(io::Error::other("short netlink ACK bringing up loopback"));
    }
    let msg_type = u16::from_ne_bytes([ack[4], ack[5]]);
    let err_code = i32::from_ne_bytes([ack[16], ack[17], ack[18], ack[19]]);
    if msg_type != NLMSG_ERROR || err_code != 0 {
        return Err(io::Error::from_raw_os_error(-err_code));
    }
    Ok(())
}

fn setup_pivoted_rootfs(spec: &LinuxSandboxSpec) -> io::Result<()> {
    // Stop mount events from propagating back to the host mount namespace.
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
    .map_err(io::Error::from)?;

    let root = &spec.stage_root;
    let stage_meta = fs::symlink_metadata(root)?;
    if !stage_meta.is_dir() || stage_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sandbox stage root must be a real directory",
        ));
    }

    mount(
        "tmpfs",
        root,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        Some(TMPFS_ROOT_OPTIONS),
    )
    .map_err(io::Error::from)?;

    fs::create_dir(root.join("old"))?;
    fs::create_dir(root.join("proc"))?;
    fs::create_dir(root.join("dev"))?;

    // Mount system runtime library directories read-only (keeping exec map
    // for shared libraries and dynamic linker).
    let mut mounted_dirs = BTreeSet::new();
    for entry in collect_system_lib_entries() {
        apply_system_mount_in_root(root, entry, &mut mounted_dirs)?;
    }

    if matches!(spec.tool_profile, ToolProfile::NativeAgent(_)) {
        for entry in collect_native_agent_system_entries() {
            apply_system_mount_in_root(root, entry, &mut mounted_dirs)?;
        }
    }

    // When scoped network egress is enabled, bring `lo` UP inside `CLONE_NEWNET`,
    // bind-mount the host allowlisting proxy Unix socket read-only, and mount
    // public CA bundles read-only (noexec, excluding `/etc/ssl/private`).
    if let Some(ref proxy) = spec.net_proxy {
        bring_up_loopback_netlink()?;
        let sock_meta = fs::symlink_metadata(&proxy.host_unix_socket)?;
        if sock_meta.file_type().is_symlink() || !sock_meta.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "host net_proxy endpoint must be a real AF_UNIX socket",
            ));
        }
        let sock_dst = join_under_root(root, Path::new(SANDBOX_PROXY_SOCK_PATH))?;
        create_mountpoint_file(&sock_dst)?;
        mount_bind(&proxy.host_unix_socket, &sock_dst).map_err(io::Error::from)?;
        remount_bind_with_flags(&sock_dst, false, true)?;

        for entry in collect_ca_bundle_entries() {
            apply_system_mount_in_root(root, entry, &mut mounted_dirs)?;
        }
    }

    // Mount tool-profile read-only toolchain/stdlib directories (empty for Bash).
    for dir in &spec.extra_exec_dirs {
        if dir.is_dir() && !path_under_any(dir, &mounted_dirs) && mounted_dirs.insert(dir.clone()) {
            let dst = join_under_root(root, dir)?;
            fs::create_dir_all(&dst)?;
            bind_mount_dir_ro(dir, &dst, false)?;
        }
    }
    for dir in &spec.extra_read_dirs {
        if dir.is_dir() && !path_under_any(dir, &mounted_dirs) && mounted_dirs.insert(dir.clone()) {
            let dst = join_under_root(root, dir)?;
            fs::create_dir_all(&dst)?;
            bind_mount_dir_ro(dir, &dst, true)?;
        }
    }

    // Mount the authorized executable symlink chain + any tool-profile single
    // linker binaries (strictly RO + exec).
    let mut mounted_exec_files = BTreeSet::new();
    mount_executable_chain(
        root,
        &spec.executable,
        &mounted_dirs,
        &mut mounted_exec_files,
    )?;
    for extra_exe in &spec.extra_exec_files {
        let _ = mount_executable_chain(root, extra_exe, &mounted_dirs, &mut mounted_exec_files);
    }

    // Minimal /dev: bind only safe pseudo-devices (deliberately omit /dev/tty).
    for device in [
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
        "/dev/full",
    ] {
        let src = Path::new(device);
        if src.exists() {
            let dst = join_under_root(root, src)?;
            create_mountpoint_file(&dst)?;
            mount_bind(src, &dst).map_err(io::Error::from)?;
        }
    }

    // Create working directory path skeleton on private tmpfs (will become
    // read-only after remounting `/`, blocking creation of unscoped files).
    let workdir_dst = join_under_root(root, &spec.working_dir)?;
    fs::create_dir_all(&workdir_dst)?;

    // Bind-mount ONLY exact scoped files/directories.
    let allow_exec_in_write_dirs = allow_exec_in_write_dirs(spec);
    for scoped in &spec.scopes {
        let src_meta = fs::symlink_metadata(&scoped.path)?;
        if src_meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to bind-mount symlink in sandbox scope",
            ));
        }
        let dst = join_under_root(root, &scoped.path)?;
        match scoped.kind {
            ScopeKind::File => {
                if !src_meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "scoped file path is no longer a regular file",
                    ));
                }
                create_mountpoint_file(&dst)?;
                bind_mount_file(&scoped.path, &dst, scoped.writable, true)?;
            }
            ScopeKind::Directory => {
                if !src_meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "scoped directory path is no longer a directory",
                    ));
                }
                fs::create_dir_all(&dst)?;
                if scoped.writable {
                    mount_bind_recursive(&scoped.path, &dst).map_err(io::Error::from)?;
                    remount_bind_with_flags(&dst, true, !allow_exec_in_write_dirs)?;
                } else {
                    bind_mount_dir_ro(&scoped.path, &dst, true)?;
                }
            }
        }
    }

    // Mount active worker slot `$HOME` and `$TMPDIR` (strictly private to this lease).
    if let Some(slot) = &spec.worker_slot {
        for (dir, allow_exec) in [(&slot.home, false), (&slot.tmp, allow_exec_in_write_dirs)] {
            let meta = fs::symlink_metadata(dir)?;
            if !meta.is_dir() || meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "worker slot directory must be a real directory",
                ));
            }
            let dst = join_under_root(root, dir)?;
            fs::create_dir_all(&dst)?;
            mount_bind_recursive(dir, &dst).map_err(io::Error::from)?;
            remount_bind_with_flags(&dst, true, !allow_exec)?;
        }
    }

    // Mount dedicated native-agent account home RW + NOEXEC (disjoint from workspace).
    if let Some(account_home) = &spec.account_home {
        let meta = fs::symlink_metadata(account_home)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "native account_home must be a real directory",
            ));
        }
        let dst = join_under_root(root, account_home)?;
        fs::create_dir_all(&dst)?;
        mount_bind_recursive(account_home, &dst).map_err(io::Error::from)?;
        remount_bind_with_flags(&dst, true, true)?;
    }

    // Overmount every protected/excluded entry discovered inside a scoped
    // directory with an empty `0o000` RO file or dir so once capabilities are
    // dropped, any open/read/write fails closed with EACCES.
    if !spec.masked.is_empty() {
        let mask_root = root.join(".arma-masks");
        fs::create_dir(&mask_root)?;
        let mask_file = mask_root.join("file");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o000)
            .open(&mask_file)?;
        let mask_dir = mask_root.join("dir");
        fs::create_dir(&mask_dir)?;
        fs::set_permissions(&mask_dir, fs::Permissions::from_mode(0o000))?;
        for masked in &spec.masked {
            let dst = join_under_root(root, &masked.path)?;
            let dst_meta = fs::symlink_metadata(&dst).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "masked protected entry missing inside mounted scope",
                )
            })?;
            if dst_meta.file_type().is_symlink() || dst_meta.is_dir() != masked.is_dir {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "masked protected entry changed type or became a symlink",
                ));
            }
            let src = if masked.is_dir { &mask_dir } else { &mask_file };
            mount_bind(src, &dst).map_err(io::Error::from)?;
            remount_bind_with_flags(&dst, false, true)?;
        }
        fs::set_permissions(&mask_root, fs::Permissions::from_mode(0o000))?;
    }

    // Mount fresh PID-namespace-scoped `/proc`.
    mount(
        "proc",
        root.join("proc"),
        "proc",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        None::<&CStr>,
    )
    .map_err(io::Error::from)?;

    // Pivot into the minimal root filesystem and completely detach host root.
    chdir(root).map_err(io::Error::from)?;
    pivot_root(".", "old").map_err(io::Error::from)?;
    chdir("/").map_err(io::Error::from)?;
    unmount("/old", UnmountFlags::DETACH).map_err(io::Error::from)?;
    fs::remove_dir("/old")?;

    // Remount the private tmpfs root filesystem read-only so unscoped file
    // creation, unlink, and rename inside `working_dir` fail with EROFS.
    mount_remount(
        "/",
        MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV,
        "",
    )
    .map_err(io::Error::from)?;

    chdir(&spec.working_dir).map_err(io::Error::from)?;
    Ok(())
}

fn apply_system_mount_in_root(
    root: &Path,
    entry: SystemMount,
    mounted_dirs: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    match entry {
        SystemMount::Symlink { path, target } => {
            if !path_under_any(&path, mounted_dirs) {
                create_symlink_in_root(root, &path, &target)?;
            }
        }
        SystemMount::RoDir(dir) => {
            if !path_under_any(&dir, mounted_dirs) && mounted_dirs.insert(dir.clone()) {
                let dst = join_under_root(root, &dir)?;
                fs::create_dir_all(&dst)?;
                bind_mount_dir_ro(&dir, &dst, true)?;
            }
        }
        SystemMount::RoExecDir(dir) => {
            if !path_under_any(&dir, mounted_dirs) && mounted_dirs.insert(dir.clone()) {
                let dst = join_under_root(root, &dir)?;
                fs::create_dir_all(&dst)?;
                bind_mount_dir_ro(&dir, &dst, false)?;
            }
        }
        SystemMount::RoFile(file) => {
            if !path_under_any(&file, mounted_dirs) {
                let dst = join_under_root(root, &file)?;
                create_mountpoint_file(&dst)?;
                bind_mount_file(&file, &dst, false, true)?;
            }
        }
    }
    Ok(())
}

fn mount_executable_chain(
    root: &Path,
    requested: &Path,
    mounted_dirs: &BTreeSet<PathBuf>,
    mounted_files: &mut BTreeSet<PathBuf>,
) -> io::Result<()> {
    let (links, canonical_file) = trace_executable_chain(requested)?;
    for (link_path, target) in links {
        if !path_under_any(&link_path, mounted_dirs) {
            create_symlink_in_root(root, &link_path, &target)?;
        }
    }
    if !path_under_any(&canonical_file, mounted_dirs)
        && mounted_files.insert(canonical_file.clone())
    {
        let dst = join_under_root(root, &canonical_file)?;
        create_mountpoint_file(&dst)?;
        bind_mount_file(&canonical_file, &dst, false, false)?;
    }
    Ok(())
}

fn join_under_root(root: &Path, abs: &Path) -> io::Result<PathBuf> {
    let rel = abs.strip_prefix("/").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "mount destination must be absolute",
        )
    })?;
    Ok(root.join(rel))
}

fn create_mountpoint_file(dst: &Path) -> io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if !dst.exists() {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o444)
            .open(dst)?;
    }
    Ok(())
}

fn create_symlink_in_root(root: &Path, abs_link: &Path, target: &Path) -> io::Result<()> {
    let dst = join_under_root(root, abs_link)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if fs::symlink_metadata(&dst).is_err() {
        symlink(target, &dst)?;
    }
    Ok(())
}

fn preserved_mount_flags(path: &Path) -> MountFlags {
    let Ok(info) = statvfs(path) else {
        return MountFlags::empty();
    };
    let mut flags = MountFlags::empty();
    let f = info.f_flag;
    if f.contains(StatVfsMountFlags::NOATIME) {
        flags |= MountFlags::NOATIME;
    }
    if f.contains(StatVfsMountFlags::NODIRATIME) {
        flags |= MountFlags::NODIRATIME;
    }
    if f.contains(StatVfsMountFlags::RELATIME) {
        flags |= MountFlags::RELATIME;
    }
    if f.contains(StatVfsMountFlags::NOSUID) {
        flags |= MountFlags::NOSUID;
    }
    if f.contains(StatVfsMountFlags::NODEV) {
        flags |= MountFlags::NODEV;
    }
    if f.contains(StatVfsMountFlags::NOEXEC) {
        flags |= MountFlags::NOEXEC;
    }
    if f.contains(StatVfsMountFlags::RDONLY) {
        flags |= MountFlags::RDONLY;
    }
    if f.contains(StatVfsMountFlags::SYNCHRONOUS) {
        flags |= MountFlags::SYNCHRONOUS;
    }
    flags
}

fn remount_bind_with_flags(dst: &Path, writable: bool, noexec: bool) -> io::Result<()> {
    let mut flags =
        preserved_mount_flags(dst) | MountFlags::BIND | MountFlags::NOSUID | MountFlags::NODEV;
    if !writable {
        flags |= MountFlags::RDONLY;
    }
    if noexec {
        flags |= MountFlags::NOEXEC;
    }
    mount_remount(dst, flags, "").map_err(io::Error::from)
}

fn bind_mount_dir_ro(src: &Path, dst: &Path, noexec: bool) -> io::Result<()> {
    mount_bind_recursive(src, dst).map_err(io::Error::from)?;
    remount_bind_with_flags(dst, false, noexec)
}

fn bind_mount_file(src: &Path, dst: &Path, writable: bool, noexec: bool) -> io::Result<()> {
    mount_bind(src, dst).map_err(io::Error::from)?;
    remount_bind_with_flags(dst, writable, noexec)
}

fn drop_all_capabilities_and_lock_nnp() -> io::Result<()> {
    clear_ambient_capability_set().map_err(io::Error::from)?;
    for bit in 0u32..64 {
        let cap = CapabilitySet::from_bits_retain(1u64 << bit);
        match remove_capability_from_bounding_set(cap) {
            Ok(()) => {}
            Err(Errno::INVAL) => break,
            Err(error) => return Err(io::Error::from(error)),
        }
    }
    set_no_new_privs(true).map_err(io::Error::from)?;
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    set_capabilities(
        None,
        CapabilitySets {
            effective: CapabilitySet::empty(),
            permitted: CapabilitySet::empty(),
            inheritable: CapabilitySet::empty(),
        },
    )
    .map_err(io::Error::from)?;

    // Fail closed if any capability remained or NO_NEW_PRIVS failed to stick.
    let active = capabilities(None).map_err(io::Error::from)?;
    if !active.effective.is_empty()
        || !active.permitted.is_empty()
        || !active.inheritable.is_empty()
        || !no_new_privs().map_err(io::Error::from)?
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "failed to clear Linux capabilities or lock PR_SET_NO_NEW_PRIVS",
        ));
    }
    Ok(())
}

fn apply_landlock(spec: &LinuxSandboxSpec, require_kernel_landlock: bool) -> io::Result<()> {
    let abi = ABI::V6;
    let ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(AccessFs::from_all(abi))
        .map_err(landlock_err)?
        .handle_access(AccessNet::from_all(abi))
        .map_err(landlock_err)?
        .scope(LandlockScope::from_all(abi))
        .map_err(landlock_err)?;

    let mut created = ruleset.create().map_err(landlock_err)?;

    // When scoped network egress is enabled, permit `connect()` ONLY to the
    // in-namespace loopback proxy port (never `BindTcp` and never other ports).
    if let Some(ref proxy) = spec.net_proxy {
        created = created
            .add_rule(NetPort::new(proxy.inner_port, AccessNet::ConnectTcp))
            .map_err(landlock_err)?;
    }

    // 1. Authorized executable (+ extra single linker binaries for CargoToolchain): Read + Execute.
    let exec_rights = BitFlags::from_flag(AccessFs::Execute) | AccessFs::ReadFile;
    created = add_landlock_path(created, &spec.canonical_executable, exec_rights)?;
    for extra_exe in &spec.extra_exec_files {
        if let Ok(canon) = fs::canonicalize(extra_exe)
            && canon.is_file()
        {
            created = add_landlock_path(created, &canon, exec_rights)?;
        }
    }

    // 2. System shared libraries: Read + ReadDir ONLY (never blanket Execute on
    //    `/usr/lib` which holds helper executables); grant Execute only to
    //    explicit dynamic linker loaders (`ld-*.so*`) and tool-profile exec dirs.
    let lib_dir_rights = AccessFs::from_read(abi);
    let ro_file_rights = BitFlags::from_flag(AccessFs::ReadFile);
    let ro_dir_rights = BitFlags::from_flag(AccessFs::ReadFile) | AccessFs::ReadDir;
    for dir in [
        "/usr/lib",
        "/usr/lib64",
        "/usr/lib32",
        "/lib",
        "/lib64",
        "/lib32",
    ] {
        let path = Path::new(dir);
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()) {
            created = add_landlock_path(created, path, ro_dir_rights)?;
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    let fname = entry.file_name();
                    let name = fname.to_string_lossy();
                    if (name.starts_with("ld-linux") || name.starts_with("ld-musl"))
                        && name.contains(".so")
                        && entry.path().is_file()
                    {
                        created = add_landlock_path(created, &entry.path(), exec_rights)?;
                    }
                }
            }
        }
    }
    for arch_dir in [
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
    ] {
        let path = Path::new(arch_dir);
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
            && let Ok(entries) = fs::read_dir(path)
        {
            for entry in entries.flatten() {
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                if (name.starts_with("ld-linux") || name.starts_with("ld-musl"))
                    && name.contains(".so")
                    && entry.path().is_file()
                {
                    created = add_landlock_path(created, &entry.path(), exec_rights)?;
                }
            }
        }
    }
    for dir in &spec.extra_exec_dirs {
        if fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
            created = add_landlock_path(created, dir, lib_dir_rights)?;
        }
    }

    // 3. Dynamic loader cache, native-agent system entries, tool read-only dirs,
    //    CA bundles (when network enabled), and PID-scoped /proc (read-only, no exec).
    if Path::new("/etc/ld.so.cache").is_file() {
        created = add_landlock_path(created, Path::new("/etc/ld.so.cache"), ro_file_rights)?;
    }
    if matches!(spec.tool_profile, ToolProfile::NativeAgent(_)) {
        for entry in collect_native_agent_system_entries() {
            match entry {
                SystemMount::RoExecDir(dir) if dir.is_dir() => {
                    created = add_landlock_path(created, &dir, lib_dir_rights)?;
                }
                SystemMount::RoDir(dir) if dir.is_dir() => {
                    created = add_landlock_path(created, &dir, ro_dir_rights)?;
                }
                SystemMount::RoFile(file) if file.is_file() => {
                    created = add_landlock_path(created, &file, ro_file_rights)?;
                }
                _ => {}
            }
        }
    }
    for dir in &spec.extra_read_dirs {
        if fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
            created = add_landlock_path(created, dir, ro_dir_rights)?;
        }
    }
    if spec.net_proxy.is_some() {
        for entry in collect_ca_bundle_entries() {
            match entry {
                SystemMount::RoDir(dir) if dir.is_dir() => {
                    created = add_landlock_path(created, &dir, ro_dir_rights)?;
                }
                SystemMount::RoFile(file) if file.is_file() => {
                    created = add_landlock_path(created, &file, ro_file_rights)?;
                }
                _ => {}
            }
        }
    }
    if Path::new("/proc").is_dir() {
        created = add_landlock_path(created, Path::new("/proc"), ro_dir_rights)?;
    }

    // 4. Safe pseudo-devices: `/dev/null` allows writes/truncation (`2>/dev/null`);
    //    other devices allow read-only.
    let rw_file_rights =
        BitFlags::from_flag(AccessFs::ReadFile) | AccessFs::WriteFile | AccessFs::Truncate;
    if Path::new("/dev/null").exists() {
        created = add_landlock_path(created, Path::new("/dev/null"), rw_file_rights)?;
    }
    for dev in ["/dev/zero", "/dev/urandom", "/dev/random", "/dev/full"] {
        let path = Path::new(dev);
        if path.exists() {
            created = add_landlock_path(created, path, ro_file_rights)?;
        }
    }

    // 5. Scoped files/directories (Execute permitted on writable dirs ONLY for
    //    CargoToolchain and WorkspaceWrite NativeAgent).
    let rw_dir_noexec = (AccessFs::from_read(abi) | AccessFs::from_write(abi))
        & !BitFlags::from_flag(AccessFs::Execute);
    let rw_dir_exec = AccessFs::from_read(abi) | AccessFs::from_write(abi);
    let allow_exec_in_write_dirs = allow_exec_in_write_dirs(spec);
    for scoped in &spec.scopes {
        let rights = match (scoped.kind, scoped.writable) {
            (ScopeKind::Directory, true) if allow_exec_in_write_dirs => rw_dir_exec,
            (ScopeKind::Directory, true) => rw_dir_noexec,
            (ScopeKind::Directory, false) => ro_dir_rights,
            (ScopeKind::File, true) => rw_file_rights,
            (ScopeKind::File, false) => ro_file_rights,
        };
        created = add_landlock_path(created, &scoped.path, rights)?;
    }

    // 6. Active worker slot `$HOME`/`$TMPDIR` and disjoint native `account_home`.
    if let Some(slot) = &spec.worker_slot {
        created = add_landlock_path(created, &slot.home, rw_dir_noexec)?;
        let tmp_rights = if allow_exec_in_write_dirs {
            rw_dir_exec
        } else {
            rw_dir_noexec
        };
        created = add_landlock_path(created, &slot.tmp, tmp_rights)?;
    }
    if let Some(account_home) = &spec.account_home {
        created = add_landlock_path(created, account_home, rw_dir_noexec)?;
    }

    let status = created.restrict_self().map_err(landlock_err)?;
    match (status.landlock, status.ruleset) {
        (LandlockStatus::NotImplemented | LandlockStatus::NotEnabled, _) => {
            if require_kernel_landlock {
                // Bubblewrap bind mounts do not enforce MS_NOEXEC; Landlock is
                // required to preserve noexec write-scope/account_home policy.
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "bubblewrap driver requires kernel Landlock support",
                ))
            } else {
                // Kernel built or booted without Landlock LSM; pivoted read-only
                // mount namespace + exact bind mounts + masked 0o000 overlays +
                // cap drop + seccomp-BPF already enforce complete VFS confinement.
                Ok(())
            }
        }
        (
            LandlockStatus::Available { .. },
            RulesetStatus::FullyEnforced | RulesetStatus::PartiallyEnforced,
        ) => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "landlock reported available kernel support but failed to enforce ruleset",
        )),
    }
}

fn add_landlock_path(
    created: landlock::RulesetCreated,
    path: &Path,
    rights: BitFlags<AccessFs>,
) -> io::Result<landlock::RulesetCreated> {
    let fd = PathFd::new(path).map_err(|error| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("landlock open {} failed: {error}", path.display()),
        )
    })?;
    created
        .add_rule(PathBeneath::new(fd, rights))
        .map_err(landlock_err)
}

fn landlock_err(error: RulesetError) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("landlock error: {error}"),
    )
}

fn apply_rlimits(spec: &LinuxSandboxSpec) -> io::Result<()> {
    let res = spec.resources;
    let nproc_ceiling = spec.uid_thread_baseline.saturating_add(res.max_processes);
    let pairs = [
        (Resource::Core, res.max_core_bytes),
        (Resource::Cpu, res.max_cpu_seconds),
        (Resource::As, res.max_address_space_bytes),
        (Resource::Data, res.max_data_bytes),
        (Resource::Fsize, res.max_file_size_bytes),
        (Resource::Nofile, res.max_open_files),
        (Resource::Nproc, nproc_ceiling),
    ];
    for (resource, desired) in pairs {
        let clamped = effective_rlimit(resource, desired);
        setrlimit(
            resource,
            Rlimit {
                current: Some(clamped),
                maximum: Some(clamped),
            },
        )
        .map_err(io::Error::from)?;
    }
    Ok(())
}

/// Compile the Linux seccomp-BPF syscall filter with:
/// - Architecture validation (`KILL_PROCESS` on foreign arch / 32-bit `int 0x80`)
/// - `x86_64` x32 ABI guard (`KILL_PROCESS` when `nr >= 0x4000_0000`)
/// - `clone3 -> ENOSYS` so glibc cleanly falls back to `clone` for flag checks
/// - `clone` namespace-flag blocks (`CLONE_NEW*`)
/// - `setsid`/`setpgid` blocks (prevents process-group escape)
/// - `ioctl(TIOCSTI | TIOCLINUX)` blocks (prevents terminal injection)
/// - Dangerous kernel/mount/namespace/trace/ebpf/io_uring syscall blocks
/// - Offline `socket`/`socketpair` domain != `AF_UNIX` blocks; when scoped
///   network egress is enabled (`requires_network == true`), `socketpair`
///   remains `AF_UNIX`-only while `socket` permits only `AF_UNIX | AF_INET |
///   AF_INET6` and blocks `SOCK_RAW`, `AF_NETLINK`, `AF_PACKET`, etc.
pub(crate) fn build_seccomp_bpf(requires_network: bool) -> io::Result<BpfProgram> {
    let arch = current_target_arch()?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

    // Unconditionally blocked syscalls (return EPERM).
    let blocked_syscalls: &[i64] = &[
        // Process group / session escape
        libc::SYS_setsid,
        libc::SYS_setpgid,
        // Namespace / mount / root escape
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_fsopen,
        libc::SYS_fsconfig,
        libc::SYS_fsmount,
        libc::SYS_fspick,
        libc::SYS_open_tree,
        libc::SYS_move_mount,
        libc::SYS_mount_setattr,
        // Cross-process inspection / debugging / kernel attack surface
        libc::SYS_ptrace,
        libc::SYS_pidfd_getfd,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_bpf,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_syslog,
        libc::SYS_personality,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_settimeofday,
        libc::SYS_clock_settime,
        libc::SYS_adjtimex,
        libc::SYS_clock_adjtime,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_kcmp,
        libc::SYS_vhangup,
        libc::SYS_move_pages,
        libc::SYS_migrate_pages,
        libc::SYS_mbind,
        libc::SYS_set_mempolicy,
        libc::SYS_get_mempolicy,
        libc::SYS_lookup_dcookie,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_ioperm,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_iopl,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_modify_ldt,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_uselib,
        #[cfg(target_arch = "x86_64")]
        libc::SYS_ustat,
    ];
    for &nr in blocked_syscalls {
        rules.insert(nr, Vec::new());
    }

    // Block `clone` whenever ANY namespace creation bit is set in arg 0 (`flags`).
    let clone_ns_flags: &[u64] = &[
        libc::CLONE_NEWNS as u64,
        libc::CLONE_NEWUTS as u64,
        libc::CLONE_NEWIPC as u64,
        libc::CLONE_NEWUSER as u64,
        libc::CLONE_NEWPID as u64,
        libc::CLONE_NEWNET as u64,
        libc::CLONE_NEWCGROUP as u64,
        0x0000_0080, // CLONE_NEWTIME
    ];
    let mut clone_rules = Vec::with_capacity(clone_ns_flags.len());
    for &flag in clone_ns_flags {
        clone_rules.push(
            SeccompRule::new(vec![
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Qword,
                    SeccompCmpOp::MaskedEq(flag),
                    flag,
                )
                .map_err(seccomp_err)?,
            ])
            .map_err(seccomp_err)?,
        );
    }
    rules.insert(libc::SYS_clone, clone_rules);

    // Block terminal input injection via ioctl(TIOCSTI | TIOCLINUX).
    let ioctl_rules = vec![
        SeccompRule::new(vec![
            SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, libc::TIOCSTI)
                .map_err(seccomp_err)?,
        ])
        .map_err(seccomp_err)?,
        SeccompRule::new(vec![
            SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                0x541c, // TIOCLINUX
            )
            .map_err(seccomp_err)?,
        ])
        .map_err(seccomp_err)?,
    ];
    rules.insert(libc::SYS_ioctl, ioctl_rules);

    let non_unix = || -> io::Result<Vec<SeccompRule>> {
        Ok(vec![
            SeccompRule::new(vec![
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_UNIX as u64,
                )
                .map_err(seccomp_err)?,
            ])
            .map_err(seccomp_err)?,
        ])
    };
    rules.insert(libc::SYS_socketpair, non_unix()?);

    if !requires_network {
        rules.insert(libc::SYS_socket, non_unix()?);
    } else {
        // Scoped network mode (inside isolated CLONE_NEWNET): permit only
        // AF_UNIX, AF_INET, and AF_INET6 non-RAW sockets so AF_NETLINK,
        // AF_PACKET, AF_VSOCK, and SOCK_RAW remain blocked with EPERM.
        let scoped_socket_rules = vec![
            SeccompRule::new(vec![
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_UNIX as u64,
                )
                .map_err(seccomp_err)?,
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_INET as u64,
                )
                .map_err(seccomp_err)?,
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_INET6 as u64,
                )
                .map_err(seccomp_err)?,
            ])
            .map_err(seccomp_err)?,
            SeccompRule::new(vec![
                SeccompCondition::new(
                    1,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::MaskedEq(0x0f),
                    libc::SOCK_RAW as u64,
                )
                .map_err(seccomp_err)?,
            ])
            .map_err(seccomp_err)?,
        ];
        rules.insert(libc::SYS_socket, scoped_socket_rules);
    }

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        arch,
    )
    .map_err(seccomp_err)?;
    let mut bpf: BpfProgram = filter.try_into().map_err(seccomp_err)?;

    // Splice x32-ABI kill guard (on x86_64) and `clone3 -> ENOSYS` immediately
    // after seccompiler's 3-instruction architecture validation prologue.
    const ARCH_PROLOGUE_LEN: usize = 3;
    if bpf.len() < ARCH_PROLOGUE_LEN {
        return Err(io::Error::other("unexpected empty seccomp BPF program"));
    }
    let mut prologue = Vec::with_capacity(8);
    prologue.push(sock_filter {
        code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    });
    #[cfg(target_arch = "x86_64")]
    {
        prologue.push(sock_filter {
            code: (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        });
        prologue.push(sock_filter {
            code: (libc::BPF_RET | libc::BPF_K) as u16,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_KILL_PROCESS,
        });
    }
    prologue.push(sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt: 0,
        jf: 1,
        k: libc::SYS_clone3 as u32,
    });
    prologue.push(sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32),
    });

    bpf.splice(ARCH_PROLOGUE_LEN..ARCH_PROLOGUE_LEN, prologue);
    if bpf.len() > 4096 {
        return Err(io::Error::other("seccomp BPF program exceeds kernel limit"));
    }
    Ok(bpf)
}

fn current_target_arch() -> io::Result<TargetArch> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported Linux architecture for seccomp-BPF",
        ))
    }
}

fn seccomp_err(error: seccompiler::BackendError) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("seccomp filter build error: {error}"),
    )
}

fn exit_status_to_code(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        ExitCode::from((code & 0xff) as u8)
    } else if let Some(signal) = status.signal() {
        ExitCode::from((128u32.saturating_add(signal as u32) & 0xff) as u8)
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seccomp_bpf_compiles_under_kernel_limit() {
        for net in [false, true] {
            let bpf = build_seccomp_bpf(net).unwrap();
            assert!(bpf.len() > 10 && bpf.len() < 4096);
        }
    }

    #[test]
    fn deduplicate_scopes_promotes_read_plus_write_to_writable() {
        let scopes = vec![
            ResolvedScope {
                path: PathBuf::from("/tmp/project/a"),
                kind: ScopeKind::File,
                writable: false,
            },
            ResolvedScope {
                path: PathBuf::from("/tmp/project/a"),
                kind: ScopeKind::File,
                writable: true,
            },
            ResolvedScope {
                path: PathBuf::from("/tmp/project/dir"),
                kind: ScopeKind::Directory,
                writable: true,
            },
        ];
        let deduped = deduplicate_scopes(&scopes).unwrap();
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].path, Path::new("/tmp/project/a"));
        assert!(deduped[0].writable);
        assert_eq!(deduped[1].path, Path::new("/tmp/project/dir"));
        assert_eq!(deduped[1].kind, ScopeKind::Directory);
    }

    #[test]
    fn bwrap_driver_passes_live_probe_when_installed() {
        if Path::new("/usr/bin/bwrap").exists() || Path::new("/bin/bwrap").exists() {
            let (ok, detail) = probe_driver_detailed(LinuxDriver::Bubblewrap).unwrap();
            assert!(
                ok,
                "bubblewrap is installed but failed live confinement probe: {detail}"
            );
        } else {
            assert!(!probe_driver(LinuxDriver::Bubblewrap).unwrap());
        }
    }

    #[test]
    fn bwrap_native_driver_passes_live_probe_when_installed() {
        if Path::new("/usr/bin/bwrap").exists() || Path::new("/bin/bwrap").exists() {
            let (ok, detail) = probe_native_driver_detailed(LinuxDriver::Bubblewrap).unwrap();
            assert!(
                ok,
                "bubblewrap is installed but failed live native confinement probe: {detail}"
            );
        } else {
            assert!(!probe_native_driver(LinuxDriver::Bubblewrap).unwrap());
        }
    }

    #[test]
    fn seccomp_bpf_enforces_syscalls_in_isolated_child_process() {
        let current = std::env::current_exe().unwrap();
        for helper_test in [
            "sandbox::linux::tests::seccomp_child_verifier",
            "sandbox::linux::tests::seccomp_network_child_verifier",
        ] {
            let output = Command::new(&current)
                .arg("--exact")
                .arg(helper_test)
                .arg("--ignored")
                .arg("--nocapture")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{helper_test} failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    #[ignore = "invoked in isolated child process by seccomp_bpf_enforces_syscalls_in_isolated_child_process"]
    fn seccomp_child_verifier() {
        set_no_new_privs(true).unwrap();
        let bpf = build_seccomp_bpf(false).unwrap();
        seccompiler::apply_filter(&bpf).unwrap();

        // 1. Process-group / session escape blocked with EPERM.
        assert_eq!(rustix::process::setsid(), Err(Errno::PERM));
        assert_eq!(rustix::process::setpgid(None, None), Err(Errno::PERM));

        // 2. Namespace & mount escape blocked with EPERM.
        #[allow(deprecated)]
        let unshare_res = rustix::thread::unshare(UnshareFlags::NEWUSER);
        assert_eq!(unshare_res, Err(Errno::PERM));
        let mount_res = mount("tmpfs", "/tmp", "tmpfs", MountFlags::empty(), None::<&CStr>);
        assert_eq!(mount_res, Err(Errno::PERM));

        // 3. Offline IPv4/IPv6 sockets blocked with EPERM while AF_UNIX remains allowed.
        let ipv4_err = std::net::TcpListener::bind("127.0.0.1:0").unwrap_err();
        assert_eq!(ipv4_err.raw_os_error(), Some(libc::EPERM));
        let ipv6_err = std::net::UdpSocket::bind("[::1]:0").unwrap_err();
        assert_eq!(ipv6_err.raw_os_error(), Some(libc::EPERM));
        assert!(std::os::unix::net::UnixDatagram::unbound().is_ok());

        // 4. clone3 -> ENOSYS transparently falls back to clone(2) for normal threads.
        let joined = std::thread::spawn(|| 42u32).join().unwrap();
        assert_eq!(joined, 42);
    }

    #[test]
    #[ignore = "invoked in isolated child process by seccomp_bpf_enforces_syscalls_in_isolated_child_process"]
    fn seccomp_network_child_verifier() {
        set_no_new_privs(true).unwrap();
        let bpf = build_seccomp_bpf(true).unwrap();
        seccompiler::apply_filter(&bpf).unwrap();

        // AF_UNIX and AF_INET stream sockets are allowed for loopback proxy traffic.
        assert!(std::os::unix::net::UnixDatagram::unbound().is_ok());
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_ok());

        // AF_NETLINK and SOCK_RAW remain blocked with EPERM!
        assert_eq!(
            socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap_err(),
            Errno::PERM
        );
        assert_eq!(
            socket_with(
                AddressFamily::INET,
                SocketType::RAW,
                SocketFlags::CLOEXEC,
                None,
            )
            .unwrap_err(),
            Errno::PERM
        );
        assert_eq!(rustix::process::setsid(), Err(Errno::PERM));
    }
}
