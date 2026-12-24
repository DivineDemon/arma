//! Host-enforced, offline execution for a trusted workspace owner. File scopes
//! name existing single-link project files; the owner serializes namespace
//! changes while a child runs. The host supplies only supervised stdio and
//! keeps other descriptors close-on-exec.
use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::{Command, ExitCode},
};

use crate::{
    paths::{PathError, ProjectRoot},
    permissions::{self, Effect, PermissionPolicy, Subject},
    subprocess::{Cancellation, Limits, ProcessEvidence, SupervisorError},
};
use thiserror::Error;

#[cfg(target_os = "linux")]
pub mod linux;

/// Internal argv[1] marker allowing the standalone `arma` binary to act as its
/// own single-threaded Linux kernel sandbox helper without external files.
pub const INTERNAL_LINUX_HELPER_ARG: &str = "__arma-internal-linux-sandbox";

/// Execute the single-threaded Linux kernel sandbox trampoline.
///
/// Called by the `arma-sandbox` helper binary and by `arma` when invoked with
/// [`INTERNAL_LINUX_HELPER_ARG`]. Returns `ExitCode::FAILURE` on non-Linux
/// platforms.
pub fn run_linux_helper() -> ExitCode {
    #[cfg(target_os = "linux")]
    {
        linux::run_helper()
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Write;
        let _ = writeln!(
            std::io::stderr(),
            "arma-sandbox: Linux kernel sandbox helper is only supported on Linux"
        );
        ExitCode::FAILURE
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    LocalShell,
    NativeAgent,
}

/// Required capabilities. This backend confines exact existing files. Paths
/// are project-relative. Writable files must also be readable by the grant.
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
    policy
        .authorize(subject, &[Effect::Execute(command)])
        .map_err(SupervisorError::from)?;
    let backend = select(command, scope, root)?;
    root.check_subject_root(subject)?;
    let mut merged: BTreeMap<PathBuf, bool> = BTreeMap::new();
    for (paths, writable) in [(&scope.read, false), (&scope.write, true)] {
        for path in paths {
            let path = crate::paths::relative(path)?;
            root.open_read(&path, policy, subject)?;
            let absolute = root.path().join(path);
            if writable {
                policy
                    .authorize(subject, &[Effect::Write(&absolute)])
                    .map_err(SupervisorError::from)?;
            }
            let entry = merged.entry(absolute).or_insert(false);
            *entry |= writable;
        }
    }
    let files: Vec<(PathBuf, bool)> = merged.into_iter().collect();
    let prepared = backend.launch(command, &files, scope.requires_network, limits)?;
    let worker_environment = root.worker_environment();
    let evidence = crate::subprocess::supervise_with_env(
        prepared.command,
        root.path(),
        limits,
        cancellation,
        worker_environment
            .as_ref()
            .map_or(&[], |environment| environment.as_slice()),
    )?;
    drop(prepared._guard);
    Ok(evidence)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    MacOsSeatbelt,
    LinuxSandbox,
}

struct LaunchGuard {
    #[cfg(target_os = "linux")]
    _linux: Option<linux::LaunchGuard>,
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
        files: &[(PathBuf, bool)],
        _requires_network: bool,
        _limits: Limits,
    ) -> Result<PreparedCommand, SandboxError> {
        match self {
            Self::MacOsSeatbelt => Ok(PreparedCommand {
                command: seatbelt(&command.working_dir, files, &command.args),
                _guard: LaunchGuard {},
            }),
            Self::LinuxSandbox => Err(SandboxError::BackendUnavailable),
        }
    }

    #[cfg(target_os = "linux")]
    fn launch(
        self,
        command: &permissions::Command,
        files: &[(PathBuf, bool)],
        requires_network: bool,
        limits: Limits,
    ) -> Result<PreparedCommand, SandboxError> {
        match self {
            Self::LinuxSandbox => {
                let prepared = linux::prepare_launch(command, files, requires_network, limits)?;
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
        _: &[(PathBuf, bool)],
        _: bool,
        _: Limits,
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
        return Err(SandboxError::NetworkUnavailable);
    }
    if command.executable != std::path::Path::new("/bin/bash")
        || command.working_dir != root.path()
        || scope.read.len().saturating_add(scope.write.len()) > 64
    {
        return Err(SandboxError::UnsupportedScope);
    }
    #[cfg(target_os = "macos")]
    {
        static AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *AVAILABLE.get_or_init(|| probe().unwrap_or(false)) {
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

#[cfg(target_os = "macos")]
fn seatbelt(directory: &std::path::Path, files: &[(PathBuf, bool)], args: &[String]) -> Command {
    use std::{ffi::OsString, fmt::Write};
    let mut launch = Command::new("/usr/bin/sandbox-exec");
    let mut profile = String::from(
        r#"(version 1)
(deny default)
(import "dyld-support.sb")
(allow process-exec (literal "/bin/bash"))
(allow file-read* file-map-executable (literal "/bin/bash"))
(allow process-fork)
(deny syscall-unix (syscall-number SYS_setsid SYS_setpgid))
(allow file-read-metadata (literal (param "CWD")) (path-ancestors (param "CWD")))
"#,
    );
    let mut cwd = OsString::from("CWD=");
    cwd.push(directory);
    launch.arg("-D").arg(cwd);
    for (n, (path, writable)) in files.iter().enumerate() {
        let mut parameter = OsString::from(format!("FILE{n}="));
        parameter.push(path);
        launch.arg("-D").arg(parameter);
        let ops = if *writable {
            "file-read* file-write-data"
        } else {
            "file-read*"
        };
        writeln!(profile, "(allow {ops} (literal (param \"FILE{n}\")))").expect("String write");
    }
    launch.arg("-p").arg(profile).arg("/bin/bash").args(args);
    launch
}

#[cfg(target_os = "macos")]
fn probe() -> Result<bool, Box<dyn std::error::Error>> {
    use std::{fs, time::Duration};
    let temporary = tempfile::tempdir()?;
    let directory = temporary.path().canonicalize()?;
    let allowed = directory.join("allowed");
    let blocked = directory.join("blocked");
    fs::write(&allowed, b"")?;
    fs::write(&blocked, b"untouched")?;
    let launch = seatbelt(
        &directory,
        &[(allowed.clone(), true)],
        &[
            "-c".into(),
            r#"printf ok > allowed && ! (printf bad > blocked)"#.into(),
        ],
    );
    let evidence = crate::subprocess::supervise(
        launch,
        &directory,
        Limits {
            timeout: Duration::from_secs(3),
            stdout_bytes: 512,
            stderr_bytes: 512,
        },
        &Cancellation::default(),
    )?;
    Ok(evidence.exit.and_then(|exit| exit.code) == Some(0)
        && fs::read(allowed)? == b"ok"
        && fs::read(blocked)? == b"untouched")
}
