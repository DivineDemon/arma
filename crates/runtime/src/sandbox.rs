//! Host-enforced, offline execution for a trusted workspace owner. File scopes
//! name existing single-link project files; the owner serializes namespace
//! changes while a child runs. The host supplies only supervised stdio and
//! keeps other descriptors close-on-exec.
use std::{path::PathBuf, process::Command};

use crate::{
    paths::{PathError, ProjectRoot},
    permissions::{self, Effect, PermissionPolicy, Subject},
    subprocess::{Cancellation, Limits, ProcessEvidence, SupervisorError},
};
use thiserror::Error;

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
    let mut files = Vec::new();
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
            files.push((absolute, writable));
        }
    }
    let launch = backend.launch(command, &files)?;
    let worker_environment = root.worker_environment();
    Ok(crate::subprocess::supervise_with_env(
        launch,
        root.path(),
        limits,
        cancellation,
        worker_environment
            .as_ref()
            .map_or(&[], |environment| environment.as_slice()),
    )?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    MacOsSeatbelt,
}

impl Backend {
    #[cfg(target_os = "macos")]
    fn launch(
        self,
        command: &permissions::Command,
        files: &[(PathBuf, bool)],
    ) -> Result<Command, SandboxError> {
        match self {
            Self::MacOsSeatbelt => Ok(seatbelt(&command.working_dir, files, &command.args)),
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn launch(
        self,
        _: &permissions::Command,
        _: &[(PathBuf, bool)],
    ) -> Result<Command, SandboxError> {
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
