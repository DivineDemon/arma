//! Supervision for an authorized direct invocation on Linux or macOS.
//! The harness owns reaping of its children. Process groups cover descendants
//! that remain in the group with signalable credentials. Enforce stronger
//! isolation at the launch boundary for other commands.

use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::OwnedFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use rustix::{
    event::{self, PollFd, PollFlags, Timespec},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
    process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid},
};
use thiserror::Error;

use crate::permissions::Denial;

pub const TRUNCATION_MARKER: &[u8] = b"\n[output truncated]\n";
const CHECK_INTERVAL: Duration = Duration::from_millis(10);
const FINAL_DRAIN: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub timeout: Duration,
    /// Each cap includes space occupied by the truncation marker when needed.
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
}

#[derive(Default)]
pub struct Cancellation(AtomicBool);

impl Cancellation {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Exited,
    TimedOut,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessExit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

/// Bounded binary content for the control plane to sanitize and persist using
/// the artifact store. Bytes are omitted from debug output.
#[derive(Default)]
pub struct OutputArtifact {
    content: Vec<u8>,
    truncated: bool,
}

impl OutputArtifact {
    pub fn content(&self) -> &[u8] {
        &self.content
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

/// Credential-bearing processes expose exit information only. Their output
/// can contain transformed credentials and is discarded before becoming evidence.
pub struct ProcessExitEvidence {
    pub outcome: Outcome,
    pub exit: Option<ProcessExit>,
    pub elapsed: Duration,
}

pub struct ProcessEvidence {
    pub outcome: Outcome,
    /// Absent when the invocation was cancelled or timed out before spawning.
    pub exit: Option<ProcessExit>,
    pub elapsed: Duration,
    pub stdout: OutputArtifact,
    pub stderr: OutputArtifact,
}

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error(
        "a positive timeout and output limits large enough for the truncation marker are required"
    )]
    InvalidLimits,
    #[error("the executable or working directory differs from its authorized canonical path")]
    UnresolvedCommand,
    #[error("could not resolve subprocess executable or working directory: {0}")]
    Resolve(#[source] io::Error),
    #[error("could not start authorized subprocess: {0}")]
    Spawn(#[source] io::Error),
    #[error("could not supervise subprocess: {0}")]
    Supervise(#[source] io::Error),
    #[error("could not terminate and reap subprocess: {0}")]
    Cleanup(#[source] io::Error),
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn supervise(
    launch: Command,
    directory: &std::path::Path,
    limits: Limits,
    cancellation: &Cancellation,
) -> Result<ProcessEvidence, SupervisorError> {
    supervise_with_env(launch, directory, limits, cancellation, &[])
}

// Callers construct launch commands at the sandbox or trusted Git boundary.
pub(crate) fn supervise_with_env(
    launch: Command,
    directory: &std::path::Path,
    limits: Limits,
    cancellation: &Cancellation,
    environment: &[(&str, &std::ffi::OsStr)],
) -> Result<ProcessEvidence, SupervisorError> {
    supervise_process(launch, directory, limits, cancellation, environment, true)
}

pub(crate) fn supervise_credential(
    launch: Command,
    directory: &std::path::Path,
    limits: Limits,
    cancellation: &Cancellation,
    environment: &[(&str, &std::ffi::OsStr)],
) -> Result<ProcessExitEvidence, SupervisorError> {
    let result = supervise_process(launch, directory, limits, cancellation, environment, false)?;
    Ok(ProcessExitEvidence {
        outcome: result.outcome,
        exit: result.exit,
        elapsed: result.elapsed,
    })
}

fn supervise_process(
    mut launch: Command,
    directory: &std::path::Path,
    limits: Limits,
    cancellation: &Cancellation,
    environment: &[(&str, &std::ffi::OsStr)],
    capture: bool,
) -> Result<ProcessEvidence, SupervisorError> {
    let started = Instant::now();
    let deadline = started
        .checked_add(limits.timeout)
        .ok_or(SupervisorError::InvalidLimits)?;
    if limits.timeout.is_zero()
        || limits.stdout_bytes < TRUNCATION_MARKER.len()
        || limits.stderr_bytes < TRUNCATION_MARKER.len()
    {
        return Err(SupervisorError::InvalidLimits);
    }

    if cancellation.is_cancelled() || Instant::now() >= deadline {
        let outcome = if cancellation.is_cancelled() {
            Outcome::Cancelled
        } else {
            Outcome::TimedOut
        };
        return Ok(ProcessEvidence {
            outcome,
            exit: None,
            elapsed: started.elapsed(),
            stdout: OutputArtifact::default(),
            stderr: OutputArtifact::default(),
        });
    }

    let child = launch
        .current_dir(directory)
        .env_clear()
        .envs(environment.iter().copied())
        .stdin(Stdio::null())
        .stdout(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(if capture {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .process_group(0)
        .spawn()
        .map_err(SupervisorError::Spawn)?;
    let mut group = ProcessGroup::new(child);
    let observed = (|| -> io::Result<_> {
        let mut streams = if capture {
            [
                Capture::new(group.child.stdout.take(), limits.stdout_bytes)?,
                Capture::new(group.child.stderr.take(), limits.stderr_bytes)?,
            ]
        } else {
            [Capture::default(), Capture::default()]
        };
        let outcome = monitor(&mut group, &mut streams, deadline, cancellation)?;
        Ok((outcome, streams))
    })();
    let exit = group.terminate().map_err(SupervisorError::Cleanup)?;
    let (outcome, mut streams) = observed.map_err(SupervisorError::Supervise)?;

    finish_capture(&mut streams).map_err(SupervisorError::Supervise)?;
    let [stdout, stderr] = streams.map(Capture::into_artifact);
    Ok(ProcessEvidence {
        outcome,
        exit: Some(exit),
        elapsed: started.elapsed(),
        stdout,
        stderr,
    })
}

fn monitor(
    group: &mut ProcessGroup,
    streams: &mut [Capture; 2],
    deadline: Instant,
    cancellation: &Cancellation,
) -> io::Result<Outcome> {
    loop {
        if cancellation.is_cancelled() {
            return Ok(Outcome::Cancelled);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(Outcome::TimedOut);
        }
        if group.leader_exited()? {
            return Ok(Outcome::Exited);
        }
        if !read_streams(streams)? {
            wait_for_io(streams, remaining.min(CHECK_INTERVAL))?;
        }
    }
}

fn finish_capture(streams: &mut [Capture; 2]) -> io::Result<()> {
    let start = Instant::now();
    loop {
        for stream in &mut *streams {
            if stream.truncated {
                stream.pipe = None;
            }
        }
        if streams.iter().all(|stream| stream.pipe.is_none()) {
            return Ok(());
        }
        let remaining = FINAL_DRAIN.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            for stream in streams {
                stream.truncated |= stream.pipe.take().is_some();
            }
            return Ok(());
        }
        if !read_streams(streams)? {
            wait_for_io(streams, remaining)?;
        }
    }
}

fn read_streams(streams: &mut [Capture; 2]) -> io::Result<bool> {
    let [stdout, stderr] = streams;
    Ok(stdout.read()? | stderr.read()?)
}

fn wait_for_io(streams: &[Capture; 2], timeout: Duration) -> io::Result<()> {
    let mut fds: Vec<_> = streams
        .iter()
        .filter_map(|stream| {
            stream
                .pipe
                .as_ref()
                .map(|fd| PollFd::new(fd, PollFlags::IN))
        })
        .collect();
    let timeout = Timespec::try_from(timeout).map_err(io::Error::other)?;
    match event::poll(&mut fds, Some(&timeout)) {
        Ok(_) | Err(Errno::INTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[derive(Default)]
struct Capture {
    pipe: Option<File>,
    limit: usize,
    content: Vec<u8>,
    truncated: bool,
}

impl Capture {
    fn new(pipe: Option<impl Into<OwnedFd>>, limit: usize) -> io::Result<Self> {
        let fd = pipe
            .ok_or_else(|| io::Error::other("missing subprocess output pipe"))?
            .into();
        fcntl_setfl(&fd, fcntl_getfl(&fd)? | OFlags::NONBLOCK)?;
        Ok(Self {
            pipe: Some(File::from(fd)),
            limit,
            content: Vec::new(),
            truncated: false,
        })
    }

    fn read(&mut self) -> io::Result<bool> {
        let Some(pipe) = &mut self.pipe else {
            return Ok(false);
        };
        let mut bytes = [0; 8192];
        match pipe.read(&mut bytes) {
            Ok(0) => {
                self.pipe = None;
                Ok(true)
            }
            Ok(count) => {
                let retain = count.min(self.limit - self.content.len());
                self.content.extend_from_slice(&bytes[..retain]);
                self.truncated |= retain < count;
                Ok(true)
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn into_artifact(mut self) -> OutputArtifact {
        if self.truncated {
            self.content.truncate(self.limit - TRUNCATION_MARKER.len());
            self.content.extend_from_slice(TRUNCATION_MARKER);
        }
        OutputArtifact {
            content: self.content,
            truncated: self.truncated,
        }
    }
}

/// Pipes for an already authorized protocol process. Dropping the guard
/// terminates and reaps the process group, including descendants in the group,
/// before tearing down any attached OS sandbox guard or egress proxy.
pub struct PipedProcess {
    group: ProcessGroup,
    // Declared second so Rust's field drop order always terminates and reaps
    // `group` BEFORE tearing down temporary sandbox artifacts or `EgressProxy`.
    _sandbox_guard: Option<Box<crate::sandbox::NativeLaunchGuard>>,
}

impl PipedProcess {
    /// Use an absolute, authorized executable. The command's explicit environment
    /// entries are preserved and inherited environment entries are cleared.
    pub fn spawn(command: Command) -> io::Result<(Self, ChildStdin, ChildStdout)> {
        Self::spawn_inner(command, None)
    }

    pub(crate) fn spawn_with_guard(
        command: Command,
        guard: crate::sandbox::NativeLaunchGuard,
    ) -> io::Result<(Self, ChildStdin, ChildStdout)> {
        Self::spawn_inner(command, Some(Box::new(guard)))
    }

    fn spawn_inner(
        mut command: Command,
        sandbox_guard: Option<Box<crate::sandbox::NativeLaunchGuard>>,
    ) -> io::Result<(Self, ChildStdin, ChildStdout)> {
        if !std::path::Path::new(command.get_program()).is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "protocol executable must be an absolute path",
            ));
        }
        let environment: Vec<_> = command
            .get_envs()
            .filter_map(|(key, value)| Some((key.to_owned(), value?.to_owned())))
            .collect();
        let mut group = ProcessGroup::new(
            command
                .env_clear()
                .envs(environment)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()?,
        );
        let input = group
            .child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing child stdin"))?;
        let output = group
            .child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing child stdout"))?;
        Ok((
            Self {
                group,
                _sandbox_guard: sandbox_guard,
            },
            input,
            output,
        ))
    }

    pub fn terminate(mut self) -> io::Result<ProcessExit> {
        let result = self.group.terminate();
        drop(self._sandbox_guard.take());
        result
    }

    /// Observe the leader without reaping it, so remaining group members
    /// can still be safely terminated on completion, timeout, or drop.
    pub fn leader_exited(&mut self) -> io::Result<bool> {
        self.group.leader_exited()
    }
}

pub(crate) struct ProcessGroup {
    pub(crate) child: Child,
    owns_child: bool,
}

impl ProcessGroup {
    pub(crate) fn new(child: Child) -> Self {
        Self {
            child,
            owns_child: true,
        }
    }

    fn pid(&self) -> Pid {
        Pid::from_child(&self.child)
    }

    pub(crate) fn leader_exited(&mut self) -> io::Result<bool> {
        // Keeping an exited leader waitable prevents its numeric group ID
        // from being recycled before we signal remaining members.
        match waitid(
            WaitId::Pid(self.pid()),
            WaitIdOptions::NOHANG | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        ) {
            Ok(status) => Ok(status.is_some()),
            Err(Errno::INTR) => Ok(false),
            Err(error) => {
                if error == Errno::CHILD {
                    self.owns_child = false;
                }
                Err(error.into())
            }
        }
    }

    pub(crate) fn terminate(&mut self) -> io::Result<ProcessExit> {
        // Check ownership even when cancellation or a deadline arrived before
        // the first monitor iteration.
        if !self.owns_child {
            return Err(Errno::CHILD.into());
        }
        self.leader_exited()?;
        let signal_started = Instant::now();
        loop {
            match kill_process_group(self.pid(), Signal::KILL) {
                Ok(()) | Err(Errno::SRCH) => break,
                Err(Errno::PERM) if cfg!(target_os = "macos") => {
                    // Darwin can skip an exiting leader before waitid reports
                    // it as waitable. Retry group delivery during that interval.
                    if self.leader_exited()? {
                        break;
                    }
                    if signal_started.elapsed() >= FINAL_DRAIN {
                        return Err(Errno::PERM.into());
                    }
                    std::thread::sleep(CHECK_INTERVAL);
                }
                Err(error) => return Err(error.into()),
            }
        }
        self.owns_child = false;
        let status: ExitStatus = self.child.wait()?;
        Ok(ProcessExit {
            code: status.code(),
            signal: status.signal(),
        })
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if self.owns_child {
            let _ = self.terminate();
        }
    }
}

pub use crate::sandbox::run;

#[cfg(test)]
mod tests;
