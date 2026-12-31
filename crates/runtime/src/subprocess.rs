//! Supervision for an authorized direct invocation on Linux or macOS.
//!
//! Hardening overview (Todo 2.1):
//! - `PipedProcess::spawn` pipes stderr and drains it on a dedicated
//!   thread, retaining only the last [`STDERR_TAIL_LIMIT`] bytes plus a
//!   truncation flag. The tail is available via
//!   `PipedProcess::stderr_tail`.
//! - `ProcessGroup::terminate` sends SIGTERM to the process group first,
//!   waits up to [`TERMINATION_GRACE`] for the leader to exit, then sends
//!   SIGKILL and reaps the leader.
//! - On Linux, descendants that escape the process group via
//!   `setsid(2)` are discovered by walking `/proc` and are signaled as
//!   well.
//! - The sandbox trampoline stages apply `PR_SET_PDEATHSIG` (through the
//!   safe rustix wrapper) to sandboxed launches; unsandboxed trusted
//!   protocol children rely on the explicit group + descendant tree
//!   reaper.

use std::{
    fs::File,
    io::{self, Read},
    os::{
        fd::OwnedFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use rustix::process::kill_process;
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
/// Grace period for [`ProcessGroup::terminate`]: SIGTERM is sent first and
/// the leader is polled for up to this long; if it is still alive the
/// process group receives SIGKILL.
pub const TERMINATION_GRACE: Duration = Duration::from_millis(200);
/// Maximum number of stderr bytes retained for `PipedProcess` children.
pub const STDERR_TAIL_LIMIT: usize = 16 * 1024;
/// Maximum time `terminate` waits for the stderr drain thread to finish.
const STDERR_DRAIN_JOIN: Duration = Duration::from_millis(500);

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
    #[error("could not start authorized subprocess: {0}")]
    Spawn(#[source] io::Error),
    #[error("could not supervise subprocess: {0}")]
    Supervise(#[source] io::Error),
    #[error("could not terminate and reap subprocess: {0}")]
    Cleanup(#[source] io::Error),
}

#[cfg(test)]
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
                Capture::new(group.take_child_stdout()?, limits.stdout_bytes)?,
                Capture::new(group.take_child_stderr()?, limits.stderr_bytes)?,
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

// ---------------------------------------------------------------------------
// Bounded stderr capture for `PipedProcess` children
// ---------------------------------------------------------------------------

/// Retained stderr tail: only the last [`STDERR_TAIL_LIMIT`] bytes are
/// kept; `total` counts every byte seen so the truncation flag can be
/// derived.
#[derive(Default)]
struct StderrTail {
    buf: Vec<u8>,
    total: u64,
}

impl StderrTail {
    fn push(&mut self, bytes: &[u8]) {
        self.total += bytes.len() as u64;
        self.buf.extend_from_slice(bytes);
        if self.buf.len() > STDERR_TAIL_LIMIT {
            let excess = self.buf.len() - STDERR_TAIL_LIMIT;
            self.buf.drain(..excess);
        }
    }

    fn into_artifact(self) -> OutputArtifact {
        OutputArtifact {
            content: self.buf,
            truncated: self.total > STDERR_TAIL_LIMIT as u64,
        }
    }
}

/// Join handle for the drain thread plus the shared tail.
struct StderrDrain {
    join: thread::JoinHandle<()>,
    tail: Arc<Mutex<StderrTail>>,
}

impl StderrDrain {
    fn spawn(stderr: ChildStderr) -> io::Result<Self> {
        let tail = Arc::new(Mutex::new(StderrTail::default()));
        let thread_tail = Arc::clone(&tail);
        let join = thread::Builder::new()
            .name("arma-stderr-drain".to_owned())
            .spawn(move || {
                let mut stderr = stderr;
                let mut buffer = [0u8; 8192];
                loop {
                    match stderr.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => {
                            let mut tail = match thread_tail.lock() {
                                Ok(guard) => guard,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            tail.push(&buffer[..count]);
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self { join, tail })
    }
}

pub(crate) struct ProcessGroup {
    child: Option<Child>,
    exit: Option<ProcessExit>,
    stderr_drain: Option<StderrDrain>,
}

impl ProcessGroup {
    pub(crate) fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            exit: None,
            stderr_drain: None,
        }
    }

    /// Take the child's stdin, stdout, and stderr handles.
    pub(crate) fn take_child_stdio(
        &mut self,
    ) -> io::Result<(Option<ChildStdin>, Option<ChildStdout>, Option<ChildStderr>)> {
        let Some(child) = self.child.as_mut() else {
            return Err(io::Error::other("missing child"));
        };
        Ok((child.stdin.take(), child.stdout.take(), child.stderr.take()))
    }

    /// Take the child's stdout handle, if the child owns one.
    pub(crate) fn take_child_stdout(&mut self) -> io::Result<Option<ChildStdout>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        Ok(child.stdout.take())
    }

    /// Take the child's stderr handle, if the child owns one.
    pub(crate) fn take_child_stderr(&mut self) -> io::Result<Option<ChildStderr>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        Ok(child.stderr.take())
    }

    fn set_stderr_drain(&mut self, drain: StderrDrain) {
        self.stderr_drain = Some(drain);
    }

    fn pid(&self) -> Option<Pid> {
        self.child.as_ref().map(Pid::from_child)
    }

    pub(crate) fn leader_exited(&mut self) -> io::Result<bool> {
        // Keeping an exited leader waitable prevents its numeric group ID
        // from being recycled before we signal remaining members.
        let Some(pid) = self.pid() else {
            return Ok(true);
        };
        match waitid(
            WaitId::Pid(pid),
            WaitIdOptions::NOHANG | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        ) {
            Ok(status) => Ok(status.is_some()),
            Err(Errno::INTR) => Ok(false),
            Err(error) => {
                if error == Errno::CHILD {
                    // The child is no longer ours; it was reaped elsewhere.
                    self.child = None;
                }
                Err(error.into())
            }
        }
    }

    pub(crate) fn terminate(&mut self) -> io::Result<ProcessExit> {
        // Idempotent: once the child has been reaped, the recorded exit is
        // returned on subsequent calls.
        if self.child.is_none() {
            return match self.exit {
                Some(exit) => Ok(exit),
                None => Err(Errno::CHILD.into()),
            };
        }
        // Take ownership of the child; the terminate sequence reaps it on
        // every path.
        let mut child = self.child.take().expect("owned child");
        let (exit, kill_error) = match terminate_process(&mut child) {
            Ok(exit) => (exit, None),
            Err(error) => {
                // A kill signal error must not leave a zombie: the
                // sequence reaps the child even when it returns an
                // error. Recover the recorded exit for idempotency.
                match reap_process_exit(&mut child) {
                    Ok(exit) => (exit, Some(error)),
                    Err(reap_error) => return Err(reap_error),
                }
            }
        };
        // Stop (bounded) the stderr drain thread.
        self.join_stderr_drain(STDERR_DRAIN_JOIN);
        self.exit = Some(exit);
        match kill_error {
            Some(error) => Err(error),
            None => Ok(exit),
        }
    }

    /// Take the captured stderr tail, waiting (bounded) for the drain
    /// thread to finish first.
    fn take_stderr_tail(&mut self) -> OutputArtifact {
        self.join_stderr_drain(STDERR_DRAIN_JOIN);
        match self.stderr_drain.take() {
            Some(drain) => {
                let tail = match drain.tail.lock() {
                    Ok(mut guard) => std::mem::take(&mut *guard),
                    Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
                };
                tail.into_artifact()
            }
            None => OutputArtifact::default(),
        }
    }

    fn join_stderr_drain(&self, timeout: Duration) {
        let Some(drain) = &self.stderr_drain else {
            return;
        };
        let deadline = Instant::now() + timeout;
        while !drain.join.is_finished() {
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(CHECK_INTERVAL);
        }
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        // FAST non-blocking safety action: if the child is still owned,
        // move it into a detached thread that performs the blocking
        // terminate (SIGTERM grace, SIGKILL, descendant tree kill, and
        // reap). Drop returns promptly regardless of the grace period.
        if self.child.is_none() {
            return;
        }
        let child = self.child.take();
        if let Some(child) = child {
            let _ = thread::Builder::new()
                .name("arma-process-group-drop".to_owned())
                .spawn(move || {
                    let mut group = ProcessGroup::new(child);
                    let _ = group.terminate();
                });
        }
    }
}

/// Terminate the child: SIGTERM the process group, wait up to
/// [`TERMINATION_GRACE`] for the leader to exit, then SIGKILL the group
/// and reap the leader.
fn terminate_process(child: &mut Child) -> io::Result<ProcessExit> {
    // The child was spawned with `process_group(0)`, so the process
    // group id equals the leader pid.
    let pid = Pid::from_child(child);
    let mut kill_error: Option<io::Error> = None;
    // Snapshot the descendant tree while the leader is still alive. When the
    // leader exits, the kernel immediately reparents its children to a
    // subreaper/init, after which a fresh `/proc` walk rooted at the leader
    // can no longer reconstruct the tree. Retaining these PIDs lets the
    // SIGKILL phase still reach setsid-escaped descendants. (PID reuse between
    // snapshot and signal is the documented best-effort residual.)
    #[cfg(target_os = "linux")]
    let mut descendant_tree = descendant_pids(pid);
    // Phase 1: SIGTERM to the process group, then (on Linux) to every
    // descendant of the leader so setsid-escaped children are signaled.
    if let Err(error) = signal_process_group(pid, Signal::TERM, child) {
        kill_error = Some(error);
    }
    #[cfg(target_os = "linux")]
    signal_descendant_pids(&descendant_tree, Signal::TERM);
    // Phase 2: grace. Poll the leader with `try_wait` (NOHANG) until it
    // is reaped or the grace elapses. A wait error must not skip the
    // SIGKILL phase below: an interrupted wait is retried, while any other
    // error is recorded so the sequence still force-kills and reaps.
    let mut wait_error: Option<io::Error> = None;
    #[cfg(target_os = "linux")]
    let mut leader_reaped_in_grace = false;
    let deadline = Instant::now() + TERMINATION_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                #[cfg(target_os = "linux")]
                {
                    leader_reaped_in_grace = true;
                }
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(CHECK_INTERVAL);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                // waitpid(2) was interrupted by a signal; keep polling
                // until the bounded grace elapses.
                if Instant::now() >= deadline {
                    break;
                }
                thread::sleep(CHECK_INTERVAL);
            }
            Err(error) => {
                wait_error = Some(error);
                break;
            }
        }
    }
    // Phase 3: SIGKILL to the process group (and, on Linux, the
    // descendant tree).
    if let Err(error) = signal_process_group(pid, Signal::KILL, child)
        && kill_error.is_none()
    {
        kill_error = Some(error);
    }
    #[cfg(target_os = "linux")]
    {
        // Refresh the tree only while the leader is still a valid root: if the
        // grace loop already reaped it, its PID may be recycled and a fresh
        // walk could target an unrelated process's subtree. The original
        // snapshot entries still cover children reparented after that exit.
        if !leader_reaped_in_grace {
            for extra in descendant_pids(pid) {
                if !descendant_tree.contains(&extra) {
                    descendant_tree.push(extra);
                }
            }
        }
        signal_descendant_pids(&descendant_tree, Signal::KILL);
    }
    // Phase 4: reap the leader (exactly once).
    let exit = reap_process_exit(child)?;
    if let Some(error) = kill_error.or(wait_error) {
        return Err(error);
    }
    Ok(exit)
}

/// Send `sig` to the process group of `pid`, preserving the macOS PERM
/// retry quirk: Darwin can skip an exiting leader before waitid reports
/// it as waitable, so retry group delivery while the final drain window
/// is open.
fn signal_process_group(pid: Pid, sig: Signal, child: &mut Child) -> io::Result<()> {
    let signal_started = Instant::now();
    loop {
        match kill_process_group(pid, sig) {
            Ok(()) | Err(Errno::SRCH) => return Ok(()),
            Err(Errno::PERM) if cfg!(target_os = "macos") => {
                if child
                    .try_wait()
                    .map(|status| status.is_some())
                    .unwrap_or(false)
                {
                    return Ok(());
                }
                if signal_started.elapsed() >= FINAL_DRAIN {
                    return Err(Errno::PERM.into());
                }
                thread::sleep(CHECK_INTERVAL);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Reap the leader and convert the status into a [`ProcessExit`].
fn reap_process_exit(child: &mut Child) -> io::Result<ProcessExit> {
    match child.try_wait() {
        Ok(Some(status)) => {
            return Ok(ProcessExit {
                code: status.code(),
                signal: status.signal(),
            });
        }
        Ok(None) => {}
        Err(error) => {
            // The child may already have been reaped by an external
            // waitid probe (ECHILD). Recover the recorded status.
            if !is_errno_child(&error) {
                return Err(error);
            }
            let pid = Pid::from_child(child);
            let status = match waitid(
                WaitId::Pid(pid),
                WaitIdOptions::NOHANG | WaitIdOptions::EXITED,
            ) {
                Ok(Some(status)) => status,
                Ok(None) => return Err(io::Error::other("child status unavailable")),
                Err(error) => return Err(error.into()),
            };
            return Ok(ProcessExit {
                code: status.exit_status(),
                signal: status.terminating_signal(),
            });
        }
    }
    let status = child.wait()?;
    Ok(ProcessExit {
        code: status.code(),
        signal: status.signal(),
    })
}

/// Test whether an io::Error is rustix's ECHILD.
fn is_errno_child(error: &io::Error) -> bool {
    let expected: io::Error = Errno::CHILD.into();
    match (error.raw_os_error(), expected.raw_os_error()) {
        (Some(code), Some(errno)) => code == errno,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Linux-only setsid() escape containment
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn proc_ppid(pid: Pid) -> Option<u32> {
    let path = format!("/proc/{pid}/stat");
    let content = std::fs::read_to_string(path).ok()?;
    // The comm field is parenthesized and may contain spaces; the fields
    // after the last ')' start with the process state.
    let close = content.rfind(')')?;
    let rest = &content[close + 1..];
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some(ppid)
}

#[cfg(target_os = "linux")]
fn descendant_pids(root: Pid) -> Vec<Pid> {
    let mut entries: Vec<(Pid, u32)> = Vec::new();
    let Ok(list) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in list.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Ok(raw) = name.parse::<u32>() else {
            continue;
        };
        let Some(pid) = Pid::from_raw(raw as i32) else {
            continue;
        };
        if let Some(ppid) = proc_ppid(pid) {
            entries.push((pid, ppid));
        }
    }
    let mut result: Vec<Pid> = Vec::new();
    let mut seen: std::collections::HashSet<Pid> = std::collections::HashSet::new();
    seen.insert(root);
    let mut queue: Vec<Pid> = vec![root];
    while let Some(pid) = queue.pop() {
        for (candidate, ppid) in &entries {
            if *ppid == pid.as_raw_pid() as u32 && seen.insert(*candidate) {
                result.push(*candidate);
                queue.push(*candidate);
            }
        }
    }
    result
}

/// Signal a snapshot of descendant PIDs (they may have escaped the process
/// group via `setsid(2)`, or been reparented after an early leader exit).
/// Individual signaling failures are ignored; the group signal is
/// authoritative for group members and ESRCH is expected for PIDs that exited.
#[cfg(target_os = "linux")]
fn signal_descendant_pids(pids: &[Pid], sig: Signal) {
    for pid in pids {
        let _ = kill_process(*pid, sig);
    }
}

/// Pipes for an already authorized protocol process.
///
/// Prefer calling [`PipedProcess::terminate`] explicitly: it terminates and
/// reaps the process group (including descendants in the group/tree) and only
/// then tears down the attached OS sandbox guard or egress proxy. On an
/// implicit drop, [`ProcessGroup`]'s own `Drop` spawns a detached best-effort
/// reaper and returns immediately, so guard/proxy teardown may race the final
/// SIGKILL/reap; kernel containment and the fail-closed proxy still apply.
pub struct PipedProcess {
    group: ProcessGroup,
    // On explicit `terminate` the group is reaped before this is taken/dropped.
    // On implicit drop the group's detached reaper may still be running when
    // this guard tears down; see the struct docs.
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
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()?,
        );
        let (input, output, stderr) = group.take_child_stdio()?;
        let input = input.ok_or_else(|| io::Error::other("missing child stdin"))?;
        let output = output.ok_or_else(|| io::Error::other("missing child stdout"))?;
        // stderr is piped and drained by a dedicated thread with a
        // bounded tail.
        let stderr = stderr.ok_or_else(|| io::Error::other("missing child stderr"))?;
        let drain = StderrDrain::spawn(stderr)?;
        group.set_stderr_drain(drain);
        Ok((
            Self {
                group,
                _sandbox_guard: sandbox_guard,
            },
            input,
            output,
        ))
    }

    /// Terminate the process group and reap the leader. The stderr drain
    /// thread is stopped (bounded) as part of this.
    pub fn terminate(&mut self) -> io::Result<ProcessExit> {
        let result = self.group.terminate();
        drop(self._sandbox_guard.take());
        result
    }

    /// Take the captured stderr tail (bounded to the last
    /// [`STDERR_TAIL_LIMIT`] bytes).
    pub fn stderr_tail(&mut self) -> OutputArtifact {
        self.group.take_stderr_tail()
    }

    /// Observe the leader without reaping it, so remaining group members
    /// can still be safely terminated on completion, timeout, or drop.
    pub fn leader_exited(&mut self) -> io::Result<bool> {
        self.group.leader_exited()
    }
}

pub use crate::sandbox::run;

#[cfg(test)]
mod tests;
