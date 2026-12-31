//! Supervision for an authorized direct invocation on Linux or macOS.
//!
//! Hardening overview (Todo 2.1 / S0.4):
//! - `PipedProcess::spawn` pipes stderr and drains it on a dedicated
//!   thread, retaining only the last [`STDERR_TAIL_LIMIT`] bytes plus a
//!   truncation flag. The tail is available via
//!   `PipedProcess::stderr_tail`.
//! - `ProcessGroup::terminate` sends SIGTERM to the process group first,
//!   waits up to [`TERMINATION_GRACE`] via `waitid(NOHANG | EXITED | NOWAIT)`
//!   so the leader pins its PID/PGID until after SIGKILL, then sends
//!   SIGKILL to the group (and verified descendant tree) and reaps the
//!   leader exactly once.
//! - On Linux, descendants that escape the process group via `setsid(2)` are
//!   discovered via `/proc` with `(Pid, starttime)` pinning against PID reuse.
//! - On macOS, best-effort descendant tree cleanup uses `/bin/ps` with start
//!   time pinning alongside the authoritative process-group signal.
//! - Implicit `Drop` hands `(Child, StderrDrain, sandbox_guard)` to a
//!   bounded background reaper pool so drop never blocks, never spawns
//!   unbounded threads, and keeps sandbox guards alive until termination
//!   finishes.
//! - The sandbox trampoline stages apply `PR_SET_PDEATHSIG` (through the
//!   safe rustix wrapper) to sandboxed launches; unsandboxed trusted
//!   protocol children rely on the explicit group + descendant tree
//!   reaper.

use std::{
    any::Any,
    fs::File,
    io::{self, Read},
    os::{
        fd::OwnedFd,
        unix::process::{CommandExt, ExitStatusExt},
    },
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use rustix::{
    event::{self, PollFd, PollFlags, Timespec},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
    process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, kill_process_group, waitid},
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
/// Fixed worker count for the bounded background reaper pool used on drop.
const REAPER_WORKERS: usize = 4;
/// Maximum queued implicit-drop jobs before non-blocking `SIGKILL` fallback.
const REAPER_QUEUE_CAPACITY: usize = 256;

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

struct ReapJob {
    child: Child,
    stderr_drain: Option<StderrDrain>,
    guard: Option<Box<dyn Any + Send>>,
}

#[cfg(test)]
static REAPER_THREADS_SPAWNED: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn reaper_sender() -> Option<&'static mpsc::SyncSender<ReapJob>> {
    static REAPER: OnceLock<Option<mpsc::SyncSender<ReapJob>>> = OnceLock::new();
    REAPER
        .get_or_init(|| {
            let (tx, rx) = mpsc::sync_channel::<ReapJob>(REAPER_QUEUE_CAPACITY);
            let rx = Arc::new(Mutex::new(rx));
            let mut started = 0usize;
            for idx in 0..REAPER_WORKERS {
                let worker_rx = Arc::clone(&rx);
                if thread::Builder::new()
                    .name(format!("arma-process-reaper-{idx}"))
                    .spawn(move || {
                        loop {
                            let job = {
                                let guard = worker_rx
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                                guard.recv()
                            };
                            let Ok(mut job) = job else {
                                break;
                            };
                            let _ = terminate_process(&mut job.child);
                            if let Some(drain) = &job.stderr_drain {
                                join_stderr_drain(drain, STDERR_DRAIN_JOIN);
                            }
                            drop(job.stderr_drain.take());
                            drop(job.guard.take());
                        }
                    })
                    .is_ok()
                {
                    started += 1;
                    #[cfg(test)]
                    REAPER_THREADS_SPAWNED.fetch_add(1, Ordering::Relaxed);
                }
            }
            (started > 0).then_some(tx)
        })
        .as_ref()
}

fn join_stderr_drain(drain: &StderrDrain, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while !drain.join.is_finished() {
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(CHECK_INTERVAL);
    }
}

pub(crate) struct ProcessGroup {
    child: Option<Child>,
    exit: Option<ProcessExit>,
    stderr_drain: Option<StderrDrain>,
    guard: Option<Box<dyn Any + Send>>,
}

impl ProcessGroup {
    pub(crate) fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            exit: None,
            stderr_drain: None,
            guard: None,
        }
    }

    pub(crate) fn set_guard(&mut self, guard: Box<dyn Any + Send>) {
        self.guard = Some(guard);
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
        match leader_is_waitable(pid) {
            Ok(exited) => Ok(exited),
            Err(error) => {
                if is_errno_child(&error) {
                    // The child is no longer ours; it was reaped elsewhere.
                    self.child = None;
                }
                Err(error)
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
        // Take ownership of the child; `terminate_process` reaps it exactly
        // once on every path, and we only drop `guard` after termination and
        // stderr draining finish.
        let mut child = self.child.take().expect("owned child");
        let (reaped_exit, error) = terminate_process(&mut child);
        if let Some(drain) = &self.stderr_drain {
            join_stderr_drain(drain, STDERR_DRAIN_JOIN);
        }
        drop(self.guard.take());
        let Some(exit) = reaped_exit else {
            return Err(error.unwrap_or_else(|| Errno::CHILD.into()));
        };
        self.exit = Some(exit);
        match error {
            Some(error) => Err(error),
            None => Ok(exit),
        }
    }

    /// Take the captured stderr tail, waiting (bounded) for the drain
    /// thread to finish first.
    fn take_stderr_tail(&mut self) -> OutputArtifact {
        if let Some(drain) = &self.stderr_drain {
            join_stderr_drain(drain, STDERR_DRAIN_JOIN);
        }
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
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        // FAST non-blocking safety action: if the child is still owned,
        // transfer `(child, stderr_drain, guard)` to the bounded background
        // reaper pool so Drop returns promptly, never spawns unbounded
        // threads, and keeps sandbox guards alive until termination finishes.
        let Some(child) = self.child.take() else {
            return;
        };
        let pid = Pid::from_child(&child);
        let mut job = ReapJob {
            child,
            stderr_drain: self.stderr_drain.take(),
            guard: self.guard.take(),
        };
        if let Some(sender) = reaper_sender() {
            match sender.try_send(job) {
                Ok(()) => return,
                Err(
                    mpsc::TrySendError::Full(mut job) | mpsc::TrySendError::Disconnected(mut job),
                ) => {
                    // Fallback under queue saturation: non-blocking SIGKILL to
                    // the group and best-effort non-blocking reap so we never
                    // block a Tokio worker or spawn an unbounded thread.
                    let _ = kill_process_group(pid, Signal::KILL);
                    let _ = job.child.try_wait();
                    drop(job);
                    return;
                }
            }
        }
        let _ = kill_process_group(pid, Signal::KILL);
        let _ = job.child.try_wait();
    }
}

/// Check whether `pid` has exited WITHOUT reaping it (`WNOWAIT`), keeping its
/// PID and PGID pinned until after Phase 3 `SIGKILL` completes.
fn leader_is_waitable(pid: Pid) -> io::Result<bool> {
    match waitid(
        WaitId::Pid(pid),
        WaitIdOptions::NOHANG | WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
    ) {
        Ok(status) => Ok(status.is_some()),
        Err(Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Terminate the child: SIGTERM the process group, wait up to
/// [`TERMINATION_GRACE`] via `waitid(NOWAIT)` so the leader stays unreaped
/// (pinning its PID/PGID), send SIGKILL to the group and verified descendant
/// tree, and finally reap the leader exactly once.
fn terminate_process(child: &mut Child) -> (Option<ProcessExit>, Option<io::Error>) {
    // The child was spawned with `process_group(0)`, so the process
    // group id equals the leader pid.
    let pid = Pid::from_child(child);
    let mut kill_error: Option<io::Error> = None;

    // Snapshot the descendant tree (with start-time signatures against PID
    // reuse) while the leader is still alive. When the leader exits, the
    // kernel reparents its children to a subreaper/init, after which a fresh
    // walk rooted at the leader can no longer reconstruct the tree.
    let mut descendant_tree = descendant_entries(pid);

    // Phase 1: SIGTERM to the process group, then to verified descendants so
    // setsid-escaped children are signaled.
    if let Err(error) = signal_process_group(pid, Signal::TERM) {
        kill_error = Some(error);
    }
    signal_descendant_entries(&descendant_tree, Signal::TERM);

    // Phase 2: grace. Poll the leader with `waitid(NOHANG | EXITED | NOWAIT)`
    // so it remains an unreaped zombie (pinning its PID/PGID) through Phase 3.
    let mut wait_error: Option<io::Error> = None;
    let mut leader_exited_in_grace = false;
    let deadline = Instant::now() + TERMINATION_GRACE;
    loop {
        match leader_is_waitable(pid) {
            Ok(true) => {
                leader_exited_in_grace = true;
                break;
            }
            Ok(false) => {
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

    // Phase 3: SIGKILL to the process group and verified descendant tree.
    // Because the leader is still unreaped, its PID/PGID cannot be recycled.
    if let Err(error) = signal_process_group(pid, Signal::KILL)
        && kill_error.is_none()
    {
        kill_error = Some(error);
    }
    if !leader_exited_in_grace {
        for extra in descendant_entries(pid) {
            if !descendant_tree
                .iter()
                .any(|existing| existing.pid == extra.pid)
            {
                descendant_tree.push(extra);
            }
        }
    }
    signal_descendant_entries(&descendant_tree, Signal::KILL);

    // Phase 4: reap the leader (exactly once).
    match reap_process_exit(child) {
        Ok(exit) => (Some(exit), kill_error.or(wait_error)),
        Err(reap_error) => (None, Some(reap_error)),
    }
}

/// Send `sig` to the process group of `pid`, preserving the macOS PERM
/// retry quirk without reaping the leader early: Darwin can report EPERM for
/// an exiting leader before `waitid(NOWAIT)` reports it as waitable.
fn signal_process_group(pid: Pid, sig: Signal) -> io::Result<()> {
    let signal_started = Instant::now();
    loop {
        match kill_process_group(pid, sig) {
            Ok(()) | Err(Errno::SRCH) => return Ok(()),
            Err(Errno::PERM) if cfg!(target_os = "macos") => {
                if leader_is_waitable(pid).unwrap_or(false) {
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
// Descendant tree discovery & PID-reuse protection for setsid() escapes
// ---------------------------------------------------------------------------

struct DescendantEntry {
    pid: Pid,
    #[cfg(target_os = "linux")]
    starttime: u64,
    #[cfg(target_os = "macos")]
    start_sig: String,
}

#[cfg(target_os = "linux")]
fn proc_ppid_and_starttime(pid: Pid) -> Option<(u32, u64)> {
    let path = format!("/proc/{pid}/stat");
    let content = std::fs::read_to_string(path).ok()?;
    // The comm field is parenthesized and may contain spaces; the fields
    // after the last ')' start with field 3 (state).
    // index 0 = state (3), index 1 = ppid (4), ..., index 19 = starttime (22).
    let close = content.rfind(')')?;
    let rest = &content[close + 1..];
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

#[cfg(target_os = "linux")]
fn descendant_entries(root: Pid) -> Vec<DescendantEntry> {
    let mut entries: Vec<(Pid, u32, u64)> = Vec::new();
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
        if let Some((ppid, starttime)) = proc_ppid_and_starttime(pid) {
            entries.push((pid, ppid, starttime));
        }
    }
    let mut result: Vec<DescendantEntry> = Vec::new();
    let mut seen: std::collections::HashSet<Pid> = std::collections::HashSet::new();
    seen.insert(root);
    let mut queue: Vec<Pid> = vec![root];
    while let Some(pid) = queue.pop() {
        for &(candidate, ppid, starttime) in &entries {
            if ppid == pid.as_raw_pid() as u32 && seen.insert(candidate) {
                result.push(DescendantEntry {
                    pid: candidate,
                    starttime,
                });
                queue.push(candidate);
            }
        }
    }
    result
}

#[cfg(target_os = "linux")]
fn signal_descendant_entries(entries: &[DescendantEntry], sig: Signal) {
    for entry in entries {
        // Verify starttime still matches before signaling to prevent hitting a
        // recycled PID after the original descendant exited.
        if let Some((_, current_start)) = proc_ppid_and_starttime(entry.pid)
            && current_start == entry.starttime
        {
            let _ = kill_process(entry.pid, sig);
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_process_table() -> Vec<(Pid, u32, String)> {
    let Ok(output) = Command::new("/bin/ps")
        .env_clear()
        .args(["-axo", "pid=,ppid=,lstart="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut rows = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let mut parts = trimmed.split_whitespace();
        let Some(pid_str) = parts.next() else {
            continue;
        };
        let Some(ppid_str) = parts.next() else {
            continue;
        };
        let (Ok(raw_pid), Ok(ppid)) = (pid_str.parse::<i32>(), ppid_str.parse::<u32>()) else {
            continue;
        };
        let Some(pid) = Pid::from_raw(raw_pid) else {
            continue;
        };
        let start_sig = parts.collect::<Vec<_>>().join(" ");
        if start_sig.is_empty() {
            continue;
        }
        rows.push((pid, ppid, start_sig));
    }
    rows
}

#[cfg(target_os = "macos")]
fn descendant_entries(root: Pid) -> Vec<DescendantEntry> {
    let rows = macos_process_table();
    let mut result: Vec<DescendantEntry> = Vec::new();
    let mut seen: std::collections::HashSet<Pid> = std::collections::HashSet::new();
    seen.insert(root);
    let mut queue: Vec<Pid> = vec![root];
    while let Some(pid) = queue.pop() {
        for (candidate, ppid, start_sig) in &rows {
            if *ppid == pid.as_raw_pid() as u32 && seen.insert(*candidate) {
                result.push(DescendantEntry {
                    pid: *candidate,
                    start_sig: start_sig.clone(),
                });
                queue.push(*candidate);
            }
        }
    }
    result
}

#[cfg(target_os = "macos")]
fn signal_descendant_entries(entries: &[DescendantEntry], sig: Signal) {
    if entries.is_empty() {
        return;
    }
    let current = macos_process_table();
    for entry in entries {
        if current
            .iter()
            .any(|(pid, _, start_sig)| *pid == entry.pid && *start_sig == entry.start_sig)
        {
            let _ = kill_process(entry.pid, sig);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn descendant_entries(_root: Pid) -> Vec<DescendantEntry> {
    Vec::new()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn signal_descendant_entries(_entries: &[DescendantEntry], _sig: Signal) {}

/// Pipes for an already authorized protocol process.
///
/// Prefer calling [`PipedProcess::terminate`] explicitly: it terminates and
/// reaps the process group (including descendants in the group/tree), joins
/// the bounded stderr drain, and only then tears down the attached OS sandbox
/// guard or egress proxy. On an implicit drop, [`ProcessGroup`]'s `Drop`
/// transfers ownership of the child, stderr drain, and sandbox guard to the
/// bounded background reaper pool so the guard stays alive until termination
/// finishes (falling back to non-blocking `SIGKILL` only under extreme queue
/// saturation).
pub struct PipedProcess {
    group: ProcessGroup,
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
        sandbox_guard: Option<Box<dyn Any + Send>>,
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
        if let Some(guard) = sandbox_guard {
            group.set_guard(guard);
        }
        let (input, output, stderr) = group.take_child_stdio()?;
        let input = input.ok_or_else(|| io::Error::other("missing child stdin"))?;
        let output = output.ok_or_else(|| io::Error::other("missing child stdout"))?;
        // stderr is piped and drained by a dedicated thread with a
        // bounded tail.
        let stderr = stderr.ok_or_else(|| io::Error::other("missing child stderr"))?;
        let drain = StderrDrain::spawn(stderr)?;
        group.set_stderr_drain(drain);
        Ok((Self { group }, input, output))
    }

    /// Terminate the process group and reap the leader. The stderr drain
    /// thread is stopped (bounded) before any attached sandbox guard drops.
    pub fn terminate(&mut self) -> io::Result<ProcessExit> {
        self.group.terminate()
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
