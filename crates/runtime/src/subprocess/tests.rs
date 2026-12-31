use std::{
    env,
    fs::{self, File},
    num::NonZeroU32,
    os::unix::process::CommandExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crate::{
    permissions::{Command, Denial, Grants, Operation, PermissionPolicy, Subject},
    subprocess::{
        Cancellation, Limits, Outcome, PipedProcess, ProcessEvidence, ProcessGroup,
        STDERR_TAIL_LIMIT, SupervisorError, TERMINATION_GRACE,
    },
};
use arma_domain::{
    AttemptId, EvidenceSource, LeaseId, ProjectId, Provenance, RootTaskId, UtcTimestamp,
};
use arma_store::StateDirs;
use rustix::{
    fs::{FlockOperation, flock},
    process::{Pid, Signal, test_kill_process},
};

const GROUP_SCRIPT: &str = r#"
ARMA_DESCENDANT_FIXTURE=1 "$1" --exact subprocess::tests::descendant_fixture --nocapture &
while [ ! -f ready ]; do /bin/sleep 0.01; done
printf 'leader ready\n'
printf 'leader stderr\n' >&2
: > leader-ready
if [ "$2" = exit ]; then exit 7; fi
wait
"#;

fn shell(directory: &Path, script: &str, args: &[&str]) -> Command {
    Command {
        executable: Path::new("/bin/sh").canonicalize().unwrap(),
        working_dir: directory.canonicalize().unwrap(),
        args: ["-c", script, "fixture"]
            .into_iter()
            .chain(args.iter().copied())
            .map(str::to_owned)
            .collect(),
    }
}

fn subject() -> Subject {
    Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    }
}

// Exercise the low-level supervisor with a trusted fixture tree on both hosts.
fn run_fixture(
    command: &Command,
    policy: &PermissionPolicy,
    subject: Subject,
    limits: Limits,
    cancel: &Cancellation,
) -> Result<ProcessEvidence, SupervisorError> {
    policy.authorize(subject, &[crate::permissions::Effect::Execute(command)])?;
    let mut launch = std::process::Command::new(&command.executable);
    launch.args(&command.args);
    super::supervise(launch, &command.working_dir, limits, cancel)
}

fn run(command: Command, limits: Limits, cancellation: &Cancellation) -> ProcessEvidence {
    let subject = subject();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![Command {
                executable: command.executable.clone(),
                working_dir: command.working_dir.clone(),
                args: command.args.clone(),
            }],
            ..Grants::default()
        },
    )
    .unwrap();
    run_fixture(&command, &policy, subject, limits, cancellation)
        .unwrap_or_else(|error| panic!("{error:?}"))
}

fn limits(timeout: Duration) -> Limits {
    Limits {
        timeout,
        stdout_bytes: 2048,
        stderr_bytes: 2048,
    }
}

fn eventually(timeout: Duration, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < timeout, "condition timed out");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn descendant_fixture() {
    if env::var_os("ARMA_DESCENDANT_FIXTURE").is_none() {
        return;
    }
    let lock = File::create("descendant-lock").unwrap();
    flock(&lock, FlockOperation::LockExclusive).unwrap();
    fs::write("ready", b"ready").unwrap();
    // If supervision regresses, the test fixture still exits by itself.
    thread::sleep(Duration::from_secs(15));
}

fn group_command(directory: &Path, mode: &str) -> Command {
    let fixture = env::current_exe().unwrap().canonicalize().unwrap();
    shell(directory, GROUP_SCRIPT, &[fixture.to_str().unwrap(), mode])
}

fn assert_group_cleaned(directory: &Path, evidence: &ProcessEvidence) {
    assert!(directory.join("leader-ready").is_file());
    let lock = File::open(directory.join("descendant-lock")).unwrap();
    // A descendant releases this lock when it ceases executing, even on
    // systems where an adopted zombie may remain briefly visible by PID.
    eventually(Duration::from_secs(1), || {
        flock(&lock, FlockOperation::NonBlockingLockExclusive).is_ok()
    });
    assert!(
        evidence
            .stdout
            .content()
            .windows(b"leader ready\n".len())
            .any(|part| part == b"leader ready\n")
    );
    assert_eq!(evidence.stderr.content(), b"leader stderr\n");
}

#[test]
fn timeout_terminates_the_leader_and_descendant_and_keeps_diagnostics() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = run(
        group_command(directory.path(), "wait"),
        limits(Duration::from_secs(2)),
        &Cancellation::default(),
    );
    assert_eq!(evidence.outcome, Outcome::TimedOut);
    // SIGTERM is delivered first; this shell does not trap it, so the
    // leader is terminated by a signal rather than exiting normally.
    assert!(evidence.exit.unwrap().signal.is_some());
    assert_group_cleaned(directory.path(), &evidence);
}

#[test]
fn cancellation_terminates_the_leader_and_descendant_and_keeps_diagnostics() {
    let directory = tempfile::tempdir().unwrap();
    let cancellation = Cancellation::default();
    let evidence = thread::scope(|scope| {
        scope.spawn(|| {
            eventually(Duration::from_secs(3), || {
                directory.path().join("leader-ready").is_file()
            });
            cancellation.cancel();
        });
        run(
            group_command(directory.path(), "wait"),
            limits(Duration::from_secs(5)),
            &cancellation,
        )
    });
    assert_eq!(evidence.outcome, Outcome::Cancelled);
    // SIGTERM is delivered first; this shell does not trap it, so the
    // leader is terminated by a signal rather than exiting normally.
    assert!(evidence.exit.unwrap().signal.is_some());
    assert_group_cleaned(directory.path(), &evidence);
}

#[test]
fn normal_exit_reaps_leader_and_terminates_descendant_holding_output_open() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = run(
        group_command(directory.path(), "exit"),
        limits(Duration::from_secs(3)),
        &Cancellation::default(),
    );
    assert_eq!(evidence.outcome, Outcome::Exited);
    assert_eq!(evidence.exit.unwrap().code, Some(7));
    assert_group_cleaned(directory.path(), &evidence);
    assert!(!evidence.stdout.truncated());
}

#[test]
fn captures_each_stream_with_its_own_limit_and_stores_bounded_artifacts() {
    let directory = tempfile::tempdir().unwrap();
    let script = r#"
i=0
while [ "$i" -lt 4000 ]; do
  printf 'output-%s-0123456789abcdef\n' "$i"
  printf 'error-%s-0123456789abcdef\n' "$i" >&2
  i=$((i + 1))
done
"#;
    let limits = Limits {
        timeout: Duration::from_secs(5),
        stdout_bytes: 80,
        stderr_bytes: 48,
    };
    let evidence = run(
        shell(directory.path(), script, &[]),
        limits,
        &Cancellation::default(),
    );
    assert_eq!(evidence.outcome, Outcome::Exited);
    assert_eq!(evidence.exit.unwrap().code, Some(0));

    let dirs =
        StateDirs::with_root(directory.path().canonicalize().unwrap().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    for (artifact, prefix, limit) in [
        (evidence.stdout, b"output-0".as_slice(), limits.stdout_bytes),
        (evidence.stderr, b"error-0".as_slice(), limits.stderr_bytes),
    ] {
        assert!(artifact.truncated());
        assert_eq!(artifact.content().len(), limit);
        assert!(artifact.content().starts_with(prefix));
        assert!(artifact.content().ends_with(super::TRUNCATION_MARKER));
        let reference = store
            .put_artifact(
                artifact.content(),
                "application/octet-stream",
                Provenance {
                    source: EvidenceSource::LocallyMeasured,
                    method: "synthetic subprocess capture".into(),
                    observed_at: UtcTimestamp::from_unix_millis(0),
                },
            )
            .unwrap();
        assert_eq!(store.read_artifact(&reference).unwrap(), artifact.content());
    }
}

#[test]
fn denied_and_pre_cancelled_invocations_never_spawn() {
    let directory = tempfile::tempdir().unwrap();
    let command = shell(directory.path(), "printf spawned > sentinel", &[]);
    let subject = subject();
    let denied = PermissionPolicy::new(NonZeroU32::MIN, subject, Grants::default()).unwrap();
    assert!(matches!(
        run_fixture(
            &command,
            &denied,
            subject,
            limits(Duration::from_secs(3)),
            &Cancellation::default()
        ),
        Err(SupervisorError::Permission(Denial::OutsideGrant(
            Operation::Execute
        )))
    ));
    let cancellation = Cancellation::default();
    cancellation.cancel();
    let evidence = run(command, limits(Duration::from_secs(3)), &cancellation);
    assert_eq!(evidence.outcome, Outcome::Cancelled);
    assert_eq!(evidence.exit, None);
    assert!(!directory.path().join("sentinel").exists());
}

#[test]
fn output_at_the_limit_is_preserved_without_a_marker() {
    let directory = tempfile::tempdir().unwrap();
    let evidence = run(
        shell(
            directory.path(),
            "printf '%s' 01234567890123456789; printf '%s' short >&2",
            &[],
        ),
        Limits {
            timeout: Duration::from_secs(3),
            stdout_bytes: 20,
            stderr_bytes: 20,
        },
        &Cancellation::default(),
    );
    assert_eq!(evidence.stdout.content(), b"01234567890123456789");
    assert_eq!(evidence.stderr.content(), b"short");
    assert!(!evidence.stdout.truncated());
    assert!(!evidence.stderr.truncated());
}

// ---------------------------------------------------------------------------
// Todo 2.1 hardening tests
// ---------------------------------------------------------------------------

#[test]
fn piped_process_captures_bounded_stderr_tail() {
    let directory = tempfile::tempdir().unwrap();
    let script = "i=0; while [ $i -lt 10000 ]; do printf 'err-%s\\n' \"$i\" >&2; i=$((i+1)); done; printf 'stdout-done\\n'";
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", script]).current_dir(directory.path());
    let (mut process, _input, _output) = PipedProcess::spawn(command).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !matches!(process.leader_exited(), Ok(true)) {
        assert!(Instant::now() < deadline, "leader did not exit");
        thread::sleep(Duration::from_millis(10));
    }
    let tail = process.stderr_tail();
    assert!(tail.truncated());
    assert_eq!(tail.content().len(), STDERR_TAIL_LIMIT);
    let text = String::from_utf8_lossy(tail.content()).into_owned();
    assert!(
        text.contains("err-9999"),
        "tail should retain the last stderr bytes: {text}"
    );
}

#[test]
fn terminate_gives_sigterm_a_chance_to_exit_cleanly() {
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", "trap 'exit 0' TERM; sleep 5"])
        .process_group(0);
    let child = command.spawn().unwrap();
    thread::sleep(Duration::from_millis(300));
    let mut group = ProcessGroup::new(child);
    let started = Instant::now();
    let exit = group.terminate().unwrap();
    assert_eq!(exit.code, Some(0));
    assert!(started.elapsed() < TERMINATION_GRACE + Duration::from_millis(500));
}

#[test]
fn terminate_kills_a_sigterm_ignoring_child_after_the_grace() {
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", "trap '' TERM; while :; do sleep 5; done"])
        .process_group(0);
    let child = command.spawn().unwrap();
    thread::sleep(Duration::from_millis(300));
    let mut group = ProcessGroup::new(child);
    let started = Instant::now();
    let exit = group.terminate().unwrap();
    assert_eq!(exit.signal, Some(Signal::KILL.as_raw()));
    assert!(started.elapsed() >= TERMINATION_GRACE);
}

#[test]
fn terminate_after_the_leader_exited_still_reaps_cleanly() {
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "exit 5"]).process_group(0);
    let child = command.spawn().unwrap();
    let pid = Pid::from_child(&child);
    thread::sleep(Duration::from_millis(200));
    let mut group = ProcessGroup::new(child);
    let exit = group.terminate().unwrap();
    assert_eq!(exit.code, Some(5));
    assert!(test_kill_process(pid).is_err(), "leader must be reaped");
    // Idempotent: a second terminate returns the recorded exit.
    assert_eq!(group.terminate().unwrap(), exit);
}

#[test]
fn drop_offloads_the_blocking_terminate() {
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", "trap '' TERM; while :; do sleep 5; done"])
        .process_group(0);
    let child = command.spawn().unwrap();
    let pid = Pid::from_child(&child);
    // Wait for the TERM-ignore trap to be installed so the detached reaper
    // is forced through the full grace before SIGKILL.
    thread::sleep(Duration::from_millis(300));
    let group = ProcessGroup::new(child);
    let started = Instant::now();
    drop(group);
    let drop_elapsed = started.elapsed();
    // Drop must return promptly, well below the termination grace. A
    // synchronous Drop running the new terminate sequence would block for
    // at least TERMINATION_GRACE on this TERM-ignoring leader.
    assert!(
        drop_elapsed < TERMINATION_GRACE,
        "Drop blocked for {drop_elapsed:?}; termination was not offloaded"
    );
    // The child is reaped shortly after the drop.
    let deadline = Instant::now() + Duration::from_secs(5);
    while test_kill_process(pid).is_ok() {
        assert!(Instant::now() < deadline, "child was not reaped after drop");
        thread::sleep(Duration::from_millis(10));
    }
    // And it stays gone (no delayed second reap / pid reuse flake window).
    assert!(test_kill_process(pid).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn terminate_kills_setsid_escaped_descendants() {
    // setsid(1) from util-linux is required on Linux.
    if !Path::new("/usr/bin/setsid").exists() && !Path::new("/bin/setsid").exists() {
        panic!("setsid is required on Linux");
    }
    let directory = tempfile::tempdir().unwrap();
    let pidfile = directory.path().join("escaped.pid");
    // The direct child runs /bin/sh, which uses setsid to spawn an
    // escaped grandchild that outlives the process group.
    let script = format!(
        "setsid /bin/sh -c 'echo $$ > {}; sleep 30' &\nwait\n",
        pidfile.display()
    );
    let script_path = directory.path().join("escape.sh");
    fs::write(&script_path, script).unwrap();
    let mut command = std::process::Command::new("/bin/sh");
    command.arg(&script_path);
    let (mut process, _input, _output) = PipedProcess::spawn(command).unwrap();
    // Wait for the escaped descendant to publish its pid.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pidfile.exists() {
        assert!(
            Instant::now() < deadline,
            "escaped descendant did not start"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let pid_text = fs::read_to_string(&pidfile).unwrap();
    let escaped: u32 = pid_text.trim().parse().unwrap();
    // Terminate while the leader is still alive.
    process.terminate().unwrap();
    // The escaped descendant must be dead.
    let escaped_pid = Pid::from_raw(escaped as i32).expect("valid escaped pid");
    let deadline = Instant::now() + Duration::from_secs(5);
    while test_kill_process(escaped_pid).is_ok() {
        assert!(Instant::now() < deadline, "escaped descendant still alive");
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn terminate_kills_term_ignoring_setsid_descendant_after_leader_dies_in_grace() {
    // Regression: once the leader exits, the kernel reparents its children,
    // so a second fresh `/proc` walk in the SIGKILL phase could lose a
    // setsid-escaped descendant that ignored SIGTERM. The implementation
    // snapshots descendant PIDs while the leader is still alive and signals
    // that stable set in both phases.
    if !Path::new("/usr/bin/setsid").exists() && !Path::new("/bin/setsid").exists() {
        panic!("setsid is required on Linux");
    }
    let directory = tempfile::tempdir().unwrap();
    let pidfile = directory.path().join("escaped-ignoring.pid");
    // The escaped sh ignores TERM and stays alive reparented to init once the
    // leader (which is blocked in `wait` and dies from the group SIGTERM)
    // exits during the grace window.
    let script = format!(
        "setsid /bin/sh -c 'trap \"\" TERM; echo $$ > {}; while :; do sleep 1; done' &\nwait\n",
        pidfile.display()
    );
    let script_path = directory.path().join("escape-ignore.sh");
    fs::write(&script_path, script).unwrap();
    let mut command = std::process::Command::new("/bin/sh");
    command.arg(&script_path);
    let (mut process, _input, _output) = PipedProcess::spawn(command).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !pidfile.exists() {
        assert!(
            Instant::now() < deadline,
            "escaped descendant did not start"
        );
        thread::sleep(Duration::from_millis(10));
    }
    let escaped: u32 = fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let escaped_pid = Pid::from_raw(escaped as i32).expect("valid escaped pid");

    // Leader is still alive (blocked in `wait`) when terminate snapshots the
    // tree; the group TERM kills the leader during the grace while the
    // escaped sh ignores TERM.
    process.terminate().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while test_kill_process(escaped_pid).is_ok() {
        assert!(
            Instant::now() < deadline,
            "TERM-ignoring escaped descendant survived SIGKILL/reparenting"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

// ---------------------------------------------------------------------------
// Gauntlet adversarial cases (Todo 2.1 verification)
// ---------------------------------------------------------------------------

/// Number of matching `pgrep -f` processes; `None` when pgrep(1) is absent
/// or returns an unexpected status so callers can skip portably.
fn pgrep_match_count(pattern: &str) -> Option<usize> {
    let output = std::process::Command::new("pgrep")
        .arg("-f")
        .arg(pattern)
        .output()
        .ok()?;
    match output.status.code() {
        Some(0) => Some(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| !line.trim().is_empty())
                .count(),
        ),
        // pgrep exits 1 when nothing matched.
        Some(1) => Some(0),
        _ => None,
    }
}

#[test]
fn piped_process_floods_stderr_without_blocking_and_terminates_promptly() {
    let directory = tempfile::tempdir().unwrap();
    let ready = directory.path().join("flood-ready");
    // 8 MiB is far beyond any pipe buffer. The leader ignores TERM after
    // the flood so terminate must run the full grace then SIGKILL.
    let script = r#"
trap '' TERM
dd if=/dev/zero bs=1048576 count=8 2>/dev/null | tr '\000' 'x' >&2
printf '\nTAIL_SENTINEL_ARMA21\n' >&2
: > "$ARMA_FLOOD_READY"
while :; do sleep 1; done
"#;
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args(["-c", script])
        .env("PATH", "/bin:/usr/bin")
        .env("ARMA_FLOOD_READY", &ready)
        .current_dir(directory.path());
    let (mut process, _stdin, _stdout) = PipedProcess::spawn(command).unwrap();

    // The child must be able to push many MiB through the stderr pipe. If
    // the drain thread were missing or stopped draining, writes would block
    // once the pipe filled and the ready file would never appear.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() {
        assert!(
            Instant::now() < deadline,
            "multi-MiB stderr flood blocked the child (drain not running?)"
        );
        thread::sleep(Duration::from_millis(20));
    }

    let started = Instant::now();
    let exit = process.terminate().expect("terminate under stderr flood");
    let elapsed = started.elapsed();
    assert!(
        elapsed < TERMINATION_GRACE + Duration::from_secs(2),
        "terminate was not prompt under stderr flood: {elapsed:?}"
    );
    assert_eq!(
        exit.signal,
        Some(Signal::KILL.as_raw()),
        "TERM-ignoring flood leader must be SIGKILLed: {exit:?}"
    );

    let tail = process.stderr_tail();
    assert!(tail.truncated(), "flood tail must be marked truncated");
    assert_eq!(tail.content().len(), STDERR_TAIL_LIMIT);
    let text = String::from_utf8_lossy(tail.content());
    assert!(
        text.contains("TAIL_SENTINEL_ARMA21"),
        "tail must retain the final bytes, got: {text:?}"
    );
}

#[test]
fn sigterm_grace_runs_cleanup_handler_before_sigkill() {
    let directory = tempfile::tempdir().unwrap();
    let marker = directory.path().join("term-handled");
    let mut command = std::process::Command::new("/bin/sh");
    command
        .args([
            "-c",
            "trap 'printf handled > \"$ARMA_TERM_MARKER\"; exit 0' TERM; \
             while :; do sleep 1; done",
        ])
        .env("ARMA_TERM_MARKER", &marker)
        .process_group(0);
    let child = command.spawn().unwrap();
    // Let the trap install.
    thread::sleep(Duration::from_millis(300));
    let mut group = ProcessGroup::new(child);

    let started = Instant::now();
    let exit = group.terminate().unwrap();
    let elapsed = started.elapsed();
    assert_eq!(
        exit.code,
        Some(0),
        "TERM handler should exit 0 rather than be killed: {exit:?}"
    );
    assert!(elapsed < TERMINATION_GRACE + Duration::from_millis(500));
    let contents = fs::read_to_string(&marker).expect("TERM handler must write marker");
    assert_eq!(contents, "handled");
}

#[test]
fn process_group_terminate_reaps_nested_sleep_descendant() {
    // pgrep(1) is the portable leftover-process canary. Skip only on a host
    // where it is missing/unusable (the existing flock fixture covers the
    // same property without pgrep).
    if pgrep_match_count("__arma21_no_such_pattern__").is_none() {
        eprintln!("pgrep unavailable; skipping nested-sleep canary");
        return;
    }

    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    // A unique, long sleep duration identifies this test's `sleep` even
    // when the suite runs many tests in parallel.
    let secs =
        1_000_000 + (nanos % 1_000_000) + SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pattern = format!("sleep {secs}$");

    // Root sh -> intermediate sh -> long `sleep`, all in root's group
    // (non-interactive shells do not enable job control).
    let script = format!("sh -c 'sleep {secs} & wait' &\nwait\n");
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", &script]).process_group(0);
    let child = command.spawn().unwrap();
    let mut group = ProcessGroup::new(child);

    let deadline = Instant::now() + Duration::from_secs(5);
    while pgrep_match_count(&pattern).unwrap_or(0) == 0 {
        assert!(
            Instant::now() < deadline,
            "nested sleep descendant never appeared"
        );
        thread::sleep(Duration::from_millis(50));
    }

    let exit = group.terminate().unwrap();
    assert!(
        exit.signal.is_some(),
        "group leader should be terminated by signal: {exit:?}"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match pgrep_match_count(&pattern) {
            Some(0) => break,
            Some(count) => assert!(
                Instant::now() < deadline,
                "{count} matching sleep descendant(s) survived terminate"
            ),
            // pgrep stopped working; the flock-based fixture is the primary
            // guarantee, so do not fail the run on tooling loss.
            None => break,
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn explicit_terminate_then_drop_is_safe_and_idempotent() {
    let mut command = std::process::Command::new("/bin/sleep");
    command.arg("30").process_group(0);
    let child = command.spawn().unwrap();
    let pid = Pid::from_child(&child);
    let mut group = ProcessGroup::new(child);

    let first = group.terminate().unwrap();
    assert!(first.signal.is_some(), "sleep should die from SIGTERM");
    // A second explicit terminate returns the cached exit, no double reap.
    assert_eq!(group.terminate().unwrap(), first);
    // Drop after explicit terminate must be a no-op (child already taken and
    // reaped): no detached reaper, no panic.
    drop(group);
    thread::sleep(Duration::from_millis(50));
    assert!(
        test_kill_process(pid).is_err(),
        "reaped child must remain gone after drop"
    );
}

// ---------------------------------------------------------------------------
// S0.4 adversarial regression tests
// ---------------------------------------------------------------------------

#[test]
fn leader_stays_pinned_until_sigkill_kills_term_ignoring_sibling() {
    let directory = tempfile::tempdir().unwrap();
    let sibling_lock = directory.path().join("sibling-lock");
    let sibling_ready = directory.path().join("sibling-ready");
    let sibling_script = format!(
        "trap '' TERM\n\
         /bin/sh -c 'trap \"\" TERM; : > {ready}; while :; do /bin/sleep 5; done' &\n\
         while [ ! -f {ready} ]; do /bin/sleep 0.01; done\n\
         /bin/sh -c 'exec 9>{lock}; /bin/sleep 15' &\n\
         exit 0\n",
        ready = sibling_ready.display(),
        lock = sibling_lock.display(),
    );
    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", &sibling_script]).process_group(0);
    let child = command.spawn().unwrap();
    let pid = Pid::from_child(&child);
    let mut group = ProcessGroup::new(child);

    // Wait for leader to exit into zombie state (unreaped!).
    eventually(Duration::from_secs(3), || {
        group.leader_exited().unwrap_or(false)
    });
    // Leader PID must still be pinned (kill -0 succeeds on zombie) before terminate.
    assert!(
        test_kill_process(pid).is_ok(),
        "exited leader must remain waitable (unreaped) until terminate finishes"
    );
    let exit = group.terminate().unwrap();
    assert_eq!(exit.code, Some(0));
    assert!(
        test_kill_process(pid).is_err(),
        "leader must be reaped after terminate"
    );
    // Entire process group must be gone after Phase 3 SIGKILL.
    eventually(Duration::from_secs(2), || {
        rustix::process::test_kill_process_group(pid).is_err()
    });
}

#[test]
fn implicit_piped_process_drop_keeps_guard_alive_until_child_exits() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    struct ExitCheckGuard {
        pid: Pid,
        guard_dropped: Arc<AtomicBool>,
        child_gone_when_dropped: Arc<AtomicBool>,
    }

    impl Drop for ExitCheckGuard {
        fn drop(&mut self) {
            let gone = test_kill_process(self.pid).is_err();
            self.child_gone_when_dropped.store(gone, Ordering::SeqCst);
            self.guard_dropped.store(true, Ordering::SeqCst);
        }
    }

    let mut command = std::process::Command::new("/bin/sh");
    command.args(["-c", "trap '' TERM; while :; do sleep 5; done"]);
    let (mut process, _stdin, _stdout) = PipedProcess::spawn(command).unwrap();
    let pid = process.group.pid().expect("live child pid");
    thread::sleep(Duration::from_millis(250));

    let guard_dropped = Arc::new(AtomicBool::new(false));
    let child_gone_when_dropped = Arc::new(AtomicBool::new(false));
    process.group.set_guard(Box::new(ExitCheckGuard {
        pid,
        guard_dropped: Arc::clone(&guard_dropped),
        child_gone_when_dropped: Arc::clone(&child_gone_when_dropped),
    }));

    let started = Instant::now();
    drop(process);
    assert!(
        started.elapsed() < TERMINATION_GRACE,
        "implicit PipedProcess::drop must not block on grace period"
    );

    eventually(Duration::from_secs(5), || {
        guard_dropped.load(Ordering::SeqCst)
    });
    assert!(
        child_gone_when_dropped.load(Ordering::SeqCst),
        "sandbox guard must stay alive until child termination and reap complete"
    );
}

#[test]
fn rapid_drop_loop_uses_bounded_reaper_threads() {
    let mut pids = Vec::new();
    for _ in 0..24 {
        let mut command = std::process::Command::new("/bin/sleep");
        command.arg("30").process_group(0);
        let child = command.spawn().unwrap();
        pids.push(Pid::from_child(&child));
        drop(ProcessGroup::new(child));
    }
    let spawned = super::REAPER_THREADS_SPAWNED.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        spawned <= super::REAPER_WORKERS,
        "reaper spawned {spawned} threads, expected <= {}",
        super::REAPER_WORKERS
    );
    eventually(Duration::from_secs(10), || {
        pids.iter().all(|pid| test_kill_process(*pid).is_err())
    });
}

#[cfg(target_os = "macos")]
#[test]
fn terminate_kills_setsid_escaped_descendant_on_macos() {
    let directory = tempfile::tempdir().unwrap();
    let pidfile = directory.path().join("escaped.pid");
    let py_code = format!(
        "import os, pathlib, time; \
         pid = os.fork(); \
         (os.setsid(), pathlib.Path({pidfile:?}).write_text(str(os.getpid())), time.sleep(30)) if pid == 0 else time.sleep(30)"
    );
    let mut command = std::process::Command::new("/usr/bin/python3");
    command.args(["-c", &py_code]);
    let (mut process, _input, _output) = PipedProcess::spawn(command).unwrap();
    eventually(Duration::from_secs(5), || pidfile.exists());
    let escaped: i32 = fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let escaped_pid = Pid::from_raw(escaped).expect("valid escaped pid");
    assert!(test_kill_process(escaped_pid).is_ok());

    process.terminate().unwrap();
    eventually(Duration::from_secs(5), || {
        test_kill_process(escaped_pid).is_err()
    });
}
