use std::{
    env,
    fs::{self, File},
    num::NonZeroU32,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use crate::{
    permissions::{Command, Denial, Grants, Operation, PermissionPolicy, Subject},
    subprocess::{Cancellation, Limits, Outcome, ProcessEvidence, SupervisorError},
};
use arma_domain::{
    AttemptId, EvidenceSource, LeaseId, ProjectId, Provenance, RootTaskId, UtcTimestamp,
};
use arma_store::StateDirs;
use rustix::{
    fs::{FlockOperation, flock},
    process::Signal,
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

fn eventually(timeout: Duration, condition: impl Fn() -> bool) {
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
    assert_eq!(evidence.exit.unwrap().signal, Some(Signal::KILL.as_raw()));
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
    assert_eq!(evidence.exit.unwrap().signal, Some(Signal::KILL.as_raw()));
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
