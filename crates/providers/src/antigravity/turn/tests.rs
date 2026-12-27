use std::{
    fs,
    num::{NonZeroU32, NonZeroUsize},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
};

use arma_domain::{AttemptId, LeaseId, ProjectId, ProviderAccountId, RootTaskId};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Command as PolicyCommand, Grants, PermissionPolicy, Subject},
    sandbox::{self, NativeAgentKind, NativeAgentLaunch, NativeWorkspaceAccess},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time::Instant;

use super::*;
use crate::{
    antigravity::{AntigravityConfinedLaunch, AntigravityConnection, AntigravityError},
    transport::TransportLimits,
};

const CONVERSATION: &str = "00000000-0000-4000-8000-000000000001";
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    _base: TempDir,
    project: PathBuf,
    account_home: PathBuf,
    executable: PathBuf,
    root: ProjectRoot,
    subject: Subject,
    account: ProviderAccountId,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let canon = base.path().canonicalize().unwrap();
        let project = canon.join("project");
        let account_home = canon.join("account_home");
        let bin_dir = canon.join("bin");
        for dir in [
            project.join(".git"),
            project.join(".arma"),
            account_home.clone(),
            bin_dir.clone(),
        ] {
            fs::create_dir_all(&dir).unwrap();
        }
        fs::set_permissions(&account_home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let executable = bin_dir.join("agy");
        fs::write(
            &executable,
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
    /bin/cat version
    exit 0
fi
case "$#" in
    9) /bin/cat init ;;
    11)
        [ "${10}" = "--conversation" ] || exit 2
        case "${11}" in
            00000000-0000-4000-8000-000000000001) /bin/cat init ;;
            different) /bin/cat init ;;
            *) /bin/cat missing; exit 1 ;;
        esac ;;
    *) exit 2 ;;
esac
while IFS= read -r prompt; do
    : > "$HOME/prompt-received"
    /bin/cat step
    case "$prompt" in
        '{"event":"user","message":{"content":"Example"}}') /bin/cat result ;;
        '{"event":"user","message":{"content":"Fail"}}') /bin/cat failure; exit 1 ;;
        '{"event":"user","message":{"content":"Wait"}}')
            printf '{"event":"result",'
            exec /bin/sleep 30 ;;
        '{"event":"user","message":{"content":"Truncate"}}')
            printf '{"event":"result",'
            exit 1 ;;
        *) exit 2 ;;
    esac
done
"#,
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../tests/fixtures/providers/antigravity/1.5.20/protocol.json"
        ))
        .unwrap();
        fs::write(
            project.join("version"),
            fixture["agyVersion"].as_str().unwrap(),
        )
        .unwrap();
        let mut init = fixture["observed"]["streamEmptyStdin"]["stdout"][0].clone();
        init["init"]["cwd"] = json!(&project);
        init["init"]["permission_mode"] = json!("strict");
        let mut result = fixture["documentationExample"].clone();
        result["result"]["structured_output"] = json!({"answer":"Example"});
        for (file, frame) in [
            ("init", init),
            (
                "step",
                json!({
                    "event":"step_update", "step_update":{
                        "conversation_id":CONVERSATION, "step_index":1, "state":"ACTIVE",
                        "step_type":"agent_response", "text_delta":"Ex",
                    }
                }),
            ),
            ("result", result),
            (
                "failure",
                json!({
                    "event":"result", "result":{
                        "conversation_id":CONVERSATION, "status":"ERROR", "response":"Ex",
                        "num_turns":1, "error":"synthetic failure",
                    }
                }),
            ),
            (
                "missing",
                json!({
                    "event":"result", "result":{
                        "conversation_id":"", "status":"ERROR", "response":"",
                        "num_turns":0, "error":"conversation not found",
                    }
                }),
            ),
        ] {
            fs::write(project.join(file), format!("{frame}\n")).unwrap();
        }
        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = ProjectRoot::discover(subject.project_id, &project, vec![]).unwrap();
        Self {
            _base: base,
            project,
            account_home,
            executable,
            root,
            subject,
            account: ProviderAccountId::generate(),
        }
    }

    async fn connect(&self) -> AntigravityTurnSession {
        AntigravityConnection::connect(
            self.account,
            &self.executable,
            &self.account_home,
            &self.project,
            limits(),
        )
        .await
        .unwrap()
        .into_turn_session()
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    async fn connect_confined(&self, access: NativeWorkspaceAccess) -> AntigravityTurnSession {
        let transport_limits = limits();
        let version_cmd =
            AntigravityConnection::version_command(&self.executable, self.root.path());
        let session_cmd = AntigravityConnection::session_command(
            &self.executable,
            self.root.path(),
            transport_limits,
            None,
        );
        let mut write = vec![self.account_home.clone()];
        if access == NativeWorkspaceAccess::WorkspaceWrite {
            write.push(self.root.path().to_path_buf());
        }
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            self.subject,
            Grants {
                execute: vec![version_cmd, session_cmd],
                read: vec![self.root.path().to_path_buf(), self.account_home.clone()],
                write,
                ..Default::default()
            },
        )
        .unwrap();
        AntigravityConnection::connect_confined(
            &AntigravityConfinedLaunch {
                account: self.account,
                executable: &self.executable,
                account_home: &self.account_home,
                workspace_access: access,
                requires_network: false,
                extra_env: &[],
                limits: transport_limits,
            },
            &self.root,
            &policy,
            self.subject,
        )
        .await
        .unwrap()
        .into_turn_session()
    }

    async fn resume(
        &self,
        reference: &NativeSessionRef,
    ) -> Result<AntigravityConnection, AntigravityError> {
        AntigravityConnection::resume(
            self.account,
            &self.executable,
            &self.account_home,
            &self.project,
            limits(),
            reference,
        )
        .await
    }
}

fn limits() -> TransportLimits {
    TransportLimits {
        frame_bytes: NonZeroUsize::new(64 * 1024).unwrap(),
        timeout: DEADLINE,
    }
}

fn evidence(session: &AntigravityTurnSession, valid_until: Instant) -> NativeExecutionEvidence {
    NativeExecutionEvidence::new(
        session.native_session().account_id,
        session
            .containment()
            .expect("confined session required to mint NativeExecutionEvidence")
            .clone(),
        valid_until,
    )
    .unwrap()
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn rejects_dispatch_without_containment_or_billing_verification() {
    let fixture = Fixture::new();
    let cancel = CancellationToken::new();

    // 1. Cross-agent NativeContainment (Codex / OpenCode) CANNOT mint Antigravity evidence!
    for non_agy in [NativeAgentKind::Codex, NativeAgentKind::OpenCode] {
        let probe_cmd = PolicyCommand {
            executable: fixture.executable.clone(),
            working_dir: fixture.root.path().to_path_buf(),
            args: vec!["--version".into()],
        };
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            fixture.subject,
            Grants {
                execute: vec![PolicyCommand {
                    executable: probe_cmd.executable.clone(),
                    working_dir: probe_cmd.working_dir.clone(),
                    args: probe_cmd.args.clone(),
                }],
                read: vec![
                    fixture.root.path().to_path_buf(),
                    fixture.account_home.clone(),
                ],
                write: vec![fixture.account_home.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let mut launched = sandbox::spawn_native_agent(
            &NativeAgentLaunch {
                agent: non_agy,
                command: &probe_cmd,
                account_home: &fixture.account_home,
                workspace_access: NativeWorkspaceAccess::ReadOnly,
                requires_network: false,
                extra_env: &[],
            },
            &fixture.root,
            &policy,
            fixture.subject,
        )
        .unwrap();
        drop(launched.stdin);
        let _ = launched.process.leader_exited();
        let _ = launched.process.terminate();
        assert!(matches!(
            NativeExecutionEvidence::new(
                fixture.account,
                launched.containment,
                Instant::now() + DEADLINE,
            ),
            Err(TurnError::PolicyDenied)
        ));
    }

    // 2. Unconfined session (`AntigravityConnection::connect`) MUST reject `run_turn`
    //    even when presented with valid sealed evidence from a confined session!
    let mut confined = fixture
        .connect_confined(NativeWorkspaceAccess::ReadOnly)
        .await;
    let valid_evidence = evidence(&confined, Instant::now() + DEADLINE);
    let mut unconfined = fixture.connect().await;
    assert!(unconfined.containment().is_none());
    assert!(matches!(
        unconfined
            .run_turn("Example", DEADLINE, &cancel, &valid_evidence, |_| panic!(
                "unexpected step on unconfined session"
            ))
            .await,
        Err(TurnError::PolicyDenied)
    ));
    let mut unconfined_transport = unconfined.transport.take().unwrap();
    unconfined_transport.split().0.close_input();
    assert!(
        unconfined_transport
            .split()
            .1
            .receive()
            .await
            .unwrap()
            .is_none()
    );
    assert!(!fixture.account_home.join("prompt-received").exists());

    // 3. Expired evidence on confined session -> SpendingUnverified
    let expired = evidence(&confined, Instant::now());
    assert!(matches!(
        confined
            .run_turn("Example", DEADLINE, &cancel, &expired, |_| panic!(
                "unexpected step"
            ))
            .await,
        Err(TurnError::SpendingUnverified)
    ));

    // 4. Wrong account_id on confined session -> SpendingUnverified
    let wrong_account = NativeExecutionEvidence::new(
        ProviderAccountId::generate(),
        confined.containment().unwrap().clone(),
        Instant::now() + DEADLINE,
    )
    .unwrap();
    assert!(matches!(
        confined
            .run_turn("Example", DEADLINE, &cancel, &wrong_account, |_| panic!(
                "unexpected step"
            ))
            .await,
        Err(TurnError::SpendingUnverified)
    ));

    // 5. Foreign workspace containment -> PolicyDenied (and dominates SpendingUnverified!)
    let foreign_fixture = Fixture::new();
    let foreign_session = foreign_fixture
        .connect_confined(NativeWorkspaceAccess::ReadOnly)
        .await;
    let foreign = NativeExecutionEvidence::new(
        confined.native_session().account_id,
        foreign_session.containment().unwrap().clone(),
        Instant::now() + DEADLINE,
    )
    .unwrap();
    assert!(matches!(
        confined
            .run_turn("Example", DEADLINE, &cancel, &foreign, |_| panic!(
                "unexpected step"
            ))
            .await,
        Err(TurnError::PolicyDenied)
    ));
    let foreign_and_expired = NativeExecutionEvidence::new(
        ProviderAccountId::generate(),
        foreign_session.containment().unwrap().clone(),
        Instant::now(),
    )
    .unwrap();
    assert!(matches!(
        confined
            .run_turn("Example", DEADLINE, &cancel, &foreign_and_expired, |_| {
                panic!("unexpected step")
            })
            .await,
        Err(TurnError::PolicyDenied)
    ));
    drop(foreign_session);

    // 6. Mismatched workspace_access (`WorkspaceWrite` evidence on `ReadOnly` session) -> PolicyDenied
    let rw_session = fixture
        .connect_confined(NativeWorkspaceAccess::WorkspaceWrite)
        .await;
    let rw_evidence = NativeExecutionEvidence::new(
        confined.native_session().account_id,
        rw_session.containment().unwrap().clone(),
        Instant::now() + DEADLINE,
    )
    .unwrap();
    assert!(matches!(
        confined
            .run_turn("Example", DEADLINE, &cancel, &rw_evidence, |_| panic!(
                "unexpected step"
            ))
            .await,
        Err(TurnError::PolicyDenied)
    ));
    drop(rw_session);

    // Graceful EOF synchronizes with the fixture so any prompt write would
    // have been observed before checking the marker.
    let mut transport = confined.transport.take().unwrap();
    let (sender, receiver) = transport.split();
    sender.close_input();
    assert!(receiver.receive().await.unwrap().is_none());
    assert!(!fixture.account_home.join("prompt-received").exists());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn disposable_project_smoke_enforces_caps_and_terminal_result() {
    let fixture = Fixture::new();
    let marker = fixture.project.join("verify.txt");
    fs::write(&marker, "pending\n").unwrap();
    let mut session = fixture
        .connect_confined(NativeWorkspaceAccess::ReadOnly)
        .await;
    let cancel = CancellationToken::new();
    let admitted = evidence(&session, Instant::now() + DEADLINE);
    assert_eq!(admitted.account_id(), fixture.account);
    assert_eq!(admitted.workspace(), fixture.project.as_path());
    assert_eq!(admitted.account_home(), fixture.account_home.as_path());
    assert_eq!(admitted.workspace_access(), NativeWorkspaceAccess::ReadOnly);
    let result = session
        .run_turn("Example", DEADLINE, &cancel, &admitted, |_| {})
        .await
        .unwrap();
    assert_eq!(result.conversation_id, CONVERSATION);
    assert_eq!(result.status, TurnStatus::Success);
    assert_eq!(result.response, "Example");
    assert_eq!(result.structured_output, Some(json!({"answer":"Example"})));
    // Independent project check: the OS-enforced ReadOnly workspace retained
    // the known verification input while the confined session completed.
    assert_eq!(fs::read_to_string(&marker).unwrap(), "pending\n");
    assert!(fixture.account_home.join("prompt-received").exists());
}

#[tokio::test]
async fn streams_partial_text_and_checks_terminal_results() {
    let fixture = Fixture::new();
    let mut session = fixture.connect().await;
    let cancel = CancellationToken::new();
    let mut parts = Vec::new();
    let result = session
        .run_authorized_turn("Example", DEADLINE, &cancel, |step| {
            parts.extend(step.text_delta);
        })
        .await
        .unwrap();
    assert_eq!(parts, ["Ex"]);
    assert_eq!(result.status, TurnStatus::Success);
    assert_eq!(result.response, "Example");
    assert_eq!(result.structured_output, Some(json!({"answer":"Example"})));
    assert_eq!(result.usage.unwrap()["total_tokens"], 102);
    let result_path = fixture.project.join("result");
    let mut next: Value = serde_json::from_slice(&fs::read(&result_path).unwrap()).unwrap();
    next["result"]["num_turns"] = json!(2);
    fs::write(result_path, format!("{next}\n")).unwrap();
    assert_eq!(
        session
            .run_authorized_turn("Example", DEADLINE, &cancel, |_| {})
            .await
            .unwrap()
            .num_turns,
        2
    );
    assert!(matches!(
        session
            .run_authorized_turn("Example", DEADLINE, &cancel, |_| {})
            .await,
        Err(TurnError::Uncertain)
    ));

    let mut session = fixture.connect().await;
    let failure = session
        .run_authorized_turn("Fail", DEADLINE, &cancel, |_| {})
        .await
        .unwrap();
    assert_eq!(failure.status, TurnStatus::Error);
    assert_eq!(failure.error.as_deref(), Some("synthetic failure"));
    assert!(matches!(
        session
            .run_authorized_turn("Example", DEADLINE, &cancel, |_| {})
            .await,
        Err(TurnError::Detached)
    ));
}

#[tokio::test]
async fn detaches_on_timeout_cancellation_or_truncated_result() {
    let fixture = Fixture::new();
    for (prompt, deadline, cancel_after_step) in [
        ("Wait", Duration::from_millis(500), false),
        ("Wait", DEADLINE, true),
        ("Truncate", DEADLINE, false),
    ] {
        let mut session = fixture.connect().await;
        let cancel = CancellationToken::new();
        let mut parts = Vec::new();
        let outcome = session
            .run_authorized_turn(prompt, deadline, &cancel, |step| {
                parts.extend(step.text_delta);
                if cancel_after_step {
                    cancel.cancel();
                }
            })
            .await;
        assert_eq!(parts, ["Ex"]);
        assert!(matches!(
            (prompt, cancel_after_step, outcome),
            ("Wait", false, Err(TurnError::TimedOut))
                | ("Wait", true, Err(TurnError::Cancelled))
                | ("Truncate", false, Err(TurnError::Uncertain))
        ));
        assert!(matches!(
            session
                .run_authorized_turn("Example", DEADLINE, &CancellationToken::new(), |_| {})
                .await,
            Err(TurnError::Detached)
        ));
    }
}

#[tokio::test]
async fn resumes_only_the_requested_same_account_conversation() {
    let fixture = Fixture::new();
    let reference = fixture.connect().await.native_session().clone();
    let mut attached = fixture
        .resume(&reference)
        .await
        .unwrap()
        .into_turn_session();
    assert_eq!(attached.native_session(), &reference);
    assert_eq!(
        attached
            .run_authorized_turn("Example", DEADLINE, &CancellationToken::new(), |_| {})
            .await
            .unwrap()
            .status,
        TurnStatus::Success
    );
    for native in [
        NativeSessionRef {
            account_id: ProviderAccountId::generate(),
            ..reference.clone()
        },
        NativeSessionRef {
            native_id: "different".into(),
            ..reference.clone()
        },
        NativeSessionRef {
            native_id: "missing".into(),
            ..reference
        },
    ] {
        assert!(matches!(
            fixture.resume(&native).await,
            Err(AntigravityError::HandoffRequired)
        ));
    }
}
