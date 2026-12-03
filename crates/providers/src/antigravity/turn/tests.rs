use std::{fs, num::NonZeroUsize, os::unix::fs::PermissionsExt};

use arma_domain::ProviderAccountId;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time::Instant;

use super::*;
use crate::{
    antigravity::{AntigravityConnection, AntigravityError},
    transport::TransportLimits,
};

const CONVERSATION: &str = "00000000-0000-4000-8000-000000000001";
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    workspace: TempDir,
    account: ProviderAccountId,
}

impl Fixture {
    fn new() -> Self {
        let workspace = tempfile::tempdir().unwrap();
        let executable = workspace.path().join("agy");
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
    : > prompt-received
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
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700)).unwrap();

        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../../tests/fixtures/providers/antigravity/1.5.20/protocol.json"
        ))
        .unwrap();
        fs::write(
            workspace.path().join("version"),
            fixture["agyVersion"].as_str().unwrap(),
        )
        .unwrap();
        let mut init = fixture["observed"]["streamEmptyStdin"]["stdout"][0].clone();
        init["init"]["cwd"] = json!(workspace.path());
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
            fs::write(workspace.path().join(file), format!("{frame}\n")).unwrap();
        }
        Self {
            workspace,
            account: ProviderAccountId::generate(),
        }
    }

    async fn connect(&self) -> AntigravityTurnSession {
        let workspace = self.workspace.path();
        AntigravityConnection::connect(
            self.account,
            &workspace.join("agy"),
            workspace,
            workspace,
            limits(),
        )
        .await
        .unwrap()
        .into_turn_session()
    }

    async fn resume(
        &self,
        reference: &NativeSessionRef,
    ) -> Result<AntigravityConnection, AntigravityError> {
        let workspace = self.workspace.path();
        AntigravityConnection::resume(
            self.account,
            &workspace.join("agy"),
            workspace,
            workspace,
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

fn evidence(session: &AntigravityTurnSession) -> NativeExecutionEvidence {
    NativeExecutionEvidence {
        account_id: session.native_session().account_id,
        workspace: session.workspace().to_path_buf(),
        valid_until: Instant::now() + DEADLINE,
    }
}

#[tokio::test]
async fn rejects_dispatch_without_containment_or_billing_verification() {
    let fixture = Fixture::new();
    let mut session = fixture.connect().await;
    let cancel = CancellationToken::new();
    let mut expired = evidence(&session);
    expired.valid_until = Instant::now();
    assert!(matches!(
        session
            .run_turn("Example", DEADLINE, &cancel, &expired, |_| panic!(
                "unexpected step"
            ))
            .await,
        Err(TurnError::SpendingUnverified)
    ));
    let foreign = NativeExecutionEvidence {
        account_id: session.native_session().account_id,
        workspace: fixture.workspace.path().join("missing"),
        valid_until: Instant::now() + DEADLINE,
    };
    assert!(matches!(
        session
            .run_turn("Example", DEADLINE, &cancel, &foreign, |_| panic!(
                "unexpected step"
            ))
            .await,
        Err(TurnError::PolicyDenied)
    ));
    // Graceful EOF synchronizes with the fixture so any prompt write would
    // have been observed before checking the marker.
    let mut transport = session.transport.take().unwrap();
    let (sender, receiver) = transport.split();
    sender.close_input();
    assert!(receiver.receive().await.unwrap().is_none());
    assert!(!fixture.workspace.path().join("prompt-received").exists());
}

#[tokio::test]
async fn disposable_project_smoke_enforces_caps_and_terminal_result() {
    let fixture = Fixture::new();
    let marker = fixture.workspace.path().join("verify.txt");
    fs::write(&marker, "pending\n").unwrap();
    let connection = AntigravityConnection::connect(
        fixture.account,
        &fixture.workspace.path().join("agy"),
        fixture.workspace.path(),
        fixture.workspace.path(),
        limits(),
    )
    .await
    .unwrap();
    assert_eq!(connection.initialization.init.permission_mode, "strict");
    let mut session = connection.into_turn_session();
    let cancel = CancellationToken::new();
    let admitted = evidence(&session);
    let result = session
        .run_turn("Example", DEADLINE, &cancel, &admitted, |_| {})
        .await
        .unwrap();
    assert_eq!(result.conversation_id, CONVERSATION);
    assert_eq!(result.status, TurnStatus::Success);
    assert_eq!(result.response, "Example");
    assert_eq!(result.structured_output, Some(json!({"answer":"Example"})));
    // Independent project check: the disposable workspace stayed writable only
    // through the fixture and retained the known verification input.
    assert_eq!(fs::read_to_string(&marker).unwrap(), "pending\n");
    assert!(fixture.workspace.path().join("prompt-received").exists());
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
    let result_path = fixture.workspace.path().join("result");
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
