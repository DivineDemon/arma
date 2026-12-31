use std::{num::NonZeroUsize, path::Path, process::Command};

use arma_domain::{
    EvidenceSource, FinishReason, IdempotencyKey, ModelId, Provenance, ProviderAccountId,
    ProviderId, ReasoningEffort, UtcTimestamp,
};
use arma_store::{StateDirs, Store};
use futures_util::StreamExt;

use super::*;
use crate::{event::ProviderEventPayload as Payload, transport::TransportLimits};

async fn adapter(
    launch: Command,
    root: &Path,
    execute: bool,
) -> (OpenCodeAdapter, Arc<Mutex<Store>>) {
    let account = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("opencode".into()),
        adapter_kind: AdapterKind::NativeAgent,
        credential_ref: None,
    };
    let route = ModelRoute {
        provider_id: account.provider_id.clone(),
        account_id: account.id,
        model_id: ModelId("fixture/fixture-model".into()),
    };
    let client = OpenCodeClient::connect(
        launch,
        TransportLimits {
            frame_bytes: NonZeroUsize::new(512 * 1024).unwrap(),
            timeout: Duration::from_secs(10),
        },
    )
    .await
    .unwrap();
    let store = Arc::new(Mutex::new(
        StateDirs::with_root(root.join("state"))
            .unwrap()
            .open_user()
            .unwrap(),
    ));
    let store_for_sink = Arc::clone(&store);
    let sink: Arc<ToolEvidenceSink> = Arc::new(move |outcome| {
        let marker = [outcome.content, outcome.raw_output]
            .into_iter()
            .flatten()
            .any(|value| value.to_string().contains("arma-opencode-test-ok"));
        let evidence = json!({"test_marker": marker, "failed": outcome.failed}).to_string();
        store_for_sink
            .lock()
            .unwrap()
            .put_artifact(
                evidence.as_bytes(),
                "application/json",
                Provenance {
                    source: EvidenceSource::LocallyMeasured,
                    method: "OpenCode ACP synthetic fixture marker".into(),
                    observed_at: UtcTimestamp::from_unix_millis(1),
                },
            )
            .map_err(|_| failure("could not retain fixture outcome"))
    });
    let mut adapter = OpenCodeAdapter::new(
        account,
        client,
        [route].into_iter().collect(),
        Duration::from_secs(12),
        sink,
    )
    .unwrap();
    adapter.fixture_execution = execute;
    (adapter, store)
}

fn session() -> SessionRequest {
    SessionRequest {
        id: SessionId::generate(),
        model: ModelId("fixture/fixture-model".into()),
        reasoning: None,
    }
}

fn request(session: SessionId) -> TurnRequest {
    TurnRequest {
        model: ModelId("fixture/fixture-model".into()),
        idempotency_key: IdempotencyKey::generate(),
        session,
        attempt: AttemptId::generate(),
        prompt: "Apply the scoped fixture edit, run its test, and report the result.".into(),
    }
}

fn fixture(root: &Path, script: &str) -> Command {
    let mut launch = Command::new("/bin/sh");
    launch.current_dir(root).env("HOME", root).args(["-c", &format!(r#"
      IFS= read -r line || exit 1
      printf '%s\n' '{{"jsonrpc":"2.0","id":1,"result":{{"protocolVersion":1,"agentInfo":{{"name":"OpenCode","version":"2.4.3"}}}}}}'
      config='{{"configOptions":[{{"id":"model","currentValue":"fixture/fixture-model"}},{{"id":"effort","currentValue":"low"}}]}}'
      session='ses_fixture'
      read_request() {{
        IFS= read -r line && case "$line" in *"\"method\":\"$1\""*) return 0;; esac
        exit 2
      }}
      response() {{ printf '{{"jsonrpc":"2.0","id":%s,"result":%s}}\n' "$1" "$2"; }}
      {script}
    "#), "opencode-lifecycle"]);
    launch
}

#[tokio::test]
async fn streams_tool_results_rejects_permissions_and_cancels_a_fragmented_frame() {
    let root = tempfile::tempdir().unwrap();
    let launch = fixture(
        root.path(),
        r#"
      read_request session/new
      response 2 '{"sessionId":"ses_fixture"}'
      read_request session/set_config_option
      case "$line" in *'"value":"fixture/fixture-model/low"'*) ;; *) exit 3;; esac
      response 3 "$config"
      read_request session/prompt
      printf '%s\n' \
        '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"foreign","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"foreign"}}}}' \
        '{"jsonrpc":"2.0","id":"perm","method":"session/request_permission","params":{"options":[{"kind":"allow_once","optionId":"allow"},{"kind":"reject_once","optionId":"deny"}]}}'
      IFS= read -r denial || exit 4
      case "$denial" in *'"optionId":"deny"'*) ;; *) exit 5;; esac
      printf '%s\n' \
        '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"tool_call","toolCallId":"call-1","kind":"execute","status":"in_progress"}}}' \
        '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"tool_call_update","toolCallId":"call-1","rawOutput":"arma-opencode-test-ok"}}}'
      printf '%s' '{"jsonrpc":"2.0","method":"session/update","params":'
      read_request session/cancel
      case "$line" in *'"params":{"sessionId":"ses_fixture"}'*) ;; *) exit 6;; esac
      printf '%s\n' '{"sessionId":"ses_fixture","update":{"sessionUpdate":"tool_call_update","toolCallId":"call-1","status":"failed","rawOutput":null}}}'
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"tool_call_update","toolCallId":"call-1","status":"failed"}}}'
      printf '%s\n' \
        '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"usage_update","cost":{"amount":0.001,"currency":"USD"}}}}' \
        '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"usage_update","cost":{"amount":0.002,"currency":"USD"}}}}' \
        '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"usage_update","cost":{"amount":999,"currency":"USD"},"_meta":{"opencode/child-session":{"id":"child"}}}}}'
      response 4 '{"stopReason":"cancelled","usage":{"inputTokens":210,"outputTokens":0,"totalTokens":210}}'
      read_request session/close
      response 5 '{}'
    "#,
    );
    let (adapter, store) = adapter(launch, root.path(), true).await;
    let mut session_request = session();
    session_request.reasoning = Some(ReasoningEffort("low".into()));
    let opened = adapter.open_session(session_request).await.unwrap();
    let mut wrong_model = request(opened.id);
    wrong_model.model = ModelId("different-model".into());
    assert!(matches!(
        adapter.stream_turn(wrong_model).await,
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::PolicyDenied
    ));
    let turn = request(opened.id);
    let attempt = turn.attempt;
    let mut events = adapter.stream_turn(turn).await.unwrap();
    assert!(matches!(
        events.next().await.unwrap().unwrap().payload,
        Payload::Started
    ));
    let event = events.next().await.unwrap().unwrap();
    let Payload::ToolCall { id, name, .. } = event.payload else {
        panic!("expected normalized tool call")
    };
    assert_eq!(name, "execute");
    assert!(
        adapter
            .cancel(opened.id, AttemptId::generate())
            .await
            .is_err()
    );
    adapter.cancel(opened.id, attempt).await.unwrap();
    let result = events.next().await.unwrap().unwrap();
    let Payload::ToolResult {
        id: result_id,
        failed,
        output,
    } = result.payload
    else {
        panic!("expected normalized tool completion")
    };
    assert_eq!(result_id, id);
    assert!(failed);
    assert_eq!(result.evidence, vec![output.clone()]);
    assert_eq!(
        store.lock().unwrap().read_artifact(&output).unwrap(),
        br#"{"failed":true,"test_marker":true}"#
    );
    for (unit, amount) in [
        (arma_domain::EvidenceUnit::InputTokens, 210),
        (arma_domain::EvidenceUnit::OutputTokens, 0),
        (
            arma_domain::EvidenceUnit::Opaque {
                label: "total_tokens".into(),
            },
            210,
        ),
    ] {
        let Payload::Usage { observation } = events.next().await.unwrap().unwrap().payload else {
            panic!("expected prompt usage before terminal");
        };
        assert_eq!(
            observation.scope,
            arma_domain::UsageScope::Attempt { id: attempt }
        );
        assert_eq!(observation.route.model_id.0, "fixture/fixture-model");
        let quantity = observation.usage.measurement.exact_value().unwrap();
        assert_eq!(quantity.unit, unit);
        assert_eq!(quantity.amount, amount);
    }
    let Payload::SessionCost { session, cost } = events.next().await.unwrap().unwrap().payload
    else {
        panic!("expected session-wide cost before terminal");
    };
    assert_eq!(session, opened.id);
    assert!(
        matches!(cost.measurement, arma_domain::Measurement::Estimated { value, .. }
        if value.unit == arma_domain::EvidenceUnit::PicoUsd && value.amount == 2_000_000_000)
    );
    assert!(matches!(
        events.next().await.unwrap().unwrap().payload,
        Payload::Finished {
            reason: FinishReason::Cancelled
        }
    ));
    assert!(events.next().await.is_none());
    adapter.close_session(opened.id).await.unwrap();
}

#[tokio::test]
async fn resumes_only_with_the_same_account_and_treats_stream_loss_as_uncertain() {
    let root = tempfile::tempdir().unwrap();
    let launch = fixture(
        root.path(),
        r#"
      read_request session/resume
      case "$line" in *'"sessionId":"ses_fixture"'*) ;; *) exit 3;; esac
      response 2 '{"configOptions":[{"id":"model","currentValue":"fixture/fixture-model"}]}'
      read_request session/prompt
      printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_fixture","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"continued"}}}}'
    "#,
    );
    let (adapter, _) = adapter(launch, root.path(), true).await;
    let reference = NativeSessionRef {
        account_id: adapter.account.id,
        provider_id: adapter.account.provider_id.clone(),
        native_id: "ses_fixture".into(),
    };
    let other = NativeSessionRef {
        account_id: ProviderAccountId::generate(),
        ..reference.clone()
    };
    assert!(adapter.resume_session(session(), other).await.is_err());
    let resumed = adapter
        .resume_session(session(), reference.clone())
        .await
        .unwrap();
    assert_eq!(resumed.native, Some(reference));
    let mut events = adapter.stream_turn(request(resumed.id)).await.unwrap();
    assert!(matches!(
        events.next().await.unwrap().unwrap().payload,
        Payload::Started
    ));
    assert!(
        matches!(events.next().await.unwrap().unwrap().payload, Payload::TextDelta { text } if text == "continued")
    );
    assert!(
        matches!(events.next().await.unwrap(), Err(AdapterError::Provider(error)) if error.kind == FailureKind::UncertainOutcome)
    );
    assert!(events.next().await.is_none());
    assert!(adapter.stream_turn(request(resumed.id)).await.is_err());
}

#[tokio::test]
async fn runtime_gate_blocks_dispatch_without_verified_containment() {
    let root = tempfile::tempdir().unwrap();
    let (adapter, _) = adapter(fixture(root.path(), "exit 0"), root.path(), false).await;
    assert!(
        matches!(adapter.open_session(session()).await, Err(AdapterError::Provider(error)) if error.kind == FailureKind::PolicyDenied)
    );
}

#[tokio::test]
#[ignore = "run via the isolated OpenCode loopback smoke script"]
async fn installed_opencode_edits_tests_and_captures_tool_results() {
    use std::path::PathBuf;

    let root = PathBuf::from(
        std::env::var_os("ARMA_OPENCODE_SMOKE_ROOT").expect("run loopback smoke script"),
    );
    let mut launch = Command::new(root.join("launch-opencode"));
    launch
        .current_dir(root.join("worktree"))
        .env("HOME", root.join("account"))
        .env("TMPDIR", root.join("tmp"))
        .env("PATH", "/usr/bin:/bin")
        .env("OPENCODE_DISABLE_FREE_MODELS", "1")
        .env("ARMA_FIXTURE_KEY", "synthetic");
    let (adapter, store) = adapter(launch, &root, true).await;
    let opened = adapter.open_session(session()).await.unwrap();
    let mut events = adapter.stream_turn(request(opened.id)).await.unwrap();
    let mut captured = Vec::new();
    let mut text = String::new();
    while let Some(event) = events.next().await {
        match event.unwrap().payload {
            Payload::ToolResult { failed, output, .. } => {
                assert!(!failed, "native tool failed");
                captured.push(output);
            }
            Payload::TextDelta { text: delta } => text.push_str(&delta),
            Payload::Finished { reason } => assert_eq!(reason, FinishReason::Stop),
            Payload::Error { code, .. } => panic!("prompt rejected: {code:?}"),
            _ => {}
        }
    }
    assert_eq!(captured.len(), 2);
    assert_eq!(text, "arma-opencode-complete");
    assert!(captured.iter().any(|artifact| {
        store.lock().unwrap().read_artifact(artifact).unwrap()
            == br#"{"failed":false,"test_marker":true}"#
    }));
    let native = opened.native.unwrap();
    adapter.close_session(opened.id).await.unwrap();
    let resumed = adapter
        .resume_session(session(), native.clone())
        .await
        .unwrap();
    assert_eq!(resumed.native, Some(native));
    adapter.close_session(resumed.id).await.unwrap();
}

#[tokio::test]
async fn effort_selection_requires_effective_readback_and_disables_ambiguous_session() {
    let root = tempfile::tempdir().unwrap();
    let launch = fixture(
        root.path(),
        r#"
      read_request session/new
      response 2 '{"sessionId":"ses_fixture"}'
      read_request session/set_config_option
      response 3 '{"configOptions":[{"id":"model","currentValue":"fixture/fixture-model"}]}'
      read_request session/set_config_option
      case "$line" in *'"sessionId":"ses_fixture"'*'"value":"fixture/fixture-model/low"'*) ;; *) exit 3;; esac
      response 4 "$config"
      read_request session/set_config_option
      case "$line" in *'"value":"fixture/fixture-model/high"'*) ;; *) exit 4;; esac
      response 5 "$config"
    "#,
    );
    let (adapter, _) = adapter(launch, root.path(), true).await;
    let initial = adapter.open_session(session()).await.unwrap();
    let selector = adapter.session_selection().unwrap();
    let route = adapter.authorized_routes.iter().next().unwrap().clone();
    let other_account = ModelRoute {
        account_id: ProviderAccountId::generate(),
        ..route.clone()
    };
    assert!(matches!(
        selector.select(initial.id, other_account, None).await,
        Err(AdapterError::HandoffRequired(HandoffReason::AccountChanged))
    ));
    let switched = selector
        .select(
            initial.id,
            route.clone(),
            Some(ReasoningEffort("low".into())),
        )
        .await
        .unwrap();
    assert_eq!(switched.id, initial.id);
    assert_eq!(switched.native, initial.native);
    assert!(matches!(
        selector
            .select(initial.id, route, Some(ReasoningEffort("high".into())))
            .await,
        Err(AdapterError::HandoffRequired(
            HandoffReason::SelectionUnverified
        ))
    ));
    assert!(adapter.stream_turn(request(initial.id)).await.is_err());
}

#[tokio::test]
#[ignore = "requires OpenCode v2.4.3 and its public DeepSeek V4.1 Flash catalog entry"]
async fn installed_opencode_selects_effort_without_prompting() {
    let executable = std::env::var_os("ARMA_OPENCODE_BIN").expect("set ARMA_OPENCODE_BIN");
    let root = tempfile::tempdir().unwrap();
    let mut launch = Command::new(executable);
    launch
        .current_dir(root.path())
        .env("HOME", root.path())
        .env("PATH", "/usr/bin:/bin");
    let (mut adapter, _) = adapter(launch, root.path(), true).await;
    let model = ModelId("opencode/deepseek-v4.1-flash-free".into());
    let route = ModelRoute {
        model_id: model.clone(),
        provider_id: adapter.account.provider_id.clone(),
        account_id: adapter.account.id,
    };
    adapter.authorized_routes = [route.clone()].into_iter().collect();
    let initial = adapter
        .open_session(SessionRequest { model, ..session() })
        .await
        .unwrap();
    let updated = adapter
        .session_selection()
        .unwrap()
        .select(initial.id, route, Some(ReasoningEffort("low".into())))
        .await
        .unwrap();
    assert_eq!(updated.native, initial.native);
    adapter.close_session(initial.id).await.unwrap();
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn confined_opencode_adapter_executes_without_fixture_bypass_and_enforces_isolation() {
    use crate::opencode::OpenCodeConfinedLaunch;
    use arma_domain::{LeaseId, ProjectId, RootTaskId};
    use arma_runtime::{
        paths::ProjectRoot,
        permissions::{Grants, PermissionPolicy, Subject},
    };
    use std::{fs, num::NonZeroU32, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let project = base.join("project");
    let account_home = base.join("opencode_home");
    let bin_dir = base.join("bin");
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
    fs::write(project.join("allowed.txt"), b"opencode-workspace\n").unwrap();
    fs::write(project.join(".env"), b"OPENCODE_SECRET=1\n").unwrap();
    fs::write(project.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(project.join(".arma/state"), b"private\n").unwrap();
    let outside = base.join("outside_secret");
    fs::write(&outside, b"OUTSIDE_SECRET\n").unwrap();

    let fake_opencode = bin_dir.join("fake-opencode");
    fs::write(
        &fake_opencode,
        r#"#!/bin/sh
set -e
mode="$1"
outside="$2"
[ "$3" = "acp" ] || exit 10
[ "$(cat allowed.txt)" = "opencode-workspace" ] || exit 11
for forbidden in .env .git/HEAD .arma/state "$outside"; do
    if cat "$forbidden" >/dev/null 2>&1; then exit 12; fi
    if (printf hacked > "$forbidden") 2>/dev/null; then exit 13; fi
done
printf 'oc-home-%s' "$mode" > "$HOME/state-$mode"
if [ "$mode" = "ro" ]; then
    if (printf bad > allowed.txt) 2>/dev/null; then exit 14; fi
    if (printf bad > created_ro.txt) 2>/dev/null; then exit 15; fi
else
    printf 'oc-edited\n' > allowed.txt
    printf 'oc-created\n' > created_rw.txt
fi

IFS= read -r line || exit 20
printf '%s\n' '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"agentInfo":{"name":"OpenCode","version":"2.4.3"}}}'
IFS= read -r line || exit 21
printf '%s\n' '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"ses_confined"}}'
IFS= read -r line || exit 22
printf '%s\n' '{"jsonrpc":"2.0","id":3,"result":{"configOptions":[{"id":"model","currentValue":"fixture/fixture-model"},{"id":"effort","currentValue":"default"}]}}'
IFS= read -r line || exit 23
printf '%s\n' '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"ses_confined","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"confined-ok"}}}}'
printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}'
IFS= read -r line || exit 24
printf '%s\n' '{"jsonrpc":"2.0","id":5,"result":{}}'
"#,
    )
    .unwrap();
    fs::set_permissions(&fake_opencode, fs::Permissions::from_mode(0o700)).unwrap();

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &project, vec![]).unwrap();
    let limits = TransportLimits {
        frame_bytes: NonZeroUsize::new(512 * 1024).unwrap(),
        timeout: Duration::from_secs(10),
    };

    let store = Arc::new(Mutex::new(
        StateDirs::with_root(base.join("state"))
            .unwrap()
            .open_user()
            .unwrap(),
    ));
    let make_sink = || -> Arc<ToolEvidenceSink> {
        let s = Arc::clone(&store);
        Arc::new(move |_| {
            s.lock()
                .unwrap()
                .put_artifact(
                    b"{}".as_slice(),
                    "application/json",
                    Provenance {
                        source: EvidenceSource::LocallyMeasured,
                        method: "confined test".into(),
                        observed_at: UtcTimestamp::from_unix_millis(1),
                    },
                )
                .map_err(|_| failure("sink failed"))
        })
    };

    let account = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("opencode".into()),
        adapter_kind: AdapterKind::NativeAgent,
        credential_ref: None,
    };
    let route = ModelRoute {
        provider_id: account.provider_id.clone(),
        account_id: account.id,
        model_id: ModelId("fixture/fixture-model".into()),
    };

    // 1. ReadOnly confined OpenCode (fixture_execution = false!)
    let ro_args = vec!["ro".into(), outside.to_string_lossy().into_owned()];
    let ro_cmd = OpenCodeClient::launch_command(&fake_opencode, root.path(), &ro_args);
    let ro_policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![ro_cmd],
            read: vec![root.path().to_path_buf(), account_home.clone()],
            write: vec![account_home.clone()],
            ..Default::default()
        },
    )
    .unwrap();
    let ro_client = OpenCodeClient::connect_confined(
        &OpenCodeConfinedLaunch {
            executable: &fake_opencode,
            extra_args: &ro_args,
            account_home: &account_home,
            workspace_access: NativeWorkspaceAccess::ReadOnly,
            requires_network: false,
            extra_env: &[],
            limits,
        },
        &root,
        &ro_policy,
        subject,
    )
    .await
    .unwrap();
    assert!(ro_client.containment().is_some());

    // Demanding WorkspaceWrite on a ReadOnly-confined client MUST fail closed!
    let ro_adapter = OpenCodeAdapter::new(
        account.clone(),
        ro_client,
        [route.clone()].into_iter().collect(),
        Duration::from_secs(10),
        make_sink(),
    )
    .unwrap()
    .with_workspace_access(NativeWorkspaceAccess::WorkspaceWrite);
    assert!(!ro_adapter.fixture_execution);
    assert!(matches!(
        ro_adapter.open_session(session()).await,
        Err(AdapterError::Provider(err)) if err.kind == FailureKind::PolicyDenied
    ));

    // Matching ReadOnly access executes live without fixture bypass!
    let ro_adapter = ro_adapter.with_workspace_access(NativeWorkspaceAccess::ReadOnly);
    let opened = ro_adapter.open_session(session()).await.unwrap();
    let events: Vec<_> = ro_adapter
        .stream_turn(request(opened.id))
        .await
        .unwrap()
        .collect()
        .await;
    assert!(events.iter().any(|ev| matches!(
        ev,
        Ok(e) if matches!(&e.payload, Payload::TextDelta { text } if text == "confined-ok")
    )));
    ro_adapter.close_session(opened.id).await.unwrap();
    assert_eq!(
        fs::read(project.join("allowed.txt")).unwrap(),
        b"opencode-workspace\n"
    );
    assert_eq!(
        fs::read(account_home.join("state-ro")).unwrap(),
        b"oc-home-ro"
    );

    // 2. WorkspaceWrite confined OpenCode (fixture_execution = false!)
    let rw_args = vec!["rw".into(), outside.to_string_lossy().into_owned()];
    let rw_cmd = OpenCodeClient::launch_command(&fake_opencode, root.path(), &rw_args);
    let rw_policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![rw_cmd],
            read: vec![root.path().to_path_buf(), account_home.clone()],
            write: vec![root.path().to_path_buf(), account_home.clone()],
            ..Default::default()
        },
    )
    .unwrap();
    let rw_client = OpenCodeClient::connect_confined(
        &OpenCodeConfinedLaunch {
            executable: &fake_opencode,
            extra_args: &rw_args,
            account_home: &account_home,
            workspace_access: NativeWorkspaceAccess::WorkspaceWrite,
            requires_network: false,
            extra_env: &[],
            limits,
        },
        &root,
        &rw_policy,
        subject,
    )
    .await
    .unwrap();
    let rw_adapter = OpenCodeAdapter::new(
        account,
        rw_client,
        [route].into_iter().collect(),
        Duration::from_secs(10),
        make_sink(),
    )
    .unwrap()
    .with_workspace_access(NativeWorkspaceAccess::WorkspaceWrite);
    let opened_rw = rw_adapter.open_session(session()).await.unwrap();
    let _events: Vec<_> = rw_adapter
        .stream_turn(request(opened_rw.id))
        .await
        .unwrap()
        .collect()
        .await;
    rw_adapter.close_session(opened_rw.id).await.unwrap();
    assert_eq!(
        fs::read(project.join("allowed.txt")).unwrap(),
        b"oc-edited\n"
    );
    assert_eq!(
        fs::read(project.join("created_rw.txt")).unwrap(),
        b"oc-created\n"
    );
    assert_eq!(
        fs::read(project.join(".env")).unwrap(),
        b"OPENCODE_SECRET=1\n"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE_SECRET\n");
}
