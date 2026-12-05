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
