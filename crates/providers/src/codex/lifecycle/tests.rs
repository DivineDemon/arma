use crate::{adapter::TurnRequest, event::ProviderEventPayload, failure::FailureKind};
use arma_domain::{
    AdapterKind, AttemptId, EventPayload, FinishReason, IdempotencyKey, ModelId, ProviderAccount,
    ProviderId, ReasoningEffort, RootTaskId, Session, SessionId, UtcTimestamp, WorkUnitId,
};
use futures_util::StreamExt;

use super::*;
use crate::codex::catalog::CodexCatalog;
use crate::{
    codex::{auth::CodexAccountConnection, profile::SelectionError},
    registry::ProtocolVersion,
    transport::TransportLimits,
};
use arma_domain::{
    CatalogSnapshot, ModelDescriptor, ModelRoute, ProviderAccountId, ReasoningOptions,
};
use std::{num::NonZeroUsize, process::Command};

fn account() -> ProviderAccount {
    ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("codex".into()),
        adapter_kind: AdapterKind::NativeAgent,
        credential_ref: None,
    }
}

async fn adapter(account: &ProviderAccount, script: &str) -> CodexAdapter {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .unwrap();
    let harness = format!(
        r#"
        IFS= read -r line || exit 1
        printf '%s\n' "$1"
        IFS= read -r line && [ "$line" = '{{"method":"initialized"}}' ] || exit 2
        exchange() {{
            IFS= read -r line && [ "$line" = "$1" ] || exit 3
            shift
            printf '%s\n' "$@"
        }}
        thread_response=$2
        {CATALOG}
        {script}
    "#
    );
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", &harness, "codex-lifecycle-fixture"])
        .arg(
            json!({
                "id":1, "result":{
                    "userAgent":"arma/0.173.0 (fixture)", "codexHome":workspace,
                    "platformFamily":"unix", "platformOs":"fixture"
                }
            })
            .to_string(),
        );
    command.arg(
        json!({
            "id": 5, "result": {
                "thread": {"id":"thread-1"}, "cwd": workspace, "approvalPolicy":"never",
                "modelProvider":"openai", "model":"fixture-model",
                "sandbox":{"type":"readOnly", "networkAccess":false}
            }
        })
        .to_string(),
    );
    let client = CodexAccountConnection::connect(
        account.id,
        &workspace,
        command,
        TransportLimits {
            frame_bytes: NonZeroUsize::new(4096).unwrap(),
            timeout: Duration::from_secs(3),
        },
        &[ProtocolVersion("0.173.0".into())],
    )
    .await
    .unwrap();
    let mut adapter = CodexAdapter::new(account.clone(), client, workspace, Duration::from_secs(5))
        .unwrap()
        .with_execution_profile(CodexExecutionProfile {
            workspace: WorkspaceMode::ReadOnly,
            authorized_routes: [route(account)].into(),
        });
    adapter.fixture_execution = true;
    adapter
}

fn route(account: &ProviderAccount) -> ModelRoute {
    ModelRoute {
        account_id: account.id,
        provider_id: account.provider_id.clone(),
        model_id: ModelId("fixture-model".into()),
    }
}

const CATALOG: &str = r#"
    exchange '{"id":2,"method":"account/read","params":{"refreshToken":false}}' \
        '{"id":2,"result":{"account":{"type":"chatgpt","planType":"plus"},"requiresOpenaiAuth":true}}'
    exchange '{"id":3,"method":"model/list","params":{"cursor":null,"includeHidden":false,"limit":50,"modelProvider":"openai"}}' \
        '{"id":3,"result":{"data":[{"model":"fixture-model","displayName":"Fixture","hidden":false,"defaultReasoningEffort":"high","supportedReasoningEfforts":[{"reasoningEffort":"high"}]}]}}'
    exchange '{"id":4,"method":"account/read","params":{"refreshToken":false}}' \
        '{"id":4,"result":{"account":{"type":"chatgpt","planType":"plus"},"requiresOpenaiAuth":true}}'
"#;

fn session(id: SessionId) -> SessionRequest {
    SessionRequest {
        id,
        model: ModelId("fixture-model".into()),
        reasoning: Some(ReasoningEffort("high".into())),
    }
}

fn turn(session: SessionId) -> TurnRequest {
    TurnRequest {
        model: ModelId("fixture-model".into()),
        session,
        attempt: AttemptId::generate(),
        idempotency_key: IdempotencyKey::generate(),
        prompt: "test".into(),
    }
}

const START: &str = r#"
    IFS= read -r start || exit 4
    case "$start" in *'"method":"thread/start"'*'"approvalPolicy":"never"'*'"sandbox":"read-only"'*) ;; *) exit 5 ;; esac
    printf '%s\n' "$thread_response"
"#;
const TURN: &str = r#"
    IFS= read -r turn || exit 6
    case "$turn" in *'"id":6,"method":"turn/start"'*'"approvalPolicy":"never"'*'"cwd":'*'"effort":"high"'*'"model":"fixture-model"'*'"sandboxPolicy":{"networkAccess":false,"type":"readOnly"}'*'"serviceTierForTurn":"default"'*'"threadId":"thread-1"'*) ;; *) exit 7 ;; esac
    printf '%s\n' '{"id":6,"result":{"turn":{"id":"turn-1","status":"inProgress"}}}'
"#;

#[tokio::test]
async fn reports_active_compaction_and_the_structured_context_limit() {
    let adapter = adapter(
        &account(),
        &format!(r#"
            {START}
            {TURN}
            printf '%s\n' \
                '{{"method":"item/completed","params":{{"threadId":"thread-1","turnId":"foreign-turn","item":{{"type":"contextCompaction","id":"foreign"}}}}}}' \
                '{{"method":"item/completed","params":{{"threadId":"thread-1","turnId":"turn-1","item":{{"type":"contextCompaction","id":"compaction"}}}}}}' \
                '{{"method":"turn/completed","params":{{"threadId":"thread-1","turn":{{"id":"turn-1","status":"failed","error":{{"message":"upstream details","codexErrorInfo":"contextWindowExceeded"}}}}}}}}'
        "#),
    )
    .await;
    let opened = adapter
        .open_session(session(SessionId::generate()))
        .await
        .unwrap();
    let events = adapter
        .stream_turn(turn(opened.id))
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert_eq!(events.len(), 3);
    let compaction = events[1].as_ref().unwrap();
    assert_eq!(compaction.payload, ProviderEventPayload::ContextCompacted);
    assert_eq!(
        compaction.native.as_ref().unwrap().item.as_deref(),
        Some("compaction")
    );
    assert!(matches!(
        &events.last().unwrap().as_ref().unwrap().payload,
        ProviderEventPayload::Error { failure: Some(failure), message, .. }
            if failure.kind == FailureKind::ContextLimit && !message.contains("upstream details")
    ));
}

#[tokio::test]
async fn restart_resumes_the_recorded_thread_and_harness_lineage() {
    let account = account();
    let root = RootTaskId::generate();
    let work = WorkUnitId::generate();
    let canonical = Session {
        id: SessionId::generate(),
        work_unit_id: work,
        predecessor_id: None,
        created_at: UtcTimestamp::from_unix_millis(1),
    };
    let adapter_first = adapter(&account, START).await;
    let opened = adapter_first
        .open_session(session(canonical.id))
        .await
        .unwrap();
    let recorded = serde_json::to_vec(&EventPayload::SessionRecorded {
        root_task_id: root,
        session: canonical.clone(),
        native: opened.native.clone(),
    })
    .unwrap();
    drop(adapter_first);

    let EventPayload::SessionRecorded {
        root_task_id,
        session: restored,
        native: Some(native),
    } = serde_json::from_slice(&recorded).unwrap()
    else {
        panic!("expected durable session record")
    };
    assert_eq!(root_task_id, root);
    assert_eq!(restored.work_unit_id, work);
    let restarted = adapter(
        &account,
        &format!(r#"
            IFS= read -r resume || exit 4
            case "$resume" in *'"model":'*|*'"modelProvider":'*) exit 8 ;; esac
            case "$resume" in *'"method":"thread/resume"'*'"excludeTurns":true'*'"threadId":"thread-1"'*) ;; *) exit 5 ;; esac
            printf '%s\n' "$thread_response"
            {TURN}
            printf '%s\n' \
                '{{"method":"item/agentMessage/delta","params":{{"threadId":"other","turnId":"turn-1","itemId":"wrong","delta":"ignore"}}}}' \
                '{{"method":"item/agentMessage/delta","params":{{"threadId":"thread-1","turnId":"turn-1","itemId":"item-1","delta":"ok"}}}}' \
                '{{"method":"turn/completed","params":{{"threadId":"thread-1","turn":{{"id":"turn-1","status":"completed"}}}}}}'
            exchange '{{"id":7,"method":"thread/unsubscribe","params":{{"threadId":"thread-1"}}}}' \
                '{{"id":7,"result":{{"status":"unsubscribed"}}}}'
        "#),
    ).await;
    let resumption = restarted.session_resumption().unwrap();
    let mut wrong_account = native.clone();
    wrong_account.account_id = ProviderAccountId::generate();
    assert!(
        resumption
            .resume_session(session(restored.id), wrong_account)
            .await
            .is_err()
    );
    let opened = resumption
        .resume_session(session(restored.id), native.clone())
        .await
        .unwrap();
    assert_eq!(opened.id, canonical.id);
    assert_eq!(opened.native, Some(native));
    let mut wrong_model = turn(opened.id);
    wrong_model.model = ModelId("different-model".into());
    assert!(matches!(
        restarted.stream_turn(wrong_model).await,
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::PolicyDenied
    ));
    let events: Vec<_> = restarted
        .stream_turn(turn(opened.id))
        .await
        .unwrap()
        .map(|event| event.unwrap())
        .collect()
        .await;
    assert_eq!(events.len(), 3);
    assert!(matches!(events[0].payload, ProviderEventPayload::Started));
    assert_eq!(
        events[0].native.as_ref().unwrap().turn.as_deref(),
        Some("turn-1")
    );
    assert!(matches!(&events[1].payload, ProviderEventPayload::TextDelta { text } if text == "ok"));
    assert_eq!(
        events[1].native.as_ref().unwrap().item.as_deref(),
        Some("item-1")
    );
    assert!(matches!(
        events[2].payload,
        ProviderEventPayload::Finished {
            reason: FinishReason::Stop
        }
    ));
    restarted.close_session(opened.id).await.unwrap();
}

#[tokio::test]
async fn interrupt_during_partial_frame_waits_for_terminal_notification() {
    let adapter = adapter(
        &account(),
        &format!(r#"
            {START}
            {TURN}
            printf '%s' '{{"method":"turn/completed","params":'
            exchange '{{"id":7,"method":"turn/interrupt","params":{{"threadId":"thread-1","turnId":"turn-1"}}}}' \
                '{{"threadId":"thread-1","turn":{{"id":"turn-1","status":"interrupted"}}}}}}' \
                '{{"id":7,"result":{{}}}}'
        "#),
    ).await;
    let id = SessionId::generate();
    adapter.open_session(session(id)).await.unwrap();
    let request = turn(id);
    let attempt = request.attempt;
    let mut events = adapter.stream_turn(request).await.unwrap();
    assert!(matches!(
        events.next().await.unwrap().unwrap().payload,
        ProviderEventPayload::Started
    ));
    let cancellation = adapter.turn_cancellation().unwrap();
    assert!(
        cancellation
            .cancel(id, AttemptId::generate())
            .await
            .is_err()
    );
    cancellation.cancel(id, attempt).await.unwrap();
    assert!(matches!(
        events.next().await.unwrap().unwrap().payload,
        ProviderEventPayload::Finished {
            reason: FinishReason::Cancelled
        }
    ));
    assert!(events.next().await.is_none());
}

#[tokio::test]
async fn turn_stream_emits_latest_reported_cumulative_usage_before_completion() {
    use arma_domain::{EvidenceUnit, UsageScope};

    let adapter = adapter(&account(), &format!(r#"
        {START}
        {TURN}
        printf '%s\n' \
            '{{"method":"thread/tokenUsage/updated","params":{{"threadId":"thread-1","turnId":"turn-1","tokenUsage":{{"total":{{"inputTokens":10,"outputTokens":5,"cachedInputTokens":3}},"last":{{"inputTokens":1}}}}}}}}' \
            '{{"method":"thread/tokenUsage/updated","params":{{"threadId":"thread-1","turnId":"turn-1","tokenUsage":{{"total":{{"inputTokens":15,"reasoningOutputTokens":4}}}}}}}}' \
            '{{"method":"thread/tokenUsage/updated","params":{{"threadId":"thread-1","turnId":"other","tokenUsage":{{"total":{{"inputTokens":1000}}}}}}}}' \
            '{{"method":"turn/completed","params":{{"threadId":"thread-1","turn":{{"id":"turn-1","status":"completed"}}}}}}'
    "#)).await;
    let id = SessionId::generate();
    adapter.open_session(session(id)).await.unwrap();
    let events: Vec<_> = adapter
        .stream_turn(turn(id))
        .await
        .unwrap()
        .map(|event| event.unwrap().payload)
        .collect()
        .await;
    let [
        ProviderEventPayload::Started,
        samples @ ..,
        ProviderEventPayload::Finished {
            reason: FinishReason::Stop,
        },
    ] = events.as_slice()
    else {
        panic!("expected start, usage, and completion");
    };
    assert_eq!(samples.len(), 4);
    for (sample, (unit, amount)) in samples.iter().zip([
        (EvidenceUnit::InputTokens, 15),
        (EvidenceUnit::OutputTokens, 5),
        (EvidenceUnit::CacheReadTokens, 3),
        (EvidenceUnit::ReasoningTokens, 4),
    ]) {
        let ProviderEventPayload::Usage { observation } = sample else {
            panic!("expected usage");
        };
        assert_eq!(observation.scope, UsageScope::SessionCumulative { id });
        let value = observation.usage.measurement.exact_value().unwrap();
        assert_eq!(value.unit, unit);
        assert_eq!(value.amount, amount);
    }
}

#[tokio::test]
async fn accepted_turn_losing_contact_reports_uncertainty() {
    let adapter = adapter(&account(), &format!("{START}\n{TURN}")).await;
    let id = SessionId::generate();
    adapter.open_session(session(id)).await.unwrap();
    let mut events = adapter.stream_turn(turn(id)).await.unwrap();
    assert!(matches!(
        events.next().await.unwrap().unwrap().payload,
        ProviderEventPayload::Started
    ));
    assert!(matches!(
        events.next().await.unwrap(),
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::UncertainOutcome
    ));
}

#[tokio::test]
async fn live_entry_points_reject_execution_before_any_session_rpc() {
    let account = account();
    let mut adapter = adapter(&account, "exit 1").await;
    adapter.fixture_execution = false;
    let id = SessionId::generate();
    assert!(matches!(
        adapter.open_session(session(id)).await,
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::PolicyDenied
    ));
    assert!(matches!(
        adapter.stream_turn(turn(id)).await,
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::PolicyDenied
    ));
}

#[test]
fn execution_profile_checks_account_and_exact_effort() {
    let account = account();
    let route = route(&account);
    let profile = CodexExecutionProfile {
        workspace: WorkspaceMode::WorkspaceWrite,
        authorized_routes: [route.clone()].into(),
    };
    let mut catalog = CodexCatalog {
        auth_status: AuthStatus::Authenticated,
        snapshot: CatalogSnapshot {
            account_id: account.id,
            provider_id: account.provider_id.clone(),
            models: vec![ModelDescriptor {
                route,
                display_name: None,
                input_modalities: None,
                output_modalities: None,
                context_window_tokens: None,
                max_output_tokens: None,
                capabilities: None,
                prices: None,
                availability: None,
                provenance: None,
                reasoning: Some(ReasoningOptions {
                    offered: vec![ReasoningEffort("high".into())],
                    default: Some(ReasoningEffort("high".into())),
                }),
            }],
        },
    };
    let mut req = session(SessionId::generate());
    req.reasoning = None;
    assert_eq!(
        profile.select_effort(&account, &catalog, &req).unwrap().0,
        "high"
    );
    req.reasoning = Some(ReasoningEffort("other".into()));
    assert_eq!(
        profile.select_effort(&account, &catalog, &req),
        Err(SelectionError::Reasoning)
    );
    catalog.snapshot.account_id = ProviderAccountId::generate();
    assert_eq!(
        profile.select_effort(&account, &catalog, &req),
        Err(SelectionError::Model)
    );
    assert_eq!(
        profile
            .workspace
            .turn_sandbox(std::path::Path::new("/worktree")),
        json!({
            "type":"workspaceWrite", "writableRoots":["/worktree"], "networkAccess":false,
            "excludeTmpdirEnvVar":true, "excludeSlashTmp":true
        })
    );
}

#[tokio::test]
async fn selection_checks_catalog_and_pins_next_turn_effort_on_same_thread() {
    let account = account();
    let second_catalog = CATALOG
        .replace("id\":4", "id\":8")
        .replace("id\":3", "id\":7")
        .replace("id\":2", "id\":6")
        .replace(
            "supportedReasoningEfforts\":[{\"reasoningEffort\":\"high\"}]",
            "supportedReasoningEfforts\":[{\"reasoningEffort\":\"low\"},{\"reasoningEffort\":\"high\"}]",
        );
    let start_turn = TURN
        .replace("id\":6", "id\":9")
        .replace("effort\":\"high", "effort\":\"low");
    let adapter = adapter(&account, &format!(r#"
        {START}
        {second_catalog}
        {start_turn}
        printf '%s\n' '{{"method":"turn/completed","params":{{"threadId":"thread-1","turn":{{"id":"turn-1","status":"completed"}}}}}}'
    "#)).await;
    let initial = adapter
        .open_session(session(SessionId::generate()))
        .await
        .unwrap();
    let selector = adapter.session_selection().unwrap();
    let mut target = route(&account);
    target.model_id = ModelId("other".into());
    assert!(matches!(
        selector.select(initial.id, target, None).await,
        Err(AdapterError::HandoffRequired(HandoffReason::ModelChanged))
    ));
    let updated = selector
        .select(
            initial.id,
            route(&account),
            Some(ReasoningEffort("low".into())),
        )
        .await
        .unwrap();
    assert_eq!(updated.id, initial.id);
    assert_eq!(updated.native, initial.native);
    let events: Vec<_> = adapter
        .stream_turn(turn(updated.id))
        .await
        .unwrap()
        .collect()
        .await;
    assert_eq!(events.len(), 2);
    assert!(matches!(
        events[1].as_ref().unwrap().payload,
        ProviderEventPayload::Finished {
            reason: FinishReason::Stop
        }
    ));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn confined_codex_adapter_executes_without_fixture_bypass_and_blocks_mode_escalation() {
    use crate::codex::auth::CodexConfinedLaunch;
    use arma_domain::{LeaseId, ProjectId};
    use arma_runtime::{
        paths::ProjectRoot,
        permissions::{Grants, PermissionPolicy, Subject},
    };
    use std::{fs, num::NonZeroU32, os::unix::fs::PermissionsExt};

    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let project = base.join("project");
    let other_workspace = base.join("other_workspace");
    let account_home = base.join("codex_home");
    let bin_dir = base.join("bin");
    for dir in [
        project.join(".git"),
        project.join(".arma"),
        other_workspace.clone(),
        account_home.clone(),
        bin_dir.clone(),
    ] {
        fs::create_dir_all(&dir).unwrap();
    }
    fs::set_permissions(&account_home, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(project.join("allowed.txt"), b"codex-workspace\n").unwrap();
    fs::write(project.join(".env"), b"CODEX_ENV_SECRET=1\n").unwrap();
    fs::write(project.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(project.join(".arma/journal"), b"private\n").unwrap();
    let outside = base.join("outside_secret");
    fs::write(&outside, b"OUTSIDE_SECRET\n").unwrap();

    let fake_codex = bin_dir.join("fake-codex");
    fs::write(
        &fake_codex,
        format!(
            r#"#!/bin/sh
set -e
mode="$1"
outside="$2"
shift 2
[ "$1" = "app-server" ] && [ "$2" = "--listen" ] && [ "$3" = "stdio://" ] || exit 10
[ -n "$CODEX_HOME" ] || exit 11

# Verify host OS containment inside the live Codex subprocess
[ "$(cat allowed.txt)" = "codex-workspace" ] || exit 12
for forbidden in .env .git/HEAD .arma/journal "$outside"; do
    if cat "$forbidden" >/dev/null 2>&1; then exit 13; fi
    if (printf leaked > "$forbidden") 2>/dev/null; then exit 14; fi
done
printf 'codex-state-%s' "$mode" > "$CODEX_HOME/state-$mode"
if [ "$mode" = "ro" ]; then
    if (printf bad > allowed.txt) 2>/dev/null; then exit 15; fi
    if (printf bad > ro_escape.txt) 2>/dev/null; then exit 16; fi
else
    printf 'codex-edited\n' > allowed.txt
    printf 'codex-created\n' > created.txt
fi

IFS= read -r init_line || exit 20
printf '{{"id":1,"result":{{"userAgent":"arma/0.173.0 (confined)","codexHome":"%s","platformFamily":"unix","platformOs":"linux"}}}}\n' "$CODEX_HOME"
IFS= read -r inited && [ "$inited" = '{{"method":"initialized"}}' ] || exit 21
exchange() {{
    IFS= read -r line && [ "$line" = "$1" ] || exit 22
    shift
    printf '%s\n' "$@"
}}
{CATALOG}
IFS= read -r start || exit 23
if [ "$mode" = "ro" ]; then
    printf '{{"id":5,"result":{{"thread":{{"id":"thread-confined"}},"cwd":"%s","approvalPolicy":"never","modelProvider":"openai","model":"fixture-model","sandbox":{{"type":"readOnly","networkAccess":false}}}}}}\n' "$PWD"
else
    printf '{{"id":5,"result":{{"thread":{{"id":"thread-confined"}},"cwd":"%s","approvalPolicy":"never","modelProvider":"openai","model":"fixture-model","sandbox":{{"type":"workspaceWrite","networkAccess":false}}}}}}\n' "$PWD"
fi
IFS= read -r turn || exit 24
printf '{{"id":6,"result":{{"turn":{{"id":"turn-confined","status":"inProgress"}}}}}}\n'
printf '{{"method":"turn/completed","params":{{"threadId":"thread-confined","turn":{{"id":"turn-confined","status":"completed"}}}}}}\n'
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_codex, fs::Permissions::from_mode(0o700)).unwrap();

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &project, vec![]).unwrap();
    let limits = TransportLimits {
        frame_bytes: NonZeroUsize::new(8192).unwrap(),
        timeout: Duration::from_secs(5),
    };
    let accepted = [ProtocolVersion("0.173.0".into())];

    // 1. ReadOnly confined Codex execution (fixture_execution = false!)
    let acct = account();
    let ro_args = vec!["ro".into(), outside.to_string_lossy().into_owned()];
    let ro_cmd = CodexAccountConnection::launch_command(&fake_codex, root.path(), &ro_args);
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
    let ro_client = CodexAccountConnection::connect_confined(
        &CodexConfinedLaunch {
            account_id: acct.id,
            executable: &fake_codex,
            extra_args: &ro_args,
            account_home: &account_home,
            workspace_mode: WorkspaceMode::ReadOnly,
            requires_network: false,
            extra_env: &[],
            limits,
            accepted: &accepted,
        },
        &root,
        &ro_policy,
        subject,
    )
    .await
    .unwrap();
    assert!(ro_client.containment().is_some());

    // Escalating a ReadOnly-confined connection to WorkspaceWrite MUST fail closed!
    let mut ro_adapter = CodexAdapter::new(
        acct.clone(),
        ro_client,
        root.path().to_path_buf(),
        Duration::from_secs(5),
    )
    .unwrap()
    .with_execution_profile(CodexExecutionProfile {
        workspace: WorkspaceMode::WorkspaceWrite,
        authorized_routes: [route(&acct)].into(),
    });
    assert!(!ro_adapter.fixture_execution);
    assert!(matches!(
        ro_adapter.open_session(session(SessionId::generate())).await,
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::PolicyDenied
    ));

    // Matching ReadOnly profile executes live without fixture_execution bypass!
    ro_adapter = ro_adapter.with_execution_profile(CodexExecutionProfile {
        workspace: WorkspaceMode::ReadOnly,
        authorized_routes: [route(&acct)].into(),
    });
    let opened = ro_adapter
        .open_session(session(SessionId::generate()))
        .await
        .unwrap();
    let events: Vec<_> = ro_adapter
        .stream_turn(turn(opened.id))
        .await
        .unwrap()
        .collect()
        .await;
    assert!(matches!(
        events.last().unwrap().as_ref().unwrap().payload,
        ProviderEventPayload::Finished {
            reason: FinishReason::Stop
        }
    ));
    assert_eq!(
        fs::read(project.join("allowed.txt")).unwrap(),
        b"codex-workspace\n"
    );
    assert_eq!(
        fs::read(account_home.join("state-ro")).unwrap(),
        b"codex-state-ro"
    );

    // 2. WorkspaceWrite confined Codex execution (fixture_execution = false!)
    let rw_args = vec!["rw".into(), outside.to_string_lossy().into_owned()];
    let rw_cmd = CodexAccountConnection::launch_command(&fake_codex, root.path(), &rw_args);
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
    let rw_client = CodexAccountConnection::connect_confined(
        &CodexConfinedLaunch {
            account_id: acct.id,
            executable: &fake_codex,
            extra_args: &rw_args,
            account_home: &account_home,
            workspace_mode: WorkspaceMode::WorkspaceWrite,
            requires_network: false,
            extra_env: &[],
            limits,
            accepted: &accepted,
        },
        &root,
        &rw_policy,
        subject,
    )
    .await
    .unwrap();
    let rw_adapter = CodexAdapter::new(
        acct.clone(),
        rw_client,
        root.path().to_path_buf(),
        Duration::from_secs(5),
    )
    .unwrap()
    .with_execution_profile(CodexExecutionProfile {
        workspace: WorkspaceMode::WorkspaceWrite,
        authorized_routes: [route(&acct)].into(),
    });
    let opened_rw = rw_adapter
        .open_session(session(SessionId::generate()))
        .await
        .unwrap();
    let events_rw: Vec<_> = rw_adapter
        .stream_turn(turn(opened_rw.id))
        .await
        .unwrap()
        .collect()
        .await;
    assert!(matches!(
        events_rw.last().unwrap().as_ref().unwrap().payload,
        ProviderEventPayload::Finished {
            reason: FinishReason::Stop
        }
    ));
    assert_eq!(
        fs::read(project.join("allowed.txt")).unwrap(),
        b"codex-edited\n"
    );
    assert_eq!(
        fs::read(project.join("created.txt")).unwrap(),
        b"codex-created\n"
    );
    assert_eq!(
        fs::read(project.join(".env")).unwrap(),
        b"CODEX_ENV_SECRET=1\n"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE_SECRET\n");

    // 3. Binding a confined connection to a different workspace MUST fail closed!
    fs::write(project.join("allowed.txt"), b"codex-workspace\n").unwrap();
    let mismatch_cmd = CodexAccountConnection::launch_command(&fake_codex, root.path(), &ro_args);
    let mismatch_policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![mismatch_cmd],
            read: vec![root.path().to_path_buf(), account_home.clone()],
            write: vec![account_home.clone()],
            ..Default::default()
        },
    )
    .unwrap();
    let mismatch_client = CodexAccountConnection::connect_confined(
        &CodexConfinedLaunch {
            account_id: acct.id,
            executable: &fake_codex,
            extra_args: &ro_args,
            account_home: &account_home,
            workspace_mode: WorkspaceMode::ReadOnly,
            requires_network: false,
            extra_env: &[],
            limits,
            accepted: &accepted,
        },
        &root,
        &mismatch_policy,
        subject,
    )
    .await
    .unwrap();
    let mismatch_adapter = CodexAdapter::new(
        acct.clone(),
        mismatch_client,
        other_workspace,
        Duration::from_secs(5),
    )
    .unwrap()
    .with_execution_profile(CodexExecutionProfile {
        workspace: WorkspaceMode::ReadOnly,
        authorized_routes: [route(&acct)].into(),
    });
    assert!(matches!(
        mismatch_adapter
            .open_session(session(SessionId::generate()))
            .await,
        Err(AdapterError::Provider(failure)) if failure.kind == FailureKind::PolicyDenied
    ));
}
