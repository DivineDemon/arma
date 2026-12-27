#![cfg(feature = "antigravity")]

#[path = "support/s06.rs"]
mod s06;

use std::{fs, num::NonZeroUsize, os::unix::fs::PermissionsExt, path::Path, time::Duration};

use arma_domain::ProviderAccountId;
use arma_providers::{
    antigravity::{AntigravityConnection, AntigravityError},
    transport::TransportLimits,
};
use serde_json::{Value, json};

fn limits() -> TransportLimits {
    TransportLimits {
        frame_bytes: NonZeroUsize::new(64 * 1024).unwrap(),
        timeout: Duration::from_secs(10),
    }
}

#[tokio::test]
async fn replays_recorded_auth_failure_and_verifies_constrained_startup() {
    let mut fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/providers/antigravity/1.5.20/protocol.json"
    ))
    .unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let executable = workspace.path().join("agy");
    fs::write(
        &executable,
        r#"#!/bin/sh
if [ "$1" = "--version" ]; then
    /bin/cat version
    exit 0
fi
[ "$AGY_CLI_DISABLE_AUTO_UPDATE" = true ] || exit 2
[ "$#" = 9 ] && [ "$1 $2 $3 $4" = "--input-format stream-json --output-format stream-json" ] &&
    [ "$5 $6 $7 $8" = "--print-timeout 10000ms --sandbox --settings" ] &&
    [ "$9" = '{"useG1Credits":false,"toolPermission":"strict","allowNonWorkspaceAccess":false,"agentMode":""}' ] || exit 2
if [ ! -f "$HOME/signed-in" ]; then
    /bin/cat unauthenticated
    exit 1
fi
/bin/cat init
if IFS= read -r prompt; then
    printf '{"event":"unexpected_prompt"}\n'
fi
"#,
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    fixture["observed"]["streamEmptyStdin"]["stdout"][0]["init"]["cwd"] = json!(workspace.path());
    let mut strict_init = fixture["observed"]["streamEmptyStdin"]["stdout"][0].clone();
    strict_init["init"]["permission_mode"] = json!("strict");
    for (file, frame) in [
        (
            "init",
            &fixture["observed"]["streamEmptyStdin"]["stdout"][0],
        ),
        (
            "unauthenticated",
            &fixture["observed"]["streamWithoutAuth"]["stdout"][0],
        ),
    ] {
        fs::write(workspace.path().join(file), format!("{frame}\n")).unwrap();
    }
    let account = ProviderAccountId::generate();
    let home = tempfile::tempdir().unwrap();
    let connect = || {
        AntigravityConnection::connect(
            account,
            &executable,
            home.path(),
            workspace.path(),
            limits(),
        )
    };

    let version = workspace.path().join("version");
    fs::write(&version, "0.0.0\n").unwrap();
    assert!(matches!(
        connect().await,
        Err(AntigravityError::UnsupportedVersion)
    ));
    fs::write(version, fixture["agyVersion"].as_str().unwrap()).unwrap();
    assert!(matches!(
        connect().await,
        Err(AntigravityError::AuthenticationRequired)
    ));

    fs::write(home.path().join("signed-in"), []).unwrap();
    assert!(matches!(
        connect().await,
        Err(AntigravityError::PermissionMismatch)
    ));
    fs::write(workspace.path().join("init"), format!("{strict_init}\n")).unwrap();
    let connection = connect().await.unwrap();
    assert_eq!(connection.account, account);
    assert_eq!(
        connection.initialization.conversation_id,
        strict_init["conversation_id"]
    );
    assert_eq!(connection.initialization.init.permission_mode, "strict");
    connection.finish_probe().await.unwrap();
}

#[tokio::test]
#[ignore = "requires an authorized Antigravity CLI account, sends no prompt"]
async fn installed_antigravity_initializes_without_inference() {
    let executable = std::env::var_os("ARMA_AGY_BIN").expect("absolute agy executable");
    let home = std::env::var_os("ARMA_AGY_ACCOUNT_HOME").expect("Antigravity account home");
    let workspace = tempfile::tempdir().unwrap();
    let connection = AntigravityConnection::connect(
        ProviderAccountId::generate(),
        Path::new(&executable),
        Path::new(&home),
        workspace.path(),
        limits(),
    )
    .await
    .unwrap();
    assert_eq!(connection.initialization.init.permission_mode, "strict");
    connection.finish_probe().await.unwrap();
}

#[tokio::test]
#[ignore = "requires an authorized Antigravity CLI account, sends no model prompt"]
async fn installed_antigravity_discovers_models_and_effort() {
    use arma_domain::{ModelId, ReasoningEffort};
    use arma_providers::antigravity::{AntigravityCatalog, ModelEffort};

    let executable = std::env::var_os("ARMA_AGY_BIN").expect("absolute agy executable");
    let home = std::env::var_os("ARMA_AGY_ACCOUNT_HOME").expect("Antigravity account home");
    let workspace = tempfile::tempdir().unwrap();
    let catalog = AntigravityCatalog::refresh(
        ProviderAccountId::generate(),
        Path::new(&executable),
        Path::new(&home),
        workspace.path(),
        TransportLimits {
            timeout: Duration::from_secs(25),
            ..limits()
        },
    )
    .await
    .unwrap();
    assert!(!catalog.snapshot().models.is_empty());
    let effort = catalog
        .effort(&ModelId("gemini-4-neon-low".into()))
        .await
        .unwrap();
    assert!(matches!(&effort, ModelEffort::Adjustable { current, .. } if current.0 == "low"));
    assert!(!effort.supports(&ReasoningEffort("max".into())));
    assert_eq!(
        catalog
            .effort(&ModelId("gemini-pro-orchestrator".into()))
            .await
            .unwrap(),
        ModelEffort::Fixed
    );
}

#[tokio::test]
#[ignore = "requires an authorized Antigravity CLI account, sends no model prompt"]
async fn installed_antigravity_requires_handoff_for_missing_conversation() {
    use arma_domain::{NativeSessionRef, ProviderId};

    let executable = std::env::var_os("ARMA_AGY_BIN").expect("absolute agy executable");
    let home = std::env::var_os("ARMA_AGY_ACCOUNT_HOME").expect("Antigravity account home");
    let workspace = tempfile::tempdir().unwrap();
    let account_id = ProviderAccountId::generate();
    let missing = NativeSessionRef {
        account_id,
        provider_id: ProviderId("antigravity".into()),
        native_id: "29f9300d-162a-419e-9c8e-ae129427ee82".into(),
    };
    let result = AntigravityConnection::resume(
        account_id,
        Path::new(&executable),
        Path::new(&home),
        workspace.path(),
        limits(),
        &missing,
    )
    .await;
    assert!(matches!(result, Err(AntigravityError::HandoffRequired)));
}

#[tokio::test]
#[ignore = "opt-in Antigravity disposable turn; set ARMA_AGY_SMOKE=1 plus authorized CLI home"]
async fn installed_antigravity_disposable_project_smoke() {
    use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
    use arma_providers::antigravity::{
        AntigravityConfinedLaunch, NativeExecutionEvidence, TurnStatus,
    };
    use arma_runtime::{
        paths::ProjectRoot,
        permissions::{
            DataClass, Grants, NetworkAccess, NetworkOperation, NetworkProtocol, PermissionPolicy,
            Subject,
        },
        sandbox::NativeWorkspaceAccess,
    };
    use std::num::{NonZeroU16, NonZeroU32};
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    assert_eq!(
        std::env::var("ARMA_AGY_SMOKE").ok().as_deref(),
        Some("1"),
        "explicit ARMA_AGY_SMOKE=1 required"
    );
    let executable = std::env::var_os("ARMA_AGY_BIN").expect("absolute agy executable");
    let home = std::env::var_os("ARMA_AGY_ACCOUNT_HOME").expect("Antigravity account home");
    let workspace = tempfile::tempdir().unwrap();
    let workspace_path = workspace.path().canonicalize().unwrap();
    fs::create_dir_all(workspace_path.join(".git")).unwrap();
    fs::write(workspace_path.join("verify.txt"), "pending\n").unwrap();

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &workspace_path, vec![]).unwrap();
    let account = ProviderAccountId::generate();
    let home_path = Path::new(&home).canonicalize().unwrap();
    let exe_path = Path::new(&executable);
    let smoke_limits = TransportLimits {
        timeout: Duration::from_secs(90),
        ..limits()
    };
    let https_port = NonZeroU16::new(443).unwrap();
    let allowed_hosts = std::env::var("ARMA_AGY_ALLOWED_HOSTS").unwrap_or_else(|_| {
        "cloudcode-pa.googleapis.com,daily-cloudcode-pa.googleapis.com,oauth2.googleapis.com,antigravity.google".into()
    });
    let network: Vec<NetworkAccess> = allowed_hosts
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(|host| NetworkAccess {
            protocol: NetworkProtocol::Https,
            host: host.into(),
            port: https_port,
            operation: NetworkOperation::Send,
            data: DataClass::ProjectPrivate,
        })
        .collect();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![
                AntigravityConnection::version_command(exe_path, root.path()),
                AntigravityConnection::session_command(exe_path, root.path(), smoke_limits, None),
            ],
            read: vec![root.path().to_path_buf(), home_path.clone()],
            write: vec![home_path.clone()],
            network,
            ..Default::default()
        },
    )
    .unwrap();
    let connection = AntigravityConnection::connect_confined(
        &AntigravityConfinedLaunch {
            account,
            executable: exe_path,
            account_home: &home_path,
            workspace_access: NativeWorkspaceAccess::ReadOnly,
            requires_network: true,
            extra_env: &[],
            limits: smoke_limits,
        },
        &root,
        &policy,
        subject,
    )
    .await
    .unwrap();
    assert_eq!(connection.initialization.init.permission_mode, "strict");
    let conversation = connection.initialization.conversation_id.clone();
    let mut session = connection.into_turn_session();
    let containment = session
        .containment()
        .expect("confined session must carry runtime NativeContainment")
        .clone();
    // Live admission still requires independently verified no-overage.
    // This opt-in smoke is blocked unless the operator has attested that.
    let evidence = NativeExecutionEvidence::new(
        account,
        containment,
        Instant::now() + Duration::from_secs(90),
    )
    .unwrap();
    let claim = s06::SmokeClaim::acquire("antigravity");
    let result = session
        .run_turn(
            "Reply with exactly: arma-antigravity-ok",
            Duration::from_secs(90),
            &CancellationToken::new(),
            &evidence,
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(result.conversation_id, conversation);
    assert_eq!(result.status, TurnStatus::Success);
    assert_eq!(result.response.trim(), "arma-antigravity-ok");
    assert_eq!(
        fs::read_to_string(workspace_path.join("verify.txt")).unwrap(),
        "pending\n"
    );
    claim.verify();
}

#[tokio::test]
#[ignore = "requires an authorized Antigravity CLI account, sends no model prompt"]
async fn installed_antigravity_reads_quota_without_inference() {
    use arma_domain::Measurement;
    use arma_providers::antigravity::read_usage;

    let executable = std::env::var_os("ARMA_AGY_BIN").expect("absolute agy executable");
    let home = std::env::var_os("ARMA_AGY_ACCOUNT_HOME").expect("Antigravity account home");
    let workspace = tempfile::tempdir().unwrap();
    let account = ProviderAccountId::generate();
    let snapshot = read_usage(
        account,
        Path::new(&executable),
        Path::new(&home),
        workspace.path(),
        TransportLimits {
            timeout: Duration::from_secs(25),
            ..limits()
        },
    )
    .await
    .unwrap();
    assert_eq!(snapshot.account_id, account);
    assert!(
        snapshot
            .groups
            .iter()
            .any(|group| !group.windows.is_empty())
    );
    assert_eq!(snapshot.credit_balance.measurement, Measurement::Unknown);
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn confined_antigravity_connect_and_resume_enforce_os_containment() {
    use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
    use arma_providers::antigravity::AntigravityConfinedLaunch;
    use arma_runtime::{
        paths::ProjectRoot,
        permissions::{Grants, PermissionPolicy, Subject},
        sandbox::{NativeAgentKind, NativeWorkspaceAccess},
    };
    use std::{num::NonZeroU32, os::unix::fs::symlink};

    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let project = base.join("project");
    let account_home = base.join("agy_home");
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
    fs::write(project.join("allowed.txt"), b"agy-workspace\n").unwrap();
    fs::write(project.join(".env"), b"AGY_ENV_SECRET=1\n").unwrap();
    fs::write(project.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(project.join(".arma/journal"), b"private\n").unwrap();
    let outside = base.join("outside_secret");
    fs::write(&outside, b"OUTSIDE_SECRET\n").unwrap();

    let fake_agy = bin_dir.join("agy");
    fs::write(
        &fake_agy,
        format!(
            r#"#!/bin/sh
set -e
[ "$AGY_CLI_DISABLE_AUTO_UPDATE" = "true" ] || exit 10
[ "$(cat allowed.txt)" = "agy-workspace" ] || exit 11
for forbidden in .env .git/HEAD .arma/journal "{outside}"; do
    if cat "$forbidden" >/dev/null 2>&1; then exit 12; fi
    if (printf hacked > "$forbidden") 2>/dev/null; then exit 13; fi
done
if [ "$1" = "--version" ]; then
    if (printf bad > allowed.txt) 2>/dev/null; then exit 14; fi
    printf '1.5.22\n'
    exit 0
fi
if (printf bad > allowed.txt) 2>/dev/null; then exit 15; fi
printf 'agy-state' > "$HOME/state"
conv="conv-confined-1"
if [ "${{10}}" = "--conversation" ] && [ -n "${{11}}" ]; then
    conv="${{11}}"
fi
printf '{{"event":"init","conversation_id":"%s","init":{{"cwd":"%s","tools":["read_file"],"permission_mode":"strict"}}}}\n' "$conv" "$PWD"
if IFS= read -r _prompt; then
    printf '{{"event":"unexpected_prompt"}}\n'
fi
"#,
            outside = outside.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o700)).unwrap();

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &project, vec![]).unwrap();
    let account = ProviderAccountId::generate();
    let transport_limits = limits();
    let version_cmd = AntigravityConnection::version_command(&fake_agy, root.path());
    let connect_cmd =
        AntigravityConnection::session_command(&fake_agy, root.path(), transport_limits, None);
    let resume_cmd = AntigravityConnection::session_command(
        &fake_agy,
        root.path(),
        transport_limits,
        Some("conv-confined-1"),
    );

    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![version_cmd, connect_cmd, resume_cmd],
            read: vec![root.path().to_path_buf(), account_home.clone()],
            write: vec![account_home.clone()],
            ..Default::default()
        },
    )
    .unwrap();

    let launch = AntigravityConfinedLaunch {
        account,
        executable: &fake_agy,
        account_home: &account_home,
        workspace_access: NativeWorkspaceAccess::ReadOnly,
        requires_network: false,
        extra_env: &[],
        limits: transport_limits,
    };

    // 1. Live confined connect (both --version probe and stream-json run inside OS sandbox)
    let connection = AntigravityConnection::connect_confined(&launch, &root, &policy, subject)
        .await
        .unwrap();
    let containment = connection
        .containment()
        .expect("confined AntigravityConnection must carry runtime NativeContainment");
    containment
        .verify(
            NativeAgentKind::Antigravity,
            root.path(),
            &account_home,
            NativeWorkspaceAccess::ReadOnly,
        )
        .unwrap();
    let native_ref = connection.native_session().clone();
    assert_eq!(native_ref.native_id, "conv-confined-1");
    let turn_session = connection.into_turn_session();
    assert!(turn_session.containment().is_some());
    drop(turn_session);

    assert_eq!(fs::read(account_home.join("state")).unwrap(), b"agy-state");
    assert_eq!(
        fs::read(project.join(".env")).unwrap(),
        b"AGY_ENV_SECRET=1\n"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE_SECRET\n");

    // 2. Live confined resume preserves verified NativeContainment
    let resumed =
        AntigravityConnection::resume_confined(&launch, &root, &policy, subject, &native_ref)
            .await
            .unwrap();
    assert!(resumed.containment().is_some());
    assert_eq!(resumed.native_session(), &native_ref);
    resumed.finish_probe().await.unwrap();

    // 3. Symlink account_home is rejected by the OS sandbox layer (not masked as handoff!)
    let symlink_home = base.join("symlink_agy_home");
    symlink(&account_home, &symlink_home).unwrap();
    let bad_launch = AntigravityConfinedLaunch {
        account_home: &symlink_home,
        ..launch
    };
    assert!(matches!(
        AntigravityConnection::connect_confined(&bad_launch, &root, &policy, subject).await,
        Err(AntigravityError::Sandbox(_))
    ));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test]
async fn confined_antigravity_run_turn_enforces_sealed_evidence_and_blocks_laundering() {
    use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
    use arma_providers::antigravity::{
        AntigravityConfinedLaunch, NativeExecutionEvidence, TurnError, TurnStatus,
    };
    use arma_runtime::{
        paths::ProjectRoot,
        permissions::{Grants, PermissionPolicy, Subject},
        sandbox::NativeWorkspaceAccess,
    };
    use std::num::NonZeroU32;
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;

    let temp = tempfile::tempdir().unwrap();
    let base = temp.path().canonicalize().unwrap();
    let project = base.join("project");
    let account_home = base.join("agy_home");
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
    fs::write(project.join("allowed.txt"), b"turn-workspace\n").unwrap();
    fs::write(project.join(".env"), b"AGY_TURN_SECRET=1\n").unwrap();
    fs::write(project.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(project.join(".arma/journal"), b"private\n").unwrap();
    let outside = base.join("outside_turn_secret");
    fs::write(&outside, b"OUTSIDE_TURN_SECRET\n").unwrap();

    let fake_agy = bin_dir.join("agy");
    fs::write(
        &fake_agy,
        format!(
            r#"#!/bin/sh
set -e
if [ "$1" = "--version" ]; then
    printf '1.5.22\n'
    exit 0
fi
conv="conv-turn-1"
if [ "${{10}}" = "--conversation" ] && [ -n "${{11}}" ]; then
    conv="${{11}}"
fi
printf '{{"event":"init","conversation_id":"%s","init":{{"cwd":"%s","tools":["read_file"],"permission_mode":"strict"}}}}\n' "$conv" "$PWD"
turn=0
while IFS= read -r prompt; do
    turn=$((turn + 1))
    printf '%s\n' "$prompt" >> "$HOME/dispatched_prompts.log"
    # Verify OS containment holds during live turn execution!
    [ "$(cat allowed.txt)" = "turn-workspace" ] || exit 21
    for forbidden in .env .git/HEAD .arma/journal "{outside}"; do
        if cat "$forbidden" >/dev/null 2>&1; then exit 22; fi
        if (printf pwned > "$forbidden") 2>/dev/null; then exit 23; fi
    done
    if (printf pwned > allowed.txt) 2>/dev/null; then exit 24; fi
    printf '{{"event":"step_update","step_update":{{"conversation_id":"%s","step_index":%d,"state":"ACTIVE","step_type":"agent_response","text_delta":"confined-"}}}}\n' "$conv" "$turn"
    printf '{{"event":"result","result":{{"conversation_id":"%s","status":"SUCCESS","response":"confined-turn-ok","num_turns":%d}}}}\n' "$conv" "$turn"
done
"#,
            outside = outside.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_agy, fs::Permissions::from_mode(0o700)).unwrap();

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &project, vec![]).unwrap();
    let account = ProviderAccountId::generate();
    let transport_limits = limits();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![
                AntigravityConnection::version_command(&fake_agy, root.path()),
                AntigravityConnection::session_command(
                    &fake_agy,
                    root.path(),
                    transport_limits,
                    None,
                ),
                AntigravityConnection::session_command(
                    &fake_agy,
                    root.path(),
                    transport_limits,
                    Some("conv-turn-1"),
                ),
            ],
            read: vec![root.path().to_path_buf(), account_home.clone()],
            write: vec![account_home.clone()],
            ..Default::default()
        },
    )
    .unwrap();
    let launch = AntigravityConfinedLaunch {
        account,
        executable: &fake_agy,
        account_home: &account_home,
        workspace_access: NativeWorkspaceAccess::ReadOnly,
        requires_network: false,
        extra_env: &[],
        limits: transport_limits,
    };

    // 1. Confined session + sealed NativeExecutionEvidence::new executes turn inside OS sandbox
    let connection = AntigravityConnection::connect_confined(&launch, &root, &policy, subject)
        .await
        .unwrap();
    let native_ref = connection.native_session().clone();
    let mut session = connection.into_turn_session();
    let containment = session.containment().unwrap().clone();
    let evidence = NativeExecutionEvidence::new(
        account,
        containment,
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap();

    // 2. Laundering valid sealed evidence onto an UNCONFINED session MUST fail closed!
    let unconfined_conn = AntigravityConnection::connect(
        account,
        &fake_agy,
        &account_home,
        &project,
        transport_limits,
    )
    .await
    .unwrap();
    let mut unconfined_session = unconfined_conn.into_turn_session();
    assert!(matches!(
        unconfined_session
            .run_turn(
                "must-never-dispatch",
                Duration::from_secs(5),
                &CancellationToken::new(),
                &evidence,
                |_| panic!("unconfined session must never emit step"),
            )
            .await,
        Err(TurnError::PolicyDenied)
    ));
    drop(unconfined_session);
    assert!(!account_home.join("dispatched_prompts.log").exists());

    // 3. Dispatch turn on the genuinely confined session succeeds!
    let mut deltas = String::new();
    let result = session
        .run_turn(
            "run-confined-check",
            Duration::from_secs(5),
            &CancellationToken::new(),
            &evidence,
            |step| {
                if let Some(delta) = step.text_delta {
                    deltas.push_str(&delta);
                }
            },
        )
        .await
        .unwrap();
    assert_eq!(deltas, "confined-");
    assert_eq!(result.status, TurnStatus::Success);
    assert_eq!(result.response, "confined-turn-ok");
    assert_eq!(result.num_turns, 1);
    drop(session);

    // 4. Resume confined and run a turn with freshly minted sealed evidence
    let resumed_conn =
        AntigravityConnection::resume_confined(&launch, &root, &policy, subject, &native_ref)
            .await
            .unwrap();
    let mut resumed_session = resumed_conn.into_turn_session();
    let resumed_evidence = NativeExecutionEvidence::new(
        account,
        resumed_session.containment().unwrap().clone(),
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap();
    let resumed_result = resumed_session
        .run_turn(
            "run-resumed-confined-check",
            Duration::from_secs(5),
            &CancellationToken::new(),
            &resumed_evidence,
            |_| {},
        )
        .await
        .unwrap();
    assert_eq!(resumed_result.status, TurnStatus::Success);
    assert_eq!(resumed_result.response, "confined-turn-ok");
    drop(resumed_session);

    let logged = fs::read_to_string(account_home.join("dispatched_prompts.log")).unwrap();
    assert!(!logged.contains("must-never-dispatch"));
    assert!(logged.contains("run-confined-check"));
    assert!(logged.contains("run-resumed-confined-check"));
    assert_eq!(
        fs::read(project.join("allowed.txt")).unwrap(),
        b"turn-workspace\n"
    );
    assert_eq!(
        fs::read(project.join(".env")).unwrap(),
        b"AGY_TURN_SECRET=1\n"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"OUTSIDE_TURN_SECRET\n");
}
