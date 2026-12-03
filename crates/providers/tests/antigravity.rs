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
    use arma_providers::antigravity::{NativeExecutionEvidence, TurnStatus};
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
    fs::write(workspace.path().join("verify.txt"), "pending\n").unwrap();
    let account = ProviderAccountId::generate();
    let connection = AntigravityConnection::connect(
        account,
        Path::new(&executable),
        Path::new(&home),
        workspace.path(),
        TransportLimits {
            timeout: Duration::from_secs(90),
            ..limits()
        },
    )
    .await
    .unwrap();
    assert_eq!(connection.initialization.init.permission_mode, "strict");
    let conversation = connection.initialization.conversation_id.clone();
    let mut session = connection.into_turn_session();
    let evidence = NativeExecutionEvidence {
        account_id: account,
        workspace: session.workspace().to_path_buf(),
        // Live admission still requires independently verified no-overage.
        // This opt-in smoke is blocked unless the operator has attested that.
        valid_until: Instant::now() + Duration::from_secs(90),
    };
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
        fs::read_to_string(workspace.path().join("verify.txt")).unwrap(),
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
