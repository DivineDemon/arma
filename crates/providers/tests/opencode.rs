#![cfg(feature = "opencode")]

use std::{num::NonZeroUsize, path::Path, process::Command, time::Duration};

use arma_providers::{
    opencode::{OpenCodeClient, OpenCodeError},
    transport::{TransportError, TransportLimits},
};
use serde_json::{Value, json};

const V242: &str = include_str!("../../../tests/fixtures/providers/opencode/2.4.2/protocol.json");
const V243: &str = include_str!("../../../tests/fixtures/providers/opencode/2.4.3/protocol.json");

const V244: &str = include_str!("../../../tests/fixtures/providers/opencode/2.4.4/protocol.json");

fn frames(recording: &str) -> [Value; 4] {
    let fixture: Value = serde_json::from_str(recording).unwrap();
    std::array::from_fn(|index| fixture["observed"]["acp"][index]["message"].clone())
}

fn limits() -> TransportLimits {
    TransportLimits {
        frame_bytes: NonZeroUsize::new(128 * 1024).unwrap(),
        timeout: Duration::from_secs(5),
    }
}

fn scoped_command(program: &Path, home: &Path) -> Command {
    let workspace = home.join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let mut command = Command::new(program);
    command
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(workspace);
    command
}

fn server(home: &Path, mut frames: [Value; 4], script: &str) -> Command {
    let mut command = scoped_command(Path::new("/bin/sh"), home);
    frames[2]["params"]["cwd"] = json!(command.get_current_dir().unwrap());
    command.arg("-c").arg(format!(
        r#"
        for last do :; done
        [ "$last" = acp ] || exit 1
        IFS= read -r line && [ "$line" = "$1" ] || exit 2
        printf '%s\n' "$2"
        IFS= read -r line && [ "$line" = "$3" ] || exit 3
        {script}
        "#
    ));
    command.arg("opencode-fixture");
    command.args(frames.map(|frame| frame.to_string()));
    command
}

#[tokio::test]
async fn replays_recorded_handshakes_and_session_setup_for_each_release() {
    for (version, recording) in [("2.4.2", V242), ("2.4.3", V243), ("2.4.4", V244)] {
        let home = tempfile::tempdir().unwrap();
        let transcript = frames(recording);
        let expected_options = transcript[3]["result"]["configOptions"]
            .as_array()
            .unwrap()
            .clone();
        let mut client = OpenCodeClient::connect(
            server(
                home.path(),
                transcript,
                r#"
                printf '%s\n' \
                    '{"jsonrpc":"2.0","method":"fixture/notice"}' \
                    '{"jsonrpc":"2.0","method":"fixture/request","id":"agent-1"}'
                IFS= read -r line && [ "$line" = '{"error":{"code":-32601,"message":"Method not supported during setup"},"id":"agent-1","jsonrpc":"2.0"}' ] || exit 4
                printf '%s\n' "$4"
                "#,
            ),
            limits(),
        )
        .await
        .unwrap();
        let initialization = client.initialization();
        assert_eq!(initialization.protocol_version, 1);
        assert_eq!(initialization.release(), version);
        assert_eq!(initialization.auth_methods.len(), 1);
        assert_eq!(initialization.auth_methods[0].id, "opencode-login");
        assert_eq!(
            initialization.agent_capabilities.as_ref().unwrap()["loadSession"],
            json!(true)
        );

        let session = client.open_session().await.unwrap();
        assert_eq!(session.session_id, "ses_fixture");
        assert_eq!(session.config_options, Some(expected_options));
    }
}

#[tokio::test]
async fn rejects_unverified_releases_and_newer_wire_versions() {
    let home = tempfile::tempdir().unwrap();
    let mut transcript = frames(V243);
    transcript[1]["result"]["agentInfo"]["version"] = json!("2.4.5");
    let result =
        OpenCodeClient::connect(server(home.path(), transcript, "exit 10"), limits()).await;
    assert!(matches!(result, Err(OpenCodeError::AgentRelease)));

    let mut transcript = frames(V243);
    transcript[1]["result"]["protocolVersion"] = json!(2);
    let result =
        OpenCodeClient::connect(server(home.path(), transcript, "exit 10"), limits()).await;
    assert!(matches!(result, Err(OpenCodeError::ProtocolVersion)));
}

#[tokio::test]
async fn reports_authentication_required_without_exposing_provider_error_data() {
    let home = tempfile::tempdir().unwrap();
    let mut transcript = frames(V243);
    transcript[3]["id"] = json!(3);
    let launch = server(
        home.path(),
        transcript,
        r#"
        printf '%s\n' '{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"fixture-private-data","data":{"secret":"fixture-only"}}}'
        IFS= read -r line && [ "$line" = "$(printf '%s' "$3" | sed 's/"id":2/"id":3/')" ] || exit 4
        printf '%s\n' "$4"
        "#,
    );
    let mut client = OpenCodeClient::connect(launch, limits()).await.unwrap();
    assert!(matches!(
        client.open_session().await,
        Err(OpenCodeError::AuthenticationRequired)
    ));
    assert_eq!(
        client.open_session().await.unwrap().session_id,
        "ses_fixture"
    );
}

#[tokio::test]
async fn mismatched_session_response_closes_connection() {
    let home = tempfile::tempdir().unwrap();
    let mut transcript = frames(V243);
    transcript[3]["id"] = json!(9);
    let mut client = OpenCodeClient::connect(
        server(home.path(), transcript, r#"printf '%s\n' "$4""#),
        limits(),
    )
    .await
    .unwrap();
    assert!(matches!(
        client.open_session().await,
        Err(OpenCodeError::UnexpectedResponseId)
    ));
    assert!(matches!(
        client.open_session().await,
        Err(OpenCodeError::Transport(TransportError::Closed))
    ));
}

#[tokio::test]
async fn requires_explicit_account_home() {
    let home = tempfile::tempdir().unwrap();
    let mut command = scoped_command(Path::new("/bin/sh"), home.path());
    command.env_remove("HOME");
    assert!(matches!(
        OpenCodeClient::connect(command, limits()).await,
        Err(OpenCodeError::AccountHome)
    ));
}

#[tokio::test]
#[ignore = "requires an installed OpenCode binary and may fetch public catalog metadata"]
async fn installed_opencode_initializes_in_an_empty_home() {
    let executable = std::env::var_os("ARMA_OPENCODE_BIN").expect("set ARMA_OPENCODE_BIN");
    let home = tempfile::tempdir().unwrap();
    let mut client = OpenCodeClient::connect(
        scoped_command(Path::new(&executable), home.path()),
        TransportLimits {
            timeout: Duration::from_secs(30),
            ..limits()
        },
    )
    .await
    .unwrap();
    assert_eq!(client.initialization().protocol_version, 1);
    assert_eq!(client.initialization().auth_methods[0].id, "opencode-login");
    let session = client.open_session().await.unwrap();
    assert!(
        session
            .config_options
            .unwrap()
            .iter()
            .any(|option| option["id"] == json!("model"))
    );
}

fn catalog_account() -> arma_domain::ProviderAccount {
    use arma_domain::{AdapterKind, ProviderAccount, ProviderAccountId, ProviderId};
    ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("opencode".into()),
        adapter_kind: AdapterKind::NativeAgent,
        credential_ref: None,
    }
}

fn catalog_server(home: &Path, provider: &str, effort: &str, drift: bool) -> Command {
    let mut transcript = frames(V242);
    let model = format!("{provider}/org/model");
    let choices = json!([
        {"value": "opencode/big-pickle", "name": "Big Pickle"},
        {"value": model, "name": "Connected model"}
    ]);
    transcript[3]["result"]["configOptions"][0]["options"] = choices;
    let fixture: Value = serde_json::from_str(V242).unwrap();
    let mut selected = fixture["observed"]["acp"][5]["message"].clone();
    selected["result"]["configOptions"][0]["options"] =
        transcript[3]["result"]["configOptions"][0]["options"].clone();
    selected["result"]["configOptions"][0]["currentValue"] = json!(model);
    selected["result"]["configOptions"][1]["options"] =
        json!([{"value": effort, "name": effort}, {"value": "default", "name": "Default"}]);
    if drift {
        selected["result"]["configOptions"][0]["options"] = json!([]);
    }
    let mut command = server(
        home,
        transcript,
        r#"
        printf '%s\n' "$4"
        IFS= read -r line && [ "$line" = "$5" ] || exit 4
        printf '%s\n' "$6"
        IFS= read -r line && [ "$line" = '{"id":4,"jsonrpc":"2.0","method":"session/delete","params":{"sessionId":"ses_fixture"}}' ] || exit 5
        printf '%s\n' '{"jsonrpc":"2.0","id":4,"result":{}}'
        "#,
    );
    command.arg(
        json!({
            "jsonrpc":"2.0", "id":3, "method":"session/set_config_option",
            "params":{"sessionId":"ses_fixture", "configId":"model", "value":model}
        })
        .to_string(),
    );
    command.arg(selected.to_string());
    command
}

#[tokio::test]
async fn catalog_refresh_replaces_models_and_variants_in_the_account_scope() {
    use arma_providers::opencode::catalog::{OpenCodeCatalog, ProviderRoute, provider_route};

    let home = tempfile::tempdir().unwrap();
    let account = catalog_account();
    let old = OpenCodeCatalog::refresh(
        &account,
        catalog_server(home.path(), "openrouter", "old-effort", false),
        limits(),
    )
    .await
    .unwrap();
    let new = OpenCodeCatalog::refresh(
        &account,
        catalog_server(home.path(), "console-team", "new-effort", false),
        limits(),
    )
    .await
    .unwrap();
    let updated = OpenCodeCatalog::refresh(
        &account,
        catalog_server(home.path(), "console-team", "updated-effort", false),
        limits(),
    )
    .await
    .unwrap();
    assert_eq!(old.snapshot.models.len(), 2);
    assert_eq!(new.snapshot.models.len(), 2);
    assert_eq!(old.snapshot.account_id, account.id);
    assert_eq!(new.snapshot.account_id, account.id);
    let old_model = &old.snapshot.models[1];
    let new_model = &new.snapshot.models[1];
    assert_eq!(old_model.route.model_id.0, "openrouter/org/model");
    assert_eq!(new_model.route.model_id.0, "console-team/org/model");
    assert_eq!(
        provider_route(&old_model.route.model_id),
        Some(ProviderRoute::Independent("openrouter"))
    );
    assert_eq!(
        provider_route(&new_model.route.model_id),
        Some(ProviderRoute::ConsoleConnection("console-team"))
    );
    assert_eq!(
        provider_route(&new.snapshot.models[0].route.model_id),
        Some(ProviderRoute::Zen)
    );
    assert_eq!(
        old_model.reasoning.as_ref().unwrap().offered[0].0,
        "old-effort"
    );
    assert_eq!(
        new_model.reasoning.as_ref().unwrap().offered[0].0,
        "new-effort"
    );
    assert_eq!(updated.snapshot.models[1].route, new_model.route);
    let updated_efforts = &updated.snapshot.models[1]
        .reasoning
        .as_ref()
        .unwrap()
        .offered;
    assert_eq!(updated_efforts[0].0, "updated-effort");
    assert!(
        !updated_efforts
            .iter()
            .any(|effort| effort.0 == "new-effort")
    );

    let changed = OpenCodeCatalog::refresh(
        &account,
        catalog_server(home.path(), "console-team", "new-effort", true),
        limits(),
    )
    .await;
    assert!(matches!(
        changed,
        Err(arma_providers::opencode::catalog::CatalogError::CatalogChanged)
    ));

    let other_account = catalog_account();
    let other_home = tempfile::tempdir().unwrap();
    let other = OpenCodeCatalog::refresh(
        &other_account,
        catalog_server(other_home.path(), "console-team", "new-effort", false),
        limits(),
    )
    .await
    .unwrap();
    let authorized = [new_model.route.clone()].into_iter().collect();
    assert_eq!(new.authorized_models(&authorized).count(), 1);
    assert_eq!(other.authorized_models(&authorized).count(), 0);
}

#[tokio::test]
#[ignore = "requires an installed OpenCode binary and may fetch public catalog metadata"]
async fn installed_opencode_refreshes_catalog_without_inference() {
    use arma_providers::opencode::catalog::OpenCodeCatalog;

    let executable = std::env::var_os("ARMA_OPENCODE_BIN").expect("set ARMA_OPENCODE_BIN");
    let home = tempfile::tempdir().unwrap();
    let catalog = OpenCodeCatalog::refresh(
        &catalog_account(),
        scoped_command(Path::new(&executable), home.path()),
        TransportLimits {
            timeout: Duration::from_secs(30),
            ..limits()
        },
    )
    .await
    .unwrap();
    assert!(!catalog.snapshot.models.is_empty());
    assert!(
        catalog
            .snapshot
            .models
            .iter()
            .any(|model| model.reasoning.is_some())
    );
}
