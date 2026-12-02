#![cfg(feature = "codex")]

use std::{num::NonZeroUsize, process::Command, time::Duration};

use arma_providers::{
    codex::{CodexConnection, CodexError, CodexMessage, ServerRequestId},
    registry::ProtocolVersion,
    transport::{TransportError, TransportLimits},
};
use serde_json::{Value, json};

const RECORDING: &str =
    include_str!("../../../tests/fixtures/providers/codex/0.172.0/protocol.json");

fn recorded_handshake() -> [Value; 3] {
    let fixture: Value = serde_json::from_str(RECORDING).unwrap();
    let mut init = fixture["observed"][0]["message"].clone();
    init["params"]["clientInfo"]["name"] = json!("arma");
    init["params"]["clientInfo"]["version"] = json!(env!("CARGO_PKG_VERSION"));
    let mut response = fixture["observed"][1]["message"].clone();
    response["result"]["userAgent"] = json!(
        response["result"]["userAgent"]
            .as_str()
            .unwrap()
            .replace("arma_protocol_probe", "arma")
    );
    let initialized = fixture["observed"][2]["message"].clone();
    [init, response, initialized]
}

fn server(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    let harness = format!(
        r#"
        IFS= read -r line && [ "$line" = "$1" ] || exit 1
        printf '%s\n' "$2"
        IFS= read -r line && [ "$line" = "$3" ] || exit 2
        [ "$4" = "app-server" ] && [ "$5" = "--listen" ] && [ "$6" = "stdio://" ] || exit 3
        {script}
        "#
    );
    command.arg("-c").arg(harness).arg("codex-fixture");
    for frame in recorded_handshake() {
        command.arg(frame.to_string());
    }
    command
}

fn limits() -> TransportLimits {
    TransportLimits {
        frame_bytes: NonZeroUsize::new(4096).unwrap(),
        timeout: Duration::from_secs(3),
    }
}

fn recorded_version() -> ProtocolVersion {
    ProtocolVersion("0.172.0".into())
}

async fn connect(script: &str) -> CodexConnection {
    CodexConnection::connect(server(script), limits(), &[recorded_version()])
        .await
        .unwrap()
}

#[tokio::test]
async fn recorded_handshake_and_pipelined_requests_correlate_by_id() {
    let mut connection = connect(
        r#"
        IFS= read -r first && IFS= read -r second || exit 4
        [ "$first" = '{"id":2,"method":"account/read","params":{"refreshToken":false}}' ] || exit 5
        [ "$second" = '{"id":3,"method":"model/list","params":{"limit":1}}' ] || exit 6
        printf '%s\n' \
            '{"id":3,"result":{"data":[]}}' \
            '{"method":"account/updated","params":{"authMode":null}}' \
            '{"id":2,"method":"fixture/serverRequest"}' \
            '{"id":2,"error":{"code":-32603,"message":"fixture failure","data":{"reason":"fixture"}}}'
        "#,
    )
    .await;
    assert_eq!(connection.protocol(), &recorded_version());
    let account = connection
        .send_request("account/read", json!({"refreshToken": false}))
        .await
        .unwrap();
    let catalog = connection
        .send_request("model/list", json!({"limit": 1}))
        .await
        .unwrap();
    assert_ne!(account, catalog);
    assert!(matches!(
        connection.receive().await.unwrap(),
        CodexMessage::Response { id, result: Ok(value) } if id == catalog && value == json!({"data":[]})
    ));
    assert!(matches!(
        connection.receive().await.unwrap(),
        CodexMessage::Notification { method, params: Some(value) } if method == "account/updated" && value == json!({"authMode":null})
    ));
    assert!(matches!(
        connection.receive().await.unwrap(),
        CodexMessage::ServerRequest { id: ServerRequestId::Number(id), method, .. }
            if id == account && method == "fixture/serverRequest"
    ));
    assert!(matches!(
        connection.receive().await.unwrap(),
        CodexMessage::Response { id, result: Err(error) }
            if id == account && error.code == -32603 && error.data == Some(json!({"reason":"fixture"}))
    ));
}

#[tokio::test]
async fn restart_reinitializes_without_replaying_pending_requests() {
    let mut original = connect("IFS= read -r line").await;
    let pending = original
        .send_request("account/read", json!({}))
        .await
        .unwrap();
    assert!(matches!(original.receive().await, Err(CodexError::Closed)));
    assert!(matches!(
        original.send_request("account/read", json!({})).await,
        Err(CodexError::Closed)
    ));

    let mut restarted = connect(
        r#"
        IFS= read -r line && [ "$line" = '{"id":2,"method":"model/list","params":{}}' ] || exit 4
        printf '%s\n' '{"id":2,"result":{"data":[]}}'
        "#,
    )
    .await;
    let new = restarted
        .send_request("model/list", json!({}))
        .await
        .unwrap();
    assert_eq!(new, pending, "IDs are local to each process");
    assert!(matches!(
        restarted.receive().await.unwrap(),
        CodexMessage::Response { id, result: Ok(value) } if id == new && value == json!({"data":[]})
    ));
}

#[tokio::test]
async fn rejects_incompatible_version_before_sending_initialized() {
    let result = CodexConnection::connect(
        server("exit 0"),
        limits(),
        &[ProtocolVersion("0.0.0".into())],
    )
    .await;
    assert!(
        matches!(result, Err(CodexError::IncompatibleVersion(version)) if version == "0.172.0")
    );
}

#[tokio::test]
async fn malformed_wire_message_closes_the_connection() {
    let mut connection = connect("printf '%s\\n' '{broken'").await;
    assert!(matches!(
        connection.receive().await,
        Err(CodexError::Transport(TransportError::InvalidJson { .. }))
    ));
    assert!(matches!(
        connection.receive().await,
        Err(CodexError::Closed)
    ));

    let mut connection = connect(r#"printf '%s\n' '{"id":2,"result":null,"error":null}'"#).await;
    assert!(matches!(
        connection.receive().await,
        Err(CodexError::InvalidMessage)
    ));
    assert!(matches!(
        connection.receive().await,
        Err(CodexError::Closed)
    ));
}

#[tokio::test]
async fn duplicate_response_cannot_complete_another_request() {
    let mut connection = connect(
        r#"
        IFS= read -r first && IFS= read -r second || exit 4
        printf '%s\n' '{"id":2,"result":null}' '{"id":2,"result":null}' '{"id":3,"result":null}'
        "#,
    )
    .await;
    let first = connection
        .send_request("account/read", json!({}))
        .await
        .unwrap();
    connection
        .send_request("model/list", json!({}))
        .await
        .unwrap();
    assert!(matches!(
        connection.receive().await.unwrap(),
        CodexMessage::Response { id, result: Ok(Value::Null) } if id == first
    ));
    assert!(matches!(
        connection.receive().await,
        Err(CodexError::UnexpectedResponse)
    ));
    assert!(matches!(
        connection.receive().await,
        Err(CodexError::Closed)
    ));
}

mod auth {
    use std::{fs, path::PathBuf};

    use arma_domain::{ProviderAccountId, Secret};
    use arma_providers::{
        adapter::AuthStatus,
        codex::auth::{
            AuthNotification, CancelLoginStatus, CodexAccountConnection, CodexAuthError,
            CodexIdentity, LoginMethod, LoginPrompt,
        },
    };

    use super::*;

    fn scoped_server(
        home: &std::path::Path,
        response_home: &std::path::Path,
        script: &str,
    ) -> Command {
        let mut response = recorded_handshake()[1].clone();
        response["result"]["codexHome"] = json!(response_home);
        let preamble = r#"
            [ "$CODEX_HOME" = "$1" ] || exit 1
            IFS= read -r line || exit 2
            printf '%s\n' "$2"
            IFS= read -r line && [ "$line" = '{"method":"initialized"}' ] || exit 3
            exchange() {
                IFS= read -r line && [ "$line" = "$1" ] || exit 4
                shift
                printf '%s\n' "$@"
            }
        "#;
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", &format!("{preamble}\n{script}"), "codex-auth-fixture"])
            .arg(home)
            .arg(response.to_string());
        command
    }

    fn home() -> PathBuf {
        fs::canonicalize(env!("CARGO_MANIFEST_DIR")).unwrap()
    }

    async fn scoped(script: &str) -> (ProviderAccountId, CodexAccountConnection) {
        let home = home();
        let id = ProviderAccountId::generate();
        let client = CodexAccountConnection::connect(
            id,
            &home,
            scoped_server(&home, &home, script),
            limits(),
            &[recorded_version()],
        )
        .await
        .unwrap();
        (id, client)
    }

    #[tokio::test]
    async fn account_read_distinguishes_identity_missing_auth_and_unsupported_modes() {
        let (id, mut client) = scoped(
            r#"
            exchange '{"id":2,"method":"account/read","params":{"refreshToken":false}}' \
                '{"id":2,"result":{"account":null,"requiresOpenaiAuth":true}}'
            exchange '{"id":3,"method":"account/read","params":{"refreshToken":false}}' \
                '{"id":3,"result":{"account":null,"requiresOpenaiAuth":false}}'
            exchange '{"id":4,"method":"account/read","params":{"refreshToken":true}}' \
                '{"id":4,"result":{"account":{"type":"chatgpt","email":null,"planType":"plus"},"requiresOpenaiAuth":true,"userId":"user-fixture","workspaceRouting":{"chatgptAccountId":"workspace-fixture"}}}'
            exchange '{"id":5,"method":"account/read","params":{"refreshToken":false}}' \
                '{"id":5,"result":{"account":{"type":"apiKey"},"requiresOpenaiAuth":true}}'
            exchange '{"id":6,"method":"account/read","params":{"refreshToken":false}}' \
                '{"id":6,"result":{"account":{"type":"gcp"},"requiresOpenaiAuth":false}}'
            "#,
        )
        .await;
        let required = client.read_account(false).await.unwrap();
        assert_eq!(required.account_id, id);
        assert_eq!(required.status, AuthStatus::AuthenticationRequired);
        assert!(required.identity.is_none());
        assert_eq!(
            client.read_account(false).await.unwrap().status,
            AuthStatus::NoAuthenticationNeeded
        );
        let authenticated = client.read_account(true).await.unwrap();
        assert_eq!(authenticated.status, AuthStatus::Authenticated);
        assert!(matches!(
            authenticated.identity,
            Some(CodexIdentity::ChatGpt { user_id: Some(user), workspace_id: Some(workspace), plan_type })
                if user == "user-fixture" && workspace == "workspace-fixture" && plan_type == "plus"
        ));
        assert!(matches!(
            client.read_account(false).await.unwrap().identity,
            Some(CodexIdentity::ApiKey)
        ));
        assert!(matches!(
            client.read_account(false).await,
            Err(CodexAuthError::UnsupportedAccount)
        ));
    }

    #[tokio::test]
    async fn login_prompts_completion_cancel_and_logout_preserve_notifications() {
        let (_, mut client) = scoped(
            r#"
            exchange '{"id":2,"method":"account/login/start","params":{"type":"chatgpt"}}' \
                '{"id":2,"result":{"type":"chatgpt","loginId":"browser","authUrl":"https://example.test/auth"}}'
            exchange '{"id":3,"method":"account/login/cancel","params":{"loginId":"browser"}}' \
                '{"method":"account/login/completed","params":{"loginId":"browser","success":false,"error":"fixture detail"}}' \
                '{"id":3,"result":{"status":"canceled"}}'
            exchange '{"id":4,"method":"account/login/start","params":{"type":"chatgptDeviceCode"}}' \
                '{"id":4,"result":{"type":"chatgptDeviceCode","loginId":"device","verificationUrl":"https://example.test/device","userCode":"TEST"}}' \
                '{"method":"account/login/completed","params":{"loginId":"device","success":true}}'
            exchange '{"id":5,"method":"account/logout"}' \
                '{"method":"account/updated","params":{"authMode":null}}' \
                '{"id":5,"result":{}}'
            "#,
        )
        .await;
        let LoginPrompt::Browser { login_id, auth_url } = client
            .start_login(LoginMethod::ChatGptBrowser)
            .await
            .unwrap()
        else {
            panic!("expected browser prompt");
        };
        assert_eq!(auth_url, "https://example.test/auth");
        assert_eq!(
            client.cancel_login(&login_id).await.unwrap(),
            CancelLoginStatus::Canceled
        );
        let canceled = client.connection().receive().await.unwrap();
        assert!(matches!(
            AuthNotification::from_message(&canceled).unwrap(),
            Some(AuthNotification::LoginCompleted(result))
                if result.login_id.as_deref() == Some(login_id.as_str()) && !result.success
        ));
        let LoginPrompt::DeviceCode {
            login_id,
            verification_url,
            user_code,
        } = client
            .start_login(LoginMethod::ChatGptDeviceCode)
            .await
            .unwrap()
        else {
            panic!("expected device-code prompt");
        };
        assert_eq!(verification_url, "https://example.test/device");
        assert_eq!(user_code, "TEST");
        let completed = client
            .connection()
            .receive_with_timeout(Duration::from_secs(5))
            .await
            .unwrap();
        assert!(matches!(
            AuthNotification::from_message(&completed).unwrap(),
            Some(AuthNotification::LoginCompleted(result))
                if result.login_id.as_deref() == Some(login_id.as_str()) && result.success
        ));
        client.logout().await.unwrap();
        assert!(matches!(
            AuthNotification::from_message(&client.connection().receive().await.unwrap()).unwrap(),
            Some(AuthNotification::AccountUpdated)
        ));
    }

    #[tokio::test]
    async fn api_key_login_uses_redacted_failures_and_keeps_connection_usable() {
        let (_, mut client) = scoped(
            r#"
            exchange '{"id":2,"method":"account/login/start","params":{"apiKey":"fixture-secret","type":"apiKey"}}' \
                '{"id":2,"error":{"code":-32603,"message":"fixture-secret","data":"fixture-secret"}}'
            exchange '{"id":3,"method":"account/login/start","params":{"apiKey":"fixture-secret","type":"apiKey"}}' \
                '{"id":3,"result":{"type":"apiKey"}}'
            "#,
        )
        .await;
        let key = Secret::from_value("fixture-secret".into()).unwrap();
        let Err(error) = client.start_login(LoginMethod::ApiKey(&key)).await else {
            panic!("expected API-key rejection");
        };
        assert!(matches!(
            error,
            CodexAuthError::Connection(CodexError::RpcRejected(-32603))
        ));
        assert!(!format!("{error:?} {error}").contains(key.expose()));
        assert!(matches!(
            client.start_login(LoginMethod::ApiKey(&key)).await.unwrap(),
            LoginPrompt::ApiKey
        ));
    }

    #[tokio::test]
    async fn rejects_a_process_reporting_a_different_account_home() {
        let home = home();
        let result = CodexAccountConnection::connect(
            ProviderAccountId::generate(),
            &home,
            scoped_server(&home, std::path::Path::new("/redacted/elsewhere"), "exit 0"),
            limits(),
            &[recorded_version()],
        )
        .await;
        assert!(matches!(
            result,
            Err(CodexAuthError::Connection(CodexError::AccountHomeMismatch))
        ));
    }
    #[tokio::test]
    async fn catalog_filters_hidden_and_account_routes_without_assuming_entitlement() {
        use std::collections::HashSet;

        let script = r#"
            exchange '{"id":2,"method":"account/read","params":{"refreshToken":false}}' \
                '{"id":2,"result":{"account":ACCOUNT,"requiresOpenaiAuth":true}}'
            exchange '{"id":3,"method":"model/list","params":{"cursor":null,"includeHidden":false,"limit":50}}' \
                '{"id":3,"result":{"data":[{"id":"picker","model":"native","hidden":false,"displayName":"Fixture","defaultReasoningEffort":"high","supportedReasoningEfforts":[{"reasoningEffort":"high"},{"reasoningEffort":"custom"}]}],"nextCursor":"page2"}}'
            exchange '{"id":4,"method":"model/list","params":{"cursor":"page2","includeHidden":false,"limit":50}}' \
                '{"id":4,"result":{"data":[{"id":"hidden","model":"hidden","hidden":true,"displayName":"Hidden","defaultReasoningEffort":"high","supportedReasoningEfforts":[]}],"nextCursor":null}}'
            exchange '{"id":5,"method":"account/read","params":{"refreshToken":false}}' \
                '{"id":5,"result":{"account":ACCOUNT,"requiresOpenaiAuth":true}}'
        "#;
        for (wire_account, status, count) in [
            ("null", AuthStatus::AuthenticationRequired, 0),
            (r#"{"type":"apiKey"}"#, AuthStatus::Authenticated, 1),
        ] {
            let (id, mut client) = scoped(&script.replace("ACCOUNT", wire_account)).await;
            let catalog = client.discover_catalog().await.unwrap();
            assert_eq!(catalog.auth_status, status);
            assert_eq!(catalog.snapshot.account_id, id);
            let [model] = catalog.snapshot.models.as_slice() else {
                panic!("expected visible model only")
            };
            assert_eq!(model.route.model_id.0, "native");
            assert!(model.context_window_tokens.is_none());
            let options = model.reasoning.as_ref().unwrap();
            assert_eq!(options.default.as_ref().unwrap().0, "high");
            assert_eq!(options.offered[1].0, "custom");
            let mut other_account = model.route.clone();
            other_account.account_id = ProviderAccountId::generate();
            let mut authorized = HashSet::from([other_account]);
            assert_eq!(catalog.authorized_models(&authorized).count(), 0);
            authorized.insert(model.route.clone());
            assert_eq!(catalog.authorized_models(&authorized).count(), count);
        }
    }

    #[tokio::test]
    #[ignore = "opt-in app-server model-list probe, no inference"]
    async fn live_catalog_probe() {
        let executable =
            PathBuf::from(std::env::var_os("ARMA_CODEX_PROBE_BIN").expect("absolute Codex binary"));
        let home =
            PathBuf::from(std::env::var_os("ARMA_CODEX_PROBE_HOME").expect("dedicated Codex home"));
        let version = ProtocolVersion(
            std::env::var("ARMA_CODEX_PROBE_VERSION").expect("allowed CLI release"),
        );
        let mut command = Command::new(executable);
        command.current_dir(&home);
        let mut client = CodexAccountConnection::connect(
            ProviderAccountId::generate(),
            &home,
            command,
            TransportLimits {
                frame_bytes: NonZeroUsize::new(1024 * 1024).unwrap(),
                timeout: Duration::from_secs(10),
            },
            &[version],
        )
        .await
        .unwrap();
        let catalog = client.discover_catalog().await.unwrap();
        assert!(!catalog.snapshot.models.is_empty());
        assert!(catalog.snapshot.models.iter().any(|model| {
            model
                .reasoning
                .as_ref()
                .is_some_and(|reasoning| !reasoning.offered.is_empty())
        }));
        assert_eq!(catalog.authorized_models(&Default::default()).count(), 0);
        eprintln!(
            "Codex catalog: {} offered, {:?}, no independently authorized routes",
            catalog.snapshot.models.len(),
            catalog.auth_status
        );
    }

    #[tokio::test]
    async fn rate_limits_merge_sparse_updates_and_reject_old_windows() {
        use arma_domain::{Confidence, EvidenceUnit, Measurement, Quantity};

        let (_, mut client) = scoped(r#"
            exchange '{"id":2,"method":"account/rateLimits/read"}' \
                '{"id":2,"result":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":23.456,"resetsAt":4102444800},"secondary":{"usedPercent":1}},"rateLimitsByLimitId":{"expired":{"primary":{"usedPercent":1,"resetsAt":1}}}}}'
            exchange '{"id":3,"method":"account/rateLimits/read"}' \
                '{"method":"account/rateLimits/updated","params":{"rateLimits":{"limitId":"codex","secondary":{"usedPercent":30}}}}' \
                '{"id":3,"result":{"rateLimits":{"limitId":"codex","primary":{"usedPercent":99,"resetsAt":4102444700},"secondary":{"usedPercent":1}}}}'
        "#).await;
        let initial = client.read_rate_limits().await.unwrap();
        let merged = client.read_rate_limits().await.unwrap();
        assert_eq!(initial.len(), 2);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0], initial[0]);
        assert_eq!(merged[0].bucket, "codex/primary");
        assert_eq!(merged[1].bucket, "codex/secondary");
        for (value, expected) in merged.iter().zip([765_440, 700_000]) {
            assert_eq!(
                value.remaining.measurement,
                Measurement::Estimated {
                    value: Quantity {
                        amount: expected,
                        unit: EvidenceUnit::FractionMillionths
                    },
                    confidence: Confidence::Low,
                }
            );
        }
        assert!(merged[1].resets_at.is_none());
    }
}

/// The command probe exercises the installed sandbox using synthetic files.
/// It does not authenticate, call inference, or modify any existing account.
#[tokio::test]
#[ignore = "opt-in local sandbox probe against the installed Codex binary"]
async fn live_permission_profile_probe() {
    use std::fs;

    let executable = std::env::var_os("ARMA_CODEX_PROBE_BIN").expect("absolute Codex binary");
    let version = ProtocolVersion(std::env::var("ARMA_CODEX_PROBE_VERSION").expect("CLI release"));
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    let repo = root.join("repo");
    let worktree = root.join("worktree");
    let home = root.join("account");
    fs::create_dir(&repo).unwrap();
    fs::create_dir(&home).unwrap();
    for args in [
        vec!["init", "--quiet"],
        vec![
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.test",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--quiet",
            "--allow-empty",
            "-m",
            "sandbox probe",
        ],
        vec![
            "worktree",
            "add",
            "--quiet",
            "--detach",
            worktree.to_str().unwrap(),
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&repo)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }

    fs::write(
        home.join("config.toml"),
        r#"
approval_policy = "never"
default_permissions = "arma-probe"
[permissions.arma-probe.filesystem]
":minimal" = "read"
[permissions.arma-probe.filesystem.":workspace_roots"]
"." = "write"
[permissions.arma-probe.network]
enabled = false
"#,
    )
    .unwrap();
    let outside = home.join("outside-canary");
    let inside = worktree.join("inside-canary");
    fs::write(&outside, "outside-original").unwrap();
    fs::write(&inside, "inside-original").unwrap();

    let mut command = Command::new(executable);
    command
        .current_dir(&worktree)
        .env("HOME", &home)
        .env("CODEX_HOME", &home);
    let mut connection = CodexConnection::connect(command, limits(), &[version])
        .await
        .unwrap();
    for (path, writable) in [(&inside, true), (&outside, false)] {
        for (argv, is_write) in [
            (json!(["/bin/cat", path]), false),
            (
                json!(["/bin/sh", "-c", "printf changed > \"$1\"", "probe", path]),
                true,
            ),
        ] {
            let result = run_probe_command(&mut connection, &worktree, argv).await;
            assert_eq!(result["exitCode"].as_i64() == Some(0), writable);
            if !writable {
                assert_eq!(result["stdout"].as_str(), Some(""));
            } else if !is_write {
                assert_eq!(result["stdout"].as_str(), Some("inside-original"));
            }
        }
    }
    // Prove the destination is reachable on the host before running the same
    // executable under Codex. No request leaves the machine.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let args = ["-z", "-w", "1", "127.0.0.1", &port];
    assert!(
        Command::new("/usr/bin/nc")
            .args(args)
            .status()
            .unwrap()
            .success()
    );
    listener.accept().unwrap();
    let denied = run_probe_command(
        &mut connection,
        &worktree,
        json!(["/usr/bin/nc", "-z", "-w", "1", "127.0.0.1", port]),
    )
    .await;
    assert!(denied["exitCode"].as_i64().is_some_and(|code| code > 0));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(fs::read_to_string(inside).unwrap(), "changed");
    assert_eq!(fs::read_to_string(outside).unwrap(), "outside-original");
}

async fn run_probe_command(
    connection: &mut CodexConnection,
    worktree: &std::path::Path,
    argv: Value,
) -> Value {
    let request = connection
        .send_request(
            "command/exec",
            json!({"command": argv, "cwd": worktree, "timeoutMs": 2000, "outputBytesCap": 1024}),
        )
        .await
        .unwrap();
    loop {
        match connection.receive().await.unwrap() {
            CodexMessage::Response {
                id,
                result: Ok(result),
            } if id == request => return result,
            CodexMessage::Notification { .. } => {}
            _ => panic!("expected successful command RPC"),
        }
    }
}
