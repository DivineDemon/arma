use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    num::NonZeroUsize,
    thread,
    time::Duration,
};

use arma_domain::{ProviderAccountId, ProviderId};

use super::*;

fn client(key: Option<&str>) -> OpenRouterClient {
    OpenRouterClient::new(
        ProviderAccount {
            id: ProviderAccountId::generate(),
            provider_id: ProviderId("openrouter".into()),
            adapter_kind: AdapterKind::DirectModel,
            credential_ref: None,
        },
        key.map(|key| Secret::from_value(key.into()).unwrap())
            .as_ref(),
        TransportLimits {
            frame_bytes: NonZeroUsize::new(16 * 1024 * 1024).unwrap(),
            timeout: Duration::from_secs(15),
        },
    )
    .unwrap()
}

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../../tests/fixtures/providers/openrouter/v1/protocol.json"
    ))
    .unwrap()
}

fn mock(
    client: &mut OpenRouterClient,
    cases: Vec<(&'static str, u16, Value)>,
) -> thread::JoinHandle<()> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    client.base = Url::parse(&format!(
        "http://{}/api/v1/",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    let expect_auth = client.authorization.is_some();
    thread::spawn(move || {
        for (path, status, body) in cases {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, format!("GET /api/v1/{path} HTTP/1.1\r\n"));
            let mut authorized = false;
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("authorization")
                {
                    assert_eq!(value.trim(), "Bearer synthetic");
                    authorized = true;
                }
            }
            assert_eq!(authorized, expect_auth);
            let body = body.to_string();
            let mut socket = reader.into_inner();
            write!(socket, "HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    })
}

#[tokio::test]
async fn observes_key_scope_and_requires_management_for_credits() {
    let examples = &fixture()["documentationExamples"];
    let key = examples["currentKey"]["body"].clone();
    let mut management = key.clone();
    management["data"]["is_management_key"] = Value::Bool(true);
    let mut client = client(Some("synthetic"));
    assert!(!format!("{:?}", client.authorization).contains("synthetic"));
    let server = mock(
        &mut client,
        vec![
            ("key", 200, key.clone()),
            ("key", 200, key),
            ("key", 200, management),
            ("credits", 200, examples["credits"]["body"].clone()),
            (
                "key",
                401,
                serde_json::json!({"error":{"message":"synthetic"}}),
            ),
        ],
    );
    let key = client.current_key().await.unwrap();
    assert_eq!(
        key.workspace_id.as_deref(),
        Some("00000000-0000-4000-8000-000000000001")
    );
    assert_eq!(key.free_model_daily_requests.unwrap().remaining, Some(47));
    assert_eq!(key.include_byok_in_limit, Some(false));
    assert!(matches!(
        client.credits().await,
        Err(OpenRouterError::ManagementKeyRequired)
    ));
    let credits = client.credits().await.unwrap();
    assert_eq!(credits.total_credits.unwrap().as_u64(), Some(10));
    let Err(error) = client.current_key().await else {
        panic!("expected unauthorized response")
    };
    assert!(matches!(error, OpenRouterError::AuthenticationRequired));
    assert!(!format!("{error:?} {error}").contains("synthetic"));
    server.join().unwrap();
}

#[tokio::test]
async fn catalog_preserves_paid_and_free_variants_and_rebuilds_page_urls() {
    let fixture = fixture();
    let models = &fixture["observed"]["catalog"]["body"]["data"];
    let mut client = client(Some("synthetic"));
    let server = mock(
        &mut client,
        vec![
            (
                "models/user?limit=100&offset=0",
                200,
                serde_json::json!({
                    "data":[models[0]], "total_count":2, "links":{"next":"https://untrusted.invalid/"}
                }),
            ),
            (
                "models/user?limit=100&offset=1",
                200,
                serde_json::json!({
                    "data":[models[1]], "total_count":2, "links":{"next":null}
                }),
            ),
        ],
    );
    let catalog = client.catalog().await.unwrap();
    assert!(catalog.account_filtered);
    assert_eq!(catalog.snapshot.models.len(), 2);
    assert_eq!(catalog.snapshot.account_id, client.account.id);
    assert_eq!(
        catalog
            .snapshot
            .models
            .iter()
            .map(|model| model.prices.as_ref().unwrap()[0].pico_usd)
            .collect::<Vec<_>>(),
        [67_500, 0]
    );
    assert_eq!(decimal_pico("0.0000000000001"), None);
    assert_eq!(decimal_pico("0.0000000000000"), Some(0));
    server.join().unwrap();
}

#[tokio::test]
#[ignore = "performs bounded public OpenRouter GETs"]
async fn live_public_catalog() {
    let client = client(None);
    let catalog = client.catalog().await.unwrap();
    assert!(!catalog.account_filtered);
    assert!(
        catalog
            .snapshot
            .models
            .iter()
            .any(|model| model.context_window_tokens.is_some() && model.prices.is_some())
    );
    assert!(matches!(
        client.get::<Value>("key", &[]).await,
        Err(OpenRouterError::AuthenticationRequired)
    ));
}

#[tokio::test]
#[ignore = "requires an independently authorized OpenRouter API key"]
async fn live_authorized_key_and_catalog() {
    let key = std::env::var("OPENROUTER_API_KEY").expect("authorized OpenRouter API key");
    let client = client(Some(&key));
    assert!(client.current_key().await.is_ok());
    assert!(client.catalog().await.unwrap().account_filtered);
}
