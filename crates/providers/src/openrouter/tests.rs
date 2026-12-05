use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    num::{NonZeroU64, NonZeroUsize},
    thread,
    time::Duration,
};

use arma_domain::{FinishReason, ModelId, ProviderAccountId, ProviderId};
use reqwest::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, HeaderMap, HeaderName};

use super::*;

#[path = "../../tests/support/s06.rs"]
mod s06;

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
            let retry = if status == 429 {
                "Retry-After: 5\r\n"
            } else {
                ""
            };
            write!(socket, "HTTP/1.1 {status} Fixture\r\n{retry}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        }
    })
}

#[tokio::test]
async fn quota_only_exposes_reported_remaining_requests() {
    let exact = fixture()["documentationExamples"]["currentKey"]["body"].clone();
    let mut sparse = exact.clone();
    sparse["data"]["free_model_daily_requests"] = serde_json::json!({"limit": 50, "used": 3});
    let mut omitted = exact.clone();
    omitted["data"]
        .as_object_mut()
        .unwrap()
        .remove("free_model_daily_requests");
    let mut client = client(Some("synthetic"));
    let server = mock(
        &mut client,
        vec![
            ("key", 200, exact),
            ("key", 200, sparse),
            ("key", 200, omitted),
        ],
    );
    let exact = client.quota().await.unwrap().pop().unwrap();
    assert_eq!(exact.account_id, client.account().id);
    assert_eq!(
        exact.remaining.measurement.exact_value(),
        Some(&Quantity {
            amount: 47,
            unit: EvidenceUnit::Requests
        })
    );
    assert_eq!(exact.resets_at, None);
    let sparse = client.quota().await.unwrap().pop().unwrap();
    assert_eq!(sparse.remaining.measurement, Measurement::Unknown);
    assert!(client.quota().await.unwrap().is_empty());
    server.join().unwrap();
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
    let paid = &catalog.snapshot.models[0];
    assert_eq!(
        paid.input_modalities.as_deref(),
        Some([Modality::Image, Modality::Text, Modality::Video].as_slice())
    );
    assert_eq!(
        paid.output_modalities.as_deref(),
        Some([Modality::Text].as_slice())
    );
    assert_eq!(paid.availability, Some(ModelAvailability::Listed));
    let provenance = paid.provenance.as_ref().unwrap();
    assert_eq!(provenance.method, "models/user");
    assert_eq!(
        provenance.source,
        arma_domain::EvidenceSource::ProviderReported
    );
    assert!(paid.prices.as_ref().unwrap().contains(&PriceQuote {
        unit: PriceUnit::CacheReadToken,
        pico_usd: 37_500,
    }));
    assert_eq!(decimal_pico("0.0000000000001"), None);
    assert_eq!(decimal_pico("0.0000000000000"), Some(0));
    server.join().unwrap();
}

#[test]
fn malformed_or_unrepresentable_catalog_charges_invalidate_pricing() {
    let zero = serde_json::json!({"prompt":"0", "completion":"0"});
    for (field, value) in [
        ("image", serde_json::json!("unknown")),
        ("request", serde_json::json!("0.0000000000001")),
        ("web_search", serde_json::json!("0.01")),
        ("audio", Value::Null),
    ] {
        let mut prices = zero.clone();
        prices[field] = value;
        assert!(catalog_prices(&prices).is_none());
    }
    let mut prices = zero.clone();
    prices["extra"] = serde_json::json!("0");
    assert_eq!(catalog_prices(&prices), catalog_prices(&zero));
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

const ENDPOINT_PATH: &str = "models/google/gemma-4-26b-a4b-it:free/endpoints";
const WORKSPACE_ID: &str = "fixture-workspace";

fn endpoint_fixture() -> Value {
    fixture()["observed"]["endpoints"]["body"].clone()
}

fn workspace_key_fixture() -> Value {
    serde_json::json!({"data":{"workspace_id":WORKSPACE_ID,"is_management_key":false}})
}

fn public_workspace(client: &OpenRouterClient) -> PublicRoutingEvidence {
    PublicRoutingEvidence {
        account_id: client.account.id,
        workspace_id: WORKSPACE_ID.into(),
        valid_until: tokio::time::Instant::now() + Duration::from_secs(15),
    }
}

fn respond_preflight(listener: &TcpListener) {
    for (path, body) in [
        ("key", workspace_key_fixture()),
        (ENDPOINT_PATH, endpoint_fixture()),
    ] {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, format!("GET /api/v1/{path} HTTP/1.1\r\n"));
        let mut headers = String::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            headers.push_str(&line);
        }
        let headers = headers.to_ascii_lowercase();
        assert!(headers.contains("authorization: bearer synthetic\r\n"));
        assert!(headers.contains("cache-control: no-cache\r\n"));
        let body = body.to_string();
        write!(
            reader.into_inner(),
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
    }
}

fn mock_chat(
    client: &mut OpenRouterClient,
    status: u16,
    body: &'static str,
    inspect: impl FnOnce(Value) + Send + 'static,
) -> thread::JoinHandle<()> {
    use std::io::Read;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    client.base = Url::parse(&format!(
        "http://{}/api/v1/",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    thread::spawn(move || {
        respond_preflight(&listener);
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "POST /api/v1/chat/completions HTTP/1.1\r\n");
        let mut headers = HeaderMap::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            headers.insert(
                name.parse::<HeaderName>().unwrap(),
                HeaderValue::from_str(value.trim()).unwrap(),
            );
        }
        assert_eq!(headers[AUTHORIZATION], "Bearer synthetic");
        assert_eq!(headers[ACCEPT], "text/event-stream");
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let mut request = vec![0; headers[CONTENT_LENGTH].to_str().unwrap().parse().unwrap()];
        reader.read_exact(&mut request).unwrap();
        inspect(serde_json::from_slice(&request).unwrap());

        let mut socket = reader.into_inner();
        let content_type = if status == 200 {
            "text/event-stream"
        } else {
            "application/json"
        };
        let retry = if status == 200 {
            ""
        } else {
            "Retry-After: 2.5\r\n"
        };
        write!(socket, "HTTP/1.1 {status} Fixture\r\n{retry}Content-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n").unwrap();
        for data in body.as_bytes().chunks(17) {
            // The client is allowed to drop the connection on the first error.
            if write!(socket, "{:x}\r\n", data.len()).is_err()
                || socket.write_all(data).is_err()
                || socket.write_all(b"\r\n").is_err()
            {
                return;
            }
        }
        let _ = socket.write_all(b"0\r\n\r\n");
    })
}

const STREAM: &str = include_str!("../../../../tests/fixtures/providers/openrouter/v1/stream.sse");

async fn begin_chat(client: &OpenRouterClient) -> Result<ChatStream, ChatError> {
    begin_chat_with_workspace(client, Some(&public_workspace(client))).await
}

async fn begin_chat_with_workspace(
    client: &OpenRouterClient,
    workspace: Option<&PublicRoutingEvidence>,
) -> Result<ChatStream, ChatError> {
    let route = ModelRoute {
        account_id: client.account.id,
        provider_id: client.account.provider_id.clone(),
        model_id: ModelId("google/gemma-4-26b-a4b-it:free".into()),
    };
    client
        .stream_chat(ChatRequest {
            route: &route,
            endpoint: "google-ai-studio",
            workspace,
            max_output_tokens: NonZeroU64::new(64).unwrap(),
            messages: &[ChatMessage::User("Check the fixture".into())],
            tools: &[
                ChatTool {
                    name: "search".into(),
                    description: None,
                    parameters: Default::default(),
                },
                ChatTool {
                    name: "read".into(),
                    description: None,
                    parameters: Default::default(),
                },
            ],
            reasoning_effort: None,
            deadline: Duration::from_secs(5),
        })
        .await
}

#[tokio::test]
async fn chat_stream_buffers_tool_arguments_and_final_usage() {
    let mut client = client(Some("synthetic"));
    let server = mock_chat(&mut client, 200, STREAM, |request| {
        assert_eq!(request["model"], "google/gemma-4-26b-a4b-it:free");
        assert_eq!(request["max_completion_tokens"], 64);
        assert_eq!(request["messages"][0]["role"], "user");
        assert_eq!(request["tools"][1]["function"]["name"], "read");
        assert_eq!(request["stream"], true);
        assert_eq!(request["stream_options"]["include_usage"], true);
        assert_eq!(
            request["provider"]["only"],
            serde_json::json!(["google-ai-studio"])
        );
        assert_eq!(request["provider"]["allow_fallbacks"], false);
        assert_eq!(request["provider"]["require_parameters"], true);
        assert_eq!(
            request["provider"]["max_price"],
            serde_json::json!({
                "prompt":"0", "completion":"0", "request":"0", "image":"0"
            })
        );
    });
    let mut stream = begin_chat(&client).await.unwrap();
    assert!(
        matches!(stream.receive().await.unwrap(), Some(ChatEvent::TextDelta(text)) if text == "Checking ")
    );
    let Some(ChatEvent::Finished(completion)) = stream.receive().await.unwrap() else {
        panic!("expected verified completion");
    };
    assert_eq!(completion.finish_reason, FinishReason::ToolCalls);
    assert_eq!(completion.native_finish_reason.as_deref(), Some("TOOL_USE"));
    assert_eq!(
        stream.metadata().provider.as_deref(),
        Some("Google AI Studio")
    );
    assert_eq!(
        stream.metadata().model.as_deref(),
        Some("google/gemma-4-26b-a4b-it:free")
    );
    assert_eq!(
        stream.metadata().generation_id.as_deref(),
        Some("gen-fixture")
    );
    let usage = completion.usage.unwrap();
    assert_eq!(usage.total_tokens, Some(20));
    assert_eq!(usage.cost.unwrap().as_u64(), Some(0));
    assert!(usage.prompt_tokens_details.is_none());
    let calls = completion.tool_calls;
    assert_eq!(calls[0].id, "call-first");
    assert_eq!(calls[0].name, "search");
    assert_eq!(calls[0].arguments["query"], "marker");
    assert_eq!(calls[1].arguments["path"], "README.md");
    let tool_messages = [
        ChatMessage::Assistant {
            content: Some("Checking ".into()),
            tool_calls: calls,
        },
        ChatMessage::Tool {
            call_id: "call-first".into(),
            content: "Found".into(),
        },
    ];
    let mut client = client;
    let server2 = mock_chat(
        &mut client,
        200,
        concat!(
            "data: {\"id\":\"gen-next\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Done\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n",
        ),
        |request| {
            let call = &request["messages"][0]["tool_calls"][0];
            assert_eq!(call["function"]["arguments"], "{\"query\":\"marker\"}");
            assert_eq!(call["id"], request["messages"][1]["tool_call_id"]);
        },
    );
    assert!(stream.receive().await.unwrap().is_none());
    server.join().unwrap();
    let route = ModelRoute {
        account_id: client.account.id,
        provider_id: client.account.provider_id.clone(),
        model_id: ModelId("google/gemma-4-26b-a4b-it:free".into()),
    };
    let mut next = client
        .stream_chat(ChatRequest {
            route: &route,
            endpoint: "google-ai-studio",
            workspace: Some(&public_workspace(&client)),
            max_output_tokens: NonZeroU64::new(64).unwrap(),
            messages: &tool_messages,
            tools: &[],
            reasoning_effort: None,
            deadline: Duration::from_secs(5),
        })
        .await
        .unwrap();
    assert!(
        matches!(next.receive().await.unwrap(), Some(ChatEvent::TextDelta(text)) if text == "Done")
    );
    assert!(
        matches!(next.receive().await.unwrap(), Some(ChatEvent::Finished(result))
        if result.finish_reason == FinishReason::Stop && result.usage.is_none())
    );
    server2.join().unwrap();
}

#[tokio::test]
async fn chat_stream_rejects_malformed_and_truncated_tool_calls() {
    for input in [
        concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call\",\"function\":{\"name\":\"read\",\"arguments\":\"{\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n",
        ),
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":{}}}]}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"tool_calls\"}]}\n\n",
    ] {
        let mut client = client(Some("synthetic"));
        let server = mock_chat(&mut client, 200, input, |_| {});
        let mut stream = begin_chat(&client).await.unwrap();
        assert!(matches!(
            stream.receive().await,
            Err(ChatError::InvalidStream | ChatError::Incomplete)
        ));
        assert!(stream.receive().await.unwrap().is_none());
        server.join().unwrap();
    }
}

#[tokio::test]
async fn chat_stream_reports_http_and_midstream_errors_without_error_text() {
    assert!(matches!(
        begin_chat(&client(None)).await,
        Err(ChatError::AuthenticationRequired)
    ));
    let mut client = client(Some("synthetic"));
    let server = mock_chat(
        &mut client,
        402,
        r#"{"error":{"message":"synthetic","metadata":{"limit_source":"openrouter_credits"}}}"#,
        |_| {},
    );
    assert!(matches!(
        begin_chat(&client).await,
        Err(ChatError::Http { status: 402, limits })
            if limits.source == LimitSource::AccountCredits
                && limits.retry_after == Some(RetryAfter::Delay(Duration::from_millis(2500)))
    ));
    server.join().unwrap();

    let server = mock_chat(
        &mut client,
        200,
        concat!(
            "data: {\"id\":\"gen-error\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Partial\"}}]}\n\n",
            "data: {\"id\":\"gen-error\",\"error\":{\"code\":429,\"message\":\"synthetic\",\"metadata\":{\"limit_source\":\"upstream_provider_shared_pool\"}},\"choices\":[{\"index\":0,\"finish_reason\":\"error\"}]}\n\n",
        ),
        |_| {},
    );
    let mut stream = begin_chat(&client).await.unwrap();
    assert!(
        matches!(stream.receive().await.unwrap(), Some(ChatEvent::TextDelta(text)) if text == "Partial")
    );
    let Err(error) = stream.receive().await else {
        panic!("expected provider failure")
    };
    assert!(
        matches!(error, ChatError::Provider { code: Some(429), limits } if limits.source == LimitSource::UpstreamProvider)
    );
    assert!(!format!("{error:?} {error}").contains("synthetic"));
    assert_eq!(
        stream.metadata().generation_id.as_deref(),
        Some("gen-error")
    );
    assert!(stream.receive().await.unwrap().is_none());
    server.join().unwrap();
}

#[tokio::test]
async fn reconciles_only_the_requested_generation_and_keeps_cost_scopes() {
    use arma_domain::Measurement;

    let mut client = client(Some("synthetic"));
    let body = fixture()["documentationExamples"]["generation"]["body"].clone();
    let mut wrong = body.clone();
    wrong["data"]["id"] = serde_json::json!("gen-other");
    let mut wrong_model = body.clone();
    wrong_model["data"]["model"] = serde_json::json!("other/model");
    let mut wrong_provider = body.clone();
    wrong_provider["data"]["provider_name"] = serde_json::json!("other provider");
    let server = mock(
        &mut client,
        vec![
            ("generation?id=gen-fixture", 200, body.clone()),
            ("generation?id=gen-fixture", 200, body),
            ("generation?id=gen-fixture", 200, wrong),
            ("generation?id=gen-fixture", 200, wrong_model),
            ("generation?id=gen-fixture", 200, wrong_provider),
            (
                "generation?id=gen-fixture",
                429,
                serde_json::json!({"error":{"code":429}}),
            ),
        ],
    );
    let metadata = ChatMetadata {
        generation_id: Some("gen-fixture".into()),
        model: Some("google/gemma-4-26b-a4b-it:free".into()),
        provider: Some("Google AI Studio".into()),
    };
    let stream: ChatUsage = serde_json::from_value(serde_json::json!({
        "prompt_tokens":10, "completion_tokens":25, "total_tokens":36, "cost":9
    }))
    .unwrap();
    let reported = client
        .reconcile_generation(&metadata, Some(&stream))
        .await
        .unwrap();
    assert_eq!(reported.total_tokens, Measurement::Exact { value: 36 });
    assert_eq!(reported.generation.native_tokens_cached, Some(3));
    assert_eq!(reported.generation.native_tokens_reasoning, Some(5));
    assert_eq!(reported.generation.total_cost.unwrap().as_u64(), Some(0));
    assert_eq!(
        reported
            .generation
            .upstream_inference_cost
            .unwrap()
            .as_u64(),
        Some(0)
    );
    let estimate = client.reconcile_generation(&metadata, None).await.unwrap();
    assert!(matches!(
        estimate.total_tokens,
        Measurement::Estimated { value: 35, .. }
    ));
    for _ in 0..3 {
        assert!(matches!(
            client.reconcile_generation(&metadata, None).await,
            Err(OpenRouterError::InvalidResponse)
        ));
    }
    assert!(matches!(
        client.reconcile_generation(&metadata, None).await,
        Err(OpenRouterError::Limited { status: 429, limits })
            if limits.retry_after == Some(RetryAfter::Delay(Duration::from_secs(5)))
                && limits.source == LimitSource::Unknown
    ));
    server.join().unwrap();
}

#[test]
fn rate_signals_distinguish_free_windows_and_keep_unknowns() {
    use arma_domain::UtcTimestamp;
    use serde_json::json;

    let mut headers = HeaderMap::new();
    headers.insert(
        "retry-after",
        HeaderValue::from_static("Sat, 01 Jan 2000 00:00:00 GMT"),
    );
    headers.insert(
        "x-ratelimit-reset",
        HeaderValue::from_static("946684801000"),
    );
    headers.insert("x-ratelimit-limit", HeaderValue::from_static("50"));
    headers.insert("x-ratelimit-remaining", HeaderValue::from_static("0"));
    let parsed = RateSignal::from_headers(&headers);
    assert_eq!(
        parsed.retry_after,
        Some(RetryAfter::At(UtcTimestamp::from_unix_millis(946684800000)))
    );
    assert_eq!(
        parsed.resets_at,
        Some(UtcTimestamp::from_unix_millis(946684801000))
    );
    assert_eq!(parsed.limit, Some(50));
    assert_eq!(parsed.remaining, Some(0));
    for (wire, expected) in [
        ("openrouter_free_tier_daily", LimitSource::SharedFreeDaily),
        (
            "openrouter_free_tier_per_minute",
            LimitSource::SharedFreeMinute,
        ),
        (
            "upstream_provider_shared_pool",
            LimitSource::UpstreamProvider,
        ),
        ("openrouter_credits", LimitSource::AccountCredits),
        ("openrouter_key_limit", LimitSource::KeyBudget),
        ("openrouter_in_flight_budget", LimitSource::InFlightBudget),
        ("other", LimitSource::Unknown),
    ] {
        let mut signal = parsed;
        signal.observe(Some(&json!({"limit_source":wire})));
        assert_eq!(signal.source, expected);
    }
    assert_eq!(RateSignal::from_headers(&HeaderMap::new()).remaining, None);
}

#[test]
fn shared_free_quota_follows_billing_identity_across_aliases() {
    use crate::{
        adapter::AdapterFuture,
        registry::{
            AdapterContext, AdapterFactory, AdapterRegistry, BillingBinding, ConnectedAdapter,
            ProtocolVersion,
        },
    };
    use arma_domain::{BillingAccountId, BillingIdentity};

    struct Offline;
    impl AdapterFactory for Offline {
        fn connect<'a>(
            &'a self,
            _: AdapterContext<'a>,
            _: &'a [ProtocolVersion],
        ) -> AdapterFuture<'a, ConnectedAdapter> {
            panic!("quota key resolution must not connect")
        }
    }

    let mut registry = AdapterRegistry::default();
    let payer = BillingIdentity {
        provider_id: ProviderId("openrouter".into()),
        account_id: BillingAccountId::generate(),
    };
    let routes = ["org/model:free", "org/alias:free"].map(|model| {
        let account = client(None).account;
        let route = ModelRoute {
            provider_id: account.provider_id.clone(),
            account_id: account.id,
            model_id: ModelId(model.into()),
        };
        registry
            .register(account, BillingBinding::Fixed(payer.clone()), Offline)
            .unwrap();
        route
    });
    let daily = LimitSource::SharedFreeDaily
        .shared_bucket(&registry, &routes[0])
        .unwrap();
    let key_report = FreeRequests {
        limit: Some(50),
        remaining: Some(47),
        used: Some(3),
    };
    assert_eq!(
        daily,
        Some(
            key_report
                .shared_daily_bucket(&registry, &routes[1])
                .unwrap()
        )
    );
    assert_ne!(
        daily,
        LimitSource::SharedFreeMinute
            .shared_bucket(&registry, &routes[1])
            .unwrap()
    );
    assert_eq!(
        LimitSource::UpstreamProvider
            .shared_bucket(&registry, &routes[0])
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn zero_cost_preflight_rejects_unverified_workspace_and_ineligible_catalog() {
    use serde_json::json;

    let mut client = client(Some("synthetic"));
    assert!(matches!(
        begin_chat_with_workspace(&client, None).await,
        Err(ChatError::Ineligible(EligibilityError::WorkspaceUnverified))
    ));
    let mut workspace = public_workspace(&client);
    workspace.valid_until = tokio::time::Instant::now();
    assert!(matches!(
        begin_chat_with_workspace(&client, Some(&workspace)).await,
        Err(ChatError::Ineligible(EligibilityError::WorkspaceUnverified))
    ));
    workspace = public_workspace(&client);
    let mut other_key = workspace_key_fixture();
    other_key["data"]["workspace_id"] = json!("wrong-workspace");
    let server = mock(&mut client, vec![("key", 200, other_key)]);
    assert!(matches!(
        begin_chat_with_workspace(&client, Some(&workspace)).await,
        Err(ChatError::Ineligible(EligibilityError::WorkspaceUnverified))
    ));
    server.join().unwrap();

    for (field, value) in [
        ("prompt", json!("0.0000000000000000001")),
        ("completion", json!("not-price")),
        ("request", Value::Null),
        ("input_cache_read", json!("0.000001")),
    ] {
        let mut endpoint = endpoint_fixture();
        endpoint["data"]["endpoints"][0]["pricing"][field] = value;
        let server = mock(
            &mut client,
            vec![
                ("key", 200, workspace_key_fixture()),
                (ENDPOINT_PATH, 200, endpoint),
            ],
        );
        assert!(matches!(
            begin_chat(&client).await,
            Err(ChatError::Ineligible(EligibilityError::PriceUnverified))
        ));
        server.join().unwrap();
    }

    let mut endpoint = endpoint_fixture();
    let mut extra = endpoint["data"]["endpoints"][0].clone();
    extra["tag"] = json!("google-ai-studio/turbo");
    endpoint["data"]["endpoints"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    let server = mock(
        &mut client,
        vec![
            ("key", 200, workspace_key_fixture()),
            (ENDPOINT_PATH, 200, endpoint),
        ],
    );
    assert!(matches!(
        begin_chat(&client).await,
        Err(ChatError::Ineligible(EligibilityError::EndpointUnverified))
    ));
    server.join().unwrap();
}

#[tokio::test]
async fn requested_reasoning_requires_endpoint_support() {
    let mut client = client(Some("synthetic"));
    let mut endpoint = endpoint_fixture();
    endpoint["data"]["endpoints"][0]["supported_parameters"] = serde_json::json!(["max_tokens"]);
    let server = mock(
        &mut client,
        vec![
            ("key", 200, workspace_key_fixture()),
            (ENDPOINT_PATH, 200, endpoint),
        ],
    );
    let route = ModelRoute {
        account_id: client.account.id,
        provider_id: client.account.provider_id.clone(),
        model_id: ModelId("google/gemma-4-26b-a4b-it:free".into()),
    };
    let result = client
        .stream_chat(ChatRequest {
            route: &route,
            endpoint: "google-ai-studio",
            workspace: Some(&public_workspace(&client)),
            max_output_tokens: NonZeroU64::new(8).unwrap(),
            messages: &[ChatMessage::User("fixture".into())],
            tools: &[],
            reasoning_effort: Some("none"),
            deadline: Duration::from_secs(5),
        })
        .await;
    assert!(matches!(
        result,
        Err(ChatError::Ineligible(
            EligibilityError::ParametersUnverified
        ))
    ));
    server.join().unwrap();
}

#[tokio::test]
async fn refreshes_endpoint_price_before_every_dispatch() {
    let mut client = client(Some("synthetic"));
    let server = mock_chat(&mut client, 200, STREAM, |_| {});
    let workspace = public_workspace(&client);
    assert!(
        begin_chat_with_workspace(&client, Some(&workspace))
            .await
            .is_ok()
    );
    server.join().unwrap();

    let mut endpoint = endpoint_fixture();
    endpoint["data"]["endpoints"][0]["pricing"]["request"] = serde_json::json!("1");
    let server = mock(
        &mut client,
        vec![
            ("key", 200, workspace_key_fixture()),
            (ENDPOINT_PATH, 200, endpoint),
        ],
    );
    assert!(matches!(
        begin_chat_with_workspace(&client, Some(&workspace)).await,
        Err(ChatError::Ineligible(EligibilityError::PriceUnverified))
    ));
    server.join().unwrap();
}

#[tokio::test]
async fn rejects_unexpected_or_unverified_route_and_nonzero_cost() {
    let cases = [
        (
            "data: {\"id\":\"gen-mismatch\",\"model\":\"google/gemma-4-26b-a4b-it\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"wrong\"}}]}\n\n",
            false,
        ),
        (
            "data: {\"id\":\"gen-mismatch\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Wrong provider\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"wrong\"}}]}\n\n",
            false,
        ),
        (
            "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
            false,
        ),
        (
            "data: {\"id\":\"gen-cost\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}],\"usage\":{\"cost\":1e-500}}\n\ndata: [DONE]\n\n",
            true,
        ),
        (
            "data: {\"id\":\"gen-byok\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}],\"usage\":{\"cost\":0,\"is_byok\":true}}\n\ndata: [DONE]\n\n",
            true,
        ),
    ];
    for (input, charge) in cases {
        let mut client = client(Some("synthetic"));
        let server = mock_chat(&mut client, 200, input, |_| {});
        let mut stream = begin_chat(&client).await.unwrap();
        if charge {
            assert!(matches!(
                stream.receive().await,
                Err(ChatError::UnexpectedCharge)
            ));
        } else {
            assert!(matches!(
                stream.receive().await,
                Err(ChatError::RouteMismatch)
            ));
        }
        assert!(stream.receive().await.unwrap().is_none());
        server.join().unwrap();
    }
}

#[tokio::test]
async fn bounded_zero_cost_chat_follows_s06_envelope() {
    let fixture = fixture();
    let expected = &fixture["unsentChatRequest"];
    let mut client = client(Some("synthetic"));
    let body = concat!(
        "data: {\"id\":\"gen-s06\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n",
        "data: {\"id\":\"gen-s06\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":1,\"total_tokens\":5,\"cost\":0}}\n\n",
        "data: [DONE]\n\n",
    );
    let model = expected["model"].clone();
    let messages = expected["messages"].clone();
    let provider = expected["provider"].clone();
    let server = mock_chat(&mut client, 200, body, move |request| {
        assert_eq!(request["model"], model);
        assert_eq!(request["messages"], messages);
        assert_eq!(request["max_completion_tokens"], 8);
        assert_eq!(request["stream"], true);
        assert_eq!(request["provider"], provider);
        assert!(request.get("tools").is_none());
    });
    let route = ModelRoute {
        account_id: client.account.id,
        provider_id: client.account.provider_id.clone(),
        model_id: ModelId(expected["model"].as_str().unwrap().into()),
    };
    let workspace = public_workspace(&client);
    let mut stream = client
        .stream_chat(ChatRequest {
            route: &route,
            endpoint: "google-ai-studio",
            workspace: Some(&workspace),
            max_output_tokens: NonZeroU64::new(8).unwrap(),
            messages: &[ChatMessage::User("Reply with OK.".into())],
            tools: &[],
            reasoning_effort: None,
            deadline: Duration::from_secs(5),
        })
        .await
        .unwrap();
    let mut text = String::new();
    let mut finished = None;
    while let Some(event) = stream.receive().await.unwrap() {
        match event {
            ChatEvent::TextDelta(delta) => text.push_str(&delta),
            ChatEvent::Finished(done) => finished = Some(done),
        }
    }
    assert_eq!(text, "OK");
    let done = finished.expect("finished");
    assert_eq!(done.finish_reason, FinishReason::Stop);
    assert!(done.tool_calls.is_empty());
    assert_eq!(
        done.usage.as_ref().unwrap().cost.as_ref().unwrap().as_str(),
        "0"
    );
    assert_eq!(stream.metadata().generation_id.as_deref(), Some("gen-s06"));
    server.join().unwrap();
}

#[tokio::test]
async fn chat_stream_accepts_usage_trailer_with_repeated_finish() {
    let mut client = client(Some("synthetic"));
    let body = concat!(
        "data: {\"id\":\"gen-trailer\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"OK\"}}]}\n\n",
        "data: {\"id\":\"gen-trailer\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\"},\"finish_reason\":\"stop\",\"native_finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":4,\"prompt_tokens_details\":{\"cached_tokens\":2},\"cost\":0,\"is_byok\":false}}\n\n",
        "data: {\"id\":\"gen-trailer\",\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"\"},\"finish_reason\":\"stop\",\"native_finish_reason\":\"stop\"}],\"usage\":{\"completion_tokens\":1,\"total_tokens\":5,\"prompt_tokens_details\":{\"cache_write_tokens\":0}}}\n\n",
        "data: [DONE]\n\n",
    );
    let server = mock_chat(&mut client, 200, body, |_| {});
    let route = ModelRoute {
        account_id: client.account.id,
        provider_id: client.account.provider_id.clone(),
        model_id: ModelId("google/gemma-4-26b-a4b-it:free".into()),
    };
    let workspace = public_workspace(&client);
    let mut stream = client
        .stream_chat(ChatRequest {
            route: &route,
            endpoint: "google-ai-studio",
            workspace: Some(&workspace),
            max_output_tokens: NonZeroU64::new(8).unwrap(),
            messages: &[ChatMessage::User("Reply with OK.".into())],
            tools: &[],
            reasoning_effort: None,
            deadline: Duration::from_secs(5),
        })
        .await
        .unwrap();
    let mut text = String::new();
    let mut finished = None;
    while let Some(event) = stream.receive().await.unwrap() {
        match event {
            ChatEvent::TextDelta(delta) => text.push_str(&delta),
            ChatEvent::Finished(done) => finished = Some(done),
        }
    }
    assert_eq!(text, "OK");
    let done = finished.expect("finished");
    assert_eq!(done.finish_reason, FinishReason::Stop);
    let usage = done.usage.unwrap();
    assert!(chat::reported_zero(usage.cost.as_ref().unwrap()));
    assert_eq!(usage.is_byok, Some(false));
    assert_eq!(usage.prompt_tokens, Some(4));
    assert_eq!(usage.completion_tokens, Some(1));
    let details = usage.prompt_tokens_details.unwrap();
    assert_eq!(details.cached_tokens, Some(2));
    assert_eq!(details.cache_write_tokens, Some(0));
    server.join().unwrap();
}

#[tokio::test]
async fn rejects_conflicting_stream_finish_reasons() {
    let mut client = client(Some("synthetic"));
    let body = concat!(
        "data: {\"model\":\"google/gemma-4-26b-a4b-it:free\",\"provider\":\"Google AI Studio\",\"choices\":[{\"index\":0,\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"finish_reason\":\"length\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let server = mock_chat(&mut client, 200, body, |_| {});
    let mut stream = begin_chat(&client).await.unwrap();
    assert!(matches!(
        stream.receive().await,
        Err(ChatError::InvalidStream)
    ));
    server.join().unwrap();
}

#[tokio::test]
#[ignore = "opt-in zero-cost OpenRouter chat; set ARMA_OPENROUTER_SMOKE=1 and OPENROUTER_API_KEY"]
async fn live_zero_cost_chat_smoke() {
    assert_eq!(
        std::env::var("ARMA_OPENROUTER_SMOKE").ok().as_deref(),
        Some("1"),
        "explicit ARMA_OPENROUTER_SMOKE=1 required"
    );
    let key = std::env::var("OPENROUTER_API_KEY").expect("OPENROUTER_API_KEY");
    let client = client(Some(&key));
    let workspace_id = std::env::var("ARMA_OPENROUTER_VERIFIED_WORKSPACE")
        .expect("set the independently verified public-only workspace ID");
    let model = std::env::var("ARMA_OPENROUTER_MODEL")
        .unwrap_or_else(|_| "google/gemma-4-26b-a4b-it:free".into());
    let endpoint =
        std::env::var("ARMA_OPENROUTER_ENDPOINT").unwrap_or_else(|_| "google-ai-studio".into());
    // Free reasoning models often burn the 8-token S06 cap on hidden
    // reasoning; opt into a native "none" effort when the endpoint allows it.
    let reasoning_effort = std::env::var("ARMA_OPENROUTER_REASONING_EFFORT").ok();
    let workspace = PublicRoutingEvidence {
        account_id: client.account.id,
        workspace_id,
        valid_until: tokio::time::Instant::now() + Duration::from_secs(90),
    };
    let route = ModelRoute {
        account_id: client.account.id,
        provider_id: client.account.provider_id.clone(),
        model_id: ModelId(model),
    };
    let claim = s06::SmokeClaim::acquire("openrouter");
    let mut stream = client
        .stream_chat(ChatRequest {
            route: &route,
            endpoint: &endpoint,
            workspace: Some(&workspace),
            max_output_tokens: NonZeroU64::new(8).unwrap(),
            messages: &[ChatMessage::User("Reply with exactly OK".into())],
            tools: &[],
            reasoning_effort: reasoning_effort.as_deref(),
            deadline: Duration::from_secs(90),
        })
        .await
        .unwrap();
    let mut text = String::new();
    let mut finished = None;
    while let Some(event) = stream.receive().await.unwrap() {
        match event {
            ChatEvent::TextDelta(delta) => text.push_str(&delta),
            ChatEvent::Finished(done) => finished = Some(done),
        }
    }
    assert_eq!(text.trim().trim_end_matches(['.', '!', '?']), "OK");
    let done = finished.expect("finished");
    assert_eq!(done.finish_reason, FinishReason::Stop);
    assert!(done.tool_calls.is_empty());
    let usage = done.usage.expect("live smoke requires reported usage");
    assert_ne!(usage.is_byok, Some(true));
    assert!(chat::reported_zero(
        usage.cost.as_ref().expect("reported cost")
    ));
    assert!(
        usage.completion_tokens.is_some_and(|tokens| tokens <= 8),
        "live smoke requires a reported completion count within the cap"
    );
    assert!(
        stream
            .metadata()
            .generation_id
            .as_ref()
            .is_some_and(|id| !id.is_empty()),
        "live smoke requires a generation ID"
    );
    assert_eq!(
        stream.metadata().model.as_deref(),
        Some(route.model_id.0.as_str())
    );
    // The read-only generation record may be indexed well after the SSE stream finishes.
    let until = tokio::time::Instant::now() + Duration::from_secs(45);
    let generation = loop {
        match client
            .reconcile_generation(stream.metadata(), Some(&usage))
            .await
        {
            Ok(settled) => break settled.generation,
            Err(OpenRouterError::Http(404)) if tokio::time::Instant::now() < until => {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(error) => panic!("generation reconciliation failed: {error}"),
        }
    };
    assert!(chat::reported_zero(
        generation.total_cost.as_ref().expect("generation cost")
    ));
    assert_eq!(generation.is_byok.or(usage.is_byok), Some(false));
    claim.verify();
}
