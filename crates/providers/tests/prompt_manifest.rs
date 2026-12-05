#![cfg(any(
    feature = "openrouter",
    feature = "codex",
    feature = "opencode",
    feature = "antigravity"
))]

#[cfg(feature = "openrouter")]
use std::num::NonZeroU64;
#[cfg(feature = "codex")]
use std::path::PathBuf;

use arma_domain::{ModelId, ModelRoute, ProviderAccountId, ProviderId, UtcTimestamp};

#[cfg(feature = "openrouter")]
#[test]
fn openrouter_manifest_digest_equals_outgoing_chat_body() {
    use arma_providers::openrouter::{
        ChatMessage, ChatRequest, ChatTool, build_chat_request_body, seal_chat_prompt_manifest,
    };
    use serde_json::Map;

    let route = ModelRoute {
        provider_id: ProviderId("openrouter".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("author/model".into()),
    };
    let tools = [ChatTool {
        name: "read_file".into(),
        description: Some("Read a file".into()),
        parameters: Map::new(),
    }];
    let messages = [
        ChatMessage::System("Follow the harness policy.".into()),
        ChatMessage::User("List README.".into()),
        ChatMessage::Tool {
            call_id: "call_1".into(),
            content: "# Arma".into(),
        },
    ];
    let chat = ChatRequest {
        route: &route,
        endpoint: "provider-a",
        workspace: None,
        max_output_tokens: NonZeroU64::new(32).unwrap(),
        messages: &messages,
        tools: &tools,
        reasoning_effort: Some("low"),
        deadline: std::time::Duration::from_secs(1),
    };
    let body = build_chat_request_body(&chat).unwrap();
    let manifest = seal_chat_prompt_manifest(&chat, &body, UtcTimestamp::from_unix_millis(10));
    assert!(manifest.matches_payload(&body));
    assert_eq!(manifest.payload_digest, arma_domain::digest_payload(&body));
    assert_eq!(manifest.components.len(), 4);
    let debug = format!("{manifest:?}");
    assert!(!debug.contains("Follow the harness policy"));
    assert!(!debug.contains("List README"));
    // Rebuilding must stay byte-identical for counting.
    assert_eq!(build_chat_request_body(&chat).unwrap(), body);
}

#[cfg(feature = "codex")]
#[test]
fn codex_manifest_digest_equals_turn_start_request_bytes() {
    use arma_providers::codex::{
        build_turn_start_params, build_turn_start_request, profile::WorkspaceMode,
        seal_turn_start_manifest,
    };

    let route = ModelRoute {
        provider_id: ProviderId("codex".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture-model".into()),
    };
    let prompt = "Inspect Cargo.toml";
    let params = build_turn_start_params(
        "thread-1",
        "fixture-model",
        &PathBuf::from("/worktree"),
        WorkspaceMode::ReadOnly,
        prompt,
        Some("high"),
    );
    let payload = build_turn_start_request(7, params).unwrap();
    let manifest =
        seal_turn_start_manifest(route, prompt, &payload, UtcTimestamp::from_unix_millis(11));
    assert!(manifest.matches_payload(&payload));
    assert_eq!(
        manifest.payload_digest,
        arma_domain::digest_payload(&payload)
    );
    assert!(!format!("{manifest:?}").contains(prompt));
}

#[cfg(feature = "opencode")]
#[test]
fn opencode_manifest_digest_equals_session_prompt_bytes() {
    use arma_providers::opencode::{build_session_prompt_bytes, seal_session_prompt_manifest};

    let route = ModelRoute {
        provider_id: ProviderId("opencode".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture-model".into()),
    };
    let prompt = "Summarize the diff";
    let payload = build_session_prompt_bytes(3, "session-1", prompt).unwrap();
    let manifest =
        seal_session_prompt_manifest(route, prompt, &payload, UtcTimestamp::from_unix_millis(12));
    assert!(manifest.matches_payload(&payload));
    assert_eq!(
        manifest.payload_digest,
        arma_domain::digest_payload(&payload)
    );
    assert!(!format!("{manifest:?}").contains(prompt));
}

#[cfg(feature = "antigravity")]
#[test]
fn antigravity_manifest_matches_escaped_user_event_payload() {
    let route = ModelRoute {
        provider_id: ProviderId("antigravity".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture".into()),
    };
    let manifest = arma_providers::antigravity::seal_user_event_manifest(
        route,
        "private\ncontext",
        UtcTimestamp::from_unix_millis(1),
    );
    assert!(
        manifest.matches_payload(br#"{"event":"user","message":{"content":"private\ncontext"}}"#)
    );
    assert!(!format!("{manifest:?}").contains("private"));
}
