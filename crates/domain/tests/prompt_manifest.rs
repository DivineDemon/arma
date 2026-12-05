use arma_domain::{
    ModelId, ModelRoute, PromptComponent, PromptManifest, PromptMessageRole, PromptWireKind,
    Provenance, ProviderAccountId, ProviderId, TokenizerRef, UtcTimestamp, artifact_for_bytes,
    digest_payload,
};

#[test]
fn sealed_manifest_matches_payload_and_debug_omits_secret_text() {
    let payload =
        br#"{"model":"fixture","messages":[{"role":"user","content":"SECRET_TOKEN_VALUE"}]}"#;
    let route = ModelRoute {
        provider_id: ProviderId("openrouter".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture".into()),
    };
    let at = UtcTimestamp::from_unix_millis(1);
    let manifest = PromptManifest::seal(
        route,
        PromptWireKind::OpenrouterChatCompletions,
        Some("openrouter-chat-completions".into()),
        TokenizerRef::Unknown,
        payload,
        vec![PromptComponent::Message {
            role: PromptMessageRole::User,
            content: artifact_for_bytes(
                b"SECRET_TOKEN_VALUE",
                "text/plain",
                Provenance {
                    source: arma_domain::EvidenceSource::LocallyDerived,
                    method: "fixture".into(),
                    observed_at: at,
                },
            ),
        }],
        Provenance {
            source: arma_domain::EvidenceSource::LocallyDerived,
            method: "fixture".into(),
            observed_at: at,
        },
    );
    assert!(manifest.matches_payload(payload));
    assert_eq!(manifest.payload_digest, digest_payload(payload));
    assert_eq!(manifest.payload_byte_length, payload.len() as u64);
    let debug = format!("{manifest:?}");
    assert!(!debug.contains("SECRET_TOKEN_VALUE"));
    assert!(debug.contains("payload_digest"));
}
