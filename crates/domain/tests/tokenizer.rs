use arma_domain::{
    FixtureVocabulary, LocalTokenizerFormat, ModelId, ProviderTokenCountResponse, TokenCount,
    TokenizerAdapterKind, TokenizerError, TokenizerKey, TokenizerRef, TokenizerRegistration,
    TokenizerRegistry,
};
use serde::Deserialize;

const VOCAB: &str = include_str!("fixtures/tokenizer/arma-fixture-v1.json");
const GOLDEN: &str = include_str!("fixtures/tokenizer/golden-vectors-v1.json");

#[derive(Debug, Deserialize)]
struct GoldenDocument {
    algorithm: String,
    revision: String,
    model: String,
    cases: Vec<GoldenCase>,
}

#[derive(Debug, Deserialize)]
struct GoldenCase {
    name: String,
    input: String,
    expected_tokens: u64,
}

fn registry() -> (TokenizerRegistry, TokenizerKey) {
    let vocabulary: FixtureVocabulary = serde_json::from_str(VOCAB).unwrap();
    let golden: GoldenDocument = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(vocabulary.revision, golden.revision);
    assert_eq!(golden.algorithm, "arma-fixture-v1");
    let key = TokenizerKey {
        model: ModelId(golden.model.clone()),
        revision: Some(golden.revision.clone()),
        algorithm: golden.algorithm.clone(),
    };
    let mut registry = TokenizerRegistry::new();
    registry.load_fixture_vocabulary(vocabulary).unwrap();
    registry
        .register(TokenizerRegistration {
            key: key.clone(),
            adapter: TokenizerAdapterKind::Local {
                format: LocalTokenizerFormat::ArmaFixtureV1,
            },
        })
        .unwrap();
    (registry, key)
}

#[test]
fn golden_vectors_cover_multilingual_code_json_tools_and_special_tokens() {
    let (registry, key) = registry();
    let golden: GoldenDocument = serde_json::from_str(GOLDEN).unwrap();
    let names: Vec<_> = golden.cases.iter().map(|case| case.name.as_str()).collect();
    assert_eq!(
        names,
        ["multilingual", "code", "json", "tools", "special_tokens"]
    );
    for case in golden.cases {
        let count = registry.count_local(&key, &case.input).unwrap();
        assert_eq!(
            count,
            TokenCount {
                tokens: case.expected_tokens,
                tokenizer: TokenizerRef::Named {
                    algorithm: key.algorithm.clone(),
                    revision: key.revision.clone(),
                },
            },
            "{}",
            case.name
        );
    }
}

#[test]
fn missing_tokenizer_is_explicit_and_provider_count_requires_a_verified_response() {
    let registry = TokenizerRegistry::new();
    let key = TokenizerKey {
        model: ModelId("missing/model".into()),
        revision: Some("1".into()),
        algorithm: "arma-fixture-v1".into(),
    };
    assert_eq!(registry.resolve(&key), Err(TokenizerError::Missing));
    assert_eq!(
        registry.count_local(&key, "hello"),
        Err(TokenizerError::Missing)
    );

    let mut registry = TokenizerRegistry::new();
    let provider_key = TokenizerKey {
        model: ModelId("provider/model".into()),
        revision: None,
        algorithm: "provider-count".into(),
    };
    registry
        .register(TokenizerRegistration {
            key: provider_key.clone(),
            adapter: TokenizerAdapterKind::ProviderCountEndpoint {
                method: "tokens/count".into(),
            },
        })
        .unwrap();
    assert_eq!(
        registry.count_local(&provider_key, "hello"),
        Err(TokenizerError::ProviderCountUnavailable)
    );
    assert_eq!(
        registry.apply_provider_count(
            &provider_key,
            &ProviderTokenCountResponse {
                tokens: 3,
                method: "wrong".into(),
            }
        ),
        Err(TokenizerError::ProviderCountUnavailable)
    );
    assert_eq!(
        registry
            .apply_provider_count(
                &provider_key,
                &ProviderTokenCountResponse {
                    tokens: 3,
                    method: "tokens/count".into(),
                }
            )
            .unwrap(),
        TokenCount {
            tokens: 3,
            tokenizer: provider_key.to_ref(),
        }
    );
}

#[test]
fn utf8_byte_fallback_is_used_for_unmatched_scalars() {
    let (registry, key) = registry();
    // "€" is three UTF-8 bytes and is absent from the fixture vocab.
    let count = registry.count_local(&key, "€").unwrap();
    assert_eq!(count.tokens, 3);
}
