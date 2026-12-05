//! Snapshot export fixtures. No test calls a provider or opens a socket.

use arma_domain::{
    CatalogSnapshot, EvidenceSource, ModelAvailability, ModelDescriptor, ModelId, ModelRoute,
    PriceQuote, PriceUnit, Provenance, ProviderAccountId, ProviderId, ReasoningEffort,
    ReasoningOptions, UtcTimestamp,
};
use arma_intelligence::{
    AvailabilityFilter, CatalogExportError, CatalogExportFilter, CatalogExportRequest,
    default_catalog_stale_after_ms, export_catalog_snapshot, parse_catalog_snapshot,
};
use serde_json::Value;

const SNAPSHOT: &str = include_str!("../../../tests/fixtures/catalog-export/snapshot.json");
const HUMAN: &str = include_str!("../../../tests/fixtures/catalog-export/human.txt");
const JSON_EXPORT: &str = include_str!("../../../tests/fixtures/catalog-export/export.json");
const NOW_UNIX_MS: i64 = 1_000_000;
const STALE_AFTER_MS: u64 = 300_000;
const ACCOUNT_A: &str = "00000000-0000-4000-8000-0000000000a1";

fn request(filter: CatalogExportFilter) -> CatalogExportRequest {
    CatalogExportRequest {
        now_unix_ms: NOW_UNIX_MS,
        stale_after_ms: STALE_AFTER_MS,
        filter,
    }
}

fn export_text(filter: CatalogExportFilter) -> (CatalogSnapshot, String, String) {
    let snapshot = parse_catalog_snapshot(SNAPSHOT).unwrap();
    let before = snapshot.clone();
    let export = export_catalog_snapshot(&snapshot, &request(filter)).unwrap();
    assert_eq!(snapshot, before);
    (snapshot, export.to_human(), export.to_json())
}

fn model_ids(json: &str) -> Vec<String> {
    let value: Value = serde_json::from_str(json).unwrap();
    value["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["model_id"].as_str().unwrap().to_owned())
        .collect()
}

fn model<'a>(json: &'a Value, model_id: &str) -> &'a Value {
    json["models"]
        .as_array()
        .unwrap()
        .iter()
        .find(|model| model["model_id"] == model_id)
        .unwrap()
}

fn account() -> ProviderAccountId {
    ACCOUNT_A.parse().unwrap()
}

fn descriptor(
    name: &str,
    prices: Option<Vec<PriceQuote>>,
    observed_at: Option<i64>,
    reasoning: Option<ReasoningOptions>,
) -> ModelDescriptor {
    ModelDescriptor {
        route: ModelRoute {
            provider_id: ProviderId("openrouter".into()),
            account_id: account(),
            model_id: ModelId(name.into()),
        },
        display_name: None,
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: None,
        reasoning,
        prices,
        availability: Some(ModelAvailability::Listed),
        provenance: observed_at.map(|millis| Provenance {
            source: EvidenceSource::ProviderReported,
            method: "fixture".into(),
            observed_at: UtcTimestamp::from_unix_millis(millis),
        }),
    }
}

fn repeated_prices() -> ModelDescriptor {
    let mut model = descriptor(
        "repeated",
        Some(vec![
            PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 0,
            },
            PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 5,
            },
        ]),
        Some(NOW_UNIX_MS),
        None,
    );
    model.reasoning = Some(ReasoningOptions {
        offered: vec![ReasoningEffort("low".into())],
        default: Some(ReasoningEffort("low".into())),
    });
    model
}

fn snapshot_of(models: Vec<ModelDescriptor>) -> CatalogSnapshot {
    CatalogSnapshot {
        account_id: account(),
        provider_id: ProviderId("openrouter".into()),
        models,
    }
}

#[test]
fn snapshot_fixture_locks_zero_unknown_stale_and_native_reasoning() {
    assert_eq!(default_catalog_stale_after_ms(), STALE_AFTER_MS);
    let (_snapshot, human, json) = export_text(CatalogExportFilter::default());
    assert_eq!(human, HUMAN);
    assert_eq!(json, JSON_EXPORT);

    let value: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["provider_id"], "openrouter");
    assert_eq!(value["account_id"], ACCOUNT_A);
    assert_eq!(value["now_unix_ms"], NOW_UNIX_MS);
    assert_eq!(value["stale_after_ms"], STALE_AFTER_MS);

    let zero = model(&value, "zero-native");
    assert_eq!(zero["prices"][0]["unit"], "input_token");
    assert_eq!(zero["prices"][0]["status"], "zero");
    assert_eq!(zero["prices"][0]["pico_usd"], 0);
    assert_eq!(zero["prices"][1]["status"], "zero");
    assert_eq!(zero["prices"][2]["status"], "unknown");
    assert!(zero["prices"][2].get("pico_usd").is_none());
    assert_eq!(zero["reasoning"]["status"], "known");
    assert_eq!(
        zero["reasoning"]["offered"],
        serde_json::json!(["low", "medium", "high", "xhigh", "max", "ultra"])
    );
    assert_eq!(zero["reasoning"]["default"]["status"], "known");
    assert_eq!(zero["reasoning"]["default"]["value"], "low");
    assert_eq!(zero["observation"]["source"]["value"], "provider_reported");
    assert_eq!(zero["observation"]["age_ms"]["value"], 100_000);
    assert_eq!(zero["observation"]["freshness"], "current");

    let unknown = model(&value, "unknown-price");
    assert!(
        unknown["prices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|price| { price["status"] == "unknown" && price.get("pico_usd").is_none() })
    );
    assert!(!unknown.to_string().contains("pico_usd"));
    assert_eq!(unknown["reasoning"]["status"], "unknown");
    assert!(unknown["reasoning"].get("offered").is_none());
    assert_eq!(unknown["availability"], "unknown");
    assert_eq!(unknown["observation"]["freshness"], "current");
    assert_eq!(unknown["observation"]["age_ms"]["value"], 50_000);

    let stale = model(&value, "stale-route");
    assert_eq!(stale["prices"][0]["status"], "zero");
    assert_eq!(stale["prices"][0]["pico_usd"], 0);
    assert_eq!(stale["prices"][1]["unit"], "output_token");
    assert_eq!(stale["prices"][1]["status"], "nonzero");
    assert_eq!(stale["prices"][1]["pico_usd"], 1_234_567_890_123_u64);
    assert_eq!(stale["observation"]["freshness"], "stale");
    assert_eq!(stale["observation"]["age_ms"]["value"], 300_001);
    assert_eq!(stale["observation"]["source"]["value"], "locally_measured");
    assert_eq!(
        stale["reasoning"]["offered"],
        serde_json::json!(["provider-specific-tier"])
    );
    assert_eq!(
        stale["reasoning"]["default"]["value"],
        "provider-specific-tier"
    );

    let future = model(&value, "future-clock");
    assert_eq!(future["prices"][4]["unit"], "request");
    assert_eq!(future["prices"][4]["status"], "nonzero");
    assert_eq!(future["prices"][4]["pico_usd"], 42);
    assert_eq!(
        future["observation"]["observed_at_unix_ms"]["value"],
        1_000_001
    );
    assert_eq!(future["observation"]["age_ms"]["status"], "unknown");
    assert!(future["observation"]["age_ms"].get("value").is_none());
    assert_eq!(future["observation"]["freshness"], "unknown");
    assert_eq!(future["observation"]["source"]["value"], "locally_derived");

    let missing = model(&value, "missing-clock");
    assert_eq!(missing["prices"][1]["status"], "zero");
    assert_eq!(missing["observation"]["source"]["status"], "unknown");
    assert_eq!(missing["observation"]["age_ms"]["status"], "unknown");
    assert!(missing["observation"]["age_ms"].get("value").is_none());
    assert_eq!(missing["observation"]["freshness"], "unknown");

    assert!(!human.contains('$'));
    assert!(!json.contains('$'));
    assert!(!human.contains("dollars"));
    assert!(!json.contains("dollars"));
    assert!(human.contains("input_token: 0 pico_usd (zero)"));
    assert!(human.contains("output_token: 1234567890123 pico_usd (nonzero)"));
    assert!(human.contains("cache_read_token: unknown"));
    assert!(human.contains("      - xhigh"));
    assert!(human.contains("      - ultra"));
    assert!(human.contains("      - provider-specific-tier"));
    assert!(human.contains("freshness: stale"));
    assert!(human.contains("freshness: unknown"));
    assert!(human.contains("age_ms: unknown"));
    assert!(human.contains("source: unknown"));
}

#[test]
fn filter_does_not_change_the_stored_snapshot() {
    let snapshot = parse_catalog_snapshot(SNAPSHOT).unwrap();
    let before = snapshot.clone();
    let cases = [
        (
            CatalogExportFilter {
                provider_id: Some("codex".into()),
                ..CatalogExportFilter::default()
            },
            vec![],
        ),
        (
            CatalogExportFilter {
                account_id: Some("00000000-0000-4000-8000-0000000000b2".into()),
                ..CatalogExportFilter::default()
            },
            vec![],
        ),
        (
            CatalogExportFilter {
                model_id: Some("unknown-price".into()),
                ..CatalogExportFilter::default()
            },
            vec!["unknown-price"],
        ),
        (
            CatalogExportFilter {
                availability: Some(AvailabilityFilter::Unknown),
                ..CatalogExportFilter::default()
            },
            vec!["unknown-price"],
        ),
        (
            CatalogExportFilter {
                availability: Some(AvailabilityFilter::Unavailable),
                ..CatalogExportFilter::default()
            },
            vec!["future-clock", "other-route"],
        ),
        (
            CatalogExportFilter {
                availability: Some(AvailabilityFilter::Listed),
                ..CatalogExportFilter::default()
            },
            vec!["zero-native", "stale-route", "missing-clock"],
        ),
        (
            CatalogExportFilter {
                provider_id: Some("openrouter".into()),
                account_id: Some(ACCOUNT_A.into()),
                model_id: Some("stale-route".into()),
                availability: Some(AvailabilityFilter::Listed),
            },
            vec!["stale-route"],
        ),
        (
            CatalogExportFilter {
                provider_id: Some("OpenRouter".into()),
                ..CatalogExportFilter::default()
            },
            vec![],
        ),
        (
            CatalogExportFilter {
                provider_id: Some("openrouter".into()),
                account_id: Some("00000000-0000-4000-8000-0000000000b2".into()),
                ..CatalogExportFilter::default()
            },
            vec![],
        ),
    ];
    for (filter, expected) in cases {
        let export = export_catalog_snapshot(&snapshot, &request(filter)).unwrap();
        assert_eq!(snapshot, before);
        let json = export.to_json();
        assert_eq!(model_ids(&json), expected);
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["provider_id"], "openrouter");
        assert_eq!(value["account_id"], ACCOUNT_A);
        assert_eq!(value["models"].as_array().unwrap().len(), expected.len());
    }
}

#[test]
fn age_equal_to_the_stale_window_stays_current() {
    let snapshot = snapshot_of(vec![
        descriptor(
            "boundary",
            Some(vec![PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 0,
            }]),
            Some(NOW_UNIX_MS - i64::try_from(STALE_AFTER_MS).unwrap()),
            Some(ReasoningOptions {
                offered: Vec::new(),
                default: None,
            }),
        ),
        descriptor("just-stale", None, Some(NOW_UNIX_MS - 300_001), None),
    ]);
    let before = snapshot.clone();
    let export =
        export_catalog_snapshot(&snapshot, &request(CatalogExportFilter::default())).unwrap();
    assert_eq!(snapshot, before);
    let value: Value = serde_json::from_str(&export.to_json()).unwrap();
    let boundary = model(&value, "boundary");
    assert_eq!(boundary["observation"]["age_ms"]["value"], STALE_AFTER_MS);
    assert_eq!(boundary["observation"]["freshness"], "current");
    assert_eq!(boundary["prices"][0]["status"], "zero");
    assert_eq!(boundary["prices"][0]["pico_usd"], 0);
    assert_eq!(boundary["reasoning"]["status"], "known");
    assert_eq!(boundary["reasoning"]["offered"], serde_json::json!([]));
    assert_eq!(boundary["reasoning"]["default"]["status"], "unknown");
    let stale = model(&value, "just-stale");
    assert_eq!(stale["observation"]["freshness"], "stale");
    assert!(
        stale["prices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|price| { price["status"] == "unknown" && price.get("pico_usd").is_none() })
    );
    let human = export.to_human();
    assert!(human.contains("      (none)"));
    assert!(human.contains("default: unknown"));
    assert!(human.contains("freshness: current"));
    assert!(human.contains("freshness: stale"));
}

#[test]
fn duplicate_price_and_bad_filters_leave_the_snapshot_unchanged() {
    let snapshot = snapshot_of(vec![repeated_prices()]);
    let before = snapshot.clone();
    let error =
        export_catalog_snapshot(&snapshot, &request(CatalogExportFilter::default())).unwrap_err();
    match error {
        CatalogExportError::DuplicatePrice { model, unit } => {
            assert_eq!(model, "repeated");
            assert_eq!(unit, "input_token");
        }
        other => panic!("expected a duplicate input price, got {other:?}"),
    }
    assert_eq!(snapshot, before);

    let hidden = snapshot_of(vec![
        repeated_prices(),
        descriptor(
            "kept",
            Some(vec![PriceQuote {
                unit: PriceUnit::OutputToken,
                pico_usd: 0,
            }]),
            Some(NOW_UNIX_MS),
            None,
        ),
    ]);
    let hidden_before = hidden.clone();
    let hidden_error = export_catalog_snapshot(
        &hidden,
        &request(CatalogExportFilter {
            model_id: Some("kept".into()),
            ..CatalogExportFilter::default()
        }),
    )
    .unwrap_err();
    match hidden_error {
        CatalogExportError::DuplicatePrice { model, unit } => {
            assert_eq!(model, "repeated");
            assert_eq!(unit, "input_token");
        }
        other => panic!("a filtered duplicate price must still fail, got {other:?}"),
    }
    assert_eq!(hidden, hidden_before);

    let stored = parse_catalog_snapshot(SNAPSHOT).unwrap();
    let original = stored.clone();
    for (filter, error_is) in [
        (
            CatalogExportFilter {
                provider_id: Some(String::new()),
                ..CatalogExportFilter::default()
            },
            "empty",
        ),
        (
            CatalogExportFilter {
                account_id: Some("not-a-uuid".into()),
                ..CatalogExportFilter::default()
            },
            "account",
        ),
    ] {
        let error = export_catalog_snapshot(&stored, &request(filter)).unwrap_err();
        match error_is {
            "empty" => assert!(matches!(error, CatalogExportError::EmptyFilter { .. })),
            "account" => assert!(matches!(error, CatalogExportError::Account)),
            _ => unreachable!(),
        }
        assert_eq!(stored, original);
    }
    let mut zero_window = request(CatalogExportFilter::default());
    zero_window.stale_after_ms = 0;
    assert!(matches!(
        export_catalog_snapshot(&stored, &zero_window),
        Err(CatalogExportError::StaleWindow)
    ));
    assert_eq!(stored, original);
    assert!(parse_catalog_snapshot("{").is_err());
    assert!("Listed".parse::<AvailabilityFilter>().is_err());
    assert_eq!(
        "unknown".parse::<AvailabilityFilter>().unwrap(),
        AvailabilityFilter::Unknown
    );
}

#[test]
fn filtered_exports_validate_every_route_against_the_snapshot() {
    let first = descriptor("original", None, None, None);
    let mut foreign = first.clone();
    foreign.route.model_id = ModelId("foreign".into());
    foreign.route.account_id = ProviderAccountId::generate();
    for invalid in [foreign, first.clone()] {
        let snapshot = snapshot_of(vec![first.clone(), invalid]);
        let request = request(CatalogExportFilter {
            model_id: Some("unrelated".into()),
            ..Default::default()
        });
        assert!(matches!(
            export_catalog_snapshot(&snapshot, &request),
            Err(CatalogExportError::InvalidSnapshot(_))
        ));
    }
}
