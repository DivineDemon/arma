//! P13.04: logical efforts map onto exact native tokens; no silent substitution.

use std::{collections::BTreeMap, fs, path::Path};

use arma_domain::{ReasoningEffort, ReasoningOptions};
use arma_intelligence::{
    LogicalEffort, NativeReasoningSurface, NormalizedReasoning, ReasoningFamily,
    ReasoningNormalizeError, normalize_labeled, normalize_reasoning,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    surfaces: BTreeMap<String, NativeReasoningSurface>,
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    surface: String,
    requests: Vec<GoldRequest>,
}

#[derive(Debug, Deserialize)]
struct GoldRequest {
    logical: Option<String>,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Expect {
    Exact { native: String },
    Default { native: String },
    NoAdjustable,
    MissingDefault,
    Unsupported { logical: String },
    UnverifiedEffortList { logical: String },
    NotAdjustable { logical: String },
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/reasoning/normalize.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn assert_outcome(
    case: &str,
    result: Result<NormalizedReasoning, ReasoningNormalizeError>,
    expect: &Expect,
) {
    match (expect, result) {
        (Expect::Exact { native }, Ok(NormalizedReasoning::Exact { native: got })) => {
            assert_eq!(got.0, *native, "{case}")
        }
        (Expect::Default { native }, Ok(NormalizedReasoning::Default { native: got })) => {
            assert_eq!(got.0, *native, "{case}")
        }
        (Expect::NoAdjustable, Ok(NormalizedReasoning::NoAdjustable)) => {}
        (Expect::MissingDefault, Err(ReasoningNormalizeError::MissingDefault)) => {}
        (
            Expect::Unsupported { logical },
            Err(ReasoningNormalizeError::Unsupported { logical: got, .. }),
        ) => assert_eq!(got.as_str(), logical, "{case}"),
        (
            Expect::UnverifiedEffortList { logical },
            Err(ReasoningNormalizeError::UnverifiedEffortList { logical: got }),
        ) => assert_eq!(got.as_str(), logical, "{case}"),
        (
            Expect::NotAdjustable { logical },
            Err(ReasoningNormalizeError::NotAdjustable { logical: got }),
        ) => assert_eq!(got.as_str(), logical, "{case}"),
        (expect, result) => panic!("{case}: expect {expect:?} got {result:?}"),
    }
}

#[test]
fn gold_mappings_are_exact_across_provider_families() {
    let gold = load();
    assert!(gold.surfaces.contains_key("codex"));
    assert!(gold.surfaces.contains_key("opencode"));
    assert!(gold.surfaces.contains_key("antigravity"));
    assert!(gold.surfaces.contains_key("openrouter_with_list"));

    for case in &gold.cases {
        let surface = gold
            .surfaces
            .get(&case.surface)
            .unwrap_or_else(|| panic!("missing surface {}", case.surface));
        for request in &case.requests {
            let result = normalize_labeled(request.logical.as_deref(), surface);
            assert_outcome(&case.id, result, &request.expect);
        }
    }
}

#[test]
fn never_silently_substitutes_a_nearby_level() {
    let surface = NativeReasoningSurface::from_options(
        ReasoningFamily::Antigravity,
        &ReasoningOptions {
            offered: vec![
                ReasoningEffort("low".into()),
                ReasoningEffort("medium".into()),
                ReasoningEffort("high".into()),
            ],
            default: Some(ReasoningEffort("low".into())),
        },
    );
    // xhigh is not offered; must not become high.
    assert!(matches!(
        normalize_reasoning(Some(LogicalEffort::XHigh), &surface),
        Err(ReasoningNormalizeError::Unsupported {
            logical: LogicalEffort::XHigh,
            ..
        })
    ));
    // OpenCode default is not a substitute for medium.
    let opencode = gold_surface("opencode");
    assert_eq!(
        normalize_reasoning(Some(LogicalEffort::Medium), &opencode).unwrap(),
        NormalizedReasoning::Exact {
            native: ReasoningEffort("medium".into())
        }
    );
}

#[test]
fn openrouter_helpers_respect_supported_parameters() {
    let params = vec![
        "reasoning".into(),
        "include_reasoning".into(),
        "max_tokens".into(),
    ];
    let with_list = NativeReasoningSurface::openrouter(
        &params,
        vec![
            ReasoningEffort("none".into()),
            ReasoningEffort("low".into()),
        ],
    );
    assert!(with_list.adjustable);
    assert_eq!(
        normalize_reasoning(Some(LogicalEffort::None), &with_list).unwrap(),
        NormalizedReasoning::Exact {
            native: ReasoningEffort("none".into())
        }
    );

    let params_only = NativeReasoningSurface::openrouter(&params, Vec::new());
    assert!(!params_only.adjustable);
    assert!(matches!(
        normalize_reasoning(Some(LogicalEffort::Low), &params_only),
        Err(ReasoningNormalizeError::UnverifiedEffortList {
            logical: LogicalEffort::Low
        })
    ));

    let none = NativeReasoningSurface::openrouter(&["temperature".into()], Vec::new());
    assert!(matches!(
        normalize_reasoning(Some(LogicalEffort::Low), &none),
        Err(ReasoningNormalizeError::NotAdjustable {
            logical: LogicalEffort::Low
        })
    ));
    assert_eq!(
        normalize_reasoning(
            None,
            &NativeReasoningSurface::no_adjustable(ReasoningFamily::Codex)
        )
        .unwrap(),
        NormalizedReasoning::NoAdjustable
    );
}

#[test]
fn unknown_logical_labels_fail_closed() {
    let surface = gold_surface("codex");
    assert!(matches!(
        normalize_labeled(Some("turbo"), &surface),
        Err(ReasoningNormalizeError::UnknownLogical { label }) if label == "turbo"
    ));
}

fn gold_surface(name: &str) -> NativeReasoningSurface {
    load().surfaces.get(name).cloned().unwrap()
}
