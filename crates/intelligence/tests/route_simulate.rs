//! P13.13: offline router simulator shows selection reasons and how quota /
//! model-pool changes alter the choice.

use std::{fs, path::Path};

use arma_intelligence::{
    PreferenceDecision, parse_route_sim_scenario, render_route_sim_human, simulate_route,
};

fn scenario_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/route_sim/scenario.json")
        .canonicalize()
        .unwrap()
}

fn load() -> arma_intelligence::RouteSimScenario {
    let text = fs::read_to_string(scenario_path()).unwrap();
    parse_route_sim_scenario(&text).unwrap()
}

#[test]
fn base_selects_free_capable_with_low_effort_and_explains_why() {
    let scenario = load();
    let report = simulate_route(&scenario).unwrap();

    assert_eq!(report.scenario_id, "offline-route-sim");
    assert_eq!(
        report.base.material.selected_candidate.as_deref(),
        Some("free-capable")
    );
    assert_eq!(
        report.base.material.preference_path.as_deref(),
        Some("free_first")
    );
    assert_eq!(report.base.material.logical_effort.as_deref(), Some("low"));
    assert_eq!(report.base.material.native_effort.as_deref(), Some("low"));
    assert!(
        report
            .base
            .material
            .selection_reasons
            .iter()
            .any(|r| r.contains("free-first") || r.contains("free-capable")),
        "reasons must explain free-first selection: {:?}",
        report.base.material.selection_reasons
    );
    assert!(
        report
            .base
            .rejections
            .iter()
            .any(|r| r.candidate_id == "weak-free"),
        "weak free below floor must be rejected"
    );

    match &report.base.preference {
        PreferenceDecision::Selected { path, score, .. } => {
            assert_eq!(path.as_str(), "free_first");
            assert_eq!(score.candidate_id, "free-capable");
        }
        PreferenceDecision::NoneAvailable { reasons } => {
            panic!("expected a selection, got none: {reasons:?}");
        }
    }
}

#[test]
fn variants_show_selection_changes_when_quota_or_pool_changes() {
    let report = simulate_route(&load()).unwrap();
    assert_eq!(report.variants.len(), 3);
    assert_eq!(report.diffs.len(), 3);

    let tight = report
        .diffs
        .iter()
        .find(|d| d.variant_id == "quota-tight")
        .unwrap();
    assert!(tight.selection_changed);
    assert_eq!(tight.base_selected.as_deref(), Some("free-capable"));
    // Free removed and remaining spend 500 < paid 1000 ⇒ no affordable paid.
    assert_eq!(tight.variant_selected, None);
    assert!(
        tight
            .notes
            .iter()
            .any(|n| n.contains("remaining spend") || n.contains("pool removed"))
    );

    let unavailable = report
        .variants
        .iter()
        .find(|r| r.run_id == "free-unavailable")
        .unwrap();
    assert!(
        unavailable
            .rejections
            .iter()
            .any(|r| r.candidate_id == "free-capable")
    );
    assert_eq!(
        unavailable.material.selected_candidate.as_deref(),
        Some("paid-stronger"),
        "when free account is unavailable, paid that meets floor should win"
    );

    let pool = report
        .diffs
        .iter()
        .find(|d| d.variant_id == "pool-without-free")
        .unwrap();
    assert!(pool.selection_changed);
    assert_eq!(pool.variant_selected.as_deref(), Some("paid-stronger"));

    let human = render_route_sim_human(&report);
    assert!(human.contains("Route dry-run: offline-route-sim"));
    assert!(human.contains("selected: free-capable"));
    assert!(human.contains("Changes vs base:"));
    assert!(human.contains("quota-tight"));
    assert!(human.contains("selection_changed=true"));
    assert!(!human.to_lowercase().contains("chain of thought"));
}

#[test]
fn parse_rejects_bad_schema_and_unknown_variant_removals() {
    let err = parse_route_sim_scenario(r#"{"schema_version":9,"id":"x"}"#).unwrap_err();
    assert!(matches!(
        err,
        arma_intelligence::RouteSimError::Codec
            | arma_intelligence::RouteSimError::UnsupportedSchema { .. }
    ));
    // Codec first because required fields are missing; explicit schema check:
    let mut scenario = load();
    scenario.schema_version = 99;
    assert!(matches!(
        simulate_route(&scenario),
        Err(arma_intelligence::RouteSimError::UnsupportedSchema { found: 99 })
    ));

    scenario = load();
    scenario.variants[0].remove_candidates = vec!["does-not-exist".into()];
    assert!(matches!(
        simulate_route(&scenario),
        Err(arma_intelligence::RouteSimError::UnknownCandidate { .. })
    ));
}
