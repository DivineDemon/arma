//! P13.07: free-first preference keeps a premium reserve and never waives the
//! quality floor for price.

use std::{fs, path::Path};

use arma_intelligence::{
    PreferenceDecision, PreferencePath, PreferencePolicy, QualityFloor, RiskLevel, ScoreCandidate,
    TaskFeatureVector, prefer_route,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    low_risk_features: TaskFeatureVector,
    high_risk_features: TaskFeatureVector,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/preference/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn candidate(
    id: &str,
    features: TaskFeatureVector,
    risk_capability: RiskLevel,
    free: bool,
    pico: Option<u64>,
) -> ScoreCandidate {
    ScoreCandidate {
        candidate_id: id.into(),
        features,
        risk_capability,
        free,
        known_pico_usd: pico,
        estimated_latency_ms: Some(2_000),
        cache_hit_millionths: Some(500_000),
        switching: false,
        remaining_quota_pico_usd: Some(1_000_000),
    }
}

#[test]
fn capable_free_model_wins_low_risk_task() {
    let gold = load();
    let policy = PreferencePolicy {
        quality_floor: QualityFloor {
            min_risk: RiskLevel::Low,
        },
        premium_reserve_pico_usd: 250_000,
        remaining_spend_pico_usd: 1_000_000,
        priors: Default::default(),
    };
    let free = candidate(
        "free-capable",
        gold.low_risk_features.clone(),
        RiskLevel::Elevated,
        true,
        Some(0),
    );
    let paid = candidate(
        "paid-stronger",
        gold.low_risk_features.clone(),
        RiskLevel::Critical,
        false,
        Some(1_000),
    );
    let decision = prefer_route(&policy, &[paid, free]);
    match decision {
        PreferenceDecision::Selected {
            path,
            score,
            reasons,
        } => {
            assert_eq!(path, PreferencePath::FreeFirst);
            assert_eq!(score.candidate_id, "free-capable");
            assert!(
                reasons.iter().any(|reason| reason.contains("free-first")),
                "{reasons:?}"
            );
        }
        other => panic!("expected free-first selection, got {other:?}"),
    }
}

#[test]
fn high_risk_verification_selects_stronger_when_free_misses_floor() {
    let gold = load();
    let policy = PreferencePolicy {
        quality_floor: QualityFloor {
            min_risk: RiskLevel::Critical,
        },
        premium_reserve_pico_usd: 250_000,
        remaining_spend_pico_usd: 1_000_000,
        priors: Default::default(),
    };
    let free_weak = candidate(
        "free-weak",
        gold.high_risk_features.clone(),
        RiskLevel::Low,
        true,
        Some(0),
    );
    let paid_strong = candidate(
        "paid-strong",
        gold.high_risk_features.clone(),
        RiskLevel::Critical,
        false,
        Some(80_000),
    );
    let decision = prefer_route(&policy, &[free_weak, paid_strong]);
    match decision {
        PreferenceDecision::Selected {
            path,
            score,
            reasons,
        } => {
            assert_eq!(path, PreferencePath::DiscretionaryPaid);
            assert_eq!(score.candidate_id, "paid-strong");
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("rejected free-weak")),
                "{reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("discretionary paid")),
                "{reasons:?}"
            );
        }
        other => panic!("expected discretionary paid selection, got {other:?}"),
    }
}

#[test]
fn premium_reserve_used_only_when_discretionary_ceiling_is_too_tight() {
    let gold = load();
    // remaining 1_000_000, reserve 900_000 → discretionary ceiling 100_000.
    let policy = PreferencePolicy {
        quality_floor: QualityFloor {
            min_risk: RiskLevel::Low,
        },
        premium_reserve_pico_usd: 900_000,
        remaining_spend_pico_usd: 1_000_000,
        priors: Default::default(),
    };
    let paid = candidate(
        "paid-only",
        gold.low_risk_features.clone(),
        RiskLevel::High,
        false,
        Some(200_000),
    );
    let expensive = candidate(
        "paid-too-expensive",
        gold.low_risk_features.clone(),
        RiskLevel::High,
        false,
        Some(2_000_000),
    );

    let decision = prefer_route(&policy, std::slice::from_ref(&expensive));
    assert!(matches!(decision, PreferenceDecision::NoneAvailable { .. }));

    // Cost exceeds discretionary ceiling but fits remaining → quality fallback.
    let decision = prefer_route(&policy, &[paid]);
    assert_eq!(decision.selected_id(), Some("paid-only"));
    assert!(matches!(
        decision,
        PreferenceDecision::Selected {
            path: PreferencePath::PremiumQualityFallback,
            ..
        }
    ));

    // Free meeting the floor still wins over any paid path.
    let free = candidate(
        "free-ok",
        gold.low_risk_features.clone(),
        RiskLevel::Low,
        true,
        Some(0),
    );
    let decision = prefer_route(&policy, &[expensive, free]);
    assert_eq!(decision.selected_id(), Some("free-ok"));
    assert!(matches!(
        decision,
        PreferenceDecision::Selected {
            path: PreferencePath::FreeFirst,
            ..
        }
    ));
}

#[test]
fn quality_floor_never_waived_for_cheaper_free_route() {
    let gold = load();
    let policy = PreferencePolicy::with_defaults(
        QualityFloor {
            min_risk: RiskLevel::High,
        },
        500_000,
    );
    let cheap_free = candidate(
        "cheap-free-low",
        gold.high_risk_features.clone(),
        RiskLevel::Low,
        true,
        Some(0),
    );
    let adequate_paid = candidate(
        "adequate-paid",
        gold.high_risk_features.clone(),
        RiskLevel::High,
        false,
        Some(10_000),
    );
    let decision = prefer_route(&policy, &[cheap_free, adequate_paid]);
    assert_eq!(decision.selected_id(), Some("adequate-paid"));
    assert!(matches!(
        decision,
        PreferenceDecision::Selected {
            path: PreferencePath::DiscretionaryPaid,
            ..
        }
    ));
}

#[test]
fn raw_free_flag_with_nonzero_known_cost_is_treated_as_paid() {
    let gold = load();
    let policy = PreferencePolicy {
        quality_floor: QualityFloor {
            min_risk: RiskLevel::Low,
        },
        premium_reserve_pico_usd: 250_000,
        remaining_spend_pico_usd: 1_000_000,
        priors: Default::default(),
    };
    let spoofed = candidate(
        "spoofed-free",
        gold.low_risk_features.clone(),
        RiskLevel::Low,
        true,
        Some(1_000),
    );
    let genuine = candidate(
        "genuine-free",
        gold.low_risk_features.clone(),
        RiskLevel::Low,
        true,
        Some(0),
    );
    let decision = prefer_route(&policy, &[spoofed.clone(), genuine]);
    assert_eq!(decision.selected_id(), Some("genuine-free"));
    assert!(matches!(
        decision,
        PreferenceDecision::Selected {
            path: PreferencePath::FreeFirst,
            ..
        }
    ));

    let decision = prefer_route(&policy, &[spoofed]);
    assert_eq!(decision.selected_id(), Some("spoofed-free"));
    assert!(matches!(
        decision,
        PreferenceDecision::Selected {
            path: PreferencePath::DiscretionaryPaid,
            ..
        }
    ));
}

#[test]
fn raw_free_flag_with_unknown_cost_is_not_usable_as_free() {
    let gold = load();
    let policy = PreferencePolicy::with_defaults(
        QualityFloor {
            min_risk: RiskLevel::Low,
        },
        1_000_000,
    );
    let unknown = candidate(
        "free-unknown-cost",
        gold.low_risk_features,
        RiskLevel::Low,
        true,
        None,
    );
    let decision = prefer_route(&policy, &[unknown]);
    assert!(matches!(decision, PreferenceDecision::NoneAvailable { .. }));
}

#[test]
fn zero_cost_paid_route_is_denied_on_zero_and_nonzero_budget() {
    let gold = load();
    let paid_zero = candidate(
        "paid-zero-spoof",
        gold.low_risk_features,
        RiskLevel::High,
        false,
        Some(0),
    );
    for remaining in [0_u64, 1_000_000] {
        let policy = PreferencePolicy::with_defaults(
            QualityFloor {
                min_risk: RiskLevel::Low,
            },
            remaining,
        );
        let decision = prefer_route(&policy, std::slice::from_ref(&paid_zero));
        assert!(
            matches!(decision, PreferenceDecision::NoneAvailable { .. }),
            "zero-cost paid route must be rejected at remaining={remaining}, got {decision:?}"
        );
    }
}
