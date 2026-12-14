//! P13.06: deterministic candidate scores, tie-breaking, and recorded uncertainty.

use std::{fs, path::Path};

use arma_intelligence::{
    CandidateScore, RiskLevel, ScoreCandidate, ScorePriors, ScoreUncertainty, TaskFeatureVector,
    rank_candidates, score_candidate, select_best_candidate,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    features: TaskFeatureVector,
    candidates: Vec<GoldCandidate>,
    expect_order_prefix: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GoldCandidate {
    candidate_id: String,
    risk_capability: RiskLevel,
    free: bool,
    known_pico_usd: Option<u64>,
    estimated_latency_ms: Option<u64>,
    cache_hit_millionths: Option<u64>,
    switching: bool,
    remaining_quota_pico_usd: Option<u64>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/score/candidates.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn candidates(gold: &GoldFile) -> Vec<ScoreCandidate> {
    gold.candidates
        .iter()
        .map(|item| ScoreCandidate {
            candidate_id: item.candidate_id.clone(),
            features: gold.features.clone(),
            risk_capability: item.risk_capability,
            free: item.free,
            known_pico_usd: item.known_pico_usd,
            estimated_latency_ms: item.estimated_latency_ms,
            cache_hit_millionths: item.cache_hit_millionths,
            switching: item.switching,
            remaining_quota_pico_usd: item.remaining_quota_pico_usd,
        })
        .collect()
}

#[test]
fn gold_ranking_is_deterministic_and_records_uncertainty() {
    let gold = load();
    let priors = ScorePriors::default();
    let first = rank_candidates(&candidates(&gold), &priors);
    let second = rank_candidates(&candidates(&gold), &priors);
    assert_eq!(first, second, "ranking must be reproducible");

    let ids: Vec<&str> = first
        .iter()
        .map(|score| score.candidate_id.as_str())
        .collect();
    assert_eq!(
        &ids[..gold.expect_order_prefix.len()],
        gold.expect_order_prefix
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
    );

    let weak = first
        .iter()
        .find(|score| score.candidate_id == "free-weak")
        .unwrap();
    assert!(
        weak.success_millionths < first[0].success_millionths,
        "weak risk capability must score lower success"
    );
    assert!(
        weak.switching_cache_overhead_ms > first[0].switching_cache_overhead_ms,
        "switching cold cache must add overhead"
    );

    for score in &first {
        assert!(
            !score.reasons.is_empty(),
            "{} needs reasons",
            score.candidate_id
        );
        assert!(matches!(
            score.uncertainty,
            ScoreUncertainty::Low | ScoreUncertainty::Moderate | ScoreUncertainty::High
        ));
    }
}

#[test]
fn tie_break_uses_candidate_id_when_scores_match() {
    let gold = load();
    let priors = ScorePriors::default();
    let ranked = rank_candidates(&candidates(&gold), &priors);
    let alpha = ranked
        .iter()
        .find(|score| score.candidate_id == "alpha-tie")
        .unwrap();
    let beta = ranked
        .iter()
        .find(|score| score.candidate_id == "beta-tie")
        .unwrap();
    assert_eq!(alpha.utility, beta.utility);
    assert_eq!(alpha.success_millionths, beta.success_millionths);
    assert_eq!(alpha.expected_time_ms, beta.expected_time_ms);
    assert!(
        alpha.rank_key() > beta.rank_key(),
        "alpha-tie must sort before beta-tie via id"
    );
    let alpha_pos = ranked
        .iter()
        .position(|score| score.candidate_id == "alpha-tie")
        .unwrap();
    let beta_pos = ranked
        .iter()
        .position(|score| score.candidate_id == "beta-tie")
        .unwrap();
    assert!(alpha_pos < beta_pos);
}

#[test]
fn missing_optionals_raise_uncertainty_and_use_conservative_priors() {
    let mut features = load().features;
    features.estimated_tokens = None;
    features.expected_rework = None;
    features.context = None;
    features.tools = None;
    let candidate = ScoreCandidate {
        candidate_id: "sparse".into(),
        features,
        risk_capability: RiskLevel::High,
        free: false,
        known_pico_usd: None,
        estimated_latency_ms: None,
        cache_hit_millionths: None,
        switching: false,
        remaining_quota_pico_usd: None,
    };
    let score = score_candidate(&candidate, &ScorePriors::default());
    assert_eq!(score.uncertainty, ScoreUncertainty::High);
    assert!(score.expected_tokens > 0);
    assert!(score.expected_time_ms > 0);
    assert_eq!(score.quota_opportunity_cost_pico_usd, 10_000_000);
    assert!(
        score
            .reasons
            .iter()
            .any(|reason| reason.contains("conservative prior"))
    );
}

#[test]
fn select_best_prefers_adequate_free_route_over_weak_free() {
    let gold = load();
    let best = select_best_candidate(&candidates(&gold), &ScorePriors::default()).unwrap();
    assert_eq!(best.candidate_id, "free-strong");
    assert!(best.utility > 0 || best.success_millionths > 500_000);
}

#[test]
fn rank_keys_are_totally_ordered_for_fixture_set() {
    let scored = rank_candidates(&candidates(&load()), &ScorePriors::default());
    for window in scored.windows(2) {
        assert!(
            window[0].rank_key() >= window[1].rank_key(),
            "{} should rank at or above {}",
            window[0].candidate_id,
            window[1].candidate_id
        );
        if window[0].candidate_id != window[1].candidate_id {
            assert_ne!(window[0].rank_key(), window[1].rank_key());
        }
    }
    let _: &CandidateScore = &scored[0];
}
