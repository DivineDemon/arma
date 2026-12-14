//! P13.12: routing explanation records reconstruct material selection without
//! hidden CoT; encoded size stays bounded via references.

use std::{fs, path::Path};

use arma_domain::{
    Confidence, ProviderAccountId, ReasoningEffort, Role, Sha256Digest, digest_payload,
};
use arma_intelligence::{
    AlternativeRecord, Ambiguity, CandidateRejection, CandidateScore, ClassifyDisposition,
    Complexity, DataSourceKind, DataSourceRef, DecompositionPotential, ExplainInput,
    HardConstraintDenial, MAX_ENCODED_BYTES, MAX_REJECTIONS, MaterialSelection,
    NativeReasoningSurface, NormalizedReasoning, OutcomeLink, PreferenceDecision, PreferencePolicy,
    QualityFloor, ReasoningBudget, ReasoningFamily, ReasoningPolicyRequest, RejectionCause,
    RejectionStage, RiskLevel, RouteEstimate, RoutingObjective, ScheduleAssumption, ScoreCandidate,
    ScoreUncertainty, TaskFeatureVector, TaskProfile, TaskType, Uncertainty,
    alternative_from_score, build_explanation, data_source_from_bytes, decode_explanation,
    encode_explanation, explanation_digest, link_outcome, model_route, outcome_from_digest,
    prefer_route, reconstruct_material_selection, score_candidate, select_reasoning,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    explanation_id: String,
    features: TaskFeatureVector,
    expect_selected: String,
    expect_preference_path: String,
    expect_logical_effort: String,
    expect_native_effort: String,
    expect_rejection_ids: Vec<String>,
    expect_alternative_ids: Vec<String>,
    expect_policy_version: String,
    expect_objective: String,
    cot_forbidden_substrings: Vec<String>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/route_explain/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn score_row(
    id: &str,
    features: TaskFeatureVector,
    risk: RiskLevel,
    free: bool,
    pico: Option<u64>,
) -> ScoreCandidate {
    ScoreCandidate {
        candidate_id: id.into(),
        features,
        risk_capability: risk,
        free,
        known_pico_usd: pico,
        estimated_latency_ms: Some(2_000),
        cache_hit_millionths: Some(500_000),
        switching: false,
        remaining_quota_pico_usd: Some(1_000_000),
    }
}

fn fixture_decision(gold: &GoldFile) -> (PreferenceDecision, Vec<ScoreCandidate>, ScoreCandidate) {
    let features = gold.features.clone();
    let free = score_row(
        "free-capable",
        features.clone(),
        RiskLevel::Elevated,
        true,
        Some(0),
    );
    let paid = score_row(
        "paid-stronger",
        features.clone(),
        RiskLevel::Critical,
        false,
        Some(1_000),
    );
    let weak = score_row("weak-free", features, RiskLevel::Low, true, Some(0));
    let policy = PreferencePolicy {
        quality_floor: QualityFloor {
            min_risk: RiskLevel::Elevated,
        },
        premium_reserve_pico_usd: 250_000,
        remaining_spend_pico_usd: 1_000_000,
        priors: Default::default(),
    };
    // Prefer among free-capable + paid; weak is rejected at preference floor separately.
    let decision = prefer_route(&policy, &[paid.clone(), free.clone()]);
    (decision, vec![paid, weak], free)
}

#[test]
fn audit_reconstructs_material_selection_without_hidden_cot() {
    let gold = load();
    let account = ProviderAccountId::generate();
    let route = model_route("fixture", account, "free-capable-model");
    let (preference, extras, free) = fixture_decision(&gold);

    let PreferenceDecision::Selected {
        path,
        score,
        reasons,
    } = &preference
    else {
        panic!("expected free-first selection");
    };
    assert_eq!(path.as_str(), gold.expect_preference_path);
    assert_eq!(score.candidate_id, gold.expect_selected);

    let surface = NativeReasoningSurface {
        family: ReasoningFamily::Codex,
        adjustable: true,
        offered: ["low", "medium", "high", "xhigh", "max", "ultra"]
            .into_iter()
            .map(|s| ReasoningEffort(s.into()))
            .collect(),
        default: Some(ReasoningEffort("low".into())),
        supported_parameters: Vec::new(),
    };
    // Mechanical/low profile → low effort.
    let profile = TaskProfile {
        task_type: TaskType::Mechanical,
        complexity: Complexity::Trivial,
        risk: RiskLevel::Low,
        uncertainty: Uncertainty::Low,
        ambiguity: Ambiguity::Clear,
        decomposition: DecompositionPotential::Sequential,
        dependencies: Vec::new(),
        confidence: Confidence::High,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    };
    let reasoning = select_reasoning(&ReasoningPolicyRequest {
        profile: &profile,
        role: Role::Executor,
        surface: &surface,
        budget: ReasoningBudget::default(),
        current: None,
        escalate: false,
    })
    .expect("reasoning");
    assert_eq!(reasoning.logical.as_str(), gold.expect_logical_effort);
    match &reasoning.normalized {
        NormalizedReasoning::Exact { native } | NormalizedReasoning::Default { native } => {
            assert_eq!(native.0, gold.expect_native_effort);
        }
        NormalizedReasoning::NoAdjustable => panic!("expected adjustable native effort"),
    }

    let rejections = vec![
        CandidateRejection {
            candidate_id: "paid-blocked".into(),
            stage: RejectionStage::HardConstraint,
            cause: RejectionCause::from_hard(&HardConstraintDenial::Spend {
                detail: "free-only policy rejects payable or unknown-price routes".into(),
            }),
        },
        CandidateRejection {
            candidate_id: "weak-free".into(),
            stage: RejectionStage::Preference,
            cause: RejectionCause::PreferenceFloor {
                detail: format!(
                    "risk capability {} below floor {}",
                    RiskLevel::Low.as_str(),
                    RiskLevel::Elevated.as_str()
                ),
            },
        },
    ];
    assert_eq!(
        rejections
            .iter()
            .map(|r| r.candidate_id.as_str())
            .collect::<Vec<_>>(),
        gold.expect_rejection_ids
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );

    let paid_score = score_candidate(&extras[0], &Default::default());
    let alternatives = vec![alternative_from_score(
        &paid_score,
        false,
        Some(1_000),
        "lost to free-first meeting quality floor",
    )];
    assert_eq!(
        alternatives
            .iter()
            .map(|a| a.candidate_id.as_str())
            .collect::<Vec<_>>(),
        gold.expect_alternative_ids
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
    );

    let catalog_bytes = br#"{"revision":"fixture-catalog-v1"}"#;
    let features_bytes = serde_json::to_vec(&gold.features).unwrap();
    let data_sources = vec![
        data_source_from_bytes(DataSourceKind::CatalogSnapshot, catalog_bytes),
        data_source_from_bytes(DataSourceKind::TaskFeatures, &features_bytes),
        DataSourceRef {
            kind: DataSourceKind::PreferencePolicy,
            reference: "preference/v1".into(),
        },
        DataSourceRef {
            kind: DataSourceKind::ScorePriors,
            reference: "score-priors/default".into(),
        },
    ];

    let mut input = ExplainInput::new(
        gold.explanation_id.clone(),
        RoutingObjective::CostEfficientAmongFeasible,
        QualityFloor {
            min_risk: RiskLevel::Elevated,
        },
    );
    input.rejections = rejections;
    input.selected_route = Some(route);
    input.preference = Some(preference.clone());
    input.reasoning = Some(reasoning);
    input.estimate = Some(RouteEstimate {
        candidate_id: free.candidate_id.clone(),
        estimated_ms: Some(2_000),
        assumption: ScheduleAssumption::MeasuredLatency,
        meets_quality_floor: true,
    });
    input.score = Some(score.clone());
    input.alternatives = alternatives;
    input.data_sources = data_sources;

    let explanation = build_explanation(input).expect("build explanation");
    assert_eq!(explanation.policy_version, gold.expect_policy_version);
    assert_eq!(explanation.objective.as_str(), gold.expect_objective);
    assert_eq!(
        explanation.selected.as_ref().unwrap().candidate_id,
        gold.expect_selected
    );
    assert_eq!(
        explanation
            .selected
            .as_ref()
            .unwrap()
            .preference_path
            .unwrap()
            .as_str(),
        gold.expect_preference_path
    );
    assert_eq!(
        explanation
            .selected
            .as_ref()
            .unwrap()
            .logical_effort
            .unwrap()
            .as_str(),
        gold.expect_logical_effort
    );
    assert_eq!(
        explanation
            .selected
            .as_ref()
            .unwrap()
            .native_effort
            .as_deref(),
        Some(gold.expect_native_effort.as_str())
    );

    let encoded = encode_explanation(&explanation).unwrap();
    assert!(
        encoded.len() <= MAX_ENCODED_BYTES,
        "encoded explanation must stay bounded ({} bytes)",
        encoded.len()
    );
    let text = String::from_utf8(encoded.clone()).unwrap();
    for needle in &gold.cot_forbidden_substrings {
        assert!(
            !text.to_lowercase().contains(&needle.to_lowercase()),
            "explanation must not embed CoT fragment `{needle}`"
        );
    }
    // Data sources are references, not raw catalog/feature bodies.
    assert!(!text.contains("fixture-catalog-v1"));
    assert!(!text.contains("\"category\":\"mechanical\""));

    let round_trip = decode_explanation(&encoded).unwrap();
    assert_eq!(round_trip, explanation);

    let material = reconstruct_material_selection(&explanation);
    assert_material(&material, &gold);

    let outcome_digest = digest_payload(b"turn-outcome-fixture");
    let linked = link_outcome(explanation, outcome_from_digest(outcome_digest)).unwrap();
    let material_linked = reconstruct_material_selection(&linked);
    assert!(
        material_linked
            .outcome_link
            .as_ref()
            .unwrap()
            .starts_with("artifact:"),
        "outcome link must be a digest reference"
    );
    assert_eq!(
        material_linked.selected_candidate.as_deref(),
        Some(gold.expect_selected.as_str())
    );
    let _ = reasons; // preference reasons are clipped into the selected record
}

fn assert_material(material: &MaterialSelection, gold: &GoldFile) {
    assert_eq!(material.explanation_id, gold.explanation_id);
    assert_eq!(material.policy_version, gold.expect_policy_version);
    assert_eq!(material.objective, gold.expect_objective);
    assert_eq!(
        material.selected_candidate.as_deref(),
        Some(gold.expect_selected.as_str())
    );
    assert_eq!(
        material.preference_path.as_deref(),
        Some(gold.expect_preference_path.as_str())
    );
    assert_eq!(
        material.logical_effort.as_deref(),
        Some(gold.expect_logical_effort.as_str())
    );
    assert_eq!(
        material.native_effort.as_deref(),
        Some(gold.expect_native_effort.as_str())
    );
    assert_eq!(material.estimate_ms, Some(2_000));
    assert_eq!(
        material.estimate_assumption.as_deref(),
        Some("measured_latency")
    );
    assert_eq!(material.rejection_count, gold.expect_rejection_ids.len());
    for id in &gold.expect_rejection_ids {
        assert!(
            material
                .rejection_labels
                .iter()
                .any(|label| label.starts_with(id)),
            "missing rejection label for {id}"
        );
    }
    assert_eq!(material.alternative_ids, gold.expect_alternative_ids);
    assert!(!material.data_source_refs.is_empty());
    assert!(
        material
            .data_source_refs
            .iter()
            .any(|r| r.starts_with("catalog_snapshot:")),
        "catalog must appear as a digest reference"
    );
    assert!(!material.selection_reasons.is_empty());
}

#[test]
fn oversized_rejection_list_fails_closed() {
    let mut input = ExplainInput::new(
        "too-many",
        RoutingObjective::CostEfficientAmongFeasible,
        QualityFloor {
            min_risk: RiskLevel::Low,
        },
    );
    input.rejections = (0..=MAX_REJECTIONS)
        .map(|i| CandidateRejection {
            candidate_id: format!("c{i}"),
            stage: RejectionStage::Eligibility,
            cause: RejectionCause::QuotaExhausted,
        })
        .collect();
    assert!(build_explanation(input).is_err());
}

#[test]
fn decode_rejects_unsupported_schema_and_empty_id() {
    let mut record = build_explanation(ExplainInput::new(
        "ok",
        RoutingObjective::CostEfficientAmongFeasible,
        QualityFloor {
            min_risk: RiskLevel::Low,
        },
    ))
    .unwrap();
    record.schema_version = 99;
    let bytes = serde_json::to_vec(&record).unwrap();
    assert!(decode_explanation(&bytes).is_err());

    record.schema_version = 1;
    record.explanation_id.clear();
    let bytes = serde_json::to_vec(&record).unwrap();
    assert!(decode_explanation(&bytes).is_err());
}

#[test]
fn explanation_digest_is_stable_for_identical_records() {
    let input = ExplainInput::new(
        "digest-stable",
        RoutingObjective::CostEfficientAmongFeasible,
        QualityFloor {
            min_risk: RiskLevel::Low,
        },
    );
    let a = build_explanation(input.clone()).unwrap();
    let b = build_explanation(input).unwrap();
    assert_eq!(
        explanation_digest(&a).unwrap(),
        explanation_digest(&b).unwrap()
    );
    let mut other = a.clone();
    other.outcome_link = Some(OutcomeLink::TurnRef {
        turn_id: "turn-1".into(),
    });
    assert_ne!(
        explanation_digest(&a).unwrap(),
        explanation_digest(&other).unwrap()
    );
}

#[test]
fn score_only_selection_still_reconstructs() {
    let score = CandidateScore {
        candidate_id: "solo".into(),
        success_millionths: 700_000,
        expected_tokens: 1_000,
        expected_rework_millionths: 100_000,
        expected_time_ms: 5_000,
        quota_opportunity_cost_pico_usd: 0,
        switching_cache_overhead_ms: 0,
        utility: 42,
        uncertainty: ScoreUncertainty::Low,
        reasons: vec!["sole eligible survivor".into()],
    };
    let mut input = ExplainInput::new(
        "score-only",
        RoutingObjective::CostEfficientAmongFeasible,
        QualityFloor {
            min_risk: RiskLevel::Low,
        },
    );
    input.score = Some(score);
    input.alternatives = vec![AlternativeRecord {
        candidate_id: "runner-up".into(),
        free: true,
        known_pico_usd: Some(0),
        utility: Some(10),
        expected_time_ms: Some(8_000),
        note: "lower utility".into(),
    }];
    let explanation = build_explanation(input).unwrap();
    let material = reconstruct_material_selection(&explanation);
    assert_eq!(material.selected_candidate.as_deref(), Some("solo"));
    assert_eq!(material.alternative_ids, vec!["runner-up".to_string()]);
    assert_eq!(material.estimate_ms, Some(5_000));
    let _digest: Sha256Digest = explanation_digest(&explanation).unwrap();
}
