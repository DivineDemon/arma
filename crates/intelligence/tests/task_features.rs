//! P13.02: normalized task feature vectors stay valid with missing optionals
//! and expose a stable evaluation schema.

use std::{fs, path::Path};

use arma_domain::Confidence;
use arma_intelligence::{
    ClassifyDisposition, Complexity, ContextFeatures, DecompositionPotential, FeatureCell,
    FeatureVectorError, ParallelismHint, ReworkEstimate, RiskLevel, TASK_FEATURE_COLUMNS,
    TASK_FEATURE_SCHEMA_VERSION, TaskFeatureVector, TaskProfile, TaskType, TokenEstimate,
    ToolFeatures, Uncertainty,
};
use serde_json::json;

fn profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Moderate,
        risk: RiskLevel::Elevated,
        ambiguity: arma_intelligence::Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Parallel,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    }
}

fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/task_features/minimal.json")
        .canonicalize()
        .unwrap()
}

#[test]
fn minimal_fixture_deserializes_with_missing_optionals() {
    let raw = fs::read_to_string(fixture_path()).unwrap();
    let vector: TaskFeatureVector = serde_json::from_str(&raw).unwrap();
    assert_eq!(vector.schema_version, TASK_FEATURE_SCHEMA_VERSION);
    assert_eq!(vector.category, TaskType::Mechanical);
    assert_eq!(vector.complexity, Complexity::Trivial);
    assert_eq!(vector.risk, RiskLevel::Low);
    assert_eq!(vector.uncertainty, Uncertainty::Low);
    assert_eq!(vector.parallelism, ParallelismHint::None);
    assert!(vector.estimated_tokens.is_none());
    assert!(vector.context.is_none());
    assert!(vector.tools.is_none());
    assert!(vector.expected_rework.is_none());
    vector.validate().unwrap();
}

#[test]
fn unknown_fields_fail_closed() {
    let error = serde_json::from_value::<TaskFeatureVector>(json!({
        "schema_version": 1,
        "category": "feature",
        "complexity": "moderate",
        "risk": "low",
        "uncertainty": "low",
        "parallelism": "sequential",
        "extra": true
    }))
    .unwrap_err();
    assert!(error.to_string().contains("extra"), "{error}");
}

#[test]
fn from_profile_fills_required_fields_and_leaves_optionals_absent() {
    let vector = TaskFeatureVector::from_profile(&profile());
    assert_eq!(vector.schema_version, TASK_FEATURE_SCHEMA_VERSION);
    assert_eq!(vector.category, TaskType::Feature);
    assert_eq!(vector.complexity, Complexity::Moderate);
    assert_eq!(vector.risk, RiskLevel::Elevated);
    assert_eq!(vector.uncertainty, Uncertainty::Low);
    assert_eq!(vector.parallelism, ParallelismHint::Parallel);
    assert!(vector.estimated_tokens.is_none());
    assert!(vector.context.is_none());
    assert!(vector.tools.is_none());
    assert!(vector.expected_rework.is_none());
    vector.validate().unwrap();
}

#[test]
fn evaluation_schema_is_stable_and_marks_missing_optionals() {
    assert_eq!(TASK_FEATURE_COLUMNS.len(), 14);
    let sparse = TaskFeatureVector::from_profile(&profile());
    let sparse_row = sparse.evaluation_row();
    assert_eq!(sparse_row.len(), TASK_FEATURE_COLUMNS.len());
    assert_eq!(sparse_row[0], FeatureCell::Number(1));
    assert_eq!(sparse_row[1], FeatureCell::Category("feature"));
    assert_eq!(sparse_row[2], FeatureCell::Category("moderate"));
    assert_eq!(sparse_row[3], FeatureCell::Category("elevated"));
    assert_eq!(sparse_row[4], FeatureCell::Category("low"));
    assert_eq!(sparse_row[5], FeatureCell::Category("parallel"));
    for cell in &sparse_row[6..] {
        assert_eq!(*cell, FeatureCell::Missing);
    }

    let mut full = sparse;
    full.estimated_tokens = Some(TokenEstimate {
        input_tokens: Some(1_200),
        output_tokens: None,
    });
    full.context = Some(ContextFeatures {
        file_count: Some(40),
        total_bytes: Some(12_000),
        dirty_file_count: None,
    });
    full.tools = Some(ToolFeatures {
        available: vec!["builtin/read".into(), "builtin/search".into()],
    });
    full.expected_rework = Some(ReworkEstimate {
        millionths: Some(250_000),
        extra_rounds: Some(1),
    });
    let row = full.evaluation_row();
    assert_eq!(row[6], FeatureCell::Number(1_200));
    assert_eq!(row[7], FeatureCell::Missing);
    assert_eq!(row[8], FeatureCell::Number(40));
    assert_eq!(row[9], FeatureCell::Number(12_000));
    assert_eq!(row[10], FeatureCell::Missing);
    assert_eq!(row[11], FeatureCell::Number(2));
    assert_eq!(row[12], FeatureCell::Number(250_000));
    assert_eq!(row[13], FeatureCell::Number(1));

    let encoded = serde_json::to_value(&full).unwrap();
    let decoded: TaskFeatureVector = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, full);
}

#[test]
fn unsupported_schema_version_is_rejected() {
    let mut vector = TaskFeatureVector::from_profile(&profile());
    vector.schema_version = 99;
    assert_eq!(
        vector.validate(),
        Err(FeatureVectorError::UnsupportedSchemaVersion {
            found: 99,
            supported: TASK_FEATURE_SCHEMA_VERSION
        })
    );
}

#[test]
fn parallelism_maps_from_decomposition() {
    assert_eq!(
        ParallelismHint::from_decomposition(DecompositionPotential::Atomic),
        ParallelismHint::None
    );
    assert_eq!(
        ParallelismHint::from_decomposition(DecompositionPotential::Sequential),
        ParallelismHint::Sequential
    );
    assert_eq!(
        ParallelismHint::from_decomposition(DecompositionPotential::Parallel),
        ParallelismHint::Parallel
    );
    assert_eq!(
        ParallelismHint::from_decomposition(DecompositionPotential::Unclear),
        ParallelismHint::Unclear
    );
}
