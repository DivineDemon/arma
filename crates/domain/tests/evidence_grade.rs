//! P17.06: evidence quality grader and comparison matrix. Offline fixtures only.

use arma_domain::{
    Alternative, AlternativeId, ArtifactRef, Confidence, ConfidenceClaim, ConfidenceClaimId,
    DecisionEvidence, DecisionEvidenceId, DecisionId, EVIDENCE_SCORE_SCALE, EvidenceGradeError,
    EvidenceGradeRound, EvidenceKind, EvidenceQualityTier, EvidenceSource, MATRIX_AXES, MatrixAxis,
    MatrixCellInput, Provenance, SchemaVersion, Sha256Digest, UtcTimestamp,
    assess_comparison_matrix, assess_evidence_grades,
};

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn at() -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(1_700_000_000_000)
}

fn artifact() -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([9; 32]),
        byte_length: 64,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at: at(),
        },
    }
}

fn primary(claim: &str) -> DecisionEvidence {
    DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::PrimarySource {
            locator: "crates/domain/src/decision.rs".into(),
            observed_at: at(),
        },
        claim: claim.into(),
    }
}

fn digest(claim: &str) -> DecisionEvidence {
    DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::ArtifactDigest {
            artifact: artifact(),
        },
        claim: claim.into(),
    }
}

fn benchmark(claim: &str, with_artifact: bool) -> DecisionEvidence {
    DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::Benchmark {
            name: "notes-engine".into(),
            artifact: with_artifact.then(artifact),
        },
        claim: claim.into(),
    }
}

fn alternative(name: &str) -> Alternative {
    Alternative {
        id: AlternativeId::generate(),
        name: name.into(),
        summary: format!("{name} summary"),
    }
}

fn cell(
    alternative_id: AlternativeId,
    axis: MatrixAxis,
    evidence_ids: Vec<DecisionEvidenceId>,
    score: u64,
) -> MatrixCellInput {
    MatrixCellInput {
        alternative_id,
        axis,
        evidence_ids,
        score,
    }
}

fn round_fixture() -> (
    Alternative,
    Alternative,
    DecisionEvidence,
    DecisionEvidence,
    DecisionEvidence,
    EvidenceGradeRound,
) {
    let sqlite = alternative("sqlite");
    let postgres = alternative("postgres");
    let strong = digest("Artifact proves SQLite durability path.");
    let weak = primary("Docs describe Postgres HA.");
    let named = benchmark("Named benchmark without bytes.", false);

    let round = EvidenceGradeRound {
        schema_version: SchemaVersion::V1,
        decision_id: DecisionId::generate(),
        evidence: vec![strong.clone(), weak.clone(), named.clone()],
        confidence_claims: vec![ConfidenceClaim {
            id: ConfidenceClaimId::generate(),
            alternative_id: Some(postgres.id),
            confidence: Confidence::High,
            statement: "  Postgres is obviously better.  ".into(),
        }],
        alternatives: vec![sqlite.clone(), postgres.clone()],
        cells: vec![
            cell(
                sqlite.id,
                MatrixAxis::Requirements,
                vec![strong.id],
                900_000,
            ),
            cell(sqlite.id, MatrixAxis::Benchmarks, vec![named.id], 500_000),
            cell(
                sqlite.id,
                MatrixAxis::Reproducibility,
                vec![strong.id],
                800_000,
            ),
            cell(sqlite.id, MatrixAxis::Risk, vec![strong.id], 700_000),
            cell(sqlite.id, MatrixAxis::Complexity, vec![weak.id], 400_000),
            cell(sqlite.id, MatrixAxis::Cost, vec![named.id], 300_000),
            cell(
                postgres.id,
                MatrixAxis::Requirements,
                vec![weak.id],
                850_000,
            ),
            cell(postgres.id, MatrixAxis::Benchmarks, Vec::new(), 950_000),
            cell(
                postgres.id,
                MatrixAxis::Reproducibility,
                vec![weak.id],
                600_000,
            ),
            cell(postgres.id, MatrixAxis::Risk, vec![weak.id], 500_000),
            cell(postgres.id, MatrixAxis::Complexity, vec![weak.id], 450_000),
            cell(postgres.id, MatrixAxis::Cost, vec![weak.id], 200_000),
        ],
    };

    (sqlite, postgres, strong, weak, named, round)
}

#[test]
fn same_inputs_yield_consistent_comparisons() {
    let (_sqlite, _postgres, _strong, _weak, _named, round) = round_fixture();
    let first = assess_evidence_grades(&round).unwrap();
    let second = assess_comparison_matrix(&round).unwrap();

    assert_eq!(first, second);
    assert_eq!(first.schema_version, SchemaVersion::V1);
    assert_eq!(first.cells.len(), MATRIX_AXES.len() * 2);
    assert_eq!(first.ranking.len(), 2);
    assert_eq!(first.ranking[0].rank, 1);
    assert_eq!(first.ranking[1].rank, 2);

    let wire = serde_json::to_value(&first).unwrap();
    for key in PRIVATE_KEYS {
        assert!(wire.get(key).is_none(), "leaked {key}");
    }
}

#[test]
fn evidence_quality_is_ranked() {
    let (_sqlite, _postgres, strong, weak, named, round) = round_fixture();
    let report = assess_evidence_grades(&round).unwrap();

    assert_eq!(report.ranked_evidence.len(), 3);
    assert_eq!(report.ranked_evidence[0].id, strong.id);
    assert_eq!(
        report.ranked_evidence[0].tier,
        EvidenceQualityTier::ArtifactDigest
    );
    assert_eq!(
        report.ranked_evidence[0].quality_score,
        EvidenceQualityTier::ArtifactDigest.score()
    );
    assert!(report.ranked_evidence[0].quality_score > report.ranked_evidence[1].quality_score);
    assert!(report.ranked_evidence[1].quality_score > report.ranked_evidence[2].quality_score);
    assert_eq!(report.ranked_evidence[1].id, weak.id);
    assert_eq!(report.ranked_evidence[2].id, named.id);
    assert_eq!(
        report.ranked_evidence[2].tier,
        EvidenceQualityTier::BenchmarkNamed
    );

    let with_artifact = benchmark("Bench with artifact.", true);
    let mut richer = round.clone();
    richer.evidence.push(with_artifact.clone());
    let ranked = assess_evidence_grades(&richer).unwrap().ranked_evidence;
    assert_eq!(ranked[0].id, with_artifact.id);
    assert_eq!(ranked[0].tier, EvidenceQualityTier::BenchmarkWithArtifact);
    assert_eq!(ranked[0].quality_score, EVIDENCE_SCORE_SCALE);
}

#[test]
fn confidence_is_not_mistaken_for_proof() {
    let (sqlite, postgres, _strong, _weak, _named, mut round) = round_fixture();
    round.cells = vec![cell(
        postgres.id,
        MatrixAxis::Requirements,
        Vec::new(),
        EVIDENCE_SCORE_SCALE,
    )];
    // Leave sqlite with no cells so both rely on confidence or empty evidence.
    round.alternatives = vec![postgres.clone(), sqlite.clone()];
    round.confidence_claims = vec![ConfidenceClaim {
        id: ConfidenceClaimId::generate(),
        alternative_id: Some(postgres.id),
        confidence: Confidence::High,
        statement: "High confidence without sources.".into(),
    }];

    let report = assess_evidence_grades(&round).unwrap();
    assert_eq!(report.confidence_claims.len(), 1);
    assert!(!report.confidence_claims[0].admits_as_proof);
    assert_eq!(
        report.confidence_claims[0].tier,
        EvidenceQualityTier::ConfidenceOnly
    );
    assert_eq!(report.confidence_claims[0].quality_score, 0);
    assert_eq!(report.confidence_claims[0].confidence, Confidence::High);

    let postgres_requirements = report
        .cells
        .iter()
        .find(|cell| cell.alternative_id == postgres.id && cell.axis == MatrixAxis::Requirements)
        .unwrap();
    assert!(!postgres_requirements.supports_comparison);
    assert_eq!(postgres_requirements.declared_score, EVIDENCE_SCORE_SCALE);
    assert_eq!(postgres_requirements.effective_score, 0);
}

#[test]
fn matrix_caps_effective_score_by_evidence_quality() {
    let (sqlite, _postgres, strong, _weak, _named, round) = round_fixture();
    let report = assess_evidence_grades(&round).unwrap();
    let requirements = report
        .cells
        .iter()
        .find(|cell| cell.alternative_id == sqlite.id && cell.axis == MatrixAxis::Requirements)
        .unwrap();

    assert!(requirements.supports_comparison);
    assert_eq!(requirements.declared_score, 900_000);
    assert_eq!(
        requirements.evidence_quality,
        EvidenceQualityTier::ArtifactDigest.score()
    );
    assert_eq!(
        requirements.effective_score,
        900_000.min(EvidenceQualityTier::ArtifactDigest.score())
    );
    assert_eq!(requirements.evidence_ids, vec![strong.id]);
}

#[test]
fn unsupported_cells_and_validation_errors() {
    let (_sqlite, postgres, _strong, _weak, _named, mut round) = round_fixture();

    let empty = round
        .cells
        .iter()
        .find(|cell| cell.alternative_id == postgres.id && cell.axis == MatrixAxis::Benchmarks)
        .unwrap();
    assert!(empty.evidence_ids.is_empty());
    let report = assess_evidence_grades(&round).unwrap();
    let unsupported = report
        .cells
        .iter()
        .find(|cell| cell.alternative_id == postgres.id && cell.axis == MatrixAxis::Benchmarks)
        .unwrap();
    assert!(!unsupported.supports_comparison);
    assert_eq!(unsupported.effective_score, 0);

    round.cells[0].score = EVIDENCE_SCORE_SCALE + 1;
    assert!(matches!(
        assess_evidence_grades(&round),
        Err(EvidenceGradeError::ScoreOutOfRange { .. })
    ));

    let (_sqlite, _postgres, strong, _weak, _named, mut round) = round_fixture();
    round.cells[0].evidence_ids.push(strong.id);
    assert!(matches!(
        assess_evidence_grades(&round),
        Err(EvidenceGradeError::DuplicateCellEvidence { .. })
    ));

    let (sqlite, _postgres, strong, _weak, _named, mut round) = round_fixture();
    round.cells.push(cell(
        sqlite.id,
        MatrixAxis::Requirements,
        vec![strong.id],
        1,
    ));
    assert!(matches!(
        assess_evidence_grades(&round),
        Err(EvidenceGradeError::DuplicateCell { .. })
    ));

    let mut value = serde_json::to_value(&round_fixture().5).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), serde_json::json!("secret"));
    assert!(serde_json::from_value::<EvidenceGradeRound>(value).is_err());
}
