//! P12.05: ETA is a provisional range from comparables, queue, and model latency.
//! Unknown when history or the profile cannot support a number. Calibration
//! scores labeled outcomes. Updates follow execution and stay non-guarantees.

use std::{fs, path::Path};

use arma_domain::Confidence;
use arma_intelligence::{
    Ambiguity, CalibrationReport, ClassifyDisposition, CompletedTask, Complexity,
    DecompositionPotential, EstimateKind, EtaEstimate, EtaRequest, ExecutionObservation,
    ModelLatencyStats, PredictedActual, RiskLevel, TaskProfile, TaskType, Uncertainty,
    UnknownReason, calibration_error, estimate_eta, update_eta,
};
use serde::Deserialize;

fn assessed(task_type: TaskType, complexity: Complexity, risk: RiskLevel) -> TaskProfile {
    TaskProfile {
        complexity,
        risk,
        ambiguity: Ambiguity::Clear,
        task_type,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Atomic,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: Vec::new(),
    }
}

fn escalated() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Unassessed,
        risk: RiskLevel::Unassessed,
        ambiguity: Ambiguity::High,
        task_type: TaskType::Unknown,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Unclear,
        confidence: Confidence::Low,
        uncertainty: Uncertainty::High,
        disposition: ClassifyDisposition::Escalate {
            reason: arma_intelligence::ProfileGap::MissingSignals,
        },
        reasons: Vec::new(),
    }
}

fn row(
    duration_ms: u64,
    task_type: TaskType,
    complexity: Complexity,
    risk: RiskLevel,
) -> CompletedTask {
    CompletedTask {
        duration_ms,
        task_type,
        complexity,
        risk,
    }
}

fn history_exact() -> Vec<CompletedTask> {
    (0..5)
        .map(|index| {
            row(
                10_000 + index * 100,
                TaskType::Mechanical,
                Complexity::Trivial,
                RiskLevel::Low,
            )
        })
        .collect()
}

fn request<'a>(
    profile: &'a TaskProfile,
    history: &'a [CompletedTask],
    queue_depth: u32,
    concurrency: u32,
    prior: Option<&'a EtaEstimate>,
) -> EtaRequest<'a> {
    EtaRequest {
        profile,
        history,
        queue_depth,
        concurrency,
        model_latency: ModelLatencyStats {
            median_round_ms: 0,
            sample_count: 4,
        },
        prior,
    }
}

fn mechanical() -> TaskProfile {
    assessed(TaskType::Mechanical, Complexity::Trivial, RiskLevel::Low)
}

#[test]
fn empty_history_is_unknown() {
    let profile = mechanical();
    let estimate = estimate_eta(&request(&profile, &[], 0, 1, None));
    assert!(!estimate.guarantee);
    assert_eq!(estimate.kind, EstimateKind::Unknown);
    assert_eq!(
        estimate.unknown_reason,
        Some(UnknownReason::InsufficientHistory)
    );
    assert!(estimate.point_ms.is_none());
    assert_eq!(estimate.comparable_count, 0);
}

#[test]
fn escalated_profile_is_unknown_even_with_history() {
    let profile = escalated();
    let history = history_exact();
    let estimate = estimate_eta(&request(&profile, &history, 0, 1, None));
    assert!(!estimate.guarantee);
    assert_eq!(estimate.kind, EstimateKind::Unknown);
    assert_eq!(
        estimate.unknown_reason,
        Some(UnknownReason::EscalatedProfile)
    );
    assert!(estimate.point_ms.is_none());
}

#[test]
fn high_uncertainty_on_an_assessed_shape_is_unknown() {
    let mut profile = mechanical();
    profile.uncertainty = Uncertainty::Conflicting;
    let history = history_exact();
    let estimate = estimate_eta(&request(&profile, &history, 0, 1, None));
    assert_eq!(
        estimate.unknown_reason,
        Some(UnknownReason::HighUncertainty)
    );
    assert!(estimate.point_ms.is_none());
}

#[test]
fn zero_concurrency_is_unknown() {
    let profile = mechanical();
    let history = history_exact();
    let estimate = estimate_eta(&request(&profile, &history, 2, 0, None));
    assert_eq!(estimate.unknown_reason, Some(UnknownReason::NoConcurrency));
    assert!(!estimate.guarantee);
}

#[test]
fn dispersed_comparables_are_unknown() {
    let profile = mechanical();
    let history = vec![
        row(
            1_000,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Low,
        ),
        row(
            2_000,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Low,
        ),
        row(
            8_000,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Low,
        ),
    ];
    let estimate = estimate_eta(&request(&profile, &history, 0, 1, None));
    assert_eq!(estimate.unknown_reason, Some(UnknownReason::HighDispersion));
    assert_eq!(estimate.comparable_count, 3);
    assert!(estimate.point_ms.is_none());
}

#[test]
fn exact_comparables_ignore_other_risk_and_add_queue_and_latency() {
    let profile = mechanical();
    let mut history = history_exact();
    history.extend((0..5).map(|_| {
        row(
            90_000,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Elevated,
        )
    }));
    let mut input = request(&profile, &history, 2, 2, None);
    input.model_latency = ModelLatencyStats {
        median_round_ms: 250,
        sample_count: 6,
    };
    let estimate = estimate_eta(&input);
    assert!(!estimate.guarantee);
    assert_eq!(estimate.kind, EstimateKind::Provisional);
    assert!(!estimate.widened_match);
    assert_eq!(estimate.comparable_count, 5);
    assert!(!estimate.latency_unmeasured);
    assert!(!estimate.revised_from_observation);
    // Median exec 10_200. queue_depth == concurrency → one wave. Trivial is one round.
    assert_eq!(estimate.point_ms, Some(10_200 + 10_200 + 250));
    let low = estimate.low_ms.unwrap();
    let high = estimate.high_ms.unwrap();
    let point = estimate.point_ms.unwrap();
    assert!(low <= point && point <= high);
    assert_eq!(estimate.confidence, Confidence::Medium);
}

#[test]
fn widened_match_when_exact_risk_is_scarce() {
    let profile = mechanical();
    let history = vec![
        row(
            10_000,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Low,
        ),
        row(
            10_200,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Low,
        ),
        row(
            11_000,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Elevated,
        ),
        row(
            11_200,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::Elevated,
        ),
        row(
            11_400,
            TaskType::Mechanical,
            Complexity::Trivial,
            RiskLevel::High,
        ),
    ];
    let estimate = estimate_eta(&request(&profile, &history, 0, 1, None));
    assert_eq!(estimate.kind, EstimateKind::Provisional);
    assert!(estimate.widened_match);
    assert_eq!(estimate.comparable_count, 5);
    assert_eq!(estimate.point_ms, Some(11_000));
}

#[test]
fn prior_blends_the_point_without_raising_confidence_or_shrinking_the_range() {
    let profile = mechanical();
    let history = history_exact();
    let fresh = estimate_eta(&request(&profile, &history, 0, 1, None));
    let prior = EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(50_000),
        low_ms: Some(40_000),
        high_ms: Some(60_000),
        confidence: Confidence::High,
        comparable_count: 8,
        widened_match: false,
        unknown_reason: None,
        latency_unmeasured: false,
        revised_from_observation: false,
    };
    let blended = estimate_eta(&request(&profile, &history, 0, 1, Some(&prior)));
    let fresh_point = fresh.point_ms.unwrap();
    let expected = (fresh_point * 3 + 50_000) / 4;
    assert_eq!(blended.point_ms, Some(expected));
    assert!(blended.low_ms.unwrap() <= fresh.low_ms.unwrap());
    assert!(blended.high_ms.unwrap() >= expected);
    assert!(blended.high_ms.unwrap() >= fresh.high_ms.unwrap());
    assert_eq!(blended.confidence, fresh.confidence);
    assert!(!blended.guarantee);
    assert!(!blended.revised_from_observation);
}

#[test]
fn update_from_halfway_revises_remaining_and_stays_a_non_guarantee() {
    let prior = EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(10_000),
        low_ms: Some(8_000),
        high_ms: Some(12_000),
        confidence: Confidence::Medium,
        comparable_count: 5,
        widened_match: false,
        unknown_reason: None,
        latency_unmeasured: false,
        revised_from_observation: false,
    };
    let updated = update_eta(
        &prior,
        &ExecutionObservation {
            elapsed_ms: 5_000,
            remaining_millionths: 500_000,
        },
    );
    assert!(!updated.guarantee);
    assert!(updated.revised_from_observation);
    assert_eq!(updated.kind, EstimateKind::Provisional);
    assert_eq!(updated.point_ms, Some(5_000));
    assert!(updated.low_ms.unwrap() <= 5_000);
    assert!(updated.high_ms.unwrap() >= 5_000);
    assert_eq!(updated.comparable_count, prior.comparable_count);
    assert_ne!(updated.confidence, Confidence::High);
}

#[test]
fn update_does_not_invent_a_rate_from_no_progress_or_unknown_history() {
    let unknown = estimate_eta(&request(&mechanical(), &[], 0, 1, None));
    let still = update_eta(
        &unknown,
        &ExecutionObservation {
            elapsed_ms: 4_000,
            remaining_millionths: 1_000_000,
        },
    );
    assert_eq!(still.kind, EstimateKind::Unknown);
    assert_eq!(
        still.unknown_reason,
        Some(UnknownReason::InsufficientProgress)
    );
    assert!(still.revised_from_observation);
    assert!(!still.guarantee);

    let prior = EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(10_000),
        low_ms: Some(8_000),
        high_ms: Some(12_000),
        confidence: Confidence::High,
        comparable_count: 8,
        widened_match: false,
        unknown_reason: None,
        latency_unmeasured: false,
        revised_from_observation: false,
    };
    let slipped = update_eta(
        &prior,
        &ExecutionObservation {
            elapsed_ms: 15_000,
            remaining_millionths: 1_000_000,
        },
    );
    assert_eq!(slipped.point_ms, Some(25_000));
    assert_eq!(slipped.confidence, Confidence::Medium);
    assert!(!slipped.guarantee);

    let early = update_eta(
        &unknown,
        &ExecutionObservation {
            elapsed_ms: 1_000,
            remaining_millionths: 950_000,
        },
    );
    assert_eq!(early.kind, EstimateKind::Unknown);
}

#[test]
fn finished_observation_is_zero_remaining_and_still_not_a_guarantee() {
    let prior = EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(10_000),
        low_ms: Some(8_000),
        high_ms: Some(12_000),
        confidence: Confidence::Medium,
        comparable_count: 4,
        widened_match: false,
        unknown_reason: None,
        latency_unmeasured: true,
        revised_from_observation: false,
    };
    let done = update_eta(
        &prior,
        &ExecutionObservation {
            elapsed_ms: 9_000,
            remaining_millionths: 0,
        },
    );
    assert_eq!(done.point_ms, Some(0));
    assert_eq!(done.low_ms, Some(0));
    assert_eq!(done.high_ms, Some(0));
    assert!(!done.guarantee);
    assert_eq!(done.kind, EstimateKind::Provisional);
    let json = serde_json::to_string(&done).unwrap();
    assert!(json.contains("\"guarantee\":false"));
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    history: Vec<FixtureRow>,
    cases: Vec<FixtureCase>,
    unknown_cases: Vec<FixtureUnknown>,
}

#[derive(Debug, Deserialize)]
struct FixtureRow {
    id: String,
    duration_ms: u64,
    task_type: TaskType,
    complexity: Complexity,
    risk: RiskLevel,
}

#[derive(Debug, Deserialize)]
struct FixtureCase {
    hold_out: String,
    actual_duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct FixtureUnknown {
    task_type: TaskType,
    complexity: Complexity,
    risk: RiskLevel,
    concurrency: u32,
}

fn fixture() -> FixtureFile {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/eta/calibration.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!("read {}: {error}", path.display());
    });
    serde_json::from_str(&text).unwrap()
}

fn completed(row: &FixtureRow) -> CompletedTask {
    CompletedTask {
        duration_ms: row.duration_ms,
        task_type: row.task_type,
        complexity: row.complexity,
        risk: row.risk,
    }
}

#[test]
fn fixture_calibration_error_is_bounded_and_unknowns_stay_unknown() {
    let fixture = fixture();
    let mut pairs = Vec::new();
    for case in &fixture.cases {
        let held = fixture
            .history
            .iter()
            .find(|row| row.id == case.hold_out)
            .unwrap_or_else(|| panic!("missing {}", case.hold_out));
        let history: Vec<CompletedTask> = fixture
            .history
            .iter()
            .filter(|row| row.id != case.hold_out)
            .map(completed)
            .collect();
        let profile = assessed(held.task_type, held.complexity, held.risk);
        let estimate = estimate_eta(&request(&profile, &history, 0, 1, None));
        assert!(
            !estimate.guarantee,
            "hold-out {} presented a guarantee",
            case.hold_out
        );
        pairs.push(PredictedActual {
            estimate,
            actual_duration_ms: case.actual_duration_ms,
        });
    }
    let report = calibration_error(&pairs);
    assert!(report.provisional_count >= 4, "{report:?}");
    assert_eq!(report.unknown_count, 0, "{report:?}");
    let mape = report.mean_absolute_percentage_error_millionths.unwrap();
    let coverage = report.interval_coverage_millionths.unwrap();
    assert!(
        mape < 150_000,
        "mean absolute percentage error {mape} millionths is too high"
    );
    assert!(
        coverage >= 750_000,
        "interval coverage {coverage} millionths is too low"
    );

    for case in &fixture.unknown_cases {
        let profile = assessed(case.task_type, case.complexity, case.risk);
        let history: Vec<CompletedTask> = fixture.history.iter().map(completed).collect();
        let estimate = estimate_eta(&request(&profile, &history, 0, case.concurrency, None));
        assert_eq!(estimate.kind, EstimateKind::Unknown);
        assert!(estimate.point_ms.is_none());
        assert!(!estimate.guarantee);
    }
}

#[test]
fn calibration_error_counts_unknown_without_scoring_it() {
    let report: CalibrationReport = calibration_error(&[
        PredictedActual {
            estimate: EtaEstimate {
                guarantee: false,
                kind: EstimateKind::Unknown,
                point_ms: None,
                low_ms: None,
                high_ms: None,
                confidence: Confidence::Low,
                comparable_count: 0,
                widened_match: false,
                unknown_reason: Some(UnknownReason::InsufficientHistory),
                latency_unmeasured: true,
                revised_from_observation: false,
            },
            actual_duration_ms: 1_000,
        },
        PredictedActual {
            estimate: EtaEstimate {
                guarantee: false,
                kind: EstimateKind::Provisional,
                point_ms: Some(1_100),
                low_ms: Some(900),
                high_ms: Some(1_300),
                confidence: Confidence::Low,
                comparable_count: 3,
                widened_match: false,
                unknown_reason: None,
                latency_unmeasured: false,
                revised_from_observation: false,
            },
            actual_duration_ms: 1_000,
        },
    ]);
    assert_eq!(report.unknown_count, 1);
    assert_eq!(report.provisional_count, 1);
    assert_eq!(
        report.mean_absolute_percentage_error_millionths,
        Some(100_000)
    );
    assert_eq!(report.interval_coverage_millionths, Some(1_000_000));
}
