//! P13.08: deadline-aware scheduling flags infeasible routes, prefers faster
//! quality-adequate routes, and estimates parallel throughput without waiving
//! correctness.

use std::{fs, path::Path};

use arma_domain::Confidence;
use arma_intelligence::{
    EstimateKind, EtaEstimate, ParallelismHint, QualityFloor, RiskLevel, ScheduleAssumption,
    ScheduleCandidate, ScheduleDecision, SchedulePolicy, estimate_parallel_throughput,
    schedule_for_deadline,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldRoute {
    candidate_id: String,
    risk_capability: RiskLevel,
    estimated_latency_ms: u64,
}

#[derive(Debug, Deserialize)]
struct GoldParallel {
    units: u32,
    concurrency: u32,
    unit_ms: u64,
}

#[derive(Debug, Deserialize)]
struct GoldFile {
    deadline_remaining_ms: u64,
    quality_floor: RiskLevel,
    routes: Vec<GoldRoute>,
    parallel: GoldParallel,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/deadline_schedule/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn candidates(gold: &GoldFile) -> Vec<ScheduleCandidate> {
    gold.routes
        .iter()
        .map(|route| ScheduleCandidate {
            candidate_id: route.candidate_id.clone(),
            risk_capability: route.risk_capability,
            eta: None,
            estimated_latency_ms: Some(route.estimated_latency_ms),
        })
        .collect()
}

#[test]
fn deadline_infeasible_flagged_and_faster_eligible_selected() {
    let gold = load();
    let policy = SchedulePolicy::with_deadline(
        QualityFloor {
            min_risk: gold.quality_floor,
        },
        gold.deadline_remaining_ms,
    );
    let decision = schedule_for_deadline(&policy, &candidates(&gold));
    match decision {
        ScheduleDecision::Selected {
            candidate_id,
            estimated_ms,
            assumption,
            flagged_infeasible,
            reasons,
        } => {
            assert_eq!(candidate_id, "fast-adequate");
            assert_eq!(estimated_ms, 12_000);
            assert_eq!(assumption, ScheduleAssumption::MeasuredLatency);
            assert_eq!(flagged_infeasible.len(), 1);
            assert_eq!(flagged_infeasible[0].candidate_id, "slow-adequate");
            assert_eq!(flagged_infeasible[0].estimated_ms, 45_000);
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("flagged slow-adequate")),
                "{reasons:?}"
            );
            // Faster weak route never selected despite beating the deadline.
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("rejected faster-weak")),
                "{reasons:?}"
            );
        }
        other => panic!("expected selection of fast-adequate, got {other:?}"),
    }
}

#[test]
fn none_feasible_reports_estimate_and_assumption() {
    let gold = load();
    let policy = SchedulePolicy::with_deadline(
        QualityFloor {
            min_risk: gold.quality_floor,
        },
        8_000, // tighter than every quality-adequate measured latency
    );
    let decision = schedule_for_deadline(&policy, &candidates(&gold));
    match decision {
        ScheduleDecision::NoneFeasible {
            flagged_infeasible,
            best_estimate,
            reasons,
        } => {
            assert!(flagged_infeasible.len() >= 2);
            assert!(
                flagged_infeasible
                    .iter()
                    .any(|flag| flag.candidate_id == "fast-adequate")
            );
            assert!(
                flagged_infeasible
                    .iter()
                    .any(|flag| flag.candidate_id == "slow-adequate")
            );
            let best = best_estimate.expect("best estimate reported");
            assert_eq!(best.candidate_id, "fast-adequate");
            assert_eq!(best.estimated_ms, Some(12_000));
            assert_eq!(best.assumption, ScheduleAssumption::MeasuredLatency);
            assert!(
                reasons
                    .iter()
                    .any(|reason| reason.contains("reporting best estimate")),
                "{reasons:?}"
            );
            assert!(
                !flagged_infeasible
                    .iter()
                    .any(|flag| flag.candidate_id == "faster-weak")
            );
        }
        other => panic!("expected NoneFeasible with estimate report, got {other:?}"),
    }
}

#[test]
fn eta_high_bound_used_for_conservative_deadline_check() {
    let policy = SchedulePolicy::with_deadline(
        QualityFloor {
            min_risk: RiskLevel::Low,
        },
        20_000,
    );
    let provisional = EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(15_000),
        low_ms: Some(10_000),
        high_ms: Some(25_000),
        confidence: Confidence::Medium,
        comparable_count: 4,
        widened_match: false,
        unknown_reason: None,
        latency_unmeasured: false,
        revised_from_observation: false,
    };
    let slow = ScheduleCandidate {
        candidate_id: "eta-high-over".into(),
        risk_capability: RiskLevel::Low,
        eta: Some(provisional),
        estimated_latency_ms: Some(15_000),
    };
    let fast = ScheduleCandidate {
        candidate_id: "measured-fast".into(),
        risk_capability: RiskLevel::Low,
        eta: None,
        estimated_latency_ms: Some(9_000),
    };
    let decision = schedule_for_deadline(&policy, &[slow, fast]);
    match decision {
        ScheduleDecision::Selected {
            candidate_id,
            flagged_infeasible,
            ..
        } => {
            assert_eq!(candidate_id, "measured-fast");
            assert_eq!(flagged_infeasible.len(), 1);
            assert_eq!(flagged_infeasible[0].candidate_id, "eta-high-over");
            assert_eq!(flagged_infeasible[0].estimated_ms, 25_000);
            assert_eq!(
                flagged_infeasible[0].assumption,
                ScheduleAssumption::EtaHighBound
            );
        }
        other => panic!("expected measured-fast selected, got {other:?}"),
    }
}

#[test]
fn parallel_throughput_scales_with_concurrency_without_overclaiming_serial_work() {
    let gold = load();
    let parallel = estimate_parallel_throughput(
        ParallelismHint::Parallel,
        gold.parallel.units,
        gold.parallel.concurrency,
        gold.parallel.unit_ms,
    );
    assert_eq!(parallel.effective_concurrency, 4);
    assert_eq!(parallel.wall_ms, 20_000); // 8 units / 4 = 2 waves × 10s
    assert_eq!(
        parallel.units_per_hour_millionths,
        u64::from(gold.parallel.units) * 3_600_000 / 20_000
    );

    let serial = estimate_parallel_throughput(
        ParallelismHint::Sequential,
        gold.parallel.units,
        gold.parallel.concurrency,
        gold.parallel.unit_ms,
    );
    assert_eq!(serial.effective_concurrency, 1);
    assert_eq!(serial.wall_ms, 80_000);
    assert!(
        serial
            .reasons
            .iter()
            .any(|reason| reason.contains("forcing effective concurrency 1")),
        "{:?}",
        serial.reasons
    );
}
