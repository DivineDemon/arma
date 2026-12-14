//! P13.09: virtual-clock fault sequence recomputes only at a safe checkpoint
//! and suppresses oscillation via the minimum replan interval.

use std::{fs, path::Path, time::Duration};

use arma_intelligence::{
    ReplanCause, ReplanEngine, ReplanEvent, ReplanPolicy, ReplanVerdict, WorkBoundary,
    drive_replan_sequence,
};
use arma_providers::fake::VirtualClock;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    policy: ReplanPolicy,
    sequence: Vec<ReplanEvent>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/replan/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn clock_ms(clock: &VirtualClock) -> u64 {
    u64::try_from(clock.elapsed().as_millis()).unwrap()
}

#[test]
fn virtual_clock_fault_sequence_recomputes_only_at_safe_checkpoint_without_oscillation() {
    let gold = load();
    let mut engine = ReplanEngine::new(gold.policy);
    let steps = drive_replan_sequence(&mut engine, &gold.sequence);

    assert_eq!(steps.len(), 5, "fault/tick events only; got {steps:?}");

    // 1) Safe + quota → recompute
    assert!(matches!(
        &steps[0].verdict,
        ReplanVerdict::Recompute {
            cause: ReplanCause::QuotaExhaustion,
            at_ms: 0,
            ..
        }
    ));
    assert_eq!(steps[0].boundary, WorkBoundary::SafeCheckpoint);

    // 2) Failure inside cooldown → suppressed (anti-oscillation)
    match &steps[1].verdict {
        ReplanVerdict::Suppressed {
            cause: ReplanCause::Failure,
            next_eligible_at_ms,
            ..
        } => assert_eq!(*next_eligible_at_ms, 5_000),
        other => panic!("expected suppressed failure, got {other:?}"),
    }

    // 3) Catalog change while in flight → deferred (pending)
    assert!(matches!(
        &steps[2].verdict,
        ReplanVerdict::Deferred {
            cause: ReplanCause::CatalogChange,
            ..
        }
    ));
    assert_eq!(steps[2].boundary, WorkBoundary::InFlight);

    // 4) Safe tick after cooldown → recompute pending catalog change
    assert!(matches!(
        &steps[3].verdict,
        ReplanVerdict::Recompute {
            cause: ReplanCause::CatalogChange,
            at_ms: 5_200,
            ..
        }
    ));
    assert_eq!(steps[3].boundary, WorkBoundary::SafeCheckpoint);

    // 5) Price change immediately after → suppressed (not queued)
    assert!(matches!(
        &steps[4].verdict,
        ReplanVerdict::Suppressed {
            cause: ReplanCause::PriceChange,
            ..
        }
    ));

    assert_eq!(engine.replan_count, 2);
    assert!(engine.pending.is_empty());
}

#[test]
fn in_flight_fault_never_recomputes_until_safe_checkpoint() {
    let mut engine = ReplanEngine::with_defaults();
    let mut clock = VirtualClock::default();
    let now = clock_ms(&clock);
    let deferred = engine.observe_fault(
        now,
        WorkBoundary::InFlight,
        ReplanCause::ToolMismatch,
        "required tool missing from route",
    );
    assert!(matches!(
        deferred,
        ReplanVerdict::Deferred {
            cause: ReplanCause::ToolMismatch,
            ..
        }
    ));
    assert_eq!(engine.replan_count, 0);

    clock.advance(Duration::from_millis(10)).unwrap();
    let still = engine.tick(clock_ms(&clock), WorkBoundary::InFlight);
    assert!(matches!(still, ReplanVerdict::Deferred { .. }));
    assert_eq!(engine.replan_count, 0);

    clock.advance(Duration::from_millis(10)).unwrap();
    let recomputed = engine.tick(clock_ms(&clock), WorkBoundary::SafeCheckpoint);
    assert!(matches!(
        recomputed,
        ReplanVerdict::Recompute {
            cause: ReplanCause::ToolMismatch,
            ..
        }
    ));
    assert_eq!(engine.replan_count, 1);
}

#[test]
fn progress_stagnation_fires_after_window_then_respects_checkpoint_and_cooldown() {
    let policy = ReplanPolicy {
        min_interval_ms: 1_000,
        stagnation_elapsed_ms: 30_000,
        stagnation_max_progress_millionths: 100_000,
    };
    let mut engine = ReplanEngine::new(policy);
    let events = [
        ReplanEvent::SetClock { now_ms: 0 },
        ReplanEvent::SetBoundary {
            boundary: WorkBoundary::SafeCheckpoint,
        },
        ReplanEvent::Progress {
            completed_millionths: 10_000,
        },
        ReplanEvent::SetClock { now_ms: 10_000 },
        ReplanEvent::Progress {
            completed_millionths: 10_000,
        },
        ReplanEvent::SetClock { now_ms: 30_000 },
        ReplanEvent::SetBoundary {
            boundary: WorkBoundary::InFlight,
        },
        ReplanEvent::Progress {
            completed_millionths: 10_000,
        },
        ReplanEvent::SetClock { now_ms: 31_000 },
        ReplanEvent::SetBoundary {
            boundary: WorkBoundary::SafeCheckpoint,
        },
        ReplanEvent::Tick,
    ];
    let steps = drive_replan_sequence(&mut engine, &events);
    // First two progress samples: no stagnation yet.
    assert!(matches!(steps[0].verdict, ReplanVerdict::NoAction { .. }));
    assert!(matches!(steps[1].verdict, ReplanVerdict::NoAction { .. }));
    // Stagnation detected in flight → deferred.
    assert!(matches!(
        &steps[2].verdict,
        ReplanVerdict::Deferred {
            cause: ReplanCause::ProgressStagnation,
            ..
        }
    ));
    // Safe tick → recompute once.
    assert!(matches!(
        &steps[3].verdict,
        ReplanVerdict::Recompute {
            cause: ReplanCause::ProgressStagnation,
            ..
        }
    ));
    assert_eq!(engine.replan_count, 1);
}

#[test]
fn uncertainty_deadline_and_context_triggers_are_recognized() {
    let mut engine = ReplanEngine::with_defaults();
    for (cause, detail) in [
        (
            ReplanCause::UncertaintyEscalation,
            "profile uncertainty became conflicting",
        ),
        (
            ReplanCause::DeadlinePressure,
            "remaining wall clock below ETA high bound",
        ),
        (
            ReplanCause::ContextPressure,
            "projected context exceeds model window",
        ),
    ] {
        let verdict = engine.observe_fault(0, WorkBoundary::InFlight, cause, detail);
        assert_eq!(verdict.cause(), Some(cause));
        assert!(matches!(verdict, ReplanVerdict::Deferred { .. }));
    }
    assert_eq!(engine.pending.len(), 3);
    let first = engine.tick(0, WorkBoundary::SafeCheckpoint);
    assert!(first.is_recompute());
    assert_eq!(first.cause(), Some(ReplanCause::UncertaintyEscalation));
    // Remaining two stay pending; cooldown suppresses immediate drain.
    let second = engine.tick(0, WorkBoundary::SafeCheckpoint);
    assert!(matches!(
        second,
        ReplanVerdict::Suppressed {
            cause: ReplanCause::DeadlinePressure,
            ..
        }
    ));
    assert_eq!(engine.pending.len(), 2);
}
