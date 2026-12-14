//! P14.10: a graph DependentReplan is a checkpoint composition input.

use arma_domain::{ExecutionStyle, StrategyKind, StrategyNodeId};
use arma_engine::graph::{DependentReplan, ReplanEdge, ReplanReason, composition_replan};
use arma_intelligence::{
    CheckpointObservation, CompositionAction, CompositionReplanReason, QualityReading,
    StrategyAdapters, StrategySelection, UnitReuse, VerificationReport, WorkBoundary,
    replay_checkpoints, unit_fingerprint,
};

fn node(n: u32) -> StrategyNodeId {
    format!("00000000-0000-4000-8000-{n:012x}")
        .parse()
        .expect("node id")
}

#[test]
fn dependent_replan_is_a_composition_input() {
    let failed = node(1);
    let dependent = node(2);
    let sibling = node(3);
    let graph_replan = DependentReplan {
        reason: ReplanReason::EdgeReverifyFailed,
        failed_node: failed,
        dependent,
        prerequisite_attempts: 2,
        edges: vec![ReplanEdge {
            prerequisite: failed,
            dependent,
        }],
        objective: "replan join".into(),
    };
    let input = composition_replan(&graph_replan);
    assert_eq!(input.reason, CompositionReplanReason::EdgeReverifyFailed);
    assert_eq!(input.failed_node, failed);
    assert_eq!(input.dependent, dependent);
    assert!(input.detail.contains("replan join"));
    assert!(input.detail.contains("prerequisite attempts: 2"));
    assert!(input.detail.contains(&format!("{failed}->{dependent}")));

    let fingerprint = unit_fingerprint(b"in", b"schema", b"state");
    let selection = StrategySelection {
        kind: StrategyKind::Solo,
        style: ExecutionStyle::Direct,
        swarm_mode: None,
        agent_ceiling: None,
        reasons: vec!["fixture".into()],
        factors: Vec::new(),
        rejected: Vec::new(),
        deferred: Vec::new(),
        quality: QualityReading::Unknown,
    };
    let replay = replay_checkpoints(
        &selection,
        &StrategyAdapters::default(),
        &[CheckpointObservation {
            boundary: WorkBoundary::SafeCheckpoint,
            verification: VerificationReport {
                passed: false,
                failed_evidence_key: Some("stdout".into()),
            },
            completed: vec![
                arma_intelligence::CompletedUnit {
                    node: failed,
                    succeeded: true,
                    fingerprint,
                },
                arma_intelligence::CompletedUnit {
                    node: dependent,
                    succeeded: true,
                    fingerprint,
                },
                arma_intelligence::CompletedUnit {
                    node: sibling,
                    succeeded: true,
                    fingerprint,
                },
            ],
            current: vec![
                arma_intelligence::UnitObservation {
                    node: failed,
                    fingerprint,
                },
                arma_intelligence::UnitObservation {
                    node: dependent,
                    fingerprint,
                },
                arma_intelligence::UnitObservation {
                    node: sibling,
                    fingerprint,
                },
            ],
            replans: vec![input],
        }],
    )
    .expect("composition");
    let step = &replay.steps[0];
    assert!(matches!(
        step.action,
        CompositionAction::Switch {
            from: StrategyKind::Solo,
            to: StrategyKind::IterativeLoop,
        }
    ));
    let unit = |id: StrategyNodeId| {
        step.units
            .iter()
            .find(|unit| unit.node == id)
            .unwrap_or_else(|| panic!("missing {id}"))
    };
    assert_eq!(unit(failed).reuse, UnitReuse::Replan);
    assert_eq!(unit(dependent).reuse, UnitReuse::Replan);
    assert!(unit(dependent).reason.contains("agree, but do not reuse"));
    assert_eq!(unit(sibling).reuse, UnitReuse::Reuse);
}
