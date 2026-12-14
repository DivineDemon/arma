//! P14.10: checkpoint composition and replanning. Offline only; no model calls.

use arma_domain::{Confidence, ExecutionStyle, StrategyKind, StrategyNodeId, SwarmMode};
use arma_intelligence::{
    Ambiguity, CheckpointObservation, ClassifyDisposition, CompletedUnit, Complexity,
    CompositionAction, CompositionError, CompositionReplan, CompositionReplanReason,
    DecompositionPotential, DecompositionReason, DecompositionView, DeferredStrategy,
    HistoricalQuality, OverheadEstimate, PlanShape, QualityReading, RiskLevel, StrategyAdapters,
    StrategySelectRequest, StrategySelection, TaskProfile, TaskType, Uncertainty, UnitDecision,
    UnitFingerprint, UnitObservation, UnitReuse, VerificationReport, WorkBoundary,
    replay_checkpoints, select_strategy, unit_fingerprint,
};

fn node(n: u32) -> StrategyNodeId {
    format!("00000000-0000-4000-8000-{n:012x}")
        .parse()
        .expect("node id")
}

fn mark(inputs: &str, schema: &str, state: &str) -> UnitFingerprint {
    unit_fingerprint(inputs.as_bytes(), schema.as_bytes(), state.as_bytes())
}

fn selection(kind: StrategyKind, quality: QualityReading) -> StrategySelection {
    let (style, swarm_mode) = match kind {
        StrategyKind::Solo => (ExecutionStyle::Direct, None),
        StrategyKind::IterativeLoop => (ExecutionStyle::Loop, None),
        StrategyKind::DependencyGraph => (ExecutionStyle::Graph, None),
        StrategyKind::HierarchicalTeam => (ExecutionStyle::Team, None),
        StrategyKind::DecisionCouncil => (ExecutionStyle::Council, None),
        StrategyKind::CollaborativeSwarm => (ExecutionStyle::Swarm, Some(SwarmMode::Collaborative)),
        StrategyKind::CompetitiveExecution => (ExecutionStyle::Swarm, Some(SwarmMode::Competitive)),
    };
    StrategySelection {
        kind,
        style,
        swarm_mode,
        agent_ceiling: None,
        reasons: vec!["fixture".into()],
        factors: Vec::new(),
        rejected: Vec::new(),
        deferred: Vec::new(),
        quality,
    }
}

fn poor() -> QualityReading {
    QualityReading::Known {
        samples: 4,
        acceptance_millionths: 100_000,
    }
}

fn report(passed: bool, key: Option<&str>) -> VerificationReport {
    VerificationReport {
        passed,
        failed_evidence_key: key.map(str::to_owned),
    }
}

fn observation(
    boundary: WorkBoundary,
    verification: VerificationReport,
    completed: Vec<CompletedUnit>,
    current: Vec<UnitObservation>,
    replans: Vec<CompositionReplan>,
) -> CheckpointObservation {
    CheckpointObservation {
        boundary,
        verification,
        completed,
        current,
        replans,
    }
}

fn done(n: u32, succeeded: bool, fingerprint: UnitFingerprint) -> CompletedUnit {
    CompletedUnit {
        node: node(n),
        succeeded,
        fingerprint,
    }
}

fn now(n: u32, fingerprint: UnitFingerprint) -> UnitObservation {
    UnitObservation {
        node: node(n),
        fingerprint,
    }
}

fn decision(units: &[UnitDecision], n: u32) -> &UnitDecision {
    units
        .iter()
        .find(|unit| unit.node == node(n))
        .unwrap_or_else(|| panic!("missing node {n}"))
}

fn replay(
    selection: &StrategySelection,
    adapters: &StrategyAdapters,
    observations: &[CheckpointObservation],
) -> arma_intelligence::StrategyReplay {
    replay_checkpoints(selection, adapters, observations).expect("composition")
}

#[test]
fn fingerprint_agreement_requires_inputs_schema_and_state() {
    let same = mark("in", "schema", "state");
    let inputs = mark("other", "schema", "state");
    let schema = mark("in", "other-schema", "state");
    let state = mark("in", "schema", "other-state");
    assert!(same.agrees(&mark("in", "schema", "state")));
    assert!(inputs.same_contract(&same));
    assert!(!inputs.agrees(&same));
    assert!(!schema.same_contract(&same));
    assert!(!state.same_contract(&same));
    assert_ne!(schema.schema, same.schema);
    assert_eq!(schema.inputs, same.inputs);
    assert_ne!(state.state, same.state);
}

#[test]
fn successful_units_are_reused_only_when_inputs_schema_and_state_agree() {
    let agree = mark("in", "schema", "state");
    let inputs = mark("other", "schema", "state");
    let schema = mark("in", "other-schema", "state");
    let state = mark("in", "schema", "other-state");
    let both = mark("other", "other-schema", "other-state");
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &StrategyAdapters::default(),
        &[observation(
            WorkBoundary::SafeCheckpoint,
            report(true, None),
            vec![
                done(1, true, agree),
                done(2, true, agree),
                done(3, true, agree),
                done(4, true, agree),
                done(5, true, agree),
                done(6, false, agree),
                done(7, true, agree),
            ],
            vec![
                now(1, agree),
                now(2, inputs),
                now(3, schema),
                now(4, state),
                now(5, both),
                now(6, agree),
                now(8, agree),
            ],
            Vec::new(),
        )],
    );
    let composition = &step.steps[0];
    assert!(composition.action.is_applied());
    assert!(matches!(composition.action, CompositionAction::Stay));
    assert_eq!(composition.kind, StrategyKind::Solo);
    assert_eq!(composition.style, ExecutionStyle::Direct);
    assert_eq!(composition.unit_style, ExecutionStyle::Direct);

    let reuse = decision(&composition.units, 1);
    assert_eq!(reuse.reuse, UnitReuse::Reuse);
    assert!(reuse.reason.contains("inputs, schema, and state agree"));

    let rerun = decision(&composition.units, 2);
    assert_eq!(rerun.reuse, UnitReuse::Rerun);
    assert!(rerun.reason.contains("inputs differ"));
    assert!(rerun.reason.contains("schema and state agree"));

    assert_eq!(decision(&composition.units, 3).reuse, UnitReuse::Replan);
    assert!(
        decision(&composition.units, 3)
            .reason
            .contains("schema differs")
    );
    assert_eq!(decision(&composition.units, 4).reuse, UnitReuse::Replan);
    assert!(
        decision(&composition.units, 4)
            .reason
            .contains("state differs")
    );
    assert_eq!(decision(&composition.units, 5).reuse, UnitReuse::Replan);
    assert!(
        decision(&composition.units, 5)
            .reason
            .contains("schema and state differ")
    );

    let failed = decision(&composition.units, 6);
    assert_eq!(failed.reuse, UnitReuse::Rerun);
    assert!(failed.reason.contains("did not succeed"));

    let missing = decision(&composition.units, 7);
    assert_eq!(missing.reuse, UnitReuse::Replan);
    assert!(missing.reason.contains("were not supplied"));

    let unseen = decision(&composition.units, 8);
    assert_eq!(unseen.reuse, UnitReuse::Rerun);
    assert!(unseen.reason.contains("no successful result"));

    let order: Vec<_> = composition.units.iter().map(|unit| unit.node).collect();
    assert_eq!(
        order,
        [
            node(1),
            node(2),
            node(3),
            node(4),
            node(5),
            node(6),
            node(8),
            node(7)
        ]
    );
    assert!(composition.reasons.iter().any(|reason| {
        reason.contains("verification passed") && reason.contains("strategy stays solo")
    }));
    assert!(
        composition
            .reasons
            .iter()
            .any(|reason| reason.contains("recorded quality is unknown and does not switch"))
    );
    assert!(
        composition
            .reasons
            .iter()
            .any(|reason| reason == "units: reused 1, rerun 3, replan 4")
    );
}

#[test]
fn passed_verification_does_not_switch_when_quality_is_known_poor() {
    let step = replay(
        &selection(StrategyKind::Solo, poor()),
        &StrategyAdapters::default(),
        &[observation(
            WorkBoundary::SafeCheckpoint,
            report(true, None),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
    );
    let composition = &step.steps[0];
    assert!(matches!(composition.action, CompositionAction::Stay));
    assert_eq!(composition.kind, StrategyKind::Solo);
    assert!(composition.reasons.iter().any(|reason| {
        reason.contains("known-poor") && reason.contains("passed verification does not switch")
    }));
}

#[test]
fn replay_switches_when_verification_fails_and_reuses_only_matching_units() {
    let agree = mark("in", "schema", "state");
    let inputs = mark("other", "schema", "state");
    let schema = mark("in", "other-schema", "state");
    let checkpoint = observation(
        WorkBoundary::SafeCheckpoint,
        report(false, Some("stdout")),
        vec![
            done(1, true, agree),
            done(2, true, agree),
            done(3, true, agree),
        ],
        vec![now(1, agree), now(2, inputs), now(3, schema)],
        Vec::new(),
    );
    let adapters = StrategyAdapters::default();
    let selection = selection(StrategyKind::Solo, poor());
    let first = replay(
        &selection,
        &adapters,
        &[checkpoint.clone(), checkpoint.clone(), checkpoint.clone()],
    );
    let second = replay(
        &selection,
        &adapters,
        &[checkpoint.clone(), checkpoint.clone(), checkpoint],
    );
    assert_eq!(first, second);

    let loop_step = &first.steps[0];
    assert!(loop_step.action.is_applied());
    assert!(matches!(
        loop_step.action,
        CompositionAction::Switch {
            from: StrategyKind::Solo,
            to: StrategyKind::IterativeLoop,
        }
    ));
    assert_eq!(loop_step.kind, StrategyKind::IterativeLoop);
    assert_eq!(loop_step.style, ExecutionStyle::Loop);
    assert_eq!(loop_step.unit_style, ExecutionStyle::Loop);
    assert_eq!(
        loop_step.style.strategy_kind(loop_step.swarm_mode),
        Some(loop_step.kind)
    );
    assert_eq!(decision(&loop_step.units, 1).reuse, UnitReuse::Reuse);
    assert_eq!(decision(&loop_step.units, 2).reuse, UnitReuse::Rerun);
    assert_eq!(decision(&loop_step.units, 3).reuse, UnitReuse::Replan);
    assert!(loop_step.reasons.iter().any(|reason| {
        reason.contains("verification failed (stdout)")
            && reason.contains("solo promotes to iterative_loop")
    }));
    assert!(loop_step.reasons.iter().any(|reason| {
        reason.contains("known-poor")
            && reason.contains("the switch signal is the failed verification")
    }));
    assert!(
        loop_step
            .hooks
            .iter()
            .any(|hook| { hook.kind == StrategyKind::HierarchicalTeam && !hook.available })
    );

    let graph_step = &first.steps[1];
    assert!(matches!(
        graph_step.action,
        CompositionAction::Switch {
            from: StrategyKind::IterativeLoop,
            to: StrategyKind::DependencyGraph,
        }
    ));
    assert_eq!(graph_step.kind, StrategyKind::DependencyGraph);
    assert_eq!(graph_step.style, ExecutionStyle::Graph);
    assert_eq!(graph_step.unit_style, ExecutionStyle::Direct);
    assert_eq!(decision(&graph_step.units, 1).reuse, UnitReuse::Reuse);
    assert!(
        graph_step
            .reasons
            .iter()
            .any(|reason| { reason.contains("dependency graph runs direct solo units") })
    );

    let held = &first.steps[2];
    assert!(matches!(
        held.action,
        CompositionAction::HoldForAdapter {
            from: StrategyKind::DependencyGraph,
            proposed: StrategyKind::HierarchicalTeam,
        }
    ));
    assert_eq!(held.kind, StrategyKind::DependencyGraph);
    assert_eq!(held.unit_style, ExecutionStyle::Direct);
    assert_eq!(decision(&held.units, 1).reuse, UnitReuse::Reuse);
    assert!(held.hooks.iter().any(|hook| {
        hook.kind == StrategyKind::HierarchicalTeam
            && !hook.available
            && hook.reason.contains("no executor")
    }));
    assert!(held.reasons.iter().any(|reason| {
        reason.contains("hierarchical_team has no executor")
            && reason.contains("dependency_graph continues")
    }));
}

#[test]
fn in_flight_failure_defers_the_switch_until_a_safe_checkpoint() {
    let agree = mark("in", "schema", "state");
    let units_completed = vec![done(1, true, agree)];
    let units_current = vec![now(1, agree)];
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &StrategyAdapters::default(),
        &[
            observation(
                WorkBoundary::InFlight,
                report(false, Some("stdout")),
                units_completed.clone(),
                units_current.clone(),
                Vec::new(),
            ),
            observation(
                WorkBoundary::SafeCheckpoint,
                report(false, Some("stdout")),
                units_completed,
                units_current,
                Vec::new(),
            ),
        ],
    );
    let deferred = &step.steps[0];
    assert!(!deferred.action.is_applied());
    assert!(matches!(
        deferred.action,
        CompositionAction::DeferSwitch {
            from: StrategyKind::Solo,
            to: StrategyKind::IterativeLoop,
        }
    ));
    assert_eq!(deferred.kind, StrategyKind::Solo);
    assert_eq!(decision(&deferred.units, 1).reuse, UnitReuse::Reuse);
    assert!(
        deferred
            .reasons
            .iter()
            .any(|reason| { reason.contains("not applied until a safe checkpoint") })
    );

    let applied = &step.steps[1];
    assert!(applied.action.is_applied());
    assert_eq!(applied.kind, StrategyKind::IterativeLoop);
    assert!(matches!(
        applied.action,
        CompositionAction::Switch {
            to: StrategyKind::IterativeLoop,
            ..
        }
    ));
    assert_eq!(decision(&applied.units, 1).reuse, UnitReuse::Reuse);
}

#[test]
fn dependent_replan_blocks_reuse_and_does_not_replace_the_strategy() {
    let agree = mark("in", "schema", "state");
    let replan = CompositionReplan {
        reason: CompositionReplanReason::EdgeReverifyFailed,
        failed_node: node(1),
        dependent: node(2),
        detail: "edge drifted".into(),
    };
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &StrategyAdapters::default(),
        &[observation(
            WorkBoundary::SafeCheckpoint,
            report(true, None),
            vec![
                done(1, true, agree),
                done(2, true, agree),
                done(3, true, agree),
            ],
            vec![now(1, agree), now(2, agree), now(3, agree)],
            vec![replan],
        )],
    );
    let composition = &step.steps[0];
    assert!(matches!(composition.action, CompositionAction::Stay));
    assert_eq!(composition.kind, StrategyKind::Solo);
    for n in [1, 2] {
        let unit = decision(&composition.units, n);
        assert_eq!(unit.reuse, UnitReuse::Replan);
        assert!(unit.reason.contains("agree, but do not reuse"));
        assert!(unit.reason.contains("edge drifted"));
    }
    assert_eq!(decision(&composition.units, 3).reuse, UnitReuse::Reuse);
    assert!(composition.reasons.iter().any(|reason| {
        reason.contains(&node(1).to_string())
            && reason.contains(&node(2).to_string())
            && reason.contains("edge_reverify_failed")
    }));
}

#[test]
fn unavailable_loop_promotes_a_direct_failure_to_the_graph() {
    let adapters = StrategyAdapters {
        loop_available: false,
        ..StrategyAdapters::default()
    };
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &adapters,
        &[observation(
            WorkBoundary::SafeCheckpoint,
            report(false, Some("stdout")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
    );
    let composition = &step.steps[0];
    assert!(matches!(
        composition.action,
        CompositionAction::Switch {
            from: StrategyKind::Solo,
            to: StrategyKind::DependencyGraph,
        }
    ));
    assert_eq!(composition.unit_style, ExecutionStyle::Direct);
    assert!(composition.hooks.iter().any(|hook| {
        hook.kind == StrategyKind::IterativeLoop
            && !hook.available
            && hook.reason.contains("skips it")
    }));
    assert!(composition.reasons.iter().any(|reason| {
        reason.contains("promotes to dependency_graph")
            && reason.contains("iterative_loop adapter is unavailable")
    }));
}

#[test]
fn unavailable_builtins_hold_for_a_future_adapter() {
    let adapters = StrategyAdapters {
        loop_available: false,
        graph_available: false,
        ..StrategyAdapters::default()
    };
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &adapters,
        &[observation(
            WorkBoundary::SafeCheckpoint,
            report(false, Some("stdout")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
    );
    let composition = &step.steps[0];
    assert!(matches!(
        composition.action,
        CompositionAction::HoldForAdapter {
            from: StrategyKind::Solo,
            proposed: StrategyKind::HierarchicalTeam,
        }
    ));
    assert_eq!(composition.kind, StrategyKind::Solo);
    assert!(
        composition
            .hooks
            .iter()
            .any(|hook| { hook.kind == StrategyKind::IterativeLoop && !hook.available })
    );
    assert!(
        composition
            .hooks
            .iter()
            .any(|hook| { hook.kind == StrategyKind::DependencyGraph && !hook.available })
    );
}

#[test]
fn graph_failure_holds_a_deferred_council_until_its_adapter_is_registered() {
    let profile = TaskProfile {
        complexity: Complexity::High,
        risk: RiskLevel::Critical,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Migration,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Sequential,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Conflicting,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    };
    let selection = select_strategy(&StrategySelectRequest {
        profile: &profile,
        decomposition: Some(DecompositionView {
            shape: PlanShape::Graph,
            reason: DecompositionReason::SequentialProfile,
            units: 2,
            dependency_edges: 1,
        }),
        overhead: OverheadEstimate::unknown(),
        history: HistoricalQuality::unknown(),
    })
    .expect("selection");
    assert_eq!(selection.kind, StrategyKind::DependencyGraph);
    assert_eq!(selection.deferred.len(), 1);
    assert_eq!(selection.deferred[0].kind, StrategyKind::DecisionCouncil);

    let checkpoint = observation(
        WorkBoundary::SafeCheckpoint,
        report(false, Some("stdout")),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    let held = replay(
        &selection,
        &StrategyAdapters::default(),
        std::slice::from_ref(&checkpoint),
    );
    let held = &held.steps[0];
    assert!(matches!(
        held.action,
        CompositionAction::HoldForAdapter {
            from: StrategyKind::DependencyGraph,
            proposed: StrategyKind::DecisionCouncil,
        }
    ));
    assert_eq!(held.kind, StrategyKind::DependencyGraph);
    assert_eq!(held.unit_style, ExecutionStyle::Direct);
    assert!(held.hooks.iter().any(|hook| {
        hook.kind == StrategyKind::DecisionCouncil
            && !hook.available
            && hook.reason.contains("no executor")
            && hook.reason.contains("left for replanning")
    }));
    assert!(
        held.reasons
            .iter()
            .any(|reason| reason.contains("deferred warrants remain recorded: decision_council"))
    );

    let mut adapters = StrategyAdapters::default();
    let council = adapters
        .future
        .iter_mut()
        .find(|adapter| adapter.kind == StrategyKind::DecisionCouncil)
        .expect("council hook");
    council.available = true;
    let switched = replay(&selection, &adapters, &[checkpoint]);
    let switched = &switched.steps[0];
    assert!(matches!(
        switched.action,
        CompositionAction::Switch {
            from: StrategyKind::DependencyGraph,
            to: StrategyKind::DecisionCouncil,
        }
    ));
    assert_eq!(switched.kind, StrategyKind::DecisionCouncil);
    assert_eq!(switched.style, ExecutionStyle::Council);
    assert_eq!(switched.unit_style, ExecutionStyle::Council);
    assert!(switched.swarm_mode.is_none());
    assert!(switched.hooks.iter().any(|hook| {
        hook.kind == StrategyKind::DecisionCouncil
            && hook.available
            && hook.reason.contains("selected after verification failed")
    }));
}

#[test]
fn council_failure_records_that_the_ladder_is_exhausted() {
    let step = replay(
        &selection(StrategyKind::DecisionCouncil, QualityReading::Unknown),
        &StrategyAdapters::default(),
        &[observation(
            WorkBoundary::SafeCheckpoint,
            report(false, Some("stdout")),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
    );
    let composition = &step.steps[0];
    assert!(matches!(
        composition.action,
        CompositionAction::HoldForAdapter {
            from: StrategyKind::DecisionCouncil,
            proposed: StrategyKind::DecisionCouncil,
        }
    ));
    assert_eq!(composition.kind, StrategyKind::DecisionCouncil);
    assert!(
        composition
            .reasons
            .iter()
            .any(|reason| reason.contains("no further strategy"))
    );
}

#[test]
fn in_flight_success_does_not_apply_a_stay() {
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &StrategyAdapters::default(),
        &[observation(
            WorkBoundary::InFlight,
            report(true, None),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )],
    );
    let composition = &step.steps[0];
    assert!(!composition.action.is_applied());
    assert!(matches!(
        composition.action,
        CompositionAction::DeferStay {
            planned: StrategyKind::Solo,
        }
    ));
    assert_eq!(composition.kind, StrategyKind::Solo);
}

#[test]
fn rejects_checkpoints_that_cannot_be_composed() {
    let mut mismatched = selection(StrategyKind::Solo, QualityReading::Unknown);
    mismatched.style = ExecutionStyle::Loop;
    assert_eq!(
        replay_checkpoints(&mismatched, &StrategyAdapters::default(), &[]).unwrap_err(),
        CompositionError::StyleMismatch {
            kind: StrategyKind::Solo,
        }
    );

    let adapters = StrategyAdapters::default();
    let base = selection(StrategyKind::Solo, QualityReading::Unknown);
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, Some("stdout")),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::VerificationConflict
    );
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(false, None),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::MissingEvidenceKey
    );
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(false, Some("  ")),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::MissingEvidenceKey
    );

    let agree = mark("in", "schema", "state");
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                vec![done(1, true, agree), done(1, true, agree)],
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::DuplicateCompleted(node(1))
    );
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                Vec::new(),
                vec![now(1, agree), now(1, agree)],
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::DuplicateObservation(node(1))
    );
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                Vec::new(),
                Vec::new(),
                vec![CompositionReplan {
                    reason: CompositionReplanReason::FailedPrerequisite,
                    failed_node: node(1),
                    dependent: node(1),
                    detail: "loop".into(),
                }],
            )]
        )
        .unwrap_err(),
        CompositionError::ReplanLoop(node(1))
    );
    assert_eq!(
        replay_checkpoints(
            &base,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                Vec::new(),
                Vec::new(),
                vec![CompositionReplan {
                    reason: CompositionReplanReason::FailedPrerequisite,
                    failed_node: node(1),
                    dependent: node(2),
                    detail: "   ".into(),
                }],
            )]
        )
        .unwrap_err(),
        CompositionError::EmptyReplanDetail
    );

    let mut repeated = StrategyAdapters::default();
    repeated.future.push(arma_intelligence::FutureAdapter {
        kind: StrategyKind::DecisionCouncil,
        available: false,
    });
    assert_eq!(
        replay_checkpoints(
            &base,
            &repeated,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::DuplicateAdapter {
            kind: StrategyKind::DecisionCouncil,
        }
    );
    let mut builtin = StrategyAdapters::default();
    builtin.future.push(arma_intelligence::FutureAdapter {
        kind: StrategyKind::Solo,
        available: true,
    });
    assert_eq!(
        replay_checkpoints(
            &base,
            &builtin,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::BuiltinAdapter {
            kind: StrategyKind::Solo,
        }
    );

    let mut deferred = base.clone();
    deferred.deferred.push(DeferredStrategy {
        kind: StrategyKind::DecisionCouncil,
        reason: "  ".into(),
    });
    assert_eq!(
        replay_checkpoints(
            &deferred,
            &adapters,
            &[observation(
                WorkBoundary::SafeCheckpoint,
                report(true, None),
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )]
        )
        .unwrap_err(),
        CompositionError::EmptyDeferredReason {
            kind: StrategyKind::DecisionCouncil,
        }
    );
}

#[test]
fn empty_replay_is_stable() {
    let step = replay(
        &selection(StrategyKind::Solo, QualityReading::Unknown),
        &StrategyAdapters::default(),
        &[],
    );
    assert!(step.steps.is_empty());
}
