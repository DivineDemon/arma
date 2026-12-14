use std::num::NonZeroU32;

use arma_domain::{
    SchemaVersion, SwarmConflictPolicy, SwarmMode, SwarmPlan, SwarmPlanError, SwarmPlanKind,
    SwarmSelectionCriteria, SwarmStateClass, SwarmStopCondition,
};
use serde_json::json;

const ROOT: &str = "00000000-0000-4000-8000-000000000110";
const NODE: &str = "00000000-0000-4000-8000-000000000111";

fn agents(count: u32) -> NonZeroU32 {
    NonZeroU32::new(count).unwrap()
}

fn plan(
    kind: SwarmPlanKind,
    agent_count: u32,
    shared: &[SwarmStateClass],
    private: &[SwarmStateClass],
    selection: SwarmSelectionCriteria,
    conflict: SwarmConflictPolicy,
    stops: &[SwarmStopCondition],
) -> SwarmPlan {
    SwarmPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: ROOT.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        kind,
        agent_count: agents(agent_count),
        shared_state: shared.to_vec(),
        private_state: private.to_vec(),
        selection,
        conflict_policy: conflict,
        stop_conditions: stops.to_vec(),
    }
}

fn research() -> SwarmPlan {
    plan(
        SwarmPlanKind::CollaborativeResearch,
        3,
        &[SwarmStateClass::Blackboard],
        &[SwarmStateClass::Transcript],
        SwarmSelectionCriteria::CorroboratedEvidence,
        SwarmConflictPolicy::ContestedUntilAdjudicated,
        &[
            SwarmStopCondition::Success,
            SwarmStopCondition::SufficientEvidence,
            SwarmStopCondition::DiminishingReturns,
            SwarmStopCondition::BudgetExhausted,
            SwarmStopCondition::Cancel,
        ],
    )
}

fn partitioned() -> SwarmPlan {
    plan(
        SwarmPlanKind::PartitionedInvestigation,
        2,
        &[SwarmStateClass::PartitionGraph, SwarmStateClass::Blackboard],
        &[SwarmStateClass::Workspace, SwarmStateClass::Transcript],
        SwarmSelectionCriteria::PartitionCoverage,
        SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize,
        &[
            SwarmStopCondition::Success,
            SwarmStopCondition::Stagnation,
            SwarmStopCondition::BudgetExhausted,
            SwarmStopCondition::Cancel,
        ],
    )
}

fn cooperative() -> SwarmPlan {
    plan(
        SwarmPlanKind::CooperativeImplementation,
        4,
        &[
            SwarmStateClass::InterfaceContracts,
            SwarmStateClass::PartitionGraph,
        ],
        &[SwarmStateClass::Workspace, SwarmStateClass::Transcript],
        SwarmSelectionCriteria::MergedVerification,
        SwarmConflictPolicy::DedicatedMergeUnit,
        &[
            SwarmStopCondition::Success,
            SwarmStopCondition::Failure,
            SwarmStopCondition::BudgetExhausted,
            SwarmStopCondition::Cancel,
        ],
    )
}

fn race() -> SwarmPlan {
    plan(
        SwarmPlanKind::CompetitiveCandidateRace,
        2,
        &[SwarmStateClass::EvaluationHarness],
        &[
            SwarmStateClass::Workspace,
            SwarmStateClass::CandidateArtifacts,
            SwarmStateClass::Transcript,
        ],
        SwarmSelectionCriteria::IndependentComparison,
        SwarmConflictPolicy::RejectContamination,
        &[
            SwarmStopCondition::Success,
            SwarmStopCondition::BudgetExhausted,
            SwarmStopCondition::Cancel,
        ],
    )
}

#[test]
fn each_swarm_kind_declares_required_contract_fields() {
    let cases = [
        (
            research(),
            SwarmPlanKind::CollaborativeResearch,
            SwarmMode::Collaborative,
            SwarmSelectionCriteria::CorroboratedEvidence,
            SwarmConflictPolicy::ContestedUntilAdjudicated,
        ),
        (
            partitioned(),
            SwarmPlanKind::PartitionedInvestigation,
            SwarmMode::Collaborative,
            SwarmSelectionCriteria::PartitionCoverage,
            SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize,
        ),
        (
            cooperative(),
            SwarmPlanKind::CooperativeImplementation,
            SwarmMode::Collaborative,
            SwarmSelectionCriteria::MergedVerification,
            SwarmConflictPolicy::DedicatedMergeUnit,
        ),
        (
            race(),
            SwarmPlanKind::CompetitiveCandidateRace,
            SwarmMode::Competitive,
            SwarmSelectionCriteria::IndependentComparison,
            SwarmConflictPolicy::RejectContamination,
        ),
    ];

    for (sample, kind, mode, selection, conflict) in cases {
        sample.validate().unwrap();
        let declared = sample.declarations();
        assert_eq!(declared.kind, kind);
        assert_eq!(sample.swarm_mode(), mode);
        assert_eq!(kind.swarm_mode(), mode);
        assert!(!declared.shared_state.is_empty(), "{kind} shared state");
        assert!(!declared.private_state.is_empty(), "{kind} private state");
        assert_eq!(declared.selection, selection);
        assert_eq!(declared.conflict_policy, conflict);
        assert!(declared.agent_count.get() >= 2, "{kind} agent count");
        assert!(
            declared
                .stop_conditions
                .contains(&SwarmStopCondition::Success),
            "{kind} stop conditions"
        );
        assert_eq!(
            serde_json::from_value::<SwarmPlan>(serde_json::to_value(&sample).unwrap()).unwrap(),
            sample
        );
    }
}

#[test]
fn wire_names_are_stable_for_all_swarm_vocabularies() {
    assert_eq!(
        serde_json::to_value(SwarmPlanKind::CollaborativeResearch).unwrap(),
        json!("collaborative_research")
    );
    assert_eq!(
        serde_json::to_value(SwarmPlanKind::PartitionedInvestigation).unwrap(),
        json!("partitioned_investigation")
    );
    assert_eq!(
        serde_json::to_value(SwarmPlanKind::CooperativeImplementation).unwrap(),
        json!("cooperative_implementation")
    );
    assert_eq!(
        serde_json::to_value(SwarmPlanKind::CompetitiveCandidateRace).unwrap(),
        json!("competitive_candidate_race")
    );
    assert_eq!(
        serde_json::to_value(SwarmSelectionCriteria::IndependentComparison).unwrap(),
        json!("independent_comparison")
    );
    assert_eq!(
        serde_json::to_value(SwarmConflictPolicy::RejectContamination).unwrap(),
        json!("reject_contamination")
    );
    assert_eq!(
        serde_json::to_value(SwarmStopCondition::SufficientEvidence).unwrap(),
        json!("sufficient_evidence")
    );
    assert_eq!(
        serde_json::to_value(SwarmStateClass::EvaluationHarness).unwrap(),
        json!("evaluation_harness")
    );
}

#[test]
fn kind_mismatches_and_isolation_breaches_are_rejected() {
    let mut bad = research();
    bad.agent_count = agents(1);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::AgentCountTooSmall {
            kind: SwarmPlanKind::CollaborativeResearch,
            agents: 1,
            minimum: 2,
        })
    );

    let mut bad = research();
    bad.selection = SwarmSelectionCriteria::IndependentComparison;
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::SelectionMismatch {
            kind: SwarmPlanKind::CollaborativeResearch,
            expected: SwarmSelectionCriteria::CorroboratedEvidence,
            actual: SwarmSelectionCriteria::IndependentComparison,
        })
    );

    let mut bad = partitioned();
    bad.conflict_policy = SwarmConflictPolicy::RejectContamination;
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::ConflictMismatch {
            kind: SwarmPlanKind::PartitionedInvestigation,
            expected: SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize,
            actual: SwarmConflictPolicy::RejectContamination,
        })
    );

    let mut bad = cooperative();
    bad.shared_state.push(SwarmStateClass::CandidateArtifacts);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::ForbiddenSharedState {
            kind: SwarmPlanKind::CooperativeImplementation,
            forbidden: SwarmStateClass::CandidateArtifacts,
        })
    );

    let mut bad = race();
    bad.shared_state.push(SwarmStateClass::Blackboard);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::ForbiddenSharedState {
            kind: SwarmPlanKind::CompetitiveCandidateRace,
            forbidden: SwarmStateClass::Blackboard,
        })
    );

    let mut bad = race();
    bad.shared_state.push(SwarmStateClass::Workspace);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::StateOverlap(SwarmStateClass::Workspace))
    );

    let mut bad = race();
    bad.private_state
        .retain(|c| *c != SwarmStateClass::CandidateArtifacts);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::MissingPrivateState {
            kind: SwarmPlanKind::CompetitiveCandidateRace,
            required: SwarmStateClass::CandidateArtifacts,
        })
    );

    let mut bad = research();
    bad.shared_state.push(SwarmStateClass::Transcript);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::StateOverlap(SwarmStateClass::Transcript))
    );

    let mut bad = research();
    bad.stop_conditions
        .retain(|s| *s != SwarmStopCondition::SufficientEvidence);
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::MissingRequiredStop {
            kind: SwarmPlanKind::CollaborativeResearch,
            required: SwarmStopCondition::SufficientEvidence,
        })
    );

    let mut bad = research();
    bad.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        bad.validate(),
        Err(SwarmPlanError::UnsupportedSchema(bad.schema_version))
    );

    let value = json!({
        "schema_version": 1,
        "root_task_id": ROOT,
        "node_id": NODE,
        "kind": "collaborative_research",
        "agent_count": 2,
        "shared_state": ["blackboard"],
        "private_state": ["transcript"],
        "selection": "corroborated_evidence",
        "conflict_policy": "contested_until_adjudicated",
        "stop_conditions": ["success", "sufficient_evidence"],
        "coordinator": true
    });
    assert!(serde_json::from_value::<SwarmPlan>(value).is_err());
}
