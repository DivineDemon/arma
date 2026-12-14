//! P15.05: partition planner assigns ownership, detects overlap before edits,
//! and repartitions or serializes. Cooperative overlaps go to a merge unit.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use arma_domain::{
    AgentBudget, AgentBus, AgentId, AgentIdentity, AttemptId, DependencyReason, ModelId,
    ModelRoute, NodeRole, OverlapPeer, PartitionDraft, PartitionError, PartitionGraph,
    PartitionResolution, PartitionRole, PartitionUnitDraft, PartitionUnitId, ProviderAccountId,
    ProviderId, ReasoningEffort, Role, RoleBudget, RolePolicy, SchemaVersion, SwarmConflictPolicy,
    SwarmCoordinator, SwarmGlobalCaps, SwarmOpen, SwarmPlan, SwarmPlanKind, SwarmReservationLedger,
    SwarmSeat, SwarmSelectionCriteria, SwarmStateClass, SwarmStopCondition, UtcTimestamp,
    coordinator_capabilities,
};

const ROOT: &str = "00000000-0000-4000-8000-000000000510";
const NODE: &str = "00000000-0000-4000-8000-000000000511";
const PROJECT: &str = "00000000-0000-4000-8000-000000000501";
const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 60_000;

fn id(name: &str) -> PartitionUnitId {
    PartitionUnitId::new(name).unwrap()
}

fn unit(
    name: &str,
    surfaces: &[&str],
    depends_on: &[&str],
    slot: Option<u32>,
) -> PartitionUnitDraft {
    PartitionUnitDraft {
        id: name.into(),
        surfaces: surfaces
            .iter()
            .map(|surface| (*surface).to_string())
            .collect(),
        depends_on: depends_on
            .iter()
            .map(|dependency| (*dependency).to_string())
            .collect(),
        preferred_slot: slot,
    }
}

fn plan(kind: SwarmPlanKind, agents: u32) -> SwarmPlan {
    let (shared, private, selection, conflict) = match kind {
        SwarmPlanKind::PartitionedInvestigation => (
            vec![SwarmStateClass::PartitionGraph],
            vec![SwarmStateClass::Workspace, SwarmStateClass::Transcript],
            SwarmSelectionCriteria::PartitionCoverage,
            SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize,
        ),
        SwarmPlanKind::CooperativeImplementation => (
            vec![
                SwarmStateClass::InterfaceContracts,
                SwarmStateClass::PartitionGraph,
            ],
            vec![SwarmStateClass::Workspace],
            SwarmSelectionCriteria::MergedVerification,
            SwarmConflictPolicy::DedicatedMergeUnit,
        ),
        SwarmPlanKind::CollaborativeResearch => (
            vec![SwarmStateClass::Blackboard],
            vec![SwarmStateClass::Transcript],
            SwarmSelectionCriteria::CorroboratedEvidence,
            SwarmConflictPolicy::ContestedUntilAdjudicated,
        ),
        SwarmPlanKind::CompetitiveCandidateRace => (
            vec![SwarmStateClass::EvaluationHarness],
            vec![
                SwarmStateClass::Workspace,
                SwarmStateClass::CandidateArtifacts,
                SwarmStateClass::Transcript,
            ],
            SwarmSelectionCriteria::IndependentComparison,
            SwarmConflictPolicy::RejectContamination,
        ),
    };
    let mut stops = vec![SwarmStopCondition::Success];
    if kind == SwarmPlanKind::CollaborativeResearch {
        stops.push(SwarmStopCondition::SufficientEvidence);
    }
    SwarmPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: ROOT.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        kind,
        agent_count: NonZeroU32::new(agents).unwrap(),
        shared_state: shared,
        private_state: private,
        selection,
        conflict_policy: conflict,
        stop_conditions: stops,
    }
}

fn draft(
    kind: SwarmPlanKind,
    slots: &[u32],
    units: Vec<PartitionUnitDraft>,
    interfaces: &[&str],
) -> PartitionDraft {
    PartitionDraft {
        plan: plan(kind, u32::try_from(slots.len()).unwrap()),
        slots: slots.to_vec(),
        units,
        interfaces: interfaces
            .iter()
            .map(|interface| (*interface).to_string())
            .collect(),
    }
}

fn graph(draft: &PartitionDraft) -> PartitionGraph {
    PartitionGraph::plan(draft).unwrap()
}

fn owner_surfaces(graph: &PartitionGraph, name: &str) -> Vec<String> {
    graph
        .owners
        .iter()
        .find(|owner| owner.id == id(name))
        .unwrap()
        .surfaces
        .clone()
}

fn resolution_kinds(graph: &PartitionGraph) -> (bool, bool, bool) {
    let mut repartition = false;
    let mut serialize = false;
    let mut merge = false;
    for resolution in &graph.resolutions {
        match resolution {
            PartitionResolution::Repartition { .. } => repartition = true,
            PartitionResolution::Serialize { .. } => serialize = true,
            PartitionResolution::DedicatedMerge { .. } => merge = true,
        }
    }
    (repartition, serialize, merge)
}

#[test]
fn disjoint_units_edit_concurrently() {
    let draft = draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["src/alpha.rs"], &[], Some(0)),
            unit("beta", &["src/beta.rs"], &[], Some(1)),
        ],
        &[],
    );
    let planned = graph(&draft);
    assert!(planned.overlaps.is_empty());
    assert!(planned.resolutions.is_empty());
    assert!(planned.edges.is_empty());
    let gate = planned.edit_gate();
    assert_eq!(gate.ready(), vec![id("alpha"), id("beta")]);
    gate.authorize_edit(&id("alpha"), "src/alpha.rs").unwrap();
    gate.authorize_edit(&id("beta"), "src/beta.rs").unwrap();
    let encoded = serde_json::to_value(&planned).unwrap();
    let decoded: PartitionGraph = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, planned);
}

#[test]
fn overlap_is_repartitioned_or_serialized_before_edits() {
    let draft = draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["src/a.rs", "src/shared.rs"], &[], Some(0)),
            unit("beta", &["src/b.rs", "src/shared.rs"], &[], Some(1)),
            unit("left", &["topic/auth"], &[], Some(0)),
            unit("right", &["topic/auth"], &[], Some(1)),
        ],
        &[],
    );
    let planned = graph(&draft);
    assert!(planned.overlaps.iter().any(|overlap| {
        overlap.surface == "src/shared.rs" && matches!(overlap.peer, OverlapPeer::Unit { .. })
    }));
    assert!(
        planned
            .overlaps
            .iter()
            .any(|overlap| overlap.surface == "topic/auth")
    );
    let (repartition, serialize, merge) = resolution_kinds(&planned);
    assert!(repartition);
    assert!(serialize);
    assert!(!merge);
    assert_eq!(
        owner_surfaces(&planned, "alpha"),
        vec!["src/a.rs".to_string(), "src/shared.rs".to_string()]
    );
    assert_eq!(
        owner_surfaces(&planned, "beta"),
        vec!["src/b.rs".to_string()]
    );
    assert_eq!(
        owner_surfaces(&planned, "left"),
        vec!["topic/auth".to_string()]
    );
    assert_eq!(
        owner_surfaces(&planned, "right"),
        vec!["topic/auth".to_string()]
    );
    assert!(planned.edges.iter().any(|edge| {
        edge.predecessor == id("left")
            && edge.successor == id("right")
            && edge.reason == DependencyReason::SerializedOverlap
    }));

    let mut gate = planned.edit_gate();
    assert_eq!(gate.ready(), vec![id("alpha"), id("beta"), id("left")]);
    gate.authorize_edit(&id("alpha"), "src/shared.rs").unwrap();
    gate.authorize_edit(&id("beta"), "src/b.rs").unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("beta"), "src/shared.rs"),
        Err(PartitionError::NotOwner { .. })
    ));
    gate.authorize_edit(&id("left"), "topic/auth").unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("right"), "topic/auth"),
        Err(PartitionError::PredecessorPending { .. })
    ));
    gate.complete(&id("left")).unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("left"), "topic/auth"),
        Err(PartitionError::AlreadyComplete(_))
    ));
    gate.authorize_edit(&id("right"), "topic/auth").unwrap();
}

#[test]
fn prefix_overlap_repartitions_when_a_remainder_exists() {
    let planned = graph(&draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("broad", &["src/engine", "docs/a.md"], &[], Some(0)),
            unit("narrow", &["src/engine/turn.rs"], &[], Some(1)),
        ],
        &[],
    ));
    assert!(
        planned
            .overlaps
            .iter()
            .any(|overlap| overlap.surface == "src/engine/turn.rs")
    );
    assert!(matches!(
        planned.resolutions[0],
        PartitionResolution::Repartition { .. }
    ));
    assert_eq!(
        owner_surfaces(&planned, "broad"),
        vec!["docs/a.md".to_string()]
    );
    assert_eq!(
        owner_surfaces(&planned, "narrow"),
        vec!["src/engine/turn.rs".to_string()]
    );
    let gate = planned.edit_gate();
    assert!(matches!(
        gate.authorize_edit(&id("broad"), "src/engine/turn.rs"),
        Err(PartitionError::NotOwner { .. })
    ));
    gate.authorize_edit(&id("narrow"), "src/engine/turn.rs")
        .unwrap();
    gate.authorize_edit(&id("broad"), "docs/a.md").unwrap();
}

#[test]
fn prefix_overlap_serializes_when_the_claim_cannot_split() {
    let planned = graph(&draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("broad", &["src/engine"], &[], Some(0)),
            unit("narrow", &["src/engine/turn.rs"], &[], Some(1)),
        ],
        &[],
    ));
    assert!(matches!(
        &planned.resolutions[0],
        PartitionResolution::Serialize {
            predecessor,
            successor,
            ..
        } if predecessor == &id("broad") && successor == &id("narrow")
    ));
    let mut gate = planned.edit_gate();
    assert_eq!(gate.ready(), vec![id("broad")]);
    gate.authorize_edit(&id("broad"), "src/engine/turn.rs")
        .unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("narrow"), "src/engine/turn.rs"),
        Err(PartitionError::PredecessorPending { .. })
    ));
    gate.complete(&id("broad")).unwrap();
    gate.authorize_edit(&id("narrow"), "src/engine/turn.rs")
        .unwrap();
}

#[test]
fn author_dependency_serializes_an_overlap_without_a_second_edge() {
    let planned = graph(&draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["topic/auth"], &[], Some(0)),
            unit("beta", &["topic/auth"], &["alpha"], Some(1)),
        ],
        &[],
    ));
    assert_eq!(planned.edges.len(), 1);
    assert_eq!(planned.edges[0].reason, DependencyReason::Author);
    assert!(matches!(
        &planned.resolutions[0],
        PartitionResolution::Serialize { predecessor, successor, .. }
            if predecessor == &id("alpha") && successor == &id("beta")
    ));
    let gate = planned.edit_gate();
    gate.authorize_edit(&id("alpha"), "topic/auth").unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("beta"), "topic/auth"),
        Err(PartitionError::PredecessorPending { .. })
    ));
}

#[test]
fn cooperative_overlap_is_owned_by_a_merge_unit() {
    let planned = graph(&draft(
        SwarmPlanKind::CooperativeImplementation,
        &[0, 1],
        vec![
            unit("alpha", &["src/a.rs", "src/lib.rs"], &[], Some(0)),
            unit("beta", &["src/b.rs", "src/lib.rs"], &[], Some(1)),
        ],
        &["src/api.rs"],
    ));
    assert!(
        planned
            .overlaps
            .iter()
            .any(|overlap| overlap.surface == "src/lib.rs")
    );
    let PartitionResolution::DedicatedMerge {
        merge_unit,
        slot,
        surfaces,
        contributors,
    } = &planned.resolutions[0]
    else {
        panic!("expected a dedicated merge unit");
    };
    assert_eq!(*slot, 0);
    assert_eq!(surfaces, &vec!["src/lib.rs".to_string()]);
    assert_eq!(contributors, &vec![id("alpha"), id("beta")]);
    assert_eq!(
        owner_surfaces(&planned, "alpha"),
        vec!["src/a.rs".to_string()]
    );
    assert_eq!(
        owner_surfaces(&planned, "beta"),
        vec!["src/b.rs".to_string()]
    );
    assert!(planned.owners.iter().any(|owner| {
        owner.id == *merge_unit
            && owner.role == PartitionRole::Merge
            && owner.surfaces == vec!["src/lib.rs".to_string()]
    }));
    assert!(
        planned
            .edges
            .iter()
            .all(|edge| edge.reason == DependencyReason::MergeGate)
    );

    let mut gate = planned.edit_gate();
    gate.authorize_edit(&id("alpha"), "src/a.rs").unwrap();
    gate.authorize_edit(&id("beta"), "src/b.rs").unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("alpha"), "src/lib.rs"),
        Err(PartitionError::NotOwner { .. })
    ));
    assert!(matches!(
        gate.authorize_edit(merge_unit, "src/lib.rs"),
        Err(PartitionError::PredecessorPending { .. })
    ));
    gate.complete(&id("alpha")).unwrap();
    assert!(matches!(
        gate.authorize_edit(merge_unit, "src/lib.rs"),
        Err(PartitionError::PredecessorPending { .. })
    ));
    gate.complete(&id("beta")).unwrap();
    gate.authorize_edit(merge_unit, "src/lib.rs").unwrap();
}

#[test]
fn cooperative_interface_edit_is_detected_before_the_merge() {
    let planned = graph(&draft(
        SwarmPlanKind::CooperativeImplementation,
        &[0, 1],
        vec![
            unit("alpha", &["src/api.rs"], &[], Some(0)),
            unit("beta", &["src/feature.rs"], &[], Some(1)),
        ],
        &["src/api.rs"],
    ));
    assert!(planned.overlaps.iter().any(|overlap| {
        overlap.unit == id("alpha")
            && overlap.surface == "src/api.rs"
            && matches!(overlap.peer, OverlapPeer::Interface)
    }));
    let merge = planned
        .owners
        .iter()
        .find(|owner| owner.role == PartitionRole::Merge)
        .unwrap();
    assert_eq!(merge.surfaces, vec!["src/api.rs".to_string()]);
    assert!(owner_surfaces(&planned, "alpha").is_empty());
    assert_eq!(
        owner_surfaces(&planned, "beta"),
        vec!["src/feature.rs".to_string()]
    );
    let mut gate = planned.edit_gate();
    gate.authorize_edit(&id("beta"), "src/feature.rs").unwrap();
    assert!(matches!(
        gate.authorize_edit(&id("alpha"), "src/api.rs"),
        Err(PartitionError::NotOwner { .. })
    ));
    gate.complete(&id("alpha")).unwrap();
    gate.authorize_edit(&merge.id, "src/api.rs").unwrap();
}

#[test]
fn identical_cooperative_claims_have_a_single_editor() {
    let planned = graph(&draft(
        SwarmPlanKind::CooperativeImplementation,
        &[0, 1],
        vec![
            unit("alpha", &["src/lib.rs"], &[], Some(0)),
            unit("beta", &["src/lib.rs"], &[], Some(1)),
        ],
        &[],
    ));
    assert!(!planned.overlaps.is_empty());
    let merge = planned
        .owners
        .iter()
        .find(|owner| owner.role == PartitionRole::Merge)
        .unwrap()
        .id
        .clone();
    let mut gate = planned.edit_gate();
    assert!(matches!(
        gate.authorize_edit(&id("alpha"), "src/lib.rs"),
        Err(PartitionError::NotOwner { .. })
    ));
    assert!(matches!(
        gate.authorize_edit(&id("beta"), "src/lib.rs"),
        Err(PartitionError::NotOwner { .. })
    ));
    gate.complete(&id("alpha")).unwrap();
    gate.complete(&id("beta")).unwrap();
    gate.authorize_edit(&merge, "src/lib.rs").unwrap();
}

#[test]
fn coordinator_slot_assignments_are_taken_as_given() {
    let swarm = plan(SwarmPlanKind::PartitionedInvestigation, 2);
    let mut bus = AgentBus::new();
    let coordinator_id = AgentIdentity {
        id: AgentId::generate(),
        project_id: PROJECT.parse().unwrap(),
        root_task_id: ROOT.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        attempt_id: AttemptId::generate(),
    };
    bus.register(coordinator_id).unwrap();
    let lease = bus
        .grant_lease(
            coordinator_id.id,
            coordinator_capabilities(),
            UtcTimestamp::from_unix_millis(NOW),
            UtcTimestamp::from_unix_millis(EXPIRES),
        )
        .unwrap();
    let mut ledger = SwarmReservationLedger::new(SwarmGlobalCaps {
        tokens: 100,
        spend_pico_usd: 20,
        live_attempts: 2,
    });
    let coordinator = SwarmCoordinator::open(
        &bus,
        &mut ledger,
        &lease,
        SwarmOpen {
            plan: swarm.clone(),
            seats: vec![SwarmSeat {
                assignment: NodeRole {
                    policy: RolePolicy {
                        role: Role::Executor,
                        preferred_route: Some(ModelRoute {
                            provider_id: ProviderId("fixture".into()),
                            account_id: ProviderAccountId::generate(),
                            model_id: ModelId("exec".into()),
                        }),
                        reasoning_effort: Some(ReasoningEffort("medium".into())),
                        fallback_routes: Vec::new(),
                        budget: RoleBudget::Inherit {},
                    },
                    agents: NonZeroU32::new(2).unwrap(),
                },
                tokens: 40,
                spend_pico_usd: 10,
                slot_budgets: vec![
                    AgentBudget {
                        tokens: 20,
                        spend_pico_usd: 5,
                    },
                    AgentBudget {
                        tokens: 20,
                        spend_pico_usd: 5,
                    },
                ],
            }],
            envelope: AgentBudget {
                tokens: 40,
                spend_pico_usd: 10,
            },
        },
        UtcTimestamp::from_unix_millis(NOW),
    )
    .unwrap();
    let assignments = coordinator.assignments();
    assert_eq!(
        assignments
            .iter()
            .map(|assignment| assignment.slot)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    let planned = graph(&PartitionDraft::from_assignments(
        swarm,
        assignments,
        vec![
            unit("alpha", &["src/alpha.rs"], &[], None),
            unit("beta", &["src/beta.rs"], &[], None),
        ],
    ));
    assert_eq!(planned.owners[0].slot, assignments[0].slot);
    assert_eq!(planned.owners[1].slot, assignments[1].slot);
    assert_eq!(planned.kind, SwarmPlanKind::PartitionedInvestigation);
}

#[test]
fn unassigned_units_follow_slot_order() {
    let planned = graph(&draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[1, 0],
        vec![
            unit("alpha", &["src/alpha.rs"], &[], None),
            unit("beta", &["src/beta.rs"], &[], None),
        ],
        &[],
    ));
    assert_eq!(planned.owners[0].slot, 1);
    assert_eq!(planned.owners[1].slot, 0);
}

#[test]
fn rejects_kinds_cycles_and_bad_claims() {
    let research = draft(
        SwarmPlanKind::CollaborativeResearch,
        &[0, 1],
        vec![
            unit("alpha", &["topic/a"], &[], Some(0)),
            unit("beta", &["topic/b"], &[], Some(1)),
        ],
        &[],
    );
    assert!(matches!(
        PartitionGraph::plan(&research),
        Err(PartitionError::KindNotPartitionable {
            kind: SwarmPlanKind::CollaborativeResearch
        })
    ));
    let race = draft(
        SwarmPlanKind::CompetitiveCandidateRace,
        &[0, 1],
        vec![
            unit("alpha", &["src/a.rs"], &[], Some(0)),
            unit("beta", &["src/b.rs"], &[], Some(1)),
        ],
        &[],
    );
    assert!(matches!(
        PartitionGraph::plan(&race),
        Err(PartitionError::KindNotPartitionable {
            kind: SwarmPlanKind::CompetitiveCandidateRace
        })
    ));

    let interfaces = draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["src/a.rs"], &[], Some(0)),
            unit("beta", &["src/b.rs"], &[], Some(1)),
        ],
        &["src/api.rs"],
    );
    assert!(matches!(
        PartitionGraph::plan(&interfaces),
        Err(PartitionError::InterfacesOnlyForCooperative)
    ));

    let cycle = draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["src/a.rs"], &["beta"], Some(0)),
            unit("beta", &["src/b.rs"], &["alpha"], Some(1)),
        ],
        &[],
    );
    assert!(matches!(
        PartitionGraph::plan(&cycle),
        Err(PartitionError::DependencyCycle)
    ));

    let unknown_slot = draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["src/a.rs"], &[], Some(4)),
            unit("beta", &["src/b.rs"], &[], Some(1)),
        ],
        &[],
    );
    assert!(matches!(
        PartitionGraph::plan(&unknown_slot),
        Err(PartitionError::UnknownSlot { slot: 4, .. })
    ));

    let self_overlap = draft(
        SwarmPlanKind::PartitionedInvestigation,
        &[0, 1],
        vec![
            unit("alpha", &["src", "src/a.rs"], &[], Some(0)),
            unit("beta", &["src/b.rs"], &[], Some(1)),
        ],
        &[],
    );
    assert!(matches!(
        PartitionGraph::plan(&self_overlap),
        Err(PartitionError::SelfOverlap { .. })
    ));

    let short = PartitionDraft {
        plan: plan(SwarmPlanKind::PartitionedInvestigation, 2),
        slots: vec![0],
        units: vec![unit("alpha", &["src/a.rs"], &[], Some(0))],
        interfaces: Vec::new(),
    };
    assert!(matches!(
        PartitionGraph::plan(&short),
        Err(PartitionError::SlotCount {
            declared: 2,
            slots: 1
        })
    ));

    assert!(matches!(
        PartitionGraph::plan(&draft(
            SwarmPlanKind::PartitionedInvestigation,
            &[0, 1],
            vec![
                unit("alpha", &["../secret"], &[], Some(0)),
                unit("beta", &["src/b.rs"], &[], Some(1)),
            ],
            &[],
        )),
        Err(PartitionError::InvalidSurface)
    ));

    let reserved = BTreeSet::from([id("alpha")]);
    assert!(reserved.contains(&id("alpha")));
    assert!(PartitionUnitId::new("merge:1").is_err());
}
