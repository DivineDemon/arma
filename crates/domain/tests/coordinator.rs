//! P15.04: the swarm coordinator assigns agents and the admission scheduler
//! respects global caps and nested reservations.

#[path = "coordinator/convergence.rs"]
mod convergence;
#[path = "coordinator/merge.rs"]
mod merge;
#[path = "coordinator/swarm_gate.rs"]
mod swarm_gate;

use std::collections::BTreeSet;
use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{
    AgentBudget, AgentBus, AgentBusError, AgentCapability, AgentId, AgentIdentity,
    AgentMessageDraft, AgentMessageKind, AttemptId, CapabilityLease, CoordinatorError,
    IsolatedWorkspace, ModelId, ModelRoute, NodeRole, ProviderAccountId, ProviderId,
    ReasoningEffort, ReservationRequest, Role, RoleBudget, RolePolicy, SchemaVersion,
    SwarmConflictPolicy, SwarmCoordinator, SwarmGlobalCaps, SwarmOpen, SwarmPlan, SwarmPlanError,
    SwarmPlanKind, SwarmReservationLedger, SwarmSeat, SwarmSelectionCriteria, SwarmStateClass,
    SwarmStopCondition, UtcTimestamp, coordinator_capabilities, worker_capabilities,
};

const PROJECT: &str = "00000000-0000-4000-8000-000000000301";
const TASK: &str = "00000000-0000-4000-8000-000000000311";
const NODE: &str = "00000000-0000-4000-8000-000000000321";
const OTHER_NODE: &str = "00000000-0000-4000-8000-000000000322";

const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 60_000;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn budget(tokens: u64, spend: u64) -> AgentBudget {
    AgentBudget {
        tokens,
        spend_pico_usd: spend,
    }
}

fn caps(tokens: u64, spend: u64, live: u64) -> SwarmGlobalCaps {
    SwarmGlobalCaps {
        tokens,
        spend_pico_usd: spend,
        live_attempts: live,
    }
}

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn identity(node: &str) -> AgentIdentity {
    AgentIdentity {
        id: AgentId::generate(),
        project_id: PROJECT.parse().unwrap(),
        root_task_id: TASK.parse().unwrap(),
        node_id: node.parse().unwrap(),
        attempt_id: AttemptId::generate(),
    }
}

fn enroll(
    bus: &mut AgentBus,
    node: &str,
    capabilities: BTreeSet<AgentCapability>,
) -> (AgentIdentity, CapabilityLease) {
    let agent = identity(node);
    bus.register(agent).unwrap();
    let lease = bus
        .grant_lease(agent.id, capabilities, at(NOW), at(EXPIRES))
        .unwrap();
    (agent, lease)
}

fn plan(
    kind: SwarmPlanKind,
    agents: u32,
    shared: &[SwarmStateClass],
    private: &[SwarmStateClass],
) -> SwarmPlan {
    let (selection, conflict, stops): (
        SwarmSelectionCriteria,
        SwarmConflictPolicy,
        Vec<SwarmStopCondition>,
    ) = match kind {
        SwarmPlanKind::CollaborativeResearch => (
            SwarmSelectionCriteria::CorroboratedEvidence,
            SwarmConflictPolicy::ContestedUntilAdjudicated,
            vec![
                SwarmStopCondition::Success,
                SwarmStopCondition::SufficientEvidence,
            ],
        ),
        SwarmPlanKind::PartitionedInvestigation => (
            SwarmSelectionCriteria::PartitionCoverage,
            SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize,
            vec![SwarmStopCondition::Success],
        ),
        SwarmPlanKind::CooperativeImplementation => (
            SwarmSelectionCriteria::MergedVerification,
            SwarmConflictPolicy::DedicatedMergeUnit,
            vec![SwarmStopCondition::Success],
        ),
        SwarmPlanKind::CompetitiveCandidateRace => (
            SwarmSelectionCriteria::IndependentComparison,
            SwarmConflictPolicy::RejectContamination,
            vec![SwarmStopCondition::Success],
        ),
    };
    SwarmPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: TASK.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        kind,
        agent_count: NonZeroU32::new(agents).unwrap(),
        shared_state: shared.to_vec(),
        private_state: private.to_vec(),
        selection,
        conflict_policy: conflict,
        stop_conditions: stops,
    }
}

fn research(agents: u32) -> SwarmPlan {
    plan(
        SwarmPlanKind::CollaborativeResearch,
        agents,
        &[SwarmStateClass::Blackboard],
        &[SwarmStateClass::Transcript],
    )
}

fn partitioned(agents: u32) -> SwarmPlan {
    plan(
        SwarmPlanKind::PartitionedInvestigation,
        agents,
        &[SwarmStateClass::PartitionGraph],
        &[SwarmStateClass::Workspace, SwarmStateClass::Transcript],
    )
}

fn race(agents: u32) -> SwarmPlan {
    plan(
        SwarmPlanKind::CompetitiveCandidateRace,
        agents,
        &[SwarmStateClass::EvaluationHarness],
        &[
            SwarmStateClass::Workspace,
            SwarmStateClass::CandidateArtifacts,
            SwarmStateClass::Transcript,
        ],
    )
}

fn seat(
    role: Role,
    model: &str,
    effort: &str,
    agents: u32,
    tokens: u64,
    spend: u64,
    slots: Vec<AgentBudget>,
) -> SwarmSeat {
    SwarmSeat {
        assignment: NodeRole {
            policy: RolePolicy {
                role,
                preferred_route: Some(route(model)),
                reasoning_effort: Some(ReasoningEffort(effort.into())),
                fallback_routes: Vec::new(),
                budget: RoleBudget::Inherit {},
            },
            agents: NonZeroU32::new(agents).unwrap(),
        },
        tokens,
        spend_pico_usd: spend,
        slot_budgets: slots,
    }
}

fn open_with(
    bus: &AgentBus,
    ledger: &mut SwarmReservationLedger,
    lease: &CapabilityLease,
    plan: SwarmPlan,
    seats: Vec<SwarmSeat>,
    envelope: AgentBudget,
) -> Result<SwarmCoordinator, CoordinatorError> {
    SwarmCoordinator::open(
        bus,
        ledger,
        lease,
        SwarmOpen {
            plan,
            seats,
            envelope,
        },
        at(NOW),
    )
}

fn spawn_slot(
    coordinator: &mut SwarmCoordinator,
    bus: &mut AgentBus,
    ledger: &mut SwarmReservationLedger,
    lease: &CapabilityLease,
    slot: u32,
    attempt: AttemptId,
) -> Result<arma_domain::SpawnedAgent, CoordinatorError> {
    coordinator.spawn(
        bus,
        ledger,
        lease,
        arma_domain::SpawnRequest {
            slot,
            agent_id: AgentId::generate(),
            attempt_id: attempt,
            now: at(NOW),
            expires_at: at(EXPIRES),
        },
    )
}

fn request(
    parent: arma_domain::ReservationId,
    tokens: u64,
    spend: u64,
    live: bool,
) -> ReservationRequest {
    ReservationRequest {
        parent,
        budget: budget(tokens, spend),
        live,
    }
}

#[test]
fn scheduler_respects_global_caps_and_nested_reservations() {
    let mut ledger = SwarmReservationLedger::new(caps(100, 100, 2));
    let swarm = ledger.reserve(None, budget(80, 40), false).unwrap();
    assert_eq!(ledger.global_remaining(), budget(20, 60));
    assert!(matches!(
        ledger.reserve(None, budget(30, 1), false),
        Err(CoordinatorError::GlobalCap {
            dimension: arma_domain::SwarmBudgetDimension::Tokens
        })
    ));
    assert_eq!(ledger.global_remaining(), budget(20, 60));

    let role = ledger.reserve(Some(swarm), budget(50, 10), false).unwrap();
    assert_eq!(ledger.remaining(swarm).unwrap(), budget(30, 30));
    assert_eq!(ledger.global_remaining(), budget(20, 60));

    let pair = ledger
        .schedule(&[request(role, 30, 1, true), request(role, 30, 1, true)])
        .unwrap();
    assert_eq!(pair.admitted, vec![0]);
    assert!(pair.deferred_global.is_empty());
    assert_eq!(pair.deferred_nested.len(), 1);
    assert_eq!(pair.deferred_nested[0].index, 1);
    assert_eq!(
        pair.deferred_nested[0].dimension,
        arma_domain::SwarmBudgetDimension::Tokens
    );
    assert_eq!(ledger.remaining(role).unwrap(), budget(50, 10));

    let capped = ledger
        .schedule(&[
            request(role, 10, 1, true),
            request(role, 10, 1, true),
            request(role, 10, 1, true),
        ])
        .unwrap();
    assert_eq!(capped.admitted, vec![0, 1]);
    assert_eq!(capped.deferred_global.len(), 1);
    assert_eq!(
        capped.deferred_global[0].dimension,
        arma_domain::SwarmBudgetDimension::LiveAttempts
    );
    assert_eq!(ledger.live_count(), 0);

    let agent = ledger.reserve(Some(role), budget(30, 1), true).unwrap();
    assert_eq!(ledger.live_count(), 1);
    assert_eq!(ledger.remaining(role).unwrap(), budget(20, 9));
    assert_eq!(ledger.global_remaining(), budget(20, 60));
    assert_eq!(ledger.remaining(swarm).unwrap(), budget(30, 30));
    ledger.release(agent).unwrap();
    assert_eq!(ledger.live_count(), 0);
    assert_eq!(ledger.remaining(role).unwrap(), budget(50, 10));
    assert_eq!(ledger.global_remaining(), budget(20, 60));

    assert!(matches!(
        ledger.reserve(Some(role), budget(1, 11), false),
        Err(CoordinatorError::NestedReservation {
            dimension: arma_domain::SwarmBudgetDimension::SpendPicoUsd
        })
    ));

    let mut wide = SwarmReservationLedger::new(caps(200, 50, 4));
    let parent = wide.reserve(None, budget(70, 5), false).unwrap();
    let before = wide.remaining(parent).unwrap();
    let skipped = wide
        .schedule(&[
            request(parent, 60, 1, false),
            request(parent, 60, 1, false),
            request(parent, 10, 1, false),
        ])
        .unwrap();
    assert_eq!(skipped.admitted, vec![0, 2]);
    assert_eq!(skipped.deferred_nested[0].index, 1);
    assert_eq!(
        skipped.deferred_nested[0].dimension,
        arma_domain::SwarmBudgetDimension::Tokens
    );
    let again = wide
        .schedule(&[
            request(parent, 60, 1, false),
            request(parent, 60, 1, false),
            request(parent, 10, 1, false),
        ])
        .unwrap();
    assert_eq!(again, skipped);
    assert_eq!(wide.remaining(parent).unwrap(), before);

    let spend = wide
        .schedule(&[request(parent, 1, 3, false), request(parent, 1, 3, false)])
        .unwrap();
    assert_eq!(spend.admitted, vec![0]);
    assert_eq!(
        spend.deferred_nested[0].dimension,
        arma_domain::SwarmBudgetDimension::SpendPicoUsd
    );

    let mut bus = AgentBus::new();
    let (_, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
    let mut swarm_ledger = SwarmReservationLedger::new(caps(1_000, 100, 2));
    let mut coordinator = open_with(
        &bus,
        &mut swarm_ledger,
        &lease,
        partitioned(2),
        vec![seat(
            Role::Executor,
            "exec-model",
            "medium",
            2,
            100,
            10,
            vec![budget(60, 1), budget(60, 1)],
        )],
        budget(100, 10),
    )
    .unwrap();
    let planned = coordinator.schedule(&swarm_ledger).unwrap();
    assert_eq!(planned.admitted, vec![0]);
    assert_eq!(planned.deferred_nested.len(), 1);
    assert_eq!(planned.deferred_nested[0].slot, 1);
    assert_eq!(
        planned.deferred_nested[0].dimension,
        arma_domain::SwarmBudgetDimension::Tokens
    );
    assert!(planned.deferred_global.is_empty());

    spawn_slot(
        &mut coordinator,
        &mut bus,
        &mut swarm_ledger,
        &lease,
        0,
        AttemptId::generate(),
    )
    .unwrap();
    assert_eq!(swarm_ledger.global_remaining(), budget(900, 90));
    assert_eq!(swarm_ledger.live_count(), 1);
    let blocked = spawn_slot(
        &mut coordinator,
        &mut bus,
        &mut swarm_ledger,
        &lease,
        1,
        AttemptId::generate(),
    );
    assert!(matches!(
        blocked,
        Err(CoordinatorError::NestedReservation {
            dimension: arma_domain::SwarmBudgetDimension::Tokens
        })
    ));
    assert_eq!(swarm_ledger.global_remaining(), budget(900, 90));
    assert_eq!(swarm_ledger.live_count(), 1);
    let still = coordinator.schedule(&swarm_ledger).unwrap();
    assert!(still.admitted.is_empty());
    assert_eq!(still.deferred_nested[0].slot, 1);

    assert!(matches!(
        coordinator.close(&mut swarm_ledger),
        Err(CoordinatorError::AgentsStillLive)
    ));
    coordinator
        .release_agent(&mut bus, &mut swarm_ledger, &lease, 0, at(NOW))
        .unwrap();
    coordinator.close(&mut swarm_ledger).unwrap();
    assert_eq!(swarm_ledger.global_remaining(), budget(1_000, 100));
    assert_eq!(swarm_ledger.live_count(), 0);
}

#[test]
fn coordinator_assigns_roles_models_effort_and_budgets() {
    let mut bus = AgentBus::new();
    let (_, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
    let mut ledger = SwarmReservationLedger::new(caps(100, 25, 4));
    let mut coordinator = open_with(
        &bus,
        &mut ledger,
        &lease,
        research(2),
        vec![
            seat(
                Role::Researcher,
                "research-model",
                "high",
                1,
                30,
                10,
                Vec::new(),
            ),
            seat(Role::Executor, "exec-model", "low", 1, 70, 15, Vec::new()),
        ],
        budget(100, 25),
    )
    .unwrap();
    let assignments = coordinator.assignments();
    assert_eq!(assignments.len(), 2);
    assert_eq!(assignments[0].slot, 0);
    assert_eq!(assignments[0].role, Role::Researcher);
    assert_eq!(
        assignments[0].model.model_id,
        ModelId("research-model".into())
    );
    assert_eq!(assignments[0].effort, Some(ReasoningEffort("high".into())));
    assert_eq!(assignments[0].budget, budget(30, 10));
    assert_eq!(assignments[1].role, Role::Executor);
    assert_eq!(assignments[1].model.model_id, ModelId("exec-model".into()));
    assert_eq!(assignments[1].effort, Some(ReasoningEffort("low".into())));
    assert_eq!(assignments[1].budget, budget(70, 15));
    assert_ne!(
        assignments[0].parent_reservation,
        assignments[1].parent_reservation
    );
    assert!(!coordinator.isolates_code());
    coordinator.close(&mut ledger).unwrap();
    assert_eq!(ledger.global_remaining(), budget(100, 25));

    let mut split = open_with(
        &bus,
        &mut ledger,
        &lease,
        research(2),
        vec![seat(
            Role::Executor,
            "exec-model",
            "low",
            2,
            5,
            5,
            Vec::new(),
        )],
        budget(5, 5),
    )
    .unwrap();
    let slots = split.assignments();
    assert_eq!(slots[0].budget, budget(3, 3));
    assert_eq!(slots[1].budget, budget(2, 2));
    assert_eq!(slots[0].model.model_id, slots[1].model.model_id);
    assert_eq!(slots[0].effort, slots[1].effort);
    assert_eq!(slots[0].parent_reservation, slots[1].parent_reservation);
    split.close(&mut ledger).unwrap();
    assert_eq!(ledger.global_remaining(), budget(100, 25));
}

#[test]
fn open_rejects_caps_authoring_and_inconsistent_seats() {
    let mut bus = AgentBus::new();
    let (_, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
    let mut authoring = coordinator_capabilities();
    authoring.insert(AgentCapability::Send);
    let (_, author_lease) = enroll(&mut bus, NODE, authoring);
    let (_, foreign) = enroll(&mut bus, OTHER_NODE, coordinator_capabilities());
    let mut ledger = SwarmReservationLedger::new(caps(100, 100, 4));

    let base = vec![seat(
        Role::Executor,
        "exec-model",
        "low",
        2,
        40,
        4,
        Vec::new(),
    )];
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(1),
            base.clone(),
            budget(40, 4),
        ),
        Err(CoordinatorError::Plan(
            SwarmPlanError::AgentCountTooSmall { .. }
        ))
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &author_lease,
            research(2),
            base.clone(),
            budget(40, 4),
        ),
        Err(CoordinatorError::CoordinatorMustNotAuthor)
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &foreign,
            research(2),
            base.clone(),
            budget(40, 4),
        ),
        Err(CoordinatorError::ScopeMismatch)
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            base.clone(),
            budget(101, 4),
        ),
        Err(CoordinatorError::GlobalCap {
            dimension: arma_domain::SwarmBudgetDimension::Tokens
        })
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            vec![
                seat(
                    Role::Researcher,
                    "research-model",
                    "high",
                    1,
                    60,
                    1,
                    Vec::new()
                ),
                seat(Role::Executor, "exec-model", "low", 1, 60, 1, Vec::new()),
            ],
            budget(100, 10),
        ),
        Err(CoordinatorError::SeatsOverSwarm {
            dimension: arma_domain::SwarmBudgetDimension::Tokens
        })
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            vec![seat(
                Role::Executor,
                "exec-model",
                "low",
                1,
                40,
                4,
                Vec::new()
            )],
            budget(40, 4),
        ),
        Err(CoordinatorError::AgentCountMismatch {
            declared: 2,
            seats: 1
        })
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            vec![
                seat(Role::Executor, "exec-model", "low", 1, 20, 1, Vec::new()),
                seat(Role::Executor, "exec-model", "low", 1, 20, 1, Vec::new()),
            ],
            budget(40, 4),
        ),
        Err(CoordinatorError::DuplicateRole(Role::Executor))
    ));

    let mut capped = seat(Role::Executor, "exec-model", "low", 2, 40, 5, Vec::new());
    capped.assignment.policy.budget = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(2).unwrap(),
    };
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            vec![capped],
            budget(40, 10)
        ),
        Err(CoordinatorError::RoleSpendOverCap {
            role: Role::Executor,
            requested: 5,
            ceiling: 2
        })
    ));
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            vec![seat(
                Role::Executor,
                "exec-model",
                "low",
                2,
                50,
                4,
                vec![budget(80, 1), budget(10, 1)],
            )],
            budget(50, 4),
        ),
        Err(CoordinatorError::SlotOverSeat {
            slot: 0,
            dimension: arma_domain::SwarmBudgetDimension::Tokens
        })
    ));

    let mut missing = seat(Role::Executor, "exec-model", "low", 2, 40, 4, Vec::new());
    missing.assignment.policy.preferred_route = None;
    assert!(matches!(
        open_with(
            &bus,
            &mut ledger,
            &lease,
            research(2),
            vec![missing],
            budget(40, 4)
        ),
        Err(CoordinatorError::MissingModel {
            role: Role::Executor
        })
    ));
    assert_eq!(ledger.global_remaining(), budget(100, 100));
    assert_eq!(bus.message_count(), 0);
}

#[test]
fn attempts_are_unique_workspaces_are_isolated_and_agents_cannot_self_spawn() {
    let mut bus = AgentBus::new();
    let (coordinator_agent, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
    let mut ledger = SwarmReservationLedger::new(caps(200, 40, 2));
    let mut coordinator = open_with(
        &bus,
        &mut ledger,
        &lease,
        partitioned(2),
        vec![seat(
            Role::Executor,
            "exec-model",
            "medium",
            2,
            80,
            8,
            Vec::new(),
        )],
        budget(80, 8),
    )
    .unwrap();
    assert!(coordinator.isolates_code());
    assert!(coordinator.blackboard().is_none());

    let first_attempt = AttemptId::generate();
    let first = spawn_slot(
        &mut coordinator,
        &mut bus,
        &mut ledger,
        &lease,
        0,
        first_attempt,
    )
    .unwrap();
    let second = spawn_slot(
        &mut coordinator,
        &mut bus,
        &mut ledger,
        &lease,
        1,
        AttemptId::generate(),
    )
    .unwrap();
    assert_ne!(first.identity.attempt_id, second.identity.attempt_id);
    assert_ne!(first.identity.id, second.identity.id);
    assert_ne!(first.identity.id, coordinator_agent.id);
    assert_ne!(second.identity.id, coordinator_agent.id);
    assert!(!first.lease.capabilities.contains(&AgentCapability::Act));
    assert!(first.lease.capabilities.contains(&AgentCapability::Send));
    assert_eq!(first.lease.capabilities, worker_capabilities());
    assert_eq!(bus.message_count(), 0);

    let left = first.workspace.clone().unwrap();
    let right = second.workspace.clone().unwrap();
    assert_ne!(left.key, right.key);
    assert!(!left.key.starts_with(&right.key));
    assert!(!right.key.starts_with(&left.key));
    assert!(left.key.contains(&first.identity.attempt_id.to_string()));
    assert!(right.key.contains(&second.identity.attempt_id.to_string()));
    assert!(left.key.contains("/0/"));
    assert!(right.key.contains("/1/"));
    assert_eq!(
        left,
        IsolatedWorkspace {
            attempt_id: first.identity.attempt_id,
            slot: 0,
            key: format!(
                "workspaces/{NODE}/{}/{}",
                first.slot, first.identity.attempt_id
            ),
        }
    );

    assert!(matches!(
        spawn_slot(
            &mut coordinator,
            &mut bus,
            &mut ledger,
            &lease,
            0,
            AttemptId::generate(),
        ),
        Err(CoordinatorError::SlotOccupied(0))
    ));
    assert!(matches!(
        coordinator.spawn(
            &mut bus,
            &mut ledger,
            &first.lease,
            arma_domain::SpawnRequest {
                slot: 0,
                agent_id: AgentId::generate(),
                attempt_id: AttemptId::generate(),
                now: at(NOW),
                expires_at: at(EXPIRES),
            },
        ),
        Err(CoordinatorError::CoordinatorLeaseRequired)
    ));

    let (_, rogue) = enroll(
        &mut bus,
        NODE,
        BTreeSet::from([
            AgentCapability::Act,
            AgentCapability::Send,
            AgentCapability::Receive,
            AgentCapability::Read,
        ]),
    );
    assert!(matches!(
        coordinator.spawn(
            &mut bus,
            &mut ledger,
            &rogue,
            arma_domain::SpawnRequest {
                slot: 0,
                agent_id: AgentId::generate(),
                attempt_id: AttemptId::generate(),
                now: at(NOW),
                expires_at: at(EXPIRES),
            },
        ),
        Err(CoordinatorError::CoordinatorLeaseRequired)
    ));
    assert_eq!(ledger.live_count(), 2);
    assert_eq!(bus.message_count(), 0);

    coordinator
        .release_agent(&mut bus, &mut ledger, &lease, 0, at(NOW))
        .unwrap();
    assert_eq!(ledger.live_count(), 1);
    assert!(matches!(
        spawn_slot(
            &mut coordinator,
            &mut bus,
            &mut ledger,
            &lease,
            0,
            first_attempt,
        ),
        Err(CoordinatorError::AttemptReused(_))
    ));
    assert!(matches!(
        spawn_slot(
            &mut coordinator,
            &mut bus,
            &mut ledger,
            &lease,
            0,
            coordinator_agent.attempt_id,
        ),
        Err(CoordinatorError::AttemptReused(_))
    ));
    assert!(matches!(
        coordinator.spawn(
            &mut bus,
            &mut ledger,
            &lease,
            arma_domain::SpawnRequest {
                slot: 0,
                agent_id: coordinator_agent.id,
                attempt_id: AttemptId::generate(),
                now: at(NOW),
                expires_at: at(EXPIRES),
            },
        ),
        Err(CoordinatorError::CoordinatorCannotSpawn)
    ));
    let replacement = spawn_slot(
        &mut coordinator,
        &mut bus,
        &mut ledger,
        &lease,
        0,
        AttemptId::generate(),
    )
    .unwrap();
    let replaced = replacement.workspace.unwrap();
    assert_ne!(replaced.key, left.key);
    assert!(!replaced.key.starts_with(&left.key));
    assert!(!left.key.starts_with(&replaced.key));

    coordinator
        .release_agent(&mut bus, &mut ledger, &lease, 0, at(NOW))
        .unwrap();
    coordinator
        .release_agent(&mut bus, &mut ledger, &lease, 1, at(NOW))
        .unwrap();
    coordinator.close(&mut ledger).unwrap();
    assert_eq!(ledger.global_remaining(), budget(200, 40));
}

#[test]
fn shared_blackboard_is_mounted_and_context_is_retrieval() {
    let mut bus = AgentBus::new();
    let (coordinator_agent, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
    let mut ledger = SwarmReservationLedger::new(caps(100, 20, 2));
    let mut coordinator = open_with(
        &bus,
        &mut ledger,
        &lease,
        research(2),
        vec![seat(
            Role::Researcher,
            "research-model",
            "high",
            2,
            20,
            4,
            Vec::new(),
        )],
        budget(20, 4),
    )
    .unwrap();
    assert!(coordinator.blackboard().is_some());
    assert!(!coordinator.isolates_code());

    let worker = spawn_slot(
        &mut coordinator,
        &mut bus,
        &mut ledger,
        &lease,
        0,
        AttemptId::generate(),
    )
    .unwrap();
    assert!(worker.workspace.is_none());
    let question = bus
        .publish(
            &worker.lease,
            at(NOW),
            AgentMessageDraft {
                recipient: coordinator_agent.id,
                kind: AgentMessageKind::Question,
                body: "which source should we read?".into(),
            },
        )
        .unwrap();
    let worker_context = coordinator
        .agent_context(&bus, &worker.lease, at(NOW))
        .unwrap();
    let coordinator_context = coordinator.agent_context(&bus, &lease, at(NOW)).unwrap();
    assert!(worker_context.claims.is_empty());
    assert!(worker_context.evidence_messages.is_empty());
    assert!(coordinator_context.evidence_messages.is_empty());
    let delivered = bus.deliver(&lease, at(NOW)).unwrap();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].id, question.id);
    assert!(matches!(
        bus.publish(
            &lease,
            at(NOW),
            AgentMessageDraft {
                recipient: worker.identity.id,
                kind: AgentMessageKind::Finding,
                body: "the coordinator does not author this".into(),
            },
        ),
        Err(AgentBusError::MissingCapability(AgentCapability::Send))
    ));

    coordinator
        .release_agent(&mut bus, &mut ledger, &lease, 0, at(NOW))
        .unwrap();
    coordinator.close(&mut ledger).unwrap();

    let mut race_ledger = SwarmReservationLedger::new(caps(80, 8, 2));
    let mut race = open_with(
        &bus,
        &mut race_ledger,
        &lease,
        race(2),
        vec![seat(
            Role::Executor,
            "exec-model",
            "medium",
            2,
            80,
            8,
            Vec::new(),
        )],
        budget(80, 8),
    )
    .unwrap();
    assert!(race.blackboard().is_none());
    assert!(race.isolates_code());
    assert!(matches!(
        race.agent_context(&bus, &lease, at(NOW)),
        Err(CoordinatorError::BlackboardNotMounted)
    ));
    let candidate = spawn_slot(
        &mut race,
        &mut bus,
        &mut race_ledger,
        &lease,
        0,
        AttemptId::generate(),
    )
    .unwrap();
    assert!(candidate.workspace.is_some());
    race.release_agent(&mut bus, &mut race_ledger, &lease, 0, at(NOW))
        .unwrap();
    race.close(&mut race_ledger).unwrap();
}
