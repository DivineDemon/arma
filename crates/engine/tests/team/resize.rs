//! P16.09: resize on marginal benefit, route optional progress, and coordinate overlap.

use std::collections::{BTreeMap, BTreeSet};

use arma_engine::team_resize::{
    ContractSeat, NoticeClass, OverlapRequest, RecipientInterest, ResizeConstraints, ResizeRefusal,
    ResizeWorker, ResourceSeat, RouteControl, RouteRequest, TeamNotice, TeamResizeCosts,
    TeamResizeRequest, TestSeat, UnitProgress, WorkPosture, decide_team_resize, notice_class,
    partition_parallel, route_notices,
};
use arma_intelligence::{EmployeeQueue, QueuedTeamWork, TeamAllocation};

use super::*;

fn costs(repeated: u64, coordination: u64, rework: u64, cancellation: u64) -> TeamResizeCosts {
    TeamResizeCosts {
        repeated_context: repeated,
        coordination,
        rework,
        cancellation,
    }
}

fn budget(tokens: u64) -> TeamBudget {
    TeamBudget {
        tokens,
        spend_pico_usd: 0,
        attempts: 4,
        time_ms: 60_000,
    }
}

fn demand(tokens: u64) -> TeamBudget {
    TeamBudget {
        tokens,
        spend_pico_usd: 0,
        attempts: 1,
        time_ms: 1_000,
    }
}

fn observation(gross: u64, completed_millionths: u32, posture: WorkPosture) -> UnitProgress {
    UnitProgress {
        gross_benefit: gross,
        completed_millionths,
        posture,
    }
}

fn seat(
    agent: AgentId,
    seated: bool,
    keep: TeamResizeCosts,
    transfer: TeamResizeCosts,
    tokens: u64,
) -> ResizeWorker {
    ResizeWorker {
        agent,
        seated,
        keep,
        transfer,
        remaining: budget(tokens),
    }
}

fn queued(unit: WorkUnitId) -> QueuedTeamWork {
    QueuedTeamWork {
        unit,
        route: ModelRoute {
            provider_id: ProviderId("offline".into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId("policy".into()),
        },
        effort: None,
        estimated_start: NOW,
        estimated_finish: NOW,
        latest_start: NOW,
    }
}

struct Crew {
    mandate: TeamMandate,
    plan: TeamWorkPlan,
    busy: AgentId,
    idle: AgentId,
    spare: AgentId,
    kept: WorkUnitId,
    movable: WorkUnitId,
    opening: WorkUnitId,
}

impl Crew {
    fn shared(gold: &Gold) -> Self {
        Self::build(
            gold,
            ["crates/shared", "crates/shared", "crates"],
            ["crates/shared", "crates/shared", "crates/spare/src"],
            ["kept", "movable", "opening"],
        )
    }

    fn disjoint(gold: &Gold) -> Self {
        Self::build(
            gold,
            ["crates/left", "crates/right", "crates/cli"],
            ["crates/left", "crates/right", "crates/cli"],
            ["left", "right", "solo"],
        )
    }

    fn build(gold: &Gold, member_scope: [&str; 3], unit_scope: [&str; 3], keys: [&str; 3]) -> Self {
        let lead = AgentId::generate();
        let owners = [
            AgentId::generate(),
            AgentId::generate(),
            AgentId::generate(),
        ];
        let parent_budget = TeamBudget {
            tokens: 60_000,
            spend_pico_usd: 0,
            attempts: 12,
            time_ms: 300_000,
        };
        let acceptance = gold.mandate.contract.acceptance.clone();
        let parent = TeamContract {
            edit_scope: BTreeSet::from(["crates".into()]),
            acceptance: acceptance.clone(),
            budget: parent_budget,
        };
        let mandate = TeamMandate {
            root_task_id: gold.root.id,
            node_id: StrategyNodeId::generate(),
            lead,
            max_members: 4,
            max_depth: 1,
            contract: parent.clone(),
        };
        let mut members = vec![TeamMember {
            agent_id: lead,
            manager: None,
            role: Role::Lead,
            contract: parent,
            work_units: vec![],
        }];
        for (owner, scope) in owners.iter().zip(member_scope) {
            members.push(TeamMember {
                agent_id: *owner,
                manager: Some(lead),
                role: Role::Executor,
                work_units: vec![],
                contract: TeamContract {
                    edit_scope: BTreeSet::from([scope.into()]),
                    acceptance: acceptance.clone(),
                    budget: TeamBudget {
                        tokens: 15_000,
                        attempts: 3,
                        ..parent_budget
                    },
                },
            });
        }
        let criteria = ["store", "api", "cli"];
        let draft = json!({
            "units": (0..3).map(|index| json!({
                "key": keys[index],
                "objective": format!("Own the {0} change", keys[index]),
                "owner": owners[index],
                "edit_scope": [unit_scope[index]],
                "criteria": [criteria[index]],
                "dependencies": [],
            })).collect::<Vec<_>>()
        });
        let plan = LeadPlanner::new(LeadPlanRequest {
            root: &gold.root,
            requirements: &gold.requirements,
            acceptance: &gold.acceptance,
            team: &TeamPlan {
                schema_version: SchemaVersion::V1,
                root_task_id: gold.root.id,
                node_id: mandate.node_id,
                members,
            },
            mandate: &mandate,
        })
        .unwrap()
        .accept(draft, NOW)
        .unwrap();
        let id = |key| {
            plan.units()
                .iter()
                .find(|unit| unit.key == key)
                .unwrap()
                .work
                .id
        };
        Self {
            mandate,
            kept: id(keys[0]),
            movable: id(keys[1]),
            opening: id(keys[2]),
            plan,
            busy: owners[0],
            idle: owners[1],
            spare: owners[2],
        }
    }

    fn decide(
        &self,
        workers: Vec<ResizeWorker>,
        queues: BTreeMap<AgentId, Vec<WorkUnitId>>,
        progress: BTreeMap<WorkUnitId, UnitProgress>,
        max_executors: usize,
        global_tokens: u64,
    ) -> arma_engine::team_resize::TeamResizeDecision {
        let demands = BTreeMap::from([
            (self.kept, demand(40)),
            (self.movable, demand(40)),
            (self.opening, demand(40)),
        ]);
        let allocation = TeamAllocation {
            plan: self.plan.clone(),
            queues: queues
                .into_iter()
                .map(|(agent, units)| {
                    (
                        agent,
                        EmployeeQueue {
                            work: units.into_iter().map(queued).collect(),
                            remaining: budget(15_000),
                        },
                    )
                })
                .collect(),
            deferred: BTreeMap::new(),
            global_remaining: budget(global_tokens),
        };
        decide_team_resize(TeamResizeRequest {
            allocation: &allocation,
            mandate: &self.mandate,
            progress: &progress,
            workers: &workers,
            demands: &demands,
            constraints: ResizeConstraints {
                global_remaining: budget(global_tokens),
                max_executors,
            },
        })
        .unwrap()
    }
}

#[test]
fn underutilized_worker_is_released_and_started_work_stays() {
    let gold = Gold::new();
    let crew = Crew::shared(&gold);
    let keep_idle = costs(200, 100, 100, 100);
    assert_eq!(keep_idle.total().unwrap(), 500);
    let mut progress = BTreeMap::from([
        (crew.kept, observation(100, 0, WorkPosture::Held)),
        (
            crew.movable,
            observation(
                1_000,
                800_000,
                WorkPosture::SafePending {
                    reason: TeamReassignmentReason::LeaseLost,
                },
            ),
        ),
        (crew.opening, observation(800, 0, WorkPosture::Held)),
    ]);
    let workers = vec![
        seat(
            crew.busy,
            true,
            costs(2_500, 2_500, 2_500, 2_500),
            costs(1, 1, 1, 1),
            15_000,
        ),
        seat(crew.idle, true, keep_idle, costs(1, 1, 1, 1), 15_000),
        seat(
            crew.spare,
            true,
            costs(1, 1, 1, 1),
            costs(50, 50, 50, 50),
            15_000,
        ),
    ];
    let queues = BTreeMap::from([
        (crew.busy, vec![crew.kept]),
        (crew.idle, vec![crew.movable]),
        (crew.spare, vec![crew.opening]),
    ]);
    let decision = crew.decide(workers.clone(), queues.clone(), progress.clone(), 3, 15_000);
    assert_eq!(decision.releases.len(), 1);
    assert_eq!(decision.releases[0].agent, crew.idle);
    assert_eq!(decision.releases[0].remaining_benefit, 200);
    assert_eq!(decision.releases[0].keep, keep_idle);
    assert!(decision.retained.contains(&crew.busy));
    assert!(decision.retained.contains(&crew.spare));
    assert!(!decision.retained.contains(&crew.idle));
    assert!(
        decision
            .reassignments
            .iter()
            .all(|move_| move_.unit != crew.kept)
    );
    assert!(decision.hires.is_empty());
    let moved = decision
        .reassignments
        .iter()
        .find(|move_| move_.unit == crew.movable)
        .unwrap();
    assert_eq!(moved.from, crew.idle);
    assert_eq!(moved.to, crew.busy);
    assert_eq!(moved.reason, TeamReassignmentReason::LeaseLost);
    assert_eq!(moved.benefit.expected_benefit, 200);
    assert_eq!(moved.benefit.costs, costs(1, 1, 1, 1));
    assert_eq!(moved.benefit.net, 196);
    assert_eq!(decision.global_remaining.tokens, 15_000);

    progress.insert(
        crew.movable,
        observation(1_000, 0, progress[&crew.movable].posture),
    );
    let still_working = crew.decide(workers, queues, progress, 3, 15_000);
    assert!(still_working.releases.is_empty());
    assert!(still_working.retained.contains(&crew.idle));
    assert!(still_working.reassignments.is_empty());
}

#[test]
fn hire_requires_marginal_benefit_above_every_resize_cost() {
    let gold = Gold::new();
    let crew = Crew::shared(&gold);
    let low = costs(1, 1, 1, 1);
    let workers = |spare_tokens, transfer| {
        vec![
            seat(
                crew.busy,
                true,
                low,
                costs(1_000, 1_000, 1_000, 1_000),
                15_000,
            ),
            seat(
                crew.idle,
                true,
                low,
                costs(1_000, 1_000, 1_000, 1_000),
                15_000,
            ),
            seat(crew.spare, false, low, transfer, spare_tokens),
        ]
    };
    let queues = BTreeMap::from([
        (crew.busy, vec![crew.kept]),
        (crew.idle, vec![crew.movable]),
    ]);
    let progress = BTreeMap::from([
        (crew.kept, observation(900, 0, WorkPosture::Held)),
        (
            crew.movable,
            observation(
                900,
                0,
                WorkPosture::SafePending {
                    reason: TeamReassignmentReason::FailedBeforeStart,
                },
            ),
        ),
        (
            crew.opening,
            observation(200, 500_000, WorkPosture::Unassigned),
        ),
    ]);
    for transfer in [
        costs(100, 0, 0, 0),
        costs(0, 100, 0, 0),
        costs(0, 0, 100, 0),
        costs(0, 0, 0, 100),
        costs(25, 25, 25, 25),
    ] {
        let refused = crew.decide(
            workers(15_000, transfer),
            queues.clone(),
            progress.clone(),
            3,
            1_000,
        );
        assert!(refused.hires.is_empty(), "{transfer:?}");
        assert_eq!(
            refused.refusals,
            vec![ResizeRefusal::BenefitDoesNotExceedCosts {
                agent: crew.spare,
                unit: crew.opening,
                expected_benefit: 100,
                costs: transfer,
            }]
        );
    }

    let transfer = costs(24, 25, 25, 25);
    let hired = crew.decide(
        workers(15_000, transfer),
        queues.clone(),
        progress.clone(),
        3,
        1_000,
    );
    assert!(hired.refusals.is_empty());
    assert_eq!(hired.hires.len(), 1);
    assert_eq!(hired.hires[0].agent, crew.spare);
    assert_eq!(hired.hires[0].unit, crew.opening);
    assert_eq!(hired.hires[0].benefit.expected_benefit, 100);
    assert_eq!(hired.hires[0].benefit.costs, transfer);
    assert_eq!(hired.hires[0].benefit.net, 1);
    assert!(hired.retained.contains(&crew.spare));
    assert_eq!(hired.global_remaining.tokens, 960);

    let blocked = crew.decide(
        workers(1, transfer),
        queues.clone(),
        progress.clone(),
        3,
        1_000,
    );
    assert_eq!(
        blocked.refusals,
        vec![ResizeRefusal::Resource {
            agent: crew.spare,
            unit: crew.opening,
            dimension: BudgetDimension::Tokens,
        }]
    );
    let account = crew.decide(
        workers(15_000, transfer),
        queues.clone(),
        progress.clone(),
        3,
        1,
    );
    assert_eq!(
        account.refusals,
        vec![ResizeRefusal::Resource {
            agent: crew.spare,
            unit: crew.opening,
            dimension: BudgetDimension::Tokens,
        }]
    );
    let full = crew.decide(workers(15_000, transfer), queues, progress, 2, 1_000);
    assert_eq!(
        full.refusals,
        vec![ResizeRefusal::RosterFull { agent: crew.spare }]
    );
    assert!(!full.retained.contains(&crew.spare));
}

#[test]
fn started_work_is_not_reassigned_to_a_new_worker() {
    let gold = Gold::new();
    let crew = Crew::shared(&gold);
    let low = costs(1, 0, 0, 0);
    let workers = vec![
        seat(crew.busy, true, low, low, 15_000),
        seat(crew.idle, true, low, low, 15_000),
        seat(crew.spare, false, low, low, 15_000),
    ];
    let queues = BTreeMap::from([
        (crew.busy, vec![crew.kept]),
        (crew.idle, vec![crew.movable, crew.opening]),
    ]);
    let progress = BTreeMap::from([
        (crew.kept, observation(500, 0, WorkPosture::Held)),
        (crew.movable, observation(400, 0, WorkPosture::Held)),
        (crew.opening, observation(300, 0, WorkPosture::Held)),
    ]);
    let decision = crew.decide(workers, queues, progress, 3, 15_000);
    assert!(decision.releases.is_empty());
    assert!(decision.reassignments.is_empty());
    assert!(decision.hires.is_empty());
    assert_eq!(
        decision.refusals,
        vec![ResizeRefusal::Unsafe {
            agent: crew.spare,
            unit: crew.kept,
            holder: crew.busy,
        }]
    );
}

#[test]
fn optional_progress_reaches_only_interested_recipients() {
    let gold = Gold::new();
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let store = &plan.units()[0];
    let api = &plan.units()[1];
    let cli = &plan.units()[2];
    assert!(
        notice_class(&TeamWorkerUpdate::Progress {
            summary: "queue depth".into(),
            evidence: vec![],
        })
        .is_none()
    );
    let evidence = artifact_for_bytes(
        b"queue",
        "text/plain",
        Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "resize routing".into(),
            observed_at: NOW,
        },
    );
    assert_eq!(
        notice_class(&TeamWorkerUpdate::Progress {
            summary: "queue depth".into(),
            evidence: vec![evidence],
        }),
        Some(NoticeClass::OptionalProgress)
    );
    assert_eq!(
        notice_class(&TeamWorkerUpdate::Escalation {
            reason: "quota".into(),
            evidence: vec![],
        }),
        Some(NoticeClass::Escalation)
    );
    assert!(notice_class(&TeamWorkerUpdate::Acknowledged).is_none());

    let notice = TeamNotice {
        class: NoticeClass::OptionalProgress,
        unit: store.work.id,
        lead_needs_fact: false,
    };
    let selective = recipients(&gold, &plan, &[notice], RouteControl::Selective, None);
    assert_eq!(selective, BTreeSet::from([store.owner, api.owner]));
    let broadcast = recipients(&gold, &plan, &[notice], RouteControl::Broadcast, None);
    assert_eq!(
        broadcast,
        BTreeSet::from([gold.mandate.lead, store.owner, api.owner, cli.owner])
    );
    assert!(broadcast.is_superset(&selective));
    assert!(!selective.contains(&cli.owner));
    assert!(!selective.contains(&gold.mandate.lead));
    let solo = recipients(
        &gold,
        &plan,
        &[notice],
        RouteControl::Solo,
        Some(store.owner),
    );
    assert_eq!(solo, BTreeSet::from([store.owner]));

    let needed = TeamNotice {
        lead_needs_fact: true,
        ..notice
    };
    let with_lead = recipients(&gold, &plan, &[needed], RouteControl::Selective, None);
    assert_eq!(
        with_lead,
        BTreeSet::from([store.owner, api.owner, gold.mandate.lead])
    );
    let routed = route_notices(RouteRequest {
        plan: &plan,
        mandate: &gold.mandate,
        notices: &[needed],
        control: RouteControl::Selective,
        solo: None,
    })
    .unwrap();
    assert!(routed.iter().any(|delivery| {
        delivery.recipient == gold.mandate.lead && delivery.interest == RecipientInterest::Lead
    }));
    assert!(routed.iter().any(|delivery| {
        delivery.recipient == api.owner && delivery.interest == RecipientInterest::Dependent
    }));
}

#[test]
fn required_escalations_and_invalidations_still_arrive() {
    let gold = Gold::new();
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let store = &plan.units()[0];
    let api = &plan.units()[1];
    let cli = &plan.units()[2];
    let escalation = TeamNotice {
        class: NoticeClass::Escalation,
        unit: cli.work.id,
        lead_needs_fact: false,
    };
    let invalidation = TeamNotice {
        class: NoticeClass::Invalidation,
        unit: store.work.id,
        lead_needs_fact: false,
    };
    let selective = recipients(
        &gold,
        &plan,
        &[escalation, invalidation],
        RouteControl::Selective,
        None,
    );
    let by_index = |index| {
        route_notices(RouteRequest {
            plan: &plan,
            mandate: &gold.mandate,
            notices: &[escalation, invalidation],
            control: RouteControl::Selective,
            solo: None,
        })
        .unwrap()
        .into_iter()
        .filter(|delivery| delivery.index == index)
        .map(|delivery| delivery.recipient)
        .collect::<BTreeSet<_>>()
    };
    assert_eq!(by_index(0), BTreeSet::from([gold.mandate.lead, cli.owner]));
    assert_eq!(
        by_index(1),
        BTreeSet::from([gold.mandate.lead, store.owner, api.owner])
    );
    assert!(!by_index(0).contains(&store.owner));
    assert!(!by_index(1).contains(&cli.owner));
    assert!(selective.is_superset(&by_index(0)));
    assert!(selective.is_superset(&by_index(1)));

    let broadcast = recipients(&gold, &plan, &[escalation], RouteControl::Broadcast, None);
    assert!(broadcast.contains(&store.owner));
    assert!(broadcast.contains(&gold.mandate.lead));
    let solo = recipients(
        &gold,
        &plan,
        &[escalation, invalidation],
        RouteControl::Solo,
        Some(cli.owner),
    );
    assert_eq!(solo, BTreeSet::from([cli.owner]));
    assert!(!solo.contains(&gold.mandate.lead));
    assert!(!solo.contains(&api.owner));
}

#[test]
fn disjoint_shared_contract_coordinates_and_independent_work_stays_parallel() {
    let gold = Gold::new();
    let crew = Crew::disjoint(&gold);
    let ids = [crew.kept, crew.movable, crew.opening];
    let contract = "Return widgets ordered by id";
    let shared = partition(
        &crew,
        &[
            ContractSeat {
                unit: crew.kept,
                surface: "Store::list_widgets".into(),
                contract: contract.into(),
            },
            ContractSeat {
                unit: crew.movable,
                surface: "Store::list_widgets".into(),
                contract: contract.into(),
            },
        ],
        &[],
        &[],
    );
    assert_eq!(shared.parallel, BTreeSet::from([crew.opening]));
    assert!(shared.ordered.is_empty());
    assert_eq!(shared.coordinated.len(), 1);
    assert_eq!(
        shared.coordinated[0].units,
        BTreeSet::from([crew.kept, crew.movable])
    );
    assert_eq!(
        shared.coordinated[0].reasons,
        vec![
            arma_engine::team_resize::CoordinationReason::SharedContract {
                surface: "Store::list_widgets".into(),
                contract: contract.into(),
            }
        ]
    );
    assert_eq!(shared.coordinated[0].coordination_unit, "coord:left+right");
    assert_eq!(shared.overlap.interfaces.len(), 1);

    let tests = partition(
        &crew,
        &[],
        &[
            TestSeat {
                unit: crew.kept,
                test_method: "cargo test -p contract".into(),
            },
            TestSeat {
                unit: crew.movable,
                test_method: "cargo test -p contract".into(),
            },
        ],
        &[],
    );
    assert_eq!(tests.parallel, BTreeSet::from([crew.opening]));
    assert!(tests.coordinated[0].reasons.iter().any(|reason| {
        matches!(
            reason,
            arma_engine::team_resize::CoordinationReason::SharedTest { .. }
        )
    }));

    let exclusive = ResourceRequirement::Named {
        key: "ledger".into(),
        mode: LockMode::Exclusive,
    };
    let locked = partition(
        &crew,
        &[],
        &[],
        &[
            ResourceSeat {
                unit: crew.kept,
                requirement: exclusive.clone(),
            },
            ResourceSeat {
                unit: crew.movable,
                requirement: exclusive,
            },
        ],
    );
    assert_eq!(locked.parallel, BTreeSet::from([crew.opening]));
    assert!(locked.coordinated[0].reasons.iter().any(|reason| {
        matches!(
            reason,
            arma_engine::team_resize::CoordinationReason::SharedResource { resource }
                if resource == "named:ledger"
        )
    }));

    let shared_lock = ResourceRequirement::Named {
        key: "ledger".into(),
        mode: LockMode::Shared,
    };
    let compatible = partition(
        &crew,
        &[],
        &[],
        &[
            ResourceSeat {
                unit: crew.kept,
                requirement: shared_lock.clone(),
            },
            ResourceSeat {
                unit: crew.movable,
                requirement: shared_lock,
            },
        ],
    );
    assert_eq!(compatible.parallel, BTreeSet::from(ids));
    assert!(compatible.coordinated.is_empty());
    assert!(compatible.overlap.resources.is_empty());

    let independent = partition(&crew, &[], &[], &[]);
    assert_eq!(independent.parallel, BTreeSet::from(ids));
    assert!(independent.coordinated.is_empty());
    assert!(independent.ordered.is_empty());

    let plan = gold.accept(gold.draft.clone()).unwrap();
    let chain: Vec<WorkUnitId> = plan.units().iter().map(|unit| unit.work.id).collect();
    let ordered = partition_parallel(OverlapRequest {
        plan: &plan,
        candidates: &chain,
        contracts: &[
            ContractSeat {
                unit: chain[0],
                surface: "shared-downstream".into(),
                contract: "same words on an ancestor".into(),
            },
            ContractSeat {
                unit: chain[2],
                surface: "shared-downstream".into(),
                contract: "same words on an ancestor".into(),
            },
        ],
        tests: &[],
        resources: &[],
    })
    .unwrap();
    assert!(ordered.coordinated.is_empty());
    assert_eq!(ordered.parallel, BTreeSet::from([chain[0]]));
    assert_eq!(ordered.ordered, BTreeSet::from([chain[1], chain[2]]));
    assert!(ordered.overlap.interfaces.len() >= 2);
}

fn recipients(
    gold: &Gold,
    plan: &TeamWorkPlan,
    notices: &[TeamNotice],
    control: RouteControl,
    solo: Option<AgentId>,
) -> BTreeSet<AgentId> {
    route_notices(RouteRequest {
        plan,
        mandate: &gold.mandate,
        notices,
        control,
        solo,
    })
    .unwrap()
    .into_iter()
    .map(|delivery| delivery.recipient)
    .collect()
}

fn partition(
    crew: &Crew,
    contracts: &[ContractSeat],
    tests: &[TestSeat],
    resources: &[ResourceSeat],
) -> arma_engine::team_resize::ParallelPartition {
    let candidates = [crew.kept, crew.movable, crew.opening];
    partition_parallel(OverlapRequest {
        plan: &crew.plan,
        candidates: &candidates,
        contracts,
        tests,
        resources,
    })
    .unwrap()
}
