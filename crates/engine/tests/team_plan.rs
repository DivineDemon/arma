//! P16.02 gold pipeline: storage produces a record consumed by the API,
//! which in turn serves the CLI through a second interface.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

use arma_domain::*;
use arma_engine::{
    role_invoke::{FakeRoleAdapter, RoleInvokeError},
    team_plan::{PlanTeam, PlanTeamError, plan_team},
};
use arma_intelligence::{
    AcceptanceContract, AcceptanceCriterion, EmployeeCapacity, InterfaceAgreement, LeadPlanError,
    LeadPlanRequest, LeadPlanner, NegativeCase, NegativeKind, RequirementConstraint,
    RequirementsContract, TeamAllocation, TeamAllocationError, TeamAllocationRequest, TeamDeferral,
    TeamIntegrationError, TeamWorkDemand, TeamWorkPlan, UserGround, allocate_team,
};
use arma_store::StateDirs;
use serde_json::{Value, json};

const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(10);

struct Gold {
    root: RootTask,
    requirements: RequirementsContract,
    acceptance: AcceptanceContract,
    roster: TeamPlan,
    mandate: TeamMandate,
    owners: [AgentId; 3],
    draft: Value,
}

impl Gold {
    fn new() -> Self {
        let objective =
            "Store widgets, expose them through GET /widgets, and print them from the CLI.";
        let root = RootTask {
            id: RootTaskId::generate(),
            project_id: ProjectId::generate(),
            objective: objective.into(),
            created_at: NOW,
        };
        let targets = [
            (
                "R1",
                "store",
                "Persist 1 widget after restart",
                "cargo test -p store restart_widget",
            ),
            (
                "R2",
                "api",
                "GET /widgets returns status 200 and the stored widget",
                "cargo test -p api get_widgets",
            ),
            (
                "R3",
                "cli",
                "widgets prints 1 row and exits 0",
                "cargo test -p cli list_widgets",
            ),
        ];
        let requirements = RequirementsContract {
            original_request: objective.into(),
            user_intent: objective.into(),
            must: targets
                .iter()
                .map(|(id, _, outcome, _)| RequirementConstraint {
                    id: (*id).into(),
                    statement: (*outcome).into(),
                    ground: UserGround::User,
                })
                .collect(),
            should: vec![],
            out_of_scope: vec![],
            scenarios: vec![],
            assumptions: vec![],
            dependencies: vec![],
            nonfunctional: vec![],
        };
        let acceptance = AcceptanceContract {
            criteria: targets
                .iter()
                .map(|(id, module, outcome, test)| AcceptanceCriterion {
                    id: (*module).into(),
                    requirement_id: (*id).into(),
                    outcome: (*outcome).into(),
                    test_method: (*test).into(),
                    evidence: "Named test passes with exit status 0".into(),
                })
                .collect(),
            negative_cases: targets
                .iter()
                .map(|(_, module, _, test)| NegativeCase {
                    id: format!("{module}-missing"),
                    criterion_id: (*module).into(),
                    kind: NegativeKind::FailedCondition,
                    outcome: "The same check fails with exit status 1 when the widget is missing"
                        .into(),
                    test_method: format!("Run {test} with the missing-widget fixture"),
                    evidence: "Failed assertion and exit status 1".into(),
                })
                .collect(),
        };

        let owners = std::array::from_fn(|_| AgentId::generate());
        let lead = AgentId::generate();
        let budget = TeamBudget {
            tokens: 60_000,
            spend_pico_usd: 0,
            attempts: 12,
            time_ms: 300_000,
        };
        let contract = TeamContract {
            edit_scope: BTreeSet::from(["crates".into()]),
            acceptance: BTreeSet::from([AcceptanceCriterionId::generate()]),
            budget,
        };
        let mandate = TeamMandate {
            root_task_id: root.id,
            node_id: StrategyNodeId::generate(),
            lead,
            max_members: 4,
            max_depth: 1,
            contract: contract.clone(),
        };
        let mut members = vec![TeamMember {
            agent_id: lead,
            manager: None,
            role: Role::Lead,
            contract: contract.clone(),
            work_units: vec![],
        }];
        for (owner, (_, module, _, _)) in owners.iter().zip(targets) {
            members.push(TeamMember {
                agent_id: *owner,
                manager: Some(lead),
                role: Role::Executor,
                work_units: vec![],
                contract: TeamContract {
                    edit_scope: BTreeSet::from([format!("crates/{module}")]),
                    acceptance: contract.acceptance.clone(),
                    budget: TeamBudget {
                        tokens: 15_000,
                        attempts: 3,
                        ..budget
                    },
                },
            });
        }
        let roster = TeamPlan {
            schema_version: SchemaVersion::V1,
            root_task_id: root.id,
            node_id: mandate.node_id,
            members,
        };
        let draft = json!({"units": [
            {
                "key": "store", "objective": "Implement durable widget storage", "owner": owners[0],
                "edit_scope": ["crates/store/src"], "criteria": ["store"], "dependencies": [],
            },
            {
                "key": "api", "objective": "Serve stored widgets over HTTP", "owner": owners[1],
                "edit_scope": ["crates/api/src"], "criteria": ["api"], "dependencies": [{
                    "prerequisite": "store", "interface": {
                        "surface": "Store::list_widgets",
                        "contract": "Return Vec<Widget> ordered by id ascending",
                        "verification": "Check that IDs [2, 1] round-trip as [1, 2]",
                    },
                }],
            },
            {
                "key": "cli", "objective": "Render API widgets as rows", "owner": owners[2],
                "edit_scope": ["crates/cli/src"], "criteria": ["cli"], "dependencies": [{
                    "prerequisite": "api", "interface": {
                        "surface": "GET /widgets",
                        "contract": "Return status 200 with a JSON array of objects containing numeric id",
                        "verification": "Assert HTTP 200 and deserialize an array with id 1",
                    },
                }],
            },
        ]});
        Self {
            root,
            requirements,
            acceptance,
            roster,
            mandate,
            owners,
            draft,
        }
    }

    fn request(&self) -> LeadPlanRequest<'_> {
        LeadPlanRequest {
            root: &self.root,
            requirements: &self.requirements,
            acceptance: &self.acceptance,
            team: &self.roster,
            mandate: &self.mandate,
        }
    }

    fn accept(&self, draft: Value) -> Result<TeamWorkPlan, LeadPlanError> {
        LeadPlanner::new(self.request()).unwrap().accept(draft, NOW)
    }
}

fn invoke(
    gold: &Gold,
    role: Role,
    capacity: u64,
) -> (Result<TeamWorkPlan, PlanTeamError>, FakeRoleAdapter) {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let route = ModelRoute {
        provider_id: ProviderId("lead-provider".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("lead-model".into()),
    };
    let policy = RolePolicy {
        role,
        preferred_route: Some(route.clone()),
        reasoning_effort: Some(ReasoningEffort("high".into())),
        fallback_routes: vec![],
        budget: RoleBudget::Inherit {},
    };
    let descriptor = ModelDescriptor {
        route: route.clone(),
        display_name: None,
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: Some(vec![Capability::StructuredOutput]),
        reasoning: None,
        prices: None,
        availability: Some(arma_domain::ModelAvailability::Listed),
        provenance: None,
    };
    let billing = BillingIdentity {
        account_id: BillingAccountId::generate(),
        provider_id: route.provider_id.clone(),
    };
    let mut registry = dirs.open_user().unwrap();
    let mut ledger = dirs.open_quota_ledger().unwrap();
    let mut charges = Vec::new();
    for (name, unit, amount, available) in [
        ("requests", EvidenceUnit::Requests, 1, capacity),
        ("input", EvidenceUnit::InputTokens, 8_000, 8_000),
        ("output", EvidenceUnit::OutputTokens, 4_000, 4_000),
        ("money", EvidenceUnit::PicoUsd, 0, 0),
    ] {
        let bucket = ScopedQuotaBucketKey {
            scope: QuotaScope::SharedPool {
                billing: billing.clone(),
            },
            bucket: name.into(),
        };
        registry
            .register_quota_bucket(&QuotaBucket {
                key: bucket.clone(),
                unit: unit.clone(),
                reset: None,
            })
            .unwrap();
        ledger
            .set_capacity(
                &bucket,
                &Quantity {
                    amount: available,
                    unit: unit.clone(),
                },
                UtcTimestamp::from_unix_millis(i64::MAX),
            )
            .unwrap();
        charges.push(QuotaCharge {
            bucket,
            quantity: Quantity { amount, unit },
        });
    }
    let budget = QuotaBudgetId::generate();
    ledger
        .register_budget(QuotaBudget {
            id: budget,
            parent: None,
            scope: None,
            limits: vec![],
        })
        .unwrap();
    let reservation = QuotaReservation {
        id: ReservationId::generate(),
        project: gold.root.project_id,
        attempt: AttemptId::generate(),
        round: 1,
        route: route.clone(),
        billing,
        budget,
        admission: QuotaAdmissionClass::Ordinary,
        charges,
        attribution: UsageAttribution {
            role: Some(Role::Lead),
            ..Default::default()
        },
    };
    let mut adapter =
        FakeRoleAdapter::new(AdapterKind::DirectModel, vec![Ok(gold.draft.to_string())]);
    let result = plan_team(
        &mut adapter,
        &mut ledger,
        PlanTeam {
            request: gold.request(),
            policy: &policy,
            route: &route,
            descriptor: &descriptor,
            reservation,
            now: NOW,
        },
    );
    (result, adapter)
}

#[test]
fn lead_role_builds_the_gold_plan_with_owned_measurable_work() {
    let gold = Gold::new();
    let (result, adapter) = invoke(&gold, Role::Lead, 1);
    let plan = result.unwrap();
    assert_eq!(adapter.calls.len(), 1);
    let call = &adapter.calls[0];
    assert_eq!(call.role, Role::Lead);
    assert_eq!(call.route.model_id.0, "lead-model");
    assert_eq!(call.reasoning_effort.as_ref().unwrap().0, "high");
    assert!(call.context.objective.contains(&gold.root.objective));

    let hierarchy = plan.team().validate(&gold.mandate).unwrap();
    assert_eq!(plan.units().len(), 3);
    let replayed = gold.accept(gold.draft.clone()).unwrap();
    assert_eq!(plan.units(), replayed.units());
    for (index, unit) in plan.units().iter().enumerate() {
        assert_eq!(unit.work.root_task_id, gold.root.id);
        assert_eq!(unit.owner, gold.owners[index]);
        assert!(hierarchy.can_assign(gold.mandate.lead, unit.work.id, unit.owner));
        assert_eq!(
            unit.criteria[0].test_method,
            gold.acceptance.criteria[index].test_method
        );
        assert_eq!(
            unit.criteria[0].evidence,
            gold.acceptance.criteria[index].evidence
        );
        assert_eq!(
            unit.negative_cases,
            [gold.acceptance.negative_cases[index].clone()]
        );
        let member = hierarchy.member(unit.owner).unwrap();
        assert!(
            member
                .contract
                .acceptance
                .contains(&unit.criteria[0].criterion_id)
        );
        assert!(
            member
                .contract
                .acceptance
                .is_superset(&gold.mandate.contract.acceptance)
        );
    }
}

#[test]
fn integration_requires_current_agreement_from_both_owners_on_every_prerequisite() {
    let gold = Gold::new();
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let [store, api, cli] = plan.units() else {
        panic!("expected three modules")
    };
    let store_api = api.dependencies[0].interface.as_ref().unwrap();
    let api_cli = cli.dependencies[0].interface.as_ref().unwrap();
    assert_eq!(store_api.dependency.prerequisite_id, store.work.id);
    assert_eq!(api_cli.dependency.prerequisite_id, api.work.id);
    let mut verified = BTreeSet::from([store.work.id, api.work.id, cli.work.id]);
    let mut agreements = vec![
        InterfaceAgreement {
            agent: api.owner,
            interface: api_cli,
        },
        InterfaceAgreement {
            agent: cli.owner,
            interface: api_cli,
        },
        InterfaceAgreement {
            agent: store.owner,
            interface: store_api,
        },
        InterfaceAgreement {
            agent: gold.mandate.lead,
            interface: store_api,
        },
    ];
    let missing = TeamIntegrationError::MissingAgreement {
        prerequisite: store.work.id,
        dependent: api.work.id,
        agent: api.owner,
    };
    assert_eq!(
        plan.check_integration(cli.work.id, &verified, &agreements)
            .unwrap_err(),
        missing
    );
    let mut stale = store_api.clone();
    stale.spec.contract = "Return Vec<Widget> in insertion order".into();
    agreements.push(InterfaceAgreement {
        agent: api.owner,
        interface: &stale,
    });
    assert_eq!(
        plan.check_integration(cli.work.id, &verified, &agreements),
        Err(missing)
    );
    agreements.push(InterfaceAgreement {
        agent: api.owner,
        interface: store_api,
    });
    assert_eq!(
        plan.check_integration(cli.work.id, &verified, &agreements),
        Ok(())
    );
    verified.remove(&store.work.id);
    assert_eq!(
        plan.check_integration(cli.work.id, &verified, &agreements),
        Err(TeamIntegrationError::Unverified(store.work.id))
    );
}

#[test]
fn invalid_drafts_cannot_assign_work_or_create_an_uncontracted_edge() {
    let gold = Gold::new();
    let mut draft = gold.draft.clone();
    draft["units"][1]["dependencies"][0]["interface"] = Value::Null;
    assert!(
        matches!(gold.accept(draft), Err(LeadPlanError::MissingInterface(key)) if key == "store")
    );

    let mut draft = gold.draft.clone();
    draft["units"][1]["dependencies"][0]["prerequisite"] = json!("cli");
    assert!(
        matches!(gold.accept(draft), Err(LeadPlanError::InvalidDependency(key)) if key == "cli")
    );

    let mut draft = gold.draft.clone();
    draft["units"][1]["owner"] = json!(gold.mandate.lead);
    assert!(
        matches!(gold.accept(draft), Err(LeadPlanError::UnknownOwner(id)) if id == gold.mandate.lead)
    );

    let mut draft = gold.draft.clone();
    draft["units"][1]["edit_scope"] = json!(["crates/store/src"]);
    assert!(
        matches!(gold.accept(draft), Err(LeadPlanError::EditScope { owner, .. }) if owner == gold.owners[1])
    );

    let mut draft = gold.draft.clone();
    draft["units"][1]["criteria"] = json!(["store"]);
    assert!(
        matches!(gold.accept(draft), Err(LeadPlanError::InvalidCriterion(id)) if id == "store")
    );

    let mut draft = gold.draft.clone();
    draft["units"].as_array_mut().unwrap().pop();
    assert!(
        matches!(gold.accept(draft), Err(LeadPlanError::UnassignedCriterion(id)) if id == "cli")
    );
    assert!(
        gold.roster
            .members
            .iter()
            .all(|member| member.work_units.is_empty())
    );
}

#[test]
fn lead_dispatch_requires_the_role_and_quota() {
    let gold = Gold::new();
    let (result, adapter) = invoke(&gold, Role::Executor, 1);
    assert!(matches!(result, Err(PlanTeamError::Role)));
    assert!(adapter.calls.is_empty());
    let (result, adapter) = invoke(&gold, Role::Lead, 0);
    assert!(matches!(
        result,
        Err(PlanTeamError::Invoke(RoleInvokeError::Quota(_)))
    ));
    assert!(adapter.calls.is_empty());
}

fn worker(gold: &Gold, index: usize) -> EmployeeCapacity {
    EmployeeCapacity {
        agent: gold.owners[index],
        specializations: BTreeSet::from(["implementation".into()]),
        models: vec![ModelDescriptor {
            route: ModelRoute {
                provider_id: ProviderId("worker-provider".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId(format!("worker-{index}")),
            },
            display_name: None,
            context_window_tokens: NonZeroU64::new(16_000),
            max_output_tokens: NonZeroU64::new(4_000),
            capabilities: Some(vec![Capability::ToolCalls]),
            input_modalities: None,
            output_modalities: None,
            reasoning: None,
            prices: None,
            availability: Some(ModelAvailability::Listed),
            provenance: None,
        }],
        available_at: NOW,
        remaining: gold.roster.members[index + 1].contract.budget,
    }
}

fn demands(plan: &TeamWorkPlan) -> BTreeMap<WorkUnitId, TeamWorkDemand> {
    plan.units()
        .iter()
        .map(|unit| {
            (
                unit.work.id,
                TeamWorkDemand {
                    specializations: BTreeSet::from(["implementation".into()]),
                    model: ModelRequirements {
                        input_tokens: 3_000,
                        output_tokens: 1_000,
                        capabilities: vec![Capability::ToolCalls],
                        ..Default::default()
                    },
                    budget: TeamBudget {
                        tokens: 4_000,
                        spend_pico_usd: 0,
                        attempts: 1,
                        time_ms: 10,
                    },
                    deadline: None,
                },
            )
        })
        .collect()
}

fn allocate(
    gold: &Gold,
    plan: &TeamWorkPlan,
    demands: &BTreeMap<WorkUnitId, TeamWorkDemand>,
    employees: &[EmployeeCapacity],
    global: TeamBudget,
) -> Result<TeamAllocation, TeamAllocationError> {
    allocate_team(TeamAllocationRequest {
        plan,
        mandate: &gold.mandate,
        demands,
        employees,
        global_remaining: global,
        now: NOW,
    })
}

fn broad_scope(gold: &mut Gold) {
    for member in &mut gold.roster.members {
        member.contract.edit_scope = BTreeSet::from(["crates".into()]);
    }
}

#[test]
fn allocator_balances_a_skewed_plan_and_queues_multiple_units_per_engineer() {
    let mut gold = Gold::new();
    broad_scope(&mut gold);
    for unit in gold.draft["units"].as_array_mut().unwrap() {
        unit["owner"] = json!(gold.owners[0]);
        unit["dependencies"] = json!([]);
    }
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let workers = [worker(&gold, 0), worker(&gold, 1)];
    let demands = demands(&plan);
    let allocated = allocate(
        &gold,
        &plan,
        &demands,
        &workers,
        gold.mandate.contract.budget,
    )
    .unwrap();

    let [first, second, third] = plan.units() else {
        panic!("expected three units")
    };
    let first_queue = &allocated.queues[&gold.owners[0]];
    let second_queue = &allocated.queues[&gold.owners[1]];
    assert_eq!(
        first_queue
            .work
            .iter()
            .map(|item| item.unit)
            .collect::<Vec<_>>(),
        [first.work.id, third.work.id]
    );
    assert_eq!(second_queue.work[0].unit, second.work.id);
    assert_eq!(
        first_queue.work[0].estimated_finish,
        first_queue.work[1].estimated_start
    );
    assert_eq!(
        first_queue.work[0].estimated_start,
        second_queue.work[0].estimated_start
    );
    assert!(allocated.deferred.is_empty());
    assert_eq!(allocated.global_remaining.tokens, 48_000);
    assert_eq!(allocated.global_remaining.attempts, 9);
    assert_eq!(first_queue.remaining.tokens, 7_000);
    assert_eq!(second_queue.remaining.tokens, 11_000);

    let hierarchy = allocated.plan.team().validate(&gold.mandate).unwrap();
    assert!(hierarchy.can_assign(gold.mandate.lead, second.work.id, gold.owners[1]));
    let moved_criterion = &second.criteria[0].criterion_id;
    assert!(
        hierarchy
            .member(gold.owners[1])
            .unwrap()
            .contract
            .acceptance
            .contains(moved_criterion)
    );
    assert!(
        !hierarchy
            .member(gold.owners[0])
            .unwrap()
            .contract
            .acceptance
            .contains(moved_criterion)
    );
    assert_eq!(plan.units()[1].owner, gold.owners[0]);

    let when_third_starts = first_queue.work[1].estimated_start;
    assert_eq!(
        allocated
            .next_ready(gold.owners[0], when_third_starts, &BTreeSet::new())
            .unwrap()
            .unit,
        first.work.id
    );
    assert_eq!(
        allocated
            .next_ready(
                gold.owners[0],
                when_third_starts,
                &BTreeSet::from([first.work.id])
            )
            .unwrap()
            .unit,
        third.work.id
    );

    let global = TeamBudget {
        tokens: 8_000,
        ..gold.mandate.contract.budget
    };
    let limited = allocate(&gold, &plan, &demands, &workers, global).unwrap();
    assert_eq!(limited.queues[&gold.owners[0]].work.len(), 1);
    assert_eq!(limited.queues[&gold.owners[1]].work.len(), 1);
    assert_eq!(limited.global_remaining.tokens, 0);
    assert_eq!(
        limited.deferred[&third.work.id],
        TeamDeferral::GlobalQuota(BudgetDimension::Tokens)
    );
}

#[test]
fn allocator_honors_specialization_model_capabilities_and_actual_dependency_readiness() {
    let mut gold = Gold::new();
    broad_scope(&mut gold);
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let [store, api, cli] = plan.units() else {
        panic!("expected three units")
    };
    let mut workers: Vec<_> = (0..3).map(|index| worker(&gold, index)).collect();
    let mut demands = demands(&plan);
    demands
        .get_mut(&api.work.id)
        .unwrap()
        .specializations
        .insert("http".into());
    demands
        .get_mut(&api.work.id)
        .unwrap()
        .model
        .capabilities
        .push(Capability::StructuredOutput);
    workers[1].specializations.insert("http".into());
    workers[2].specializations.insert("http".into());
    let mut structured = workers[2].models[0].clone();
    structured.route.model_id = ModelId("http-model".into());
    structured
        .capabilities
        .as_mut()
        .unwrap()
        .push(Capability::StructuredOutput);
    workers[2].models.push(structured.clone());

    let allocated = allocate(
        &gold,
        &plan,
        &demands,
        &workers,
        gold.mandate.contract.budget,
    )
    .unwrap();
    let api_queue = &allocated.queues[&gold.owners[2]].work;
    assert_eq!(api_queue[0].unit, api.work.id);
    assert_eq!(api_queue[0].route, structured.route);
    let when = api_queue[0].estimated_start;
    assert_eq!(when, UtcTimestamp::from_unix_millis(20));
    assert!(
        allocated
            .next_ready(gold.owners[2], when, &BTreeSet::new())
            .is_none()
    );
    assert_eq!(
        allocated
            .next_ready(gold.owners[2], when, &BTreeSet::from([store.work.id]))
            .unwrap()
            .unit,
        api.work.id
    );
    let edge = allocated.plan.units()[1].dependencies[0]
        .interface
        .as_ref()
        .unwrap();
    assert_eq!(edge.producer, gold.owners[0]);
    assert_eq!(edge.consumer, gold.owners[2]);
    let old_edge = api.dependencies[0].interface.as_ref().unwrap();
    assert_eq!(
        allocated.plan.check_integration(
            api.work.id,
            &BTreeSet::from([store.work.id, api.work.id]),
            &[
                InterfaceAgreement {
                    agent: store.owner,
                    interface: old_edge
                },
                InterfaceAgreement {
                    agent: api.owner,
                    interface: old_edge
                },
            ]
        ),
        Err(TeamIntegrationError::MissingAgreement {
            prerequisite: store.work.id,
            dependent: api.work.id,
            agent: store.owner,
        })
    );

    workers[2].models.pop();
    let allocated = allocate(
        &gold,
        &plan,
        &demands,
        &workers,
        gold.mandate.contract.budget,
    )
    .unwrap();
    assert_eq!(
        allocated.deferred[&api.work.id],
        TeamDeferral::NoEligibleEngineer
    );
    assert_eq!(
        allocated.deferred[&cli.work.id],
        TeamDeferral::Prerequisite(api.work.id)
    );
}

#[test]
fn deadline_order_reserves_worker_and_global_quota_for_urgent_work() {
    let mut gold = Gold::new();
    broad_scope(&mut gold);
    for unit in gold.draft["units"].as_array_mut().unwrap() {
        unit["dependencies"] = json!([]);
    }
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let [store, api, cli] = plan.units() else {
        panic!("expected three units")
    };
    let mut demands = demands(&plan);
    demands.get_mut(&cli.work.id).unwrap().deadline = Some(UtcTimestamp::from_unix_millis(20));
    let mut employees = [worker(&gold, 0)];
    employees[0].remaining.tokens = 4_000;

    let allocated = allocate(
        &gold,
        &plan,
        &demands,
        &employees,
        gold.mandate.contract.budget,
    )
    .unwrap();
    assert_eq!(allocated.queues[&gold.owners[0]].work[0].unit, cli.work.id);
    assert_eq!(
        allocated.deferred[&store.work.id],
        TeamDeferral::WorkerQuota
    );
    assert_eq!(allocated.deferred[&api.work.id], TeamDeferral::WorkerQuota);
    assert!(
        allocated
            .next_ready(
                gold.owners[0],
                UtcTimestamp::from_unix_millis(11),
                &BTreeSet::new()
            )
            .is_none()
    );

    employees[0].remaining.tokens = 15_000;
    let global = TeamBudget {
        attempts: 2,
        ..gold.mandate.contract.budget
    };
    let allocated = allocate(&gold, &plan, &demands, &employees, global).unwrap();
    assert_eq!(allocated.queues[&gold.owners[0]].work.len(), 2);
    assert_eq!(
        allocated.deferred[&api.work.id],
        TeamDeferral::GlobalQuota(BudgetDimension::Attempts)
    );
    assert_eq!(allocated.global_remaining.attempts, 0);

    employees[0].available_at = UtcTimestamp::from_unix_millis(11);
    let allocated = allocate(&gold, &plan, &demands, &employees, global).unwrap();
    assert_eq!(allocated.deferred[&cli.work.id], TeamDeferral::Deadline);
    assert_eq!(allocated.queues[&gold.owners[0]].work.len(), 2);
}

#[test]
fn preserves_scope_and_same_owner_edges_without_interface_terms() {
    let mut gold = Gold::new();
    gold.roster.members[1].contract.edit_scope =
        BTreeSet::from(["crates/store".into(), "crates/api".into()]);
    gold.draft["units"][1]["owner"] = json!(gold.owners[0]);
    gold.draft["units"][1]["dependencies"][0]["interface"] = Value::Null;
    let plan = gold.accept(gold.draft.clone()).unwrap();
    let [store, api, cli] = plan.units() else {
        panic!("expected three units")
    };
    let mut employees = [worker(&gold, 0), worker(&gold, 1)];
    employees[0].available_at = UtcTimestamp::from_unix_millis(11);
    let demands = demands(&plan);

    let allocated = allocate(
        &gold,
        &plan,
        &demands,
        &employees,
        gold.mandate.contract.budget,
    )
    .unwrap();
    let first_queue = &allocated.queues[&gold.owners[0]].work;
    assert_eq!(
        first_queue.iter().map(|item| item.unit).collect::<Vec<_>>(),
        [store.work.id, api.work.id]
    );
    assert!(allocated.queues[&gold.owners[1]].work.is_empty());
    assert_eq!(
        allocated.deferred[&cli.work.id],
        TeamDeferral::NoEligibleEngineer
    );
    assert!(
        allocated.plan.units()[1].dependencies[0]
            .interface
            .is_none()
    );
}

#[path = "team/budget.rs"]
mod budget;
#[path = "team/dispatch.rs"]
mod dispatch;
#[path = "team/gate.rs"]
mod gate;
#[path = "team/handoff.rs"]
mod handoff;
#[path = "team/integration.rs"]
mod integration;
#[path = "team/recovery.rs"]
mod recovery;
#[path = "team/resize.rs"]
mod resize;
