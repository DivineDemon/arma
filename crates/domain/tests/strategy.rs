use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{
    AcceptanceCriterionId, ExecutionStyle, PrerequisiteOutcome, Role, RoleBudget, SchemaVersion,
    SpendLimit, StopCondition, StrategyBudget, StrategyKind, StrategyNode, StrategyNodeId,
    StrategyParentCaps, StrategyPlan, StrategyPlanError, SwarmMode,
};
use serde_json::{Value, json};

const ROOT: &str = "00000000-0000-4000-8000-000000000010";
const C_DIRECT: &str = "00000000-0000-4000-8000-000000000011";
const C_LOOP: &str = "00000000-0000-4000-8000-000000000012";
const C_GRAPH_A: &str = "00000000-0000-4000-8000-000000000013";
const C_GRAPH_B: &str = "00000000-0000-4000-8000-000000000014";
const C_SWARM: &str = "00000000-0000-4000-8000-000000000015";
const C_RACE: &str = "00000000-0000-4000-8000-000000000016";
const C_TEAM: &str = "00000000-0000-4000-8000-000000000017";
const C_COUNCIL: &str = "00000000-0000-4000-8000-000000000018";
const N_DIRECT: &str = "00000000-0000-4000-8000-000000000021";
const N_LOOP: &str = "00000000-0000-4000-8000-000000000022";
const N_GRAPH_A: &str = "00000000-0000-4000-8000-000000000023";
const N_GRAPH_B: &str = "00000000-0000-4000-8000-000000000024";
const N_SWARM: &str = "00000000-0000-4000-8000-000000000025";
const N_RACE: &str = "00000000-0000-4000-8000-000000000026";
const N_TEAM: &str = "00000000-0000-4000-8000-000000000027";
const N_COUNCIL: &str = "00000000-0000-4000-8000-000000000028";

fn node_id(value: &str) -> StrategyNodeId {
    value.parse().unwrap()
}

fn criterion_id(value: &str) -> AcceptanceCriterionId {
    value.parse().unwrap()
}

fn inherit() -> Value {
    json!({"mode": "inherit"})
}

fn capped(pico_usd: u64) -> Value {
    json!({"mode": "capped", "pico_usd": pico_usd})
}

fn role(name: &str, agents: u32, spend: Value) -> Value {
    json!({
        "policy": {
            "role": name,
            "preferred_route": null,
            "reasoning_effort": null,
            "fallback_routes": [],
            "budget": spend
        },
        "agents": agents
    })
}

fn budget(token: Option<u64>, attempts: Option<u64>, spend: Value) -> Value {
    json!({
        "token_ceiling": token,
        "attempt_ceiling": attempts,
        "time_ms_ceiling": null,
        "spend": spend
    })
}

struct DraftNode<'a> {
    id: &'a str,
    style: &'a str,
    swarm_mode: Option<&'a str>,
    roles: Vec<Value>,
    deps: Vec<(&'a str, &'a str)>,
    criterion: &'a str,
    stops: &'a [&'a str],
    budget: Value,
}

fn node(draft: DraftNode<'_>) -> Value {
    let DraftNode {
        id,
        style,
        swarm_mode,
        roles,
        deps,
        criterion,
        stops,
        budget,
    } = draft;
    json!({
        "id": id,
        "style": style,
        "swarm_mode": swarm_mode,
        "roles": roles,
        "dependencies": deps.into_iter().map(|(prerequisite, outcome)| json!({
            "prerequisite": prerequisite,
            "required_outcome": outcome
        })).collect::<Vec<_>>(),
        "acceptance": [criterion],
        "budget": budget,
        "evidence": [{
            "key": style,
            "description": format!("show {style} discharged the criterion"),
            "criterion_id": criterion
        }],
        "stop_conditions": stops
    })
}

fn plan_value() -> Value {
    json!({
        "schema_version": 1,
        "root_task_id": ROOT,
        "entry_nodes": [N_DIRECT],
        "nodes": [
            node(DraftNode {
                id: N_DIRECT,
                style: "direct",
                swarm_mode: None,
                roles: vec![role("executor", 1, inherit())],
                deps: vec![],
                criterion: C_DIRECT,
                stops: &["success", "cancel"],
                budget: budget(Some(100), Some(2), capped(1000)),
            }),
            node(DraftNode {
                id: N_LOOP,
                style: "loop",
                swarm_mode: None,
                roles: vec![role("executor", 1, inherit())],
                deps: vec![(N_DIRECT, "succeeded")],
                criterion: C_LOOP,
                stops: &["success", "stagnation", "budget_exhausted", "cancel"],
                budget: budget(None, Some(4), inherit()),
            }),
            node(DraftNode {
                id: N_GRAPH_A,
                style: "graph",
                swarm_mode: None,
                roles: vec![role("executor", 1, inherit())],
                deps: vec![(N_LOOP, "succeeded")],
                criterion: C_GRAPH_A,
                stops: &["success", "cancel"],
                budget: budget(None, None, inherit()),
            }),
            node(DraftNode {
                id: N_GRAPH_B,
                style: "graph",
                swarm_mode: None,
                roles: vec![role("researcher", 1, inherit())],
                deps: vec![(N_LOOP, "terminal")],
                criterion: C_GRAPH_B,
                stops: &["success", "cancel"],
                budget: budget(None, None, inherit()),
            }),
            node(DraftNode {
                id: N_SWARM,
                style: "swarm",
                swarm_mode: Some("collaborative"),
                roles: vec![
                    role("executor", 1, inherit()),
                    role("researcher", 1, inherit()),
                ],
                deps: vec![(N_GRAPH_A, "succeeded")],
                criterion: C_SWARM,
                stops: &["success", "cancel"],
                budget: budget(None, None, inherit()),
            }),
            node(DraftNode {
                id: N_RACE,
                style: "swarm",
                swarm_mode: Some("competitive"),
                roles: vec![role("executor", 2, inherit())],
                deps: vec![(N_GRAPH_B, "succeeded")],
                criterion: C_RACE,
                stops: &["success", "cancel"],
                budget: budget(None, None, inherit()),
            }),
            node(DraftNode {
                id: N_TEAM,
                style: "team",
                swarm_mode: None,
                roles: vec![role("lead", 1, inherit()), role("executor", 1, inherit())],
                deps: vec![(N_SWARM, "succeeded"), (N_RACE, "succeeded")],
                criterion: C_TEAM,
                stops: &["success", "cancel"],
                budget: budget(None, None, inherit()),
            }),
            node(DraftNode {
                id: N_COUNCIL,
                style: "council",
                swarm_mode: None,
                roles: vec![
                    role("council_chair", 1, capped(10)),
                    role("reviewer", 1, inherit()),
                ],
                deps: vec![(N_TEAM, "succeeded")],
                criterion: C_COUNCIL,
                stops: &["success", "escalation", "cancel"],
                budget: budget(None, None, inherit()),
            }),
        ],
        "budget": {
            "token_ceiling": 1000,
            "attempt_ceiling": 20,
            "time_ms_ceiling": 60000,
            "spend": capped(5000)
        },
        "stop_conditions": ["success", "stagnation", "budget_exhausted", "escalation", "cancel"]
    })
}

fn sample_plan() -> StrategyPlan {
    serde_json::from_value(plan_value()).unwrap()
}

fn node_mut<'a>(plan: &'a mut StrategyPlan, id: &str) -> &'a mut StrategyNode {
    let id = node_id(id);
    plan.nodes.iter_mut().find(|node| node.id == id).unwrap()
}

fn caps(spend: Option<SpendLimit>, tokens: Option<u64>) -> StrategyParentCaps {
    StrategyParentCaps {
        spend,
        token_ceiling: tokens.and_then(NonZeroU64::new),
        ..StrategyParentCaps::default()
    }
}

#[test]
fn versioned_plan_round_trips_every_execution_style() {
    let value = plan_value();
    let plan = sample_plan();
    assert_eq!(plan.schema_version, SchemaVersion::V1);
    assert_eq!(plan.root_task_id.to_string(), ROOT);
    plan.validate(&StrategyParentCaps::default()).unwrap();
    assert_eq!(
        serde_json::from_value::<StrategyPlan>(serde_json::to_value(&plan).unwrap()).unwrap(),
        plan
    );
    assert_eq!(serde_json::to_value(&plan).unwrap(), value);

    let styles: Vec<_> = plan.nodes.iter().map(|node| node.style).collect();
    assert_eq!(
        styles,
        vec![
            ExecutionStyle::Direct,
            ExecutionStyle::Loop,
            ExecutionStyle::Graph,
            ExecutionStyle::Graph,
            ExecutionStyle::Swarm,
            ExecutionStyle::Swarm,
            ExecutionStyle::Team,
            ExecutionStyle::Council,
        ]
    );
    assert_eq!(
        plan.nodes[3].dependencies[0].required_outcome,
        PrerequisiteOutcome::Terminal
    );
    assert_eq!(plan.nodes[0].roles[0].policy.role, Role::Executor);
    assert_eq!(
        plan.nodes[7].roles[0].policy.budget,
        RoleBudget::Capped {
            pico_usd: NonZeroU64::new(10).unwrap()
        }
    );

    let kinds: Vec<_> = plan.nodes.iter().map(|node| node.strategy_kind()).collect();
    assert_eq!(
        kinds,
        vec![
            Some(StrategyKind::Solo),
            Some(StrategyKind::IterativeLoop),
            Some(StrategyKind::DependencyGraph),
            Some(StrategyKind::DependencyGraph),
            Some(StrategyKind::CollaborativeSwarm),
            Some(StrategyKind::CompetitiveExecution),
            Some(StrategyKind::HierarchicalTeam),
            Some(StrategyKind::DecisionCouncil),
        ]
    );
}

#[test]
fn style_wire_names_differ_from_strategy_kind() {
    let wires = [
        (ExecutionStyle::Direct, None, "direct", StrategyKind::Solo),
        (
            ExecutionStyle::Loop,
            None,
            "loop",
            StrategyKind::IterativeLoop,
        ),
        (
            ExecutionStyle::Graph,
            None,
            "graph",
            StrategyKind::DependencyGraph,
        ),
        (
            ExecutionStyle::Swarm,
            Some(SwarmMode::Collaborative),
            "swarm",
            StrategyKind::CollaborativeSwarm,
        ),
        (
            ExecutionStyle::Swarm,
            Some(SwarmMode::Competitive),
            "swarm",
            StrategyKind::CompetitiveExecution,
        ),
        (
            ExecutionStyle::Team,
            None,
            "team",
            StrategyKind::HierarchicalTeam,
        ),
        (
            ExecutionStyle::Council,
            None,
            "council",
            StrategyKind::DecisionCouncil,
        ),
    ];
    for (style, mode, wire, kind) in wires {
        assert_eq!(serde_json::to_value(style).unwrap(), json!(wire));
        assert_eq!(style.strategy_kind(mode), Some(kind));
    }
    assert_eq!(
        serde_json::to_value(SwarmMode::Competitive).unwrap(),
        json!("competitive")
    );
    assert_eq!(
        ExecutionStyle::Direct.strategy_kind(Some(SwarmMode::Competitive)),
        None
    );
    assert_eq!(ExecutionStyle::Swarm.strategy_kind(None), None);
    for wire in [
        "solo",
        "iterative_loop",
        "competitive_execution",
        "dependency_graph",
    ] {
        assert!(serde_json::from_value::<ExecutionStyle>(json!(wire)).is_err());
    }
    for outcome in [
        PrerequisiteOutcome::Succeeded,
        PrerequisiteOutcome::Failed,
        PrerequisiteOutcome::Terminal,
    ] {
        let value = serde_json::to_value(outcome).unwrap();
        assert_eq!(
            serde_json::from_value::<PrerequisiteOutcome>(value).unwrap(),
            outcome
        );
    }
}

#[test]
fn omitted_agent_count_means_one_and_failed_outcome_is_accepted() {
    let mut value = plan_value();
    value["nodes"][0]["roles"][0]
        .as_object_mut()
        .unwrap()
        .remove("agents");
    value["nodes"][1]["dependencies"][0]["required_outcome"] = json!("failed");
    let plan: StrategyPlan = serde_json::from_value(value).unwrap();
    assert_eq!(plan.nodes[0].roles[0].agents, NonZeroU32::MIN);
    plan.validate(&StrategyParentCaps::default()).unwrap();
    assert_eq!(
        plan.nodes[1].dependencies[0].required_outcome,
        PrerequisiteOutcome::Failed
    );
}

#[test]
fn cyclic_plan_is_rejected() {
    let mut plan = sample_plan();
    node_mut(&mut plan, N_GRAPH_A).dependencies[0].prerequisite = node_id(N_GRAPH_B);
    node_mut(&mut plan, N_GRAPH_B).dependencies[0].prerequisite = node_id(N_GRAPH_A);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DependencyCycle)
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_LOOP).dependencies[0].prerequisite = node_id(N_LOOP);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DependencyCycle)
    );
}

#[test]
fn invalid_graph_shape_is_rejected() {
    let mut plan = sample_plan();
    node_mut(&mut plan, N_GRAPH_A).id = node_id(N_DIRECT);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicateNode(node_id(N_DIRECT)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_LOOP).dependencies[0].prerequisite = node_id(C_DIRECT);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::UnknownPrerequisite {
            node: node_id(N_LOOP),
            prerequisite: node_id(C_DIRECT),
        })
    );

    let mut plan = sample_plan();
    let edge = node_mut(&mut plan, N_TEAM).dependencies[0].clone();
    node_mut(&mut plan, N_TEAM).dependencies.push(edge);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicateDependency {
            node: node_id(N_TEAM),
            prerequisite: node_id(N_SWARM),
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_LOOP).dependencies.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::UnlistedRoot(node_id(N_LOOP)))
    );

    let mut plan = sample_plan();
    plan.entry_nodes.push(node_id(N_LOOP));
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EntryHasDependency(node_id(N_LOOP)))
    );

    let mut plan = sample_plan();
    plan.entry_nodes = vec![node_id(N_DIRECT), node_id(N_DIRECT)];
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicateEntry(node_id(N_DIRECT)))
    );

    let mut plan = sample_plan();
    plan.entry_nodes = vec![node_id(C_DIRECT)];
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::UnknownEntry(node_id(C_DIRECT)))
    );

    let mut plan = sample_plan();
    plan.entry_nodes.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyEntryNodes)
    );

    let mut plan = sample_plan();
    plan.nodes.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyNodes)
    );

    let mut value = plan_value();
    value["schema_version"] = json!(2);
    let plan: StrategyPlan = serde_json::from_value(value).unwrap();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::UnsupportedSchema(plan.schema_version))
    );

    let mut value = plan_value();
    value["notes"] = json!("later phase");
    assert!(serde_json::from_value::<StrategyPlan>(value).is_err());
    let mut value = plan_value();
    value["budget"]["token_ceiling"] = json!(0);
    assert!(serde_json::from_value::<StrategyPlan>(value).is_err());
}

#[test]
fn empty_acceptance_and_evidence_are_rejected() {
    let mut plan = sample_plan();
    node_mut(&mut plan, N_LOOP).acceptance.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::MissingAcceptance {
            node: node_id(N_LOOP),
            style: ExecutionStyle::Loop,
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_COUNCIL).evidence.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::MissingEvidence {
            node: node_id(N_COUNCIL),
            style: ExecutionStyle::Council,
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).evidence[0].key.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyEvidenceKey(node_id(N_DIRECT)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).evidence[0]
        .description
        .clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyEvidenceDescription(node_id(
            N_DIRECT
        )))
    );

    let mut plan = sample_plan();
    let obligation = node_mut(&mut plan, N_DIRECT).evidence[0].clone();
    node_mut(&mut plan, N_DIRECT).evidence.push(obligation);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicateEvidenceKey {
            node: node_id(N_DIRECT),
            key: "direct".into(),
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).evidence[0].criterion_id = criterion_id(C_LOOP);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EvidenceCriterionMismatch {
            node: node_id(N_DIRECT),
            criterion: criterion_id(C_LOOP),
        })
    );

    let mut plan = sample_plan();
    let criterion = node_mut(&mut plan, N_DIRECT).acceptance[0];
    node_mut(&mut plan, N_DIRECT).acceptance.push(criterion);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicateAcceptance {
            node: node_id(N_DIRECT),
            criterion,
        })
    );
}

#[test]
fn style_role_and_stop_mismatches_are_rejected() {
    let mut plan = sample_plan();
    let extra = node_mut(&mut plan, N_DIRECT).roles[0].clone();
    node_mut(&mut plan, N_DIRECT).roles.push(extra);
    node_mut(&mut plan, N_DIRECT).roles[1].policy.role = Role::Reviewer;
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DirectRequiresSingleAgent {
            node: node_id(N_DIRECT),
            agents: 2,
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).roles[0].agents = NonZeroU32::new(2).unwrap();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DirectRequiresSingleAgent {
            node: node_id(N_DIRECT),
            agents: 2,
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).swarm_mode = Some(SwarmMode::Collaborative);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::SwarmModeForbidden(node_id(N_DIRECT)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_SWARM).swarm_mode = None;
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::SwarmModeRequired(node_id(N_SWARM)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_SWARM).roles.pop();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::CollaborativeTooSmall {
            node: node_id(N_SWARM),
            agents: 1,
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_RACE).roles[0].agents = NonZeroU32::MIN;
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::CompetitiveNeedsExecutors(node_id(
            N_RACE
        )))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_COUNCIL).roles[0].policy.role = Role::Executor;
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::CouncilMissingChair(node_id(N_COUNCIL)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_COUNCIL).roles.pop();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::CouncilMissingParticipant(node_id(
            N_COUNCIL
        )))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_TEAM).roles[0].policy.role = Role::Reviewer;
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::TeamMissingLead(node_id(N_TEAM)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_TEAM).roles.pop();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::TeamMissingMember(node_id(N_TEAM)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_LOOP).roles.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyRoles(node_id(N_LOOP)))
    );

    let mut plan = sample_plan();
    let duplicate = node_mut(&mut plan, N_SWARM).roles[1].clone();
    node_mut(&mut plan, N_SWARM).roles.push(duplicate);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicateRole {
            node: node_id(N_SWARM),
            role: Role::Researcher,
        })
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_LOOP)
        .stop_conditions
        .retain(|stop| *stop != StopCondition::Stagnation);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::LoopMissingStagnation(node_id(N_LOOP)))
    );

    let mut plan = sample_plan();
    plan.stop_conditions
        .retain(|stop| *stop != StopCondition::Cancel);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::NodeStopNotInPlan {
            node: node_id(N_DIRECT),
            stop: StopCondition::Cancel,
        })
    );

    let mut plan = sample_plan();
    plan.stop_conditions = vec![StopCondition::Cancel];
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::PlanMissingSuccess)
    );

    let mut plan = sample_plan();
    plan.stop_conditions.push(StopCondition::Success);
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::DuplicatePlanStop(StopCondition::Success))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).stop_conditions = vec![StopCondition::Cancel];
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::NodeMissingSuccess(node_id(N_DIRECT)))
    );

    let mut plan = sample_plan();
    node_mut(&mut plan, N_DIRECT).stop_conditions.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyNodeStops(node_id(N_DIRECT)))
    );

    let mut plan = sample_plan();
    plan.stop_conditions.clear();
    assert_eq!(
        plan.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::EmptyPlanStops)
    );
}

#[test]
fn budgets_cannot_raise_parent_or_task_caps() {
    let plan = sample_plan();
    let task = SpendLimit::Capped {
        task_pico_usd: NonZeroU64::new(5_000).unwrap(),
        utc_day_pico_usd: NonZeroU64::new(5_000).unwrap(),
        utc_month_per_account_pico_usd: NonZeroU64::new(5_000).unwrap(),
    };
    plan.validate(&caps(Some(task), Some(1_000))).unwrap();

    let mut over = plan.clone();
    over.budget.spend = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(5_001).unwrap(),
    };
    assert_eq!(
        over.validate(&caps(Some(task), None)),
        Err(StrategyPlanError::PlanBudgetOverParent {
            dimension: arma_domain::BudgetDimension::SpendPicoUsd,
            requested: 5_001,
            ceiling: 5_000,
        })
    );

    let mut over = plan.clone();
    over.budget.token_ceiling = NonZeroU64::new(1_001);
    assert_eq!(
        over.validate(&caps(None, Some(1_000))),
        Err(StrategyPlanError::PlanBudgetOverParent {
            dimension: arma_domain::BudgetDimension::Tokens,
            requested: 1_001,
            ceiling: 1_000,
        })
    );

    let mut over = plan.clone();
    node_mut(&mut over, N_DIRECT).budget.token_ceiling = NonZeroU64::new(1_001);
    assert_eq!(
        over.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::NodeBudgetOverParent {
            node: node_id(N_DIRECT),
            dimension: arma_domain::BudgetDimension::Tokens,
            requested: 1_001,
            ceiling: 1_000,
        })
    );

    let mut over = plan.clone();
    node_mut(&mut over, N_LOOP).budget.attempt_ceiling = NonZeroU64::new(21);
    assert_eq!(
        over.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::NodeBudgetOverParent {
            node: node_id(N_LOOP),
            dimension: arma_domain::BudgetDimension::Attempts,
            requested: 21,
            ceiling: 20,
        })
    );

    let mut over = plan.clone();
    node_mut(&mut over, N_COUNCIL).budget.time_ms_ceiling = NonZeroU64::new(60_001);
    assert_eq!(
        over.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::NodeBudgetOverParent {
            node: node_id(N_COUNCIL),
            dimension: arma_domain::BudgetDimension::TimeMs,
            requested: 60_001,
            ceiling: 60_000,
        })
    );

    let mut over = plan.clone();
    over.budget.token_ceiling = None;
    node_mut(&mut over, N_DIRECT).budget.token_ceiling = NonZeroU64::new(51);
    assert_eq!(
        over.validate(&caps(None, Some(50))),
        Err(StrategyPlanError::NodeBudgetOverParent {
            node: node_id(N_DIRECT),
            dimension: arma_domain::BudgetDimension::Tokens,
            requested: 51,
            ceiling: 50,
        })
    );

    let mut over = plan.clone();
    node_mut(&mut over, N_DIRECT).budget.spend = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(5_001).unwrap(),
    };
    assert_eq!(
        over.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::NodeBudgetOverParent {
            node: node_id(N_DIRECT),
            dimension: arma_domain::BudgetDimension::SpendPicoUsd,
            requested: 5_001,
            ceiling: 5_000,
        })
    );

    let mut over = plan.clone();
    node_mut(&mut over, N_DIRECT).roles[0].policy.budget = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(1_001).unwrap(),
    };
    assert_eq!(
        over.validate(&StrategyParentCaps::default()),
        Err(StrategyPlanError::RoleSpendOverNode {
            node: node_id(N_DIRECT),
            role: Role::Executor,
            requested: 1_001,
            ceiling: 1_000,
        })
    );

    let mut over = plan.clone();
    node_mut(&mut over, N_DIRECT).roles[0].policy.budget = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(1).unwrap(),
    };
    assert_eq!(
        over.validate(&caps(Some(SpendLimit::FreeOnly), None)),
        Err(StrategyPlanError::PlanBudgetOverParent {
            dimension: arma_domain::BudgetDimension::SpendPicoUsd,
            requested: 5_000,
            ceiling: 0,
        })
    );

    let mut inherited = plan.clone();
    inherited.budget.spend = RoleBudget::Inherit {};
    for node in &mut inherited.nodes {
        node.budget.spend = RoleBudget::Inherit {};
        for role in &mut node.roles {
            role.policy.budget = RoleBudget::Inherit {};
        }
    }
    inherited
        .validate(&caps(Some(SpendLimit::FreeOnly), None))
        .unwrap();
    node_mut(&mut inherited, N_DIRECT).roles[0].policy.budget = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(1).unwrap(),
    };
    assert_eq!(
        inherited.validate(&caps(Some(SpendLimit::FreeOnly), None)),
        Err(StrategyPlanError::RoleSpendOverNode {
            node: node_id(N_DIRECT),
            role: Role::Executor,
            requested: 1,
            ceiling: 0,
        })
    );

    let mut local = plan;
    local.budget.spend = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(40).unwrap(),
    };
    node_mut(&mut local, N_DIRECT).budget.spend = RoleBudget::Capped {
        pico_usd: NonZeroU64::new(40).unwrap(),
    };
    local.validate(&StrategyParentCaps::default()).unwrap();
    assert_eq!(
        local.budget,
        StrategyBudget {
            token_ceiling: NonZeroU64::new(1_000),
            attempt_ceiling: NonZeroU64::new(20),
            time_ms_ceiling: NonZeroU64::new(60_000),
            spend: RoleBudget::Capped {
                pico_usd: NonZeroU64::new(40).unwrap(),
            },
        }
    );
}
