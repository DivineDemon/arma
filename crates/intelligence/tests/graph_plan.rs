//! P14.07: gold tasks produce a validated dependency graph, stay coarse when a
//! split is unnecessary, and cover every linkable requirement and criterion.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::num::NonZeroU64;
use std::path::Path;

use arma_domain::{
    Confidence, ExecutionStyle, LockMode, PrerequisiteOutcome, ResourceRequirement, Role,
    RoleBudget, RootTaskId, SpendLimit, StrategyKind, StrategyParentCaps,
};
use arma_intelligence::{
    ATTEMPTS_PER_UNIT, AcceptanceContract, AcceptanceCriterion, Ambiguity, ClassifyDisposition,
    Complexity, DecompositionPotential, DecompositionReason, GraphPlan, GraphPlanError,
    GraphPlanRequest, NegativeCase, NegativeKind, NonfunctionalKind, NonfunctionalRequirement,
    PlanShape, RequirementConstraint, RequirementScenario, RequirementsContract, RiskLevel,
    TaskProfile, TaskType, Uncertainty, UserGround, plan_graph,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldFile {
    tasks: Vec<GoldTask>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldTask {
    id: String,
    note: String,
    objective: String,
    #[serde(default)]
    decomposition: Option<DecompositionPotential>,
    #[serde(default)]
    complexity: Option<Complexity>,
    units: Vec<GoldUnit>,
    expect: GoldExpect,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldUnit {
    id: String,
    statement: String,
    criteria: Vec<GoldCriterion>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldCriterion {
    id: String,
    outcome: String,
    test_method: String,
    evidence: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GoldExpect {
    shape: PlanShape,
    reason: DecompositionReason,
    node_keys: Vec<String>,
    entries: Vec<String>,
    edges: Vec<[String; 2]>,
    tokens: u64,
    attempts: u64,
    time_ms: u64,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/graph_plan/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn root() -> RootTaskId {
    "00000000-0000-4000-8000-000000000147".parse().unwrap()
}

fn other_root() -> RootTaskId {
    "00000000-0000-4000-8000-000000000148".parse().unwrap()
}

fn profile(decomposition: DecompositionPotential, complexity: Complexity) -> TaskProfile {
    TaskProfile {
        complexity,
        risk: RiskLevel::Elevated,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: vec![],
        decomposition,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec![],
    }
}

fn contracts(task: &GoldTask) -> (RequirementsContract, AcceptanceContract) {
    let must = task
        .units
        .iter()
        .map(|unit| RequirementConstraint {
            id: unit.id.clone(),
            statement: unit.statement.clone(),
            ground: UserGround::User,
        })
        .collect();
    let criteria = task
        .units
        .iter()
        .flat_map(|unit| {
            unit.criteria.iter().map(|criterion| AcceptanceCriterion {
                id: criterion.id.clone(),
                requirement_id: unit.id.clone(),
                outcome: criterion.outcome.clone(),
                test_method: criterion.test_method.clone(),
                evidence: criterion.evidence.clone(),
            })
        })
        .collect();
    (
        RequirementsContract {
            original_request: task.objective.clone(),
            user_intent: task.objective.clone(),
            must,
            should: vec![],
            out_of_scope: vec![],
            scenarios: vec![],
            assumptions: vec![],
            dependencies: vec![],
            nonfunctional: vec![],
        },
        AcceptanceContract {
            criteria,
            negative_cases: vec![],
        },
    )
}

fn plan_for(
    objective: &str,
    requirements: &RequirementsContract,
    acceptance: &AcceptanceContract,
    profile: Option<&TaskProfile>,
    parent: &StrategyParentCaps,
) -> Result<GraphPlan, GraphPlanError> {
    plan_graph(GraphPlanRequest {
        root_task_id: root(),
        objective,
        requirements,
        acceptance,
        profile,
        parent,
    })
}

fn must_requirements(objective: &str, musts: &[(&str, &str)]) -> RequirementsContract {
    RequirementsContract {
        original_request: objective.to_string(),
        user_intent: objective.to_string(),
        must: musts
            .iter()
            .map(|(id, statement)| RequirementConstraint {
                id: (*id).to_string(),
                statement: (*statement).to_string(),
                ground: UserGround::User,
            })
            .collect(),
        should: vec![],
        out_of_scope: vec![],
        scenarios: vec![],
        assumptions: vec![],
        dependencies: vec![],
        nonfunctional: vec![],
    }
}

fn criteria_for(items: &[(&str, &str, &str)]) -> AcceptanceContract {
    AcceptanceContract {
        criteria: items
            .iter()
            .map(|(id, requirement, outcome)| AcceptanceCriterion {
                id: (*id).to_string(),
                requirement_id: (*requirement).to_string(),
                outcome: (*outcome).to_string(),
                test_method: "Run the unit command and require exit status 0.".into(),
                evidence: "process exit status 0".into(),
            })
            .collect(),
        negative_cases: vec![],
    }
}

fn edge(dependent: &str, prerequisite: &str) -> [String; 2] {
    [dependent.to_string(), prerequisite.to_string()]
}

fn edges_of(plan: &GraphPlan) -> Vec<[String; 2]> {
    let mut edges = Vec::new();
    for unit in &plan.units {
        for prerequisite in &unit.prerequisite_keys {
            edges.push([unit.key.clone(), prerequisite.clone()]);
        }
    }
    edges
}

fn claims_workspace(unit: &arma_intelligence::PlannedWorkUnit) -> bool {
    unit.resources.iter().any(|resource| {
        matches!(
            resource,
            ResourceRequirement::Workspace {
                mode: LockMode::Exclusive
            }
        )
    })
}

#[test]
fn gold_tasks_produce_valid_edges_and_complete_coverage() {
    let gold = load();
    assert!(gold.tasks.len() >= 8, "gold needs coarse and graph tasks");
    let parent = StrategyParentCaps::default();
    for task in &gold.tasks {
        assert!(!task.note.is_empty(), "{}", task.id);
        let (requirements, acceptance) = contracts(task);
        let reading = match (task.decomposition, task.complexity) {
            (None, None) => None,
            (Some(decomposition), Some(complexity)) => Some(profile(decomposition, complexity)),
            _ => panic!("{} sets only one of decomposition and complexity", task.id),
        };
        let plan = plan_for(
            &task.objective,
            &requirements,
            &acceptance,
            reading.as_ref(),
            &parent,
        )
        .unwrap_or_else(|err| panic!("{}: {err}", task.id));

        assert_eq!(plan.decision.shape, task.expect.shape, "{}", task.id);
        assert_eq!(plan.decision.reason, task.expect.reason, "{}", task.id);
        assert_eq!(
            plan.units
                .iter()
                .map(|unit| unit.key.clone())
                .collect::<Vec<_>>(),
            task.expect.node_keys,
            "{}",
            task.id
        );
        assert_eq!(
            plan.units
                .iter()
                .filter(|unit| unit.prerequisite_keys.is_empty())
                .map(|unit| unit.key.clone())
                .collect::<Vec<_>>(),
            task.expect.entries,
            "{}",
            task.id
        );
        assert_eq!(edges_of(&plan), task.expect.edges, "{}", task.id);
        assert_eq!(
            plan.estimate.token_ceiling, task.expect.tokens,
            "{}",
            task.id
        );
        assert_eq!(
            plan.estimate.attempt_ceiling, task.expect.attempts,
            "{}",
            task.id
        );
        assert_eq!(
            plan.estimate.time_ms_ceiling, task.expect.time_ms,
            "{}",
            task.id
        );
        assert!(!plan.estimate.clamped, "{}", task.id);
        assert!(
            plan.coverage.complete(&requirements, &acceptance),
            "{}",
            task.id
        );
        plan.plan
            .validate(&parent)
            .unwrap_or_else(|err| panic!("{}: {err}", task.id));
        assert_plan_shape(&plan, &acceptance, &task.id);
    }
}

fn assert_plan_shape(plan: &GraphPlan, acceptance: &AcceptanceContract, id: &str) {
    assert_eq!(plan.plan.nodes.len(), plan.units.len(), "{id}");
    assert_eq!(
        plan.node_kinds(),
        Some(vec![StrategyKind::Solo; plan.units.len()]),
        "{id}"
    );
    let order = plan
        .plan
        .topological_order()
        .unwrap_or_else(|err| panic!("{id}: {err}"));
    let position: HashMap<_, _> = order
        .iter()
        .enumerate()
        .map(|(index, node)| (*node, index))
        .collect();
    let mut seen = BTreeSet::new();
    for (unit, node) in plan.units.iter().zip(&plan.plan.nodes) {
        assert_eq!(unit.node_id, node.id, "{id}");
        assert_eq!(node.style, ExecutionStyle::Direct, "{id}");
        assert!(node.swarm_mode.is_none(), "{id}");
        assert_eq!(node.roles.len(), 1, "{id}");
        assert_eq!(node.roles[0].policy.role, Role::Executor, "{id}");
        assert_eq!(node.roles[0].agents.get(), 1, "{id}");
        assert!(
            matches!(node.roles[0].policy.budget, RoleBudget::Inherit {}),
            "{id}"
        );
        assert_eq!(
            claims_workspace(unit),
            plan.decision.shape == PlanShape::Coarse,
            "{id}"
        );
        assert!(
            unit.resources.iter().any(|resource| matches!(
                resource,
                ResourceRequirement::Named { key, mode: LockMode::Exclusive } if key == &format!("req:{}", unit.key)
            )),
            "{id}"
        );
        assert_eq!(node.acceptance.len(), unit.criteria.len(), "{id}");
        assert_eq!(node.evidence.len(), unit.criteria.len(), "{id}");
        for (criterion, evidence) in unit.criteria.iter().zip(&node.evidence) {
            assert!(
                seen.insert(criterion.id.clone()),
                "{id} repeats {}",
                criterion.id
            );
            assert_eq!(evidence.key, criterion.id, "{id}");
            assert_eq!(evidence.criterion_id, criterion.criterion_id, "{id}");
            assert!(!evidence.description.is_empty(), "{id}");
        }
        for edge in &node.dependencies {
            assert_eq!(
                edge.required_outcome,
                PrerequisiteOutcome::Succeeded,
                "{id}"
            );
            assert_ne!(edge.prerequisite, unit.node_id, "{id}");
        }
        for prerequisite in &unit.prerequisite_keys {
            let prior = plan
                .units
                .iter()
                .find(|item| item.key == *prerequisite)
                .unwrap_or_else(|| panic!("{id} missing {prerequisite}"));
            assert!(position[&prior.node_id] < position[&unit.node_id], "{id}");
        }
        if plan.decision.shape == PlanShape::Graph {
            assert_eq!(unit.requirement_ids, vec![unit.key.clone()], "{id}");
            assert!(
                unit.criteria
                    .iter()
                    .all(|criterion| criterion.requirement_id == unit.key),
                "{id}"
            );
        }
        assert_eq!(
            unit.estimate.token_ceiling,
            node.budget.token_ceiling.unwrap().get(),
            "{id}"
        );
        assert_eq!(unit.estimate.attempt_ceiling, ATTEMPTS_PER_UNIT, "{id}");
    }
    assert_eq!(seen.len(), acceptance.criteria.len(), "{id}");
    assert_eq!(
        plan.plan.entry_nodes,
        plan.units
            .iter()
            .filter(|unit| unit.prerequisite_keys.is_empty())
            .map(|unit| unit.node_id)
            .collect::<Vec<_>>(),
        "{id}"
    );
}

#[test]
fn sequential_profile_keeps_only_explicit_edges() {
    let objective = "Add the parser, then the writer, then the checker.";
    let requirements = must_requirements(
        objective,
        &[
            ("M1", "Add the parser."),
            ("M2", "Add the writer that depends on M1."),
            ("M3", "Add the checker."),
        ],
    );
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
        ("AC3", "M3", "The checker exits 0."),
    ]);
    let reading = profile(DecompositionPotential::Sequential, Complexity::High);
    let plan = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &StrategyParentCaps::default(),
    )
    .unwrap();
    assert_eq!(
        plan.decision.reason,
        DecompositionReason::ExplicitDependencies
    );
    assert_eq!(edges_of(&plan), vec![edge("M2", "M1")]);
    assert_eq!(
        plan.units
            .iter()
            .filter(|unit| unit.prerequisite_keys.is_empty())
            .map(|unit| unit.key.as_str())
            .collect::<Vec<_>>(),
        vec!["M1", "M3"]
    );
}

#[test]
fn identifier_boundary_does_not_link_m1_to_m10() {
    let objective = "Ship the libraries.";
    let requirements = must_requirements(
        objective,
        &[
            ("M1", "Add the parser."),
            ("M2", "Add the writer that depends on M10 and exits 0."),
            ("M10", "Add the codec."),
        ],
    );
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
        ("AC3", "M10", "The codec exits 0."),
    ]);
    let reading = profile(DecompositionPotential::Parallel, Complexity::High);
    let plan = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &StrategyParentCaps::default(),
    )
    .unwrap();
    assert_eq!(edges_of(&plan), vec![edge("M2", "M10")]);
}

#[test]
fn before_is_not_a_dependency_phrase() {
    let objective = "Ship the libraries.";
    let requirements = must_requirements(
        objective,
        &[
            ("M1", "Add the parser."),
            ("M2", "Run the writer before M1 finishes and exit 0."),
        ],
    );
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
    ]);
    let reading = profile(DecompositionPotential::Parallel, Complexity::Moderate);
    let plan = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &StrategyParentCaps::default(),
    )
    .unwrap();
    assert!(edges_of(&plan).is_empty());
    assert_eq!(plan.decision.reason, DecompositionReason::ParallelProfile);
}

#[test]
fn cyclic_dependencies_are_rejected() {
    let objective = "Ship both libraries.";
    let requirements = must_requirements(
        objective,
        &[
            ("M1", "Add the parser that depends on M2."),
            ("M2", "Add the writer that depends on M1."),
        ],
    );
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
    ]);
    let reading = profile(DecompositionPotential::Parallel, Complexity::High);
    let err = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &StrategyParentCaps::default(),
    )
    .unwrap_err();
    match err {
        GraphPlanError::CyclicDependencies { path } => {
            assert_eq!(path.first(), path.last());
            assert!(path.iter().any(|id| id == "M1"));
            assert!(path.iter().any(|id| id == "M2"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn missing_requirement_fails_coverage() {
    let objective = "Add the parser and the writer.";
    let requirements = must_requirements(
        objective,
        &[("M1", "Add the parser."), ("M2", "Add the writer.")],
    );
    let acceptance = criteria_for(&[("AC1", "M1", "The parser exits 0.")]);
    let err = plan_for(
        objective,
        &requirements,
        &acceptance,
        None,
        &StrategyParentCaps::default(),
    )
    .unwrap_err();
    match err {
        GraphPlanError::IncompleteCoverage {
            missing_requirements,
            missing_criteria,
        } => {
            assert_eq!(missing_requirements, vec!["M2".to_string()]);
            assert!(missing_criteria.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn scenarios_and_nonfunctional_join_the_chain() {
    let objective = "Add the parser, then prove the scenario, then log the result.";
    let requirements = RequirementsContract {
        original_request: objective.into(),
        user_intent: objective.into(),
        must: vec![RequirementConstraint {
            id: "M1".into(),
            statement: "Add the parser.".into(),
            ground: UserGround::User,
        }],
        should: vec![],
        out_of_scope: vec![],
        scenarios: vec![RequirementScenario {
            id: "C1".into(),
            title: "Parser run".into(),
            given: "The parser is installed.".into(),
            when: "The user runs it.".into(),
            then: "It exits 0.".into(),
        }],
        assumptions: vec![],
        dependencies: vec![],
        nonfunctional: vec![NonfunctionalRequirement {
            id: "N1".into(),
            kind: NonfunctionalKind::Operability,
            statement: "The command prints the path it wrote.".into(),
        }],
    };
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "C1", "The scenario command exits 0."),
        ("AC3", "N1", "The command prints \"out.txt\"."),
    ]);
    let reading = profile(DecompositionPotential::Sequential, Complexity::Moderate);
    let plan = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &StrategyParentCaps::default(),
    )
    .unwrap();
    assert!(plan.coverage.complete(&requirements, &acceptance));
    assert_eq!(
        plan.units
            .iter()
            .map(|unit| unit.key.as_str())
            .collect::<Vec<_>>(),
        vec!["M1", "C1", "N1"]
    );
    assert_eq!(edges_of(&plan), vec![edge("C1", "M1"), edge("N1", "C1")]);
}

#[test]
fn negative_cases_stay_on_the_unit_that_owns_the_criterion() {
    let objective = "Add the parser and the writer.";
    let requirements = must_requirements(
        objective,
        &[("M1", "Add the parser."), ("M2", "Add the writer.")],
    );
    let mut acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
    ]);
    acceptance.negative_cases.push(NegativeCase {
        id: "NEG2".into(),
        criterion_id: "AC2".into(),
        kind: NegativeKind::FailedCondition,
        outcome: "The writer exits 1.".into(),
        test_method: "Run the writer with an empty input and require exit status 1.".into(),
        evidence: "process exit status 1".into(),
    });
    let reading = profile(DecompositionPotential::Parallel, Complexity::Moderate);
    let plan = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &StrategyParentCaps::default(),
    )
    .unwrap();
    let parser = plan.units.iter().find(|unit| unit.key == "M1").unwrap();
    let writer = plan.units.iter().find(|unit| unit.key == "M2").unwrap();
    assert!(parser.negative_cases.is_empty());
    assert_eq!(writer.negative_cases.len(), 1);
    assert_eq!(writer.negative_cases[0].id, "NEG2");
    assert_eq!(writer.negative_cases[0].criterion_id, "AC2");
}

#[test]
fn parent_caps_clamp_estimates_and_still_validate() {
    let objective = "Add the parser, then the writer, then the checker.";
    let requirements = must_requirements(
        objective,
        &[
            ("M1", "Add the parser."),
            ("M2", "Add the writer."),
            ("M3", "Add the checker."),
        ],
    );
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
        ("AC3", "M3", "The checker exits 0."),
    ]);
    let parent = StrategyParentCaps {
        token_ceiling: NonZeroU64::new(100),
        attempt_ceiling: NonZeroU64::new(1),
        time_ms_ceiling: NonZeroU64::new(50),
        spend: Some(SpendLimit::FreeOnly),
    };
    let reading = profile(DecompositionPotential::Sequential, Complexity::High);
    let plan = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &parent,
    )
    .unwrap();
    assert!(plan.estimate.clamped);
    assert_eq!(plan.estimate.token_ceiling, 100);
    assert_eq!(plan.estimate.attempt_ceiling, 1);
    assert_eq!(plan.estimate.time_ms_ceiling, 50);
    for unit in &plan.units {
        assert!(unit.estimate.token_ceiling <= 100);
        assert!(unit.estimate.attempt_ceiling <= 1);
        assert!(unit.estimate.time_ms_ceiling <= 50);
    }
    plan.plan.validate(&parent).unwrap();
}

#[test]
fn plans_are_stable_for_one_root_and_change_with_the_root() {
    let objective = "Add the parser, then the writer.";
    let requirements = must_requirements(
        objective,
        &[("M1", "Add the parser."), ("M2", "Add the writer.")],
    );
    let acceptance = criteria_for(&[
        ("AC1", "M1", "The parser exits 0."),
        ("AC2", "M2", "The writer exits 0."),
    ]);
    let reading = profile(DecompositionPotential::Sequential, Complexity::Moderate);
    let parent = StrategyParentCaps::default();
    let first = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &parent,
    )
    .unwrap();
    let second = plan_for(
        objective,
        &requirements,
        &acceptance,
        Some(&reading),
        &parent,
    )
    .unwrap();
    assert_eq!(first, second);
    let moved = plan_graph(GraphPlanRequest {
        root_task_id: other_root(),
        objective,
        requirements: &requirements,
        acceptance: &acceptance,
        profile: Some(&reading),
        parent: &parent,
    })
    .unwrap();
    assert_ne!(first.units[0].node_id, moved.units[0].node_id);
    assert_ne!(first.units[0].work_unit_id, moved.units[0].work_unit_id);
}

#[test]
fn blank_inputs_and_unknown_links_fail() {
    let requirements = must_requirements("Add the parser.", &[("M1", "Add the parser.")]);
    let acceptance = criteria_for(&[("AC1", "M1", "The parser exits 0.")]);
    let parent = StrategyParentCaps::default();
    assert_eq!(
        plan_for("  ", &requirements, &acceptance, None, &parent).unwrap_err(),
        GraphPlanError::EmptyObjective
    );
    let empty = AcceptanceContract {
        criteria: vec![],
        negative_cases: vec![],
    };
    assert_eq!(
        plan_for("Add the parser.", &requirements, &empty, None, &parent).unwrap_err(),
        GraphPlanError::EmptyCriteria
    );
    let mut blank = acceptance.clone();
    blank.criteria[0].evidence.clear();
    assert_eq!(
        plan_for("Add the parser.", &requirements, &blank, None, &parent).unwrap_err(),
        GraphPlanError::Unverifiable("AC1".into())
    );
    let unknown = criteria_for(&[("AC9", "M9", "The missing command exits 0.")]);
    assert_eq!(
        plan_for("Add the parser.", &requirements, &unknown, None, &parent).unwrap_err(),
        GraphPlanError::UnknownRequirement {
            criterion_id: "AC9".into(),
            requirement_id: "M9".into(),
        }
    );
}
