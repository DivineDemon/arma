//! P11.07: poteto playbooks → harness plans + fake adapter dry-run.

use std::fs;
use std::path::{Path, PathBuf};

use arma_domain::{Role, RootTaskId, StrategyKind};
use arma_intelligence::{
    FakeWorkflowAdapter, PlaybookId, compile_workflow_plan, execute_workflow_plan_recorded,
    validate_workflow_plan,
};
use serde::Deserialize;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/pstack/workflow")
        .canonicalize()
        .unwrap()
}

#[derive(Debug, Deserialize)]
struct GoldSuite {
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    task: String,
    expect_playbook: String,
    expect_strategy: String,
    require_roles: Vec<String>,
    require_verification: bool,
}

fn strategy_label(kind: StrategyKind) -> &'static str {
    match kind {
        StrategyKind::Solo => "solo",
        StrategyKind::IterativeLoop => "iterative_loop",
        StrategyKind::DependencyGraph => "dependency_graph",
        StrategyKind::CollaborativeSwarm => "collaborative_swarm",
        StrategyKind::HierarchicalTeam => "hierarchical_team",
        StrategyKind::CompetitiveExecution => "competitive_execution",
        StrategyKind::DecisionCouncil => "decision_council",
    }
}

fn role_label(role: Role) -> &'static str {
    match role {
        Role::Classifier => "classifier",
        Role::RequirementsPlanner => "requirements_planner",
        Role::AcceptancePlanner => "acceptance_planner",
        Role::Executor => "executor",
        Role::Lead => "lead",
        Role::Reviewer => "reviewer",
        Role::Researcher => "researcher",
        Role::CouncilChair => "council_chair",
        Role::Curator => "curator",
        Role::Learner => "learner",
    }
}

fn playbook_from_gold(label: &str) -> PlaybookId {
    match label {
        "bug-fix" => PlaybookId::BugFix,
        "feature" => PlaybookId::Feature,
        "investigation" => PlaybookId::Investigation,
        other => panic!("unknown playbook in gold: {other}"),
    }
}

#[test]
fn gold_cases_compile_validate_and_dry_run() {
    let raw = fs::read_to_string(fixtures().join("gold.json")).unwrap();
    let suite: GoldSuite = serde_json::from_str(&raw).unwrap();
    assert_eq!(suite.cases.len(), 3);

    for case in suite.cases {
        let plan = compile_workflow_plan(RootTaskId::generate(), &case.task)
            .unwrap_or_else(|err| panic!("{}: compile failed: {err}", case.id));
        validate_workflow_plan(&plan).unwrap_or_else(|err| {
            panic!("{}: validation failed: {err}", case.id);
        });

        assert_eq!(
            plan.playbook,
            playbook_from_gold(&case.expect_playbook),
            "{} playbook",
            case.id
        );
        assert_eq!(
            strategy_label(plan.strategy),
            case.expect_strategy.as_str(),
            "{} strategy",
            case.id
        );
        assert_eq!(
            plan.verification_required, case.require_verification,
            "{} verification",
            case.id
        );

        let declared: Vec<_> = plan.roles.iter().copied().map(role_label).collect();
        for required in &case.require_roles {
            assert!(
                declared.contains(&required.as_str()),
                "{} missing role `{required}` in {declared:?}",
                case.id
            );
        }

        assert!(!plan.steps.is_empty(), "{} has steps", case.id);
        if case.require_verification {
            assert!(
                plan.steps.iter().any(|step| step.requires_verification),
                "{} needs a verification-marked step",
                case.id
            );
        }

        let mut adapter = FakeWorkflowAdapter::default();
        let execution = execute_workflow_plan_recorded(&plan, &mut adapter)
            .unwrap_or_else(|err| panic!("{}: adapter dry-run failed: {err}", case.id));
        assert_eq!(execution.completed_steps.len(), plan.steps.len());
        assert!(
            execution
                .adapter_events
                .first()
                .is_some_and(|event| event.starts_with("begin:")),
            "{} begin event",
            case.id
        );
        assert!(
            execution
                .adapter_events
                .last()
                .is_some_and(|event| event.starts_with("finish:")),
            "{} finish event",
            case.id
        );
    }
}

#[test]
fn adapter_failure_surfaces_step_id() {
    let plan = compile_workflow_plan(
        RootTaskId::generate(),
        "repro the crash then fix and verify",
    )
    .unwrap();
    let mut adapter = FakeWorkflowAdapter {
        fail_step: Some("bisect".into()),
        ..FakeWorkflowAdapter::default()
    };
    let err = execute_workflow_plan_recorded(&plan, &mut adapter).unwrap_err();
    assert!(err.to_string().contains("bisect"));
}
