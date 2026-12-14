//! P12.03: deterministic preflight routes mechanical work to a fast path
//! and unknown or high-risk work to the requirements planner.

use arma_domain::Role;
use arma_intelligence::{
    PreflightInput, PreflightRoute, RepoSnapshotSummary, RiskKind, TaskCategory, preflight,
};

fn repo(dirty: u64) -> RepoSnapshotSummary {
    RepoSnapshotSummary {
        file_count: 40,
        total_bytes: 12_000,
        dirty_file_count: dirty,
        paths: vec!["crates/engine/src/lib.rs".into(), "README.md".into()],
    }
}

fn input(objective: &str, repo: RepoSnapshotSummary) -> PreflightInput {
    PreflightInput {
        objective: objective.into(),
        repo,
        available_skills: vec!["verification".into()],
        available_tools: vec!["builtin/read".into()],
    }
}

#[test]
fn mechanical_low_risk_takes_fast_path() {
    let report = preflight(&input("Fix the typo in crates/engine/src/lib.rs", repo(1)));
    assert_eq!(report.task_category, TaskCategory::Mechanical);
    assert!(report.risk_signals.is_empty());
    assert_eq!(report.route, PreflightRoute::FastPath);
    assert!(report.affected_areas.iter().any(|area| area == "crates"));
    assert_eq!(report.available_skills, vec!["verification".to_string()]);
    assert_eq!(report.available_tools, vec!["builtin/read".to_string()]);
    assert!(
        report
            .prerequisites
            .iter()
            .any(|item| item.contains("cargo"))
    );
    assert_eq!(report.file_count, 40);
    assert_eq!(report.dirty_file_count, 1);
}

#[test]
fn unknown_category_routes_to_planner() {
    let report = preflight(&input("do the thing with the widgets", repo(0)));
    assert_eq!(report.task_category, TaskCategory::Unknown);
    match report.route {
        PreflightRoute::Planning { role, rationale } => {
            assert_eq!(role, Role::RequirementsPlanner);
            assert!(rationale.contains("unknown"));
        }
        PreflightRoute::FastPath => panic!("unknown work must not take the fast path"),
    }
}

#[test]
fn destructive_auth_keywords_route_to_planner() {
    let report = preflight(&input(
        "Delete production credentials and force push the migration",
        repo(2),
    ));
    let kinds: Vec<_> = report
        .risk_signals
        .iter()
        .map(|signal| signal.kind)
        .collect();
    assert!(kinds.contains(&RiskKind::Destructive));
    assert!(kinds.contains(&RiskKind::Auth));
    assert!(kinds.contains(&RiskKind::Irreversible));
    match report.route {
        PreflightRoute::Planning { role, rationale } => {
            assert_eq!(role, Role::RequirementsPlanner);
            assert!(rationale.contains("high-risk"));
        }
        PreflightRoute::FastPath => panic!("high-risk work must not take the fast path"),
    }
    assert!(
        report
            .prerequisites
            .iter()
            .any(|item| item.contains("authorization"))
    );
}

#[test]
fn huge_churn_overrides_mechanical_fast_path() {
    let report = preflight(&input("Rename a local variable", repo(200)));
    assert_eq!(report.task_category, TaskCategory::Mechanical);
    assert!(
        report
            .risk_signals
            .iter()
            .any(|signal| signal.kind == RiskKind::HugeChurn)
    );
    assert!(matches!(
        report.route,
        PreflightRoute::Planning {
            role: Role::RequirementsPlanner,
            ..
        }
    ));
}
