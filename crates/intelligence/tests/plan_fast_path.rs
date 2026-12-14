//! P12.10: trivial fast-path work gets compact deterministic contracts
//! without role planning.

use std::{fs, path::Path};

use arma_intelligence::{
    CompactPlanDenial, PreflightInput, PreflightRoute, RepoSnapshotSummary, accept_acceptance,
    accept_requirements, preflight, try_compact_plan, validate_plan,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    mechanical: Vec<MechanicalCase>,
}

#[derive(Debug, Deserialize)]
struct MechanicalCase {
    id: String,
    objective: String,
    repo: GoldRepo,
}

#[derive(Debug, Deserialize)]
struct GoldRepo {
    file_count: u64,
    total_bytes: u64,
    dirty_file_count: u64,
    paths: Vec<String>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/plan_fast_path/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn input(objective: &str, repo: &GoldRepo) -> PreflightInput {
    PreflightInput {
        objective: objective.into(),
        repo: RepoSnapshotSummary {
            file_count: repo.file_count,
            total_bytes: repo.total_bytes,
            dirty_file_count: repo.dirty_file_count,
            paths: repo.paths.clone(),
        },
        available_skills: vec![],
        available_tools: vec![],
    }
}

#[test]
fn mechanical_fixtures_get_compact_valid_plans() {
    let gold = load();
    assert!(
        gold.mechanical.len() >= 3,
        "need multiple mechanical fixtures for overhead comparison"
    );
    for case in gold.mechanical {
        let report = preflight(&input(&case.objective, &case.repo));
        assert_eq!(
            report.route,
            PreflightRoute::FastPath,
            "{} should be fast path",
            case.id
        );
        let plan = try_compact_plan(&case.objective, &report)
            .unwrap_or_else(|denial| panic!("{} denied: {denial:?}", case.id));
        let requirements_body = serde_json::to_value(&plan.requirements).unwrap();
        accept_requirements(&case.objective, &requirements_body).unwrap();
        let acceptance_body = serde_json::to_value(&plan.acceptance).unwrap();
        accept_acceptance(&plan.requirements, &acceptance_body).unwrap();
        validate_plan(&plan.requirements, &plan.acceptance, None, None).unwrap();
        assert_eq!(plan.requirements.original_request, case.objective);
        assert_eq!(plan.requirements.must.len(), 1);
        assert_eq!(plan.acceptance.criteria.len(), 3);
    }
}

#[test]
fn high_risk_work_is_denied_for_compact_plan() {
    let report = preflight(&PreflightInput {
        objective: "Maybe delete the old export snapshots if possible.".into(),
        repo: RepoSnapshotSummary {
            file_count: 40,
            total_bytes: 12_000,
            dirty_file_count: 0,
            paths: vec!["exports/old.json".into()],
        },
        available_skills: vec![],
        available_tools: vec![],
    });
    assert!(matches!(
        report.route,
        arma_intelligence::PreflightRoute::Planning { .. }
    ));
    assert_eq!(
        try_compact_plan(
            "Maybe delete the old export snapshots if possible.",
            &report
        ),
        Err(CompactPlanDenial::NotFastPath)
    );
}
