//! P12.04: labeled objectives produce a task profile. Uncertain readings
//! escalate or need planning, and those profiles are never low risk.

use std::{collections::BTreeSet, fs, path::Path};

use arma_domain::{Confidence, Role};
use arma_intelligence::{
    Ambiguity, ClassifyDisposition, ClassifyInput, Complexity, DecompositionPotential,
    DependencyKind, PreflightInput, PreflightRoute, ProfileGap, RepoSnapshotSummary, RiskKind,
    RiskLevel, RiskSignal, TaskCategory, TaskProfile, TaskType, Uncertainty, classify_task,
    preflight,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    label: String,
    objective: String,
    use_preflight: bool,
    repo: GoldRepo,
    #[serde(default)]
    skills: Vec<String>,
    #[serde(default)]
    tools: Vec<String>,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
struct GoldRepo {
    file_count: u64,
    total_bytes: u64,
    dirty_file_count: u64,
    paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Expect {
    task_type: TaskType,
    complexity: Complexity,
    risk: RiskLevel,
    ambiguity: Ambiguity,
    decomposition: DecompositionPotential,
    confidence: Confidence,
    uncertainty: Uncertainty,
    disposition: String,
    #[serde(default)]
    gap: Option<ProfileGap>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/classifier/gold.json")
        .canonicalize()
        .unwrap()
}

fn profile_for(case: &GoldCase) -> (Option<arma_intelligence::PreflightReport>, TaskProfile) {
    let report = case.use_preflight.then(|| {
        preflight(&PreflightInput {
            objective: case.objective.clone(),
            repo: RepoSnapshotSummary {
                file_count: case.repo.file_count,
                total_bytes: case.repo.total_bytes,
                dirty_file_count: case.repo.dirty_file_count,
                paths: case.repo.paths.clone(),
            },
            available_skills: case.skills.clone(),
            available_tools: case.tools.clone(),
        })
    });
    let profile = classify_task(&ClassifyInput {
        objective: case.objective.clone(),
        preflight: report.clone(),
    });
    (report, profile)
}

fn assert_disposition(profile: &TaskProfile, expect: &Expect) {
    match (expect.disposition.as_str(), expect.gap) {
        ("assessed", None) => assert!(profile.disposition.is_assessed()),
        ("needs_planning", Some(gap)) => {
            assert_eq!(
                profile.disposition,
                ClassifyDisposition::NeedsPlanning { reason: gap }
            );
        }
        ("escalate", Some(gap)) => {
            assert_eq!(
                profile.disposition,
                ClassifyDisposition::Escalate { reason: gap }
            );
        }
        (other, gap) => panic!("bad gold disposition {other} gap {gap:?}"),
    }
}

#[test]
fn gold_suite_profiles_labeled_cases_and_escalates_uncertainty() {
    let gold: GoldFile = serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap();
    let labels: BTreeSet<&str> = gold.cases.iter().map(|case| case.label.as_str()).collect();
    for required in [
        "mechanical",
        "feature",
        "migration",
        "architecture",
        "ambiguous",
        "high_risk",
    ] {
        assert!(labels.contains(required), "gold suite missing {required}");
    }

    for case in &gold.cases {
        let (report, profile) = profile_for(case);
        let again = classify_task(&ClassifyInput {
            objective: case.objective.clone(),
            preflight: report.clone(),
        });
        assert_eq!(profile, again, "{} is not deterministic", case.id);
        assert!(
            profile.respects_uncertainty_policy(),
            "{} breaks the uncertainty policy: {profile:?}",
            case.id
        );
        assert!(!profile.reasons.is_empty(), "{}", case.id);
        assert!(!profile.dependencies.is_empty(), "{}", case.id);
        assert_eq!(profile.task_type, case.expect.task_type, "{}", case.id);
        assert_eq!(profile.complexity, case.expect.complexity, "{}", case.id);
        assert_eq!(profile.risk, case.expect.risk, "{}", case.id);
        assert_eq!(profile.ambiguity, case.expect.ambiguity, "{}", case.id);
        assert_eq!(
            profile.decomposition, case.expect.decomposition,
            "{}",
            case.id
        );
        assert_eq!(profile.confidence, case.expect.confidence, "{}", case.id);
        assert_eq!(profile.uncertainty, case.expect.uncertainty, "{}", case.id);
        assert_disposition(&profile, &case.expect);
        if profile.is_escalated() {
            assert_ne!(profile.risk, RiskLevel::Low, "{}", case.id);
            assert_ne!(profile.complexity, Complexity::Trivial, "{}", case.id);
        }

        match case.id.as_str() {
            "mechanical-typo" => {
                assert!(profile.dependencies.iter().any(|item| {
                    item.kind == DependencyKind::AffectedArea && item.detail == "crates"
                }));
                assert!(profile.dependencies.iter().any(|item| {
                    item.kind == DependencyKind::Prerequisite && item.detail.contains("cargo")
                }));
            }
            "mechanical-huge-churn" => {
                let report = report.expect("preflight");
                assert!(matches!(
                    report.route,
                    PreflightRoute::Planning {
                        role: Role::RequirementsPlanner,
                        ..
                    }
                ));
                assert!(profile.disposition.is_assessed());
                assert_eq!(profile.risk, RiskLevel::Elevated);
            }
            "ambiguous-mechanical-hedge" => {
                let report = report.expect("preflight");
                assert_eq!(report.route, PreflightRoute::FastPath);
                assert_eq!(report.task_category, TaskCategory::Mechanical);
                assert!(profile.is_escalated());
            }
            "high-risk-destructive" => {
                assert!(profile.dependencies.iter().any(|item| {
                    item.kind == DependencyKind::Prerequisite
                        && item.detail.contains("authorization")
                }));
                assert!(profile.risk != RiskLevel::Low);
            }
            "migration-schema" => {
                assert!(
                    profile
                        .reasons
                        .iter()
                        .any(|reason| reason.contains("migration"))
                );
                assert_eq!(profile.decomposition, DecompositionPotential::Sequential);
            }
            "missing-preflight-typo" => {
                assert!(report.is_none());
                assert!(profile.dependencies.iter().any(|item| {
                    item.kind == DependencyKind::Unresolved
                        && item.detail.contains("preflight signals are missing")
                }));
            }
            "conflict-typo-migration" => {
                assert!(
                    profile
                        .reasons
                        .iter()
                        .any(|reason| reason.contains("signals conflict"))
                );
            }
            _ => {}
        }
    }
}

#[test]
fn fast_path_report_with_risk_signals_escalates() {
    let mut report = preflight(&PreflightInput {
        objective: "Fix the typo in crates/engine/src/lib.rs".into(),
        repo: RepoSnapshotSummary {
            file_count: 10,
            total_bytes: 1000,
            dirty_file_count: 0,
            paths: vec!["crates/engine/src/lib.rs".into()],
        },
        available_skills: vec![],
        available_tools: vec![],
    });
    assert_eq!(report.route, PreflightRoute::FastPath);
    report.risk_signals.push(RiskSignal {
        kind: RiskKind::Destructive,
        detail: "injected destructive signal".into(),
    });
    report.route = PreflightRoute::FastPath;
    let profile = classify_task(&ClassifyInput {
        objective: "Fix the typo in crates/engine/src/lib.rs".into(),
        preflight: Some(report),
    });
    assert_eq!(
        profile.disposition,
        ClassifyDisposition::Escalate {
            reason: ProfileGap::ConflictingSignals
        }
    );
    assert_ne!(profile.risk, RiskLevel::Low);
    assert!(profile.respects_uncertainty_policy());
}

#[test]
fn stale_preflight_category_escalates() {
    let mut report = preflight(&PreflightInput {
        objective: "Implement a new endpoint in crates/cli/src/main.rs".into(),
        repo: RepoSnapshotSummary {
            file_count: 10,
            total_bytes: 1000,
            dirty_file_count: 0,
            paths: vec!["crates/cli/src/main.rs".into()],
        },
        available_skills: vec![],
        available_tools: vec![],
    });
    report.task_category = TaskCategory::Docs;
    let profile = classify_task(&ClassifyInput {
        objective: "Implement a new endpoint in crates/cli/src/main.rs".into(),
        preflight: Some(report),
    });
    assert_eq!(
        profile.disposition,
        ClassifyDisposition::Escalate {
            reason: ProfileGap::ConflictingSignals
        }
    );
    assert_eq!(profile.risk, RiskLevel::High);
    assert_ne!(profile.complexity, Complexity::Trivial);
    assert!(profile.respects_uncertainty_policy());
}

#[test]
fn profile_roundtrips_through_json() {
    let report = preflight(&PreflightInput {
        objective: "Write the billing schema migration in store/ledger.rs".into(),
        repo: RepoSnapshotSummary {
            file_count: 80,
            total_bytes: 20_000,
            dirty_file_count: 4,
            paths: vec!["store/ledger.rs".into()],
        },
        available_skills: vec!["verification".into()],
        available_tools: vec!["builtin/read".into()],
    });
    let profile = classify_task(&ClassifyInput {
        objective: "Write the billing schema migration in store/ledger.rs".into(),
        preflight: Some(report),
    });
    let json = serde_json::to_string(&profile).unwrap();
    let parsed: TaskProfile = serde_json::from_str(&json).unwrap();
    assert_eq!(profile, parsed);
    assert_eq!(parsed.task_type, TaskType::Migration);
    assert_eq!(parsed.risk, RiskLevel::High);
}
