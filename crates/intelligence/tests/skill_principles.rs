//! P11.08: principles selection by applicability, evidence, and delegate inheritance.

use std::fs;
use std::path::{Path, PathBuf};

use arma_intelligence::{
    AttemptKind, AttemptOutcome, AttemptRecord, DelegateContext, FilesystemBodyLoader,
    PrincipleSelectionRequest, RecommendedAction, SkillMetadataIndex, SkillRoots, discover_skills,
    inherit_principles_for_delegate, select_principles,
};
use serde::Deserialize;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/principles")
        .canonicalize()
        .unwrap()
}

fn load() -> (
    arma_intelligence::SkillDiscovery,
    SkillMetadataIndex,
    FilesystemBodyLoader,
) {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    (discovery, index, FilesystemBodyLoader::default())
}

#[derive(Debug, Deserialize)]
struct GoldSuite {
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    task: String,
    role: Option<String>,
    max_selected: usize,
    #[serde(default)]
    attempts: Vec<GoldAttempt>,
    #[serde(default)]
    expect_include: Vec<String>,
    #[serde(default)]
    expect_exclude: Vec<String>,
    #[serde(default)]
    forbid_blanket: bool,
    expect_action: Option<String>,
    expect_premise: Option<String>,
    forbid_action: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GoldAttempt {
    label: String,
    premise: Option<String>,
    outcome: String,
    kind: String,
}

fn parse_attempt(item: &GoldAttempt) -> AttemptRecord {
    AttemptRecord {
        label: item.label.clone(),
        premise: item.premise.clone(),
        outcome: match item.outcome.as_str() {
            "passed" => AttemptOutcome::Passed,
            _ => AttemptOutcome::Failed,
        },
        kind: match item.kind.as_str() {
            "premise_test" => AttemptKind::PremiseTest,
            "other" => AttemptKind::Other,
            _ => AttemptKind::SuperficialEdit,
        },
    }
}

#[test]
fn gold_cases_select_by_applicability_not_blanket() {
    let (discovery, index, mut loader) = load();
    let raw = fs::read_to_string(fixtures().join("gold.json")).unwrap();
    let suite: GoldSuite = serde_json::from_str(&raw).unwrap();

    for case in suite.cases {
        let selection = select_principles(
            &index,
            &discovery.skills,
            &PrincipleSelectionRequest {
                task: case.task.clone(),
                role: case.role.clone(),
                attempts: case.attempts.iter().map(parse_attempt).collect(),
                max_selected: case.max_selected,
            },
            &mut loader,
        )
        .unwrap_or_else(|err| panic!("{}: {err}", case.id));

        let names: Vec<_> = selection
            .selected
            .iter()
            .map(|item| item.name.as_str())
            .collect();

        assert!(
            selection.evidence.catalog_size > case.max_selected,
            "{} catalog must be larger than the cap to prove non-blanket injection",
            case.id
        );
        assert!(
            selection.selected.len() <= case.max_selected,
            "{} exceeded max_selected",
            case.id
        );
        if case.forbid_blanket {
            assert!(
                selection.evidence.capped,
                "{} should record a selection cap",
                case.id
            );
            assert!(
                selection.selected.len() < selection.evidence.catalog_size,
                "{} injected the full catalog",
                case.id
            );
        }

        for expected in &case.expect_include {
            assert!(
                names.contains(&expected.as_str()),
                "{} missing {expected} in {names:?}",
                case.id
            );
        }
        for excluded in &case.expect_exclude {
            assert!(
                !names.contains(&excluded.as_str()),
                "{} unexpectedly included {excluded}",
                case.id
            );
        }

        for principle in &selection.selected {
            assert!(
                !principle.instruction.trim().is_empty(),
                "{} loaded empty instruction for {}",
                case.id,
                principle.name
            );
            assert!(
                selection
                    .evidence
                    .bodies_loaded
                    .iter()
                    .any(|name| name == &principle.name),
                "{} missing body-load evidence for {}",
                case.id,
                principle.name
            );
        }

        if let Some(action) = &case.expect_action {
            match action.as_str() {
                "test_premise" => match &selection.recommended_action {
                    RecommendedAction::TestPremise { premise } => {
                        if let Some(expected) = &case.expect_premise {
                            assert_eq!(premise, expected, "{} premise", case.id);
                        }
                    }
                    other => panic!("{} expected test_premise, got {other:?}", case.id),
                },
                "continue" => assert_eq!(
                    selection.recommended_action,
                    RecommendedAction::Continue,
                    "{}",
                    case.id
                ),
                other => panic!("unknown expect_action {other}"),
            }
        }
        if case.forbid_action.as_deref() == Some("superficial_edit") {
            assert!(
                !matches!(selection.recommended_action, RecommendedAction::Continue)
                    || names.contains(&"principle-attack-the-premise"),
                "{} must not recommend another superficial edit path",
                case.id
            );
            assert!(
                matches!(
                    selection.recommended_action,
                    RecommendedAction::TestPremise { .. }
                ),
                "{} must recommend an explicit premise test",
                case.id
            );
        }
    }
}

#[test]
fn delegates_inherit_relevant_subset_only() {
    let (discovery, index, mut loader) = load();
    let parent = select_principles(
        &index,
        &discovery.skills,
        &PrincipleSelectionRequest {
            task: "shape the domain model then verify behavior on the matching surface".into(),
            role: Some("lead".into()),
            attempts: Vec::new(),
            max_selected: 3,
        },
        &mut loader,
    )
    .unwrap();
    assert!(parent.selected.len() >= 2);
    assert!(parent.evidence.capped);

    let child = inherit_principles_for_delegate(
        &parent,
        &DelegateContext {
            role: "researcher".into(),
            task: "trace the domain invariants only".into(),
        },
    );
    assert!(child.evidence.inherited_from_parent);
    assert!(child.selected.len() <= parent.selected.len());
    assert!(
        child
            .selected
            .iter()
            .any(|item| item.name == "principle-model-the-domain"),
        "researcher should keep model-the-domain: {:?}",
        child
            .selected
            .iter()
            .map(|item| item.name.as_str())
            .collect::<Vec<_>>()
    );
    // Inheritance never invents principles outside the parent set.
    let parent_names: std::collections::BTreeSet<_> = parent
        .selected
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    for item in &child.selected {
        assert!(parent_names.contains(item.name.as_str()));
    }
}

#[test]
fn repeated_failed_premise_rejects_superficial_edit() {
    let (discovery, index, mut loader) = load();
    let selection = select_principles(
        &index,
        &discovery.skills,
        &PrincipleSelectionRequest {
            task: "another small guard around the retry path".into(),
            role: Some("executor".into()),
            attempts: vec![
                AttemptRecord {
                    label: "edit-1".into(),
                    premise: Some("cache key is stable across retries".into()),
                    outcome: AttemptOutcome::Failed,
                    kind: AttemptKind::SuperficialEdit,
                },
                AttemptRecord {
                    label: "edit-2".into(),
                    premise: Some("cache key is stable across retries".into()),
                    outcome: AttemptOutcome::Failed,
                    kind: AttemptKind::SuperficialEdit,
                },
            ],
            max_selected: 3,
        },
        &mut loader,
    )
    .unwrap();

    assert!(
        selection
            .selected
            .iter()
            .any(|item| item.name == "principle-attack-the-premise")
    );
    assert_eq!(
        selection.recommended_action,
        RecommendedAction::TestPremise {
            premise: "cache key is stable across retries".into()
        }
    );
    assert!(
        selection
            .evidence
            .steps
            .iter()
            .any(|step| step.action == "recommend-premise-test"
                && step.detail.contains("reject another superficial edit"))
    );
    assert!(
        selection
            .selected
            .iter()
            .find(|item| item.name == "principle-attack-the-premise")
            .is_some_and(|item| item.instruction.contains("falsifiable statement"))
    );
}
