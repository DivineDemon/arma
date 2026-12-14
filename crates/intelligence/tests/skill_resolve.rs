//! P11.05 gold suite: deterministic resolution, optional model, body-load gating.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use arma_intelligence::{
    AmbiguousSelection, CandidateQuery, FilesystemBodyLoader, ResolveBudget, SelectionModelError,
    SelectionModelOutcome, SkillMetadataIndex, SkillRoots, SkillSelectionModel, discover_skills,
    resolve_skills,
};
use serde::Deserialize;

fn index_fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/index")
        .canonicalize()
        .unwrap()
}

fn gold_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/resolve/gold.json")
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
    require_role: Option<String>,
    expect_selected: Vec<String>,
    forbid_selected: Vec<String>,
    expect_bodies: Vec<String>,
}

struct ScriptedSelector {
    calls: u32,
    budget: u32,
    choice: Vec<String>,
}

impl SkillSelectionModel for ScriptedSelector {
    fn choose(
        &mut self,
        request: &AmbiguousSelection,
    ) -> Result<SelectionModelOutcome, SelectionModelError> {
        if self.calls >= self.budget {
            return Err(SelectionModelError::BudgetExhausted);
        }
        self.calls += 1;
        assert!(
            request
                .candidates
                .iter()
                .all(|item| !item.purpose.contains("BODY_MARKER")),
            "model must not receive skill bodies"
        );
        Ok(SelectionModelOutcome {
            selected: self.choice.clone(),
            rationale: "scripted gold choice".into(),
        })
    }
}

#[test]
fn gold_suite_selects_relevant_skills_and_loads_only_their_bodies() {
    let root = index_fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    let suite: GoldSuite =
        serde_json::from_str(&std::fs::read_to_string(gold_path()).unwrap()).unwrap();

    for case in suite.cases {
        let mut loader = FilesystemBodyLoader::default();
        let query = CandidateQuery {
            text: case.task.clone(),
            require_role: case.require_role.clone(),
            ..CandidateQuery::default()
        };
        let resolution = resolve_skills(
            &index,
            &discovery.skills,
            &query,
            &ResolveBudget {
                max_selected: 1,
                ..ResolveBudget::default()
            },
            None,
            &mut loader,
        )
        .unwrap_or_else(|error| panic!("{}: {error}", case.id));

        let selected: BTreeSet<_> = resolution
            .selected
            .iter()
            .map(|skill| skill.name.as_str())
            .collect();
        for name in &case.expect_selected {
            assert!(
                selected.contains(name.as_str()),
                "{} missing {name}; got {selected:?}",
                case.id
            );
        }
        for name in &case.forbid_selected {
            assert!(
                !selected.contains(name.as_str()),
                "{} unexpectedly selected {name}",
                case.id
            );
        }
        assert_eq!(loader.loads, case.expect_bodies, "{} body loads", case.id);
        assert_eq!(
            resolution.evidence.bodies_loaded, case.expect_bodies,
            "{} evidence bodies",
            case.id
        );
        for skill in &resolution.selected {
            assert!(
                skill.body.contains("BODY_MARKER"),
                "{} selected body should be the real skill text",
                case.id
            );
        }
        assert!(
            !resolution
                .evidence
                .ranked
                .iter()
                .any(|item| item.purpose.contains("BODY_MARKER")),
            "{} ranked summaries must stay body-free",
            case.id
        );
    }
}

#[test]
fn model_breaks_ambiguity_within_budget_and_ignores_invented_names() {
    let root = index_fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    let mut selector = ScriptedSelector {
        calls: 0,
        budget: 1,
        choice: vec!["design-review".into(), "not-a-real-skill".into()],
    };
    let mut loader = FilesystemBodyLoader::default();
    let resolution = resolve_skills(
        &index,
        &discovery.skills,
        &CandidateQuery {
            text: "design alternatives and critique".into(),
            require_role: Some("design".into()),
            ..CandidateQuery::default()
        },
        &ResolveBudget {
            max_selected: 2,
            decisive_margin: 100,
            max_model_calls: 1,
            max_model_candidates: 4,
        },
        Some(&mut selector),
        &mut loader,
    )
    .unwrap();

    assert!(resolution.evidence.ambiguous);
    assert_eq!(resolution.evidence.model_calls_used, 1);
    assert_eq!(selector.calls, 1);
    assert_eq!(loader.loads, vec!["design-review".to_owned()]);
    assert!(
        resolution
            .selected
            .iter()
            .all(|skill| skill.name != "not-a-real-skill")
    );
    assert!(
        !loader.loads.iter().any(|name| name == "unrelated-docs"),
        "unrelated skill body must stay unloaded"
    );
}

#[test]
fn exclusion_dedupe_avoids_duplicate_instructions() {
    let root = index_fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    let mut loader = FilesystemBodyLoader::default();
    let resolution = resolve_skills(
        &index,
        &discovery.skills,
        &CandidateQuery {
            text: "design review sketch".into(),
            require_role: Some("design".into()),
            ..CandidateQuery::default()
        },
        &ResolveBudget {
            max_selected: 3,
            decisive_margin: 0,
            max_model_calls: 0,
            max_model_candidates: 4,
        },
        None,
        &mut loader,
    )
    .unwrap();

    let selected: BTreeSet<_> = resolution
        .selected
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    assert!(
        !(selected.contains("design-review") && selected.contains("design-sketch")),
        "mutually exclusive design skills must not both load"
    );
    assert!(
        resolution.evidence.rejected_duplicates.iter().any(|name| {
            name == "design-review" || name == "design-sketch" || name == "architect"
        }) || selected.len() == 1,
        "expected exclusion dedupe evidence: {:?}",
        resolution.evidence.rejected_duplicates
    );
}
