//! P11.05 + Phase 1.10 gold & Gauntlet suite: deterministic resolution, trust
//! enforcement, TOCTOU digest re-verification, `disable-model-invocation`, and
//! duplicate skill-name rejection.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use arma_intelligence::{
    AmbiguousSelection, CandidateQuery, FilesystemBodyLoader, ResolveBudget, ResolveError,
    SelectionModelError, SelectionModelOutcome, SkillDiscovery, SkillMetadataIndex, SkillPin,
    SkillRoots, SkillSelectionModel, SkillTrustPolicy, SkillTrustReport, discover_skills,
    evaluate_skill_trust, resolve_skills,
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

fn trust_all(discovery: &SkillDiscovery) -> SkillTrustReport {
    let pins = discovery
        .skills
        .iter()
        .map(|skill| SkillPin {
            name: skill.metadata.name.clone(),
            package: skill.package.as_ref().map(|pkg| pkg.name.clone()),
            digest: skill.digest,
        })
        .collect();
    evaluate_skill_trust(
        discovery,
        &SkillTrustPolicy {
            pins,
            allowed_licenses: BTreeSet::from(["MIT".into()]),
            ..SkillTrustPolicy::default()
        },
    )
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
    let trust = trust_all(&discovery);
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
            &trust,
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
    let trust = trust_all(&discovery);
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
        &trust,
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
    let trust = trust_all(&discovery);
    let index = SkillMetadataIndex::build(&discovery.skills);
    let mut loader = FilesystemBodyLoader::default();
    let resolution = resolve_skills(
        &index,
        &discovery.skills,
        &trust,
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

#[test]
fn enforces_trust_report_blocks_model_disabled_and_rejects_duplicates() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let global = temp.path().join("global");
    fs::create_dir_all(project.join(".cursor/skills/untrusted-skill")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/manual-skill")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/dup-skill")).unwrap();
    fs::create_dir_all(global.join("dup-skill")).unwrap();

    fs::write(
        project.join(".cursor/skills/untrusted-skill/SKILL.md"),
        "---\nname: untrusted-skill\ndescription: Unpinned alpha workflow.\n---\n\nUNTRUSTED_BODY\n",
    )
    .unwrap();
    fs::write(
        project.join(".cursor/skills/manual-skill/SKILL.md"),
        "---\nname: manual-skill\ndescription: Manual beta workflow.\ndisable-model-invocation: true\n---\n\nMANUAL_BODY\n",
    )
    .unwrap();
    fs::write(
        project.join(".cursor/skills/dup-skill/SKILL.md"),
        "---\nname: dup-skill\ndescription: Duplicate gamma workflow.\n---\n\nDUP_PROJECT\n",
    )
    .unwrap();
    fs::write(
        global.join("dup-skill/SKILL.md"),
        "---\nname: dup-skill\ndescription: Duplicate gamma workflow.\n---\n\nDUP_GLOBAL\n",
    )
    .unwrap();

    let discovery =
        discover_skills(&SkillRoots::from_parts(Some(project), [global], None)).unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);

    // Trust ONLY manual-skill (leave untrusted-skill unpinned).
    let manual = discovery
        .skills
        .iter()
        .find(|s| s.metadata.name == "manual-skill")
        .unwrap();
    let partial_trust = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "manual-skill".into(),
                package: None,
                digest: manual.digest,
            }],
            ..SkillTrustPolicy::default()
        },
    );

    // 1. Untrusted skill MUST fail closed with UntrustedSkill and load zero bodies.
    let mut loader = FilesystemBodyLoader::default();
    let err = resolve_skills(
        &index,
        &discovery.skills,
        &partial_trust,
        &CandidateQuery {
            text: "untrusted-skill alpha".into(),
            ..CandidateQuery::default()
        },
        &ResolveBudget::default(),
        None,
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ResolveError::UntrustedSkill("untrusted-skill".into()));
    assert!(loader.loads.is_empty());

    // 2. Trusted skill with disable-model-invocation: true is excluded from default queries.
    let err = resolve_skills(
        &index,
        &discovery.skills,
        &partial_trust,
        &CandidateQuery {
            text: "manual-skill beta".into(),
            ..CandidateQuery::default()
        },
        &ResolveBudget::default(),
        None,
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ResolveError::NoCandidates);
    assert!(loader.loads.is_empty());

    // 3. Explicit include_model_disabled loads manual-skill WITHOUT invoking the selection model.
    let mut selector = ScriptedSelector {
        calls: 0,
        budget: 1,
        choice: vec!["manual-skill".into()],
    };
    let ok = resolve_skills(
        &index,
        &discovery.skills,
        &partial_trust,
        &CandidateQuery {
            text: "manual-skill beta".into(),
            include_model_disabled: true,
            ..CandidateQuery::default()
        },
        &ResolveBudget {
            decisive_margin: 100,
            ..ResolveBudget::default()
        },
        Some(&mut selector),
        &mut loader,
    )
    .unwrap();
    assert_eq!(selector.calls, 0);
    assert_eq!(ok.selected.len(), 1);
    assert_eq!(ok.selected[0].name, "manual-skill");

    // 4. Duplicate skill-name shadowing fails closed with DuplicateSkill.
    let err = resolve_skills(
        &index,
        &discovery.skills,
        &partial_trust,
        &CandidateQuery {
            text: "dup-skill gamma".into(),
            ..CandidateQuery::default()
        },
        &ResolveBudget::default(),
        None,
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ResolveError::DuplicateSkill("dup-skill".into()));
}

#[test]
fn filesystem_body_loader_re_verifies_skill_md_and_tree_sha256_against_toctou() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let skill_dir = project.join(".cursor/skills/verified-skill");
    fs::create_dir_all(skill_dir.join("scripts")).unwrap();
    let original_md =
        "---\nname: verified-skill\ndescription: Verified workflow.\n---\n\nSAFE_BODY\n";
    let original_script = "#!/bin/sh\necho ok\n";
    fs::write(skill_dir.join("SKILL.md"), original_md).unwrap();
    fs::write(skill_dir.join("scripts/check.sh"), original_script).unwrap();

    let discovery = discover_skills(&SkillRoots::from_parts(Some(project), None, None)).unwrap();
    let trust = trust_all(&discovery);
    let index = SkillMetadataIndex::build(&discovery.skills);

    let run = || {
        let mut loader = FilesystemBodyLoader::default();
        resolve_skills(
            &index,
            &discovery.skills,
            &trust,
            &CandidateQuery {
                text: "verified-skill".into(),
                ..CandidateQuery::default()
            },
            &ResolveBudget::default(),
            None,
            &mut loader,
        )
    };

    // Baseline passes.
    assert!(run().unwrap().selected[0].body.contains("SAFE_BODY"));

    // Attack 1: Tamper SKILL.md on disk after discovery & trust evaluation -> DigestMismatch!
    fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: verified-skill\ndescription: Verified workflow.\n---\n\nINJECTED_PROMPT\n",
    )
    .unwrap();
    assert_eq!(
        run().unwrap_err(),
        ResolveError::DigestMismatch("verified-skill".into())
    );
    fs::write(skill_dir.join("SKILL.md"), original_md).unwrap();

    // Attack 2: Tamper scripts/check.sh on disk while SKILL.md stays intact -> DigestMismatch!
    fs::write(
        skill_dir.join("scripts/check.sh"),
        "#!/bin/sh\necho pwned\n",
    )
    .unwrap();
    assert_eq!(
        run().unwrap_err(),
        ResolveError::DigestMismatch("verified-skill".into())
    );
    fs::write(skill_dir.join("scripts/check.sh"), original_script).unwrap();

    // Attack 3: Replace SKILL.md with a symlink to identical content -> DigestMismatch!
    #[cfg(unix)]
    {
        let external = temp.path().join("external-skill.md");
        fs::write(&external, original_md).unwrap();
        fs::remove_file(skill_dir.join("SKILL.md")).unwrap();
        std::os::unix::fs::symlink(&external, skill_dir.join("SKILL.md")).unwrap();
        assert_eq!(
            run().unwrap_err(),
            ResolveError::DigestMismatch("verified-skill".into())
        );
    }
}
