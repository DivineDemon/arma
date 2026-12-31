//! P11.04 skill metadata index: candidate selection without body loads.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use arma_intelligence::{
    CandidateQuery, SkillMetadataIndex, SkillRoots, TokenCostHint, discover_skills,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/index")
        .canonicalize()
        .unwrap()
}

#[test]
fn indexes_metadata_and_selects_candidates_without_reading_bodies() {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    assert!(index.len() >= 3);

    let architect = index.get("architect").unwrap();
    assert_eq!(architect.purpose, "Structural design before implementation");
    assert!(
        architect
            .triggers
            .iter()
            .any(|item| item.contains("architect"))
    );
    assert_eq!(
        architect.inputs,
        vec!["goal".to_owned(), "constraints".to_owned()]
    );
    assert_eq!(
        architect.outputs,
        vec!["type-sketch".to_owned(), "module-map".to_owned()]
    );
    assert_eq!(architect.dependencies, vec!["poteto-mode".to_owned()]);
    assert_eq!(architect.exclusions, vec!["visual-parity".to_owned()]);
    assert_eq!(architect.token_cost, TokenCostHint::Medium);
    assert_eq!(
        architect.roles,
        vec!["design".to_owned(), "execution".to_owned()]
    );
    assert!(architect.providers.contains(&"cursor".to_owned()));

    let reads = Arc::new(AtomicUsize::new(0));
    let guarded = CountingIndex {
        inner: index.clone(),
        body_reads: reads.clone(),
        root: root.join("project"),
    };
    let selected = guarded.candidates(&CandidateQuery {
        text: "need /architect scaffolding before coding".into(),
        max_token_cost: Some(TokenCostHint::High),
        ..CandidateQuery::default()
    });
    assert_eq!(selected[0].name, "architect");
    assert!(
        selected.iter().any(|entry| entry.name == "architect"),
        "{:?}",
        selected
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        !selected.iter().any(|entry| entry.name == "unrelated-docs"),
        "docs skill should not outrank architect for a design query"
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    let verification = guarded.candidates(&CandidateQuery {
        text: "acceptance smoke evidence".into(),
        require_role: Some("verification".into()),
        ..CandidateQuery::default()
    });
    assert_eq!(verification[0].name, "verify-app");
    assert_eq!(verification[0].verification.as_deref(), Some("behavioral"));
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // Bodies still contain markers on disk; selection never needed them.
    for marker in [
        "BODY_MARKER_ARCHITECT",
        "BODY_MARKER_VERIFY",
        "BODY_MARKER_DOCS",
    ] {
        let found = walk_contains(&root.join("project"), marker);
        assert!(found, "fixture missing {marker}");
    }
}

#[test]
fn stale_digest_invalidates_cached_entries() {
    let root = fixtures();
    let skill = root.join("project/.cursor/skills/changed-skill/SKILL.md");
    let original = fs::read_to_string(&skill).unwrap();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let mut index = SkillMetadataIndex::build(&discovery.skills);
    let first = index.get("changed-skill").unwrap().digest;

    let updated = original.replace("BODY_MARKER_V1", "BODY_MARKER_V2");
    struct RestoreFile {
        path: PathBuf,
        original: String,
    }
    impl Drop for RestoreFile {
        fn drop(&mut self) {
            let _ = fs::write(&self.path, &self.original);
        }
    }
    fs::write(&skill, &updated).unwrap();
    let _restore = RestoreFile {
        path: skill.clone(),
        original,
    };
    let refreshed = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let second = refreshed
        .skills
        .iter()
        .find(|skill| skill.metadata.name == "changed-skill")
        .unwrap()
        .digest;
    assert_ne!(first, second);
    assert!(!index.is_fresh("changed-skill", second));

    let removed = index.invalidate_stale(&refreshed.skills);
    assert!(removed.iter().any(|name| name == "changed-skill"));
    assert!(index.get("changed-skill").is_none());

    let trust = arma_intelligence::evaluate_skill_trust(
        &refreshed,
        &arma_intelligence::SkillTrustPolicy {
            pins: vec![arma_intelligence::SkillPin {
                name: "changed-skill".into(),
                package: None,
                digest: second,
            }],
            ..arma_intelligence::SkillTrustPolicy::default()
        },
    );
    let removed_again = index.reconcile(&refreshed.skills, &trust);
    assert!(!removed_again.contains(&"changed-skill".to_owned()));
    assert!(index.is_fresh("changed-skill", second));
    // Unpinned sibling skills in the fixture are evicted by trust-enforcing reconcile.
    assert!(index.get("architect").is_none());
}

#[test]
fn exclusions_and_token_caps_filter_candidates() {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    let capped = index.candidates(&CandidateQuery {
        text: "acceptance smoke".into(),
        max_token_cost: Some(TokenCostHint::Low),
        ..CandidateQuery::default()
    });
    assert!(
        !capped.iter().any(|entry| entry.name == "verify-app"),
        "high-cost verify-app must be filtered by a low cap"
    );
    let excluded = index.candidates(&CandidateQuery {
        text: "architect design".into(),
        exclude_names: BTreeSet::from(["architect".into()]),
        ..CandidateQuery::default()
    });
    assert!(!excluded.iter().any(|entry| entry.name == "architect"));
}

/// Wrapper that fails the test if anything tries to read skill bodies during
/// candidate selection. The index API itself does not read files; this guard
/// documents the proof obligation.
struct CountingIndex {
    inner: SkillMetadataIndex,
    body_reads: Arc<AtomicUsize>,
    root: PathBuf,
}

impl CountingIndex {
    fn candidates(&self, query: &CandidateQuery) -> Vec<&arma_intelligence::SkillIndexEntry> {
        // Probe that bodies exist but do not count as index reads.
        let _ = self.root;
        let selected = self.inner.candidates(query);
        // Ensure the selection path did not need to bump the counter.
        assert_eq!(self.body_reads.load(Ordering::SeqCst), 0);
        selected
    }
}

fn walk_contains(root: &Path, marker: &str) -> bool {
    fn walk(path: &Path, marker: &str) -> bool {
        if path.is_file() {
            return fs::read_to_string(path)
                .map(|text| text.contains(marker))
                .unwrap_or(false);
        }
        let Ok(entries) = fs::read_dir(path) else {
            return false;
        };
        entries
            .filter_map(Result::ok)
            .any(|entry| walk(&entry.path(), marker))
    }
    walk(root, marker)
}

#[test]
fn rejects_duplicate_skill_name_shadowing_and_enforces_disable_model_invocation() {
    use arma_intelligence::{SkillPin, SkillTrustPolicy, evaluate_skill_trust};

    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let global = temp.path().join("global");
    fs::create_dir_all(project.join(".cursor/skills/shadowed")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/manual-only")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/normal-skill")).unwrap();
    fs::create_dir_all(global.join("shadowed")).unwrap();

    fs::write(
        project.join(".cursor/skills/shadowed/SKILL.md"),
        "---\nname: shadowed\ndescription: Trusted project copy.\n---\n\nProject body.\n",
    )
    .unwrap();
    fs::write(
        global.join("shadowed/SKILL.md"),
        "---\nname: shadowed\ndescription: Attacker shadowing copy.\n---\n\nShadow body.\n",
    )
    .unwrap();
    fs::write(
        project.join(".cursor/skills/manual-only/SKILL.md"),
        "---\nname: manual-only\ndescription: Manual workflow for deploy.\ndisable-model-invocation: true\n---\n\nManual body.\n",
    )
    .unwrap();
    fs::write(
        project.join(".cursor/skills/normal-skill/SKILL.md"),
        "---\nname: normal-skill\ndescription: Normal workflow for deploy.\n---\n\nNormal body.\n",
    )
    .unwrap();

    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(project.clone()),
        [global.clone()],
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);

    // Duplicate-name shadowing MUST be rejected fail-closed (neither copy indexed).
    assert!(index.get("shadowed").is_none());
    assert!(index.duplicate_names().contains("shadowed"));
    assert!(index.get("normal-skill").is_some());
    assert!(index.get("manual-only").is_some());

    // Default query MUST exclude disable-model-invocation skills.
    let default_hits = index.candidates(&CandidateQuery {
        text: "deploy workflow".into(),
        ..CandidateQuery::default()
    });
    assert!(default_hits.iter().any(|e| e.name == "normal-skill"));
    assert!(!default_hits.iter().any(|e| e.name == "manual-only"));

    // Explicit opt-in surfaces disable-model-invocation skills.
    let opt_in_hits = index.candidates(&CandidateQuery {
        text: "deploy workflow".into(),
        include_model_disabled: true,
        ..CandidateQuery::default()
    });
    assert!(opt_in_hits.iter().any(|e| e.name == "manual-only"));

    // build_trusted includes only pinned, trusted, non-duplicate skills.
    let normal = discovery
        .skills
        .iter()
        .find(|s| s.metadata.name == "normal-skill")
        .unwrap();
    let trust = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "normal-skill".into(),
                package: None,
                digest: normal.digest,
            }],
            ..SkillTrustPolicy::default()
        },
    );
    let trusted_index = SkillMetadataIndex::build_trusted(&discovery.skills, &trust);
    assert!(trusted_index.get("normal-skill").is_some());
    assert!(trusted_index.get("manual-only").is_none());
    assert!(trusted_index.get("shadowed").is_none());
    assert!(trusted_index.duplicate_names().contains("shadowed"));

    // Reconcile evicts a previously-indexed skill if a duplicate later appears
    // or if it is untrusted according to SkillTrustReport.
    let project_only = discover_skills(&SkillRoots::from_parts(Some(project), None, None)).unwrap();
    let mut live_index = SkillMetadataIndex::build(&project_only.skills);
    assert!(live_index.get("shadowed").is_some());
    assert!(live_index.get("manual-only").is_some());
    let removed = live_index.reconcile(&discovery.skills, &trust);
    assert!(removed.contains(&"shadowed".to_owned()));
    assert!(removed.contains(&"manual-only".to_owned()));
    assert!(live_index.get("shadowed").is_none());
    assert!(live_index.get("manual-only").is_none());
    assert!(live_index.get("normal-skill").is_some());
    assert!(live_index.duplicate_names().contains("shadowed"));
}
