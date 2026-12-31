//! P11.06 + Phase 1.10 composition: A→B deps, conflicts, cycles, duplicate
//! principles, mandatory `SkillTrustReport`, TOCTOU digest re-verification,
//! `disable-model-invocation`, and duplicate skill-name rejection.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use arma_intelligence::{
    ComposeError, CompositionConstraints, CompositionKind, CompositionRequest,
    FilesystemBodyLoader, ResolveError, SkillDiscovery, SkillMetadataIndex, SkillPin, SkillRoots,
    SkillTrustPolicy, SkillTrustReport, compose_skills, discover_skills, evaluate_skill_trust,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/compose")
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

fn load() -> (SkillDiscovery, SkillMetadataIndex, SkillTrustReport) {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let trust = trust_all(&discovery);
    let index = SkillMetadataIndex::build(&discovery.skills);
    (discovery, index, trust)
}

#[test]
fn expands_a_to_b_in_dependency_order_and_records_versions() {
    let (discovery, index, trust) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["skill-a".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap();

    assert_eq!(
        composed
            .skills
            .iter()
            .map(|skill| skill.name.as_str())
            .collect::<Vec<_>>(),
        vec!["skill-b", "skill-a"]
    );
    assert_eq!(composed.skills[0].kind, CompositionKind::Dependency);
    assert_eq!(composed.skills[1].kind, CompositionKind::Root);
    assert!(composed.skills[0].body.contains("BODY_B"));
    assert!(composed.skills[1].body.contains("BODY_A"));
    assert_eq!(
        loader.loads,
        vec!["skill-b".to_owned(), "skill-a".to_owned()]
    );
    assert_eq!(
        composed.evidence.loaded_versions.get("skill-a").cloned(),
        Some(Some("1.0.0".into()))
    );
    assert_eq!(
        composed.evidence.loaded_versions.get("skill-b").cloned(),
        Some(Some("2.0.0".into()))
    );
    assert!(
        composed
            .evidence
            .steps
            .iter()
            .any(|step| step.name == "skill-b" && step.detail.contains("required by `skill-a`"))
    );
}

#[test]
fn conflict_precedence_keeps_earlier_root() {
    let (discovery, index, trust) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["left".into(), "right".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap();

    let names: Vec<_> = composed
        .skills
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    assert_eq!(names, vec!["left"]);
    assert!(
        composed
            .evidence
            .rejected_conflicts
            .iter()
            .any(|item| item.kept == "left" && item.rejected == "right")
    );
    assert_eq!(loader.loads, vec!["left".to_owned()]);
}

#[test]
fn rejects_dependency_cycles() {
    let (discovery, index, trust) = load();
    let mut loader = FilesystemBodyLoader::default();
    let error = compose_skills(
        &index,
        &discovery.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["cycle-a".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap_err();
    assert!(matches!(error, ComposeError::Cycle(_)), "{error:?}");
    assert!(loader.loads.is_empty(), "cycle must not load bodies");
}

#[test]
fn rejects_duplicate_principle_references() {
    let (discovery, index, trust) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
        &trust,
        &CompositionRequest {
            roots: vec![
                "principle-prove-it-works".into(),
                "principle-alt-prove".into(),
            ],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap();

    assert_eq!(
        composed
            .skills
            .iter()
            .map(|skill| skill.name.as_str())
            .collect::<Vec<_>>(),
        vec!["principle-prove-it-works"]
    );
    assert!(
        composed
            .evidence
            .rejected_duplicate_principles
            .iter()
            .any(|name| name == "principle-alt-prove")
    );
    assert_eq!(loader.loads, vec!["principle-prove-it-works".to_owned()]);
}

#[test]
fn capability_constraints_block_forbidden_roles_and_keep_injection_minimal() {
    let (discovery, index, trust) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["skill-a".into(), "principle-prove-it-works".into()],
            constraints: CompositionConstraints {
                forbid_roles: ["verification".into()].into(),
                ..CompositionConstraints::default()
            },
        },
        &mut loader,
    )
    .unwrap();

    let names: Vec<_> = composed
        .skills
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    assert_eq!(names, vec!["skill-b", "skill-a"]);
    assert!(
        composed
            .evidence
            .rejected_constraints
            .iter()
            .any(|item| item.contains("principle-prove-it-works"))
    );
    assert!(!loader.loads.iter().any(|name| name == "skill-c"));
}

#[test]
fn rejects_untrusted_root_untrusted_dependency_duplicates_model_disabled_and_toctou() {
    let (discovery, index, _) = load();

    // 1. Untrusted root (empty trust report) fails closed with zero body loads.
    let empty_trust = evaluate_skill_trust(&discovery, &SkillTrustPolicy::default());
    let mut loader = FilesystemBodyLoader::default();
    let err = compose_skills(
        &index,
        &discovery.skills,
        &empty_trust,
        &CompositionRequest {
            roots: vec!["skill-a".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ComposeError::UntrustedSkill("skill-a".into()));
    assert!(loader.loads.is_empty());

    // 2. Trusted root (`skill-a`) with untrusted transitive dependency (`skill-b`) fails closed!
    let skill_a = discovery
        .skills
        .iter()
        .find(|s| s.metadata.name == "skill-a")
        .unwrap();
    let partial_trust = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "skill-a".into(),
                package: None,
                digest: skill_a.digest,
            }],
            ..SkillTrustPolicy::default()
        },
    );
    let err = compose_skills(
        &index,
        &discovery.skills,
        &partial_trust,
        &CompositionRequest {
            roots: vec!["skill-a".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ComposeError::UntrustedSkill("skill-b".into()));
    assert!(loader.loads.is_empty());

    // 3. Duplicate shadowing, disable-model-invocation, and TOCTOU on a temp workspace.
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let global = temp.path().join("global");
    fs::create_dir_all(project.join(".cursor/skills/dup-root")).unwrap();
    fs::create_dir_all(global.join("dup-root")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/manual-root")).unwrap();

    fs::write(
        project.join(".cursor/skills/dup-root/SKILL.md"),
        "---\nname: dup-root\ndescription: Project copy.\n---\n\nPROJECT\n",
    )
    .unwrap();
    fs::write(
        global.join("dup-root/SKILL.md"),
        "---\nname: dup-root\ndescription: Global copy.\n---\n\nGLOBAL\n",
    )
    .unwrap();
    let manual_md = "---\nname: manual-root\ndescription: Manual only.\ndisable-model-invocation: true\n---\n\nMANUAL_BODY\n";
    fs::write(
        project.join(".cursor/skills/manual-root/SKILL.md"),
        manual_md,
    )
    .unwrap();

    let disc = discover_skills(&SkillRoots::from_parts(
        Some(project.clone()),
        [global],
        None,
    ))
    .unwrap();
    let trust = trust_all(&disc);
    let idx = SkillMetadataIndex::build(&disc.skills);

    // Duplicate root fails closed.
    let err = compose_skills(
        &idx,
        &disc.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["dup-root".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ComposeError::DuplicateSkill("dup-root".into()));

    // disable-model-invocation rejected by default constraints (empty composition).
    let err = compose_skills(
        &idx,
        &disc.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["manual-root".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ComposeError::Empty);

    // Explicit allow_model_disabled succeeds until disk is tampered (TOCTOU -> DigestMismatch).
    let allow_req = CompositionRequest {
        roots: vec!["manual-root".into()],
        constraints: CompositionConstraints {
            allow_model_disabled: true,
            ..CompositionConstraints::default()
        },
    };
    let ok = compose_skills(&idx, &disc.skills, &trust, &allow_req, &mut loader).unwrap();
    assert_eq!(ok.skills[0].name, "manual-root");

    fs::write(
        project.join(".cursor/skills/manual-root/SKILL.md"),
        "---\nname: manual-root\ndescription: Manual only.\ndisable-model-invocation: true\n---\n\nTAMPERED\n",
    )
    .unwrap();
    let err = compose_skills(&idx, &disc.skills, &trust, &allow_req, &mut loader).unwrap_err();
    assert_eq!(
        err,
        ComposeError::Body(ResolveError::DigestMismatch("manual-root".into()))
    );
}

#[test]
fn s07_case_insensitive_forbid_roles_and_missing_dependency_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(project.join(".cursor/skills/role-skill")).unwrap();
    fs::create_dir_all(project.join(".cursor/skills/broken-dep-root")).unwrap();
    fs::write(
        project.join(".cursor/skills/role-skill/SKILL.md"),
        "---\nname: role-skill\ndescription: Has mixed-case role.\nroles: Verifier\nproviders: Cursor\n---\n\nBody.\n",
    )
    .unwrap();
    fs::write(
        project.join(".cursor/skills/broken-dep-root/SKILL.md"),
        "---\nname: broken-dep-root\ndescription: Depends on missing skill.\ndependencies: nonexistent-dep\n---\n\nBody.\n",
    )
    .unwrap();
    let disc = discover_skills(&SkillRoots::from_parts(Some(project), None, None)).unwrap();
    assert!(disc.skills.iter().any(|s| s.metadata.name == "role-skill"));
    assert!(
        disc.skills
            .iter()
            .any(|s| s.metadata.name == "broken-dep-root")
    );
    let trust = trust_all(&disc);
    let idx = SkillMetadataIndex::build(&disc.skills);
    let mut loader = FilesystemBodyLoader::default();

    // Case-insensitive forbid_roles blocks Verifier when "verifier" is forbidden.
    let err = compose_skills(
        &idx,
        &disc.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["role-skill".into()],
            constraints: CompositionConstraints {
                forbid_roles: BTreeSet::from(["verifier".into()]),
                ..CompositionConstraints::default()
            },
        },
        &mut loader,
    )
    .unwrap_err();
    assert_eq!(err, ComposeError::Empty);

    // Case-insensitive required_providers matches "Cursor" with "cursor".
    let ok = compose_skills(
        &idx,
        &disc.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["role-skill".into()],
            constraints: CompositionConstraints {
                required_providers: BTreeSet::from(["cursor".into()]),
                ..CompositionConstraints::default()
            },
        },
        &mut loader,
    )
    .unwrap();
    assert_eq!(ok.skills[0].name, "role-skill");

    // Missing dependency fails closed (prunes root / errors rather than silently omitting dep).
    let dep_err = compose_skills(
        &idx,
        &disc.skills,
        &trust,
        &CompositionRequest {
            roots: vec!["broken-dep-root".into()],
            constraints: CompositionConstraints::default(),
        },
        &mut loader,
    )
    .unwrap_err();
    assert!(matches!(
        dep_err,
        ComposeError::UnknownDependency { .. } | ComposeError::Empty
    ));
}
