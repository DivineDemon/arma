//! P11.06 composition: A→B deps, conflicts, cycles, duplicate principles.

use std::path::{Path, PathBuf};

use arma_intelligence::{
    ComposeError, CompositionConstraints, CompositionKind, CompositionRequest,
    FilesystemBodyLoader, SkillMetadataIndex, SkillRoots, compose_skills, discover_skills,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/compose")
        .canonicalize()
        .unwrap()
}

fn load() -> (arma_intelligence::SkillDiscovery, SkillMetadataIndex) {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(root.join("project")),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    (discovery, index)
}

#[test]
fn expands_a_to_b_in_dependency_order_and_records_versions() {
    let (discovery, index) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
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
    let (discovery, index) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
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
    let (discovery, index) = load();
    let mut loader = FilesystemBodyLoader::default();
    let error = compose_skills(
        &index,
        &discovery.skills,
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
    let (discovery, index) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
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
    let (discovery, index) = load();
    let mut loader = FilesystemBodyLoader::default();
    let composed = compose_skills(
        &index,
        &discovery.skills,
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
