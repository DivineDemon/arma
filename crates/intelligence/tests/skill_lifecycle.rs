//! P11.13: safe skill install/update/rollback with pins and overrides.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use arma_domain::digest_payload;
use arma_intelligence::{
    DiffKind, RegressionStatus, SkillOverrides, SkillRoots, SkillTrustPolicy, SkillTrustState,
    discover_skills, install_or_update_skill, load_skill_pins, rollback_skill,
    save_skill_overrides, stage_skill,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/lifecycle")
        .canonicalize()
        .unwrap()
}

fn digest_skill(dir: &Path) -> arma_domain::Sha256Digest {
    digest_payload(&fs::read(dir.join("SKILL.md")).unwrap())
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn policy_with_prior(name: &str, digest: arma_domain::Sha256Digest) -> SkillTrustPolicy {
    SkillTrustPolicy {
        prior_bindings: BTreeMap::from([(name.to_owned(), digest)]),
        ..SkillTrustPolicy::default()
    }
}

#[test]
fn installs_clean_skill_with_pin_and_staged_diff() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let source = fixtures().join("clean-v1");
    let expected = digest_skill(&source);
    let (staged, outcome) = install_or_update_skill(
        &project,
        "demo-skill",
        &source,
        &SkillTrustPolicy::default(),
        1_000,
    )
    .unwrap();

    assert!(outcome.promoted);
    assert_eq!(outcome.active_digest, Some(expected));
    assert_eq!(staged.digest, expected);
    assert!(
        staged
            .diff
            .files
            .iter()
            .any(|file| file.path == "SKILL.md" && file.change == DiffKind::Added)
    );
    assert!(project.join(".cursor/skills/demo-skill/SKILL.md").is_file());
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));
    let pins = load_skill_pins(&project).unwrap();
    assert_eq!(pins.pins["demo-skill"].digest, expected);
    assert!(staged.staging_dir.join("staged.diff.json").is_file());
}

#[test]
fn broken_update_fails_promotion_and_keeps_previous_usable() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let v1 = fixtures().join("clean-v1");
    let v1_digest = digest_skill(&v1);
    install_or_update_skill(&project, "demo-skill", &v1, &SkillTrustPolicy::default(), 1).unwrap();

    let broken = fixtures().join("broken-v2");
    let ran = broken.join("scripts/ran.flag");
    let network = broken.join("scripts/network.flag");
    let _ = fs::remove_file(&ran);
    let _ = fs::remove_file(&network);

    let (staged, outcome) = install_or_update_skill(
        &project,
        "demo-skill",
        &broken,
        &policy_with_prior("demo-skill", v1_digest),
        2,
    )
    .unwrap();

    assert!(!outcome.promoted);
    assert_eq!(outcome.active_digest, Some(v1_digest));
    assert_eq!(outcome.regression.status, RegressionStatus::Failed);
    assert_eq!(
        outcome.regression.trust_state,
        Some(SkillTrustState::Quarantined)
    );
    assert!(
        !ran.is_file() && !network.is_file(),
        "untrusted skill scripts must not execute during update automation"
    );
    assert!(
        !staged.staging_dir.join("scripts/ran.flag").is_file(),
        "staging must not run bootstrap.sh"
    );
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));
    assert!(!read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_BROKEN"));
    let pins = load_skill_pins(&project).unwrap();
    assert_eq!(pins.pins["demo-skill"].digest, v1_digest);
}

#[test]
fn clean_update_promotes_and_rollback_restores_previous() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let v1 = fixtures().join("clean-v1");
    let v2 = fixtures().join("clean-v2");
    let v1_digest = digest_skill(&v1);
    let v2_digest = digest_skill(&v2);

    install_or_update_skill(&project, "demo-skill", &v1, &SkillTrustPolicy::default(), 1).unwrap();
    let (_staged, update) = install_or_update_skill(
        &project,
        "demo-skill",
        &v2,
        &policy_with_prior("demo-skill", v1_digest),
        2,
    )
    .unwrap();
    assert!(update.promoted);
    assert_eq!(update.active_digest, Some(v2_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V2"));

    let rolled = rollback_skill(&project, "demo-skill", 3).unwrap();
    assert!(rolled.promoted);
    assert_eq!(rolled.active_digest, Some(v1_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));
}

#[test]
fn automation_preserves_local_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    let skill_dir = project.join(".cursor/skills/my-workflow");
    fs::create_dir_all(&skill_dir).unwrap();
    fs::copy(
        fixtures().join("user-workflow/SKILL.md"),
        skill_dir.join("SKILL.md"),
    )
    .unwrap();
    save_skill_overrides(
        &project,
        &SkillOverrides {
            names: ["my-workflow".into()].into(),
        },
    )
    .unwrap();

    let before = read(&skill_dir.join("SKILL.md"));
    let (_staged, outcome) = install_or_update_skill(
        &project,
        "my-workflow",
        &fixtures().join("clean-v2"),
        &SkillTrustPolicy::default(),
        5,
    )
    .unwrap();

    assert!(!outcome.promoted);
    assert!(outcome.preserved_override);
    assert_eq!(read(&skill_dir.join("SKILL.md")), before);
    assert!(before.contains("USER_WORKFLOW_BODY"));
}

#[test]
fn stage_records_changed_diff_against_active() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    install_or_update_skill(
        &project,
        "demo-skill",
        &fixtures().join("clean-v1"),
        &SkillTrustPolicy::default(),
        1,
    )
    .unwrap();

    let staged = stage_skill(&project, "demo-skill", &fixtures().join("clean-v2")).unwrap();
    let skill_md = staged
        .diff
        .files
        .iter()
        .find(|file| file.path == "SKILL.md")
        .unwrap();
    assert_eq!(skill_md.change, DiffKind::Changed);
    assert!(skill_md.before_digest.is_some());
    assert!(skill_md.after_digest.is_some());
    assert_ne!(skill_md.before_digest, skill_md.after_digest);

    // Discovery still sees the active v1 skill until promotion.
    let discovery =
        discover_skills(&SkillRoots::from_parts(Some(project.clone()), None, None)).unwrap();
    let active = discovery
        .skills
        .iter()
        .find(|skill| skill.metadata.name == "demo-skill")
        .unwrap();
    assert!(
        fs::read_to_string(&active.skill_file)
            .unwrap()
            .contains("BODY_V1")
    );
}
