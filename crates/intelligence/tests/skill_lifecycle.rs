//! P11.13 + Phase 1.9: safe skill install/update/rollback with explicit operator
//! pins, preserved package provenance, OS-sandboxed verification, symlink
//! rejection, rollback revision path/digest validation, and zero leaked temp dirs.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use arma_domain::digest_payload;
use arma_intelligence::{
    DiffKind, RegressionStatus, SignaturePin, SkillLifecycleError, SkillOverrides, SkillPin,
    SkillRoots, SkillTrustPolicy, SkillTrustState, TrustDenial, copy_tree_no_symlinks,
    discover_skills, hash_skill_tree, install_or_update_skill, load_skill_pins,
    promote_staged_skill, regress_staged_skill, rollback_skill, save_skill_overrides, stage_skill,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/lifecycle")
        .canonicalize()
        .unwrap()
}

fn digest_skill(dir: &Path) -> arma_domain::Sha256Digest {
    hash_skill_tree(dir).unwrap()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn policy_pinning(
    name: &str,
    digest: arma_domain::Sha256Digest,
    prior: Option<arma_domain::Sha256Digest>,
) -> SkillTrustPolicy {
    let mut prior_bindings = BTreeMap::new();
    if let Some(prev) = prior {
        prior_bindings.insert(name.to_owned(), prev);
    }
    SkillTrustPolicy {
        pins: vec![SkillPin {
            name: name.to_owned(),
            package: None,
            digest,
        }],
        prior_bindings,
        ..SkillTrustPolicy::default()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = digest_payload(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest.0 {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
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
        &policy_pinning("demo-skill", expected, None),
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

    // Zero leaked .discover-* or .stage-tmp-* directories under skill-staging.
    let staging_entries: Vec<String> = fs::read_dir(project.join(".arma/pstack/skill-staging"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !staging_entries
            .iter()
            .any(|name| name.starts_with(".discover-") || name.starts_with(".stage-tmp-")),
        "leaked temp dirs in skill-staging: {staging_entries:?}"
    );
}

#[test]
fn eliminates_self_pinning_bypass_for_unpinned_wrong_pin_and_unpinned_executable_candidates() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let v1 = fixtures().join("clean-v1");
    let v2 = fixtures().join("clean-v2");
    let v1_digest = digest_skill(&v1);

    // 1. Empty trust policy (no operator SkillPin) MUST NOT self-pin or promote!
    let (_staged, unpinned) = install_or_update_skill(
        &project,
        "demo-skill",
        &v1,
        &SkillTrustPolicy::default(),
        10,
    )
    .unwrap();
    assert!(!unpinned.promoted);
    assert_eq!(unpinned.regression.status(), RegressionStatus::Failed);
    assert_eq!(
        unpinned.regression.trust_state(),
        Some(SkillTrustState::Denied)
    );
    assert!(
        unpinned
            .regression
            .trust_reasons()
            .contains(&TrustDenial::MissingPin)
    );
    assert!(!project.join(".cursor/skills/demo-skill").exists());

    // 2. Install v1 cleanly with explicit operator pin.
    let (_staged, installed) = install_or_update_skill(
        &project,
        "demo-skill",
        &v1,
        &policy_pinning("demo-skill", v1_digest, None),
        20,
    )
    .unwrap();
    assert!(installed.promoted);

    // 3. Operator pin still points to v1; presenting v2 MUST fail with DigestMismatch
    //    (must NOT erase the operator pin and substitute v2's digest!).
    let (_staged, wrong_pin) = install_or_update_skill(
        &project,
        "demo-skill",
        &v2,
        &policy_pinning("demo-skill", v1_digest, Some(v1_digest)),
        30,
    )
    .unwrap();
    assert!(!wrong_pin.promoted);
    assert_eq!(wrong_pin.active_digest, Some(v1_digest));
    assert_eq!(
        wrong_pin.regression.trust_state(),
        Some(SkillTrustState::Quarantined)
    );
    assert!(
        wrong_pin
            .regression
            .trust_reasons()
            .contains(&TrustDenial::DigestMismatch)
    );
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));

    // 4. Unpinned executable skill with a clean SKILL.md MUST fail with UnpinnedExecutable!
    let exec_src = temp.path().join("exec-clean");
    fs::create_dir_all(exec_src.join("scripts")).unwrap();
    fs::write(
        exec_src.join("SKILL.md"),
        "---\nname: exec-clean\ndescription: Clean docs with script.\n---\n\nDocs.\n",
    )
    .unwrap();
    fs::write(exec_src.join("scripts/check.sh"), "#!/bin/sh\necho ok\n").unwrap();
    let (_staged, unpinned_exec) = install_or_update_skill(
        &project,
        "exec-clean",
        &exec_src,
        &SkillTrustPolicy::default(),
        40,
    )
    .unwrap();
    assert!(!unpinned_exec.promoted);
    assert_eq!(
        unpinned_exec.regression.trust_state(),
        Some(SkillTrustState::Quarantined)
    );
    assert!(
        unpinned_exec
            .regression
            .trust_reasons()
            .contains(&TrustDenial::UnpinnedExecutable)
    );
}

#[test]
fn broken_update_fails_promotion_and_keeps_previous_usable() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let v1 = fixtures().join("clean-v1");
    let v1_digest = digest_skill(&v1);
    install_or_update_skill(
        &project,
        "demo-skill",
        &v1,
        &policy_pinning("demo-skill", v1_digest, None),
        1,
    )
    .unwrap();

    let broken = fixtures().join("broken-v2");
    let ran = broken.join("scripts/ran.flag");
    let network = broken.join("scripts/network.flag");
    let _ = fs::remove_file(&ran);
    let _ = fs::remove_file(&network);

    let (staged, outcome) = install_or_update_skill(
        &project,
        "demo-skill",
        &broken,
        &policy_pinning("demo-skill", v1_digest, Some(v1_digest)),
        2,
    )
    .unwrap();

    assert!(!outcome.promoted);
    assert_eq!(outcome.active_digest, Some(v1_digest));
    assert_eq!(outcome.regression.status(), RegressionStatus::Failed);
    assert_eq!(
        outcome.regression.trust_state(),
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
fn preserves_package_provenance_license_and_sha256sums_during_staging_regression() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let pkg_root = temp.path().join("vendor-pkg");
    let skill_dir = pkg_root.join("skills/pkg-skill");
    fs::create_dir_all(&skill_dir).unwrap();
    let manifest_bytes =
        br#"{"name":"vendor-pkg","version":"1.0.0","license":"MIT","skills":"./skills/"}"#;
    let skill_bytes = b"---\nname: pkg-skill\ndescription: Packaged skill.\n---\n\nSafe body.\n";
    fs::write(pkg_root.join("plugin.json"), manifest_bytes).unwrap();
    fs::write(skill_dir.join("SKILL.md"), skill_bytes).unwrap();
    let sums = format!(
        "{}  plugin.json\n{}  skills/pkg-skill/SKILL.md\n",
        sha256_hex(manifest_bytes),
        sha256_hex(skill_bytes)
    );
    fs::write(pkg_root.join("SHA256SUMS"), &sums).unwrap();

    let skill_digest = digest_skill(&skill_dir);
    let sums_digest = digest_payload(sums.as_bytes());

    // 1. Disallowed license MUST be enforced even when staged via install_or_update_skill!
    let (_staged, bad_license) = install_or_update_skill(
        &project,
        "pkg-skill",
        &skill_dir,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "pkg-skill".into(),
                package: Some("vendor-pkg".into()),
                digest: skill_digest,
            }],
            signature_pins: vec![SignaturePin {
                package: "vendor-pkg".into(),
                relative_artifact: "SHA256SUMS".into(),
                digest: sums_digest,
            }],
            allowed_licenses: BTreeSet::from(["Apache-2.0".into()]),
            ..SkillTrustPolicy::default()
        },
        10,
    )
    .unwrap();
    assert!(!bad_license.promoted);
    assert!(
        bad_license
            .regression
            .trust_reasons()
            .contains(&TrustDenial::DisallowedLicense)
    );

    // 2. Missing signature pin when SHA256SUMS exists MUST fail closed!
    let (_staged, missing_sig_pin) = install_or_update_skill(
        &project,
        "pkg-skill",
        &skill_dir,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "pkg-skill".into(),
                package: Some("vendor-pkg".into()),
                digest: skill_digest,
            }],
            allowed_licenses: BTreeSet::from(["MIT".into()]),
            ..SkillTrustPolicy::default()
        },
        11,
    )
    .unwrap();
    assert!(!missing_sig_pin.promoted);
    assert!(
        missing_sig_pin
            .regression
            .trust_reasons()
            .contains(&TrustDenial::SignatureRequired)
    );

    // 3. Matching package pin + allowed license + verified SHA256SUMS promotes cleanly!
    let (staged_ok, ok) = install_or_update_skill(
        &project,
        "pkg-skill",
        &skill_dir,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "pkg-skill".into(),
                package: Some("vendor-pkg".into()),
                digest: skill_digest,
            }],
            signature_pins: vec![SignaturePin {
                package: "vendor-pkg".into(),
                relative_artifact: "SHA256SUMS".into(),
                digest: sums_digest,
            }],
            allowed_licenses: BTreeSet::from(["MIT".into()]),
            ..SkillTrustPolicy::default()
        },
        12,
    )
    .unwrap();
    assert!(staged_ok.package_root.is_some());
    assert!(ok.promoted);
    assert_eq!(ok.active_digest, Some(skill_digest));
}

#[test]
fn sandboxed_verification_checks_trusted_scripts_and_blocks_syntax_errors() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    // 1. Trusted pinned skill with valid shell script passes real OS-sandboxed verification.
    let valid_exec = temp.path().join("valid-exec");
    fs::create_dir_all(valid_exec.join("scripts")).unwrap();
    fs::write(
        valid_exec.join("SKILL.md"),
        "---\nname: valid-exec\ndescription: Valid scripted skill.\n---\n\nRun helper.\n",
    )
    .unwrap();
    fs::write(
        valid_exec.join("scripts/check.sh"),
        "#!/bin/sh\necho verified\n",
    )
    .unwrap();
    let valid_digest = digest_skill(&valid_exec);
    let (_staged, ok) = install_or_update_skill(
        &project,
        "valid-exec",
        &valid_exec,
        &policy_pinning("valid-exec", valid_digest, None),
        100,
    )
    .unwrap();
    assert!(
        ok.promoted,
        "expected valid pinned script to pass sandboxed verify: {:?}",
        ok.regression
    );
    assert!(
        ok.regression
            .checks()
            .iter()
            .any(|c| c.name == "sandboxed_verification" && c.status == RegressionStatus::Passed)
    );

    // 2. Trusted pinned skill with broken shell syntax fails sandboxed verification!
    let bad_syntax = temp.path().join("bad-syntax");
    fs::create_dir_all(bad_syntax.join("scripts")).unwrap();
    fs::write(
        bad_syntax.join("SKILL.md"),
        "---\nname: bad-syntax\ndescription: Broken syntax script.\n---\n\nRun helper.\n",
    )
    .unwrap();
    fs::write(
        bad_syntax.join("scripts/broken.sh"),
        "#!/bin/sh\nif [ 1 -eq 1 ]; then\n  echo missing-fi\n",
    )
    .unwrap();
    let bad_digest = digest_skill(&bad_syntax);
    let (_staged, failed) = install_or_update_skill(
        &project,
        "bad-syntax",
        &bad_syntax,
        &policy_pinning("bad-syntax", bad_digest, None),
        101,
    )
    .unwrap();
    assert!(!failed.promoted);
    assert_eq!(failed.regression.status(), RegressionStatus::Failed);
    assert!(
        failed
            .regression
            .checks()
            .iter()
            .any(|c| c.name == "sandboxed_verification" && c.status == RegressionStatus::Failed),
        "expected sandboxed_verification failure: {:?}",
        failed.regression.checks()
    );
}

#[test]
fn clean_update_promotes_and_rollback_validates_revision_paths_and_digests() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let v1 = fixtures().join("clean-v1");
    let v2 = fixtures().join("clean-v2");
    let v1_digest = digest_skill(&v1);
    let v2_digest = digest_skill(&v2);

    install_or_update_skill(
        &project,
        "demo-skill",
        &v1,
        &policy_pinning("demo-skill", v1_digest, None),
        1,
    )
    .unwrap();
    let (_staged, update) = install_or_update_skill(
        &project,
        "demo-skill",
        &v2,
        &policy_pinning("demo-skill", v2_digest, Some(v1_digest)),
        2,
    )
    .unwrap();
    assert!(update.promoted);
    assert_eq!(update.active_digest, Some(v2_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V2"));

    let pins_path = project.join(".arma/pstack/skill-pins.json");
    let original_pins_json = read(&pins_path);
    let pins = load_skill_pins(&project).unwrap();
    let prev_rev = pins.pins["demo-skill"].previous_revision.clone().unwrap();
    assert_eq!(pins.pins["demo-skill"].previous_digest, Some(v1_digest));

    // Attack 1: Path traversal in `previous_revision` MUST fail closed!
    let mut bad_path_pins = pins.clone();
    bad_path_pins
        .pins
        .get_mut("demo-skill")
        .unwrap()
        .previous_revision = Some("../../escape".into());
    fs::write(
        &pins_path,
        serde_json::to_string_pretty(&bad_path_pins).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        rollback_skill(&project, "demo-skill", 3),
        Err(SkillLifecycleError::Invalid(_))
    ));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V2"));

    // Attack 2: Missing `previous_digest` in skill-pins.json MUST fail closed!
    let mut missing_digest_pins = pins.clone();
    missing_digest_pins
        .pins
        .get_mut("demo-skill")
        .unwrap()
        .previous_digest = None;
    fs::write(
        &pins_path,
        serde_json::to_string_pretty(&missing_digest_pins).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        rollback_skill(&project, "demo-skill", 4),
        Err(SkillLifecycleError::Invalid(_))
    ));
    fs::write(&pins_path, &original_pins_json).unwrap();

    // Attack 3: Tampering the archived previous revision on disk MUST fail closed!
    let prev_skill_md = project
        .join(".arma/pstack/skill-revisions/demo-skill")
        .join(&prev_rev)
        .join("SKILL.md");
    let orig_prev_md = fs::read(&prev_skill_md).unwrap();
    fs::write(
        &prev_skill_md,
        "---\nname: demo-skill\ndescription: Tampered.\n---\n\nTAMPERED_BODY\n",
    )
    .unwrap();
    assert!(matches!(
        rollback_skill(&project, "demo-skill", 5),
        Err(SkillLifecycleError::Invalid(_))
    ));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V2"));
    fs::write(&prev_skill_md, &orig_prev_md).unwrap();

    // Valid rollback restores v1 cleanly and records v2 as the new previous revision + digest!
    let rolled = rollback_skill(&project, "demo-skill", 6).unwrap();
    assert!(rolled.promoted);
    assert_eq!(rolled.active_digest, Some(v1_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));
    let post_pins = load_skill_pins(&project).unwrap();
    assert_eq!(post_pins.pins["demo-skill"].digest, v1_digest);
    assert_eq!(
        post_pins.pins["demo-skill"].previous_digest,
        Some(v2_digest)
    );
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
    let v2 = fixtures().join("clean-v2");
    let (_staged, outcome) = install_or_update_skill(
        &project,
        "my-workflow",
        &v2,
        &policy_pinning("my-workflow", digest_skill(&v2), None),
        5,
    )
    .unwrap();

    assert!(!outcome.promoted);
    assert!(outcome.preserved_override);
    assert_eq!(read(&skill_dir.join("SKILL.md")), before);
    assert!(before.contains("USER_WORKFLOW_BODY"));
}

#[test]
fn stage_uses_unique_atomic_ids_blocks_post_regression_toctou_and_rejects_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let v1 = fixtures().join("clean-v1");
    let v2 = fixtures().join("clean-v2");
    install_or_update_skill(
        &project,
        "demo-skill",
        &v1,
        &policy_pinning("demo-skill", digest_skill(&v1), None),
        1,
    )
    .unwrap();

    // Back-to-back stage_skill calls within the same millisecond get distinct revision IDs.
    let staged_a = stage_skill(&project, "demo-skill", &v2).unwrap();
    let staged_b = stage_skill(&project, "demo-skill", &v2).unwrap();
    assert_ne!(staged_a.revision_id, staged_b.revision_id);
    assert_ne!(staged_a.staging_dir, staged_b.staging_dir);

    let skill_md = staged_a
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

    // Post-regression TOCTOU tamper between regress_staged_skill and promote_staged_skill fails closed!
    let v2_digest = digest_skill(&v2);
    let regression = regress_staged_skill(
        &project,
        &staged_a,
        &policy_pinning("demo-skill", v2_digest, Some(digest_skill(&v1))),
    )
    .unwrap();
    assert_eq!(regression.status(), RegressionStatus::Passed);
    fs::write(
        staged_a.staging_dir.join("SKILL.md"),
        "---\nname: demo-skill\ndescription: Swapped after regression.\n---\n\nEVIL\n",
    )
    .unwrap();
    assert!(matches!(
        promote_staged_skill(&project, &staged_a, &regression, 99),
        Err(SkillLifecycleError::Invalid(_))
    ));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));

    // Unified symlink-rejecting tree copy blocks symlinks in both copy_tree_no_symlinks and stage_skill.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = temp.path().join("outside-secret.txt");
        fs::write(&outside, "secret-data").unwrap();
        let poisoned = temp.path().join("poisoned-skill");
        fs::create_dir_all(&poisoned).unwrap();
        fs::write(
            poisoned.join("SKILL.md"),
            "---\nname: poisoned-skill\ndescription: Has symlink.\n---\n\nBody.\n",
        )
        .unwrap();
        symlink(&outside, poisoned.join("leak.txt")).unwrap();

        assert!(copy_tree_no_symlinks(&poisoned, &temp.path().join("copy-dest")).is_err());
        assert!(matches!(
            stage_skill(&project, "poisoned-skill", &poisoned),
            Err(SkillLifecycleError::Invalid(_))
        ));
    }
}

#[test]
fn blocks_report_replay_supports_double_rollback_and_rejects_non_shell_scripts() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();

    let v1 = fixtures().join("clean-v1");
    let v2 = fixtures().join("clean-v2");
    let v1_digest = digest_skill(&v1);
    let v2_digest = digest_skill(&v2);

    // 1. Report generated for v1 MUST be rejected when replayed against staged v2!
    let staged_v1 = stage_skill(&project, "demo-skill", &v1).unwrap();
    let report_v1 = regress_staged_skill(
        &project,
        &staged_v1,
        &policy_pinning("demo-skill", v1_digest, None),
    )
    .unwrap();
    assert_eq!(report_v1.status(), RegressionStatus::Passed);
    let staged_v2 = stage_skill(&project, "demo-skill", &v2).unwrap();
    assert!(matches!(
        promote_staged_skill(&project, &staged_v2, &report_v1, 10),
        Err(SkillLifecycleError::Invalid(_))
    ));
    assert!(!project.join(".cursor/skills/demo-skill").exists());

    // Also JSON-deserialized SkillRegressionReport lacks in-process witness!
    let report_json = serde_json::to_value(&report_v1).unwrap();
    let forged_report: arma_intelligence::SkillRegressionReport =
        serde_json::from_value(report_json).unwrap();
    assert!(matches!(
        promote_staged_skill(&project, &staged_v1, &forged_report, 11),
        Err(SkillLifecycleError::Invalid(_))
    ));

    // 2. Repeated double rollback: install v1 -> install v2 -> rollback v1 -> rollback v2 -> rollback v1.
    install_or_update_skill(
        &project,
        "demo-skill",
        &v1,
        &policy_pinning("demo-skill", v1_digest, None),
        100,
    )
    .unwrap();
    install_or_update_skill(
        &project,
        "demo-skill",
        &v2,
        &policy_pinning("demo-skill", v2_digest, Some(v1_digest)),
        101,
    )
    .unwrap();
    let rb1 = rollback_skill(&project, "demo-skill", 102).unwrap();
    assert!(rb1.promoted);
    assert_eq!(rb1.active_digest, Some(v1_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));

    let rb2 = rollback_skill(&project, "demo-skill", 103).unwrap();
    assert!(rb2.promoted);
    assert_eq!(rb2.active_digest, Some(v2_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V2"));

    let rb3 = rollback_skill(&project, "demo-skill", 104).unwrap();
    assert!(rb3.promoted);
    assert_eq!(rb3.active_digest, Some(v1_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));

    // 3. Non-shell script (.py) under scripts/ fails closed in sandboxed verification!
    let py_skill = temp.path().join("py-skill");
    fs::create_dir_all(py_skill.join("scripts")).unwrap();
    fs::write(
        py_skill.join("SKILL.md"),
        "---\nname: py-skill\ndescription: Python script skill.\n---\n\nRun helper.\n",
    )
    .unwrap();
    fs::write(py_skill.join("scripts/helper.py"), "print('hi')\n").unwrap();
    let py_digest = digest_skill(&py_skill);
    let (_staged_py, py_out) = install_or_update_skill(
        &project,
        "py-skill",
        &py_skill,
        &policy_pinning("py-skill", py_digest, None),
        200,
    )
    .unwrap();
    assert!(!py_out.promoted);
    assert_eq!(py_out.regression.status(), RegressionStatus::Failed);
    assert!(
        py_out
            .regression
            .checks()
            .iter()
            .any(|c| c.name == "sandboxed_verification" && c.status == RegressionStatus::Failed)
    );

    // 4. Unrelated outer plugin.json must NOT be picked up as enclosing package root!
    let outer = temp.path().join("outer-pkg");
    let nested_skill = outer.join("other/nested-skill");
    fs::create_dir_all(&nested_skill).unwrap();
    fs::write(
        outer.join("plugin.json"),
        r#"{"name":"outer-pkg","version":"1.0.0","license":"MIT","skills":"./skills/"}"#,
    )
    .unwrap();
    fs::write(
        nested_skill.join("SKILL.md"),
        "---\nname: nested-skill\ndescription: Not inside skills dir.\n---\n\nBody.\n",
    )
    .unwrap();
    let staged_nested = stage_skill(&project, "nested-skill", &nested_skill).unwrap();
    assert!(
        staged_nested.package_root.is_none(),
        "unrelated outer plugin.json must not attach to skill outside declared skills_dir"
    );
}
