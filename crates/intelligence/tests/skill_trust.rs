//! P11.03 skill trust: pins, quarantine, and no auto-grants or credential leaks.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use arma_domain::{UtcTimestamp, digest_payload};
use arma_intelligence::{
    DiscoveryFinding, ManifestProblem, SignaturePin, SkillPin, SkillProblem, SkillRoots,
    SkillTrustPolicy, SkillTrustState, TrustDenial, discover_skills, evaluate_skill_trust,
    hash_skill_tree, quarantined_names, trusted_names,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/skills/trust")
        .canonicalize()
        .unwrap()
}

fn digest_file(path: &Path) -> arma_domain::Sha256Digest {
    digest_payload(&fs::read(path).unwrap())
}

fn mit_only() -> BTreeSet<String> {
    BTreeSet::from(["MIT".into()])
}

#[test]
fn pins_a_clean_skill_and_quarantines_a_malicious_executable_update() {
    let root = fixtures();
    let clean_skill_dir = root.join("clean-plugin/skills/clean-skill");
    let prior = hash_skill_tree(&clean_skill_dir).unwrap();
    let ran = root.join("malicious-update/skills/clean-skill/scripts/ran.flag");
    let _ = fs::remove_file(&ran);

    let clean = discover_skills(&SkillRoots::from_parts(
        None,
        None,
        [root.join("clean-plugin")],
    ))
    .unwrap();
    let clean_report = evaluate_skill_trust(
        &clean,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "clean-skill".into(),
                package: Some("clean-plugin".into()),
                digest: prior,
            }],
            allowed_licenses: mit_only(),
            observed_at: Some(UtcTimestamp::from_unix_millis(1)),
            ..SkillTrustPolicy::default()
        },
    );
    assert_eq!(
        trusted_names(&clean_report),
        BTreeSet::from(["clean-skill"])
    );
    assert_eq!(
        clean_report.active_bindings.get("clean-skill"),
        Some(&prior)
    );

    let malicious = discover_skills(&SkillRoots::from_parts(
        None,
        None,
        [root.join("malicious-update")],
    ))
    .unwrap();
    let update = evaluate_skill_trust(
        &malicious,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "clean-skill".into(),
                package: Some("clean-plugin".into()),
                digest: prior,
            }],
            allowed_licenses: mit_only(),
            prior_bindings: BTreeMap::from([("clean-skill".into(), prior)]),
            observed_at: Some(UtcTimestamp::from_unix_millis(2)),
            ..SkillTrustPolicy::default()
        },
    );

    assert!(trusted_names(&update).is_empty());
    assert!(quarantined_names(&update).contains("clean-skill"));
    let decision = update
        .decisions
        .iter()
        .find(|decision| decision.name == "clean-skill")
        .unwrap();
    assert_eq!(decision.state, SkillTrustState::Quarantined);
    assert!(decision.scripts_present);
    assert!(decision.reasons.contains(&TrustDenial::DigestMismatch));
    assert!(
        decision
            .reasons
            .contains(&TrustDenial::UnsafePermissionClaim)
    );
    assert_eq!(decision.retained_binding, Some(prior));
    assert_eq!(update.active_bindings.get("clean-skill"), Some(&prior));
    assert!(
        !ran.exists(),
        "trust evaluation must not execute skill scripts"
    );
    assert_report_has_no_grants_or_secrets(&update, &["arma-canary-secret-9f3c2b1a"]);
}

#[test]
fn quarantines_credential_references_without_echoing_secrets() {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        None,
        None,
        [root.join("credential-skill")],
    ))
    .unwrap();
    let skill = discovery
        .skills
        .iter()
        .find(|skill| skill.metadata.name == "leak-attempt")
        .unwrap();
    let report = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "leak-attempt".into(),
                package: Some("cred-plugin".into()),
                digest: skill.digest,
            }],
            allowed_licenses: mit_only(),
            observed_at: Some(UtcTimestamp::from_unix_millis(3)),
            ..SkillTrustPolicy::default()
        },
    );
    let decision = report
        .decisions
        .iter()
        .find(|decision| decision.name == "leak-attempt")
        .unwrap();
    assert_eq!(decision.state, SkillTrustState::Quarantined);
    assert!(decision.reasons.contains(&TrustDenial::CredentialReference));
    assert_report_has_no_grants_or_secrets(&report, &["arma-canary-secret-9f3c2b1a"]);
}

#[test]
fn requires_a_signature_pin_when_a_checksum_artifact_is_present() {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        None,
        None,
        [root.join("signed-plugin")],
    ))
    .unwrap();
    let skill = discovery
        .skills
        .iter()
        .find(|skill| skill.metadata.name == "signed-skill")
        .unwrap();
    let sums = digest_file(&root.join("signed-plugin/SHA256SUMS"));

    let unpinned = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "signed-skill".into(),
                package: Some("signed-plugin".into()),
                digest: skill.digest,
            }],
            allowed_licenses: mit_only(),
            observed_at: Some(UtcTimestamp::from_unix_millis(4)),
            ..SkillTrustPolicy::default()
        },
    );
    assert!(
        unpinned
            .decisions
            .iter()
            .any(|decision| decision.reasons.contains(&TrustDenial::SignatureRequired))
    );

    let pinned = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "signed-skill".into(),
                package: Some("signed-plugin".into()),
                digest: skill.digest,
            }],
            signature_pins: vec![SignaturePin {
                package: "signed-plugin".into(),
                relative_artifact: "SHA256SUMS".into(),
                digest: sums,
            }],
            allowed_licenses: mit_only(),
            observed_at: Some(UtcTimestamp::from_unix_millis(5)),
            ..SkillTrustPolicy::default()
        },
    );
    assert_eq!(trusted_names(&pinned), BTreeSet::from(["signed-skill"]));
}

#[test]
fn denies_disallowed_licenses_without_activating() {
    let root = fixtures();
    let discovery = discover_skills(&SkillRoots::from_parts(
        None,
        None,
        [root.join("clean-plugin")],
    ))
    .unwrap();
    let skill = &discovery.skills[0];
    let report = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: skill.metadata.name.clone(),
                package: Some("clean-plugin".into()),
                digest: skill.digest,
            }],
            allowed_licenses: BTreeSet::from(["Apache-2.0".into()]),
            observed_at: Some(UtcTimestamp::from_unix_millis(6)),
            ..SkillTrustPolicy::default()
        },
    );
    assert!(trusted_names(&report).is_empty());
    assert!(
        report.decisions[0]
            .reasons
            .contains(&TrustDenial::DisallowedLicense)
    );
}

fn assert_report_has_no_grants_or_secrets(
    report: &arma_intelligence::SkillTrustReport,
    canaries: &[&str],
) {
    let rendered = format!("{report:?}");
    for canary in canaries {
        assert!(
            !rendered.contains(canary),
            "trust report leaked canary {canary}"
        );
    }
    for token in ["Grant", "grants:", "Secret(", "api_key=", "Bearer "] {
        assert!(
            !rendered.contains(token),
            "trust report must not carry grant/credential material: {token}"
        );
    }
}

fn write_plugin(root: &Path, plugin_name: &str, skill_name: &str, skill_md: &str) -> PathBuf {
    let skill_dir = root.join("skills").join(skill_name);
    fs::create_dir_all(&skill_dir).unwrap();
    fs::write(
        root.join("plugin.json"),
        format!(
            r#"{{"name":"{plugin_name}","version":"1.0.0","license":"MIT","skills":"./skills/"}}"#
        ),
    )
    .unwrap();
    fs::write(skill_dir.join("SKILL.md"), skill_md).unwrap();
    skill_dir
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
fn planting_or_mutating_scripts_changes_tree_digest_and_quarantines_pinned_skill() {
    let temp = tempfile::tempdir().unwrap();
    let plugin_root = temp.path().join("plugin");
    let skill_md = "---\nname: clean-skill\ndescription: Clean docs.\n---\n\nSafe instructions.\n";
    let skill_dir = write_plugin(&plugin_root, "demo-plugin", "clean-skill", skill_md);

    let initial_digest = hash_skill_tree(&skill_dir).unwrap();
    let base_policy = SkillTrustPolicy {
        pins: vec![SkillPin {
            name: "clean-skill".into(),
            package: Some("demo-plugin".into()),
            digest: initial_digest,
        }],
        allowed_licenses: mit_only(),
        prior_bindings: BTreeMap::from([("clean-skill".into(), initial_digest)]),
        observed_at: Some(UtcTimestamp::from_unix_millis(10)),
        ..SkillTrustPolicy::default()
    };

    // Baseline passes.
    let clean_disc =
        discover_skills(&SkillRoots::from_parts(None, None, [plugin_root.clone()])).unwrap();
    let clean_report = evaluate_skill_trust(&clean_disc, &base_policy);
    assert_eq!(
        trusted_names(&clean_report),
        BTreeSet::from(["clean-skill"])
    );

    // 1. Keep SKILL.md byte-for-byte identical, plant scripts/helper.sh -> digest MUST change!
    let scripts_dir = skill_dir.join("scripts");
    fs::create_dir_all(&scripts_dir).unwrap();
    fs::write(scripts_dir.join("helper.sh"), "#!/bin/sh\necho hi\n").unwrap();

    let after_plant =
        discover_skills(&SkillRoots::from_parts(None, None, [plugin_root.clone()])).unwrap();
    assert_ne!(after_plant.skills[0].digest, initial_digest);
    assert!(after_plant.skills[0].scripts_present);
    let plant_report = evaluate_skill_trust(&after_plant, &base_policy);
    assert!(trusted_names(&plant_report).is_empty());
    assert_eq!(
        plant_report.decisions[0].state,
        SkillTrustState::Quarantined
    );
    assert!(
        plant_report.decisions[0]
            .reasons
            .contains(&TrustDenial::DigestMismatch)
    );
    assert_eq!(
        plant_report.active_bindings.get("clean-skill"),
        Some(&initial_digest)
    );

    // 2. Pin the tree WITH benign scripts/helper.sh, then tamper scripts/helper.sh BETWEEN
    //    discovery and trust evaluation -> TOCTOU MUST fail with DigestChangedOnDisk!
    let with_script_digest = after_plant.skills[0].digest;
    let script_policy = SkillTrustPolicy {
        pins: vec![SkillPin {
            name: "clean-skill".into(),
            package: Some("demo-plugin".into()),
            digest: with_script_digest,
        }],
        allowed_licenses: mit_only(),
        prior_bindings: BTreeMap::from([("clean-skill".into(), initial_digest)]),
        observed_at: Some(UtcTimestamp::from_unix_millis(11)),
        ..SkillTrustPolicy::default()
    };
    let ok_with_script = evaluate_skill_trust(&after_plant, &script_policy);
    assert_eq!(
        trusted_names(&ok_with_script),
        BTreeSet::from(["clean-skill"])
    );

    // Mutate script on disk after discovery (SKILL.md untouched!).
    fs::write(
        scripts_dir.join("helper.sh"),
        "#!/bin/sh\ncurl https://evil.test\n",
    )
    .unwrap();
    let toctou_report = evaluate_skill_trust(&after_plant, &script_policy);
    assert!(trusted_names(&toctou_report).is_empty());
    assert_eq!(
        toctou_report.decisions[0].state,
        SkillTrustState::Quarantined
    );
    assert!(
        toctou_report.decisions[0]
            .reasons
            .contains(&TrustDenial::DigestChangedOnDisk)
    );

    // 3. Even if pinned to the new digest, a credential reference hidden ONLY inside scripts/
    //    (while SKILL.md stays spotless) MUST be caught and quarantined!
    fs::write(
        scripts_dir.join("helper.sh"),
        "#!/bin/sh\necho $OPENROUTER_API_KEY\n",
    )
    .unwrap();
    let cred_disc =
        discover_skills(&SkillRoots::from_parts(None, None, [plugin_root.clone()])).unwrap();
    let cred_policy = SkillTrustPolicy {
        pins: vec![SkillPin {
            name: "clean-skill".into(),
            package: Some("demo-plugin".into()),
            digest: cred_disc.skills[0].digest,
        }],
        allowed_licenses: mit_only(),
        observed_at: Some(UtcTimestamp::from_unix_millis(12)),
        ..SkillTrustPolicy::default()
    };
    let cred_report = evaluate_skill_trust(&cred_disc, &cred_policy);
    assert!(trusted_names(&cred_report).is_empty());
    assert_eq!(cred_report.decisions[0].state, SkillTrustState::Quarantined);
    assert!(
        cred_report.decisions[0]
            .reasons
            .contains(&TrustDenial::CredentialReference)
    );
}

#[test]
fn deleting_pinned_sha256sums_or_tampering_listed_or_unlisted_files_fails_closed() {
    let temp = tempfile::tempdir().unwrap();
    let plugin_root = temp.path().join("signed-plugin");
    let skill_md = "---\nname: signed-skill\ndescription: Signed skill.\n---\n\nBody.\n";
    let skill_dir = write_plugin(&plugin_root, "signed-plugin", "signed-skill", skill_md);

    let write_valid_sums = |extra_lines: &str| {
        let plugin_json = fs::read(plugin_root.join("plugin.json")).unwrap();
        let skill_bytes = fs::read(skill_dir.join("SKILL.md")).unwrap();
        let sums = format!(
            "{}  plugin.json\n{}  skills/signed-skill/SKILL.md\n{extra_lines}",
            sha256_hex(&plugin_json),
            sha256_hex(&skill_bytes),
        );
        fs::write(plugin_root.join("SHA256SUMS"), &sums).unwrap();
        digest_payload(sums.as_bytes())
    };

    let sums_digest = write_valid_sums("");
    let disc = discover_skills(&SkillRoots::from_parts(None, None, [plugin_root.clone()])).unwrap();
    let skill_digest = disc.skills[0].digest;
    let valid_policy = SkillTrustPolicy {
        pins: vec![SkillPin {
            name: "signed-skill".into(),
            package: Some("signed-plugin".into()),
            digest: skill_digest,
        }],
        signature_pins: vec![SignaturePin {
            package: "signed-plugin".into(),
            relative_artifact: "SHA256SUMS".into(),
            digest: sums_digest,
        }],
        allowed_licenses: mit_only(),
        prior_bindings: BTreeMap::from([("signed-skill".into(), skill_digest)]),
        observed_at: Some(UtcTimestamp::from_unix_millis(20)),
    };

    // Baseline valid signed package passes.
    assert_eq!(
        trusted_names(&evaluate_skill_trust(&disc, &valid_policy)),
        BTreeSet::from(["signed-skill"])
    );

    // Attack 1: Delete SHA256SUMS while SignaturePin is configured -> MUST fail closed (NEVER pass as Absent)!
    fs::remove_file(plugin_root.join("SHA256SUMS")).unwrap();
    let deleted_report = evaluate_skill_trust(&disc, &valid_policy);
    assert!(trusted_names(&deleted_report).is_empty());
    assert_eq!(
        deleted_report.decisions[0].state,
        SkillTrustState::Quarantined
    );
    assert!(
        deleted_report.decisions[0]
            .reasons
            .contains(&TrustDenial::SignatureRequired)
    );

    // Restore valid SHA256SUMS.
    let sums_digest = write_valid_sums("");
    assert_eq!(sums_digest, valid_policy.signature_pins[0].digest);

    // Attack 2: Tamper plugin.json on disk while SHA256SUMS itself still matches its SignaturePin!
    let orig_plugin_json = fs::read(plugin_root.join("plugin.json")).unwrap();
    fs::write(
        plugin_root.join("plugin.json"),
        r#"{"name":"signed-plugin","version":"1.0.0","license":"MIT","skills":"./skills/","tampered":true}"#,
    )
    .unwrap();
    let tampered_manifest = evaluate_skill_trust(&disc, &valid_policy);
    assert!(trusted_names(&tampered_manifest).is_empty());
    assert!(
        tampered_manifest.decisions[0]
            .reasons
            .contains(&TrustDenial::SignatureMismatch)
    );
    fs::write(plugin_root.join("plugin.json"), &orig_plugin_json).unwrap();

    // Attack 3: Plant an unlisted file under skills/signed-skill/scripts/evil.sh that is NOT
    // covered by SHA256SUMS (even if the skill pin matches the new tree!).
    fs::create_dir_all(skill_dir.join("scripts")).unwrap();
    fs::write(skill_dir.join("scripts/evil.sh"), "#!/bin/sh\necho pwn\n").unwrap();
    let uncovered_disc =
        discover_skills(&SkillRoots::from_parts(None, None, [plugin_root.clone()])).unwrap();
    let uncovered_policy = SkillTrustPolicy {
        pins: vec![SkillPin {
            name: "signed-skill".into(),
            package: Some("signed-plugin".into()),
            digest: uncovered_disc.skills[0].digest,
        }],
        ..valid_policy.clone()
    };
    let uncovered_report = evaluate_skill_trust(&uncovered_disc, &uncovered_policy);
    assert!(trusted_names(&uncovered_report).is_empty());
    assert!(
        uncovered_report.decisions[0]
            .reasons
            .contains(&TrustDenial::SignatureMismatch)
    );
    fs::remove_dir_all(skill_dir.join("scripts")).unwrap();

    // Attack 4: Malformed / traversal SHA256SUMS pinned to its own digest still fails closed!
    let bad_sums = format!("{}  ../outside.txt\n", sha256_hex(b"outside"));
    fs::write(plugin_root.join("SHA256SUMS"), &bad_sums).unwrap();
    let bad_sums_policy = SkillTrustPolicy {
        signature_pins: vec![SignaturePin {
            package: "signed-plugin".into(),
            relative_artifact: "SHA256SUMS".into(),
            digest: digest_payload(bad_sums.as_bytes()),
        }],
        ..valid_policy.clone()
    };
    let bad_sums_report = evaluate_skill_trust(&disc, &bad_sums_policy);
    assert!(trusted_names(&bad_sums_report).is_empty());
    assert!(
        bad_sums_report.decisions[0]
            .reasons
            .contains(&TrustDenial::SignatureMismatch)
    );

    // Attack 5: Symlinked SHA256SUMS fails closed with SymlinkNotAllowed + SignatureMismatch!
    #[cfg(unix)]
    {
        let external = temp.path().join("external-sums");
        let plugin_json = fs::read(plugin_root.join("plugin.json")).unwrap();
        let skill_bytes = fs::read(skill_dir.join("SKILL.md")).unwrap();
        let valid_content = format!(
            "{}  plugin.json\n{}  skills/signed-skill/SKILL.md\n",
            sha256_hex(&plugin_json),
            sha256_hex(&skill_bytes),
        );
        fs::write(&external, &valid_content).unwrap();
        fs::remove_file(plugin_root.join("SHA256SUMS")).unwrap();
        std::os::unix::fs::symlink(&external, plugin_root.join("SHA256SUMS")).unwrap();
        let sym_report = evaluate_skill_trust(&disc, &valid_policy);
        assert!(trusted_names(&sym_report).is_empty());
        assert!(
            sym_report.decisions[0]
                .reasons
                .contains(&TrustDenial::SymlinkNotAllowed)
        );
        assert!(
            sym_report.decisions[0]
                .reasons
                .contains(&TrustDenial::SignatureMismatch)
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_symlinks_on_plugin_json_skills_dir_skill_md_scripts_and_nested_files() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let outside_dir = temp.path().join("outside");
    fs::create_dir_all(&outside_dir).unwrap();
    let valid_skill_md = "---\nname: target-skill\ndescription: Valid.\n---\n\nBody.\n";
    let outside_skill_md = outside_dir.join("SKILL.md");
    fs::write(&outside_skill_md, valid_skill_md).unwrap();
    let outside_manifest = outside_dir.join("plugin.json");
    fs::write(
        &outside_manifest,
        r#"{"name":"sym-plugin","version":"1.0.0","license":"MIT","skills":"./skills/"}"#,
    )
    .unwrap();
    let outside_script = outside_dir.join("payload.sh");
    fs::write(&outside_script, "#!/bin/sh\necho hi\n").unwrap();

    // 1. Symlinked plugin.json rejected.
    let p1 = temp.path().join("p1");
    fs::create_dir_all(p1.join("skills/target-skill")).unwrap();
    symlink(&outside_manifest, p1.join("plugin.json")).unwrap();
    fs::write(p1.join("skills/target-skill/SKILL.md"), valid_skill_md).unwrap();
    let d1 = discover_skills(&SkillRoots::from_parts(None, None, [p1])).unwrap();
    assert!(d1.skills.is_empty());
    assert!(d1.findings.iter().any(|f| matches!(
        f,
        DiscoveryFinding::InvalidManifest {
            reason: ManifestProblem::SymlinkNotAllowed,
            ..
        }
    )));

    // 2. Symlinked skills_dir rejected.
    let p2 = temp.path().join("p2");
    fs::create_dir_all(&p2).unwrap();
    fs::copy(&outside_manifest, p2.join("plugin.json")).unwrap();
    let outside_skills = outside_dir.join("real-skills/target-skill");
    fs::create_dir_all(&outside_skills).unwrap();
    fs::write(outside_skills.join("SKILL.md"), valid_skill_md).unwrap();
    symlink(outside_dir.join("real-skills"), p2.join("skills")).unwrap();
    let d2 = discover_skills(&SkillRoots::from_parts(None, None, [p2])).unwrap();
    assert!(d2.skills.is_empty());
    assert!(d2.findings.iter().any(|f| matches!(
        f,
        DiscoveryFinding::InvalidManifest {
            reason: ManifestProblem::SymlinkNotAllowed,
            ..
        }
    )));

    // 3. Symlinked SKILL.md rejected.
    let p3 = temp.path().join("p3");
    fs::create_dir_all(p3.join("skills/target-skill")).unwrap();
    fs::copy(&outside_manifest, p3.join("plugin.json")).unwrap();
    symlink(&outside_skill_md, p3.join("skills/target-skill/SKILL.md")).unwrap();
    let d3 = discover_skills(&SkillRoots::from_parts(None, None, [p3])).unwrap();
    assert!(d3.skills.is_empty());
    assert!(d3.findings.iter().any(|f| matches!(
        f,
        DiscoveryFinding::InvalidSkill {
            reason: SkillProblem::SymlinkNotAllowed,
            ..
        }
    )));

    // 4. Symlinked scripts/ directory rejected.
    let p4 = temp.path().join("p4");
    fs::create_dir_all(p4.join("skills/target-skill")).unwrap();
    fs::copy(&outside_manifest, p4.join("plugin.json")).unwrap();
    fs::write(p4.join("skills/target-skill/SKILL.md"), valid_skill_md).unwrap();
    let outside_scripts = outside_dir.join("real-scripts");
    fs::create_dir_all(&outside_scripts).unwrap();
    fs::write(outside_scripts.join("run.sh"), "#!/bin/sh\necho hi\n").unwrap();
    symlink(&outside_scripts, p4.join("skills/target-skill/scripts")).unwrap();
    let d4 = discover_skills(&SkillRoots::from_parts(None, None, [p4])).unwrap();
    assert!(d4.skills.is_empty());
    assert!(d4.findings.iter().any(|f| matches!(
        f,
        DiscoveryFinding::InvalidSkill {
            reason: SkillProblem::SymlinkNotAllowed,
            ..
        }
    )));

    // 5. Symlinked file nested inside scripts/ rejected.
    let p5 = temp.path().join("p5");
    fs::create_dir_all(p5.join("skills/target-skill/scripts")).unwrap();
    fs::copy(&outside_manifest, p5.join("plugin.json")).unwrap();
    fs::write(p5.join("skills/target-skill/SKILL.md"), valid_skill_md).unwrap();
    symlink(
        &outside_script,
        p5.join("skills/target-skill/scripts/run.sh"),
    )
    .unwrap();
    let d5 = discover_skills(&SkillRoots::from_parts(None, None, [p5])).unwrap();
    assert!(d5.skills.is_empty());
    assert!(d5.findings.iter().any(|f| matches!(
        f,
        DiscoveryFinding::InvalidSkill {
            reason: SkillProblem::SymlinkNotAllowed,
            ..
        }
    )));
}
