//! P11.03 skill trust: pins, quarantine, and no auto-grants or credential leaks.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use arma_domain::{UtcTimestamp, digest_payload};
use arma_intelligence::{
    SignaturePin, SkillPin, SkillRoots, SkillTrustPolicy, SkillTrustState, TrustDenial,
    discover_skills, evaluate_skill_trust, quarantined_names, trusted_names,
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
    let clean_skill = root.join("clean-plugin/skills/clean-skill/SKILL.md");
    let prior = digest_file(&clean_skill);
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
