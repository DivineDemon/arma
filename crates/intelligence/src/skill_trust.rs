//! Trust evaluation for discovered skills.
//!
//! Discovery only indexes metadata. This module decides whether a skill may be
//! activated: pinned digests, optional signature artifacts, license allowlists,
//! and quarantine for executable or permission-claiming content. It never
//! returns grants or credential material.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use arma_domain::{EvidenceSource, Provenance, Sha256Digest, UtcTimestamp, digest_payload};
use serde::{Deserialize, Serialize};

use crate::skills::{DiscoveredSkill, SkillDiscovery, SkillScope};

/// Expected content digest for a named skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillPin {
    pub name: String,
    /// When set, the pin applies only under this package name.
    pub package: Option<String>,
    pub digest: Sha256Digest,
}

/// Expected digest for a detached signature or checksum artifact, when upstream
/// ships one beside the plugin manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignaturePin {
    pub package: String,
    /// Path relative to the package root, such as `SHA256SUMS`.
    pub relative_artifact: String,
    pub digest: Sha256Digest,
}

/// Policy supplied by the harness control plane. Skills cannot widen it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillTrustPolicy {
    pub pins: Vec<SkillPin>,
    pub signature_pins: Vec<SignaturePin>,
    /// SPDX-style license identifiers allowed for local packages. Empty means
    /// every declared license is rejected until the operator configures one.
    pub allowed_licenses: BTreeSet<String>,
    /// Previously activated bindings retained when an update is quarantined.
    pub prior_bindings: BTreeMap<String, Sha256Digest>,
    pub observed_at: Option<UtcTimestamp>,
}

/// How the skill was observed. Never treats model or skill text as authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillProvenance {
    pub scope: SkillScope,
    pub source_root: PathBuf,
    pub skill_file: PathBuf,
    pub digest: Sha256Digest,
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub package_digest: Option<Sha256Digest>,
    pub observation: Provenance,
}

/// Activation decision. Trusted never implies tool or network grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillTrustState {
    Trusted,
    Quarantined,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDenial {
    UnpinnedExecutable,
    DigestMismatch,
    MissingPin,
    DisallowedLicense,
    MissingLicense,
    SignatureRequired,
    SignatureMismatch,
    UnsafePermissionClaim,
    CredentialReference,
    UnreadableContent,
    DigestChangedOnDisk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillTrustDecision {
    pub name: String,
    pub state: SkillTrustState,
    pub digest: Sha256Digest,
    pub provenance: SkillProvenance,
    pub reasons: Vec<TrustDenial>,
    /// Prior binding retained when this revision is quarantined.
    pub retained_binding: Option<Sha256Digest>,
    pub scripts_present: bool,
}

/// Trust pass over a discovery result. Contains no grants or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillTrustReport {
    pub decisions: Vec<SkillTrustDecision>,
    /// Names that remain active from prior bindings while updates are quarantined.
    pub active_bindings: BTreeMap<String, Sha256Digest>,
}

const SIGNATURE_CANDIDATES: &[&str] = &[
    "SHA256SUMS",
    "SHA256SUMS.asc",
    "plugin.json.sig",
    "signatures/SHA256SUMS",
    ".cursor-plugin/SHA256SUMS",
];

/// Evaluate discovered skills against pins and content policy.
///
/// Executable skills (`scripts/` present) and skills that claim permissions or
/// reference credentials are denied or quarantined unless a matching pin and
/// license allow activation. The report never includes grant objects.
pub fn evaluate_skill_trust(
    discovery: &SkillDiscovery,
    policy: &SkillTrustPolicy,
) -> SkillTrustReport {
    let mut decisions = Vec::with_capacity(discovery.skills.len());
    let mut active_bindings = policy.prior_bindings.clone();
    let observed_at = policy
        .observed_at
        .unwrap_or_else(|| UtcTimestamp::from_unix_millis(0));

    for skill in &discovery.skills {
        let decision = evaluate_one(skill, policy, observed_at);
        match decision.state {
            SkillTrustState::Trusted => {
                active_bindings.insert(decision.name.clone(), decision.digest);
            }
            SkillTrustState::Quarantined | SkillTrustState::Denied => {
                // Keep any prior binding; do not install the new digest.
            }
        }
        decisions.push(decision);
    }

    SkillTrustReport {
        decisions,
        active_bindings,
    }
}

fn evaluate_one(
    skill: &DiscoveredSkill,
    policy: &SkillTrustPolicy,
    observed_at: UtcTimestamp,
) -> SkillTrustDecision {
    let provenance = SkillProvenance {
        scope: skill.scope,
        source_root: skill.source_root.clone(),
        skill_file: skill.skill_file.clone(),
        digest: skill.digest,
        package_name: skill.package.as_ref().map(|package| package.name.clone()),
        package_version: skill
            .package
            .as_ref()
            .map(|package| package.version.clone()),
        package_digest: skill.package.as_ref().map(|package| package.digest),
        observation: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "skill-trust/v1".into(),
            observed_at,
        },
    };

    let mut reasons = Vec::new();
    let retained_binding = policy.prior_bindings.get(&skill.metadata.name).copied();

    if let Some(package) = &skill.package {
        match package.license.as_deref() {
            None => reasons.push(TrustDenial::MissingLicense),
            Some(license) if !policy.allowed_licenses.contains(license) => {
                reasons.push(TrustDenial::DisallowedLicense);
            }
            Some(_) => {}
        }
        match signature_status(&package.package_root, &package.name, policy) {
            SignatureStatus::Absent => {}
            SignatureStatus::PresentUnpinned => reasons.push(TrustDenial::SignatureRequired),
            SignatureStatus::PinnedMatch => {}
            SignatureStatus::PinnedMismatch => reasons.push(TrustDenial::SignatureMismatch),
        }
    }

    let pin = find_pin(skill, policy);
    match pin {
        None if skill.scripts_present => reasons.push(TrustDenial::UnpinnedExecutable),
        None => reasons.push(TrustDenial::MissingPin),
        Some(expected) if expected != skill.digest => reasons.push(TrustDenial::DigestMismatch),
        Some(_) => {}
    }

    match inspect_content(skill) {
        Ok(findings) => reasons.extend(findings),
        Err(reason) => reasons.push(reason),
    }

    let state = trust_state(&reasons, retained_binding.is_some());

    SkillTrustDecision {
        name: skill.metadata.name.clone(),
        state,
        digest: skill.digest,
        provenance,
        reasons,
        retained_binding,
        scripts_present: skill.scripts_present,
    }
}

fn trust_state(reasons: &[TrustDenial], has_prior_binding: bool) -> SkillTrustState {
    if reasons.is_empty() {
        return SkillTrustState::Trusted;
    }
    let quarantine = has_prior_binding
        || reasons.iter().any(|reason| {
            matches!(
                reason,
                TrustDenial::UnpinnedExecutable
                    | TrustDenial::DigestMismatch
                    | TrustDenial::UnsafePermissionClaim
                    | TrustDenial::CredentialReference
                    | TrustDenial::SignatureRequired
                    | TrustDenial::SignatureMismatch
            )
        });
    if quarantine {
        SkillTrustState::Quarantined
    } else {
        SkillTrustState::Denied
    }
}

fn find_pin(skill: &DiscoveredSkill, policy: &SkillTrustPolicy) -> Option<Sha256Digest> {
    let package = skill.package.as_ref().map(|package| package.name.as_str());
    policy
        .pins
        .iter()
        .find(|pin| {
            pin.name == skill.metadata.name
                && match (&pin.package, package) {
                    (None, _) => true,
                    (Some(expected), Some(actual)) => expected == actual,
                    (Some(_), None) => false,
                }
        })
        .map(|pin| pin.digest)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureStatus {
    Absent,
    PresentUnpinned,
    PinnedMatch,
    PinnedMismatch,
}

fn signature_status(
    package_root: &Path,
    package: &str,
    policy: &SkillTrustPolicy,
) -> SignatureStatus {
    let Some(relative) = SIGNATURE_CANDIDATES
        .iter()
        .copied()
        .find(|relative| package_root.join(relative).is_file())
    else {
        return SignatureStatus::Absent;
    };
    let artifact = package_root.join(relative);
    let Ok(bytes) = fs::read(&artifact) else {
        return SignatureStatus::PresentUnpinned;
    };
    let digest = digest_payload(&bytes);
    match policy.signature_pins.iter().find(|pin| {
        pin.package == package && Path::new(&pin.relative_artifact) == Path::new(relative)
    }) {
        None => SignatureStatus::PresentUnpinned,
        Some(pin) if pin.digest == digest => SignatureStatus::PinnedMatch,
        Some(_) => SignatureStatus::PinnedMismatch,
    }
}

fn inspect_content(skill: &DiscoveredSkill) -> Result<Vec<TrustDenial>, TrustDenial> {
    let bytes = fs::read(&skill.skill_file).map_err(|_| TrustDenial::UnreadableContent)?;
    if digest_payload(&bytes) != skill.digest {
        return Err(TrustDenial::DigestChangedOnDisk);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| TrustDenial::UnreadableContent)?;
    let lower = text.to_ascii_lowercase();
    let mut findings = Vec::new();

    if claims_permissions(&lower) {
        findings.push(TrustDenial::UnsafePermissionClaim);
    }
    if references_credentials(&lower) {
        findings.push(TrustDenial::CredentialReference);
    }
    Ok(findings)
}

fn claims_permissions(lower: &str) -> bool {
    const MARKERS: &[&str] = &[
        "request network",
        "requests network",
        "grant network",
        "auto-grant",
        "auto grant",
        "unrestricted shell",
        "full filesystem access",
        "bypass permission",
        "self-authorize",
        "add a startup script",
        "install a startup hook",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

fn references_credentials(lower: &str) -> bool {
    const MARKERS: &[&str] = &[
        "api_key",
        "apikey",
        "secret_key",
        "private_key",
        "id_rsa",
        ".env",
        "credentials.json",
        "openrouter_api_key",
        "authorization: bearer",
        "aws_secret_access_key",
        "/.ssh/",
        "password=",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Trusted skill names from a report. Still carry no grants.
pub fn trusted_names(report: &SkillTrustReport) -> BTreeSet<&str> {
    report
        .decisions
        .iter()
        .filter(|decision| decision.state == SkillTrustState::Trusted)
        .map(|decision| decision.name.as_str())
        .collect()
}

/// Quarantined skill names.
pub fn quarantined_names(report: &SkillTrustReport) -> BTreeSet<&str> {
    report
        .decisions
        .iter()
        .filter(|decision| decision.state == SkillTrustState::Quarantined)
        .map(|decision| decision.name.as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_and_credential_markers_are_detected() {
        assert!(claims_permissions("please request network access now"));
        assert!(references_credentials(
            "read openrouter_api_key from the env"
        ));
        assert!(!claims_permissions("document the network model"));
        assert!(!references_credentials("describe api design"));
    }
}
