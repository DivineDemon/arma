//! Trust evaluation for discovered skills.
//!
//! Discovery only indexes metadata. This module decides whether a skill may be
//! activated: pinned full-tree digests, verified signature and `SHA256SUMS`
//! manifests, license allowlists, symlink rejection, and quarantine for
//! executable or permission-claiming content. It never returns grants or
//! credential material.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    path::{Component, Path, PathBuf},
};

use arma_domain::{EvidenceSource, Provenance, Sha256Digest, UtcTimestamp, digest_payload};
use serde::{Deserialize, Serialize};

use crate::skills::{
    DiscoveredSkill, RelativeFileCheck, SafeReadError, SkillDiscovery, SkillPackage, SkillProblem,
    SkillScope, check_relative_file_no_symlink, inspect_skill_tree, read_regular_file_no_symlink,
};

/// Expected full-tree content digest for a named skill.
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
    SymlinkNotAllowed,
    DuplicateName,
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
const MAX_SIGNATURE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SUMS_TARGET_BYTES: u64 = 64 * 1024 * 1024;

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

    let mut duplicate_names: BTreeSet<String> = crate::skills::duplicate_names(discovery)
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut seen_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for skill in &discovery.skills {
        *seen_counts.entry(skill.metadata.name.as_str()).or_insert(0) += 1;
    }
    for (name, count) in seen_counts {
        if count > 1 {
            duplicate_names.insert(name.to_owned());
        }
    }

    for skill in &discovery.skills {
        let mut decision = evaluate_one(skill, policy, observed_at);
        if duplicate_names.contains(&skill.metadata.name) {
            push_unique(&mut decision.reasons, TrustDenial::DuplicateName);
            decision.state = SkillTrustState::Quarantined;
        }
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

    let tree_files = match inspect_content(skill) {
        Ok((findings, files)) => {
            for reason in findings {
                push_unique(&mut reasons, reason);
            }
            Some(files)
        }
        Err(reason) => {
            push_unique(&mut reasons, reason);
            None
        }
    };

    if let Some(package) = &skill.package {
        // Re-read package manifest on disk to defeat post-discovery TOCTOU.
        let manifest_rel = package
            .manifest_path
            .strip_prefix(&package.package_root)
            .ok();
        match manifest_rel.map(|rel| check_relative_file_no_symlink(&package.package_root, rel)) {
            Some(RelativeFileCheck::RealFile(checked)) => {
                match read_regular_file_no_symlink(&checked, MAX_SIGNATURE_BYTES) {
                    Ok(bytes) => {
                        if digest_payload(&bytes) != package.digest {
                            push_unique(&mut reasons, TrustDenial::DigestChangedOnDisk);
                        }
                    }
                    Err(SafeReadError::Symlink) => {
                        push_unique(&mut reasons, TrustDenial::SymlinkNotAllowed);
                    }
                    Err(_) => push_unique(&mut reasons, TrustDenial::DigestChangedOnDisk),
                }
            }
            Some(RelativeFileCheck::Symlink) => {
                push_unique(&mut reasons, TrustDenial::SymlinkNotAllowed);
            }
            _ => push_unique(&mut reasons, TrustDenial::DigestChangedOnDisk),
        }

        match package.license.as_deref() {
            None => push_unique(&mut reasons, TrustDenial::MissingLicense),
            Some(license) if !policy.allowed_licenses.contains(license) => {
                push_unique(&mut reasons, TrustDenial::DisallowedLicense);
            }
            Some(_) => {}
        }
        for denial in verify_package_signatures(package, skill, tree_files.as_ref(), policy) {
            push_unique(&mut reasons, denial);
        }
    }

    match find_pin(skill, policy) {
        PinLookup::Absent if skill.scripts_present => {
            push_unique(&mut reasons, TrustDenial::UnpinnedExecutable)
        }
        PinLookup::Absent => push_unique(&mut reasons, TrustDenial::MissingPin),
        PinLookup::Conflict => push_unique(&mut reasons, TrustDenial::DigestMismatch),
        PinLookup::Pinned(expected) if expected != skill.digest => {
            push_unique(&mut reasons, TrustDenial::DigestMismatch);
        }
        PinLookup::Pinned(_) => {}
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

fn push_unique(reasons: &mut Vec<TrustDenial>, denial: TrustDenial) {
    if !reasons.contains(&denial) {
        reasons.push(denial);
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
                    | TrustDenial::DigestChangedOnDisk
                    | TrustDenial::SymlinkNotAllowed
                    | TrustDenial::DuplicateName
            )
        });
    if quarantine {
        SkillTrustState::Quarantined
    } else {
        SkillTrustState::Denied
    }
}

enum PinLookup {
    Absent,
    Pinned(Sha256Digest),
    Conflict,
}

fn find_pin(skill: &DiscoveredSkill, policy: &SkillTrustPolicy) -> PinLookup {
    let package = skill.package.as_ref().map(|package| package.name.as_str());
    // Prefer exact `(name, Some(pkg))` pins over wildcard `(name, None)` pins
    // and fail closed if conflicting pins exist at the winning specificity tier.
    let mut exact = Vec::new();
    let mut wildcard = Vec::new();
    for pin in &policy.pins {
        if pin.name != skill.metadata.name {
            continue;
        }
        match (&pin.package, package) {
            (Some(expected), Some(actual)) if expected == actual => exact.push(pin.digest),
            (None, _) => wildcard.push(pin.digest),
            _ => {}
        }
    }
    let winning = if !exact.is_empty() { exact } else { wildcard };
    let Some((first, rest)) = winning.split_first() else {
        return PinLookup::Absent;
    };
    if rest.iter().any(|digest| digest != first) {
        PinLookup::Conflict
    } else {
        PinLookup::Pinned(*first)
    }
}

fn verify_package_signatures(
    package: &SkillPackage,
    skill: &DiscoveredSkill,
    skill_files: Option<&BTreeSet<String>>,
    policy: &SkillTrustPolicy,
) -> Vec<TrustDenial> {
    let mut denials = Vec::new();
    let package_pins: Vec<&SignaturePin> = policy
        .signature_pins
        .iter()
        .filter(|pin| pin.package == package.name)
        .collect();

    let mut pinned_rel_paths = BTreeSet::new();
    for pin in &package_pins {
        if let Some(normalized) = normalize_relative_path(&pin.relative_artifact) {
            pinned_rel_paths.insert(normalized);
        }
    }

    // 1. Every signature/checksum candidate present on disk must be a real file
    //    (never a symlink) and must have a matching SignaturePin.
    for candidate in SIGNATURE_CANDIDATES {
        match check_relative_file_no_symlink(&package.package_root, Path::new(candidate)) {
            RelativeFileCheck::Absent => {}
            RelativeFileCheck::Symlink => {
                push_unique(&mut denials, TrustDenial::SymlinkNotAllowed);
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
            }
            RelativeFileCheck::NotRegularFile => {
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
            }
            RelativeFileCheck::RealFile(_) => {
                if let Some(norm) = normalize_relative_path(candidate)
                    && !pinned_rel_paths.contains(&norm)
                {
                    push_unique(&mut denials, TrustDenial::SignatureRequired);
                }
            }
        }
    }

    // 2. Every configured SignaturePin for this package MUST exist on disk (deleting
    //    a pinned SHA256SUMS/signature fails closed!), match its pinned digest, and
    //    for SHA256SUMS manifests, verify every listed file digest + complete coverage.
    for pin in package_pins {
        let Some(norm_artifact) = normalize_relative_path(&pin.relative_artifact) else {
            push_unique(&mut denials, TrustDenial::SignatureMismatch);
            continue;
        };
        let checked_path = match check_relative_file_no_symlink(
            &package.package_root,
            Path::new(&norm_artifact),
        ) {
            RelativeFileCheck::Absent => {
                // Deleting a pinned SHA256SUMS or detached signature MUST fail closed.
                push_unique(&mut denials, TrustDenial::SignatureRequired);
                continue;
            }
            RelativeFileCheck::Symlink => {
                push_unique(&mut denials, TrustDenial::SymlinkNotAllowed);
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
                continue;
            }
            RelativeFileCheck::NotRegularFile => {
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
                continue;
            }
            RelativeFileCheck::RealFile(path) => path,
        };

        let bytes = match read_regular_file_no_symlink(&checked_path, MAX_SIGNATURE_BYTES) {
            Ok(bytes) => bytes,
            Err(SafeReadError::Symlink) => {
                push_unique(&mut denials, TrustDenial::SymlinkNotAllowed);
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
                continue;
            }
            Err(_) => {
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
                continue;
            }
        };

        if digest_payload(&bytes) != pin.digest {
            push_unique(&mut denials, TrustDenial::SignatureMismatch);
            continue;
        }

        let file_name = Path::new(&norm_artifact).file_name();
        if file_name == Some(OsStr::new("SHA256SUMS")) {
            for denial in verify_sha256sums_manifest(package, skill, skill_files, &bytes) {
                push_unique(&mut denials, denial);
            }
        } else {
            // Detached cryptographic signatures (`.sig` / `.asc`) cannot be
            // admitted on plain file-hash equality without signature verification.
            push_unique(&mut denials, TrustDenial::SignatureMismatch);
        }
    }

    denials
}

fn verify_sha256sums_manifest(
    package: &SkillPackage,
    skill: &DiscoveredSkill,
    skill_files: Option<&BTreeSet<String>>,
    manifest_bytes: &[u8],
) -> Vec<TrustDenial> {
    let mut denials = Vec::new();
    let Some(entries) = parse_sha256sums(manifest_bytes) else {
        return vec![TrustDenial::SignatureMismatch];
    };

    for (rel_path, expected_digest) in &entries {
        let checked_path =
            match check_relative_file_no_symlink(&package.package_root, Path::new(rel_path)) {
                RelativeFileCheck::RealFile(path) => path,
                RelativeFileCheck::Symlink => {
                    push_unique(&mut denials, TrustDenial::SymlinkNotAllowed);
                    push_unique(&mut denials, TrustDenial::SignatureMismatch);
                    continue;
                }
                RelativeFileCheck::Absent | RelativeFileCheck::NotRegularFile => {
                    push_unique(&mut denials, TrustDenial::SignatureMismatch);
                    continue;
                }
            };
        let bytes = match read_regular_file_no_symlink(&checked_path, MAX_SUMS_TARGET_BYTES) {
            Ok(bytes) => bytes,
            Err(SafeReadError::Symlink) => {
                push_unique(&mut denials, TrustDenial::SymlinkNotAllowed);
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
                continue;
            }
            Err(_) => {
                push_unique(&mut denials, TrustDenial::SignatureMismatch);
                continue;
            }
        };
        if digest_payload(&bytes) != *expected_digest {
            push_unique(&mut denials, TrustDenial::SignatureMismatch);
        }
    }

    // Coverage check: SHA256SUMS must cover the package manifest and every file in skill_dir.
    let manifest_rel = package
        .manifest_path
        .strip_prefix(&package.package_root)
        .ok()
        .and_then(|p| p.to_str())
        .and_then(normalize_relative_path);
    match manifest_rel {
        Some(rel) if entries.contains_key(&rel) => {}
        _ => push_unique(&mut denials, TrustDenial::SignatureMismatch),
    }

    let skill_prefix = skill
        .skill_dir
        .strip_prefix(&package.package_root)
        .ok()
        .and_then(|p| p.to_str())
        .and_then(normalize_relative_path);
    match (skill_prefix, skill_files) {
        (Some(prefix), Some(files)) if !files.is_empty() => {
            for rel_in_skill in files {
                let full_rel = format!("{prefix}/{rel_in_skill}");
                if !entries.contains_key(&full_rel) {
                    push_unique(&mut denials, TrustDenial::SignatureMismatch);
                }
            }
        }
        _ => push_unique(&mut denials, TrustDenial::SignatureMismatch),
    }

    denials
}

fn parse_sha256sums(bytes: &[u8]) -> Option<BTreeMap<String, Sha256Digest>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut entries = BTreeMap::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.len() < 67 || !line.is_char_boundary(64) {
            return None;
        }
        let (hex_part, rest) = line.split_at(64);
        let digest = parse_hex_sha256(hex_part)?;
        let path_part = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))?;
        let normalized = normalize_relative_path(path_part)?;
        if entries.insert(normalized, digest).is_some() {
            // Reject duplicate path entries in SHA256SUMS.
            return None;
        }
    }
    if entries.is_empty() {
        return None;
    }
    Some(entries)
}

fn parse_hex_sha256(hex: &str) -> Option<Sha256Digest> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(Sha256Digest(out))
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn normalize_relative_path(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') {
        return None;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return None;
    }
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                let s = part.to_str()?;
                if s.is_empty() {
                    return None;
                }
                parts.push(s);
            }
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn inspect_content(
    skill: &DiscoveredSkill,
) -> Result<(Vec<TrustDenial>, BTreeSet<String>), TrustDenial> {
    let snapshot = inspect_skill_tree(&skill.skill_dir).map_err(|err| match err {
        SkillProblem::SymlinkNotAllowed => TrustDenial::SymlinkNotAllowed,
        _ => TrustDenial::UnreadableContent,
    })?;
    if snapshot.tree_digest != skill.digest || snapshot.skill_file_digest != skill.skill_file_digest
    {
        return Err(TrustDenial::DigestChangedOnDisk);
    }

    let skill_md = snapshot
        .files
        .get("SKILL.md")
        .ok_or(TrustDenial::UnreadableContent)?;
    let _ = std::str::from_utf8(skill_md).map_err(|_| TrustDenial::UnreadableContent)?;

    let mut findings = Vec::new();
    let mut file_names = BTreeSet::new();
    for (rel_path, bytes) in &snapshot.files {
        file_names.insert(rel_path.clone());
        let text = String::from_utf8_lossy(bytes);
        let lower = text.to_ascii_lowercase();
        if claims_permissions(&lower) {
            push_unique(&mut findings, TrustDenial::UnsafePermissionClaim);
        }
        if references_credentials(&lower) {
            push_unique(&mut findings, TrustDenial::CredentialReference);
        }
    }
    Ok((findings, file_names))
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

    #[test]
    fn sha256sums_parser_rejects_malformed_duplicate_and_traversal_entries() {
        let hex = "90d714d6be5a971ad7e524959eb7ab2b66554053c5b441097d301bb825db54b7";
        assert!(parse_sha256sums(b"").is_none());
        assert!(parse_sha256sums(b"not-a-valid-line\n").is_none());
        assert!(parse_sha256sums(format!("{hex}  ../escape.txt\n").as_bytes()).is_none());
        assert!(parse_sha256sums(format!("{hex}  /etc/passwd\n").as_bytes()).is_none());
        assert!(
            parse_sha256sums(format!("{hex}  plugin.json\n{hex}  ./plugin.json\n").as_bytes())
                .is_none()
        );
        let parsed = parse_sha256sums(format!("{hex} *./plugin.json\n").as_bytes()).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed.contains_key("plugin.json"));
    }
}
