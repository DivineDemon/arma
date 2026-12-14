//! Skill source discovery for project, global, and local plugin trees.
//!
//! Discovery reads `SKILL.md` frontmatter and plugin JSON manifests only. It
//! never executes skill scripts, shell hooks, or package installers. A script
//! directory may be noted as present; its contents are not loaded as code.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use arma_domain::{Sha256Digest, digest_payload};
use serde::Deserialize;
use thiserror::Error;

/// Where a skill tree was configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SkillScope {
    /// Workspace skill directories under a project checkout.
    Project,
    /// User-level skill directories shared across projects.
    Global,
    /// Plugin or package root that ships a versioned manifest.
    Local,
}

/// One configured skill root. Discovery stays inside this directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSource {
    pub scope: SkillScope,
    pub root: PathBuf,
}

/// Configured roots for one discovery pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillRoots {
    pub sources: Vec<SkillSource>,
}

/// Metadata taken from a skill's YAML frontmatter without loading the body as
/// executable content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillMetadata {
    pub name: String,
    pub description: String,
    pub version: Option<String>,
    pub disable_model_invocation: bool,
    pub extra: BTreeMap<String, String>,
}

/// A skill accepted into the discovery catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSkill {
    pub scope: SkillScope,
    pub source_root: PathBuf,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub directory_id: String,
    pub metadata: SkillMetadata,
    /// SHA-256 of the raw `SKILL.md` bytes.
    pub digest: Sha256Digest,
    pub byte_length: u64,
    /// Plugin package that owns this skill, when discovered under a local root.
    pub package: Option<SkillPackage>,
    /// True when a `scripts/` directory exists. Discovery does not open it.
    pub scripts_present: bool,
}

/// Versioned plugin/package identity from a supported manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillPackage {
    pub package_root: PathBuf,
    pub manifest_path: PathBuf,
    pub name: String,
    pub version: String,
    pub license: Option<String>,
    pub skills_dir: PathBuf,
    pub digest: Sha256Digest,
}

/// Non-fatal discovery problems retained for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryFinding {
    InvalidManifest {
        path: PathBuf,
        reason: ManifestProblem,
    },
    MissingVersion {
        path: PathBuf,
        scope: SkillScope,
    },
    MissingScope {
        path: PathBuf,
    },
    InvalidSkill {
        path: PathBuf,
        reason: SkillProblem,
    },
    DuplicateName {
        name: String,
        locations: Vec<PathBuf>,
    },
    UnsupportedLayout {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestProblem {
    Unreadable,
    InvalidJson,
    MissingName,
    MissingVersion,
    MissingSkillsPath,
    IncompatibleSkillsPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillProblem {
    Unreadable,
    MissingFrontmatter,
    InvalidFrontmatter,
    MissingName,
    MissingDescription,
    NameMismatch,
    EmptyBody,
}

#[derive(Debug, Error)]
pub enum SkillDiscoveryError {
    #[error("skill source root is missing or not a directory: {0}")]
    InvalidRoot(PathBuf),
    #[error("skill discovery failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Result of one discovery pass. Accepted skills never imply trust or grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDiscovery {
    pub skills: Vec<DiscoveredSkill>,
    pub findings: Vec<DiscoveryFinding>,
}

const SKILL_FILE: &str = "SKILL.md";
const SCRIPTS_DIR: &str = "scripts";
const PROJECT_SKILL_DIRS: &[&str] = &[".cursor/skills", ".claude/skills", ".agents/skills"];
const MANIFEST_CANDIDATES: &[&str] = &[
    ".cursor-plugin/plugin.json",
    ".claude-plugin/plugin.json",
    "plugin.json",
];

impl SkillRoots {
    /// Project workspace root plus optional global and local package roots.
    pub fn from_parts(
        project_root: Option<PathBuf>,
        global_roots: impl IntoIterator<Item = PathBuf>,
        local_packages: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        let mut sources = Vec::new();
        if let Some(project) = project_root {
            for relative in PROJECT_SKILL_DIRS {
                let root = project.join(relative);
                if root.is_dir() {
                    sources.push(SkillSource {
                        scope: SkillScope::Project,
                        root,
                    });
                }
            }
        }
        for root in global_roots {
            sources.push(SkillSource {
                scope: SkillScope::Global,
                root,
            });
        }
        for root in local_packages {
            sources.push(SkillSource {
                scope: SkillScope::Local,
                root,
            });
        }
        Self { sources }
    }
}

/// Discover skills under the configured roots without executing skill code.
pub fn discover_skills(roots: &SkillRoots) -> Result<SkillDiscovery, SkillDiscoveryError> {
    let mut skills = Vec::new();
    let mut findings = Vec::new();
    let mut by_name: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();

    for source in &roots.sources {
        if !source.root.is_dir() {
            return Err(SkillDiscoveryError::InvalidRoot(source.root.clone()));
        }
        match source.scope {
            SkillScope::Local => discover_local_package(source, &mut skills, &mut findings)?,
            SkillScope::Project | SkillScope::Global => {
                discover_skill_tree(source, None, &mut skills, &mut findings)?
            }
        }
    }

    for skill in &skills {
        by_name
            .entry(skill.metadata.name.clone())
            .or_default()
            .push(skill.skill_file.clone());
    }
    for (name, locations) in by_name {
        if locations.len() > 1 {
            findings.push(DiscoveryFinding::DuplicateName { name, locations });
        }
    }

    Ok(SkillDiscovery { skills, findings })
}

fn discover_local_package(
    source: &SkillSource,
    skills: &mut Vec<DiscoveredSkill>,
    findings: &mut Vec<DiscoveryFinding>,
) -> Result<(), SkillDiscoveryError> {
    let Some(package) = read_package_manifest(&source.root, findings)? else {
        // A local root without a supported manifest cannot assign package scope.
        findings.push(DiscoveryFinding::MissingScope {
            path: source.root.clone(),
        });
        return Ok(());
    };
    if package.version.trim().is_empty() {
        findings.push(DiscoveryFinding::MissingVersion {
            path: package.manifest_path.clone(),
            scope: SkillScope::Local,
        });
        return Ok(());
    }
    let package_source = SkillSource {
        scope: SkillScope::Local,
        root: package.skills_dir.clone(),
    };
    if !package_source.root.is_dir() {
        findings.push(DiscoveryFinding::InvalidManifest {
            path: package.manifest_path.clone(),
            reason: ManifestProblem::IncompatibleSkillsPath,
        });
        return Ok(());
    }
    discover_skill_tree(&package_source, Some(package), skills, findings)
}

fn discover_skill_tree(
    source: &SkillSource,
    package: Option<SkillPackage>,
    skills: &mut Vec<DiscoveredSkill>,
    findings: &mut Vec<DiscoveryFinding>,
) -> Result<(), SkillDiscoveryError> {
    let entries = fs::read_dir(&source.root)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            findings.push(DiscoveryFinding::UnsupportedLayout { path });
            continue;
        }
        if !file_type.is_dir() {
            if path.file_name().and_then(|name| name.to_str()) == Some(SKILL_FILE) {
                findings.push(DiscoveryFinding::UnsupportedLayout { path });
            }
            continue;
        }
        let directory_id = match entry.file_name().into_string() {
            Ok(name) if is_skill_id(&name) => name,
            _ => {
                findings.push(DiscoveryFinding::UnsupportedLayout { path });
                continue;
            }
        };
        let skill_file = path.join(SKILL_FILE);
        if !skill_file.is_file() {
            findings.push(DiscoveryFinding::UnsupportedLayout { path });
            continue;
        }
        match read_skill(source, &directory_id, &path, &skill_file, package.clone()) {
            Ok(skill) => skills.push(skill),
            Err(reason) => findings.push(DiscoveryFinding::InvalidSkill {
                path: skill_file,
                reason,
            }),
        }
    }
    Ok(())
}

fn read_skill(
    source: &SkillSource,
    directory_id: &str,
    skill_dir: &Path,
    skill_file: &Path,
    package: Option<SkillPackage>,
) -> Result<DiscoveredSkill, SkillProblem> {
    let bytes = fs::read(skill_file).map_err(|_| SkillProblem::Unreadable)?;
    if bytes.is_empty() {
        return Err(SkillProblem::EmptyBody);
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| SkillProblem::InvalidFrontmatter)?;
    let metadata = parse_frontmatter(text)?;
    if metadata.name != directory_id {
        return Err(SkillProblem::NameMismatch);
    }
    let scripts_present = skill_dir.join(SCRIPTS_DIR).is_dir();
    Ok(DiscoveredSkill {
        scope: source.scope,
        source_root: source.root.clone(),
        skill_dir: skill_dir.to_path_buf(),
        skill_file: skill_file.to_path_buf(),
        directory_id: directory_id.to_owned(),
        metadata,
        digest: digest_payload(&bytes),
        byte_length: bytes.len() as u64,
        package,
        scripts_present,
    })
}

fn read_package_manifest(
    root: &Path,
    findings: &mut Vec<DiscoveryFinding>,
) -> Result<Option<SkillPackage>, SkillDiscoveryError> {
    for relative in MANIFEST_CANDIDATES {
        let path = root.join(relative);
        if !path.is_file() {
            continue;
        }
        match parse_manifest(root, &path) {
            Ok(package) => return Ok(Some(package)),
            Err(reason) => findings.push(DiscoveryFinding::InvalidManifest { path, reason }),
        }
    }
    Ok(None)
}

#[derive(Debug, Deserialize)]
struct RawManifest {
    name: Option<String>,
    version: Option<String>,
    license: Option<String>,
    skills: Option<String>,
}

fn parse_manifest(root: &Path, path: &Path) -> Result<SkillPackage, ManifestProblem> {
    let bytes = fs::read(path).map_err(|_| ManifestProblem::Unreadable)?;
    let raw: RawManifest =
        serde_json::from_slice(&bytes).map_err(|_| ManifestProblem::InvalidJson)?;
    let name = raw
        .name
        .filter(|name| is_skill_id(name))
        .ok_or(ManifestProblem::MissingName)?;
    let version = raw
        .version
        .filter(|version| !version.trim().is_empty())
        .ok_or(ManifestProblem::MissingVersion)?;
    let relative = raw.skills.unwrap_or_else(|| "./skills/".into());
    let skills_dir =
        resolve_skills_dir(root, &relative).ok_or(ManifestProblem::MissingSkillsPath)?;
    Ok(SkillPackage {
        package_root: root.to_path_buf(),
        manifest_path: path.to_path_buf(),
        name,
        version,
        license: raw.license.filter(|license| !license.is_empty()),
        skills_dir,
        digest: digest_payload(&bytes),
    })
}

fn resolve_skills_dir(root: &Path, relative: &str) -> Option<PathBuf> {
    let trimmed = relative.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return None;
    }
    let mut resolved = root.to_path_buf();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(part) => resolved.push(part),
            _ => return None,
        }
    }
    Some(resolved)
}

fn parse_frontmatter(text: &str) -> Result<SkillMetadata, SkillProblem> {
    let Some(rest) = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))
    else {
        return Err(SkillProblem::MissingFrontmatter);
    };
    let (block, body) = split_frontmatter(rest).ok_or(SkillProblem::InvalidFrontmatter)?;
    if body.trim().is_empty() {
        return Err(SkillProblem::EmptyBody);
    }
    let mut fields = BTreeMap::new();
    let mut disable_model_invocation = false;
    for line in block.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            return Err(SkillProblem::InvalidFrontmatter);
        };
        let key = key.trim();
        if key.is_empty() || key.contains(' ') {
            return Err(SkillProblem::InvalidFrontmatter);
        }
        let value = unquote(value.trim());
        if key == "disable-model-invocation" {
            disable_model_invocation = matches!(value.as_str(), "true" | "True" | "TRUE");
            continue;
        }
        if fields.insert(key.to_owned(), value).is_some() {
            return Err(SkillProblem::InvalidFrontmatter);
        }
    }
    let name = fields
        .remove("name")
        .filter(|name| is_skill_id(name))
        .ok_or(SkillProblem::MissingName)?;
    let description = fields
        .remove("description")
        .filter(|description| !description.is_empty())
        .ok_or(SkillProblem::MissingDescription)?;
    let version = fields
        .remove("version")
        .filter(|version| !version.is_empty());
    Ok(SkillMetadata {
        name,
        description,
        version,
        disable_model_invocation,
        extra: fields,
    })
}

fn split_frontmatter(rest: &str) -> Option<(&str, &str)> {
    if let Some(index) = rest.find("\n---\n") {
        return Some((&rest[..index], &rest[index + "\n---\n".len()..]));
    }
    if let Some(index) = rest.find("\n---\r\n") {
        return Some((&rest[..index], &rest[index + "\n---\r\n".len()..]));
    }
    if let Some(stripped) = rest.strip_suffix("\n---") {
        return Some((stripped, ""));
    }
    None
}

fn unquote(value: &str) -> String {
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if (bytes[0] == b'"' && bytes[value.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[value.len() - 1] == b'\'')
        {
            return value[1..value.len() - 1].to_owned();
        }
    }
    value.to_owned()
}

fn is_skill_id(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Names that appear more than once after discovery.
pub fn duplicate_names(discovery: &SkillDiscovery) -> BTreeSet<&str> {
    discovery
        .findings
        .iter()
        .filter_map(|finding| match finding {
            DiscoveryFinding::DuplicateName { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_ids_reject_path_punctuation() {
        assert!(is_skill_id("setup-pstack"));
        assert!(!is_skill_id("Setup"));
        assert!(!is_skill_id("../escape"));
        assert!(!is_skill_id("has_underscore"));
    }

    #[test]
    fn frontmatter_requires_name_and_description() {
        let parsed =
            parse_frontmatter("---\nname: demo\ndescription: A demo skill.\n---\n\nBody text.\n")
                .unwrap();
        assert_eq!(parsed.name, "demo");
        assert_eq!(parsed.description, "A demo skill.");
        assert!(parse_frontmatter("---\nname: demo\n---\n\nBody\n").is_err());
    }
}
