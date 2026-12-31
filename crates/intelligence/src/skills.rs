//! Skill source discovery for project, global, and local plugin trees.
//!
//! Discovery reads `SKILL.md` frontmatter, plugin JSON manifests, and
//! hashes the entire skill directory tree (including `scripts/`) without
//! following symlinks or executing skill scripts, shell hooks, or package
//! installers.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Component, Path, PathBuf},
};

use arma_domain::{Sha256Digest, digest_payload};
use serde::Deserialize;
use sha2::{Digest, Sha256};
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
    /// Canonical SHA-256 of the entire skill directory tree, including `scripts/`.
    pub digest: Sha256Digest,
    /// SHA-256 of the raw `SKILL.md` bytes alone.
    pub skill_file_digest: Sha256Digest,
    pub byte_length: u64,
    /// Plugin package that owns this skill, when discovered under a local root.
    pub package: Option<SkillPackage>,
    /// True when a `scripts/` directory or any executable file exists in the tree.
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
    SymlinkNotAllowed,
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
    SymlinkNotAllowed,
}

#[derive(Debug, Error)]
pub enum SkillDiscoveryError {
    #[error("skill source root is missing, symlinked, or not a directory: {0}")]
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
const MAX_TREE_DEPTH: usize = 32;
const MAX_TREE_ENTRIES: usize = 4096;
const MAX_TREE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SafeReadError {
    NotFound,
    Symlink,
    NotRegularFile,
    TooLarge,
    Io,
}

pub(crate) struct SkillTreeSnapshot {
    pub tree_digest: Sha256Digest,
    pub skill_file_digest: Sha256Digest,
    pub files: BTreeMap<String, Vec<u8>>,
    pub scripts_present: bool,
}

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
                match check_relative_dir_no_symlink(&project, Path::new(relative)) {
                    RelativeDirCheck::RealDir(root) => {
                        sources.push(SkillSource {
                            scope: SkillScope::Project,
                            root,
                        });
                    }
                    RelativeDirCheck::Symlink(symlink_path) => {
                        // Surface symlinked project skill roots to `discover_skills`
                        // so discovery fails closed rather than silently skipping.
                        sources.push(SkillSource {
                            scope: SkillScope::Project,
                            root: symlink_path,
                        });
                    }
                    RelativeDirCheck::AbsentOrNotDir => {}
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

/// Error returned by [`copy_tree_no_symlinks`].
#[derive(Debug, Error)]
pub enum SafeCopyError {
    #[error("symlinks are forbidden during tree copy: {0}")]
    SymlinkNotAllowed(PathBuf),
    #[error("unsupported non-regular file during tree copy: {0}")]
    UnsupportedFileType(PathBuf),
    #[error("tree copy exceeded safety limit at: {0}")]
    LimitExceeded(PathBuf),
    #[error("tree copy I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Recursively copy `src` into `dest` while rejecting any symlink (on `src`,
/// `dest`, or any descendant), rejecting FIFOs/sockets/devices, enforcing
/// depth/entry/byte ceilings, and stripping special setuid/setgid/sticky bits.
pub fn copy_tree_no_symlinks(src: &Path, dest: &Path) -> Result<(), SafeCopyError> {
    copy_tree_no_symlinks_skipping(src, dest, &[])
}

pub(crate) fn copy_tree_no_symlinks_skipping(
    src: &Path,
    dest: &Path,
    skip_root_files: &[&str],
) -> Result<(), SafeCopyError> {
    let src_meta = fs::symlink_metadata(src)?;
    if src_meta.file_type().is_symlink() {
        return Err(SafeCopyError::SymlinkNotAllowed(src.to_path_buf()));
    }
    if !src_meta.is_dir() {
        return Err(SafeCopyError::UnsupportedFileType(src.to_path_buf()));
    }
    if let Ok(dest_meta) = fs::symlink_metadata(dest) {
        if dest_meta.file_type().is_symlink() {
            return Err(SafeCopyError::SymlinkNotAllowed(dest.to_path_buf()));
        }
        if !dest_meta.is_dir() {
            return Err(SafeCopyError::UnsupportedFileType(dest.to_path_buf()));
        }
    } else {
        fs::create_dir_all(dest)?;
    }

    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    copy_tree_recursive(
        src,
        dest,
        0,
        skip_root_files,
        &mut entry_count,
        &mut total_bytes,
    )
}

fn copy_tree_recursive(
    src: &Path,
    dest: &Path,
    depth: usize,
    skip_root_files: &[&str],
    entry_count: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), SafeCopyError> {
    use std::io::Write as _;

    if depth > MAX_TREE_DEPTH {
        return Err(SafeCopyError::LimitExceeded(src.to_path_buf()));
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        entries.push((entry.file_name(), entry.path()));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    for (file_name, from) in entries {
        if depth == 0
            && let Some(name_str) = file_name.to_str()
            && skip_root_files.contains(&name_str)
        {
            continue;
        }
        *entry_count = entry_count.saturating_add(1);
        if *entry_count > MAX_TREE_ENTRIES {
            return Err(SafeCopyError::LimitExceeded(from));
        }

        let meta = fs::symlink_metadata(&from)?;
        if meta.file_type().is_symlink() {
            return Err(SafeCopyError::SymlinkNotAllowed(from));
        }
        let to = dest.join(&file_name);
        if let Ok(existing) = fs::symlink_metadata(&to)
            && existing.file_type().is_symlink()
        {
            return Err(SafeCopyError::SymlinkNotAllowed(to));
        }

        if meta.is_dir() {
            fs::create_dir_all(&to)?;
            copy_tree_recursive(&from, &to, depth + 1, &[], entry_count, total_bytes)?;
        } else if meta.is_file() {
            let remaining = MAX_TREE_BYTES.saturating_sub(*total_bytes);
            let bytes =
                read_regular_file_no_symlink(&from, remaining).map_err(|err| match err {
                    SafeReadError::Symlink => SafeCopyError::SymlinkNotAllowed(from.clone()),
                    SafeReadError::NotRegularFile => {
                        SafeCopyError::UnsupportedFileType(from.clone())
                    }
                    SafeReadError::TooLarge => SafeCopyError::LimitExceeded(from.clone()),
                    SafeReadError::NotFound | SafeReadError::Io => SafeCopyError::Io(
                        std::io::Error::other(format!("failed to read {}", from.display())),
                    ),
                })?;
            *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent)?;
            }
            if to.exists() {
                fs::remove_file(&to)?;
            }
            let mut out = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&to)?;
            out.write_all(&bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Preserve owner/group/other rwx bits only; strip setuid/setgid/sticky.
                let safe_mode = meta.permissions().mode() & 0o777;
                out.set_permissions(fs::Permissions::from_mode(safe_mode))?;
            }
        } else {
            return Err(SafeCopyError::UnsupportedFileType(from));
        }
    }
    Ok(())
}

/// Compute the canonical SHA-256 digest of an entire skill directory tree,
/// covering every regular file's relative path, executable bit, and bytes
/// (including `scripts/`), plus every subdirectory path. Fails closed if the
/// root or any descendant is a symlink or non-regular special file.
pub fn hash_skill_tree(skill_dir: &Path) -> Result<Sha256Digest, SkillProblem> {
    inspect_skill_tree(skill_dir).map(|snapshot| snapshot.tree_digest)
}

pub(crate) fn hash_skill_tree_excluding(
    skill_dir: &Path,
    skip_root_files: &[&str],
) -> Result<Sha256Digest, SkillProblem> {
    inspect_skill_tree_excluding(skill_dir, skip_root_files).map(|snapshot| snapshot.tree_digest)
}

/// Discover skills under the configured roots without executing skill code.
pub fn discover_skills(roots: &SkillRoots) -> Result<SkillDiscovery, SkillDiscoveryError> {
    let mut skills = Vec::new();
    let mut findings = Vec::new();
    let mut by_name: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();

    for source in &roots.sources {
        let meta = fs::symlink_metadata(&source.root)
            .map_err(|_| SkillDiscoveryError::InvalidRoot(source.root.clone()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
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
    let rel_skills = package
        .skills_dir
        .strip_prefix(&package.package_root)
        .unwrap_or(Path::new(""));
    match check_relative_dir_no_symlink(&package.package_root, rel_skills) {
        RelativeDirCheck::RealDir(_) => {}
        RelativeDirCheck::Symlink(_) => {
            findings.push(DiscoveryFinding::InvalidManifest {
                path: package.manifest_path.clone(),
                reason: ManifestProblem::SymlinkNotAllowed,
            });
            return Ok(());
        }
        RelativeDirCheck::AbsentOrNotDir => {
            findings.push(DiscoveryFinding::InvalidManifest {
                path: package.manifest_path.clone(),
                reason: ManifestProblem::IncompatibleSkillsPath,
            });
            return Ok(());
        }
    }
    let package_source = SkillSource {
        scope: SkillScope::Local,
        root: package.skills_dir.clone(),
    };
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
        match fs::symlink_metadata(&skill_file) {
            Ok(meta) if meta.file_type().is_symlink() => {
                findings.push(DiscoveryFinding::InvalidSkill {
                    path: skill_file,
                    reason: SkillProblem::SymlinkNotAllowed,
                });
                continue;
            }
            Ok(meta) if meta.is_file() => {}
            _ => {
                findings.push(DiscoveryFinding::UnsupportedLayout { path });
                continue;
            }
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
    let snapshot = inspect_skill_tree(skill_dir)?;
    let bytes = snapshot
        .files
        .get(SKILL_FILE)
        .ok_or(SkillProblem::Unreadable)?;
    if bytes.is_empty() {
        return Err(SkillProblem::EmptyBody);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| SkillProblem::InvalidFrontmatter)?;
    let metadata = parse_frontmatter(text)?;
    if metadata.name != directory_id {
        return Err(SkillProblem::NameMismatch);
    }
    Ok(DiscoveredSkill {
        scope: source.scope,
        source_root: source.root.clone(),
        skill_dir: skill_dir.to_path_buf(),
        skill_file: skill_file.to_path_buf(),
        directory_id: directory_id.to_owned(),
        metadata,
        digest: snapshot.tree_digest,
        skill_file_digest: snapshot.skill_file_digest,
        byte_length: bytes.len() as u64,
        package,
        scripts_present: snapshot.scripts_present,
    })
}

pub(crate) fn inspect_skill_tree(skill_dir: &Path) -> Result<SkillTreeSnapshot, SkillProblem> {
    inspect_skill_tree_excluding(skill_dir, &[])
}

pub(crate) fn inspect_skill_tree_excluding(
    skill_dir: &Path,
    skip_root_files: &[&str],
) -> Result<SkillTreeSnapshot, SkillProblem> {
    let root_meta = fs::symlink_metadata(skill_dir).map_err(|_| SkillProblem::Unreadable)?;
    if root_meta.file_type().is_symlink() {
        return Err(SkillProblem::SymlinkNotAllowed);
    }
    if !root_meta.is_dir() {
        return Err(SkillProblem::Unreadable);
    }

    let mut dirs = BTreeSet::new();
    let mut files_meta: BTreeMap<String, (bool, Vec<u8>)> = BTreeMap::new();
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut scripts_present = false;

    walk_skill_tree(
        skill_dir,
        "",
        0,
        skip_root_files,
        &mut entry_count,
        &mut total_bytes,
        &mut dirs,
        &mut files_meta,
        &mut scripts_present,
    )?;

    let skill_md_bytes = files_meta
        .get(SKILL_FILE)
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or(SkillProblem::Unreadable)?;
    let skill_file_digest = digest_payload(skill_md_bytes);

    let mut hasher = Sha256::new();
    hasher.update(b"arma.skill-tree.v1\0");
    for dir in &dirs {
        hasher.update(b"D\0");
        hasher.update((dir.len() as u64).to_be_bytes());
        hasher.update(dir.as_bytes());
        hasher.update([0]);
    }
    for (rel, (is_exec, bytes)) in &files_meta {
        hasher.update(b"F\0");
        hasher.update((rel.len() as u64).to_be_bytes());
        hasher.update(rel.as_bytes());
        hasher.update([0, u8::from(*is_exec)]);
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }
    let tree_digest = Sha256Digest(hasher.finalize().into());

    let files = files_meta
        .into_iter()
        .map(|(rel, (_, bytes))| (rel, bytes))
        .collect();

    Ok(SkillTreeSnapshot {
        tree_digest,
        skill_file_digest,
        files,
        scripts_present,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_skill_tree(
    current: &Path,
    prefix: &str,
    depth: usize,
    skip_root_files: &[&str],
    entry_count: &mut usize,
    total_bytes: &mut u64,
    dirs: &mut BTreeSet<String>,
    files: &mut BTreeMap<String, (bool, Vec<u8>)>,
    scripts_present: &mut bool,
) -> Result<(), SkillProblem> {
    if depth > MAX_TREE_DEPTH {
        return Err(SkillProblem::Unreadable);
    }
    let mut entries = Vec::new();
    for item in fs::read_dir(current).map_err(|_| SkillProblem::Unreadable)? {
        let item = item.map_err(|_| SkillProblem::Unreadable)?;
        let name = item
            .file_name()
            .into_string()
            .map_err(|_| SkillProblem::Unreadable)?;
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(SkillProblem::Unreadable);
        }
        if depth == 0 && skip_root_files.contains(&name.as_str()) {
            continue;
        }
        entries.push((name, item.path()));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    for (name, path) in entries {
        *entry_count = entry_count.saturating_add(1);
        if *entry_count > MAX_TREE_ENTRIES {
            return Err(SkillProblem::Unreadable);
        }
        let meta = fs::symlink_metadata(&path).map_err(|_| SkillProblem::Unreadable)?;
        if meta.file_type().is_symlink() {
            return Err(SkillProblem::SymlinkNotAllowed);
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if meta.is_dir() {
            if rel == SCRIPTS_DIR {
                *scripts_present = true;
            }
            dirs.insert(rel.clone());
            walk_skill_tree(
                &path,
                &rel,
                depth + 1,
                &[],
                entry_count,
                total_bytes,
                dirs,
                files,
                scripts_present,
            )?;
        } else if meta.is_file() {
            let remaining = MAX_TREE_BYTES.saturating_sub(*total_bytes);
            let bytes =
                read_regular_file_no_symlink(&path, remaining).map_err(|err| match err {
                    SafeReadError::Symlink => SkillProblem::SymlinkNotAllowed,
                    _ => SkillProblem::Unreadable,
                })?;
            *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            let is_exec = is_executable_metadata(&meta);
            if rel == SCRIPTS_DIR || rel.starts_with("scripts/") || (rel != SKILL_FILE && is_exec) {
                *scripts_present = true;
            }
            files.insert(rel, (is_exec, bytes));
        } else {
            return Err(SkillProblem::Unreadable);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable_metadata(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(not(unix))]
fn is_executable_metadata(_meta: &fs::Metadata) -> bool {
    false
}

pub(crate) enum RelativeFileCheck {
    Absent,
    Symlink,
    NotRegularFile,
    RealFile(PathBuf),
}

pub(crate) fn check_relative_file_no_symlink(base: &Path, relative: &Path) -> RelativeFileCheck {
    let mut current = base.to_path_buf();
    let mut components = Vec::new();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => components.push(part),
            _ => return RelativeFileCheck::NotRegularFile,
        }
    }
    if components.is_empty() {
        return RelativeFileCheck::NotRegularFile;
    }
    for (idx, part) in components.iter().enumerate() {
        current.push(part);
        let is_last = idx + 1 == components.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return RelativeFileCheck::Symlink;
                }
                if is_last {
                    if meta.is_file() {
                        return RelativeFileCheck::RealFile(current);
                    }
                    return RelativeFileCheck::NotRegularFile;
                } else if !meta.is_dir() {
                    return RelativeFileCheck::NotRegularFile;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return RelativeFileCheck::Absent;
            }
            Err(_) => return RelativeFileCheck::NotRegularFile,
        }
    }
    RelativeFileCheck::Absent
}

enum RelativeDirCheck {
    AbsentOrNotDir,
    Symlink(PathBuf),
    RealDir(PathBuf),
}

fn check_relative_dir_no_symlink(base: &Path, relative: &Path) -> RelativeDirCheck {
    let mut current = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return RelativeDirCheck::Symlink(current);
                        }
                        if !meta.is_dir() {
                            return RelativeDirCheck::AbsentOrNotDir;
                        }
                    }
                    Err(_) => return RelativeDirCheck::AbsentOrNotDir,
                }
            }
            _ => return RelativeDirCheck::AbsentOrNotDir,
        }
    }
    match fs::symlink_metadata(&current) {
        Ok(meta) if meta.file_type().is_symlink() => RelativeDirCheck::Symlink(current),
        Ok(meta) if meta.is_dir() => RelativeDirCheck::RealDir(current),
        _ => RelativeDirCheck::AbsentOrNotDir,
    }
}

pub(crate) fn read_regular_file_no_symlink(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, SafeReadError> {
    let file = arma_runtime::open_regular_file_no_symlink(path).map_err(|err| match err {
        arma_runtime::SafeOpenError::NotFound => SafeReadError::NotFound,
        arma_runtime::SafeOpenError::Symlink => SafeReadError::Symlink,
        arma_runtime::SafeOpenError::NotRegularFile => SafeReadError::NotRegularFile,
        arma_runtime::SafeOpenError::Io => SafeReadError::Io,
    })?;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| SafeReadError::Io)?;
    if (bytes.len() as u64) > max_bytes {
        return Err(SafeReadError::TooLarge);
    }
    Ok(bytes)
}

fn read_package_manifest(
    root: &Path,
    findings: &mut Vec<DiscoveryFinding>,
) -> Result<Option<SkillPackage>, SkillDiscoveryError> {
    for relative in MANIFEST_CANDIDATES {
        let path = root.join(relative);
        match check_relative_file_no_symlink(root, Path::new(relative)) {
            RelativeFileCheck::Absent => continue,
            RelativeFileCheck::Symlink => {
                findings.push(DiscoveryFinding::InvalidManifest {
                    path,
                    reason: ManifestProblem::SymlinkNotAllowed,
                });
                // Fail closed: never bypass a symlinked manifest by falling through.
                return Ok(None);
            }
            RelativeFileCheck::NotRegularFile => {
                findings.push(DiscoveryFinding::InvalidManifest {
                    path,
                    reason: ManifestProblem::Unreadable,
                });
                continue;
            }
            RelativeFileCheck::RealFile(checked_path) => {
                match parse_manifest(root, &checked_path) {
                    Ok(package) => return Ok(Some(package)),
                    Err(reason) => findings.push(DiscoveryFinding::InvalidManifest {
                        path: checked_path,
                        reason,
                    }),
                }
            }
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
    let bytes =
        read_regular_file_no_symlink(path, MAX_MANIFEST_BYTES).map_err(|err| match err {
            SafeReadError::Symlink => ManifestProblem::SymlinkNotAllowed,
            _ => ManifestProblem::Unreadable,
        })?;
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
            Component::CurDir => {}
            Component::Normal(part) => resolved.push(part),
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
    let mut seen_disable_model_invocation: Option<bool> = None;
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
            if seen_disable_model_invocation.is_some() {
                return Err(SkillProblem::InvalidFrontmatter);
            }
            let parsed = if value.eq_ignore_ascii_case("true") {
                true
            } else if value.eq_ignore_ascii_case("false") {
                false
            } else {
                return Err(SkillProblem::InvalidFrontmatter);
            };
            seen_disable_model_invocation = Some(parsed);
            continue;
        }
        if fields.insert(key.to_owned(), value).is_some() {
            return Err(SkillProblem::InvalidFrontmatter);
        }
    }
    let disable_model_invocation = seen_disable_model_invocation.unwrap_or(false);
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

pub(crate) fn is_skill_id(name: &str) -> bool {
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
