//! Read-only inventory of a Git worktree for the project control plane.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    os::unix::ffi::OsStrExt,
};

use arma_domain::{Project, SchemaVersion, Sha256Digest, digest_payload};
use serde::{Deserialize, Serialize};

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryManifest {
    pub schema_version: SchemaVersion,
    pub project: Project,
    pub revision: Option<String>,
    pub dirty: bool,
    pub worktree_fingerprint: Sha256Digest,
    pub files: BTreeMap<PathBuf, Sha256Digest>,
    pub languages: BTreeSet<String>,
    /// Dependency declaration and lock files, keyed by package ecosystem.
    pub dependency_files: BTreeMap<String, Vec<PathBuf>>,
    /// Candidate commands inferred from root manifests. These are data only.
    pub commands: BTreeSet<Vec<String>>,
    /// Tracked or untracked symlinks. Recorded as paths only; link targets
    /// are never followed or hashed.
    pub symlinks: BTreeSet<PathBuf>,
    /// Submodule gitlinks, keyed by path and valued by the pinned commit.
    pub submodules: BTreeMap<PathBuf, String>,
    /// Protected or excluded files (e.g. `.env`, `.pem`, `.db`). Recorded as
    /// paths only; their contents are never opened or hashed.
    #[serde(default)]
    pub excluded_files: BTreeSet<PathBuf>,
}

impl Repository<'_> {
    /// The owner must serialize worktree changes during capture, as for snapshot().
    pub fn onboard(
        &self,
        project: &Project,
        policy: &PermissionPolicy,
        subject: Subject,
        cancellation: &Cancellation,
    ) -> Result<RepositoryManifest, GitError> {
        self.onboard_with_limits(self.limits, project, policy, subject, cancellation)
    }

    /// The owner must serialize worktree changes during capture, as for snapshot().
    pub fn onboard_with_limits(
        &self,
        limits: GitLimits,
        project: &Project,
        policy: &PermissionPolicy,
        subject: Subject,
        cancellation: &Cancellation,
    ) -> Result<RepositoryManifest, GitError> {
        if project.id != subject.project_id {
            return Err(GitError::WrongRoot);
        }
        let baseline = self.snapshot_with_limits(
            limits,
            Cleanliness::PreserveDirty,
            policy,
            subject,
            cancellation,
        )?;
        let (paths, _) = self.command(
            [
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
            ],
            cancellation,
            &limits,
        )?;
        let index = self.check_index(cancellation, &limits)?;
        // Symlinks and submodule gitlinks are recorded without opening
        // or following them.
        let index_entries = parse_index(&index)?;
        let mut manifest = RepositoryManifest {
            schema_version: SchemaVersion::V1,
            project: project.clone(),
            revision: baseline.head.clone(),
            dirty: !baseline.is_clean(),
            worktree_fingerprint: baseline.fingerprint,
            files: BTreeMap::new(),
            languages: BTreeSet::new(),
            dependency_files: BTreeMap::new(),
            commands: BTreeSet::new(),
            symlinks: BTreeSet::new(),
            submodules: BTreeMap::new(),
            excluded_files: BTreeSet::new(),
        };
        let mut remaining = 128 * 1024 * 1024;
        let paths: BTreeSet<_> = paths
            .split(|byte| *byte == 0)
            .filter(|path| !path.is_empty())
            .collect();
        for bytes in paths {
            let path = Path::new(OsStr::from_bytes(bytes));
            // Preserve the JSON inventory's path identity.
            path.to_str().ok_or(GitError::Output)?;
            ensure_repo_relative(path)?;
            if let Some(entry) = index_entries.get(path) {
                match entry {
                    IndexEntry::Symlink => {
                        manifest.symlinks.insert(path.to_path_buf());
                        continue;
                    }
                    IndexEntry::Submodule(commit) => {
                        manifest
                            .submodules
                            .insert(path.to_path_buf(), commit.clone());
                        continue;
                    }
                    IndexEntry::File => {}
                }
            } else if path_is_symlink(self.root, path) {
                manifest.symlinks.insert(path.to_path_buf());
                continue;
            }
            let file = match self.root.open_read(path, policy, subject) {
                Ok(file) => file,
                Err(PathError::Excluded) => {
                    manifest.excluded_files.insert(path.to_path_buf());
                    continue;
                }
                Err(PathError::Io(error)) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let mut content = Vec::new();
            file.take(remaining + 1).read_to_end(&mut content)?;
            remaining = remaining
                .checked_sub(content.len() as u64)
                .ok_or(GitError::TooLarge)?;
            manifest
                .files
                .insert(path.to_path_buf(), digest_payload(&content));
            manifest.classify(path);
        }
        if self.snapshot_with_limits(
            limits,
            Cleanliness::PreserveDirty,
            policy,
            subject,
            cancellation,
        )? != baseline
        {
            return Err(GitError::ChangedDuringCapture);
        }
        Ok(manifest)
    }
}

impl RepositoryManifest {
    fn classify(&mut self, path: &Path) {
        let language = match path.extension().and_then(OsStr::to_str) {
            Some("rs") => "Rust",
            Some("py") => "Python",
            Some("js" | "jsx" | "mjs" | "cjs") => "JavaScript",
            Some("ts" | "tsx") => "TypeScript",
            Some("go") => "Go",
            Some("java") => "Java",
            Some("c" | "h") => "C",
            Some("cpp" | "hpp" | "cc") => "C++",
            Some("rb") => "Ruby",
            _ => "",
        };
        if !language.is_empty() {
            self.languages.insert(language.into());
        }
        let (ecosystem, commands): (&str, &[&[&str]]) =
            match path.file_name().and_then(OsStr::to_str) {
                Some("Cargo.toml") => ("Cargo", &[&["cargo", "build"], &["cargo", "test"]]),
                Some("Cargo.lock") => ("Cargo", &[]),
                Some("package.json") => ("JavaScript", &[]),
                Some("package-lock.json" | "pnpm-lock.yaml" | "yarn.lock") => ("JavaScript", &[]),
                Some("pyproject.toml" | "requirements.txt" | "uv.lock") => ("Python", &[]),
                Some("go.mod") => ("Go", &[&["go", "test", "./..."]]),
                Some("go.sum") => ("Go", &[]),
                Some("pom.xml") => ("Maven", &[&["mvn", "test"]]),
                Some("Gemfile" | "Gemfile.lock") => ("Ruby", &[]),
                _ => return,
            };
        self.dependency_files
            .entry(ecosystem.into())
            .or_default()
            .push(path.into());
        if path.components().count() == 1 {
            self.commands.extend(
                commands
                    .iter()
                    .map(|args| args.iter().map(|arg| (*arg).into()).collect()),
            );
        }
    }
}
