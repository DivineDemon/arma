//! Project-relative file access on Linux and macOS.
//!
//! The control plane selects the project directory and supplies current grants
//! and lease state. The workspace owner must serialize namespace mutations
//! by other actors. Process containment and atomic replacement are separate
//! runtime boundaries.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::{Component, Path, PathBuf},
};

use arma_domain::ProjectId;
use rustix::{
    fs::{self as unix, AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};
use thiserror::Error;

use crate::permissions::{Denial, Effect, PermissionPolicy, Subject};

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

#[derive(Debug, Error)]
pub enum PathError {
    #[error("expected a nonempty project-relative path without traversal")]
    InvalidPath,
    #[error("no Git working tree found")]
    NoProject,
    #[error("path crosses a Git repository boundary")]
    RepositoryBoundary,
    #[error("path is protected")]
    Excluded,
    #[error("path is a symlink, mount crossing, or alias outside its expected location")]
    Unconfined,
    #[error("target must be a singly linked regular file")]
    InvalidFile,
    #[error("project root has moved or been replaced")]
    RootChanged,
    #[error("this host cannot enforce confined path resolution")]
    Unsupported,
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error("project file operation failed: {0}")]
    Io(#[from] io::Error),
}

pub mod edits;

pub struct ProjectRoot {
    project_id: ProjectId,
    path: PathBuf,
    directory: OwnedFd,
    excluded: Vec<PathBuf>,
    excluded_folded: Vec<Vec<Vec<u8>>>,
    worker: Option<WorkerEnvironment>,
}

struct WorkerEnvironment {
    owner: Subject,
    home: PathBuf,
    temporary: PathBuf,
}

impl ProjectRoot {
    /// Find the nearest working-tree root from a trusted starting directory.
    /// Custom exclusions are anchored to that root and cover descendants.
    pub fn discover(
        project_id: ProjectId,
        start: &Path,
        excluded: Vec<PathBuf>,
    ) -> Result<Self, PathError> {
        let excluded: Vec<PathBuf> = excluded
            .iter()
            .map(|path| relative(path))
            .collect::<Result<_, _>>()?;
        let excluded_folded = excluded
            .iter()
            .map(|rel| fold_path_components(rel))
            .collect();
        let start = fs::canonicalize(start)?;
        for path in start.ancestors() {
            let directory = platform::open_directory(path)?;
            if is_bare(&directory)? {
                return Err(PathError::RepositoryBoundary);
            }
            if let Some(marker) = entry(&directory, OsStr::new(".git"))? {
                if !matches!(
                    file_type(&marker),
                    FileType::Directory | FileType::RegularFile
                ) {
                    return Err(PathError::RepositoryBoundary);
                }
                platform::verify_support(&directory)?;
                let path = platform::descriptor_path(&directory)?;
                return Ok(Self {
                    project_id,
                    path,
                    directory,
                    excluded,
                    excluded_folded,
                    worker: None,
                });
            }
        }
        Err(PathError::NoProject)
    }

    pub(crate) fn worker_checkout(
        &self,
        checkout: &Path,
        owner: Subject,
        home: PathBuf,
        temporary: PathBuf,
    ) -> Result<Self, PathError> {
        self.check_subject_root(owner)?;
        let mut root = Self::discover(self.project_id, checkout, self.excluded.clone())?;
        if root.path != checkout {
            return Err(PathError::RepositoryBoundary);
        }
        root.worker = Some(WorkerEnvironment {
            owner,
            home,
            temporary,
        });
        Ok(root)
    }

    pub(crate) fn worker_environment(&self) -> Option<[(&'static str, &OsStr); 2]> {
        let worker = self.worker.as_ref()?;
        Some([
            ("HOME", worker.home.as_os_str()),
            ("TMPDIR", worker.temporary.as_os_str()),
        ])
    }

    pub(crate) fn worker_slot_dirs(&self) -> Option<(&Path, &Path)> {
        let worker = self.worker.as_ref()?;
        Some((worker.home.as_path(), worker.temporary.as_path()))
    }

    pub(crate) fn excluded_absolute_paths(&self) -> Vec<PathBuf> {
        self.excluded
            .iter()
            .map(|rel| self.path.join(rel))
            .collect()
    }

    /// Confirm `dir` is either the project root itself or a confined,
    /// non-excluded, same-mount subdirectory without nested Git repositories.
    pub(crate) fn check_working_directory(&self, dir: &Path) -> Result<(), PathError> {
        if dir == self.path {
            return self.verify_root();
        }
        let sub = dir
            .strip_prefix(&self.path)
            .map_err(|_| PathError::InvalidPath)?;
        let rel = relative(sub)?;
        self.check_exclusions(&rel)?;
        self.check_directory_path(&rel)?;
        Ok(())
    }

    /// Resolve an authorized project-relative file or directory for sandbox
    /// confinement. Returns `(canonical_absolute_path, is_directory)`.
    ///
    /// The explicitly empty relative path is the sanctioned root marker: it
    /// resolves to the project root directory itself and is authorized against
    /// the absolute root path. (The bare [`relative`] helper intentionally
    /// rejects empty/`.` paths, so callers must pass the empty marker only when
    /// they explicitly request root scope; an empty scope *vector* still means
    /// no project access.)
    pub(crate) fn resolve_sandbox_scope_entry(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<(PathBuf, bool), PathError> {
        if path.as_os_str().is_empty() {
            self.verify_root()?;
            self.authorize(Path::new(""), policy, subject, |p| Effect::Read(p))?;
            return Ok((self.path.clone(), true));
        }
        let rel = relative(path)?;
        self.authorize(&rel, policy, subject, |p| Effect::Read(p))?;
        let parent = self.check_parents(&rel)?;
        let name = file_name(&rel)?;
        let expected =
            entry(&parent, name)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        match file_type(&expected) {
            FileType::RegularFile => {
                self.open_read(&rel, policy, subject)?;
                Ok((self.path.join(rel), false))
            }
            FileType::Directory => {
                self.check_directory_path(&rel)?;
                Ok((self.path.join(rel), true))
            }
            FileType::Symlink => Err(PathError::Unconfined),
            _ => Err(PathError::InvalidFile),
        }
    }

    /// Walk a confined project-relative directory without following symlinks
    /// and collect every protected or excluded file/directory inside it so the
    /// sandbox can deny/mask those entries. Fails closed if a nested `.git`
    /// repository or bare repository boundary is encountered.
    pub(crate) fn collect_masked_entries_in_dir(
        &self,
        dir_rel: &Path,
    ) -> Result<Vec<(PathBuf, bool)>, PathError> {
        let rel = relative(dir_rel)?;
        self.check_exclusions(&rel)?;
        let root_fd = self.check_directory_path(&rel)?;
        self.collect_masked_entries_walk(rel, root_fd, false)
    }

    /// Walk the project root itself without following symlinks and collect
    /// top-level `.git`/`.arma` entries plus every protected or excluded
    /// file/directory anywhere in the workspace so a native-agent sandbox can
    /// mask them while still failing closed on nested `.git` repositories or
    /// protected symlinks.
    pub(crate) fn collect_masked_entries_in_root(&self) -> Result<Vec<(PathBuf, bool)>, PathError> {
        self.verify_root()?;
        let root_fd =
            platform::open_confined(&self.directory, Path::new("."), DIRECTORY, Mode::empty())?;
        self.collect_masked_entries_walk(PathBuf::new(), root_fd, true)
    }

    fn collect_masked_entries_walk(
        &self,
        start_rel: PathBuf,
        start_fd: OwnedFd,
        mask_top_level_vcs: bool,
    ) -> Result<Vec<(PathBuf, bool)>, PathError> {
        const MAX_SCAN_DEPTH: usize = 64;
        const MAX_SCAN_ENTRIES: usize = 65_536;

        let mut masked = Vec::new();
        let mut hardlink_counts: std::collections::HashMap<(u64, u64), (u64, usize)> =
            std::collections::HashMap::new();
        let mut visited = 0usize;
        let mut stack: Vec<(PathBuf, OwnedFd, usize)> = vec![(start_rel, start_fd, 0)];

        while let Some((cur_rel, cur_fd, depth)) = stack.pop() {
            if depth > MAX_SCAN_DEPTH {
                return Err(PathError::Unconfined);
            }
            let dir_iter = unix::Dir::read_from(&cur_fd).map_err(os_error)?;
            for item in dir_iter {
                let item = item.map_err(os_error)?;
                let name_bytes = item.file_name().to_bytes();
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                visited = visited.saturating_add(1);
                if visited > MAX_SCAN_ENTRIES {
                    return Err(PathError::Unconfined);
                }
                let name = OsStr::from_bytes(name_bytes);
                let Some(stat) = entry(&cur_fd, name)? else {
                    continue;
                };
                let entry_rel = if cur_rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    cur_rel.join(name)
                };
                let kind = file_type(&stat);
                if name == OsStr::new(".git") {
                    if mask_top_level_vcs && depth == 0 {
                        if kind == FileType::Symlink {
                            return Err(PathError::Unconfined);
                        }
                        masked.push((self.path.join(&entry_rel), kind == FileType::Directory));
                        continue;
                    }
                    return Err(PathError::RepositoryBoundary);
                }
                let is_top_level_arma =
                    mask_top_level_vcs && depth == 0 && name == OsStr::new(".arma");
                let is_protected = is_top_level_arma
                    || protected_name(name)
                    || self.is_excluded_prefix(&entry_rel);
                if is_protected {
                    if kind == FileType::Symlink {
                        return Err(PathError::Unconfined);
                    }
                    if kind == FileType::RegularFile && stat.st_nlink != 1 {
                        return Err(PathError::InvalidFile);
                    }
                    masked.push((self.path.join(&entry_rel), kind == FileType::Directory));
                    continue;
                }
                // Track non-protected regular files with multiple links so
                // legitimate intra-scope hardlinks (e.g. Cargo `target/` outputs)
                // succeed while any link escaping the scanned scope fails closed.
                if kind == FileType::RegularFile && stat.st_nlink != 1 {
                    #[allow(clippy::unnecessary_cast)]
                    let key = (stat.st_dev as u64, stat.st_ino as u64);
                    #[allow(clippy::unnecessary_cast)]
                    let entry = hardlink_counts
                        .entry(key)
                        .or_insert((stat.st_nlink as u64, 0));
                    entry.1 = entry.1.saturating_add(1);
                }
                if kind == FileType::Directory {
                    let child_fd = platform::open_confined(
                        &self.directory,
                        &entry_rel,
                        DIRECTORY,
                        Mode::empty(),
                    )?;
                    self.check_location(&child_fd, &entry_rel)?;
                    if entry(&child_fd, OsStr::new(".git"))?.is_some() || is_bare(&child_fd)? {
                        return Err(PathError::RepositoryBoundary);
                    }
                    stack.push((entry_rel, child_fd, depth + 1));
                }
            }
        }
        for (expected_nlink, seen_count) in hardlink_counts.into_values() {
            if seen_count as u64 != expected_nlink {
                return Err(PathError::InvalidFile);
            }
        }
        masked.sort();
        masked.dedup();
        Ok(masked)
    }

    fn check_subject(&self, subject: Subject) -> Result<(), PathError> {
        if subject.project_id != self.project_id
            || self
                .worker
                .as_ref()
                .is_some_and(|worker| worker.owner != subject)
        {
            return Err(Denial::SubjectMismatch.into());
        }
        Ok(())
    }

    pub(crate) fn check_subject_root(&self, subject: Subject) -> Result<(), PathError> {
        self.check_subject(subject)?;
        self.verify_root()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create missing project-relative directories using checked parent handles.
    pub fn create_directories(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<(), PathError> {
        let target = relative(path)?;
        self.check_subject(subject)?;
        self.check_exclusions(&target)?;
        let mut prefix = PathBuf::new();
        for component in target.components() {
            prefix.push(component);
            self.authorize(&prefix, policy, subject, |path| Effect::Write(path))?;
            let parent = self.check_parents(&prefix)?;
            let name = file_name(&prefix)?;
            let created_here = if entry(&parent, name)?.is_none() {
                match unix::mkdirat(&parent, name, Mode::RWXU) {
                    Ok(()) => true,
                    Err(Errno::EXIST) => false,
                    Err(error) => return Err(os_error(error)),
                }
            } else {
                false
            };
            if let Err(err) = self.check_directory_path(&prefix) {
                if created_here {
                    let _ = unix::unlinkat(&parent, name, AtFlags::REMOVEDIR);
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub(crate) fn read_directory(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<unix::Dir, PathError> {
        if !path.as_os_str().is_empty() {
            let path = relative(path)?;
            self.authorize(&path, policy, subject, |path| Effect::Read(path))?;
            let directory = self.check_directory_path(&path)?;
            return unix::Dir::new(directory).map_err(os_error);
        }
        self.authorize(path, policy, subject, |path| Effect::Read(path))?;
        self.verify_root()?;
        unix::Dir::read_from(&self.directory).map_err(os_error)
    }

    pub(crate) fn read_ignore(
        &self,
        directory: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<Option<File>, PathError> {
        self.check_subject(subject)?;
        let parent = self.check_directory_path(directory)?;
        match entry(&parent, OsStr::new(".gitignore"))? {
            None => Ok(None),
            Some(marker) if file_type(&marker) != FileType::RegularFile => Ok(None),
            Some(_) => self
                .open_read(&directory.join(".gitignore"), policy, subject)
                .map(Some),
        }
    }

    /// Resolve the on-disk type of `name` inside the project directory
    /// identified by `dir_rel`, without following symlinks. Used when a
    /// directory entry's type is unknown (DT_UNKNOWN). Returns
    /// `FileType::Unknown` when the entry does not exist.
    pub(crate) fn resolve_entry_type(
        &self,
        dir_rel: &Path,
        name: &OsStr,
    ) -> Result<FileType, PathError> {
        let dir_fd = self.check_directory_path(dir_rel)?;
        match entry(&dir_fd, name)? {
            Some(stat) => Ok(file_type(&stat)),
            None => Ok(FileType::Unknown),
        }
    }

    /// Open an authorized regular file for reading without following links.
    pub fn open_read(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<File, PathError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Read(path))?;
        let parent = self.check_parents(&path)?;
        let name = file_name(&path)?;
        let expected =
            entry(&parent, name)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        regular(&expected)?;

        let fd = platform::open_confined(
            &self.directory,
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
            Mode::empty(),
        )?;
        let actual = unix::fstat(&fd).map_err(os_error)?;
        regular(&actual)?;
        if !same_file(&expected, &actual) {
            return Err(PathError::Unconfined);
        }
        self.check_location(&fd, &path)?;
        self.verify_root()?;
        Ok(File::from(fd))
    }

    /// Create a private, empty file exclusively. Content writes and atomic
    /// replacement use the same confinement checks at their effect boundary.
    pub fn create_empty_file(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<(), PathError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Write(path))?;
        let parent = self.check_parents(&path)?;
        let name = file_name(&path)?;
        if let Some(target) = entry(&parent, name)? {
            regular(&target)?;
            return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
        }
        if let Some(parent_path) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
            self.check_location(&parent, parent_path)?;
        }
        self.verify_root()?;
        let file = platform::open_confined(
            &self.directory,
            &path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        self.verify_created_file(&file, &parent, &path, name)
    }

    fn verify_created_file(
        &self,
        file: &OwnedFd,
        parent: &OwnedFd,
        expected: &Path,
        name: &OsStr,
    ) -> Result<(), PathError> {
        let checked = (|| -> Result<(), PathError> {
            let actual = unix::fstat(file).map_err(os_error)?;
            regular(&actual)?;
            self.check_location(file, expected)?;
            self.verify_root()?;
            Ok(())
        })();
        if let Err(err) = checked {
            if let (Ok(created_stat), Ok(Some(parent_entry))) =
                (unix::fstat(file), entry(parent, name))
                && same_file(&created_stat, &parent_entry)
            {
                let _ = unix::unlinkat(parent, name, AtFlags::empty());
            }
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn authorize_read(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<(), PathError> {
        self.authorize(path, policy, subject, |p| Effect::Read(p))
    }

    pub(crate) fn is_excluded_or_protected(&self, path: &Path) -> bool {
        self.check_exclusions(path).is_err()
    }

    fn authorize(
        &self,
        path: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
        effect: for<'a> fn(&'a Path) -> Effect<'a>,
    ) -> Result<(), PathError> {
        self.check_subject(subject)?;
        self.check_exclusions(path)?;
        policy.authorize(subject, &[effect(&self.path.join(path))])?;
        Ok(())
    }

    fn verify_root(&self) -> Result<(), PathError> {
        let current = platform::open_directory(&self.path).map_err(|_| PathError::RootChanged)?;
        if !same_file(
            &unix::fstat(&current).map_err(os_error)?,
            &unix::fstat(&self.directory).map_err(os_error)?,
        ) {
            return Err(PathError::RootChanged);
        }
        Ok(())
    }

    fn check_parents(&self, path: &Path) -> Result<OwnedFd, PathError> {
        self.check_directory_path(path.parent().ok_or(PathError::InvalidPath)?)
    }

    pub(crate) fn check_directory_path(&self, parent: &Path) -> Result<OwnedFd, PathError> {
        self.verify_root()?;
        let mut directory = self.directory.try_clone()?;
        let mut prefix = PathBuf::new();
        for component in parent.components() {
            prefix.push(component);
            directory =
                platform::open_confined(&self.directory, &prefix, DIRECTORY, Mode::empty())?;
            self.check_location(&directory, &prefix)?;
            if entry(&directory, OsStr::new(".git"))?.is_some() || is_bare(&directory)? {
                return Err(PathError::RepositoryBoundary);
            }
        }
        Ok(directory)
    }

    fn check_location(&self, fd: &OwnedFd, expected: &Path) -> Result<(), PathError> {
        let actual = platform::descriptor_path(fd)?;
        let relative = actual
            .strip_prefix(&self.path)
            .map_err(|_| PathError::Unconfined)?;
        self.check_exclusions(relative)?;
        if relative != expected || !platform::same_mount(&self.directory, fd)? {
            return Err(PathError::Unconfined);
        }
        Ok(())
    }

    pub(crate) fn check_result_path(&self, path: &Path) -> Result<(), PathError> {
        let normalized = relative(path)?;
        if normalized.as_os_str() != path.as_os_str() {
            return Err(PathError::InvalidPath);
        }
        self.check_exclusions(&normalized)
    }

    fn check_exclusions(&self, path: &Path) -> Result<(), PathError> {
        if path
            .components()
            .any(|part| protected_name(part.as_os_str()))
            || self.is_excluded_prefix(path)
        {
            return Err(PathError::Excluded);
        }
        Ok(())
    }

    fn is_excluded_prefix(&self, path: &Path) -> bool {
        if self.excluded_folded.is_empty() {
            return false;
        }
        let folded = fold_path_components(path);
        self.excluded_folded
            .iter()
            .any(|prefix| folded.len() >= prefix.len() && folded[..prefix.len()] == prefix[..])
    }

    pub(crate) fn has_excluded_descendant(&self, path: &Path) -> bool {
        if self.excluded_folded.is_empty() {
            return false;
        }
        let folded = fold_path_components(path);
        self.excluded_folded
            .iter()
            .any(|prefix| prefix.len() > folded.len() && prefix[..folded.len()] == folded[..])
    }
}

pub(crate) fn relative(path: &Path) -> Result<PathBuf, PathError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) if !name.as_encoded_bytes().contains(&0) => {
                normalized.push(name)
            }
            Component::CurDir => {}
            _ => return Err(PathError::InvalidPath),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(PathError::InvalidPath);
    }
    Ok(normalized)
}

fn file_name(path: &Path) -> Result<&OsStr, PathError> {
    path.file_name().ok_or(PathError::InvalidPath)
}

fn fold_str_nfc_lower(text: &str, out: &mut Vec<u8>) {
    if text.is_ascii() {
        out.extend(text.bytes().map(|b| b.to_ascii_lowercase()));
        return;
    }
    let nfc = icu_normalizer::ComposingNormalizerBorrowed::new_nfc();
    let casemap = icu_casemap::CaseMapperBorrowed::new();
    let composed = nfc.normalize(text);
    let folded = casemap.fold_string(&composed);
    let final_nfc = nfc.normalize(&folded);
    out.extend_from_slice(final_nfc.as_bytes());
}

pub(super) fn fold_component(name: &OsStr) -> Vec<u8> {
    let bytes = name.as_encoded_bytes();
    if let Ok(text) = std::str::from_utf8(bytes) {
        let mut out = Vec::with_capacity(bytes.len());
        fold_str_nfc_lower(text, &mut out);
        return out;
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                fold_str_nfc_lower(valid, &mut out);
                break;
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                if valid_up_to > 0
                    && let Ok(valid) = std::str::from_utf8(&rest[..valid_up_to])
                {
                    fold_str_nfc_lower(valid, &mut out);
                }
                let invalid_len = err.error_len().unwrap_or(rest.len() - valid_up_to);
                for &b in &rest[valid_up_to..valid_up_to + invalid_len] {
                    out.push(b.to_ascii_lowercase());
                }
                rest = &rest[valid_up_to + invalid_len..];
            }
        }
    }
    out
}

fn fold_path_components(path: &Path) -> Vec<Vec<u8>> {
    path.components()
        .map(|comp| fold_component(comp.as_os_str()))
        .collect()
}

/// Build a canonical, Unicode-folded byte key for an absolute path WITHOUT
/// following symlinks on the leaf or non-canonical path segments.
pub(super) fn fold_absolute_path_key(path: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for comp in path.components() {
        out.push(0);
        match comp {
            Component::Normal(name) => out.extend_from_slice(&fold_component(name)),
            other => out.extend_from_slice(other.as_os_str().as_encoded_bytes()),
        }
    }
    out
}

fn protected_name(name: &OsStr) -> bool {
    let folded = fold_component(name);
    let name = folded.as_slice();
    if name.starts_with(edits::STAGE_PREFIX.as_bytes()) {
        return true;
    }
    matches!(
        name,
        b".git"
            | b".arma"
            | b".ssh"
            | b".aws"
            | b".gnupg"
            | b".kube"
            | b".docker"
            | b".gcloud"
            | b".azure"
            | b".env"
            | b".envrc"
            | b".npmrc"
            | b".pypirc"
            | b".netrc"
            | b".git-credentials"
            | b".vault-token"
            | b"credentials.json"
            | b"id_rsa"
            | b"id_ed25519"
            | b"id_ecdsa"
            | b"id_dsa"
            | b"id_ecdsa_sk"
            | b"id_ed25519_sk"
    ) || (name.starts_with(b".env.") && name != b".env.example")
        || [
            b".local.toml".as_slice(),
            b".sqlite",
            b".sqlite3",
            b".db",
            b".pem",
            b".key",
            b".p12",
            b".pfx",
            b".tfstate",
            b".tfstate.backup",
            b".tfvars",
            b".tfvars.json",
        ]
        .iter()
        .any(|suffix| name.ends_with(suffix))
        || [b"-wal".as_slice(), b"-shm", b"-journal"]
            .iter()
            .any(|suffix| {
                name.strip_suffix(*suffix).is_some_and(|stem| {
                    stem.ends_with(b".sqlite")
                        || stem.ends_with(b".sqlite3")
                        || stem.ends_with(b".db")
                })
            })
}

fn is_bare(directory: &OwnedFd) -> Result<bool, PathError> {
    Ok(entry(directory, OsStr::new("HEAD"))?.is_some()
        && entry(directory, OsStr::new("objects"))?
            .is_some_and(|stat| file_type(&stat) == FileType::Directory))
}

fn entry(directory: &OwnedFd, name: &OsStr) -> Result<Option<Stat>, PathError> {
    match unix::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(error) => Err(os_error(error)),
    }
}

fn file_type(stat: &Stat) -> FileType {
    FileType::from_raw_mode(stat.st_mode)
}

fn regular(stat: &Stat) -> Result<(), PathError> {
    match file_type(stat) {
        FileType::Symlink => Err(PathError::Unconfined),
        FileType::RegularFile if stat.st_nlink == 1 => Ok(()),
        _ => Err(PathError::InvalidFile),
    }
}

fn same_file(left: &Stat, right: &Stat) -> bool {
    left.st_ino == right.st_ino && left.st_dev == right.st_dev
}

fn os_error(error: Errno) -> PathError {
    match error {
        Errno::LOOP | Errno::XDEV => PathError::Unconfined,
        Errno::NOSYS | Errno::NOTSUP => PathError::Unsupported,
        _ => io::Error::from(error).into(),
    }
}

/// Behavioral kernel probe verifying that `open_fn`:
/// 1. Rejects traversal above `root_fd` (`..` -> `RESOLVE_BENEATH`),
/// 2. Rejects trailing symlinks (`trailing_link`), and
/// 3. Rejects intermediate directory symlinks (`intermediate_link/leaf` ->
///    `O_NOFOLLOW_ANY` on macOS, `RESOLVE_NO_SYMLINKS` on Linux `openat2`).
///
/// Protects hosts whose kernel silently ignores `O_NOFOLLOW_ANY` or `O_RESOLVE_BENEATH`.
fn probe_confined_open_flags(
    mut open_fn: impl FnMut(&OwnedFd, &Path, OFlags) -> Result<OwnedFd, PathError>,
) -> Result<(), PathError> {
    use std::os::unix::fs::symlink;

    let probe_dir = tempfile::tempdir().map_err(|_| PathError::Unsupported)?;
    // Canonicalize first: on macOS `tempfile` returns paths under `/var`,
    // which is itself a symlink to `/private/var` and would be rejected by
    // `O_NOFOLLOW_ANY` before the behavioral probe can run.
    let probe_root = probe_dir
        .path()
        .canonicalize()
        .map_err(|_| PathError::Unsupported)?;
    let real_dir = probe_root.join("real");
    fs::create_dir(&real_dir).map_err(|_| PathError::Unsupported)?;
    let leaf = real_dir.join("leaf");
    fs::write(&leaf, b"probe").map_err(|_| PathError::Unsupported)?;
    symlink("real", probe_root.join("intermediate_link")).map_err(|_| PathError::Unsupported)?;
    symlink("real/leaf", probe_root.join("trailing_link")).map_err(|_| PathError::Unsupported)?;

    let root_fd = platform::open_directory(&probe_root)?;
    open_fn(
        &root_fd,
        Path::new("real/leaf"),
        OFlags::RDONLY | OFlags::CLOEXEC,
    )
    .map_err(|_| PathError::Unsupported)?;

    if !matches!(
        open_fn(&root_fd, Path::new(".."), DIRECTORY),
        Err(PathError::Unconfined)
    ) {
        return Err(PathError::Unsupported);
    }
    if !matches!(
        open_fn(
            &root_fd,
            Path::new("trailing_link"),
            OFlags::RDONLY | OFlags::CLOEXEC,
        ),
        Err(PathError::Unconfined)
    ) {
        return Err(PathError::Unsupported);
    }
    if !matches!(
        open_fn(
            &root_fd,
            Path::new("intermediate_link/leaf"),
            OFlags::RDONLY | OFlags::CLOEXEC,
        ),
        Err(PathError::Unconfined)
    ) {
        return Err(PathError::Unsupported);
    }
    Ok(())
}

fn ensure_kernel_flag_support() -> Result<(), PathError> {
    use std::sync::atomic::{AtomicBool, Ordering};

    static KERNEL_FLAGS_OK: AtomicBool = AtomicBool::new(false);
    if KERNEL_FLAGS_OK.load(Ordering::Acquire) {
        return Ok(());
    }
    // Only cache success: a transient error (e.g. EMFILE/ENOSPC creating the
    // probe tempdir) must not permanently poison the process.
    probe_confined_open_flags(|root, rel, flags| {
        platform::open_confined(root, rel, flags, Mode::empty())
    })?;
    KERNEL_FLAGS_OK.store(true, Ordering::Release);
    Ok(())
}

#[cfg(target_os = "linux")]
mod platform {
    use std::os::fd::AsRawFd;

    use super::*;
    use rustix::fs::{ResolveFlags, StatxFlags};

    // Linux 6.8+ `STATX_MNT_ID_UNIQUE`: 64-bit non-recycled mount identifier.
    const MNT_ID_UNIQUE: StatxFlags = StatxFlags::from_bits_retain(0x0000_4000);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum MountIdentity {
        UniqueMountId(u64),
        MountId(u64),
        Device(u64),
    }

    pub(super) fn classify_statx_mount(mask: u32, mnt_id: u64) -> Option<MountIdentity> {
        let mask = StatxFlags::from_bits_retain(mask);
        if mask.contains(MNT_ID_UNIQUE) {
            Some(MountIdentity::UniqueMountId(mnt_id))
        } else if mask.contains(StatxFlags::MNT_ID) {
            Some(MountIdentity::MountId(mnt_id))
        } else {
            None
        }
    }

    pub(super) fn mount_identity(fd: &OwnedFd) -> Result<MountIdentity, PathError> {
        let flags = AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT;
        let result = match unix::statx(fd, "", flags, StatxFlags::MNT_ID | MNT_ID_UNIQUE) {
            Err(Errno::INVAL | Errno::PERM) => unix::statx(fd, "", flags, StatxFlags::MNT_ID),
            other => other,
        };
        match result {
            Ok(statx) => {
                if let Some(identity) = classify_statx_mount(statx.stx_mask, statx.stx_mnt_id) {
                    return Ok(identity);
                }
            }
            Err(Errno::NOSYS) => {}
            Err(error) => return Err(os_error(error)),
        }
        let stat = unix::fstat(fd).map_err(os_error)?;
        Ok(MountIdentity::Device(stat.st_dev))
    }

    pub(super) fn same_mount(root: &OwnedFd, target: &OwnedFd) -> Result<bool, PathError> {
        Ok(mount_identity(root)? == mount_identity(target)?)
    }

    pub(super) fn open_directory(path: &Path) -> Result<OwnedFd, PathError> {
        unix::openat2(
            unix::CWD,
            path,
            DIRECTORY,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )
        .map_err(os_error)
    }

    pub(super) fn open_confined(
        directory: &OwnedFd,
        path: &Path,
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd, PathError> {
        unix::openat2(
            directory,
            path,
            flags,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .map_err(os_error)
    }

    pub(super) fn verify_support(directory: &OwnedFd) -> Result<(), PathError> {
        ensure_kernel_flag_support()?;
        let probe = open_confined(directory, Path::new("."), DIRECTORY, Mode::empty())?;
        if !same_mount(directory, &probe)? {
            return Err(PathError::Unsupported);
        }
        Ok(())
    }

    pub(super) fn descriptor_path(fd: &OwnedFd) -> Result<PathBuf, PathError> {
        fs::read_link(Path::new("/proc/self/fd").join(fd.as_raw_fd().to_string()))
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn kernel_open_rechecks_intermediate_links_after_preflight() {
        let fixture = tempfile::tempdir().unwrap();
        let repo = fixture.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir(repo.join("src")).unwrap();
        fs::create_dir(repo.join("other")).unwrap();
        let root = ProjectRoot::discover(ProjectId::generate(), &repo, vec![]).unwrap();
        let target = Path::new("src/new");
        let _parent = root.check_parents(target).unwrap();
        fs::rename(repo.join("src"), fixture.path().join("old-src")).unwrap();
        symlink("other", repo.join("src")).unwrap();

        assert!(matches!(
            platform::open_confined(
                &root.directory,
                target,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ),
            Err(PathError::Unconfined)
        ));
        assert!(!repo.join("other/new").exists());
        assert!(!fixture.path().join("old-src/new").exists());
    }

    #[test]
    fn probe_confined_open_flags_rejects_kernels_ignoring_nofollow_any_or_resolve_beneath() {
        // 1. Live platform `open_confined` passes all three behavioral checks.
        probe_confined_open_flags(|root, rel, flags| {
            platform::open_confined(root, rel, flags, Mode::empty())
        })
        .unwrap();

        // 2. Simulated kernel that enforces `RESOLVE_BENEATH` + trailing `O_NOFOLLOW`,
        //    but silently ignores `O_NOFOLLOW_ANY` on intermediate directory symlinks
        //    (`intermediate_link/leaf`), MUST fail closed with `PathError::Unsupported`!
        let ignores_nofollow_any = probe_confined_open_flags(|root, rel, flags| {
            if rel == Path::new("..") {
                return Err(PathError::Unconfined);
            }
            unix::openat(root, rel, flags | OFlags::NOFOLLOW, Mode::empty()).map_err(os_error)
        });
        assert!(matches!(ignores_nofollow_any, Err(PathError::Unsupported)));

        // 3. Simulated kernel that silently ignores `RESOLVE_BENEATH` (`..`)
        //    MUST fail closed with `PathError::Unsupported`!
        let ignores_resolve_beneath = probe_confined_open_flags(|root, rel, flags| {
            unix::openat(root, rel, flags | OFlags::NOFOLLOW, Mode::empty()).map_err(os_error)
        });
        assert!(matches!(
            ignores_resolve_beneath,
            Err(PathError::Unsupported)
        ));
    }

    #[test]
    fn post_create_check_location_detects_displaced_root_and_unlinks_orphan_file() {
        let fixture = tempfile::tempdir().unwrap();
        let repo = fixture.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir(repo.join("src")).unwrap();
        let root = ProjectRoot::discover(ProjectId::generate(), &repo, vec![]).unwrap();

        let rel = Path::new("src/created.rs");
        let name = file_name(rel).unwrap();
        let parent = root.check_parents(rel).unwrap();
        let created = platform::open_confined(
            &root.directory,
            rel,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .unwrap();

        // Displace the repository root between `open_confined` and post-create
        // `verify_created_file` so `descriptor_path(&created)` no longer strips `&self.path`.
        let displaced = fixture.path().join("displaced-repo");
        fs::rename(root.path(), &displaced).unwrap();
        assert!(displaced.join("src/created.rs").exists());

        let result = root.verify_created_file(&created, &parent, rel, name);
        assert!(matches!(
            result,
            Err(PathError::Unconfined | PathError::RootChanged)
        ));
        assert!(
            !displaced.join("src/created.rs").exists(),
            "post-create check_location failure must unlink the displaced empty inode"
        );
    }

    #[test]
    fn nfc_and_case_folding_normalizes_precomposed_decomposed_and_non_utf8_components() {
        use std::os::unix::ffi::OsStrExt;

        // NFC `Café` vs NFD `Cafe\u{0301}` vs uppercase NFD `CAFE\u{0301}` vs NFC `CAFÉ`
        let nfc_mixed = OsStr::new("Caf\u{00e9}");
        let nfd_lower = OsStr::new("cafe\u{0301}");
        let nfd_upper = OsStr::new("CAFE\u{0301}");
        let nfc_upper = OsStr::new("CAF\u{00c9}");
        let expected = fold_component(nfc_mixed);
        assert_eq!(expected, fold_component(nfd_lower));
        assert_eq!(expected, fold_component(nfd_upper));
        assert_eq!(expected, fold_component(nfc_upper));

        // Hybrid valid UTF-8 NFD + raw non-UTF-8 byte still folds both segments deterministically.
        let non_utf8_upper = OsStr::from_bytes(b"CAFE\xcc\x81-\xff-KEY");
        let non_utf8_lower = OsStr::from_bytes(b"caf\xc3\xa9-\xff-key");
        assert_eq!(
            fold_component(non_utf8_upper),
            fold_component(non_utf8_lower)
        );

        // Full Unicode case folding (icu_casemap): Greek final sigma & German sharp s.
        assert_eq!(
            fold_component(OsStr::new("ΑΒΣ")),
            fold_component(OsStr::new("αβσ"))
        );
        assert_eq!(
            fold_component(OsStr::new("αβσ")),
            fold_component(OsStr::new("αβς"))
        );
        assert_eq!(
            fold_component(OsStr::new("straße")),
            fold_component(OsStr::new("STRASSE"))
        );
    }

    #[test]
    fn collect_masked_entries_rejects_hardlink_inside_scoped_dir() {
        let fixture = tempfile::tempdir().unwrap();
        let repo = fixture.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::create_dir(repo.join("src")).unwrap();
        let outside = fixture.path().join("outside.txt");
        fs::write(&outside, b"external secret").unwrap();
        fs::hard_link(&outside, repo.join("src/linked.txt")).unwrap();

        let root = ProjectRoot::discover(ProjectId::generate(), &repo, vec![]).unwrap();
        assert!(matches!(
            root.collect_masked_entries_in_dir(Path::new("src")),
            Err(PathError::InvalidFile)
        ));

        // Legitimate intra-scope hardlink succeeds for non-protected files.
        fs::remove_file(repo.join("src/linked.txt")).unwrap();
        fs::write(repo.join("src/a.bin"), b"compiled").unwrap();
        fs::hard_link(repo.join("src/a.bin"), repo.join("src/b.bin")).unwrap();
        assert!(root.collect_masked_entries_in_dir(Path::new("src")).is_ok());

        // Hardlink alias to a protected file MUST fail closed even inside the same dir.
        fs::write(repo.join("src/.env"), b"SECRET=1").unwrap();
        fs::hard_link(repo.join("src/.env"), repo.join("src/alias.txt")).unwrap();
        assert!(matches!(
            root.collect_masked_entries_in_dir(Path::new("src")),
            Err(PathError::InvalidFile)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn statx_mount_classifier_is_non_vacuous_and_cross_mount_fails_closed() {
        use rustix::fs::StatxFlags;

        // Unset mask bits (e.g., pre-5.8 kernel leaving stx_mnt_id == 0) must never
        // classify as Some(0), preventing a vacuous `0 == 0` bypass.
        assert_eq!(platform::classify_statx_mount(0, 0), None);
        assert_eq!(
            platform::classify_statx_mount(StatxFlags::BASIC_STATS.bits(), 42),
            None
        );
        // Unique 64-bit mount ID takes strict precedence over 32-bit mount ID.
        assert_eq!(
            platform::classify_statx_mount(StatxFlags::MNT_ID.bits() | 0x0000_4000, 99),
            Some(platform::MountIdentity::UniqueMountId(99))
        );
        assert_eq!(
            platform::classify_statx_mount(StatxFlags::MNT_ID.bits(), 99),
            Some(platform::MountIdentity::MountId(99))
        );
        assert_ne!(
            platform::MountIdentity::UniqueMountId(99),
            platform::MountIdentity::MountId(99)
        );
        assert_ne!(
            platform::MountIdentity::MountId(99),
            platform::MountIdentity::Device(99)
        );

        // Same-mount regular file vs directory (including OverlayFS where st_dev differs)
        // must match mount identity, while a distinct VFS mount (/proc) must be rejected.
        let fixture = tempfile::tempdir().unwrap();
        let repo = fixture.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        fs::write(repo.join("file.txt"), b"overlayfs check").unwrap();
        let root = ProjectRoot::discover(ProjectId::generate(), &repo, vec![]).unwrap();
        let file_fd = platform::open_confined(
            &root.directory,
            Path::new("file.txt"),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        assert!(platform::same_mount(&root.directory, &file_fd).unwrap());

        let proc_fd = platform::open_directory(Path::new("/proc")).unwrap();
        assert!(!platform::same_mount(&root.directory, &proc_fd).unwrap());
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    // Darwin sys/fcntl.h and sys/errno.h. The behavior probe protects hosts
    // whose kernel silently ignores the newer open flags (`O_NOFOLLOW_ANY`
    // and `O_RESOLVE_BENEATH`).
    const NOFOLLOW_ANY: OFlags = OFlags::from_bits_retain(0x2000_0000);
    const RESOLVE_BENEATH: OFlags = OFlags::from_bits_retain(0x1000);
    const ENOTCAPABLE: Errno = Errno::from_raw_os_error(107);

    pub(super) fn same_mount(root: &OwnedFd, target: &OwnedFd) -> Result<bool, PathError> {
        let root = unix::fstat(root).map_err(os_error)?;
        let target = unix::fstat(target).map_err(os_error)?;
        Ok(target.st_dev == root.st_dev)
    }

    pub(super) fn open_directory(path: &Path) -> Result<OwnedFd, PathError> {
        unix::open(path, DIRECTORY | NOFOLLOW_ANY, Mode::empty()).map_err(os_error)
    }

    pub(super) fn open_confined(
        directory: &OwnedFd,
        path: &Path,
        flags: OFlags,
        mode: Mode,
    ) -> Result<OwnedFd, PathError> {
        unix::openat(
            directory,
            path,
            flags | NOFOLLOW_ANY | RESOLVE_BENEATH,
            mode,
        )
        .map_err(|error| {
            if error == ENOTCAPABLE {
                PathError::Unconfined
            } else {
                os_error(error)
            }
        })
    }

    pub(super) fn verify_support(directory: &OwnedFd) -> Result<(), PathError> {
        ensure_kernel_flag_support()?;
        let probe = open_confined(directory, Path::new("."), DIRECTORY, Mode::empty())
            .map_err(|_| PathError::Unsupported)?;
        if !same_mount(directory, &probe)? {
            return Err(PathError::Unsupported);
        }
        if matches!(
            unix::openat(
                directory,
                "..",
                DIRECTORY | NOFOLLOW_ANY | RESOLVE_BENEATH,
                Mode::empty(),
            ),
            Err(ENOTCAPABLE)
        ) {
            Ok(())
        } else {
            Err(PathError::Unsupported)
        }
    }

    pub(super) fn descriptor_path(fd: &OwnedFd) -> Result<PathBuf, PathError> {
        let path = unix::getpath(fd).map_err(os_error)?;
        Ok(PathBuf::from(OsStr::from_bytes(path.as_bytes())))
    }
}
