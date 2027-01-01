//! Same-directory atomic replacement under the project write boundary.

use std::{
    collections::HashMap,
    ffi::OsString,
    io::{Read, Write},
    num::NonZeroUsize,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::{SchemaVersion, Sha256Digest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::*;
use crate::{
    project_tools::identity,
    tools::{ToolContext, ToolError, ToolFailure, ToolHandler, ToolRegistry},
};

const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_EDITS: usize = 1024;
pub(super) const STAGE_PREFIX: &str = ".arma-write-";
/// Minimum age a crash-left `.arma-write-*` stage file must reach before
/// [`ProjectRoot::cleanup_stale_stages`] removes it. Protects the window
/// between `openat` and `flock` on platforms without atomic `O_EXLOCK`.
pub const STAGE_STALE_MIN_AGE: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum EditError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("file edit I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("file content exceeds the edit byte limit")]
    TooLarge,
    #[error("the file does not match the expected base")]
    Conflict,
    #[error("patch edits must be ordered, disjoint, and within the base")]
    InvalidPatch,
    #[error("the anchored line range is reversed, out of bounds, or not text")]
    InvalidRange,
    #[error("the anchor hash does not match the exact bytes of the requested line range")]
    AnchorMismatch,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteEdit {
    pub start: usize,
    pub end: usize,
    pub replacement: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EditResult {
    pub path: PathBuf,
    pub sha256: Sha256Digest,
    pub bytes: usize,
}

/// Outcome of a confined file deletion. `deleted` is always `true` for an
/// `Ok` result because deleting a missing path is an error; the field keeps
/// the wire shape stable for idempotent callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteResult {
    pub path: PathBuf,
    pub deleted: bool,
}

/// Outcome of a confined no-clobber rename/move.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenameResult {
    pub from: PathBuf,
    pub to: PathBuf,
}

/// Outcome of a confined directory creation. `created` is `false` only when
/// `parents` mode found the target directory already present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkdirResult {
    pub path: PathBuf,
    pub created: bool,
}

impl ProjectRoot {
    /// Replace an existing file at the given digest, or exclusively create
    /// a new file when the expected base is absent.
    pub fn write_file(
        &self,
        path: &Path,
        expected: Option<Sha256Digest>,
        content: &[u8],
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<EditResult, EditError> {
        if content.len() > MAX_FILE_BYTES {
            return Err(EditError::TooLarge);
        }
        self.edit_file(path, expected, policy, subject, |_| Ok(content.to_vec()))
    }

    /// Apply a single-file patch. Every range uses zero-based byte offsets
    /// into the original base and must be in ascending order.
    pub fn patch_file(
        &self,
        path: &Path,
        expected: Sha256Digest,
        edits: &[ByteEdit],
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<EditResult, EditError> {
        self.edit_file(path, Some(expected), policy, subject, |base| {
            apply(base, edits)
        })
    }

    fn edit_file(
        &self,
        path: &Path,
        expected: Option<Sha256Digest>,
        policy: &PermissionPolicy,
        subject: Subject,
        change: impl FnOnce(&[u8]) -> Result<Vec<u8>, EditError>,
    ) -> Result<EditResult, EditError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Write(path))?;
        self.verify_root()?;

        // Per-path serialization. The in-process mutex orders threads in this
        // handle/process; the flock on a stable lock file outside the project
        // tree orders independent handles and processes. Only this one path
        // lock is ever held, so two path locks are never nested (no lock-order
        // deadlock). The confinement/TOCTOU checks below are independent of it.
        let lock_key = path_lock_key(&self.path, &path);
        let local_lock = local_path_mutex(&lock_key);
        let _local_guard = local_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _process_lock = acquire_process_lock(&lock_key)?;

        let parent = self.check_parents(&path)?;
        let name = file_name(&path)?;
        // The base digest is verified exactly once here.
        let base = self.edit_base(&parent, &path, name, policy, subject, expected)?;
        let content = change(base.as_ref().map_or(&[], |base| base.bytes.as_slice()))?;
        // The resulting content is hashed exactly once; the digest is reused
        // for EditResult and is never recomputed after staging or rename.
        let result = EditResult {
            path: path.clone(),
            sha256: digest(&content),
            bytes: content.len(),
        };

        let stage = Stage::new(&parent)?;
        stage.write(&content, base.as_ref().map(|base| base.stat.st_mode))?;
        let refreshed = self.check_parents(&path)?;
        if !same_file(
            &unix::fstat(&parent).map_err(os_error)?,
            &unix::fstat(&refreshed).map_err(os_error)?,
        ) {
            return Err(EditError::Conflict);
        }

        match base.as_ref() {
            Some(base) => {
                // Replacement path: re-open the target after staging and make
                // sure the directory entry still names the same inode with the
                // same mode and unchanged bytes. The expected digest was
                // already verified in `edit_base`; comparing the re-read bytes
                // to the verified base detects swap/in-place mutation without
                // hashing the same base a second time.
                let current_stat = entry(&refreshed, name)?.ok_or(EditError::Conflict)?;
                regular(&current_stat)?;
                let current_file = self.open_read(&path, policy, subject)?;
                let opened = unix::fstat(&current_file).map_err(os_error)?;
                if !same_file(&current_stat, &opened)
                    || !same_file(&base.stat, &current_stat)
                    || base.stat.st_mode != current_stat.st_mode
                {
                    return Err(EditError::Conflict);
                }
                let mut current_bytes = Vec::new();
                current_file
                    .take((MAX_FILE_BYTES + 1) as u64)
                    .read_to_end(&mut current_bytes)?;
                if current_bytes.len() > MAX_FILE_BYTES || current_bytes != base.bytes {
                    return Err(EditError::Conflict);
                }
                unix::renameat(&parent, &stage.name, &refreshed, name).map_err(os_error)?;
            }
            None => {
                // Exclusive create path: the target must still be absent; the
                // NOREPLACE rename is the atomic final guard against a race.
                if entry(&refreshed, name)?.is_some() {
                    return Err(EditError::Conflict);
                }
                match unix::renameat_with(
                    &parent,
                    &stage.name,
                    &refreshed,
                    name,
                    unix::RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => return Err(EditError::Conflict),
                    Err(error) => return Err(os_error(error).into()),
                }
            }
        }

        // Persist the directory entry change. `parent` and `refreshed` were
        // just verified to be the same directory inode, so fsyncing the new
        // parent fd makes both the create and replace renames durable.
        unix::fsync(&refreshed).map_err(os_error)?;
        Ok(result)
    }

    fn edit_base(
        &self,
        parent: &OwnedFd,
        path: &Path,
        name: &OsStr,
        policy: &PermissionPolicy,
        subject: Subject,
        expected: Option<Sha256Digest>,
    ) -> Result<Option<Base>, EditError> {
        let stat = entry(parent, name)?;
        let (stat, expected) = match (stat, expected) {
            (None, None) => return Ok(None),
            (Some(stat), Some(expected)) => (stat, expected),
            _ => return Err(EditError::Conflict),
        };
        regular(&stat)?;
        let file = self.open_read(path, policy, subject)?;
        let opened = unix::fstat(&file).map_err(os_error)?;
        if !same_file(&stat, &opened) {
            return Err(EditError::Conflict);
        }
        let mut bytes = Vec::new();
        file.take((MAX_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err(EditError::TooLarge);
        }
        if digest(&bytes) != expected {
            return Err(EditError::Conflict);
        }
        Ok(Some(Base { stat, bytes }))
    }
}

/// Directory mode for the `mkdir` tool. Explicit permission bits (not the
/// process umask) are applied with `fchmod` after creation so the resulting
/// mode is deterministic.
const DIRECTORY_MODE: Mode = Mode::from_raw_mode(0o755);

impl ProjectRoot {
    /// Replace the exact byte span covering 1-based inclusive line range
    /// `start_line..=end_line`, guarded by both the whole-file base digest and
    /// a digest of the range's exact current bytes.
    ///
    /// The anchor slice is defined by byte offsets computed from the verified
    /// base: it starts at the first byte of `start_line` and ends at the last
    /// byte of `end_line`, including that line's terminating `\n` (and any
    /// preceding `\r` for CRLF files) when present. For a final line without a
    /// trailing newline the span ends at EOF. Line numbering matches the
    /// `read` tool: a trailing newline does not create an extra empty line.
    ///
    /// The base must be valid UTF-8; anchored editing is text-oriented. The
    /// write reuses the same per-path lock, digest verification, atomic
    /// stage/rename/fsync path, and post-stage TOCTOU checks as
    /// [`ProjectRoot::patch_file`].
    #[allow(clippy::too_many_arguments)]
    pub fn anchored_edit(
        &self,
        path: &Path,
        expected: Sha256Digest,
        start_line: NonZeroUsize,
        end_line: NonZeroUsize,
        anchor: Sha256Digest,
        replacement: &str,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<EditResult, EditError> {
        if start_line > end_line {
            return Err(EditError::InvalidRange);
        }
        self.edit_file(path, Some(expected), policy, subject, move |base| {
            splice_anchored(base, start_line, end_line, &anchor, replacement)
        })
    }

    /// Delete a single file or symlink inside the project root.
    ///
    /// Symlinks are unlinked themselves (the link, never its target) and
    /// directories are rejected (no recursive delete). When `expected` is
    /// supplied the entry must be a regular file whose bytes match the digest;
    /// a mismatch returns [`EditError::Conflict`] and removes nothing. The
    /// parent directory is fsynced after the unlink for durability.
    pub fn delete_file(
        &self,
        path: &Path,
        expected: Option<Sha256Digest>,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<DeleteResult, EditError> {
        let path = relative(path)?;
        self.authorize(&path, policy, subject, |path| Effect::Write(path))?;
        self.verify_root()?;

        let lock_key = path_lock_key(&self.path, &path);
        let local_lock = local_path_mutex(&lock_key);
        let _local_guard = local_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _process_lock = acquire_process_lock(&lock_key)?;

        let parent = self.check_parents(&path)?;
        let name = file_name(&path)?;
        let initial =
            entry(&parent, name)?.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        match file_type(&initial) {
            FileType::RegularFile => regular(&initial)?,
            FileType::Symlink => {}
            _ => return Err(PathError::InvalidFile.into()),
        }

        // Digest verification reuses the edit machinery: it requires a
        // singly-linked regular file, opens it confined without following
        // symlinks, and compares the whole-file digest.
        let verified = match expected {
            Some(expected) => Some(
                self.edit_base(&parent, &path, name, policy, subject, Some(expected))?
                    .ok_or(EditError::Conflict)?,
            ),
            None => None,
        };

        // Re-resolve the parent and entry immediately before the unlink so a
        // swapped parent directory or directory entry is detected.
        let refreshed = self.check_parents(&path)?;
        if !same_file(
            &unix::fstat(&parent).map_err(os_error)?,
            &unix::fstat(&refreshed).map_err(os_error)?,
        ) {
            return Err(EditError::Conflict);
        }
        let current = entry(&refreshed, name)?.ok_or(EditError::Conflict)?;
        let reference = verified.as_ref().map_or(&initial, |base| &base.stat);
        if !same_file(reference, &current) {
            return Err(EditError::Conflict);
        }
        match file_type(&current) {
            FileType::RegularFile => regular(&current)?,
            FileType::Symlink if verified.is_none() => {}
            _ => return Err(PathError::InvalidFile.into()),
        }

        // For digest-guarded deletes, verify the inode metadata is unchanged
        // since `edit_base` (which already read and hashed the file under the
        // held per-path local + process locks) without a redundant second full
        // read.
        if let Some(base) = &verified
            && (base.stat.st_mode != current.st_mode
                || base.stat.st_size != current.st_size
                || base.stat.st_mtime != current.st_mtime
                || base.stat.st_mtime_nsec != current.st_mtime_nsec)
        {
            return Err(EditError::Conflict);
        }

        // `unlinkat` never follows the final symlink, so a swapped-in link
        // removes only the link itself.
        unix::unlinkat(&refreshed, name, AtFlags::empty()).map_err(os_error)?;
        unix::fsync(&refreshed).map_err(os_error)?;

        Ok(DeleteResult {
            path: path.clone(),
            deleted: true,
        })
    }

    /// Confined no-clobber rename/move. Both paths are normalized, authorized
    /// (`Read` + `Write` on `from`, `Write` on `to`), checked against excluded
    /// ancestors/descendants, and locked together in a single global key order,
    /// so two renames sharing paths cannot deadlock on inverted lock order.
    pub fn rename_path(
        &self,
        from: &Path,
        to: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<RenameResult, EditError> {
        let from = relative(from)?;
        let to = relative(to)?;
        self.authorize(&from, policy, subject, |path| Effect::Read(path))?;
        self.authorize(&from, policy, subject, |path| Effect::Write(path))?;
        self.authorize(&to, policy, subject, |path| Effect::Write(path))?;
        if self.has_excluded_descendant(&from) || self.has_excluded_descendant(&to) {
            return Err(PathError::Excluded.into());
        }
        self.verify_root()?;

        let keys = vec![
            path_lock_key(&self.path, &from),
            path_lock_key(&self.path, &to),
        ];
        with_sorted_path_locks(&keys, || self.rename_locked(&from, &to))
    }

    fn verify_renameable_directory(&self, dir_rel: &Path) -> Result<(), PathError> {
        const MAX_SCAN_DEPTH: usize = 64;
        const MAX_SCAN_ENTRIES: usize = 65_536;

        let root_fd = self.check_directory_path(dir_rel)?;
        let mut visited = 0usize;
        let mut stack: Vec<(PathBuf, OwnedFd, usize)> = vec![(dir_rel.to_path_buf(), root_fd, 0)];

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
                if name == OsStr::new(".git") {
                    return Err(PathError::RepositoryBoundary);
                }
                let entry_rel = cur_rel.join(name);
                if protected_name(name)
                    || self.is_excluded_prefix(&entry_rel)
                    || self.has_excluded_descendant(&entry_rel)
                {
                    return Err(PathError::Excluded);
                }
                match file_type(&stat) {
                    FileType::RegularFile => regular(&stat)?,
                    FileType::Directory => {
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
                    FileType::Symlink => return Err(PathError::Unconfined),
                    _ => return Err(PathError::InvalidFile),
                }
            }
        }
        Ok(())
    }

    fn rename_locked(&self, from: &Path, to: &Path) -> Result<RenameResult, EditError> {
        self.verify_root()?;
        let source_parent = self.check_parents(from)?;
        let target_parent = self.check_parents(to)?;
        let source_name = file_name(from)?;
        let target_name = file_name(to)?;

        // The source must exist; lstat does not follow a source symlink.
        let source_stat = entry(&source_parent, source_name)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        match file_type(&source_stat) {
            FileType::RegularFile => regular(&source_stat)?,
            FileType::Symlink => {}
            FileType::Directory => self.verify_renameable_directory(from)?,
            _ => return Err(PathError::InvalidFile.into()),
        }

        // rename(2) treats identical paths as a successful no-op.
        if from == to {
            return Ok(RenameResult {
                from: from.to_path_buf(),
                to: to.to_path_buf(),
            });
        }

        // Explicit no-clobber pre-check; the NOREPLACE rename below is the
        // atomic race guard.
        if entry(&target_parent, target_name)?.is_some() {
            return Err(EditError::Conflict);
        }

        // Re-resolve both parents and entries immediately before the syscall.
        let source_refreshed = self.check_parents(from)?;
        let target_refreshed = self.check_parents(to)?;
        if !same_file(
            &unix::fstat(&source_parent).map_err(os_error)?,
            &unix::fstat(&source_refreshed).map_err(os_error)?,
        ) || !same_file(
            &unix::fstat(&target_parent).map_err(os_error)?,
            &unix::fstat(&target_refreshed).map_err(os_error)?,
        ) {
            return Err(EditError::Conflict);
        }
        let source_now = entry(&source_refreshed, source_name)?.ok_or(EditError::Conflict)?;
        if !same_file(&source_stat, &source_now) {
            return Err(EditError::Conflict);
        }
        if entry(&target_refreshed, target_name)?.is_some() {
            return Err(EditError::Conflict);
        }

        match unix::renameat_with(
            &source_refreshed,
            source_name,
            &target_refreshed,
            target_name,
            unix::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(Errno::EXIST) => return Err(EditError::Conflict),
            Err(Errno::NOENT) => {
                return Err(io::Error::from(io::ErrorKind::NotFound).into());
            }
            Err(error) => return Err(os_error(error).into()),
        }

        // Persist both directory entries; the parents may differ.
        unix::fsync(&source_refreshed).map_err(os_error)?;
        unix::fsync(&target_refreshed).map_err(os_error)?;

        Ok(RenameResult {
            from: from.to_path_buf(),
            to: to.to_path_buf(),
        })
    }

    /// Create a directory inside the project root with mode `0755`.
    ///
    /// With `parents = false` (the default) exactly one directory is created:
    /// an existing target or a missing parent is an error and nothing is
    /// created. With `parents = true` missing ancestors are created shallowest
    /// first, creation is idempotent for an existing target directory, and no
    /// component may escape the root.
    pub fn create_directory(
        &self,
        path: &Path,
        parents: bool,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<MkdirResult, EditError> {
        let target = relative(path)?;
        self.authorize(&target, policy, subject, |path| Effect::Write(path))?;
        self.verify_root()?;

        let lock_key = path_lock_key(&self.path, &target);
        let local_lock = local_path_mutex(&lock_key);
        let _local_guard = local_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _process_lock = acquire_process_lock(&lock_key)?;

        if !parents {
            return self.create_single_directory(&target);
        }
        self.create_directory_parents(&target, policy, subject)
    }

    fn create_single_directory(&self, target: &Path) -> Result<MkdirResult, EditError> {
        let parent = self.check_parents(target)?;
        let name = file_name(target)?;
        if entry(&parent, name)?.is_some() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
        }
        match unix::mkdirat(&parent, name, DIRECTORY_MODE) {
            Ok(()) => {}
            Err(Errno::EXIST) => {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
            }
            Err(error) => return Err(os_error(error).into()),
        }
        let directory = self.check_directory_path(target)?;
        unix::fchmod(&directory, DIRECTORY_MODE).map_err(os_error)?;
        unix::fsync(&parent).map_err(os_error)?;
        Ok(MkdirResult {
            path: target.to_path_buf(),
            created: true,
        })
    }

    fn create_directory_parents(
        &self,
        target: &Path,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<MkdirResult, EditError> {
        let components: Vec<OsString> = target
            .components()
            .map(|component| component.as_os_str().to_owned())
            .collect();
        let last = components
            .len()
            .checked_sub(1)
            .ok_or(PathError::InvalidPath)?;

        let mut prefix = PathBuf::new();
        let mut leaf_created = false;
        for (index, component) in components.iter().enumerate() {
            prefix.push(component);
            let is_leaf = index == last;

            // Every visited ancestor must remain excluded-free; write
            // authorization is only required for components that actually need
            // to be created (so narrow subtree write grants like `src/sub`
            // work when `src` already exists).
            self.check_exclusions(&prefix)?;

            let parent = self.check_parents(&prefix)?;
            let name = file_name(&prefix)?;
            match entry(&parent, name)? {
                None => {
                    self.authorize(&prefix, policy, subject, |path| Effect::Write(path))?;
                    let created_here = match unix::mkdirat(&parent, name, DIRECTORY_MODE) {
                        Ok(()) => true,
                        // A concurrent creator won the race. The directory is
                        // still the confined one we are about to verify, and
                        // we must NOT fchmod it (preserving existing mode).
                        Err(Errno::EXIST) => false,
                        Err(error) => return Err(os_error(error).into()),
                    };
                    if is_leaf {
                        leaf_created = created_here;
                    }
                    let directory = self.check_directory_path(&prefix)?;
                    if created_here {
                        unix::fchmod(&directory, DIRECTORY_MODE).map_err(os_error)?;
                        unix::fsync(&parent).map_err(os_error)?;
                    }
                }
                Some(stat) => {
                    if file_type(&stat) != FileType::Directory {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "a path component exists and is not a directory",
                        )
                        .into());
                    }
                    // Re-confine an existing component (rejects symlinks and
                    // repository boundaries) before descending into it. The
                    // temporary directory fd closes at the end of the statement.
                    self.check_directory_path(&prefix)?;
                    if is_leaf {
                        leaf_created = false;
                    }
                }
            }
        }

        Ok(MkdirResult {
            path: target.to_path_buf(),
            created: leaf_created,
        })
    }
}

/// Acquire the in-process mutexes and cross-process flocks for the given keys
/// in one sorted, de-duplicated global order. The closure runs while every
/// guard and flock is held; locks release when this function returns.
fn with_sorted_path_locks<T>(
    keys: &[PathBuf],
    action: impl FnOnce() -> Result<T, EditError>,
) -> Result<T, EditError> {
    let mut ordered = keys.to_vec();
    ordered.sort();
    ordered.dedup();

    let mutexes: Vec<Arc<Mutex<()>>> = ordered.iter().map(|key| local_path_mutex(key)).collect();
    let _local_guards: Vec<_> = mutexes
        .iter()
        .map(|mutex| {
            mutex
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        })
        .collect();
    let _process_locks: Vec<File> = ordered
        .iter()
        .map(|key| acquire_process_lock(key))
        .collect::<Result<Vec<_>, _>>()?;

    action()
}

/// Compute the `[start, end)` byte span of every line in `bytes`. Each span
/// includes its terminating `\n` (and a preceding `\r`) when present; the final
/// span ends at EOF for an unterminated last line.
fn line_spans(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            let end = index + 1;
            spans.push((start, end));
            start = end;
        }
    }
    if start < bytes.len() {
        spans.push((start, bytes.len()));
    }
    spans
}

/// Pure anchored-edit splice. See [`ProjectRoot::anchored_edit`] for the
/// exact anchor-span definition.
fn splice_anchored(
    base: &[u8],
    start_line: NonZeroUsize,
    end_line: NonZeroUsize,
    anchor: &Sha256Digest,
    replacement: &str,
) -> Result<Vec<u8>, EditError> {
    if start_line > end_line {
        return Err(EditError::InvalidRange);
    }
    // Text-oriented operation: reject binary (non-UTF-8 or NUL-bearing) bases
    // and NUL-bearing replacements instead of splicing bytes at line offsets
    // that have no textual meaning.
    if base.contains(&0) || replacement.as_bytes().contains(&0) {
        return Err(EditError::InvalidRange);
    }
    let text = std::str::from_utf8(base).map_err(|_| EditError::InvalidRange)?;

    let spans = line_spans(base);
    let first = start_line.get() - 1;
    let last = end_line.get() - 1;
    if last >= spans.len() {
        return Err(EditError::InvalidRange);
    }
    let range_start = spans[first].0;
    let range_end = spans[last].1;

    // Line boundaries are 0, EOF, or immediately after an ASCII `\n`, so they
    // are always UTF-8 character boundaries; the explicit check documents and
    // enforces the invariant before slicing.
    if !text.is_char_boundary(range_start) || !text.is_char_boundary(range_end) {
        return Err(EditError::InvalidRange);
    }

    if digest(&base[range_start..range_end]) != *anchor {
        return Err(EditError::AnchorMismatch);
    }

    let removed = range_end - range_start;
    let length = base
        .len()
        .checked_sub(removed)
        .and_then(|remaining| remaining.checked_add(replacement.len()))
        .ok_or(EditError::TooLarge)?;
    if length > MAX_FILE_BYTES {
        return Err(EditError::TooLarge);
    }

    let mut output = Vec::with_capacity(length);
    output.extend_from_slice(&base[..range_start]);
    output.extend_from_slice(replacement.as_bytes());
    output.extend_from_slice(&base[range_end..]);
    Ok(output)
}

struct Base {
    stat: Stat,
    bytes: Vec<u8>,
}

struct Stage<'a> {
    parent: &'a OwnedFd,
    name: String,
    file: File,
}

impl<'a> Stage<'a> {
    fn new(parent: &'a OwnedFd) -> Result<Self, EditError> {
        let name = format!("{STAGE_PREFIX}{}", Uuid::new_v4());
        #[cfg(target_os = "macos")]
        let flags = {
            // Darwin `<sys/fcntl.h>`: `#define O_EXLOCK 0x00000020`
            const DARWIN_O_EXLOCK: u32 = 0x20;
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::CLOEXEC
                | OFlags::NONBLOCK
                | OFlags::from_bits_retain(DARWIN_O_EXLOCK)
        };
        #[cfg(not(target_os = "macos"))]
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;

        let file = unix::openat(parent, &name, flags, Mode::RUSR | Mode::WUSR).map_err(os_error)?;
        // Hold an exclusive nonblocking lock for the stage's lifetime.
        // On macOS `O_EXLOCK` acquires it atomically with creation; on Linux
        // we lock immediately and `cleanup_stale_stages` enforces a minimum
        // staleness age to protect the openat->flock window.
        #[cfg(not(target_os = "macos"))]
        if let Err(error) = unix::flock(&file, unix::FlockOperation::NonBlockingLockExclusive) {
            let _ = unix::unlinkat(parent, &name, AtFlags::empty());
            return Err(os_error(error).into());
        }
        Ok(Self {
            parent,
            name,
            file: File::from(file),
        })
    }

    fn write(&self, content: &[u8], mode: Option<unix::RawMode>) -> Result<(), EditError> {
        (&self.file).write_all(content)?;
        if let Some(mode) = mode {
            unix::fchmod(&self.file, Mode::from_raw_mode(mode & 0o777)).map_err(os_error)?;
        }
        self.file.sync_all()?;
        Ok(())
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        let _ = unix::unlinkat(self.parent, &self.name, AtFlags::empty());
    }
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

// ---------------------------------------------------------------------------
// Per-path write locking
// ---------------------------------------------------------------------------
//
// Every target path gets its own lock key. In-process threads serialize on a
// bounded map of per-key mutexes; independent handles/processes serialize on
// an `flock`ed, content-addressed lock file under the OS temp directory. No
// lock file is ever created inside the project tree. Single-path operations
// take exactly one key; `rename` takes both endpoint keys through
// [`with_sorted_path_locks`], which always acquires them in global sorted
// order, so nested acquisition cannot deadlock on inverted ordering.

const PATH_LOCK_MAP_CAPACITY: usize = 4096;
const LOCK_DIR_NAME: &str = "arma-write-locks";
const LOCK_DIR_MODE: u32 = 0o700;
const LOCK_FILE_MODE: u32 = 0o600;
const LOCK_FILE_PREFIX: &str = "arma-write-";
const LOCK_FILE_SUFFIX: &str = ".lock";

static PATH_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

/// Stable Unicode-folded key for a project-relative target. Derived directly
/// from the canonical project root and the Unicode-folded path components
/// WITHOUT following symlinks (`canonicalize_deepest` would follow a symlinked
/// leaf into its target and split macOS APFS case/NFC aliases).
fn path_lock_key(root: &Path, relative: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let joined = root.join(relative);
    PathBuf::from(OsString::from_vec(fold_absolute_path_key(&joined)))
}

/// Location of the cross-process lock file for an absolute target path.
///
/// Exposed for tests and diagnostics; the file lives in the per-user OS temp
/// lock directory, never inside the project.
pub fn path_write_lock_file(target: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let key = PathBuf::from(OsString::from_vec(fold_absolute_path_key(target)));
    lock_file_for_key(&key)
}

fn lock_file_name_for_key(key: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    format!(
        "{LOCK_FILE_PREFIX}{}{LOCK_FILE_SUFFIX}",
        encode_hex(&digest)
    )
}

fn lock_file_for_key(key: &Path) -> PathBuf {
    lock_directory_path().join(lock_file_name_for_key(key))
}

fn lock_directory_path() -> PathBuf {
    // The lock directory is per-user: the uid suffix keeps processes of
    // different users from sharing (or fighting over) the same lock
    // directory on hosts where the OS temp dir is shared (for example /tmp
    // on Linux).
    std::env::temp_dir().join(format!("{LOCK_DIR_NAME}-{}", current_uid()))
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn ensure_lock_directory() -> Result<OwnedFd, EditError> {
    use std::os::unix::fs::DirBuilderExt;

    let directory = lock_directory_path();
    let mut builder = std::fs::DirBuilder::new();
    builder.mode(LOCK_DIR_MODE);
    match builder.create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(EditError::Io(error)),
    }
    open_and_validate_lock_directory(&directory)
}

fn open_and_validate_lock_directory(directory: &Path) -> Result<OwnedFd, EditError> {
    let dir_fd = unix::open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        if error == Errno::LOOP {
            lock_path_invalid("lock directory must not be a symlink")
        } else {
            EditError::Path(os_error(error))
        }
    })?;
    let stat = unix::fstat(&dir_fd).map_err(os_error)?;
    if file_type(&stat) != FileType::Directory {
        return Err(lock_path_invalid("lock directory is not a directory"));
    }
    verify_lock_stat(&stat, "lock directory", LOCK_DIR_MODE)?;
    Ok(dir_fd)
}

#[allow(clippy::useless_conversion)] // `Stat::st_mode` is u16 on macOS, u32 on Linux
fn verify_lock_stat(stat: &Stat, label: &str, expected_mode: u32) -> Result<(), EditError> {
    if stat.st_uid != current_uid() {
        return Err(lock_path_invalid(&format!(
            "{label} is not owned by the active user"
        )));
    }
    if (u32::from(stat.st_mode) & 0o777) != expected_mode {
        return Err(lock_path_invalid(&format!(
            "{label} must have mode {expected_mode:o}"
        )));
    }
    Ok(())
}

fn lock_path_invalid(reason: &str) -> EditError {
    EditError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, reason))
}

/// Open (creating if needed) and exclusively flock the per-path lock file via
/// `openat(dir_fd, ..., O_NOFOLLOW | O_CLOEXEC)`. The returned [`File`] owns
/// the flock and releases it when dropped.
fn acquire_process_lock(key: &Path) -> Result<File, EditError> {
    let dir_fd = ensure_lock_directory()?;
    let name = lock_file_name_for_key(key);
    let file = open_lock_file(&dir_fd, &name)?;
    unix::flock(&file, unix::FlockOperation::LockExclusive).map_err(os_error)?;
    Ok(file)
}

/// Open the lock file inside `dir_fd` without following a symlink
/// (`O_NOFOLLOW | O_CLOEXEC`) and only accept a singly linked regular file
/// owned by the active user with mode 0600.
fn open_lock_file(dir_fd: &OwnedFd, file_name: &str) -> Result<File, EditError> {
    let fd = unix::openat(
        dir_fd,
        file_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|error| {
        if error == Errno::LOOP {
            lock_path_invalid("lock file must not be a symlink")
        } else {
            EditError::Path(os_error(error))
        }
    })?;
    let stat = unix::fstat(&fd).map_err(os_error)?;
    if file_type(&stat) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(lock_path_invalid(
            "lock file must be a singly linked regular file",
        ));
    }
    verify_lock_stat(&stat, "lock file", LOCK_FILE_MODE)?;
    Ok(File::from(fd))
}

/// Return the in-process mutex for a key, keeping the map bounded.
///
/// Idle entries (only the map's `Arc` remains) are evicted before insertion.
/// If every slot is busy, an ephemeral mutex is returned for the new key; the
/// cross-process flock still guarantees mutual exclusion, so correctness is
/// retained and only the in-process fast path is lost for that overflow key.
fn local_path_mutex(key: &Path) -> Arc<Mutex<()>> {
    let locks = PATH_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = locks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = map.get(key) {
        return existing.clone();
    }
    if map.len() >= PATH_LOCK_MAP_CAPACITY {
        map.retain(|_, mutex| Arc::strong_count(mutex) > 1);
    }
    if map.len() >= PATH_LOCK_MAP_CAPACITY {
        return Arc::new(Mutex::new(()));
    }
    let mutex = Arc::new(Mutex::new(()));
    map.insert(key.to_path_buf(), mutex.clone());
    mutex
}

fn apply(base: &[u8], edits: &[ByteEdit]) -> Result<Vec<u8>, EditError> {
    if edits.is_empty() || edits.len() > MAX_EDITS {
        return Err(EditError::InvalidPatch);
    }
    // Patch offsets are byte offsets into text. When the base is valid UTF-8,
    // every boundary must land on a character boundary; splicing inside a
    // multi-byte character would corrupt the text (and panics str slicing).
    // Non-UTF-8 (binary) bases retain raw byte-offset semantics.
    let utf8_base = std::str::from_utf8(base).ok();
    let mut removed = 0;
    let mut inserted = 0usize;
    let mut end = 0;
    let mut previous_start = None;
    for edit in edits {
        let ordered = edit.start >= end;
        let well_formed = edit.start <= edit.end && edit.end <= base.len();
        let distinct_start = previous_start != Some(edit.start);
        let char_boundaries = utf8_base.is_none_or(|text| {
            text.is_char_boundary(edit.start) && text.is_char_boundary(edit.end)
        });
        if !ordered || !well_formed || !distinct_start || !char_boundaries {
            return Err(EditError::InvalidPatch);
        }
        removed += edit.end - edit.start;
        inserted = inserted
            .checked_add(edit.replacement.len())
            .ok_or(EditError::TooLarge)?;
        end = edit.end;
        previous_start = Some(edit.start);
    }
    let length = (base.len() - removed)
        .checked_add(inserted)
        .ok_or(EditError::TooLarge)?;
    if length > MAX_FILE_BYTES {
        return Err(EditError::TooLarge);
    }
    let mut output = Vec::with_capacity(length);
    let mut cursor = 0;
    for edit in edits {
        output.extend_from_slice(&base[cursor..edit.start]);
        output.extend_from_slice(edit.replacement.as_bytes());
        cursor = edit.end;
    }
    output.extend_from_slice(&base[cursor..]);
    Ok(output)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteRequest {
    path: PathBuf,
    expected: ExpectedBase,
    content: String,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ExpectedBase {
    Absent,
    Existing { sha256: Sha256Digest },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchRequest {
    path: PathBuf,
    sha256: Sha256Digest,
    edits: Vec<ByteEdit>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnchoredEditRequest {
    path: PathBuf,
    /// Expected whole-file base digest (same optimistic concurrency as patch).
    sha256: Sha256Digest,
    /// First 1-based line of the replaced range (inclusive).
    start_line: NonZeroUsize,
    /// Last 1-based line of the replaced range (inclusive).
    end_line: NonZeroUsize,
    /// Digest of the exact current bytes of the selected line span.
    anchor_sha256: Sha256Digest,
    replacement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteRequest {
    path: PathBuf,
    /// Optional expected whole-file digest.
    #[serde(default, alias = "expected")]
    sha256: Option<Sha256Digest>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameRequest {
    /// Current project-relative path.
    #[serde(alias = "source")]
    from: PathBuf,
    /// New project-relative path (must not already exist).
    #[serde(alias = "destination")]
    to: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MkdirRequest {
    path: PathBuf,
    /// Create missing ancestors (like `mkdir -p`); defaults to false.
    #[serde(default, alias = "recursive")]
    parents: bool,
}

struct WriteTool(std::sync::Arc<ProjectRoot>);
struct PatchTool(std::sync::Arc<ProjectRoot>);
struct AnchoredEditTool(std::sync::Arc<ProjectRoot>);
struct DeleteTool(std::sync::Arc<ProjectRoot>);
struct RenameTool(std::sync::Arc<ProjectRoot>);
struct MkdirTool(std::sync::Arc<ProjectRoot>);

impl ToolHandler for WriteTool {
    type Request = WriteRequest;
    type Response = EditResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&["path", "expected", "kind", "sha256", "content"])
    }

    fn invoke(
        &self,
        request: WriteRequest,
        context: ToolContext<'_>,
    ) -> Result<EditResult, ToolFailure> {
        let base = match request.expected {
            ExpectedBase::Absent => None,
            ExpectedBase::Existing { sha256 } => Some(sha256),
        };
        Ok(self.0.write_file(
            &request.path,
            base,
            request.content.as_bytes(),
            context.policy,
            context.subject,
        )?)
    }
}

impl ToolHandler for PatchTool {
    type Request = PatchRequest;
    type Response = EditResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&["path", "sha256", "edits", "start", "end", "replacement"])
    }

    fn invoke(
        &self,
        request: PatchRequest,
        context: ToolContext<'_>,
    ) -> Result<EditResult, ToolFailure> {
        Ok(self.0.patch_file(
            &request.path,
            request.sha256,
            &request.edits,
            context.policy,
            context.subject,
        )?)
    }
}

impl ToolHandler for AnchoredEditTool {
    type Request = AnchoredEditRequest;
    type Response = EditResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&[
            "path",
            "sha256",
            "start_line",
            "end_line",
            "anchor_sha256",
            "replacement",
        ])
    }

    fn invoke(
        &self,
        request: AnchoredEditRequest,
        context: ToolContext<'_>,
    ) -> Result<EditResult, ToolFailure> {
        Ok(self.0.anchored_edit(
            &request.path,
            request.sha256,
            request.start_line,
            request.end_line,
            request.anchor_sha256,
            &request.replacement,
            context.policy,
            context.subject,
        )?)
    }
}

impl ToolHandler for DeleteTool {
    type Request = DeleteRequest;
    type Response = DeleteResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&["path", "sha256", "expected"])
    }

    fn invoke(
        &self,
        request: DeleteRequest,
        context: ToolContext<'_>,
    ) -> Result<DeleteResult, ToolFailure> {
        Ok(self.0.delete_file(
            &request.path,
            request.sha256,
            context.policy,
            context.subject,
        )?)
    }
}

impl ToolHandler for RenameTool {
    type Request = RenameRequest;
    type Response = RenameResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&["from", "source", "to", "destination"])
    }

    fn invoke(
        &self,
        request: RenameRequest,
        context: ToolContext<'_>,
    ) -> Result<RenameResult, ToolFailure> {
        Ok(self
            .0
            .rename_path(&request.from, &request.to, context.policy, context.subject)?)
    }
}

impl ToolHandler for MkdirTool {
    type Request = MkdirRequest;
    type Response = MkdirResult;

    fn diagnostic_field_names(&self) -> Option<&'static [&'static str]> {
        Some(&["path", "parents", "recursive"])
    }

    fn invoke(
        &self,
        request: MkdirRequest,
        context: ToolContext<'_>,
    ) -> Result<MkdirResult, ToolFailure> {
        Ok(self.0.create_directory(
            &request.path,
            request.parents,
            context.policy,
            context.subject,
        )?)
    }
}

pub fn register(
    registry: &mut ToolRegistry,
    root: std::sync::Arc<ProjectRoot>,
    build_digest: Sha256Digest,
) -> Result<(), ToolError> {
    registry.register(
        identity("write", build_digest),
        SchemaVersion::V1,
        WriteTool(root.clone()),
    )?;
    registry.register(
        identity("patch", build_digest),
        SchemaVersion::V1,
        PatchTool(root.clone()),
    )?;
    registry.register(
        identity("anchored_edit", build_digest),
        SchemaVersion::V1,
        AnchoredEditTool(root.clone()),
    )?;
    registry.register(
        identity("delete", build_digest),
        SchemaVersion::V1,
        DeleteTool(root.clone()),
    )?;
    registry.register(
        identity("rename", build_digest),
        SchemaVersion::V1,
        RenameTool(root.clone()),
    )?;
    registry.register(
        identity("mkdir", build_digest),
        SchemaVersion::V1,
        MkdirTool(root),
    )
}

#[cfg(test)]
mod lock_tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn validate_lock_directory_rejects_symlink() {
        let outer = tempfile::tempdir().unwrap();
        let link = outer.path().join("link");
        symlink(outer.path(), &link).unwrap();
        assert!(open_and_validate_lock_directory(&link).is_err());
    }

    #[test]
    fn validate_lock_directory_rejects_world_writable_dir() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("locks");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_and_validate_lock_directory(&path).is_err());
    }

    #[test]
    fn validate_lock_directory_accepts_private_dir() {
        let parent = tempfile::tempdir().unwrap();
        let path = parent.path().join("locks");
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(open_and_validate_lock_directory(&path).is_ok());
    }

    #[test]
    fn open_lock_file_rejects_symlink() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir_fd = open_and_validate_lock_directory(dir.path()).unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"target").unwrap();
        // A private-mode decoy: only a symlink-rejecting open can fail here.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("lock");
        symlink(&target, &link).unwrap();
        assert!(open_lock_file(&dir_fd, "lock").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"target");
    }

    #[test]
    fn open_lock_file_creates_private_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir_fd = open_and_validate_lock_directory(dir.path()).unwrap();
        let path = dir.path().join("lock");
        let _file = open_lock_file(&dir_fd, "lock").unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
}

#[cfg(test)]
mod lock_eviction_tests {
    use super::*;

    #[test]
    fn local_path_mutex_never_evicts_a_held_key() {
        let held_key = PathBuf::from("/tmp/arma-gauntlet-held");
        let held = local_path_mutex(&held_key);
        // Saturate the bounded map with dummy keys; idle entries are evicted
        // but the held key must survive because its Arc is still held.
        for index in 0..(PATH_LOCK_MAP_CAPACITY * 2) {
            let key = PathBuf::from(format!("/tmp/arma-gauntlet-dummy-{index}"));
            local_path_mutex(&key);
        }
        let again = local_path_mutex(&held_key);
        assert!(
            Arc::ptr_eq(&again, &held),
            "held key must not be evicted while in use"
        );
    }
}

#[cfg(test)]
mod cleanup_live_stage_tests {
    use super::*;

    fn discover() -> (tempfile::TempDir, ProjectRoot) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        let root =
            ProjectRoot::discover(arma_domain::ProjectId::generate(), dir.path(), vec![]).unwrap();
        (dir, root)
    }

    #[test]
    fn cleanup_spares_the_current_live_stage_and_removes_stale() {
        let (dir, root) = discover();
        let parent = root.check_directory_path(Path::new("")).unwrap();
        let stage = Stage::new(&parent).unwrap();
        let live_name = stage.name.clone();

        let stale = dir.path().join(format!("{STAGE_PREFIX}crash-left"));
        std::fs::write(&stale, b"stale").unwrap();

        // Cleanup with zero min_age while the current operation's Stage is alive and locked.
        root.cleanup_stale_stages_older_than(Duration::ZERO)
            .unwrap();
        assert!(
            dir.path().join(&live_name).exists(),
            "the live stage must be protected by its flock"
        );
        assert!(!stale.exists(), "an unheld stale stage must be removed");

        // Fresh unlocked stage younger than STAGE_STALE_MIN_AGE is spared by default cleanup.
        let fresh = dir.path().join(format!("{STAGE_PREFIX}brand-new"));
        std::fs::write(&fresh, b"fresh").unwrap();
        root.cleanup_stale_stages().unwrap();
        assert!(
            fresh.exists(),
            "brand-new unlocked stage must be spared during staleness grace window"
        );
        root.cleanup_stale_stages_older_than(Duration::ZERO)
            .unwrap();
        assert!(!fresh.exists());

        // Dropping the stage performs its normal unlink.
        drop(stage);
        assert!(!dir.path().join(&live_name).exists());
    }

    #[test]
    fn cleanup_skips_a_stage_prefixed_directory_without_recursing() {
        let (dir, root) = discover();
        let stage_dir = dir.path().join(format!("{STAGE_PREFIX}dir"));
        std::fs::create_dir_all(stage_dir.join("inside")).unwrap();
        std::fs::write(stage_dir.join("inside/data.txt"), b"x").unwrap();
        root.cleanup_stale_stages_older_than(Duration::ZERO)
            .unwrap();
        assert!(
            stage_dir.exists(),
            "a stage-prefixed directory must be skipped, not removed"
        );
        assert!(stage_dir.join("inside/data.txt").exists());
    }
}

// ---------------------------------------------------------------------------
// Crash-left stage cleanup
// ---------------------------------------------------------------------------

impl ProjectRoot {
    /// Remove `.arma-write-*` stage entries left behind by crashed writers
    /// that are older than [`STAGE_STALE_MIN_AGE`].
    ///
    /// Directories inside the project are enumerated through confined
    /// project handles. A regular-file stage is removed only when no live
    /// writer holds an exclusive flock on it and its modification time is at
    /// least [`STAGE_STALE_MIN_AGE`] in the past; a stage symlink is unlinked
    /// itself (never followed); a stage-prefixed directory is skipped and
    /// never recursed into; protected and excluded directories are skipped.
    ///
    /// The traversal stack holds relative paths only: each directory is
    /// re-opened and re-confined when popped, so the scan never retains one
    /// file descriptor per discovered directory (which could exhaust the
    /// process descriptor limit on large trees).
    pub fn cleanup_stale_stages(&self) -> Result<(), PathError> {
        self.cleanup_stale_stages_older_than(STAGE_STALE_MIN_AGE)
    }

    /// Variant of [`ProjectRoot::cleanup_stale_stages`] with an explicit
    /// minimum staleness age.
    pub fn cleanup_stale_stages_older_than(&self, min_age: Duration) -> Result<(), PathError> {
        let mut stack: Vec<PathBuf> = vec![PathBuf::new()];
        while let Some(rel) = stack.pop() {
            let fd = match self.check_directory_path(&rel) {
                Ok(fd) => fd,
                // A directory that is excluded, unreadable, a nested
                // repository boundary, or vanished is skipped; the requested
                // root (empty rel) still fails closed for non-unavailable
                // errors such as RootChanged.
                Err(error) if crate::project_tools::unavailable(&error) => continue,
                Err(error) => return Err(error),
            };
            self.cleanup_stage_directory(&rel, &fd, min_age, &mut stack)?;
        }
        Ok(())
    }

    fn cleanup_stage_directory(
        &self,
        rel: &Path,
        fd: &OwnedFd,
        min_age: Duration,
        stack: &mut Vec<PathBuf>,
    ) -> Result<(), PathError> {
        let dir_iter = unix::Dir::read_from(fd).map_err(os_error)?;
        for item in dir_iter {
            let item = item.map_err(os_error)?;
            let name_bytes = item.file_name().to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let name = OsStr::from_bytes(name_bytes);
            // Stat the entry without following symlinks to classify it.
            let Some(stat) = entry(fd, name)? else {
                continue;
            };
            let kind = file_type(&stat);
            if name_bytes.starts_with(STAGE_PREFIX.as_bytes()) {
                match kind {
                    // Crash-left regular stage files: remove only when unheld
                    // and older than `min_age`.
                    FileType::RegularFile => {
                        remove_stage_file(fd, name, &stat, min_age)?;
                    }
                    // A symlink stage is removed itself via the confined parent
                    // fd; unlinkat never follows it, so an out-of-tree target is
                    // untouched.
                    FileType::Symlink => {
                        remove_stage_link(fd, name)?;
                    }
                    // Stage-prefixed directories, fifos, sockets, and devices are
                    // neither removed nor recursed into.
                    _ => {}
                }
                continue;
            }
            if kind == FileType::Directory {
                let child_rel = if rel.as_os_str().is_empty() {
                    PathBuf::from(name)
                } else {
                    rel.join(name)
                };
                // Skip protected names (e.g. `.git`, `.arma`, `.ssh`) and
                // excluded subtrees without opening or descending into them.
                if protected_name(name) || self.is_excluded_prefix(&child_rel) {
                    continue;
                }
                // Re-confined and opened when popped from the stack.
                stack.push(child_rel);
            }
        }
        Ok(())
    }
}

/// Unlink a stage symlink itself. The operation is confined to `dir_fd` and
/// never resolves the link target.
fn remove_stage_link(dir_fd: &OwnedFd, name: &OsStr) -> Result<(), PathError> {
    match unix::unlinkat(dir_fd, name, AtFlags::empty()) {
        Ok(()) => Ok(()),
        // Already gone.
        Err(Errno::NOENT) => Ok(()),
        // The entry was swapped for a non-removable kind (e.g. a directory):
        // leave it rather than recursing or forcing removal.
        Err(Errno::PERM) | Err(Errno::ISDIR) => Ok(()),
        Err(error) => Err(os_error(error)),
    }
}

fn stat_is_older_than(stat: &Stat, min_age: Duration) -> bool {
    if min_age.is_zero() {
        return true;
    }
    let Ok(mtime_secs) = u64::try_from(stat.st_mtime) else {
        return true;
    };
    let mtime_nanos = u32::try_from(stat.st_mtime_nsec).unwrap_or(0);
    let Some(mtime) = UNIX_EPOCH.checked_add(Duration::new(mtime_secs, mtime_nanos)) else {
        return false;
    };
    match SystemTime::now().duration_since(mtime) {
        Ok(age) => age >= min_age,
        Err(_) => false,
    }
}

/// Try to remove the stage file `name` in directory `dir_fd`. Returns
/// `true` when the file was unlinked; returns `false` when the stage is
/// held by a live writer (flock would block), younger than `min_age`, or
/// was replaced/vanished.
fn remove_stage_file(
    dir_fd: &OwnedFd,
    name: &OsStr,
    expected: &Stat,
    min_age: Duration,
) -> Result<bool, PathError> {
    // Open without following a replaced symlink and without blocking on a
    // swapped FIFO; the inode check below also rejects any swapped entry.
    let file = match unix::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(file) => file,
        Err(_) => return Ok(false),
    };
    let opened = match unix::fstat(&file) {
        Ok(opened) => opened,
        Err(error) => return Err(os_error(error)),
    };
    if !same_file(expected, &opened) {
        // The entry was replaced (for example by a symlink or another file);
        // leave it.
        return Ok(false);
    }
    if !stat_is_older_than(&opened, min_age) {
        return Ok(false);
    }
    match unix::flock(&file, unix::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {
            // Keep the exclusive flock held across `unlinkat` so no concurrent
            // actor can lock or swap the entry before removal completes.
            let removed = match unix::unlinkat(dir_fd, name, AtFlags::empty()) {
                Ok(()) => true,
                Err(Errno::NOENT) => false,
                Err(error) => return Err(os_error(error)),
            };
            drop(file);
            Ok(removed)
        }
        Err(error) if error == Errno::WOULDBLOCK => Ok(false),
        Err(error) => Err(os_error(error)),
    }
}
