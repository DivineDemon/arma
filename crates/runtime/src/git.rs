//! Local Git observation for the trusted workspace owner. Diff and status
//! bytes can contain private project data. Keep them in the control plane.
//! The owner supplies the Git executable and serializes worktree changes
//! during observation.

use std::{
    ffi::OsStr,
    fs,
    io::{self, Read},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Component, Path, PathBuf},
    process::Command,
    time::Duration,
};

use arma_domain::Sha256Digest;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    paths::{PathError, ProjectRoot},
    permissions::{Denial, Effect, PermissionPolicy, Subject},
    subprocess::{self, Cancellation, Limits, Outcome, SupervisorError},
};

mod index;
mod onboarding;
pub use index::{FileIndex, IndexError, IndexedFile, SourceAnchor, Symbol, SymbolStatus};
pub mod worktrees;
pub use onboarding::RepositoryManifest;

const LIMIT: usize = 8 * 1024 * 1024;
/// Maximum number of stderr bytes retained in a [`GitError::Command`] payload.
const STDERR_SNIPPET_BYTES: usize = 2 * 1024;

pub const DEFAULT_GIT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_GIT_STDOUT_BYTES: usize = LIMIT;
pub const DEFAULT_GIT_STDERR_BYTES: usize = 4096;
pub const MAX_GIT_TIMEOUT: Duration = Duration::from_secs(60);
pub const MAX_GIT_STDOUT_BYTES: usize = LIMIT;
pub const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;

/// Classification of a tracked index entry from `git ls-files --stage`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexEntry {
    /// A regular file (index modes 100644/100755).
    File,
    /// A tracked symlink (index mode 120000).
    Symlink,
    /// A submodule gitlink (index mode 160000) pinned to `commit`.
    Submodule(String),
}

/// Execution limits for git invocations. Construction clamps to sane
/// maxima; the default preserves the historical behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitLimits {
    pub timeout: Duration,
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
}

impl GitLimits {
    /// Build limits from raw values, clamped to safe maxima.
    pub fn new(timeout: Duration, stdout_bytes: usize, stderr_bytes: usize) -> Self {
        Self {
            timeout: sanitize_timeout(timeout),
            stdout_bytes: sanitize_bytes(stdout_bytes, MAX_GIT_STDOUT_BYTES),
            stderr_bytes: sanitize_bytes(stderr_bytes, MAX_GIT_STDERR_BYTES),
        }
    }

    /// Clamp to the safe maxima (idempotent).
    pub fn sanitize(self) -> Self {
        Self {
            timeout: sanitize_timeout(self.timeout),
            stdout_bytes: sanitize_bytes(self.stdout_bytes, MAX_GIT_STDOUT_BYTES),
            stderr_bytes: sanitize_bytes(self.stderr_bytes, MAX_GIT_STDERR_BYTES),
        }
    }
}

fn sanitize_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        DEFAULT_GIT_TIMEOUT
    } else if timeout > MAX_GIT_TIMEOUT {
        MAX_GIT_TIMEOUT
    } else {
        timeout
    }
}

fn sanitize_bytes(bytes: usize, max: usize) -> usize {
    if bytes < subprocess::TRUNCATION_MARKER.len() {
        subprocess::TRUNCATION_MARKER.len()
    } else if bytes > max {
        max
    } else {
        bytes
    }
}

impl Default for GitLimits {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_GIT_TIMEOUT,
            stdout_bytes: DEFAULT_GIT_STDOUT_BYTES,
            stderr_bytes: DEFAULT_GIT_STDERR_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanliness {
    RequireClean,
    PreserveDirty,
}

#[derive(PartialEq, Eq)]
pub struct Snapshot {
    /// None when HEAD points at a branch with no commits yet.
    pub head: Option<String>,
    /// Git porcelain v1, NUL-delimited, with repository-relative paths.
    pub status: Vec<u8>,
    pub staged_diff: Vec<u8>,
    pub unstaged_diff: Vec<u8>,
    /// Includes untracked file content even though Git diff omits it.
    pub fingerprint: Sha256Digest,
}

impl Snapshot {
    pub fn is_clean(&self) -> bool {
        self.status.is_empty()
    }
}

#[derive(Debug, Error)]
pub enum GitError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error(transparent)]
    Process(#[from] SupervisorError),
    #[error("Git observation I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("Git command `{program}` did not exit successfully (exit code {exit_code}): {stderr}")]
    Command {
        program: String,
        exit_code: i32,
        stderr: String,
    },
    #[error("Git command exceeded its configured timeout")]
    Timeout,
    #[error("Git observation exceeded its byte limit")]
    TooLarge,
    #[error("Git did not identify this directory as the worktree root")]
    WrongRoot,
    #[error("Git returned malformed observation data")]
    Output,
    #[error(
        "Git worktree filters, submodules, or hidden index entries require a separate observation policy"
    )]
    Unsupported,
    #[error("repository has existing staged, unstaged, or untracked changes")]
    Dirty,
    #[error("worktree changed during repository inventory")]
    ChangedDuringCapture,
}

impl GitError {
    /// Build the `Command` error for a git invocation that did not exit
    /// successfully. The stderr snippet is bounded and redacted.
    pub fn command_failure(program: &Path, exit_code: i32, stderr: &str) -> Self {
        Self::Command {
            program: program.display().to_string(),
            exit_code,
            stderr: redact_stderr(stderr),
        }
    }
}

pub struct Repository<'a> {
    root: &'a ProjectRoot,
    git: PathBuf,
    limits: GitLimits,
}

impl<'a> Repository<'a> {
    /// Open from the control plane with an absolute, trusted Git executable.
    pub fn open(root: &'a ProjectRoot, executable: &Path) -> Result<Self, GitError> {
        Self::open_with_limits(root, executable, GitLimits::default())
    }

    /// Open with explicit execution limits.
    pub fn open_with_limits(
        root: &'a ProjectRoot,
        executable: &Path,
        limits: GitLimits,
    ) -> Result<Self, GitError> {
        if !executable.is_absolute() {
            return Err(GitError::command_failure(executable, -1, ""));
        }
        Ok(Self {
            root,
            git: fs::canonicalize(executable)?,
            limits: limits.sanitize(),
        })
    }

    pub fn snapshot(
        &self,
        cleanliness: Cleanliness,
        policy: &PermissionPolicy,
        subject: Subject,
        cancellation: &Cancellation,
    ) -> Result<Snapshot, GitError> {
        self.snapshot_with_limits(self.limits, cleanliness, policy, subject, cancellation)
    }

    pub fn snapshot_with_limits(
        &self,
        limits: GitLimits,
        cleanliness: Cleanliness,
        policy: &PermissionPolicy,
        subject: Subject,
        cancellation: &Cancellation,
    ) -> Result<Snapshot, GitError> {
        let limits = limits.sanitize();
        self.root.check_subject_root(subject)?;
        policy.authorize(subject, &[Effect::Read(self.root.path())])?;
        self.check_worktree(cancellation, &limits)?;
        let index = self.check_index(cancellation, &limits)?;
        // Symlink and submodule gitlink entries are recorded from the index
        // without opening or following them.
        let index_entries = parse_index(&index)?;
        let (head, code) = self.command(
            ["rev-parse", "--verify", "--quiet", "HEAD"],
            cancellation,
            &limits,
        )?;
        let head = match code {
            0 => {
                let id = std::str::from_utf8(&head)
                    .map_err(|_| GitError::Output)?
                    .strip_suffix('\n')
                    .ok_or(GitError::Output)?;
                if !matches!(id.len(), 40 | 64) || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(GitError::Output);
                }
                Some(id.to_owned())
            }
            1 if head.is_empty() => None,
            _ => return Err(GitError::command_failure(&self.git, code, "")),
        };
        let (status, _) = self.command(
            [
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
                "--ignore-submodules=dirty",
            ],
            cancellation,
            &limits,
        )?;
        if cleanliness == Cleanliness::RequireClean && !status.is_empty() {
            return Err(GitError::Dirty);
        }

        // Git reads tracked content directly. Apply exclusions before asking
        // it for either staged or unstaged patch bytes.
        for record in status
            .split(|byte| *byte == 0)
            .filter(|row| !row.is_empty())
        {
            let path = Path::new(OsStr::from_bytes(status_path(record)?));
            // Status paths must name repository-relative paths so symlinked
            // entries are never resolved outside the root.
            ensure_repo_relative(path)?;
            if index_entries
                .get(path)
                .is_some_and(|entry| !matches!(entry, IndexEntry::File))
            {
                // Tracked symlinks and submodule gitlinks are recorded as
                // entries; their targets are never opened or followed.
                continue;
            }
            if path_is_symlink(self.root, path) {
                continue;
            }
            // Preflight the same confined path used by project reads. Git
            // reads by name after this check, under the owner's quiescence
            // contract. A deleted path can still contribute an index diff.
            match self.root.open_read(path, policy, subject) {
                Ok(_) => {}
                Err(PathError::Io(error))
                    if record[..2].contains(&b'D') && error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }

        let mut diff = vec![
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--binary",
            "--full-index",
            "--no-color",
            "--ignore-submodules=dirty",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ];
        let (unstaged_diff, _) = self.command(&diff, cancellation, &limits)?;
        diff.push("--cached");
        let (staged_diff, _) = self.command(&diff, cancellation, &limits)?;

        let mut sha = Sha256::new();
        for bytes in [
            b"arma-git-baseline-v1".as_slice(),
            head.as_deref().unwrap_or_default().as_bytes(),
            &index,
            &status,
            &staged_diff,
            &unstaged_diff,
        ] {
            field(&mut sha, bytes);
        }
        let mut remaining = LIMIT;
        for record in status.split(|byte| *byte == 0) {
            if let Some(path) = record.strip_prefix(b"?? ") {
                let path = Path::new(OsStr::from_bytes(path));
                ensure_repo_relative(path)?;
                if index_entries
                    .get(path)
                    .is_some_and(|entry| !matches!(entry, IndexEntry::File))
                    || path_is_symlink(self.root, path)
                {
                    // Record the symlink entry (path plus a symlink
                    // marker) without following the link.
                    field(&mut sha, path.as_os_str().as_encoded_bytes());
                    field(&mut sha, b"arma-git-symlink".as_slice());
                    continue;
                }
                let (bytes, mode) =
                    read_untracked(self.root, path, policy, subject, &mut remaining)?;
                field(&mut sha, path.as_os_str().as_encoded_bytes());
                field(&mut sha, &mode.to_be_bytes());
                field(&mut sha, &bytes);
            }
        }
        self.root.check_subject_root(subject)?;
        Ok(Snapshot {
            head,
            status,
            staged_diff,
            unstaged_diff,
            fingerprint: Sha256Digest(sha.finalize().into()),
        })
    }

    fn check_index(
        &self,
        cancellation: &Cancellation,
        limits: &GitLimits,
    ) -> Result<Vec<u8>, GitError> {
        let (index, _) = self.command(["ls-files", "--stage", "-z"], cancellation, limits)?;
        let (flags, _) = self.command(["ls-files", "-v", "-z"], cancellation, limits)?;
        if flags
            .split(|byte| *byte == 0)
            .filter_map(|entry| entry.first())
            .any(|tag| *tag == b'S' || tag.is_ascii_lowercase())
        {
            return Err(GitError::Unsupported);
        }
        Ok(index)
    }

    fn check_worktree(
        &self,
        cancellation: &Cancellation,
        limits: &GitLimits,
    ) -> Result<(), GitError> {
        let (prefix, _) = self.command(
            ["rev-parse", "--show-prefix", "--is-inside-work-tree"],
            cancellation,
            limits,
        )?;
        if prefix != b"\ntrue\n" {
            return Err(GitError::WrongRoot);
        }

        let (keys, _) = self.command(
            ["config", "--null", "--name-only", "--list", "--includes"],
            cancellation,
            limits,
        )?;
        // Even read-only Git commands can invoke a clean filter while
        // comparing the worktree and index. Reject configured drivers and
        // dangerous repository-local execution keys.
        if keys.split(|byte| *byte == 0).any(|key| {
            key.starts_with(b"filter.") || key == b"core.worktree" || is_unsafe_config_key(key)
        }) {
            return Err(GitError::Unsupported);
        }
        Ok(())
    }

    fn command(
        &self,
        args: impl IntoIterator<Item = impl AsRef<OsStr>>,
        cancellation: &Cancellation,
        limits: &GitLimits,
    ) -> Result<(Vec<u8>, i32), GitError> {
        // Materialize arguments once so the unborn-HEAD probe can be
        // identified precisely before the vector is moved into the Command.
        let args: Vec<std::ffi::OsString> = args
            .into_iter()
            .map(|arg| arg.as_ref().to_os_string())
            .collect();
        // Only `rev-parse --verify --quiet HEAD` against an unborn branch is
        // allowed to surface exit 1 with empty stdout (an existing,
        // commit-less repository). Any other command exiting 1 is a failure.
        let unborn_head_probe = args.first().and_then(|arg| arg.to_str()) == Some("rev-parse")
            && args.last().and_then(|arg| arg.to_str()) == Some("HEAD");
        let mut command = Command::new(&self.git);
        command
            .args([
                "--no-optional-locks",
                "--no-pager",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "status.relativePaths=false",
                "-c",
                "diff.algorithm=myers",
                "-c",
                "diff.mnemonicPrefix=false",
                "-c",
                "submodule.recurse=false",
                "-c",
                "core.sparseCheckout=false",
            ])
            .args(args);
        let evidence = subprocess::supervise_with_env(
            command,
            self.root.path(),
            Limits {
                timeout: limits.timeout,
                stdout_bytes: limits.stdout_bytes,
                stderr_bytes: limits.stderr_bytes,
            },
            cancellation,
            &[
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_ALLOW_PROTOCOL", ""),
                ("GIT_NO_LAZY_FETCH", "1"),
                ("GIT_NO_REPLACE_OBJECTS", "1"),
                ("GIT_TERMINAL_PROMPT", "0"),
                ("GIT_LFS_SKIP_SMUDGE", "1"),
                ("LC_ALL", "C"),
            ]
            .map(|(key, value)| (key, OsStr::new(value))),
        )?;
        match evidence.outcome {
            Outcome::Exited => {}
            Outcome::TimedOut => return Err(GitError::Timeout),
            Outcome::Cancelled => {
                return Err(GitError::command_failure(&self.git, -1, ""));
            }
        }
        if evidence.stdout.truncated() {
            return Err(GitError::TooLarge);
        }
        let code = evidence
            .exit
            .and_then(|exit| exit.code)
            .ok_or_else(|| GitError::command_failure(&self.git, -1, ""))?;
        // The unborn-HEAD rev-parse reports "not found" as exit 1 with empty
        // stdout; that single observation is tolerated (the caller maps the
        // empty head to `None`). Every other non-zero exit is a failure.
        let unborn_head = unborn_head_probe && code == 1 && evidence.stdout.content().is_empty();
        if code != 0 && !unborn_head {
            let stderr = String::from_utf8_lossy(evidence.stderr.content()).into_owned();
            return Err(GitError::command_failure(&self.git, code, &stderr));
        }
        Ok((evidence.stdout.content().to_vec(), code))
    }
}

fn is_unsafe_config_key(key: &[u8]) -> bool {
    let Ok(key) = std::str::from_utf8(key) else {
        return true;
    };
    if matches!(
        key,
        "core.sshCommand"
            | "core.askPass"
            | "credential.helper"
            | "core.alternateRefsCommand"
            | "core.gitProxy"
            | "uploadpack.packObjectsHook"
            | "core.symlinks"
    ) {
        return true;
    }
    key.starts_with("merge.") && key.contains("driver")
}

fn read_untracked(
    root: &ProjectRoot,
    path: &Path,
    policy: &PermissionPolicy,
    subject: Subject,
    remaining: &mut usize,
) -> Result<(Vec<u8>, u32), GitError> {
    let file = root.open_read(path, policy, subject)?;
    let mut bytes = Vec::new();
    (&file)
        .take((*remaining + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > *remaining {
        return Err(GitError::TooLarge);
    }
    *remaining -= bytes.len();
    Ok((bytes, file.metadata()?.permissions().mode()))
}

fn field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn status_path(record: &[u8]) -> Result<&[u8], GitError> {
    if record.get(2) != Some(&b' ') || record.len() < 4 {
        return Err(GitError::Output);
    }
    Ok(&record[3..])
}

/// Validate that a repository-relative path stays inside the root: no
/// absolute paths and no `..` traversal components.
fn ensure_repo_relative(path: &Path) -> Result<(), GitError> {
    if path.is_absolute() {
        return Err(GitError::Output);
    }
    for component in path.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(GitError::Output);
        }
    }
    Ok(())
}

/// Report whether `path` names a symlink, without following it.
fn path_is_symlink(root: &ProjectRoot, path: &Path) -> bool {
    let full = root.path().join(path);
    fs::symlink_metadata(&full)
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(false)
}

/// Bound and redact a stderr snippet for error reporting.
fn redact_stderr(stderr: &str) -> String {
    let bounded: Vec<u8> = stderr
        .as_bytes()
        .iter()
        .copied()
        .take(STDERR_SNIPPET_BYTES)
        .filter(|byte| *byte != 0)
        .collect();
    String::from_utf8_lossy(&bounded).into_owned()
}

/// Parse `git ls-files --stage -z` records into path-keyed entry
/// classifications. Submodule gitlinks are recorded with their commit
/// pointer; they are never descended into.
fn parse_index(bytes: &[u8]) -> Result<std::collections::BTreeMap<PathBuf, IndexEntry>, GitError> {
    let mut entries = std::collections::BTreeMap::new();
    for record in bytes.split(|byte| *byte == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else {
            return Err(GitError::Output);
        };
        let (header, path_bytes) = record.split_at(tab);
        let path_bytes = &path_bytes[1..];
        let header = std::str::from_utf8(header).map_err(|_| GitError::Output)?;
        let mut fields = header.split(' ');
        let mode = fields.next().ok_or(GitError::Output)?;
        let sha = fields.next().ok_or(GitError::Output)?;
        let stage = fields.next().ok_or(GitError::Output)?;
        if fields.next().is_some() || stage.is_empty() {
            return Err(GitError::Output);
        }
        let path = PathBuf::from(OsStr::from_bytes(path_bytes));
        ensure_repo_relative(&path)?;
        let entry = match mode {
            "100644" | "100755" => IndexEntry::File,
            "120000" => IndexEntry::Symlink,
            "160000" => IndexEntry::Submodule(sha.to_owned()),
            _ => return Err(GitError::Output),
        };
        entries.insert(path, entry);
    }
    Ok(entries)
}
