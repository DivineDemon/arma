//! Local Git observation for the trusted workspace owner. Diff and status
//! bytes can contain private project data. Keep them in the control plane.
//! The owner supplies the Git executable and serializes worktree changes
//! during observation.

use std::{
    ffi::OsStr,
    fs,
    io::{self, Read},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::{Path, PathBuf},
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
    #[error("Git command did not exit successfully")]
    Command,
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

pub struct Repository<'a> {
    root: &'a ProjectRoot,
    git: PathBuf,
}

impl<'a> Repository<'a> {
    /// Open from the control plane with an absolute, trusted Git executable.
    pub fn open(root: &'a ProjectRoot, executable: &Path) -> Result<Self, GitError> {
        if !executable.is_absolute() {
            return Err(GitError::Command);
        }
        Ok(Self {
            root,
            git: fs::canonicalize(executable)?,
        })
    }

    pub fn snapshot(
        &self,
        cleanliness: Cleanliness,
        policy: &PermissionPolicy,
        subject: Subject,
        cancellation: &Cancellation,
    ) -> Result<Snapshot, GitError> {
        self.root.check_subject_root(subject)?;
        policy.authorize(subject, &[Effect::Read(self.root.path())])?;
        self.check_worktree(cancellation)?;
        let index = self.check_index(cancellation)?;

        let (head, code) =
            self.observe(&["rev-parse", "--verify", "--quiet", "HEAD"], cancellation)?;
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
            _ => return Err(GitError::Command),
        };
        let (status, _) = self.observe(
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--no-renames",
                "--untracked-files=all",
                "--ignore-submodules=dirty",
            ],
            cancellation,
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
        let (unstaged_diff, _) = self.observe(&diff, cancellation)?;
        diff.push("--cached");
        let (staged_diff, _) = self.observe(&diff, cancellation)?;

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
                let (bytes, mode) = read_untracked(
                    self.root,
                    Path::new(OsStr::from_bytes(path)),
                    policy,
                    subject,
                    &mut remaining,
                )?;
                field(&mut sha, path);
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

    fn check_index(&self, cancellation: &Cancellation) -> Result<Vec<u8>, GitError> {
        let (index, _) = self.observe(&["ls-files", "--stage", "-z"], cancellation)?;
        if index
            .split(|byte| *byte == 0)
            .any(|entry| entry.starts_with(b"160000 "))
        {
            return Err(GitError::Unsupported);
        }

        let (flags, _) = self.observe(&["ls-files", "-v", "-z"], cancellation)?;
        if flags
            .split(|byte| *byte == 0)
            .filter_map(|entry| entry.first())
            .any(|tag| *tag == b'S' || tag.is_ascii_lowercase())
        {
            return Err(GitError::Unsupported);
        }

        Ok(index)
    }

    fn check_worktree(&self, cancellation: &Cancellation) -> Result<(), GitError> {
        let (prefix, _) = self.observe(
            &["rev-parse", "--show-prefix", "--is-inside-work-tree"],
            cancellation,
        )?;
        if prefix != b"\ntrue\n" {
            return Err(GitError::WrongRoot);
        }

        let (keys, _) = self.observe(
            &["config", "--null", "--name-only", "--list", "--includes"],
            cancellation,
        )?;
        // Even read-only Git commands can invoke a clean filter while
        // comparing the worktree and index. Reject configured drivers.
        if keys
            .split(|byte| *byte == 0)
            .any(|key| key.starts_with(b"filter.") || key == b"core.worktree")
        {
            return Err(GitError::Unsupported);
        }
        Ok(())
    }

    fn observe(
        &self,
        args: &[&str],
        cancellation: &Cancellation,
    ) -> Result<(Vec<u8>, i32), GitError> {
        let (output, code) = self.command(args, cancellation)?;
        if code != 0 && !(code == 1 && args.last() == Some(&"HEAD")) {
            return Err(GitError::Command);
        }
        Ok((output, code))
    }

    fn command(
        &self,
        args: impl IntoIterator<Item = impl AsRef<OsStr>>,
        cancellation: &Cancellation,
    ) -> Result<(Vec<u8>, i32), GitError> {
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
                timeout: Duration::from_secs(15),
                stdout_bytes: LIMIT,
                stderr_bytes: 4096,
            },
            cancellation,
            &[
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_ALLOW_PROTOCOL", ""),
                ("GIT_NO_LAZY_FETCH", "1"),
                ("GIT_NO_REPLACE_OBJECTS", "1"),
                ("GIT_TERMINAL_PROMPT", "0"),
                ("LC_ALL", "C"),
            ]
            .map(|(key, value)| (key, OsStr::new(value))),
        )?;
        if evidence.outcome != Outcome::Exited {
            return Err(GitError::Command);
        }
        if evidence.stdout.truncated() {
            return Err(GitError::TooLarge);
        }
        let code = evidence
            .exit
            .and_then(|exit| exit.code)
            .ok_or(GitError::Command)?;
        Ok((evidence.stdout.content().to_vec(), code))
    }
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
