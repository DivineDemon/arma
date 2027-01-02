//! The coordinator supplies the active subject from lease state and owns the
//! private allocation directory. Quiesce a worker before removing its checkout.

use std::os::unix::fs::{DirBuilderExt, MetadataExt};

use super::*;

pub mod results;

#[derive(Debug, Error)]
pub enum WorktreeError {
    #[error(transparent)]
    Git(#[from] GitError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Permission(#[from] Denial),
    #[error("worktree lifecycle I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("allocation directory must be private and separate from the source and Git metadata")]
    UnsafeStorage,
    #[error("worktree allocation requires a committed snapshot")]
    MissingBase,
    #[error("this lease already has an allocation slot")]
    Occupied,
    #[error("worktree registration or owner does not match the allocation")]
    Ownership,
    #[error("worktree contains changes that must be collected before cleanup")]
    Dirty,
    #[error("Git allocation could not be confirmed. Inspect lease slot {slot:?}")]
    Allocation {
        slot: PathBuf,
        #[source]
        source: GitError,
    },
}

pub struct Allocator<'repo, 'project> {
    repository: &'repo Repository<'project>,
    storage: PathBuf,
    device: u64,
    inode: u64,
}

pub struct Worktree {
    root: ProjectRoot,
    owner: Subject,
    branch: String,
    base: String,
    slot: PathBuf,
    source: PathBuf,
    checkout_removed: bool,
    slot_identity: (u64, u64),
    cleaned: Option<Cleanup>,
    retained_tip: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    Removed,
    BranchRetained,
}

impl Worktree {
    pub fn root(&self) -> &ProjectRoot {
        &self.root
    }

    pub fn branch(&self) -> &str {
        &self.branch
    }

    pub fn base(&self) -> &str {
        &self.base
    }
}

impl<'repo, 'project> Allocator<'repo, 'project> {
    /// Use a pre-created directory owned by the harness user with mode 0700.
    pub fn open(
        repository: &'repo Repository<'project>,
        storage: &Path,
    ) -> Result<Self, WorktreeError> {
        let storage = storage.canonicalize()?;
        let stat = private_directory(&storage)?;
        if overlaps(&storage, repository.root.path()) {
            return Err(WorktreeError::UnsafeStorage);
        }
        Ok(Self {
            repository,
            storage,
            device: stat.dev(),
            inode: stat.ino(),
        })
    }

    /// Allocate from the snapshot's commit. Dirty bytes in the source index
    /// and worktree remain with the owner.
    pub fn allocate(
        &self,
        snapshot: &Snapshot,
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<Worktree, WorktreeError> {
        let slot = self.slot(active);
        self.check_lifecycle(&slot, policy, active, cancel)?;
        let base = snapshot
            .head
            .as_deref()
            .filter(|head| object_id(head))
            .ok_or(WorktreeError::MissingBase)?;
        let kind = successful(self.repository.command(
            ["cat-file", "-t", base],
            cancel,
            &self.repository.limits,
        )?)?;
        if kind != b"commit\n" {
            return Err(WorktreeError::MissingBase);
        }
        let tree = successful(self.repository.command(
            ["ls-tree", "-rz", base],
            cancel,
            &self.repository.limits,
        )?)?;
        if tree
            .split(|byte| *byte == 0)
            .any(|entry| entry.starts_with(b"160000 "))
        {
            return Err(GitError::Unsupported.into());
        }

        match fs::DirBuilder::new().mode(0o700).create(&slot) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(WorktreeError::Occupied);
            }
            Err(error) => return Err(error.into()),
        }
        let stat = private_directory(&slot)?;
        let home = slot.join("home");
        let temporary = slot.join("tmp");
        if let Err(error) = fs::DirBuilder::new()
            .mode(0o700)
            .create(&home)
            .and_then(|()| fs::DirBuilder::new().mode(0o700).create(&temporary))
        {
            let _ = fs::remove_dir(&home);
            let _ = fs::remove_dir(&slot);
            return Err(error.into());
        }
        let branch = format!("arma/{}", active.lease_id);
        let checkout = slot.join("checkout");
        let reference = format!("refs/heads/{branch}");
        let added = self
            .repository
            .command(
                [
                    "worktree",
                    "add",
                    "--no-track",
                    "--no-guess-remote",
                    "--checkout",
                    "-b",
                    &branch,
                    "--",
                ]
                .map(OsStr::new)
                .into_iter()
                .chain([checkout.as_os_str(), OsStr::new(base)]),
                cancel,
                &self.repository.limits,
            )
            .and_then(successful);
        if let Err(source) = added {
            // Reclaim the reservation only after Git confirms there is no
            // registration for either the path or the ref.
            let recovery = Cancellation::default();
            if matches!(
                self.registration(&checkout, &reference, &recovery),
                Ok(Registration::Missing)
            ) && matches!(self.ref_tip(&reference, &recovery), Ok(None))
            {
                let _ = fs::remove_dir(&checkout);
                let _ = fs::remove_dir(&home);
                let _ = fs::remove_dir(&temporary);
                let _ = fs::remove_dir(&slot);
            }
            return Err(WorktreeError::Allocation { slot, source });
        }

        // Checkout succeeded. Finish checking ownership even if the
        // coordinator cancelled while the operation was committing.
        let verification = Cancellation::default();
        let root = (|| -> Result<ProjectRoot, GitError> {
            if self.registration(&checkout, &reference, &verification)? != Registration::Owned
                || self.ref_tip(&reference, &verification)?.as_deref() != Some(base.as_bytes())
            {
                return Err(GitError::WrongRoot);
            }
            Ok(self
                .repository
                .root
                .worker_checkout(&checkout, active, home, temporary)?)
        })()
        .map_err(|source| WorktreeError::Allocation {
            slot: slot.clone(),
            source,
        })?;
        Ok(Worktree {
            root,
            owner: active,
            branch,
            base: base.into(),
            slot,
            source: self.repository.root.path().into(),
            checkout_removed: false,
            slot_identity: (stat.dev(), stat.ino()),
            cleaned: None,
            retained_tip: None,
        })
    }

    /// Remove an owned, clean checkout. Retain the branch when it holds commits
    /// beyond the base so its work remains available for collection.
    pub fn cleanup(
        &self,
        worktree: &mut Worktree,
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<Cleanup, WorktreeError> {
        if worktree.owner != active
            || worktree.slot != self.slot(active)
            || worktree.source != self.repository.root.path()
        {
            return Err(WorktreeError::Ownership);
        }
        self.check_lifecycle(&worktree.slot, policy, active, cancel)?;
        if let Some(cleanup) = worktree.cleaned {
            return Ok(cleanup);
        }
        let stat = private_directory(&worktree.slot)?;
        if (stat.dev(), stat.ino()) != worktree.slot_identity {
            return Err(WorktreeError::Ownership);
        }
        let reference = format!("refs/heads/{}", worktree.branch);
        let path = worktree.root.path();
        let registration = self.registration(path, &reference, cancel)?;
        match (worktree.checkout_removed, registration) {
            (false, Registration::Owned) => {
                worktree.root.check_subject_root(active)?;
                let repo = Repository::open(&worktree.root, &self.repository.git)?;
                repo.check_worktree(cancel, &repo.limits)?;
                repo.check_index(cancel, &repo.limits)?;
                // Include ignored files so cleanup cannot erase private output
                // that Git's ordinary clean check would omit.
                let status = successful(repo.command(
                    [
                        "status",
                        "--porcelain=v1",
                        "-z",
                        "--untracked-files=all",
                        "--ignored=matching",
                        "--ignore-submodules=none",
                    ],
                    cancel,
                    &repo.limits,
                )?)?;
                if !status.is_empty() {
                    return Err(WorktreeError::Dirty);
                }
                successful(self.repository.command(
                    [
                        OsStr::new("worktree"),
                        OsStr::new("remove"),
                        OsStr::new("--"),
                        path.as_os_str(),
                    ],
                    cancel,
                    &self.repository.limits,
                )?)?;
                worktree.checkout_removed = true;
            }
            (true, Registration::Missing) => {}
            (false, Registration::Missing)
                if fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound) =>
            {
                worktree.checkout_removed = true;
            }
            _ => return Err(WorktreeError::Ownership),
        }

        let tip = self.ref_tip(&reference, cancel)?;
        let mut cleanup = Cleanup::Removed;
        let mut retained_tip = None;
        if let Some(tip) = tip {
            if tip == worktree.base.as_bytes() {
                successful(self.repository.command(
                    ["update-ref", "--no-deref", "-d", &reference, &worktree.base],
                    cancel,
                    &self.repository.limits,
                )?)?;
            } else {
                let tip = String::from_utf8(tip).map_err(|_| GitError::Output)?;
                if !object_id(&tip) {
                    return Err(GitError::Output.into());
                }
                retained_tip = Some(tip);
                cleanup = Cleanup::BranchRetained;
            }
        }
        // Scratch is reserved by the coordinator. Preserve any unexpected
        // files outside these two owned directories.
        for directory in ["home", "tmp"] {
            remove_scratch(&worktree.slot.join(directory))?;
        }
        match fs::remove_dir(&worktree.slot) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        worktree.retained_tip = retained_tip;
        worktree.cleaned = Some(cleanup);
        Ok(cleanup)
    }

    fn slot(&self, active: Subject) -> PathBuf {
        self.storage.join(active.lease_id.to_string())
    }

    fn check_lifecycle(
        &self,
        slot: &Path,
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<(), WorktreeError> {
        let root = self.repository.root;
        root.check_subject_root(active)?;
        policy.authorize(active, &[Effect::Read(root.path()), Effect::Write(slot)])?;
        let stat = private_directory(&self.storage)?;
        if (stat.dev(), stat.ino()) != (self.device, self.inode) {
            return Err(WorktreeError::UnsafeStorage);
        }
        self.repository
            .check_worktree(cancel, &self.repository.limits)?;
        let common = successful(self.repository.command(
            ["rev-parse", "--path-format=absolute", "--git-common-dir"],
            cancel,
            &self.repository.limits,
        )?)?;
        let common = common.strip_suffix(b"\n").ok_or(GitError::Output)?;
        let common = Path::new(OsStr::from_bytes(common)).canonicalize()?;
        if overlaps(&self.storage, &common) {
            return Err(WorktreeError::UnsafeStorage);
        }
        Ok(())
    }

    fn registration(
        &self,
        checkout: &Path,
        reference: &str,
        cancel: &Cancellation,
    ) -> Result<Registration, GitError> {
        let list = successful(self.repository.command(
            ["worktree", "list", "--porcelain", "-z"],
            cancel,
            &self.repository.limits,
        )?)?;
        let mut registration = Registration::Missing;
        let mut fields = list.split(|byte| *byte == 0);
        while let Some(first) = fields.next() {
            if first.is_empty() {
                break;
            }
            let path = first.strip_prefix(b"worktree ").ok_or(GitError::Output)?;
            let matching_path = path == checkout.as_os_str().as_bytes();
            let mut matching_branch = false;
            for field in fields.by_ref().take_while(|field| !field.is_empty()) {
                matching_branch |= field.strip_prefix(b"branch ") == Some(reference.as_bytes());
            }
            match (matching_path, matching_branch) {
                (true, true) if registration == Registration::Missing => {
                    registration = Registration::Owned
                }
                (true, _) | (_, true) => return Ok(Registration::Other),
                _ => {}
            }
        }
        Ok(registration)
    }

    fn ref_tip(&self, reference: &str, cancel: &Cancellation) -> Result<Option<Vec<u8>>, GitError> {
        let (tip, stderr, code) = self.repository.command_raw(
            ["rev-parse", "--verify", "--quiet", reference],
            cancel,
            &self.repository.limits,
        )?;
        match (tip, code) {
            (tip, 0) => Ok(Some(
                tip.strip_suffix(b"\n").ok_or(GitError::Output)?.into(),
            )),
            (tip, 1) if tip.is_empty() => Ok(None),
            (_, code) => {
                let stderr = String::from_utf8_lossy(&stderr);
                Err(GitError::command_failure(
                    &self.repository.git,
                    code,
                    &stderr,
                ))
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Registration {
    Missing,
    Owned,
    Other,
}

fn private_directory(path: &Path) -> Result<fs::Metadata, WorktreeError> {
    let stat = fs::symlink_metadata(path)?;
    if !stat.is_dir()
        || stat.mode() & 0o777 != 0o700
        || stat.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(WorktreeError::UnsafeStorage);
    }
    Ok(stat)
}

fn remove_scratch(path: &Path) -> Result<(), WorktreeError> {
    match private_directory(path) {
        Ok(_) => Ok(fs::remove_dir_all(path)?),
        Err(WorktreeError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn overlaps(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

fn object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn successful((stdout, code): (Vec<u8>, i32)) -> Result<Vec<u8>, GitError> {
    if code == 0 {
        Ok(stdout)
    } else {
        Err(GitError::command_failure(Path::new("git"), code, ""))
    }
}
