//! The coordinator supplies the active subject from lease state and owns the
//! private allocation directory. Quiesce a worker before removing its checkout.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    sync::{Arc, Mutex, OnceLock},
};

use arma_domain::LeaseId;
use rustix::fs::{self as unix, FileType, FlockOperation, Mode, OFlags};

use super::*;

pub mod results;

const REPO_LOCK_DIR_NAME: &str = "arma-git-locks";
const REPO_LOCK_DIR_MODE: u32 = 0o700;
const REPO_LOCK_FILE_MODE: u32 = 0o600;
const DROP_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Optional flags controlling [`Allocator::cleanup_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CleanupOptions {
    /// When `true`, allow removing a checkout that contains only Git-ignored
    /// entries (such as Cargo `target/` build outputs). Tracked modifications
    /// and non-ignored untracked files still fail closed with
    /// [`WorktreeError::Dirty`].
    pub force_ignored: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SlotStatus {
    Active,
    OrphanedSlot,
    StaleRegistration,
    RetainedBranch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeRecord {
    pub lease_id: Option<LeaseId>,
    pub slot: Option<PathBuf>,
    pub checkout: Option<PathBuf>,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub status: SlotStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub pruned_registrations: usize,
    pub removed_slots: Vec<PathBuf>,
    pub removed_branches: Vec<String>,
    pub retained_branches: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedBranch {
    pub lease_id: Option<LeaseId>,
    pub branch: String,
    pub tip: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoverReport {
    pub removed_worktrees: Vec<PathBuf>,
    pub pruned_registrations: usize,
    pub removed_slots: Vec<PathBuf>,
    pub removed_branches: Vec<String>,
    pub retained_branches: Vec<RetainedBranch>,
}

pub struct Allocator<'repo, 'project> {
    repository: &'repo Repository<'project>,
    storage: PathBuf,
    git_common_dir: PathBuf,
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
    git: PathBuf,
    git_common_dir: PathBuf,
    limits: GitLimits,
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

impl Drop for Worktree {
    fn drop(&mut self) {
        if self.cleaned.is_some() {
            return;
        }
        let drop_limits = GitLimits::new(
            DROP_CLEANUP_TIMEOUT.min(self.limits.timeout),
            self.limits.stdout_bytes,
            self.limits.stderr_bytes,
        );
        let cancel = Cancellation::default();
        with_repo_lock_infallible(&self.git_common_dir, || {
            let Ok(stat) = private_directory(&self.slot) else {
                return;
            };
            if (stat.dev(), stat.ino()) != self.slot_identity {
                return;
            }
            let reference = format!("refs/heads/{}", self.branch);
            let checkout = self.slot.join("checkout");

            if !self.checkout_removed {
                let _ = run_git_raw(
                    &self.git,
                    &self.source,
                    [
                        OsStr::new("worktree"),
                        OsStr::new("remove"),
                        OsStr::new("--force"),
                        OsStr::new("--"),
                        checkout.as_os_str(),
                    ],
                    &cancel,
                    &drop_limits,
                );
                let _ = run_git_raw(
                    &self.git,
                    &self.source,
                    ["worktree", "prune", "--expire=now"],
                    &cancel,
                    &drop_limits,
                );
            }

            if let Ok((tip, _, 0)) = run_git_raw(
                &self.git,
                &self.source,
                ["rev-parse", "--verify", "--quiet", &reference],
                &cancel,
                &drop_limits,
            ) && let Some(tip) = tip.strip_suffix(b"\n")
                && tip == self.base.as_bytes()
            {
                let _ = run_git_raw(
                    &self.git,
                    &self.source,
                    ["update-ref", "--no-deref", "-d", &reference, &self.base],
                    &cancel,
                    &drop_limits,
                );
            }

            // Only remove the slot directory after verifying Git no longer
            // holds a registration pointing at this checkout.
            if let Ok((list, _, 0)) = run_git_raw(
                &self.git,
                &self.source,
                ["worktree", "list", "--porcelain", "-z"],
                &cancel,
                &drop_limits,
            ) && matches!(
                parse_registration(&list, &checkout, &reference),
                Ok(Registration::Missing)
            ) {
                let _ = remove_slot_tree(&self.slot, self.slot_identity);
                self.checkout_removed = true;
            }
            self.cleaned = Some(Cleanup::Removed);
        });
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
        let git_common_dir = resolve_git_common_dir(repository, &Cancellation::default())?;
        if overlaps(&storage, &git_common_dir) {
            return Err(WorktreeError::UnsafeStorage);
        }
        Ok(Self {
            repository,
            storage,
            git_common_dir,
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
        self.allocate_with_verifier(
            snapshot,
            policy,
            active,
            cancel,
            |checkout, active, h, t| self.repository.root.worker_checkout(checkout, active, h, t),
        )
    }

    fn allocate_with_verifier<F>(
        &self,
        snapshot: &Snapshot,
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
        verify_checkout: F,
    ) -> Result<Worktree, WorktreeError>
    where
        F: FnOnce(&Path, Subject, PathBuf, PathBuf) -> Result<ProjectRoot, PathError>,
    {
        let slot = self.slot(active);
        with_repo_lock(&self.git_common_dir, || {
            self.check_lifecycle(&slot, policy, active, cancel)?;
            let base = snapshot
                .head
                .as_deref()
                .filter(|head| object_id(head))
                .ok_or(WorktreeError::MissingBase)?;
            let kind = successful(
                self.repository.command(
                    ["cat-file", "-t", base],
                    cancel,
                    &self.repository.limits,
                )?,
                &self.repository.git,
            )?;
            if kind != b"commit\n" {
                return Err(WorktreeError::MissingBase);
            }
            let tree = successful(
                self.repository.command(
                    ["ls-tree", "-rz", base],
                    cancel,
                    &self.repository.limits,
                )?,
                &self.repository.git,
            )?;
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
            let stat = match private_directory(&slot) {
                Ok(stat) => stat,
                Err(error) => {
                    let _ = fs::remove_dir(&slot);
                    return Err(error);
                }
            };
            let slot_identity = (stat.dev(), stat.ino());
            let home = slot.join("home");
            let temporary = slot.join("tmp");
            if let Err(error) = fs::DirBuilder::new()
                .mode(0o700)
                .create(&home)
                .and_then(|()| fs::DirBuilder::new().mode(0o700).create(&temporary))
            {
                let _ = remove_slot_tree(&slot, slot_identity);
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
                .and_then(|out| successful(out, &self.repository.git));
            if let Err(source) = added {
                self.cleanup_failed_allocation(&slot, &checkout, &reference, base, slot_identity);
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
                Ok(verify_checkout(&checkout, active, home, temporary)?)
            })();
            let root = match root {
                Ok(root) => root,
                Err(source) => {
                    self.cleanup_failed_allocation(
                        &slot,
                        &checkout,
                        &reference,
                        base,
                        slot_identity,
                    );
                    return Err(WorktreeError::Allocation { slot, source });
                }
            };
            Ok(Worktree {
                root,
                owner: active,
                branch,
                base: base.into(),
                slot,
                source: self.repository.root.path().into(),
                git: self.repository.git.clone(),
                git_common_dir: self.git_common_dir.clone(),
                limits: self.repository.limits,
                checkout_removed: false,
                slot_identity,
                cleaned: None,
                retained_tip: None,
            })
        })
    }

    /// Clean up an orphaned worktree registration, unmodified `arma/<lease>`
    /// branch, and partially populated slot tree after an allocation failure.
    fn cleanup_failed_allocation(
        &self,
        slot: &Path,
        checkout: &Path,
        reference: &str,
        base: &str,
        slot_identity: (u64, u64),
    ) {
        let recovery = Cancellation::default();
        let _ = self.repository.command_raw(
            [
                OsStr::new("worktree"),
                OsStr::new("remove"),
                OsStr::new("--force"),
                OsStr::new("--"),
                checkout.as_os_str(),
            ],
            &recovery,
            &self.repository.limits,
        );
        let _ = self.repository.command_raw(
            ["worktree", "prune", "--expire=now"],
            &recovery,
            &self.repository.limits,
        );
        if matches!(
            self.ref_tip(reference, &recovery),
            Ok(Some(ref tip)) if tip.as_slice() == base.as_bytes()
        ) {
            let _ = self.repository.command_raw(
                ["update-ref", "--no-deref", "-d", reference, base],
                &recovery,
                &self.repository.limits,
            );
        }
        if matches!(
            self.registration(checkout, reference, &recovery),
            Ok(Registration::Missing)
        ) && matches!(self.ref_tip(reference, &recovery), Ok(None))
        {
            let _ = remove_slot_tree(slot, slot_identity);
        }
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
        self.cleanup_with_options(worktree, CleanupOptions::default(), policy, active, cancel)
    }

    /// Remove an owned checkout using explicit [`CleanupOptions`]. When
    /// `options.force_ignored` is `true`, ignored build artifacts (such as
    /// `target/`) may be discarded while tracked/untracked edits still fail
    /// closed with [`WorktreeError::Dirty`].
    pub fn cleanup_with_options(
        &self,
        worktree: &mut Worktree,
        options: CleanupOptions,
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
        with_repo_lock(&self.git_common_dir, || {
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
                    let ignored_flag = if options.force_ignored {
                        "--ignored=no"
                    } else {
                        "--ignored=matching"
                    };
                    let status = successful(
                        repo.command(
                            [
                                "status",
                                "--porcelain=v1",
                                "-z",
                                "--untracked-files=all",
                                ignored_flag,
                                "--ignore-submodules=none",
                            ],
                            cancel,
                            &repo.limits,
                        )?,
                        &repo.git,
                    )?;
                    if !status.is_empty() {
                        return Err(WorktreeError::Dirty);
                    }
                    let mut remove_args: Vec<&OsStr> =
                        vec![OsStr::new("worktree"), OsStr::new("remove")];
                    if options.force_ignored {
                        remove_args.push(OsStr::new("--force"));
                    }
                    remove_args.push(OsStr::new("--"));
                    remove_args.push(path.as_os_str());
                    successful(
                        self.repository
                            .command(remove_args, cancel, &self.repository.limits)?,
                        &self.repository.git,
                    )?;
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
                    successful(
                        self.repository.command(
                            ["update-ref", "--no-deref", "-d", &reference, &worktree.base],
                            cancel,
                            &self.repository.limits,
                        )?,
                        &self.repository.git,
                    )?;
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
        })
    }

    /// Reconcile Git worktree registrations, allocation slot directories, and
    /// `refs/heads/arma/*` branches into a deterministic sorted inventory.
    pub fn list(&self, cancel: &Cancellation) -> Result<Vec<WorktreeRecord>, WorktreeError> {
        self.verify_storage_and_repo(cancel)?;
        let worktrees = self.list_worktree_entries(cancel)?;
        let branches = self.list_arma_branches(cancel)?;
        let mut records = Vec::new();
        let mut seen_slots = BTreeSet::new();
        let mut seen_branches = BTreeSet::new();

        for WorktreeEntry {
            path: wt_path,
            head,
            branch: branch_ref,
        } in &worktrees
        {
            if !wt_path.starts_with(&self.storage) {
                continue;
            }
            let slot = wt_path.parent().map(Path::to_path_buf);
            let lease_id = slot
                .as_deref()
                .and_then(|s| s.file_name())
                .and_then(|n| n.to_str())
                .and_then(|s| s.parse::<LeaseId>().ok());
            if let Some(slot_path) = &slot {
                seen_slots.insert(slot_path.clone());
            }
            let branch = branch_ref
                .as_deref()
                .and_then(|r| r.strip_prefix("refs/heads/"))
                .map(str::to_owned);
            if let Some(name) = &branch {
                seen_branches.insert(name.clone());
            }
            let exists = fs::symlink_metadata(wt_path).is_ok();
            let status = if exists {
                SlotStatus::Active
            } else {
                SlotStatus::StaleRegistration
            };
            records.push(WorktreeRecord {
                lease_id,
                slot,
                checkout: Some(wt_path.clone()),
                branch,
                head: head.clone(),
                status,
            });
        }

        if let Ok(entries) = fs::read_dir(&self.storage) {
            for entry in entries {
                let entry = entry?;
                let slot = entry.path();
                if seen_slots.contains(&slot) {
                    continue;
                }
                let lease_id = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<LeaseId>().ok());
                records.push(WorktreeRecord {
                    lease_id,
                    slot: Some(slot),
                    checkout: None,
                    branch: None,
                    head: None,
                    status: SlotStatus::OrphanedSlot,
                });
            }
        }

        for (branch, tip) in branches {
            if seen_branches.contains(&branch) {
                continue;
            }
            let lease_id = branch
                .strip_prefix("arma/")
                .and_then(|s| s.parse::<LeaseId>().ok());
            records.push(WorktreeRecord {
                lease_id,
                slot: None,
                checkout: None,
                branch: Some(branch),
                head: Some(tip),
                status: SlotStatus::RetainedBranch,
            });
        }

        records.sort_by(|a, b| {
            a.status
                .cmp(&b.status)
                .then_with(|| a.lease_id.cmp(&b.lease_id))
                .then_with(|| a.slot.cmp(&b.slot))
                .then_with(|| a.branch.cmp(&b.branch))
        });
        Ok(records)
    }

    /// Prune stale Git worktree registrations, remove orphaned slot directories,
    /// and delete unattached `arma/*` branches that still point at `HEAD`.
    /// Active worktrees and branches carrying commits beyond `HEAD` are preserved.
    pub fn prune(&self, cancel: &Cancellation) -> Result<PruneReport, WorktreeError> {
        with_repo_lock(&self.git_common_dir, || {
            self.verify_storage_and_repo(cancel)?;
            let mut report = PruneReport::default();
            let before = self.list_worktree_entries(cancel)?;
            successful(
                self.repository.command(
                    ["worktree", "prune", "--expire=now"],
                    cancel,
                    &self.repository.limits,
                )?,
                &self.repository.git,
            )?;
            let after = self.list_worktree_entries(cancel)?;
            report.pruned_registrations = before.len().saturating_sub(after.len());

            let active_slots: BTreeSet<PathBuf> = after
                .iter()
                .filter(|entry| entry.path.starts_with(&self.storage))
                .filter_map(|entry| entry.path.parent().map(Path::to_path_buf))
                .collect();
            let active_branches: BTreeSet<String> = after
                .iter()
                .filter_map(|entry| {
                    entry
                        .branch
                        .as_deref()
                        .and_then(|r| r.strip_prefix("refs/heads/"))
                        .map(str::to_owned)
                })
                .collect();

            if let Ok(entries) = fs::read_dir(&self.storage) {
                for entry in entries {
                    let entry = entry?;
                    let slot = entry.path();
                    if active_slots.contains(&slot) {
                        continue;
                    }
                    let Ok(stat) = private_directory(&slot) else {
                        continue;
                    };
                    remove_slot_tree(&slot, (stat.dev(), stat.ino()))?;
                    report.removed_slots.push(slot);
                }
            }
            report.removed_slots.sort();

            let head_tip = self.ref_tip("HEAD", cancel)?;
            let branches = self.list_arma_branches(cancel)?;
            for (branch, tip) in branches {
                if active_branches.contains(&branch) {
                    continue;
                }
                if head_tip.as_deref() == Some(tip.as_bytes()) {
                    let reference = format!("refs/heads/{branch}");
                    successful(
                        self.repository.command(
                            ["update-ref", "--no-deref", "-d", &reference, &tip],
                            cancel,
                            &self.repository.limits,
                        )?,
                        &self.repository.git,
                    )?;
                    report.removed_branches.push(branch);
                } else {
                    report.retained_branches.push(branch);
                }
            }
            Ok(report)
        })
    }

    /// Recover all abandoned worktrees and slots under this allocator's storage
    /// directory. Branches with commits beyond `HEAD` are retained and reported.
    pub fn recover(&self, cancel: &Cancellation) -> Result<RecoverReport, WorktreeError> {
        self.recover_excluding(&BTreeSet::new(), cancel)
    }

    /// Recover abandoned worktrees and slots whose lease ID is not in
    /// `active_leases`, retaining any branch with commits beyond `HEAD`.
    pub fn recover_excluding(
        &self,
        active_leases: &BTreeSet<LeaseId>,
        cancel: &Cancellation,
    ) -> Result<RecoverReport, WorktreeError> {
        with_repo_lock(&self.git_common_dir, || {
            self.verify_storage_and_repo(cancel)?;
            let mut report = RecoverReport::default();
            let before = self.list_worktree_entries(cancel)?;
            let mut preserved_branches = BTreeSet::new();

            for WorktreeEntry {
                path: wt_path,
                branch: branch_ref,
                ..
            } in &before
            {
                if !wt_path.starts_with(&self.storage) {
                    continue;
                }
                let lease_id = wt_path
                    .parent()
                    .and_then(|s| s.file_name())
                    .and_then(|n| n.to_str())
                    .and_then(|s| s.parse::<LeaseId>().ok());
                if lease_id.is_some_and(|id| active_leases.contains(&id)) {
                    if let Some(name) = branch_ref
                        .as_deref()
                        .and_then(|r| r.strip_prefix("refs/heads/"))
                    {
                        preserved_branches.insert(name.to_owned());
                    }
                    continue;
                }
                if fs::symlink_metadata(wt_path).is_ok() {
                    let _ = self.repository.command_raw(
                        [
                            OsStr::new("worktree"),
                            OsStr::new("remove"),
                            OsStr::new("--force"),
                            OsStr::new("--"),
                            wt_path.as_os_str(),
                        ],
                        cancel,
                        &self.repository.limits,
                    );
                    report.removed_worktrees.push(wt_path.clone());
                }
            }

            let count_before_prune = self.list_worktree_entries(cancel)?.len();
            successful(
                self.repository.command(
                    ["worktree", "prune", "--expire=now"],
                    cancel,
                    &self.repository.limits,
                )?,
                &self.repository.git,
            )?;
            let after = self.list_worktree_entries(cancel)?;
            report.pruned_registrations = count_before_prune.saturating_sub(after.len());

            let active_slots: BTreeSet<PathBuf> = after
                .iter()
                .filter(|entry| entry.path.starts_with(&self.storage))
                .filter_map(|entry| entry.path.parent().map(Path::to_path_buf))
                .collect();
            if let Ok(entries) = fs::read_dir(&self.storage) {
                for entry in entries {
                    let entry = entry?;
                    let slot = entry.path();
                    let lease_id = entry
                        .file_name()
                        .to_str()
                        .and_then(|s| s.parse::<LeaseId>().ok());
                    if active_slots.contains(&slot)
                        || lease_id.is_some_and(|id| active_leases.contains(&id))
                    {
                        continue;
                    }
                    let Ok(stat) = private_directory(&slot) else {
                        continue;
                    };
                    remove_slot_tree(&slot, (stat.dev(), stat.ino()))?;
                    report.removed_slots.push(slot);
                }
            }
            report.removed_slots.sort();

            let head_tip = self.ref_tip("HEAD", cancel)?;
            let branches = self.list_arma_branches(cancel)?;
            for (branch, tip) in branches {
                if preserved_branches.contains(&branch) {
                    continue;
                }
                let lease_id = branch
                    .strip_prefix("arma/")
                    .and_then(|s| s.parse::<LeaseId>().ok());
                if lease_id.is_some_and(|id| active_leases.contains(&id)) {
                    continue;
                }
                if head_tip.as_deref() == Some(tip.as_bytes()) {
                    let reference = format!("refs/heads/{branch}");
                    successful(
                        self.repository.command(
                            ["update-ref", "--no-deref", "-d", &reference, &tip],
                            cancel,
                            &self.repository.limits,
                        )?,
                        &self.repository.git,
                    )?;
                    report.removed_branches.push(branch);
                } else {
                    report.retained_branches.push(RetainedBranch {
                        lease_id,
                        branch,
                        tip,
                    });
                }
            }
            Ok(report)
        })
    }

    fn slot(&self, active: Subject) -> PathBuf {
        self.storage.join(active.lease_id.to_string())
    }

    fn verify_storage_and_repo(&self, cancel: &Cancellation) -> Result<(), WorktreeError> {
        let stat = private_directory(&self.storage)?;
        if (stat.dev(), stat.ino()) != (self.device, self.inode) {
            return Err(WorktreeError::UnsafeStorage);
        }
        self.repository
            .check_worktree(cancel, &self.repository.limits)?;
        let common = resolve_git_common_dir(self.repository, cancel)?;
        if overlaps(&self.storage, &common) {
            return Err(WorktreeError::UnsafeStorage);
        }
        Ok(())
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
        self.verify_storage_and_repo(cancel)
    }

    fn list_worktree_entries(&self, cancel: &Cancellation) -> Result<Vec<WorktreeEntry>, GitError> {
        let list = successful(
            self.repository.command(
                ["worktree", "list", "--porcelain", "-z"],
                cancel,
                &self.repository.limits,
            )?,
            &self.repository.git,
        )?;
        let mut entries = Vec::new();
        let mut fields = list.split(|byte| *byte == 0);
        while let Some(first) = fields.next() {
            if first.is_empty() {
                break;
            }
            let path = first.strip_prefix(b"worktree ").ok_or(GitError::Output)?;
            let mut head = None;
            let mut branch = None;
            for field in fields.by_ref().take_while(|field| !field.is_empty()) {
                if let Some(value) = field.strip_prefix(b"HEAD ") {
                    head = Some(
                        std::str::from_utf8(value)
                            .map_err(|_| GitError::Output)?
                            .to_owned(),
                    );
                } else if let Some(value) = field.strip_prefix(b"branch ") {
                    branch = Some(
                        std::str::from_utf8(value)
                            .map_err(|_| GitError::Output)?
                            .to_owned(),
                    );
                }
            }
            entries.push(WorktreeEntry {
                path: PathBuf::from(OsStr::from_bytes(path)),
                head,
                branch,
            });
        }
        Ok(entries)
    }

    fn list_arma_branches(
        &self,
        cancel: &Cancellation,
    ) -> Result<BTreeMap<String, String>, GitError> {
        let raw = successful(
            self.repository.command(
                [
                    "for-each-ref",
                    "--format=%(refname)%00%(objectname)",
                    "refs/heads/arma/",
                ],
                cancel,
                &self.repository.limits,
            )?,
            &self.repository.git,
        )?;
        let mut branches = BTreeMap::new();
        for line in raw.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            let Some(sep) = line.iter().position(|byte| *byte == 0) else {
                return Err(GitError::Output);
            };
            let refname = std::str::from_utf8(&line[..sep]).map_err(|_| GitError::Output)?;
            let tip = std::str::from_utf8(&line[sep + 1..]).map_err(|_| GitError::Output)?;
            if !object_id(tip) {
                return Err(GitError::Output);
            }
            if let Some(name) = refname.strip_prefix("refs/heads/") {
                branches.insert(name.to_owned(), tip.to_owned());
            }
        }
        Ok(branches)
    }

    fn registration(
        &self,
        checkout: &Path,
        reference: &str,
        cancel: &Cancellation,
    ) -> Result<Registration, GitError> {
        let list = successful(
            self.repository.command(
                ["worktree", "list", "--porcelain", "-z"],
                cancel,
                &self.repository.limits,
            )?,
            &self.repository.git,
        )?;
        parse_registration(&list, checkout, reference)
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

struct WorktreeEntry {
    path: PathBuf,
    head: Option<String>,
    branch: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Registration {
    Missing,
    Owned,
    Other,
}

fn parse_registration(
    list: &[u8],
    checkout: &Path,
    reference: &str,
) -> Result<Registration, GitError> {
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

fn resolve_git_common_dir(
    repository: &Repository<'_>,
    cancel: &Cancellation,
) -> Result<PathBuf, WorktreeError> {
    let common = successful(
        repository.command(
            ["rev-parse", "--path-format=absolute", "--git-common-dir"],
            cancel,
            &repository.limits,
        )?,
        &repository.git,
    )?;
    let common = common.strip_suffix(b"\n").ok_or(GitError::Output)?;
    Ok(Path::new(OsStr::from_bytes(common)).canonicalize()?)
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

/// Recursively remove a verified-private allocation slot without following
/// symlinks or touching a replaced slot directory.
fn remove_slot_tree(slot: &Path, expected_identity: (u64, u64)) -> Result<(), WorktreeError> {
    let stat = match private_directory(slot) {
        Ok(stat) => stat,
        Err(WorktreeError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if (stat.dev(), stat.ino()) != expected_identity {
        return Err(WorktreeError::Ownership);
    }
    for entry in fs::read_dir(slot)? {
        let entry = entry?;
        let child = entry.path();
        match fs::symlink_metadata(&child) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                fs::remove_dir_all(&child)?;
            }
            Ok(_) => {
                fs::remove_file(&child)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    match fs::remove_dir(slot) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn overlaps(first: &Path, second: &Path) -> bool {
    first.starts_with(second) || second.starts_with(first)
}

fn object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn successful((stdout, code): (Vec<u8>, i32), program: &Path) -> Result<Vec<u8>, GitError> {
    if code == 0 {
        Ok(stdout)
    } else {
        Err(GitError::command_failure(program, code, ""))
    }
}

// ---------------------------------------------------------------------------
// Repository-level locking (in-process Mutex + cross-process flock)
// ---------------------------------------------------------------------------

static REPO_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

fn local_repo_mutex(git_common_dir: &Path) -> Arc<Mutex<()>> {
    let map = REPO_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    Arc::clone(
        guard
            .entry(git_common_dir.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

fn repo_lock_dir_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "{REPO_LOCK_DIR_NAME}-{}",
        rustix::process::geteuid().as_raw()
    ))
}

#[allow(clippy::useless_conversion)] // `st_mode` is u16 on macOS, u32 on Linux.
fn acquire_repo_flock(git_common_dir: &Path) -> Result<fs::File, WorktreeError> {
    let directory = repo_lock_dir_path();
    match fs::DirBuilder::new()
        .mode(REPO_LOCK_DIR_MODE)
        .create(&directory)
    {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let dir_fd = unix::open(
        &directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| WorktreeError::Io(io::Error::from(e)))?;
    let dir_stat = unix::fstat(&dir_fd).map_err(|e| WorktreeError::Io(io::Error::from(e)))?;
    let euid = rustix::process::geteuid().as_raw();
    if FileType::from_raw_mode(dir_stat.st_mode) != FileType::Directory
        || dir_stat.st_uid != euid
        || (u32::from(dir_stat.st_mode) & 0o777) != REPO_LOCK_DIR_MODE
    {
        return Err(WorktreeError::UnsafeStorage);
    }

    let digest = Sha256::digest(git_common_dir.as_os_str().as_encoded_bytes());
    let mut file_name = String::with_capacity(9 + digest.len() * 2 + 5);
    file_name.push_str("arma-git-");
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut file_name, "{byte:02x}");
    }
    file_name.push_str(".lock");

    let file_fd = unix::openat(
        &dir_fd,
        file_name.as_str(),
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(REPO_LOCK_FILE_MODE as _),
    )
    .map_err(|e| WorktreeError::Io(io::Error::from(e)))?;
    let file_stat = unix::fstat(&file_fd).map_err(|e| WorktreeError::Io(io::Error::from(e)))?;
    if FileType::from_raw_mode(file_stat.st_mode) != FileType::RegularFile
        || file_stat.st_uid != euid
    {
        return Err(WorktreeError::UnsafeStorage);
    }
    let file = fs::File::from(file_fd);
    unix::flock(&file, FlockOperation::LockExclusive)
        .map_err(|e| WorktreeError::Io(io::Error::from(e)))?;
    Ok(file)
}

pub(crate) fn with_repo_lock<T, E: From<WorktreeError>>(
    git_common_dir: &Path,
    f: impl FnOnce() -> Result<T, E>,
) -> Result<T, E> {
    let local = local_repo_mutex(git_common_dir);
    let _local_guard = local
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _flock = acquire_repo_flock(git_common_dir).map_err(E::from)?;
    f()
}

fn with_repo_lock_infallible(git_common_dir: &Path, f: impl FnOnce()) {
    let local = local_repo_mutex(git_common_dir);
    let _local_guard = local
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _flock = acquire_repo_flock(git_common_dir).ok();
    f();
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use arma_domain::{AttemptId, ProjectId, RootTaskId};

    use super::*;
    use crate::permissions::Grants;

    #[test]
    fn post_add_worker_checkout_failure_cleans_up_worktree_branch_and_slot() {
        let fixture = tempfile::tempdir().unwrap();
        let storage = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fixture.path())
            .unwrap();
        let source = fixture.path().join("source");
        fs::create_dir(&source).unwrap();
        let init = Command::new("/usr/bin/git")
            .current_dir(&source)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(init.success());
        fs::write(source.join("file.txt"), b"base\n").unwrap();
        for args in [
            ["add", "file.txt"].as_slice(),
            [
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "--no-gpg-sign",
                "-qm",
                "base",
            ]
            .as_slice(),
        ] {
            let st = Command::new("/usr/bin/git")
                .current_dir(&source)
                .env_clear()
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .status()
                .unwrap();
            assert!(st.success());
        }
        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = ProjectRoot::discover(subject.project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into(), storage_root.clone()],
                write: vec![storage_root.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
        let cancel = Cancellation::default();
        let snap = repo
            .snapshot(Cleanliness::RequireClean, &policy, subject, &cancel)
            .unwrap();
        let allocator = Allocator::open(&repo, &storage_root).unwrap();

        let err = allocator
            .allocate_with_verifier(&snap, &policy, subject, &cancel, |_, _, _, _| {
                Err(PathError::RepositoryBoundary)
            })
            .err()
            .expect("expected post-add verification error");
        assert!(matches!(err, WorktreeError::Allocation { .. }));

        // Slot, worktree registration, and `arma/<lease>` branch must all be gone.
        assert_eq!(fs::read_dir(&storage_root).unwrap().count(), 0);
        let records = allocator.list(&cancel).unwrap();
        assert!(
            records.is_empty(),
            "expected empty records, got {records:?}"
        );

        // Same lease slot can be cleanly re-allocated.
        let wt = allocator
            .allocate(&snap, &policy, subject, &cancel)
            .unwrap();
        assert!(wt.root().path().exists());
        drop(wt);
        assert_eq!(fs::read_dir(&storage_root).unwrap().count(), 0);
    }
}
