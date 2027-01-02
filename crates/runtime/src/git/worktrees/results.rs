//! Collection and review for the trusted coordinator. A ready review describes
//! a batch eligible for integration at the observed destination fingerprint.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::LeaseId;

use super::*;

#[derive(Debug, Error)]
pub enum ResultError {
    #[error(transparent)]
    Worktree(#[from] WorktreeError),
    #[error(transparent)]
    Git(#[from] GitError),
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("the worker's HEAD does not descend from its allocated base")]
    Diverged,
    #[error("a batch includes more than one result for a lease")]
    DuplicateLease,
    #[error("a result belongs to a different destination or base commit")]
    WrongBase,
}

pub struct UntrackedFile {
    pub path: PathBuf,
    pub contents: Vec<u8>,
    pub mode: u32,
}

pub struct CollectedResult {
    source: PathBuf,
    owner: Subject,
    base: String,
    head: String,
    commits: Vec<String>,
    committed_patch: Vec<u8>,
    staged_patch: Vec<u8>,
    unstaged_patch: Vec<u8>,
    untracked: Vec<UntrackedFile>,
    paths: BTreeSet<PathBuf>,
}

impl CollectedResult {
    pub fn owner(&self) -> Subject {
        self.owner
    }
    pub fn base(&self) -> &str {
        &self.base
    }
    pub fn head(&self) -> &str {
        &self.head
    }
    pub fn commits(&self) -> &[String] {
        &self.commits
    }
    pub fn committed_patch(&self) -> &[u8] {
        &self.committed_patch
    }
    pub fn staged_patch(&self) -> &[u8] {
        &self.staged_patch
    }
    pub fn unstaged_patch(&self) -> &[u8] {
        &self.unstaged_patch
    }
    pub fn untracked(&self) -> &[UntrackedFile] {
        &self.untracked
    }
    pub fn paths(&self) -> &BTreeSet<PathBuf> {
        &self.paths
    }
}

impl Allocator<'_, '_> {
    /// Quiesce the worker before collecting. Patches are ordered from the
    /// allocated base through commits, staged changes and unstaged changes.
    pub fn collect(
        &self,
        worktree: &Worktree,
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<CollectedResult, ResultError> {
        if worktree.owner != active
            || worktree.slot != self.slot(active)
            || worktree.source != self.repository.root.path()
        {
            return Err(WorktreeError::Ownership.into());
        }
        let checkout_repo;
        let (repo, head, status, staged_diff, unstaged_diff) = if let Some(tip) =
            &worktree.retained_tip
        {
            let repo = self.repository;
            repo.root.check_subject_root(active)?;
            policy
                .authorize(active, &[Effect::Read(repo.root.path())])
                .map_err(GitError::from)?;
            repo.check_worktree(cancel, &repo.limits)?;
            (repo, tip.clone(), Vec::new(), Vec::new(), Vec::new())
        } else {
            if worktree.checkout_removed {
                return Err(WorktreeError::Ownership.into());
            }
            let reference = format!("refs/heads/{}", worktree.branch);
            if self.registration(worktree.root.path(), &reference, cancel)? != Registration::Owned {
                return Err(WorktreeError::Ownership.into());
            }
            checkout_repo = Repository::open(&worktree.root, &self.repository.git)?;
            let Snapshot {
                head,
                status,
                staged_diff,
                unstaged_diff,
                ..
            } = checkout_repo.snapshot(Cleanliness::PreserveDirty, policy, active, cancel)?;
            (
                &checkout_repo,
                head.ok_or(ResultError::Diverged)?,
                status,
                staged_diff,
                unstaged_diff,
            )
        };
        let base = worktree.base.as_str();
        let (_, stderr, code) = repo.command_raw(
            ["merge-base", "--is-ancestor", base, &head],
            cancel,
            &repo.limits,
        )?;
        match code {
            0 => {}
            1 => return Err(ResultError::Diverged),
            code => {
                let stderr = String::from_utf8_lossy(&stderr);
                return Err(GitError::command_failure(&repo.git, code, &stderr).into());
            }
        }
        let range = format!("{base}..{head}");
        let (commits, _) = repo.command(
            ["rev-list", "--reverse", "--topo-order", &range],
            cancel,
            &repo.limits,
        )?;
        let commits = std::str::from_utf8(&commits)
            .map_err(|_| GitError::Output)?
            .lines()
            .map(|id| {
                if object_id(id) {
                    Ok(id.to_owned())
                } else {
                    Err(GitError::Output)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (changed, _) = repo.command(
            [
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                base,
                &head,
                "--",
            ],
            cancel,
            &repo.limits,
        )?;
        let mut paths = BTreeSet::new();
        for path in records(&changed) {
            paths.insert(allowed_path(&worktree.root, path)?);
        }
        let mut untracked = Vec::new();
        let mut remaining = LIMIT;
        for record in records(&status) {
            let name = status_path(record)?;
            let path = allowed_path(&worktree.root, name)?;
            if record.starts_with(b"?? ") {
                let (contents, mode) = crate::git::read_untracked(
                    &worktree.root,
                    &path,
                    policy,
                    active,
                    &mut remaining,
                )?;
                untracked.push(UntrackedFile {
                    path: path.clone(),
                    contents,
                    mode,
                });
            }
            paths.insert(path);
        }
        let (committed_patch, _) = repo.command(
            [
                "diff",
                "--binary",
                "--full-index",
                "--no-color",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=none",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                base,
                &head,
                "--",
            ],
            cancel,
            &repo.limits,
        )?;
        Ok(CollectedResult {
            source: worktree.source.clone(),
            owner: active,
            base: base.into(),
            head,
            commits,
            committed_patch,
            staged_patch: staged_diff,
            unstaged_patch: unstaged_diff,
            untracked,
            paths,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct PathConflict {
    pub destination_dirty: bool,
    pub paths: Vec<PathBuf>,
    pub leases: Vec<LeaseId>,
}

pub enum Review<'a> {
    Ready {
        destination: Sha256Digest,
        ordered: Vec<&'a CollectedResult>,
    },
    Blocked {
        destination_changed: bool,
        conflicts: Vec<PathConflict>,
    },
}

impl Repository<'_> {
    /// Capture current target state immediately before computing a review.
    /// The coordinator must recheck the returned fingerprint when integrating.
    pub fn review_results<'a>(
        &self,
        baseline: &Snapshot,
        results: &'a [CollectedResult],
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<Review<'a>, ResultError> {
        let mut ordered = BTreeMap::new();
        let mut paths: BTreeMap<PathBuf, BTreeSet<LeaseId>> = BTreeMap::new();
        for result in results {
            if result.source != self.root.path()
                || result.owner.project_id != active.project_id
                || baseline.head.as_deref() != Some(result.base.as_str())
            {
                return Err(ResultError::WrongBase);
            }
            let lease = result.owner.lease_id;
            if ordered.insert(lease, result).is_some() {
                return Err(ResultError::DuplicateLease);
            }
            for path in &result.paths {
                paths.entry(path.clone()).or_default().insert(lease);
            }
        }
        let current = self.snapshot(Cleanliness::PreserveDirty, policy, active, cancel)?;
        let destination_changed = current.fingerprint != baseline.fingerprint;
        let mut groups: BTreeMap<PathBuf, Changes> = BTreeMap::new();
        for (path, leases) in paths {
            let group = groups.entry(fold_path(&path)).or_default();
            group.paths.insert(path);
            group.leases.extend(leases);
        }
        for record in records(&baseline.status) {
            let path = PathBuf::from(OsStr::from_bytes(status_path(record)?));
            let group = groups.entry(fold_path(&path)).or_default();
            group.paths.insert(path);
            group.destination_dirty = true;
        }
        let mut conflicts = Vec::new();
        for (path, changes) in &groups {
            changes.report(None, &mut conflicts);
            for parent in path.ancestors().skip(1) {
                if let Some(other) = groups.get(parent) {
                    changes.report(Some(other), &mut conflicts);
                }
            }
        }
        if destination_changed || !conflicts.is_empty() {
            return Ok(Review::Blocked {
                destination_changed,
                conflicts,
            });
        }
        Ok(Review::Ready {
            destination: current.fingerprint,
            ordered: ordered.into_values().collect(),
        })
    }
}

fn allowed_path(root: &ProjectRoot, bytes: &[u8]) -> Result<PathBuf, PathError> {
    let path = Path::new(OsStr::from_bytes(bytes));
    root.check_result_path(path)?;
    Ok(path.into())
}

#[derive(Default)]
struct Changes {
    paths: BTreeSet<PathBuf>,
    leases: BTreeSet<LeaseId>,
    destination_dirty: bool,
}

impl Changes {
    fn report(&self, other: Option<&Self>, output: &mut Vec<PathConflict>) {
        let mut leases = self.leases.clone();
        let mut paths = self.paths.clone();
        let mut destination_dirty = self.destination_dirty;
        if let Some(other) = other {
            // Single-group conflicts are reported when visiting that group.
            if self.leases.is_empty() && other.leases.is_empty() {
                return;
            }
            leases.extend(&other.leases);
            paths.extend(other.paths.iter().cloned());
            destination_dirty |= other.destination_dirty;
        }
        if leases.len() > 1 || (destination_dirty && !leases.is_empty()) {
            output.push(PathConflict {
                paths: paths.into_iter().collect(),
                leases: leases.into_iter().collect(),
                destination_dirty,
            });
        }
    }
}

// ASCII case aliases are treated conservatively across platforms.
fn fold_path(path: &Path) -> PathBuf {
    OsStr::from_bytes(&path.as_os_str().as_bytes().to_ascii_lowercase()).into()
}

fn records(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    bytes
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
}
