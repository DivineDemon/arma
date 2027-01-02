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
    #[error("destination worktree changed since review")]
    DestinationChanged,
    #[error(
        "merge_results requires committed worktree changes; use apply_results for dirty patches"
    )]
    UncommittedChanges,
    #[error("patch for lease {lease} could not be applied cleanly: {detail}")]
    PatchConflict { lease: LeaseId, detail: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeSummary {
    pub base_head: String,
    pub new_head: String,
    pub merged_leases: Vec<LeaseId>,
    pub merged_paths: BTreeSet<PathBuf>,
    pub destination_fingerprint: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflictReport {
    pub lease: LeaseId,
    pub conflicting_paths: Vec<PathBuf>,
    pub messages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    Merged(MergeSummary),
    Conflict(MergeConflictReport),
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
        for record in records(&current.status) {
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

    /// Perform a real 3-way branch merge of committed [`CollectedResult`]s
    /// into this repository using `git merge-tree --write-tree` (never running
    /// `.git/config` `merge.*.driver` hooks and never mutating the destination
    /// `HEAD`, index, or worktree when a conflict is detected).
    pub fn merge_results(
        &self,
        expected_destination: Sha256Digest,
        results: &[CollectedResult],
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<MergeOutcome, ResultError> {
        self.integrate_results(expected_destination, results, false, policy, active, cancel)
    }

    /// Integrate committed [`CollectedResult`]s via 3-way merge, then apply any
    /// staged patches, unstaged patches, and untracked files cleanly.
    pub fn apply_results(
        &self,
        expected_destination: Sha256Digest,
        results: &[CollectedResult],
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<MergeOutcome, ResultError> {
        self.integrate_results(expected_destination, results, true, policy, active, cancel)
    }

    fn integrate_results(
        &self,
        expected_destination: Sha256Digest,
        results: &[CollectedResult],
        allow_dirty: bool,
        policy: &PermissionPolicy,
        active: Subject,
        cancel: &Cancellation,
    ) -> Result<MergeOutcome, ResultError> {
        let git_common_dir = resolve_git_common_dir(self, cancel)?;
        with_repo_lock(&git_common_dir, || {
            self.root.check_subject_root(active)?;
            policy
                .authorize(
                    active,
                    &[
                        Effect::Read(self.root.path()),
                        Effect::Write(self.root.path()),
                    ],
                )
                .map_err(GitError::from)?;
            // Enforce Todo 2.7 config hardening BEFORE any merge or apply runs
            // (rejects `merge.*.driver`, `core.sshCommand`, `filter.*`, etc.).
            self.check_worktree(cancel, &self.limits)?;

            let mut ordered: BTreeMap<LeaseId, &CollectedResult> = BTreeMap::new();
            for result in results {
                if result.source != self.root.path() || result.owner.project_id != active.project_id
                {
                    return Err(ResultError::WrongBase);
                }
                if !allow_dirty
                    && (!result.staged_patch.is_empty()
                        || !result.unstaged_patch.is_empty()
                        || !result.untracked.is_empty())
                {
                    return Err(ResultError::UncommittedChanges);
                }
                for path in &result.paths {
                    self.root.check_result_path(path)?;
                }
                for file in &result.untracked {
                    self.root.check_result_path(&file.path)?;
                }
                let lease = result.owner.lease_id;
                if ordered.insert(lease, result).is_some() {
                    return Err(ResultError::DuplicateLease);
                }
            }

            let current = self.snapshot(Cleanliness::PreserveDirty, policy, active, cancel)?;
            if current.fingerprint != expected_destination {
                return Err(ResultError::DestinationChanged);
            }
            let old_head = current.head.ok_or(WorktreeError::MissingBase)?;

            // Collect dirty destination paths for collision checking before materializing.
            let mut dirty_folded: BTreeSet<PathBuf> = BTreeSet::new();
            for record in records(&current.status) {
                let path = Path::new(OsStr::from_bytes(status_path(record)?));
                dirty_folded.insert(fold_path(path));
            }

            // Phase 1: Pure-ODB 3-way merge of all committed branches. Zero
            // mutations to destination HEAD, index, or worktree occur here.
            let mut running_head = old_head.clone();
            let mut merged_leases = Vec::new();
            let mut merged_paths = BTreeSet::new();

            for (&lease, result) in &ordered {
                merged_leases.push(lease);
                merged_paths.extend(result.paths.iter().cloned());
                if result.commits.is_empty() {
                    continue;
                }
                if running_head == result.base {
                    running_head = result.head.clone();
                    continue;
                }
                let (stdout, stderr, code) = self.command_raw(
                    [
                        "merge-tree",
                        "--write-tree",
                        "--name-only",
                        "-z",
                        &format!("--merge-base={}", result.base),
                        &running_head,
                        &result.head,
                    ],
                    cancel,
                    &self.limits,
                )?;
                match code {
                    0 => {
                        let tree_oid = stdout.split(|b| *b == 0).next().ok_or(GitError::Output)?;
                        let tree_oid = std::str::from_utf8(tree_oid)
                            .map_err(|_| GitError::Output)?
                            .trim_end_matches('\n');
                        if !object_id(tree_oid) {
                            return Err(GitError::Output.into());
                        }
                        let msg = format!("Merge arma lease {lease}");
                        let (commit_out, _) = self.command(
                            [
                                "-c",
                                "user.name=arma",
                                "-c",
                                "user.email=arma@localhost.invalid",
                                "-c",
                                "commit.gpgsign=false",
                                "commit-tree",
                                tree_oid,
                                "-p",
                                &running_head,
                                "-p",
                                &result.head,
                                "-m",
                                &msg,
                            ],
                            cancel,
                            &self.limits,
                        )?;
                        let new_commit = std::str::from_utf8(&commit_out)
                            .map_err(|_| GitError::Output)?
                            .trim_end_matches('\n');
                        if !object_id(new_commit) {
                            return Err(GitError::Output.into());
                        }
                        running_head = new_commit.to_owned();
                    }
                    1 => {
                        let report = parse_merge_tree_conflict(lease, &stdout)?;
                        return Ok(MergeOutcome::Conflict(report));
                    }
                    _ => {
                        let stderr = String::from_utf8_lossy(&stderr);
                        return Err(GitError::command_failure(&self.git, code, &stderr).into());
                    }
                }
            }

            // Phase 2: Pre-validate all changed paths (and dirty patches/untracked
            // files for apply_results) before touching destination HEAD/index/worktree.
            if running_head != old_head {
                let (changed_bytes, _) = self.command(
                    [
                        "diff-tree",
                        "-r",
                        "--name-only",
                        "-z",
                        &old_head,
                        &running_head,
                    ],
                    cancel,
                    &self.limits,
                )?;
                for raw_path in records(&changed_bytes) {
                    let path = allowed_path(self.root, raw_path)?;
                    if collides_with_dirty(&path, &dirty_folded) {
                        let lease = ordered
                            .keys()
                            .next()
                            .copied()
                            .unwrap_or_else(LeaseId::generate);
                        return Ok(MergeOutcome::Conflict(MergeConflictReport {
                            lease,
                            conflicting_paths: vec![path],
                            messages: vec!["merge overlaps dirty destination file".into()],
                        }));
                    }
                    merged_paths.insert(path);
                }
            }

            if allow_dirty {
                for (&lease, result) in &ordered {
                    for file in &result.untracked {
                        if collides_with_dirty(&file.path, &dirty_folded)
                            || fs::symlink_metadata(self.root.path().join(&file.path)).is_ok()
                        {
                            return Ok(MergeOutcome::Conflict(MergeConflictReport {
                                lease,
                                conflicting_paths: vec![file.path.clone()],
                                messages: vec![
                                    "untracked file already exists at destination".into(),
                                ],
                            }));
                        }
                    }
                    for patch_path in &result.paths {
                        if (!result.staged_patch.is_empty() || !result.unstaged_patch.is_empty())
                            && collides_with_dirty(patch_path, &dirty_folded)
                        {
                            return Ok(MergeOutcome::Conflict(MergeConflictReport {
                                lease,
                                conflicting_paths: vec![patch_path.clone()],
                                messages: vec![
                                    "dirty patch overlaps dirty destination file".into(),
                                ],
                            }));
                        }
                    }
                }
            }

            // Phase 3: Materialize the clean merge (and optional dirty patches).
            if running_head != old_head {
                self.command(
                    ["read-tree", "-m", "-u", &old_head, &running_head],
                    cancel,
                    &self.limits,
                )?;
                self.command(
                    ["update-ref", "HEAD", &running_head, &old_head],
                    cancel,
                    &self.limits,
                )?;
            }

            if allow_dirty {
                let patch_dir = tempfile::Builder::new()
                    .prefix("arma-apply-")
                    .permissions(fs::Permissions::from_mode(0o700))
                    .tempdir()
                    .map_err(WorktreeError::Io)?;
                for (&lease, result) in &ordered {
                    if !result.staged_patch.is_empty() {
                        let patch_file = patch_dir.path().join(format!("{lease}-staged.patch"));
                        fs::write(&patch_file, &result.staged_patch).map_err(WorktreeError::Io)?;
                        let (_, check_err, code) = self.command_raw(
                            [
                                OsStr::new("apply"),
                                OsStr::new("--check"),
                                OsStr::new("--index"),
                                patch_file.as_os_str(),
                            ],
                            cancel,
                            &self.limits,
                        )?;
                        if code != 0 {
                            return Err(ResultError::PatchConflict {
                                lease,
                                detail: String::from_utf8_lossy(&check_err).trim().to_owned(),
                            });
                        }
                        self.command(
                            [
                                OsStr::new("apply"),
                                OsStr::new("--index"),
                                patch_file.as_os_str(),
                            ],
                            cancel,
                            &self.limits,
                        )?;
                    }
                    if !result.unstaged_patch.is_empty() {
                        let patch_file = patch_dir.path().join(format!("{lease}-unstaged.patch"));
                        fs::write(&patch_file, &result.unstaged_patch)
                            .map_err(WorktreeError::Io)?;
                        let (_, check_err, code) = self.command_raw(
                            [
                                OsStr::new("apply"),
                                OsStr::new("--check"),
                                patch_file.as_os_str(),
                            ],
                            cancel,
                            &self.limits,
                        )?;
                        if code != 0 {
                            return Err(ResultError::PatchConflict {
                                lease,
                                detail: String::from_utf8_lossy(&check_err).trim().to_owned(),
                            });
                        }
                        self.command(
                            [OsStr::new("apply"), patch_file.as_os_str()],
                            cancel,
                            &self.limits,
                        )?;
                    }
                    for file in &result.untracked {
                        if let Some(parent) = file.path.parent()
                            && !parent.as_os_str().is_empty()
                        {
                            self.root.create_directories(parent, policy, active)?;
                        }
                        self.root
                            .write_file(&file.path, None, &file.contents, policy, active)
                            .map_err(|e| match e {
                                crate::paths::edits::EditError::Path(p) => ResultError::Path(p),
                                crate::paths::edits::EditError::Io(io_err) => {
                                    ResultError::Worktree(WorktreeError::Io(io_err))
                                }
                                other => ResultError::PatchConflict {
                                    lease,
                                    detail: other.to_string(),
                                },
                            })?;
                    }
                }
            }

            let final_snap = self.snapshot(Cleanliness::PreserveDirty, policy, active, cancel)?;
            Ok(MergeOutcome::Merged(MergeSummary {
                base_head: old_head,
                new_head: running_head,
                merged_leases,
                merged_paths,
                destination_fingerprint: final_snap.fingerprint,
            }))
        })
    }
}

fn parse_merge_tree_conflict(
    lease: LeaseId,
    stdout: &[u8],
) -> Result<MergeConflictReport, GitError> {
    let mut parts = stdout.split(|b| *b == 0);
    // First token is the tree OID containing conflict markers.
    let _tree_oid = parts.next().ok_or(GitError::Output)?;
    let mut conflicting_paths = Vec::new();
    for raw in parts.by_ref() {
        if raw.is_empty() {
            break;
        }
        conflicting_paths.push(PathBuf::from(OsStr::from_bytes(raw)));
    }
    let mut messages = Vec::new();
    for raw in parts {
        if raw.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(raw).trim().to_owned();
        if text.contains("CONFLICT") {
            messages.push(text);
        }
    }
    if messages.is_empty() {
        messages.push("three-way merge conflict".into());
    }
    Ok(MergeConflictReport {
        lease,
        conflicting_paths,
        messages,
    })
}

fn collides_with_dirty(path: &Path, dirty_folded: &BTreeSet<PathBuf>) -> bool {
    let folded = fold_path(path);
    if dirty_folded.contains(&folded) {
        return true;
    }
    for ancestor in folded.ancestors().skip(1) {
        if !ancestor.as_os_str().is_empty() && dirty_folded.contains(ancestor) {
            return true;
        }
    }
    dirty_folded.iter().any(|dirty| dirty.starts_with(&folded))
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
