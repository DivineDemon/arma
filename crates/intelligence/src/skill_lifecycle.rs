//! Safe skill install, update, and rollback.
//!
//! Candidates stage under `.arma/pstack/skill-staging/`, produce a reviewable
//! diff against the active revision, and promote only after explicit operator
//! pin + trust verification + immutable tree checks + OS-sandboxed verification
//! for trusted executable scripts. Pins record active and previous digests;
//! broken updates leave the previous revision usable. Local overrides are never
//! overwritten. Untrusted skill scripts are never executed.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write as _,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    AttemptId, LeaseId, ProjectId, RootTaskId, Sha256Digest, UtcTimestamp, digest_payload,
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{self, Grants, PermissionPolicy, Subject},
    sandbox::{self, Route, Scope},
    subprocess::{Cancellation, Limits},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::skill_trust::{SkillTrustPolicy, SkillTrustState, TrustDenial, evaluate_skill_trust};
use crate::skills::{
    RelativeFileCheck, SafeCopyError, SkillRoots, check_relative_file_no_symlink,
    copy_tree_no_symlinks, copy_tree_no_symlinks_skipping, discover_skills,
    hash_skill_tree_excluding, inspect_skill_tree_excluding,
};

const ARMA_PSTACK: &str = ".arma/pstack";
const STAGING_DIR: &str = "skill-staging";
const REVISIONS_DIR: &str = "skill-revisions";
const PINS_FILE: &str = "skill-pins.json";
const OVERRIDES_FILE: &str = "skill-overrides.json";
const PROJECT_SKILLS: &str = ".cursor/skills";
const SKILL_FILE: &str = "SKILL.md";
const DIFF_FILE: &str = "staged.diff.json";
const REGRESSION_FILE: &str = "regression.json";
const AUTOMATION_FILES: &[&str] = &[DIFF_FILE, REGRESSION_FILE];
const PACKAGE_MANIFEST_CANDIDATES: &[&str] = &[
    ".cursor-plugin/plugin.json",
    ".claude-plugin/plugin.json",
    "plugin.json",
];
const SANDBOX_VERIFY_TIMEOUT: Duration = Duration::from_secs(5);
const SANDBOX_VERIFY_IO_LIMIT: usize = 8 * 1024;

static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Project-local override names that automation must preserve.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillOverrides {
    #[serde(default)]
    pub names: BTreeSet<String>,
}

/// Active pinned skill revisions for a project.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillPinStore {
    pub pins: BTreeMap<String, PinnedSkill>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedSkill {
    pub name: String,
    pub digest: Sha256Digest,
    pub revision: String,
    pub installed_at_ms: i64,
    /// Previous revision id, if any, for rollback.
    pub previous_revision: Option<String>,
    /// Expected full-tree digest of `previous_revision`, verified before rollback.
    #[serde(default)]
    pub previous_digest: Option<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFileDiff {
    pub path: String,
    pub change: DiffKind,
    pub before_digest: Option<Sha256Digest>,
    pub after_digest: Option<Sha256Digest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Removed,
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedSkillDiff {
    pub name: String,
    pub from_revision: Option<String>,
    pub to_digest: Sha256Digest,
    pub files: Vec<SkillFileDiff>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegressionStatus {
    Passed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegressionCheck {
    pub name: String,
    pub status: RegressionStatus,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillRegressionReport {
    name: String,
    status: RegressionStatus,
    checks: Vec<RegressionCheck>,
    trust_state: Option<SkillTrustState>,
    trust_reasons: Vec<TrustDenial>,
    scripts_executed: bool,
    staged_digest: Sha256Digest,
    revision_id: String,
    /// Sealed in-process witness: deserialized reports can never pass
    /// [`promote_staged_skill`].
    #[serde(skip)]
    verified_in_process: bool,
}

impl SkillRegressionReport {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn status(&self) -> RegressionStatus {
        self.status
    }

    pub fn checks(&self) -> &[RegressionCheck] {
        &self.checks
    }

    pub fn trust_state(&self) -> Option<SkillTrustState> {
        self.trust_state
    }

    pub fn trust_reasons(&self) -> &[TrustDenial] {
        &self.trust_reasons
    }

    pub fn scripts_executed(&self) -> bool {
        self.scripts_executed
    }

    pub fn staged_digest(&self) -> Sha256Digest {
        self.staged_digest
    }

    pub fn revision_id(&self) -> &str {
        &self.revision_id
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedSkill {
    pub name: String,
    pub staging_dir: PathBuf,
    pub digest: Sha256Digest,
    pub diff: StagedSkillDiff,
    pub revision_id: String,
    /// Immutable staged snapshot of the enclosing local plugin package root,
    /// when `source_skill_dir` belonged to a versioned plugin package.
    pub package_root: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleOutcome {
    pub name: String,
    pub promoted: bool,
    pub active_digest: Option<Sha256Digest>,
    pub reason: String,
    pub staging_dir: PathBuf,
    pub regression: SkillRegressionReport,
    pub preserved_override: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SkillLifecycleError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Missing(String),
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    fn create_in(parent: &Path, prefix: &str) -> Result<Self, SkillLifecycleError> {
        fs::create_dir_all(parent).map_err(io_err)?;
        for _ in 0..32 {
            let candidate = parent.join(format!(".{prefix}-{}", unique_id()));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        armed: true,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(io_err(err)),
            }
        }
        Err(SkillLifecycleError::Io(
            "failed to allocate unique temporary directory".into(),
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(mut self) -> PathBuf {
        self.armed = false;
        self.path.clone()
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// Load project skill overrides (missing file ⇒ empty).
pub fn load_skill_overrides(project_root: &Path) -> Result<SkillOverrides, SkillLifecycleError> {
    let path = project_root.join(ARMA_PSTACK).join(OVERRIDES_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SkillLifecycleError::Invalid(
                "skill overrides file must not be a symlink".into(),
            ));
        }
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(SkillLifecycleError::Invalid(
                "skill overrides path is not a regular file".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SkillOverrides::default());
        }
        Err(err) => return Err(io_err(err)),
    }
    let text = fs::read_to_string(&path).map_err(io_err)?;
    serde_json::from_str(&text)
        .map_err(|error| SkillLifecycleError::Invalid(format!("skill overrides: {error}")))
}

/// Persist override names so automation preserves them.
pub fn save_skill_overrides(
    project_root: &Path,
    overrides: &SkillOverrides,
) -> Result<(), SkillLifecycleError> {
    let dir = project_root.join(ARMA_PSTACK);
    fs::create_dir_all(&dir).map_err(io_err)?;
    write_json_atomic(&dir.join(OVERRIDES_FILE), overrides)
}

pub fn load_skill_pins(project_root: &Path) -> Result<SkillPinStore, SkillLifecycleError> {
    let path = project_root.join(ARMA_PSTACK).join(PINS_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SkillLifecycleError::Invalid(
                "skill pins file must not be a symlink".into(),
            ));
        }
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(SkillLifecycleError::Invalid(
                "skill pins path is not a regular file".into(),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SkillPinStore::default());
        }
        Err(err) => return Err(io_err(err)),
    }
    let text = fs::read_to_string(&path).map_err(io_err)?;
    serde_json::from_str(&text)
        .map_err(|error| SkillLifecycleError::Invalid(format!("skill pins: {error}")))
}

fn save_skill_pins(project_root: &Path, store: &SkillPinStore) -> Result<(), SkillLifecycleError> {
    let dir = project_root.join(ARMA_PSTACK);
    fs::create_dir_all(&dir).map_err(io_err)?;
    write_json_atomic(&dir.join(PINS_FILE), store)
}

/// Stage a candidate skill tree for install or update without activating it.
///
/// Rejects symlinks anywhere in `source_skill_dir` (and any enclosing package
/// root), preserves local package provenance (manifest + `SHA256SUMS`/signatures)
/// when present, and commits the staged tree atomically under a collision-free
/// revision ID.
pub fn stage_skill(
    project_root: &Path,
    name: &str,
    source_skill_dir: &Path,
) -> Result<StagedSkill, SkillLifecycleError> {
    validate_skill_name(name)?;
    let src_meta = fs::symlink_metadata(source_skill_dir).map_err(|_| {
        SkillLifecycleError::Missing(format!(
            "missing skill directory {}",
            source_skill_dir.display()
        ))
    })?;
    if src_meta.file_type().is_symlink() {
        return Err(SkillLifecycleError::Invalid(format!(
            "source skill directory must not be a symlink: {}",
            source_skill_dir.display()
        )));
    }
    if !src_meta.is_dir() {
        return Err(SkillLifecycleError::Missing(format!(
            "source skill path is not a directory: {}",
            source_skill_dir.display()
        )));
    }
    match check_relative_file_no_symlink(source_skill_dir, Path::new(SKILL_FILE)) {
        RelativeFileCheck::RealFile(_) => {}
        RelativeFileCheck::Symlink => {
            return Err(SkillLifecycleError::Invalid(format!(
                "{} must not be a symlink in {}",
                SKILL_FILE,
                source_skill_dir.display()
            )));
        }
        RelativeFileCheck::Absent | RelativeFileCheck::NotRegularFile => {
            return Err(SkillLifecycleError::Missing(format!(
                "missing {} in {}",
                SKILL_FILE,
                source_skill_dir.display()
            )));
        }
    }

    let staging_parent = project_root.join(ARMA_PSTACK).join(STAGING_DIR);
    fs::create_dir_all(&staging_parent).map_err(io_err)?;

    let revision_id = format!("{name}-{}", unique_id());
    validate_revision_id(&revision_id)?;
    let staging_dir = staging_parent.join(&revision_id);

    // Stage into a unique temp directory first, then atomically rename into `staging_dir`.
    let tmp_stage = TempDirGuard::create_in(&staging_parent, "stage-tmp")?;
    copy_tree_safe(source_skill_dir, tmp_stage.path())?;

    let digest = skill_digest(tmp_stage.path())?;
    let pins = load_skill_pins(project_root)?;
    let active = pins.pins.get(name);
    let active_dir = project_root.join(PROJECT_SKILLS).join(name);
    let has_active = active.is_some()
        && fs::symlink_metadata(&active_dir)
            .map(|meta| !meta.file_type().is_symlink() && meta.is_dir())
            .unwrap_or(false);
    let diff = build_diff(
        name,
        active.map(|pin| pin.revision.as_str()),
        active_dir.as_path(),
        has_active,
        tmp_stage.path(),
        digest,
    )?;
    write_json_atomic(&tmp_stage.path().join(DIFF_FILE), &diff)?;

    // Preserve enclosing local plugin package provenance (plugin.json, SHA256SUMS, etc.)
    // when `source_skill_dir` lives inside a package directory.
    let package_root = if let Some(enclosing_pkg) = detect_enclosing_package_root(source_skill_dir)
    {
        let tmp_pkg = TempDirGuard::create_in(&staging_parent, "stage-pkg-tmp")?;
        copy_tree_safe(&enclosing_pkg, tmp_pkg.path())?;
        let pkg_dest = staging_parent.join(format!("{revision_id}.pkg"));
        fs::rename(tmp_pkg.path(), &pkg_dest).map_err(io_err)?;
        let _ = tmp_pkg.disarm();
        Some(pkg_dest)
    } else {
        None
    };

    if let Err(err) = fs::rename(tmp_stage.path(), &staging_dir) {
        if let Some(pkg) = &package_root {
            let _ = fs::remove_dir_all(pkg);
        }
        return Err(io_err(err));
    }
    let _ = tmp_stage.disarm();

    Ok(StagedSkill {
        name: name.to_owned(),
        staging_dir,
        digest,
        diff,
        revision_id,
        package_root,
    })
}

/// Run regression checks on a staged skill.
///
/// Enforces the caller's unmodified [`SkillTrustPolicy`] (never self-pinning),
/// preserves local package provenance for license/signature/`SHA256SUMS` checks,
/// proves full-tree immutability across evaluation, cleans up temporary
/// discovery wrappers via RAII, and executes OS-sandboxed script verification
/// via `arma_runtime::sandbox` ONLY when trust evaluation passes for an
/// executable skill.
pub fn regress_staged_skill(
    project_root: &Path,
    staged: &StagedSkill,
    trust_policy: &SkillTrustPolicy,
) -> Result<SkillRegressionReport, SkillLifecycleError> {
    validate_skill_name(&staged.name)?;
    validate_revision_id(&staged.revision_id)?;

    let mut checks = Vec::new();
    let mut scripts_executed = false;

    // 1) SKILL.md present (non-symlink) and full-tree digest matches recorded candidate.
    match check_relative_file_no_symlink(&staged.staging_dir, Path::new(SKILL_FILE)) {
        RelativeFileCheck::RealFile(_) => checks.push(RegressionCheck {
            name: "skill_md_present".into(),
            status: RegressionStatus::Passed,
            detail: "SKILL.md present in staged tree".into(),
        }),
        _ => checks.push(RegressionCheck {
            name: "skill_md_present".into(),
            status: RegressionStatus::Failed,
            detail: "SKILL.md missing or symlinked in staged tree".into(),
        }),
    }

    let pre_digest = skill_digest(&staged.staging_dir)?;
    if pre_digest == staged.digest {
        checks.push(RegressionCheck {
            name: "digest_stable".into(),
            status: RegressionStatus::Passed,
            detail: "staged full-tree digest matches recorded candidate".into(),
        });
    } else {
        checks.push(RegressionCheck {
            name: "digest_stable".into(),
            status: RegressionStatus::Failed,
            detail: "staged full-tree digest changed underfoot".into(),
        });
    }

    // 2) Trust evaluation using the caller's unmodified SkillTrustPolicy (ZERO self-pinning!)
    //    and preserving local package provenance whenever present.
    let (_discover_guard, discovery) = if let Some(pkg_root) = &staged.package_root {
        let discovery = discover_skills(&SkillRoots::from_parts(None, None, [pkg_root.clone()]))
            .map_err(|error| SkillLifecycleError::Invalid(format!("discover staged: {error}")))?;
        (None, discovery)
    } else {
        let staging_parent = project_root.join(ARMA_PSTACK).join(STAGING_DIR);
        let guard = TempDirGuard::create_in(&staging_parent, "discover")?;
        let skills_target = guard.path().join(PROJECT_SKILLS).join(&staged.name);
        fs::create_dir_all(skills_target.parent().unwrap_or(guard.path())).map_err(io_err)?;
        copy_tree_safe_skipping(&staged.staging_dir, &skills_target, AUTOMATION_FILES)?;
        let discovery = discover_skills(&SkillRoots::from_parts(
            Some(guard.path().to_path_buf()),
            None,
            None,
        ))
        .map_err(|error| SkillLifecycleError::Invalid(format!("discover staged: {error}")))?;
        (Some(guard), discovery)
    };

    let mut policy = trust_policy.clone();
    if policy.observed_at.is_none() {
        policy.observed_at = Some(UtcTimestamp::from_unix_millis(0));
    }

    let report = evaluate_skill_trust(&discovery, &policy);
    let decision = report
        .decisions
        .iter()
        .find(|decision| decision.name == staged.name);

    let (trust_state, trust_reasons, scripts_present) = match decision {
        Some(decision) => {
            let digest_matches_staged = decision.digest == staged.digest;
            let trusted = decision.state == SkillTrustState::Trusted && digest_matches_staged;
            let mut reasons = decision.reasons.clone();
            if !digest_matches_staged && !reasons.contains(&TrustDenial::DigestChangedOnDisk) {
                reasons.push(TrustDenial::DigestChangedOnDisk);
            }
            checks.push(RegressionCheck {
                name: "trust".into(),
                status: if trusted {
                    RegressionStatus::Passed
                } else {
                    RegressionStatus::Failed
                },
                detail: if digest_matches_staged {
                    format!("trust state {:?}", decision.state)
                } else {
                    "discovered package skill digest diverged from staged tree".into()
                },
            });
            if reasons
                .iter()
                .any(|reason| matches!(reason, TrustDenial::UnsafePermissionClaim))
            {
                checks.push(RegressionCheck {
                    name: "no_silent_network".into(),
                    status: RegressionStatus::Failed,
                    detail: "skill claims network/auto-grant permissions — blocked".into(),
                });
            } else {
                checks.push(RegressionCheck {
                    name: "no_silent_network".into(),
                    status: RegressionStatus::Passed,
                    detail: "no unsafe network/auto-grant permission claims".into(),
                });
            }
            (
                Some(if trusted {
                    SkillTrustState::Trusted
                } else if decision.state == SkillTrustState::Trusted {
                    SkillTrustState::Quarantined
                } else {
                    decision.state
                }),
                reasons,
                decision.scripts_present,
            )
        }
        None => {
            checks.push(RegressionCheck {
                name: "trust".into(),
                status: RegressionStatus::Failed,
                detail: "staged skill not discovered (invalid manifest, symlink, or layout)".into(),
            });
            (None, Vec::new(), false)
        }
    };

    // 3) Replace ran.flag theater with cryptographic full-tree immutability AND
    //    OS-sandboxed script verification for trusted executable skills.
    if trust_state == Some(SkillTrustState::Trusted) {
        if scripts_present {
            match verify_scripts_in_sandbox(project_root, &staged.staging_dir) {
                Ok(detail) => checks.push(RegressionCheck {
                    name: "sandboxed_verification".into(),
                    status: RegressionStatus::Passed,
                    detail,
                }),
                Err(detail) => checks.push(RegressionCheck {
                    name: "sandboxed_verification".into(),
                    status: RegressionStatus::Failed,
                    detail,
                }),
            }
        } else {
            checks.push(RegressionCheck {
                name: "sandboxed_verification".into(),
                status: RegressionStatus::Passed,
                detail: "documentation-only skill; no executable scripts present".into(),
            });
        }
    } else {
        checks.push(RegressionCheck {
            name: "sandboxed_verification".into(),
            status: RegressionStatus::Failed,
            detail: "skipped execution because skill did not pass trust evaluation".into(),
        });
    }

    let post_digest = skill_digest(&staged.staging_dir)?;
    if post_digest == pre_digest && post_digest == staged.digest {
        checks.push(RegressionCheck {
            name: "tree_immutability".into(),
            status: RegressionStatus::Passed,
            detail: "staged tree remained cryptographically immutable during regression".into(),
        });
    } else {
        scripts_executed = true;
        checks.push(RegressionCheck {
            name: "tree_immutability".into(),
            status: RegressionStatus::Failed,
            detail: "staged tree mutated during regression — unexpected side effect detected"
                .into(),
        });
    }

    // 4) Diff artifact present for review (non-symlink).
    match check_relative_file_no_symlink(&staged.staging_dir, Path::new(DIFF_FILE)) {
        RelativeFileCheck::RealFile(_) => checks.push(RegressionCheck {
            name: "staged_diff".into(),
            status: RegressionStatus::Passed,
            detail: "staged.diff.json recorded".into(),
        }),
        _ => checks.push(RegressionCheck {
            name: "staged_diff".into(),
            status: RegressionStatus::Failed,
            detail: "missing or symlinked staged.diff.json".into(),
        }),
    }

    let status = if checks
        .iter()
        .all(|check| check.status == RegressionStatus::Passed)
    {
        RegressionStatus::Passed
    } else {
        RegressionStatus::Failed
    };

    let regression = SkillRegressionReport {
        name: staged.name.clone(),
        status,
        checks,
        trust_state,
        trust_reasons,
        scripts_executed,
        staged_digest: staged.digest,
        revision_id: staged.revision_id.clone(),
        verified_in_process: true,
    };
    write_json_atomic(&staged.staging_dir.join(REGRESSION_FILE), &regression)?;
    Ok(regression)
}

/// Promote a staged skill into the project tree only after a passing regression.
pub fn promote_staged_skill(
    project_root: &Path,
    staged: &StagedSkill,
    regression: &SkillRegressionReport,
    now_ms: i64,
) -> Result<LifecycleOutcome, SkillLifecycleError> {
    validate_skill_name(&staged.name)?;
    validate_revision_id(&staged.revision_id)?;

    let overrides = load_skill_overrides(project_root)?;
    if overrides.names.contains(&staged.name) {
        return Ok(LifecycleOutcome {
            name: staged.name.clone(),
            promoted: false,
            active_digest: load_skill_pins(project_root)?
                .pins
                .get(&staged.name)
                .map(|pin| pin.digest),
            reason: "local override preserved — automation will not overwrite".into(),
            staging_dir: staged.staging_dir.clone(),
            regression: regression.clone(),
            preserved_override: true,
        });
    }

    if !regression.verified_in_process
        || regression.name != staged.name
        || regression.staged_digest != staged.digest
        || regression.revision_id != staged.revision_id
    {
        return Err(SkillLifecycleError::Invalid(
            "regression report is not bound to this staged skill or lacks in-process verification"
                .into(),
        ));
    }

    if regression.status != RegressionStatus::Passed
        || regression.scripts_executed
        || regression.trust_state != Some(SkillTrustState::Trusted)
    {
        let pins = load_skill_pins(project_root)?;
        return Ok(LifecycleOutcome {
            name: staged.name.clone(),
            promoted: false,
            active_digest: pins.pins.get(&staged.name).map(|pin| pin.digest),
            reason: "regression failed — previous revision remains active; not promoted".into(),
            staging_dir: staged.staging_dir.clone(),
            regression: regression.clone(),
            preserved_override: false,
        });
    }

    // Re-verify full-tree digest right before promotion to defeat post-regression TOCTOU.
    let current_staged_digest = skill_digest(&staged.staging_dir)?;
    if current_staged_digest != staged.digest {
        return Err(SkillLifecycleError::Invalid(
            "staged skill digest changed after regression — refusing promotion".into(),
        ));
    }

    let destination = project_root.join(PROJECT_SKILLS).join(&staged.name);
    if let Ok(meta) = fs::symlink_metadata(&destination)
        && meta.file_type().is_symlink()
    {
        return Err(SkillLifecycleError::Invalid(format!(
            "active skill destination must not be a symlink: {}",
            destination.display()
        )));
    }

    let revisions_root = project_root
        .join(ARMA_PSTACK)
        .join(REVISIONS_DIR)
        .join(&staged.name);
    fs::create_dir_all(&revisions_root).map_err(io_err)?;

    let mut pins = load_skill_pins(project_root)?;
    let previous = pins.pins.get(&staged.name).cloned();

    // Snapshot current active revision atomically before replacing.
    if let Ok(meta) = fs::symlink_metadata(&destination)
        && meta.is_dir()
    {
        let prev_id = match previous.as_ref() {
            Some(pin) => {
                validate_revision_id(&pin.revision)?;
                pin.revision.clone()
            }
            None => format!("{}-pre-{}", staged.name, unique_id()),
        };
        let snapshot = revisions_root.join(&prev_id);
        if fs::symlink_metadata(&snapshot).is_err() {
            atomic_replace_dir(&destination, &snapshot, AUTOMATION_FILES, None)?;
        }
    }

    // Persist clean revision snapshot atomically (without automation JSON files).
    let new_revision_dir = revisions_root.join(&staged.revision_id);
    atomic_replace_dir(
        &staged.staging_dir,
        &new_revision_dir,
        AUTOMATION_FILES,
        Some(staged.digest),
    )?;

    // Promote clean skill tree atomically into `.cursor/skills/<name>`.
    atomic_replace_dir(
        &staged.staging_dir,
        &destination,
        AUTOMATION_FILES,
        Some(staged.digest),
    )?;

    pins.pins.insert(
        staged.name.clone(),
        PinnedSkill {
            name: staged.name.clone(),
            digest: staged.digest,
            revision: staged.revision_id.clone(),
            installed_at_ms: now_ms,
            previous_revision: previous.as_ref().map(|pin| pin.revision.clone()),
            previous_digest: previous.as_ref().map(|pin| pin.digest),
        },
    );
    save_skill_pins(project_root, &pins)?;

    Ok(LifecycleOutcome {
        name: staged.name.clone(),
        promoted: true,
        active_digest: Some(staged.digest),
        reason: "regression passed; skill promoted and pinned".into(),
        staging_dir: staged.staging_dir.clone(),
        regression: regression.clone(),
        preserved_override: false,
    })
}

/// Roll back to the previous pinned revision, if recorded.
///
/// Validates both `previous_revision` (strict single path segment) and its
/// full-tree digest against `previous_digest` before atomically restoring the
/// live skill directory.
pub fn rollback_skill(
    project_root: &Path,
    name: &str,
    now_ms: i64,
) -> Result<LifecycleOutcome, SkillLifecycleError> {
    validate_skill_name(name)?;
    let overrides = load_skill_overrides(project_root)?;
    if overrides.names.contains(name) {
        return Err(SkillLifecycleError::Invalid(format!(
            "`{name}` is a local override — refuse automated rollback"
        )));
    }

    let mut pins = load_skill_pins(project_root)?;
    let current = pins
        .pins
        .get(name)
        .cloned()
        .ok_or_else(|| SkillLifecycleError::Missing(format!("no pin for `{name}`")))?;
    validate_revision_id(&current.revision)?;

    let previous_id = current.previous_revision.clone().ok_or_else(|| {
        SkillLifecycleError::Missing(format!("no previous revision for `{name}`"))
    })?;
    validate_revision_id(&previous_id)?;

    let expected_previous_digest = current.previous_digest.ok_or_else(|| {
        SkillLifecycleError::Invalid(format!(
            "pin for `{name}` lacks recorded previous_digest for `{previous_id}` — refusing unverified rollback"
        ))
    })?;

    let revisions_root = project_root
        .join(ARMA_PSTACK)
        .join(REVISIONS_DIR)
        .join(name);
    let rev_root_meta = fs::symlink_metadata(&revisions_root).map_err(|_| {
        SkillLifecycleError::Missing(format!(
            "revisions root missing at {}",
            revisions_root.display()
        ))
    })?;
    if rev_root_meta.file_type().is_symlink() || !rev_root_meta.is_dir() {
        return Err(SkillLifecycleError::Invalid(
            "revisions root must be a real directory".into(),
        ));
    }

    let previous_dir = revisions_root.join(&previous_id);
    let prev_meta = fs::symlink_metadata(&previous_dir).map_err(|_| {
        SkillLifecycleError::Missing(format!(
            "previous revision missing at {}",
            previous_dir.display()
        ))
    })?;
    if prev_meta.file_type().is_symlink() || !prev_meta.is_dir() {
        return Err(SkillLifecycleError::Invalid(format!(
            "previous revision must be a real directory: {}",
            previous_dir.display()
        )));
    }
    match check_relative_file_no_symlink(&previous_dir, Path::new(SKILL_FILE)) {
        RelativeFileCheck::RealFile(_) => {}
        RelativeFileCheck::Symlink => {
            return Err(SkillLifecycleError::Invalid(
                "previous revision SKILL.md must not be a symlink".into(),
            ));
        }
        RelativeFileCheck::Absent | RelativeFileCheck::NotRegularFile => {
            return Err(SkillLifecycleError::Missing(format!(
                "previous revision missing {} at {}",
                SKILL_FILE,
                previous_dir.display()
            )));
        }
    }

    let digest = skill_digest(&previous_dir)?;
    if digest != expected_previous_digest {
        return Err(SkillLifecycleError::Invalid(format!(
            "previous revision `{previous_id}` digest mismatch — refusing tampered rollback"
        )));
    }

    let destination = project_root.join(PROJECT_SKILLS).join(name);
    // Ensure current revision is archived so repeated rollbacks (`v2 -> v1 -> v2 -> v1`)
    // always reference an existing archived revision directory.
    let current_dir = revisions_root.join(&current.revision);
    if fs::symlink_metadata(&current_dir).is_err()
        && fs::symlink_metadata(&destination).is_ok_and(|meta| meta.is_dir())
    {
        atomic_replace_dir(
            &destination,
            &current_dir,
            AUTOMATION_FILES,
            Some(current.digest),
        )?;
    }
    atomic_replace_dir(&previous_dir, &destination, AUTOMATION_FILES, Some(digest))?;

    validate_revision_id(&previous_id)?;
    pins.pins.insert(
        name.to_owned(),
        PinnedSkill {
            name: name.to_owned(),
            digest,
            revision: previous_id.clone(),
            installed_at_ms: now_ms,
            previous_revision: Some(current.revision),
            previous_digest: Some(current.digest),
        },
    );
    save_skill_pins(project_root, &pins)?;

    Ok(LifecycleOutcome {
        name: name.to_owned(),
        promoted: true,
        active_digest: Some(digest),
        reason: format!("rolled back to revision `{previous_id}`"),
        staging_dir: previous_dir,
        regression: SkillRegressionReport {
            name: name.to_owned(),
            status: RegressionStatus::Passed,
            checks: vec![RegressionCheck {
                name: "rollback".into(),
                status: RegressionStatus::Passed,
                detail: format!("restored verified `{previous_id}`"),
            }],
            trust_state: None,
            trust_reasons: Vec::new(),
            scripts_executed: false,
            staged_digest: digest,
            revision_id: previous_id,
            verified_in_process: true,
        },
        preserved_override: false,
    })
}

/// Stage → regress → maybe promote in one call.
pub fn install_or_update_skill(
    project_root: &Path,
    name: &str,
    source_skill_dir: &Path,
    trust_policy: &SkillTrustPolicy,
    now_ms: i64,
) -> Result<(StagedSkill, LifecycleOutcome), SkillLifecycleError> {
    let staged = stage_skill(project_root, name, source_skill_dir)?;
    let regression = regress_staged_skill(project_root, &staged, trust_policy)?;
    let outcome = promote_staged_skill(project_root, &staged, &regression, now_ms)?;
    Ok((staged, outcome))
}

fn verify_scripts_in_sandbox(project_root: &Path, staging_dir: &Path) -> Result<String, String> {
    let snapshot = inspect_skill_tree_excluding(staging_dir, AUTOMATION_FILES)
        .map_err(|err| format!("failed to inspect staged scripts: {err:?}"))?;

    let sandbox_parent = project_root.join(ARMA_PSTACK).join(STAGING_DIR);
    let workspace_guard = TempDirGuard::create_in(&sandbox_parent, "sandbox-verify")
        .map_err(|err| format!("create sandbox verify dir: {err}"))?;
    let ws = workspace_guard
        .path()
        .canonicalize()
        .map_err(|err| format!("canonicalize sandbox verify dir: {err}"))?;
    fs::create_dir_all(ws.join(".git"))
        .map_err(|err| format!("init sandbox verify root: {err}"))?;
    copy_tree_safe_skipping(staging_dir, &ws.join("skill"), AUTOMATION_FILES)
        .map_err(|err| format!("copy staged tree into sandbox verify workspace: {err}"))?;

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &ws, Vec::new())
        .map_err(|err| format!("discover sandbox verify root: {err}"))?;

    let bash = Path::new("/bin/bash")
        .canonicalize()
        .or_else(|_| Path::new("/usr/bin/bash").canonicalize())
        .map_err(|err| format!("resolve /bin/bash for sandbox verification: {err}"))?;

    let mut shell_scripts = Vec::new();
    for (rel, bytes) in &snapshot.files {
        if rel == SKILL_FILE {
            continue;
        }
        let is_shell = rel.ends_with(".sh")
            || rel.ends_with(".bash")
            || bytes.starts_with(b"#!/bin/sh")
            || bytes.starts_with(b"#!/usr/bin/env sh")
            || bytes.starts_with(b"#!/bin/bash")
            || bytes.starts_with(b"#!/usr/bin/env bash");
        if is_shell {
            shell_scripts.push(rel.clone());
        } else if rel.starts_with("scripts/") {
            // Fail closed on unverified non-shell scripts/binaries under scripts/.
            return Err(format!(
                "unverified non-shell script or executable under scripts/: `{rel}`"
            ));
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::symlink_metadata(staging_dir.join(rel))
                    && (meta.permissions().mode() & 0o111) != 0
                {
                    return Err(format!("unverified executable file in skill tree: `{rel}`"));
                }
            }
        }
    }

    let limits = Limits {
        timeout: SANDBOX_VERIFY_TIMEOUT,
        stdout_bytes: SANDBOX_VERIFY_IO_LIMIT,
        stderr_bytes: SANDBOX_VERIFY_IO_LIMIT,
    };
    let cancel = Cancellation::default();

    if shell_scripts.is_empty() {
        let make_cmd = || permissions::Command {
            executable: bash.clone(),
            working_dir: root.path().to_path_buf(),
            args: vec!["-c".into(), "true".into()],
        };
        let cmd = make_cmd();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().join("skill")],
                execute: vec![make_cmd()],
                ..Grants::default()
            },
        )
        .map_err(|err| format!("build sandbox verify policy: {err}"))?;
        let scope = Scope {
            route: Route::LocalShell,
            read: vec![PathBuf::from("skill")],
            write: Vec::new(),
            requires_network: false,
        };
        let evidence = sandbox::run(&cmd, &scope, &root, &policy, subject, limits, &cancel)
            .map_err(|err| format!("OS sandbox verification unavailable or blocked: {err}"))?;
        if evidence.exit.and_then(|e| e.code) != Some(0) {
            return Err("OS sandbox verification probe exited non-zero".into());
        }
        return Ok(
            "OS sandbox verified live (read-only, offline); no shell scripts to parse".into(),
        );
    }

    let mut verified_count = 0usize;
    for rel in &shell_scripts {
        let script_rel = PathBuf::from("skill").join(rel);
        let script_arg = script_rel.to_string_lossy().into_owned();
        let make_cmd = || permissions::Command {
            executable: bash.clone(),
            working_dir: root.path().to_path_buf(),
            args: vec!["-n".into(), script_arg.clone()],
        };
        let cmd = make_cmd();
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().join("skill")],
                execute: vec![make_cmd()],
                ..Grants::default()
            },
        )
        .map_err(|err| format!("build sandbox verify policy: {err}"))?;
        let scope = Scope {
            route: Route::LocalShell,
            read: vec![PathBuf::from("skill")],
            write: Vec::new(),
            requires_network: false,
        };
        let evidence = sandbox::run(&cmd, &scope, &root, &policy, subject, limits, &cancel)
            .map_err(|err| format!("OS sandbox verification failed for `{rel}`: {err}"))?;
        if evidence.exit.and_then(|e| e.code) != Some(0) {
            return Err(format!(
                "sandboxed syntax verification failed for `{rel}` (exit {:?})",
                evidence.exit.and_then(|e| e.code)
            ));
        }
        verified_count += 1;
    }

    Ok(format!(
        "OS sandbox verified {verified_count} shell script(s) read-only and offline"
    ))
}

fn detect_enclosing_package_root(source_skill_dir: &Path) -> Option<PathBuf> {
    let canonical_skill = source_skill_dir.canonicalize().ok()?;
    let mut cursor = source_skill_dir.parent()?;
    for _ in 0..3 {
        for candidate in PACKAGE_MANIFEST_CANDIDATES {
            let RelativeFileCheck::RealFile(manifest_path) =
                check_relative_file_no_symlink(cursor, Path::new(candidate))
            else {
                continue;
            };
            let Ok(bytes) =
                crate::skills::read_regular_file_no_symlink(&manifest_path, 1024 * 1024)
            else {
                continue;
            };
            let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                continue;
            };
            let skills_rel = value
                .get("skills")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("skills");
            let skills_path = Path::new(skills_rel);
            if skills_path.is_absolute()
                || skills_path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                continue;
            }
            if let Ok(skills_dir) = cursor.join(skills_path).canonicalize()
                && canonical_skill.parent() == Some(skills_dir.as_path())
            {
                return Some(cursor.to_path_buf());
            }
        }
        cursor = cursor.parent()?;
    }
    None
}

fn build_diff(
    name: &str,
    from_revision: Option<&str>,
    active_dir: &Path,
    has_active: bool,
    staged_dir: &Path,
    to_digest: Sha256Digest,
) -> Result<StagedSkillDiff, SkillLifecycleError> {
    let mut files = Vec::new();
    let mut paths = BTreeSet::new();
    if has_active {
        collect_relative_files(active_dir, active_dir, &mut paths)?;
    }
    collect_relative_files(staged_dir, staged_dir, &mut paths)?;
    // Ignore automation artifacts in the diff view of skill content.
    for artifact in AUTOMATION_FILES {
        paths.remove(*artifact);
    }

    for relative in paths {
        let before = if has_active {
            match check_relative_file_no_symlink(active_dir, Path::new(&relative)) {
                RelativeFileCheck::RealFile(path) => {
                    Some(digest_payload(&fs::read(&path).map_err(io_err)?))
                }
                RelativeFileCheck::Symlink => {
                    return Err(SkillLifecycleError::Invalid(format!(
                        "symlink not allowed in active skill tree: {relative}"
                    )));
                }
                RelativeFileCheck::Absent | RelativeFileCheck::NotRegularFile => None,
            }
        } else {
            None
        };
        let after = match check_relative_file_no_symlink(staged_dir, Path::new(&relative)) {
            RelativeFileCheck::RealFile(path) => {
                Some(digest_payload(&fs::read(&path).map_err(io_err)?))
            }
            RelativeFileCheck::Symlink => {
                return Err(SkillLifecycleError::Invalid(format!(
                    "symlink not allowed in staged skill tree: {relative}"
                )));
            }
            RelativeFileCheck::Absent | RelativeFileCheck::NotRegularFile => None,
        };
        let change = match (before, after) {
            (None, Some(_)) => DiffKind::Added,
            (Some(_), None) => DiffKind::Removed,
            (Some(left), Some(right)) if left == right => DiffKind::Unchanged,
            (Some(_), Some(_)) => DiffKind::Changed,
            (None, None) => continue,
        };
        files.push(SkillFileDiff {
            path: relative,
            change,
            before_digest: before,
            after_digest: after,
        });
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(StagedSkillDiff {
        name: name.to_owned(),
        from_revision: from_revision.map(str::to_owned),
        to_digest,
        files,
    })
}

fn skill_digest(skill_dir: &Path) -> Result<Sha256Digest, SkillLifecycleError> {
    hash_skill_tree_excluding(skill_dir, AUTOMATION_FILES)
        .map_err(|err| SkillLifecycleError::Invalid(format!("hash skill tree: {err:?}")))
}

fn collect_relative_files(
    root: &Path,
    current: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), SkillLifecycleError> {
    let meta = match fs::symlink_metadata(current) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_err(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(SkillLifecycleError::Invalid(format!(
            "symlink not allowed in skill tree: {}",
            current.display()
        )));
    }
    if !meta.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(current).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let path = entry.path();
        let child_meta = fs::symlink_metadata(&path).map_err(io_err)?;
        if child_meta.file_type().is_symlink() {
            return Err(SkillLifecycleError::Invalid(format!(
                "symlink not allowed in skill tree: {}",
                path.display()
            )));
        }
        if child_meta.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else if child_meta.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|error| SkillLifecycleError::Io(error.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            out.insert(relative);
        }
    }
    Ok(())
}

fn copy_tree_safe(src: &Path, dest: &Path) -> Result<(), SkillLifecycleError> {
    copy_tree_no_symlinks(src, dest).map_err(map_copy_err)
}

fn copy_tree_safe_skipping(
    src: &Path,
    dest: &Path,
    skip_root_files: &[&str],
) -> Result<(), SkillLifecycleError> {
    copy_tree_no_symlinks_skipping(src, dest, skip_root_files).map_err(map_copy_err)
}

fn map_copy_err(err: SafeCopyError) -> SkillLifecycleError {
    match err {
        SafeCopyError::SymlinkNotAllowed(path) => {
            SkillLifecycleError::Invalid(format!("symlink not allowed: {}", path.display()))
        }
        SafeCopyError::UnsupportedFileType(path) => {
            SkillLifecycleError::Invalid(format!("unsupported file type: {}", path.display()))
        }
        SafeCopyError::LimitExceeded(path) => {
            SkillLifecycleError::Invalid(format!("tree copy limit exceeded: {}", path.display()))
        }
        SafeCopyError::Io(io) => SkillLifecycleError::Io(io.to_string()),
    }
}

/// Atomically replace `destination` with a clean no-symlink copy of `src`.
/// Stages the complete replacement in a unique sibling directory before swapping
/// via `rename`, rolling back if the final rename fails so `destination` is
/// never lost mid-update.
fn atomic_replace_dir(
    src: &Path,
    destination: &Path,
    skip_root_files: &[&str],
    expected_digest: Option<Sha256Digest>,
) -> Result<(), SkillLifecycleError> {
    let parent = destination.parent().ok_or_else(|| {
        SkillLifecycleError::Invalid(format!("invalid destination {}", destination.display()))
    })?;
    fs::create_dir_all(parent).map_err(io_err)?;

    if let Ok(meta) = fs::symlink_metadata(destination)
        && meta.file_type().is_symlink()
    {
        return Err(SkillLifecycleError::Invalid(format!(
            "destination must not be a symlink: {}",
            destination.display()
        )));
    }

    let staged_new = TempDirGuard::create_in(parent, "replace-new")?;
    copy_tree_safe_skipping(src, staged_new.path(), skip_root_files)?;
    if let Some(expected) = expected_digest {
        let actual = skill_digest(staged_new.path())?;
        if actual != expected {
            return Err(SkillLifecycleError::Invalid(
                "copied skill directory digest mismatch — refusing atomic swap".into(),
            ));
        }
    }

    match fs::symlink_metadata(destination) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SkillLifecycleError::Invalid(format!(
                "destination became a symlink: {}",
                destination.display()
            )));
        }
        Ok(_) => {
            let backup_path = parent.join(format!(".replace-old-{}", unique_id()));
            fs::rename(destination, &backup_path).map_err(io_err)?;
            if let Err(err) = fs::rename(staged_new.path(), destination) {
                let _ = fs::rename(&backup_path, destination);
                return Err(io_err(err));
            }
            let _ = staged_new.disarm();
            let _ = fs::remove_dir_all(&backup_path);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::rename(staged_new.path(), destination).map_err(io_err)?;
            let _ = staged_new.disarm();
        }
        Err(err) => return Err(io_err(err)),
    }
    Ok(())
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), SkillLifecycleError> {
    let json = serde_json::to_string_pretty(value).map_err(|error| {
        SkillLifecycleError::Io(format!("serialize {}: {error}", path.display()))
    })?;
    let parent = path.parent().ok_or_else(|| {
        SkillLifecycleError::Invalid(format!("invalid JSON path {}", path.display()))
    })?;
    fs::create_dir_all(parent).map_err(io_err)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(SkillLifecycleError::Invalid(format!(
            "refusing to write JSON through symlink: {}",
            path.display()
        )));
    }
    let tmp = parent.join(format!(".tmp-{}.json", unique_id()));
    let write_res = (|| -> Result<(), SkillLifecycleError> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(io_err)?;
        file.write_all(json.as_bytes()).map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
        fs::rename(&tmp, path).map_err(io_err)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn validate_skill_name(name: &str) -> Result<(), SkillLifecycleError> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    if !valid {
        return Err(SkillLifecycleError::Invalid(
            "skill name must be a lowercase skill identifier".into(),
        ));
    }
    Ok(())
}

fn validate_revision_id(id: &str) -> Result<(), SkillLifecycleError> {
    let valid = !id.is_empty()
        && id.len() <= 192
        && !id.starts_with('.')
        && !id.contains("..")
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !valid {
        return Err(SkillLifecycleError::Invalid(format!(
            "invalid revision id `{id}`"
        )));
    }
    Ok(())
}

fn unique_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let seq = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    format!("{nanos}-{pid}-{seq}")
}

fn io_err(error: impl ToString) -> SkillLifecycleError {
    SkillLifecycleError::Io(error.to_string())
}
