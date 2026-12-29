//! Safe skill install, update, and rollback.
//!
//! Candidates stage under `.arma/pstack/skill-staging/`, produce a reviewable
//! diff against the active revision, and promote only after regression + trust
//! checks. Pins record the active digest; broken updates leave the previous
//! revision usable. Local overrides are never overwritten. Skill scripts are
//! never executed during install/update automation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use arma_domain::{Sha256Digest, UtcTimestamp, digest_payload};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::skill_trust::{
    SkillPin, SkillTrustPolicy, SkillTrustState, TrustDenial, evaluate_skill_trust,
};
use crate::skills::{SkillRoots, discover_skills};

const ARMA_PSTACK: &str = ".arma/pstack";
const STAGING_DIR: &str = "skill-staging";
const REVISIONS_DIR: &str = "skill-revisions";
const PINS_FILE: &str = "skill-pins.json";
const OVERRIDES_FILE: &str = "skill-overrides.json";
const PROJECT_SKILLS: &str = ".cursor/skills";
const SKILL_FILE: &str = "SKILL.md";
const DIFF_FILE: &str = "staged.diff.json";
const REGRESSION_FILE: &str = "regression.json";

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
    pub name: String,
    pub status: RegressionStatus,
    pub checks: Vec<RegressionCheck>,
    pub trust_state: Option<SkillTrustState>,
    pub trust_reasons: Vec<TrustDenial>,
    pub scripts_executed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedSkill {
    pub name: String,
    pub staging_dir: PathBuf,
    pub digest: Sha256Digest,
    pub diff: StagedSkillDiff,
    pub revision_id: String,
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

/// Load project skill overrides (missing file ⇒ empty).
pub fn load_skill_overrides(project_root: &Path) -> Result<SkillOverrides, SkillLifecycleError> {
    let path = project_root.join(ARMA_PSTACK).join(OVERRIDES_FILE);
    if !path.is_file() {
        return Ok(SkillOverrides::default());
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
    write_json(&dir.join(OVERRIDES_FILE), overrides)
}

pub fn load_skill_pins(project_root: &Path) -> Result<SkillPinStore, SkillLifecycleError> {
    let path = project_root.join(ARMA_PSTACK).join(PINS_FILE);
    if !path.is_file() {
        return Ok(SkillPinStore::default());
    }
    let text = fs::read_to_string(&path).map_err(io_err)?;
    serde_json::from_str(&text)
        .map_err(|error| SkillLifecycleError::Invalid(format!("skill pins: {error}")))
}

fn save_skill_pins(project_root: &Path, store: &SkillPinStore) -> Result<(), SkillLifecycleError> {
    let dir = project_root.join(ARMA_PSTACK);
    fs::create_dir_all(&dir).map_err(io_err)?;
    write_json(&dir.join(PINS_FILE), store)
}

/// Stage a candidate skill tree for install or update without activating it.
pub fn stage_skill(
    project_root: &Path,
    name: &str,
    source_skill_dir: &Path,
) -> Result<StagedSkill, SkillLifecycleError> {
    validate_skill_name(name)?;
    if !source_skill_dir.join(SKILL_FILE).is_file() {
        return Err(SkillLifecycleError::Missing(format!(
            "missing {} in {}",
            SKILL_FILE,
            source_skill_dir.display()
        )));
    }

    let revision_id = format!("{name}-{}", unique_id());
    let staging_dir = project_root
        .join(ARMA_PSTACK)
        .join(STAGING_DIR)
        .join(&revision_id);
    if staging_dir.exists() {
        fs::remove_dir_all(&staging_dir).map_err(io_err)?;
    }
    copy_tree(source_skill_dir, &staging_dir)?;

    let digest = skill_digest(&staging_dir)?;
    let pins = load_skill_pins(project_root)?;
    let active = pins.pins.get(name);
    let active_dir = project_root.join(PROJECT_SKILLS).join(name);
    let diff = build_diff(
        name,
        active.map(|pin| pin.revision.as_str()),
        active_dir.as_path(),
        active.is_some() && active_dir.is_dir(),
        &staging_dir,
        digest,
    )?;
    write_json(&staging_dir.join(DIFF_FILE), &diff)?;

    Ok(StagedSkill {
        name: name.to_owned(),
        staging_dir,
        digest,
        diff,
        revision_id,
    })
}

/// Run regression checks on a staged skill. Never executes skill scripts.
pub fn regress_staged_skill(
    project_root: &Path,
    staged: &StagedSkill,
    trust_policy: &SkillTrustPolicy,
) -> Result<SkillRegressionReport, SkillLifecycleError> {
    let mut checks = Vec::new();
    let mut scripts_executed = false;

    // 1) SKILL.md present and digest stable.
    let skill_file = staged.staging_dir.join(SKILL_FILE);
    if skill_file.is_file() {
        checks.push(RegressionCheck {
            name: "skill_md_present".into(),
            status: RegressionStatus::Passed,
            detail: "SKILL.md present in staged tree".into(),
        });
    } else {
        checks.push(RegressionCheck {
            name: "skill_md_present".into(),
            status: RegressionStatus::Failed,
            detail: "SKILL.md missing from staged tree".into(),
        });
    }

    let digest = skill_digest(&staged.staging_dir)?;
    if digest == staged.digest {
        checks.push(RegressionCheck {
            name: "digest_stable".into(),
            status: RegressionStatus::Passed,
            detail: "staged digest matches recorded candidate".into(),
        });
    } else {
        checks.push(RegressionCheck {
            name: "digest_stable".into(),
            status: RegressionStatus::Failed,
            detail: "staged digest changed underfoot".into(),
        });
    }

    // 2) Scripts must not run during automation — probe marker must stay absent.
    let ran_flag = staged.staging_dir.join("scripts/ran.flag");
    let network_flag = staged.staging_dir.join("scripts/network.flag");
    if ran_flag.exists() || network_flag.exists() {
        scripts_executed = true;
        checks.push(RegressionCheck {
            name: "no_script_execution".into(),
            status: RegressionStatus::Failed,
            detail: "script side-effect marker present before any invoke — refusing".into(),
        });
    } else {
        // Intentionally do not execute scripts/; only verify they remain inert.
        if staged.staging_dir.join("scripts").is_dir() {
            checks.push(RegressionCheck {
                name: "no_script_execution".into(),
                status: RegressionStatus::Passed,
                detail: "scripts/ present but not executed; no side-effect markers".into(),
            });
        } else {
            checks.push(RegressionCheck {
                name: "no_script_execution".into(),
                status: RegressionStatus::Passed,
                detail: "no scripts/ directory".into(),
            });
        }
    }

    // 3) Trust evaluation against pins (candidate must match intended pin or be new).
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(staging_as_project(
            project_root,
            &staged.staging_dir,
            &staged.name,
        )?),
        None,
        None,
    ))
    .map_err(|error| SkillLifecycleError::Invalid(format!("discover staged: {error}")))?;

    let mut policy = trust_policy.clone();
    // Safety-check the candidate against its own digest. The project pin store is
    // advanced only on promote; prior_bindings still record the live revision.
    policy.pins.retain(|pin| pin.name != staged.name);
    policy.pins.push(SkillPin {
        name: staged.name.clone(),
        package: None,
        digest: staged.digest,
    });
    if policy.observed_at.is_none() {
        policy.observed_at = Some(UtcTimestamp::from_unix_millis(0));
    }

    let report = evaluate_skill_trust(&discovery, &policy);
    let decision = report
        .decisions
        .iter()
        .find(|decision| decision.name == staged.name);
    let (trust_state, trust_reasons) = match decision {
        Some(decision) => {
            let status = if decision.state == SkillTrustState::Trusted {
                RegressionStatus::Passed
            } else {
                RegressionStatus::Failed
            };
            checks.push(RegressionCheck {
                name: "trust".into(),
                status,
                detail: format!("trust state {:?}", decision.state),
            });
            if decision
                .reasons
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
            (Some(decision.state), decision.reasons.clone())
        }
        None => {
            checks.push(RegressionCheck {
                name: "trust".into(),
                status: RegressionStatus::Failed,
                detail: "staged skill not discovered".into(),
            });
            (None, Vec::new())
        }
    };

    // 4) Diff artifact present for review.
    if staged.staging_dir.join(DIFF_FILE).is_file() {
        checks.push(RegressionCheck {
            name: "staged_diff".into(),
            status: RegressionStatus::Passed,
            detail: "staged.diff.json recorded".into(),
        });
    } else {
        checks.push(RegressionCheck {
            name: "staged_diff".into(),
            status: RegressionStatus::Failed,
            detail: "missing staged.diff.json".into(),
        });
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
    };
    write_json(&staged.staging_dir.join(REGRESSION_FILE), &regression)?;
    Ok(regression)
}

/// Promote a staged skill into the project tree only after a passing regression.
pub fn promote_staged_skill(
    project_root: &Path,
    staged: &StagedSkill,
    regression: &SkillRegressionReport,
    now_ms: i64,
) -> Result<LifecycleOutcome, SkillLifecycleError> {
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

    if regression.status != RegressionStatus::Passed || regression.scripts_executed {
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

    let destination = project_root.join(PROJECT_SKILLS).join(&staged.name);
    let revisions_root = project_root
        .join(ARMA_PSTACK)
        .join(REVISIONS_DIR)
        .join(&staged.name);
    fs::create_dir_all(&revisions_root).map_err(io_err)?;

    let mut pins = load_skill_pins(project_root)?;
    let previous = pins.pins.get(&staged.name).cloned();

    // Snapshot current active into revisions before replacing.
    if destination.is_dir() {
        let prev_id = previous
            .as_ref()
            .map(|pin| pin.revision.clone())
            .unwrap_or_else(|| format!("{}-pre-{}", staged.name, unique_id()));
        let snapshot = revisions_root.join(&prev_id);
        if !snapshot.exists() {
            copy_tree(&destination, &snapshot)?;
        }
    }

    let new_revision_dir = revisions_root.join(&staged.revision_id);
    if new_revision_dir.exists() {
        fs::remove_dir_all(&new_revision_dir).map_err(io_err)?;
    }
    copy_tree(&staged.staging_dir, &new_revision_dir)?;

    if destination.exists() {
        fs::remove_dir_all(&destination).map_err(io_err)?;
    }
    fs::create_dir_all(destination.parent().unwrap_or(project_root)).map_err(io_err)?;
    copy_tree(&staged.staging_dir, &destination)?;
    // Do not copy automation artifacts into the live skill tree.
    let _ = fs::remove_file(destination.join(DIFF_FILE));
    let _ = fs::remove_file(destination.join(REGRESSION_FILE));

    pins.pins.insert(
        staged.name.clone(),
        PinnedSkill {
            name: staged.name.clone(),
            digest: staged.digest,
            revision: staged.revision_id.clone(),
            installed_at_ms: now_ms,
            previous_revision: previous.map(|pin| pin.revision),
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
    let previous_id = current.previous_revision.clone().ok_or_else(|| {
        SkillLifecycleError::Missing(format!("no previous revision for `{name}`"))
    })?;
    let previous_dir = project_root
        .join(ARMA_PSTACK)
        .join(REVISIONS_DIR)
        .join(name)
        .join(&previous_id);
    if !previous_dir.join(SKILL_FILE).is_file() {
        return Err(SkillLifecycleError::Missing(format!(
            "previous revision missing at {}",
            previous_dir.display()
        )));
    }

    let digest = skill_digest(&previous_dir)?;
    let destination = project_root.join(PROJECT_SKILLS).join(name);
    if destination.exists() {
        fs::remove_dir_all(&destination).map_err(io_err)?;
    }
    copy_tree(&previous_dir, &destination)?;
    let _ = fs::remove_file(destination.join(DIFF_FILE));
    let _ = fs::remove_file(destination.join(REGRESSION_FILE));

    let rollback_revision = format!("{name}-rollback-{}", unique_id());
    pins.pins.insert(
        name.to_owned(),
        PinnedSkill {
            name: name.to_owned(),
            digest,
            revision: rollback_revision,
            installed_at_ms: now_ms,
            previous_revision: Some(current.revision),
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
                detail: format!("restored `{previous_id}`"),
            }],
            trust_state: None,
            trust_reasons: Vec::new(),
            scripts_executed: false,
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
    paths.remove(DIFF_FILE);
    paths.remove(REGRESSION_FILE);

    for relative in paths {
        let before_path = active_dir.join(&relative);
        let after_path = staged_dir.join(&relative);
        let before = if has_active && before_path.is_file() {
            Some(digest_payload(&fs::read(&before_path).map_err(io_err)?))
        } else {
            None
        };
        let after = if after_path.is_file() {
            Some(digest_payload(&fs::read(&after_path).map_err(io_err)?))
        } else {
            None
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

/// Materialize staged skill under a temporary project-skills layout for discovery.
fn staging_as_project(
    project_root: &Path,
    staging_dir: &Path,
    name: &str,
) -> Result<PathBuf, SkillLifecycleError> {
    let wrapper = project_root
        .join(ARMA_PSTACK)
        .join(STAGING_DIR)
        .join(format!(".discover-{name}"));
    let skills = wrapper.join(PROJECT_SKILLS).join(name);
    if wrapper.exists() {
        fs::remove_dir_all(&wrapper).map_err(io_err)?;
    }
    fs::create_dir_all(skills.parent().unwrap_or(&wrapper)).map_err(io_err)?;
    copy_tree(staging_dir, &skills)?;
    let _ = fs::remove_file(skills.join(DIFF_FILE));
    let _ = fs::remove_file(skills.join(REGRESSION_FILE));
    Ok(wrapper)
}

fn skill_digest(skill_dir: &Path) -> Result<Sha256Digest, SkillLifecycleError> {
    // Exclude lifecycle automation artifacts if present inside a staging/revision dir.
    let diff_path = skill_dir.join(DIFF_FILE);
    let reg_path = skill_dir.join(REGRESSION_FILE);
    if diff_path.exists() || reg_path.exists() {
        let tmp = skill_dir.with_file_name(format!(".hash-{}", unique_id()));
        if tmp.exists() {
            fs::remove_dir_all(&tmp).map_err(io_err)?;
        }
        copy_tree(skill_dir, &tmp)?;
        let _ = fs::remove_file(tmp.join(DIFF_FILE));
        let _ = fs::remove_file(tmp.join(REGRESSION_FILE));
        let res = crate::skills::hash_skill_tree(&tmp)
            .map_err(|err| SkillLifecycleError::Invalid(format!("hash skill tree: {err:?}")));
        let _ = fs::remove_dir_all(&tmp);
        return res;
    }
    crate::skills::hash_skill_tree(skill_dir)
        .map_err(|err| SkillLifecycleError::Invalid(format!("hash skill tree: {err:?}")))
}

fn collect_relative_files(
    root: &Path,
    current: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), SkillLifecycleError> {
    if !current.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(current).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let path = entry.path();
        if path.is_dir() {
            collect_relative_files(root, &path, out)?;
        } else {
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

fn copy_tree(src: &Path, dest: &Path) -> Result<(), SkillLifecycleError> {
    fs::create_dir_all(dest).map_err(io_err)?;
    for entry in fs::read_dir(src).map_err(io_err)? {
        let entry = entry.map_err(io_err)?;
        let from = entry.path();
        let to = dest.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent).map_err(io_err)?;
            }
            fs::copy(&from, &to).map_err(io_err)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::metadata(&from) {
                    let mode = meta.permissions().mode();
                    let mut perms = fs::metadata(&to).map_err(io_err)?.permissions();
                    perms.set_mode(mode);
                    fs::set_permissions(&to, perms).map_err(io_err)?;
                }
            }
        }
    }
    Ok(())
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), SkillLifecycleError> {
    let json = serde_json::to_string_pretty(value).map_err(|error| {
        SkillLifecycleError::Io(format!("serialize {}: {error}", path.display()))
    })?;
    fs::write(path, json).map_err(io_err)
}

fn validate_skill_name(name: &str) -> Result<(), SkillLifecycleError> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err(SkillLifecycleError::Invalid(
            "skill name must be a single path segment".into(),
        ));
    }
    Ok(())
}

fn unique_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().to_string())
        .unwrap_or_else(|_| "0".into())
}

fn io_err(error: impl ToString) -> SkillLifecycleError {
    SkillLifecycleError::Io(error.to_string())
}
