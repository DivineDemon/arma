//! Automated PStack project setup.
//!
//! Generates harness-owned role-budget config from [`RolePolicy`] inputs, maps
//! poteto-mode role labels onto harness roles, discovers compatible project
//! skills, and installs missing managed PStack leaves without overwriting user
//! skills or existing PStack content. Host rule writes (`~/.cursor/rules`) are
//! intentionally not performed — the harness owns routing budgets in-project.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
};

use arma_domain::{ReasoningEffort, Role, RolePolicy};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::skills::{SkillRoots, SkillScope, discover_skills};

const ARMA_PSTACK_DIR: &str = ".arma/pstack";
const ROLE_BUDGETS_FILE: &str = "role-budgets.json";
const ROLE_BUDGET_OVERRIDE_FILE: &str = "role-budgets.override.json";
const PIN_FILE: &str = "pin.json";
const PROJECT_SKILLS_DIR: &str = ".cursor/skills";

/// Coarse poteto-mode budget tiers from setup-pstack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetTier {
    Large,
    Medium,
    Small,
}

impl BudgetTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Large => "large",
            Self::Medium => "medium",
            Self::Small => "small",
        }
    }

    pub fn default_effort(self) -> ReasoningEffort {
        ReasoningEffort(
            match self {
                Self::Large => "high",
                Self::Medium => "medium",
                Self::Small => "low",
            }
            .into(),
        )
    }
}

/// One mapped poteto role label with harness policy binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBudgetEntry {
    pub pstack_label: String,
    pub harness_role: Role,
    pub budget_tier: BudgetTier,
    pub preferred_route: Option<arma_domain::ModelRoute>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub from_override: bool,
}

/// Origin of a discovered project skill relative to setup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillOrigin {
    User,
    PstackManaged,
    Compatible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatibleSkill {
    pub name: String,
    pub path: PathBuf,
    pub origin: SkillOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupAction {
    WroteRoleBudgets { path: PathBuf, changed: bool },
    WrotePin { path: PathBuf, changed: bool },
    PreservedUserSkill { name: String },
    PreservedPstackContent { name: String },
    InstalledManagedSkill { name: String },
    SkippedExistingManaged { name: String },
    AppliedOverride { label: String },
    DiscoveredCompatible { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupReport {
    pub actions: Vec<SetupAction>,
    pub role_budgets: Vec<RoleBudgetEntry>,
    pub compatible_skills: Vec<CompatibleSkill>,
    /// True when every write was a no-op (second onboard of an unchanged tree).
    pub idempotent_noop: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupRequest<'a> {
    pub project_root: &'a Path,
    pub harness_policies: &'a [RolePolicy],
    pub pstack_pin: &'a str,
    /// Directory of managed skill folders (`<name>/SKILL.md`) to install when
    /// absent. Skill folders nested below the source are discovered too, but
    /// their relative names must be safe path segments.
    pub managed_skills_source: Option<&'a Path>,
    /// Names treated as upstream PStack content (never overwritten).
    pub pstack_skill_names: BTreeSet<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SetupError {
    #[error("project root does not exist: {0}")]
    MissingProject(String),
    #[error("failed to create `{path}`: {message}")]
    Io { path: String, message: String },
    #[error("role-budget override is invalid: {0}")]
    InvalidOverride(String),
    #[error("managed skills source is not a directory: {0}")]
    InvalidManagedSource(String),
    #[error("invalid managed skill name: {0}")]
    InvalidManagedSkillName(String),
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct RoleBudgetsDocument {
    pin: String,
    generated_from: String,
    budgets: Vec<RoleBudgetEntry>,
}

/// Project-local role-budget overrides that survive regeneration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RoleBudgetOverrides {
    #[serde(default)]
    pub entries: Vec<RoleBudgetOverride>,
}

/// One project-local override for a poteto role label.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleBudgetOverride {
    pub pstack_label: String,
    #[serde(default)]
    pub preferred_route: Option<arma_domain::ModelRoute>,
    #[serde(default)]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default)]
    pub budget_tier: Option<BudgetTier>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PinDocument {
    pin: String,
    managed_by: String,
}

/// Default poteto-mode role labels → harness role + budget tier.
pub fn default_role_budget_blueprint() -> Vec<(String, Role, BudgetTier)> {
    vec![
        ("feature, refactoring".into(), Role::Lead, BudgetTier::Large),
        ("bug-fix".into(), Role::Executor, BudgetTier::Medium),
        ("perf-issue".into(), Role::Researcher, BudgetTier::Large),
        ("hillclimb".into(), Role::Executor, BudgetTier::Medium),
        (
            "judgment and prose".into(),
            Role::Reviewer,
            BudgetTier::Medium,
        ),
        ("arena runners".into(), Role::Executor, BudgetTier::Small),
        (
            "arena cross-judge pool".into(),
            Role::CouncilChair,
            BudgetTier::Medium,
        ),
        ("swarm workers".into(), Role::Executor, BudgetTier::Small),
        (
            "interrogate reviewers".into(),
            Role::Reviewer,
            BudgetTier::Medium,
        ),
    ]
}

/// Names recognized as upstream PStack content for the pinned inventory.
pub fn default_pstack_skill_names() -> BTreeSet<String> {
    [
        "setup-pstack",
        "poteto-mode",
        "poteto-help",
        "architect",
        "arena",
        "swarm",
        "interrogate",
        "unslop",
        "tdd",
        "principle-attack-the-premise",
        "principle-laziness-protocol",
        "principle-model-the-domain",
        "principle-prove-it-works",
        "principle-fix-root-causes",
        "principle-guard-the-context-window",
        "principle-boundary-discipline",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Onboard a project with PStack role budgets and compatible skill discovery.
pub fn setup_pstack_project(request: &SetupRequest<'_>) -> Result<SetupReport, SetupError> {
    if !request.project_root.is_dir() {
        return Err(SetupError::MissingProject(
            request.project_root.display().to_string(),
        ));
    }

    let mut actions = Vec::new();
    let arma_dir = request.project_root.join(ARMA_PSTACK_DIR);
    ensure_dir(&arma_dir)?;

    let overrides = load_overrides(&arma_dir.join(ROLE_BUDGET_OVERRIDE_FILE))?;
    let mut role_budgets = generate_role_budgets(request.harness_policies, &overrides);
    for entry in &role_budgets {
        if entry.from_override {
            actions.push(SetupAction::AppliedOverride {
                label: entry.pstack_label.clone(),
            });
        }
    }

    let budgets_path = arma_dir.join(ROLE_BUDGETS_FILE);
    let budgets_doc = RoleBudgetsDocument {
        pin: request.pstack_pin.to_owned(),
        generated_from: "harness RolePolicy".into(),
        budgets: role_budgets.clone(),
    };
    let budgets_changed = write_json_if_changed(&budgets_path, &budgets_doc)?;
    actions.push(SetupAction::WroteRoleBudgets {
        path: budgets_path,
        changed: budgets_changed,
    });

    let pin_path = arma_dir.join(PIN_FILE);
    let pin_doc = PinDocument {
        pin: request.pstack_pin.to_owned(),
        managed_by: "arma".into(),
    };
    let pin_changed = write_json_if_changed(&pin_path, &pin_doc)?;
    actions.push(SetupAction::WrotePin {
        path: pin_path,
        changed: pin_changed,
    });

    let skills_dir = request.project_root.join(PROJECT_SKILLS_DIR);
    ensure_dir(&skills_dir)?;

    let existing = discover_project_skills(request.project_root);
    let mut preserved_user = BTreeSet::new();
    let mut preserved_pstack = BTreeSet::new();
    for skill in &existing {
        if request.pstack_skill_names.contains(&skill.name) {
            preserved_pstack.insert(skill.name.clone());
            actions.push(SetupAction::PreservedPstackContent {
                name: skill.name.clone(),
            });
        } else {
            preserved_user.insert(skill.name.clone());
            actions.push(SetupAction::PreservedUserSkill {
                name: skill.name.clone(),
            });
        }
    }

    let mut installed = Vec::new();
    if let Some(source) = request.managed_skills_source {
        if !source.is_dir() {
            return Err(SetupError::InvalidManagedSource(
                source.display().to_string(),
            ));
        }
        for managed in list_managed_skills(source)? {
            ensure_safe_skill_name(&managed.name)?;
            let dest = skills_dir.join(&managed.name);
            if dest.exists() {
                actions.push(SetupAction::SkippedExistingManaged {
                    name: managed.name.clone(),
                });
                continue;
            }
            copy_skill_dir(&managed.path, &dest)?;
            installed.push(managed.name.clone());
            actions.push(SetupAction::InstalledManagedSkill {
                name: managed.name.clone(),
            });
        }
    }

    // Re-discover after installs for the compatible inventory.
    let after = discover_project_skills(request.project_root);
    let mut compatible_skills = Vec::new();
    for skill in after {
        let origin = if preserved_user.contains(&skill.name) {
            SkillOrigin::User
        } else if request.pstack_skill_names.contains(&skill.name)
            || installed.iter().any(|name| name == &skill.name)
        {
            SkillOrigin::PstackManaged
        } else {
            SkillOrigin::Compatible
        };
        if matches!(origin, SkillOrigin::Compatible | SkillOrigin::User) {
            actions.push(SetupAction::DiscoveredCompatible {
                name: skill.name.clone(),
            });
        }
        compatible_skills.push(CompatibleSkill {
            name: skill.name,
            path: skill.path,
            origin,
        });
    }

    // Stable order for snapshots.
    role_budgets.sort_by(|left, right| left.pstack_label.cmp(&right.pstack_label));
    compatible_skills.sort_by(|left, right| left.name.cmp(&right.name));

    let idempotent_noop = actions.iter().all(|action| match action {
        SetupAction::WroteRoleBudgets { changed, .. } | SetupAction::WrotePin { changed, .. } => {
            !*changed
        }
        SetupAction::InstalledManagedSkill { .. } => false,
        _ => true,
    });

    Ok(SetupReport {
        actions,
        role_budgets,
        compatible_skills,
        idempotent_noop,
    })
}

/// Build role-budget entries from harness policies and optional project overrides.
pub fn generate_role_budgets(
    harness_policies: &[RolePolicy],
    overrides: &RoleBudgetOverrides,
) -> Vec<RoleBudgetEntry> {
    let by_role: HashMap<Role, &RolePolicy> = harness_policies
        .iter()
        .map(|policy| (policy.role, policy))
        .collect();
    let override_by_label: BTreeMap<&str, &RoleBudgetOverride> = overrides
        .entries
        .iter()
        .map(|entry| (entry.pstack_label.as_str(), entry))
        .collect();

    default_role_budget_blueprint()
        .into_iter()
        .map(|(label, role, tier)| {
            let policy = by_role.get(&role).copied();
            let over = override_by_label.get(label.as_str()).copied();
            let budget_tier = over.and_then(|item| item.budget_tier).unwrap_or(tier);
            let preferred_route = over
                .and_then(|item| item.preferred_route.clone())
                .or_else(|| policy.and_then(|item| item.preferred_route.clone()));
            let reasoning_effort = over
                .and_then(|item| item.reasoning_effort.clone())
                .or_else(|| policy.and_then(|item| item.reasoning_effort.clone()))
                .or_else(|| Some(budget_tier.default_effort()));
            RoleBudgetEntry {
                pstack_label: label,
                harness_role: role,
                budget_tier,
                preferred_route,
                reasoning_effort,
                from_override: over.is_some(),
            }
        })
        .collect()
}

fn load_overrides(path: &Path) -> Result<RoleBudgetOverrides, SetupError> {
    if !path.is_file() {
        return Ok(RoleBudgetOverrides::default());
    }
    let raw = fs::read_to_string(path).map_err(|err| SetupError::Io {
        path: path.display().to_string(),
        message: err.to_string(),
    })?;
    serde_json::from_str(&raw).map_err(|err| SetupError::InvalidOverride(err.to_string()))
}

fn discover_project_skills(project_root: &Path) -> Vec<DiscoveredProjectSkill> {
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(project_root.to_path_buf()),
        None,
        None,
    ))
    .unwrap_or_else(|_| crate::skills::SkillDiscovery {
        skills: Vec::new(),
        findings: Vec::new(),
    });
    discovery
        .skills
        .into_iter()
        .filter(|skill| skill.scope == SkillScope::Project)
        .map(|skill| DiscoveredProjectSkill {
            name: skill.metadata.name,
            path: skill.skill_dir,
        })
        .collect()
}

#[derive(Debug, Clone)]
struct DiscoveredProjectSkill {
    name: String,
    path: PathBuf,
}

#[derive(Debug, Clone)]
struct ManagedSkill {
    name: String,
    path: PathBuf,
}

fn list_managed_skills(source: &Path) -> Result<Vec<ManagedSkill>, SetupError> {
    let mut skills = Vec::new();
    collect_managed_skill_dirs(source, Path::new(""), &mut skills)?;
    skills.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(skills)
}

/// Collect managed skill directories anywhere below `source`.
///
/// Skill names are relative to `source` (components joined with `/`), so a
/// skill nested at `<source>/evil/name` gets the name `evil/name`; the
/// caller rejects such names because they are not safe path segments.
fn collect_managed_skill_dirs(
    dir: &Path,
    rel_prefix: &Path,
    skills: &mut Vec<ManagedSkill>,
) -> Result<(), SetupError> {
    let entries = fs::read_dir(dir).map_err(|err| SetupError::Io {
        path: dir.display().to_string(),
        message: err.to_string(),
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| SetupError::Io {
            path: dir.display().to_string(),
            message: err.to_string(),
        })?;
        // Do not follow symlinks: they could point outside the managed source
        // and create cycles or traversal.
        let file_type = entry.file_type().map_err(|err| SetupError::Io {
            path: dir.display().to_string(),
            message: err.to_string(),
        })?;
        if !file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        let child_rel = rel_prefix.join(entry.file_name());
        if path.join("SKILL.md").is_file() {
            skills.push(ManagedSkill {
                name: child_rel.to_string_lossy().into_owned(),
                path: path.clone(),
            });
        }
        collect_managed_skill_dirs(&path, &child_rel, skills)?;
    }
    Ok(())
}

/// `managed.name` is joined into the project skills directory, so it must be
/// a single path segment: non-empty and free of separators, `.` and `..`.
fn ensure_safe_skill_name(name: &str) -> Result<(), SetupError> {
    let safe = !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != "..";
    if !safe {
        return Err(SetupError::InvalidManagedSkillName(name.to_owned()));
    }
    Ok(())
}

fn copy_skill_dir(source: &Path, dest: &Path) -> Result<(), SetupError> {
    ensure_dir(dest)?;
    let skill_file = source.join("SKILL.md");
    let dest_file = dest.join("SKILL.md");
    fs::copy(&skill_file, &dest_file).map_err(|err| SetupError::Io {
        path: dest_file.display().to_string(),
        message: err.to_string(),
    })?;
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<(), SetupError> {
    fs::create_dir_all(path).map_err(|err| SetupError::Io {
        path: path.display().to_string(),
        message: err.to_string(),
    })
}

fn write_json_if_changed<T: Serialize>(path: &Path, value: &T) -> Result<bool, SetupError> {
    let rendered = serde_json::to_string_pretty(value).map_err(|err| SetupError::Io {
        path: path.display().to_string(),
        message: err.to_string(),
    })?;
    let rendered = format!("{rendered}\n");
    if path.is_file() {
        let existing = fs::read_to_string(path).map_err(|err| SetupError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        if existing == rendered {
            return Ok(false);
        }
    }
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    fs::write(path, rendered).map_err(|err| SetupError::Io {
        path: path.display().to_string(),
        message: err.to_string(),
    })?;
    Ok(true)
}

/// Load project-local role-budget overrides if present.
pub fn load_role_budget_overrides(path: &Path) -> Result<RoleBudgetOverrides, SetupError> {
    load_overrides(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arma_domain::{ModelId, ModelRoute, ProviderAccountId, ProviderId};

    fn policy(role: Role, effort: &str) -> RolePolicy {
        RolePolicy {
            role,
            preferred_route: Some(ModelRoute {
                provider_id: ProviderId("test".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId("demo".into()),
            }),
            reasoning_effort: Some(ReasoningEffort(effort.into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        }
    }

    #[test]
    fn blueprint_covers_setup_pstack_labels() {
        let labels: BTreeSet<_> = default_role_budget_blueprint()
            .into_iter()
            .map(|(label, _, _)| label)
            .collect();
        for expected in [
            "feature, refactoring",
            "bug-fix",
            "perf-issue",
            "hillclimb",
            "judgment and prose",
            "arena runners",
            "arena cross-judge pool",
            "swarm workers",
            "interrogate reviewers",
        ] {
            assert!(labels.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn harness_policies_bind_routes_and_effort() {
        let budgets = generate_role_budgets(
            &[
                policy(Role::Lead, "xhigh"),
                policy(Role::Executor, "medium"),
            ],
            &RoleBudgetOverrides::default(),
        );
        let feature = budgets
            .iter()
            .find(|entry| entry.pstack_label == "feature, refactoring")
            .unwrap();
        assert_eq!(feature.harness_role, Role::Lead);
        assert_eq!(feature.budget_tier, BudgetTier::Large);
        assert_eq!(
            feature
                .reasoning_effort
                .as_ref()
                .map(|effort| effort.0.as_str()),
            Some("xhigh")
        );
        assert!(feature.preferred_route.is_some());
    }

    #[test]
    fn managed_skill_name_must_be_a_safe_path_segment() {
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            assert!(
                matches!(
                    ensure_safe_skill_name(bad),
                    Err(SetupError::InvalidManagedSkillName(_))
                ),
                "`{bad}` must be rejected"
            );
        }
        for good in ["setup-pstack", "my-workflow"] {
            assert!(ensure_safe_skill_name(good).is_ok());
        }
    }
}
