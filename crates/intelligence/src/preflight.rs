//! Deterministic task preflight. Local inputs only; no model calls.
//!
//! Thresholds (fixed heuristics):
//! - Huge repo: `file_count >= 8_000` or `total_bytes >= 80 MiB`.
//! - Huge churn: `dirty_file_count >= 200`.
//! - High-risk objective keywords: destructive, auth/secret, or irreversible.
//!
//! Known categories with no high-risk signal take the cheap fast path.
//! An unknown category or any high-risk signal routes to
//! [`Role::RequirementsPlanner`].

use std::collections::BTreeSet;

use arma_domain::Role;
use serde::{Deserialize, Serialize};

use crate::{DiscoveredSkill, ToolCatalog};

/// Dirty files at or above this count are huge churn.
const HUGE_CHURN_FILES: u64 = 200;
/// Tracked files at or above this count are a huge repo.
const HUGE_REPO_FILES: u64 = 8_000;
/// Aggregate blob bytes at or above this size are a huge repo (80 MiB).
const HUGE_REPO_BYTES: u64 = 80 * 1024 * 1024;

/// Repo size and churn supplied by the caller (snapshot or index summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSnapshotSummary {
    pub file_count: u64,
    pub total_bytes: u64,
    pub dirty_file_count: u64,
    /// Workspace-relative paths from the snapshot or index, when known.
    #[serde(default)]
    pub paths: Vec<String>,
}

/// Local inputs for one preflight pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightInput {
    pub objective: String,
    pub repo: RepoSnapshotSummary,
    /// Skill names already discovered (`discover_skills`).
    #[serde(default)]
    pub available_skills: Vec<String>,
    /// Tool ids already discovered and available (`source/name`).
    #[serde(default)]
    pub available_tools: Vec<String>,
}

impl PreflightInput {
    pub fn skills_from_discovery(skills: &[DiscoveredSkill]) -> Vec<String> {
        let mut names: Vec<String> = skills
            .iter()
            .map(|skill| skill.metadata.name.clone())
            .collect();
        names.sort();
        names.dedup();
        names
    }

    pub fn tools_from_catalog(catalog: &ToolCatalog) -> Vec<String> {
        catalog
            .entries
            .iter()
            .filter(|entry| entry.available && entry.is_approved())
            .map(|entry| entry.id())
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskCategory {
    Mechanical,
    Docs,
    Test,
    Feature,
    Refactor,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskKind {
    Destructive,
    Auth,
    Irreversible,
    HugeChurn,
    HugeRepo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskSignal {
    pub kind: RiskKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PreflightRoute {
    /// Known, low-risk work. Planning roles are not required.
    FastPath,
    /// Unknown category or high-risk signals. Invoke this planning role.
    Planning { role: Role, rationale: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightReport {
    pub file_count: u64,
    pub total_bytes: u64,
    pub dirty_file_count: u64,
    pub task_category: TaskCategory,
    pub affected_areas: Vec<String>,
    pub prerequisites: Vec<String>,
    pub available_skills: Vec<String>,
    pub available_tools: Vec<String>,
    pub risk_signals: Vec<RiskSignal>,
    pub route: PreflightRoute,
}

/// Category and keyword risks read from an objective. Repo size and churn are separate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectiveReading {
    pub category: TaskCategory,
    pub risks: Vec<RiskSignal>,
}

/// Keyword category and risk signals for one objective. Does not look at the repo.
pub(crate) fn objective_reading(objective: &str) -> ObjectiveReading {
    let objective = objective.to_lowercase();
    ObjectiveReading {
        category: classify(&objective),
        risks: keyword_risks(&objective),
    }
}

/// Classify and route from local inputs only.
pub fn preflight(input: &PreflightInput) -> PreflightReport {
    let objective = input.objective.to_lowercase();
    let reading = objective_reading(&input.objective);
    let task_category = reading.category;
    let affected_areas = affected_areas(&objective, &input.repo.paths);
    let mut risk_signals = reading.risks;
    if input.repo.dirty_file_count >= HUGE_CHURN_FILES {
        risk_signals.push(RiskSignal {
            kind: RiskKind::HugeChurn,
            detail: format!(
                "dirty_file_count {} >= {HUGE_CHURN_FILES}",
                input.repo.dirty_file_count
            ),
        });
    }
    if input.repo.file_count >= HUGE_REPO_FILES || input.repo.total_bytes >= HUGE_REPO_BYTES {
        risk_signals.push(RiskSignal {
            kind: RiskKind::HugeRepo,
            detail: format!(
                "file_count {} total_bytes {} (limits {HUGE_REPO_FILES} files / {HUGE_REPO_BYTES} bytes)",
                input.repo.file_count, input.repo.total_bytes
            ),
        });
    }
    let prerequisites = prerequisites(task_category, &risk_signals, &affected_areas);
    let route = route(task_category, &risk_signals);
    PreflightReport {
        file_count: input.repo.file_count,
        total_bytes: input.repo.total_bytes,
        dirty_file_count: input.repo.dirty_file_count,
        task_category,
        affected_areas,
        prerequisites,
        available_skills: input.available_skills.clone(),
        available_tools: input.available_tools.clone(),
        risk_signals,
        route,
    }
}

fn classify(objective: &str) -> TaskCategory {
    const MECHANICAL: &[&str] = &[
        "typo",
        "rename",
        "format",
        "fmt",
        "lint",
        "whitespace",
        "spelling",
        "comment-only",
        "fix comment",
    ];
    const DOCS: &[&str] = &["readme", "documentation", "docs"];
    const TEST: &[&str] = &["unit test", "add a test", "add test", "regression test"];
    const REFACTOR: &[&str] = &["refactor", "restructure"];
    const FEATURE: &[&str] = &["implement", "add feature", "new endpoint", "feature"];

    if contains_any(objective, MECHANICAL) && !contains_any(objective, FEATURE) {
        TaskCategory::Mechanical
    } else if contains_any(objective, DOCS) {
        TaskCategory::Docs
    } else if contains_any(objective, TEST) {
        TaskCategory::Test
    } else if contains_any(objective, REFACTOR) {
        TaskCategory::Refactor
    } else if contains_any(objective, FEATURE) {
        TaskCategory::Feature
    } else {
        TaskCategory::Unknown
    }
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut from = 0usize;
    while let Some(rel) = haystack[from..].find(needle) {
        let start = from + rel;
        let end = start + needle.len();
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        let after_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|ch| !ch.is_ascii_alphanumeric() && ch != '_');
        if before_ok && after_ok {
            return true;
        }
        from = end;
    }
    false
}

fn keyword_risks(objective: &str) -> Vec<RiskSignal> {
    let mut signals = Vec::new();
    const DESTRUCTIVE_VERBS: &[&str] = &[
        "delete",
        "drop",
        "wipe",
        "destroy",
        "rm -rf",
        "rm",
        "rmdir",
        "truncate",
        "remove",
        "unlink",
        "purge",
        "erase",
        "shred",
        "clobber",
        "nuke",
        "reset --hard",
        "git clean",
        "overwrite",
    ];
    if DESTRUCTIVE_VERBS
        .iter()
        .any(|verb| contains_word(objective, verb))
    {
        signals.push(RiskSignal {
            kind: RiskKind::Destructive,
            detail: "objective names a destructive action".into(),
        });
    }
    if contains_any(
        objective,
        &[
            "auth",
            "password",
            "credential",
            "secret",
            "token",
            "permission",
        ],
    ) {
        signals.push(RiskSignal {
            kind: RiskKind::Auth,
            detail: "objective touches auth or secrets".into(),
        });
    }
    if contains_any(
        objective,
        &[
            "irreversible",
            "force push",
            "force-push",
            "production",
            "migration",
        ],
    ) {
        signals.push(RiskSignal {
            kind: RiskKind::Irreversible,
            detail: "objective names an irreversible or production change".into(),
        });
    }
    signals
}

fn affected_areas(objective: &str, paths: &[String]) -> Vec<String> {
    let mut areas = BTreeSet::new();
    for path in paths {
        let normalized = path.replace('\\', "/");
        let lower = normalized.to_lowercase();
        if objective.contains(&lower) || objective_mentions_file(objective, &lower) {
            areas.insert(area_key(&normalized));
        }
    }
    for token in objective.split_whitespace() {
        let token = token
            .trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | '(' | ')' | '"' | '\''));
        if looks_like_path(token) {
            areas.insert(area_key(token));
        }
    }
    if areas.is_empty() {
        areas.insert("unspecified".into());
    }
    areas.into_iter().collect()
}

fn objective_mentions_file(objective: &str, path_lower: &str) -> bool {
    path_lower
        .rsplit('/')
        .next()
        .is_some_and(|name| !name.is_empty() && name.contains('.') && objective.contains(name))
}

fn looks_like_path(token: &str) -> bool {
    let token = token.trim_start_matches(['/', '.']);
    token.contains('/')
        || token.ends_with(".rs")
        || token.ends_with(".py")
        || token.ends_with(".ts")
        || token.ends_with(".tsx")
        || token.ends_with(".js")
        || token.ends_with(".go")
        || token.ends_with(".md")
        || token.ends_with(".toml")
}

fn area_key(path: &str) -> String {
    let path = path.trim_start_matches("./");
    match path.split('/').next() {
        Some(head) if !head.is_empty() && path.contains('/') => head.to_string(),
        _ => path.to_string(),
    }
}

fn prerequisites(category: TaskCategory, risks: &[RiskSignal], areas: &[String]) -> Vec<String> {
    let mut items = Vec::new();
    let rust = areas
        .iter()
        .any(|area| area.contains("crates") || area.ends_with(".rs") || area == "Cargo.toml");
    match category {
        TaskCategory::Test | TaskCategory::Mechanical if rust => {
            items.push("cargo test for the touched crate".into());
        }
        TaskCategory::Docs => items.push("docs build or review of the edited page".into()),
        TaskCategory::Feature | TaskCategory::Refactor => {
            items.push("existing tests covering the touched area".into());
        }
        _ => {}
    }
    if risks.iter().any(|signal| {
        matches!(
            signal.kind,
            RiskKind::Destructive | RiskKind::Auth | RiskKind::Irreversible
        )
    }) {
        items.push("explicit authorization before any irreversible change".into());
    }
    items
}

fn route(category: TaskCategory, risks: &[RiskSignal]) -> PreflightRoute {
    if category != TaskCategory::Unknown && risks.is_empty() {
        return PreflightRoute::FastPath;
    }
    let mut reasons = Vec::new();
    if category == TaskCategory::Unknown {
        reasons.push("task category is unknown".to_string());
    }
    if !risks.is_empty() {
        let kinds: Vec<&str> = risks
            .iter()
            .map(|signal| match signal.kind {
                RiskKind::Destructive => "destructive",
                RiskKind::Auth => "auth",
                RiskKind::Irreversible => "irreversible",
                RiskKind::HugeChurn => "huge churn",
                RiskKind::HugeRepo => "huge repo",
            })
            .collect();
        reasons.push(format!("high-risk signals: {}", kinds.join(", ")));
    }
    PreflightRoute::Planning {
        role: Role::RequirementsPlanner,
        rationale: reasons.join("; "),
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}
