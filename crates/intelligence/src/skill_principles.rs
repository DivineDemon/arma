//! Native PStack principles selection by applicability.
//!
//! Principles are leaf skills (`principle-*` / `principle-id`). Selection scores
//! applicability against the task, role, and attempt history — never blanket-
//! injecting the full catalog. Leaf bodies load only for the selected set.
//! Delegates inherit a filtered subset of the parent selection. Repeated
//! failures that share one premise force `principle-attack-the-premise` and an
//! explicit premise test instead of another superficial edit.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::skill_index::{SkillIndexEntry, SkillMetadataIndex};
use crate::skill_resolve::{ResolveError, SkillBodyLoader};
use crate::skills::DiscoveredSkill;

/// Hard cap when the caller does not set one. Keeps injection selective.
pub const DEFAULT_MAX_PRINCIPLES: usize = 3;

/// Outcome of one prior attempt relevant to principle selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    Failed,
    Passed,
}

/// Kind of change tried in an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptKind {
    SuperficialEdit,
    PremiseTest,
    Other,
}

/// One prior attempt used to detect shared failed premises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptRecord {
    pub label: String,
    pub premise: Option<String>,
    pub outcome: AttemptOutcome,
    pub kind: AttemptKind,
}

/// Delegate context used when inheriting a parent selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegateContext {
    pub role: String,
    pub task: String,
}

/// Request to select applicable principles for a task (or delegate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipleSelectionRequest {
    pub task: String,
    pub role: Option<String>,
    pub attempts: Vec<AttemptRecord>,
    pub max_selected: usize,
}

impl Default for PrincipleSelectionRequest {
    fn default() -> Self {
        Self {
            task: String::new(),
            role: None,
            attempts: Vec::new(),
            max_selected: DEFAULT_MAX_PRINCIPLES,
        }
    }
}

/// Action recommended after selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecommendedAction {
    Continue,
    /// Write and run a direct test of the shared failed premise.
    TestPremise {
        premise: String,
    },
}

/// One selected principle with loaded leaf instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedPrinciple {
    pub name: String,
    pub principle_id: String,
    pub applicability: String,
    pub instruction: String,
    pub rationale: String,
    pub score: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipleStep {
    pub name: String,
    pub action: String,
    pub detail: String,
}

/// Auditable selection evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipleEvidence {
    pub catalog_size: usize,
    pub considered: Vec<String>,
    pub rejected_unrelated: Vec<String>,
    pub capped: bool,
    pub bodies_loaded: Vec<String>,
    pub steps: Vec<PrincipleStep>,
    pub failed_premise: Option<String>,
    pub inherited_from_parent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipleSelection {
    pub selected: Vec<SelectedPrinciple>,
    pub recommended_action: RecommendedAction,
    pub evidence: PrincipleEvidence,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrincipleError {
    #[error("no principle skills are present in the index")]
    EmptyCatalog,
    #[error("principle selection budget forbids loading any leaf bodies")]
    ZeroBudget,
    #[error("selected principle `{0}` is missing from discovery")]
    MissingSkill(String),
    #[error("failed to load principle leaf `{name}`: {message}")]
    BodyLoad { name: String, message: String },
}

/// Select applicable principles. Never injects the full catalog when a smaller
/// applicable subset exists.
pub fn select_principles(
    index: &SkillMetadataIndex,
    discovered: &[DiscoveredSkill],
    request: &PrincipleSelectionRequest,
    bodies: &mut dyn SkillBodyLoader,
) -> Result<PrincipleSelection, PrincipleError> {
    if request.max_selected == 0 {
        return Err(PrincipleError::ZeroBudget);
    }

    let catalog = principle_entries(index);
    if catalog.is_empty() {
        return Err(PrincipleError::EmptyCatalog);
    }

    let failed_premise = shared_failed_premise(&request.attempts);
    let scored = score_catalog(&catalog, request, failed_premise.as_deref());
    let considered: Vec<String> = scored.iter().map(|(_, entry)| entry.name.clone()).collect();

    let mut selected_entries = Vec::new();
    for (score, entry) in &scored {
        if *score == 0 && failed_premise.is_none() {
            continue;
        }
        if *score == 0 && !is_attack_premise(entry) {
            continue;
        }
        selected_entries.push((*score, *entry));
        if selected_entries.len() >= request.max_selected {
            break;
        }
    }

    // Force-include attack-the-premise when a shared failed premise is detected.
    if failed_premise.is_some()
        && let Some(attack) = catalog
            .iter()
            .copied()
            .find(|entry| is_attack_premise(entry))
        && !selected_entries
            .iter()
            .any(|(_, entry)| entry.name == attack.name)
    {
        if selected_entries.len() >= request.max_selected {
            selected_entries.pop();
        }
        let score = scored
            .iter()
            .find(|(_, entry)| entry.name == attack.name)
            .map(|(score, _)| *score)
            .unwrap_or(100);
        selected_entries.insert(0, (score, attack));
    }

    let capped = catalog.len() > selected_entries.len();
    let selected_names: BTreeSet<&str> = selected_entries
        .iter()
        .map(|(_, entry)| entry.name.as_str())
        .collect();
    let rejected_unrelated: Vec<String> = considered
        .iter()
        .filter(|name| !selected_names.contains(name.as_str()))
        .cloned()
        .collect();

    let by_name: BTreeMap<&str, &DiscoveredSkill> = discovered
        .iter()
        .map(|skill| (skill.metadata.name.as_str(), skill))
        .collect();

    let mut selected = Vec::new();
    let mut bodies_loaded = Vec::new();
    let mut steps = Vec::new();

    for (score, entry) in &selected_entries {
        let skill = by_name
            .get(entry.name.as_str())
            .copied()
            .ok_or_else(|| PrincipleError::MissingSkill(entry.name.clone()))?;
        let raw = bodies.load_body(skill).map_err(|err| match err {
            ResolveError::BodyLoad { name, message } => PrincipleError::BodyLoad { name, message },
            other => PrincipleError::BodyLoad {
                name: entry.name.clone(),
                message: other.to_string(),
            },
        })?;
        bodies_loaded.push(entry.name.clone());
        let instruction = strip_frontmatter(&raw);
        let rationale = selection_rationale(entry, *score, failed_premise.as_deref());
        steps.push(PrincipleStep {
            name: entry.name.clone(),
            action: "select".into(),
            detail: rationale.clone(),
        });
        selected.push(SelectedPrinciple {
            name: entry.name.clone(),
            principle_id: entry
                .principle_id
                .clone()
                .unwrap_or_else(|| entry.name.clone()),
            applicability: entry.purpose.clone(),
            instruction,
            rationale,
            score: *score,
        });
    }

    if capped {
        steps.push(PrincipleStep {
            name: "*".into(),
            action: "cap".into(),
            detail: format!(
                "selected {} of {} principles; avoided blanket injection",
                selected.len(),
                catalog.len()
            ),
        });
    }

    let recommended_action = match &failed_premise {
        Some(premise)
            if selected
                .iter()
                .any(|item| item.name == "principle-attack-the-premise") =>
        {
            steps.push(PrincipleStep {
                name: "principle-attack-the-premise".into(),
                action: "recommend-premise-test".into(),
                detail: format!(
                    "repeated failed premise `{premise}`; reject another superficial edit"
                ),
            });
            RecommendedAction::TestPremise {
                premise: premise.clone(),
            }
        }
        _ => RecommendedAction::Continue,
    };

    Ok(PrincipleSelection {
        selected,
        recommended_action,
        evidence: PrincipleEvidence {
            catalog_size: catalog.len(),
            considered,
            rejected_unrelated,
            capped,
            bodies_loaded,
            steps,
            failed_premise,
            inherited_from_parent: false,
        },
    })
}

/// Filter a parent selection down to the subset relevant for a delegate.
///
/// Never expands beyond the parent set and never reloads unrelated leaves.
pub fn inherit_principles_for_delegate(
    parent: &PrincipleSelection,
    delegate: &DelegateContext,
) -> PrincipleSelection {
    let needles = tokenize(&delegate.task);
    let role = delegate.role.to_ascii_lowercase();
    let mut selected = Vec::new();
    let mut rejected = Vec::new();
    let mut steps = Vec::new();

    for principle in &parent.selected {
        let hay = format!(
            "{} {} {}",
            principle.name, principle.applicability, principle.rationale
        )
        .to_ascii_lowercase();
        let task_hit = needles.iter().any(|needle| hay.contains(needle));
        let role_hit = hay.contains(&role)
            || principle.applicability.to_ascii_lowercase().contains(&role)
            || matches!(
                (role.as_str(), principle.principle_id.as_str()),
                (
                    "researcher",
                    "fix-root-causes" | "model-the-domain" | "attack-the-premise"
                ) | (
                    "executor",
                    "prove-it-works"
                        | "laziness-protocol"
                        | "boundary-discipline"
                        | "fix-root-causes"
                        | "attack-the-premise"
                ) | ("reviewer", "prove-it-works" | "attack-the-premise")
                    | ("lead", _)
            );
        // Always keep attack-the-premise when the parent recommended a premise test.
        let forced = matches!(
            &parent.recommended_action,
            RecommendedAction::TestPremise { .. }
        ) && principle.name == "principle-attack-the-premise";

        if forced || task_hit || role_hit {
            steps.push(PrincipleStep {
                name: principle.name.clone(),
                action: "inherit".into(),
                detail: format!("delegate role `{}`", delegate.role),
            });
            selected.push(principle.clone());
        } else {
            rejected.push(principle.name.clone());
            steps.push(PrincipleStep {
                name: principle.name.clone(),
                action: "drop-for-delegate".into(),
                detail: format!("not applicable to delegate role `{}`", delegate.role),
            });
        }
    }

    let inherited_names: BTreeSet<&str> = selected.iter().map(|item| item.name.as_str()).collect();
    let bodies_loaded = parent
        .evidence
        .bodies_loaded
        .iter()
        .filter(|name| inherited_names.contains(name.as_str()))
        .cloned()
        .collect();

    PrincipleSelection {
        selected,
        recommended_action: parent.recommended_action.clone(),
        evidence: PrincipleEvidence {
            catalog_size: parent.evidence.catalog_size,
            considered: parent
                .selected
                .iter()
                .map(|item| item.name.clone())
                .collect(),
            rejected_unrelated: rejected,
            capped: true,
            bodies_loaded,
            steps,
            failed_premise: parent.evidence.failed_premise.clone(),
            inherited_from_parent: true,
        },
    }
}

fn principle_entries(index: &SkillMetadataIndex) -> Vec<&SkillIndexEntry> {
    let mut entries: Vec<_> = index
        .entries()
        .filter(|entry| entry.principle_id.is_some() || entry.name.starts_with("principle-"))
        .collect();
    entries.sort_by(|left, right| left.name.cmp(&right.name));
    entries
}

fn score_catalog<'a>(
    catalog: &[&'a SkillIndexEntry],
    request: &PrincipleSelectionRequest,
    failed_premise: Option<&str>,
) -> Vec<(u32, &'a SkillIndexEntry)> {
    let needles = tokenize(&request.task);
    let role = request.role.as_deref().map(str::to_ascii_lowercase);
    let mut scored: Vec<(u32, &SkillIndexEntry)> = catalog
        .iter()
        .copied()
        .map(|entry| {
            // Role is a boost only after task/trigger applicability — never a
            // standalone reason to inject an unrelated principle.
            let mut score = score_entry(entry, &needles);
            if score > 0
                && let Some(role) = &role
                && entry
                    .roles
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(role))
            {
                score = score.saturating_add(2);
            }
            if failed_premise.is_some() && is_attack_premise(entry) {
                score = score.saturating_add(50);
            }
            // Debugging / failure language boosts root-cause and attack principles.
            if needles.iter().any(|n| {
                matches!(
                    n.as_str(),
                    "fail" | "failed" | "failure" | "retry" | "patch" | "gate"
                )
            }) && (is_attack_premise(entry)
                || entry.principle_id.as_deref() == Some("fix-root-causes"))
            {
                score = score.saturating_add(4);
            }
            (score, entry)
        })
        .collect();
    scored.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.1.name.cmp(&right.1.name))
    });
    scored
}

fn score_entry(entry: &SkillIndexEntry, needles: &[String]) -> u32 {
    if needles.is_empty() {
        return 0;
    }
    let mut score = 0_u32;
    let name = entry.name.to_ascii_lowercase();
    let purpose = entry.purpose.to_ascii_lowercase();
    for needle in needles {
        if name_token_hit(&name, needle) {
            score = score.saturating_add(4);
        }
        if purpose_token_hit(&purpose, needle) {
            score = score.saturating_add(3);
        }
        for trigger in &entry.triggers {
            if tokens_align(needle, &trigger.to_ascii_lowercase()) {
                score = score.saturating_add(5);
            }
        }
        if let Some(principle_id) = &entry.principle_id
            && tokens_align(needle, &principle_id.to_ascii_lowercase())
        {
            score = score.saturating_add(3);
        }
    }
    // Lightweight applicability phrase boost from "Apply when ..." purpose text.
    if let Some(tail) = applicability_tail(&entry.purpose) {
        let apply_tokens = tokenize(tail);
        for needle in needles {
            if apply_tokens.iter().any(|token| tokens_align(needle, token)) {
                score = score.saturating_add(2);
            }
        }
    }
    score
}

fn name_token_hit(name: &str, needle: &str) -> bool {
    name.split('-').any(|part| part == needle) || name == needle
}

fn purpose_token_hit(purpose: &str, needle: &str) -> bool {
    tokenize(purpose)
        .iter()
        .any(|token| tokens_align(needle, token))
}

/// Prefer exact or substantial prefix alignment; avoid `domain`⊃`main` false hits.
fn tokens_align(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    if left.len() >= 5 && right.len() >= 5 {
        return left.starts_with(right) || right.starts_with(left);
    }
    false
}

fn applicability_tail(purpose: &str) -> Option<&str> {
    let lower = purpose.to_ascii_lowercase();
    let marker = "apply when ";
    let index = lower.find(marker)?;
    Some(purpose[index + marker.len()..].trim())
}

fn shared_failed_premise(attempts: &[AttemptRecord]) -> Option<String> {
    let mut failed: BTreeMap<&str, usize> = BTreeMap::new();
    let mut premise_tested: BTreeSet<&str> = BTreeSet::new();
    for attempt in attempts {
        let Some(premise) = attempt.premise.as_deref() else {
            continue;
        };
        if attempt.kind == AttemptKind::PremiseTest {
            premise_tested.insert(premise);
        }
        if attempt.outcome == AttemptOutcome::Failed {
            *failed.entry(premise).or_default() += 1;
        }
    }
    failed
        .into_iter()
        .filter(|(premise, count)| *count >= 2 && !premise_tested.contains(premise))
        .max_by_key(|(_, count)| *count)
        .map(|(premise, _)| premise.to_owned())
}

fn is_attack_premise(entry: &SkillIndexEntry) -> bool {
    entry.name == "principle-attack-the-premise"
        || entry.principle_id.as_deref() == Some("attack-the-premise")
}

fn selection_rationale(
    entry: &SkillIndexEntry,
    score: u32,
    failed_premise: Option<&str>,
) -> String {
    if failed_premise.is_some() && is_attack_premise(entry) {
        return format!("score {score}; shared failed premise requires an explicit premise test");
    }
    format!("score {score}; applicability matched task/role triggers")
}

fn tokenize(text: &str) -> Vec<String> {
    text.to_ascii_lowercase()
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-')
        .filter(|token| token.len() > 2)
        .filter(|token| {
            !matches!(
                *token,
                "the"
                    | "and"
                    | "for"
                    | "with"
                    | "that"
                    | "this"
                    | "from"
                    | "into"
                    | "then"
                    | "than"
                    | "when"
                    | "your"
                    | "are"
                    | "was"
                    | "were"
                    | "have"
                    | "has"
                    | "been"
                    | "not"
                    | "before"
                    | "after"
                    | "another"
                    | "same"
                    | "more"
                    | "only"
                    | "just"
                    | "over"
                    | "under"
                    | "also"
            )
        })
        .map(str::to_owned)
        .collect()
}

fn strip_frontmatter(raw: &str) -> String {
    let trimmed = raw.trim_start();
    if let Some(rest) = trimmed.strip_prefix("---")
        && let Some(end) = rest.find("\n---")
    {
        let after = &rest[end + 4..];
        return after.trim_start_matches('\n').to_owned();
    }
    raw.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_failed_premise_requires_two_failures() {
        let attempts = vec![
            AttemptRecord {
                label: "a".into(),
                premise: Some("p".into()),
                outcome: AttemptOutcome::Failed,
                kind: AttemptKind::SuperficialEdit,
            },
            AttemptRecord {
                label: "b".into(),
                premise: Some("p".into()),
                outcome: AttemptOutcome::Failed,
                kind: AttemptKind::SuperficialEdit,
            },
        ];
        assert_eq!(shared_failed_premise(&attempts).as_deref(), Some("p"));
    }

    #[test]
    fn premise_test_clears_shared_failure_signal() {
        let attempts = vec![
            AttemptRecord {
                label: "a".into(),
                premise: Some("p".into()),
                outcome: AttemptOutcome::Failed,
                kind: AttemptKind::SuperficialEdit,
            },
            AttemptRecord {
                label: "b".into(),
                premise: Some("p".into()),
                outcome: AttemptOutcome::Failed,
                kind: AttemptKind::SuperficialEdit,
            },
            AttemptRecord {
                label: "c".into(),
                premise: Some("p".into()),
                outcome: AttemptOutcome::Failed,
                kind: AttemptKind::PremiseTest,
            },
        ];
        assert_eq!(shared_failed_premise(&attempts), None);
    }
}
