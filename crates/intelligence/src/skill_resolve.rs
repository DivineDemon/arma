//! Deterministic skill resolution with an optional capped selection model.
//!
//! Ranking uses the metadata index only and strictly requires a
//! [`SkillTrustReport`]. Untrusted, quarantined, denied, duplicated, or
//! model-invocation-disabled skills are blocked before selection or body load.
//! Skill bodies are opened solely for the final selected set, and
//! [`FilesystemBodyLoader`] re-verifies no-symlink, `SKILL.md` SHA-256, and
//! full-tree digest integrity on disk to prevent TOCTOU tampering.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{Sha256Digest, digest_payload};
use thiserror::Error;

use crate::skill_index::{CandidateQuery, SkillIndexEntry, SkillMetadataIndex};
use crate::skill_trust::{SkillTrustReport, SkillTrustState};
use crate::skills::{
    DiscoveredSkill, SafeReadError, hash_skill_tree, read_regular_file_no_symlink,
};

const MAX_SKILL_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Limits for resolution and optional model assistance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveBudget {
    /// Maximum skills whose bodies may be loaded.
    pub max_selected: usize,
    /// Minimum score gap that makes the top candidate decisive.
    pub decisive_margin: u32,
    /// Maximum selection-model invocations for one resolve call.
    pub max_model_calls: u32,
    /// Maximum ambiguous candidates forwarded to the model.
    pub max_model_candidates: usize,
}

impl Default for ResolveBudget {
    fn default() -> Self {
        Self {
            max_selected: 3,
            decisive_margin: 2,
            max_model_calls: 1,
            max_model_candidates: 4,
        }
    }
}

/// Compact candidate summary. Contains no skill body text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateSummary {
    pub name: String,
    pub purpose: String,
    pub triggers: Vec<String>,
    pub exclusions: Vec<String>,
    pub token_cost: String,
    pub score: u32,
}

/// Request sent to an optional selection model for ambiguous sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmbiguousSelection {
    pub task: String,
    pub candidates: Vec<CandidateSummary>,
    pub max_selected: usize,
    pub model_calls_remaining: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionModelOutcome {
    pub selected: Vec<String>,
    pub rationale: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SelectionModelError {
    #[error("selection model budget exhausted")]
    BudgetExhausted,
    #[error("selection model unavailable")]
    Unavailable,
    #[error("selection model returned an empty choice")]
    Empty,
}

/// Loads skill bodies only when resolution has already chosen a skill.
pub trait SkillBodyLoader {
    fn load_body(&mut self, skill: &DiscoveredSkill) -> Result<String, ResolveError>;
}

/// Optional tie-breaker. Implementations must not fetch non-candidate bodies.
pub trait SkillSelectionModel {
    fn choose(
        &mut self,
        request: &AmbiguousSelection,
    ) -> Result<SelectionModelOutcome, SelectionModelError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionReason {
    Deterministic { score: u32, margin: u32 },
    ModelAssisted { score: u32, rationale: String },
    OnlyCandidate { score: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedSkill {
    pub name: String,
    pub digest: Sha256Digest,
    pub reason: SelectionReason,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionEvidence {
    pub task: String,
    pub ranked: Vec<CandidateSummary>,
    pub ambiguous: bool,
    pub model_calls_used: u32,
    pub rejected_duplicates: Vec<String>,
    pub rejected_untrusted: Vec<String>,
    pub rejected_unrelated: Vec<String>,
    pub model_rationale: Option<String>,
    /// Names for which a body load was attempted.
    pub bodies_loaded: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillResolution {
    pub selected: Vec<SelectedSkill>,
    pub evidence: ResolutionEvidence,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ResolveError {
    #[error("no skill candidates matched the query")]
    NoCandidates,
    #[error("selected skill `{0}` is missing from discovery")]
    MissingSkill(String),
    #[error("skill `{0}` is shadowed by duplicate discovery entries")]
    DuplicateSkill(String),
    #[error("skill `{0}` is not trusted by the supplied SkillTrustReport")]
    UntrustedSkill(String),
    #[error("skill `{0}` disables model invocation")]
    ModelInvocationDisabled(String),
    #[error("skill `{0}` failed on-disk SHA-256 / tree integrity verification")]
    DigestMismatch(String),
    #[error("failed to load skill body for `{name}`: {message}")]
    BodyLoad { name: String, message: String },
    #[error("resolve budget forbids loading any skill bodies")]
    ZeroBodyBudget,
}

pub(crate) fn is_skill_trusted(trust: &SkillTrustReport, name: &str, digest: Sha256Digest) -> bool {
    if trust.active_bindings.get(name) != Some(&digest) {
        return false;
    }
    let mut saw_trusted = false;
    for decision in &trust.decisions {
        if decision.name != name {
            continue;
        }
        if decision.state != SkillTrustState::Trusted || decision.digest != digest {
            return false;
        }
        saw_trusted = true;
    }
    saw_trusted
}

pub(crate) fn partition_unique_discovered<'a>(
    discovered: &'a [DiscoveredSkill],
    index_duplicates: &BTreeSet<String>,
) -> (BTreeMap<&'a str, &'a DiscoveredSkill>, BTreeSet<String>) {
    let mut unique: BTreeMap<&'a str, &'a DiscoveredSkill> = BTreeMap::new();
    let mut duplicates = index_duplicates.clone();
    for skill in discovered {
        let name = skill.metadata.name.as_str();
        if duplicates.contains(name) {
            continue;
        }
        if unique.contains_key(name) {
            unique.remove(name);
            duplicates.insert(name.to_owned());
            continue;
        }
        unique.insert(name, skill);
    }
    (unique, duplicates)
}

/// Resolve trusted skills for a task. Bodies load only for the final selection.
pub fn resolve_skills(
    index: &SkillMetadataIndex,
    discovered: &[DiscoveredSkill],
    trust: &SkillTrustReport,
    query: &CandidateQuery,
    budget: &ResolveBudget,
    model: Option<&mut dyn SkillSelectionModel>,
    bodies: &mut dyn SkillBodyLoader,
) -> Result<SkillResolution, ResolveError> {
    if budget.max_selected == 0 {
        return Err(ResolveError::ZeroBodyBudget);
    }

    let (by_name, duplicates) = partition_unique_discovered(discovered, index.duplicate_names());
    let raw_scored = index.ranked_candidates(query);
    if raw_scored.is_empty() {
        if !duplicates.is_empty() {
            let query_lower = query.text.to_ascii_lowercase();
            if let Some(dup) = duplicates
                .iter()
                .find(|name| query_lower.contains(&name.to_ascii_lowercase()))
            {
                return Err(ResolveError::DuplicateSkill(dup.clone()));
            }
        }
        return Err(ResolveError::NoCandidates);
    }

    let mut scored = Vec::with_capacity(raw_scored.len());
    let mut rejected_untrusted = Vec::new();
    let mut first_duplicate: Option<String> = None;

    for (score, entry) in raw_scored {
        if duplicates.contains(&entry.name) {
            if first_duplicate.is_none() {
                first_duplicate = Some(entry.name.clone());
            }
            continue;
        }
        let Some(skill) = by_name.get(entry.name.as_str()).copied() else {
            rejected_untrusted.push(entry.name.clone());
            continue;
        };
        if !query.include_model_disabled
            && (entry.disable_model_invocation || skill.metadata.disable_model_invocation)
        {
            continue;
        }
        if skill.digest != entry.digest || !is_skill_trusted(trust, &entry.name, skill.digest) {
            rejected_untrusted.push(entry.name.clone());
            continue;
        }
        scored.push((score, entry));
    }

    if scored.is_empty() {
        if let Some(dup) = first_duplicate {
            return Err(ResolveError::DuplicateSkill(dup));
        }
        if let Some(untrusted) = rejected_untrusted.first() {
            return Err(ResolveError::UntrustedSkill(untrusted.clone()));
        }
        return Err(ResolveError::NoCandidates);
    }

    let ranked: Vec<CandidateSummary> = scored
        .iter()
        .map(|(score, entry)| summary(entry, *score))
        .collect();

    let choice = choose_names(&scored, query, budget, model)?;

    let selected_set: BTreeSet<&str> = choice.names.iter().map(String::as_str).collect();
    let rejected_unrelated = ranked
        .iter()
        .filter(|item| !selected_set.contains(item.name.as_str()))
        .map(|item| item.name.clone())
        .collect::<Vec<_>>();

    let mut selected = Vec::new();
    let mut bodies_loaded = Vec::new();
    for name in &choice.names {
        if duplicates.contains(name) {
            return Err(ResolveError::DuplicateSkill(name.clone()));
        }
        let skill = by_name
            .get(name.as_str())
            .copied()
            .ok_or_else(|| ResolveError::MissingSkill(name.clone()))?;
        let entry = index
            .get(name)
            .ok_or_else(|| ResolveError::MissingSkill(name.clone()))?;
        if skill.digest != entry.digest || !is_skill_trusted(trust, name, skill.digest) {
            return Err(ResolveError::UntrustedSkill(name.clone()));
        }
        if !query.include_model_disabled
            && (entry.disable_model_invocation || skill.metadata.disable_model_invocation)
        {
            return Err(ResolveError::ModelInvocationDisabled(name.clone()));
        }
        let score = scored
            .iter()
            .find(|(_, item)| item.name == *name)
            .map(|(score, _)| *score)
            .unwrap_or(0);
        let reason = selection_reason(&scored, score, choice.model_rationale.as_deref());
        bodies_loaded.push(name.clone());
        let body = bodies.load_body(skill).map_err(|error| match error {
            ResolveError::BodyLoad { .. }
            | ResolveError::DigestMismatch(_)
            | ResolveError::UntrustedSkill(_)
            | ResolveError::DuplicateSkill(_)
            | ResolveError::ModelInvocationDisabled(_) => error,
            other => ResolveError::BodyLoad {
                name: name.clone(),
                message: other.to_string(),
            },
        })?;
        selected.push(SelectedSkill {
            name: name.clone(),
            digest: entry.digest,
            reason,
            body,
        });
        if selected.len() == budget.max_selected {
            break;
        }
    }

    Ok(SkillResolution {
        selected,
        evidence: ResolutionEvidence {
            task: query.text.clone(),
            ranked,
            ambiguous: choice.ambiguous,
            model_calls_used: choice.model_calls_used,
            rejected_duplicates: choice.rejected_duplicates,
            rejected_untrusted,
            rejected_unrelated,
            model_rationale: choice.model_rationale,
            bodies_loaded,
        },
    })
}

struct NameChoice {
    names: Vec<String>,
    ambiguous: bool,
    model_calls_used: u32,
    model_rationale: Option<String>,
    rejected_duplicates: Vec<String>,
}

fn selection_reason(
    scored: &[(u32, &SkillIndexEntry)],
    score: u32,
    model_rationale: Option<&str>,
) -> SelectionReason {
    if let Some(rationale) = model_rationale {
        return SelectionReason::ModelAssisted {
            score,
            rationale: rationale.to_owned(),
        };
    }
    if scored.len() == 1 {
        return SelectionReason::OnlyCandidate { score };
    }
    let second = scored.get(1).map(|(value, _)| *value).unwrap_or(0);
    SelectionReason::Deterministic {
        score,
        margin: score.saturating_sub(second),
    }
}

fn choose_names(
    scored: &[(u32, &SkillIndexEntry)],
    query: &CandidateQuery,
    budget: &ResolveBudget,
    model: Option<&mut dyn SkillSelectionModel>,
) -> Result<NameChoice, ResolveError> {
    let mut rejected_duplicates = Vec::new();
    let deduped = dedupe_exclusions(scored, &mut rejected_duplicates);
    if deduped.is_empty() {
        return Err(ResolveError::NoCandidates);
    }

    let top = deduped[0].0;
    let second = deduped.get(1).map(|(score, _)| *score).unwrap_or(0);
    let margin = top.saturating_sub(second);
    let ambiguous = deduped.len() > 1 && margin < budget.decisive_margin;

    if !ambiguous {
        return Ok(NameChoice {
            names: take_unique(&deduped, budget.max_selected),
            ambiguous: false,
            model_calls_used: 0,
            model_rationale: None,
            rejected_duplicates,
        });
    }

    if budget.max_model_calls == 0 {
        return Ok(NameChoice {
            names: take_unique(&deduped, 1),
            ambiguous: true,
            model_calls_used: 0,
            model_rationale: None,
            rejected_duplicates,
        });
    }
    let Some(selector) = model else {
        return Ok(NameChoice {
            names: take_unique(&deduped, 1),
            ambiguous: true,
            model_calls_used: 0,
            model_rationale: None,
            rejected_duplicates,
        });
    };

    // Never forward `disable-model-invocation` skills to a selection model.
    let candidates: Vec<CandidateSummary> = deduped
        .iter()
        .filter(|(_, entry)| !entry.disable_model_invocation)
        .take(budget.max_model_candidates)
        .map(|(score, entry)| summary(entry, *score))
        .collect();
    if candidates.is_empty() {
        return Ok(NameChoice {
            names: take_unique(&deduped, 1),
            ambiguous: true,
            model_calls_used: 0,
            model_rationale: None,
            rejected_duplicates,
        });
    }
    let allowed: BTreeSet<String> = candidates.iter().map(|item| item.name.clone()).collect();
    let request = AmbiguousSelection {
        task: query.text.clone(),
        candidates,
        max_selected: budget.max_selected,
        model_calls_remaining: budget.max_model_calls,
    };
    match selector.choose(&request) {
        Ok(outcome) => {
            let mut names = Vec::new();
            for name in outcome.selected {
                if allowed.contains(&name) && !names.contains(&name) {
                    names.push(name);
                }
                if names.len() == budget.max_selected {
                    break;
                }
            }
            if names.is_empty() {
                names = take_unique(&deduped, 1);
            }
            Ok(NameChoice {
                names,
                ambiguous: true,
                model_calls_used: 1,
                model_rationale: Some(outcome.rationale),
                rejected_duplicates,
            })
        }
        Err(
            SelectionModelError::BudgetExhausted
            | SelectionModelError::Unavailable
            | SelectionModelError::Empty,
        ) => Ok(NameChoice {
            names: take_unique(&deduped, 1),
            ambiguous: true,
            model_calls_used: 0,
            model_rationale: None,
            rejected_duplicates,
        }),
    }
}

fn dedupe_exclusions<'a>(
    scored: &'a [(u32, &'a SkillIndexEntry)],
    rejected_duplicates: &mut Vec<String>,
) -> Vec<(u32, &'a SkillIndexEntry)> {
    let mut kept = Vec::new();
    let mut selected_names: BTreeSet<String> = BTreeSet::new();
    let mut excluded: BTreeSet<String> = BTreeSet::new();
    for (score, entry) in scored {
        if excluded.contains(&entry.name) || selected_names.contains(&entry.name) {
            rejected_duplicates.push(entry.name.clone());
            continue;
        }
        if entry
            .exclusions
            .iter()
            .any(|name| selected_names.contains(name))
        {
            rejected_duplicates.push(entry.name.clone());
            continue;
        }
        for other in &entry.exclusions {
            excluded.insert(other.clone());
        }
        selected_names.insert(entry.name.clone());
        kept.push((*score, *entry));
    }
    kept
}

fn take_unique(scored: &[(u32, &SkillIndexEntry)], limit: usize) -> Vec<String> {
    scored
        .iter()
        .take(limit)
        .map(|(_, entry)| entry.name.clone())
        .collect()
}

fn summary(entry: &SkillIndexEntry, score: u32) -> CandidateSummary {
    CandidateSummary {
        name: entry.name.clone(),
        purpose: entry.purpose.clone(),
        triggers: entry.triggers.clone(),
        exclusions: entry.exclusions.clone(),
        token_cost: format!("{:?}", entry.token_cost),
        score,
    }
}

/// Filesystem body loader used by tests and the harness.
///
/// Re-verifies no-symlink file reads, `SKILL.md` SHA-256 digest, and the full
/// skill directory tree digest before returning body text to prevent disk
/// TOCTOU tampering between discovery/trust evaluation and prompt assembly.
#[derive(Debug, Default)]
pub struct FilesystemBodyLoader {
    pub loads: Vec<String>,
}

impl SkillBodyLoader for FilesystemBodyLoader {
    fn load_body(&mut self, skill: &DiscoveredSkill) -> Result<String, ResolveError> {
        self.loads.push(skill.metadata.name.clone());
        let bytes = read_regular_file_no_symlink(&skill.skill_file, MAX_SKILL_BODY_BYTES).map_err(
            |err| match err {
                SafeReadError::Symlink => ResolveError::DigestMismatch(skill.metadata.name.clone()),
                other => ResolveError::BodyLoad {
                    name: skill.metadata.name.clone(),
                    message: format!("failed to read skill file safely: {other:?}"),
                },
            },
        )?;
        if digest_payload(&bytes) != skill.skill_file_digest {
            return Err(ResolveError::DigestMismatch(skill.metadata.name.clone()));
        }
        match hash_skill_tree(&skill.skill_dir) {
            Ok(actual_tree_digest) if actual_tree_digest == skill.digest => {}
            _ => return Err(ResolveError::DigestMismatch(skill.metadata.name.clone())),
        }
        String::from_utf8(bytes).map_err(|error| ResolveError::BodyLoad {
            name: skill.metadata.name.clone(),
            message: error.to_string(),
        })
    }
}
