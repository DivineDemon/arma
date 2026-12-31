//! Skill metadata index for candidate selection.
//!
//! Entries are built from discovery metadata and frontmatter fields already in
//! memory. Candidate queries never open `SKILL.md` bodies. A digest mismatch
//! against a later discovery result marks the cached entry stale.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::Sha256Digest;

use crate::{
    skill_resolve::is_skill_trusted,
    skill_trust::{SkillTrustReport, SkillTrustState},
    skills::{DiscoveredSkill, SkillScope},
};

/// Coarse token-cost hint declared by a skill or inferred as unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TokenCostHint {
    Low,
    Medium,
    High,
    Unknown,
}

/// Indexed skill metadata used for selection without loading skill bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillIndexEntry {
    pub name: String,
    pub digest: Sha256Digest,
    pub scope: SkillScope,
    pub purpose: String,
    pub triggers: Vec<String>,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub dependencies: Vec<String>,
    pub exclusions: Vec<String>,
    pub token_cost: TokenCostHint,
    pub verification: Option<String>,
    /// Stable principle identity when the skill encodes a principle.
    pub principle_id: Option<String>,
    pub roles: Vec<String>,
    pub providers: Vec<String>,
    pub package: Option<String>,
    pub disable_model_invocation: bool,
}

/// Query against indexed fields only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CandidateQuery {
    pub text: String,
    pub require_role: Option<String>,
    pub require_provider: Option<String>,
    pub exclude_names: BTreeSet<String>,
    pub max_token_cost: Option<TokenCostHint>,
    /// When false (default), skills with `disable-model-invocation: true` are
    /// excluded from automatic candidate selection.
    pub include_model_disabled: bool,
}

/// In-memory skill metadata cache keyed by skill name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillMetadataIndex {
    entries: BTreeMap<String, SkillIndexEntry>,
    duplicate_names: BTreeSet<String>,
}

impl SkillMetadataIndex {
    /// Build an index from discovered skills without reading skill bodies.
    ///
    /// Duplicate skill names are rejected fail-closed (removed from `entries`
    /// and recorded in [`Self::duplicate_names`]) so a later skill root can
    /// never silently shadow an earlier trusted skill.
    pub fn build(skills: &[DiscoveredSkill]) -> Self {
        let mut entries = BTreeMap::new();
        let mut duplicate_names = BTreeSet::new();
        for skill in skills {
            let name = &skill.metadata.name;
            if duplicate_names.contains(name) {
                continue;
            }
            if entries.contains_key(name) {
                entries.remove(name);
                duplicate_names.insert(name.clone());
                continue;
            }
            let entry = entry_from_discovered(skill);
            entries.insert(entry.name.clone(), entry);
        }
        Self {
            entries,
            duplicate_names,
        }
    }

    /// Build an index containing only non-duplicate skills that are explicitly
    /// [`SkillTrustState::Trusted`] with a matching active digest in `trust`.
    pub fn build_trusted(skills: &[DiscoveredSkill], trust: &SkillTrustReport) -> Self {
        let mut index = Self::build(skills);
        index.entries.retain(|name, entry| {
            trust.active_bindings.get(name) == Some(&entry.digest)
                && trust.decisions.iter().any(|decision| {
                    decision.name == *name
                        && decision.state == SkillTrustState::Trusted
                        && decision.digest == entry.digest
                })
                && !trust.decisions.iter().any(|decision| {
                    decision.name == *name && decision.state != SkillTrustState::Trusted
                })
        });
        index
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, name: &str) -> Option<&SkillIndexEntry> {
        self.entries.get(name)
    }

    pub fn entries(&self) -> impl Iterator<Item = &SkillIndexEntry> {
        self.entries.values()
    }

    /// Skill names rejected due to duplicate-name shadowing.
    pub fn duplicate_names(&self) -> &BTreeSet<String> {
        &self.duplicate_names
    }

    /// True when the cached digest still matches the supplied discovery digest.
    pub fn is_fresh(&self, name: &str, digest: Sha256Digest) -> bool {
        !self.duplicate_names.contains(name)
            && self
                .entries
                .get(name)
                .is_some_and(|entry| entry.digest == digest)
    }

    /// Drop entries whose digests no longer match the latest discovery set or
    /// that have become shadowed by duplicate skill names.
    ///
    /// Returns the names that were removed because their content hash changed,
    /// they were shadowed by duplicates, or the skill disappeared.
    pub fn invalidate_stale(&mut self, skills: &[DiscoveredSkill]) -> Vec<String> {
        let mut current: BTreeMap<&str, Sha256Digest> = BTreeMap::new();
        let mut duplicates: BTreeSet<String> = BTreeSet::new();
        for skill in skills {
            let name = skill.metadata.name.as_str();
            if duplicates.contains(name) {
                continue;
            }
            if current.contains_key(name) {
                current.remove(name);
                duplicates.insert(name.to_owned());
                continue;
            }
            current.insert(name, skill.digest);
        }
        self.duplicate_names = duplicates;
        let mut removed = Vec::new();
        self.entries
            .retain(|name, entry| match current.get(name.as_str()) {
                Some(digest) if *digest == entry.digest => true,
                _ => {
                    removed.push(name.clone());
                    false
                }
            });
        removed.sort();
        removed
    }

    /// Refresh or insert non-duplicate entries from discovery that are
    /// explicitly `Trusted` in `trust`. Previously indexed skills that become
    /// stale, duplicated, or untrusted are removed.
    pub fn reconcile(
        &mut self,
        skills: &[DiscoveredSkill],
        trust: &SkillTrustReport,
    ) -> Vec<String> {
        let mut removed = self.invalidate_stale(skills);
        let mut untrusted = Vec::new();
        for (name, entry) in &self.entries {
            if !is_skill_trusted(trust, name, entry.digest) {
                untrusted.push(name.clone());
            }
        }
        for name in untrusted {
            self.entries.remove(&name);
            if !removed.contains(&name) {
                removed.push(name);
            }
        }
        for skill in skills {
            if self.duplicate_names.contains(&skill.metadata.name) {
                continue;
            }
            if !is_skill_trusted(trust, &skill.metadata.name, skill.digest) {
                continue;
            }
            if !self.is_fresh(&skill.metadata.name, skill.digest) {
                let entry = entry_from_discovered(skill);
                self.entries.insert(entry.name.clone(), entry);
            }
        }
        removed.sort();
        removed
    }

    /// Rank candidates from indexed metadata only. Does not read skill files.
    pub fn candidates(&self, query: &CandidateQuery) -> Vec<&SkillIndexEntry> {
        self.ranked_candidates(query)
            .into_iter()
            .map(|(_, entry)| entry)
            .collect()
    }

    /// Ranked candidates with scores. Does not read skill files.
    pub fn ranked_candidates(&self, query: &CandidateQuery) -> Vec<(u32, &SkillIndexEntry)> {
        let needles = tokenize(&query.text);
        let mut scored = Vec::new();
        for entry in self.entries.values() {
            if entry.disable_model_invocation && !query.include_model_disabled {
                continue;
            }
            if query.exclude_names.contains(&entry.name) {
                continue;
            }
            if let Some(role) = &query.require_role
                && !entry
                    .roles
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(role))
            {
                continue;
            }
            if let Some(provider) = &query.require_provider
                && !entry
                    .providers
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(provider))
            {
                continue;
            }
            if let Some(max) = query.max_token_cost
                && entry.token_cost > max
                && entry.token_cost != TokenCostHint::Unknown
            {
                continue;
            }
            let score = score_entry(entry, &needles);
            if score > 0 || needles.is_empty() {
                scored.push((score, entry));
            }
        }
        scored.sort_by(|left, right| {
            right
                .0
                .cmp(&left.0)
                .then_with(|| left.1.name.cmp(&right.1.name))
        });
        scored
    }
}

fn entry_from_discovered(skill: &DiscoveredSkill) -> SkillIndexEntry {
    let extra = &skill.metadata.extra;
    let purpose = extra
        .get("purpose")
        .cloned()
        .unwrap_or_else(|| skill.metadata.description.clone());
    let triggers = list_field(extra, &["triggers", "trigger"])
        .or_else(|| triggers_from_description(&skill.metadata.description))
        .unwrap_or_default();
    SkillIndexEntry {
        name: skill.metadata.name.clone(),
        digest: skill.digest,
        scope: skill.scope,
        purpose,
        triggers,
        inputs: list_field(extra, &["inputs", "input"]).unwrap_or_default(),
        outputs: list_field(extra, &["outputs", "output"]).unwrap_or_default(),
        dependencies: list_field(extra, &["dependencies", "depends", "requires"])
            .unwrap_or_default(),
        exclusions: list_field(extra, &["exclusions", "exclude", "conflicts"]).unwrap_or_default(),
        token_cost: parse_token_cost(
            extra
                .get("token-cost")
                .or_else(|| extra.get("token_cost"))
                .map(String::as_str),
        ),
        verification: extra
            .get("verification")
            .cloned()
            .or_else(|| extra.get("verify").cloned()),
        principle_id: extra
            .get("principle-id")
            .cloned()
            .or_else(|| extra.get("principle_id").cloned())
            .or_else(|| {
                skill
                    .metadata
                    .name
                    .strip_prefix("principle-")
                    .map(str::to_owned)
            }),
        roles: list_field(extra, &["roles", "role"]).unwrap_or_default(),
        providers: list_field(extra, &["providers", "provider"]).unwrap_or_default(),
        package: skill.package.as_ref().map(|package| package.name.clone()),
        disable_model_invocation: skill.metadata.disable_model_invocation,
    }
}

fn list_field(extra: &BTreeMap<String, String>, keys: &[&str]) -> Option<Vec<String>> {
    for key in keys {
        if let Some(value) = extra.get(*key) {
            let items = split_list(value);
            if !items.is_empty() {
                return Some(items);
            }
        }
    }
    None
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split([',', ';', '\n'])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn triggers_from_description(description: &str) -> Option<Vec<String>> {
    let lower = description.to_ascii_lowercase();
    let marker = "use for ";
    let index = lower.find(marker)?;
    let tail = description[index + marker.len()..].trim();
    let cut = tail
        .find('.')
        .or_else(|| tail.find(". "))
        .unwrap_or(tail.len());
    let items = split_list(&tail[..cut].replace(" or ", ","));
    if items.is_empty() { None } else { Some(items) }
}

fn parse_token_cost(value: Option<&str>) -> TokenCostHint {
    match value
        .map(|value| value.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("low") => TokenCostHint::Low,
        Some("medium" | "med") => TokenCostHint::Medium,
        Some("high") => TokenCostHint::High,
        _ => TokenCostHint::Unknown,
    }
}

fn tokenize(text: &str) -> Vec<String> {
    text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-' && ch != '/')
        .map(str::trim)
        .filter(|token| token.len() > 1)
        .map(|token| token.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn score_entry(entry: &SkillIndexEntry, needles: &[String]) -> u32 {
    if needles.is_empty() {
        return 1;
    }
    let mut haystacks = Vec::new();
    haystacks.push(entry.name.to_ascii_lowercase());
    haystacks.push(entry.purpose.to_ascii_lowercase());
    haystacks.extend(entry.triggers.iter().map(|item| item.to_ascii_lowercase()));
    haystacks.extend(entry.inputs.iter().map(|item| item.to_ascii_lowercase()));
    haystacks.extend(entry.outputs.iter().map(|item| item.to_ascii_lowercase()));
    haystacks.extend(entry.roles.iter().map(|item| item.to_ascii_lowercase()));
    haystacks.extend(entry.providers.iter().map(|item| item.to_ascii_lowercase()));
    if let Some(verification) = &entry.verification {
        haystacks.push(verification.to_ascii_lowercase());
    }
    let mut score = 0;
    for needle in needles {
        if entry
            .name
            .eq_ignore_ascii_case(needle.trim_start_matches('/'))
        {
            score += 8;
        }
        for haystack in &haystacks {
            if haystack.contains(needle) {
                score += 2;
            }
        }
        if entry
            .dependencies
            .iter()
            .any(|dep| dep.eq_ignore_ascii_case(needle))
        {
            score += 1;
        }
    }
    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_token_cost_and_trigger_phrases() {
        assert_eq!(parse_token_cost(Some("high")), TokenCostHint::High);
        let triggers =
            triggers_from_description("Sketch types. Use for /architect, design, or scaffolding.")
                .unwrap();
        assert!(triggers.iter().any(|item| item.contains("architect")));
    }
}
