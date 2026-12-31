//! Skill composition: dependency expansion, conflict precedence, and cycles.
//!
//! Starting from resolved root skills, this module builds a minimal injection
//! set. Dependencies expand breadth-first. Exclusion conflicts keep the
//! higher-precedence skill (earlier root wins; roots beat pure dependencies).
//! Cycles and duplicate principle references are rejected with recorded
//! rationale. Bodies load only for the final composed set.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use arma_domain::Sha256Digest;
use thiserror::Error;

use crate::skill_index::{SkillIndexEntry, SkillMetadataIndex};
use crate::skill_resolve::{
    ResolveError, SkillBodyLoader, is_skill_trusted, partition_unique_discovered,
};
use crate::skill_trust::SkillTrustReport;
use crate::skills::DiscoveredSkill;

/// Capability and size limits applied while composing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionConstraints {
    pub max_skills: usize,
    pub max_depth: usize,
    /// When false, skills with `scripts/` are rejected.
    pub allow_executable: bool,
    /// When false (default), skills declaring `disable-model-invocation: true`
    /// are rejected from composition.
    pub allow_model_disabled: bool,
    /// If non-empty, every included skill must list at least one of these providers.
    pub required_providers: BTreeSet<String>,
    /// Skills declaring any of these roles are rejected.
    pub forbid_roles: BTreeSet<String>,
}

impl Default for CompositionConstraints {
    fn default() -> Self {
        Self {
            max_skills: 16,
            max_depth: 8,
            allow_executable: false,
            allow_model_disabled: false,
            required_providers: BTreeSet::new(),
            forbid_roles: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionRequest {
    /// Root skills in precedence order (earlier wins conflicts).
    pub roots: Vec<String>,
    pub constraints: CompositionConstraints,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositionKind {
    Root,
    Dependency,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposedSkill {
    pub name: String,
    pub digest: Sha256Digest,
    pub version: Option<String>,
    pub kind: CompositionKind,
    pub depth: usize,
    pub rationale: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictRejection {
    pub kept: String,
    pub rejected: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionStep {
    pub name: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionEvidence {
    pub order: Vec<String>,
    pub steps: Vec<CompositionStep>,
    pub rejected_conflicts: Vec<ConflictRejection>,
    pub rejected_duplicate_principles: Vec<String>,
    pub rejected_constraints: Vec<String>,
    pub bodies_loaded: Vec<String>,
    pub loaded_versions: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillComposition {
    pub skills: Vec<ComposedSkill>,
    pub evidence: CompositionEvidence,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ComposeError {
    #[error("composition root `{0}` is not in the skill index")]
    UnknownRoot(String),
    #[error("dependency `{0}` is not in the skill index")]
    UnknownDependency(String),
    #[error("skill `{0}` is shadowed by duplicate discovery entries")]
    DuplicateSkill(String),
    #[error("skill `{0}` is not trusted by the supplied SkillTrustReport")]
    UntrustedSkill(String),
    #[error("skill dependency cycle: {0}")]
    Cycle(String),
    #[error("composition exceeds max_skills ({0})")]
    TooManySkills(usize),
    #[error("composition exceeds max_depth ({0})")]
    TooDeep(usize),
    #[error("no skills remained after composition")]
    Empty,
    #[error(transparent)]
    Body(#[from] ResolveError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Include {
    kind: CompositionKind,
    depth: usize,
    rationale: String,
    digest: Sha256Digest,
    version: Option<String>,
    exclusions: Vec<String>,
    precedence: usize,
}

/// Expand trusted roots into a conflict-checked, cycle-free injection set.
pub fn compose_skills(
    index: &SkillMetadataIndex,
    discovered: &[DiscoveredSkill],
    trust: &SkillTrustReport,
    request: &CompositionRequest,
    bodies: &mut dyn SkillBodyLoader,
) -> Result<SkillComposition, ComposeError> {
    if request.roots.is_empty() {
        return Err(ComposeError::Empty);
    }

    let (by_name, duplicates) = partition_unique_discovered(discovered, index.duplicate_names());
    for name in &request.roots {
        if duplicates.contains(name) {
            return Err(ComposeError::DuplicateSkill(name.clone()));
        }
        let Some(entry) = index.get(name) else {
            return Err(ComposeError::UnknownRoot(name.clone()));
        };
        let Some(skill) = by_name.get(name.as_str()).copied() else {
            return Err(ComposeError::UnknownRoot(name.clone()));
        };
        if skill.digest != entry.digest || !is_skill_trusted(trust, name, skill.digest) {
            return Err(ComposeError::UntrustedSkill(name.clone()));
        }
    }

    // Reject cycles across the whole dependency graph reachable from roots.
    if let Some(cycle) = find_cycle(index, &request.roots) {
        return Err(ComposeError::Cycle(cycle.join(" -> ")));
    }

    let mut steps = Vec::new();
    let mut rejected_conflicts = Vec::new();
    let mut rejected_duplicate_principles = Vec::new();
    let mut rejected_constraints = Vec::new();
    let mut included: BTreeMap<String, Include> = BTreeMap::new();
    let mut next_precedence = request.roots.len();

    let mut queue: VecDeque<(String, usize, CompositionKind, String, usize)> = VecDeque::new();
    for (rank, name) in request.roots.iter().enumerate() {
        queue.push_back((
            name.clone(),
            0,
            CompositionKind::Root,
            format!("root `{name}` selected for composition"),
            rank,
        ));
    }

    while let Some((name, depth, kind, rationale, precedence)) = queue.pop_front() {
        if depth > request.constraints.max_depth {
            return Err(ComposeError::TooDeep(request.constraints.max_depth));
        }
        if duplicates.contains(&name) {
            return Err(ComposeError::DuplicateSkill(name));
        }
        let Some(entry) = index.get(&name) else {
            return Err(ComposeError::UnknownDependency(name));
        };
        let Some(skill) = by_name.get(name.as_str()).copied() else {
            return Err(ComposeError::UnknownDependency(name));
        };
        if skill.digest != entry.digest || !is_skill_trusted(trust, &name, skill.digest) {
            return Err(ComposeError::UntrustedSkill(name));
        }

        if included.contains_key(&name) {
            steps.push(CompositionStep {
                name: name.clone(),
                action: "skip-duplicate".into(),
                detail: "already included".into(),
            });
            continue;
        }

        if let Err(reason) = constraint_allows(&request.constraints, entry, skill) {
            rejected_constraints.push(format!("{name}: {reason}"));
            steps.push(CompositionStep {
                name: name.clone(),
                action: "reject-constraint".into(),
                detail: reason,
            });
            continue;
        }

        if let Some(conflict) = conflict_with_included(&name, entry, precedence, &included) {
            rejected_conflicts.push(conflict.clone());
            steps.push(CompositionStep {
                name: name.clone(),
                action: "reject-conflict".into(),
                detail: conflict.reason.clone(),
            });
            continue;
        }

        if let Some(duplicate) = find_duplicate_principle(&name, entry, index, &included) {
            rejected_duplicate_principles.push(name.clone());
            steps.push(CompositionStep {
                name: name.clone(),
                action: "reject-duplicate-principle".into(),
                detail: format!("principle already represented by `{duplicate}`"),
            });
            continue;
        }

        // If an already-included lower-precedence skill conflicts with this
        // higher-precedence one, drop the lower skill before inserting.
        let demoted = demote_conflicts(&name, entry, precedence, &mut included);
        for rejected in demoted {
            rejected_conflicts.push(ConflictRejection {
                kept: name.clone(),
                rejected: rejected.clone(),
                reason: format!("`{name}` outranks and excludes `{rejected}`"),
            });
            steps.push(CompositionStep {
                name: rejected,
                action: "demote-conflict".into(),
                detail: format!("excluded by higher-precedence `{name}`"),
            });
        }

        included.insert(
            name.clone(),
            Include {
                kind,
                depth,
                rationale: rationale.clone(),
                digest: entry.digest,
                version: skill_version(skill),
                exclusions: entry.exclusions.clone(),
                precedence,
            },
        );
        steps.push(CompositionStep {
            name: name.clone(),
            action: "include".into(),
            detail: rationale,
        });
        if included.len() > request.constraints.max_skills {
            return Err(ComposeError::TooManySkills(request.constraints.max_skills));
        }

        for dependency in &entry.dependencies {
            if index.get(dependency).is_none() {
                return Err(ComposeError::UnknownDependency(dependency.clone()));
            }
            let dep_precedence = next_precedence;
            next_precedence += 1;
            queue.push_back((
                dependency.clone(),
                depth + 1,
                CompositionKind::Dependency,
                format!("required by `{name}`"),
                dep_precedence,
            ));
        }
    }

    // Fail closed on dependency closure: transitively prune any included skill
    // whose required dependency was rejected, demoted, or omitted.
    loop {
        let mut drop_names = Vec::new();
        for name in included.keys() {
            if let Some(entry) = index.get(name)
                && let Some(missing) = entry
                    .dependencies
                    .iter()
                    .find(|dep| !included.contains_key(dep.as_str()))
            {
                drop_names.push((name.clone(), missing.clone()));
            }
        }
        if drop_names.is_empty() {
            break;
        }
        for (name, missing) in drop_names {
            included.remove(&name);
            rejected_constraints.push(format!(
                "{name}: required dependency `{missing}` unavailable"
            ));
            steps.push(CompositionStep {
                name,
                action: "reject-missing-dependency".into(),
                detail: format!("required dependency `{missing}` unavailable"),
            });
        }
    }

    if included.is_empty() {
        return Err(ComposeError::Empty);
    }

    let order = topological_order(&included, index)?;
    let mut skills = Vec::new();
    let mut bodies_loaded = Vec::new();
    let mut loaded_versions = BTreeMap::new();

    for name in &order {
        let meta = included.get(name).expect("order subset of included");
        let discovered = by_name
            .get(name.as_str())
            .copied()
            .ok_or_else(|| ComposeError::UnknownDependency(name.clone()))?;
        bodies_loaded.push(name.clone());
        let body = bodies.load_body(discovered)?;
        loaded_versions.insert(name.clone(), meta.version.clone());
        skills.push(ComposedSkill {
            name: name.clone(),
            digest: meta.digest,
            version: meta.version.clone(),
            kind: meta.kind,
            depth: meta.depth,
            rationale: meta.rationale.clone(),
            body,
        });
    }

    Ok(SkillComposition {
        skills,
        evidence: CompositionEvidence {
            order,
            steps,
            rejected_conflicts,
            rejected_duplicate_principles,
            rejected_constraints,
            bodies_loaded,
            loaded_versions,
        },
    })
}

fn skill_version(skill: &DiscoveredSkill) -> Option<String> {
    skill.metadata.version.clone().or_else(|| {
        skill
            .package
            .as_ref()
            .map(|package| package.version.clone())
    })
}

fn find_duplicate_principle(
    name: &str,
    entry: &SkillIndexEntry,
    index: &SkillMetadataIndex,
    included: &BTreeMap<String, Include>,
) -> Option<String> {
    let key = entry.principle_id.as_deref()?;
    included.keys().find_map(|existing| {
        if existing == name {
            return None;
        }
        let existing_entry = index.get(existing)?;
        (existing_entry.principle_id.as_deref() == Some(key)).then(|| existing.clone())
    })
}

fn constraint_allows(
    constraints: &CompositionConstraints,
    entry: &SkillIndexEntry,
    skill: &DiscoveredSkill,
) -> Result<(), String> {
    if !constraints.allow_model_disabled
        && (entry.disable_model_invocation || skill.metadata.disable_model_invocation)
    {
        return Err("skill disables model invocation".into());
    }
    if !constraints.allow_executable && skill.scripts_present {
        return Err("executable skills are disabled by constraints".into());
    }
    if !constraints.required_providers.is_empty() {
        let ok = entry.providers.iter().any(|provider| {
            constraints
                .required_providers
                .iter()
                .any(|req| req.eq_ignore_ascii_case(provider))
        });
        if !ok {
            return Err("skill providers do not satisfy required_providers".into());
        }
    }
    if entry.roles.iter().any(|role| {
        constraints
            .forbid_roles
            .iter()
            .any(|forbid| forbid.eq_ignore_ascii_case(role))
    }) {
        return Err("skill role is forbidden by constraints".into());
    }
    Ok(())
}

fn conflict_with_included(
    name: &str,
    entry: &SkillIndexEntry,
    precedence: usize,
    included: &BTreeMap<String, Include>,
) -> Option<ConflictRejection> {
    for (existing_name, existing) in included {
        let conflicts = entry.exclusions.iter().any(|item| item == existing_name)
            || existing.exclusions.iter().any(|item| item == name);
        if !conflicts {
            continue;
        }
        if existing.precedence <= precedence {
            return Some(ConflictRejection {
                kept: existing_name.clone(),
                rejected: name.to_owned(),
                reason: format!("`{existing_name}` outranks `{name}` under exclusion conflict"),
            });
        }
    }
    None
}

fn demote_conflicts(
    name: &str,
    entry: &SkillIndexEntry,
    precedence: usize,
    included: &mut BTreeMap<String, Include>,
) -> Vec<String> {
    let mut remove = Vec::new();
    for (existing_name, existing) in included.iter() {
        let conflicts = entry.exclusions.iter().any(|item| item == existing_name)
            || existing.exclusions.iter().any(|item| item == name);
        if conflicts && precedence < existing.precedence {
            remove.push(existing_name.clone());
        }
    }
    for name in &remove {
        included.remove(name);
    }
    remove
}

fn find_cycle(index: &SkillMetadataIndex, roots: &[String]) -> Option<Vec<String>> {
    let mut color: BTreeMap<String, u8> = BTreeMap::new();
    let mut stack = Vec::new();
    for root in roots {
        if let Some(cycle) = dfs_cycle(root, index, &mut color, &mut stack) {
            return Some(cycle);
        }
    }
    None
}

fn dfs_cycle(
    name: &str,
    index: &SkillMetadataIndex,
    color: &mut BTreeMap<String, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    match color.get(name).copied().unwrap_or(0) {
        1 => {
            let start = stack.iter().position(|item| item == name).unwrap_or(0);
            let mut cycle = stack[start..].to_vec();
            cycle.push(name.to_owned());
            return Some(cycle);
        }
        2 => return None,
        _ => {}
    }
    color.insert(name.to_owned(), 1);
    stack.push(name.to_owned());
    if let Some(entry) = index.get(name) {
        for dependency in &entry.dependencies {
            if let Some(cycle) = dfs_cycle(dependency, index, color, stack) {
                return Some(cycle);
            }
        }
    }
    stack.pop();
    color.insert(name.to_owned(), 2);
    None
}

fn topological_order(
    included: &BTreeMap<String, Include>,
    index: &SkillMetadataIndex,
) -> Result<Vec<String>, ComposeError> {
    let names: BTreeSet<&str> = included.keys().map(String::as_str).collect();
    let mut indegree: BTreeMap<&str, usize> = names.iter().map(|name| (*name, 0usize)).collect();
    let mut edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for name in &names {
        let entry = index
            .get(name)
            .ok_or_else(|| ComposeError::UnknownDependency((*name).to_owned()))?;
        for dependency in &entry.dependencies {
            if !names.contains(dependency.as_str()) {
                return Err(ComposeError::UnknownDependency(dependency.clone()));
            }
            edges.entry(dependency.as_str()).or_default().push(*name);
            *indegree.get_mut(name).expect("indegree for included") += 1;
        }
    }

    let mut queue: VecDeque<&str> = indegree
        .iter()
        .filter_map(|(name, degree)| (*degree == 0).then_some(*name))
        .collect();
    // Stable order: lower precedence first among ready nodes, then name.
    let mut order = Vec::new();
    while !queue.is_empty() {
        let mut ready = queue.drain(..).collect::<Vec<_>>();
        ready.sort_by(|left, right| {
            let lp = included.get(*left).map(|item| item.precedence).unwrap_or(0);
            let rp = included
                .get(*right)
                .map(|item| item.precedence)
                .unwrap_or(0);
            lp.cmp(&rp).then_with(|| left.cmp(right))
        });
        let name = ready.remove(0);
        queue.extend(ready);
        order.push(name.to_owned());
        if let Some(dependents) = edges.get(name) {
            for dependent in dependents {
                let degree = indegree.get_mut(dependent).expect("indegree");
                *degree = degree.saturating_sub(1);
                if *degree == 0 {
                    queue.push_back(dependent);
                }
            }
        }
    }

    if order.len() != included.len() {
        return Err(ComposeError::Cycle("residual cycle after filtering".into()));
    }
    Ok(order)
}
