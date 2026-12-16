//! Graph planner for a decomposable task.
//!
//! [`plan_graph`] turns an objective, a requirements contract, and an
//! acceptance contract into a [`StrategyPlan`] of independently verifiable
//! work units. Each unit is one [`ExecutionStyle::Direct`] node
//! ([`StrategyKind::Solo`]) with its own acceptance criteria, evidence, and
//! resource estimate. Dependencies are [`NodeDependency`] edges that require
//! [`PrerequisiteOutcome::Succeeded`].
//!
//! Decomposition stays coarse when a split would not add an independently
//! verifiable unit: one criterion, one linkable requirement, or a profile that
//! is atomic, unclear, or trivial. Criteria that cite the same requirement stay
//! on that requirement's unit. A sequential or parallel profile, an objective
//! ordering cue, or an explicit dependency phrase splits one node per linkable
//! requirement.
//!
//! An explicit dependency is the phrase `depends on <id>` or `after <id>` in
//! the dependent requirement text or in one of its criteria. `<id>` is another
//! linkable requirement id, matched without case, and it must end on a
//! non-identifier boundary so `M1` does not match `M10`. A sequential profile
//! chains groups in contract order only when the text names no dependency.
//! Parallel groups, and groups with no profile and no ordering cue, stay
//! unordered.
//!
//! Resource estimates are token, attempt, and time ceilings on each unit and
//! on the plan. The plan's time ceiling is the critical path. Ceilings are
//! clamped to the known parent caps before [`StrategyPlan::validate`]. Spend
//! stays [`RoleBudget::Inherit`], so a node cannot raise a task spend limit.
//! A single-node plan holds the workspace exclusively. A multi-node plan holds
//! a distinct named lock `req:<key>` on each unit and leaves the workspace
//! unclaimed, so unrelated ready units can run together.
//!
//! The plan is complete when every linkable requirement id and every acceptance
//! criterion id appears on exactly one unit. Assumptions, external dependency
//! records, and out-of-scope ids are not coverage targets. Coverage is that id
//! set. A unit is verified by the checks on its criteria.
//!
//! P14.08 executes the validated plan in ready-set order. It runs each direct
//! node through the solo attempt path, blocks a dependent until its
//! prerequisites have succeeded, and records verification against the criterion
//! ids on the unit. Failed prerequisites, selective retry, and dependent replan
//! belong to that execution step. Work units are top-level: edges are plan
//! dependencies, and the domain parent id stays empty. This module plans the
//! graph; it does not run it.

use std::collections::{BTreeSet, HashMap};
use std::num::{NonZeroU32, NonZeroU64};
use std::str::FromStr;

use arma_domain::{
    AcceptanceCriterionId, EvidenceRequirement, ExecutionStyle, LockMode, NodeDependency, NodeRole,
    PrerequisiteOutcome, ResourceRequirement, Role, RoleBudget, RolePolicy, RootTaskId,
    SchemaVersion, StopCondition, StrategyBudget, StrategyKind, StrategyNode, StrategyNodeId,
    StrategyParentCaps, StrategyPlan, StrategyPlanError, WorkUnitId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    AcceptanceContract, Complexity, DecompositionPotential, NegativeKind, RequirementsContract,
    TaskProfile,
};

/// Tokens reserved for one acceptance criterion on a unit.
pub const TOKENS_PER_CRITERION: u64 = 8_000;
/// Attempts reserved for one direct unit.
pub const ATTEMPTS_PER_UNIT: u64 = 1;
/// Milliseconds reserved for one acceptance criterion on a unit.
pub const TIME_MS_PER_CRITERION: u64 = 120_000;

const COARSE_KEY: &str = "coarse";

/// Why a schema-shaped task did not become a validated graph.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GraphPlanError {
    #[error("objective is empty")]
    EmptyObjective,
    #[error("acceptance has no criteria")]
    EmptyCriteria,
    #[error("criterion id is empty")]
    EmptyCriterion,
    #[error("requirement {0} has an empty statement")]
    EmptyRequirement(String),
    #[error("requirement id {0} is repeated")]
    DuplicateRequirement(String),
    #[error("acceptance repeats criterion {0}")]
    DuplicateCriterion(String),
    #[error("criterion {criterion_id} cites unknown requirement {requirement_id}")]
    UnknownRequirement {
        criterion_id: String,
        requirement_id: String,
    },
    #[error("criterion {0} has no verifiable outcome, test, or evidence")]
    Unverifiable(String),
    #[error("acceptance does not cover the requirements")]
    IncompleteCoverage {
        missing_requirements: Vec<String>,
        missing_criteria: Vec<String>,
    },
    #[error("dependency cycle")]
    CyclicDependencies { path: Vec<String> },
    #[error(transparent)]
    InvalidPlan(StrategyPlanError),
}

/// Whether the planner kept one unit or split the task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanShape {
    /// One unit carries every criterion.
    Coarse,
    /// One unit per linkable requirement, with explicit edges.
    Graph,
}

impl PlanShape {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Coarse => "coarse",
            Self::Graph => "graph",
        }
    }
}

/// Why the planner chose the shape it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecompositionReason {
    SingleCriterion,
    AtomicProfile,
    UnclearProfile,
    TrivialComplexity,
    SingleRequirement,
    ExplicitDependencies,
    SequentialProfile,
    ObjectiveOrdering,
    ParallelProfile,
    IndependentRequirements,
}

impl DecompositionReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SingleCriterion => "single_criterion",
            Self::AtomicProfile => "atomic_profile",
            Self::UnclearProfile => "unclear_profile",
            Self::TrivialComplexity => "trivial_complexity",
            Self::SingleRequirement => "single_requirement",
            Self::ExplicitDependencies => "explicit_dependencies",
            Self::SequentialProfile => "sequential_profile",
            Self::ObjectiveOrdering => "objective_ordering",
            Self::ParallelProfile => "parallel_profile",
            Self::IndependentRequirements => "independent_requirements",
        }
    }
}

/// Recorded decomposition choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecompositionDecision {
    pub shape: PlanShape,
    pub reason: DecompositionReason,
}

/// One acceptance criterion bound to the strategy-node id the plan stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCriterion {
    pub id: String,
    pub criterion_id: AcceptanceCriterionId,
    pub requirement_id: String,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

/// A negative case that cites a criterion on the same unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedNegative {
    pub id: String,
    pub criterion_id: String,
    pub kind: NegativeKind,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

/// Token, attempt, and time ceilings written onto one unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitEstimate {
    pub token_ceiling: u64,
    pub attempt_ceiling: u64,
    pub time_ms_ceiling: u64,
}

/// Ceilings written onto the plan. Time is the critical path, then the parent cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanEstimate {
    pub token_ceiling: u64,
    pub attempt_ceiling: u64,
    pub time_ms_ceiling: u64,
    /// A parent cap reduced a raw unit or plan ceiling.
    pub clamped: bool,
}

/// One top-level work unit and the strategy node that will run it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedWorkUnit {
    pub work_unit_id: WorkUnitId,
    pub node_id: StrategyNodeId,
    /// `coarse`, or the linkable requirement id that owns the unit.
    pub key: String,
    pub objective: String,
    pub requirement_ids: Vec<String>,
    pub criteria: Vec<PlannedCriterion>,
    pub negative_cases: Vec<PlannedNegative>,
    /// Keys of units that must succeed first, in plan order.
    pub prerequisite_keys: Vec<String>,
    pub estimate: UnitEstimate,
    pub resources: Vec<ResourceRequirement>,
}

/// Linkable requirement ids and acceptance criterion ids the plan covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphCoverage {
    pub requirement_ids: Vec<String>,
    pub criterion_ids: Vec<String>,
}

impl GraphCoverage {
    /// Every linkable requirement and every acceptance criterion is listed once.
    pub fn complete(
        &self,
        requirements: &RequirementsContract,
        acceptance: &AcceptanceContract,
    ) -> bool {
        same_ids(
            &self.requirement_ids,
            requirements.acceptance_requirement_ids(),
        ) && same_ids(
            &self.criterion_ids,
            acceptance
                .criteria
                .iter()
                .map(|criterion| criterion.id.as_str()),
        )
    }
}

/// A validated strategy plan plus the work units P14.08 can persist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphPlan {
    pub decision: DecompositionDecision,
    pub plan: StrategyPlan,
    pub units: Vec<PlannedWorkUnit>,
    pub estimate: PlanEstimate,
    pub coverage: GraphCoverage,
}

impl GraphPlan {
    /// Strategy kind of every node. The planner emits direct units only.
    pub fn node_kinds(&self) -> Option<Vec<StrategyKind>> {
        self.plan
            .nodes
            .iter()
            .map(StrategyNode::strategy_kind)
            .collect()
    }
}

/// Objective, contracts, and optional classifier reading for one root task.
pub struct GraphPlanRequest<'a> {
    pub root_task_id: RootTaskId,
    pub objective: &'a str,
    pub requirements: &'a RequirementsContract,
    pub acceptance: &'a AcceptanceContract,
    /// Decomposition and complexity decide whether a split is warranted.
    pub profile: Option<&'a TaskProfile>,
    /// Known parent ceilings. Absent fields stay unknown and are not zero.
    pub parent: &'a StrategyParentCaps,
}

/// Plan a dependency graph of independently verifiable direct work units.
///
/// The returned plan has passed [`StrategyPlan::validate`] against `parent`
/// and covers every linkable requirement and every acceptance criterion.
pub fn plan_graph(request: GraphPlanRequest<'_>) -> Result<GraphPlan, GraphPlanError> {
    if request.objective.trim().is_empty() {
        return Err(GraphPlanError::EmptyObjective);
    }
    if request.acceptance.criteria.is_empty() {
        return Err(GraphPlanError::EmptyCriteria);
    }

    let links = linkable(request.requirements)?;
    let (groups, assigned) = assign_criteria(&links, request.acceptance)?;
    let missing_requirements: Vec<String> = groups
        .iter()
        .filter(|group| group.criterion_indexes.is_empty())
        .map(|group| group.id.clone())
        .collect();
    if !missing_requirements.is_empty() {
        return Err(GraphPlanError::IncompleteCoverage {
            missing_requirements,
            missing_criteria: Vec::new(),
        });
    }

    let (decision, edges) = decompose(request.objective, request.profile, &groups, &assigned)?;
    let mut raw = raw_units(&DraftPlan {
        root: request.root_task_id,
        objective: request.objective.trim(),
        acceptance: request.acceptance,
        groups: &groups,
        assigned: &assigned,
        shape: decision.shape,
        edges: &edges,
    });
    let estimate = apply_ceilings(&mut raw, request.parent);
    let units = finish_units(&raw);
    let plan = strategy_plan(request.root_task_id, &units, &estimate);
    plan.validate(request.parent)
        .map_err(GraphPlanError::InvalidPlan)?;
    let coverage = coverage_of(request.requirements, request.acceptance, &units)?;
    Ok(GraphPlan {
        decision,
        plan,
        units,
        estimate,
        coverage,
    })
}

struct Link {
    id: String,
    objective: String,
    scan: String,
}

struct Group {
    id: String,
    objective: String,
    scan: String,
    criterion_indexes: Vec<usize>,
}

struct DraftCriterion {
    id: String,
    requirement_id: String,
    outcome: String,
    test_method: String,
    evidence: String,
}

struct DraftPlan<'a> {
    root: RootTaskId,
    objective: &'a str,
    acceptance: &'a AcceptanceContract,
    groups: &'a [Group],
    assigned: &'a [DraftCriterion],
    shape: PlanShape,
    edges: &'a [(usize, usize)],
}

struct RawUnit {
    work_unit_id: WorkUnitId,
    node_id: StrategyNodeId,
    key: String,
    objective: String,
    requirement_ids: Vec<String>,
    criteria: Vec<PlannedCriterion>,
    negative_cases: Vec<PlannedNegative>,
    prerequisite_indexes: Vec<usize>,
    tokens: u64,
    attempts: u64,
    time_ms: u64,
    resources: Vec<ResourceRequirement>,
}

fn linkable(requirements: &RequirementsContract) -> Result<Vec<Link>, GraphPlanError> {
    let mut links = Vec::new();
    let mut seen = BTreeSet::new();
    for item in &requirements.must {
        push_link(
            &mut links,
            &mut seen,
            &item.id,
            item.statement.clone(),
            item.statement.clone(),
        )?;
    }
    for item in &requirements.should {
        push_link(
            &mut links,
            &mut seen,
            &item.id,
            item.statement.clone(),
            item.statement.clone(),
        )?;
    }
    for item in &requirements.scenarios {
        if item.title.trim().is_empty() || item.then.trim().is_empty() {
            return Err(GraphPlanError::EmptyRequirement(item.id.clone()));
        }
        let objective = format!("{}: {}", item.title.trim(), item.then.trim());
        let scan = format!(
            "{}\n{}\n{}\n{}",
            item.title, item.given, item.when, item.then
        );
        push_link(&mut links, &mut seen, &item.id, objective, scan)?;
    }
    for item in &requirements.nonfunctional {
        let scan = format!("{} {}", item.kind.as_str(), item.statement);
        push_link(
            &mut links,
            &mut seen,
            &item.id,
            item.statement.clone(),
            scan,
        )?;
    }
    Ok(links)
}

fn push_link(
    links: &mut Vec<Link>,
    seen: &mut BTreeSet<String>,
    id: &str,
    objective: String,
    scan: String,
) -> Result<(), GraphPlanError> {
    if id.trim().is_empty() || objective.trim().is_empty() {
        return Err(GraphPlanError::EmptyRequirement(id.trim().to_string()));
    }
    if !seen.insert(id.to_string()) {
        return Err(GraphPlanError::DuplicateRequirement(id.to_string()));
    }
    links.push(Link {
        id: id.to_string(),
        objective,
        scan,
    });
    Ok(())
}

fn assign_criteria(
    links: &[Link],
    acceptance: &AcceptanceContract,
) -> Result<(Vec<Group>, Vec<DraftCriterion>), GraphPlanError> {
    let mut position = HashMap::with_capacity(links.len());
    for (index, link) in links.iter().enumerate() {
        position.insert(link.id.as_str(), index);
    }
    let mut groups: Vec<Group> = links
        .iter()
        .map(|link| Group {
            id: link.id.clone(),
            objective: link.objective.clone(),
            scan: link.scan.clone(),
            criterion_indexes: Vec::new(),
        })
        .collect();
    let mut seen = BTreeSet::new();
    let mut assigned = Vec::with_capacity(acceptance.criteria.len());
    for criterion in &acceptance.criteria {
        if criterion.id.trim().is_empty() {
            return Err(GraphPlanError::EmptyCriterion);
        }
        if !seen.insert(criterion.id.as_str()) {
            return Err(GraphPlanError::DuplicateCriterion(criterion.id.clone()));
        }
        if criterion.outcome.trim().is_empty()
            || criterion.test_method.trim().is_empty()
            || criterion.evidence.trim().is_empty()
        {
            return Err(GraphPlanError::Unverifiable(criterion.id.clone()));
        }
        let Some(&index) = position.get(criterion.requirement_id.as_str()) else {
            return Err(GraphPlanError::UnknownRequirement {
                criterion_id: criterion.id.clone(),
                requirement_id: criterion.requirement_id.clone(),
            });
        };
        groups[index].criterion_indexes.push(assigned.len());
        assigned.push(DraftCriterion {
            id: criterion.id.clone(),
            requirement_id: criterion.requirement_id.clone(),
            outcome: criterion.outcome.clone(),
            test_method: criterion.test_method.clone(),
            evidence: criterion.evidence.clone(),
        });
    }
    Ok((groups, assigned))
}

fn coarse_reason(
    profile: Option<&TaskProfile>,
    criteria: usize,
    groups: usize,
) -> Option<DecompositionReason> {
    if criteria < 2 {
        return Some(DecompositionReason::SingleCriterion);
    }
    if profile.is_some_and(|item| item.decomposition == DecompositionPotential::Atomic) {
        return Some(DecompositionReason::AtomicProfile);
    }
    if profile.is_some_and(|item| item.decomposition == DecompositionPotential::Unclear) {
        return Some(DecompositionReason::UnclearProfile);
    }
    if profile.is_some_and(|item| item.complexity == Complexity::Trivial) {
        return Some(DecompositionReason::TrivialComplexity);
    }
    if groups < 2 {
        return Some(DecompositionReason::SingleRequirement);
    }
    None
}

fn decompose(
    objective: &str,
    profile: Option<&TaskProfile>,
    groups: &[Group],
    assigned: &[DraftCriterion],
) -> Result<(DecompositionDecision, Vec<(usize, usize)>), GraphPlanError> {
    if let Some(reason) = coarse_reason(profile, assigned.len(), groups.len()) {
        return Ok((
            DecompositionDecision {
                shape: PlanShape::Coarse,
                reason,
            },
            Vec::new(),
        ));
    }
    let explicit = explicit_edges(groups, assigned);
    if !explicit.is_empty() {
        if let Some(path) = find_cycle(groups, &explicit) {
            return Err(GraphPlanError::CyclicDependencies { path });
        }
        return Ok((
            DecompositionDecision {
                shape: PlanShape::Graph,
                reason: DecompositionReason::ExplicitDependencies,
            },
            explicit,
        ));
    }
    if profile.is_some_and(|item| item.decomposition == DecompositionPotential::Sequential) {
        return Ok((
            DecompositionDecision {
                shape: PlanShape::Graph,
                reason: DecompositionReason::SequentialProfile,
            },
            chain(groups.len()),
        ));
    }
    if profile.is_none() && objective_orders(objective) {
        return Ok((
            DecompositionDecision {
                shape: PlanShape::Graph,
                reason: DecompositionReason::ObjectiveOrdering,
            },
            chain(groups.len()),
        ));
    }
    let reason =
        if profile.is_some_and(|item| item.decomposition == DecompositionPotential::Parallel) {
            DecompositionReason::ParallelProfile
        } else {
            DecompositionReason::IndependentRequirements
        };
    Ok((
        DecompositionDecision {
            shape: PlanShape::Graph,
            reason,
        },
        Vec::new(),
    ))
}

fn chain(count: usize) -> Vec<(usize, usize)> {
    (1..count).map(|index| (index, index - 1)).collect()
}

fn explicit_edges(groups: &[Group], assigned: &[DraftCriterion]) -> Vec<(usize, usize)> {
    let mut edges = Vec::new();
    for (dependent, group) in groups.iter().enumerate() {
        let text = group_text(group, assigned);
        for (prerequisite, other) in groups.iter().enumerate() {
            if prerequisite != dependent && text_depends_on(&text, &other.id) {
                edges.push((dependent, prerequisite));
            }
        }
    }
    edges.sort_unstable();
    edges.dedup();
    edges
}

fn group_text(group: &Group, assigned: &[DraftCriterion]) -> String {
    let mut text = group.scan.clone();
    for index in &group.criterion_indexes {
        let criterion = &assigned[*index];
        text.push('\n');
        text.push_str(&criterion.outcome);
        text.push('\n');
        text.push_str(&criterion.test_method);
        text.push('\n');
        text.push_str(&criterion.evidence);
    }
    text
}

fn text_depends_on(text: &str, prerequisite_id: &str) -> bool {
    let haystack = text.to_ascii_lowercase();
    let id = prerequisite_id.to_ascii_lowercase();
    let bytes = haystack.as_bytes();
    for phrase in ["depends on ", "after "] {
        let mut start = 0;
        while let Some(relative) = haystack[start..].find(phrase) {
            let index = start + relative;
            let before_ok = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
            let id_at = index + phrase.len();
            let end = id_at + id.len();
            if before_ok && end <= haystack.len() && haystack[id_at..end] == id {
                let boundary = end == haystack.len()
                    || (!bytes[end].is_ascii_alphanumeric() && bytes[end] != b'_');
                if boundary {
                    return true;
                }
            }
            start = index + phrase.len();
        }
    }
    false
}

fn objective_orders(objective: &str) -> bool {
    let padded = format!(" {} ", objective.to_ascii_lowercase());
    [" then ", " after ", " before ", " first ", " next "]
        .iter()
        .any(|phrase| padded.contains(phrase))
}

fn find_cycle(groups: &[Group], edges: &[(usize, usize)]) -> Option<Vec<String>> {
    let mut prerequisites = vec![Vec::new(); groups.len()];
    for &(dependent, prerequisite) in edges {
        prerequisites[dependent].push(prerequisite);
    }
    for list in &mut prerequisites {
        list.sort_unstable();
        list.dedup();
    }
    let mut color = vec![0u8; groups.len()];
    let mut stack = Vec::new();
    for start in 0..groups.len() {
        if color[start] == 0
            && let Some(path) = walk(start, groups, &prerequisites, &mut color, &mut stack)
        {
            return Some(path);
        }
    }
    None
}

fn walk(
    index: usize,
    groups: &[Group],
    prerequisites: &[Vec<usize>],
    color: &mut [u8],
    stack: &mut Vec<usize>,
) -> Option<Vec<String>> {
    color[index] = 1;
    stack.push(index);
    for &prerequisite in &prerequisites[index] {
        if color[prerequisite] == 1 {
            if let Some(start) = stack.iter().position(|&item| item == prerequisite) {
                let mut path: Vec<String> = stack[start..]
                    .iter()
                    .map(|&item| groups[item].id.clone())
                    .collect();
                path.push(groups[prerequisite].id.clone());
                return Some(path);
            }
        } else if color[prerequisite] == 0
            && let Some(path) = walk(prerequisite, groups, prerequisites, color, stack)
        {
            return Some(path);
        }
    }
    stack.pop();
    color[index] = 2;
    None
}

fn raw_units(draft: &DraftPlan<'_>) -> Vec<RawUnit> {
    match draft.shape {
        PlanShape::Coarse => vec![raw_unit(
            draft,
            COARSE_KEY,
            draft.objective.to_string(),
            draft.groups.iter().map(|group| group.id.clone()).collect(),
            draft.assigned,
            Vec::new(),
        )],
        PlanShape::Graph => draft
            .groups
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let criteria: Vec<DraftCriterion> = group
                    .criterion_indexes
                    .iter()
                    .map(|criterion| DraftCriterion {
                        id: draft.assigned[*criterion].id.clone(),
                        requirement_id: draft.assigned[*criterion].requirement_id.clone(),
                        outcome: draft.assigned[*criterion].outcome.clone(),
                        test_method: draft.assigned[*criterion].test_method.clone(),
                        evidence: draft.assigned[*criterion].evidence.clone(),
                    })
                    .collect();
                raw_unit(
                    draft,
                    &group.id,
                    group.objective.clone(),
                    vec![group.id.clone()],
                    &criteria,
                    prerequisites_of(index, draft.edges),
                )
            })
            .collect(),
    }
}

fn prerequisites_of(dependent: usize, edges: &[(usize, usize)]) -> Vec<usize> {
    let mut indexes: Vec<usize> = edges
        .iter()
        .filter(|(dep, _)| *dep == dependent)
        .map(|(_, prerequisite)| *prerequisite)
        .collect();
    indexes.sort_unstable();
    indexes.dedup();
    indexes
}

fn raw_unit(
    draft: &DraftPlan<'_>,
    key: &str,
    objective: String,
    requirement_ids: Vec<String>,
    criteria: &[DraftCriterion],
    prerequisite_indexes: Vec<usize>,
) -> RawUnit {
    let (tokens, attempts, time_ms) = raw_estimate(criteria.len());
    let planned = criteria
        .iter()
        .map(|criterion| PlannedCriterion {
            criterion_id: planned_criterion_id(draft.root, &criterion.id),
            id: criterion.id.clone(),
            requirement_id: criterion.requirement_id.clone(),
            outcome: criterion.outcome.clone(),
            test_method: criterion.test_method.clone(),
            evidence: criterion.evidence.clone(),
        })
        .collect::<Vec<_>>();
    let negatives = negatives_for(draft.acceptance, &planned);
    RawUnit {
        work_unit_id: stable_uuid("graph-plan/work-unit", draft.root, key),
        node_id: stable_uuid("graph-plan/node", draft.root, key),
        key: key.to_string(),
        objective,
        requirement_ids,
        criteria: planned,
        negative_cases: negatives,
        prerequisite_indexes,
        tokens,
        attempts,
        time_ms,
        resources: resources_for(draft.shape, key),
    }
}

fn negatives_for(
    acceptance: &AcceptanceContract,
    criteria: &[PlannedCriterion],
) -> Vec<PlannedNegative> {
    let ids: BTreeSet<&str> = criteria
        .iter()
        .map(|criterion| criterion.id.as_str())
        .collect();
    acceptance
        .negative_cases
        .iter()
        .filter(|case| ids.contains(case.criterion_id.as_str()))
        .map(|case| PlannedNegative {
            id: case.id.clone(),
            criterion_id: case.criterion_id.clone(),
            kind: case.kind,
            outcome: case.outcome.clone(),
            test_method: case.test_method.clone(),
            evidence: case.evidence.clone(),
        })
        .collect()
}

fn raw_estimate(criteria: usize) -> (u64, u64, u64) {
    let count = u64::try_from(criteria).unwrap_or(u64::MAX).max(1);
    (
        TOKENS_PER_CRITERION.saturating_mul(count).max(1),
        ATTEMPTS_PER_UNIT.max(1),
        TIME_MS_PER_CRITERION.saturating_mul(count).max(1),
    )
}

fn resources_for(shape: PlanShape, key: &str) -> Vec<ResourceRequirement> {
    let named = ResourceRequirement::Named {
        key: format!("req:{key}"),
        mode: LockMode::Exclusive,
    };
    match shape {
        PlanShape::Coarse => vec![
            ResourceRequirement::Workspace {
                mode: LockMode::Exclusive,
            },
            named,
        ],
        PlanShape::Graph => vec![named],
    }
}

fn apply_ceilings(units: &mut [RawUnit], parent: &StrategyParentCaps) -> PlanEstimate {
    let raw_tokens: Vec<u64> = units.iter().map(|unit| unit.tokens).collect();
    let raw_attempts: Vec<u64> = units.iter().map(|unit| unit.attempts).collect();
    let raw_times: Vec<u64> = units.iter().map(|unit| unit.time_ms).collect();
    let raw_prereqs: Vec<Vec<usize>> = units
        .iter()
        .map(|unit| unit.prerequisite_indexes.clone())
        .collect();
    let raw_plan_tokens = sum(raw_tokens.iter().copied());
    let raw_plan_attempts = sum(raw_attempts.iter().copied());
    let raw_plan_time = critical_time(&raw_times, &raw_prereqs);

    for unit in units.iter_mut() {
        unit.tokens = cap(unit.tokens, parent.token_ceiling);
        unit.attempts = cap(unit.attempts, parent.attempt_ceiling);
        unit.time_ms = cap(unit.time_ms, parent.time_ms_ceiling);
    }
    let times: Vec<u64> = units.iter().map(|unit| unit.time_ms).collect();
    let plan_tokens = cap(
        sum(units.iter().map(|unit| unit.tokens)),
        parent.token_ceiling,
    );
    let plan_attempts = cap(
        sum(units.iter().map(|unit| unit.attempts)),
        parent.attempt_ceiling,
    );
    let plan_time = cap(critical_time(&times, &raw_prereqs), parent.time_ms_ceiling);
    for unit in units.iter_mut() {
        if unit.tokens > plan_tokens {
            unit.tokens = plan_tokens;
        }
        if unit.attempts > plan_attempts {
            unit.attempts = plan_attempts;
        }
        if unit.time_ms > plan_time {
            unit.time_ms = plan_time;
        }
    }
    let clamped = plan_tokens != raw_plan_tokens
        || plan_attempts != raw_plan_attempts
        || plan_time != raw_plan_time
        || units
            .iter()
            .zip(&raw_tokens)
            .any(|(unit, raw)| unit.tokens != *raw)
        || units
            .iter()
            .zip(&raw_attempts)
            .any(|(unit, raw)| unit.attempts != *raw)
        || units
            .iter()
            .zip(&raw_times)
            .any(|(unit, raw)| unit.time_ms != *raw);
    PlanEstimate {
        token_ceiling: plan_tokens,
        attempt_ceiling: plan_attempts,
        time_ms_ceiling: plan_time,
        clamped,
    }
}

fn cap(value: u64, ceiling: Option<NonZeroU64>) -> u64 {
    let value = value.max(1);
    match ceiling {
        Some(ceiling) => value.min(ceiling.get()),
        None => value,
    }
}

fn sum(values: impl Iterator<Item = u64>) -> u64 {
    values.fold(0u64, u64::saturating_add).max(1)
}

fn critical_time(times: &[u64], prerequisites: &[Vec<usize>]) -> u64 {
    let mut memo = vec![None; times.len()];
    (0..times.len())
        .map(|index| longest(index, times, prerequisites, &mut memo))
        .max()
        .unwrap_or(1)
        .max(1)
}

fn longest(
    index: usize,
    times: &[u64],
    prerequisites: &[Vec<usize>],
    memo: &mut [Option<u64>],
) -> u64 {
    if let Some(value) = memo[index] {
        return value;
    }
    let prior = prerequisites[index]
        .iter()
        .map(|prerequisite| longest(*prerequisite, times, prerequisites, memo))
        .max()
        .unwrap_or(0);
    let total = times[index].saturating_add(prior).max(1);
    memo[index] = Some(total);
    total
}

fn finish_units(raw: &[RawUnit]) -> Vec<PlannedWorkUnit> {
    raw.iter()
        .map(|unit| PlannedWorkUnit {
            work_unit_id: unit.work_unit_id,
            node_id: unit.node_id,
            key: unit.key.clone(),
            objective: unit.objective.clone(),
            requirement_ids: unit.requirement_ids.clone(),
            criteria: unit.criteria.clone(),
            negative_cases: unit.negative_cases.clone(),
            prerequisite_keys: unit
                .prerequisite_indexes
                .iter()
                .map(|index| raw[*index].key.clone())
                .collect(),
            estimate: UnitEstimate {
                token_ceiling: unit.tokens,
                attempt_ceiling: unit.attempts,
                time_ms_ceiling: unit.time_ms,
            },
            resources: unit.resources.clone(),
        })
        .collect()
}

fn strategy_plan(
    root: RootTaskId,
    units: &[PlannedWorkUnit],
    estimate: &PlanEstimate,
) -> StrategyPlan {
    let mut node_ids = HashMap::with_capacity(units.len());
    for unit in units {
        node_ids.insert(unit.key.as_str(), unit.node_id);
    }
    let nodes = units
        .iter()
        .map(|unit| StrategyNode {
            id: unit.node_id,
            style: ExecutionStyle::Direct,
            swarm_mode: None,
            roles: vec![executor()],
            dependencies: unit
                .prerequisite_keys
                .iter()
                .map(|key| NodeDependency {
                    prerequisite: node_ids[key.as_str()],
                    required_outcome: PrerequisiteOutcome::Succeeded,
                })
                .collect(),
            acceptance: unit
                .criteria
                .iter()
                .map(|criterion| criterion.criterion_id)
                .collect(),
            budget: unit_budget(&unit.estimate),
            evidence: unit
                .criteria
                .iter()
                .map(|criterion| EvidenceRequirement {
                    key: criterion.id.clone(),
                    description: format!(
                        "Outcome: {} Test: {} Evidence: {}",
                        criterion.outcome, criterion.test_method, criterion.evidence
                    ),
                    criterion_id: criterion.criterion_id,
                })
                .collect(),
            stop_conditions: stops(),
            resources: unit.resources.clone(),
        })
        .collect();
    let entry_nodes = units
        .iter()
        .filter(|unit| unit.prerequisite_keys.is_empty())
        .map(|unit| unit.node_id)
        .collect();
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        entry_nodes,
        nodes,
        budget: StrategyBudget {
            token_ceiling: nonzero(estimate.token_ceiling),
            attempt_ceiling: nonzero(estimate.attempt_ceiling),
            time_ms_ceiling: nonzero(estimate.time_ms_ceiling),
            spend: RoleBudget::Inherit {},
        },
        stop_conditions: stops(),
    }
}

fn executor() -> NodeRole {
    NodeRole {
        policy: RolePolicy {
            role: Role::Executor,
            preferred_route: None,
            reasoning_effort: None,
            fallback_routes: Vec::new(),
            budget: RoleBudget::Inherit {},
        },
        agents: NonZeroU32::MIN,
    }
}

fn unit_budget(estimate: &UnitEstimate) -> StrategyBudget {
    StrategyBudget {
        token_ceiling: nonzero(estimate.token_ceiling),
        attempt_ceiling: nonzero(estimate.attempt_ceiling),
        time_ms_ceiling: nonzero(estimate.time_ms_ceiling),
        spend: RoleBudget::Inherit {},
    }
}

fn nonzero(value: u64) -> Option<NonZeroU64> {
    Some(NonZeroU64::new(value.max(1)).unwrap_or(NonZeroU64::MIN))
}

fn stops() -> Vec<StopCondition> {
    vec![StopCondition::Success, StopCondition::Cancel]
}

fn coverage_of(
    requirements: &RequirementsContract,
    acceptance: &AcceptanceContract,
    units: &[PlannedWorkUnit],
) -> Result<GraphCoverage, GraphPlanError> {
    let requirement_ids: Vec<String> = requirements
        .acceptance_requirement_ids()
        .map(str::to_string)
        .collect();
    let criterion_ids: Vec<String> = acceptance
        .criteria
        .iter()
        .map(|criterion| criterion.id.clone())
        .collect();
    let mut assigned = BTreeSet::new();
    let mut covered = BTreeSet::new();
    for unit in units {
        for criterion in &unit.criteria {
            assigned.insert(criterion.id.clone());
        }
        for requirement in &unit.requirement_ids {
            covered.insert(requirement.clone());
        }
    }
    let missing_criteria: Vec<String> = criterion_ids
        .iter()
        .filter(|id| !assigned.contains(*id))
        .cloned()
        .collect();
    let missing_requirements: Vec<String> = requirement_ids
        .iter()
        .filter(|id| !covered.contains(*id))
        .cloned()
        .collect();
    if !missing_criteria.is_empty()
        || !missing_requirements.is_empty()
        || assigned.len() != criterion_ids.len()
    {
        return Err(GraphPlanError::IncompleteCoverage {
            missing_requirements,
            missing_criteria,
        });
    }
    Ok(GraphCoverage {
        requirement_ids,
        criterion_ids,
    })
}

fn same_ids<'a>(got: &[String], expected: impl Iterator<Item = &'a str>) -> bool {
    let mut expected: Vec<&str> = expected.collect();
    let mut got_refs: Vec<&str> = got.iter().map(String::as_str).collect();
    expected.sort_unstable();
    got_refs.sort_unstable();
    expected == got_refs && expected.windows(2).all(|pair| pair[0] != pair[1])
}

pub(crate) fn planned_criterion_id(root: RootTaskId, key: &str) -> AcceptanceCriterionId {
    stable_uuid("graph-plan/criterion", root, key)
}

pub(crate) fn stable_uuid<T>(kind: &str, root: RootTaskId, key: &str) -> T
where
    T: FromStr,
    T::Err: std::fmt::Debug,
{
    let mut hasher = Sha256::new();
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(root.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format_uuid(&bytes).parse().expect("stable id is a uuid")
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{objective_orders, text_depends_on};

    #[test]
    fn dependency_phrase_respects_id_boundary() {
        assert!(text_depends_on("Add the writer that depends on M1.", "M1"));
        assert!(text_depends_on("AFTER m1, write the file.", "M1"));
        assert!(!text_depends_on("depends on M10", "M1"));
        assert!(!text_depends_on("depends on M1_extra", "M1"));
        assert!(!text_depends_on("thereafter M1", "M1"));
        assert!(!text_depends_on("Run the writer before M1 finishes.", "M1"));
    }

    #[test]
    fn ordering_cues_are_whole_words() {
        assert!(objective_orders("Add the parser, then the writer."));
        assert!(!objective_orders("Add the parser and the writer."));
        assert!(!objective_orders("thereafter update the writer"));
    }
}
