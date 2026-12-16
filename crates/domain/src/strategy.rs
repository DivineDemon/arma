//! Versioned execution graph for one root task.
//!
//! A [`StrategyPlan`] is a DAG of [`StrategyNode`]s. Each node names an
//! [`ExecutionStyle`]. Competitive execution is a [`SwarmMode`] of
//! [`ExecutionStyle::Swarm`], mapped to [`StrategyKind::CompetitiveExecution`].
//! It is not a seventh style. The style vocabulary is direct, loop, graph,
//! swarm, team, and council.
//!
//! [`StrategyKind`] wire names stay on the playbook side. This module maps
//! styles onto those names; it does not rename them.
//!
//! Dependencies are plan edges with an explicit [`PrerequisiteOutcome`].
//! Node order and per-node edge order are author order. Validation proves
//! the plan is a DAG whose sources are exactly [`StrategyPlan::entry_nodes`],
//! so every node is reachable from an entry. [`StrategyPlan::topological_order`]
//! is that DAG with author order as the tie-break. [`StrategyPlan::ready_set`]
//! decides which pending nodes may start.
//!
//! Swarm payloads live in [`crate::SwarmPlan`] (P15), not inside this graph.
//! Team payloads live in [`crate::TeamPlan`] (P16). Council intake lives in
//! [`crate::DecisionIntake`] (P17).
//! Strategy schema v1 leaves those out on purpose. New strategy-graph fields
//! belong in a later [`SchemaVersion`]. Unknown fields fail closed.
//!
//! Absent token, attempt, time, and spend ceilings are unknown. They are not
//! stored as zero and they cannot raise a known parent or task cap.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::num::{NonZeroU32, NonZeroU64};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterionId, Role, RoleBudget, RolePolicy, RootTaskId, SchemaVersion, SpendLimit,
    StrategyKind, StrategyNodeId,
};

const fn one_agent() -> NonZeroU32 {
    NonZeroU32::MIN
}

/// How a node runs. Wire names are the execution vocabulary, not [`StrategyKind`].
///
/// Competitive execution is [`SwarmMode::Competitive`] on [`Self::Swarm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStyle {
    /// One agent. [`StrategyKind::Solo`].
    Direct,
    /// Bounded plan/act/observe cycle. [`StrategyKind::IterativeLoop`].
    Loop,
    /// Dependency-graph execution. [`StrategyKind::DependencyGraph`].
    Graph,
    /// Multi-agent swarm. The mode selects collaborative or competitive execution.
    Swarm,
    /// Lead plus members. [`StrategyKind::HierarchicalTeam`].
    Team,
    /// Chair plus participants. [`StrategyKind::DecisionCouncil`].
    Council,
}

impl ExecutionStyle {
    /// Map a style onto the stable [`StrategyKind`] vocabulary.
    ///
    /// Returns [`None`] when swarm mode is missing or set on a non-swarm style.
    /// [`StrategyPlan::validate`] rejects those plans.
    pub fn strategy_kind(self, swarm_mode: Option<SwarmMode>) -> Option<StrategyKind> {
        match (self, swarm_mode) {
            (Self::Direct, None) => Some(StrategyKind::Solo),
            (Self::Loop, None) => Some(StrategyKind::IterativeLoop),
            (Self::Graph, None) => Some(StrategyKind::DependencyGraph),
            (Self::Team, None) => Some(StrategyKind::HierarchicalTeam),
            (Self::Council, None) => Some(StrategyKind::DecisionCouncil),
            (Self::Swarm, Some(SwarmMode::Collaborative)) => Some(StrategyKind::CollaborativeSwarm),
            (Self::Swarm, Some(SwarmMode::Competitive)) => Some(StrategyKind::CompetitiveExecution),
            (Self::Direct | Self::Loop | Self::Graph | Self::Team | Self::Council, Some(_)) => None,
            (Self::Swarm, None) => None,
        }
    }
}

impl fmt::Display for ExecutionStyle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Direct => "direct",
            Self::Loop => "loop",
            Self::Graph => "graph",
            Self::Swarm => "swarm",
            Self::Team => "team",
            Self::Council => "council",
        })
    }
}

/// Swarm subtype. Competitive execution stays here so the style list matches
/// the direct/loop/graph/swarm/team/council vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmMode {
    /// [`StrategyKind::CollaborativeSwarm`].
    Collaborative,
    /// [`StrategyKind::CompetitiveExecution`].
    Competitive,
}

/// Outcome a prerequisite must reach before the dependent node is eligible.
///
/// [`Self::is_satisfied_by`] is the scheduling rule. Running and cancelled
/// observations satisfy none of these outcomes. [`Self::Terminal`] accepts
/// success or failure and does not accept cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrerequisiteOutcome {
    Succeeded,
    Failed,
    /// Succeeded or failed. Cancellation does not qualify.
    Terminal,
}

impl fmt::Display for PrerequisiteOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Terminal => "terminal",
        })
    }
}

/// Why a node or plan stops. Engines interpret these later; v1 only names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopCondition {
    Success,
    Stagnation,
    BudgetExhausted,
    Escalation,
    Cancel,
}

impl fmt::Display for StopCondition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Success => "success",
            Self::Stagnation => "stagnation",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Escalation => "escalation",
            Self::Cancel => "cancel",
        })
    }
}

/// Ceiling compared by [`StrategyPlan::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDimension {
    Tokens,
    Attempts,
    TimeMs,
    SpendPicoUsd,
}

impl fmt::Display for BudgetDimension {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tokens => "token",
            Self::Attempts => "attempt",
            Self::TimeMs => "time",
            Self::SpendPicoUsd => "spend",
        })
    }
}

/// Evidence a node must produce. The criterion is a link, not a new formulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequirement {
    /// Stable obligation key within the node. Non-empty.
    pub key: String,
    /// What the obligation must show. Non-empty.
    pub description: String,
    /// Criterion this evidence discharges. It must be listed on the node.
    pub criterion_id: AcceptanceCriterionId,
}

/// One prerequisite edge. A node lists each prerequisite at most once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeDependency {
    pub prerequisite: StrategyNodeId,
    pub required_outcome: PrerequisiteOutcome,
}

/// How a node holds a resource while it is running.
///
/// There is no default mode. Callers name shared or exclusive explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockMode {
    /// Compatible with other shared holders of the same resource.
    Shared,
    /// Incompatible with every other holder of the same resource.
    Exclusive,
}

/// Identity of a lock. Named keys match exactly, including case.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResourceId {
    Workspace,
    Named(String),
}

impl fmt::Display for ResourceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Workspace => formatter.write_str("workspace"),
            Self::Named(key) => write!(formatter, "named:{key}"),
        }
    }
}

/// What a node must hold from the moment it starts until it is terminal.
///
/// Unknown kinds and fields fail closed. The mode is always present; an omitted
/// mode is not treated as shared or exclusive.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourceRequirement {
    /// The single workspace lock.
    Workspace { mode: LockMode },
    /// A caller-defined resource key. Empty keys are rejected by validation.
    Named { key: String, mode: LockMode },
}

impl ResourceRequirement {
    /// Shared or exclusive hold. Every requirement names one.
    pub fn mode(&self) -> LockMode {
        match self {
            Self::Workspace { mode } | Self::Named { mode, .. } => *mode,
        }
    }

    /// Lock identity, ignoring mode. Duplicate identities on one node are rejected.
    pub fn resource_id(&self) -> ResourceId {
        match self {
            Self::Workspace { .. } => ResourceId::Workspace,
            Self::Named { key, .. } => ResourceId::Named(key.clone()),
        }
    }
}

/// Role policy plus how many agents fill it.
///
/// Duplicate role kinds on one node are rejected. Competitive execution uses
/// `agents` on [`Role::Executor`] rather than a second executor policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRole {
    pub policy: RolePolicy,
    /// Agents filling this role. Omitted means one. This is a count, not an unknown quantity.
    #[serde(default = "one_agent")]
    pub agents: NonZeroU32,
}

/// Token, attempt, time, and spend ceilings for a plan or a node.
///
/// Absent count ceilings are unknown, not zero. [`RoleBudget::Inherit`] spend
/// adopts the parent ceiling and cannot raise a task [`SpendLimit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyBudget {
    #[serde(default)]
    pub token_ceiling: Option<NonZeroU64>,
    #[serde(default)]
    pub attempt_ceiling: Option<NonZeroU64>,
    /// Wall-clock budget in milliseconds.
    #[serde(default)]
    pub time_ms_ceiling: Option<NonZeroU64>,
    #[serde(default)]
    pub spend: RoleBudget,
}

/// One vertex in a [`StrategyPlan`].
///
/// A node may have any in-degree and out-degree. Resource claims do not change
/// that shape; they say which locks the node holds while it runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyNode {
    pub id: StrategyNodeId,
    pub style: ExecutionStyle,
    /// Required for [`ExecutionStyle::Swarm`] and forbidden otherwise.
    pub swarm_mode: Option<SwarmMode>,
    pub roles: Vec<NodeRole>,
    /// Prerequisites, in author order. Empty means the node is a source.
    pub dependencies: Vec<NodeDependency>,
    /// Acceptance criteria this node must satisfy. Schema v1 requires at least one.
    pub acceptance: Vec<AcceptanceCriterionId>,
    pub budget: StrategyBudget,
    /// Evidence obligations. Schema v1 requires at least one, each tied to `acceptance`.
    pub evidence: Vec<EvidenceRequirement>,
    /// Stops this node honors. Must include success and be a subset of the plan stops.
    pub stop_conditions: Vec<StopCondition>,
    /// Locks held while the node is running. Empty means the node needs no lock.
    /// Omitted on the wire means empty: an absent claim list, not a zero count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<ResourceRequirement>,
}

impl StrategyNode {
    /// [`StrategyKind`] for this node once style and swarm mode agree.
    pub fn strategy_kind(&self) -> Option<StrategyKind> {
        self.style.strategy_kind(self.swarm_mode)
    }
}

/// Versioned DAG of strategy nodes for one root task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyPlan {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    /// Source nodes. Exactly the nodes whose dependency lists are empty.
    pub entry_nodes: Vec<StrategyNodeId>,
    /// Author order. This is the stable tie-break for later scheduling.
    pub nodes: Vec<StrategyNode>,
    pub budget: StrategyBudget,
    /// Stops the plan honors. Every node stop must be in this list.
    pub stop_conditions: Vec<StopCondition>,
}

/// Known parent or task ceilings supplied to [`StrategyPlan::validate`].
///
/// Absent fields are unknown and are not treated as zero. `spend` is the task
/// [`SpendLimit`] when the caller has one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StrategyParentCaps {
    pub spend: Option<SpendLimit>,
    pub token_ceiling: Option<NonZeroU64>,
    pub attempt_ceiling: Option<NonZeroU64>,
    pub time_ms_ceiling: Option<NonZeroU64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrategyPlanError {
    #[error("unsupported strategy schema version {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("strategy plan has no nodes")]
    EmptyNodes,
    #[error("strategy plan has no entry nodes")]
    EmptyEntryNodes,
    #[error("duplicate strategy node {0}")]
    DuplicateNode(StrategyNodeId),
    #[error("duplicate entry node {0}")]
    DuplicateEntry(StrategyNodeId),
    #[error("entry node {0} is not in the plan")]
    UnknownEntry(StrategyNodeId),
    #[error("entry node {0} has a prerequisite")]
    EntryHasDependency(StrategyNodeId),
    #[error("node {0} has no prerequisites and is not an entry")]
    UnlistedRoot(StrategyNodeId),
    #[error("node {node} depends on unknown node {prerequisite}")]
    UnknownPrerequisite {
        node: StrategyNodeId,
        prerequisite: StrategyNodeId,
    },
    #[error("node {node} repeats prerequisite {prerequisite}")]
    DuplicateDependency {
        node: StrategyNodeId,
        prerequisite: StrategyNodeId,
    },
    #[error("node {0} names an empty resource key")]
    EmptyResourceKey(StrategyNodeId),
    #[error("node {node} repeats resource {resource}")]
    DuplicateResource {
        node: StrategyNodeId,
        resource: ResourceId,
    },
    #[error("strategy dependencies contain a cycle")]
    DependencyCycle,
    #[error("node {node} style {style} requires at least one acceptance criterion")]
    MissingAcceptance {
        node: StrategyNodeId,
        style: ExecutionStyle,
    },
    #[error("node {node} lists acceptance criterion {criterion} more than once")]
    DuplicateAcceptance {
        node: StrategyNodeId,
        criterion: AcceptanceCriterionId,
    },
    #[error("node {node} style {style} requires at least one evidence obligation")]
    MissingEvidence {
        node: StrategyNodeId,
        style: ExecutionStyle,
    },
    #[error("node {0} has an empty evidence key")]
    EmptyEvidenceKey(StrategyNodeId),
    #[error("node {0} has an empty evidence description")]
    EmptyEvidenceDescription(StrategyNodeId),
    #[error("node {node} repeats evidence key {key}")]
    DuplicateEvidenceKey { node: StrategyNodeId, key: String },
    #[error("node {node} evidence cites criterion {criterion}, which the node does not accept")]
    EvidenceCriterionMismatch {
        node: StrategyNodeId,
        criterion: AcceptanceCriterionId,
    },
    #[error("plan lists no stop conditions")]
    EmptyPlanStops,
    #[error("plan lists stop {0} more than once")]
    DuplicatePlanStop(StopCondition),
    #[error("plan stop conditions omit success")]
    PlanMissingSuccess,
    #[error("node {0} lists no stop conditions")]
    EmptyNodeStops(StrategyNodeId),
    #[error("node {node} lists stop {stop} more than once")]
    DuplicateNodeStop {
        node: StrategyNodeId,
        stop: StopCondition,
    },
    #[error("node {0} stop conditions omit success")]
    NodeMissingSuccess(StrategyNodeId),
    #[error("node {node} stop {stop} is not a plan stop")]
    NodeStopNotInPlan {
        node: StrategyNodeId,
        stop: StopCondition,
    },
    #[error("loop node {0} must stop on stagnation")]
    LoopMissingStagnation(StrategyNodeId),
    #[error("node {0} assigns no roles")]
    EmptyRoles(StrategyNodeId),
    #[error("node {node} assigns role {role:?} more than once")]
    DuplicateRole { node: StrategyNodeId, role: Role },
    #[error("node {0} agent count overflowed")]
    AgentCountOverflow(StrategyNodeId),
    #[error("swarm node {0} omits swarm mode")]
    SwarmModeRequired(StrategyNodeId),
    #[error("node {0} sets swarm mode but is not a swarm")]
    SwarmModeForbidden(StrategyNodeId),
    #[error("direct node {node} assigns {agents} agents; direct execution is a single agent")]
    DirectRequiresSingleAgent { node: StrategyNodeId, agents: u32 },
    #[error("council node {0} has no council chair")]
    CouncilMissingChair(StrategyNodeId),
    #[error("council node {0} has no participant besides the chair")]
    CouncilMissingParticipant(StrategyNodeId),
    #[error("team node {0} has no lead")]
    TeamMissingLead(StrategyNodeId),
    #[error("team node {0} has no member besides the lead")]
    TeamMissingMember(StrategyNodeId),
    #[error("collaborative swarm node {node} assigns {agents} agents; at least two are required")]
    CollaborativeTooSmall { node: StrategyNodeId, agents: u32 },
    #[error("competitive swarm node {0} needs at least two executor agents")]
    CompetitiveNeedsExecutors(StrategyNodeId),
    #[error("plan {dimension} ceiling {requested} exceeds parent ceiling {ceiling}")]
    PlanBudgetOverParent {
        dimension: BudgetDimension,
        requested: u64,
        ceiling: u64,
    },
    #[error("node {node} {dimension} ceiling {requested} exceeds parent ceiling {ceiling}")]
    NodeBudgetOverParent {
        node: StrategyNodeId,
        dimension: BudgetDimension,
        requested: u64,
        ceiling: u64,
    },
    #[error(
        "node {node} role {role:?} authorizes {requested} pico-USD, above the node ceiling of {ceiling}"
    )]
    RoleSpendOverNode {
        node: StrategyNodeId,
        role: Role,
        requested: u64,
        ceiling: u64,
    },
}

impl StrategyPlan {
    /// Reject a plan that cannot be executed as a versioned DAG.
    ///
    /// On success the plan is schema v1, entry nodes are exactly the sources,
    /// and every node is reachable from an entry. Present ceilings must be
    /// less than or equal to the known parent ceiling. Absent ceilings stay
    /// unknown. They are not treated as zero and they do not raise a parent cap.
    ///
    /// `parent.spend`, when set, is the task [`SpendLimit`]. Only its task
    /// pico-USD ceiling is applied. Day and month account windows stay on the
    /// spend limit. Each role ceiling must fit its node; this check does not
    /// sum role ceilings into a shared reservation.
    pub fn validate(&self, parent: &StrategyParentCaps) -> Result<(), StrategyPlanError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(StrategyPlanError::UnsupportedSchema(self.schema_version));
        }
        if self.nodes.is_empty() {
            return Err(StrategyPlanError::EmptyNodes);
        }
        if self.entry_nodes.is_empty() {
            return Err(StrategyPlanError::EmptyEntryNodes);
        }

        let plan_stops = validate_plan_stops(&self.stop_conditions)?;
        let mut ids = HashSet::new();
        for node in &self.nodes {
            if !ids.insert(node.id) {
                return Err(StrategyPlanError::DuplicateNode(node.id));
            }
        }
        for node in &self.nodes {
            validate_node(node, &plan_stops)?;
        }
        validate_graph(&self.entry_nodes, &self.nodes, &ids)?;
        validate_budgets(self, parent)
    }

    /// Author-stable topological order of the dependency graph.
    ///
    /// Prerequisites appear before the nodes that list them. When several nodes
    /// have no remaining prerequisites, the earlier one in [`Self::nodes`] is
    /// next. This is the acyclicity check [`Self::validate`] uses. Budget, role,
    /// entry-list, and resource rules stay on [`Self::validate`].
    pub fn topological_order(&self) -> Result<Vec<StrategyNodeId>, StrategyPlanError> {
        dependency_order(&self.nodes)
    }
}

fn validate_plan_stops(
    stops: &[StopCondition],
) -> Result<HashSet<StopCondition>, StrategyPlanError> {
    if stops.is_empty() {
        return Err(StrategyPlanError::EmptyPlanStops);
    }
    let mut seen = HashSet::new();
    for stop in stops {
        if !seen.insert(*stop) {
            return Err(StrategyPlanError::DuplicatePlanStop(*stop));
        }
    }
    if !seen.contains(&StopCondition::Success) {
        return Err(StrategyPlanError::PlanMissingSuccess);
    }
    Ok(seen)
}

fn validate_node(
    node: &StrategyNode,
    plan_stops: &HashSet<StopCondition>,
) -> Result<(), StrategyPlanError> {
    validate_roles(node)?;
    validate_acceptance(node)?;
    validate_evidence(node)?;
    validate_node_stops(node, plan_stops)?;
    validate_resources(node)
}

fn validate_resources(node: &StrategyNode) -> Result<(), StrategyPlanError> {
    let mut seen = HashSet::new();
    for requirement in &node.resources {
        let resource = requirement.resource_id();
        if let ResourceId::Named(key) = &resource
            && key.is_empty()
        {
            return Err(StrategyPlanError::EmptyResourceKey(node.id));
        }
        if seen.contains(&resource) {
            return Err(StrategyPlanError::DuplicateResource {
                node: node.id,
                resource,
            });
        }
        seen.insert(resource);
    }
    Ok(())
}

fn validate_roles(node: &StrategyNode) -> Result<(), StrategyPlanError> {
    if node.roles.is_empty() {
        return Err(StrategyPlanError::EmptyRoles(node.id));
    }

    let mut seen_roles = HashSet::new();
    let mut total_agents = 0u32;
    for assignment in &node.roles {
        if !seen_roles.insert(assignment.policy.role) {
            return Err(StrategyPlanError::DuplicateRole {
                node: node.id,
                role: assignment.policy.role,
            });
        }
        total_agents = total_agents
            .checked_add(assignment.agents.get())
            .ok_or(StrategyPlanError::AgentCountOverflow(node.id))?;
    }

    match (node.style, node.swarm_mode) {
        (ExecutionStyle::Swarm, None) => Err(StrategyPlanError::SwarmModeRequired(node.id)),
        (
            ExecutionStyle::Direct
            | ExecutionStyle::Loop
            | ExecutionStyle::Graph
            | ExecutionStyle::Team
            | ExecutionStyle::Council,
            Some(_),
        ) => Err(StrategyPlanError::SwarmModeForbidden(node.id)),
        (ExecutionStyle::Direct, None) => {
            if node.roles.len() != 1 || total_agents != 1 {
                return Err(StrategyPlanError::DirectRequiresSingleAgent {
                    node: node.id,
                    agents: total_agents,
                });
            }
            Ok(())
        }
        (ExecutionStyle::Council, None) => {
            if !seen_roles.contains(&Role::CouncilChair) {
                return Err(StrategyPlanError::CouncilMissingChair(node.id));
            }
            if seen_roles.len() < 2 {
                return Err(StrategyPlanError::CouncilMissingParticipant(node.id));
            }
            Ok(())
        }
        (ExecutionStyle::Team, None) => {
            if !seen_roles.contains(&Role::Lead) {
                return Err(StrategyPlanError::TeamMissingLead(node.id));
            }
            if seen_roles.len() < 2 {
                return Err(StrategyPlanError::TeamMissingMember(node.id));
            }
            Ok(())
        }
        (ExecutionStyle::Swarm, Some(SwarmMode::Collaborative)) => {
            if total_agents < 2 {
                return Err(StrategyPlanError::CollaborativeTooSmall {
                    node: node.id,
                    agents: total_agents,
                });
            }
            Ok(())
        }
        (ExecutionStyle::Swarm, Some(SwarmMode::Competitive)) => {
            if agent_count(node, Role::Executor)? < 2 {
                return Err(StrategyPlanError::CompetitiveNeedsExecutors(node.id));
            }
            Ok(())
        }
        (ExecutionStyle::Loop | ExecutionStyle::Graph, None) => Ok(()),
    }
}

fn agent_count(node: &StrategyNode, role: Role) -> Result<u32, StrategyPlanError> {
    let mut total = 0u32;
    for assignment in &node.roles {
        if assignment.policy.role == role {
            total = total
                .checked_add(assignment.agents.get())
                .ok_or(StrategyPlanError::AgentCountOverflow(node.id))?;
        }
    }
    Ok(total)
}

fn validate_acceptance(node: &StrategyNode) -> Result<(), StrategyPlanError> {
    if node.acceptance.is_empty() {
        return Err(StrategyPlanError::MissingAcceptance {
            node: node.id,
            style: node.style,
        });
    }
    let mut seen = HashSet::new();
    for criterion in &node.acceptance {
        if !seen.insert(*criterion) {
            return Err(StrategyPlanError::DuplicateAcceptance {
                node: node.id,
                criterion: *criterion,
            });
        }
    }
    Ok(())
}

fn validate_evidence(node: &StrategyNode) -> Result<(), StrategyPlanError> {
    if node.evidence.is_empty() {
        return Err(StrategyPlanError::MissingEvidence {
            node: node.id,
            style: node.style,
        });
    }
    let accepted: HashSet<_> = node.acceptance.iter().copied().collect();
    let mut keys = HashSet::new();
    for obligation in &node.evidence {
        if obligation.key.is_empty() {
            return Err(StrategyPlanError::EmptyEvidenceKey(node.id));
        }
        if obligation.description.is_empty() {
            return Err(StrategyPlanError::EmptyEvidenceDescription(node.id));
        }
        if !keys.insert(obligation.key.as_str()) {
            return Err(StrategyPlanError::DuplicateEvidenceKey {
                node: node.id,
                key: obligation.key.clone(),
            });
        }
        if !accepted.contains(&obligation.criterion_id) {
            return Err(StrategyPlanError::EvidenceCriterionMismatch {
                node: node.id,
                criterion: obligation.criterion_id,
            });
        }
    }
    Ok(())
}

fn validate_node_stops(
    node: &StrategyNode,
    plan_stops: &HashSet<StopCondition>,
) -> Result<(), StrategyPlanError> {
    if node.stop_conditions.is_empty() {
        return Err(StrategyPlanError::EmptyNodeStops(node.id));
    }
    let mut seen = HashSet::new();
    for stop in &node.stop_conditions {
        if !seen.insert(*stop) {
            return Err(StrategyPlanError::DuplicateNodeStop {
                node: node.id,
                stop: *stop,
            });
        }
    }
    if !seen.contains(&StopCondition::Success) {
        return Err(StrategyPlanError::NodeMissingSuccess(node.id));
    }
    for stop in &node.stop_conditions {
        if !plan_stops.contains(stop) {
            return Err(StrategyPlanError::NodeStopNotInPlan {
                node: node.id,
                stop: *stop,
            });
        }
    }
    if node.style == ExecutionStyle::Loop && !seen.contains(&StopCondition::Stagnation) {
        return Err(StrategyPlanError::LoopMissingStagnation(node.id));
    }
    Ok(())
}

fn validate_graph(
    entry_nodes: &[StrategyNodeId],
    nodes: &[StrategyNode],
    ids: &HashSet<StrategyNodeId>,
) -> Result<(), StrategyPlanError> {
    let mut entries = HashSet::new();
    for id in entry_nodes {
        if !ids.contains(id) {
            return Err(StrategyPlanError::UnknownEntry(*id));
        }
        if !entries.insert(*id) {
            return Err(StrategyPlanError::DuplicateEntry(*id));
        }
    }

    for node in nodes {
        let is_source = node.dependencies.is_empty();
        let is_entry = entries.contains(&node.id);
        if is_entry && !is_source {
            return Err(StrategyPlanError::EntryHasDependency(node.id));
        }
        if is_source && !is_entry {
            return Err(StrategyPlanError::UnlistedRoot(node.id));
        }
    }

    dependency_order(nodes).map(|_| ())
}

/// Kahn's algorithm. Ready nodes are popped in author order, so the order is
/// stable and does not depend on hash iteration.
fn dependency_order(nodes: &[StrategyNode]) -> Result<Vec<StrategyNodeId>, StrategyPlanError> {
    if nodes.is_empty() {
        return Err(StrategyPlanError::EmptyNodes);
    }

    let mut position = HashMap::with_capacity(nodes.len());
    for (index, node) in nodes.iter().enumerate() {
        if position.insert(node.id, index).is_some() {
            return Err(StrategyPlanError::DuplicateNode(node.id));
        }
    }

    let mut indegree = vec![0usize; nodes.len()];
    let mut dependents = vec![Vec::<usize>::new(); nodes.len()];
    for (index, node) in nodes.iter().enumerate() {
        let mut seen = HashSet::new();
        for edge in &node.dependencies {
            let Some(&prerequisite) = position.get(&edge.prerequisite) else {
                return Err(StrategyPlanError::UnknownPrerequisite {
                    node: node.id,
                    prerequisite: edge.prerequisite,
                });
            };
            if !seen.insert(edge.prerequisite) {
                return Err(StrategyPlanError::DuplicateDependency {
                    node: node.id,
                    prerequisite: edge.prerequisite,
                });
            }
            indegree[index] += 1;
            dependents[prerequisite].push(index);
        }
    }

    let mut ready = BTreeSet::new();
    for (index, degree) in indegree.iter().enumerate() {
        if *degree == 0 {
            ready.insert(index);
        }
    }

    let mut order = Vec::with_capacity(nodes.len());
    while let Some(index) = ready.pop_first() {
        order.push(nodes[index].id);
        for child in &dependents[index] {
            indegree[*child] -= 1;
            if indegree[*child] == 0 {
                ready.insert(*child);
            }
        }
    }
    if order.len() != nodes.len() {
        return Err(StrategyPlanError::DependencyCycle);
    }
    Ok(order)
}

fn validate_budgets(
    plan: &StrategyPlan,
    parent: &StrategyParentCaps,
) -> Result<(), StrategyPlanError> {
    let tokens = tighten_count(
        plan.budget.token_ceiling,
        parent.token_ceiling.map(NonZeroU64::get),
        |requested, ceiling| StrategyPlanError::PlanBudgetOverParent {
            dimension: BudgetDimension::Tokens,
            requested,
            ceiling,
        },
    )?;
    let attempts = tighten_count(
        plan.budget.attempt_ceiling,
        parent.attempt_ceiling.map(NonZeroU64::get),
        |requested, ceiling| StrategyPlanError::PlanBudgetOverParent {
            dimension: BudgetDimension::Attempts,
            requested,
            ceiling,
        },
    )?;
    let time_ms = tighten_count(
        plan.budget.time_ms_ceiling,
        parent.time_ms_ceiling.map(NonZeroU64::get),
        |requested, ceiling| StrategyPlanError::PlanBudgetOverParent {
            dimension: BudgetDimension::TimeMs,
            requested,
            ceiling,
        },
    )?;
    let spend = tighten_spend(
        plan.budget.spend,
        parent.spend.map(task_spend_ceiling),
        |requested, ceiling| StrategyPlanError::PlanBudgetOverParent {
            dimension: BudgetDimension::SpendPicoUsd,
            requested,
            ceiling,
        },
    )?;

    for node in &plan.nodes {
        tighten_count(node.budget.token_ceiling, tokens, |requested, ceiling| {
            StrategyPlanError::NodeBudgetOverParent {
                node: node.id,
                dimension: BudgetDimension::Tokens,
                requested,
                ceiling,
            }
        })?;
        tighten_count(
            node.budget.attempt_ceiling,
            attempts,
            |requested, ceiling| StrategyPlanError::NodeBudgetOverParent {
                node: node.id,
                dimension: BudgetDimension::Attempts,
                requested,
                ceiling,
            },
        )?;
        tighten_count(
            node.budget.time_ms_ceiling,
            time_ms,
            |requested, ceiling| StrategyPlanError::NodeBudgetOverParent {
                node: node.id,
                dimension: BudgetDimension::TimeMs,
                requested,
                ceiling,
            },
        )?;
        let node_spend = tighten_spend(node.budget.spend, spend, |requested, ceiling| {
            StrategyPlanError::NodeBudgetOverParent {
                node: node.id,
                dimension: BudgetDimension::SpendPicoUsd,
                requested,
                ceiling,
            }
        })?;
        for assignment in &node.roles {
            tighten_spend(
                assignment.policy.budget,
                node_spend,
                |requested, ceiling| StrategyPlanError::RoleSpendOverNode {
                    node: node.id,
                    role: assignment.policy.role,
                    requested,
                    ceiling,
                },
            )?;
        }
    }
    Ok(())
}

fn task_spend_ceiling(spend: SpendLimit) -> u64 {
    match spend {
        SpendLimit::FreeOnly => 0,
        SpendLimit::Capped { task_pico_usd, .. } => task_pico_usd.get(),
    }
}

fn tighten_count(
    local: Option<NonZeroU64>,
    parent: Option<u64>,
    over: impl FnOnce(u64, u64) -> StrategyPlanError,
) -> Result<Option<u64>, StrategyPlanError> {
    match local.map(NonZeroU64::get) {
        None => Ok(parent),
        Some(requested) => match parent {
            Some(ceiling) if requested > ceiling => Err(over(requested, ceiling)),
            _ => Ok(Some(requested)),
        },
    }
}

fn tighten_spend(
    local: RoleBudget,
    parent: Option<u64>,
    over: impl FnOnce(u64, u64) -> StrategyPlanError,
) -> Result<Option<u64>, StrategyPlanError> {
    match local {
        RoleBudget::Inherit {} => Ok(parent),
        RoleBudget::Capped { pico_usd } => {
            let requested = pico_usd.get();
            if let Some(ceiling) = parent
                && requested > ceiling
            {
                return Err(over(requested, ceiling));
            }
            Ok(Some(requested))
        }
    }
}
