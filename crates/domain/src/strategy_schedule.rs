//! Ready set for a validated [`StrategyPlan`].
//!
//! A node is ready when it is still pending, every dependency's required
//! outcome has been observed, and its resource claims do not conflict with a
//! node that is already running. The result is in author order (`nodes` order).
//! Two pending nodes may both be ready even when their claims conflict with
//! each other. A scheduler grants locks in that order and recomputes after
//! each start; this module does not reserve a lock for a node it has not
//! observed as running.
//!
//! Terminal observations release locks. [`NodeScheduleState::Cancelled`]
//! satisfies no [`PrerequisiteOutcome`], so dependents stay blocked.
//!
//! P14.03 owns leases, quotas, and worker pools. It should pass the task's
//! [`StrategyParentCaps`] into [`StrategyPlan::ready_set`] and treat
//! [`StrategyScheduleError::StartedBeforePrerequisite`] and
//! [`StrategyScheduleError::RunningResourceConflict`] as corrupt snapshots.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    LockMode, NodeDependency, PrerequisiteOutcome, ResourceRequirement, StrategyNode,
    StrategyNodeId, StrategyParentCaps, StrategyPlan, StrategyPlanError,
};

/// Observed state of a node that has left pending.
///
/// Pending is absence from a [`ScheduleSnapshot`], not a stored variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeScheduleState {
    /// Started and holding its resource claims.
    Running,
    Succeeded,
    Failed,
    /// Stopped without success or failure. Satisfies no required outcome.
    Cancelled,
}

impl fmt::Display for NodeScheduleState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        })
    }
}

impl PrerequisiteOutcome {
    /// Whether an observed node state meets this edge.
    pub fn is_satisfied_by(self, state: NodeScheduleState) -> bool {
        matches!(
            (self, state),
            (Self::Succeeded, NodeScheduleState::Succeeded)
                | (Self::Failed, NodeScheduleState::Failed)
                | (
                    Self::Terminal,
                    NodeScheduleState::Succeeded | NodeScheduleState::Failed
                )
        )
    }
}

/// One non-pending node. Each plan node appears at most once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeObservation {
    pub id: StrategyNodeId,
    pub state: NodeScheduleState,
}

/// Observations for nodes that have left the pending state.
///
/// Omitted nodes are pending. Order does not affect [`StrategyPlan::ready_set`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleSnapshot {
    pub nodes: Vec<NodeObservation>,
}

impl ScheduleSnapshot {
    pub fn empty() -> Self {
        Self { nodes: Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrategyScheduleError {
    #[error(transparent)]
    Plan(#[from] StrategyPlanError),
    #[error("schedule snapshot names unknown node {0}")]
    UnknownNode(StrategyNodeId),
    #[error("schedule snapshot repeats node {0}")]
    DuplicateObservation(StrategyNodeId),
    #[error("node {node} is {state} before prerequisite {prerequisite} reached {required}")]
    StartedBeforePrerequisite {
        node: StrategyNodeId,
        state: NodeScheduleState,
        prerequisite: StrategyNodeId,
        required: PrerequisiteOutcome,
    },
    #[error("running nodes {earlier} and {later} hold conflicting resource claims")]
    RunningResourceConflict {
        earlier: StrategyNodeId,
        later: StrategyNodeId,
    },
}

impl StrategyPlan {
    /// Nodes eligible to start, in author order.
    ///
    /// The plan is validated against `parent` first. A node already observed as
    /// running or terminal is omitted. A pending node is included only when
    /// every dependency's [`PrerequisiteOutcome`] is satisfied and its claims
    /// are compatible with every running node. An empty result means the plan
    /// is blocked or finished.
    ///
    /// Conflicting pending nodes can both appear. The earlier author wins only
    /// as the order in which a scheduler should try to grant locks.
    pub fn ready_set(
        &self,
        parent: &StrategyParentCaps,
        snapshot: &ScheduleSnapshot,
    ) -> Result<Vec<StrategyNodeId>, StrategyScheduleError> {
        self.validate(parent)?;
        let observed = index_observations(&self.nodes, snapshot)?;
        let running = running_claims(&self.nodes, &observed)?;
        reject_early_starts(&self.nodes, &observed)?;

        let mut ready = Vec::new();
        for node in &self.nodes {
            if observed.contains_key(&node.id) {
                continue;
            }
            if unmet_dependency(node, &observed).is_some() {
                continue;
            }
            if running
                .iter()
                .any(|claims| resource_claims_conflict(&node.resources, claims))
            {
                continue;
            }
            ready.push(node.id);
        }
        Ok(ready)
    }
}

/// Whether two claim lists cannot be held at the same time.
///
/// The same resource conflicts when either hold is exclusive. Distinct
/// resources never conflict. Shared holders of one resource are compatible.
pub fn resource_claims_conflict(
    left: &[ResourceRequirement],
    right: &[ResourceRequirement],
) -> bool {
    left.iter()
        .any(|left| right.iter().any(|right| requirements_conflict(left, right)))
}

fn requirements_conflict(left: &ResourceRequirement, right: &ResourceRequirement) -> bool {
    same_resource(left, right) && modes_conflict(left.mode(), right.mode())
}

fn same_resource(left: &ResourceRequirement, right: &ResourceRequirement) -> bool {
    match (left, right) {
        (ResourceRequirement::Workspace { .. }, ResourceRequirement::Workspace { .. }) => true,
        (
            ResourceRequirement::Named { key: left, .. },
            ResourceRequirement::Named { key: right, .. },
        ) => left == right,
        _ => false,
    }
}

fn modes_conflict(left: LockMode, right: LockMode) -> bool {
    left == LockMode::Exclusive || right == LockMode::Exclusive
}

fn index_observations(
    nodes: &[StrategyNode],
    snapshot: &ScheduleSnapshot,
) -> Result<HashMap<StrategyNodeId, NodeScheduleState>, StrategyScheduleError> {
    let mut known = HashSet::with_capacity(nodes.len());
    for node in nodes {
        known.insert(node.id);
    }
    let mut observed = HashMap::with_capacity(snapshot.nodes.len());
    for observation in &snapshot.nodes {
        if !known.contains(&observation.id) {
            return Err(StrategyScheduleError::UnknownNode(observation.id));
        }
        if observed.insert(observation.id, observation.state).is_some() {
            return Err(StrategyScheduleError::DuplicateObservation(observation.id));
        }
    }
    Ok(observed)
}

fn running_claims<'a>(
    nodes: &'a [StrategyNode],
    observed: &HashMap<StrategyNodeId, NodeScheduleState>,
) -> Result<Vec<&'a [ResourceRequirement]>, StrategyScheduleError> {
    let running: Vec<&StrategyNode> = nodes
        .iter()
        .filter(|node| observed.get(&node.id) == Some(&NodeScheduleState::Running))
        .collect();
    for (index, earlier) in running.iter().enumerate() {
        for later in running.iter().skip(index + 1) {
            if resource_claims_conflict(&earlier.resources, &later.resources) {
                return Err(StrategyScheduleError::RunningResourceConflict {
                    earlier: earlier.id,
                    later: later.id,
                });
            }
        }
    }
    Ok(running
        .into_iter()
        .map(|node| node.resources.as_slice())
        .collect())
}

fn reject_early_starts(
    nodes: &[StrategyNode],
    observed: &HashMap<StrategyNodeId, NodeScheduleState>,
) -> Result<(), StrategyScheduleError> {
    for node in nodes {
        let Some(&state) = observed.get(&node.id) else {
            continue;
        };
        if let Some(edge) = unmet_dependency(node, observed) {
            return Err(early_start(node.id, state, edge));
        }
    }
    Ok(())
}

fn unmet_dependency<'a>(
    node: &'a StrategyNode,
    observed: &HashMap<StrategyNodeId, NodeScheduleState>,
) -> Option<&'a NodeDependency> {
    node.dependencies
        .iter()
        .find(|edge| !edge_satisfied(edge, observed))
}

fn edge_satisfied(
    edge: &NodeDependency,
    observed: &HashMap<StrategyNodeId, NodeScheduleState>,
) -> bool {
    observed
        .get(&edge.prerequisite)
        .is_some_and(|state| edge.required_outcome.is_satisfied_by(*state))
}

fn early_start(
    node: StrategyNodeId,
    state: NodeScheduleState,
    edge: &NodeDependency,
) -> StrategyScheduleError {
    StrategyScheduleError::StartedBeforePrerequisite {
        node,
        state,
        prerequisite: edge.prerequisite,
        required: edge.required_outcome,
    }
}
