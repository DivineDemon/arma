//! Durable team messages carried by a root task's journal stream.

use serde::{Deserialize, Serialize};

use std::collections::BTreeSet;

use crate::{
    AgentId, ArtifactRef, AttemptId, CorrelationId, LeaseId, ModelRoute, ProjectId,
    ReasoningEffort, RootTaskId, RouteQuote, StrategyNodeId, TeamContract, TeamHierarchy,
    TeamMandate, TeamPlan, TeamPlanError, UtcTimestamp, WorkUnitId,
};

/// The immutable parties and route of one assignment attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamAssignment {
    pub project_id: ProjectId,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub work_unit_id: WorkUnitId,
    pub manager: AgentId,
    pub worker: TeamWorker,
    pub route: ModelRoute,
    /// Effort from the admitted route quote. Absent on assignments recorded
    /// before this field existed; recovery may fill it from a persisted quote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<ReasoningEffort>,
}

/// Credential presented by the assignment holder through the coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamWorker {
    pub agent: AgentId,
    pub attempt: AttemptId,
    pub lease: LeaseId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamReassignmentReason {
    LeaseLost,
    FailedBeforeStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamResult {
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TeamWorkerUpdate {
    Acknowledged,
    /// The executor must commit this before performing any work.
    Started,
    Progress {
        summary: String,
        evidence: Vec<ArtifactRef>,
    },
    Result {
        outcome: TeamResult,
        evidence: Vec<ArtifactRef>,
    },
    Escalation {
        reason: String,
        evidence: Vec<ArtifactRef>,
    },
}

impl TeamWorkerUpdate {
    pub fn evidence(&self) -> &[ArtifactRef] {
        match self {
            Self::Progress { evidence, .. }
            | Self::Result { evidence, .. }
            | Self::Escalation { evidence, .. } => evidence,
            Self::Acknowledged | Self::Started => &[],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TeamMessageKind {
    Assigned {
        expires_at: UtcTimestamp,
    },
    Reassigned {
        expires_at: UtcTimestamp,
        replaces: AttemptId,
        reason: TeamReassignmentReason,
    },
    Worker {
        update: TeamWorkerUpdate,
        /// Retained for attribution. Has no effect on the active assignment.
        late: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamTaskMessage {
    pub assignment: TeamAssignment,
    pub message: TeamMessageKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeamAttemptPhase {
    Assigned,
    Acknowledged,
    Started,
    FailedBeforeStart,
    Finished(TeamResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamAssignmentStatus {
    pub assignment: TeamAssignment,
    pub correlation: CorrelationId,
    pub phase: TeamAttemptPhase,
    pub updated_at: UtcTimestamp,
}

/// One planned work unit inside a durable team run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamRunUnit {
    pub id: WorkUnitId,
    pub objective: String,
    pub owner: AgentId,
}

/// Validated organization recorded before dispatch. Restart reads this record
/// instead of trusting a live planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamRunRecord {
    pub plan: TeamPlan,
    pub max_members: u64,
    pub max_depth: u64,
    pub ceiling: TeamContract,
    pub units: Vec<TeamRunUnit>,
    /// Admitted model and effort quotes. Recovery uses one when an assignment
    /// was stored with only a model route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quotes: Vec<RouteQuote>,
}

impl TeamRunRecord {
    pub fn validate(&self) -> Result<TeamHierarchy<'_>, TeamPlanError> {
        let lead = self
            .plan
            .members
            .iter()
            .find(|member| member.manager.is_none())
            .ok_or(TeamPlanError::InvalidRoot)?;
        let mandate = TeamMandate {
            root_task_id: self.plan.root_task_id,
            node_id: self.plan.node_id,
            lead: lead.agent_id,
            max_members: self.max_members,
            max_depth: self.max_depth,
            contract: self.ceiling.clone(),
        };
        let hierarchy = self.plan.validate(&mandate)?;
        let mut seen = BTreeSet::new();
        for unit in &self.units {
            if unit.objective.trim().is_empty() || !seen.insert(unit.id) {
                return Err(TeamPlanError::WorkMismatch(unit.id));
            }
            if hierarchy.owner(unit.id) != Some(unit.owner) {
                return Err(TeamPlanError::WorkMismatch(unit.id));
            }
        }
        let planned: BTreeSet<_> = self
            .plan
            .members
            .iter()
            .flat_map(|member| member.work_units.iter().copied())
            .collect();
        if let Some(id) = planned
            .difference(&seen)
            .next()
            .or_else(|| seen.difference(&planned).next())
        {
            return Err(TeamPlanError::WorkMismatch(*id));
        }
        Ok(hierarchy)
    }
}
