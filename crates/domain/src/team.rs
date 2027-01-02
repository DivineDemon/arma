//! A team plan refines one hierarchical strategy node. The planner proposes
//! the reporting tree and allocations. Its caller supplies the trusted mandate.
//! The resulting allocations are ceilings for later dispatch reservations.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterionId, AgentId, BudgetDimension, Role, RootTaskId, SchemaVersion,
    StrategyNodeId, WorkUnitId, candidate::normalize_path,
};

/// Total resources for a subtree. Siblings share consumable resources and
/// may run concurrently within the same elapsed-time ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamBudget {
    pub tokens: u64,
    pub spend_pico_usd: u64,
    pub attempts: u64,
    pub time_ms: u64,
}

impl TeamBudget {
    pub const fn token_spend(self) -> crate::TokenSpend {
        crate::TokenSpend {
            tokens: self.tokens,
            spend_pico_usd: crate::PicoUsd::new(self.spend_pico_usd),
        }
    }

    /// Debit consumable resources and check the elapsed-time ceiling.
    pub fn remaining_after(self, child: Self) -> Result<Self, BudgetDimension> {
        if child.time_ms > self.time_ms {
            return Err(BudgetDimension::TimeMs);
        }
        Ok(Self {
            tokens: self
                .tokens
                .checked_sub(child.tokens)
                .ok_or(BudgetDimension::Tokens)?,
            spend_pico_usd: self
                .spend_pico_usd
                .checked_sub(child.spend_pico_usd)
                .ok_or(BudgetDimension::SpendPicoUsd)?,
            attempts: self
                .attempts
                .checked_sub(child.attempts)
                .ok_or(BudgetDimension::Attempts)?,
            time_ms: self.time_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamContract {
    /// Workspace-relative file or directory keys. Empty grants no edit scope.
    pub edit_scope: BTreeSet<String>,
    /// Obligations carried through every handoff, including ancestor criteria
    /// that will be verified on the integrated result.
    pub acceptance: BTreeSet<AcceptanceCriterionId>,
    pub budget: TeamBudget,
}

impl TeamContract {
    /// Whether this contract covers a canonical workspace-relative edit key.
    pub fn allows_edit(&self, path: &str) -> bool {
        normalize_path(path).is_ok() && self.covers_path(path)
    }

    fn covers_path(&self, path: &str) -> bool {
        std::iter::successors(Some(path), |key| {
            key.rsplit_once('/').map(|(directory, _)| directory)
        })
        .any(|key| self.edit_scope.contains(key))
    }

    fn validate(&self) -> Result<(), TeamPlanError> {
        if self.acceptance.is_empty() {
            return Err(TeamPlanError::MissingAcceptance);
        }
        for path in &self.edit_scope {
            normalize_path(path).map_err(|_| TeamPlanError::InvalidPath(path.clone()))?;
        }
        Ok(())
    }

    fn check_scope_and_acceptance(
        &self,
        parent: &Self,
        agent: AgentId,
    ) -> Result<(), TeamPlanError> {
        for path in &self.edit_scope {
            if !parent.covers_path(path) {
                return Err(TeamPlanError::ScopeExpansion {
                    agent,
                    path: path.clone(),
                });
            }
        }
        if let Some(criterion) = parent.acceptance.difference(&self.acceptance).next() {
            return Err(TeamPlanError::DroppedCriterion {
                agent,
                criterion: *criterion,
            });
        }
        Ok(())
    }
}

/// Trusted limits from the caller, independent of the proposed plan. Depth
/// counts reporting edges from the appointed lead (depth zero).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamMandate {
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub lead: AgentId,
    pub max_members: u64,
    pub max_depth: u64,
    pub contract: TeamContract,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamMember {
    pub agent_id: AgentId,
    /// Only the appointed lead has no manager. Only leads may have reports.
    pub manager: Option<AgentId>,
    pub role: Role,
    pub contract: TeamContract,
    /// Directly accountable work. Managers supervise all descendant work.
    pub work_units: Vec<WorkUnitId>,
}

impl TeamMember {
    fn allocate_from(
        &self,
        parent: &TeamContract,
        remaining: TeamBudget,
    ) -> Result<TeamBudget, TeamPlanError> {
        self.contract
            .check_scope_and_acceptance(parent, self.agent_id)?;
        remaining
            .remaining_after(self.contract.budget)
            .map_err(|dimension| TeamPlanError::OverBudget {
                agent: self.agent_id,
                dimension,
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamPlan {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub members: Vec<TeamMember>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TeamPlanError {
    #[error("unsupported team schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("team plan belongs to a different root task or strategy node")]
    MandateMismatch,
    #[error("team needs a lead and at least one report within the member limit")]
    MemberCount,
    #[error("agent {0} is listed more than once")]
    DuplicateMember(AgentId),
    #[error("the appointed lead must be the sole root and have the lead role")]
    InvalidRoot,
    #[error("manager {0} is absent")]
    UnknownManager(AgentId),
    #[error("only a lead may supervise reports, but {0} has reports")]
    CannotDelegate(AgentId),
    #[error("team reporting lines contain a cycle")]
    Cycle,
    #[error("agent {0} exceeds the delegation depth limit")]
    DepthExceeded(AgentId),
    #[error("work unit {0} is assigned more than once")]
    DuplicateWork(WorkUnitId),
    #[error("recorded work unit {0} does not match the team plan")]
    WorkMismatch(WorkUnitId),
    #[error("team contract is missing acceptance criteria")]
    MissingAcceptance,
    #[error("invalid workspace-relative scope {0:?}")]
    InvalidPath(String),
    #[error("agent {agent} expands edit scope to {path:?}")]
    ScopeExpansion { agent: AgentId, path: String },
    #[error("agent {agent} drops inherited criterion {criterion}")]
    DroppedCriterion {
        agent: AgentId,
        criterion: AcceptanceCriterionId,
    },
    #[error("delegation to {agent} exceeds the remaining {dimension} budget")]
    OverBudget {
        agent: AgentId,
        dimension: BudgetDimension,
    },
}

/// A validated plan view. Each lead can assign work to its direct reports
/// within their contracts. Its own work uses the budget left after delegation.
#[derive(Debug)]
pub struct TeamHierarchy<'a> {
    members: BTreeMap<AgentId, &'a TeamMember>,
    owners: BTreeMap<WorkUnitId, AgentId>,
    retained: BTreeMap<AgentId, TeamBudget>,
    root_task_id: RootTaskId,
    node_id: StrategyNodeId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamEscalation {
    Manager(AgentId),
    TaskAuthority(RootTaskId),
}

impl<'a> TeamHierarchy<'a> {
    pub fn scope(&self) -> (RootTaskId, StrategyNodeId) {
        (self.root_task_id, self.node_id)
    }

    pub fn member(&self, agent: AgentId) -> Option<&'a TeamMember> {
        self.members.get(&agent).copied()
    }

    pub fn owner(&self, unit: WorkUnitId) -> Option<AgentId> {
        self.owners.get(&unit).copied()
    }

    /// Whether this lead may issue the planned assignment to this direct report.
    pub fn can_assign(&self, lead: AgentId, unit: WorkUnitId, assignee: AgentId) -> bool {
        self.owner(unit) == Some(assignee)
            && self.member(assignee).and_then(|member| member.manager) == Some(lead)
    }

    pub fn retained_budget(&self, agent: AgentId) -> Option<TeamBudget> {
        self.retained.get(&agent).copied()
    }

    /// Route a blocker or request for more authority up one reporting edge.
    pub fn escalation_target(&self, agent: AgentId) -> Option<TeamEscalation> {
        Some(match self.member(agent)?.manager {
            Some(manager) => TeamEscalation::Manager(manager),
            None => TeamEscalation::TaskAuthority(self.root_task_id),
        })
    }
}

impl TeamPlan {
    pub fn validate(&self, mandate: &TeamMandate) -> Result<TeamHierarchy<'_>, TeamPlanError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(TeamPlanError::UnsupportedSchema(self.schema_version));
        }
        if (self.root_task_id, self.node_id) != (mandate.root_task_id, mandate.node_id) {
            return Err(TeamPlanError::MandateMismatch);
        }
        let member_count = u64::try_from(self.members.len()).unwrap_or(u64::MAX);
        if !(2..=mandate.max_members).contains(&member_count) {
            return Err(TeamPlanError::MemberCount);
        }
        mandate.contract.validate()?;
        let mut members = BTreeMap::new();
        let mut owners = BTreeMap::new();
        let mut reports = BTreeMap::<AgentId, Vec<&TeamMember>>::new();
        for member in &self.members {
            member.contract.validate()?;
            if members.insert(member.agent_id, member).is_some() {
                return Err(TeamPlanError::DuplicateMember(member.agent_id));
            }
            if member.manager.is_none() != (member.agent_id == mandate.lead) {
                return Err(TeamPlanError::InvalidRoot);
            }
            if let Some(manager) = member.manager {
                reports.entry(manager).or_default().push(member);
            }
            for &unit in &member.work_units {
                if owners.insert(unit, member.agent_id).is_some() {
                    return Err(TeamPlanError::DuplicateWork(unit));
                }
            }
        }

        let &lead = members
            .get(&mandate.lead)
            .ok_or(TeamPlanError::InvalidRoot)?;
        if lead.role != Role::Lead {
            return Err(TeamPlanError::InvalidRoot);
        }
        for manager in reports.keys() {
            let member = members
                .get(manager)
                .ok_or(TeamPlanError::UnknownManager(*manager))?;
            if member.role != Role::Lead {
                return Err(TeamPlanError::CannotDelegate(*manager));
            }
        }
        lead.allocate_from(&mandate.contract, mandate.contract.budget)?;

        let mut queue = VecDeque::from([(lead, 0usize)]);
        let mut retained = BTreeMap::new();
        while let Some((parent, depth)) = queue.pop_front() {
            let mut remaining = parent.contract.budget;
            for &child in reports.get(&parent.agent_id).into_iter().flatten() {
                let next_depth = u64::try_from(depth).unwrap_or(u64::MAX);
                if next_depth >= mandate.max_depth {
                    return Err(TeamPlanError::DepthExceeded(child.agent_id));
                }
                remaining = child.allocate_from(&parent.contract, remaining)?;
                queue.push_back((child, depth + 1));
            }
            retained.insert(parent.agent_id, remaining);
        }
        // With a single root and a known parent for every other member,
        // an unreachable component must contain a reporting cycle.
        if retained.len() != members.len() {
            return Err(TeamPlanError::Cycle);
        }
        Ok(TeamHierarchy {
            members,
            owners,
            retained,
            root_task_id: self.root_task_id,
            node_id: self.node_id,
        })
    }
}
