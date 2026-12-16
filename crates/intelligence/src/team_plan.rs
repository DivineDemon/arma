//! Validate lead proposals against an authorized team and the root contracts.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{
    AcceptanceCriterionId, AgentId, Role, RootTask, TaskDependency, TeamMandate, TeamMember,
    TeamPlan, TeamPlanError, UtcTimestamp, WorkUnit, WorkUnitId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::{
    AcceptanceContract, AcceptanceCriterion, AcceptanceError, NegativeCase, PlannedCriterion,
    RequirementsContract,
    acceptance::validate_acceptance,
    graph_plan::{planned_criterion_id, stable_uuid},
};

/// The authorized roster is supplied by the coordinator before assigning work.
pub struct LeadPlanRequest<'a> {
    pub root: &'a RootTask,
    pub requirements: &'a RequirementsContract,
    pub acceptance: &'a AcceptanceContract,
    pub team: &'a TeamPlan,
    pub mandate: &'a TeamMandate,
}

pub struct LeadPlanner<'a> {
    request: LeadPlanRequest<'a>,
    engineers: BTreeMap<AgentId, usize>,
    criteria: BTreeMap<&'a str, &'a AcceptanceCriterion>,
}

#[derive(Debug, Error)]
pub enum LeadPlanError {
    #[error("the team and requirements must describe the same nonempty root objective")]
    RootMismatch,
    #[error(transparent)]
    Team(#[from] TeamPlanError),
    #[error("lead planning requires an unassigned roster with direct engineer reports")]
    InvalidRoster,
    #[error(transparent)]
    Acceptance(#[from] AcceptanceError),
    #[error("requirement {0} has no acceptance criterion")]
    MissingRequirement(String),
    #[error("invalid lead output shape")]
    Shape,
    #[error("work units need nonblank unique keys, an objective and at least one criterion")]
    InvalidWork,
    #[error("agent {0} is outside the lead's engineer roster")]
    UnknownOwner(AgentId),
    #[error("engineer {owner} cannot edit {path:?}")]
    EditScope { owner: AgentId, path: String },
    #[error("criterion {0} is unknown or already assigned")]
    InvalidCriterion(String),
    #[error("criterion {0} has no work unit")]
    UnassignedCriterion(String),
    #[error("dependency {0} must name an earlier work unit exactly once")]
    InvalidDependency(String),
    #[error("dependency {0} needs a complete interface contract between engineers")]
    MissingInterface(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftPlan {
    units: Vec<DraftUnit>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftUnit {
    key: String,
    objective: String,
    owner: AgentId,
    edit_scope: BTreeSet<String>,
    criteria: Vec<String>,
    dependencies: Vec<DraftDependency>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftDependency {
    prerequisite: String,
    interface: Option<InterfaceSpec>,
}

/// The shared surface, expected behavior, and check both owners agree to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceSpec {
    pub surface: String,
    pub contract: String,
    pub verification: String,
}

/// Agreement is bound to the two work units, their owners, and the exact terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamInterface {
    pub dependency: TaskDependency,
    pub producer: AgentId,
    pub consumer: AgentId,
    pub spec: InterfaceSpec,
}

/// Attributed agreement from a trusted caller.
pub struct InterfaceAgreement<'a> {
    pub agent: AgentId,
    pub interface: &'a TeamInterface,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamWorkDependency {
    pub task: TaskDependency,
    pub interface: Option<TeamInterface>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamWorkUnit {
    pub work: WorkUnit,
    pub key: String,
    pub owner: AgentId,
    pub edit_scope: BTreeSet<String>,
    pub criteria: Vec<PlannedCriterion>,
    pub negative_cases: Vec<NegativeCase>,
    pub dependencies: Vec<TeamWorkDependency>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TeamWorkPlan {
    team: TeamPlan,
    units: Vec<TeamWorkUnit>,
    #[serde(skip)]
    roster_acceptance: BTreeMap<AgentId, BTreeSet<AcceptanceCriterionId>>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TeamIntegrationError {
    #[error("unknown team work unit {0}")]
    UnknownWork(WorkUnitId),
    #[error("work unit {0} has not passed verification")]
    Unverified(WorkUnitId),
    #[error("agent {agent} has not agreed to the interface on {prerequisite} -> {dependent}")]
    MissingAgreement {
        prerequisite: WorkUnitId,
        dependent: WorkUnitId,
        agent: AgentId,
    },
}

impl TeamWorkPlan {
    pub fn team(&self) -> &TeamPlan {
        &self.team
    }

    /// Units in dependency order.
    pub fn units(&self) -> &[TeamWorkUnit] {
        &self.units
    }

    /// Apply pre-dispatch allocation decisions to ownership and interface parties.
    pub(crate) fn with_allocated_owners(
        mut self,
        allocated: &BTreeMap<WorkUnitId, AgentId>,
        mandate: &TeamMandate,
    ) -> Result<Self, TeamPlanError> {
        let owners: BTreeMap<_, _> = self
            .units
            .iter()
            .map(|unit| {
                let id = unit.work.id;
                (id, allocated.get(&id).copied().unwrap_or(unit.owner))
            })
            .collect();
        let mut members: BTreeMap<_, _> = self
            .team
            .members
            .iter_mut()
            .map(|member| {
                member.work_units.clear();
                member
                    .contract
                    .acceptance
                    .clone_from(&self.roster_acceptance[&member.agent_id]);
                (member.agent_id, member)
            })
            .collect();
        for unit in &mut self.units {
            unit.owner = owners[&unit.work.id];
            let member = members
                .get_mut(&unit.owner)
                .expect("allocator uses roster members");
            member.work_units.push(unit.work.id);
            member
                .contract
                .acceptance
                .extend(unit.criteria.iter().map(|criterion| criterion.criterion_id));
            for dependency in &mut unit.dependencies {
                if let Some(interface) = &mut dependency.interface {
                    interface.producer = owners[&dependency.task.prerequisite_id];
                    interface.consumer = unit.owner;
                }
            }
        }
        self.team.validate(mandate)?;
        Ok(self)
    }

    /// Check the unit and its transitive prerequisites using verified results
    /// for the current plan and agreements attributed to the interface owners.
    pub fn check_integration(
        &self,
        unit: WorkUnitId,
        verified: &BTreeSet<WorkUnitId>,
        agreements: &[InterfaceAgreement<'_>],
    ) -> Result<(), TeamIntegrationError> {
        let units: BTreeMap<_, _> = self.units.iter().map(|u| (u.work.id, u)).collect();
        let mut pending = vec![unit];
        let mut visited = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let current = units
                .get(&id)
                .ok_or(TeamIntegrationError::UnknownWork(id))?;
            if !verified.contains(&id) {
                return Err(TeamIntegrationError::Unverified(id));
            }
            for edge in &current.dependencies {
                if let Some(interface) = &edge.interface {
                    for agent in [interface.producer, interface.consumer] {
                        if !agreements.iter().any(|agreement| {
                            agreement.agent == agent && agreement.interface == interface
                        }) {
                            return Err(TeamIntegrationError::MissingAgreement {
                                prerequisite: edge.task.prerequisite_id,
                                dependent: id,
                                agent,
                            });
                        }
                    }
                }
                pending.push(edge.task.prerequisite_id);
            }
        }
        Ok(())
    }
}

impl<'a> LeadPlanner<'a> {
    pub fn new(request: LeadPlanRequest<'a>) -> Result<Self, LeadPlanError> {
        if request.root.id != request.team.root_task_id
            || request.root.objective.trim().is_empty()
            || request.root.objective != request.requirements.original_request
        {
            return Err(LeadPlanError::RootMismatch);
        }
        request.team.validate(request.mandate)?;
        let engineers: BTreeMap<_, _> = request
            .team
            .members
            .iter()
            .enumerate()
            .filter(|(_, member)| {
                member.role == Role::Executor && member.manager == Some(request.mandate.lead)
            })
            .map(|(index, member)| (member.agent_id, index))
            .collect();
        if engineers.is_empty()
            || request
                .team
                .members
                .iter()
                .any(|member| !member.work_units.is_empty())
        {
            return Err(LeadPlanError::InvalidRoster);
        }
        validate_acceptance(request.requirements, request.acceptance)?;
        let covered: BTreeSet<_> = request
            .acceptance
            .criteria
            .iter()
            .map(|criterion| criterion.requirement_id.as_str())
            .collect();
        for id in request.requirements.acceptance_requirement_ids() {
            if !covered.contains(id) {
                return Err(LeadPlanError::MissingRequirement(id.to_owned()));
            }
        }
        let criteria = request
            .acceptance
            .criteria
            .iter()
            .map(|c| (c.id.as_str(), c))
            .collect();
        Ok(Self {
            request,
            engineers,
            criteria,
        })
    }

    /// The assistant receives the contracts and only the roster fields needed
    /// to choose owners and edit scopes.
    pub fn objective(&self) -> String {
        let engineers: Vec<_> = self
            .engineers
            .values()
            .map(|&index| {
                let member = &self.request.team.members[index];
                json!({ "agent_id": member.agent_id, "edit_scope": member.contract.edit_scope })
            })
            .collect();
        let context = json!({
            "requirements": self.request.requirements,
            "acceptance": self.request.acceptance,
            "engineers": engineers,
        });
        format!(
            "Decompose the root objective into independently verifiable engineering work units. \
             Give each unit a unique key, an objective, one engineer from the roster and workspace-relative edit scope inside that engineer's grant. \
             Assign every acceptance criterion ID exactly once. List prerequisites before their dependents. \
             Every cross-owner dependency needs an interface with a surface, expected behavior and a verification check. \
             Use null for the interface on a same-owner dependency that needs no agreement.\n{context}"
        )
    }

    pub fn accept(self, payload: Value, now: UtcTimestamp) -> Result<TeamWorkPlan, LeadPlanError> {
        let draft: DraftPlan = serde_json::from_value(payload).map_err(|_| LeadPlanError::Shape)?;
        let mut remaining = self.criteria;
        let team = self.request.team.clone();
        let roster_acceptance = team
            .members
            .iter()
            .map(|member| (member.agent_id, member.contract.acceptance.clone()))
            .collect();
        let mut units = Vec::new();
        let mut by_key = BTreeMap::new();
        for unit in draft.units {
            if unit.key.trim().is_empty()
                || unit.objective.trim().is_empty()
                || by_key.contains_key(&unit.key)
                || unit.criteria.is_empty()
            {
                return Err(LeadPlanError::InvalidWork);
            }
            let index = *self
                .engineers
                .get(&unit.owner)
                .ok_or(LeadPlanError::UnknownOwner(unit.owner))?;
            let member = &team.members[index];
            let work = WorkUnit {
                id: stable_uuid(
                    "team-plan/work-unit",
                    team.root_task_id,
                    &format!("{}/{}", team.node_id, unit.key),
                ),
                root_task_id: team.root_task_id,
                parent_id: None,
                objective: unit.objective.clone(),
                created_at: now,
            };
            let criteria = assign_criteria(&unit, &mut remaining, member, &work)?;
            let dependencies = dependencies_for(&unit, work.id, &by_key)?;
            let negative_cases = self
                .request
                .acceptance
                .negative_cases
                .iter()
                .filter(|case| unit.criteria.contains(&case.criterion_id))
                .cloned()
                .collect();
            by_key.insert(unit.key.clone(), (work.id, unit.owner));
            units.push(TeamWorkUnit {
                work,
                key: unit.key,
                owner: unit.owner,
                edit_scope: unit.edit_scope,
                criteria,
                negative_cases,
                dependencies,
            });
        }
        if let Some((&missing, _)) = remaining.first_key_value() {
            return Err(LeadPlanError::UnassignedCriterion(missing.to_owned()));
        }
        let plan = TeamWorkPlan {
            team,
            units,
            roster_acceptance,
        };
        Ok(plan.with_allocated_owners(&BTreeMap::new(), self.request.mandate)?)
    }
}

fn assign_criteria(
    unit: &DraftUnit,
    remaining: &mut BTreeMap<&str, &AcceptanceCriterion>,
    member: &TeamMember,
    work: &WorkUnit,
) -> Result<Vec<PlannedCriterion>, LeadPlanError> {
    for path in &unit.edit_scope {
        if !member.contract.allows_edit(path) {
            return Err(LeadPlanError::EditScope {
                owner: unit.owner,
                path: path.clone(),
            });
        }
    }
    unit.criteria
        .iter()
        .map(|id| {
            let criterion = remaining
                .remove(id.as_str())
                .ok_or_else(|| LeadPlanError::InvalidCriterion(id.clone()))?;
            let criterion_id = planned_criterion_id(work.root_task_id, id);
            Ok(PlannedCriterion {
                id: criterion.id.clone(),
                criterion_id,
                requirement_id: criterion.requirement_id.clone(),
                outcome: criterion.outcome.clone(),
                test_method: criterion.test_method.clone(),
                evidence: criterion.evidence.clone(),
            })
        })
        .collect()
}

fn dependencies_for(
    unit: &DraftUnit,
    work_unit_id: WorkUnitId,
    earlier: &BTreeMap<String, (WorkUnitId, AgentId)>,
) -> Result<Vec<TeamWorkDependency>, LeadPlanError> {
    let mut seen = BTreeSet::new();
    unit.dependencies
        .iter()
        .map(|edge| {
            let &(prerequisite_id, producer) = earlier
                .get(&edge.prerequisite)
                .filter(|_| seen.insert(&edge.prerequisite))
                .ok_or_else(|| LeadPlanError::InvalidDependency(edge.prerequisite.clone()))?;
            let task = TaskDependency {
                work_unit_id,
                prerequisite_id,
            };
            let interface = match &edge.interface {
                Some(spec)
                    if [&spec.surface, &spec.contract, &spec.verification]
                        .iter()
                        .all(|value| !value.trim().is_empty()) =>
                {
                    Some(TeamInterface {
                        dependency: task,
                        producer,
                        consumer: unit.owner,
                        spec: spec.clone(),
                    })
                }
                None if producer == unit.owner => None,
                _ => return Err(LeadPlanError::MissingInterface(edge.prerequisite.clone())),
            };
            Ok(TeamWorkDependency { task, interface })
        })
        .collect()
}

/// Closed structured output schema for the lead role.
pub fn lead_output_schema() -> Value {
    let text = json!({ "type": "string", "minLength": 1 });
    let interface = json!({
        "type": "object", "additionalProperties": false,
        "required": ["surface", "contract", "verification"],
        "properties": {"surface": text, "contract": text, "verification": text},
    });
    let edge = json!({
        "type": "object", "additionalProperties": false,
        "required": ["prerequisite", "interface"],
        "properties": {"prerequisite": text, "interface": {"anyOf": [interface, {"type": "null"}]}},
    });
    let unit = json!({
        "type": "object", "additionalProperties": false,
        "required": ["key", "objective", "owner", "edit_scope", "criteria", "dependencies"],
        "properties": {
            "key": text, "objective": text, "owner": text,
            "edit_scope": {"type": "array", "items": text, "uniqueItems": true},
            "criteria": {"type": "array", "minItems": 1, "items": text},
            "dependencies": {"type": "array", "items": edge},
        },
    });
    json!({
        "type": "object", "additionalProperties": false, "required": ["units"],
        "properties": {"units": {"type": "array", "minItems": 1, "items": unit}},
    })
}
