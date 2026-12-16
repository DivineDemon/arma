//! Allocate a fresh team plan against a single capacity snapshot. Queues
//! project serial work per engineer and parallel work across engineers.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use arma_domain::{
    AgentId, BudgetDimension, ModelDescriptor, ModelRequirements, ModelRoute, ReasoningEffort,
    Role, TeamBudget, TeamMandate, TeamMember, TeamPlanError, UtcTimestamp, WorkUnitId,
};
use thiserror::Error;

use crate::{TeamWorkPlan, TeamWorkUnit};

/// Conservative bounds and requirements supplied by the coordinator.
#[derive(Debug, Clone)]
pub struct TeamWorkDemand {
    pub specializations: BTreeSet<String>,
    pub model: ModelRequirements,
    pub budget: TeamBudget,
    pub deadline: Option<UtcTimestamp>,
}

/// Capacity after existing commitments. Routes are authorized in preference
/// order, and the work demand must cover the cost of any listed route.
#[derive(Debug, Clone)]
pub struct EmployeeCapacity {
    pub agent: AgentId,
    pub specializations: BTreeSet<String>,
    pub models: Vec<ModelDescriptor>,
    pub available_at: UtcTimestamp,
    pub remaining: TeamBudget,
}

pub struct TeamAllocationRequest<'a> {
    pub plan: &'a TeamWorkPlan,
    pub mandate: &'a TeamMandate,
    pub demands: &'a BTreeMap<WorkUnitId, TeamWorkDemand>,
    pub employees: &'a [EmployeeCapacity],
    pub global_remaining: TeamBudget,
    pub now: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedTeamWork {
    pub unit: WorkUnitId,
    pub route: ModelRoute,
    /// Effort admitted with the route. Taken from the work demand, or the model default.
    pub effort: Option<ReasoningEffort>,
    pub estimated_start: UtcTimestamp,
    pub estimated_finish: UtcTimestamp,
    pub latest_start: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmployeeQueue {
    /// Work in execution order. Start and finish times are projections.
    pub work: Vec<QueuedTeamWork>,
    pub remaining: TeamBudget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamDeferral {
    Prerequisite(WorkUnitId),
    NoEligibleEngineer,
    WorkerQuota,
    GlobalQuota(BudgetDimension),
    Deadline,
}

#[derive(Debug)]
pub struct TeamAllocation {
    pub plan: TeamWorkPlan,
    pub queues: BTreeMap<AgentId, EmployeeQueue>,
    pub deferred: BTreeMap<WorkUnitId, TeamDeferral>,
    pub global_remaining: TeamBudget,
}

impl TeamAllocation {
    /// Return the first unfinished entry for a free engineer once all of its
    /// prerequisites have passed. Lease and quota admission are dispatch's job.
    pub fn next_ready(
        &self,
        engineer: AgentId,
        now: UtcTimestamp,
        verified: &BTreeSet<WorkUnitId>,
    ) -> Option<&QueuedTeamWork> {
        let item = self
            .queues
            .get(&engineer)?
            .work
            .iter()
            .find(|item| !verified.contains(&item.unit))?;
        if now < item.estimated_start || now > item.latest_start {
            return None;
        }
        let unit = self
            .plan
            .units()
            .iter()
            .find(|unit| unit.work.id == item.unit)?;
        unit.dependencies
            .iter()
            .all(|edge| verified.contains(&edge.task.prerequisite_id))
            .then_some(item)
    }
}

#[derive(Debug, Error)]
pub enum TeamAllocationError {
    #[error(transparent)]
    Plan(#[from] TeamPlanError),
    #[error("demand must cover every planned work unit exactly once")]
    DemandCoverage,
    #[error("work unit {0} has invalid bounds for its model call, attempts or duration")]
    InvalidDemand(WorkUnitId),
    #[error("capacity for engineer {0} is duplicated or outside the lead's roster")]
    Employee(AgentId),
}

struct Worker<'a> {
    capacity: &'a EmployeeCapacity,
    member: &'a TeamMember,
    available: UtcTimestamp,
    deadline: UtcTimestamp,
    queue: EmployeeQueue,
}

fn clamp(snapshot: TeamBudget, authorized: TeamBudget) -> TeamBudget {
    TeamBudget {
        tokens: snapshot.tokens.min(authorized.tokens),
        spend_pico_usd: snapshot.spend_pico_usd.min(authorized.spend_pico_usd),
        attempts: snapshot.attempts.min(authorized.attempts),
        time_ms: snapshot.time_ms.min(authorized.time_ms),
    }
}

fn elapsed_limit(now: UtcTimestamp, duration_ms: u64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(now.unix_millis().saturating_add_unsigned(duration_ms))
}

/// Schedule a single snapshot before assignment or dispatch. Charge each
/// admitted unit to its engineer and the team once, including future queue
/// entries. All changes stay in the returned plan and projected queues.
pub fn allocate_team(
    request: TeamAllocationRequest<'_>,
) -> Result<TeamAllocation, TeamAllocationError> {
    let hierarchy = request.plan.team().validate(request.mandate)?;
    let units = request.plan.units();
    let indexes: BTreeMap<_, _> = units
        .iter()
        .enumerate()
        .map(|(i, unit)| (unit.work.id, i))
        .collect();
    if indexes.len() != request.demands.len()
        || request.demands.keys().any(|id| !indexes.contains_key(id))
    {
        return Err(TeamAllocationError::DemandCoverage);
    }
    let demands: Vec<_> = units
        .iter()
        .map(|unit| &request.demands[&unit.work.id])
        .collect();
    for (unit, demand) in units.iter().zip(&demands) {
        let fits_tokens = demand
            .model
            .input_tokens
            .checked_add(demand.model.output_tokens)
            .is_some_and(|tokens| tokens <= demand.budget.tokens);
        if !fits_tokens || demand.budget.attempts == 0 || demand.budget.time_ms == 0 {
            return Err(TeamAllocationError::InvalidDemand(unit.work.id));
        }
    }

    let lead = hierarchy
        .member(request.mandate.lead)
        .expect("validated team has a lead");
    let mut global = clamp(request.global_remaining, lead.contract.budget);
    let horizon = elapsed_limit(request.now, global.time_ms);
    let mut workers = BTreeMap::new();
    for employee in request.employees {
        let id = employee.agent;
        let member = hierarchy
            .member(id)
            .filter(|member| {
                member.role == Role::Executor && member.manager == Some(request.mandate.lead)
            })
            .ok_or(TeamAllocationError::Employee(id))?;
        let remaining = clamp(
            employee.remaining,
            hierarchy
                .retained_budget(id)
                .expect("validated member has a budget"),
        );
        let worker = Worker {
            capacity: employee,
            member,
            available: employee.available_at.max(request.now),
            deadline: elapsed_limit(request.now, remaining.time_ms),
            queue: EmployeeQueue {
                work: Vec::new(),
                remaining,
            },
        };
        if workers.insert(id, worker).is_some() {
            return Err(TeamAllocationError::Employee(id));
        }
    }

    // An edge without terms was planned inside one owner's assignment.
    // Keep both endpoints with that owner so allocation cannot create an
    // interface whose agreement the planner cannot verify.
    let mut pinned = BTreeSet::new();
    for unit in units {
        for edge in &unit.dependencies {
            if edge.interface.is_none() {
                pinned.extend([unit.work.id, edge.task.prerequisite_id]);
            }
        }
    }

    let candidates: Vec<Vec<_>> = units
        .iter()
        .zip(&demands)
        .map(|(unit, demand)| {
            workers
                .values()
                .filter_map(|worker| {
                    let id = worker.member.agent_id;
                    if (pinned.contains(&unit.work.id) && unit.owner != id)
                        || !demand
                            .specializations
                            .is_subset(&worker.capacity.specializations)
                        || !unit
                            .edit_scope
                            .iter()
                            .all(|path| worker.member.contract.allows_edit(path))
                    {
                        return None;
                    }
                    let model = worker
                        .capacity
                        .models
                        .iter()
                        .find(|model| model.validate_task(&demand.model).is_ok())?;
                    Some((id, &model.route, admitted_effort(&demand.model, model)))
                })
                .collect()
        })
        .collect();

    let deadlines: Vec<_> = demands
        .iter()
        .map(|demand| demand.deadline.map_or(horizon, |end| end.min(horizon)))
        .collect();
    let mut priorities = deadlines.clone();
    let mut dependents = vec![Vec::new(); units.len()];
    for (index, unit) in units.iter().enumerate().rev() {
        let latest_start = UtcTimestamp::from_unix_millis(
            priorities[index]
                .unix_millis()
                .saturating_sub_unsigned(demands[index].budget.time_ms),
        );
        for edge in &unit.dependencies {
            let prerequisite = indexes[&edge.task.prerequisite_id];
            priorities[prerequisite] = priorities[prerequisite].min(latest_start);
            dependents[prerequisite].push(index);
        }
    }

    let priority = |index: usize| Reverse((priorities[index], candidates[index].len(), index));
    let mut indegrees: Vec<_> = units.iter().map(|unit| unit.dependencies.len()).collect();
    let mut ready: BinaryHeap<_> = indegrees
        .iter()
        .enumerate()
        .filter(|&(_, &count)| count == 0)
        .map(|(index, _)| priority(index))
        .collect();
    let mut owners = BTreeMap::new();
    let mut finishes = BTreeMap::new();
    let mut deferred = BTreeMap::new();
    while let Some(Reverse((_, _, index))) = ready.pop() {
        let unit = &units[index];
        let id = unit.work.id;
        match allocate_unit(
            unit,
            demands[index].budget,
            &candidates[index],
            deadlines[index],
            &finishes,
            &mut workers,
            &mut global,
        ) {
            Ok((owner, finish)) => {
                owners.insert(id, owner);
                finishes.insert(id, finish);
            }
            Err(reason) => {
                deferred.insert(id, reason);
            }
        }
        for &dependent in &dependents[index] {
            indegrees[dependent] -= 1;
            if indegrees[dependent] == 0 {
                ready.push(priority(dependent));
            }
        }
    }
    let plan = request
        .plan
        .clone()
        .with_allocated_owners(&owners, request.mandate)?;
    let queues = workers
        .into_iter()
        .map(|(id, worker)| (id, worker.queue))
        .collect();
    Ok(TeamAllocation {
        plan,
        queues,
        deferred,
        global_remaining: global,
    })
}

fn admitted_effort<'a>(
    demand: &'a ModelRequirements,
    model: &'a ModelDescriptor,
) -> Option<&'a ReasoningEffort> {
    demand.reasoning_effort.as_ref().or(model
        .reasoning
        .as_ref()
        .and_then(|options| options.default.as_ref()))
}

fn allocate_unit(
    unit: &TeamWorkUnit,
    demand: TeamBudget,
    candidates: &[(AgentId, &ModelRoute, Option<&ReasoningEffort>)],
    deadline: UtcTimestamp,
    finishes: &BTreeMap<WorkUnitId, UtcTimestamp>,
    workers: &mut BTreeMap<AgentId, Worker<'_>>,
    global: &mut TeamBudget,
) -> Result<(AgentId, UtcTimestamp), TeamDeferral> {
    let mut prerequisite_finish = None;
    for edge in &unit.dependencies {
        let id = edge.task.prerequisite_id;
        let finish = *finishes.get(&id).ok_or(TeamDeferral::Prerequisite(id))?;
        prerequisite_finish = prerequisite_finish.max(Some(finish));
    }
    if candidates.is_empty() {
        return Err(TeamDeferral::NoEligibleEngineer);
    }
    let global_after = global
        .remaining_after(demand)
        .map_err(TeamDeferral::GlobalQuota)?;
    let mut reason = TeamDeferral::WorkerQuota;
    let mut best = None;
    for &(id, route, effort) in candidates {
        let worker = &workers[&id];
        let remaining = match worker.queue.remaining.remaining_after(demand) {
            Ok(remaining) => remaining,
            Err(BudgetDimension::TimeMs) => {
                reason = TeamDeferral::Deadline;
                continue;
            }
            Err(_) => continue,
        };
        let effective_deadline = deadline.min(worker.deadline);
        let start = prerequisite_finish.map_or(worker.available, |end| worker.available.max(end));
        let finish = start
            .unix_millis()
            .checked_add_unsigned(demand.time_ms)
            .map(UtcTimestamp::from_unix_millis);
        let Some(finish) = finish.filter(|finish| *finish <= effective_deadline) else {
            reason = TeamDeferral::Deadline;
            continue;
        };
        let rank = (finish, worker.queue.work.len(), id != unit.owner, id);
        if best
            .as_ref()
            .is_none_or(|(prior, ..): &(_, QueuedTeamWork, _)| rank < *prior)
        {
            let item = QueuedTeamWork {
                unit: unit.work.id,
                route: route.clone(),
                effort: effort.cloned(),
                estimated_start: start,
                estimated_finish: finish,
                latest_start: UtcTimestamp::from_unix_millis(
                    effective_deadline
                        .unix_millis()
                        .saturating_sub_unsigned(demand.time_ms),
                ),
            };
            best = Some((rank, item, remaining));
        }
    }
    let ((finish, _, _, owner), item, remaining) = best.ok_or(reason)?;
    let worker = workers
        .get_mut(&owner)
        .expect("selected engineer was eligible");
    worker.available = finish;
    worker.queue.remaining = remaining;
    worker.queue.work.push(item);
    *global = global_after;
    Ok((owner, finish))
}
