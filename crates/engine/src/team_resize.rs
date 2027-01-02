//! Decide team size, safe reassignment, notice routing, and parallel overlap.
//!
//! Estimates and observed progress come from the coordinator. This module does
//! not call a model. A new seat is justified only when the unfinished value of
//! the work exceeds repeated context, coordination, rework, and cancellation,
//! and the remaining quota and executor cap can hold it. A seated worker whose
//! unfinished value no longer covers that keep cost is released. Moving work
//! uses the P16.04 reasons: a lost lease or a failure before start. Started
//! work stays put.
//!
//! Optional progress goes to the owner, the owners of direct dependents, and
//! the lead only when the coordinator says the lead needs that fact. An
//! escalation, matching an unresolved team-status finding, and an interface
//! invalidation still go to every affected party. Before units run together,
//! overlap is estimated across interface contracts, tests, and shared
//! resources. Disjoint paths that share one of those are coordinated. A
//! dependency already orders its endpoints, and work with no shared surface
//! stays parallel.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{
    AgentId, BudgetDimension, ResourceRequirement, Role, TeamBudget, TeamEscalation, TeamHierarchy,
    TeamMandate, TeamPlanError, TeamReassignmentReason, TeamWorkerUpdate, WorkUnitId,
    resource_claims_conflict,
};
use arma_intelligence::{TeamAllocation, TeamWorkPlan, TeamWorkUnit};
use thiserror::Error;

const PROGRESS_SCALE: u32 = 1_000_000;

/// Token-equivalent costs the coordinator charges for a seat or a move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeamResizeCosts {
    pub repeated_context: u64,
    pub coordination: u64,
    pub rework: u64,
    pub cancellation: u64,
}

impl TeamResizeCosts {
    /// Sum of repeated context, coordination, rework, and cancellation.
    pub fn total(self) -> Result<u64, TeamResizeError> {
        self.repeated_context
            .checked_add(self.coordination)
            .and_then(|sum| sum.checked_add(self.rework))
            .and_then(|sum| sum.checked_add(self.cancellation))
            .ok_or(TeamResizeError::CostOverflow)
    }
}

/// Coordinator estimate of one unit after observed progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnitProgress {
    /// Value of finishing the unit from a cold start.
    pub gross_benefit: u64,
    /// Observed completion, from 0 to 1_000_000 inclusive.
    pub completed_millionths: u32,
    pub posture: WorkPosture,
}

/// Whether the current attempt may move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkPosture {
    Unassigned,
    /// Pending work P16.04 will reassign: the lease was lost or the attempt
    /// failed before it started.
    SafePending {
        reason: TeamReassignmentReason,
    },
    /// Started, finished, or otherwise recorded. The policy will not move it.
    Held,
}

/// One executor seat. `seated` is false for a roster member who is only a
/// candidate for a new seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResizeWorker {
    pub agent: AgentId,
    pub seated: bool,
    /// Cost of leaving this worker on the team for their remaining work.
    pub keep: TeamResizeCosts,
    /// Cost of giving this worker a unit they do not already hold.
    pub transfer: TeamResizeCosts,
    pub remaining: TeamBudget,
}

/// Quotas and the executor cap. The cap counts executors, not the lead, and
/// cannot exceed the mandate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResizeConstraints {
    pub global_remaining: TeamBudget,
    pub max_executors: usize,
}

pub struct TeamResizeRequest<'a> {
    pub allocation: &'a TeamAllocation,
    pub mandate: &'a TeamMandate,
    pub progress: &'a BTreeMap<WorkUnitId, UnitProgress>,
    pub workers: &'a [ResizeWorker],
    pub demands: &'a BTreeMap<WorkUnitId, TeamBudget>,
    pub constraints: ResizeConstraints,
}

/// Why the expected value cleared the cost of the seat or the move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BenefitReason {
    pub expected_benefit: u64,
    pub costs: TeamResizeCosts,
    pub net: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerRelease {
    pub agent: AgentId,
    pub remaining_benefit: u64,
    pub keep: TeamResizeCosts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkReassignment {
    pub unit: WorkUnitId,
    pub from: AgentId,
    pub to: AgentId,
    pub reason: TeamReassignmentReason,
    pub benefit: BenefitReason,
}

/// Unassigned work given to a worker who is already retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkAssignment {
    pub unit: WorkUnitId,
    pub to: AgentId,
    pub benefit: BenefitReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerHire {
    pub agent: AgentId,
    pub unit: WorkUnitId,
    pub benefit: BenefitReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResizeRefusal {
    BenefitDoesNotExceedCosts {
        agent: AgentId,
        unit: WorkUnitId,
        expected_benefit: u64,
        costs: TeamResizeCosts,
    },
    Resource {
        agent: AgentId,
        unit: WorkUnitId,
        dimension: BudgetDimension,
    },
    RosterFull {
        agent: AgentId,
    },
    /// Started work would have been worth taking and is left where it is.
    Unsafe {
        agent: AgentId,
        unit: WorkUnitId,
        holder: AgentId,
    },
    Scope {
        agent: AgentId,
        unit: WorkUnitId,
    },
    NoBeneficialWork {
        agent: AgentId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamResizeDecision {
    pub releases: Vec<WorkerRelease>,
    pub reassignments: Vec<WorkReassignment>,
    pub assignments: Vec<WorkAssignment>,
    pub hires: Vec<WorkerHire>,
    pub refusals: Vec<ResizeRefusal>,
    pub retained: BTreeSet<AgentId>,
    pub global_remaining: TeamBudget,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TeamResizeError {
    #[error(transparent)]
    Plan(#[from] TeamPlanError),
    #[error("resize costs overflow")]
    CostOverflow,
    #[error("observed progress must be between 0 and {PROGRESS_SCALE} millionths")]
    ProgressScale,
    #[error("progress and demand must cover every planned work unit exactly once")]
    Coverage,
    #[error("worker {0} is duplicated, missing, not an executor, or seated against their queue")]
    Worker(AgentId),
    #[error("work unit {0} is queued twice or deferred while queued")]
    DoubleBooked(WorkUnitId),
    #[error("executor cap exceeds the team mandate")]
    ExecutorCap,
    #[error("unknown team work unit {0}")]
    UnknownWork(WorkUnitId),
    #[error("solo routing requires one member of this team")]
    Solo,
    #[error("queued work {0} is not a safe pending attempt")]
    UnheldPending(WorkUnitId),
}

/// Classify a worker update the way team status separates chatter from findings.
/// Progress with evidence is optional. An escalation is required. Empty progress,
/// acknowledgements, and results are not routed as progress.
pub fn notice_class(update: &TeamWorkerUpdate) -> Option<NoticeClass> {
    match update {
        TeamWorkerUpdate::Progress { evidence, .. } if !evidence.is_empty() => {
            Some(NoticeClass::OptionalProgress)
        }
        TeamWorkerUpdate::Escalation { .. } => Some(NoticeClass::Escalation),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeClass {
    OptionalProgress,
    Escalation,
    Invalidation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TeamNotice {
    pub class: NoticeClass,
    pub unit: WorkUnitId,
    /// Used for optional progress. Required notices ignore it and still reach
    /// the lead when the lead is affected.
    pub lead_needs_fact: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteControl {
    /// Owners, direct dependents, interface parties, and a lead who needs the fact.
    Selective,
    /// Every roster member, including idle workers.
    Broadcast,
    /// The one acting worker, and only when they are an interested recipient.
    Solo,
}

pub struct RouteRequest<'a> {
    pub plan: &'a TeamWorkPlan,
    pub mandate: &'a TeamMandate,
    pub notices: &'a [TeamNotice],
    pub control: RouteControl,
    pub solo: Option<AgentId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientInterest {
    Owner,
    Dependent,
    Interface,
    Lead,
    Broadcast,
    Solo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoticeDelivery {
    pub index: usize,
    pub class: NoticeClass,
    pub recipient: AgentId,
    pub interest: RecipientInterest,
}

/// A unit's participation in a shared interface contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractSeat {
    pub unit: WorkUnitId,
    pub surface: String,
    pub contract: String,
}

/// A test this unit affects, in addition to the criteria on the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSeat {
    pub unit: WorkUnitId,
    pub test_method: String,
}

/// A lock this unit holds while it runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSeat {
    pub unit: WorkUnitId,
    pub requirement: ResourceRequirement,
}

pub struct OverlapRequest<'a> {
    pub plan: &'a TeamWorkPlan,
    pub candidates: &'a [WorkUnitId],
    pub contracts: &'a [ContractSeat],
    pub tests: &'a [TestSeat],
    pub resources: &'a [ResourceSeat],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum CoordinationReason {
    SharedContract { surface: String, contract: String },
    SharedResource { resource: String },
    SharedTest { test_method: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceOverlap {
    pub surface: String,
    pub contract: String,
    pub units: BTreeSet<WorkUnitId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestOverlap {
    pub test_method: String,
    pub units: BTreeSet<WorkUnitId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceOverlap {
    pub resource: String,
    pub units: BTreeSet<WorkUnitId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlapEstimate {
    pub interfaces: Vec<InterfaceOverlap>,
    pub tests: Vec<TestOverlap>,
    pub resources: Vec<ResourceOverlap>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinationGroup {
    pub units: BTreeSet<WorkUnitId>,
    pub reasons: Vec<CoordinationReason>,
    /// Explicit coordination unit the lead schedules before either path proceeds.
    pub coordination_unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParallelPartition {
    /// No shared surface with another candidate, and no candidate prerequisite.
    pub parallel: BTreeSet<WorkUnitId>,
    /// Disjoint paths that share a contract, test, or exclusive resource.
    pub coordinated: Vec<CoordinationGroup>,
    /// Candidates already ordered behind another candidate by the plan.
    pub ordered: BTreeSet<WorkUnitId>,
    pub overlap: OverlapEstimate,
}

pub fn decide_team_resize(
    request: TeamResizeRequest<'_>,
) -> Result<TeamResizeDecision, TeamResizeError> {
    let plan = &request.allocation.plan;
    let hierarchy = plan.team().validate(request.mandate)?;
    let executor_limit = request
        .mandate
        .max_members
        .checked_sub(1)
        .ok_or(TeamResizeError::ExecutorCap)?;
    if u64::try_from(request.constraints.max_executors).unwrap_or(u64::MAX) > executor_limit {
        return Err(TeamResizeError::ExecutorCap);
    }
    let units = index_units(plan)?;
    check_coverage(&units, request.progress, request.demands)?;
    let workers = index_workers(plan, request.workers)?;
    let (original, charged) = queue_owners(request.allocation, &units, &workers)?;

    let benefit = benefits(request.progress)?;
    let mut owner_of = original.clone();
    let mut retained = BTreeSet::new();
    let mut releases = Vec::new();
    let mut seated: Vec<&ResizeWorker> = workers
        .values()
        .copied()
        .filter(|worker| worker.seated)
        .collect();
    seated.sort_by_key(|worker| worker.agent);
    for worker in seated {
        let owned: Vec<WorkUnitId> = owner_of
            .iter()
            .filter(|(_, owner)| **owner == worker.agent)
            .map(|(id, _)| *id)
            .collect();
        let held = owned
            .iter()
            .any(|id| matches!(request.progress[id].posture, WorkPosture::Held));
        let remaining_benefit = owned.iter().try_fold(0u64, |sum, id| {
            sum.checked_add(benefit[id])
                .ok_or(TeamResizeError::CostOverflow)
        })?;
        let keep = worker.keep.total()?;
        if held || remaining_benefit > keep {
            retained.insert(worker.agent);
        } else {
            releases.push(WorkerRelease {
                agent: worker.agent,
                remaining_benefit,
                keep: worker.keep,
            });
            for id in owned {
                owner_of.remove(&id);
            }
        }
    }

    let mut pool: Vec<WorkUnitId> = units
        .keys()
        .copied()
        .filter(|id| !owner_of.contains_key(id))
        .collect();
    pool.sort_by_key(|id| (Reverse(benefit[id]), *id));

    let mut remaining = workers
        .values()
        .map(|worker| (worker.agent, worker.remaining))
        .collect::<BTreeMap<_, _>>();
    let mut view = ResizeView {
        benefit: &benefit,
        units: &units,
        hierarchy: &hierarchy,
        workers: &workers,
        remaining: &mut remaining,
        original: &original,
        progress: request.progress,
        demands: request.demands,
        charged: &charged,
        global: request.constraints.global_remaining,
    };
    let mut reassignments = Vec::new();
    let mut assignments = Vec::new();
    let mut placed = Vec::new();
    for unit in &pool {
        let Some(choice) = best_recipient(&view, *unit, &retained)? else {
            continue;
        };
        let demand = view.demands[unit];
        let charged_unit = view.charged.contains(unit);
        debit(&mut view, choice.agent, demand, charged_unit)?;
        owner_of.insert(*unit, choice.agent);
        placed.push(*unit);
        match original.get(unit) {
            Some(from) => {
                let WorkPosture::SafePending { reason } = request.progress[unit].posture else {
                    return Err(TeamResizeError::UnheldPending(*unit));
                };
                reassignments.push(WorkReassignment {
                    unit: *unit,
                    from: *from,
                    to: choice.agent,
                    reason,
                    benefit: choice.benefit,
                });
            }
            None => assignments.push(WorkAssignment {
                unit: *unit,
                to: choice.agent,
                benefit: choice.benefit,
            }),
        }
    }
    pool.retain(|id| !placed.contains(id));

    let held_units: Vec<(WorkUnitId, AgentId)> = owner_of
        .iter()
        .filter(|(id, _)| matches!(request.progress[id].posture, WorkPosture::Held))
        .map(|(id, holder)| (*id, *holder))
        .collect();
    let mut hires = Vec::new();
    let mut refusals = Vec::new();
    let mut candidates: Vec<&ResizeWorker> = workers
        .values()
        .copied()
        .filter(|worker| !worker.seated)
        .collect();
    candidates.sort_by_key(|worker| worker.agent);
    for candidate in candidates {
        if retained.len() >= request.constraints.max_executors {
            refusals.push(ResizeRefusal::RosterFull {
                agent: candidate.agent,
            });
            continue;
        }
        match best_hire(&view, candidate, &pool)? {
            Some(choice) => {
                let demand = view.demands[&choice.unit];
                let charged = view.charged.contains(&choice.unit);
                debit(&mut view, candidate.agent, demand, charged)?;
                retained.insert(candidate.agent);
                pool.retain(|id| *id != choice.unit);
                hires.push(WorkerHire {
                    agent: candidate.agent,
                    unit: choice.unit,
                    benefit: choice.benefit,
                });
            }
            None => refusals.push(explain_refusal(&view, candidate, &pool, &held_units)?),
        }
    }

    Ok(TeamResizeDecision {
        releases,
        reassignments,
        assignments,
        hires,
        refusals,
        retained,
        global_remaining: view.global,
    })
}

pub fn route_notices(request: RouteRequest<'_>) -> Result<Vec<NoticeDelivery>, TeamResizeError> {
    let hierarchy = request.plan.team().validate(request.mandate)?;
    let units = index_units(request.plan)?;
    let solo = match request.control {
        RouteControl::Solo => Some(
            request
                .solo
                .filter(|agent| hierarchy.member(*agent).is_some())
                .ok_or(TeamResizeError::Solo)?,
        ),
        RouteControl::Selective | RouteControl::Broadcast => None,
    };
    let members: BTreeSet<AgentId> = request
        .plan
        .team()
        .members
        .iter()
        .map(|member| member.agent_id)
        .collect();
    let mut deliveries = Vec::new();
    for (index, notice) in request.notices.iter().enumerate() {
        let unit = units
            .get(&notice.unit)
            .ok_or(TeamResizeError::UnknownWork(notice.unit))?;
        let interested =
            interested_parties(request.plan, &hierarchy, request.mandate, unit, notice);
        let routed = match request.control {
            RouteControl::Broadcast => members
                .iter()
                .map(|agent| (*agent, RecipientInterest::Broadcast))
                .collect(),
            RouteControl::Solo => solo
                .filter(|agent| interested.contains_key(agent))
                .map(|agent| (agent, RecipientInterest::Solo))
                .into_iter()
                .collect(),
            RouteControl::Selective => interested,
        };
        let mut recipients: Vec<_> = routed.into_iter().collect();
        recipients.sort_by_key(|(agent, _)| *agent);
        for (recipient, interest) in recipients {
            deliveries.push(NoticeDelivery {
                index,
                class: notice.class,
                recipient,
                interest,
            });
        }
    }
    Ok(deliveries)
}

pub fn partition_parallel(
    request: OverlapRequest<'_>,
) -> Result<ParallelPartition, TeamResizeError> {
    let units = index_units(request.plan)?;
    let mut candidates = BTreeSet::new();
    for id in request.candidates {
        if !units.contains_key(id) {
            return Err(TeamResizeError::UnknownWork(*id));
        }
        if !candidates.insert(*id) {
            return Err(TeamResizeError::DoubleBooked(*id));
        }
    }
    let prerequisites = prerequisite_index(request.plan);
    let overlap = estimate_overlap(&units, &candidates, &request)?;
    let links = disjoint_links(&overlap, &prerequisites);
    let mut seen = BTreeSet::new();
    let mut coordinated = Vec::new();
    for start in &candidates {
        if seen.contains(start) || !links.contains_key(start) {
            continue;
        }
        let mut component = BTreeSet::new();
        let mut reasons = BTreeSet::new();
        let mut stack = vec![*start];
        while let Some(id) = stack.pop() {
            if !component.insert(id) {
                continue;
            }
            seen.insert(id);
            for (other, edge_reasons) in links.get(&id).into_iter().flatten() {
                reasons.extend(edge_reasons.iter().cloned());
                stack.push(*other);
            }
        }
        if component.len() < 2 {
            continue;
        }
        let mut keys: Vec<&str> = component.iter().map(|id| units[id].key.as_str()).collect();
        keys.sort_unstable();
        coordinated.push(CoordinationGroup {
            units: component,
            reasons: reasons.into_iter().collect(),
            coordination_unit: format!("coord:{}", keys.join("+")),
        });
    }
    coordinated.sort_by(|left, right| left.coordination_unit.cmp(&right.coordination_unit));
    let grouped: BTreeSet<WorkUnitId> = coordinated
        .iter()
        .flat_map(|group| group.units.iter().copied())
        .collect();
    let mut parallel = BTreeSet::new();
    let mut ordered = BTreeSet::new();
    for id in &candidates {
        if grouped.contains(id) {
            continue;
        }
        if candidates
            .iter()
            .any(|other| other != id && reaches(*id, *other, &prerequisites))
        {
            ordered.insert(*id);
        } else {
            parallel.insert(*id);
        }
    }
    Ok(ParallelPartition {
        parallel,
        coordinated,
        ordered,
        overlap,
    })
}

fn benefits(
    progress: &BTreeMap<WorkUnitId, UnitProgress>,
) -> Result<BTreeMap<WorkUnitId, u64>, TeamResizeError> {
    progress
        .iter()
        .map(|(id, observation)| Ok((*id, unfinished_benefit(observation)?)))
        .collect()
}

fn unfinished_benefit(progress: &UnitProgress) -> Result<u64, TeamResizeError> {
    if progress.completed_millionths > PROGRESS_SCALE {
        return Err(TeamResizeError::ProgressScale);
    }
    let done = progress
        .gross_benefit
        .checked_mul(u64::from(progress.completed_millionths))
        .ok_or(TeamResizeError::CostOverflow)?
        / u64::from(PROGRESS_SCALE);
    Ok(progress.gross_benefit - done)
}

fn index_units(
    plan: &TeamWorkPlan,
) -> Result<BTreeMap<WorkUnitId, &TeamWorkUnit>, TeamResizeError> {
    let mut units = BTreeMap::new();
    for unit in plan.units() {
        if units.insert(unit.work.id, unit).is_some() {
            return Err(TeamResizeError::DoubleBooked(unit.work.id));
        }
    }
    Ok(units)
}

fn check_coverage(
    units: &BTreeMap<WorkUnitId, &TeamWorkUnit>,
    progress: &BTreeMap<WorkUnitId, UnitProgress>,
    demands: &BTreeMap<WorkUnitId, TeamBudget>,
) -> Result<(), TeamResizeError> {
    if progress.len() != units.len()
        || demands.len() != units.len()
        || progress.keys().any(|id| !units.contains_key(id))
        || demands.keys().any(|id| !units.contains_key(id))
    {
        return Err(TeamResizeError::Coverage);
    }
    Ok(())
}

fn index_workers<'a>(
    plan: &TeamWorkPlan,
    workers: &'a [ResizeWorker],
) -> Result<BTreeMap<AgentId, &'a ResizeWorker>, TeamResizeError> {
    let executors: BTreeSet<AgentId> = plan
        .team()
        .members
        .iter()
        .filter(|member| member.role == Role::Executor)
        .map(|member| member.agent_id)
        .collect();
    let mut indexed = BTreeMap::new();
    for worker in workers {
        if !executors.contains(&worker.agent) || indexed.insert(worker.agent, worker).is_some() {
            return Err(TeamResizeError::Worker(worker.agent));
        }
    }
    if let Some(missing) = executors.iter().find(|agent| !indexed.contains_key(agent)) {
        return Err(TeamResizeError::Worker(*missing));
    }
    Ok(indexed)
}

fn queue_owners(
    allocation: &TeamAllocation,
    units: &BTreeMap<WorkUnitId, &TeamWorkUnit>,
    workers: &BTreeMap<AgentId, &ResizeWorker>,
) -> Result<(BTreeMap<WorkUnitId, AgentId>, BTreeSet<WorkUnitId>), TeamResizeError> {
    let mut owners = BTreeMap::new();
    for (agent, queue) in &allocation.queues {
        let worker = workers.get(agent).ok_or(TeamResizeError::Worker(*agent))?;
        if !worker.seated && !queue.work.is_empty() {
            return Err(TeamResizeError::Worker(*agent));
        }
        for item in &queue.work {
            if !units.contains_key(&item.unit) {
                return Err(TeamResizeError::UnknownWork(item.unit));
            }
            if owners.insert(item.unit, *agent).is_some() {
                return Err(TeamResizeError::DoubleBooked(item.unit));
            }
        }
    }
    for id in allocation.deferred.keys() {
        if !units.contains_key(id) {
            return Err(TeamResizeError::UnknownWork(*id));
        }
        if owners.contains_key(id) {
            return Err(TeamResizeError::DoubleBooked(*id));
        }
    }
    Ok((owners.clone(), owners.into_keys().collect()))
}

struct Placement {
    agent: AgentId,
    unit: WorkUnitId,
    benefit: BenefitReason,
}

struct ResizeView<'a> {
    benefit: &'a BTreeMap<WorkUnitId, u64>,
    units: &'a BTreeMap<WorkUnitId, &'a TeamWorkUnit>,
    hierarchy: &'a TeamHierarchy<'a>,
    workers: &'a BTreeMap<AgentId, &'a ResizeWorker>,
    remaining: &'a mut BTreeMap<AgentId, TeamBudget>,
    original: &'a BTreeMap<WorkUnitId, AgentId>,
    progress: &'a BTreeMap<WorkUnitId, UnitProgress>,
    demands: &'a BTreeMap<WorkUnitId, TeamBudget>,
    charged: &'a BTreeSet<WorkUnitId>,
    global: TeamBudget,
}

enum Fit {
    Take(BenefitReason),
    Refuse(ResizeRefusal),
}

fn best_recipient(
    view: &ResizeView<'_>,
    unit: WorkUnitId,
    retained: &BTreeSet<AgentId>,
) -> Result<Option<Placement>, TeamResizeError> {
    let mut best: Option<Placement> = None;
    for agent in retained {
        let worker = view.workers[agent];
        let Fit::Take(reason) = fit_unit(view, worker, unit)? else {
            continue;
        };
        let better = best.as_ref().is_none_or(|prior| {
            (reason.net, Reverse(worker.agent)) > (prior.benefit.net, Reverse(prior.agent))
        });
        if better {
            best = Some(Placement {
                agent: worker.agent,
                unit,
                benefit: reason,
            });
        }
    }
    Ok(best)
}

fn best_hire(
    view: &ResizeView<'_>,
    candidate: &ResizeWorker,
    pool: &[WorkUnitId],
) -> Result<Option<Placement>, TeamResizeError> {
    let mut best: Option<Placement> = None;
    for unit in pool {
        let Fit::Take(reason) = fit_unit(view, candidate, *unit)? else {
            continue;
        };
        let better = best.as_ref().is_none_or(|prior| {
            (reason.net, Reverse(*unit)) > (prior.benefit.net, Reverse(prior.unit))
        });
        if better {
            best = Some(Placement {
                agent: candidate.agent,
                unit: *unit,
                benefit: reason,
            });
        }
    }
    Ok(best)
}

fn explain_refusal(
    view: &ResizeView<'_>,
    candidate: &ResizeWorker,
    pool: &[WorkUnitId],
    held: &[(WorkUnitId, AgentId)],
) -> Result<ResizeRefusal, TeamResizeError> {
    let mut pool_units = pool.to_vec();
    pool_units.sort_by_key(|id| (Reverse(view.benefit[id]), *id));
    let mut held_units: Vec<WorkUnitId> = held.iter().map(|(unit, _)| *unit).collect();
    held_units.sort_by_key(|id| (Reverse(view.benefit[id]), *id));
    for unit in pool_units.into_iter().chain(held_units) {
        let Fit::Refuse(refusal) = fit_unit(view, candidate, unit)? else {
            continue;
        };
        return Ok(refusal);
    }
    Ok(ResizeRefusal::NoBeneficialWork {
        agent: candidate.agent,
    })
}

fn fit_unit(
    view: &ResizeView<'_>,
    worker: &ResizeWorker,
    unit: WorkUnitId,
) -> Result<Fit, TeamResizeError> {
    let work = view.units[&unit];
    if !allows(view.hierarchy, worker.agent, work) {
        return Ok(Fit::Refuse(ResizeRefusal::Scope {
            agent: worker.agent,
            unit,
        }));
    }
    let costs = worker.transfer;
    let total = costs.total()?;
    let expected = view.benefit[&unit];
    if expected <= total {
        return Ok(Fit::Refuse(ResizeRefusal::BenefitDoesNotExceedCosts {
            agent: worker.agent,
            unit,
            expected_benefit: expected,
            costs,
        }));
    }
    if let Some(dimension) = budget_block(
        view.remaining[&worker.agent],
        view.global,
        view.demands[&unit],
        view.charged.contains(&unit),
    ) {
        return Ok(Fit::Refuse(ResizeRefusal::Resource {
            agent: worker.agent,
            unit,
            dimension,
        }));
    }
    if matches!(view.progress[&unit].posture, WorkPosture::Held) {
        let holder = view.original.get(&unit).copied().unwrap_or(work.owner);
        return Ok(Fit::Refuse(ResizeRefusal::Unsafe {
            agent: worker.agent,
            unit,
            holder,
        }));
    }
    Ok(Fit::Take(BenefitReason {
        expected_benefit: expected,
        costs,
        net: expected - total,
    }))
}

fn budget_block(
    remaining: TeamBudget,
    global: TeamBudget,
    demand: TeamBudget,
    charged: bool,
) -> Option<BudgetDimension> {
    if let Err(dimension) = remaining.remaining_after(demand) {
        return Some(dimension);
    }
    if !charged && let Err(dimension) = global.remaining_after(demand) {
        return Some(dimension);
    }
    None
}

fn debit(
    view: &mut ResizeView<'_>,
    agent: AgentId,
    demand: TeamBudget,
    charged: bool,
) -> Result<(), TeamResizeError> {
    let worker = view
        .remaining
        .get_mut(&agent)
        .ok_or(TeamResizeError::Worker(agent))?;
    *worker = worker
        .remaining_after(demand)
        .map_err(|_| TeamResizeError::CostOverflow)?;
    if !charged {
        view.global = view
            .global
            .remaining_after(demand)
            .map_err(|_| TeamResizeError::CostOverflow)?;
    }
    Ok(())
}

fn allows(hierarchy: &TeamHierarchy<'_>, agent: AgentId, unit: &TeamWorkUnit) -> bool {
    hierarchy.member(agent).is_some_and(|member| {
        unit.edit_scope
            .iter()
            .all(|path| member.contract.allows_edit(path))
    })
}

fn interested_parties(
    plan: &TeamWorkPlan,
    hierarchy: &TeamHierarchy<'_>,
    mandate: &TeamMandate,
    unit: &TeamWorkUnit,
    notice: &TeamNotice,
) -> BTreeMap<AgentId, RecipientInterest> {
    let mut parties = BTreeMap::new();
    remember(&mut parties, unit.owner, RecipientInterest::Owner);
    if matches!(
        notice.class,
        NoticeClass::OptionalProgress | NoticeClass::Escalation | NoticeClass::Invalidation
    ) {
        for owner in direct_dependents(plan, unit.work.id) {
            remember(&mut parties, owner, RecipientInterest::Dependent);
        }
    }
    if notice.class == NoticeClass::Invalidation {
        for party in interface_parties(plan, unit.work.id) {
            remember(&mut parties, party, RecipientInterest::Interface);
        }
    }
    let lead_needs = match notice.class {
        NoticeClass::OptionalProgress => notice.lead_needs_fact,
        NoticeClass::Escalation | NoticeClass::Invalidation => true,
    };
    if lead_needs {
        remember(&mut parties, mandate.lead, RecipientInterest::Lead);
    }
    if notice.class == NoticeClass::Escalation
        && let Some(target) = hierarchy.escalation_target(unit.owner)
    {
        match target {
            TeamEscalation::Manager(manager) => {
                remember(&mut parties, manager, RecipientInterest::Lead);
            }
            TeamEscalation::TaskAuthority(_) => {
                remember(&mut parties, mandate.lead, RecipientInterest::Lead);
            }
        }
    }
    parties
}

fn remember(
    parties: &mut BTreeMap<AgentId, RecipientInterest>,
    agent: AgentId,
    interest: RecipientInterest,
) {
    parties
        .entry(agent)
        .and_modify(|current| {
            if interest_rank(interest) < interest_rank(*current) {
                *current = interest;
            }
        })
        .or_insert(interest);
}

fn interest_rank(interest: RecipientInterest) -> u8 {
    match interest {
        RecipientInterest::Owner => 0,
        RecipientInterest::Lead => 1,
        RecipientInterest::Interface => 2,
        RecipientInterest::Dependent => 3,
        RecipientInterest::Broadcast => 4,
        RecipientInterest::Solo => 5,
    }
}

fn direct_dependents(plan: &TeamWorkPlan, unit: WorkUnitId) -> BTreeSet<AgentId> {
    plan.units()
        .iter()
        .filter(|other| {
            other
                .dependencies
                .iter()
                .any(|edge| edge.task.prerequisite_id == unit)
        })
        .map(|other| other.owner)
        .collect()
}

fn interface_parties(plan: &TeamWorkPlan, unit: WorkUnitId) -> BTreeSet<AgentId> {
    let mut parties = BTreeSet::new();
    for other in plan.units() {
        for edge in &other.dependencies {
            let Some(interface) = &edge.interface else {
                continue;
            };
            if edge.task.prerequisite_id == unit {
                parties.insert(interface.consumer);
            }
            if other.work.id == unit {
                parties.insert(interface.producer);
            }
        }
    }
    parties
}

fn prerequisite_index(plan: &TeamWorkPlan) -> BTreeMap<WorkUnitId, BTreeSet<WorkUnitId>> {
    plan.units()
        .iter()
        .map(|unit| {
            (
                unit.work.id,
                unit.dependencies
                    .iter()
                    .map(|edge| edge.task.prerequisite_id)
                    .collect(),
            )
        })
        .collect()
}

fn estimate_overlap(
    units: &BTreeMap<WorkUnitId, &TeamWorkUnit>,
    candidates: &BTreeSet<WorkUnitId>,
    request: &OverlapRequest<'_>,
) -> Result<OverlapEstimate, TeamResizeError> {
    let mut interfaces: BTreeMap<(String, String), BTreeSet<WorkUnitId>> = BTreeMap::new();
    for unit in units.values() {
        for edge in &unit.dependencies {
            let Some(interface) = &edge.interface else {
                continue;
            };
            add_contract(
                &mut interfaces,
                candidates,
                &interface.spec.surface,
                &interface.spec.contract,
                edge.task.prerequisite_id,
            );
            add_contract(
                &mut interfaces,
                candidates,
                &interface.spec.surface,
                &interface.spec.contract,
                unit.work.id,
            );
        }
    }
    for seat in request.contracts {
        if !units.contains_key(&seat.unit) {
            return Err(TeamResizeError::UnknownWork(seat.unit));
        }
        add_contract(
            &mut interfaces,
            candidates,
            &seat.surface,
            &seat.contract,
            seat.unit,
        );
    }

    let mut tests: BTreeMap<String, BTreeSet<WorkUnitId>> = BTreeMap::new();
    for unit in units.values() {
        if !candidates.contains(&unit.work.id) {
            continue;
        }
        for method in unit
            .criteria
            .iter()
            .map(|criterion| criterion.test_method.as_str())
            .chain(
                unit.negative_cases
                    .iter()
                    .map(|case| case.test_method.as_str()),
            )
        {
            add_test(&mut tests, method, unit.work.id);
        }
    }
    for seat in request.tests {
        if !units.contains_key(&seat.unit) {
            return Err(TeamResizeError::UnknownWork(seat.unit));
        }
        if candidates.contains(&seat.unit) {
            add_test(&mut tests, &seat.test_method, seat.unit);
        }
    }

    let mut resources: BTreeMap<String, BTreeSet<WorkUnitId>> = BTreeMap::new();
    let candidate_units: Vec<_> = candidates.iter().map(|id| units[id]).collect();
    for left in 0..candidate_units.len() {
        for right in (left + 1)..candidate_units.len() {
            for left_path in &candidate_units[left].edit_scope {
                for right_path in &candidate_units[right].edit_scope {
                    if let Some(resource) = overlap_path(left_path, right_path) {
                        resources.entry(resource).or_default().extend([
                            candidate_units[left].work.id,
                            candidate_units[right].work.id,
                        ]);
                    }
                }
            }
        }
    }
    let mut locks: BTreeMap<WorkUnitId, Vec<&ResourceRequirement>> = BTreeMap::new();
    for seat in request.resources {
        if !units.contains_key(&seat.unit) {
            return Err(TeamResizeError::UnknownWork(seat.unit));
        }
        if candidates.contains(&seat.unit) {
            locks.entry(seat.unit).or_default().push(&seat.requirement);
        }
    }
    let lock_units: Vec<WorkUnitId> = locks.keys().copied().collect();
    for left in 0..lock_units.len() {
        for right in (left + 1)..lock_units.len() {
            let left_id = lock_units[left];
            let right_id = lock_units[right];
            for requirement in &locks[&left_id] {
                if locks[&right_id].iter().any(|other| {
                    resource_claims_conflict(
                        std::slice::from_ref(*requirement),
                        std::slice::from_ref(*other),
                    )
                }) {
                    resources
                        .entry(requirement.resource_id().to_string())
                        .or_default()
                        .extend([left_id, right_id]);
                }
            }
        }
    }

    Ok(OverlapEstimate {
        interfaces: interfaces
            .into_iter()
            .filter(|(_, group)| group.len() >= 2)
            .map(|((surface, contract), units)| InterfaceOverlap {
                surface,
                contract,
                units,
            })
            .collect(),
        tests: tests
            .into_iter()
            .filter(|(_, group)| group.len() >= 2)
            .map(|(test_method, units)| TestOverlap { test_method, units })
            .collect(),
        resources: resources
            .into_iter()
            .filter(|(_, group)| group.len() >= 2)
            .map(|(resource, units)| ResourceOverlap { resource, units })
            .collect(),
    })
}

fn add_contract(
    groups: &mut BTreeMap<(String, String), BTreeSet<WorkUnitId>>,
    candidates: &BTreeSet<WorkUnitId>,
    surface: &str,
    contract: &str,
    unit: WorkUnitId,
) {
    if surface.trim().is_empty() || contract.trim().is_empty() || !candidates.contains(&unit) {
        return;
    }
    groups
        .entry((surface.to_owned(), contract.to_owned()))
        .or_default()
        .insert(unit);
}

fn add_test(groups: &mut BTreeMap<String, BTreeSet<WorkUnitId>>, method: &str, unit: WorkUnitId) {
    if method.trim().is_empty() {
        return;
    }
    groups.entry(method.to_owned()).or_default().insert(unit);
}

fn overlap_path(left: &str, right: &str) -> Option<String> {
    if left == right {
        Some(left.to_owned())
    } else if left
        .strip_prefix(right)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        Some(right.to_owned())
    } else if right
        .strip_prefix(left)
        .is_some_and(|rest| rest.starts_with('/'))
    {
        Some(left.to_owned())
    } else {
        None
    }
}

fn overlap_reasons(overlap: &OverlapEstimate) -> Vec<CoordinationReason> {
    let mut reasons = Vec::new();
    reasons.extend(
        overlap
            .interfaces
            .iter()
            .map(|item| CoordinationReason::SharedContract {
                surface: item.surface.clone(),
                contract: item.contract.clone(),
            }),
    );
    reasons.extend(
        overlap
            .resources
            .iter()
            .map(|item| CoordinationReason::SharedResource {
                resource: item.resource.clone(),
            }),
    );
    reasons.extend(
        overlap
            .tests
            .iter()
            .map(|item| CoordinationReason::SharedTest {
                test_method: item.test_method.clone(),
            }),
    );
    reasons
}

fn reason_units(reason: &CoordinationReason, overlap: &OverlapEstimate) -> BTreeSet<WorkUnitId> {
    match reason {
        CoordinationReason::SharedContract { surface, contract } => overlap
            .interfaces
            .iter()
            .find(|item| item.surface == *surface && item.contract == *contract)
            .map(|item| item.units.clone())
            .unwrap_or_default(),
        CoordinationReason::SharedResource { resource } => overlap
            .resources
            .iter()
            .find(|item| item.resource == *resource)
            .map(|item| item.units.clone())
            .unwrap_or_default(),
        CoordinationReason::SharedTest { test_method } => overlap
            .tests
            .iter()
            .find(|item| item.test_method == *test_method)
            .map(|item| item.units.clone())
            .unwrap_or_default(),
    }
}

fn disjoint_links(
    overlap: &OverlapEstimate,
    prerequisites: &BTreeMap<WorkUnitId, BTreeSet<WorkUnitId>>,
) -> BTreeMap<WorkUnitId, BTreeMap<WorkUnitId, BTreeSet<CoordinationReason>>> {
    let mut links: BTreeMap<WorkUnitId, BTreeMap<WorkUnitId, BTreeSet<CoordinationReason>>> =
        BTreeMap::new();
    for reason in overlap_reasons(overlap) {
        let members: Vec<WorkUnitId> = reason_units(&reason, overlap).into_iter().collect();
        for left in 0..members.len() {
            for right in (left + 1)..members.len() {
                if connected(members[left], members[right], prerequisites) {
                    continue;
                }
                links
                    .entry(members[left])
                    .or_default()
                    .entry(members[right])
                    .or_default()
                    .insert(reason.clone());
                links
                    .entry(members[right])
                    .or_default()
                    .entry(members[left])
                    .or_default()
                    .insert(reason.clone());
            }
        }
    }
    links
}

fn connected(
    left: WorkUnitId,
    right: WorkUnitId,
    prerequisites: &BTreeMap<WorkUnitId, BTreeSet<WorkUnitId>>,
) -> bool {
    reaches(left, right, prerequisites) || reaches(right, left, prerequisites)
}

fn reaches(
    from: WorkUnitId,
    target: WorkUnitId,
    prerequisites: &BTreeMap<WorkUnitId, BTreeSet<WorkUnitId>>,
) -> bool {
    let mut stack = vec![from];
    let mut seen = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        for prerequisite in prerequisites.get(&id).into_iter().flatten() {
            if *prerequisite == target {
                return true;
            }
            stack.push(*prerequisite);
        }
    }
    false
}
