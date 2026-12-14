//! Durable scheduler for a [`StrategyPlan`](arma_domain::StrategyPlan).
//!
//! Eligibility comes from [`StrategyPlan::ready_set`](arma_domain::StrategyPlan::ready_set).
//! This module adds exclusive attempt leases, quota reservation before dispatch,
//! cancellation, and a bounded worker pool. It does not run the work unit.
//!
//! Invariants:
//! - A node is marked running only after its lease commit. That observation
//!   holds the node's resource claims. Terminal observations release them.
//! - Conflicting nodes of the same class are granted in author order, and the
//!   ready set is recomputed after each grant. Critical nodes are admitted
//!   before ordinary ones, and an ordinary node does not take a resource a
//!   still-ready critical node needs.
//! - Ordinary work cannot occupy the pool's critical reserve, so a queue of
//!   ordinary units cannot fill every slot.
//! - Quota is reserved before dispatch consume. A failed reserve rolls the
//!   undispatched grant back. Cancellation before consume releases the lease
//!   and settles the hold as not executed. Cancellation after consume leaves
//!   the node running, so the lock stays held and no prerequisite is satisfied.
//! - An expired lease is reclaimed only when dispatch was not consumed. After
//!   consume, the node stays running across restart so the attempt is not
//!   leased again. [`StrategyScheduleError::StartedBeforePrerequisite`](arma_domain::StrategyScheduleError::StartedBeforePrerequisite)
//!   and [`StrategyScheduleError::RunningResourceConflict`](arma_domain::StrategyScheduleError::RunningResourceConflict)
//!   stop new grants. Undispatched rows that cause them are rolled back.
//!
//! [`crate::solo::execute_solo`] calls [`authorize_dispatch`] for each
//! [`ScheduleOutcome::granted`] and [`ScheduleOutcome::resumed`] entry, then
//! [`finish`] with the attempt outcome. Dispatched cancellation stays in
//! flight until that finish. Retry uses a new attempt. A killed tool or merge
//! stays running until [`crate::recovery`] agrees on the artifact digest and
//! workspace revision.

use std::collections::HashSet;

use arma_domain::{
    AttemptId, NodeScheduleState, QuotaReservation, QuotaSettlement, ReservationId,
    ResourceRequirement, RootTaskId, StrategyNodeId, StrategyParentCaps, StrategyPlan,
    StrategyScheduleError, UtcTimestamp, WorkUnitId, resource_claims_conflict,
};
use arma_store::{
    AgentLease, QuotaLedger, QuotaRoundBounds, ScheduleCancel, ScheduleGrantRecord,
    ScheduleGrantRequest, ScheduleNodeRecord, Store, StoreError, WorkerPoolBounds,
};
use thiserror::Error;

/// One node the scheduler is allowed to start, with the attempt it must lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeAdmission {
    pub node: StrategyNodeId,
    pub attempt: AttemptId,
    pub work_unit: WorkUnitId,
    pub critical: bool,
    /// When set, the hold is reserved before the grant is returned and consumed
    /// by [`authorize_dispatch`]. The id must stay stable across restarts.
    pub reservation: Option<QuotaReservation>,
}

/// One scheduling pass. The caller supplies the clock.
#[derive(Debug, Clone, Copy)]
pub struct ScheduleRequest<'a> {
    pub plan: &'a StrategyPlan,
    pub parent: &'a StrategyParentCaps,
    pub pool: WorkerPoolBounds,
    pub worker: &'a str,
    pub now: UtcTimestamp,
    pub lease_expires_at: UtcTimestamp,
    pub admissions: &'a [NodeAdmission],
}

/// A lease the caller may dispatch. `resumed` grants survived a restart and
/// still need [`authorize_dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleGrant {
    pub node: StrategyNodeId,
    pub attempt: AttemptId,
    pub work_unit: WorkUnitId,
    pub lease: AgentLease,
    pub dispatch_id: ReservationId,
    pub reservation_id: Option<ReservationId>,
    pub critical: bool,
}

/// What a pass repaired before granting anything new.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduleReconcile {
    pub reclaimed: Vec<StrategyNodeId>,
    pub orphans_released: Vec<AttemptId>,
    /// Set when a corrupt observation still has dispatched work. No new node
    /// is granted in that pass.
    pub corrupt: Option<StrategyScheduleError>,
}

/// The pass result. `in_flight` nodes were already dispatched and stay running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleOutcome {
    pub granted: Vec<ScheduleGrant>,
    pub resumed: Vec<ScheduleGrant>,
    pub deferred_pool: Vec<StrategyNodeId>,
    pub deferred_quota: Vec<StrategyNodeId>,
    pub in_flight: Vec<StrategyNodeId>,
    pub reconcile: ScheduleReconcile,
}

/// How far cancellation got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Lease released, node cancelled, quota settled when a hold existed.
    Cancelled,
    /// Dispatch was consumed. The node stays running until [`finish`].
    DeferredInFlight,
    AlreadyTerminal(NodeScheduleState),
}

#[derive(Debug, Error)]
pub enum SchedulerError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Schedule(#[from] StrategyScheduleError),
    #[error("scheduler worker name must be nonempty")]
    EmptyWorker,
    #[error("lease deadline must be later than the schedule clock")]
    InvalidDeadline,
    #[error("admission list repeats node {0}")]
    DuplicateAdmission(StrategyNodeId),
    #[error("node {0} is not in the strategy plan")]
    UnknownNode(StrategyNodeId),
    #[error("node {0} is not running under the presented lease")]
    LeaseMismatch(StrategyNodeId),
    #[error("node {0} has no running schedule grant")]
    NotRunning(StrategyNodeId),
    #[error("node {0} was cancelled before dispatch")]
    CancelRequested(StrategyNodeId),
    #[error("quota ledger is required to reserve or settle a hold")]
    QuotaLedgerRequired,
    #[error("node {0} reservation does not match its admission")]
    ReservationMismatch(StrategyNodeId),
}

/// Reconcile, then grant every eligible node that fits the pool and quota.
pub fn schedule(
    store: &mut Store,
    ledger: Option<&mut QuotaLedger>,
    request: ScheduleRequest<'_>,
) -> Result<ScheduleOutcome, SchedulerError> {
    validate_request(&request)?;
    if ledger.is_none()
        && request
            .admissions
            .iter()
            .any(|admission| admission.reservation.is_some())
    {
        return Err(SchedulerError::QuotaLedgerRequired);
    }
    store.install_worker_pool(request.plan.root_task_id, request.pool)?;
    let mut tick = Tick::default();
    release_orphans(store, &request, &mut tick)?;
    tick.reconcile
        .reclaimed
        .extend(store.reclaim_expired_schedule(request.plan.root_task_id, request.now)?);
    if let Some(corrupt) = repair_corrupt(store, &request, &mut tick)? {
        tick.reconcile.corrupt = Some(corrupt);
        return finish_tick(store, request.plan.root_task_id, tick);
    }
    let mut ledger = ledger;
    resume_undispatched(store, &mut ledger, &request, &mut tick)?;
    grant_ready(store, &mut ledger, &request, &mut tick)?;
    finish_tick(store, request.plan.root_task_id, tick)
}

/// Consume the reserved quota, then mark the dispatch reservation consumed.
/// A repeat for the same lease does not consume a second hold.
pub fn authorize_dispatch(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    root_task_id: RootTaskId,
    node: StrategyNodeId,
    lease: &AgentLease,
    now: UtcTimestamp,
) -> Result<(), SchedulerError> {
    let Some(record) = store.schedule_grant(root_task_id, node)? else {
        return Err(SchedulerError::NotRunning(node));
    };
    if record.lease.id != lease.id || record.attempt_id != lease.attempt_id {
        return Err(SchedulerError::LeaseMismatch(node));
    }
    if record.dispatched {
        return Ok(());
    }
    if record.cancel_requested {
        return Err(SchedulerError::CancelRequested(node));
    }
    if let Some(reservation_id) = record.reservation_id {
        let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
        let hold = ledger
            .inspect_hold(reservation_id)?
            .ok_or(SchedulerError::ReservationMismatch(node))?;
        if !hold.dispatched {
            ledger.authorize_round_at(
                &hold.request,
                QuotaRoundBounds {
                    output_tokens: 0,
                    pico_usd: 0,
                },
                now,
            )?;
        }
    }
    if !store.mark_schedule_dispatched(root_task_id, node, lease.id)? {
        return Err(SchedulerError::LeaseMismatch(node));
    }
    Ok(())
}

/// Stop a node. Pending and undispatched work become [`NodeScheduleState::Cancelled`].
/// Dispatched work keeps its lock until [`finish`].
pub fn cancel(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    plan: &StrategyPlan,
    node: StrategyNodeId,
    attempt: Option<(AttemptId, WorkUnitId)>,
    now: UtcTimestamp,
) -> Result<CancelOutcome, SchedulerError> {
    if !plan.nodes.iter().any(|candidate| candidate.id == node) {
        return Err(SchedulerError::UnknownNode(node));
    }
    let effect = store.cancel_schedule_node(plan.root_task_id, node, attempt, now)?;
    match effect {
        ScheduleCancel::Cancelled { reservation_id } => {
            if let Some(reservation_id) = reservation_id {
                let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
                settle_unexecuted(ledger, reservation_id)?;
            }
            Ok(CancelOutcome::Cancelled)
        }
        ScheduleCancel::DeferredInFlight => Ok(CancelOutcome::DeferredInFlight),
        ScheduleCancel::AlreadyTerminal(state) => Ok(CancelOutcome::AlreadyTerminal(state)),
    }
}

/// Record a definitive outcome, release the lease, and free the pool slot.
/// Cancellation of an undispatched node settles its hold as not executed.
pub fn finish(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    root_task_id: RootTaskId,
    node: StrategyNodeId,
    outcome: NodeScheduleState,
    now: UtcTimestamp,
) -> Result<(), SchedulerError> {
    if matches!(outcome, NodeScheduleState::Running) {
        return Err(SchedulerError::NotRunning(node));
    }
    let Some(record) = store.schedule_grant(root_task_id, node)? else {
        return Err(SchedulerError::NotRunning(node));
    };
    let reservation_id = record.reservation_id;
    let dispatched = record.dispatched;
    if !store.finish_schedule_node(root_task_id, node, outcome, now)? {
        return Err(SchedulerError::NotRunning(node));
    }
    if !dispatched
        && outcome == NodeScheduleState::Cancelled
        && let Some(reservation_id) = reservation_id
    {
        let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
        settle_unexecuted(ledger, reservation_id)?;
    }
    Ok(())
}

#[derive(Default)]
struct Tick {
    granted: Vec<ScheduleGrant>,
    resumed: Vec<ScheduleGrant>,
    deferred_pool: Vec<StrategyNodeId>,
    deferred_quota: Vec<StrategyNodeId>,
    in_flight: Vec<StrategyNodeId>,
    reconcile: ScheduleReconcile,
    skipped: HashSet<StrategyNodeId>,
}

fn validate_request(request: &ScheduleRequest<'_>) -> Result<(), SchedulerError> {
    if request.worker.trim().is_empty() {
        return Err(SchedulerError::EmptyWorker);
    }
    if request.lease_expires_at <= request.now {
        return Err(SchedulerError::InvalidDeadline);
    }
    let mut seen = HashSet::new();
    for admission in request.admissions {
        if !seen.insert(admission.node) {
            return Err(SchedulerError::DuplicateAdmission(admission.node));
        }
    }
    Ok(())
}

fn release_orphans(
    store: &mut Store,
    request: &ScheduleRequest<'_>,
    tick: &mut Tick,
) -> Result<(), SchedulerError> {
    tick.reconcile
        .orphans_released
        .extend(store.release_unowned_leases(request.plan.root_task_id)?);
    for admission in request.admissions {
        if tick.reconcile.orphans_released.contains(&admission.attempt) {
            continue;
        }
        if store.release_orphan_lease(admission.attempt)? {
            tick.reconcile.orphans_released.push(admission.attempt);
        }
    }
    Ok(())
}

fn repair_corrupt(
    store: &mut Store,
    request: &ScheduleRequest<'_>,
    tick: &mut Tick,
) -> Result<Option<StrategyScheduleError>, SchedulerError> {
    loop {
        let records = store.schedule_nodes(request.plan.root_task_id)?;
        match request.plan.ready_set(request.parent, &snapshot(&records)) {
            Ok(_) => return Ok(None),
            Err(
                error @ StrategyScheduleError::StartedBeforePrerequisite { .. }
                | error @ StrategyScheduleError::RunningResourceConflict { .. },
            ) => {
                let mut repaired = false;
                for node in offenders(&error) {
                    if store.rollback_undispatched(request.plan.root_task_id, node)? {
                        tick.reconcile.reclaimed.push(node);
                        repaired = true;
                    }
                }
                if !repaired {
                    return Ok(Some(error));
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn offenders(error: &StrategyScheduleError) -> Vec<StrategyNodeId> {
    match error {
        StrategyScheduleError::StartedBeforePrerequisite { node, .. } => vec![*node],
        StrategyScheduleError::RunningResourceConflict { earlier, later } => {
            vec![*later, *earlier]
        }
        _ => Vec::new(),
    }
}

fn resume_undispatched(
    store: &mut Store,
    ledger: &mut Option<&mut QuotaLedger>,
    request: &ScheduleRequest<'_>,
    tick: &mut Tick,
) -> Result<(), SchedulerError> {
    let records = store.schedule_nodes(request.plan.root_task_id)?;
    let pending: Vec<ScheduleNodeRecord> = records
        .into_iter()
        .filter(|record| {
            record.state == NodeScheduleState::Running
                && !record.dispatched
                && !tick.skipped.contains(&record.node_id)
        })
        .collect();
    resume_with(store, reborrow_ledger(ledger), request, tick, &pending)
}

fn resume_with(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    request: &ScheduleRequest<'_>,
    tick: &mut Tick,
    pending: &[ScheduleNodeRecord],
) -> Result<(), SchedulerError> {
    for record in pending {
        if record.cancel_requested {
            let effect = store.cancel_schedule_node(
                request.plan.root_task_id,
                record.node_id,
                None,
                request.now,
            )?;
            if let ScheduleCancel::Cancelled { reservation_id } = effect
                && let Some(reservation_id) = reservation_id
            {
                let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
                settle_unexecuted(ledger, reservation_id)?;
            }
            tick.reconcile.reclaimed.push(record.node_id);
            continue;
        }
        let Some(grant) = store.schedule_grant(request.plan.root_task_id, record.node_id)? else {
            continue;
        };
        if grant.lease.expires_at <= request.now {
            continue;
        }
        let admission = request
            .admissions
            .iter()
            .find(|admission| admission.node == record.node_id);
        if let Some(admission) = admission
            && let Some(reservation) = &admission.reservation
        {
            if grant.reservation_id.is_some_and(|id| id != reservation.id) {
                return Err(SchedulerError::ReservationMismatch(record.node_id));
            }
            let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
            match ledger.reserve(reservation.clone(), request.now) {
                Ok(()) => store.note_schedule_reservation(
                    request.plan.root_task_id,
                    record.node_id,
                    grant.lease.id,
                    reservation.id,
                )?,
                Err(error) if quota_blocked(&error) => {
                    store.rollback_undispatched(request.plan.root_task_id, record.node_id)?;
                    tick.deferred_quota.push(record.node_id);
                    tick.skipped.insert(record.node_id);
                    tick.reconcile.reclaimed.push(record.node_id);
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
            tick.resumed.push(ScheduleGrant {
                reservation_id: Some(reservation.id),
                ..from_record(grant)
            });
            continue;
        }
        tick.resumed.push(from_record(grant));
    }
    Ok(())
}

fn grant_ready(
    store: &mut Store,
    ledger: &mut Option<&mut QuotaLedger>,
    request: &ScheduleRequest<'_>,
    tick: &mut Tick,
) -> Result<(), SchedulerError> {
    grant_with(store, reborrow_ledger(ledger), request, tick)
}

fn reborrow_ledger<'a>(ledger: &'a mut Option<&mut QuotaLedger>) -> Option<&'a mut QuotaLedger> {
    ledger.as_mut().map(|ledger| &mut **ledger)
}

fn grant_with(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    request: &ScheduleRequest<'_>,
    tick: &mut Tick,
) -> Result<(), SchedulerError> {
    loop {
        let records = store.schedule_nodes(request.plan.root_task_id)?;
        let ready = request
            .plan
            .ready_set(request.parent, &snapshot(&records))?;
        let Some(admission) = select(request, &records, &ready, &tick.skipped) else {
            for node in &ready {
                if tick.skipped.contains(node) {
                    continue;
                }
                let Some(admission) = find_admission(request, *node) else {
                    continue;
                };
                if !pool_allows(&records, request.pool, admission.critical) {
                    tick.deferred_pool.push(*node);
                }
            }
            break;
        };
        if admission.reservation.is_some() && ledger.is_none() {
            return Err(SchedulerError::QuotaLedgerRequired);
        }
        let Some(mut grant) = store.grant_schedule_slot(&ScheduleGrantRequest {
            root_task_id: request.plan.root_task_id,
            node_id: admission.node,
            attempt_id: admission.attempt,
            work_unit_id: admission.work_unit,
            worker: request.worker.to_owned(),
            now: request.now,
            expires_at: request.lease_expires_at,
            critical: admission.critical,
        })?
        else {
            tick.skipped.insert(admission.node);
            tick.deferred_pool.push(admission.node);
            continue;
        };
        if let Some(reservation) = &admission.reservation {
            let ledger = ledger.as_mut().ok_or(SchedulerError::QuotaLedgerRequired)?;
            match ledger.reserve(reservation.clone(), request.now) {
                Ok(()) => {
                    store.note_schedule_reservation(
                        request.plan.root_task_id,
                        admission.node,
                        grant.lease.id,
                        reservation.id,
                    )?;
                    grant.reservation_id = Some(reservation.id);
                }
                Err(error) if quota_blocked(&error) => {
                    store.rollback_undispatched(request.plan.root_task_id, admission.node)?;
                    tick.deferred_quota.push(admission.node);
                    tick.skipped.insert(admission.node);
                    continue;
                }
                Err(error) => return Err(error.into()),
            }
        }
        tick.granted.push(from_record(grant));
    }
    Ok(())
}

fn select<'a>(
    request: &'a ScheduleRequest<'_>,
    records: &[ScheduleNodeRecord],
    ready: &[StrategyNodeId],
    skipped: &HashSet<StrategyNodeId>,
) -> Option<&'a NodeAdmission> {
    let critical_ready: Vec<StrategyNodeId> = ready
        .iter()
        .copied()
        .filter(|node| find_admission(request, *node).is_some_and(|admission| admission.critical))
        .collect();
    let mut held = Vec::new();
    for node in ready {
        let Some(admission) = find_admission(request, *node) else {
            continue;
        };
        if !admission.critical {
            continue;
        }
        if skipped.contains(node)
            || held
                .iter()
                .any(|earlier| conflicts(request.plan, *earlier, *node))
        {
            held.push(*node);
            continue;
        }
        if !pool_allows(records, request.pool, true) {
            held.push(*node);
            continue;
        }
        return Some(admission);
    }
    for node in ready {
        let Some(admission) = find_admission(request, *node) else {
            continue;
        };
        if admission.critical {
            continue;
        }
        if critical_ready
            .iter()
            .any(|critical| conflicts(request.plan, *critical, *node))
        {
            continue;
        }
        if skipped.contains(node)
            || held
                .iter()
                .any(|earlier| conflicts(request.plan, *earlier, *node))
        {
            held.push(*node);
            continue;
        }
        if !pool_allows(records, request.pool, false) {
            held.push(*node);
            continue;
        }
        return Some(admission);
    }
    None
}

fn pool_allows(records: &[ScheduleNodeRecord], pool: WorkerPoolBounds, critical: bool) -> bool {
    let ordinary = records
        .iter()
        .filter(|record| record.state == NodeScheduleState::Running && !record.critical)
        .count();
    let critical_running = records
        .iter()
        .filter(|record| record.state == NodeScheduleState::Running && record.critical)
        .count();
    let capacity = usize::try_from(pool.capacity.get()).unwrap_or(usize::MAX);
    let reserve = usize::try_from(pool.critical_reserve).unwrap_or(usize::MAX);
    let occupied = ordinary + critical_running;
    if occupied >= capacity {
        return false;
    }
    critical || ordinary < capacity.saturating_sub(reserve)
}

fn conflicts(plan: &StrategyPlan, left: StrategyNodeId, right: StrategyNodeId) -> bool {
    resource_claims_conflict(resources(plan, left), resources(plan, right))
}

fn resources(plan: &StrategyPlan, node: StrategyNodeId) -> &[ResourceRequirement] {
    plan.nodes
        .iter()
        .find(|candidate| candidate.id == node)
        .map(|candidate| candidate.resources.as_slice())
        .unwrap_or(&[])
}

fn find_admission<'a>(
    request: &'a ScheduleRequest<'_>,
    node: StrategyNodeId,
) -> Option<&'a NodeAdmission> {
    request
        .admissions
        .iter()
        .find(|admission| admission.node == node)
}

fn snapshot(records: &[ScheduleNodeRecord]) -> arma_domain::ScheduleSnapshot {
    arma_domain::ScheduleSnapshot {
        nodes: records
            .iter()
            .map(|record| arma_domain::NodeObservation {
                id: record.node_id,
                state: record.state,
            })
            .collect(),
    }
}

fn from_record(record: ScheduleGrantRecord) -> ScheduleGrant {
    ScheduleGrant {
        node: record.node_id,
        attempt: record.attempt_id,
        work_unit: record.work_unit_id,
        lease: record.lease,
        dispatch_id: record.dispatch_id,
        reservation_id: record.reservation_id,
        critical: record.critical,
    }
}

fn finish_tick(
    store: &Store,
    root_task_id: RootTaskId,
    mut tick: Tick,
) -> Result<ScheduleOutcome, SchedulerError> {
    tick.in_flight = store
        .schedule_nodes(root_task_id)?
        .into_iter()
        .filter(|record| record.state == NodeScheduleState::Running && record.dispatched)
        .map(|record| record.node_id)
        .collect();
    Ok(ScheduleOutcome {
        granted: tick.granted,
        resumed: tick.resumed,
        deferred_pool: tick.deferred_pool,
        deferred_quota: tick.deferred_quota,
        in_flight: tick.in_flight,
        reconcile: tick.reconcile,
    })
}

fn settle_unexecuted(
    ledger: &mut QuotaLedger,
    reservation_id: ReservationId,
) -> Result<(), SchedulerError> {
    match ledger.inspect_hold(reservation_id)? {
        Some(hold) if hold.settled || hold.dispatched => Ok(()),
        Some(_) => {
            ledger.settle(reservation_id, QuotaSettlement::NotExecuted)?;
            Ok(())
        }
        None => Ok(()),
    }
}

fn quota_blocked(error: &StoreError) -> bool {
    matches!(
        error,
        StoreError::QuotaUnavailable
            | StoreError::QuotaReserveProtected
            | StoreError::QuotaBudgetExceeded
            | StoreError::QuotaDeferred { .. }
    )
}
