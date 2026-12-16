//! Durable schedule observations, dispatch reservations, and worker-pool bounds.
//!
//! A node is marked running in the same transaction as its attempt lease. Quota
//! stays in the user ledger, so the engine reserves it after this commit and
//! rolls the grant back when admission fails. Dispatch consume is a second
//! step. An expired lease is reclaimable only while that consume has not
//! happened. After consume, the row stays running so an uncertain attempt
//! cannot be leased twice.

use std::num::NonZeroU32;
use std::str::FromStr;

use arma_domain::{
    AttemptAction, AttemptId, AttemptLifecycle, AttemptOutcome, AttemptState, LeaseId,
    NodeScheduleState, ReservationId, RootTaskId, StrategyNodeId, TaskAction, TaskPhase, TaskState,
    UtcTimestamp, WorkUnitId,
};
use rusqlite::{OptionalExtension, Transaction, params};

use crate::{AgentLease, Store, StoreError, locking::begin_write};

/// Slots a root task may occupy at once. `critical_reserve` slots stay
/// unavailable to ordinary work so a full ordinary queue cannot take the last
/// seat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerPoolBounds {
    pub capacity: NonZeroU32,
    pub critical_reserve: u32,
}

/// One stored observation. Pending nodes have no row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleNodeRecord {
    pub node_id: StrategyNodeId,
    pub state: NodeScheduleState,
    pub attempt_id: Option<AttemptId>,
    pub lease_id: Option<LeaseId>,
    pub reservation_id: Option<ReservationId>,
    pub worker: Option<String>,
    pub dispatched: bool,
    pub cancel_requested: bool,
    pub critical: bool,
    pub updated_at: UtcTimestamp,
}

/// A running grant joined to its live lease and dispatch reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleGrantRecord {
    pub node_id: StrategyNodeId,
    pub attempt_id: AttemptId,
    pub work_unit_id: WorkUnitId,
    pub lease: AgentLease,
    pub dispatch_id: ReservationId,
    pub reservation_id: Option<ReservationId>,
    pub critical: bool,
    pub dispatched: bool,
    pub cancel_requested: bool,
}

/// Inputs for one atomic lease grant. The pool bounds already installed for
/// the root task decide whether the slot exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleGrantRequest {
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub attempt_id: AttemptId,
    pub work_unit_id: WorkUnitId,
    pub worker: String,
    pub now: UtcTimestamp,
    pub expires_at: UtcTimestamp,
    pub critical: bool,
}

/// A new pending attempt for a loop node whose previous attempt finished
/// failed and is not retryable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopAttemptAdmission {
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub finished_attempt: AttemptId,
    pub work_unit_id: WorkUnitId,
    pub next_attempt: AttemptId,
    pub now: UtcTimestamp,
}

/// Result of asking a node to stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleCancel {
    /// The node is cancelled and holds no lease. Any quota id still needs
    /// [`crate::QuotaLedger::settle`] as not executed.
    Cancelled {
        reservation_id: Option<ReservationId>,
    },
    /// Dispatch was already consumed. The node stays running.
    DeferredInFlight,
    AlreadyTerminal(NodeScheduleState),
}

impl Store {
    /// Record the pool for a root task. Repeating the same bounds is a no-op.
    pub fn install_worker_pool(
        &mut self,
        root_task_id: RootTaskId,
        pool: WorkerPoolBounds,
    ) -> Result<(), StoreError> {
        if pool.critical_reserve > pool.capacity.get() {
            return Err(StoreError::InvalidWorkerPool);
        }
        let root = root_task_id.to_string();
        let exists: bool = self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1)",
            [&root],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::CheckpointTaskMissing(root_task_id));
        }
        let tx = begin_write(&mut self.connection)?;
        tx.execute(
            "INSERT INTO schedule_pools (root_task_id, capacity, critical_reserve)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(root_task_id) DO NOTHING",
            params![
                root,
                i64::from(pool.capacity.get()),
                i64::from(pool.critical_reserve)
            ],
        )?;
        let (capacity, reserve): (i64, i64) = tx.query_row(
            "SELECT capacity, critical_reserve FROM schedule_pools WHERE root_task_id = ?1",
            [&root],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if capacity != i64::from(pool.capacity.get()) || reserve != i64::from(pool.critical_reserve)
        {
            return Err(StoreError::WorkerPoolConflict);
        }
        tx.commit()?;
        Ok(())
    }

    /// Observations that have left pending, in node-id order.
    pub fn schedule_nodes(
        &self,
        root_task_id: RootTaskId,
    ) -> Result<Vec<ScheduleNodeRecord>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT node_id, state, attempt_id, lease_id, reservation_id, worker,
                    dispatched, cancel_requested, critical, updated_at_ms
             FROM schedule_nodes WHERE root_task_id = ?1 ORDER BY node_id",
        )?;
        let rows = statement.query_map([root_task_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
            ))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (
                node_id,
                state,
                attempt_id,
                lease_id,
                reservation_id,
                worker,
                dispatched,
                cancel_requested,
                critical,
                updated_at,
            ) = row?;
            records.push(ScheduleNodeRecord {
                node_id: parse_id(node_id)?,
                state: parse_state(&state)?,
                attempt_id: parse_opt(attempt_id)?,
                lease_id: parse_opt(lease_id)?,
                reservation_id: parse_opt(reservation_id)?,
                worker,
                dispatched: dispatched == 1,
                cancel_requested: cancel_requested == 1,
                critical: critical == 1,
                updated_at: UtcTimestamp::from_unix_millis(updated_at),
            });
        }
        Ok(records)
    }

    /// Load the running grant for a node, including its lease row.
    pub fn schedule_grant(
        &self,
        root_task_id: RootTaskId,
        node_id: StrategyNodeId,
    ) -> Result<Option<ScheduleGrantRecord>, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT n.attempt_id, n.reservation_id, n.dispatched, n.cancel_requested,
                        n.critical, a.work_unit_id, l.lease_id, l.worker, l.acquired_at_ms,
                        l.heartbeat_at_ms, l.expires_at_ms, d.id
                 FROM schedule_nodes n
                 JOIN attempts a ON a.id = n.attempt_id
                 JOIN attempt_leases l
                   ON l.attempt_id = n.attempt_id AND l.lease_id = n.lease_id
                 JOIN dispatch_reservations d
                   ON d.root_task_id = n.root_task_id AND d.node_id = n.node_id
                  AND d.lease_id = n.lease_id AND d.status != 'released'
                 WHERE n.root_task_id = ?1 AND n.node_id = ?2 AND n.state = 'running'",
                params![root_task_id.to_string(), node_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, String>(11)?,
                    ))
                },
            )
            .optional()?;
        let Some(row) = row else {
            return Ok(None);
        };
        let attempt_id = parse_id(row.0)?;
        Ok(Some(ScheduleGrantRecord {
            node_id,
            attempt_id,
            work_unit_id: parse_id(row.5)?,
            lease: AgentLease {
                id: parse_id(row.6)?,
                attempt_id,
                worker: row.7,
                acquired_at: UtcTimestamp::from_unix_millis(row.8),
                heartbeat_at: UtcTimestamp::from_unix_millis(row.9),
                expires_at: UtcTimestamp::from_unix_millis(row.10),
            },
            dispatch_id: parse_id(row.11)?,
            reservation_id: parse_opt(row.1)?,
            critical: row.4 == 1,
            dispatched: row.2 == 1,
            cancel_requested: row.3 == 1,
        }))
    }

    /// Claim a pool slot and an attempt lease, or return `None` when the slot
    /// or the attempt is already taken. The node is running only after commit.
    pub fn grant_schedule_slot(
        &mut self,
        request: &ScheduleGrantRequest,
    ) -> Result<Option<ScheduleGrantRecord>, StoreError> {
        if request.worker.trim().is_empty() {
            return Err(StoreError::EmptyLeaseWorker);
        }
        if request.expires_at <= request.now {
            return Err(StoreError::InvalidLeaseInterval);
        }
        let tx = begin_write(&mut self.connection)?;
        let root = request.root_task_id.to_string();
        let node = request.node_id.to_string();
        let attempt = request.attempt_id.to_string();
        let pool: Option<(i64, i64)> = tx
            .query_row(
                "SELECT capacity, critical_reserve FROM schedule_pools WHERE root_task_id = ?1",
                [&root],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((capacity, reserve)) = pool else {
            return Err(StoreError::InvalidSchedule);
        };
        let observed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM schedule_nodes WHERE root_task_id = ?1 AND node_id = ?2)",
            params![root, node],
            |row| row.get(0),
        )?;
        if observed {
            return Ok(None);
        }
        let already_dispatched: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM dispatch_reservations
                WHERE attempt_id = ?1 AND status = 'dispatched'
             )",
            [&attempt],
            |row| row.get(0),
        )?;
        if already_dispatched {
            return Ok(None);
        }
        let work_unit: Option<String> = tx
            .query_row(
                "SELECT work_unit_id FROM attempts WHERE id = ?1 AND root_task_id = ?2",
                params![attempt, root],
                |row| row.get(0),
            )
            .optional()?;
        if work_unit.as_deref() != Some(request.work_unit_id.to_string().as_str()) {
            return Err(StoreError::InvalidSchedule);
        }
        let (ordinary, critical_running) = running_counts(&tx, &root)?;
        if !slot_available(
            ordinary,
            critical_running,
            capacity,
            reserve,
            request.critical,
        ) {
            return Ok(None);
        }

        let lease_id = LeaseId::generate();
        let dispatch_id = ReservationId::generate();
        let acquired = request.now.unix_millis();
        let claimed = tx.execute(
            "INSERT INTO attempt_leases (attempt_id, lease_id, worker, acquired_at_ms,
                                         heartbeat_at_ms, expires_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?4, ?5
             WHERE NOT EXISTS (SELECT 1 FROM team_attempts WHERE attempt_id = ?1)
             ON CONFLICT (attempt_id) DO UPDATE SET
                 lease_id = excluded.lease_id, worker = excluded.worker,
                 acquired_at_ms = excluded.acquired_at_ms,
                 heartbeat_at_ms = excluded.heartbeat_at_ms,
                 expires_at_ms = excluded.expires_at_ms
             WHERE attempt_leases.expires_at_ms <= excluded.acquired_at_ms",
            params![
                attempt,
                lease_id.to_string(),
                request.worker,
                acquired,
                request.expires_at.unix_millis()
            ],
        )?;
        if claimed != 1 {
            return Ok(None);
        }
        start_attempt(&tx, request)?;
        start_work_unit(&tx, request)?;
        tx.execute(
            "INSERT INTO schedule_nodes (
                root_task_id, node_id, state, attempt_id, lease_id, reservation_id, worker,
                dispatched, cancel_requested, critical, updated_at_ms
             ) VALUES (?1, ?2, 'running', ?3, ?4, NULL, ?5, 0, 0, ?6, ?7)",
            params![
                root,
                node,
                attempt,
                lease_id.to_string(),
                request.worker,
                i64::from(u8::from(request.critical)),
                acquired
            ],
        )?;
        tx.execute(
            "INSERT INTO dispatch_reservations (
                id, root_task_id, node_id, attempt_id, lease_id, worker, critical, status,
                created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'reserved', ?8)",
            params![
                dispatch_id.to_string(),
                root,
                node,
                attempt,
                lease_id.to_string(),
                request.worker,
                i64::from(u8::from(request.critical)),
                acquired
            ],
        )?;
        tx.commit()?;
        Ok(Some(ScheduleGrantRecord {
            node_id: request.node_id,
            attempt_id: request.attempt_id,
            work_unit_id: request.work_unit_id,
            lease: AgentLease {
                id: lease_id,
                attempt_id: request.attempt_id,
                worker: request.worker.clone(),
                acquired_at: request.now,
                heartbeat_at: request.now,
                expires_at: request.expires_at,
            },
            dispatch_id,
            reservation_id: None,
            critical: request.critical,
            dispatched: false,
            cancel_requested: false,
        }))
    }

    /// Attach the quota hold that was reserved for an undispatched grant.
    pub fn note_schedule_reservation(
        &mut self,
        root_task_id: RootTaskId,
        node_id: StrategyNodeId,
        lease_id: LeaseId,
        reservation_id: ReservationId,
    ) -> Result<(), StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let current: Option<Option<String>> = tx
            .query_row(
                "SELECT reservation_id FROM schedule_nodes
                 WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'running'
                   AND dispatched = 0 AND lease_id = ?3",
                params![
                    root_task_id.to_string(),
                    node_id.to_string(),
                    lease_id.to_string()
                ],
                |row| row.get(0),
            )
            .optional()?;
        let Some(current) = current else {
            return Err(StoreError::InvalidSchedule);
        };
        if let Some(current) = current {
            if current == reservation_id.to_string() {
                tx.commit()?;
                return Ok(());
            }
            return Err(StoreError::InvalidSchedule);
        }
        let updated = tx.execute(
            "UPDATE schedule_nodes SET reservation_id = ?4
             WHERE root_task_id = ?1 AND node_id = ?2 AND lease_id = ?3
               AND state = 'running' AND dispatched = 0 AND reservation_id IS NULL",
            params![
                root_task_id.to_string(),
                node_id.to_string(),
                lease_id.to_string(),
                reservation_id.to_string()
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidSchedule);
        }
        tx.commit()?;
        Ok(())
    }

    /// Drop an undispatched running grant and its lease. Dispatched work is left
    /// untouched so an in-flight attempt cannot be leased again.
    pub fn rollback_undispatched(
        &mut self,
        root_task_id: RootTaskId,
        node_id: StrategyNodeId,
    ) -> Result<bool, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let removed = remove_undispatched(&tx, root_task_id, node_id)?;
        if removed {
            tx.commit()?;
        }
        Ok(removed)
    }

    /// Return undispatched grants whose lease is missing or due, to the pending set.
    pub fn reclaim_expired_schedule(
        &mut self,
        root_task_id: RootTaskId,
        now: UtcTimestamp,
    ) -> Result<Vec<StrategyNodeId>, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let mut statement = tx.prepare(
            "SELECT n.node_id
             FROM schedule_nodes n
             LEFT JOIN attempt_leases l
               ON l.attempt_id = n.attempt_id AND l.lease_id = n.lease_id
             WHERE n.root_task_id = ?1 AND n.state = 'running' AND n.dispatched = 0
               AND (l.lease_id IS NULL OR l.expires_at_ms <= ?2)",
        )?;
        let ids = statement
            .query_map(
                params![root_task_id.to_string(), now.unix_millis()],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut reclaimed = Vec::new();
        for id in ids {
            let node_id = parse_id(id)?;
            if remove_undispatched(&tx, root_task_id, node_id)? {
                reclaimed.push(node_id);
            }
        }
        tx.commit()?;
        Ok(reclaimed)
    }

    /// Delete a lease that no schedule, consumed dispatch or team assignment owns.
    pub fn release_orphan_lease(&mut self, attempt_id: AttemptId) -> Result<bool, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let attempt = attempt_id.to_string();
        let owned: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM schedule_nodes WHERE attempt_id = ?1)
                 OR EXISTS(SELECT 1 FROM team_attempts WHERE attempt_id = ?1 AND is_current = 1)",
            [&attempt],
            |row| row.get(0),
        )?;
        let consumed: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM dispatch_reservations
                WHERE attempt_id = ?1 AND status = 'dispatched'
             )",
            [&attempt],
            |row| row.get(0),
        )?;
        if owned || consumed {
            return Ok(false);
        }
        let deleted = tx.execute(
            "DELETE FROM attempt_leases WHERE attempt_id = ?1",
            [&attempt],
        )?;
        tx.execute(
            "UPDATE dispatch_reservations SET status = 'released'
             WHERE attempt_id = ?1 AND status = 'reserved'",
            [&attempt],
        )?;
        tx.commit()?;
        Ok(deleted == 1)
    }

    /// Mark the dispatch reservation consumed. A repeat for the same lease is
    /// successful and does not issue another reservation.
    pub fn mark_schedule_dispatched(
        &mut self,
        root_task_id: RootTaskId,
        node_id: StrategyNodeId,
        lease_id: LeaseId,
    ) -> Result<bool, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let root = root_task_id.to_string();
        let node = node_id.to_string();
        let lease = lease_id.to_string();
        let state: Option<(i64, String)> = tx
            .query_row(
                "SELECT dispatched, lease_id FROM schedule_nodes
                 WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'running'",
                params![root, node],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((dispatched, stored_lease)) = state else {
            return Ok(false);
        };
        if stored_lease != lease {
            return Ok(false);
        }
        if dispatched == 0 {
            let updated = tx.execute(
                "UPDATE schedule_nodes SET dispatched = 1
                 WHERE root_task_id = ?1 AND node_id = ?2 AND lease_id = ?3
                   AND state = 'running' AND dispatched = 0",
                params![root, node, lease],
            )?;
            if updated != 1 {
                return Ok(false);
            }
            tx.execute(
                "UPDATE dispatch_reservations SET status = 'dispatched'
                 WHERE root_task_id = ?1 AND node_id = ?2 AND lease_id = ?3
                   AND status = 'reserved'",
                params![root, node, lease],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    /// Cancel a pending or undispatched node. Dispatched work stays running and
    /// records the request without releasing its lock.
    pub fn cancel_schedule_node(
        &mut self,
        root_task_id: RootTaskId,
        node_id: StrategyNodeId,
        attempt: Option<(AttemptId, WorkUnitId)>,
        now: UtcTimestamp,
    ) -> Result<ScheduleCancel, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let current = load_node(&tx, root_task_id, node_id)?;
        let outcome = match current {
            Some(record) if is_terminal(record.state) => {
                ScheduleCancel::AlreadyTerminal(record.state)
            }
            Some(record) if record.state == NodeScheduleState::Running && record.dispatched => {
                tx.execute(
                    "UPDATE schedule_nodes SET cancel_requested = 1, updated_at_ms = ?3
                     WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'running'",
                    params![
                        root_task_id.to_string(),
                        node_id.to_string(),
                        now.unix_millis()
                    ],
                )?;
                ScheduleCancel::DeferredInFlight
            }
            Some(record) => {
                let reservation_id = record.reservation_id;
                if record.state == NodeScheduleState::Running {
                    remove_undispatched(&tx, root_task_id, node_id)?;
                }
                insert_cancelled(&tx, root_task_id, node_id, record.attempt_id, now)?;
                if let Some(attempt_id) = record.attempt_id {
                    let work_unit = work_unit_of(&tx, attempt_id)?;
                    finish_attempt(
                        &tx,
                        root_task_id,
                        attempt_id,
                        work_unit,
                        AttemptOutcome::Cancelled,
                    )?;
                    cancel_work_unit(&tx, root_task_id, work_unit)?;
                }
                ScheduleCancel::Cancelled { reservation_id }
            }
            None => {
                insert_cancelled(&tx, root_task_id, node_id, attempt.map(|(id, _)| id), now)?;
                if let Some((attempt_id, work_unit)) = attempt {
                    finish_attempt(
                        &tx,
                        root_task_id,
                        attempt_id,
                        work_unit,
                        AttemptOutcome::Cancelled,
                    )?;
                    cancel_work_unit(&tx, root_task_id, work_unit)?;
                }
                ScheduleCancel::Cancelled {
                    reservation_id: None,
                }
            }
        };
        tx.commit()?;
        Ok(outcome)
    }

    /// Record a definitive node outcome and release its lease. The dispatch
    /// reservation stays consumed when it was already dispatched.
    pub fn finish_schedule_node(
        &mut self,
        root_task_id: RootTaskId,
        node_id: StrategyNodeId,
        state: NodeScheduleState,
        now: UtcTimestamp,
    ) -> Result<bool, StoreError> {
        let outcome = match state {
            NodeScheduleState::Succeeded => AttemptOutcome::Succeeded,
            NodeScheduleState::Failed => AttemptOutcome::Failed { retryable: false },
            NodeScheduleState::Cancelled => AttemptOutcome::Cancelled,
            NodeScheduleState::Running => return Err(StoreError::InvalidSchedule),
        };
        let label = state_label(state);
        let tx = begin_write(&mut self.connection)?;
        let Some(record) = load_node(&tx, root_task_id, node_id)? else {
            return Ok(false);
        };
        if record.state != NodeScheduleState::Running {
            return Ok(false);
        }
        let Some(attempt_id) = record.attempt_id else {
            return Err(StoreError::InvalidSchedule);
        };
        let work_unit = work_unit_of(&tx, attempt_id)?;
        if let Some(lease_id) = record.lease_id {
            tx.execute(
                "DELETE FROM attempt_leases WHERE attempt_id = ?1 AND lease_id = ?2",
                params![attempt_id.to_string(), lease_id.to_string()],
            )?;
        }
        tx.execute(
            "UPDATE dispatch_reservations SET status = 'released'
             WHERE root_task_id = ?1 AND node_id = ?2 AND status = 'reserved'",
            params![root_task_id.to_string(), node_id.to_string()],
        )?;
        let updated = tx.execute(
            "UPDATE schedule_nodes
             SET state = ?3, cancel_requested = 0, updated_at_ms = ?4
             WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'running'",
            params![
                root_task_id.to_string(),
                node_id.to_string(),
                label,
                now.unix_millis()
            ],
        )?;
        if updated != 1 {
            return Ok(false);
        }
        finish_attempt(&tx, root_task_id, attempt_id, work_unit, outcome)?;
        match state {
            NodeScheduleState::Succeeded => {
                verify_work_unit(&tx, root_task_id, work_unit)?;
            }
            NodeScheduleState::Failed => fail_work_unit(&tx, root_task_id, work_unit)?,
            NodeScheduleState::Cancelled => cancel_work_unit(&tx, root_task_id, work_unit)?,
            NodeScheduleState::Running => {}
        }
        tx.commit()?;
        Ok(true)
    }

    /// Open another attempt after a loop attempt finished failed and not
    /// retryable. The finished attempt stays failed. The node returns to
    /// pending, the work unit is reopened, and the live dispatch row is
    /// released so the next grant can take the node. A still-running
    /// dispatched attempt is left in place.
    pub fn admit_next_loop_attempt(
        &mut self,
        admission: &LoopAttemptAdmission,
    ) -> Result<(), StoreError> {
        if admission.next_attempt == admission.finished_attempt {
            return Err(StoreError::InvalidSchedule);
        }
        let tx = begin_write(&mut self.connection)?;
        let Some(record) = load_node(&tx, admission.root_task_id, admission.node_id)? else {
            return Err(StoreError::InvalidSchedule);
        };
        if record.state != NodeScheduleState::Failed
            || record.attempt_id != Some(admission.finished_attempt)
        {
            return Err(StoreError::InvalidSchedule);
        }
        let work_unit = work_unit_of(&tx, admission.finished_attempt)?;
        if work_unit != admission.work_unit_id {
            return Err(StoreError::InvalidSchedule);
        }
        if !matches!(
            load_attempt_state(&tx, admission.finished_attempt)?,
            Some(AttemptState::Finished(AttemptOutcome::Failed {
                retryable: false
            }))
        ) {
            return Err(StoreError::InvalidSchedule);
        }
        let mut work = load_work_state(&tx, admission.root_task_id, work_unit)?;
        if work != TaskState::Failed {
            return Err(StoreError::InvalidSchedule);
        }
        let next = admission.next_attempt.to_string();
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM attempts WHERE id = ?1)",
            [&next],
            |row| row.get(0),
        )?;
        if exists {
            return Err(StoreError::InvalidSchedule);
        }
        let released = tx.execute(
            "UPDATE dispatch_reservations SET status = 'released'
             WHERE root_task_id = ?1 AND node_id = ?2 AND attempt_id = ?3
               AND status = 'dispatched'",
            params![
                admission.root_task_id.to_string(),
                admission.node_id.to_string(),
                admission.finished_attempt.to_string()
            ],
        )?;
        if released != 1 {
            return Err(StoreError::InvalidSchedule);
        }
        let deleted = tx.execute(
            "DELETE FROM schedule_nodes
             WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'failed'
               AND attempt_id = ?3",
            params![
                admission.root_task_id.to_string(),
                admission.node_id.to_string(),
                admission.finished_attempt.to_string()
            ],
        )?;
        if deleted != 1 {
            return Err(StoreError::InvalidSchedule);
        }
        work.apply(TaskAction::Reopen)
            .map_err(|_| StoreError::InvalidSchedule)?;
        save_work_state(&tx, admission.root_task_id, work_unit, work)?;
        tx.execute(
            "INSERT INTO attempts
                (id, work_unit_id, root_task_id, session_id, created_at_ms, state_json)
             VALUES (?1, ?2, ?3, NULL, ?4, NULL)",
            params![
                next,
                work_unit.to_string(),
                admission.root_task_id.to_string(),
                admission.now.unix_millis()
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn running_counts(tx: &Transaction<'_>, root: &str) -> Result<(i64, i64), StoreError> {
    let counts = tx.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN critical = 0 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN critical = 1 THEN 1 ELSE 0 END), 0)
         FROM schedule_nodes
         WHERE root_task_id = ?1 AND state = 'running'",
        [root],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(counts)
}

fn slot_available(
    ordinary: i64,
    critical: i64,
    capacity: i64,
    reserve: i64,
    want_critical: bool,
) -> bool {
    let occupied = ordinary + critical;
    if occupied >= capacity {
        return false;
    }
    want_critical || ordinary < capacity - reserve
}

fn start_attempt(tx: &Transaction<'_>, request: &ScheduleGrantRequest) -> Result<(), StoreError> {
    let state = load_attempt_state(tx, request.attempt_id)?;
    let next = advance_attempt(
        request.attempt_id,
        request.work_unit_id,
        state,
        AttemptAction::Start,
    )?;
    save_attempt_state(tx, request.root_task_id, request.attempt_id, next)
}

fn start_work_unit(tx: &Transaction<'_>, request: &ScheduleGrantRequest) -> Result<(), StoreError> {
    let state = load_work_state(tx, request.root_task_id, request.work_unit_id)?;
    let next = advance_work(state, WorkStep::Start)?;
    save_work_state(tx, request.root_task_id, request.work_unit_id, next)
}

fn finish_attempt(
    tx: &Transaction<'_>,
    root: RootTaskId,
    attempt: AttemptId,
    work_unit: WorkUnitId,
    outcome: AttemptOutcome,
) -> Result<(), StoreError> {
    let state = load_attempt_state(tx, attempt)?;
    let action = match state.unwrap_or(AttemptState::Pending) {
        AttemptState::Pending => AttemptAction::CancelPending,
        _ => AttemptAction::Finish(outcome),
    };
    let next = advance_attempt(attempt, work_unit, state, action)?;
    save_attempt_state(tx, root, attempt, next)
}

fn load_attempt_state(
    tx: &Transaction<'_>,
    attempt: AttemptId,
) -> Result<Option<AttemptState>, StoreError> {
    let json: Option<String> = tx.query_row(
        "SELECT state_json FROM attempts WHERE id = ?1",
        [attempt.to_string()],
        |row| row.get(0),
    )?;
    json.map(|json| serde_json::from_str(&json).map_err(StoreError::from))
        .transpose()
}

fn save_attempt_state(
    tx: &Transaction<'_>,
    root: RootTaskId,
    attempt: AttemptId,
    state: AttemptState,
) -> Result<(), StoreError> {
    let updated = tx.execute(
        "UPDATE attempts SET state_json = ?1 WHERE id = ?2 AND root_task_id = ?3",
        params![
            serde_json::to_string(&state)?,
            attempt.to_string(),
            root.to_string()
        ],
    )?;
    if updated != 1 {
        return Err(StoreError::InvalidSchedule);
    }
    Ok(())
}

fn load_work_state(
    tx: &Transaction<'_>,
    root: RootTaskId,
    work_unit: WorkUnitId,
) -> Result<TaskState, StoreError> {
    let json: Option<String> = tx.query_row(
        "SELECT state_json FROM work_units WHERE id = ?1 AND root_task_id = ?2",
        params![work_unit.to_string(), root.to_string()],
        |row| row.get(0),
    )?;
    match json {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(TaskState::default()),
    }
}

fn save_work_state(
    tx: &Transaction<'_>,
    root: RootTaskId,
    work_unit: WorkUnitId,
    state: TaskState,
) -> Result<(), StoreError> {
    let updated = tx.execute(
        "UPDATE work_units SET state_json = ?1 WHERE id = ?2 AND root_task_id = ?3",
        params![
            serde_json::to_string(&state)?,
            work_unit.to_string(),
            root.to_string()
        ],
    )?;
    if updated != 1 {
        return Err(StoreError::InvalidSchedule);
    }
    Ok(())
}

fn work_unit_of(tx: &Transaction<'_>, attempt: AttemptId) -> Result<WorkUnitId, StoreError> {
    let id: String = tx.query_row(
        "SELECT work_unit_id FROM attempts WHERE id = ?1",
        [attempt.to_string()],
        |row| row.get(0),
    )?;
    parse_id(id)
}

fn verify_work_unit(
    tx: &Transaction<'_>,
    root: RootTaskId,
    work_unit: WorkUnitId,
) -> Result<(), StoreError> {
    let next = advance_work(load_work_state(tx, root, work_unit)?, WorkStep::Succeed)?;
    save_work_state(tx, root, work_unit, next)
}

fn fail_work_unit(
    tx: &Transaction<'_>,
    root: RootTaskId,
    work_unit: WorkUnitId,
) -> Result<(), StoreError> {
    let next = advance_work(load_work_state(tx, root, work_unit)?, WorkStep::Fail)?;
    save_work_state(tx, root, work_unit, next)
}

fn cancel_work_unit(
    tx: &Transaction<'_>,
    root: RootTaskId,
    work_unit: WorkUnitId,
) -> Result<(), StoreError> {
    let next = advance_work(load_work_state(tx, root, work_unit)?, WorkStep::Cancel)?;
    save_work_state(tx, root, work_unit, next)
}

enum WorkStep {
    Start,
    Succeed,
    Fail,
    Cancel,
}

fn advance_work(mut state: TaskState, step: WorkStep) -> Result<TaskState, StoreError> {
    let invalid = |_| StoreError::InvalidSchedule;
    match step {
        WorkStep::Start => loop {
            let action = match state {
                TaskState::Active(TaskPhase::Running | TaskPhase::Verifying) => return Ok(state),
                TaskState::Active(TaskPhase::Received | TaskPhase::Reopened) => TaskAction::Plan,
                TaskState::Active(TaskPhase::Planning) => TaskAction::MarkReady,
                TaskState::Active(TaskPhase::WaitingForCapacity) => TaskAction::CapacityAvailable,
                TaskState::Active(TaskPhase::Ready) => TaskAction::Start,
                _ => return Err(StoreError::InvalidSchedule),
            };
            state.apply(action).map_err(invalid)?;
        },
        WorkStep::Succeed => {
            if matches!(state, TaskState::Active(TaskPhase::Verifying)) {
                return Ok(state);
            }
            state.apply(TaskAction::Verify).map_err(invalid)?;
            Ok(state)
        }
        WorkStep::Fail => {
            if matches!(state, TaskState::Failed) {
                return Ok(state);
            }
            state.apply(TaskAction::Fail).map_err(invalid)?;
            Ok(state)
        }
        WorkStep::Cancel => {
            if matches!(state, TaskState::Cancelled) {
                return Ok(state);
            }
            state.apply(TaskAction::Cancel).map_err(invalid)?;
            Ok(state)
        }
    }
}

fn advance_attempt(
    attempt: AttemptId,
    work_unit: WorkUnitId,
    current: Option<AttemptState>,
    action: AttemptAction,
) -> Result<AttemptState, StoreError> {
    let current = current.unwrap_or(AttemptState::Pending);
    if matches!(
        (current, action),
        (AttemptState::Running, AttemptAction::Start)
            | (
                AttemptState::Finished(AttemptOutcome::Cancelled),
                AttemptAction::CancelPending
            )
    ) {
        return Ok(current);
    }
    if let (AttemptState::Finished(done), AttemptAction::Finish(next)) = (current, action)
        && done == next
    {
        return Ok(current);
    }
    if let (AttemptState::Pending, AttemptAction::Finish(AttemptOutcome::Cancelled)) =
        (current, action)
    {
        let mut life = AttemptLifecycle::at(attempt, work_unit, current);
        life.apply(AttemptAction::CancelPending)
            .map_err(|_| StoreError::InvalidSchedule)?;
        return Ok(life.state());
    }
    let mut life = AttemptLifecycle::at(attempt, work_unit, current);
    life.apply(action)
        .map_err(|_| StoreError::InvalidSchedule)?;
    Ok(life.state())
}

fn load_node(
    tx: &Transaction<'_>,
    root: RootTaskId,
    node: StrategyNodeId,
) -> Result<Option<ScheduleNodeRecord>, StoreError> {
    let row = tx
        .query_row(
            "SELECT state, attempt_id, lease_id, reservation_id, worker, dispatched,
                    cancel_requested, critical, updated_at_ms
             FROM schedule_nodes WHERE root_task_id = ?1 AND node_id = ?2",
            params![root.to_string(), node.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    Ok(Some(ScheduleNodeRecord {
        node_id: node,
        state: parse_state(&row.0)?,
        attempt_id: parse_opt(row.1)?,
        lease_id: parse_opt(row.2)?,
        reservation_id: parse_opt(row.3)?,
        worker: row.4,
        dispatched: row.5 == 1,
        cancel_requested: row.6 == 1,
        critical: row.7 == 1,
        updated_at: UtcTimestamp::from_unix_millis(row.8),
    }))
}

fn remove_undispatched(
    tx: &Transaction<'_>,
    root: RootTaskId,
    node: StrategyNodeId,
) -> Result<bool, StoreError> {
    let Some(record) = load_node(tx, root, node)? else {
        return Ok(false);
    };
    if record.state != NodeScheduleState::Running || record.dispatched {
        return Ok(false);
    }
    if let (Some(attempt_id), Some(lease_id)) = (record.attempt_id, record.lease_id) {
        tx.execute(
            "DELETE FROM attempt_leases WHERE attempt_id = ?1 AND lease_id = ?2",
            params![attempt_id.to_string(), lease_id.to_string()],
        )?;
    }
    tx.execute(
        "UPDATE dispatch_reservations SET status = 'released'
         WHERE root_task_id = ?1 AND node_id = ?2 AND status = 'reserved'",
        params![root.to_string(), node.to_string()],
    )?;
    tx.execute(
        "DELETE FROM schedule_nodes
         WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'running' AND dispatched = 0",
        params![root.to_string(), node.to_string()],
    )?;
    Ok(true)
}

fn insert_cancelled(
    tx: &Transaction<'_>,
    root: RootTaskId,
    node: StrategyNodeId,
    attempt: Option<AttemptId>,
    now: UtcTimestamp,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO schedule_nodes (
            root_task_id, node_id, state, attempt_id, lease_id, reservation_id, worker,
            dispatched, cancel_requested, critical, updated_at_ms
         ) VALUES (?1, ?2, 'cancelled', ?3, NULL, NULL, NULL, 0, 0, 0, ?4)
         ON CONFLICT(root_task_id, node_id) DO UPDATE SET
            state = 'cancelled',
            lease_id = NULL,
            worker = NULL,
            dispatched = 0,
            cancel_requested = 0,
            updated_at_ms = excluded.updated_at_ms",
        params![
            root.to_string(),
            node.to_string(),
            attempt.map(|id| id.to_string()),
            now.unix_millis()
        ],
    )?;
    Ok(())
}

fn is_terminal(state: NodeScheduleState) -> bool {
    matches!(
        state,
        NodeScheduleState::Succeeded | NodeScheduleState::Failed | NodeScheduleState::Cancelled
    )
}

fn state_label(state: NodeScheduleState) -> &'static str {
    match state {
        NodeScheduleState::Running => "running",
        NodeScheduleState::Succeeded => "succeeded",
        NodeScheduleState::Failed => "failed",
        NodeScheduleState::Cancelled => "cancelled",
    }
}

fn parse_state(value: &str) -> Result<NodeScheduleState, StoreError> {
    match value {
        "running" => Ok(NodeScheduleState::Running),
        "succeeded" => Ok(NodeScheduleState::Succeeded),
        "failed" => Ok(NodeScheduleState::Failed),
        "cancelled" => Ok(NodeScheduleState::Cancelled),
        _ => Err(StoreError::InvalidSchedule),
    }
}

fn parse_id<T: FromStr>(value: String) -> Result<T, StoreError> {
    value.parse().map_err(|_| StoreError::InvalidSchedule)
}

fn parse_opt<T: FromStr>(value: Option<String>) -> Result<Option<T>, StoreError> {
    value.map(parse_id).transpose()
}
