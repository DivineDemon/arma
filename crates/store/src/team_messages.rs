//! Journal team assignments and fence their state changes with attempt leases.

use arma_domain::{
    AgentId, Attempt, AttemptId, CorrelationId, EventPayload, EventStreamId, IdempotencyKey,
    LeaseId, ModelRoute, ReasoningEffort, RootTaskId, RunEvent, StrategyNodeId, TeamAssignment,
    TeamAssignmentStatus, TeamAttemptPhase, TeamHierarchy, TeamMessageKind, TeamReassignmentReason,
    TeamResult, TeamTaskMessage, TeamWorker, TeamWorkerUpdate, TurnIdentity, UtcTimestamp,
    WorkUnit, WorkUnitId,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    FlightOpen, Store, StoreError,
    journal::{append_next, append_next_with_key, event_with_key},
    locking::begin_write,
};

pub struct TeamAssignmentOrder<'a> {
    pub work: &'a WorkUnit,
    pub manager: AgentId,
    pub engineer: AgentId,
    pub route: &'a ModelRoute,
    pub attempt: AttemptId,
    /// Admitted effort for this route. Empty when the quote did not name one.
    pub effort: Option<ReasoningEffort>,
    /// Compare-and-swap against the current attempt when replacing an assignment.
    pub replaces: Option<AttemptId>,
    pub key: IdempotencyKey,
    pub now: UtcTimestamp,
    pub expires_at: UtcTimestamp,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TeamMessageReceipt {
    Recorded(RunEvent),
    Replayed(RunEvent),
}

impl Store {
    /// Read root identity and this team's events from one journal snapshot.
    pub fn replay_team_status(
        &self,
        root: RootTaskId,
        node: StrategyNodeId,
    ) -> Result<Vec<RunEvent>, StoreError> {
        self.read_events(
            "WHERE stream_kind = 'root_task' AND stream_id = ?1 AND (
                json_extract(payload_json, '$.kind') = 'root_task_recorded'
                OR (json_extract(payload_json, '$.kind') = 'team_task_message'
                    AND json_extract(payload_json, '$.data.assignment.node_id') = ?2)
             ) ORDER BY stream_sequence",
            params![root.to_string(), node.to_string()],
        )
    }

    pub fn current_team_assignment(
        &self,
        work: WorkUnitId,
    ) -> Result<Option<TeamAssignmentStatus>, StoreError> {
        current(&self.connection, work)
    }

    /// Open a fresh attempt or replace a failed or lost pending assignment.
    /// The attempt, lease, projection and journal messages commit together.
    pub fn order_team_assignment(
        &mut self,
        hierarchy: &TeamHierarchy<'_>,
        order: TeamAssignmentOrder<'_>,
    ) -> Result<TeamMessageReceipt, StoreError> {
        let (root, node) = hierarchy.scope();
        let project = self.project.ok_or(StoreError::TeamConflict)?;
        if order.work.root_task_id != root
            || !hierarchy.can_assign(order.manager, order.work.id, order.engineer)
        {
            return Err(StoreError::TeamConflict);
        }
        let tx = begin_write(&mut self.connection)?;
        let stream = EventStreamId::RootTask(root);
        if let Some(event) = event_with_key(&tx, stream, order.key)? {
            let same = matches!(&event.payload, EventPayload::TeamTaskMessage(message)
                if message.assignment.project_id == project
                    && message.assignment.node_id == node
                    && message.assignment.work_unit_id == order.work.id
                    && message.assignment.manager == order.manager
                    && message.assignment.worker.agent == order.engineer
                    && message.assignment.worker.attempt == order.attempt
                    && message.assignment.route == *order.route
                    && message.assignment.effort == order.effort
                    && match message.message {
                        TeamMessageKind::Assigned { expires_at } => {
                            order.replaces.is_none() && expires_at == order.expires_at
                        }
                        TeamMessageKind::Reassigned { expires_at, replaces, .. } => {
                            order.replaces == Some(replaces) && expires_at == order.expires_at
                        }
                        _ => false,
                    }
            );
            return replay(event, same);
        }
        if order.expires_at <= order.now {
            return Err(StoreError::InvalidLeaseInterval);
        }
        let scoped: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1 AND project_id = ?2)",
            params![root.to_string(), project.to_string()],
            |row| row.get(0),
        )?;
        if !scoped {
            return Err(StoreError::TeamConflict);
        }
        let previous = current(&tx, order.work.id)?;
        let (correlation, message) = match (previous, order.replaces) {
            (None, None) => (
                CorrelationId::generate(),
                TeamMessageKind::Assigned {
                    expires_at: order.expires_at,
                },
            ),
            (Some(previous), Some(replaces))
                if previous.assignment.worker.attempt == replaces
                    && previous.assignment.node_id == node
                    && previous.assignment.manager == order.manager
                    && order.now >= previous.updated_at =>
            {
                let reason = retire_pending(&tx, &previous, order.now)?;
                (
                    previous.correlation,
                    TeamMessageKind::Reassigned {
                        expires_at: order.expires_at,
                        replaces,
                        reason,
                    },
                )
            }
            _ => return Err(StoreError::TeamConflict),
        };

        bind_work(&tx, order.work, stream, correlation, order.now)?;
        let assignment = TeamAssignment {
            project_id: project,
            root_task_id: root,
            node_id: node,
            work_unit_id: order.work.id,
            manager: order.manager,
            worker: TeamWorker {
                agent: order.engineer,
                attempt: order.attempt,
                lease: LeaseId::generate(),
            },
            route: order.route.clone(),
            effort: order.effort.clone(),
        };
        append_next(
            &tx,
            stream,
            correlation,
            order.now,
            EventPayload::AttemptRecorded {
                root_task_id: root,
                attempt: Attempt {
                    id: order.attempt,
                    work_unit_id: order.work.id,
                    session_id: None,
                    created_at: order.now,
                },
            },
        )?;
        tx.execute(
            "INSERT INTO attempt_leases (attempt_id, lease_id, worker, acquired_at_ms, heartbeat_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?4, ?5)",
            params![
                order.attempt.to_string(), assignment.worker.lease.to_string(), order.engineer.to_string(),
                order.now.unix_millis(), order.expires_at.unix_millis(),
            ],
        )?;
        let status = TeamAssignmentStatus {
            assignment: assignment.clone(),
            correlation,
            phase: TeamAttemptPhase::Assigned,
            updated_at: order.now,
        };
        tx.execute(
            "INSERT INTO team_attempts (attempt_id, work_unit_id, is_current, status_json)
             VALUES (?1, ?2, 1, ?3)",
            params![
                order.attempt.to_string(),
                order.work.id.to_string(),
                serde_json::to_string(&status)?
            ],
        )?;
        let event = append_message(
            &tx,
            status.correlation,
            order.key,
            order.now,
            assignment,
            message,
        )?;
        tx.commit()?;
        Ok(TeamMessageReceipt::Recorded(event))
    }

    /// Record one worker update against the exact assignment lease. Only a
    /// newly recorded Started update opens the execution boundary. A replay
    /// acknowledges delivery of the prior message.
    pub fn record_team_update(
        &mut self,
        worker: TeamWorker,
        key: IdempotencyKey,
        now: UtcTimestamp,
        update: TeamWorkerUpdate,
    ) -> Result<TeamMessageReceipt, StoreError> {
        let project = self.project.ok_or(StoreError::TeamConflict)?;
        let tx = begin_write(&mut self.connection)?;
        let (mut status, is_current) =
            load_status(&tx, "attempt_id = ?1", &worker.attempt.to_string())?
                .ok_or(StoreError::TeamConflict)?;
        if status.assignment.worker != worker || status.assignment.project_id != project {
            return Err(StoreError::TeamConflict);
        }
        let stream = EventStreamId::RootTask(status.assignment.root_task_id);
        if let Some(event) = event_with_key(&tx, stream, key)? {
            let same = matches!(&event.payload, EventPayload::TeamTaskMessage(message)
                if message.assignment == status.assignment
                    && matches!(&message.message, TeamMessageKind::Worker { update: old, .. } if old == &update));
            return replay(event, same);
        }
        if now < status.updated_at {
            return Err(StoreError::TeamConflict);
        }
        let active = is_current
            && lease_window(&tx, worker)?.is_some_and(|(heartbeat, expires)| {
                heartbeat <= now.unix_millis() && now.unix_millis() < expires
            });
        let late = !active && matches!(update, TeamWorkerUpdate::Result { .. });
        if !active && !late {
            return Err(StoreError::TeamConflict);
        }
        validate_update(&tx, &update)?;
        if active {
            status.phase = next_phase(status.phase, &update)?;
            status.updated_at = now;
            tx.execute(
                "UPDATE team_attempts SET status_json = ?1 WHERE attempt_id = ?2",
                params![serde_json::to_string(&status)?, worker.attempt.to_string()],
            )?;
            if matches!(update, TeamWorkerUpdate::Result { .. }) {
                drop_lease(&tx, worker)?;
            }
        }
        let event = append_message(
            &tx,
            status.correlation,
            key,
            now,
            status.assignment,
            TeamMessageKind::Worker { update, late },
        )?;
        tx.commit()?;
        Ok(TeamMessageReceipt::Recorded(event))
    }
}

pub(crate) fn current(
    connection: &Connection,
    unit: WorkUnitId,
) -> Result<Option<TeamAssignmentStatus>, StoreError> {
    Ok(load_status(
        connection,
        "work_unit_id = ?1 AND is_current = 1",
        &unit.to_string(),
    )?
    .map(|(status, _)| status))
}

fn load_status(
    connection: &Connection,
    filter: &str,
    id: &str,
) -> Result<Option<(TeamAssignmentStatus, bool)>, StoreError> {
    let stored: Option<(String, bool)> = connection
        .query_row(
            &format!("SELECT status_json, is_current FROM team_attempts WHERE {filter}"),
            [id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    stored
        .map(|(json, current)| Ok((serde_json::from_str(&json)?, current)))
        .transpose()
}

pub(crate) fn lease_window(
    connection: &Connection,
    worker: TeamWorker,
) -> Result<Option<(i64, i64)>, StoreError> {
    Ok(connection
        .query_row(
            "SELECT heartbeat_at_ms, expires_at_ms FROM attempt_leases
         WHERE attempt_id = ?1 AND lease_id = ?2 AND worker = ?3",
            params![
                worker.attempt.to_string(),
                worker.lease.to_string(),
                worker.agent.to_string()
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?)
}

pub(crate) fn check_turn(connection: &Connection, turn: &TurnIdentity) -> Result<(), StoreError> {
    if let Some((status, current)) =
        load_status(connection, "attempt_id = ?1", &turn.attempt.to_string())?
    {
        if status.assignment.route != turn.route {
            return Err(StoreError::TeamConflict);
        }
        check_started(
            connection,
            &status,
            current,
            crate::quota_admission::wall_time_ms()?,
        )?;
    }
    Ok(())
}

pub(crate) fn check_flight(connection: &Connection, flight: &FlightOpen) -> Result<(), StoreError> {
    if let Some((status, current)) = load_status(
        connection,
        "attempt_id = ?1",
        &flight.attempt_id.to_string(),
    )? {
        if status.assignment.root_task_id != flight.root_task_id
            || status.assignment.node_id != flight.node_id
            || status.assignment.worker.lease != flight.lease_id
        {
            return Err(StoreError::TeamConflict);
        }
        check_started(connection, &status, current, flight.now.unix_millis())?;
    }
    Ok(())
}

fn check_started(
    connection: &Connection,
    status: &TeamAssignmentStatus,
    current: bool,
    now_ms: i64,
) -> Result<(), StoreError> {
    if !current
        || status.phase != TeamAttemptPhase::Started
        || !lease_window(connection, status.assignment.worker)?
            .is_some_and(|(heartbeat, expires)| heartbeat <= now_ms && now_ms < expires)
    {
        return Err(StoreError::TeamConflict);
    }
    Ok(())
}

fn retire_pending(
    tx: &rusqlite::Transaction<'_>,
    status: &TeamAssignmentStatus,
    now: UtcTimestamp,
) -> Result<TeamReassignmentReason, StoreError> {
    let worker = status.assignment.worker;
    let reason = match status.phase {
        TeamAttemptPhase::FailedBeforeStart => TeamReassignmentReason::FailedBeforeStart,
        TeamAttemptPhase::Assigned | TeamAttemptPhase::Acknowledged
            if lease_window(tx, worker)?
                .is_none_or(|(_, expires)| now.unix_millis() >= expires) =>
        {
            TeamReassignmentReason::LeaseLost
        }
        _ => return Err(StoreError::UnsafeTeamReassignment),
    };
    let recorded_effect: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM provider_turns WHERE attempt_id = ?1)
             OR EXISTS(SELECT 1 FROM schedule_flights WHERE attempt_id = ?1)",
        [worker.attempt.to_string()],
        |row| row.get(0),
    )?;
    if recorded_effect {
        return Err(StoreError::UnsafeTeamReassignment);
    }
    drop_lease(tx, worker)?;
    tx.execute(
        "UPDATE team_attempts SET is_current = 0 WHERE attempt_id = ?1",
        [worker.attempt.to_string()],
    )?;
    Ok(reason)
}

fn drop_lease(tx: &rusqlite::Transaction<'_>, worker: TeamWorker) -> Result<(), StoreError> {
    tx.execute(
        "DELETE FROM attempt_leases WHERE attempt_id = ?1 AND lease_id = ?2",
        params![worker.attempt.to_string(), worker.lease.to_string()],
    )?;
    Ok(())
}

fn bind_work(
    tx: &rusqlite::Transaction<'_>,
    work: &WorkUnit,
    stream: EventStreamId,
    correlation: CorrelationId,
    now: UtcTimestamp,
) -> Result<(), StoreError> {
    let existing: Option<(String, Option<String>, String)> = tx
        .query_row(
            "SELECT root_task_id, parent_id, objective FROM work_units WHERE id = ?1",
            [work.id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    if let Some((root, parent, objective)) = existing {
        if root != work.root_task_id.to_string()
            || parent != work.parent_id.map(|id| id.to_string())
            || objective != work.objective
        {
            return Err(StoreError::TeamConflict);
        }
        let other_attempt: bool = tx.query_row(
            "SELECT EXISTS(
                 SELECT 1 FROM attempts a WHERE a.work_unit_id = ?1
                   AND NOT EXISTS(SELECT 1 FROM team_attempts t WHERE t.attempt_id = a.id)
             )",
            [work.id.to_string()],
            |row| row.get(0),
        )?;
        if other_attempt {
            return Err(StoreError::TeamConflict);
        }
        return Ok(());
    }
    append_next(
        tx,
        stream,
        correlation,
        now,
        EventPayload::WorkUnitRecorded(work.clone()),
    )
}

fn validate_update(
    tx: &rusqlite::Transaction<'_>,
    update: &TeamWorkerUpdate,
) -> Result<(), StoreError> {
    match update {
        TeamWorkerUpdate::Progress { summary, .. } if summary.trim().is_empty() => {
            return Err(StoreError::TeamConflict);
        }
        TeamWorkerUpdate::Escalation { reason, .. } if reason.trim().is_empty() => {
            return Err(StoreError::TeamConflict);
        }
        TeamWorkerUpdate::Result {
            outcome: TeamResult::Succeeded,
            evidence,
        } if evidence.is_empty() => {
            return Err(StoreError::TeamConflict);
        }
        _ => {}
    }
    for evidence in update.evidence() {
        crate::retention::ensure_retained(tx, evidence.digest)?;
        let registered: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM artifact_metadata
             WHERE digest = ?1 AND byte_length = ?2 AND media_type = ?3 AND provenance_json = ?4)",
            params![
                evidence.digest.0.as_slice(),
                evidence.byte_length.to_be_bytes(),
                evidence.media_type,
                serde_json::to_string(&evidence.provenance)?,
            ],
            |row| row.get(0),
        )?;
        if !registered {
            return Err(StoreError::TeamConflict);
        }
    }
    Ok(())
}

pub(crate) fn next_phase(
    phase: TeamAttemptPhase,
    update: &TeamWorkerUpdate,
) -> Result<TeamAttemptPhase, StoreError> {
    use TeamAttemptPhase::{Acknowledged, Assigned, FailedBeforeStart, Finished, Started};
    match (phase, update) {
        (Assigned, TeamWorkerUpdate::Acknowledged) => Ok(Acknowledged),
        (Acknowledged, TeamWorkerUpdate::Started) => Ok(Started),
        (Started, TeamWorkerUpdate::Progress { .. }) => Ok(Started),
        (Started, TeamWorkerUpdate::Result { outcome, .. }) => Ok(Finished(*outcome)),
        (
            Assigned | Acknowledged,
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Failed,
                ..
            },
        ) => Ok(FailedBeforeStart),
        (Assigned | Acknowledged | Started, TeamWorkerUpdate::Escalation { .. }) => Ok(phase),
        _ => Err(StoreError::TeamConflict),
    }
}

fn append_message(
    tx: &rusqlite::Transaction<'_>,
    correlation: CorrelationId,
    key: IdempotencyKey,
    now: UtcTimestamp,
    assignment: TeamAssignment,
    message: TeamMessageKind,
) -> Result<RunEvent, StoreError> {
    append_next_with_key(
        tx,
        EventStreamId::RootTask(assignment.root_task_id),
        correlation,
        key,
        now,
        EventPayload::TeamTaskMessage(Box::new(TeamTaskMessage {
            assignment,
            message,
        })),
    )
}

fn replay(event: RunEvent, same: bool) -> Result<TeamMessageReceipt, StoreError> {
    if same {
        Ok(TeamMessageReceipt::Replayed(event))
    } else {
        Err(StoreError::TeamConflict)
    }
}
