//! Durable acceptance revisions for root completion.
//!
//! Revision 1 is the pin. A change request appends the next revision and
//! records the nodes it invalidates. Those schedule rows are removed so a
//! succeeded node does not stay done. The root state moves when the lifecycle
//! allows it: a completed root is reopened, and a verifying root goes back
//! to planning.

use arma_domain::{
    AttemptId, CorrelationId, EventPayload, EventStreamId, RootTaskId, StrategyNodeId, TaskAction,
    TaskOutcomeRecord, TaskPhase, TaskState, UtcTimestamp, WorkUnitId,
};
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError, journal::append_next, locking::begin_write};

/// One stored acceptance revision. `contract_json` is the engine's criterion list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptanceRevision {
    pub revision: u32,
    pub supersedes: Option<u32>,
    pub change_request: Option<String>,
    pub contract_json: String,
}

impl Store {
    /// Store revision 1. A second pin is rejected.
    pub fn pin_acceptance_revision(
        &mut self,
        root_task_id: RootTaskId,
        contract_json: &str,
        now: UtcTimestamp,
    ) -> Result<AcceptanceRevision, StoreError> {
        if contract_json.trim().is_empty() {
            return Err(StoreError::InvalidAcceptance);
        }
        let root = root_task_id.to_string();
        let tx = begin_write(&mut self.connection)?;
        require_root(&tx, &root)?;
        let existing: i64 = tx.query_row(
            "SELECT COUNT(*) FROM acceptance_revisions WHERE root_task_id = ?1",
            [&root],
            |row| row.get(0),
        )?;
        if existing != 0 {
            return Err(StoreError::InvalidAcceptance);
        }
        tx.execute(
            "INSERT INTO acceptance_revisions (
                root_task_id, revision, supersedes, change_request, contract_json, created_at_ms
             ) VALUES (?1, 1, NULL, NULL, ?2, ?3)",
            params![root, contract_json, now.unix_millis()],
        )?;
        tx.commit()?;
        Ok(AcceptanceRevision {
            revision: 1,
            supersedes: None,
            change_request: None,
            contract_json: contract_json.to_owned(),
        })
    }

    /// Revisions in ascending order.
    pub fn acceptance_revisions(
        &self,
        root_task_id: RootTaskId,
    ) -> Result<Vec<AcceptanceRevision>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT revision, supersedes, change_request, contract_json
             FROM acceptance_revisions WHERE root_task_id = ?1 ORDER BY revision",
        )?;
        let rows = statement.query_map([root_task_id.to_string()], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut revisions = Vec::new();
        for row in rows {
            let (revision, supersedes, change_request, contract_json) = row?;
            revisions.push(AcceptanceRevision {
                revision: u32::try_from(revision).map_err(|_| StoreError::InvalidAcceptance)?,
                supersedes: supersedes
                    .map(u32::try_from)
                    .transpose()
                    .map_err(|_| StoreError::InvalidAcceptance)?,
                change_request,
                contract_json,
            });
        }
        Ok(revisions)
    }

    /// Nodes invalidated by one revision, in node-id order.
    pub fn invalidated_nodes(
        &self,
        root_task_id: RootTaskId,
        revision: u32,
    ) -> Result<Vec<StrategyNodeId>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT node_id FROM acceptance_invalidations
             WHERE root_task_id = ?1 AND revision = ?2 ORDER BY node_id",
        )?;
        let rows = statement.query_map(
            params![root_task_id.to_string(), i64::from(revision)],
            |row| row.get::<_, String>(0),
        )?;
        let mut nodes = Vec::new();
        for row in rows {
            nodes.push(row?.parse().map_err(|_| StoreError::InvalidAcceptance)?);
        }
        Ok(nodes)
    }

    /// Append the next revision, drop invalidated schedule rows, and move the root.
    ///
    /// A running node is left untouched and the revision is not stored.
    pub fn revise_acceptance(
        &mut self,
        root_task_id: RootTaskId,
        change_request: &str,
        contract_json: &str,
        invalidated: &[StrategyNodeId],
        now: UtcTimestamp,
    ) -> Result<(AcceptanceRevision, TaskState), StoreError> {
        let change_request = change_request.trim();
        if change_request.is_empty() || contract_json.trim().is_empty() {
            return Err(StoreError::InvalidAcceptance);
        }
        let root = root_task_id.to_string();
        let tx = begin_write(&mut self.connection)?;
        require_root(&tx, &root)?;
        let latest: Option<i64> = tx
            .query_row(
                "SELECT MAX(revision) FROM acceptance_revisions WHERE root_task_id = ?1",
                [&root],
                |row| row.get(0),
            )
            .optional()?;
        let Some(latest) = latest else {
            return Err(StoreError::InvalidAcceptance);
        };
        let revision = latest.checked_add(1).ok_or(StoreError::InvalidAcceptance)?;
        for node in invalidated {
            let running: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM schedule_nodes
                    WHERE root_task_id = ?1 AND node_id = ?2 AND state = 'running'
                 )",
                params![root, node.to_string()],
                |row| row.get(0),
            )?;
            if running {
                return Err(StoreError::InvalidAcceptance);
            }
        }
        tx.execute(
            "INSERT INTO acceptance_revisions (
                root_task_id, revision, supersedes, change_request, contract_json, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                root,
                revision,
                latest,
                change_request,
                contract_json,
                now.unix_millis()
            ],
        )?;
        for node in invalidated {
            invalidate_node(&tx, root_task_id, *node, revision)?;
        }
        let state = reopen_root(&tx, root_task_id, now)?;
        tx.commit()?;
        Ok((
            AcceptanceRevision {
                revision: u32::try_from(revision).map_err(|_| StoreError::InvalidAcceptance)?,
                supersedes: u32::try_from(latest).ok(),
                change_request: Some(change_request.to_owned()),
                contract_json: contract_json.to_owned(),
            },
            state,
        ))
    }

    /// Journal the legal path to [`TaskState::Completed`] and the outcome.
    pub fn complete_root_record(
        &mut self,
        outcome: &TaskOutcomeRecord,
        now: UtcTimestamp,
    ) -> Result<TaskState, StoreError> {
        let root = outcome.root_task_id;
        let tx = begin_write(&mut self.connection)?;
        require_root(&tx, &root.to_string())?;
        let mut state = load_root_state(&tx, root)?;
        if state == TaskState::Completed {
            tx.commit()?;
            return Ok(state);
        }
        let correlation = CorrelationId::generate();
        loop {
            if matches!(state, TaskState::Active(TaskPhase::Verifying)) {
                break;
            }
            let action = match state {
                TaskState::Active(TaskPhase::Received | TaskPhase::Reopened) => TaskAction::Plan,
                TaskState::Active(TaskPhase::Planning) => TaskAction::MarkReady,
                TaskState::Active(TaskPhase::WaitingForCapacity) => TaskAction::CapacityAvailable,
                TaskState::Active(TaskPhase::Ready) => TaskAction::Start,
                TaskState::Active(TaskPhase::Running) => TaskAction::Verify,
                _ => return Err(StoreError::InvalidAcceptance),
            };
            state
                .apply(action)
                .map_err(|_| StoreError::InvalidAcceptance)?;
            journal_root(&tx, root, correlation, now, state)?;
        }
        state
            .apply(TaskAction::Complete(arma_domain::CompletionStatus {
                required_work_complete: true,
                mandatory_criteria_passed: true,
            }))
            .map_err(|_| StoreError::InvalidAcceptance)?;
        journal_root(&tx, root, correlation, now, state)?;
        append_next(
            &tx,
            EventStreamId::RootTask(root),
            correlation,
            now,
            EventPayload::OutcomeRecorded(outcome.clone()),
        )?;
        tx.commit()?;
        Ok(state)
    }

    /// Current root phase. A missing `state_json` is [`TaskState::default`].
    pub fn root_task_state(&self, root_task_id: RootTaskId) -> Result<TaskState, StoreError> {
        load_root_state(&self.connection, root_task_id)
    }

    /// Current work-unit phase. A missing `state_json` is [`TaskState::default`].
    pub fn work_unit_state(
        &self,
        root_task_id: RootTaskId,
        work_unit_id: WorkUnitId,
    ) -> Result<TaskState, StoreError> {
        let json: Option<String> = self.connection.query_row(
            "SELECT state_json FROM work_units WHERE id = ?1 AND root_task_id = ?2",
            params![work_unit_id.to_string(), root_task_id.to_string()],
            |row| row.get(0),
        )?;
        decode_state(json)
    }
}

fn require_root(tx: &rusqlite::Connection, root: &str) -> Result<(), StoreError> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1)",
        [root],
        |row| row.get(0),
    )?;
    if exists {
        Ok(())
    } else {
        Err(StoreError::CheckpointTaskMissing(
            root.parse().map_err(|_| StoreError::InvalidAcceptance)?,
        ))
    }
}

fn load_root_state(
    connection: &rusqlite::Connection,
    root_task_id: RootTaskId,
) -> Result<TaskState, StoreError> {
    let json: Option<String> = connection.query_row(
        "SELECT state_json FROM root_tasks WHERE id = ?1",
        [root_task_id.to_string()],
        |row| row.get(0),
    )?;
    decode_state(json)
}

fn decode_state(json: Option<String>) -> Result<TaskState, StoreError> {
    match json {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(TaskState::default()),
    }
}

fn journal_root(
    tx: &rusqlite::Transaction<'_>,
    root: RootTaskId,
    correlation: CorrelationId,
    now: UtcTimestamp,
    state: TaskState,
) -> Result<(), StoreError> {
    append_next(
        tx,
        EventStreamId::RootTask(root),
        correlation,
        now,
        EventPayload::RootTaskState { state },
    )
}

fn reopen_root(
    tx: &rusqlite::Transaction<'_>,
    root: RootTaskId,
    now: UtcTimestamp,
) -> Result<TaskState, StoreError> {
    let mut state = load_root_state(tx, root)?;
    let action = match state {
        TaskState::Completed | TaskState::Failed | TaskState::Cancelled => Some(TaskAction::Reopen),
        TaskState::Active(TaskPhase::Verifying) => Some(TaskAction::NeedsChanges),
        _ => None,
    };
    if let Some(action) = action {
        state
            .apply(action)
            .map_err(|_| StoreError::InvalidAcceptance)?;
        journal_root(tx, root, CorrelationId::generate(), now, state)?;
    }
    Ok(state)
}

fn invalidate_node(
    tx: &rusqlite::Transaction<'_>,
    root: RootTaskId,
    node: StrategyNodeId,
    revision: i64,
) -> Result<(), StoreError> {
    let root_id = root.to_string();
    let node_id = node.to_string();
    let attempt: Option<Option<String>> = tx
        .query_row(
            "SELECT attempt_id FROM schedule_nodes WHERE root_task_id = ?1 AND node_id = ?2",
            params![root_id, node_id],
            |row| row.get(0),
        )
        .optional()?;
    tx.execute(
        "UPDATE dispatch_reservations SET status = 'released'
         WHERE root_task_id = ?1 AND node_id = ?2 AND status != 'released'",
        params![root_id, node_id],
    )?;
    if let Some(attempt) = attempt.flatten() {
        tx.execute(
            "DELETE FROM attempt_leases WHERE attempt_id = ?1",
            [&attempt],
        )?;
        let attempt_id = attempt.parse().map_err(|_| StoreError::InvalidAcceptance)?;
        invalidate_work_unit(tx, root, attempt_id)?;
    }
    tx.execute(
        "DELETE FROM schedule_nodes WHERE root_task_id = ?1 AND node_id = ?2 AND state != 'running'",
        params![root_id, node_id],
    )?;
    tx.execute(
        "INSERT INTO acceptance_invalidations (root_task_id, revision, node_id)
         VALUES (?1, ?2, ?3)",
        params![root_id, revision, node_id],
    )?;
    Ok(())
}

fn invalidate_work_unit(
    tx: &rusqlite::Transaction<'_>,
    root: RootTaskId,
    attempt: AttemptId,
) -> Result<(), StoreError> {
    let work: Option<String> = tx
        .query_row(
            "SELECT work_unit_id FROM attempts WHERE id = ?1 AND root_task_id = ?2",
            params![attempt.to_string(), root.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(work) = work else {
        return Ok(());
    };
    let work_id: WorkUnitId = work.parse().map_err(|_| StoreError::InvalidAcceptance)?;
    let json: Option<Option<String>> = tx
        .query_row(
            "SELECT state_json FROM work_units WHERE id = ?1 AND root_task_id = ?2",
            params![work_id.to_string(), root.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(json) = json else {
        return Ok(());
    };
    let mut state = match json {
        Some(json) => serde_json::from_str(&json)?,
        None => TaskState::default(),
    };
    let action = match state {
        TaskState::Active(TaskPhase::Verifying) => Some(TaskAction::NeedsChanges),
        TaskState::Completed | TaskState::Failed | TaskState::Cancelled => Some(TaskAction::Reopen),
        TaskState::Active(TaskPhase::Received | TaskPhase::Reopened) => Some(TaskAction::Plan),
        _ => None,
    };
    if let Some(action) = action {
        state
            .apply(action)
            .map_err(|_| StoreError::InvalidAcceptance)?;
        let updated = tx.execute(
            "UPDATE work_units SET state_json = ?1 WHERE id = ?2 AND root_task_id = ?3",
            params![
                serde_json::to_string(&state)?,
                work_id.to_string(),
                root.to_string()
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidAcceptance);
        }
    }
    Ok(())
}
