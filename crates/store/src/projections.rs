use arma_domain::{EventPayload, EventStreamId, NativeSessionRef, RootTaskId, RunEvent, Session};
use rusqlite::{Transaction, params};

use crate::{Store, StoreError, journal::read_event};

impl Store {
    /// Rebuild task and session projections from a stable journal snapshot.
    /// Failure rolls back the entire rebuild.
    pub fn rebuild_task_projections(&mut self) -> Result<(), StoreError> {
        let tx = crate::locking::begin_write(&mut self.connection)?;
        // Checkpoint and lease references remain valid after the replay.
        tx.pragma_update(None, "defer_foreign_keys", true)?;
        tx.execute_batch(
            "DELETE FROM attempts; DELETE FROM sessions; DELETE FROM work_units;
             DELETE FROM root_tasks; DELETE FROM projects;",
        )?;
        replay(&tx, apply)?;
        tx.commit()?;
        Ok(())
    }
}

pub(crate) fn replay(
    tx: &Transaction<'_>,
    apply: fn(&Transaction<'_>, &RunEvent) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let mut statement = tx.prepare("SELECT * FROM journal_events ORDER BY journal_position")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        apply(tx, &read_event(row)?)?;
    }
    Ok(())
}

pub(crate) fn apply(tx: &Transaction<'_>, event: &RunEvent) -> Result<(), StoreError> {
    match &event.payload {
        EventPayload::ProjectRecorded(project) => tx.execute(
            "INSERT INTO projects (id, name, created_at_ms) VALUES (?1, ?2, ?3)",
            params![project.id.to_string(), project.name, project.created_at.unix_millis()],
        )?,
        EventPayload::RootTaskRecorded(task) => tx.execute(
            "INSERT INTO root_tasks (id, project_id, objective, created_at_ms) VALUES (?1, ?2, ?3, ?4)",
            params![task.id.to_string(), task.project_id.to_string(), task.objective, task.created_at.unix_millis()],
        )?,
        EventPayload::WorkUnitRecorded(unit) => tx.execute(
            "INSERT INTO work_units (id, root_task_id, parent_id, objective, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![unit.id.to_string(), unit.root_task_id.to_string(), unit.parent_id.map(|id| id.to_string()),
                unit.objective, unit.created_at.unix_millis()],
        )?,
        EventPayload::SessionRecorded { root_task_id, session, native } => {
            insert_session(tx, *root_task_id, session, native.as_ref())?
        }
        EventPayload::NativeRolloverRecorded(record) => {
            insert_session(tx, record.source.root_task, &record.successor, Some(&record.native))?
        }
        EventPayload::NativeRolloverRebound(record) => {
            let updated = tx.execute("UPDATE sessions SET native_ref_json = ?1 WHERE id = ?2 AND root_task_id = ?3",
                params![serde_json::to_string(&record.native)?, record.successor.id.to_string(), record.source.root_task.to_string()])?;
            if updated != 1 {
                return Err(StoreError::RolloverConflict);
            }
            updated
        }
        EventPayload::AttemptRecorded { root_task_id, attempt } => tx.execute(
            "INSERT INTO attempts (id, work_unit_id, root_task_id, session_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![attempt.id.to_string(), attempt.work_unit_id.to_string(), root_task_id.to_string(),
                attempt.session_id.map(|id| id.to_string()), attempt.created_at.unix_millis()],
        )?,
        // Version 2 could journal state before any corresponding record existed.
        EventPayload::RootTaskState { state } => tx.execute(
            "UPDATE root_tasks SET state_json = ?1 WHERE id = ?2",
            params![serde_json::to_string(state)?, root_id(event)?],
        )?,
        EventPayload::WorkUnitState { id, state } => tx.execute(
            "UPDATE work_units SET state_json = ?1 WHERE id = ?2 AND root_task_id = ?3",
            params![serde_json::to_string(state)?, id.to_string(), root_id(event)?],
        )?,
        EventPayload::AttemptState { id, state } => tx.execute(
            "UPDATE attempts SET state_json = ?1 WHERE id = ?2 AND root_task_id = ?3",
            params![serde_json::to_string(state)?, id.to_string(), root_id(event)?],
        )?,
        _ => return Ok(()),
    };
    Ok(())
}

fn insert_session(
    tx: &Transaction<'_>,
    root: RootTaskId,
    session: &Session,
    native: Option<&NativeSessionRef>,
) -> Result<usize, StoreError> {
    Ok(tx.execute(
        "INSERT INTO sessions (id, work_unit_id, root_task_id, predecessor_id, created_at_ms, native_ref_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            session.id.to_string(), session.work_unit_id.to_string(), root.to_string(),
            session.predecessor_id.map(|id| id.to_string()), session.created_at.unix_millis(),
            native.map(serde_json::to_string).transpose()?,
        ],
    )?)
}

fn root_id(event: &RunEvent) -> Result<String, StoreError> {
    match event.stream_id {
        EventStreamId::RootTask(id) => Ok(id.to_string()),
        stream => Err(arma_domain::EventAdmissionError::StreamMismatch(stream).into()),
    }
}
