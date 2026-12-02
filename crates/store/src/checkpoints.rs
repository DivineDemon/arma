use std::{io, path::PathBuf};

use arma_domain::{ArtifactRef, NativeSessionRef, RootTaskId, RunEvent, SessionId, TaskState};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::{Store, StoreError, artifacts::read_scoped_artifact, journal::read_event};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointArtifact {
    pub reference: ArtifactRef,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskCheckpoint {
    pub root_task_id: RootTaskId,
    /// Inclusive position in this state's journal when the snapshot was taken.
    pub journal_position: i64,
    pub state: Option<TaskState>,
    pub artifacts: Vec<CheckpointArtifact>,
    pub native_sessions: Vec<(SessionId, NativeSessionRef)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredTask {
    pub checkpoint: TaskCheckpoint,
    /// Root-task events committed after the checkpoint, in journal order.
    pub pending_events: Vec<RunEvent>,
}

impl Store {
    /// Replace the task's checkpoint with a consistent snapshot of its current
    /// projected state and native session references. The caller names the
    /// artifacts that recovery needs. Each is checked before the commit.
    pub fn save_checkpoint(
        &mut self,
        root_task_id: RootTaskId,
        artifacts: &[ArtifactRef],
    ) -> Result<i64, StoreError> {
        let root = root_task_id.to_string();
        let tx = crate::locking::begin_write(&mut self.connection)?;
        let (state, position): (Option<String>, i64) = tx
            .query_row(
                "SELECT state_json, (SELECT max(journal_position) FROM journal_events)
                 FROM root_tasks WHERE id = ?1",
                [&root],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(StoreError::CheckpointTaskMissing(root_task_id))?;
        let native_sessions = {
            let mut statement = tx.prepare(
                "SELECT id, native_ref_json FROM sessions
                 WHERE root_task_id = ?1 AND native_ref_json IS NOT NULL ORDER BY id",
            )?;
            let mut rows = statement.query([&root])?;
            let mut sessions = Vec::new();
            while let Some(row) = rows.next()? {
                let id = row
                    .get::<_, String>(0)?
                    .parse::<SessionId>()
                    .map_err(|_| StoreError::InvalidEventField("session_id"))?;
                let native =
                    serde_json::from_str::<NativeSessionRef>(row.get::<_, String>(1)?.as_str())
                        .map_err(StoreError::CheckpointJson)?;
                sessions.push((id, native));
            }
            sessions
        };
        for artifact in artifacts {
            crate::retention::ensure_retained(&tx, artifact.digest)?;
            read_scoped_artifact(&self.directory, artifact, &mut io::sink())?;
        }
        tx.execute(
            "INSERT INTO task_checkpoints (root_task_id, journal_position, state_json,
                                           artifacts_json, native_sessions_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (root_task_id) DO UPDATE SET
                 journal_position = excluded.journal_position,
                 state_json = excluded.state_json,
                 artifacts_json = excluded.artifacts_json,
                 native_sessions_json = excluded.native_sessions_json",
            params![
                root,
                position,
                state,
                serde_json::to_string(artifacts).map_err(StoreError::CheckpointJson)?,
                serde_json::to_string(&native_sessions).map_err(StoreError::CheckpointJson)?,
            ],
        )?;
        tx.commit()?;
        Ok(position)
    }

    /// Load the last committed checkpoint and the task's journal suffix from
    /// one read snapshot. The result can be used to reconstruct in-memory state.
    pub fn restore_checkpoint(
        &mut self,
        root_task_id: RootTaskId,
    ) -> Result<Option<RestoredTask>, StoreError> {
        let root = root_task_id.to_string();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let stored = tx
            .query_row(
                "SELECT journal_position, state_json, artifacts_json, native_sessions_json
                 FROM task_checkpoints WHERE root_task_id = ?1",
                [&root],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((position, state, artifacts, sessions)) = stored else {
            return Ok(None);
        };
        let state = state
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(StoreError::CheckpointJson)?;
        let references: Vec<ArtifactRef> =
            serde_json::from_str(&artifacts).map_err(StoreError::CheckpointJson)?;
        let native_sessions =
            serde_json::from_str(&sessions).map_err(StoreError::CheckpointJson)?;
        let artifacts = references
            .into_iter()
            .map(|reference| {
                crate::retention::ensure_retained(&tx, reference.digest)?;
                let path = read_scoped_artifact(&self.directory, &reference, &mut io::sink())?;
                Ok(CheckpointArtifact { reference, path })
            })
            .collect::<Result<_, StoreError>>()?;
        let pending_events = {
            let mut statement = tx.prepare(
                "SELECT * FROM journal_events
                 WHERE stream_kind = 'root_task' AND stream_id = ?1 AND journal_position > ?2
                 ORDER BY journal_position",
            )?;
            let mut rows = statement.query(params![root, position])?;
            let mut events = Vec::new();
            while let Some(row) = rows.next()? {
                events.push(read_event(row)?);
            }
            events
        };
        tx.commit()?;
        Ok(Some(RestoredTask {
            checkpoint: TaskCheckpoint {
                root_task_id,
                journal_position: position,
                state,
                artifacts,
                native_sessions,
            },
            pending_events,
        }))
    }
}
