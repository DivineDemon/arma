//! Durable task-plan payloads keyed by root task.
//!
//! The store keeps opaque JSON text. Callers encode and decode planning records
//! outside this module so the original objective and criterion ids survive a restart.

use arma_domain::{RootTaskId, UtcTimestamp};
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError};

/// Loaded plan payload for one root task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTaskPlan {
    pub root_task_id: RootTaskId,
    pub current_version_id: String,
    pub payload: String,
    pub updated_at: UtcTimestamp,
}

impl Store {
    /// Insert or replace the planning payload for `root_task_id`.
    ///
    /// The root task must already exist. The payload is stored as given; this
    /// method does not rewrite JSON fields.
    pub fn save_task_plan(
        &mut self,
        root_task_id: RootTaskId,
        current_version_id: &str,
        payload: &str,
        updated_at: UtcTimestamp,
    ) -> Result<(), StoreError> {
        if current_version_id.trim().is_empty() || payload.trim().is_empty() {
            return Err(StoreError::InvalidTaskPlan);
        }
        let root = root_task_id.to_string();
        let tx = crate::locking::begin_write(&mut self.connection)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1)",
            [&root],
            |row| row.get(0),
        )?;
        if !exists {
            return Err(StoreError::CheckpointTaskMissing(root_task_id));
        }
        // Reject payloads that are not valid JSON objects without mutating them.
        let valid: bool = tx.query_row("SELECT json_valid(?1)", [payload], |row| row.get(0))?;
        if !valid {
            return Err(StoreError::InvalidTaskPlan);
        }
        tx.execute(
            "INSERT INTO task_plans (root_task_id, current_version_id, payload, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (root_task_id) DO UPDATE SET
                 current_version_id = excluded.current_version_id,
                 payload = excluded.payload,
                 updated_at = excluded.updated_at",
            params![root, current_version_id, payload, updated_at.unix_millis()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Load the last saved plan payload. Returns the exact stored text.
    pub fn load_task_plan(
        &self,
        root_task_id: RootTaskId,
    ) -> Result<Option<StoredTaskPlan>, StoreError> {
        let root = root_task_id.to_string();
        let row = self
            .connection
            .query_row(
                "SELECT current_version_id, payload, updated_at FROM task_plans
                 WHERE root_task_id = ?1",
                [&root],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        Ok(
            row.map(|(current_version_id, payload, updated_at)| StoredTaskPlan {
                root_task_id,
                current_version_id,
                payload,
                updated_at: UtcTimestamp::from_unix_millis(updated_at),
            }),
        )
    }
}
