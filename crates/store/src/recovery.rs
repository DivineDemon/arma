//! Durable record of a non-idempotent tool or merge.
//!
//! The row is written before the side effect. A crash leaves it open. The same
//! attempt and key cannot start again until recovery marks it reconciled.

use arma_domain::{
    AttemptId, HandoffRevision, HandoffWorkspace, LeaseId, RootTaskId, Sha256Digest,
    StrategyNodeId, UtcTimestamp,
};
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError, locking::begin_write};

/// Which side effect the flight guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightKind {
    Tool,
    Merge,
}

/// How far recovery has got for one flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightStatus {
    Open,
    Committed,
    Reconciled,
    Divergent,
}

/// Result of asking to start an effect that may already have been started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightGate {
    /// No row existed. The caller may perform the effect once.
    Proceed,
    /// The artifact digest and workspace revision already agree. Do not perform it.
    Skip,
    /// The effect is uncertain or disagrees. Do not perform it.
    Blocked,
}

/// Identity of one tool or merge, recorded before the side effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightOpen {
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub attempt_id: AttemptId,
    pub lease_id: LeaseId,
    pub kind: FlightKind,
    pub idempotency_key: String,
    pub subject: String,
    pub before: HandoffWorkspace,
    pub now: UtcTimestamp,
}

/// Confirmed bytes for an open flight. The workspace revision is not bound yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightVisible {
    pub attempt_id: AttemptId,
    pub idempotency_key: String,
    pub subject: String,
    pub digest: Sha256Digest,
    pub byte_length: u64,
}

/// One stored flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlightRecord {
    pub id: String,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub attempt_id: AttemptId,
    pub lease_id: LeaseId,
    pub kind: FlightKind,
    pub idempotency_key: String,
    pub before: HandoffWorkspace,
    pub subject: String,
    pub visible_digest: Option<Sha256Digest>,
    pub visible_bytes: Option<u64>,
    pub status: FlightStatus,
}

/// A dispatched attempt that is still running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningAttempt {
    pub node_id: StrategyNodeId,
    pub attempt_id: AttemptId,
    pub lease_id: LeaseId,
    pub native: bool,
}

impl Store {
    /// Open a flight, or report the gate for the flight that already exists.
    /// A second open does not reset the row.
    pub fn admit_flight(&mut self, open: &FlightOpen) -> Result<FlightGate, StoreError> {
        validate_open(open)?;
        let before = serde_json::to_string(&open.before)?;
        let tx = begin_write(&mut self.connection)?;
        if let Some(existing) = load_flight(&tx, open.attempt_id, &open.idempotency_key)? {
            if existing.before != open.before {
                return Err(StoreError::InvalidSchedule);
            }
            tx.commit()?;
            return Ok(gate(existing.status));
        }
        crate::team_messages::check_flight(&tx, open)?;
        let id = format!("{}:{}", open.attempt_id, open.idempotency_key);
        let inserted = tx.execute(
            "INSERT INTO schedule_flights (
                id, root_task_id, node_id, attempt_id, lease_id, kind, idempotency_key,
                before_workspace_json, subject, visible_digest, visible_bytes, status,
                opened_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, 'open', ?10)",
            params![
                id,
                open.root_task_id.to_string(),
                open.node_id.to_string(),
                open.attempt_id.to_string(),
                open.lease_id.to_string(),
                kind_label(open.kind),
                open.idempotency_key,
                before,
                open.subject,
                open.now.unix_millis(),
            ],
        );
        match inserted {
            Ok(1) => {}
            Ok(_) => return Err(StoreError::InvalidSchedule),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if error.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                let Some(existing) = load_flight(&tx, open.attempt_id, &open.idempotency_key)?
                else {
                    return Err(StoreError::InvalidSchedule);
                };
                if existing.before != open.before {
                    return Err(StoreError::InvalidSchedule);
                }
                tx.commit()?;
                return Ok(gate(existing.status));
            }
            Err(error) => return Err(error.into()),
        }
        tx.commit()?;
        Ok(FlightGate::Proceed)
    }

    /// Record the bytes that were read back. The flight stays open until the
    /// workspace revision is reconciled or the executor commits the effect.
    pub fn note_flight_visible(&mut self, note: &FlightVisible) -> Result<(), StoreError> {
        if note.subject.trim().is_empty() || note.idempotency_key.is_empty() {
            return Err(StoreError::InvalidSchedule);
        }
        let byte_length =
            i64::try_from(note.byte_length).map_err(|_| StoreError::InvalidSchedule)?;
        let tx = begin_write(&mut self.connection)?;
        let Some(existing) = load_flight(&tx, note.attempt_id, &note.idempotency_key)? else {
            return Err(StoreError::InvalidSchedule);
        };
        if existing.status != FlightStatus::Open {
            return Err(StoreError::InvalidSchedule);
        }
        if let Some(digest) = existing.visible_digest {
            if digest != note.digest || existing.visible_bytes != Some(note.byte_length) {
                return Err(StoreError::InvalidSchedule);
            }
            tx.commit()?;
            return Ok(());
        }
        let updated = tx.execute(
            "UPDATE schedule_flights
             SET subject = ?3, visible_digest = ?4, visible_bytes = ?5
             WHERE attempt_id = ?1 AND idempotency_key = ?2 AND status = 'open'
               AND visible_digest IS NULL",
            params![
                note.attempt_id.to_string(),
                note.idempotency_key,
                note.subject,
                note.digest.0.to_vec(),
                byte_length,
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidSchedule);
        }
        tx.commit()?;
        Ok(())
    }

    /// The executor observed the write and continued. A crash after this still
    /// needs a workspace check before the effect may be skipped.
    pub fn commit_flight(
        &mut self,
        attempt_id: AttemptId,
        idempotency_key: &str,
    ) -> Result<(), StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let Some(existing) = load_flight(&tx, attempt_id, idempotency_key)? else {
            return Err(StoreError::InvalidSchedule);
        };
        if matches!(
            existing.status,
            FlightStatus::Committed | FlightStatus::Reconciled
        ) {
            tx.commit()?;
            return Ok(());
        }
        if existing.status != FlightStatus::Open || existing.visible_digest.is_none() {
            return Err(StoreError::InvalidSchedule);
        }
        let updated = tx.execute(
            "UPDATE schedule_flights SET status = 'committed'
             WHERE attempt_id = ?1 AND idempotency_key = ?2 AND status = 'open'
               AND visible_digest IS NOT NULL",
            params![attempt_id.to_string(), idempotency_key],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidSchedule);
        }
        tx.commit()?;
        Ok(())
    }

    /// Record the recovery decision. `committed` is set only by [`Self::commit_flight`].
    pub fn set_flight_status(
        &mut self,
        attempt_id: AttemptId,
        idempotency_key: &str,
        status: FlightStatus,
    ) -> Result<(), StoreError> {
        let label = match status {
            FlightStatus::Open => "open",
            FlightStatus::Reconciled => "reconciled",
            FlightStatus::Divergent => "divergent",
            FlightStatus::Committed => return Err(StoreError::InvalidSchedule),
        };
        let tx = begin_write(&mut self.connection)?;
        let updated = tx.execute(
            "UPDATE schedule_flights SET status = ?3
             WHERE attempt_id = ?1 AND idempotency_key = ?2",
            params![attempt_id.to_string(), idempotency_key, label],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidSchedule);
        }
        tx.commit()?;
        Ok(())
    }

    pub fn flight(
        &self,
        attempt_id: AttemptId,
        idempotency_key: &str,
    ) -> Result<Option<FlightRecord>, StoreError> {
        load_flight(&self.connection, attempt_id, idempotency_key)
    }

    pub fn schedule_flights(
        &self,
        root_task_id: RootTaskId,
    ) -> Result<Vec<FlightRecord>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, root_task_id, node_id, attempt_id, lease_id, kind, idempotency_key,
                    before_workspace_json, subject, visible_digest, visible_bytes, status
             FROM schedule_flights WHERE root_task_id = ?1
             ORDER BY idempotency_key, attempt_id",
        )?;
        let rows = statement.query_map(params![root_task_id.to_string()], map_flight)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Drop leases that no schedule, consumed dispatch or team assignment owns.
    pub fn release_unowned_leases(
        &mut self,
        root_task_id: RootTaskId,
    ) -> Result<Vec<AttemptId>, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let mut statement = tx.prepare(
            "SELECT l.attempt_id
             FROM attempt_leases AS l
             JOIN attempts AS a ON a.id = l.attempt_id
             WHERE a.root_task_id = ?1
               AND NOT EXISTS (
                   SELECT 1 FROM schedule_nodes AS n WHERE n.attempt_id = l.attempt_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM dispatch_reservations AS d
                   WHERE d.attempt_id = l.attempt_id AND d.status = 'dispatched'
               )
               AND NOT EXISTS (
                   SELECT 1 FROM team_attempts AS t
                   WHERE t.attempt_id = l.attempt_id AND t.is_current = 1
               )
             ORDER BY l.attempt_id",
        )?;
        let ids = statement
            .query_map(params![root_task_id.to_string()], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let mut released = Vec::new();
        for id in ids {
            let attempt = parse_attempt(&id)?;
            tx.execute("DELETE FROM attempt_leases WHERE attempt_id = ?1", [&id])?;
            tx.execute(
                "UPDATE dispatch_reservations SET status = 'released'
                 WHERE attempt_id = ?1 AND status = 'reserved'",
                [&id],
            )?;
            released.push(attempt);
        }
        tx.commit()?;
        Ok(released)
    }

    /// Dispatched attempts that are still running, including native sessions.
    pub fn running_attempts(
        &self,
        root_task_id: RootTaskId,
    ) -> Result<Vec<RunningAttempt>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT n.node_id, n.attempt_id, n.lease_id,
                    EXISTS(
                        SELECT 1 FROM attempts AS a
                        JOIN sessions AS s ON s.id = a.session_id
                        WHERE a.id = n.attempt_id AND s.native_ref_json IS NOT NULL
                    )
             FROM schedule_nodes AS n
             WHERE n.root_task_id = ?1 AND n.state = 'running' AND n.dispatched = 1
             ORDER BY n.node_id",
        )?;
        let rows = statement.query_map(params![root_task_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut attempts = Vec::new();
        for row in rows {
            let (node, attempt, lease, native) = row?;
            attempts.push(RunningAttempt {
                node_id: parse_node(&node)?,
                attempt_id: parse_attempt(&attempt)?,
                lease_id: parse_lease(&lease)?,
                native: native == 1,
            });
        }
        Ok(attempts)
    }
}

fn gate(status: FlightStatus) -> FlightGate {
    match status {
        FlightStatus::Reconciled => FlightGate::Skip,
        FlightStatus::Open | FlightStatus::Committed | FlightStatus::Divergent => {
            FlightGate::Blocked
        }
    }
}

fn validate_open(open: &FlightOpen) -> Result<(), StoreError> {
    if open.idempotency_key.is_empty()
        || open.idempotency_key.len() > 128
        || open.subject.trim().is_empty()
    {
        return Err(StoreError::InvalidSchedule);
    }
    if let HandoffRevision::Commit { object_id } = &open.before.revision
        && (!matches!(object_id.len(), 40 | 64)
            || !object_id.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(StoreError::InvalidSchedule);
    }
    Ok(())
}

fn load_flight(
    connection: &rusqlite::Connection,
    attempt_id: AttemptId,
    idempotency_key: &str,
) -> Result<Option<FlightRecord>, StoreError> {
    connection
        .query_row(
            "SELECT id, root_task_id, node_id, attempt_id, lease_id, kind, idempotency_key,
                    before_workspace_json, subject, visible_digest, visible_bytes, status
             FROM schedule_flights WHERE attempt_id = ?1 AND idempotency_key = ?2",
            params![attempt_id.to_string(), idempotency_key],
            map_flight,
        )
        .optional()
        .map_err(StoreError::from)
}

fn map_flight(row: &rusqlite::Row<'_>) -> rusqlite::Result<FlightRecord> {
    let digest: Option<Vec<u8>> = row.get(9)?;
    let bytes: Option<i64> = row.get(10)?;
    let before: String = row.get(7)?;
    let kind: String = row.get(5)?;
    let status: String = row.get(11)?;
    Ok(FlightRecord {
        id: row.get(0)?,
        root_task_id: row.get::<_, String>(1)?.parse().map_err(invalid)?,
        node_id: row.get::<_, String>(2)?.parse().map_err(invalid)?,
        attempt_id: row.get::<_, String>(3)?.parse().map_err(invalid)?,
        lease_id: row.get::<_, String>(4)?.parse().map_err(invalid)?,
        kind: parse_kind(&kind).map_err(invalid)?,
        idempotency_key: row.get(6)?,
        before: serde_json::from_str(&before).map_err(invalid)?,
        subject: row.get(8)?,
        visible_digest: digest
            .map(|bytes| bytes.try_into().map(Sha256Digest))
            .transpose()
            .map_err(invalid)?,
        visible_bytes: bytes.map(u64::try_from).transpose().map_err(invalid)?,
        status: parse_status(&status).map_err(invalid)?,
    })
}

fn invalid<T>(_: T) -> rusqlite::Error {
    rusqlite::Error::InvalidColumnType(0, "schedule_flights".into(), rusqlite::types::Type::Text)
}

fn parse_kind(value: &str) -> Result<FlightKind, StoreError> {
    match value {
        "tool" => Ok(FlightKind::Tool),
        "merge" => Ok(FlightKind::Merge),
        _ => Err(StoreError::InvalidSchedule),
    }
}

fn parse_status(value: &str) -> Result<FlightStatus, StoreError> {
    match value {
        "open" => Ok(FlightStatus::Open),
        "committed" => Ok(FlightStatus::Committed),
        "reconciled" => Ok(FlightStatus::Reconciled),
        "divergent" => Ok(FlightStatus::Divergent),
        _ => Err(StoreError::InvalidSchedule),
    }
}

fn kind_label(kind: FlightKind) -> &'static str {
    match kind {
        FlightKind::Tool => "tool",
        FlightKind::Merge => "merge",
    }
}

fn parse_attempt(value: &str) -> Result<AttemptId, StoreError> {
    value.parse().map_err(|_| StoreError::InvalidSchedule)
}

fn parse_node(value: &str) -> Result<StrategyNodeId, StoreError> {
    value.parse().map_err(|_| StoreError::InvalidSchedule)
}

fn parse_lease(value: &str) -> Result<LeaseId, StoreError> {
    value.parse().map_err(|_| StoreError::InvalidSchedule)
}
