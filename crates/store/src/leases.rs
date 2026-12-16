use arma_domain::{AttemptId, LeaseId, UtcTimestamp};
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLease {
    pub id: LeaseId,
    pub attempt_id: AttemptId,
    pub worker: String,
    pub acquired_at: UtcTimestamp,
    pub heartbeat_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
}

impl Store {
    /// Claim an existing attempt if it has no live lease. A claimant at the
    /// expiration boundary gets a new ID, invalidating the previous holder.
    /// Supply timestamps from the coordinator's clock.
    pub fn acquire_attempt_lease(
        &self,
        attempt_id: AttemptId,
        worker: impl Into<String>,
        now: UtcTimestamp,
        expires_at: UtcTimestamp,
    ) -> Result<Option<AgentLease>, StoreError> {
        validate_interval(now, expires_at)?;
        let worker = worker.into();
        if worker.trim().is_empty() {
            return Err(StoreError::EmptyLeaseWorker);
        }
        let id = LeaseId::generate();
        let changed = self.connection.execute(
            "INSERT INTO attempt_leases (attempt_id, lease_id, worker, acquired_at_ms,
                                         heartbeat_at_ms, expires_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?4, ?5
             WHERE NOT EXISTS (SELECT 1 FROM team_attempts WHERE attempt_id = ?1)
             ON CONFLICT (attempt_id) DO UPDATE SET
                 lease_id = excluded.lease_id, worker = excluded.worker,
                 acquired_at_ms = excluded.acquired_at_ms,
                 heartbeat_at_ms = excluded.heartbeat_at_ms, expires_at_ms = excluded.expires_at_ms
             WHERE attempt_leases.expires_at_ms <= excluded.acquired_at_ms",
            params![
                attempt_id.to_string(),
                id.to_string(),
                worker,
                now.unix_millis(),
                expires_at.unix_millis()
            ],
        )?;
        Ok((changed == 1).then_some(AgentLease {
            id,
            attempt_id,
            worker,
            acquired_at: now,
            heartbeat_at: now,
            expires_at,
        }))
    }

    /// Load the last recorded lease, including an expired lease awaiting recovery.
    pub fn attempt_lease(&self, attempt_id: AttemptId) -> Result<Option<AgentLease>, StoreError> {
        let lease = self
            .connection
            .query_row(
                "SELECT lease_id, worker, acquired_at_ms, heartbeat_at_ms, expires_at_ms
                 FROM attempt_leases WHERE attempt_id = ?1",
                [attempt_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        lease
            .map(|(id, worker, acquired, heartbeat, expires)| {
                Ok(AgentLease {
                    id: id.parse().map_err(|_| StoreError::InvalidLeaseId)?,
                    attempt_id,
                    worker,
                    acquired_at: UtcTimestamp::from_unix_millis(acquired),
                    heartbeat_at: UtcTimestamp::from_unix_millis(heartbeat),
                    expires_at: UtcTimestamp::from_unix_millis(expires),
                })
            })
            .transpose()
    }

    /// Record a heartbeat for a live lease without moving its time or deadline
    /// backward. A stale holder cannot renew a replacement lease.
    pub fn heartbeat_attempt_lease(
        &self,
        lease: &AgentLease,
        now: UtcTimestamp,
        expires_at: UtcTimestamp,
    ) -> Result<bool, StoreError> {
        validate_interval(now, expires_at)?;
        Ok(self.connection.execute(
            "UPDATE attempt_leases SET heartbeat_at_ms = ?3, expires_at_ms = ?4
             WHERE attempt_id = ?1 AND lease_id = ?2
               AND heartbeat_at_ms <= ?3 AND ?3 < expires_at_ms AND expires_at_ms <= ?4",
            params![
                lease.attempt_id.to_string(),
                lease.id.to_string(),
                now.unix_millis(),
                expires_at.unix_millis()
            ],
        )? == 1)
    }

    /// Release a live lease by its ID. An expired or replaced holder has no effect.
    pub fn release_attempt_lease(
        &self,
        lease: &AgentLease,
        now: UtcTimestamp,
    ) -> Result<bool, StoreError> {
        Ok(self.connection.execute(
            "DELETE FROM attempt_leases WHERE attempt_id = ?1 AND lease_id = ?2
             AND heartbeat_at_ms <= ?3 AND ?3 < expires_at_ms",
            params![
                lease.attempt_id.to_string(),
                lease.id.to_string(),
                now.unix_millis()
            ],
        )? == 1)
    }
}

fn validate_interval(now: UtcTimestamp, expires_at: UtcTimestamp) -> Result<(), StoreError> {
    if expires_at <= now {
        return Err(StoreError::InvalidLeaseInterval);
    }
    Ok(())
}
