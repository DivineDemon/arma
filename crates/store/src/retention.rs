use std::{collections::HashSet, fs, io};

use arma_domain::{Sha256Digest, UtcTimestamp};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    Store, StoreError,
    artifacts::{object_path, sync_directory},
    locking::begin_write,
    state::{check_private_dir, check_private_file, io_error},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactTombstone {
    pub digest: Sha256Digest,
    pub purged_at: UtcTimestamp,
    pub reason: String,
}

impl Store {
    /// Extend the hold on a registered artifact. Artifacts have no automatic
    /// expiration and require an explicit purge even after the hold expires.
    pub fn retain_artifact_until(
        &mut self,
        digest: Sha256Digest,
        until: UtcTimestamp,
    ) -> Result<(), StoreError> {
        let tx = begin_write(&mut self.connection)?;
        ensure_retained(&tx, digest)?;
        require_registered(&tx, digest)?;
        tx.execute(
            "INSERT INTO artifact_retention VALUES (?1, ?2)
             ON CONFLICT (digest) DO UPDATE SET retain_until_ms =
                 max(retain_until_ms, excluded.retain_until_ms)",
            params![digest.0, until.unix_millis()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn artifact_tombstone(
        &self,
        digest: Sha256Digest,
    ) -> Result<Option<ArtifactTombstone>, StoreError> {
        Ok(self
            .connection
            .query_row(
                "SELECT purged_at_ms, reason FROM artifact_tombstones WHERE digest = ?1",
                [digest.0],
                |row| {
                    Ok(ArtifactTombstone {
                        digest,
                        purged_at: UtcTimestamp::from_unix_millis(row.get(0)?),
                        reason: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    /// Purge explicitly authorized digests using the coordinator's clock.
    /// Commit every tombstone before unlinking any object. If filesystem
    /// cleanup fails or is interrupted, retry the same selection to finish it.
    pub fn purge_artifacts(
        &mut self,
        digests: &[Sha256Digest],
        now: UtcTimestamp,
        reason: &str,
    ) -> Result<(), StoreError> {
        if digests.is_empty() || reason.trim().is_empty() {
            return Err(StoreError::InvalidPurgeRequest);
        }
        let directory = self.directory.join("artifacts");
        let tx = begin_write(&mut self.connection)?;
        let mut selected = HashSet::new();
        for &digest in digests {
            if !selected.insert(digest) || is_purged(&tx, digest)? {
                continue;
            }
            require_registered(&tx, digest)?;
            let held: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM artifact_retention
                 WHERE digest = ?1 AND retain_until_ms > ?2)",
                params![digest.0, now.unix_millis()],
                |row| row.get(0),
            )?;
            if held {
                return Err(StoreError::ArtifactOnHold(digest));
            }
            check_private_dir(&directory)?;
            check_private_file(&object_path(&directory, digest), true)?;
            tx.execute(
                "INSERT INTO artifact_tombstones VALUES (?1, ?2, ?3)",
                params![digest.0, now.unix_millis(), reason],
            )?;
        }
        tx.commit()?;

        // A committed tombstone also prevents publication of the same digest
        // by another writer, so cleanup cannot unlink a replacement object.
        match check_private_dir(&directory) {
            Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
                return Ok(());
            }
            result => result?,
        }
        for digest in selected {
            let path = object_path(&directory, digest);
            check_private_file(&path, true)?;
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(io_error(&path, error)),
            }
        }
        sync_directory(&directory)
    }
}

fn require_registered(db: &Connection, digest: Sha256Digest) -> Result<(), StoreError> {
    let registered = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM artifact_metadata WHERE digest = ?1)",
        [digest.0],
        |row| row.get(0),
    )?;
    if registered {
        Ok(())
    } else {
        Err(StoreError::ArtifactNotRegistered(digest))
    }
}

pub(crate) fn is_purged(db: &Connection, digest: Sha256Digest) -> Result<bool, StoreError> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM artifact_tombstones WHERE digest = ?1)",
        [digest.0],
        |row| row.get(0),
    )
    .map_err(Into::into)
}

pub(crate) fn ensure_retained(db: &Connection, digest: Sha256Digest) -> Result<(), StoreError> {
    if is_purged(db, digest)? {
        Err(StoreError::ArtifactPurged(digest))
    } else {
        Ok(())
    }
}
