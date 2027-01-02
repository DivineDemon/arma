//! Sparse, versioned provider observations and shared ledger reconciliation.

use std::{collections::HashSet, path::PathBuf, time::Duration};

use arma_domain::{
    EvidenceSource, Measurement, Provenance, Quantity, QuotaCharge, QuotaProviderUpdate,
    QuotaRevision, QuotaSettlement, ResetWindowEvidence, ScopedQuotaBucketKey, UtcTimestamp,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{QuotaLedger, StoreError, locking::begin_write, quota, quota_admission::check_unit};

/// Capture before reading the provider. Settlements recorded after this point
/// cannot be assumed to be reflected in the reply.
pub struct ProviderQuotaRead {
    directory: PathBuf,
    started_at: UtcTimestamp,
    settlement_sequence: i64,
}

impl QuotaLedger {
    pub fn begin_provider_read(&self, now: UtcTimestamp) -> Result<ProviderQuotaRead, StoreError> {
        let settlement_sequence = self.0.connection.query_row(
            "SELECT coalesce(max(sequence), 0) FROM quota_settlements",
            [],
            |row| row.get(0),
        )?;
        Ok(ProviderQuotaRead {
            directory: self.0.directory.clone(),
            started_at: now,
            settlement_sequence,
        })
    }

    /// Apply the batch in the same transaction as the admission balance. Equal
    /// and older timestamps cannot advance a field or renew admission.
    pub fn reconcile_provider_read(
        &mut self,
        read: ProviderQuotaRead,
        now: UtcTimestamp,
        ttl: Duration,
        updates: Vec<QuotaProviderUpdate>,
    ) -> Result<Vec<(ScopedQuotaBucketKey, QuotaRevision)>, StoreError> {
        let ttl = i64::try_from(ttl.as_millis()).map_err(|_| StoreError::QuotaClock)?;
        if read.directory != self.0.directory || ttl == 0 || read.started_at > now {
            return Err(StoreError::InvalidEventField(
                "quota refresh scope, clock or TTL",
            ));
        }

        let tx = begin_write(&mut self.0.connection)?;
        let mut seen = HashSet::new();
        let mut applied = Vec::new();
        for update in updates {
            let key = serde_json::to_string(&update.bucket)?;
            if !seen.insert(key.clone()) {
                return Err(StoreError::InvalidEventField(
                    "duplicate provider quota bucket",
                ));
            }
            if let Some(revision) = apply(&tx, &key, &update, &read, now, ttl)? {
                applied.push((update.bucket, revision));
            }
        }
        tx.commit()?;
        Ok(applied)
    }

    pub fn provider_quota(
        &self,
        bucket: &ScopedQuotaBucketKey,
    ) -> Result<Option<QuotaRevision>, StoreError> {
        latest(&self.0.connection, &serde_json::to_string(bucket)?)
    }
}

fn apply(
    db: &Connection,
    key: &str,
    update: &QuotaProviderUpdate,
    read: &ProviderQuotaRead,
    now: UtcTimestamp,
    ttl: i64,
) -> Result<Option<QuotaRevision>, StoreError> {
    let mut bucket = quota::load(db, key)?.ok_or(StoreError::QuotaUnavailable)?;
    let previous = latest(db, key)?;

    let remaining = update
        .remaining
        .as_ref()
        .map(|sample| {
            validate(&sample.provenance, now)?;
            if let Measurement::Exact { value } | Measurement::Estimated { value, .. } =
                &sample.measurement
            {
                check_unit(db, key, value)?;
            }
            Ok::<_, StoreError>(sample)
        })
        .transpose()?;
    let reset = update
        .reset
        .as_ref()
        .map(|sample| validate(&sample.provenance, now).map(|()| sample))
        .transpose()?;

    let previous_remaining = previous.as_ref().and_then(|saved| saved.remaining.as_ref());
    let remaining = remaining.filter(|incoming| {
        previous_remaining
            .is_none_or(|saved| incoming.provenance.observed_at > saved.provenance.observed_at)
    });
    let reset = reset.filter(|incoming| {
        bucket
            .reset
            .as_ref()
            .is_none_or(|saved| incoming.provenance.observed_at > saved.provenance.observed_at)
    });
    if remaining.is_none() && reset.is_none() {
        return Ok(None);
    }

    if let Some(reset) = reset {
        bucket.reset = Some(reset.clone());
        db.execute(
            "UPDATE quota_buckets SET definition = ?2 WHERE bucket_key = ?1",
            params![key, serde_json::to_string(&bucket)?],
        )?;
    }

    let (local_before, reconciled_remaining) = if let Some(observation) = remaining {
        let local_before = db
            .query_row(
                "SELECT remaining FROM quota_capacity WHERE bucket_key = ?1 AND valid_until_ms > ?2",
                params![key, now.unix_millis()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|value| value.parse::<i128>().map_err(|_| StoreError::QuotaConflict))
            .transpose()?;
        let observed = observation.provenance.observed_at;
        let expiry = observed
            .unix_millis()
            .checked_add(ttl)
            .ok_or(StoreError::QuotaClock)?;
        let expiry = expiry.min(provider_reset(&bucket.reset).unwrap_or(i64::MAX));
        let current_window = bucket.reset.as_ref().is_none_or(|reset| {
            reset.provenance.source != EvidenceSource::ProviderReported
                || observed >= reset.provenance.observed_at
        });
        if let Some(report) = observation.measurement.exact_value()
            && observed >= read.started_at
            && current_window
            && expiry > now.unix_millis()
        {
            let balance = reconcile_balance(db, key, report, read.settlement_sequence)?;
            let initial = report.amount.to_string();
            db.execute(
                "INSERT INTO quota_capacity VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(bucket_key) DO UPDATE SET
                     initial_amount = excluded.initial_amount,
                     remaining = excluded.remaining,
                     valid_until_ms = excluded.valid_until_ms",
                params![key, initial.clone(), balance.to_string(), expiry],
            )?;
            crate::quota_budget::sync_floor(db, key, &initial)?;
            (local_before, Some(balance))
        } else {
            // Keep the ledger row for pending settlements. Admission requires
            // exact, fresh evidence and cannot reuse this previous balance.
            expire_capacity(db, key, now.unix_millis())?;
            (local_before, None)
        }
    } else {
        if let Some(boundary) = provider_reset(&bucket.reset) {
            expire_capacity(db, key, boundary)?;
        }
        previous.as_ref().map_or((None, None), |saved| {
            (saved.local_before, saved.reconciled_remaining)
        })
    };
    let drift = match (reconciled_remaining, local_before) {
        (Some(report), Some(local)) => {
            Some(report.checked_sub(local).ok_or(StoreError::QuotaConflict)?)
        }
        _ => None,
    };
    let version = previous
        .as_ref()
        .map_or(0, |saved| saved.version)
        .checked_add(1)
        .ok_or(StoreError::QuotaConflict)?;
    let revision = QuotaRevision {
        version,
        recorded_at: now,
        remaining: remaining
            .cloned()
            .or_else(|| previous.and_then(|saved| saved.remaining)),
        reset: bucket.reset,
        local_before,
        reconciled_remaining,
        drift,
    };
    let version_sql = i64::try_from(version).map_err(|_| StoreError::QuotaConflict)?;
    db.execute(
        "INSERT INTO quota_provider_revisions VALUES (?1, ?2, ?3)",
        params![key, version_sql, serde_json::to_string(&revision)?],
    )?;
    Ok(Some(revision))
}

fn validate(provenance: &Provenance, now: UtcTimestamp) -> Result<(), StoreError> {
    if provenance.source != EvidenceSource::ProviderReported
        || provenance.observed_at > now
        || provenance.method.trim().is_empty()
        || provenance.method.chars().any(char::is_control)
    {
        return Err(StoreError::InvalidEventField("provider quota provenance"));
    }
    Ok(())
}

fn provider_reset(reset: &Option<ResetWindowEvidence>) -> Option<i64> {
    reset
        .as_ref()
        .filter(|reset| reset.provenance.source == EvidenceSource::ProviderReported)?
        .resets_at
        .map(|reset| reset.unix_millis())
}

fn expire_capacity(db: &Connection, key: &str, expiry: i64) -> Result<(), StoreError> {
    db.execute(
        "UPDATE quota_capacity SET valid_until_ms = min(valid_until_ms, ?2) WHERE bucket_key = ?1",
        params![key, expiry],
    )?;
    Ok(())
}

pub(crate) fn latest(db: &Connection, key: &str) -> Result<Option<QuotaRevision>, StoreError> {
    db.query_row(
        "SELECT snapshot FROM quota_provider_revisions WHERE bucket_key = ?1
         ORDER BY version DESC LIMIT 1",
        [key],
        |row| row.get::<_, String>(0),
    )
    .optional()?
    .map(|snapshot| serde_json::from_str(&snapshot).map_err(StoreError::from))
    .transpose()
}

fn reconcile_balance(
    db: &Connection,
    key: &str,
    report: &Quantity,
    sequence: i64,
) -> Result<i128, StoreError> {
    let mut statement = db.prepare(
        "SELECT charge.value, settlement, sequence
         FROM quota_holds
         JOIN json_each(quota_holds.request, '$.charges') AS charge
         LEFT JOIN quota_settlements ON quota_holds.id = quota_settlements.reservation_id
         WHERE charge.value -> '$.bucket' = ?1",
    )?;
    let mut rows = statement.query([key])?;
    let mut balance = i128::from(report.amount);
    while let Some(row) = rows.next()? {
        let charge: QuotaCharge = serde_json::from_str(&row.get::<_, String>(0)?)?;
        let settlement = row.get::<_, Option<String>>(1)?;
        let actual = match settlement
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
        {
            None => charge.quantity.amount,
            Some(QuotaSettlement::NotExecuted) => 0,
            Some(QuotaSettlement::Reported(actuals)) => {
                match actuals.iter().find(|actual| actual.unit == report.unit) {
                    Some(actual) if row.get::<_, i64>(2)? > sequence => actual.amount,
                    Some(_) => 0,
                    // An unresolved dimension still carries its original debit.
                    None => charge.quantity.amount,
                }
            }
        };
        balance = balance
            .checked_sub(i128::from(actual))
            .ok_or(StoreError::QuotaConflict)?;
    }
    Ok(balance)
}
