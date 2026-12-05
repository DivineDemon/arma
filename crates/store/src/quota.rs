//! Quota bucket registry. Use the protected user store across projects.

use arma_domain::{EvidenceUnit, QuotaBucket, QuotaScope, ScopedQuotaBucketKey};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Store, StoreError, locking::begin_write};

impl Store {
    /// Register a canonical bucket, or advance its reset observation. Use a
    /// fresh observation with no reset instant to invalidate a prior boundary.
    /// Identical retries succeed. A bucket's unit is immutable.
    pub fn register_quota_bucket(&mut self, bucket: &QuotaBucket) -> Result<(), StoreError> {
        validate(bucket)?;
        let key = serde_json::to_string(&bucket.key)?;
        let tx = begin_write(&mut self.connection)?;
        if let Some(existing) = load(&tx, &key)? {
            if existing == *bucket {
                return Ok(());
            }
            let previous = existing
                .reset
                .as_ref()
                .map(|reset| reset.provenance.observed_at);
            let next = bucket
                .reset
                .as_ref()
                .map(|reset| reset.provenance.observed_at);
            if existing.unit != bucket.unit || next <= previous {
                return Err(StoreError::InvalidEventField(
                    "quota bucket conflict or stale reset",
                ));
            }
        }
        tx.execute(
            "INSERT INTO quota_buckets VALUES (?1, ?2)
             ON CONFLICT(bucket_key) DO UPDATE SET definition = excluded.definition",
            params![key, serde_json::to_string(bucket)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Look up a bucket using the canonical key from the trusted resolver.
    pub fn quota_bucket(
        &self,
        key: &ScopedQuotaBucketKey,
    ) -> Result<Option<QuotaBucket>, StoreError> {
        load(&self.connection, &serde_json::to_string(key)?)
    }
}

pub(crate) fn load(db: &Connection, key: &str) -> Result<Option<QuotaBucket>, StoreError> {
    db.query_row(
        "SELECT definition FROM quota_buckets WHERE bucket_key = ?1",
        [key],
        |row| row.get::<_, String>(0),
    )
    .optional()?
    .map(|definition| serde_json::from_str(&definition).map_err(StoreError::from))
    .transpose()
}

fn validate(bucket: &QuotaBucket) -> Result<(), StoreError> {
    let provider = match &bucket.key.scope {
        QuotaScope::Provider { provider } => provider,
        QuotaScope::BillingAccount { billing } | QuotaScope::SharedPool { billing } => {
            &billing.provider_id
        }
        QuotaScope::Model { billing, model } => {
            if !valid(&model.0) {
                return Err(StoreError::InvalidEventField("quota model"));
            }
            &billing.provider_id
        }
    };
    if !valid(&provider.0)
        || !valid(&bucket.key.bucket)
        || matches!(&bucket.unit, EvidenceUnit::Opaque { label } if !valid(label))
        || bucket
            .reset
            .as_ref()
            .is_some_and(|reset| !valid(&reset.provenance.method))
    {
        return Err(StoreError::InvalidEventField("quota bucket"));
    }
    Ok(())
}

fn valid(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}
