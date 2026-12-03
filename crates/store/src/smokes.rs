//! Durable, single-use admission for bounded provider smokes.

use arma_domain::{BillingIdentity, IdempotencyKey, UtcTimestamp};
use rusqlite::params;

use crate::{Store, StoreError, locking::begin_write};

impl Store {
    /// Reserve one smoke for an independently resolved billing payer. Use the
    /// same protected user store for every alias of that payer. The claim
    /// remains pending after interruption and the key cannot be reused.
    pub fn claim_provider_smoke(
        &mut self,
        key: IdempotencyKey,
        payer: &BillingIdentity,
        now: UtcTimestamp,
    ) -> Result<bool, StoreError> {
        if payer.provider_id.0.trim().is_empty() {
            return Err(StoreError::InvalidEventField("smoke billing provider"));
        }
        let tx = begin_write(&mut self.connection)?;
        let changed = tx.execute(
            "INSERT INTO provider_smoke_claims
             (idempotency_key, billing_provider, billing_account, claimed_at_ms)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            params![
                key.to_string(),
                payer.provider_id.0,
                payer.account_id.to_string(),
                now.unix_millis(),
            ],
        )?;
        tx.commit()?;
        Ok(changed == 1)
    }

    /// Close a claim after independently verifying the outcome. Callers
    /// leave a claim pending until they can establish what the provider did.
    pub fn verify_provider_smoke(
        &mut self,
        key: IdempotencyKey,
        now: UtcTimestamp,
    ) -> Result<bool, StoreError> {
        let changed = self.connection.execute(
            "UPDATE provider_smoke_claims SET verified_at_ms = ?2
             WHERE idempotency_key = ?1 AND verified_at_ms IS NULL AND claimed_at_ms <= ?2",
            params![key.to_string(), now.unix_millis()],
        )?;
        Ok(changed == 1)
    }
}
