//! Hierarchical budget scopes and premium capacity reserves.

use arma_domain::{QuotaBudget, QuotaBudgetScope, QuotaReservation, ScopedQuotaBucketKey};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{QuotaLedger, StoreError, locking::begin_write, quota};

/// Protected share of a known premium quota window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PremiumReservePolicy {
    /// Millionths of the known window held back (200_000 = 20%).
    pub fraction_millionths: u32,
    /// Explicit opt-in for ordinary work to consume the reserve.
    pub allow_ordinary: bool,
}

impl QuotaLedger {
    /// Install or replace the premium reserve for a registered bucket.
    /// Recomputes the absolute floor from the current known window size.
    pub fn set_premium_reserve(
        &mut self,
        key: &ScopedQuotaBucketKey,
        policy: PremiumReservePolicy,
    ) -> Result<(), StoreError> {
        if policy.fraction_millionths > 1_000_000 {
            return Err(StoreError::InvalidEventField("premium reserve fraction"));
        }
        let tx = begin_write(&mut self.0.connection)?;
        let serialized = serde_json::to_string(key)?;
        if quota::load(&tx, &serialized)?.is_none() {
            return Err(StoreError::QuotaUnavailable);
        }
        let initial: Option<String> = tx
            .query_row(
                "SELECT initial_amount FROM quota_capacity WHERE bucket_key = ?1",
                [&serialized],
                |row| row.get(0),
            )
            .optional()?;
        let reserved = match initial {
            Some(initial) => reserved_units(&initial, policy.fraction_millionths)?,
            None => "0".into(),
        };
        tx.execute(
            "INSERT INTO quota_premium_reserves VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(bucket_key) DO UPDATE SET
                 fraction_millionths = excluded.fraction_millionths,
                 allow_ordinary = excluded.allow_ordinary,
                 reserved_units = excluded.reserved_units",
            params![
                serialized,
                policy.fraction_millionths,
                i64::from(policy.allow_ordinary),
                reserved
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}

pub(crate) fn sync_floor(db: &Connection, key: &str, initial: &str) -> Result<(), StoreError> {
    let policy: Option<(u32, i64)> = db
        .query_row(
            "SELECT fraction_millionths, allow_ordinary FROM quota_premium_reserves
             WHERE bucket_key = ?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((fraction, _)) = policy else {
        return Ok(());
    };
    let reserved = reserved_units(initial, fraction)?;
    db.execute(
        "UPDATE quota_premium_reserves SET reserved_units = ?2 WHERE bucket_key = ?1",
        params![key, reserved],
    )?;
    Ok(())
}

pub(crate) fn protect_ordinary(
    db: &Connection,
    request: &QuotaReservation,
    key: &str,
    remaining_after: &str,
) -> Result<(), StoreError> {
    if !request.admission.is_ordinary() {
        return Ok(());
    }
    let row: Option<(String, i64)> = db
        .query_row(
            "SELECT reserved_units, allow_ordinary FROM quota_premium_reserves
             WHERE bucket_key = ?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((reserved, allow_ordinary)) = row else {
        return Ok(());
    };
    if allow_ordinary != 0 {
        return Ok(());
    }
    let remaining = remaining_after
        .parse::<i128>()
        .map_err(|_| StoreError::QuotaConflict)?;
    let reserved = reserved
        .parse::<i128>()
        .map_err(|_| StoreError::QuotaConflict)?;
    if remaining < reserved {
        return Err(StoreError::QuotaReserveProtected);
    }
    Ok(())
}

pub(crate) fn validate_hierarchy(db: &Connection, budget: &QuotaBudget) -> Result<(), StoreError> {
    let Some(scope) = budget.scope.as_ref() else {
        return Ok(());
    };
    let Some(parent) = budget.parent else {
        if !matches!(scope, QuotaBudgetScope::Account { .. }) {
            return Err(StoreError::InvalidEventField("root budget scope"));
        }
        return Ok(());
    };
    let definition: String = db
        .query_row(
            "SELECT definition FROM quota_budgets WHERE id = ?1",
            [parent.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or(StoreError::QuotaBudgetExceeded)?;
    let parent: QuotaBudget = serde_json::from_str(&definition)?;
    let Some(parent_scope) = parent.scope.as_ref() else {
        return Ok(());
    };
    if scope.depth() != parent_scope.depth() + 1 {
        return Err(StoreError::InvalidEventField("budget scope hierarchy"));
    }
    Ok(())
}

fn reserved_units(initial: &str, fraction_millionths: u32) -> Result<String, StoreError> {
    let initial = initial
        .parse::<u128>()
        .map_err(|_| StoreError::QuotaConflict)?;
    let product = initial
        .checked_mul(u128::from(fraction_millionths))
        .ok_or(StoreError::QuotaConflict)?;
    // Round the protected floor up in the bucket's native units.
    let reserved = product
        .checked_add(999_999)
        .ok_or(StoreError::QuotaConflict)?
        / 1_000_000;
    Ok(reserved.to_string())
}
