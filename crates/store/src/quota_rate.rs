//! Per-bucket dispatch rate, concurrency, and backoff scheduling.
//!
//! Admit checks return a deferral deadline. Callers wait on the coordinator
//! clock or a release event. The writer lock never sleeps and never spins.

use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{ScopedQuotaBucketKey, UtcTimestamp};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{QuotaLedger, StoreError, locking::begin_write, quota};

/// Local pacing for one registered bucket. Absent policy means no local rate gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketRatePolicy {
    pub max_in_flight: NonZeroU32,
    pub max_starts: NonZeroU32,
    pub window_ms: NonZeroU64,
    pub initial_backoff_ms: NonZeroU64,
    pub max_backoff_ms: NonZeroU64,
    pub multiplier: NonZeroU32,
    pub max_jitter_ms: u64,
}

/// Provider Retry-After or an equivalent coordinator hint, in millisecond units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaRetryAfter {
    DelayMs(u64),
    At(UtcTimestamp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaDeferReason {
    RateWindow,
    Concurrency,
    Backoff,
    RetryAfter,
}

/// Work must wait. `until` is a clock deadline; `None` means wait for a release
/// event such as settlement, not a timer tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaDeferral {
    pub until: Option<UtcTimestamp>,
    pub reason: QuotaDeferReason,
}

impl QuotaLedger {
    /// Replace the local rate policy for a registered bucket.
    pub fn set_bucket_rate_policy(
        &mut self,
        key: &ScopedQuotaBucketKey,
        policy: BucketRatePolicy,
    ) -> Result<(), StoreError> {
        validate_policy(policy)?;
        let tx = begin_write(&mut self.0.connection)?;
        let serialized = serde_json::to_string(key)?;
        if quota::load(&tx, &serialized)?.is_none() {
            return Err(StoreError::QuotaUnavailable);
        }
        tx.execute(
            "INSERT INTO quota_rate_policies
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(bucket_key) DO UPDATE SET
                 max_in_flight = excluded.max_in_flight,
                 max_starts = excluded.max_starts,
                 window_ms = excluded.window_ms,
                 initial_backoff_ms = excluded.initial_backoff_ms,
                 max_backoff_ms = excluded.max_backoff_ms,
                 multiplier = excluded.multiplier,
                 max_jitter_ms = excluded.max_jitter_ms",
            params![
                serialized,
                policy.max_in_flight.get(),
                policy.max_starts.get(),
                i64::try_from(policy.window_ms.get()).map_err(|_| StoreError::QuotaClock)?,
                i64::try_from(policy.initial_backoff_ms.get())
                    .map_err(|_| StoreError::QuotaClock)?,
                i64::try_from(policy.max_backoff_ms.get()).map_err(|_| StoreError::QuotaClock)?,
                policy.multiplier.get(),
                i64::try_from(policy.max_jitter_ms).map_err(|_| StoreError::QuotaClock)?,
            ],
        )?;
        tx.execute(
            "INSERT INTO quota_rate_schedules (bucket_key) VALUES (?1)
             ON CONFLICT(bucket_key) DO NOTHING",
            [&serialized],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Inspect the next local gate without claiming capacity or a hold.
    pub fn bucket_dispatch_deferral(
        &mut self,
        key: &ScopedQuotaBucketKey,
        now: UtcTimestamp,
    ) -> Result<Option<QuotaDeferral>, StoreError> {
        let serialized = serde_json::to_string(key)?;
        evaluate(&self.0.connection, &serialized, now.unix_millis())
    }

    /// Record a provider Retry-After / backoff for a registered bucket.
    /// Returns the resulting deferral. Never sleeps.
    pub fn schedule_bucket_retry(
        &mut self,
        key: &ScopedQuotaBucketKey,
        now: UtcTimestamp,
        retry: Option<QuotaRetryAfter>,
    ) -> Result<QuotaDeferral, StoreError> {
        let tx = begin_write(&mut self.0.connection)?;
        let deferral = schedule_retry(&tx, key, now, retry)?;
        tx.commit()?;
        Ok(deferral)
    }
}

pub(crate) fn evaluate(
    db: &Connection,
    key: &str,
    now_ms: i64,
) -> Result<Option<QuotaDeferral>, StoreError> {
    let policy = load_policy(db, key)?;
    let Some(policy) = policy else {
        return Ok(None);
    };
    let (not_before, _attempt, _generation) = load_schedule(db, key)?;
    if let Some(not_before) = not_before.filter(|deadline| *deadline > now_ms) {
        return Ok(Some(QuotaDeferral {
            until: Some(UtcTimestamp::from_unix_millis(not_before)),
            reason: QuotaDeferReason::Backoff,
        }));
    }
    let in_flight = in_flight(db, key)?;
    if in_flight >= u64::from(policy.max_in_flight.get()) {
        return Ok(Some(QuotaDeferral {
            until: None,
            reason: QuotaDeferReason::Concurrency,
        }));
    }
    let window_start = now_ms
        .saturating_sub(i64::try_from(policy.window_ms.get()).map_err(|_| StoreError::QuotaClock)?);
    let mut starts = db.prepare(
        "SELECT h.dispatched_at_ms FROM quota_holds h
         JOIN json_each(h.request, '$.charges') charge
         WHERE charge.value -> '$.bucket' = ?1
           AND h.dispatched = 1
           AND h.dispatched_at_ms IS NOT NULL
           AND h.dispatched_at_ms > ?2
           AND h.dispatched_at_ms <= ?3
         ORDER BY h.dispatched_at_ms ASC",
    )?;
    let mut rows = starts.query(params![key, window_start, now_ms])?;
    let mut times = Vec::new();
    while let Some(row) = rows.next()? {
        times.push(row.get::<_, i64>(0)?);
    }
    if times.len() as u64 >= u64::from(policy.max_starts.get()) {
        let oldest = times[0];
        let until = oldest.saturating_add(
            i64::try_from(policy.window_ms.get()).map_err(|_| StoreError::QuotaClock)?,
        );
        return Ok(Some(QuotaDeferral {
            until: Some(UtcTimestamp::from_unix_millis(until.max(now_ms))),
            reason: QuotaDeferReason::RateWindow,
        }));
    }
    Ok(None)
}

pub(crate) fn schedule_retry(
    db: &Connection,
    key: &ScopedQuotaBucketKey,
    now: UtcTimestamp,
    retry: Option<QuotaRetryAfter>,
) -> Result<QuotaDeferral, StoreError> {
    let serialized = serde_json::to_string(key)?;
    if quota::load(db, &serialized)?.is_none() {
        return Err(StoreError::QuotaUnavailable);
    }
    let policy = load_policy(db, &serialized)?.ok_or(StoreError::QuotaUnavailable)?;
    let (existing, attempt, generation) = load_schedule(db, &serialized)?;
    let attempt = attempt.saturating_add(1);
    let generation = generation.saturating_add(1);
    let now_ms = now.unix_millis();
    let local_at = add_delay(now_ms, backoff_ms(attempt, policy))?;
    let provider_at = match retry {
        Some(QuotaRetryAfter::At(at)) => Some(at.unix_millis()),
        Some(QuotaRetryAfter::DelayMs(ms)) => Some(add_delay(now_ms, ms)?),
        None => None,
    };
    let floor = [existing, provider_at, Some(local_at)]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(local_at);
    // Jitter only delays further; it never advances a Retry-After or backoff floor.
    let not_before = add_delay(
        floor,
        with_jitter(&serialized, generation, 0, policy.max_jitter_ms),
    )?;
    db.execute(
        "INSERT INTO quota_rate_schedules (bucket_key, backoff_attempt, not_before_ms, generation)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(bucket_key) DO UPDATE SET
             backoff_attempt = excluded.backoff_attempt,
             not_before_ms = excluded.not_before_ms,
             generation = excluded.generation",
        params![
            serialized,
            attempt,
            not_before,
            i64::try_from(generation).map_err(|_| StoreError::QuotaClock)?
        ],
    )?;
    let reason = if provider_at.is_some_and(|at| at >= local_at && at == floor) {
        QuotaDeferReason::RetryAfter
    } else {
        QuotaDeferReason::Backoff
    };
    Ok(QuotaDeferral {
        until: Some(UtcTimestamp::from_unix_millis(not_before)),
        reason,
    })
}

pub(crate) fn clear_backoff(db: &Connection, key: &str) -> Result<(), StoreError> {
    db.execute(
        "UPDATE quota_rate_schedules
         SET backoff_attempt = 0, not_before_ms = NULL
         WHERE bucket_key = ?1",
        [key],
    )?;
    Ok(())
}

pub(crate) fn blocked(db: &Connection, key: &str, now_ms: i64) -> Result<bool, StoreError> {
    Ok(evaluate(db, key, now_ms)?.is_some())
}

fn load_policy(db: &Connection, key: &str) -> Result<Option<BucketRatePolicy>, StoreError> {
    db.query_row(
        "SELECT max_in_flight, max_starts, window_ms, initial_backoff_ms,
                max_backoff_ms, multiplier, max_jitter_ms
         FROM quota_rate_policies WHERE bucket_key = ?1",
        [key],
        |row| {
            Ok((
                row.get::<_, u32>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, u32>(5)?,
                row.get::<_, i64>(6)?,
            ))
        },
    )
    .optional()?
    .map(
        |(in_flight, starts, window, initial, max_backoff, multiplier, jitter)| {
            Ok(BucketRatePolicy {
                max_in_flight: NonZeroU32::new(in_flight)
                    .ok_or(StoreError::InvalidEventField("max_in_flight"))?,
                max_starts: NonZeroU32::new(starts)
                    .ok_or(StoreError::InvalidEventField("max_starts"))?,
                window_ms: NonZeroU64::new(
                    u64::try_from(window).map_err(|_| StoreError::QuotaClock)?,
                )
                .ok_or(StoreError::InvalidEventField("window_ms"))?,
                initial_backoff_ms: NonZeroU64::new(
                    u64::try_from(initial).map_err(|_| StoreError::QuotaClock)?,
                )
                .ok_or(StoreError::InvalidEventField("initial_backoff_ms"))?,
                max_backoff_ms: NonZeroU64::new(
                    u64::try_from(max_backoff).map_err(|_| StoreError::QuotaClock)?,
                )
                .ok_or(StoreError::InvalidEventField("max_backoff_ms"))?,
                multiplier: NonZeroU32::new(multiplier)
                    .ok_or(StoreError::InvalidEventField("multiplier"))?,
                max_jitter_ms: u64::try_from(jitter).map_err(|_| StoreError::QuotaClock)?,
            })
        },
    )
    .transpose()
}

fn load_schedule(db: &Connection, key: &str) -> Result<(Option<i64>, u32, u64), StoreError> {
    let row = db
        .query_row(
            "SELECT not_before_ms, backoff_attempt, generation
             FROM quota_rate_schedules WHERE bucket_key = ?1",
            [key],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, u32>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    match row {
        Some((not_before, attempt, generation)) => Ok((
            not_before,
            attempt,
            u64::try_from(generation).map_err(|_| StoreError::QuotaClock)?,
        )),
        None => Ok((None, 0, 0)),
    }
}

fn in_flight(db: &Connection, key: &str) -> Result<u64, StoreError> {
    let count: i64 = db.query_row(
        "SELECT count(*) FROM quota_holds h
         JOIN json_each(h.request, '$.charges') charge
         WHERE charge.value -> '$.bucket' = ?1
           AND h.dispatched = 1
           AND NOT EXISTS (
                SELECT 1 FROM quota_settlements s WHERE s.reservation_id = h.id
           )",
        [key],
        |row| row.get(0),
    )?;
    u64::try_from(count).map_err(|_| StoreError::QuotaConflict)
}

fn backoff_ms(attempt: u32, policy: BucketRatePolicy) -> u64 {
    let mut delay = policy.initial_backoff_ms.get();
    for _ in 1..attempt {
        if delay >= policy.max_backoff_ms.get() {
            return policy.max_backoff_ms.get();
        }
        let next = delay.saturating_mul(u64::from(policy.multiplier.get()));
        if next <= delay || next >= policy.max_backoff_ms.get() {
            return policy.max_backoff_ms.get();
        }
        delay = next;
    }
    delay
}

fn with_jitter(key: &str, generation: u64, base_ms: u64, max_jitter_ms: u64) -> u64 {
    if max_jitter_ms == 0 {
        return base_ms;
    }
    let span = max_jitter_ms.saturating_add(1);
    let pick = mix(key, generation) % u128::from(span);
    base_ms.saturating_add(pick as u64)
}

fn mix(key: &str, generation: u64) -> u128 {
    let mut hash = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835_u128;
    for byte in key.bytes().chain([0xff]).chain(generation.to_le_bytes()) {
        hash = hash
            .wrapping_mul(0x0000_0100_0000_01b3)
            .wrapping_add(u128::from(byte));
    }
    hash
}

fn add_delay(now_ms: i64, delay_ms: u64) -> Result<i64, StoreError> {
    let delay = i64::try_from(delay_ms).map_err(|_| StoreError::QuotaClock)?;
    now_ms.checked_add(delay).ok_or(StoreError::QuotaClock)
}

fn validate_policy(policy: BucketRatePolicy) -> Result<(), StoreError> {
    if policy.max_backoff_ms.get() < policy.initial_backoff_ms.get() {
        return Err(StoreError::InvalidEventField("max_backoff_ms"));
    }
    if policy.multiplier.get() < 2 {
        return Err(StoreError::InvalidEventField("multiplier"));
    }
    if policy.max_jitter_ms >= policy.window_ms.get() {
        return Err(StoreError::InvalidEventField("max_jitter_ms"));
    }
    Ok(())
}
