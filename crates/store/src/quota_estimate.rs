//! Planning estimates over one explicit accounting window in a registered bucket.
use arma_domain::{
    AttemptId, Confidence, EvidenceSource, EvidenceUnit, Measurement, Observation, ProjectId,
    Quantity, QuotaCharge, QuotaReservation, QuotaResetStatus, QuotaScope, QuotaSettlement,
    ReservationId, ScopedQuotaBucketKey, UtcTimestamp,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    QuotaLedger, StoreError, quota, quota_admission::wall_time_ms, quota_rate::QuotaRetryAfter,
};

/// The caller resolves the applicable public ceiling and window for this payer.
/// Omit the ceiling for an opaque bucket. The interval is [start, end).
#[derive(Debug, Clone)]
pub struct QuotaEstimateWindow {
    pub bucket: ScopedQuotaBucketKey,
    pub start: UtcTimestamp,
    pub end: UtcTimestamp,
    pub public_limit: Option<Observation<Quantity>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemainingQuota {
    Unknown,
    Known(u64),
    /// External consumption can use any part of the unobserved allowance.
    Estimated {
        lower: u64,
        upper: u64,
    },
}

/// Empirical local throughput over the elapsed part of the window, expressed
/// as a ratio to preserve fractional rates in the original unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaRate {
    pub units: u128,
    pub elapsed_ms: u64,
}

#[derive(Debug)]
pub struct QuotaEstimate {
    pub window: QuotaEstimateWindow,
    pub as_of: UtcTimestamp,
    pub unit: EvidenceUnit,
    /// Most recent provider sample visible to the ledger with its original capture time.
    pub last_provider_remaining: Option<Observation<Quantity>>,
    /// Account-wide remaining units at the evaluation time.
    pub remaining: RemainingQuota,
    /// Minimum observed consumption attributable to this window in the bucket unit.
    pub observed_usage_floor: Option<u128>,
    pub usage_rate: Measurement<QuotaRate>,
    /// Conservative planning pace. A bucket throttle defers the whole window.
    pub planning_rate: Measurement<QuotaRate>,
    pub successes: u64,
    pub throttles: u64,
    /// Maximum candidate charge after the ledger, unresolved debits and
    /// public ceiling have been checked. Reservation rechecks shared capacity.
    pub reservable: Option<u64>,
}

impl QuotaEstimate {
    pub fn eligible_for_reservation(&self, charge: &QuotaCharge) -> bool {
        charge.bucket == self.window.bucket
            && charge.quantity.unit == self.unit
            && self
                .reservable
                .is_some_and(|amount| charge.quantity.amount <= amount)
    }
}

impl QuotaLedger {
    /// Record the first confirmed successful completion. Retries keep the
    /// original time. Older project checkpoints can predate shared holds.
    pub fn record_quota_success(
        &mut self,
        id: ReservationId,
        project: ProjectId,
        attempt: AttemptId,
        round: u32,
    ) -> Result<(), StoreError> {
        let tx = self.0.connection.transaction()?;
        let changed = tx.execute(
            "UPDATE quota_holds SET succeeded_at_ms = ?5
             WHERE id = ?1 AND project = ?2 AND attempt = ?3 AND round = ?4
               AND dispatched = 1 AND succeeded_at_ms IS NULL",
            params![
                id.to_string(),
                project.to_string(),
                attempt.to_string(),
                round,
                wall_time_ms()?
            ],
        )?;
        if changed == 1 {
            let request: String = tx.query_row(
                "SELECT request FROM quota_holds WHERE id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )?;
            let request: QuotaReservation = serde_json::from_str(&request)?;
            for charge in &request.charges {
                let key = serde_json::to_string(&charge.bucket)?;
                crate::quota_rate::clear_backoff(&tx, &key)?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// A normalized throttle for a specific upstream shared meter. The hold
    /// supplies the payer. Unattributed 429s cannot identify a bucket.
    pub fn record_shared_throttle(
        &mut self,
        id: ReservationId,
        provider: &str,
        meter: &str,
    ) -> Result<(), StoreError> {
        self.record_shared_throttle_at(
            id,
            provider,
            meter,
            UtcTimestamp::from_unix_millis(wall_time_ms()?),
            None,
        )
        .map(|_| ())
    }

    /// Record a shared-meter throttle and schedule the next attempt from the
    /// optional Retry-After hint plus local exponential backoff with jitter.
    pub fn record_shared_throttle_at(
        &mut self,
        id: ReservationId,
        provider: &str,
        meter: &str,
        now: UtcTimestamp,
        retry: Option<QuotaRetryAfter>,
    ) -> Result<Option<crate::QuotaDeferral>, StoreError> {
        let tx = crate::locking::begin_write(&mut self.0.connection)?;
        let request: String = tx
            .query_row(
                "SELECT request FROM quota_holds WHERE id = ?1 AND dispatched = 1",
                [id.to_string()],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::InvalidTurnScope)?;
        let request: QuotaReservation = serde_json::from_str(&request)?;
        if request.billing.provider_id.0 != provider {
            return Err(StoreError::InvalidTurnScope);
        }
        let key = ScopedQuotaBucketKey {
            scope: QuotaScope::SharedPool {
                billing: request.billing,
            },
            bucket: meter.into(),
        };
        let serialized = serde_json::to_string(&key)?;
        // A provider may identify a meter the coordinator has not registered.
        tx.execute(
            "INSERT INTO quota_throttles
             SELECT ?1, bucket_key, ?3 FROM quota_buckets WHERE bucket_key = ?2
             ON CONFLICT(bucket_key, reservation_id) DO NOTHING",
            params![id.to_string(), serialized, now.unix_millis()],
        )?;
        let deferral = if quota::load(&tx, &serialized)?.is_some()
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM quota_rate_policies WHERE bucket_key = ?1)",
                [&serialized],
                |row| row.get::<_, bool>(0),
            )? {
            Some(crate::quota_rate::schedule_retry(&tx, &key, now, retry)?)
        } else {
            None
        };
        tx.commit()?;
        Ok(deferral)
    }

    /// Evaluate current ledger state on one SQLite read snapshot. The clock is
    /// supplied by the caller. A new window never renews a ledger balance.
    pub fn estimate_quota(
        &mut self,
        window: QuotaEstimateWindow,
        now: UtcTimestamp,
    ) -> Result<QuotaEstimate, StoreError> {
        let tx = self.0.connection.transaction()?;
        estimate_current(&tx, window, now)
    }
}

pub(crate) fn estimate_current(
    db: &Connection,
    window: QuotaEstimateWindow,
    now: UtcTimestamp,
) -> Result<QuotaEstimate, StoreError> {
    if window.end <= window.start {
        return Err(StoreError::InvalidEventField("quota estimate window"));
    }
    let key = serde_json::to_string(&window.bucket)?;
    let bucket = quota::load(db, &key)?.ok_or(StoreError::QuotaUnavailable)?;
    let limit = match &window.public_limit {
        Some(sample) => {
            if sample.provenance.method.trim().is_empty()
                || sample.provenance.source != EvidenceSource::ProviderReported
                || sample.provenance.observed_at > now
            {
                return Err(StoreError::InvalidEventField(
                    "public quota limit provenance",
                ));
            }
            if let Measurement::Exact { value } | Measurement::Estimated { value, .. } =
                &sample.measurement
                && (value.unit != bucket.unit
                    || (value.unit == EvidenceUnit::FractionMillionths && value.amount > 1_000_000))
            {
                return Err(StoreError::InvalidEventField(
                    "public quota limit unit or amount",
                ));
            }
            sample.measurement.exact_value().map(|q| q.amount)
        }
        None => None,
    };
    let revision = crate::quota_refresh::latest(db, &key)?;
    let last_report = revision.as_ref().and_then(|r| r.remaining.as_ref());
    let future_report = last_report.is_some_and(|s| s.provenance.observed_at > now);
    let mut estimate = QuotaEstimate {
        last_provider_remaining: last_report
            .filter(|s| s.provenance.observed_at <= now)
            .cloned(),
        observed_usage_floor: None,
        window,
        as_of: now,
        unit: bucket.unit.clone(),
        remaining: RemainingQuota::Unknown,
        usage_rate: Measurement::Unknown,
        planning_rate: Measurement::Unknown,
        successes: 0,
        throttles: 0,
        reservable: None,
    };
    if now < estimate.window.start || now >= estimate.window.end {
        return Ok(estimate);
    }
    let start = estimate.window.start.unix_millis();
    let at = now.unix_millis();
    let activity = activity(db, &key, start, at, &bucket.unit)?;
    estimate.observed_usage_floor = activity.measured.then_some(activity.observed);
    estimate.successes = activity.successes;
    estimate.throttles = u64::try_from(db.query_row(
            "SELECT count(*) FROM quota_throttles WHERE bucket_key = ?1 AND observed_at_ms BETWEEN ?2 AND ?3",
            params![key, start, at], |r| r.get::<_, i64>(0),
        )?).map_err(|_| StoreError::QuotaConflict)?;
    if activity.measured && at > start {
        estimate.usage_rate = Measurement::Estimated {
            value: QuotaRate {
                units: activity.observed,
                elapsed_ms: at.abs_diff(start),
            },
            confidence: Confidence::Low,
        };
    }
    if let Some(limit) = limit {
        let upper = limit.saturating_sub(clamp(activity.observed));
        estimate.remaining = if upper == 0 {
            RemainingQuota::Known(0)
        } else {
            RemainingQuota::Estimated { lower: 0, upper }
        };
    }
    let rate_blocked = crate::quota_rate::blocked(db, &key, at)?;
    if !future_report
        && estimate.throttles == 0
        && !rate_blocked
        && !matches!(
            bucket.reset_status(now),
            QuotaResetStatus::BoundaryReached { .. }
        )
    {
        let balance: Option<String> = db.query_row(
                "SELECT remaining FROM quota_capacity WHERE bucket_key = ?1 AND valid_until_ms > ?2",
                params![key, at], |r| r.get(0),
            ).optional()?;
        if let Some(balance) = balance {
            let available = balance
                .parse::<i128>()
                .map_err(|_| StoreError::QuotaConflict)?;
            if let Ok(available) = u64::try_from(available) {
                if let Some(report) = last_report
                    && report.provenance.observed_at == now
                    && revision
                        .as_ref()
                        .is_some_and(|r| r.reconciled_remaining.is_some())
                    && let Some(value) = report.measurement.exact_value()
                    && limit.is_none_or(|limit| {
                        value.amount <= limit.saturating_sub(clamp(activity.observed))
                    })
                {
                    estimate.remaining = RemainingQuota::Known(value.amount);
                }
                estimate.reservable = Some(limit.map_or(available, |limit| {
                    available.min(limit.saturating_sub(clamp(activity.debits)))
                }));
            }
        }
    }
    set_planning_rate(
        &mut estimate,
        limit.map(|limit| limit.saturating_sub(clamp(activity.debits))),
        rate_blocked,
    );
    Ok(estimate)
}

fn set_planning_rate(
    estimate: &mut QuotaEstimate,
    public_headroom: Option<u64>,
    rate_blocked: bool,
) {
    // Pace the remaining candidate allowance across the rest of the window,
    // capped at demonstrated local throughput when samples exist.
    let observed = match estimate.usage_rate {
        Measurement::Estimated { value, .. } => Some(value),
        _ => None,
    };
    let pace = if estimate.throttles > 0 || rate_blocked {
        Some(QuotaRate {
            units: 0,
            elapsed_ms: 1,
        })
    } else {
        let headroom = public_headroom.map(|public| {
            estimate
                .reservable
                .map_or(public, |local| local.min(public))
        });
        let budget_rate = headroom.map(|units| QuotaRate {
            units: u128::from(units),
            elapsed_ms: estimate
                .window
                .end
                .unix_millis()
                .abs_diff(estimate.as_of.unix_millis()),
        });
        match (observed, budget_rate) {
            (Some(measured), Some(budget)) => {
                // The budget numerator fits u64. Divide first so even a
                // cumulative u128 usage total can be compared exactly.
                let product = budget.units * u128::from(measured.elapsed_ms);
                Some(
                    if measured.units <= product / u128::from(budget.elapsed_ms) {
                        measured
                    } else {
                        budget
                    },
                )
            }
            _ => observed.or(budget_rate),
        }
    };
    if let Some(pace) = pace {
        estimate.planning_rate = Measurement::Estimated {
            value: pace,
            confidence: Confidence::Low,
        };
    }
}

fn clamp(units: u128) -> u64 {
    u64::try_from(units).unwrap_or(u64::MAX)
}

#[derive(Default)]
struct Activity {
    observed: u128,
    debits: u128,
    successes: u64,
    measured: bool,
}

fn activity(
    db: &Connection,
    key: &str,
    start: i64,
    now: i64,
    unit: &EvidenceUnit,
) -> Result<Activity, StoreError> {
    let mut query = db.prepare(
        "SELECT charge.value, h.round, h.dispatched_at_ms, h.succeeded_at_ms, s.settlement, s.recorded_at_ms
         FROM quota_holds h JOIN json_each(h.request, '$.charges') charge
         LEFT JOIN quota_settlements s ON s.reservation_id = h.id
         WHERE charge.value -> '$.bucket' = ?1 AND (s.recorded_at_ms IS NULL OR s.recorded_at_ms >= ?2)",
    )?;
    let mut rows = query.query(params![key, start])?;
    let mut activity = Activity::default();
    while let Some(row) = rows.next()? {
        let charge: QuotaCharge = serde_json::from_str(&row.get::<_, String>(0)?)?;
        let round: u32 = row.get(1)?;
        let dispatched: Option<i64> = row.get(2)?;
        let success: Option<i64> = row.get(3)?;
        let recorded: Option<i64> = row.get(5)?;
        let in_window = |end: Option<i64>| matches!((dispatched, end), (Some(d), Some(e)) if start <= d && d <= e && e <= now);
        let settlement = row
            .get::<_, Option<String>>(4)?
            .map(|s| serde_json::from_str(&s))
            .transpose()?;
        let actual = match settlement {
            Some(QuotaSettlement::NotExecuted) => continue,
            Some(QuotaSettlement::Reported(values)) => values
                .into_iter()
                .find(|q| &q.unit == unit)
                .map(|q| q.amount),
            None => None,
        };
        let success = in_window(success);
        activity.successes += u64::from(success);
        // One successful direct round proves at least one accepted request.
        // Native turns can include several calls and unmetered local work.
        let observed = actual.filter(|_| in_window(recorded)).or_else(|| {
            (success && round > 0 && *unit == EvidenceUnit::Requests && charge.quantity.amount > 0)
                .then_some(1)
        });
        if let Some(observed) = observed {
            activity.measured = true;
            activity.observed += u128::from(observed);
        }
        activity.debits += u128::from(
            actual
                .unwrap_or(charge.quantity.amount)
                .max(observed.unwrap_or(0)),
        );
    }
    Ok(activity)
}
