//! Shared quota admission. Capacity, ancestor limits, and holds commit together.

use std::{
    num::NonZeroU32,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    AttemptId, EvidenceUnit, ModelRoute, ProjectId, Quantity, QuotaBucket, QuotaBudget,
    QuotaCharge, QuotaReservation, QuotaResetStatus, QuotaScope, QuotaSettlement, ReservationId,
    Role, ScopedQuotaBucketKey, TurnIdentity, UtcTimestamp,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{StateDirs, Store, StoreError, locking::begin_write};

/// Use one protected user database per state root across all projects.
pub struct QuotaLedger(pub(crate) Store);

#[derive(Debug, Clone, Copy)]
pub struct QuotaRoundBounds {
    pub output_tokens: u64,
    pub pico_usd: u64,
}

impl StateDirs {
    pub fn open_quota_ledger(&self) -> Result<QuotaLedger, StoreError> {
        self.open_user().map(QuotaLedger)
    }
}

impl QuotaLedger {
    /// Install a trusted, time-bounded capacity for a registered bucket.
    /// Replaying the same evidence never replenishes a counter.
    pub fn set_capacity(
        &mut self,
        key: &ScopedQuotaBucketKey,
        capacity: &Quantity,
        valid_until: UtcTimestamp,
    ) -> Result<(), StoreError> {
        let tx = begin_write(&mut self.0.connection)?;
        let serialized = serde_json::to_string(key)?;
        check_unit(&tx, &serialized, capacity)?;
        let provider_controlled: bool = tx.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM quota_provider_revisions
                WHERE bucket_key = ?1 AND snapshot -> '$.remaining' != 'null'
             )",
            [&serialized],
            |row| row.get(0),
        )?;
        if provider_controlled {
            return Err(StoreError::QuotaConflict);
        }
        let amount = capacity.amount.to_string();
        let until = valid_until.unix_millis();
        tx.execute(
            "INSERT INTO quota_capacity VALUES (?1, ?2, ?2, ?3)
             ON CONFLICT(bucket_key) DO NOTHING",
            params![serialized, amount, until],
        )?;
        let matches: bool = tx.query_row(
            "SELECT initial_amount = ?2 AND valid_until_ms = ?3
             FROM quota_capacity WHERE bucket_key = ?1",
            params![serialized, amount, until],
            |row| row.get(0),
        )?;
        if !matches {
            return Err(StoreError::QuotaConflict);
        }
        crate::quota_budget::sync_floor(&tx, &serialized, &amount)?;
        tx.commit()?;
        Ok(())
    }

    /// Register an immutable budget. A parent must already exist.
    pub fn register_budget(&mut self, mut budget: QuotaBudget) -> Result<(), StoreError> {
        let keys = normalize(&mut budget.limits)?;
        let tx = begin_write(&mut self.0.connection)?;
        let id = budget.id.to_string();
        let definition = serde_json::to_string(&budget)?;
        if let Some(saved) = lookup(
            &tx,
            "SELECT definition FROM quota_budgets WHERE id = ?1",
            &id,
        )? {
            return if saved == definition {
                Ok(())
            } else {
                Err(StoreError::QuotaConflict)
            };
        }
        if let Some(parent) = budget.parent
            && lookup(
                &tx,
                "SELECT id FROM quota_budgets WHERE id = ?1",
                &parent.to_string(),
            )?
            .is_none()
        {
            return Err(StoreError::QuotaBudgetExceeded);
        }
        crate::quota_budget::validate_hierarchy(&tx, &budget)?;
        tx.execute(
            "INSERT INTO quota_budgets VALUES (?1, ?2, ?3)",
            params![
                id,
                budget.parent.map(|parent| parent.to_string()),
                definition
            ],
        )?;
        for (key, limit) in keys.iter().zip(&budget.limits) {
            check_unit(&tx, key, &limit.quantity)?;
            tx.execute(
                "INSERT INTO quota_budget_limits VALUES (?1, ?2, ?3)",
                params![id, key, limit.quantity.amount.to_string()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Atomically debit capacity and every ancestor allowance. Identical retries
    /// reuse the hold. A second reservation ID for the same attempt is rejected.
    pub fn reserve(
        &mut self,
        request: QuotaReservation,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        self.reserve_with_quota_windows(request, now, &[])
    }

    /// Check the coordinator's applicable estimation windows and claim capacity
    /// under the same writer lock, including competing workers' latest holds.
    pub fn reserve_with_quota_windows(
        &mut self,
        mut request: QuotaReservation,
        now: UtcTimestamp,
        windows: &[crate::QuotaEstimateWindow],
    ) -> Result<(), StoreError> {
        let keys = normalize(&mut request.charges)?;
        validate_charges(&request)?;
        let tx = begin_write(&mut self.0.connection)?;
        let id = request.id.to_string();
        let encoded = serde_json::to_string(&request)?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT request FROM quota_holds WHERE id = ?1 OR (project = ?2 AND attempt = ?3 AND round = ?4)",
                params![id, request.project.to_string(), request.attempt.to_string(), request.round],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(previous) = previous {
            return if previous == encoded {
                Ok(())
            } else {
                Err(StoreError::QuotaConflict)
            };
        }
        let mut valid_until = i64::MAX;
        for window in windows {
            let charge = request
                .charges
                .iter()
                .find(|charge| charge.bucket == window.bucket)
                .ok_or(StoreError::InvalidEventField("quota estimate scope"))?;
            let estimate = crate::quota_estimate::estimate_current(&tx, window.clone(), now)?;
            if !estimate.eligible_for_reservation(charge) {
                return Err(StoreError::QuotaUnavailable);
            }
            valid_until = valid_until.min(window.end.unix_millis());
        }
        let deltas: Vec<_> = request
            .charges
            .iter()
            .map(|charge| -i128::from(charge.quantity.amount))
            .collect();
        adjust_budgets(&tx, &request, &keys, &deltas, false)?;
        for (key, charge) in keys.iter().zip(&request.charges) {
            let bucket = check_unit(&tx, key, &charge.quantity)?;
            let (remaining, expiry): (String, i64) = tx
                .query_row(
                    "SELECT remaining, valid_until_ms FROM quota_capacity WHERE bucket_key = ?1",
                    [key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?
                .ok_or(StoreError::QuotaUnavailable)?;
            if expiry <= now.unix_millis() {
                return Err(StoreError::QuotaUnavailable);
            }
            let remaining =
                subtract(&remaining, charge.quantity.amount).ok_or(StoreError::QuotaUnavailable)?;
            crate::quota_budget::protect_ordinary(
                &tx,
                request.admission.is_ordinary(),
                key,
                &remaining,
            )?;
            valid_until = valid_until.min(expiry);
            match bucket.reset_status(now) {
                QuotaResetStatus::BoundaryReached { .. } => {
                    return Err(StoreError::QuotaUnavailable);
                }
                QuotaResetStatus::Upcoming { at } => {
                    valid_until = valid_until.min(at.unix_millis())
                }
                QuotaResetStatus::Unknown | QuotaResetStatus::Estimated { .. } => {}
            }
            tx.execute(
                "UPDATE quota_capacity SET remaining = ?2 WHERE bucket_key = ?1",
                params![key, remaining],
            )?;
        }
        tx.execute(
            "INSERT INTO quota_holds (id, project, attempt, round, request, valid_until_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                request.project.to_string(),
                request.attempt.to_string(),
                request.round,
                encoded,
                valid_until
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Consume the dispatch right under the shared writer lock. The debit
    /// remains held for settlement, even if the project checkpoint fails.
    pub(crate) fn authorize_dispatch(
        project_directory: &std::path::Path,
        project: ProjectId,
        turn: &TurnIdentity,
    ) -> Result<(), StoreError> {
        Self::for_project(project_directory, project)?.consume(
            ConsumeRequest {
                id: turn.reservation,
                project,
                attempt: turn.attempt,
                route: &turn.route,
                round: 0,
                bounds: None,
                role: None,
            },
            wall_time_ms()?,
        )
    }

    pub(crate) fn for_project(
        project_directory: &std::path::Path,
        project: ProjectId,
    ) -> Result<Self, StoreError> {
        let projects = project_directory
            .parent()
            .ok_or(StoreError::InvalidTurnScope)?;
        if project_directory.file_name().and_then(|name| name.to_str())
            != Some(&project.to_string())
            || projects.file_name().and_then(|name| name.to_str()) != Some("projects")
        {
            return Err(StoreError::InvalidTurnScope);
        }
        let root = projects.parent().ok_or(StoreError::InvalidTurnScope)?;
        Ok(Self(Store::open(&root.join("user"))?))
    }

    /// Apply independently reconciled actuals once. Missing quantities retain
    /// their held debit. Use NotExecuted only with definitive no-dispatch evidence.
    pub fn settle(
        &mut self,
        id: ReservationId,
        settlement: QuotaSettlement,
    ) -> Result<(), StoreError> {
        if !self.apply_settlement(id, settlement, None)? {
            return Err(StoreError::InvalidTurnScope);
        }
        Ok(())
    }

    /// Returns false for legacy turns that have no shared quota hold.
    pub(crate) fn apply_settlement(
        &mut self,
        id: ReservationId,
        mut settlement: QuotaSettlement,
        turn: Option<(ProjectId, &TurnIdentity)>,
    ) -> Result<bool, StoreError> {
        if let QuotaSettlement::Reported(actuals) = &mut settlement {
            let mut keyed = std::mem::take(actuals)
                .into_iter()
                .map(|actual| Ok((serde_json::to_string(&actual.unit)?, actual)))
                .collect::<Result<Vec<_>, StoreError>>()?;
            keyed.sort_unstable_by(|left, right| left.0.cmp(&right.0));
            if keyed.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(StoreError::InvalidEventField("duplicate settlement unit"));
            }
            *actuals = keyed.into_iter().map(|(_, actual)| actual).collect();
        }
        let id = id.to_string();
        let encoded = serde_json::to_string(&settlement)?;
        let tx = begin_write(&mut self.0.connection)?;
        let Some((saved, dispatched)) = tx
            .query_row(
                "SELECT request, dispatched FROM quota_holds WHERE id = ?1",
                [&id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, bool>(1)?)),
            )
            .optional()?
        else {
            return Ok(false);
        };
        let request: QuotaReservation = serde_json::from_str(&saved)?;
        if let Some((project, turn)) = turn
            && (request.project != project
                || request.attempt != turn.attempt
                || request.route != turn.route
                || request.round != 0)
        {
            return Err(StoreError::InvalidTurnScope);
        }
        if let Some(previous) = lookup(
            &tx,
            "SELECT settlement FROM quota_settlements WHERE reservation_id = ?1",
            &id,
        )? {
            return if previous == encoded {
                Ok(true)
            } else {
                Err(StoreError::QuotaConflict)
            };
        }
        if !dispatched && matches!(settlement, QuotaSettlement::Reported(_)) {
            return Err(StoreError::InvalidTurnScope);
        }
        let keys = request
            .charges
            .iter()
            .map(|charge| serde_json::to_string(&charge.bucket))
            .collect::<Result<Vec<_>, _>>()?;
        let mut deltas = Vec::with_capacity(keys.len());
        for (key, charge) in keys.iter().zip(&request.charges) {
            let actual = match &settlement {
                QuotaSettlement::NotExecuted => 0,
                QuotaSettlement::Reported(actuals) => actuals
                    .iter()
                    .find(|actual| actual.unit == charge.quantity.unit)
                    .map_or(charge.quantity.amount, |actual| actual.amount),
            };
            let delta = i128::from(charge.quantity.amount) - i128::from(actual);
            let remaining = lookup(
                &tx,
                "SELECT remaining FROM quota_capacity WHERE bucket_key = ?1",
                key,
            )?
            .ok_or(StoreError::QuotaUnavailable)?;
            let remaining = adjust(&remaining, delta, true).ok_or(StoreError::QuotaConflict)?;
            tx.execute(
                "UPDATE quota_capacity SET remaining = ?2 WHERE bucket_key = ?1",
                params![key, remaining],
            )?;
            deltas.push(delta);
        }
        adjust_budgets(&tx, &request, &keys, &deltas, true)?;
        tx.execute(
            "INSERT INTO quota_settlements (reservation_id, settlement, sequence, recorded_at_ms)
             VALUES (?1, ?2, (SELECT coalesce(max(sequence), 0) + 1 FROM quota_settlements), ?3)",
            params![id, encoded, wall_time_ms()?],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Consume a separate hold for each model request in a direct tool loop.
    pub fn authorize_round(
        &mut self,
        id: ReservationId,
        project: ProjectId,
        attempt: AttemptId,
        route: &ModelRoute,
        round: NonZeroU32,
        bounds: QuotaRoundBounds,
    ) -> Result<(), StoreError> {
        self.authorize_role_round(id, project, attempt, route, round, bounds, None)
    }

    /// Bind a configured direct model role to the attribution on its durable hold.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_role_round(
        &mut self,
        id: ReservationId,
        project: ProjectId,
        attempt: AttemptId,
        route: &ModelRoute,
        round: NonZeroU32,
        bounds: QuotaRoundBounds,
        role: Option<Role>,
    ) -> Result<(), StoreError> {
        self.consume(
            ConsumeRequest {
                id,
                project,
                attempt,
                route,
                round: round.get(),
                bounds: Some(bounds),
                role,
            },
            wall_time_ms()?,
        )
    }

    /// Same as [`Self::authorize_round`] with an explicit coordinator clock.
    pub fn authorize_round_at(
        &mut self,
        hold: &QuotaReservation,
        bounds: QuotaRoundBounds,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        self.consume(
            ConsumeRequest {
                id: hold.id,
                project: hold.project,
                attempt: hold.attempt,
                route: &hold.route,
                round: hold.round,
                bounds: Some(bounds),
                role: None,
            },
            now.unix_millis(),
        )
    }

    fn consume(&mut self, request: ConsumeRequest<'_>, now: i64) -> Result<(), StoreError> {
        let tx = begin_write(&mut self.0.connection)?;
        let id = request.id.to_string();
        let saved = lookup(
            &tx,
            "SELECT request FROM quota_holds WHERE id = ?1 AND dispatched = 0
               AND NOT EXISTS (SELECT 1 FROM quota_settlements WHERE reservation_id = ?1)",
            &id,
        )?
        .ok_or(StoreError::InvalidTurnScope)?;
        let held: QuotaReservation = serde_json::from_str(&saved)?;
        if held.project != request.project
            || held.attempt != request.attempt
            || held.route != *request.route
            || held.round != request.round
            || request
                .role
                .is_some_and(|role| held.attribution.role != Some(role))
        {
            return Err(StoreError::InvalidTurnScope);
        }
        if let Some(bounds) = request.bounds
            && held
                .charges
                .iter()
                .any(|charge| match charge.quantity.unit {
                    EvidenceUnit::OutputTokens => charge.quantity.amount < bounds.output_tokens,
                    EvidenceUnit::PicoUsd => charge.quantity.amount < bounds.pico_usd,
                    _ => false,
                })
        {
            return Err(StoreError::QuotaUnavailable);
        }
        for charge in &held.charges {
            let key = serde_json::to_string(&charge.bucket)?;
            if let Some(deferral) = crate::quota_rate::evaluate(&tx, &key, now)? {
                return Err(StoreError::QuotaDeferred {
                    until: deferral.until,
                });
            }
            let bucket = check_unit(&tx, &key, &charge.quantity)?;
            let capacity: Option<String> = tx
                .query_row(
                    "SELECT remaining FROM quota_capacity WHERE bucket_key = ?1 AND valid_until_ms > ?2",
                    params![key, now],
                    |row| row.get(0),
                )
                .optional()?;
            if capacity.is_none_or(|remaining| remaining.parse::<u64>().is_err())
                || matches!(
                    bucket.reset_status(UtcTimestamp::from_unix_millis(now)),
                    QuotaResetStatus::BoundaryReached { .. }
                )
            {
                return Err(StoreError::QuotaUnavailable);
            }
        }
        let changed = tx.execute(
            "UPDATE quota_holds SET dispatched = 1, dispatched_at_ms = ?2 WHERE id = ?1 AND valid_until_ms > ?2",
            params![id, now],
        )?;
        if changed != 1 {
            return Err(StoreError::QuotaUnavailable);
        }
        tx.commit()?;
        Ok(())
    }

    /// Move an undispatched hold onto `to` under one writer lock.
    ///
    /// The source is settled as [`QuotaSettlement::NotExecuted`] and `to` is
    /// inserted in the same transaction, so capacity is never held twice and
    /// never held by neither row after commit. `to.valid_until` is stored as
    /// [`PENDING_HOLD_UNTIL_MS`] until [`Self::authorize_transfer`]. Dispatch
    /// rejects that sentinel. A retry of the same pair is a no-op. A second
    /// destination, a dispatched source, or a shortfall rolls the transaction
    /// back and leaves the source hold unchanged.
    pub fn transfer_reservation(
        &mut self,
        from: &QuotaReservation,
        to: &QuotaReservation,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        if from.id == to.id || from.project != to.project || from.attempt == to.attempt {
            return Err(StoreError::QuotaConflict);
        }
        let from_canon = canonical_request(from)?;
        let to_canon = canonical_request(to)?;
        let not_executed = not_executed_json()?;
        let to_request: QuotaReservation = serde_json::from_str(&to_canon)?;
        validate_charges(&to_request)?;
        let tx = begin_write(&mut self.0.connection)?;
        let source = load_hold(&tx, from.id)?;
        let destination = load_hold(&tx, to.id)?;
        if let Some(destination) = destination {
            let retry = source.as_ref().is_some_and(|source| {
                canonical_request(&source.request).ok().as_deref() == Some(from_canon.as_str())
                    && source.settlement.as_deref() == Some(not_executed.as_str())
            }) && canonical_request(&destination.request)?.as_str() == to_canon
                && !destination.dispatched
                && destination.settlement.is_none();
            if retry {
                tx.commit()?;
                return Ok(());
            }
            return Err(StoreError::QuotaConflict);
        }
        let Some(source) = source else {
            return Err(StoreError::QuotaConflict);
        };
        if source.dispatched
            || source.settlement.is_some()
            || source.valid_until_ms == PENDING_HOLD_UNTIL_MS
            || canonical_request(&source.request)? != from_canon
        {
            return Err(StoreError::QuotaConflict);
        }
        let collision: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM quota_holds
                WHERE project = ?1 AND attempt = ?2 AND round = ?3
             )",
            params![to.project.to_string(), to.attempt.to_string(), to.round],
            |row| row.get(0),
        )?;
        if collision {
            return Err(StoreError::QuotaConflict);
        }
        credit_reservation(&tx, &source.request)?;
        debit_reservation(&tx, &to_request, now)?;
        tx.execute(
            "INSERT INTO quota_settlements (reservation_id, settlement, sequence, recorded_at_ms)
             VALUES (?1, ?2, (SELECT coalesce(max(sequence), 0) + 1 FROM quota_settlements), ?3)",
            params![from.id.to_string(), not_executed, now.unix_millis()],
        )?;
        tx.execute(
            "INSERT INTO quota_holds (id, project, attempt, round, request, valid_until_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                to.id.to_string(),
                to.project.to_string(),
                to.attempt.to_string(),
                to.round,
                to_canon,
                PENDING_HOLD_UNTIL_MS,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Allow dispatch of a transferred hold. Pending holds stay undispatchable
    /// until this commits. Repeating it after success is a no-op.
    pub fn authorize_transfer(
        &mut self,
        to: &QuotaReservation,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        let expected = canonical_request(to)?;
        let tx = begin_write(&mut self.0.connection)?;
        let Some(hold) = load_hold(&tx, to.id)? else {
            return Err(StoreError::QuotaConflict);
        };
        if hold.dispatched
            || hold.settlement.is_some()
            || canonical_request(&hold.request)? != expected
        {
            return Err(StoreError::QuotaConflict);
        }
        if hold.valid_until_ms == PENDING_HOLD_UNTIL_MS {
            let deadline = reservation_deadline(&tx, &hold.request, now)?;
            let changed = tx.execute(
                "UPDATE quota_holds SET valid_until_ms = ?2
                 WHERE id = ?1 AND valid_until_ms = ?3 AND dispatched = 0",
                params![to.id.to_string(), deadline, PENDING_HOLD_UNTIL_MS],
            )?;
            if changed != 1 {
                return Err(StoreError::QuotaConflict);
            }
        } else if hold.valid_until_ms <= now.unix_millis() {
            return Err(StoreError::QuotaUnavailable);
        }
        tx.commit()?;
        Ok(())
    }

    /// Put capacity back on the source hold when the destination is still pending.
    /// An already authorized destination is left in place.
    pub fn reconcile_transfer(
        &mut self,
        from: &QuotaReservation,
        to: &QuotaReservation,
        now: UtcTimestamp,
    ) -> Result<TransferReconciliation, StoreError> {
        let from_canon = canonical_request(from)?;
        let to_canon = canonical_request(to)?;
        let not_executed = not_executed_json()?;
        let tx = begin_write(&mut self.0.connection)?;
        let source = load_hold(&tx, from.id)?;
        let destination = load_hold(&tx, to.id)?;
        match (source, destination) {
            (Some(source), Some(destination))
                if !destination.dispatched
                    && destination.settlement.is_none()
                    && destination.valid_until_ms != PENDING_HOLD_UNTIL_MS
                    && destination.valid_until_ms > now.unix_millis()
                    && canonical_request(&destination.request)? == to_canon
                    && source.settlement.as_deref() == Some(not_executed.as_str())
                    && canonical_request(&source.request)? == from_canon =>
            {
                tx.commit()?;
                Ok(TransferReconciliation::AlreadyAuthorized)
            }
            (Some(source), Some(destination))
                if !source.dispatched
                    && !destination.dispatched
                    && destination.settlement.is_none()
                    && destination.valid_until_ms == PENDING_HOLD_UNTIL_MS
                    && source.settlement.as_deref() == Some(not_executed.as_str())
                    && canonical_request(&source.request)? == from_canon
                    && canonical_request(&destination.request)? == to_canon =>
            {
                credit_reservation(&tx, &destination.request)?;
                debit_reservation(&tx, &source.request, now)?;
                let removed = tx.execute(
                    "DELETE FROM quota_holds WHERE id = ?1 AND dispatched = 0 AND valid_until_ms = ?2",
                    params![to.id.to_string(), PENDING_HOLD_UNTIL_MS],
                )?;
                let unsettled = tx.execute(
                    "DELETE FROM quota_settlements WHERE reservation_id = ?1 AND settlement = ?2",
                    params![from.id.to_string(), not_executed],
                )?;
                if removed != 1 || unsettled != 1 {
                    return Err(StoreError::QuotaConflict);
                }
                tx.commit()?;
                Ok(TransferReconciliation::Restored)
            }
            (Some(source), None)
                if !source.dispatched
                    && source.settlement.is_none()
                    && source.valid_until_ms != PENDING_HOLD_UNTIL_MS
                    && canonical_request(&source.request)? == from_canon =>
            {
                tx.commit()?;
                Ok(TransferReconciliation::Restored)
            }
            _ => Err(StoreError::QuotaConflict),
        }
    }

    pub fn inspect_hold(&self, id: ReservationId) -> Result<Option<HoldInspection>, StoreError> {
        Ok(
            load_hold(&self.0.connection, id)?.map(|hold| HoldInspection {
                settled: hold.settlement.is_some(),
                request: hold.request,
                dispatched: hold.dispatched,
                valid_until_ms: hold.valid_until_ms,
            }),
        )
    }

    pub fn capacity_remaining(&self, key: &ScopedQuotaBucketKey) -> Result<u64, StoreError> {
        let serialized = serde_json::to_string(key)?;
        let remaining = lookup(
            &self.0.connection,
            "SELECT remaining FROM quota_capacity WHERE bucket_key = ?1",
            &serialized,
        )?
        .ok_or(StoreError::QuotaUnavailable)?;
        remaining.parse().map_err(|_| StoreError::QuotaConflict)
    }
}

/// `valid_until_ms` stored on a hold whose capacity has moved but whose route
/// must not be dispatched yet. Zero is not a legal bucket deadline.
const PENDING_HOLD_UNTIL_MS: i64 = 0;

/// Result of [`QuotaLedger::reconcile_transfer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferReconciliation {
    /// The source hold is active again. The destination row is gone.
    Restored,
    /// The destination was already authorized. The source stays settled.
    AlreadyAuthorized,
}

/// Read model for one quota hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldInspection {
    pub request: QuotaReservation,
    pub dispatched: bool,
    pub valid_until_ms: i64,
    pub settled: bool,
}

struct HoldRow {
    request: QuotaReservation,
    dispatched: bool,
    valid_until_ms: i64,
    settlement: Option<String>,
}

struct ConsumeRequest<'a> {
    id: ReservationId,
    project: ProjectId,
    attempt: AttemptId,
    route: &'a ModelRoute,
    round: u32,
    bounds: Option<QuotaRoundBounds>,
    role: Option<Role>,
}

pub(crate) fn wall_time_ms() -> Result<i64, StoreError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::QuotaClock)?;
    i64::try_from(elapsed.as_millis()).map_err(|_| StoreError::QuotaClock)
}

fn normalize(charges: &mut Vec<QuotaCharge>) -> Result<Vec<String>, StoreError> {
    let mut keyed = std::mem::take(charges)
        .into_iter()
        .map(|charge| Ok((serde_json::to_string(&charge.bucket)?, charge)))
        .collect::<Result<Vec<_>, StoreError>>()?;
    keyed.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    if keyed.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(StoreError::InvalidEventField("duplicate quota bucket"));
    }
    let (keys, items) = keyed.into_iter().unzip();
    *charges = items;
    Ok(keys)
}

fn validate_charges(request: &QuotaReservation) -> Result<(), StoreError> {
    let mut required = [false; 4];
    for charge in &request.charges {
        let applies = match &charge.bucket.scope {
            QuotaScope::Provider { provider } => provider == &request.billing.provider_id,
            QuotaScope::BillingAccount { billing } | QuotaScope::SharedPool { billing } => {
                billing == &request.billing
            }
            QuotaScope::Model { billing, model } => {
                billing == &request.billing && model == &request.route.model_id
            }
        };
        if !applies {
            return Err(StoreError::InvalidEventField("quota bucket scope"));
        }
        match charge.quantity.unit {
            EvidenceUnit::Requests if charge.quantity.amount > 0 => required[0] = true,
            EvidenceUnit::InputTokens => required[1] = true,
            EvidenceUnit::OutputTokens => required[2] = true,
            EvidenceUnit::PicoUsd => required[3] = true,
            _ => {}
        }
    }
    if !required.into_iter().all(|present| present) {
        return Err(StoreError::InvalidEventField(
            "request, input, output and spend bounds",
        ));
    }
    Ok(())
}

fn adjust_budgets(
    db: &Connection,
    request: &QuotaReservation,
    keys: &[String],
    deltas: &[i128],
    allow_debt: bool,
) -> Result<(), StoreError> {
    let mut current = Some(request.budget.to_string());
    while let Some(id) = current {
        current = db
            .query_row(
                "SELECT parent FROM quota_budgets WHERE id = ?1",
                [&id],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::QuotaBudgetExceeded)?;
        let mut statement =
            db.prepare("SELECT bucket_key, remaining FROM quota_budget_limits WHERE budget = ?1")?;
        let limits = statement
            .query_map([&id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        for (key, remaining) in limits {
            let index = keys
                .binary_search(&key)
                .map_err(|_| StoreError::QuotaBudgetExceeded)?;
            let remaining = adjust(&remaining, deltas[index], allow_debt)
                .ok_or(StoreError::QuotaBudgetExceeded)?;
            db.execute(
                "UPDATE quota_budget_limits SET remaining = ?3 WHERE budget = ?1 AND bucket_key = ?2",
                params![id, key, remaining],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn check_unit(
    db: &Connection,
    key: &str,
    quantity: &Quantity,
) -> Result<QuotaBucket, StoreError> {
    let bucket = crate::quota::load(db, key)?.ok_or(StoreError::QuotaUnavailable)?;
    if quantity.unit != bucket.unit
        || (quantity.unit == EvidenceUnit::FractionMillionths && quantity.amount > 1_000_000)
    {
        return Err(StoreError::InvalidEventField("quota quantity"));
    }
    Ok(bucket)
}

fn lookup(db: &Connection, query: &str, key: &str) -> Result<Option<String>, StoreError> {
    Ok(db.query_row(query, [key], |row| row.get(0)).optional()?)
}

fn subtract(remaining: &str, amount: u64) -> Option<String> {
    // SQLite INTEGER is signed. Decimal strings preserve the full u64 range.
    remaining
        .parse::<u64>()
        .ok()?
        .checked_sub(amount)
        .map(|value| value.to_string())
}

fn adjust(remaining: &str, delta: i128, allow_debt: bool) -> Option<String> {
    let remaining = remaining.parse::<i128>().ok()?.checked_add(delta)?;
    (allow_debt || remaining >= 0).then(|| remaining.to_string())
}

fn canonical_request(request: &QuotaReservation) -> Result<String, StoreError> {
    let mut canonical = request.clone();
    normalize(&mut canonical.charges)?;
    Ok(serde_json::to_string(&canonical)?)
}

fn not_executed_json() -> Result<String, StoreError> {
    Ok(serde_json::to_string(&QuotaSettlement::NotExecuted)?)
}

fn load_hold(db: &Connection, id: ReservationId) -> Result<Option<HoldRow>, StoreError> {
    let row = db
        .query_row(
            "SELECT h.request, h.dispatched, h.valid_until_ms, s.settlement
             FROM quota_holds AS h
             LEFT JOIN quota_settlements AS s ON s.reservation_id = h.id
             WHERE h.id = ?1",
            [id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, bool>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()?;
    let Some((encoded, dispatched, valid_until_ms, settlement)) = row else {
        return Ok(None);
    };
    Ok(Some(HoldRow {
        request: serde_json::from_str(&encoded)?,
        dispatched,
        valid_until_ms,
        settlement,
    }))
}

fn credit_reservation(db: &Connection, request: &QuotaReservation) -> Result<(), StoreError> {
    let (canonical, keys) = keyed_request(request)?;
    let deltas: Vec<i128> = canonical
        .charges
        .iter()
        .map(|charge| i128::from(charge.quantity.amount))
        .collect();
    for (key, charge) in keys.iter().zip(&canonical.charges) {
        let remaining = lookup(
            db,
            "SELECT remaining FROM quota_capacity WHERE bucket_key = ?1",
            key,
        )?
        .ok_or(StoreError::QuotaUnavailable)?;
        let remaining = adjust(&remaining, i128::from(charge.quantity.amount), false)
            .ok_or(StoreError::QuotaConflict)?;
        db.execute(
            "UPDATE quota_capacity SET remaining = ?2 WHERE bucket_key = ?1",
            params![key, remaining],
        )?;
    }
    adjust_budgets(db, &canonical, &keys, &deltas, false)
}

fn debit_reservation(
    db: &Connection,
    request: &QuotaReservation,
    now: UtcTimestamp,
) -> Result<(), StoreError> {
    let (canonical, keys) = keyed_request(request)?;
    validate_charges(&canonical)?;
    let deltas: Vec<i128> = canonical
        .charges
        .iter()
        .map(|charge| -i128::from(charge.quantity.amount))
        .collect();
    adjust_budgets(db, &canonical, &keys, &deltas, false)?;
    for (key, charge) in keys.iter().zip(&canonical.charges) {
        let bucket = check_unit(db, key, &charge.quantity)?;
        let (remaining, expiry): (String, i64) = db
            .query_row(
                "SELECT remaining, valid_until_ms FROM quota_capacity WHERE bucket_key = ?1",
                [key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(StoreError::QuotaUnavailable)?;
        if expiry <= now.unix_millis() {
            return Err(StoreError::QuotaUnavailable);
        }
        let remaining =
            subtract(&remaining, charge.quantity.amount).ok_or(StoreError::QuotaUnavailable)?;
        crate::quota_budget::protect_ordinary(
            db,
            canonical.admission.is_ordinary(),
            key,
            &remaining,
        )?;
        if matches!(
            bucket.reset_status(now),
            QuotaResetStatus::BoundaryReached { .. }
        ) {
            return Err(StoreError::QuotaUnavailable);
        }
        db.execute(
            "UPDATE quota_capacity SET remaining = ?2 WHERE bucket_key = ?1",
            params![key, remaining],
        )?;
    }
    Ok(())
}

fn reservation_deadline(
    db: &Connection,
    request: &QuotaReservation,
    now: UtcTimestamp,
) -> Result<i64, StoreError> {
    let mut valid_until = i64::MAX;
    for charge in &request.charges {
        let key = serde_json::to_string(&charge.bucket)?;
        let bucket = check_unit(db, &key, &charge.quantity)?;
        let expiry: i64 = db
            .query_row(
                "SELECT valid_until_ms FROM quota_capacity WHERE bucket_key = ?1",
                [&key],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(StoreError::QuotaUnavailable)?;
        if expiry <= now.unix_millis() {
            return Err(StoreError::QuotaUnavailable);
        }
        valid_until = valid_until.min(expiry);
        match bucket.reset_status(now) {
            QuotaResetStatus::BoundaryReached { .. } => return Err(StoreError::QuotaUnavailable),
            QuotaResetStatus::Upcoming { at } => valid_until = valid_until.min(at.unix_millis()),
            QuotaResetStatus::Unknown | QuotaResetStatus::Estimated { .. } => {}
        }
    }
    if valid_until <= 0 {
        return Err(StoreError::QuotaConflict);
    }
    Ok(valid_until)
}

fn keyed_request(
    request: &QuotaReservation,
) -> Result<(QuotaReservation, Vec<String>), StoreError> {
    let mut canonical = request.clone();
    let keys = normalize(&mut canonical.charges)?;
    Ok((canonical, keys))
}
