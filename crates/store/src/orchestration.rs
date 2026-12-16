//! Shared account envelopes for team subteams and swarms.
//!
//! The account row holds the recursion cap and the orchestration remainder.
//! Admitting a direct child debits that remainder and the shared provider pool
//! in one writer transaction. A nested child debits only its parent, whose
//! allocation was already charged to the pool. Releasing a leaf returns the
//! full hold. Concurrent admits fail closed instead of crossing either cap.

use arma_domain::{
    EvidenceUnit, NestedBudgetError, OrchestrationAdmit, OrchestrationGrant, OrchestrationKind,
    OrchestrationView, QuotaAdmissionClass, QuotaResetStatus, ReservationId, RouteQuote,
    SharedAccountOpen, SubteamLimits, TeamBudget, UtcTimestamp, check_subteam_limits, fit_nested,
    route_under_envelope,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{QuotaLedger, StoreError, locking::begin_write};

const SELECT_ROW: &str = "SELECT id, parent, kind, tokens_free, spend_free, attempts_free, time_ms,
    held_tokens, held_spend, held_attempts, recursion_free, recursion_cap, depth, members,
    max_depth, max_members, admission, token_bucket, spend_bucket, route_json, request_json
    FROM orchestration_envelopes WHERE id = ?1";

struct Envelope {
    id: String,
    parent: Option<String>,
    kind: OrchestrationKind,
    free: TeamBudget,
    held: TeamBudget,
    recursion_free: u64,
    recursion_cap: u64,
    depth: u64,
    members: u64,
    limits: SubteamLimits,
    admission: QuotaAdmissionClass,
    token_bucket: Option<String>,
    spend_bucket: Option<String>,
    route: Option<RouteQuote>,
    request_json: String,
}

impl QuotaLedger {
    /// Open the root envelope. Its token and spend ceilings must already fit
    /// the shared pool. Opening does not debit the pool.
    pub fn open_shared_account(
        &mut self,
        open: &SharedAccountOpen,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        if open.tokens == open.spend {
            return Err(StoreError::InvalidEventField("orchestration buckets"));
        }
        let tx = begin_write(&mut self.0.connection)?;
        let encoded = serde_json::to_string(open)?;
        let id = open.id.to_string();
        if let Some(existing) = load(&tx, &id)? {
            return if existing.request_json == encoded
                && existing.kind == OrchestrationKind::Account
            {
                tx.commit()?;
                Ok(())
            } else {
                Err(StoreError::QuotaConflict)
            };
        }
        let token_key = serde_json::to_string(&open.tokens)?;
        let spend_key = serde_json::to_string(&open.spend)?;
        require_unit(
            &tx,
            &token_key,
            &EvidenceUnit::InputTokens,
            "orchestration token bucket",
        )?;
        require_unit(
            &tx,
            &spend_key,
            &EvidenceUnit::PicoUsd,
            "orchestration spend bucket",
        )?;
        if pool_remaining(&tx, &token_key, now)? < open.budget.tokens
            || pool_remaining(&tx, &spend_key, now)? < open.budget.spend_pico_usd
        {
            return Err(StoreError::QuotaUnavailable);
        }
        insert(
            &tx,
            &NewRow {
                id: &id,
                parent: None,
                kind: OrchestrationKind::Account,
                free: open.budget,
                held: open.budget,
                recursion_free: open.recursion_cap,
                recursion_cap: open.recursion_cap,
                depth: 0,
                members: 0,
                limits: open.limits,
                admission: open.admission,
                token_bucket: Some(&token_key),
                spend_bucket: Some(&spend_key),
                route_json: None,
                request_json: &encoded,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Reserve one team or swarm under `request.parent`.
    ///
    /// Identical retries return the original grant and do not debit again.
    pub fn admit_nested(
        &mut self,
        request: &OrchestrationAdmit,
        now: UtcTimestamp,
    ) -> Result<OrchestrationGrant, StoreError> {
        if request.kind == OrchestrationKind::Account {
            return Err(StoreError::InvalidEventField("orchestration kind"));
        }
        let tx = begin_write(&mut self.0.connection)?;
        let encoded = serde_json::to_string(request)?;
        let id = request.id.to_string();
        if let Some(existing) = load(&tx, &id)? {
            if existing.request_json != encoded {
                return Err(StoreError::QuotaConflict);
            }
            let grant = grant_from(&tx, &existing)?;
            tx.commit()?;
            return Ok(grant);
        }
        let parent = load(&tx, &request.parent.to_string())?
            .ok_or(StoreError::UnknownOrchestration(request.parent))?;
        let depth = parent
            .depth
            .checked_add(1)
            .ok_or(NestedBudgetError::SubteamDepth)?;
        let root = load_root(&tx, &parent.id)?;
        let parent_retained = fit_nested(parent.free, request.budget)?;
        let route = route_under_envelope(request.budget, &request.routes)?.clone();
        let retained = fit_nested(request.budget, route.cost)?;
        check_subteam_limits(
            request.kind,
            depth,
            request.members,
            root.recursion_free,
            root.limits,
        )?;
        let recursion_free = root
            .recursion_free
            .checked_sub(request.members)
            .ok_or(NestedBudgetError::RecursionCap)?;
        update_free(&tx, &parent.id, parent_retained)?;
        update_recursion(&tx, &root.id, recursion_free)?;
        if parent.kind == OrchestrationKind::Account {
            let ordinary = root.admission.is_ordinary();
            let token_key = parent
                .token_bucket
                .as_deref()
                .ok_or(StoreError::QuotaConflict)?;
            let spend_key = parent
                .spend_bucket
                .as_deref()
                .ok_or(StoreError::QuotaConflict)?;
            debit_pool(&tx, token_key, request.budget.tokens, ordinary, now)?;
            debit_pool(&tx, spend_key, request.budget.spend_pico_usd, ordinary, now)?;
        }
        let route_json = serde_json::to_string(&route)?;
        insert(
            &tx,
            &NewRow {
                id: &id,
                parent: Some(&parent.id),
                kind: request.kind,
                free: retained,
                held: request.budget,
                recursion_free: 0,
                recursion_cap: 0,
                depth,
                members: request.members,
                limits: root.limits,
                admission: root.admission,
                token_bucket: None,
                spend_bucket: None,
                route_json: Some(&route_json),
                request_json: &encoded,
            },
        )?;
        let child = load(&tx, &id)?.ok_or(StoreError::QuotaConflict)?;
        let grant = grant_from(&tx, &child)?;
        tx.commit()?;
        Ok(grant)
    }

    /// Return a leaf hold to its parent. A direct child of the account also
    /// returns its token and spend draw to the shared pool.
    pub fn release_orchestration(&mut self, id: ReservationId) -> Result<(), StoreError> {
        let tx = begin_write(&mut self.0.connection)?;
        let child = load(&tx, &id.to_string())?.ok_or(StoreError::UnknownOrchestration(id))?;
        if child_count(&tx, &child.id)? > 0 {
            return Err(StoreError::OrchestrationInUse(id));
        }
        if child.kind == OrchestrationKind::Account {
            tx.execute(
                "DELETE FROM orchestration_envelopes WHERE id = ?1",
                [&child.id],
            )?;
            tx.commit()?;
            return Ok(());
        }
        let parent_id = child.parent.clone().ok_or(StoreError::QuotaConflict)?;
        let parent = load(&tx, &parent_id)?.ok_or(StoreError::QuotaConflict)?;
        let restored = TeamBudget {
            tokens: parent
                .free
                .tokens
                .checked_add(child.held.tokens)
                .ok_or(StoreError::QuotaConflict)?,
            spend_pico_usd: parent
                .free
                .spend_pico_usd
                .checked_add(child.held.spend_pico_usd)
                .ok_or(StoreError::QuotaConflict)?,
            attempts: parent
                .free
                .attempts
                .checked_add(child.held.attempts)
                .ok_or(StoreError::QuotaConflict)?,
            time_ms: parent.free.time_ms,
        };
        let root = load_root(&tx, &parent.id)?;
        let recursion_free = root
            .recursion_free
            .checked_add(child.members)
            .ok_or(StoreError::QuotaConflict)?;
        if recursion_free > root.recursion_cap {
            return Err(StoreError::QuotaConflict);
        }
        update_free(&tx, &parent.id, restored)?;
        update_recursion(&tx, &root.id, recursion_free)?;
        if parent.kind == OrchestrationKind::Account {
            let token_key = parent
                .token_bucket
                .as_deref()
                .ok_or(StoreError::QuotaConflict)?;
            let spend_key = parent
                .spend_bucket
                .as_deref()
                .ok_or(StoreError::QuotaConflict)?;
            credit_pool(&tx, token_key, child.held.tokens)?;
            credit_pool(&tx, spend_key, child.held.spend_pico_usd)?;
        }
        tx.execute(
            "DELETE FROM orchestration_envelopes WHERE id = ?1",
            [&child.id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn orchestration_view(&self, id: ReservationId) -> Result<OrchestrationView, StoreError> {
        let row = load(&self.0.connection, &id.to_string())?
            .ok_or(StoreError::UnknownOrchestration(id))?;
        Ok(OrchestrationView {
            kind: row.kind,
            budget: row.free,
            held: row.held,
            recursion_free: row.recursion_free,
            recursion_cap: row.recursion_cap,
            depth: row.depth,
            members: row.members,
            limits: row.limits,
            route: row.route,
        })
    }
}

struct NewRow<'a> {
    id: &'a str,
    parent: Option<&'a str>,
    kind: OrchestrationKind,
    free: TeamBudget,
    held: TeamBudget,
    recursion_free: u64,
    recursion_cap: u64,
    depth: u64,
    members: u64,
    limits: SubteamLimits,
    admission: QuotaAdmissionClass,
    token_bucket: Option<&'a str>,
    spend_bucket: Option<&'a str>,
    route_json: Option<&'a str>,
    request_json: &'a str,
}

fn insert(db: &Connection, row: &NewRow<'_>) -> Result<(), StoreError> {
    let depth = i64::try_from(row.depth).map_err(|_| StoreError::QuotaConflict)?;
    db.execute(
        "INSERT INTO orchestration_envelopes (
            id, parent, kind, tokens_free, spend_free, attempts_free, time_ms,
            held_tokens, held_spend, held_attempts, recursion_free, recursion_cap,
            depth, members, max_depth, max_members, admission, token_bucket, spend_bucket,
            route_json, request_json
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
            ?20, ?21
        )",
        params![
            row.id,
            row.parent,
            kind_label(row.kind),
            row.free.tokens.to_string(),
            row.free.spend_pico_usd.to_string(),
            row.free.attempts.to_string(),
            row.free.time_ms.to_string(),
            row.held.tokens.to_string(),
            row.held.spend_pico_usd.to_string(),
            row.held.attempts.to_string(),
            row.recursion_free.to_string(),
            row.recursion_cap.to_string(),
            depth,
            row.members.to_string(),
            row.limits.max_depth.to_string(),
            row.limits.max_members.to_string(),
            admission_label(row.admission),
            row.token_bucket,
            row.spend_bucket,
            row.route_json,
            row.request_json,
        ],
    )?;
    Ok(())
}

fn grant_from(db: &Connection, child: &Envelope) -> Result<OrchestrationGrant, StoreError> {
    let parent_id = child.parent.clone().ok_or(StoreError::QuotaConflict)?;
    let parent = load(db, &parent_id)?.ok_or(StoreError::QuotaConflict)?;
    let root = load_root(db, &parent.id)?;
    Ok(OrchestrationGrant {
        id: parse_id(&child.id)?,
        kind: child.kind,
        depth: child.depth,
        route: child.route.clone().ok_or(StoreError::QuotaConflict)?,
        retained: child.free,
        parent_retained: parent.free,
        recursion_free: root.recursion_free,
    })
}

struct RawEnvelope {
    id: String,
    parent: Option<String>,
    kind: String,
    tokens_free: String,
    spend_free: String,
    attempts_free: String,
    time_ms: String,
    held_tokens: String,
    held_spend: String,
    held_attempts: String,
    recursion_free: String,
    recursion_cap: String,
    depth: i64,
    members: String,
    max_depth: String,
    max_members: String,
    admission: String,
    token_bucket: Option<String>,
    spend_bucket: Option<String>,
    route_json: Option<String>,
    request_json: String,
}

fn load(db: &Connection, id: &str) -> Result<Option<Envelope>, StoreError> {
    let row = db.query_row(SELECT_ROW, [id], read_raw).optional()?;
    row.map(decode_row).transpose()
}

fn read_raw(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawEnvelope> {
    Ok(RawEnvelope {
        id: row.get(0)?,
        parent: row.get(1)?,
        kind: row.get(2)?,
        tokens_free: row.get(3)?,
        spend_free: row.get(4)?,
        attempts_free: row.get(5)?,
        time_ms: row.get(6)?,
        held_tokens: row.get(7)?,
        held_spend: row.get(8)?,
        held_attempts: row.get(9)?,
        recursion_free: row.get(10)?,
        recursion_cap: row.get(11)?,
        depth: row.get(12)?,
        members: row.get(13)?,
        max_depth: row.get(14)?,
        max_members: row.get(15)?,
        admission: row.get(16)?,
        token_bucket: row.get(17)?,
        spend_bucket: row.get(18)?,
        route_json: row.get(19)?,
        request_json: row.get(20)?,
    })
}

fn decode_row(row: RawEnvelope) -> Result<Envelope, StoreError> {
    let time_ms = parse_u64(&row.time_ms)?;
    let route = row
        .route_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| StoreError::QuotaConflict)?;
    Ok(Envelope {
        id: row.id,
        parent: row.parent,
        kind: parse_kind(&row.kind)?,
        free: TeamBudget {
            tokens: parse_u64(&row.tokens_free)?,
            spend_pico_usd: parse_u64(&row.spend_free)?,
            attempts: parse_u64(&row.attempts_free)?,
            time_ms,
        },
        held: TeamBudget {
            tokens: parse_u64(&row.held_tokens)?,
            spend_pico_usd: parse_u64(&row.held_spend)?,
            attempts: parse_u64(&row.held_attempts)?,
            time_ms,
        },
        recursion_free: parse_u64(&row.recursion_free)?,
        recursion_cap: parse_u64(&row.recursion_cap)?,
        depth: u64::try_from(row.depth).map_err(|_| StoreError::QuotaConflict)?,
        members: parse_u64(&row.members)?,
        limits: SubteamLimits {
            max_depth: parse_u64(&row.max_depth)?,
            max_members: parse_u64(&row.max_members)?,
        },
        admission: parse_admission(&row.admission)?,
        token_bucket: row.token_bucket,
        spend_bucket: row.spend_bucket,
        route,
        request_json: row.request_json,
    })
}

fn load_root(db: &Connection, id: &str) -> Result<Envelope, StoreError> {
    let mut current = id.to_owned();
    for _ in 0..64 {
        let row = load(db, &current)?.ok_or(StoreError::QuotaConflict)?;
        match row.parent.clone() {
            Some(parent) => current = parent,
            None => return Ok(row),
        }
    }
    Err(StoreError::QuotaConflict)
}

fn child_count(db: &Connection, id: &str) -> Result<i64, StoreError> {
    Ok(db.query_row(
        "SELECT COUNT(*) FROM orchestration_envelopes WHERE parent = ?1",
        [id],
        |row| row.get(0),
    )?)
}

fn update_free(db: &Connection, id: &str, budget: TeamBudget) -> Result<(), StoreError> {
    db.execute(
        "UPDATE orchestration_envelopes
         SET tokens_free = ?2, spend_free = ?3, attempts_free = ?4, time_ms = ?5
         WHERE id = ?1",
        params![
            id,
            budget.tokens.to_string(),
            budget.spend_pico_usd.to_string(),
            budget.attempts.to_string(),
            budget.time_ms.to_string(),
        ],
    )?;
    Ok(())
}

fn update_recursion(db: &Connection, id: &str, recursion_free: u64) -> Result<(), StoreError> {
    db.execute(
        "UPDATE orchestration_envelopes SET recursion_free = ?2 WHERE id = ?1",
        params![id, recursion_free.to_string()],
    )?;
    Ok(())
}

fn require_unit(
    db: &Connection,
    key: &str,
    unit: &EvidenceUnit,
    field: &'static str,
) -> Result<(), StoreError> {
    let bucket = crate::quota::load(db, key)?.ok_or(StoreError::QuotaUnavailable)?;
    if bucket.unit != *unit {
        return Err(StoreError::InvalidEventField(field));
    }
    Ok(())
}

fn pool_remaining(db: &Connection, key: &str, now: UtcTimestamp) -> Result<u64, StoreError> {
    let (remaining, _) = readable_pool(db, key, now)?;
    parse_u64(&remaining)
}

fn debit_pool(
    db: &Connection,
    key: &str,
    amount: u64,
    ordinary: bool,
    now: UtcTimestamp,
) -> Result<(), StoreError> {
    let (remaining, _) = readable_pool(db, key, now)?;
    let current = parse_u64(&remaining)?;
    let updated = current
        .checked_sub(amount)
        .ok_or(StoreError::QuotaUnavailable)?;
    let updated = updated.to_string();
    crate::quota_budget::protect_ordinary(db, ordinary, key, &updated)?;
    db.execute(
        "UPDATE quota_capacity SET remaining = ?2 WHERE bucket_key = ?1",
        params![key, updated],
    )?;
    Ok(())
}

fn credit_pool(db: &Connection, key: &str, amount: u64) -> Result<(), StoreError> {
    let (remaining, initial): (String, String) = db
        .query_row(
            "SELECT remaining, initial_amount FROM quota_capacity WHERE bucket_key = ?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(StoreError::QuotaUnavailable)?;
    let updated = parse_u64(&remaining)?
        .checked_add(amount)
        .ok_or(StoreError::QuotaConflict)?;
    if updated > parse_u64(&initial)? {
        return Err(StoreError::QuotaConflict);
    }
    db.execute(
        "UPDATE quota_capacity SET remaining = ?2 WHERE bucket_key = ?1",
        params![key, updated.to_string()],
    )?;
    Ok(())
}

fn readable_pool(
    db: &Connection,
    key: &str,
    now: UtcTimestamp,
) -> Result<(String, i64), StoreError> {
    let bucket = crate::quota::load(db, key)?.ok_or(StoreError::QuotaUnavailable)?;
    let row: (String, i64) = db
        .query_row(
            "SELECT remaining, valid_until_ms FROM quota_capacity WHERE bucket_key = ?1",
            [key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or(StoreError::QuotaUnavailable)?;
    if row.1 <= now.unix_millis()
        || matches!(
            bucket.reset_status(now),
            QuotaResetStatus::BoundaryReached { .. }
        )
    {
        return Err(StoreError::QuotaUnavailable);
    }
    Ok(row)
}

fn parse_u64(value: &str) -> Result<u64, StoreError> {
    value.parse().map_err(|_| StoreError::QuotaConflict)
}

fn parse_id(value: &str) -> Result<ReservationId, StoreError> {
    value.parse().map_err(|_| StoreError::QuotaConflict)
}

fn kind_label(kind: OrchestrationKind) -> &'static str {
    match kind {
        OrchestrationKind::Account => "account",
        OrchestrationKind::Team => "team",
        OrchestrationKind::Swarm => "swarm",
    }
}

fn parse_kind(value: &str) -> Result<OrchestrationKind, StoreError> {
    match value {
        "account" => Ok(OrchestrationKind::Account),
        "team" => Ok(OrchestrationKind::Team),
        "swarm" => Ok(OrchestrationKind::Swarm),
        _ => Err(StoreError::QuotaConflict),
    }
}

fn admission_label(admission: QuotaAdmissionClass) -> &'static str {
    match admission {
        QuotaAdmissionClass::Ordinary => "ordinary",
        QuotaAdmissionClass::Privileged => "privileged",
    }
}

fn parse_admission(value: &str) -> Result<QuotaAdmissionClass, StoreError> {
    match value {
        "ordinary" => Ok(QuotaAdmissionClass::Ordinary),
        "privileged" => Ok(QuotaAdmissionClass::Privileged),
        _ => Err(StoreError::QuotaConflict),
    }
}
