use rusqlite::{Connection, Transaction};

use crate::{StoreError, locking::begin_write};

// Migration versions are one-based. Append new migrations and keep prior entries intact.
const MIGRATIONS: &[(&str, &str)] = &[
    ("migration_history", include_str!("migrations/0001.sql")),
    ("event_journal", include_str!("migrations/0002.sql")),
    ("task_projections", include_str!("migrations/0003.sql")),
    ("account_projections", include_str!("migrations/0004.sql")),
    ("audit_projections", include_str!("migrations/0005.sql")),
    ("artifact_metadata", include_str!("migrations/0006.sql")),
    ("outbox_and_leases", include_str!("migrations/0007.sql")),
    ("task_checkpoints", include_str!("migrations/0008.sql")),
    ("artifact_retention", include_str!("migrations/0009.sql")),
    ("provider_turns", include_str!("migrations/0010.sql")),
    ("provider_smoke_claims", include_str!("migrations/0011.sql")),
    (
        "reservation_journal_index",
        include_str!("migrations/0012.sql"),
    ),
    ("quota_buckets", include_str!("migrations/0013.sql")),
    ("quota_admission", include_str!("migrations/0014.sql")),
    ("quota_settlements", include_str!("migrations/0015.sql")),
    (
        "quota_provider_revisions",
        include_str!("migrations/0016.sql"),
    ),
    ("quota_inference", include_str!("migrations/0017.sql")),
    ("quota_rate_limits", include_str!("migrations/0018.sql")),
    (
        "quota_premium_reserves",
        include_str!("migrations/0019.sql"),
    ),
    ("search_index", include_str!("migrations/0020.sql")),
    ("structured_memory", include_str!("migrations/0021.sql")),
    ("context_retrieval", include_str!("migrations/0022.sql")),
    ("task_plans", include_str!("migrations/0023.sql")),
    ("schedule_dispatch", include_str!("migrations/0024.sql")),
    ("schedule_recovery", include_str!("migrations/0025.sql")),
    ("acceptance_revisions", include_str!("migrations/0026.sql")),
    ("team_assignments", include_str!("migrations/0027.sql")),
    (
        "orchestration_envelopes",
        include_str!("migrations/0028.sql"),
    ),
    ("team_runs", include_str!("migrations/0029.sql")),
    (
        "architecture_decisions",
        include_str!("migrations/0030.sql"),
    ),
    ("convene_later_audits", include_str!("migrations/0031.sql")),
];

pub(crate) fn apply(connection: &mut Connection) -> Result<(), StoreError> {
    // Already migrated databases can open without joining the writer queue.
    // Use a single snapshot for the version and history checks, then release
    // it before acquiring a write transaction for an upgrade.
    let snapshot = connection.transaction()?;
    let applied = schema_version(&snapshot)?;
    if applied == MIGRATIONS.len() {
        validate_history(&snapshot, applied)?;
        snapshot.commit()?;
        return Ok(());
    }
    snapshot.commit()?;

    let transaction = begin_write(connection)?;
    let applied = schema_version(&transaction)?;
    validate_history(&transaction, applied)?;
    for (index, (name, sql)) in MIGRATIONS.iter().enumerate().skip(applied) {
        let next_version = (index + 1) as i64;
        transaction.execute_batch(sql)?;
        match next_version {
            3 => crate::projections::replay(&transaction, crate::projections::apply)?,
            4 => crate::projections::replay(&transaction, crate::account_projections::apply)?,
            5 => crate::projections::replay(&transaction, crate::audit_projections::apply)?,
            _ => {}
        }
        transaction.execute(
            "INSERT INTO schema_migrations (version, name) VALUES (?1, ?2)",
            (next_version, name),
        )?;
        transaction.pragma_update(None, "user_version", next_version)?;
    }
    transaction.commit()?;
    Ok(())
}

fn schema_version(transaction: &Transaction<'_>) -> Result<usize, StoreError> {
    let version: i64 = transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
    usize::try_from(version)
        .ok()
        .filter(|version| *version <= MIGRATIONS.len())
        .ok_or(StoreError::UnsupportedVersion(version))
}

/// Backups use the artifact layout introduced by migration 9.
pub(crate) fn check_backup(snapshot: &Transaction<'_>) -> Result<(), StoreError> {
    let version = schema_version(snapshot)?;
    if version < 9 {
        return Err(StoreError::UnsupportedVersion(version as i64));
    }
    validate_history(snapshot, version)
}

fn validate_history(transaction: &Transaction<'_>, applied: usize) -> Result<(), StoreError> {
    let version = applied as i64;
    if applied == 0 {
        let objects: i64 =
            transaction.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))?;
        if objects != 0 {
            return Err(StoreError::MigrationHistory(version));
        }
    } else {
        let mut statement =
            transaction.prepare("SELECT version, name FROM schema_migrations ORDER BY version")?;
        let mut rows = statement.query([])?;
        for (index, (name, _)) in MIGRATIONS[..applied].iter().enumerate() {
            let Some(row) = rows.next()? else {
                return Err(StoreError::MigrationHistory(version));
            };
            if row.get::<_, i64>(0)? != (index + 1) as i64 || row.get::<_, String>(1)? != *name {
                return Err(StoreError::MigrationHistory(version));
            }
        }
        if rows.next()?.is_some() {
            return Err(StoreError::MigrationHistory(version));
        }
    }

    Ok(())
}
