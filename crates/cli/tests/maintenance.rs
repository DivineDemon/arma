use std::{fs, os::unix::fs::DirBuilderExt, path::Path, process::Command};

use arma_domain::{
    CorrelationId, EventId, EventPayload, EventSequence, EventStreamId, EvidenceSource,
    IdempotencyKey, Project, ProjectId, Provenance, RunEvent, SchemaVersion, UtcTimestamp,
};
use arma_store::StateDirs;

#[test]
fn backs_up_live_wal_state_and_restores_verified_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("source");
    let source = root.join("user");
    let backup = temp.path().join("backup");
    let destination = temp.path().join("restored/user");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(destination.parent().unwrap())
        .unwrap();
    let mut store = StateDirs::with_root(&root).unwrap().open_user().unwrap();
    let at = UtcTimestamp::from_unix_millis(1);
    let project = ProjectId::generate();
    let event = RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::Project(project),
        sequence: EventSequence::FIRST,
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload: EventPayload::ProjectRecorded(Project {
            id: project,
            name: "backup fixture".into(),
            created_at: at,
        }),
    };
    store.append_event(&event).unwrap();
    let artifact = store
        .put_artifact(
            &b"retained"[..],
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "fixture".into(),
                observed_at: at,
            },
        )
        .unwrap();
    assert!(source.join("state.sqlite3-wal").exists());

    succeed("backup", &[&source, &backup]);
    succeed("verify", &[&backup]);
    assert!(!run("backup", &[&source, &backup]).status.success());
    succeed("restore", &[&backup, &destination]);
    assert!(!run("restore", &[&backup, &destination]).status.success());
    let restored = StateDirs::with_root(destination.parent().unwrap())
        .unwrap()
        .open_user()
        .unwrap();
    assert_eq!(restored.replay_events().unwrap(), [event]);
    let name: String = restored
        .connection()
        .query_row("SELECT name FROM projects", [], |row| row.get(0))
        .unwrap();
    assert_eq!(name, "backup fixture");
    assert_eq!(restored.read_artifact(&artifact).unwrap(), b"retained");
    assert_eq!(
        restored.artifact_metadata(artifact.digest).unwrap(),
        [artifact]
    );

    let object = fs::read_dir(backup.join("artifacts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = fs::read(&object).unwrap();
    fs::write(&object, b"tampered").unwrap();
    let rejected = temp.path().join("rejected");
    assert!(!run("verify", &[&backup]).status.success());
    assert!(!run("restore", &[&backup, &rejected]).status.success());
    assert!(!rejected.exists());
    fs::write(object, bytes).unwrap();
    let db = backup.join("state.sqlite3");
    let mut bytes = fs::read(&db).unwrap();
    bytes[0] ^= 1;
    fs::write(db, bytes).unwrap();
    assert!(!run("verify", &[&backup]).status.success());
}

#[test]
fn migration_dry_run_leaves_supported_and_incompatible_sources_unchanged() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("source");
    let dirs = StateDirs::with_root(&root).unwrap();
    let store = dirs.open_user().unwrap();
    let source = root.join("user");
    let db = source.join("state.sqlite3");
    store
        .connection()
        .execute_batch(
            "DROP TABLE convene_later_audits; DROP TABLE architecture_decisions; DROP TABLE team_runs; DROP TABLE orchestration_envelopes; DROP TABLE team_attempts; DROP TABLE IF EXISTS acceptance_invalidations; DROP TABLE IF EXISTS acceptance_revisions; DROP TABLE IF EXISTS schedule_flights; DROP TABLE IF EXISTS dispatch_reservations; DROP TABLE IF EXISTS schedule_nodes; DROP TABLE IF EXISTS schedule_pools; DROP TABLE IF EXISTS task_plans; DROP TABLE search_retrieval_metadata; DROP TABLE memory_revisions; DROP TABLE search_documents; DROP TABLE search_collections; DROP TABLE quota_premium_reserves; DROP TABLE quota_rate_schedules; DROP TABLE quota_rate_policies; DROP TABLE quota_throttles; DROP TABLE quota_provider_revisions; DROP TABLE quota_settlements; DROP TABLE quota_holds; DROP TABLE quota_budget_limits; DROP TABLE quota_budgets; DROP TABLE quota_capacity; DROP TABLE quota_buckets; DROP INDEX reservation_journal_by_id; DROP TABLE provider_smoke_claims; DROP TABLE provider_turns; DROP TABLE artifact_retention; DROP TABLE artifact_tombstones; DROP TABLE task_checkpoints;
         DELETE FROM schema_migrations WHERE version >= 8;
         PRAGMA user_version = 7;",
        )
        .unwrap();
    drop(store);
    let before = fs::read(&db).unwrap();
    let dry_run = succeed("migrate", &[Path::new("--dry-run"), &source]);
    assert!(dry_run.contains("schema 7 to 31"));
    assert_eq!(fs::read(&db).unwrap(), before);

    let store = dirs.open_user().unwrap();
    store
        .connection()
        .execute_batch("PRAGMA user_version = 99")
        .unwrap();
    drop(store);
    let before = fs::read(&db).unwrap();
    let result = run("migrate", &[Path::new("--dry-run"), &source]);
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("unsupported state schema version 99")
    );
    assert_eq!(fs::read(&db).unwrap(), before);
    assert!(
        !run("backup", &[&source, &temp.path().join("rejected")])
            .status
            .success()
    );
}

fn run(command: &str, arguments: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_arma"))
        .arg(command)
        .args(arguments)
        .output()
        .unwrap()
}

fn succeed(command: &str, arguments: &[&Path]) -> String {
    let output = run(command, arguments);
    assert!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn verifies_and_restores_backups_from_before_smoke_claims() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("source");
    let restored_root = temp.path().join("restored");
    let backup = temp.path().join("backup");
    let dirs = StateDirs::with_root(&root).unwrap();
    let store = dirs.open_user().unwrap();
    store
        .connection()
        .execute_batch(
            "DROP TABLE convene_later_audits; DROP TABLE architecture_decisions; DROP TABLE team_runs; DROP TABLE orchestration_envelopes; DROP TABLE team_attempts; DROP TABLE IF EXISTS acceptance_invalidations; DROP TABLE IF EXISTS acceptance_revisions; DROP TABLE IF EXISTS schedule_flights; DROP TABLE IF EXISTS dispatch_reservations; DROP TABLE IF EXISTS schedule_nodes; DROP TABLE IF EXISTS schedule_pools; DROP TABLE IF EXISTS task_plans; DROP TABLE search_retrieval_metadata; DROP TABLE memory_revisions; DROP TABLE search_documents; DROP TABLE search_collections; DROP TABLE quota_premium_reserves; DROP TABLE quota_rate_schedules; DROP TABLE quota_rate_policies; DROP TABLE quota_throttles; DROP TABLE quota_provider_revisions; DROP TABLE quota_settlements; DROP TABLE quota_holds; DROP TABLE quota_budget_limits; DROP TABLE quota_budgets; DROP TABLE quota_capacity; DROP TABLE quota_buckets; DROP INDEX reservation_journal_by_id; DROP TABLE provider_smoke_claims;
         DELETE FROM schema_migrations WHERE version >= 11;
         PRAGMA user_version = 10;",
        )
        .unwrap();
    drop(store);

    succeed("backup", &[&root.join("user"), &backup]);
    succeed("verify", &[&backup]);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&restored_root)
        .unwrap();
    succeed("restore", &[&backup, &restored_root.join("user")]);
    let restored = StateDirs::with_root(restored_root)
        .unwrap()
        .open_user()
        .unwrap();
    let version: i64 = restored
        .connection()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 31);
}
