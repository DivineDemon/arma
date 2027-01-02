use std::{fs, os::unix::fs::DirBuilderExt, path::Path, process::Command};

use arma_domain::{
    CorrelationId, EventId, EventPayload, EventSequence, EventStreamId, EvidenceSource,
    IdempotencyKey, Project, ProjectId, Provenance, RunEvent, SchemaVersion, UtcTimestamp,
};
use arma_store::StateDirs;

/// Exact schema objects created by immutable migrations `0001.sql`..`0007.sql`.
const SCHEMA_V7_OBJECTS: &[(&str, &str)] = &[
    // 0001
    ("table", "schema_migrations"),
    // 0002
    ("table", "journal_events"),
    ("index", "journal_events_correlation"),
    ("trigger", "journal_events_append_only"),
    ("trigger", "journal_events_no_update"),
    ("trigger", "journal_events_no_delete"),
    // 0003
    ("table", "projects"),
    ("table", "root_tasks"),
    ("table", "work_units"),
    ("table", "sessions"),
    ("table", "attempts"),
    // 0004
    ("table", "provider_accounts"),
    ("table", "models"),
    ("table", "usage_observations"),
    ("index", "usage_by_account"),
    ("table", "quota_observations"),
    ("index", "quota_by_account"),
    ("table", "reservations"),
    ("index", "reservations_by_account"),
    ("table", "catalog_snapshots"),
    ("index", "catalogs_by_account"),
    // 0005
    ("table", "decisions"),
    ("index", "decisions_by_task"),
    ("table", "acceptance_criteria"),
    ("table", "verification_results"),
    ("index", "verifications_by_criterion"),
    ("view", "criterion_verification_artifacts"),
    ("table", "task_outcomes"),
    ("index", "outcomes_by_task"),
    ("table", "skills"),
    ("table", "project_memory"),
    ("table", "policy_versions"),
    ("table", "active_policies"),
    // 0006
    ("table", "artifact_metadata"),
    // 0007
    ("table", "event_outbox"),
    ("trigger", "enqueue_journal_event"),
    ("table", "outbox_consumers"),
    ("table", "attempt_leases"),
];

/// Additional schema objects created by immutable migrations `0008.sql`..`0010.sql`.
const SCHEMA_V8_TO_V10_OBJECTS: &[(&str, &str)] = &[
    // 0008
    ("table", "task_checkpoints"),
    // 0009
    ("table", "artifact_retention"),
    ("table", "artifact_tombstones"),
    ("trigger", "artifact_tombstones_no_update"),
    ("trigger", "artifact_tombstones_no_delete"),
    ("trigger", "artifact_tombstones_no_replace"),
    // 0010
    ("table", "provider_turns"),
    ("index", "one_unsettled_turn_per_work_unit"),
];

fn latest_schema_version(store: &arma_store::Store) -> i64 {
    let version: i64 = store
        .connection()
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert!(
        version >= 31,
        "expected schema version >= 31, got {version}"
    );
    version
}

/// Dynamically drop every SQLite schema object not present in `keep_objects`,
/// rewind `schema_migrations`, and set `PRAGMA user_version = target_version`.
/// Future migrations (e.g., `0032.sql`+) are dropped automatically without
/// updating hardcoded table lists.
fn rewind_schema_to(store: &arma_store::Store, target_version: i64, keep_objects: &[(&str, &str)]) {
    let conn = store.connection();
    conn.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    let objects: Vec<(String, String)> = {
        let mut stmt = conn
            .prepare("SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'")
            .unwrap();
        stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };

    let mut to_drop: Vec<(u8, String, String)> = objects
        .into_iter()
        .filter(|(kind, name)| {
            !keep_objects
                .iter()
                .any(|(keep_kind, keep_name)| *keep_kind == kind && *keep_name == name)
        })
        .map(|(kind, name)| {
            let order = match kind.as_str() {
                "trigger" => 0,
                "view" => 1,
                "index" => 2,
                "table" => 3,
                _ => 4,
            };
            (order, kind, name)
        })
        .collect();
    to_drop.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.2.cmp(&b.2)));

    let mut sql = String::new();
    for (_, kind, name) in to_drop {
        let keyword = match kind.as_str() {
            "trigger" => "TRIGGER",
            "view" => "VIEW",
            "index" => "INDEX",
            "table" => "TABLE",
            other => panic!("unexpected sqlite_schema type: {other}"),
        };
        let escaped = name.replace('"', "\"\"");
        sql.push_str(&format!("DROP {keyword} IF EXISTS \"{escaped}\";\n"));
    }
    conn.execute_batch(&sql).unwrap();
    conn.execute(
        "DELETE FROM schema_migrations WHERE version > ?1",
        [target_version],
    )
    .unwrap();
    conn.pragma_update(None, "user_version", target_version)
        .unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
}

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
    let latest = latest_schema_version(&store);
    let source = root.join("user");
    let db = source.join("state.sqlite3");
    rewind_schema_to(&store, 7, SCHEMA_V7_OBJECTS);
    drop(store);
    let before = fs::read(&db).unwrap();
    let dry_run = succeed("migrate", &[Path::new("--dry-run"), &source]);
    assert!(
        dry_run.contains(&format!("schema 7 to {latest}")),
        "unexpected dry-run output: {dry_run}"
    );
    assert_eq!(fs::read(&db).unwrap(), before);

    let future_version = latest + 68;
    let store = dirs.open_user().unwrap();
    store
        .connection()
        .execute_batch(&format!("PRAGMA user_version = {future_version}"))
        .unwrap();
    drop(store);
    let before = fs::read(&db).unwrap();
    let result = run("migrate", &[Path::new("--dry-run"), &source]);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains(&format!(
        "unsupported state schema version {future_version}"
    )));
    assert_eq!(fs::read(&db).unwrap(), before);
    assert!(
        !run("backup", &[&source, &temp.path().join("rejected")])
            .status
            .success()
    );
}

#[test]
fn rewind_schema_drops_unknown_future_migration_objects() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("source");
    let dirs = StateDirs::with_root(&root).unwrap();
    let store = dirs.open_user().unwrap();
    let latest = latest_schema_version(&store);
    // Simulate future Migration 0032+ table, index, view, and trigger.
    store
        .connection()
        .execute_batch(
            "CREATE TABLE simulated_future_0032 (id INTEGER PRIMARY KEY, payload TEXT);
             CREATE INDEX simulated_future_0032_idx ON simulated_future_0032 (payload);
             CREATE VIEW simulated_future_0032_view AS SELECT id FROM simulated_future_0032;
             CREATE TRIGGER simulated_future_0032_trg
               AFTER INSERT ON simulated_future_0032
               BEGIN SELECT 1; END;",
        )
        .unwrap();
    rewind_schema_to(&store, 7, SCHEMA_V7_OBJECTS);
    let remaining_future: i64 = store
        .connection()
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'simulated_future_0032%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(remaining_future, 0);
    drop(store);

    let dry_run = succeed("migrate", &[Path::new("--dry-run"), &root.join("user")]);
    assert!(
        dry_run.contains(&format!("schema 7 to {latest}")),
        "unexpected dry-run output: {dry_run}"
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
    let latest = latest_schema_version(&store);
    let mut keep_v10 = Vec::with_capacity(SCHEMA_V7_OBJECTS.len() + SCHEMA_V8_TO_V10_OBJECTS.len());
    keep_v10.extend_from_slice(SCHEMA_V7_OBJECTS);
    keep_v10.extend_from_slice(SCHEMA_V8_TO_V10_OBJECTS);
    rewind_schema_to(&store, 10, &keep_v10);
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
    let version = latest_schema_version(&restored);
    assert_eq!(version, latest);
}
