use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::Path,
};

use arma_domain::{Config, ProjectId};
use arma_store::{StateDirs, StoreError};
use rusqlite::{Connection, ErrorCode};

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn initializes_isolated_private_state_and_reopens_the_migrated_database() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let dirs = StateDirs::from_config(&Config {
        state_dir: Some(root.clone()),
        ..Config::default()
    })
    .unwrap();
    assert!(!root.exists());

    let project = ProjectId::generate();
    let project_dir = root.join("projects").join(project.to_string());
    let other_project = ProjectId::generate();
    let store = dirs.open_project(project).unwrap();
    let connection = store.connection();
    let journal: String = connection
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    assert_eq!(journal, "wal");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 10);
    let migration: (i64, String, String) = connection
        .query_row(
            "SELECT version, name, applied_at FROM schema_migrations WHERE version = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(
        (migration.0, migration.1.as_str()),
        (1, "migration_history")
    );
    assert!(!migration.2.is_empty());

    connection
        .execute_batch(
            "CREATE TABLE parent (id INTEGER PRIMARY KEY);
             CREATE TABLE child (parent_id INTEGER REFERENCES parent(id));
             INSERT INTO parent VALUES (1);",
        )
        .unwrap();
    for path in [&root, &root.join("projects"), &project_dir] {
        assert_eq!(mode(path), 0o700);
    }
    for name in ["state.sqlite3", "state.sqlite3-wal", "state.sqlite3-shm"] {
        assert_eq!(mode(&project_dir.join(name)), 0o600);
    }

    let user = dirs.open_user().unwrap();
    let other = dirs.open_project(other_project).unwrap();
    for scope in [&user, &other] {
        let tables: i64 = scope
            .connection()
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name = 'parent'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
    }
    assert_eq!(mode(&root.join("user")), 0o700);
    assert_eq!(mode(&root.join("user/state.sqlite3")), 0o600);

    drop(store);
    let reopened = dirs.open_project(project).unwrap();
    let connection = reopened.connection();
    let history: (i64, String) = connection
        .query_row(
            "SELECT count(*), max(CASE WHEN version = 1 THEN applied_at END)
             FROM schema_migrations",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(history, (10, migration.2));
    let parent: i64 = connection
        .query_row("SELECT id FROM parent", [], |r| r.get(0))
        .unwrap();
    assert_eq!(parent, 1);
    let error = connection
        .execute("INSERT INTO child VALUES (2)", [])
        .unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(ErrorCode::ConstraintViolation)
    );
    assert_eq!(
        error.sqlite_error().unwrap().extended_code,
        rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
    );
}

#[test]
fn rejects_future_versions_and_inconsistent_migration_history() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("state");
    let dirs = StateDirs::with_root(&root).unwrap();
    drop(dirs.open_user().unwrap());
    let path = root.join("user/state.sqlite3");
    let connection = Connection::open(path).unwrap();
    connection.pragma_update(None, "user_version", 11).unwrap();
    assert!(matches!(
        dirs.open_user(),
        Err(StoreError::UnsupportedVersion(11))
    ));
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 11);

    connection.pragma_update(None, "user_version", 10).unwrap();
    connection
        .execute("DELETE FROM schema_migrations", [])
        .unwrap();
    assert!(matches!(
        dirs.open_user(),
        Err(StoreError::MigrationHistory(10))
    ));
}

#[test]
fn rejects_shared_directories_and_linked_database_files() {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let dirs = StateDirs::with_root(temp.path()).unwrap();
    let user = temp.path().join("user");
    fs::create_dir(&user).unwrap();
    fs::set_permissions(&user, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(dirs.open_user(), Err(StoreError::UnsafePath(path)) if path == user));
    fs::set_permissions(&user, fs::Permissions::from_mode(0o700)).unwrap();
    let path = fs::canonicalize(user).unwrap().join("state.sqlite3");
    let target = temp.path().join("target");
    fs::write(&target, "untouched").unwrap();
    symlink(&target, &path).unwrap();
    assert!(matches!(dirs.open_user(), Err(StoreError::UnsafePath(rejected)) if rejected == path));
    assert_eq!(fs::read_to_string(target).unwrap(), "untouched");

    let linked_root = temp.path().join("linked-root");
    symlink(temp.path(), &linked_root).unwrap();
    let dirs = StateDirs::with_root(linked_root.join(".")).unwrap();
    assert!(matches!(dirs.open_user(), Err(StoreError::UnsafePath(path)) if path == linked_root));
}
