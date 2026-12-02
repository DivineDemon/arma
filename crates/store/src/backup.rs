use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};

use arma_domain::{ArtifactRef, Sha256Digest};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use rustix::fs::{CWD, RenameFlags, renameat_with};

use crate::{
    StoreError,
    artifacts::{copy_with_digest, digest_hex, object_path, sync_directory},
    locking::configure_busy,
    migrations,
    state::{check_private_dir, check_private_file, create_private_dir, io_error},
};

const DATABASE: &str = "state.sqlite3";
const SEAL: &str = "state.sha256";
const SIDECARS: &[&str] = &[
    "state.sqlite3-wal",
    "state.sqlite3-shm",
    "state.sqlite3-journal",
];

/// Back up one existing state directory to a new directory.
pub fn backup_state(source: &Path, destination: &Path) -> Result<(), StoreError> {
    publish(destination, |stage| {
        let mut source_db = open_source(source)?;
        let snapshot = source_db.transaction()?;
        migrations::check_current(&snapshot)?;
        let db = stage.join(DATABASE);
        save_database(&snapshot, &db)?;
        check_database(&snapshot, source)?;
        transfer_artifacts(&snapshot, source, Some(stage))?;
        snapshot.commit()?;
        let digest = hash_file(&db)?;
        let path = stage.join(SEAL);
        let mut seal = new_file(&path)?;
        writeln!(seal, "{}", digest_hex(digest)).map_err(|error| io_error(&path, error))?;
        seal.sync_all().map_err(|error| io_error(&path, error))
    })
}

/// Verify a backup's database checksum, SQLite structure, and artifact objects.
pub fn verify_backup(source: &Path) -> Result<(), StoreError> {
    verify_bundle(source, None)
}

/// Restore a verified backup into a new state directory.
pub fn restore_state(source: &Path, destination: &Path) -> Result<(), StoreError> {
    publish(destination, |stage| verify_bundle(source, Some(stage)))
}

/// Run the real migrations against a disposable SQLite copy of existing state.
pub fn dry_run_migrations(source: &Path) -> Result<(i64, i64), StoreError> {
    let mut source_db = open_source(source)?;
    let snapshot = source_db.transaction()?;
    let from = snapshot.pragma_query_value(None, "user_version", |row| row.get(0))?;
    let stage = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .map_err(|error| io_error(source, error))?;
    let path = stage.path().join(DATABASE);
    save_database(&snapshot, &path)?;
    snapshot.commit()?;
    let mut copy = Connection::open(&path)?;
    copy.pragma_update(None, "trusted_schema", false)?;
    copy.pragma_update(None, "foreign_keys", true)?;
    migrations::apply(&mut copy)?;
    check_database(&copy, &path)?;
    let to = copy.pragma_query_value(None, "user_version", |row| row.get(0))?;
    Ok((from, to))
}

fn verify_bundle(source: &Path, stage: Option<&Path>) -> Result<(), StoreError> {
    check_private_dir(source)?;
    for name in SIDECARS {
        let path = source.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&path, error)),
            Ok(_) => return Err(StoreError::BackupIntegrity(path)),
        }
    }
    let seal_path = source.join(SEAL);
    check_private_file(&seal_path, false)?;
    let mut expected = Vec::new();
    File::open(&seal_path)
        .and_then(|file| file.take(66).read_to_end(&mut expected))
        .map_err(|error| io_error(&seal_path, error))?;

    let db = source.join(DATABASE);
    let actual = if let Some(stage) = stage {
        copy_file(&db, &stage.join(DATABASE))?.0
    } else {
        hash_file(&db)?
    };
    if expected != format!("{}\n", digest_hex(actual)).as_bytes() {
        return Err(StoreError::BackupIntegrity(db));
    }
    let mut connection = open_source(stage.unwrap_or(source))?;
    let snapshot = connection.transaction()?;
    migrations::check_current(&snapshot)?;
    check_database(&snapshot, source)?;
    transfer_artifacts(&snapshot, source, stage)?;
    snapshot.commit()?;
    Ok(())
}

fn open_source(source: &Path) -> Result<Connection, StoreError> {
    check_private_dir(source)?;
    let source = source
        .canonicalize()
        .map_err(|error| io_error(source, error))?;
    for name in SIDECARS {
        check_private_file(&source.join(name), true)?;
    }
    let path = source.join(DATABASE);
    check_private_file(&path, false)?;
    let mut connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    configure_busy(&mut connection)?;
    // Stored schemas may contain application-owned triggers and views.
    connection.pragma_update(None, "trusted_schema", false)?;
    Ok(connection)
}

fn save_database(source: &Connection, path: &Path) -> Result<(), StoreError> {
    let file = new_file(path)?;
    let mut copy = Connection::open(path)?;
    if !matches!(Backup::new(source, &mut copy)?.step(-1)?, StepResult::Done) {
        return Err(StoreError::BackupBusy);
    }
    let mode: String =
        copy.pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))?;
    if mode != "delete" {
        return Err(StoreError::BackupIntegrity(path.into()));
    }
    drop(copy);
    file.sync_all().map_err(|error| io_error(path, error))
}

fn check_database(db: &Connection, path: &Path) -> Result<(), StoreError> {
    let integrity: String = db.pragma_query_value(None, "integrity_check", |row| row.get(0))?;
    let mut check = db.prepare("PRAGMA foreign_key_check")?;
    if integrity != "ok" || check.exists([])? {
        return Err(StoreError::BackupIntegrity(path.into()));
    }
    // SQLite constraints accept any valid JSON. Confirm that the journal
    // can actually be decoded before publishing a snapshot or restore.
    let mut journal = db.prepare("SELECT * FROM journal_events ORDER BY journal_position")?;
    let mut rows = journal.query([])?;
    while let Some(row) = rows.next()? {
        crate::journal::read_event(row)?;
    }
    Ok(())
}

fn transfer_artifacts(
    db: &Connection,
    source: &Path,
    stage: Option<&Path>,
) -> Result<(), StoreError> {
    let mut query = db.prepare("SELECT DISTINCT digest, byte_length FROM artifact_metadata")?;
    let mut objects = query
        .query_map([], |row| {
            Ok((row.get::<_, [u8; 32]>(0)?, u64::from_be_bytes(row.get(1)?)))
        })?
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut query = db.prepare("SELECT artifacts_json FROM task_checkpoints")?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let refs: Vec<ArtifactRef> =
            serde_json::from_str(&row.get::<_, String>(0)?).map_err(StoreError::CheckpointJson)?;
        objects.extend(
            refs.into_iter()
                .map(|artifact| (artifact.digest.0, artifact.byte_length)),
        );
    }
    let mut tombstones = db.prepare("SELECT digest FROM artifact_tombstones")?;
    let purged = tombstones
        .query_map([], |row| row.get::<_, [u8; 32]>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    objects.retain(|(digest, _)| !purged.contains(digest));
    if objects.is_empty() {
        return Ok(());
    }
    let source = source.join("artifacts");
    check_private_dir(&source)?;
    let destination = stage.map(|stage| stage.join("artifacts"));
    if let Some(directory) = &destination {
        create_private_dir(directory)?;
    }
    for (digest, length) in objects {
        let digest = Sha256Digest(digest);
        let path = object_path(&source, digest);
        let actual = if let Some(directory) = &destination {
            copy_file(&path, &object_path(directory, digest))?
        } else {
            transfer_file(&path, &mut io::sink())?
        };
        if actual != (digest, length) {
            return Err(StoreError::ArtifactIntegrity(path));
        }
    }
    if let Some(directory) = &destination {
        sync_directory(directory)?;
    }
    Ok(())
}

fn transfer_file(path: &Path, output: &mut impl Write) -> Result<(Sha256Digest, u64), StoreError> {
    check_private_file(path, false)?;
    let mut file = File::open(path).map_err(|error| io_error(path, error))?;
    copy_with_digest(&mut file, output).map_err(|error| io_error(path, error))
}

fn copy_file(source: &Path, destination: &Path) -> Result<(Sha256Digest, u64), StoreError> {
    let mut file = new_file(destination)?;
    let result = transfer_file(source, &mut file)?;
    file.sync_all()
        .map_err(|error| io_error(destination, error))?;
    Ok(result)
}

fn hash_file(path: &Path) -> Result<Sha256Digest, StoreError> {
    Ok(transfer_file(path, &mut io::sink())?.0)
}

fn new_file(path: &Path) -> Result<File, StoreError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| io_error(path, error))
}

fn publish(
    destination: &Path,
    populate: impl FnOnce(&Path) -> Result<(), StoreError>,
) -> Result<(), StoreError> {
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::Builder::new()
        .prefix(".arma-backup-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|error| io_error(parent, error))?;
    populate(stage.path())?;
    sync_directory(stage.path())?;
    renameat_with(CWD, stage.path(), CWD, destination, RenameFlags::NOREPLACE)
        .map_err(|error| io_error(destination, error.into()))?;
    sync_directory(parent)
}
