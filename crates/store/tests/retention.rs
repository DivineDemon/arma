use std::{fs, os::unix::fs::PermissionsExt};

use arma_domain::{EvidenceSource, Provenance, UtcTimestamp};
use arma_store::{StateDirs, StoreError, backup_state, restore_state, verify_backup};

#[test]
fn explicit_purge_respects_holds_and_keeps_tombstones_across_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let time = UtcTimestamp::from_unix_millis;
    let provenance = Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "fixture".into(),
        observed_at: time(1),
    };
    let selected = store
        .put_artifact(&b"selected"[..], "text/plain", provenance.clone())
        .unwrap();
    let held = store
        .put_artifact(&b"held"[..], "text/plain", provenance.clone())
        .unwrap();
    store.retain_artifact_until(held.digest, time(20)).unwrap();
    store.retain_artifact_until(held.digest, time(5)).unwrap();
    let directory = temp.path().join("state/user/artifacts");
    let path = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| fs::read(path).unwrap() == b"selected")
        .unwrap();

    assert!(matches!(
        store.purge_artifacts(&[selected.digest, held.digest], time(10), "policy authorization"),
        Err(StoreError::ArtifactOnHold(digest)) if digest == held.digest
    ));
    assert!(store.artifact_tombstone(selected.digest).unwrap().is_none());
    assert!(path.exists());
    assert!(matches!(
        store.purge_artifacts(&[selected.digest], time(10), " "),
        Err(StoreError::InvalidPurgeRequest)
    ));
    store
        .purge_artifacts(&[selected.digest], time(10), "policy authorization")
        .unwrap();
    assert!(!path.exists());
    assert_eq!(store.read_artifact(&held).unwrap(), b"held");

    // Simulate interruption after the tombstone commit but before unlink.
    fs::write(&path, b"selected").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    drop(store);
    let mut store = dirs.open_user().unwrap();
    assert!(matches!(
        store.read_artifact(&selected),
        Err(StoreError::ArtifactPurged(_))
    ));
    assert!(matches!(
        store.artifact_metadata(selected.digest),
        Err(StoreError::ArtifactPurged(_))
    ));
    assert!(matches!(
        store.put_artifact(&b"selected"[..], "text/plain", provenance),
        Err(StoreError::ArtifactPurged(_))
    ));

    let backup = temp.path().join("backup");
    backup_state(&temp.path().join("state/user"), &backup).unwrap();
    verify_backup(&backup).unwrap();
    assert_eq!(fs::read_dir(backup.join("artifacts")).unwrap().count(), 1);
    let restore_root = temp.path().join("restored");
    fs::DirBuilder::new().create(&restore_root).unwrap();
    fs::set_permissions(&restore_root, fs::Permissions::from_mode(0o700)).unwrap();
    restore_state(&backup, &restore_root.join("user")).unwrap();
    let restored = StateDirs::with_root(restore_root)
        .unwrap()
        .open_user()
        .unwrap();
    assert!(matches!(
        restored.read_artifact(&selected),
        Err(StoreError::ArtifactPurged(_))
    ));
    assert_eq!(restored.read_artifact(&held).unwrap(), b"held");

    store
        .purge_artifacts(&[selected.digest], time(11), "retry")
        .unwrap();
    assert!(!path.exists());
    let tombstone = store.artifact_tombstone(selected.digest).unwrap().unwrap();
    assert_eq!(tombstone.purged_at, time(10));
    assert_eq!(tombstone.reason, "policy authorization");
    assert_eq!(
        restored.artifact_tombstone(selected.digest).unwrap(),
        Some(tombstone)
    );
    // Passing the hold boundary alone leaves the bytes intact.
    assert_eq!(store.read_artifact(&held).unwrap(), b"held");
    store
        .purge_artifacts(&[held.digest], time(20), "hold elapsed")
        .unwrap();
    assert!(matches!(
        store.read_artifact(&held),
        Err(StoreError::ArtifactPurged(_))
    ));
}
