use std::{
    fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{self, Command},
    sync::Barrier,
    thread,
};

use arma_domain::{ArtifactRef, EvidenceSource, ProjectId, Provenance, Sha256Digest, UtcTimestamp};
use arma_store::{StateDirs, StoreError};
use sha2::{Digest, Sha256};

const BYTES: &[u8] = b"abc";
const OBJECT_NAME: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn provenance(observed_at: i64) -> Provenance {
    Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "verification fixture".into(),
        observed_at: UtcTimestamp::from_unix_millis(observed_at),
    }
}

fn artifact_ref() -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest(Sha256::digest(BYTES).into()),
        byte_length: BYTES.len() as u64,
        media_type: "text/plain".into(),
        provenance: provenance(1),
    }
}

fn object_directory(root: &Path) -> PathBuf {
    root.join("user/artifacts")
}

fn state_root(temp: &tempfile::TempDir) -> PathBuf {
    temp.path().canonicalize().unwrap().join("state")
}

#[test]
fn deduplicates_bytes_and_persists_distinct_metadata_in_one_scope() {
    let temp = tempfile::tempdir().unwrap();
    let root = state_root(&temp);
    let dirs = StateDirs::with_root(&root).unwrap();
    let mut store = dirs.open_user().unwrap();
    let first = store
        .put_artifact(BYTES, "text/plain", provenance(1))
        .unwrap();
    assert_eq!(first, artifact_ref());
    let object_dir = object_directory(&root);
    let path = object_dir.join(OBJECT_NAME);
    let original = fs::metadata(&path).unwrap();
    assert_eq!(original.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(&object_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let second = store
        .put_artifact(BYTES, "application/octet-stream", provenance(2))
        .unwrap();
    assert_eq!(second.digest, first.digest);
    assert_eq!(
        store
            .put_artifact(BYTES, "text/plain", provenance(1))
            .unwrap(),
        first
    );
    assert_eq!(fs::metadata(&path).unwrap().ino(), original.ino());
    assert_eq!(fs::read_dir(&object_dir).unwrap().count(), 1);
    drop(store);

    let store = dirs.open_user().unwrap();
    assert_eq!(store.read_artifact(&first).unwrap(), BYTES);
    assert_eq!(store.read_artifact(&second).unwrap(), BYTES);
    assert_eq!(
        store.artifact_metadata(first.digest).unwrap(),
        [second, first.clone()]
    );
    let project = dirs.open_project(ProjectId::generate()).unwrap();
    assert!(project.artifact_metadata(first.digest).unwrap().is_empty());
    assert!(matches!(
        project.read_artifact(&first),
        Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
    ));
}

#[test]
fn concurrent_publishers_share_one_object_and_metadata_row() {
    let temp = tempfile::tempdir().unwrap();
    let root = state_root(&temp);
    let dirs = StateDirs::with_root(&root).unwrap();
    let stores: Vec<_> = (0..4).map(|_| dirs.open_user().unwrap()).collect();
    let start = Barrier::new(stores.len());
    thread::scope(|scope| {
        for mut store in stores {
            let start = &start;
            scope.spawn(move || {
                start.wait();
                let artifact = store
                    .put_artifact(BYTES, "text/plain", provenance(1))
                    .unwrap();
                assert_eq!(artifact, artifact_ref());
                assert_eq!(store.read_artifact(&artifact).unwrap(), BYTES);
            });
        }
    });
    assert_eq!(fs::read_dir(object_directory(&root)).unwrap().count(), 1);
    let store = dirs.open_user().unwrap();
    let expected = artifact_ref();
    assert_eq!(
        store.artifact_metadata(expected.digest).unwrap(),
        [expected]
    );
}

#[test]
fn detects_digest_and_length_corruption_and_rejects_linked_objects() {
    let temp = tempfile::tempdir().unwrap();
    let root = state_root(&temp);
    let dirs = StateDirs::with_root(&root).unwrap();
    let mut store = dirs.open_user().unwrap();
    let artifact = store
        .put_artifact(BYTES, "text/plain", provenance(1))
        .unwrap();
    let path = object_directory(&root).join(OBJECT_NAME);
    for corrupt in [b"xyz".as_slice(), b"ab", b"abcd"] {
        fs::write(&path, corrupt).unwrap();
        assert!(matches!(
            store.read_artifact(&artifact),
            Err(StoreError::ArtifactIntegrity(rejected)) if rejected == path
        ));
        assert!(matches!(
            store.put_artifact(BYTES, "text/plain", provenance(2)),
            Err(StoreError::ArtifactIntegrity(rejected)) if rejected == path
        ));
        assert_eq!(fs::read(&path).unwrap(), corrupt);
    }
    fs::remove_file(&path).unwrap();
    let elsewhere = temp.path().join("elsewhere");
    fs::write(&elsewhere, BYTES).unwrap();
    symlink(&elsewhere, &path).unwrap();
    assert!(matches!(
        store.read_artifact(&artifact),
        Err(StoreError::UnsafePath(rejected)) if rejected == path
    ));
    assert_eq!(
        store.artifact_metadata(artifact.digest).unwrap(),
        [artifact]
    );
}

#[test]
fn process_interrupted_mid_write_cannot_publish_partial_bytes() {
    const CHILD_ROOT: &str = "ARMA_ARTIFACT_TEST_CHILD_ROOT";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        // On the second read the first byte is in the staging file. Skip
        // destructors to simulate abrupt termination.
        let reader = (&BYTES[..1]).chain(ExitOnRead);
        let dirs = StateDirs::with_root(root).unwrap();
        let mut store = dirs.open_user().unwrap();
        store
            .put_artifact(reader, "text/plain", provenance(1))
            .unwrap();
        panic!("write should have been interrupted");
    }

    let temp = tempfile::tempdir().unwrap();
    let root = state_root(&temp);
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "process_interrupted_mid_write_cannot_publish_partial_bytes",
        ])
        .env(CHILD_ROOT, &root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(77), "{output:?}");

    let object_dir = object_directory(&root);
    let entries: Vec<_> = fs::read_dir(&object_dir)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0]
            .file_name()
            .to_string_lossy()
            .starts_with(".staged-")
    );
    assert_eq!(fs::read(entries[0].path()).unwrap(), b"a");
    let dirs = StateDirs::with_root(&root).unwrap();
    let mut store = dirs.open_user().unwrap();
    let expected = artifact_ref();
    assert!(store.artifact_metadata(expected.digest).unwrap().is_empty());
    assert!(matches!(
        store.read_artifact(&expected),
        Err(StoreError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound
    ));
    assert_eq!(
        store
            .put_artifact(BYTES, "text/plain", provenance(1))
            .unwrap(),
        expected
    );
    assert_eq!(store.read_artifact(&expected).unwrap(), BYTES);
}

struct ExitOnRead;

impl Read for ExitOnRead {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        process::exit(77);
    }
}

#[test]
fn retry_adopts_a_complete_object_after_metadata_rollback() {
    let temp = tempfile::tempdir().unwrap();
    let root = state_root(&temp);
    let dirs = StateDirs::with_root(&root).unwrap();
    let mut store = dirs.open_user().unwrap();
    store
        .connection()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_artifact BEFORE INSERT ON artifact_metadata
             BEGIN SELECT RAISE(ABORT, 'injected metadata failure'); END;",
        )
        .unwrap();
    assert!(matches!(
        store.put_artifact(BYTES, "text/plain", provenance(1)),
        Err(StoreError::Sqlite(_))
    ));
    let path = object_directory(&root).join(OBJECT_NAME);
    assert_eq!(fs::read(&path).unwrap(), BYTES);
    let original_inode = fs::metadata(&path).unwrap().ino();
    drop(store);

    let mut store = dirs.open_user().unwrap();
    let expected = artifact_ref();
    assert!(store.artifact_metadata(expected.digest).unwrap().is_empty());
    let artifact = store
        .put_artifact(BYTES, "text/plain", provenance(1))
        .unwrap();
    assert_eq!(artifact, expected);
    assert_eq!(fs::metadata(path).unwrap().ino(), original_inode);
    assert_eq!(store.read_artifact(&artifact).unwrap(), BYTES);
    assert_eq!(
        store.artifact_metadata(artifact.digest).unwrap(),
        [artifact]
    );
}
