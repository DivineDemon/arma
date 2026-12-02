use std::{fs, num::NonZeroU32, path::Path, process::Command};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
use arma_runtime::{
    git::{Cleanliness, GitError, Repository},
    paths::ProjectRoot,
    permissions::{Grants, PermissionPolicy, Subject},
    subprocess::Cancellation,
};

fn git(path: &Path, args: &[&str]) {
    let output = Command::new("/usr/bin/git")
        .current_dir(path)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_fingerprints_dirty_content_and_preserves_the_index_and_worktree() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git(path, &["init", "-q"]);
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, path, vec![]).unwrap();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().into()],
            ..Default::default()
        },
    )
    .unwrap();
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let cancel = Cancellation::default();
    let snapshot = |cleanliness| repo.snapshot(cleanliness, &policy, subject, &cancel);
    let unborn = snapshot(Cleanliness::RequireClean).unwrap();
    assert!(unborn.head.is_none());
    fs::write(path.join("tracked"), b"base\n").unwrap();
    git(path, &["add", "tracked"]);
    git(
        path,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "--no-gpg-sign",
            "-qm",
            "base",
        ],
    );
    let clean = snapshot(Cleanliness::RequireClean).unwrap();
    assert!(clean.is_clean());
    let head = clean.head.unwrap();

    fs::write(path.join("tracked"), b"staged\n").unwrap();
    git(path, &["add", "tracked"]);
    fs::write(path.join("tracked"), b"unstaged\n").unwrap();
    fs::write(path.join("untracked\nfile"), b"one").unwrap();
    let index = fs::read(path.join(".git/index")).unwrap();
    let dirty = snapshot(Cleanliness::PreserveDirty).unwrap();
    assert_eq!(dirty.head.as_deref(), Some(head.as_str()));
    assert!(
        dirty
            .status
            .windows(b"?? untracked\nfile\0".len())
            .any(|bytes| bytes == b"?? untracked\nfile\0")
    );
    assert!(String::from_utf8_lossy(&dirty.staged_diff).contains("+staged"));
    assert!(String::from_utf8_lossy(&dirty.unstaged_diff).contains("+unstaged"));
    assert_eq!(
        dirty.fingerprint,
        snapshot(Cleanliness::PreserveDirty).unwrap().fingerprint
    );
    assert!(matches!(
        snapshot(Cleanliness::RequireClean),
        Err(GitError::Dirty)
    ));
    assert_eq!(fs::read(path.join(".git/index")).unwrap(), index);
    assert_eq!(fs::read(path.join("tracked")).unwrap(), b"unstaged\n");
    assert_eq!(fs::read(path.join("untracked\nfile")).unwrap(), b"one");
    fs::write(path.join("untracked\nfile"), b"two").unwrap();
    assert_ne!(
        dirty.fingerprint,
        snapshot(Cleanliness::PreserveDirty).unwrap().fingerprint
    );

    let private = tempfile::NamedTempFile::new().unwrap();
    fs::write(private.path(), b"synthetic private data").unwrap();
    fs::remove_file(path.join("tracked")).unwrap();
    fs::hard_link(private.path(), path.join("tracked")).unwrap();
    assert!(matches!(
        snapshot(Cleanliness::PreserveDirty),
        Err(GitError::Path(arma_runtime::paths::PathError::InvalidFile))
    ));
    fs::remove_file(path.join("tracked")).unwrap();
    snapshot(Cleanliness::PreserveDirty).unwrap();

    // Staged and unstaged changes to protected files must stay out of evidence.
    fs::write(path.join(".env"), b"synthetic staged credential").unwrap();
    git(path, &["add", ".env"]);
    fs::write(path.join(".env"), b"synthetic unstaged credential").unwrap();
    assert!(matches!(
        snapshot(Cleanliness::PreserveDirty),
        Err(GitError::Path(arma_runtime::paths::PathError::Excluded))
    ));
    assert_eq!(
        fs::read(path.join(".env")).unwrap(),
        b"synthetic unstaged credential"
    );

    git(path, &["update-index", "--assume-unchanged", "tracked"]);
    assert!(matches!(
        snapshot(Cleanliness::PreserveDirty),
        Err(GitError::Unsupported)
    ));
    git(path, &["update-index", "--no-assume-unchanged", "tracked"]);
    git(path, &["config", "filter.fixture.clean", "cat"]);
    assert!(matches!(
        snapshot(Cleanliness::PreserveDirty),
        Err(GitError::Unsupported)
    ));
}
