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
    let project = arma_domain::Project {
        id: subject.project_id,
        name: "Fixture".into(),
        created_at: arma_domain::UtcTimestamp::from_unix_millis(1),
    };
    let onboard = || repo.onboard(&project, &policy, subject, &cancel).unwrap();
    let unborn = snapshot(Cleanliness::RequireClean).unwrap();
    assert!(unborn.head.is_none());
    fs::write(path.join("LICENSE"), b"license\n").unwrap();
    let license_only = onboard();
    assert!(license_only.revision.is_none());
    assert!(license_only.languages.is_empty());
    assert_eq!(license_only.files.len(), 1);
    fs::write(path.join("Cargo.toml"), b"[dependencies]\n").unwrap();
    fs::write(path.join("lib.rs"), b"fn fixture() {}\n").unwrap();
    fs::write(path.join("tracked"), b"base\n").unwrap();
    git(path, &["add", "tracked", "LICENSE", "Cargo.toml", "lib.rs"]);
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
    let registered = onboard();
    assert!(!registered.dirty);
    assert_eq!(registered.revision.as_deref(), Some(head.as_str()));
    assert!(registered.languages.contains("Rust"));
    assert_eq!(
        registered.dependency_files["Cargo"],
        [Path::new("Cargo.toml")]
    );
    assert!(
        registered
            .commands
            .contains(&vec!["cargo".into(), "test".into()])
    );

    fs::write(path.join("tracked"), b"staged\n").unwrap();
    git(path, &["add", "tracked"]);
    fs::write(path.join("tracked"), b"unstaged\n").unwrap();
    fs::write(path.join("untracked\nfile"), b"one").unwrap();
    let index = fs::read(path.join(".git/index")).unwrap();
    let changed = onboard();
    assert!(changed.dirty);
    assert_ne!(
        registered.worktree_fingerprint,
        changed.worktree_fingerprint
    );
    assert_eq!(
        changed.files[Path::new("tracked")],
        arma_domain::digest_payload(b"unstaged\n")
    );
    assert_eq!(
        registered.files[Path::new("tracked")],
        arma_domain::digest_payload(b"base\n")
    );
    let state = tempfile::tempdir().unwrap();
    let dirs = arma_store::StateDirs::with_root(state.path().join("state")).unwrap();
    let mut store = dirs.open_project(project.id).unwrap();
    let provenance = arma_domain::Provenance {
        source: arma_domain::EvidenceSource::LocallyMeasured,
        method: "Git worktree inventory".into(),
        observed_at: project.created_at,
    };
    let save = |store: &mut arma_store::Store, manifest: &arma_runtime::git::RepositoryManifest| {
        let bytes = serde_json::to_vec(manifest).unwrap();
        store
            .put_artifact(bytes.as_slice(), "application/json", provenance.clone())
            .unwrap()
    };
    let original = save(&mut store, &registered);
    let updated = save(&mut store, &changed);
    assert_ne!(original.digest, updated.digest);
    assert_eq!(
        serde_json::from_slice::<arma_runtime::git::RepositoryManifest>(
            &store.read_artifact(&original).unwrap()
        )
        .unwrap(),
        registered
    );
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

#[test]
fn index_updates_edits_deletions_and_renames_with_snapshot_anchors() {
    use arma_runtime::{
        git::{FileIndex, IndexError, SymbolStatus},
        tools::ToolContext,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git(path, &["init", "-q"]);
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let project = arma_domain::Project {
        id: subject.project_id,
        name: "Index fixture".into(),
        created_at: arma_domain::UtcTimestamp::from_unix_millis(1),
    };
    let root = ProjectRoot::discover(project.id, path, vec![]).unwrap();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().into()],
            ..Default::default()
        },
    )
    .unwrap();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let cancel = Cancellation::default();
    let capture = || repo.onboard(&project, &policy, subject, &cancel).unwrap();
    // Include a tracked file that matches a later ignore rule.
    fs::write(path.join("ignored.rs"), "fn ignored() {}").unwrap();
    git(path, &["add", "ignored.rs"]);
    fs::write(path.join(".gitignore"), "ignored.rs\n").unwrap();
    let original = "/* résumé */\nfn before() {}\n";
    fs::write(path.join("edit.rs"), original).unwrap();
    fs::write(path.join("rename.rs"), "pub struct Move;").unwrap();
    fs::write(path.join("delete.rs"), "fn delete() {}").unwrap();
    fs::write(path.join("keep.rs"), "fn keep() {}").unwrap();
    fs::write(path.join("large.rs"), vec![b' '; 256 * 1024 + 1]).unwrap();

    let first_manifest = capture();
    let first = FileIndex::refresh(&root, context, &first_manifest, None, &cancel).unwrap();
    assert!(!first.files().contains_key(Path::new("ignored.rs")));
    assert_eq!(
        first.files()[Path::new("large.rs")].status,
        SymbolStatus::LimitExceeded
    );
    let citation = first.anchor(Path::new("edit.rs"), 0).unwrap();
    assert_eq!(&original[citation.byte_start..citation.byte_end], "before");
    assert_eq!(citation.digest, first_manifest.files[Path::new("edit.rs")]);

    fs::write(path.join("edit.rs"), "fn after() {}").unwrap();
    fs::remove_file(path.join("delete.rs")).unwrap();
    fs::rename(path.join("rename.rs"), path.join("moved.rs")).unwrap();
    assert!(matches!(
        FileIndex::refresh(&root, context, &first_manifest, None, &cancel),
        Err(IndexError::Path(_) | IndexError::Changed(_))
    ));
    let second = FileIndex::refresh(&root, context, &capture(), Some(&first), &cancel).unwrap();
    assert_eq!(
        second.files()[Path::new("edit.rs")].symbols[0].name,
        "after"
    );
    assert_eq!(
        second.files()[Path::new("moved.rs")].symbols[0].name,
        "Move"
    );
    assert_eq!(
        first.files()[Path::new("keep.rs")],
        second.files()[Path::new("keep.rs")]
    );
    assert!(!second.files().contains_key(Path::new("rename.rs")));
    assert!(!second.files().contains_key(Path::new("delete.rs")));
    assert_ne!(
        citation.snapshot,
        second.anchor(Path::new("edit.rs"), 0).unwrap().snapshot
    );
    assert_eq!(first.anchor(Path::new("edit.rs"), 0).unwrap(), citation);
    cancel.cancel();
    assert!(matches!(
        FileIndex::refresh(&root, context, &first_manifest, Some(&first), &cancel),
        Err(IndexError::Interrupted)
    ));
}
