use std::{
    fs,
    num::NonZeroU32,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
    thread,
};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId, Sha256Digest};
use arma_runtime::{
    git::{
        Cleanliness, Repository,
        worktrees::{Allocator, Cleanup, WorktreeError},
    },
    paths::{PathError, ProjectRoot, edits::EditError},
    permissions::{Denial, Grants, PermissionPolicy, Subject},
    subprocess::Cancellation,
};
use sha2::{Digest, Sha256};

const GIT: &str = "/usr/bin/git";

fn git(path: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new(GIT)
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
    output.stdout
}

fn commit(path: &Path) {
    git(path, &["add", "file"]);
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
            "fixture",
        ],
    );
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

#[test]
fn workers_allocate_edit_and_cleanup_without_touching_the_dirty_source() {
    let fixture = tempfile::tempdir().unwrap();
    let storage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture.path())
        .unwrap();
    let source = fixture.path().join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q"]);
    fs::write(source.join("file"), b"base\n").unwrap();
    fs::write(source.join(".gitignore"), b"private-output\n").unwrap();
    git(&source, &["add", ".gitignore"]);
    commit(&source);
    fs::write(source.join("file"), b"staged owner change\n").unwrap();
    git(&source, &["add", "file"]);
    fs::write(source.join("file"), b"unstaged owner change\n").unwrap();
    fs::write(source.join("untracked"), b"owner scratch").unwrap();

    // Checkout hooks belong to the owner. The harness must never run them.
    let hook = source.join(".git/hooks/post-checkout");
    fs::write(&hook, b"#!/bin/sh\nprintf executed > hook-ran\n").unwrap();
    fs::set_permissions(hook, fs::Permissions::from_mode(0o700)).unwrap();

    let first = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let second = Subject {
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
        ..first
    };
    let root =
        ProjectRoot::discover(first.project_id, &source, vec!["private-output".into()]).unwrap();
    let storage_root = storage.path().canonicalize().unwrap();
    let source_git = Repository::open(&root, Path::new(GIT)).unwrap();
    let cancel = Cancellation::default();
    let policy = |subject| {
        PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into(), storage_root.clone()],
                write: vec![storage_root.clone()],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let first_policy = policy(first);
    let second_policy = policy(second);
    let base = source_git
        .snapshot(Cleanliness::PreserveDirty, &first_policy, first, &cancel)
        .unwrap();
    let index = fs::read(source.join(".git/index")).unwrap();
    let allocator = Allocator::open(&source_git, storage.path()).unwrap();
    assert!(matches!(
        Allocator::open(&source_git, &source),
        Err(WorktreeError::UnsafeStorage)
    ));

    let (mut first_tree, mut second_tree) = thread::scope(|scope| {
        let one = scope.spawn(|| {
            allocator
                .allocate(&base, &first_policy, first, &cancel)
                .unwrap()
        });
        let two = scope.spawn(|| {
            allocator
                .allocate(&base, &second_policy, second, &cancel)
                .unwrap()
        });
        (one.join().unwrap(), two.join().unwrap())
    });
    assert_ne!(first_tree.root().path(), second_tree.root().path());
    assert_ne!(first_tree.branch(), second_tree.branch());
    assert_eq!(first_tree.base(), base.head.as_deref().unwrap());
    assert!(matches!(
        allocator.allocate(&base, &first_policy, first, &cancel),
        Err(WorktreeError::Occupied)
    ));
    for tree in [&first_tree, &second_tree] {
        let path = tree.root().path();
        assert_eq!(fs::read(path.join("file")).unwrap(), b"base\n");
        assert!(!path.join("untracked").exists());
        assert!(!path.join("hook-ran").exists());
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    for (tree, owner, sibling) in [(&first_tree, first, second), (&second_tree, second, first)] {
        use arma_runtime::{
            permissions::Command as GrantedCommand,
            sandbox::{self, Route, Scope},
            subprocess::Limits,
        };
        let sibling_slot = storage_root.join(sibling.lease_id.to_string());
        let script = r#"
set -e
printf '%s\n%s\n' "$HOME" "$TMPDIR"
printf 'own-home\n' > "$HOME/cfg"
printf 'own-tmp\n' > "$TMPDIR/scratch"
read -r h < "$HOME/cfg"
read -r t < "$TMPDIR/scratch"
[ "$h" = "own-home" ]
[ "$t" = "own-tmp" ]
# Writing to checkout root without write scope must still fail
if (printf 'bad' > unscoped) 2>/dev/null; then exit 10; fi
# Sibling worker's HOME and TMPDIR must be unreadable and unwritable
if (printf 'bad' > "$1/home/pwned") 2>/dev/null; then exit 11; fi
if (printf 'bad' > "$1/tmp/pwned") 2>/dev/null; then exit 12; fi
if (read -r s < "$1/home/cfg") 2>/dev/null; then exit 13; fi
exit 0
"#;
        let args = vec![
            "-c".into(),
            script.into(),
            "worker-probe".into(),
            sibling_slot.to_string_lossy().into_owned(),
        ];
        let command = || GrantedCommand {
            executable: "/bin/bash".into(),
            working_dir: tree.root().path().into(),
            args: args.clone(),
        };
        let execute = PermissionPolicy::new(
            NonZeroU32::MIN,
            owner,
            Grants {
                execute: vec![command()],
                ..Default::default()
            },
        )
        .unwrap();
        let evidence = sandbox::run(
            &command(),
            &Scope {
                route: Route::LocalShell,
                read: vec![],
                write: vec![],
                requires_network: false,
            },
            tree.root(),
            &execute,
            owner,
            Limits {
                timeout: std::time::Duration::from_secs(3),
                stdout_bytes: 4096,
                stderr_bytes: 4096,
            },
            &cancel,
        )
        .unwrap();
        assert_eq!(
            evidence.exit.unwrap().code,
            Some(0),
            "worker slot test stderr: {}",
            String::from_utf8_lossy(evidence.stderr.content())
        );
        let slot = storage_root.join(owner.lease_id.to_string());
        let expected = format!(
            "{}\n{}\n",
            slot.join("home").display(),
            slot.join("tmp").display()
        );
        assert_eq!(evidence.stdout.content(), expected.as_bytes());
        assert_eq!(fs::read(slot.join("home/cfg")).unwrap(), b"own-home\n");
        assert_eq!(fs::read(slot.join("tmp/scratch")).unwrap(), b"own-tmp\n");
        assert!(!sibling_slot.join("home/pwned").exists());
        assert!(!sibling_slot.join("tmp/pwned").exists());
    }
    let edit = |root: &ProjectRoot, data: &[u8], policy: &PermissionPolicy, active: Subject| {
        root.write_file(
            Path::new("file"),
            Some(digest(b"base\n")),
            data,
            policy,
            active,
        )
    };
    thread::scope(|scope| {
        let one = scope.spawn(|| edit(first_tree.root(), b"first", &first_policy, first).unwrap());
        let two =
            scope.spawn(|| edit(second_tree.root(), b"second", &second_policy, second).unwrap());
        one.join().unwrap();
        two.join().unwrap();
    });
    assert_eq!(
        fs::read(first_tree.root().path().join("file")).unwrap(),
        b"first"
    );
    assert_eq!(
        fs::read(second_tree.root().path().join("file")).unwrap(),
        b"second"
    );
    assert!(matches!(
        edit(first_tree.root(), b"wrong lease", &second_policy, second),
        Err(EditError::Path(PathError::Permission(
            Denial::SubjectMismatch
        )))
    ));
    assert!(matches!(
        allocator.cleanup(&mut first_tree, &second_policy, second, &cancel),
        Err(WorktreeError::Ownership)
    ));
    assert!(matches!(
        allocator.cleanup(&mut first_tree, &first_policy, first, &cancel),
        Err(WorktreeError::Dirty)
    ));

    first_tree
        .root()
        .write_file(
            Path::new("file"),
            Some(digest(b"first")),
            b"base\n",
            &first_policy,
            first,
        )
        .unwrap();
    let ignored = first_tree.root().path().join("private-output");
    fs::write(&ignored, b"ignored agent result").unwrap();
    assert!(matches!(
        allocator.cleanup(&mut first_tree, &first_policy, first, &cancel),
        Err(WorktreeError::Dirty)
    ));
    assert_eq!(fs::read(&ignored).unwrap(), b"ignored agent result");
    fs::remove_file(ignored).unwrap();
    assert_eq!(
        allocator
            .cleanup(&mut first_tree, &first_policy, first, &cancel)
            .unwrap(),
        Cleanup::Removed
    );
    assert!(!first_tree.root().path().exists());

    commit(second_tree.root().path());
    let reference = format!("refs/heads/{}", second_tree.branch());
    let work_commit = git(&source, &["rev-parse", &reference]);
    assert_eq!(
        allocator
            .cleanup(&mut second_tree, &second_policy, second, &cancel)
            .unwrap(),
        Cleanup::BranchRetained
    );
    assert!(!second_tree.root().path().exists());
    let retained = allocator
        .collect(&second_tree, &second_policy, second, &cancel)
        .unwrap();
    assert_eq!(retained.commits().len(), 1);
    assert!(String::from_utf8_lossy(retained.committed_patch()).contains("+second"));
    assert!(retained.unstaged_patch().is_empty());

    assert_eq!(git(&source, &["rev-parse", &reference]), work_commit);
    assert!(git(&source, &["branch", "--list", first_tree.branch()]).is_empty());
    assert_eq!(fs::read_dir(&storage_root).unwrap().count(), 0);
    assert_eq!(fs::read(source.join(".git/index")).unwrap(), index);
    assert_eq!(
        fs::read(source.join("file")).unwrap(),
        b"unstaged owner change\n"
    );
    assert_eq!(
        fs::read(source.join("untracked")).unwrap(),
        b"owner scratch"
    );
    assert_eq!(
        source_git
            .snapshot(Cleanliness::PreserveDirty, &first_policy, first, &cancel)
            .unwrap()
            .fingerprint,
        base.fingerprint
    );
}

#[test]
fn collects_commit_and_dirty_results_and_blocks_conflicts_in_either_order() {
    use arma_runtime::git::worktrees::results::{CollectedResult, Review};

    let fixture = tempfile::tempdir().unwrap();
    let storage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture.path())
        .unwrap();
    let source = fixture.path().join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q"]);
    for path in ["file", "staged", "protected"] {
        fs::write(source.join(path), b"base\n").unwrap();
    }
    git(&source, &["add", "staged", "protected"]);
    commit(&source);
    fs::write(source.join("protected"), b"owner edit\n").unwrap();
    let one = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let two = Subject {
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
        ..one
    };
    let root = ProjectRoot::discover(one.project_id, &source, vec![]).unwrap();
    let repo = Repository::open(&root, Path::new(GIT)).unwrap();
    let storage_root = storage.path().canonicalize().unwrap();
    let make_policy = |subject| {
        PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into(), storage_root.clone()],
                write: vec![storage_root.clone()],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let p1 = make_policy(one);
    let p2 = make_policy(two);
    let cancel = Cancellation::default();
    let baseline = repo
        .snapshot(Cleanliness::PreserveDirty, &p1, one, &cancel)
        .unwrap();
    let allocator = Allocator::open(&repo, &storage_root).unwrap();
    let first = allocator.allocate(&baseline, &p1, one, &cancel).unwrap();
    let second = allocator.allocate(&baseline, &p2, two, &cancel).unwrap();
    let a = first.root().path();
    let b = second.root().path();

    fs::write(a.join("file"), b"commit from first\n").unwrap();
    commit(a);
    fs::write(a.join("staged"), b"staged from first\n").unwrap();
    git(a, &["add", "staged"]);
    fs::write(a.join("staged"), b"unstaged from first\n").unwrap();
    fs::create_dir(a.join("nested")).unwrap();
    fs::write(a.join("nested/file"), b"untracked bytes").unwrap();
    fs::write(b.join("file"), b"second edit\n").unwrap();
    fs::write(b.join("protected"), b"competing owner edit\n").unwrap();
    fs::write(b.join("nested"), b"competing directory\n").unwrap();

    assert!(allocator.collect(&first, &p2, two, &cancel).is_err());
    let one_result = allocator.collect(&first, &p1, one, &cancel).unwrap();
    assert_eq!(one_result.commits(), [one_result.head()]);
    for (patch, text) in [
        (one_result.committed_patch(), "+commit from first"),
        (one_result.staged_patch(), "+staged from first"),
        (one_result.unstaged_patch(), "+unstaged from first"),
    ] {
        assert!(String::from_utf8_lossy(patch).contains(text));
    }
    assert_eq!(one_result.untracked()[0].path, Path::new("nested/file"));
    assert_eq!(one_result.untracked()[0].contents, b"untracked bytes");
    assert!(
        matches!(repo.review_results(&baseline, std::slice::from_ref(&one_result), &p1, one, &cancel).unwrap(),
        Review::Ready { destination, ordered } if destination == baseline.fingerprint && ordered.len() == 1)
    );

    let mut results = [
        one_result,
        allocator.collect(&second, &p2, two, &cancel).unwrap(),
    ];
    let blocked = |results: &[CollectedResult]| match repo
        .review_results(&baseline, results, &p1, one, &cancel)
        .unwrap()
    {
        Review::Blocked {
            destination_changed: false,
            conflicts,
        } => conflicts,
        _ => panic!("expected conflicts without a target change"),
    };
    let conflicts = blocked(&results);
    results.swap(0, 1);
    assert_eq!(blocked(&results), conflicts);
    assert_eq!(conflicts.len(), 3);
    assert!(
        conflicts.iter().any(
            |conflict| conflict.destination_dirty && conflict.paths == [Path::new("protected")]
        )
    );
    assert!(
        conflicts
            .iter()
            .any(|conflict| conflict.paths == [Path::new("nested"), Path::new("nested/file")])
    );
    assert_eq!(fs::read(source.join("file")).unwrap(), b"base\n");
    assert_eq!(fs::read(source.join("protected")).unwrap(), b"owner edit\n");

    fs::write(source.join("new-owner-file"), b"after decision").unwrap();
    assert!(matches!(
        repo.review_results(&baseline, &[], &p1, one, &cancel)
            .unwrap(),
        Review::Blocked {
            destination_changed: true,
            ..
        }
    ));
}

#[test]
fn offline_shell_cannot_publish_a_local_commit() {
    use arma_runtime::{
        permissions::Command as Invocation,
        sandbox::{self, Route, Scope},
        subprocess::Limits,
    };
    use std::time::Duration;

    let fixture = tempfile::tempdir().unwrap();
    let source = fixture.path().join("source");
    let remote = fixture.path().join("remote.git");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q", "-b", "main"]);
    fs::write(source.join("file"), b"base").unwrap();
    commit(&source);
    git(
        fixture.path(),
        &["clone", "--bare", "--no-local", "source", "remote.git"],
    );
    let base = git(&remote, &["rev-parse", "refs/heads/main"]);
    fs::write(source.join("file"), b"local revision").unwrap();
    commit(&source);
    let revision = git(&source, &["rev-parse", "HEAD"]);
    assert_ne!(base, revision);

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &source, vec![]).unwrap();
    let invocation = || Invocation {
        executable: "/bin/bash".into(),
        working_dir: root.path().into(),
        args: vec![
            "-c".into(),
            r#"exec /usr/bin/git push "$1" HEAD:refs/heads/main"#.into(),
            "fixture".into(),
            remote.to_str().unwrap().into(),
        ],
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().into()],
            write: vec![root.path().into()],
            execute: vec![invocation()],
            ..Default::default()
        },
    )
    .unwrap();
    let outcome = sandbox::run(
        &invocation(),
        &Scope {
            route: Route::LocalShell,
            read: vec![],
            write: vec!["file".into()],
            requires_network: false,
        },
        &root,
        &policy,
        subject,
        Limits {
            timeout: Duration::from_secs(3),
            stdout_bytes: 512,
            stderr_bytes: 1024,
        },
        &Cancellation::default(),
    );
    #[cfg(target_os = "macos")]
    assert_eq!(outcome.unwrap().exit.unwrap().code, Some(126));
    #[cfg(target_os = "linux")]
    assert!(matches!(
        outcome.unwrap().exit.unwrap().code,
        Some(126 | 127)
    ));
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    assert!(matches!(
        outcome,
        Err(sandbox::SandboxError::BackendUnavailable)
    ));
    assert_eq!(git(&remote, &["rev-parse", "refs/heads/main"]), base);
    assert_eq!(git(&source, &["rev-parse", "HEAD"]), revision);
}

#[test]
fn drop_cleans_up_unmodified_worktree_and_retains_committed_branch() {
    let fixture = tempfile::tempdir().unwrap();
    let storage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture.path())
        .unwrap();
    let source = fixture.path().join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q"]);
    fs::write(source.join("file"), b"base\n").unwrap();
    commit(&source);

    let one = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let two = Subject {
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
        ..one
    };
    let root = ProjectRoot::discover(one.project_id, &source, vec![]).unwrap();
    let repo = Repository::open(&root, Path::new(GIT)).unwrap();
    let storage_root = storage.path().canonicalize().unwrap();
    let make_policy = |subject| {
        PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into(), storage_root.clone()],
                write: vec![storage_root.clone()],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let p1 = make_policy(one);
    let p2 = make_policy(two);
    let cancel = Cancellation::default();
    let base = repo
        .snapshot(Cleanliness::RequireClean, &p1, one, &cancel)
        .unwrap();
    let allocator = Allocator::open(&repo, &storage_root).unwrap();

    // Dropping an unmodified worktree removes checkout, slot, and branch.
    let wt1 = allocator.allocate(&base, &p1, one, &cancel).unwrap();
    let branch1 = wt1.branch().to_owned();
    let path1 = wt1.root().path().to_path_buf();
    drop(wt1);
    assert!(!path1.exists());
    assert!(git(&source, &["branch", "--list", &branch1]).is_empty());

    // Dropping a worktree with commits removes checkout and slot but retains branch.
    let wt2 = allocator.allocate(&base, &p2, two, &cancel).unwrap();
    let branch2 = wt2.branch().to_owned();
    let path2 = wt2.root().path().to_path_buf();
    fs::write(path2.join("file"), b"committed-before-drop\n").unwrap();
    commit(&path2);
    drop(wt2);
    assert!(!path2.exists());
    assert!(!git(&source, &["branch", "--list", &branch2]).is_empty());
    assert_eq!(fs::read_dir(&storage_root).unwrap().count(), 0);
}

#[test]
fn force_ignored_cleanup_removes_target_dir_but_rejects_dirty_files() {
    use arma_runtime::git::worktrees::CleanupOptions;

    let fixture = tempfile::tempdir().unwrap();
    let storage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture.path())
        .unwrap();
    let source = fixture.path().join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q"]);
    fs::write(source.join(".gitignore"), b"target/\n").unwrap();
    fs::write(source.join("file"), b"base\n").unwrap();
    git(&source, &["add", ".gitignore"]);
    commit(&source);

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &source, vec![]).unwrap();
    let repo = Repository::open(&root, Path::new(GIT)).unwrap();
    let storage_root = storage.path().canonicalize().unwrap();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().into(), storage_root.clone()],
            write: vec![storage_root.clone()],
            ..Default::default()
        },
    )
    .unwrap();
    let cancel = Cancellation::default();
    let base = repo
        .snapshot(Cleanliness::RequireClean, &policy, subject, &cancel)
        .unwrap();
    let allocator = Allocator::open(&repo, &storage_root).unwrap();
    let mut wt = allocator
        .allocate(&base, &policy, subject, &cancel)
        .unwrap();
    let target_dir = wt.root().path().join("target/debug");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("artifact"), b"build output").unwrap();

    // Default cleanup still rejects ignored build directories.
    assert!(matches!(
        allocator.cleanup(&mut wt, &policy, subject, &cancel),
        Err(WorktreeError::Dirty)
    ));
    // Force-ignored cleanup still rejects real non-ignored untracked files.
    let untracked = wt.root().path().join("scratch.txt");
    fs::write(&untracked, b"uncommitted").unwrap();
    assert!(matches!(
        allocator.cleanup_with_options(
            &mut wt,
            CleanupOptions {
                force_ignored: true
            },
            &policy,
            subject,
            &cancel
        ),
        Err(WorktreeError::Dirty)
    ));
    fs::remove_file(&untracked).unwrap();

    // With only ignored build output remaining, force_ignored succeeds cleanly.
    assert_eq!(
        allocator
            .cleanup_with_options(
                &mut wt,
                CleanupOptions {
                    force_ignored: true
                },
                &policy,
                subject,
                &cancel
            )
            .unwrap(),
        Cleanup::Removed
    );
    assert_eq!(fs::read_dir(&storage_root).unwrap().count(), 0);
}

#[test]
fn allocator_list_prune_recover_and_concurrent_lifecycle() {
    use arma_runtime::git::worktrees::SlotStatus;
    use std::collections::BTreeSet;

    let fixture = tempfile::tempdir().unwrap();
    let storage = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(fixture.path())
        .unwrap();
    let source = fixture.path().join("source");
    fs::create_dir(&source).unwrap();
    git(&source, &["init", "-q"]);
    fs::write(source.join("file"), b"base\n").unwrap();
    commit(&source);

    let make_subject = || Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let s_active = make_subject();
    let s_crashed = make_subject();
    let root = ProjectRoot::discover(s_active.project_id, &source, vec![]).unwrap();
    let s_crashed = Subject {
        project_id: s_active.project_id,
        ..s_crashed
    };
    let repo = Repository::open(&root, Path::new(GIT)).unwrap();
    let storage_root = storage.path().canonicalize().unwrap();
    let make_policy = |subject| {
        PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into(), storage_root.clone()],
                write: vec![storage_root.clone()],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let p_active = make_policy(s_active);
    let p_crashed = make_policy(s_crashed);
    let cancel = Cancellation::default();
    let base = repo
        .snapshot(Cleanliness::RequireClean, &p_active, s_active, &cancel)
        .unwrap();
    let allocator = Allocator::open(&repo, &storage_root).unwrap();

    // Create an orphaned partial slot directory and a simulated crashed worktree.
    let orphan_slot = storage_root.join(LeaseId::generate().to_string());
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&orphan_slot)
        .unwrap();
    fs::write(orphan_slot.join("partial"), b"leftover").unwrap();

    let mut active_wt = allocator
        .allocate(&base, &p_active, s_active, &cancel)
        .unwrap();
    let crashed_wt = allocator
        .allocate(&base, &p_crashed, s_crashed, &cancel)
        .unwrap();
    let crashed_path = crashed_wt.root().path().to_path_buf();
    let crashed_branch = crashed_wt.branch().to_owned();
    fs::write(crashed_path.join("file"), b"crashed-commit\n").unwrap();
    commit(&crashed_path);
    // Simulate process crash where Drop never ran.
    std::mem::forget(crashed_wt);

    let list = allocator.list(&cancel).unwrap();
    assert!(
        list.iter()
            .any(|r| r.status == SlotStatus::Active && r.lease_id == Some(s_active.lease_id))
    );
    assert!(
        list.iter()
            .any(|r| r.status == SlotStatus::OrphanedSlot && r.slot.as_ref() == Some(&orphan_slot))
    );

    // Prune removes the orphaned slot while keeping both active checkouts intact.
    let pruned = allocator.prune(&cancel).unwrap();
    assert!(pruned.removed_slots.contains(&orphan_slot));
    assert!(!orphan_slot.exists());
    assert!(active_wt.root().path().exists());
    assert!(crashed_path.exists());

    // Recover excluding active lease removes crashed checkout but retains its committed branch.
    let keep = BTreeSet::from([s_active.lease_id]);
    let recovered = allocator.recover_excluding(&keep, &cancel).unwrap();
    assert!(!crashed_path.exists());
    assert!(active_wt.root().path().exists());
    assert!(
        recovered
            .retained_branches
            .iter()
            .any(|b| b.branch == crashed_branch)
    );

    // Clean up active worktree normally.
    assert_eq!(
        allocator
            .cleanup(&mut active_wt, &p_active, s_active, &cancel)
            .unwrap(),
        Cleanup::Removed
    );

    // Concurrent multi-thread allocate + cleanup stress test under repo lock.
    let subjects: Vec<_> = (0..6)
        .map(|_| Subject {
            project_id: s_active.project_id,
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        })
        .collect();
    thread::scope(|scope| {
        let allocator = &allocator;
        let base = &base;
        let cancel = &cancel;
        let make_policy = &make_policy;
        let handles: Vec<_> = subjects
            .iter()
            .map(|&subj| {
                scope.spawn(move || {
                    let pol = make_policy(subj);
                    let mut wt = allocator.allocate(base, &pol, subj, cancel).unwrap();
                    assert_eq!(
                        allocator.cleanup(&mut wt, &pol, subj, cancel).unwrap(),
                        Cleanup::Removed
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
    assert_eq!(fs::read_dir(&storage_root).unwrap().count(), 0);
}

#[test]
fn three_way_merge_conflicts_malicious_merge_driver_and_dirty_review() {
    use arma_runtime::git::{
        GitError,
        worktrees::results::{MergeOutcome, ResultError, Review},
    };

    let make_repo = || {
        let fixture = tempfile::tempdir().unwrap();
        let storage = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fixture.path())
            .unwrap();
        let source = fixture.path().join("source");
        fs::create_dir(&source).unwrap();
        git(&source, &["init", "-q"]);
        let content = (1..=12)
            .map(|n| format!("line-{n}"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(source.join("shared.txt"), content.as_bytes()).unwrap();
        git(&source, &["add", "shared.txt"]);
        git(
            &source,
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
        (fixture, storage, source)
    };
    let make_subject = |project_id: ProjectId| Subject {
        project_id,
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let make_policy = |root: &Path, storage: &Path, subject: Subject| {
        PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.into(), storage.into()],
                write: vec![root.into(), storage.into()],
                ..Default::default()
            },
        )
        .unwrap()
    };
    let commit_all = |path: &Path, msg: &str| {
        git(path, &["add", "-A"]);
        git(
            path,
            &[
                "-c",
                "user.name=Worker",
                "-c",
                "user.email=worker@example.invalid",
                "commit",
                "--no-gpg-sign",
                "-qm",
                msg,
            ],
        );
    };

    // 1. Clean 3-way merge of two disjoint edits to the same file.
    {
        let (_fixture, storage, source) = make_repo();
        let project_id = ProjectId::generate();
        let s1 = make_subject(project_id);
        let s2 = make_subject(project_id);
        let root = ProjectRoot::discover(project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let repo = Repository::open(&root, Path::new(GIT)).unwrap();
        let p1 = make_policy(root.path(), &storage_root, s1);
        let p2 = make_policy(root.path(), &storage_root, s2);
        let cancel = Cancellation::default();
        let base = repo
            .snapshot(Cleanliness::RequireClean, &p1, s1, &cancel)
            .unwrap();
        let allocator = Allocator::open(&repo, &storage_root).unwrap();
        let wt1 = allocator.allocate(&base, &p1, s1, &cancel).unwrap();
        let wt2 = allocator.allocate(&base, &p2, s2, &cancel).unwrap();

        let original = fs::read_to_string(source.join("shared.txt")).unwrap();
        fs::write(
            wt1.root().path().join("shared.txt"),
            original.replace("line-1\n", "line-1-from-w1\n"),
        )
        .unwrap();
        commit_all(wt1.root().path(), "w1");
        fs::write(
            wt2.root().path().join("shared.txt"),
            original.replace("line-12\n", "line-12-from-w2\n"),
        )
        .unwrap();
        commit_all(wt2.root().path(), "w2");

        let r1 = allocator.collect(&wt1, &p1, s1, &cancel).unwrap();
        let r2 = allocator.collect(&wt2, &p2, s2, &cancel).unwrap();
        let outcome = repo
            .merge_results(base.fingerprint, &[r1, r2], &p1, s1, &cancel)
            .unwrap();
        match outcome {
            MergeOutcome::Merged(summary) => {
                assert_eq!(summary.merged_leases.len(), 2);
                assert!(summary.merged_paths.contains(Path::new("shared.txt")));
                assert_ne!(summary.new_head, summary.base_head);
            }
            other => panic!("expected MergeOutcome::Merged, got {other:?}"),
        }
        let merged = fs::read_to_string(source.join("shared.txt")).unwrap();
        assert!(merged.contains("line-1-from-w1"));
        assert!(merged.contains("line-12-from-w2"));
    }

    // 2. Conflicting 3-way merge leaves destination completely untouched.
    {
        let (_fixture, storage, source) = make_repo();
        let project_id = ProjectId::generate();
        let s1 = make_subject(project_id);
        let s2 = make_subject(project_id);
        let root = ProjectRoot::discover(project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let repo = Repository::open(&root, Path::new(GIT)).unwrap();
        let p1 = make_policy(root.path(), &storage_root, s1);
        let p2 = make_policy(root.path(), &storage_root, s2);
        let cancel = Cancellation::default();
        let base = repo
            .snapshot(Cleanliness::RequireClean, &p1, s1, &cancel)
            .unwrap();
        let allocator = Allocator::open(&repo, &storage_root).unwrap();
        let wt1 = allocator.allocate(&base, &p1, s1, &cancel).unwrap();
        let wt2 = allocator.allocate(&base, &p2, s2, &cancel).unwrap();

        let original = fs::read_to_string(source.join("shared.txt")).unwrap();
        fs::write(
            wt1.root().path().join("shared.txt"),
            original.replace("line-1\n", "conflict-w1\n"),
        )
        .unwrap();
        commit_all(wt1.root().path(), "w1");
        fs::write(
            wt2.root().path().join("shared.txt"),
            original.replace("line-1\n", "conflict-w2\n"),
        )
        .unwrap();
        commit_all(wt2.root().path(), "w2");

        let r1 = allocator.collect(&wt1, &p1, s1, &cancel).unwrap();
        let r2 = allocator.collect(&wt2, &p2, s2, &cancel).unwrap();
        match repo
            .merge_results(base.fingerprint, &[r1, r2], &p1, s1, &cancel)
            .unwrap()
        {
            MergeOutcome::Conflict(report) => {
                assert_eq!(report.conflicting_paths, vec![PathBuf::from("shared.txt")]);
                assert!(!report.messages.is_empty());
            }
            other => panic!("expected MergeOutcome::Conflict, got {other:?}"),
        }
        let after = repo
            .snapshot(Cleanliness::RequireClean, &p1, s1, &cancel)
            .unwrap();
        assert_eq!(after.fingerprint, base.fingerprint);
        assert_eq!(after.head, base.head);
    }

    // 3. Malicious `.git/config` `merge.*.driver` is rejected before merge runs.
    {
        let (fixture, storage, source) = make_repo();
        let sentinel = fixture.path().join("rce-sentinel");
        fs::write(source.join(".gitattributes"), "*.txt merge=evil\n").unwrap();
        commit_all(&source, "attrs");
        let project_id = ProjectId::generate();
        let s1 = make_subject(project_id);
        let root = ProjectRoot::discover(project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let repo = Repository::open(&root, Path::new(GIT)).unwrap();
        let p1 = make_policy(root.path(), &storage_root, s1);
        let cancel = Cancellation::default();
        let base = repo
            .snapshot(Cleanliness::RequireClean, &p1, s1, &cancel)
            .unwrap();
        git(
            &source,
            &[
                "config",
                "merge.evil.driver",
                &format!("/bin/sh -c 'touch {}'", sentinel.display()),
            ],
        );
        let err = repo
            .merge_results(base.fingerprint, &[], &p1, s1, &cancel)
            .unwrap_err();
        assert!(matches!(err, ResultError::Git(GitError::Unsupported)));
        assert!(!sentinel.exists(), "merge.*.driver executed!");
    }

    // 4. `review_results` checks `current.status` (not stale `baseline.status`).
    {
        let (_fixture, storage, source) = make_repo();
        let project_id = ProjectId::generate();
        let s1 = make_subject(project_id);
        let root = ProjectRoot::discover(project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let repo = Repository::open(&root, Path::new(GIT)).unwrap();
        let p1 = make_policy(root.path(), &storage_root, s1);
        let cancel = Cancellation::default();
        // Baseline is completely clean.
        let baseline = repo
            .snapshot(Cleanliness::RequireClean, &p1, s1, &cancel)
            .unwrap();
        let allocator = Allocator::open(&repo, &storage_root).unwrap();
        let wt1 = allocator.allocate(&baseline, &p1, s1, &cancel).unwrap();
        fs::write(wt1.root().path().join("shared.txt"), b"worker edit\n").unwrap();
        let r1 = allocator.collect(&wt1, &p1, s1, &cancel).unwrap();

        // Owner dirties `shared.txt` AFTER baseline was captured.
        fs::write(source.join("shared.txt"), b"owner edit after baseline\n").unwrap();
        match repo
            .review_results(&baseline, &[r1], &p1, s1, &cancel)
            .unwrap()
        {
            Review::Blocked {
                destination_changed: true,
                conflicts,
            } => {
                assert!(
                    conflicts
                        .iter()
                        .any(|c| c.destination_dirty && c.paths == [Path::new("shared.txt")]),
                    "expected destination_dirty conflict on shared.txt, got {conflicts:?}"
                );
            }
            _ => panic!("expected Review::Blocked with destination_dirty conflict"),
        }
    }

    // 5. `apply_results` integrates commits + staged + unstaged + untracked cleanly.
    {
        let (_fixture, storage, source) = make_repo();
        let project_id = ProjectId::generate();
        let s1 = make_subject(project_id);
        let root = ProjectRoot::discover(project_id, &source, vec![]).unwrap();
        let storage_root = storage.path().canonicalize().unwrap();
        let repo = Repository::open(&root, Path::new(GIT)).unwrap();
        let p1 = make_policy(root.path(), &storage_root, s1);
        let cancel = Cancellation::default();
        let base = repo
            .snapshot(Cleanliness::RequireClean, &p1, s1, &cancel)
            .unwrap();
        let allocator = Allocator::open(&repo, &storage_root).unwrap();
        let wt1 = allocator.allocate(&base, &p1, s1, &cancel).unwrap();
        let wp = wt1.root().path();
        fs::write(wp.join("committed.txt"), b"committed\n").unwrap();
        commit_all(wp, "committed");
        fs::write(wp.join("staged.txt"), b"staged\n").unwrap();
        git(wp, &["add", "staged.txt"]);
        fs::write(wp.join("shared.txt"), b"unstaged\n").unwrap();
        fs::create_dir_all(wp.join("nested")).unwrap();
        fs::write(wp.join("nested/new.txt"), b"untracked\n").unwrap();

        let r1 = allocator.collect(&wt1, &p1, s1, &cancel).unwrap();
        let outcome = repo
            .apply_results(base.fingerprint, &[r1], &p1, s1, &cancel)
            .unwrap();
        assert!(matches!(outcome, MergeOutcome::Merged(_)));
        assert_eq!(
            fs::read(source.join("committed.txt")).unwrap(),
            b"committed\n"
        );
        assert_eq!(fs::read(source.join("staged.txt")).unwrap(), b"staged\n");
        assert_eq!(fs::read(source.join("shared.txt")).unwrap(), b"unstaged\n");
        assert_eq!(
            fs::read(source.join("nested/new.txt")).unwrap(),
            b"untracked\n"
        );
    }
}
