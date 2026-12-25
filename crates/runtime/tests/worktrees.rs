use std::{
    fs, num::NonZeroU32, os::unix::fs::PermissionsExt, path::Path, process::Command, thread,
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
