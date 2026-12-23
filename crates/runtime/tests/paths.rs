use std::{fs, io::Read, num::NonZeroU32, os::unix::fs::symlink, path::Path};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
use arma_runtime::{
    paths::{PathError, ProjectRoot},
    permissions::{Denial, Grants, Operation, PermissionPolicy, Subject},
};
use tempfile::TempDir;

fn owner() -> Subject {
    Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    }
}

fn workspace() -> (TempDir, Subject, ProjectRoot, PermissionPolicy) {
    let fixture = tempfile::tempdir().unwrap();
    let repo = fixture.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir(repo.join("src")).unwrap();
    fs::write(repo.join("src/main.rs"), b"project source").unwrap();
    let owner = owner();
    let root = ProjectRoot::discover(
        owner.project_id,
        &repo.join("src"),
        vec!["src/private".into()],
    )
    .unwrap();
    assert_eq!(root.path(), repo.canonicalize().unwrap());
    let grants = Grants {
        read: vec![root.path().into()],
        write: vec![root.path().join("src")],
        ..Grants::default()
    };
    let policy = PermissionPolicy::new(NonZeroU32::MIN, owner, grants).unwrap();
    (fixture, owner, root, policy)
}

#[test]
fn reads_and_creates_regular_files_with_current_grants() {
    let (_fixture, owner, root, policy) = workspace();
    let mut contents = String::new();
    root.open_read(Path::new("src/main.rs"), &policy, owner)
        .unwrap()
        .read_to_string(&mut contents)
        .unwrap();
    assert_eq!(contents, "project source");

    root.create_empty_file(Path::new("src/new.rs"), &policy, owner)
        .unwrap();
    assert!(root.path().join("src/new.rs").is_file());
    assert!(matches!(
        root.create_empty_file(Path::new("src/main.rs"), &policy, owner),
        Err(PathError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists
    ));
    assert_eq!(
        fs::read(root.path().join("src/main.rs")).unwrap(),
        b"project source"
    );
    assert!(matches!(
        root.create_empty_file(Path::new("new.rs"), &policy, owner),
        Err(PathError::Permission(Denial::OutsideGrant(
            Operation::Write
        )))
    ));
    assert!(matches!(
        root.create_empty_file(
            Path::new("src/wrong-lease"),
            &policy,
            Subject {
                lease_id: LeaseId::generate(),
                ..owner
            },
        ),
        Err(PathError::Permission(Denial::SubjectMismatch))
    ));
    assert!(!root.path().join("new.rs").exists());
    assert!(!root.path().join("src/wrong-lease").exists());
}

#[test]
fn traversal_symlinks_and_hard_links_leave_external_targets_untouched() {
    let (fixture, owner, root, policy) = workspace();
    let outside = fixture.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("sentinel"), b"protected").unwrap();
    let src = root.path().join("src");
    symlink(&outside, src.join("portal")).unwrap();
    symlink("main.rs", src.join("alias")).unwrap();
    symlink(outside.join("new"), src.join("dangling")).unwrap();
    fs::hard_link(outside.join("sentinel"), src.join("hard")).unwrap();

    for path in [
        Path::new("src/../../outside/new"),
        Path::new("src/portal/new"),
        Path::new("src/dangling"),
        Path::new("src/alias"),
        Path::new("src/hard"),
        &outside.join("new"),
    ] {
        assert!(
            root.create_empty_file(path, &policy, owner).is_err(),
            "{path:?}"
        );
    }
    for path in ["src/portal/sentinel", "src/alias", "src/hard"] {
        assert!(
            root.open_read(Path::new(path), &policy, owner).is_err(),
            "{path}"
        );
    }
    assert_eq!(fs::read(outside.join("sentinel")).unwrap(), b"protected");
    assert!(!outside.join("new").exists());
}

#[test]
fn replaced_parent_or_root_cannot_redirect_a_write() {
    let (fixture, owner, root, policy) = workspace();
    let outside = fixture.path().join("outside");
    let old_source = fixture.path().join("old-src");
    fs::create_dir(&outside).unwrap();
    fs::rename(root.path().join("src"), &old_source).unwrap();
    symlink(&outside, root.path().join("src")).unwrap();
    assert!(
        root.create_empty_file(Path::new("src/new"), &policy, owner)
            .is_err()
    );
    assert!(!outside.join("new").exists());
    assert!(!old_source.join("new").exists());

    let old_root = fixture.path().join("old-repo");
    fs::rename(root.path(), &old_root).unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    assert!(matches!(
        root.create_empty_file(Path::new("src/new"), &policy, owner),
        Err(PathError::RootChanged)
    ));
    assert!(!root.path().join("src/new").exists());
}

#[test]
fn nested_worktrees_and_bare_repositories_are_boundaries() {
    let (fixture, owner, root, policy) = workspace();
    let src = root.path().join("src");
    let nested = src.join("nested");
    let bare = src.join("mirror");
    let worktree = src.join("linked");
    fs::create_dir_all(nested.join(".git")).unwrap();
    fs::create_dir_all(bare.join("objects")).unwrap();
    fs::write(bare.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::create_dir(&worktree).unwrap();
    fs::write(
        worktree.join(".git"),
        b"gitdir: ../../.git/worktrees/linked\n",
    )
    .unwrap();

    for dir in [&nested, &bare, &worktree] {
        fs::write(dir.join("existing"), b"nested").unwrap();
        let relative = dir.strip_prefix(root.path()).unwrap();
        assert!(matches!(
            root.open_read(&relative.join("existing"), &policy, owner),
            Err(PathError::RepositoryBoundary)
        ));
        assert!(matches!(
            root.create_empty_file(&relative.join("new"), &policy, owner),
            Err(PathError::RepositoryBoundary)
        ));
        assert!(!dir.join("new").exists());
    }
    let selected = ProjectRoot::discover(ProjectId::generate(), &worktree, vec![]).unwrap();
    assert_eq!(selected.path(), worktree);
    let selected = ProjectRoot::discover(ProjectId::generate(), &nested, vec![]).unwrap();
    assert_eq!(selected.path(), nested);
    assert!(matches!(
        ProjectRoot::discover(ProjectId::generate(), &bare, vec![]),
        Err(PathError::RepositoryBoundary)
    ));
    assert!(matches!(
        ProjectRoot::discover(ProjectId::generate(), fixture.path(), vec![]),
        Err(PathError::NoProject)
    ));
}

#[test]
fn excludes_credentials_metadata_and_configured_subtrees() {
    let (_fixture, owner, root, policy) = workspace();
    fs::create_dir(root.path().join("src/private")).unwrap();
    fs::create_dir(root.path().join(".arma")).unwrap();
    for path in [
        ".git/config",
        ".arma/journal",
        "src/private/token",
        "src/.ENV",
        "src/.env.production",
        "src/client.PEM",
        "src/state.sqlite-wal",
    ] {
        fs::write(root.path().join(path), b"secret").unwrap();
        assert!(matches!(
            root.open_read(Path::new(path), &policy, owner),
            Err(PathError::Excluded)
        ));
        assert!(matches!(
            root.create_empty_file(Path::new(path), &policy, owner),
            Err(PathError::Excluded)
        ));
    }
    root.create_empty_file(Path::new("src/.env.example"), &policy, owner)
        .unwrap();
    assert!(
        root.open_read(Path::new("src/.env.example"), &policy, owner)
            .is_ok()
    );
    assert!(
        root.open_read(Path::new("src/PRIVATE/token"), &policy, owner)
            .is_err()
    );
    assert!(
        root.create_empty_file(Path::new("src/PRIVATE/new"), &policy, owner)
            .is_err()
    );
    assert!(!root.path().join("src/private/new").exists());
    assert!(matches!(
        ProjectRoot::discover(owner.project_id, root.path(), vec!["../invalid".into()]),
        Err(PathError::InvalidPath)
    ));
}

#[test]
fn repeated_read_write_patch_cycle_stays_confined_across_nested_directories() {
    use arma_runtime::paths::edits::ByteEdit;

    let (_fixture, owner, root, policy) = workspace();
    root.create_directories(Path::new("src/nested/deep"), &policy, owner)
        .unwrap();
    let target = Path::new("src/nested/deep/module.rs");

    let created = root
        .write_file(
            target,
            None,
            b"pub fn value() -> u32 { 1 }\n",
            &policy,
            owner,
        )
        .unwrap();
    let mut read_back = String::new();
    root.open_read(target, &policy, owner)
        .unwrap()
        .read_to_string(&mut read_back)
        .unwrap();
    assert_eq!(read_back, "pub fn value() -> u32 { 1 }\n");

    let updated = root
        .write_file(
            target,
            Some(created.sha256),
            b"pub fn value() -> u32 { 2 }\n",
            &policy,
            owner,
        )
        .unwrap();
    let patched = root
        .patch_file(
            target,
            updated.sha256,
            &[ByteEdit {
                start: 24,
                end: 25,
                replacement: "42".into(),
            }],
            &policy,
            owner,
        )
        .unwrap();
    assert_eq!(patched.bytes, 29);

    read_back.clear();
    root.open_read(target, &policy, owner)
        .unwrap()
        .read_to_string(&mut read_back)
        .unwrap();
    assert_eq!(read_back, "pub fn value() -> u32 { 42 }\n");
}
