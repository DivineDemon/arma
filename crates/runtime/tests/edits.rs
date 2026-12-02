use std::{
    fs,
    num::NonZeroU32,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    thread,
};

use arma_domain::{
    AttemptId, LeaseId, ProjectId, RootTaskId, SchemaVersion, Sha256Digest, ToolCallId,
};
use arma_runtime::{
    paths::{
        ProjectRoot,
        edits::{self, ByteEdit, EditError},
    },
    permissions::{Grants, PermissionPolicy, Subject},
    project_tools,
    tools::{ToolContext, ToolRegistry, ToolRequest},
};
use serde_json::json;
use sha2::{Digest, Sha256};

fn hash(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

struct Fixture {
    _temp: tempfile::TempDir,
    directory: PathBuf,
    root: ProjectRoot,
    subject: Subject,
    policy: PermissionPolicy,
}

fn fixture() -> Fixture {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("repo");
    fs::create_dir_all(directory.join(".git")).unwrap();
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root =
        ProjectRoot::discover(subject.project_id, &directory, vec!["private".into()]).unwrap();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().into()],
            write: vec![root.path().into()],
            tool: ["write", "patch"]
                .map(|name| project_tools::identity(name, hash(b"fixture")))
                .into(),
            ..Grants::default()
        },
    )
    .unwrap();
    Fixture {
        _temp: temp,
        directory,
        root,
        subject,
        policy,
    }
}

fn edit(start: usize, end: usize, replacement: &str) -> ByteEdit {
    ByteEdit {
        start,
        end,
        replacement: replacement.into(),
    }
}

#[test]
fn dispatches_create_and_patch_and_preserves_mode() {
    let fixture = fixture();
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, Arc::new(fixture.root), hash(b"fixture")).unwrap();
    let invoke = |name, args: serde_json::Value| {
        registry.invoke(
            ToolRequest {
                id: ToolCallId::generate(),
                name,
                schema_version: SchemaVersion::V1,
                arguments: &serde_json::to_vec(&args).unwrap(),
            },
            ToolContext {
                policy: &fixture.policy,
                subject: fixture.subject,
            },
        )
    };
    let args = json!({"path":"file", "expected":{"kind":"absent"}, "content":"one two three"});
    let created = invoke("write", args.clone()).unwrap();
    assert!(invoke("write", args).is_err());
    let target = fixture.directory.join("file");
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::set_permissions(&target, fs::Permissions::from_mode(0o751)).unwrap();
    let result = invoke(
        "patch",
        json!({
            "path":"file", "sha256":created.result()["sha256"], "edits":[
                {"start":0,"end":3,"replacement":"ONE"}, {"start":8,"end":13,"replacement":"THREE"}
            ]
        }),
    )
    .unwrap();
    assert_eq!(result.result()["sha256"], json!(hash(b"ONE two THREE")));
    assert_eq!(fs::read(&target).unwrap(), b"ONE two THREE");
    assert_eq!(
        fs::metadata(target).unwrap().permissions().mode() & 0o777,
        0o751
    );
}

#[test]
fn stale_malformed_oversize_and_unconfined_edits_have_no_effect() {
    let fixture = fixture();
    let root = &fixture.root;
    let target = Path::new("file");
    let base = b"abcdefgh";
    let expected = hash(base);
    fs::write(fixture.directory.join(target), base).unwrap();
    let patch = |sha, edits: &[ByteEdit]| {
        root.patch_file(target, sha, edits, &fixture.policy, fixture.subject)
    };
    assert!(matches!(
        patch(hash(b"stale"), &[edit(0, 2, "X")]),
        Err(EditError::Conflict)
    ));
    assert!(matches!(
        patch(expected, &[edit(0, 2, "X"), edit(1, 3, "Y")]),
        Err(EditError::InvalidPatch)
    ));
    assert!(matches!(
        patch(expected, &[edit(0, 2, "X"), edit(7, 9, "Y")]),
        Err(EditError::InvalidPatch)
    ));
    assert!(matches!(
        patch(expected, &[edit(0, 2, &"x".repeat(1024 * 1024))]),
        Err(EditError::TooLarge)
    ));
    let outside = fixture._temp.path().join("external");
    fs::write(&outside, base).unwrap();
    symlink(&outside, fixture.directory.join("alias")).unwrap();
    for path in ["alias", "../external", "private", ".arma-write-example"] {
        assert!(
            root.write_file(
                Path::new(path),
                Some(expected),
                b"change",
                &fixture.policy,
                fixture.subject
            )
            .is_err()
        );
    }
    assert_eq!(fs::read(&outside).unwrap(), base);
    assert_eq!(fs::read(fixture.directory.join(target)).unwrap(), base);
    assert!(!fs::read_dir(&fixture.directory).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".arma-write-")
    }));
}

#[test]
fn competing_writes_with_the_same_base_commit_once() {
    let fixture = fixture();
    let other_root =
        ProjectRoot::discover(fixture.subject.project_id, &fixture.directory, vec![]).unwrap();
    fs::write(fixture.directory.join("file"), b"base").unwrap();
    let barrier = Barrier::new(2);
    let run = |root: &ProjectRoot, content: &[u8]| {
        barrier.wait();
        root.write_file(
            Path::new("file"),
            Some(hash(b"base")),
            content,
            &fixture.policy,
            fixture.subject,
        )
    };
    thread::scope(|scope| {
        let first = scope.spawn(|| run(&fixture.root, b"first"));
        let second = scope.spawn(|| run(&other_root, b"second"));
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(EditError::Conflict)))
                .count(),
            1
        );
    });
    let bytes = fs::read(fixture.directory.join("file")).unwrap();
    assert!(bytes == b"first" || bytes == b"second");
}
