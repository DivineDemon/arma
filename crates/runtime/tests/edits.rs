use std::{
    fs,
    num::NonZeroU32,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    thread,
    time::Duration,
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

#[test]
fn patch_rejects_offsets_inside_multibyte_characters_without_mutation() {
    let fixture = fixture();
    let target = Path::new("utf8.txt");
    let text = "éa🦀b";
    let base = text.as_bytes();
    fs::write(fixture.directory.join(target), base).unwrap();
    let expected = hash(base);
    let patch = |sha, edits: &[ByteEdit]| {
        fixture
            .root
            .patch_file(target, sha, edits, &fixture.policy, fixture.subject)
    };

    let e_start = text.find('é').unwrap();
    let e_inside = e_start + 1;
    assert!(!text.is_char_boundary(e_inside));
    let crab_start = text.find('🦀').unwrap();
    let crab_inside = crab_start + 1;
    let crab_last_continuation = crab_start + 3;
    assert!(!text.is_char_boundary(crab_inside));
    assert!(!text.is_char_boundary(crab_last_continuation));

    // Start lands inside `é`.
    assert!(matches!(
        patch(expected, &[edit(e_inside, e_inside, "X")]),
        Err(EditError::InvalidPatch)
    ));
    // End lands inside `🦀`.
    assert!(matches!(
        patch(expected, &[edit(0, crab_inside, "X")]),
        Err(EditError::InvalidPatch)
    ));
    // Both boundaries valid but the end cuts the final byte of `🦀`.
    assert!(matches!(
        patch(expected, &[edit(e_start, crab_last_continuation, "Z")]),
        Err(EditError::InvalidPatch)
    ));

    // Rejected patches never mutate the file.
    assert_eq!(fs::read(fixture.directory.join(target)).unwrap(), base);

    // A boundary-aligned edit succeeds and preserves the remaining characters.
    let result = patch(expected, &[edit(0, 2, "E")]).unwrap();
    let expected_bytes = "Ea🦀b".as_bytes();
    assert_eq!(
        fs::read(fixture.directory.join(target)).unwrap(),
        expected_bytes
    );
    assert_eq!(result.sha256, hash(expected_bytes));
    assert_eq!(result.bytes, expected_bytes.len());
}

#[test]
fn same_path_writes_block_on_held_lock_but_unrelated_paths_do_not() {
    let fixture = fixture();
    let dir = &fixture.directory;
    fs::write(dir.join("same"), b"same-base").unwrap();
    fs::write(dir.join("other"), b"other-base").unwrap();

    let same_lock = edits::path_write_lock_file(&dir.join("same"));
    let other_lock = edits::path_write_lock_file(&dir.join("other"));
    assert_ne!(same_lock, other_lock);
    // Lock artifacts live outside the project tree.
    assert!(!same_lock.starts_with(dir));
    assert!(
        same_lock
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("arma-write-")
    );

    // Simulate another process/handle holding the cross-process lock for `same`.
    fs::create_dir_all(same_lock.parent().unwrap()).unwrap();
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&same_lock)
        .unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();

    thread::scope(|scope| {
        let blocked = scope.spawn(|| {
            fixture.root.write_file(
                Path::new("same"),
                Some(hash(b"same-base")),
                b"same-new",
                &fixture.policy,
                fixture.subject,
            )
        });

        // Give the writer time to reach the lock; a correct per-path lock must
        // keep it blocked rather than completing the write.
        thread::sleep(Duration::from_millis(250));
        assert!(
            !blocked.is_finished(),
            "same-path writer must block while the path lock is held"
        );

        // An unrelated path uses a different lock and must commit immediately.
        fixture
            .root
            .write_file(
                Path::new("other"),
                Some(hash(b"other-base")),
                b"other-new",
                &fixture.policy,
                fixture.subject,
            )
            .unwrap();
        assert_eq!(fs::read(dir.join("other")).unwrap(), b"other-new");

        // Release the held lock; the blocked same-path writer then commits.
        drop(held);
        let result = blocked.join().unwrap();
        assert!(result.is_ok(), "blocked write: {:?}", result.err());
        assert_eq!(fs::read(dir.join("same")).unwrap(), b"same-new");
    });

    // No lock files are ever created inside the project tree.
    assert!(!fs::read_dir(dir).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".lock")
    }));
}

#[test]
fn distinct_paths_write_concurrently_and_all_commit() {
    let fixture = fixture();
    let count = 8;
    for index in 0..count {
        fs::write(fixture.directory.join(format!("file-{index}")), b"base").unwrap();
    }
    let barrier = Barrier::new(count);
    let run = |index: usize, content: &[u8]| {
        barrier.wait();
        fixture.root.write_file(
            Path::new(&format!("file-{index}")),
            Some(hash(b"base")),
            content,
            &fixture.policy,
            fixture.subject,
        )
    };
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for index in 0..count {
            handles.push(scope.spawn(move || run(index, format!("content-{index}").as_bytes())));
        }
        for (index, handle) in handles.into_iter().enumerate() {
            let result = handle.join().unwrap();
            assert!(result.is_ok(), "write {index} failed: {:?}", result.err());
            assert_eq!(
                fs::read(fixture.directory.join(format!("file-{index}"))).unwrap(),
                format!("content-{index}").as_bytes()
            );
        }
    });
}

#[test]
fn patch_utf8_boundary_matrix_matches_reference_splice() {
    let fixture = fixture();
    let target = Path::new("utf8.txt");
    let bases = ["éa🦀b", "中xé", "aé🦀中b\nc", "plain", "é"];
    for base in bases {
        let bytes = base.as_bytes();
        let text = std::str::from_utf8(bytes).unwrap();
        let expected = hash(bytes);
        for start in 0..=bytes.len() {
            for end in start..=bytes.len() {
                fs::write(fixture.directory.join(target), bytes).unwrap();
                let edits = [edit(start, end, "R")];
                let outcome = fixture.root.patch_file(
                    target,
                    expected,
                    &edits,
                    &fixture.policy,
                    fixture.subject,
                );
                if text.is_char_boundary(start) && text.is_char_boundary(end) {
                    let result = outcome.expect("boundary edit must succeed");
                    let mut expected_content = String::new();
                    expected_content.push_str(&text[..start]);
                    expected_content.push('R');
                    expected_content.push_str(&text[end..]);
                    assert_eq!(
                        fs::read(fixture.directory.join(target)).unwrap(),
                        expected_content.as_bytes()
                    );
                    assert_eq!(result.sha256, hash(expected_content.as_bytes()));
                    assert_eq!(result.bytes, expected_content.len());
                } else {
                    assert!(
                        matches!(outcome, Err(EditError::InvalidPatch)),
                        "offset {start}..{end} in {base:?} must be rejected"
                    );
                    assert_eq!(fs::read(fixture.directory.join(target)).unwrap(), bytes);
                }
            }
        }
    }
}

#[test]
fn lock_directory_is_per_user() {
    let fixture = fixture();
    let target = Path::new("locked.txt");
    let lock = edits::path_write_lock_file(&fixture.directory.join(target));
    let lock_dir = lock.parent().unwrap();
    let dir_name = lock_dir.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        dir_name.starts_with("arma-write-locks-"),
        "lock directory must be per-user, got {dir_name}"
    );
}

#[test]
fn lock_file_symlink_is_rejected() {
    let fixture = fixture();
    let target = Path::new("b.txt");
    // Compute the lock path for the target without creating anything.
    let lock = edits::path_write_lock_file(&fixture.directory.join(target));
    let lock_dir = lock.parent().unwrap();
    fs::create_dir_all(lock_dir).unwrap();
    // Replace the (not yet existing) lock file with a symlink to a decoy.
    let decoy = tempfile::tempdir().unwrap();
    let decoy_file = decoy.path().join("decoy");
    fs::write(&decoy_file, b"decoy").unwrap();
    fs::set_permissions(&decoy_file, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&decoy_file, &lock).unwrap();

    // The write must fail at lock acquisition and must not touch the
    // symlink target or create the target file.
    let result = fixture
        .root
        .write_file(target, None, b"x", &fixture.policy, fixture.subject);
    let error = match &result {
        Err(error) => error,
        Ok(_) => panic!("symlinked lock file must be rejected"),
    };
    assert!(
        matches!(error, EditError::Io(_)),
        "expected an I/O error from the symlinked lock file, got {error}"
    );
    assert_eq!(fs::read(&decoy_file).unwrap(), b"decoy");
    assert!(!fixture.directory.join(target).exists());
}

#[test]
fn patch_binary_base_keeps_raw_byte_offsets() {
    let fixture = fixture();
    let target = Path::new("bin.dat");
    let base = b"a\x00b\xffc";
    fs::write(fixture.directory.join(target), base).unwrap();
    // The base is not valid UTF-8, so offsets are raw bytes: an offset
    // inside a multi-byte-looking sequence is not a character boundary.
    let edits = [edit(1, 2, "X")];
    let result = fixture
        .root
        .patch_file(target, hash(base), &edits, &fixture.policy, fixture.subject)
        .unwrap();
    let expected_bytes = b"aXb\xffc";
    assert_eq!(
        fs::read(fixture.directory.join(target)).unwrap(),
        expected_bytes
    );
    assert_eq!(result.sha256, hash(expected_bytes));
    assert_eq!(result.bytes, expected_bytes.len());
}

#[test]
fn cleanup_removes_stale_stage_files_and_keeps_other_entries() {
    let fixture = fixture();
    let dir = &fixture.directory;
    fs::write(dir.join("keep.txt"), b"keep").unwrap();
    fs::write(dir.join(".arma-write-stale"), b"stale").unwrap();
    fs::create_dir_all(dir.join("nested")).unwrap();
    fs::write(dir.join("nested/.arma-write-nested"), b"nested").unwrap();
    fs::write(dir.join("nested/keep2.txt"), b"keep2").unwrap();
    // A symlink posing as a stage entry is unlinked itself (via the confined
    // parent fd) but its out-of-tree target is never followed or removed.
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("outside.txt");
    fs::write(&outside_file, b"outside").unwrap();
    symlink(&outside_file, dir.join(".arma-write-link")).unwrap();
    fixture.root.cleanup_stale_stages().unwrap();
    assert!(!dir.join(".arma-write-stale").exists());
    assert!(!dir.join("nested/.arma-write-nested").exists());
    assert!(dir.join("keep.txt").exists());
    assert!(dir.join("nested/keep2.txt").exists());
    assert!(
        !dir.join(".arma-write-link").exists(),
        "the stage symlink itself must be unlinked"
    );
    assert_eq!(fs::read(&outside_file).unwrap(), b"outside");
}

#[test]
fn cleanup_unlinks_stage_symlink_to_tmp_marker_without_touching_target() {
    let fixture = fixture();
    let dir = &fixture.directory;
    // A marker outside the project tree (the brief's /tmp/<marker> shape;
    // use a tempdir so the test stays hermetic and parallel-safe).
    let marker_dir = tempfile::tempdir().unwrap();
    let marker = marker_dir.path().join("arma-gauntlet-marker");
    fs::write(&marker, b"do-not-delete").unwrap();
    let link = dir.join(".arma-write-evil");
    symlink(&marker, &link).unwrap();

    fixture.root.cleanup_stale_stages().unwrap();

    assert!(!link.exists(), "the symlink entry must be removed");
    // `link.exists()` follows the link; assert on the link itself too.
    assert!(
        fs::symlink_metadata(&link).is_err(),
        "no symlink or target may remain at the stage name"
    );
    assert_eq!(
        fs::read(&marker).unwrap(),
        b"do-not-delete",
        "the external marker must be untouched"
    );
}

#[test]
fn cleanup_removes_a_stage_after_its_writer_unlocks() {
    let fixture = fixture();
    let dir = &fixture.directory;
    let stage = dir.join(".arma-write-lifecycle");
    fs::write(&stage, b"held-then-freed").unwrap();
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stage)
        .unwrap();
    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive).unwrap();

    // While locked: cleanup spares it.
    fixture.root.cleanup_stale_stages().unwrap();
    assert!(stage.exists(), "locked stage survives cleanup");

    // Release the lock (close the fd), then cleanup removes it.
    drop(file);
    fixture.root.cleanup_stale_stages().unwrap();
    assert!(!stage.exists(), "unlocked stale stage is removed");
}

#[test]
fn cleanup_skips_stage_files_under_excluded_directories() {
    let fixture = fixture();
    let dir = &fixture.directory;
    // The fixture excludes the `private` path prefix.
    fs::create_dir_all(dir.join("private/deep")).unwrap();
    let hidden_stage = dir.join("private/.arma-write-secret");
    fs::write(&hidden_stage, b"x").unwrap();
    let deep_stage = dir.join("private/deep/.arma-write-deep");
    fs::write(&deep_stage, b"x").unwrap();
    // A stage outside the excluded prefix is still cleaned.
    let visible_stage = dir.join(".arma-write-visible");
    fs::write(&visible_stage, b"x").unwrap();

    fixture.root.cleanup_stale_stages().unwrap();

    assert!(
        hidden_stage.exists(),
        "stage under an excluded root must be skipped"
    );
    assert!(deep_stage.exists(), "nested excluded stage must be skipped");
    assert!(!visible_stage.exists(), "visible stale stage is removed");
}

#[test]
fn cleanup_handles_stage_symlink_inside_nested_directory() {
    let fixture = fixture();
    let dir = &fixture.directory;
    let target_dir = tempfile::tempdir().unwrap();
    let target = target_dir.path().join("nested-target");
    fs::write(&target, b"nested-outside").unwrap();
    fs::create_dir_all(dir.join("work")).unwrap();
    let link = dir.join("work/.arma-write-link");
    symlink(&target, &link).unwrap();

    fixture.root.cleanup_stale_stages().unwrap();

    assert!(fs::symlink_metadata(&link).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"nested-outside");
}

#[test]
fn cleanup_leaves_stage_files_held_by_a_live_writer() {
    let fixture = fixture();
    let dir = &fixture.directory;
    let stage = dir.join(".arma-write-held");
    fs::write(&stage, b"held").unwrap();
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&stage)
        .unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();
    fs::write(dir.join(".arma-write-stale"), b"stale").unwrap();
    fixture.root.cleanup_stale_stages().unwrap();
    assert!(stage.exists(), "stage held by a live writer must be left");
    assert!(!dir.join(".arma-write-stale").exists());
}

#[test]
fn cleanup_removes_nothing_outside_stage_entries() {
    let fixture = fixture();
    let dir = &fixture.directory;
    fs::write(dir.join("ordinary.txt"), b"ordinary").unwrap();
    fs::write(dir.join(".gitignore"), b"ordinary.txt\n").unwrap();
    fixture.root.cleanup_stale_stages().unwrap();
    assert!(dir.join("ordinary.txt").exists());
    assert!(dir.join(".gitignore").exists());
}
