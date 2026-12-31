use std::{
    fs,
    num::{NonZeroU32, NonZeroUsize},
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
        PathError, ProjectRoot,
        edits::{self, ByteEdit, EditError},
    },
    permissions::{Grants, PermissionPolicy, Subject},
    project_tools,
    tools::{ToolContext, ToolError, ToolRegistry, ToolRequest},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn hash(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

struct Fixture {
    _temp: tempfile::TempDir,
    directory: PathBuf,
    root: Arc<ProjectRoot>,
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
            tool: [
                "write",
                "patch",
                "anchored_edit",
                "delete",
                "rename",
                "mkdir",
            ]
            .map(|name| project_tools::identity(name, hash(b"fixture")))
            .into(),
            ..Grants::default()
        },
    )
    .unwrap();
    Fixture {
        _temp: temp,
        directory,
        root: Arc::new(root),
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
    edits::register(&mut registry, fixture.root.clone(), hash(b"fixture")).unwrap();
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

    let same_lock = edits::path_write_lock_file(&fixture.root.path().join("same"));
    let other_lock = edits::path_write_lock_file(&fixture.root.path().join("other"));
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
    let lock = edits::path_write_lock_file(&fixture.root.path().join(target));
    let lock_dir = lock.parent().unwrap();
    let dir_name = lock_dir.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        dir_name.starts_with("arma-write-locks-"),
        "lock directory must be per-user, got {dir_name}"
    );
}

#[test]
fn lock_keys_fold_unicode_aliases_and_do_not_follow_symlinks() {
    let fixture = fixture();
    let root = fixture.root.path();
    let target = root.join("target.txt");
    fs::write(&target, b"hello\n").unwrap();
    let link = root.join("link.txt");
    symlink("target.txt", &link).unwrap();

    // Symlinked path must lock the link path itself, not follow to target.
    assert_ne!(
        edits::path_write_lock_file(&link),
        edits::path_write_lock_file(&target)
    );

    // APFS case and NFC/NFD aliases must share one lock file.
    let nfc_mixed = root.join("Src/Caf\u{00e9}.rs");
    let nfd_lower = root.join("src/cafe\u{0301}.rs");
    assert_eq!(
        edits::path_write_lock_file(&nfc_mixed),
        edits::path_write_lock_file(&nfd_lower)
    );
}

#[test]
fn anchored_edit_rejects_nul_bytes_in_base_or_replacement() {
    let fixture = fixture();
    let path = Path::new("nul-test.txt");
    let text = b"alpha\nbeta\n";
    fs::write(fixture.directory.join(path), text).unwrap();

    let err = fixture
        .root
        .anchored_edit(
            path,
            hash(text),
            nz(1),
            nz(1),
            hash(b"alpha\n"),
            "alpha\0bad\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap_err();
    assert!(matches!(err, edits::EditError::InvalidRange));

    let binary = b"alpha\0beta\n";
    fs::write(fixture.directory.join(path), binary).unwrap();
    let err = fixture
        .root
        .anchored_edit(
            path,
            hash(binary),
            nz(1),
            nz(1),
            hash(binary),
            "clean\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap_err();
    assert!(matches!(err, edits::EditError::InvalidRange));
}

#[test]
fn lock_file_symlink_is_rejected() {
    let fixture = fixture();
    let target = Path::new("b.txt");
    // Compute the lock path for the target without creating anything.
    let lock = edits::path_write_lock_file(&fixture.root.path().join(target));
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

fn backdate_stale(path: &Path) {
    let past = rustix::fs::Timespec {
        tv_sec: 1_000_000_000,
        tv_nsec: 0,
    };
    let times = rustix::fs::Timestamps {
        last_access: past,
        last_modification: past,
    };
    rustix::fs::utimensat(
        rustix::fs::CWD,
        path,
        &times,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap();
}

#[test]
fn cleanup_removes_stale_stage_files_and_keeps_other_entries() {
    let fixture = fixture();
    let dir = &fixture.directory;
    fs::write(dir.join("keep.txt"), b"keep").unwrap();
    fs::write(dir.join(".arma-write-stale"), b"stale").unwrap();
    backdate_stale(&dir.join(".arma-write-stale"));
    fs::create_dir_all(dir.join("nested")).unwrap();
    fs::write(dir.join("nested/.arma-write-nested"), b"nested").unwrap();
    backdate_stale(&dir.join("nested/.arma-write-nested"));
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
    backdate_stale(&stage);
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
    backdate_stale(&visible_stage);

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
    backdate_stale(&stage);
    fs::write(dir.join(".arma-write-stale"), b"stale").unwrap();
    backdate_stale(&dir.join(".arma-write-stale"));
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

// ---------------------------------------------------------------------------
// Todo 2.4: shared helpers
// ---------------------------------------------------------------------------

fn nz(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}

/// Invoke a registered tool and return the encoded result value.
fn invoke_tool(
    registry: &ToolRegistry,
    policy: &PermissionPolicy,
    subject: Subject,
    name: &str,
    arguments: Value,
) -> Result<Value, ToolError> {
    let arguments = serde_json::to_vec(&arguments).unwrap();
    let response = registry.invoke(
        ToolRequest {
            id: ToolCallId::generate(),
            name,
            schema_version: SchemaVersion::V1,
            arguments: &arguments,
        },
        ToolContext { policy, subject },
    )?;
    Ok(response.result().clone())
}

fn registry_with_fixture(fixture: &Fixture) -> ToolRegistry {
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, fixture.root.clone(), hash(b"fixture")).unwrap();
    registry
}

// ---------------------------------------------------------------------------
// A. anchored_edit
// ---------------------------------------------------------------------------

#[test]
fn anchored_edit_replaces_a_single_line_including_its_newline() {
    let fixture = fixture();
    let path = Path::new("lines.txt");
    let base = b"one\ntwo\nthree\nfour\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    let result = fixture
        .root
        .anchored_edit(
            path,
            hash(base),
            nz(2),
            nz(2),
            // Line 2's exact span is `two\n`, newline included.
            hash(b"two\n"),
            "TWO\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();

    let expected = b"one\nTWO\nthree\nfour\n";
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), expected);
    assert_eq!(result.sha256, hash(expected));
    assert_eq!(result.bytes, expected.len());
    assert_eq!(result.path, path);
}

#[test]
fn anchored_edit_replaces_a_multi_line_range() {
    let fixture = fixture();
    let path = Path::new("multi.txt");
    let base = b"a\nb\nc\nd\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    let result = fixture
        .root
        .anchored_edit(
            path,
            hash(base),
            nz(2),
            nz(3),
            // Lines 2..=3 span `b\nc\n` contiguously.
            hash(b"b\nc\n"),
            "B\nC\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();

    let expected = b"a\nB\nC\nd\n";
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), expected);
    assert_eq!(result.sha256, hash(expected));
}

#[test]
fn anchored_edit_handles_crlf_line_endings() {
    let fixture = fixture();
    let path = Path::new("crlf.txt");
    let base = b"one\r\ntwo\r\nthree\r\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    fixture
        .root
        .anchored_edit(
            path,
            hash(base),
            nz(2),
            nz(2),
            // The anchor keeps the CR and LF of the CRLF terminator.
            hash(b"two\r\n"),
            "TWO\r\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();

    assert_eq!(
        fs::read(fixture.directory.join(path)).unwrap(),
        b"one\r\nTWO\r\nthree\r\n"
    );
}

#[test]
fn anchored_edit_handles_multibyte_utf8() {
    let fixture = fixture();
    let path = Path::new("unicode.txt");
    let base = "é\n🦀\n中\n";
    fs::write(fixture.directory.join(path), base.as_bytes()).unwrap();

    fixture
        .root
        .anchored_edit(
            path,
            hash(base.as_bytes()),
            nz(2),
            nz(2),
            hash("🦀\n".as_bytes()),
            "Crab\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();

    let expected = "é\nCrab\n中\n";
    assert_eq!(
        fs::read(fixture.directory.join(path)).unwrap(),
        expected.as_bytes()
    );
}

#[test]
fn anchored_edit_wrong_anchor_is_rejected_without_mutation() {
    let fixture = fixture();
    let path = Path::new("anchor.txt");
    let base = b"one\ntwo\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    let result = fixture.root.anchored_edit(
        path,
        hash(base),
        nz(1),
        nz(1),
        hash(b"one"), // missing the trailing newline: wrong exact span
        "1\n",
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(result, Err(EditError::AnchorMismatch)));
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), base);
}

#[test]
fn anchored_edit_wrong_base_digest_conflicts_without_mutation() {
    let fixture = fixture();
    let path = Path::new("base.txt");
    let base = b"one\ntwo\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    let result = fixture.root.anchored_edit(
        path,
        hash(b"stale-base"),
        nz(1),
        nz(1),
        hash(b"one\n"),
        "1\n",
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(result, Err(EditError::Conflict)));
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), base);
}

#[test]
fn anchored_edit_rejects_reversed_and_out_of_bounds_ranges() {
    let fixture = fixture();
    let path = Path::new("bounds.txt");
    let base = b"a\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    let reversed = fixture.root.anchored_edit(
        path,
        hash(base),
        nz(2),
        nz(1),
        hash(b""),
        "x",
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(reversed, Err(EditError::InvalidRange)));

    // The file has exactly one line (a trailing newline adds no empty line).
    for (start, end) in [(1usize, 2usize), (2, 2), (5, 9)] {
        let outcome = fixture.root.anchored_edit(
            path,
            hash(base),
            nz(start),
            nz(end),
            hash(b"a\n"),
            "x",
            &fixture.policy,
            fixture.subject,
        );
        assert!(
            matches!(outcome, Err(EditError::InvalidRange)),
            "range {start}..={end} must be rejected"
        );
    }
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), base);
}

#[test]
fn anchored_edit_rejects_non_utf8_base_without_mutation() {
    let fixture = fixture();
    let path = Path::new("binary.dat");
    let base = b"a\n\xffb\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    let result = fixture.root.anchored_edit(
        path,
        hash(base),
        nz(1),
        nz(1),
        hash(b"a\n"),
        "x\n",
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(result, Err(EditError::InvalidRange)));
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), base);
}

#[test]
fn anchored_edit_supports_shrinking_and_growing_the_span() {
    let fixture = fixture();
    let path = Path::new("resize.txt");
    let base = b"aaaa\nbbbb\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    // Shrink: `aaaa\n` (5 bytes) -> `X\n` (2 bytes).
    let shrunk = fixture
        .root
        .anchored_edit(
            path,
            hash(base),
            nz(1),
            nz(1),
            hash(b"aaaa\n"),
            "X\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();
    let expected_shrunk = b"X\nbbbb\n";
    assert_eq!(
        fs::read(fixture.directory.join(path)).unwrap(),
        expected_shrunk
    );
    assert_eq!(shrunk.bytes, expected_shrunk.len());
    assert_eq!(shrunk.sha256, hash(expected_shrunk));

    // Grow from the shrunk base.
    let grown = fixture
        .root
        .anchored_edit(
            path,
            hash(expected_shrunk),
            nz(1),
            nz(1),
            hash(b"X\n"),
            "AAAAAA\n",
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();
    let expected_grown = b"AAAAAA\nbbbb\n";
    assert_eq!(
        fs::read(fixture.directory.join(path)).unwrap(),
        expected_grown
    );
    assert_eq!(grown.bytes, expected_grown.len());
}

#[test]
fn same_base_concurrent_anchored_edits_commit_exactly_once() {
    let fixture = fixture();
    let path = Path::new("race.txt");
    let base = b"one\ntwo\nthree\n";
    fs::write(fixture.directory.join(path), base).unwrap();
    let base_sha = hash(base);
    let anchor = hash(b"two\n");
    let barrier = Barrier::new(4);

    thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            handles.push(scope.spawn(|| {
                barrier.wait();
                fixture.root.anchored_edit(
                    path,
                    base_sha,
                    nz(2),
                    nz(2),
                    anchor,
                    "TWO\n",
                    &fixture.policy,
                    fixture.subject,
                )
            }));
        }
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(EditError::Conflict)))
                .count(),
            3
        );
    });

    assert_eq!(
        fs::read(fixture.directory.join(path)).unwrap(),
        b"one\nTWO\nthree\n"
    );
}

#[test]
fn anchored_edits_to_distinct_paths_all_commit() {
    let fixture = fixture();
    let count = 6;
    let base = b"line1\nline2\n";
    for index in 0..count {
        fs::write(fixture.directory.join(format!("p-{index}.txt")), base).unwrap();
    }
    let barrier = Barrier::new(count);
    let run = |index: usize| {
        barrier.wait();
        let path = PathBuf::from(format!("p-{index}.txt"));
        let replacement = format!("LINE2-{index}\n");
        fixture.root.anchored_edit(
            &path,
            hash(base),
            nz(2),
            nz(2),
            hash(b"line2\n"),
            &replacement,
            &fixture.policy,
            fixture.subject,
        )
    };

    thread::scope(|scope| {
        let mut handles = Vec::new();
        for index in 0..count {
            handles.push(scope.spawn(move || run(index)));
        }
        for (index, handle) in handles.into_iter().enumerate() {
            let result = handle.join().unwrap();
            assert!(result.is_ok(), "edit {index} failed: {:?}", result.err());
            assert_eq!(
                fs::read(fixture.directory.join(format!("p-{index}.txt"))).unwrap(),
                format!("line1\nLINE2-{index}\n").as_bytes()
            );
        }
    });
}

#[test]
fn anchored_edit_blocks_behind_the_path_lock_then_commits() {
    let fixture = fixture();
    let dir = &fixture.directory;
    let path = Path::new("locked-anchor.txt");
    let base = b"a\nb\n";
    fs::write(dir.join(path), base).unwrap();

    let lock = edits::path_write_lock_file(&fixture.root.path().join(path));
    fs::create_dir_all(lock.parent().unwrap()).unwrap();
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock)
        .unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();

    thread::scope(|scope| {
        let blocked = scope.spawn(|| {
            fixture.root.anchored_edit(
                path,
                hash(base),
                nz(2),
                nz(2),
                hash(b"b\n"),
                "B\n",
                &fixture.policy,
                fixture.subject,
            )
        });
        thread::sleep(Duration::from_millis(250));
        assert!(
            !blocked.is_finished(),
            "anchored edit must wait on the path lock"
        );
        drop(held);
        let result = blocked.join().unwrap();
        assert!(result.is_ok(), "blocked edit: {:?}", result.err());
    });

    assert_eq!(fs::read(dir.join(path)).unwrap(), b"a\nB\n");
}

#[test]
fn anchored_edit_dispatches_through_the_registry() {
    let fixture = fixture();
    let path = Path::new("dispatch-anchor.txt");
    let base = b"first\nsecond\n";
    fs::write(fixture.directory.join(path), base).unwrap();
    let registry = registry_with_fixture(&fixture);

    let result = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "anchored_edit",
        json!({
            "path": "dispatch-anchor.txt",
            "sha256": hash(base),
            "start_line": 1,
            "end_line": 1,
            "anchor_sha256": hash(b"first\n"),
            "replacement": "FIRST\n"
        }),
    )
    .unwrap();

    let expected = b"FIRST\nsecond\n";
    assert_eq!(result["sha256"], json!(hash(expected)));
    assert_eq!(result["bytes"], json!(expected.len()));
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), expected);
}

// ---------------------------------------------------------------------------
// B. delete
// ---------------------------------------------------------------------------

#[test]
fn delete_removes_a_regular_file() {
    let fixture = fixture();
    let path = Path::new("delete-me.txt");
    fs::write(fixture.directory.join(path), b"bye").unwrap();

    let result = fixture
        .root
        .delete_file(path, None, &fixture.policy, fixture.subject)
        .unwrap();
    assert!(result.deleted);
    assert_eq!(result.path, path);
    assert!(!fixture.directory.join(path).exists());
}

#[test]
fn delete_with_matching_digest_succeeds() {
    let fixture = fixture();
    let path = Path::new("guarded.txt");
    let content = b"guard me";
    fs::write(fixture.directory.join(path), content).unwrap();

    fixture
        .root
        .delete_file(path, Some(hash(content)), &fixture.policy, fixture.subject)
        .unwrap();
    assert!(!fixture.directory.join(path).exists());
}

#[test]
fn delete_missing_path_is_an_error() {
    let fixture = fixture();
    let result = fixture.root.delete_file(
        Path::new("absent.txt"),
        None,
        &fixture.policy,
        fixture.subject,
    );
    assert!(
        matches!(result, Err(EditError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound)
    );
}

#[test]
fn delete_wrong_digest_conflicts_and_keeps_file() {
    let fixture = fixture();
    let path = Path::new("keep.txt");
    let content = b"do not delete";
    fs::write(fixture.directory.join(path), content).unwrap();

    let result = fixture.root.delete_file(
        path,
        Some(hash(b"different")),
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(result, Err(EditError::Conflict)));
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), content);
}

#[test]
fn delete_symlink_removes_only_the_link_and_preserves_target() {
    let fixture = fixture();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target.txt");
    fs::write(&target, b"target-bytes").unwrap();
    let link = fixture.directory.join("link.txt");
    symlink(&target, &link).unwrap();

    fixture
        .root
        .delete_file(
            Path::new("link.txt"),
            None,
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();

    assert!(
        fs::symlink_metadata(&link).is_err(),
        "the link must be gone"
    );
    assert_eq!(fs::read(&target).unwrap(), b"target-bytes");
}

#[test]
fn delete_rejects_traversal_and_directories() {
    let fixture = fixture();
    let outside = fixture._temp.path().join("escape.txt");
    fs::write(&outside, b"outside").unwrap();

    let traversal = fixture.root.delete_file(
        Path::new("../escape.txt"),
        None,
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(
        traversal,
        Err(EditError::Path(PathError::InvalidPath))
    ));
    assert_eq!(fs::read(&outside).unwrap(), b"outside");

    fs::create_dir(fixture.directory.join("folder")).unwrap();
    let directory =
        fixture
            .root
            .delete_file(Path::new("folder"), None, &fixture.policy, fixture.subject);
    assert!(matches!(
        directory,
        Err(EditError::Path(PathError::InvalidFile))
    ));
    assert!(fixture.directory.join("folder").is_dir());
}

#[test]
fn delete_dispatches_through_the_registry_with_optional_digest() {
    let fixture = fixture();
    let path = Path::new("dispatch-delete.txt");
    let content = b"dispatch";
    fs::write(fixture.directory.join(path), content).unwrap();
    let registry = registry_with_fixture(&fixture);

    // Without a digest.
    let result = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "delete",
        json!({ "path": "dispatch-delete.txt" }),
    )
    .unwrap();
    assert_eq!(
        result,
        json!({ "path": "dispatch-delete.txt", "deleted": true })
    );
    assert!(!fixture.directory.join(path).exists());

    // With the canonical sha256 field on a second file.
    let second = Path::new("dispatch-delete-2.txt");
    fs::write(fixture.directory.join(second), content).unwrap();
    let result = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "delete",
        json!({ "path": "dispatch-delete-2.txt", "sha256": hash(content) }),
    )
    .unwrap();
    assert_eq!(result["deleted"], json!(true));
    assert!(!fixture.directory.join(second).exists());

    // The `expected` alias is accepted as well.
    let third = Path::new("dispatch-delete-3.txt");
    fs::write(fixture.directory.join(third), content).unwrap();
    invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "delete",
        json!({ "path": "dispatch-delete-3.txt", "expected": hash(content) }),
    )
    .unwrap();
    assert!(!fixture.directory.join(third).exists());
}

// ---------------------------------------------------------------------------
// C. rename
// ---------------------------------------------------------------------------

#[test]
fn rename_moves_a_file_within_one_directory() {
    let fixture = fixture();
    let from = Path::new("old-name.txt");
    let to = Path::new("new-name.txt");
    fs::write(fixture.directory.join(from), b"rename me").unwrap();

    let result = fixture
        .root
        .rename_path(from, to, &fixture.policy, fixture.subject)
        .unwrap();
    assert_eq!(result.from, from);
    assert_eq!(result.to, to);
    assert!(!fixture.directory.join(from).exists());
    assert_eq!(fs::read(fixture.directory.join(to)).unwrap(), b"rename me");
}

#[test]
fn rename_moves_a_file_into_an_existing_subdirectory() {
    let fixture = fixture();
    fs::create_dir_all(fixture.directory.join("sub/deep")).unwrap();
    let from = Path::new("move.txt");
    let to = Path::new("sub/deep/move.txt");
    fs::write(fixture.directory.join(from), b"into sub").unwrap();

    fixture
        .root
        .rename_path(from, to, &fixture.policy, fixture.subject)
        .unwrap();

    assert!(!fixture.directory.join(from).exists());
    assert_eq!(fs::read(fixture.directory.join(to)).unwrap(), b"into sub");
}

#[test]
fn rename_destination_exists_conflicts_and_preserves_source() {
    let fixture = fixture();
    let from = Path::new("source.txt");
    let to = Path::new("dest.txt");
    fs::write(fixture.directory.join(from), b"source").unwrap();
    fs::write(fixture.directory.join(to), b"destination").unwrap();

    let result = fixture
        .root
        .rename_path(from, to, &fixture.policy, fixture.subject);
    assert!(matches!(result, Err(EditError::Conflict)));
    assert_eq!(fs::read(fixture.directory.join(from)).unwrap(), b"source");
    assert_eq!(
        fs::read(fixture.directory.join(to)).unwrap(),
        b"destination"
    );
}

#[test]
fn rename_missing_source_is_an_error() {
    let fixture = fixture();
    let result = fixture.root.rename_path(
        Path::new("missing-source"),
        Path::new("target"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(result.is_err());
    assert!(!fixture.directory.join("target").exists());
}

#[test]
fn rename_rejects_traversal_in_either_path() {
    let fixture = fixture();
    fs::write(fixture.directory.join("a.txt"), b"a").unwrap();
    let outside = fixture._temp.path().join("outside-rename");

    let source_traversal = fixture.root.rename_path(
        Path::new("../outside-rename"),
        Path::new("x.txt"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(
        source_traversal,
        Err(EditError::Path(PathError::InvalidPath))
    ));

    let dest_traversal = fixture.root.rename_path(
        Path::new("a.txt"),
        Path::new("../outside-rename"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(
        dest_traversal,
        Err(EditError::Path(PathError::InvalidPath))
    ));
    assert_eq!(fs::read(fixture.directory.join("a.txt")).unwrap(), b"a");
    assert!(!outside.exists());
}

#[test]
fn rename_moves_a_symlink_without_touching_its_target() {
    let fixture = fixture();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("link-target");
    fs::write(&target, b"target").unwrap();
    let old_link = fixture.directory.join("old-link");
    let new_link = fixture.directory.join("new-link");
    symlink(&target, &old_link).unwrap();

    fixture
        .root
        .rename_path(
            Path::new("old-link"),
            Path::new("new-link"),
            &fixture.policy,
            fixture.subject,
        )
        .unwrap();

    assert!(fs::symlink_metadata(&old_link).is_err());
    let moved = fs::read_link(&new_link).unwrap();
    assert_eq!(moved, target);
    assert_eq!(fs::read(&target).unwrap(), b"target");
}

#[test]
fn rename_identical_paths_is_a_noop_success() {
    let fixture = fixture();
    let path = Path::new("same.txt");
    fs::write(fixture.directory.join(path), b"same").unwrap();

    let result = fixture
        .root
        .rename_path(path, path, &fixture.policy, fixture.subject)
        .unwrap();
    assert_eq!(result.from, path);
    assert_eq!(result.to, path);
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), b"same");
}

#[test]
fn rename_dispatches_through_the_registry() {
    let fixture = fixture();
    fs::write(fixture.directory.join("r-from.txt"), b"r").unwrap();
    let registry = registry_with_fixture(&fixture);

    let result = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "rename",
        json!({ "from": "r-from.txt", "to": "r-to.txt" }),
    )
    .unwrap();
    assert_eq!(result, json!({ "from": "r-from.txt", "to": "r-to.txt" }));
    assert!(!fixture.directory.join("r-from.txt").exists());
    assert_eq!(fs::read(fixture.directory.join("r-to.txt")).unwrap(), b"r");

    // Alternative field names are accepted.
    fs::write(fixture.directory.join("alt-from.txt"), b"a").unwrap();
    invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "rename",
        json!({ "source": "alt-from.txt", "destination": "alt-to.txt" }),
    )
    .unwrap();
    assert!(fixture.directory.join("alt-to.txt").exists());
}

#[test]
fn concurrent_rename_and_anchored_edit_stress_completes_without_deadlock() {
    // Self-contained root so it can move into a detached watchdog thread.
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("repo");
    fs::create_dir_all(directory.join(".git")).unwrap();
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = Arc::new(ProjectRoot::discover(subject.project_id, &directory, Vec::new()).unwrap());
    let root_path = root.path().to_path_buf();

    // Four occupied slots among six names leave holes for successful moves.
    let slots = 6usize;
    let occupied = 4usize;
    for index in 0..occupied {
        fs::write(
            directory.join(format!("slot-{index}")),
            format!("content-{index}\n").as_bytes(),
        )
        .unwrap();
    }

    let (completed, receiver) = std::sync::mpsc::channel::<()>();
    let worker_root = root.clone();
    let worker_path = root_path.clone();
    std::thread::spawn(move || {
        thread::scope(|scope| {
            for worker in 0..8 {
                let root = worker_root.clone();
                let root_path = worker_path.clone();
                scope.spawn(move || {
                    let policy = PermissionPolicy::new(
                        NonZeroU32::MIN,
                        subject,
                        Grants {
                            read: vec![root_path.clone()],
                            write: vec![root_path.clone()],
                            tool: [
                                "write",
                                "patch",
                                "anchored_edit",
                                "delete",
                                "rename",
                                "mkdir",
                            ]
                            .map(|name| project_tools::identity(name, hash(b"stress")))
                            .into(),
                            ..Grants::default()
                        },
                    )
                    .unwrap();
                    for iteration in 0..120u64 {
                        let a = (worker as u64 + iteration) as usize % slots;
                        let b = (a + 1 + (iteration as usize % 3)) % slots;
                        let first = format!("slot-{a}");
                        let second = format!("slot-{b}");
                        // Alternate argument order: sorted lock acquisition
                        // must make both orderings deadlock-free.
                        let (from, to) = if iteration % 2 == 0 {
                            (first, second)
                        } else {
                            (second, first)
                        };
                        let _ =
                            root.rename_path(Path::new(&from), Path::new(&to), &policy, subject);

                        // Related-path edit attempts take the single-path lock;
                        // stale digests simply conflict after lock acquisition.
                        let target = format!("slot-{}", (a + b) % slots);
                        let _ = root.anchored_edit(
                            Path::new(&target),
                            hash(b"stale-base"),
                            nz(1),
                            nz(1),
                            hash(b"stale-anchor"),
                            "x\n",
                            &policy,
                            subject,
                        );
                    }
                });
            }
        });
        let _ = completed.send(());
    });

    receiver
        .recv_timeout(Duration::from_secs(60))
        .expect("rename/edit stress must finish within 60s (possible lock-order deadlock)");

    // Every successful rename preserves the number of directory entries and
    // keeps names inside the slot set; failed attempts change nothing.
    let entries: Vec<String> = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".git")
        .collect();
    assert_eq!(
        entries.len(),
        occupied,
        "renames must preserve the entry count: {entries:?}"
    );
    assert!(
        entries.iter().all(|name| name.starts_with("slot-")),
        "unexpected names after stress: {entries:?}"
    );
}

// ---------------------------------------------------------------------------
// D. mkdir
// ---------------------------------------------------------------------------

#[test]
fn mkdir_creates_one_directory_with_0755_mode() {
    let fixture = fixture();
    let path = Path::new("new-dir");

    let result = fixture
        .root
        .create_directory(path, false, &fixture.policy, fixture.subject)
        .unwrap();
    assert!(result.created);
    assert_eq!(result.path, path);

    let metadata = fs::metadata(fixture.directory.join(path)).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o755);
}

#[test]
fn mkdir_existing_target_errors_without_parents() {
    let fixture = fixture();
    let path = Path::new("exists-dir");
    fs::create_dir(fixture.directory.join(path)).unwrap();

    let result = fixture
        .root
        .create_directory(path, false, &fixture.policy, fixture.subject);
    assert!(result.is_err());
    assert!(fixture.directory.join(path).is_dir());
}

#[test]
fn mkdir_nested_without_parents_errors_and_creates_nothing() {
    let fixture = fixture();
    let path = Path::new("missing-parent/child");

    let result = fixture
        .root
        .create_directory(path, false, &fixture.policy, fixture.subject);
    assert!(result.is_err());
    assert!(
        !fixture.directory.join("missing-parent").exists(),
        "a failed single mkdir must leave no partial chain"
    );
}

#[test]
fn mkdir_with_parents_creates_the_full_chain_with_modes() {
    let fixture = fixture();
    let path = Path::new("a/b/c");

    let result = fixture
        .root
        .create_directory(path, true, &fixture.policy, fixture.subject)
        .unwrap();
    assert!(result.created);
    assert_eq!(result.path, path);

    for component in ["a", "a/b", "a/b/c"] {
        let dir = fixture.directory.join(component);
        assert!(dir.is_dir(), "{component} must exist");
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755,
            "{component} mode"
        );
    }
}

#[test]
fn mkdir_parents_is_idempotent_and_reports_existing_target() {
    let fixture = fixture();
    let path = Path::new("chain/deep");

    let first = fixture
        .root
        .create_directory(path, true, &fixture.policy, fixture.subject)
        .unwrap();
    assert!(first.created);

    // Re-running parents on the same target is a successful no-op.
    let second = fixture
        .root
        .create_directory(path, true, &fixture.policy, fixture.subject)
        .unwrap();
    assert!(!second.created);

    // An existing single directory reports created=false under parents.
    fs::create_dir(fixture.directory.join("plain")).unwrap();
    let existing = fixture
        .root
        .create_directory(Path::new("plain"), true, &fixture.policy, fixture.subject)
        .unwrap();
    assert!(!existing.created);
}

#[test]
fn mkdir_parents_rejects_a_file_component() {
    let fixture = fixture();
    fs::write(fixture.directory.join("blocker"), b"file").unwrap();
    let result = fixture.root.create_directory(
        Path::new("blocker/child"),
        true,
        &fixture.policy,
        fixture.subject,
    );
    assert!(result.is_err());
    assert!(fixture.directory.join("blocker").is_file());
    assert!(!fixture.directory.join("blocker/child").exists());
}

#[test]
fn mkdir_rejects_traversal() {
    let fixture = fixture();
    for path in ["../escape-dir", "a/../../escape-dir"] {
        let result =
            fixture
                .root
                .create_directory(Path::new(path), true, &fixture.policy, fixture.subject);
        assert!(
            matches!(result, Err(EditError::Path(PathError::InvalidPath))),
            "path {path} must be rejected"
        );
    }
    assert!(!fixture._temp.path().join("escape-dir").exists());
}

#[test]
fn mkdir_dispatches_through_the_registry() {
    let fixture = fixture();
    let registry = registry_with_fixture(&fixture);

    let result = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "mkdir",
        json!({ "path": "tool-dir", "parents": false }),
    )
    .unwrap();
    assert_eq!(result, json!({ "path": "tool-dir", "created": true }));
    assert!(fixture.directory.join("tool-dir").is_dir());

    // parents defaults to false when omitted.
    let missing = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "mkdir",
        json!({ "path": "no-parent/child" }),
    );
    assert!(missing.is_err());

    // parents=true via the recursive alias.
    let nested = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "mkdir",
        json!({ "path": "p/q/r", "recursive": true }),
    )
    .unwrap();
    assert_eq!(nested["created"], json!(true));
    assert!(fixture.directory.join("p/q/r").is_dir());
}

// ---------------------------------------------------------------------------
// E. Registration / request schema
// ---------------------------------------------------------------------------

#[test]
fn all_four_tools_are_registered_with_the_builtin_identity() {
    let fixture = fixture();
    let registry = registry_with_fixture(&fixture);
    for name in ["anchored_edit", "delete", "rename", "mkdir"] {
        let request = ToolRequest {
            id: ToolCallId::generate(),
            name,
            schema_version: SchemaVersion::V1,
            arguments: b"{}",
        };
        // Unknown tool vs invalid arguments: the tool must exist and reach
        // argument decoding (which fails on `{}`), not UnknownTool.
        let error = match registry.invoke(
            request,
            ToolContext {
                policy: &fixture.policy,
                subject: fixture.subject,
            },
        ) {
            Err(error) => error,
            Ok(_) => panic!("empty arguments must fail decoding for {name}"),
        };
        assert!(
            !matches!(error, ToolError::UnknownTool),
            "tool {name} must be registered"
        );
    }
}

#[test]
fn new_tool_requests_reject_unknown_fields() {
    let fixture = fixture();
    fs::write(fixture.directory.join("f.txt"), b"abc\n").unwrap();
    let registry = registry_with_fixture(&fixture);

    let cases: Vec<(&str, Value)> = vec![
        (
            "anchored_edit",
            json!({
                "path": "f.txt",
                "sha256": hash(b"abc\n"),
                "start_line": 1,
                "end_line": 1,
                "anchor_sha256": hash(b"abc\n"),
                "replacement": "x\n",
                "bogus": 1
            }),
        ),
        ("delete", json!({ "path": "f.txt", "bogus": 1 })),
        (
            "rename",
            json!({ "from": "f.txt", "to": "g.txt", "bogus": 1 }),
        ),
        ("mkdir", json!({ "path": "d", "bogus": 1 })),
    ];

    for (name, arguments) in cases {
        let error =
            invoke_tool(&registry, &fixture.policy, fixture.subject, name, arguments).unwrap_err();
        assert!(
            matches!(error, ToolError::InvalidArguments(_)),
            "{name} must reject unknown fields, got {error:?}"
        );
    }

    // The rejected calls must not have mutated the filesystem.
    assert_eq!(fs::read(fixture.directory.join("f.txt")).unwrap(), b"abc\n");
    assert!(!fixture.directory.join("g.txt").exists());
    assert!(!fixture.directory.join("d").exists());
}

#[test]
fn anchored_edit_rejects_unknown_fields_and_bad_line_types() {
    let fixture = fixture();
    let registry = registry_with_fixture(&fixture);

    // start_line = 0 violates NonZeroUsize.
    let zero = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "anchored_edit",
        json!({
            "path": "f.txt",
            "sha256": hash(b""),
            "start_line": 0,
            "end_line": 1,
            "anchor_sha256": hash(b""),
            "replacement": ""
        }),
    );
    assert!(matches!(zero, Err(ToolError::InvalidArguments(_))));

    // Missing required field.
    let missing = invoke_tool(
        &registry,
        &fixture.policy,
        fixture.subject,
        "anchored_edit",
        json!({ "path": "f.txt" }),
    );
    assert!(matches!(missing, Err(ToolError::InvalidArguments(_))));
}

// ---------------------------------------------------------------------------
// LENS A adversarial additions (verification patch)
// ---------------------------------------------------------------------------

#[test]
fn new_ops_reject_paths_through_a_symlinked_parent() {
    let fixture = fixture();
    let outside = tempfile::tempdir().unwrap();
    let link = fixture.directory.join("esc");
    symlink(outside.path(), &link).unwrap();

    // anchored_edit under the symlinked parent.
    let base = b"a\n";
    let r = fixture.root.anchored_edit(
        Path::new("esc/file"),
        hash(base),
        nz(1),
        nz(1),
        hash(b"a\n"),
        "x",
        &fixture.policy,
        fixture.subject,
    );
    assert!(
        r.is_err(),
        "anchored_edit must not resolve a symlinked parent"
    );

    // delete under the symlinked parent.
    let r = fixture.root.delete_file(
        Path::new("esc/file"),
        None,
        &fixture.policy,
        fixture.subject,
    );
    assert!(r.is_err(), "delete must not resolve a symlinked parent");

    // rename with a source under the symlinked parent.
    let r = fixture.root.rename_path(
        Path::new("esc/file"),
        Path::new("x"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(r.is_err(), "rename must not resolve a symlinked parent");

    // mkdir under the symlinked parent.
    let r = fixture.root.create_directory(
        Path::new("esc/new"),
        false,
        &fixture.policy,
        fixture.subject,
    );
    assert!(r.is_err(), "mkdir must not resolve a symlinked parent");
}

#[test]
fn delete_of_a_symlink_to_a_directory_removes_only_the_link() {
    let fixture = fixture();
    fs::create_dir(fixture.directory.join("sub")).unwrap();
    fs::write(fixture.directory.join("sub/inner.txt"), b"inner").unwrap();
    let link = fixture.directory.join("ldir");
    symlink(fixture.directory.join("sub"), &link).unwrap();

    let r = fixture
        .root
        .delete_file(Path::new("ldir"), None, &fixture.policy, fixture.subject);
    assert!(r.is_ok(), "deleting a symlink is allowed");
    assert!(
        !fixture.directory.join("ldir").exists(),
        "the link must be gone"
    );
    assert!(
        fixture.directory.join("sub/inner.txt").exists(),
        "the target must survive"
    );
}

#[test]
fn rename_does_not_clobber_a_symlink_destination() {
    let fixture = fixture();
    let outside = tempfile::tempdir().unwrap();
    let outside_target = outside.path().join("target");
    fs::write(&outside_target, b"target").unwrap();
    fs::write(fixture.directory.join("src.txt"), b"src").unwrap();
    let dst = fixture.directory.join("dst");
    symlink(&outside_target, &dst).unwrap();

    let r = fixture.root.rename_path(
        Path::new("src.txt"),
        Path::new("dst"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(r.is_err(), "rename must not clobber a symlink destination");
    assert!(
        fixture.directory.join("src.txt").exists(),
        "src must survive"
    );
    assert!(
        fs::symlink_metadata(&dst).is_ok(),
        "the destination link must survive"
    );
    assert_eq!(fs::read(&outside_target).unwrap(), b"target");
}

#[test]
fn anchored_edit_anchor_must_match_the_requested_span() {
    let fixture = fixture();
    let path = Path::new("span.txt");
    let base = b"a\nb\n";
    fs::write(fixture.directory.join(path), base).unwrap();

    // The anchor belongs to line 2's span, but the range selects line 1.
    let r = fixture.root.anchored_edit(
        path,
        hash(base),
        nz(1),
        nz(1),
        hash(b"b\n"),
        "X\n",
        &fixture.policy,
        fixture.subject,
    );
    assert!(matches!(r, Err(EditError::AnchorMismatch)));
    assert_eq!(fs::read(fixture.directory.join(path)).unwrap(), base);
}

#[test]
fn rename_moves_a_directory_tree_and_cannot_move_it_into_itself() {
    let fixture = fixture();
    fs::create_dir(fixture.directory.join("d")).unwrap();
    fs::write(fixture.directory.join("d/inner.txt"), b"inner").unwrap();

    let r = fixture.root.rename_path(
        Path::new("d"),
        Path::new("d2"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(r.is_ok(), "renaming a directory tree is allowed: {r:?}");
    assert!(fixture.directory.join("d2/inner.txt").exists());
    assert!(!fixture.directory.join("d").exists());

    // A directory cannot be renamed into its own subtree.
    let r = fixture.root.rename_path(
        Path::new("d2"),
        Path::new("d2/child"),
        &fixture.policy,
        fixture.subject,
    );
    assert!(
        r.is_err(),
        "renaming a directory into its own subtree must fail"
    );
}

#[test]
fn rename_vs_anchored_edit_on_the_same_path_never_loses_the_file() {
    let fixture = fixture();
    let path = Path::new("a.txt");
    let base = b"one\ntwo\n";
    fs::write(fixture.directory.join(path), base).unwrap();
    let base_sha = hash(base);
    let anchor = hash(b"one\n");
    let barrier = Barrier::new(2);

    thread::scope(|scope| {
        let h1 = scope.spawn(|| {
            barrier.wait();
            fixture
                .root
                .rename_path(path, Path::new("b.txt"), &fixture.policy, fixture.subject)
        });
        let h2 = scope.spawn(|| {
            barrier.wait();
            fixture.root.anchored_edit(
                path,
                base_sha,
                nz(1),
                nz(1),
                anchor,
                "ONE\n",
                &fixture.policy,
                fixture.subject,
            )
        });
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        assert!(r1.is_ok(), "rename should succeed: {r1:?}");
        assert!(
            r2.is_ok() || matches!(r2, Err(EditError::Conflict)),
            "edit should commit or conflict: {r2:?}"
        );
        // Exactly one of the two paths may exist, and a.txt must be gone.
        assert!(!fixture.directory.join(path).exists(), "a.txt must be gone");
        assert!(fixture.directory.join("b.txt").exists(), "b.txt must exist");
        let content = fs::read(fixture.directory.join("b.txt")).unwrap();
        assert!(
            content == b"one\ntwo\n" || content == b"ONE\ntwo\n",
            "unexpected b.txt content {content:?}"
        );
    });
}

#[test]
fn delete_vs_rename_on_the_same_path_leaves_exactly_one_outcome() {
    let fixture = fixture();
    fs::write(fixture.directory.join("d.txt"), b"data").unwrap();
    let barrier = Barrier::new(2);

    thread::scope(|scope| {
        let h1 = scope.spawn(|| {
            barrier.wait();
            fixture
                .root
                .delete_file(Path::new("d.txt"), None, &fixture.policy, fixture.subject)
        });
        let h2 = scope.spawn(|| {
            barrier.wait();
            fixture.root.rename_path(
                Path::new("d.txt"),
                Path::new("r.txt"),
                &fixture.policy,
                fixture.subject,
            )
        });
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();
        assert!(
            !fixture.directory.join("d.txt").exists(),
            "d.txt must be gone"
        );
        assert_eq!(
            r2.is_ok(),
            fixture.directory.join("r.txt").exists(),
            "r.txt exists iff the rename committed"
        );
        let _ = r1;
    });
}

// ---------------------------------------------------------------------------
// S0.3 adversarial reproducers
// ---------------------------------------------------------------------------

#[test]
fn rename_requires_read_grant_on_source() {
    let fixture = fixture();
    fs::write(fixture.directory.join("secret.txt"), b"top-secret").unwrap();
    let write_only = PermissionPolicy::new(
        NonZeroU32::MIN,
        fixture.subject,
        Grants {
            read: vec![fixture.root.path().join("public")],
            write: vec![fixture.root.path().into()],
            ..Grants::default()
        },
    )
    .unwrap();
    let result = fixture.root.rename_path(
        Path::new("secret.txt"),
        Path::new("public/stolen.txt"),
        &write_only,
        fixture.subject,
    );
    assert!(
        matches!(result, Err(EditError::Path(PathError::Permission(_)))),
        "rename without Effect::Read on source must be denied, got {result:?}"
    );
    assert!(fixture.directory.join("secret.txt").exists());
}

#[test]
fn rename_blocks_multi_component_excluded_ancestor_and_nested_git_or_hardlinks() {
    let temp = tempfile::tempdir().unwrap();
    let directory = temp.path().join("repo");
    fs::create_dir_all(directory.join(".git")).unwrap();
    fs::create_dir_all(directory.join("private/secrets")).unwrap();
    fs::write(directory.join("private/secrets/key.txt"), b"secret").unwrap();

    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(
        subject.project_id,
        &directory,
        vec![PathBuf::from("private/secrets")],
    )
    .unwrap();
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().into()],
            write: vec![root.path().into()],
            ..Grants::default()
        },
    )
    .unwrap();

    // 1. Multi-component excluded ancestor: renaming `private` -> `public` would unmask `private/secrets`.
    let r = root.rename_path(Path::new("private"), Path::new("public"), &policy, subject);
    assert!(
        matches!(r, Err(EditError::Path(PathError::Excluded))),
        "renaming ancestor of multi-component exclusion must be rejected: {r:?}"
    );
    assert!(directory.join("private/secrets/key.txt").exists());
    assert!(!directory.join("public").exists());

    // 2. Directory containing nested `.git` must be rejected.
    fs::create_dir_all(directory.join("subrepo/.git")).unwrap();
    let r = root.rename_path(
        Path::new("subrepo"),
        Path::new("moved-subrepo"),
        &policy,
        subject,
    );
    assert!(
        matches!(r, Err(EditError::Path(PathError::RepositoryBoundary))),
        "renaming dir with nested .git must be rejected: {r:?}"
    );

    // 3. Directory containing protected `.env` must be rejected.
    fs::create_dir_all(directory.join("app")).unwrap();
    fs::write(directory.join("app/.env"), b"SECRET=1").unwrap();
    let r = root.rename_path(Path::new("app"), Path::new("app2"), &policy, subject);
    assert!(
        matches!(r, Err(EditError::Path(PathError::Excluded))),
        "renaming dir containing .env must be rejected: {r:?}"
    );

    // 4. Hardlinked regular file (nlink > 1) must be rejected by both rename and delete.
    let outside = temp.path().join("outside-hardlink");
    fs::write(&outside, b"shared").unwrap();
    fs::hard_link(&outside, directory.join("linked.txt")).unwrap();
    assert!(matches!(
        root.rename_path(
            Path::new("linked.txt"),
            Path::new("moved-link.txt"),
            &policy,
            subject
        ),
        Err(EditError::Path(PathError::InvalidFile))
    ));
    assert!(matches!(
        root.delete_file(Path::new("linked.txt"), None, &policy, subject),
        Err(EditError::Path(PathError::InvalidFile))
    ));

    // 5. Special file (Unix socket) must be rejected by both delete and rename.
    let sock_path = directory.join("ipc.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    assert!(matches!(
        root.delete_file(Path::new("ipc.sock"), None, &policy, subject),
        Err(EditError::Path(PathError::InvalidFile))
    ));
    assert!(matches!(
        root.rename_path(
            Path::new("ipc.sock"),
            Path::new("ipc2.sock"),
            &policy,
            subject
        ),
        Err(EditError::Path(PathError::InvalidFile))
    ));
}

#[test]
fn mkdir_parents_succeeds_with_narrow_subtree_write_grant_and_preserves_existing_mode() {
    let fixture = fixture();
    let existing = fixture.directory.join("src");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o700)).unwrap();

    // Narrow grant: write is permitted ONLY under `src/sub`, NOT on `src`.
    let narrow = PermissionPolicy::new(
        NonZeroU32::MIN,
        fixture.subject,
        Grants {
            read: vec![fixture.root.path().into()],
            write: vec![fixture.root.path().join("src/sub")],
            ..Grants::default()
        },
    )
    .unwrap();

    let created = fixture
        .root
        .create_directory(Path::new("src/sub/deep"), true, &narrow, fixture.subject)
        .unwrap();
    assert!(created.created);
    assert!(fixture.directory.join("src/sub/deep").is_dir());
    assert_eq!(
        fs::metadata(&existing).unwrap().permissions().mode() & 0o777,
        0o700,
        "existing ancestor mode must not be clobbered"
    );
}

#[test]
fn concurrent_stage_writes_and_cleanup_stale_stages_have_zero_spurious_failures() {
    let fixture = fixture();
    // Seed backdated crash-left stage files so cleanup actively unlinks entries
    // while live writers are creating/renaming stages in the same directory.
    for i in 0..20 {
        let stale = fixture.directory.join(format!(".arma-write-old-{i}"));
        fs::write(&stale, b"crashed").unwrap();
        backdate_stale(&stale);
    }

    let stop = std::sync::atomic::AtomicBool::new(false);
    struct StopGuard<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    thread::scope(|scope| {
        let cleaner = scope.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                fixture.root.cleanup_stale_stages().unwrap();
            }
            // Final pass after writers finish.
            fixture.root.cleanup_stale_stages().unwrap();
        });
        let _guard = StopGuard(&stop);
        for i in 0..60 {
            let name = format!("f-{i}.txt");
            let data = format!("payload-{i}");
            fixture
                .root
                .write_file(
                    Path::new(&name),
                    None,
                    data.as_bytes(),
                    &fixture.policy,
                    fixture.subject,
                )
                .unwrap();
        }
        drop(_guard);
        cleaner.join().unwrap();
    });

    for i in 0..20 {
        assert!(
            !fixture
                .directory
                .join(format!(".arma-write-old-{i}"))
                .exists(),
            "backdated stale stage {i} must be cleaned"
        );
    }
    for i in 0..60 {
        assert_eq!(
            fs::read(fixture.directory.join(format!("f-{i}.txt"))).unwrap(),
            format!("payload-{i}").as_bytes()
        );
    }
}
