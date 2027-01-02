use std::{
    fs,
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::Command,
};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId};
use arma_runtime::{
    git::{Cleanliness, GitError, GitLimits, Repository},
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

    // Staged and unstaged changes to protected files must succeed without crashing
    // and must keep every secret byte out of evidence diffs.
    fs::write(path.join(".env"), b"SECRET=synthetic_staged_credential").unwrap();
    git(path, &["add", ".env"]);
    fs::write(path.join(".env"), b"SECRET=synthetic_unstaged_credential").unwrap();
    let with_secret = snapshot(Cleanliness::PreserveDirty).unwrap();
    assert!(
        !String::from_utf8_lossy(&with_secret.staged_diff).contains("synthetic_staged_credential")
    );
    assert!(
        !String::from_utf8_lossy(&with_secret.unstaged_diff)
            .contains("synthetic_unstaged_credential")
    );
    assert_eq!(
        fs::read(path.join(".env")).unwrap(),
        b"SECRET=synthetic_unstaged_credential"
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
    assert_eq!(
        &original[citation.byte_start..citation.byte_end],
        "fn before() {}"
    );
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

#[test]
fn index_handles_large_arma_rs_files_impl_methods_cache_tampering_and_ts_py_go() {
    use arma_runtime::{
        git::{FileIndex, IndexConfig, IndexError, SymbolStatus},
        tools::ToolContext,
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let linux_rs = fs::read_to_string(manifest_dir.join("src/sandbox/linux.rs")).unwrap();
    let edits_rs = fs::read_to_string(manifest_dir.join("src/paths/edits.rs")).unwrap();
    fs::write(path.join("linux.rs"), &linux_rs).unwrap();
    fs::write(path.join("edits.rs"), &edits_rs).unwrap();

    let ts_src = r#"
// function fakeComment() {}
const s = "function fakeString() {}";
const tpl = `template ${1 + 2} function fakeTemplate() {}`;
export async function fetchUser(id: string): Promise<string> {
    return `${id}`;
}
export interface Config {
    host: string;
}
export type Id = string | number;
export enum Mode {
    Fast,
    Safe,
}
export const helperArrow = (x: number): number => {
    return x + 1;
};
export class Service {
    public async run(arg: string): Promise<void> {
        console.log(arg);
    }
}
"#;
    fs::write(path.join("app.ts"), ts_src).unwrap();

    let py_src = r#"
# def fake_comment(): pass
"""
def fake_docstring():
    class FakeClass:
        pass
"""
async def top_fn(x: int) -> int:
    return x + 1

class Worker:
    def run(self, item):
        return item

    async def stop(self):
        return None
"#;
    fs::write(path.join("worker.py"), py_src).unwrap();

    let go_src = r#"package demo
// func FakeComment() {}
var raw = `func FakeRaw() {}`

type Service struct {
    name string
}

type Runner interface {
    Run() error
}

type (
    Alias = string
    Box[T any] struct {
        val T
    }
)

const (
    MaxRetries = 3
    _ = 0
)

func TopFunc(a int) int {
    return a
}

func (s *Service) Start(ctx int) error {
    return nil
}

func (b Box[T]) Get() T {
    return b.val
}
"#;
    fs::write(path.join("service.go"), go_src).unwrap();

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    let index = FileIndex::refresh(&root, context, &manifest, None, &cancel).unwrap();

    // Large real Rust files in arma parse cleanly with impl methods & full spans.
    for (file, src) in [("linux.rs", &linux_rs), ("edits.rs", &edits_rs)] {
        let indexed = &index.files()[Path::new(file)];
        assert_eq!(
            indexed.status,
            SymbolStatus::Parsed,
            "{file} failed to parse: {:?}",
            indexed.status
        );
        assert!(!indexed.symbols.is_empty(), "{file} produced 0 symbols");
        for sym in &indexed.symbols {
            assert!(
                sym.byte_start < sym.byte_end
                    && sym.byte_end <= src.len()
                    && src.is_char_boundary(sym.byte_start)
                    && src.is_char_boundary(sym.byte_end),
                "invalid span for {file}::{} ({}..{})",
                sym.name,
                sym.byte_start,
                sym.byte_end
            );
        }
    }
    let edits_entry = &index.files()[Path::new("edits.rs")];
    let write_file_sym = edits_entry
        .symbols
        .iter()
        .find(|s| s.name == "ProjectRoot::write_file" && s.kind == "method")
        .expect("expected impl method ProjectRoot::write_file");
    let wf_slice = &edits_rs[write_file_sym.byte_start..write_file_sym.byte_end];
    assert!(wf_slice.contains("pub fn write_file"));
    assert!(wf_slice.ends_with('}'));

    // TypeScript/JS symbols.
    let ts_entry = &index.files()[Path::new("app.ts")];
    assert_eq!(ts_entry.status, SymbolStatus::Parsed);
    let ts_names: Vec<(&str, &str)> = ts_entry
        .symbols
        .iter()
        .map(|s| (s.name.as_str(), s.kind.as_str()))
        .collect();
    for expected in [
        ("fetchUser", "function"),
        ("Config", "interface"),
        ("Id", "type"),
        ("Mode", "enum"),
        ("helperArrow", "function"),
        ("Service", "class"),
        ("Service::run", "method"),
    ] {
        assert!(
            ts_names.contains(&expected),
            "missing TS symbol {expected:?} in {ts_names:?}"
        );
    }
    for fake in ["fakeComment", "fakeString", "fakeTemplate"] {
        assert!(!ts_names.iter().any(|(n, _)| *n == fake));
    }

    // Python symbols.
    let py_entry = &index.files()[Path::new("worker.py")];
    assert_eq!(py_entry.status, SymbolStatus::Parsed);
    let py_names: Vec<(&str, &str)> = py_entry
        .symbols
        .iter()
        .map(|s| (s.name.as_str(), s.kind.as_str()))
        .collect();
    for expected in [
        ("top_fn", "function"),
        ("Worker", "class"),
        ("Worker::run", "method"),
        ("Worker::stop", "method"),
    ] {
        assert!(
            py_names.contains(&expected),
            "missing Py symbol {expected:?} in {py_names:?}"
        );
    }
    for fake in ["fake_comment", "fake_docstring", "FakeClass"] {
        assert!(!py_names.iter().any(|(n, _)| *n == fake));
    }
    let worker_sym = py_entry
        .symbols
        .iter()
        .find(|s| s.name == "Worker")
        .unwrap();
    assert!(py_src[worker_sym.byte_start..worker_sym.byte_end].contains("async def stop"));

    // Go symbols.
    let go_entry = &index.files()[Path::new("service.go")];
    assert_eq!(go_entry.status, SymbolStatus::Parsed);
    let go_names: Vec<(&str, &str)> = go_entry
        .symbols
        .iter()
        .map(|s| (s.name.as_str(), s.kind.as_str()))
        .collect();
    for expected in [
        ("Service", "struct"),
        ("Runner", "interface"),
        ("Alias", "type"),
        ("Box", "struct"),
        ("MaxRetries", "const"),
        ("TopFunc", "function"),
        ("Service::Start", "method"),
        ("Box::Get", "method"),
    ] {
        assert!(
            go_names.contains(&expected),
            "missing Go symbol {expected:?} in {go_names:?}"
        );
    }
    for fake in ["FakeComment", "FakeRaw", "_"] {
        assert!(!go_names.iter().any(|(n, _)| *n == fake));
    }

    // Zero refresh timeout fails immediately with Interrupted.
    let zero_cfg = IndexConfig::new(std::time::Duration::ZERO);
    assert!(matches!(
        FileIndex::refresh_with_config(&root, context, &manifest, Some(&index), zero_cfg, &cancel),
        Err(IndexError::Interrupted)
    ));

    // Cache-hit tampering: mutate a file on disk after manifest capture and
    // verify `refresh` rejects the stale cache hit with `IndexError::Changed`.
    fs::write(
        path.join("service.go"),
        "package demo\nfunc Tampered() {}\n",
    )
    .unwrap();
    assert!(matches!(
        FileIndex::refresh(&root, context, &manifest, Some(&index), &cancel),
        Err(IndexError::Changed(p)) if p == Path::new("service.go")
    ));
}

// ---------------------------------------------------------------------------
// Todo 2.7: real-repository hardening fixtures
// ---------------------------------------------------------------------------

fn git_init(path: &Path) {
    git(path, &["init", "-q"]);
    git(path, &["config", "user.email", "fixture@example.invalid"]);
    git(path, &["config", "user.name", "Fixture"]);
}

fn git_commit(path: &Path) {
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
}

fn git_stdout(path: &Path, args: &[&str]) -> String {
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
    String::from_utf8(output.stdout).unwrap()
}

fn git_root_setup(
    path: &Path,
) -> (
    ProjectRoot,
    PermissionPolicy,
    Subject,
    arma_domain::Project,
    Cancellation,
) {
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
    let project = arma_domain::Project {
        id: subject.project_id,
        name: "Fixture".into(),
        created_at: arma_domain::UtcTimestamp::from_unix_millis(1),
    };
    (root, policy, subject, project, Cancellation::default())
}

#[test]
fn tracked_symlinks_are_recorded_without_following_their_targets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    fs::write(path.join("target.txt"), b"target\n").unwrap();
    std::os::unix::fs::symlink("target.txt", path.join("link_ok")).unwrap();
    std::os::unix::fs::symlink("missing", path.join("link_dangling")).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", path.join("link_abs")).unwrap();
    fs::create_dir(path.join("somedir")).unwrap();
    std::os::unix::fs::symlink("somedir", path.join("link_dir")).unwrap();
    git(
        path,
        &[
            "add",
            "target.txt",
            "link_ok",
            "link_dangling",
            "link_abs",
            "link_dir",
        ],
    );
    git_commit(path);

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    for link in ["link_ok", "link_dangling", "link_abs", "link_dir"] {
        assert!(
            manifest.symlinks.contains(Path::new(link)),
            "missing symlink entry {link}"
        );
    }
    for link in ["link_ok", "link_dangling", "link_abs", "link_dir"] {
        assert!(
            !manifest.files.contains_key(Path::new(link)),
            "symlink {link} must not be read"
        );
    }
    assert!(manifest.files.contains_key(Path::new("target.txt")));

    // A modified tracked symlink must not crash the status preflight.
    fs::remove_file(path.join("link_ok")).unwrap();
    std::os::unix::fs::symlink("other.txt", path.join("link_ok")).unwrap();
    let snapshot = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .unwrap();
    assert!(String::from_utf8_lossy(&snapshot.status).contains("link_ok"));
}

#[test]
fn submodule_gitlinks_and_dot_gitmodules_are_recorded_without_descending() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    // A real nested repository to obtain a commit pointer.
    let sub = tempfile::tempdir().unwrap();
    git_init(sub.path());
    fs::write(sub.path().join("sub.txt"), b"sub\n").unwrap();
    git(sub.path(), &["add", "sub.txt"]);
    git_commit(sub.path());
    let sha = git_stdout(sub.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_string();
    fs::write(
        path.join(".gitmodules"),
        "[submodule \"sub\"]\n\tpath = sub\n\turl = unused\n",
    )
    .unwrap();
    git(path, &["add", ".gitmodules"]);
    git(
        path,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sha},sub"),
        ],
    );
    // An uninitialized submodule directory.
    fs::create_dir(path.join("sub")).unwrap();

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    assert_eq!(manifest.submodules[Path::new("sub")], sha);
    assert!(!manifest.files.contains_key(Path::new("sub")));
    assert!(manifest.files.contains_key(Path::new(".gitmodules")));
    let snapshot = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .unwrap();
    assert!(String::from_utf8_lossy(&snapshot.status).contains("sub"));
}

#[test]
fn lfs_pointer_files_are_hashed_as_ordinary_tracked_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    fs::write(
        path.join(".gitattributes"),
        "*.png filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    fs::write(
        path.join("logo.png"),
        b"version https://git-lfs.github.com/spec/v1\noid sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nsize 4\n",
    )
    .unwrap();
    git(path, &["add", ".gitattributes", "logo.png"]);
    git_commit(path);

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    let expected = arma_domain::digest_payload(
        b"version https://git-lfs.github.com/spec/v1\noid sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nsize 4\n",
    );
    assert_eq!(manifest.files[Path::new("logo.png")], expected);
    assert!(manifest.files.contains_key(Path::new(".gitattributes")));
}

#[test]
fn secret_like_files_are_excluded_without_crashing_or_leaking_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    fs::write(path.join(".env"), b"SECRET=synthetic_env_token\n").unwrap();
    fs::write(path.join("data.db"), b"\0\0\0synthetic_db_secret\0").unwrap();
    fs::write(
        path.join("server.pem"),
        b"-----BEGIN synthetic_pem_secret-----\n",
    )
    .unwrap();
    fs::write(path.join("public.txt"), b"hello world\n").unwrap();
    git(
        path,
        &["add", ".env", "data.db", "server.pem", "public.txt"],
    );
    git_commit(path);
    // Also add an untracked secret file and a dirty unstaged edit to `.env`.
    fs::write(path.join(".env.local"), b"SECRET=untracked_secret\n").unwrap();
    fs::write(path.join(".env"), b"SECRET=dirty_env_secret\n").unwrap();

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let snap = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .unwrap();
    let combined_diffs = format!(
        "{}{}",
        String::from_utf8_lossy(&snap.staged_diff),
        String::from_utf8_lossy(&snap.unstaged_diff)
    );
    for secret in [
        "synthetic_env_token",
        "synthetic_db_secret",
        "synthetic_pem_secret",
        "untracked_secret",
        "dirty_env_secret",
    ] {
        assert!(
            !combined_diffs.contains(secret),
            "secret leaked into git diff: {secret}"
        );
    }

    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    assert!(manifest.files.contains_key(Path::new("public.txt")));
    for excluded in [".env", "data.db", "server.pem", ".env.local"] {
        assert!(
            !manifest.files.contains_key(Path::new(excluded)),
            "secret file {excluded} must not be hashed into manifest.files"
        );
        assert!(
            manifest.excluded_files.contains(Path::new(excluded)),
            "secret file {excluded} must be recorded in manifest.excluded_files"
        );
    }
}

#[test]
fn standard_git_lfs_filter_config_succeeds_without_running_lfs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    fs::write(
        path.join(".gitattributes"),
        "*.png filter=lfs diff=lfs merge=lfs -text\n",
    )
    .unwrap();
    let pointer = b"version https://git-lfs.github.com/spec/v1\noid sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\nsize 12\n";
    fs::write(path.join("asset.png"), pointer).unwrap();
    git(path, &["add", ".gitattributes", "asset.png"]);
    git_commit(path);
    // Configure standard Git LFS filter entries after committing the pointer
    // fixture (the test host may not have `git-lfs` installed).
    git(path, &["config", "filter.lfs.clean", "git-lfs clean -- %f"]);
    git(
        path,
        &["config", "filter.lfs.smudge", "git-lfs smudge -- %f"],
    );
    git(
        path,
        &["config", "filter.lfs.process", "git-lfs filter-process"],
    );
    git(path, &["config", "filter.lfs.required", "true"]);

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let snap = repo
        .snapshot(
            arma_runtime::git::Cleanliness::RequireClean,
            &policy,
            subject,
            &cancel,
        )
        .unwrap();
    assert!(snap.is_clean());
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    assert_eq!(
        manifest.files[Path::new("asset.png")],
        arma_domain::digest_payload(pointer)
    );
}

#[test]
fn non_secret_files_are_hashed_normally() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    fs::write(path.join("notes.txt"), b"plain text\n").unwrap();
    fs::write(path.join("blob.bin"), b"\0\0binary\0").unwrap();
    git(path, &["add", "notes.txt", "blob.bin"]);
    git_commit(path);

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    assert!(manifest.files.contains_key(Path::new("notes.txt")));
    assert!(manifest.files.contains_key(Path::new("blob.bin")));
}

#[test]
fn untracked_large_file_is_rejected_within_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    let bytes = vec![b'x'; 9 * 1024 * 1024];
    fs::write(path.join("big.bin"), &bytes).unwrap();

    let (root, policy, subject, _project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let error = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .err()
        .expect("expected an error");
    assert!(matches!(error, GitError::TooLarge));
}

fn write_fake_git(path: &Path, body: &str) -> PathBuf {
    let script = path.join("git-fake");
    fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[test]
fn git_command_errors_carry_a_bounded_redacted_stderr_snippet() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    let fake = write_fake_git(path, "echo stdout-line; echo boom >&2; exit 2");
    let (root, policy, subject, _project, cancel) = git_root_setup(path);
    let repo = arma_runtime::git::Repository::open_with_limits(&root, &fake, GitLimits::default())
        .unwrap();
    let error = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .err()
        .expect("expected an error");
    match &error {
        GitError::Command {
            program,
            exit_code,
            stderr,
        } => {
            assert_eq!(*exit_code, 2);
            assert!(program.contains("git-fake"));
            assert!(stderr.contains("boom"));
        }
        other => panic!("expected GitError::Command, got {other:?}"),
    }
}

#[test]
fn oversized_stderr_is_bounded_in_git_command_errors() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    let big = "x".repeat(8 * 1024);
    let fake = write_fake_git(path, &format!("echo stdout; echo {big} >&2; exit 3"));
    let (root, policy, subject, _project, cancel) = git_root_setup(path);
    let repo = arma_runtime::git::Repository::open_with_limits(&root, &fake, GitLimits::default())
        .unwrap();
    let error = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .err()
        .expect("expected an error");
    match &error {
        GitError::Command { stderr, .. } => assert!(stderr.len() <= 2048),
        other => panic!("expected GitError::Command, got {other:?}"),
    }
}

#[test]
fn short_timeout_returns_a_timeout_error_instead_of_hanging() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    let fake = write_fake_git(path, "sleep 5");
    let (root, policy, subject, _project, cancel) = git_root_setup(path);
    let limits = GitLimits::new(
        std::time::Duration::from_millis(200),
        arma_runtime::git::DEFAULT_GIT_STDOUT_BYTES,
        arma_runtime::git::DEFAULT_GIT_STDERR_BYTES,
    );
    let repo = arma_runtime::git::Repository::open_with_limits(&root, &fake, limits).unwrap();
    let error = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .err()
        .expect("expected an error");
    assert!(matches!(error, GitError::Timeout));
}

#[test]
fn oversized_stdout_is_truncated_and_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    for index in 0..20 {
        fs::write(path.join(format!("file{index:02}.txt")), b"x").unwrap();
    }
    let (root, policy, subject, _project, cancel) = git_root_setup(path);
    let limits = GitLimits::new(
        std::time::Duration::from_secs(15),
        32,
        arma_runtime::git::DEFAULT_GIT_STDERR_BYTES,
    );
    let repo =
        arma_runtime::git::Repository::open_with_limits(&root, Path::new("/usr/bin/git"), limits)
            .unwrap();
    let error = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .err()
        .expect("expected an error");
    assert!(matches!(error, GitError::TooLarge));
}

#[test]
fn unsafe_git_config_keys_are_each_rejected_and_merge_driver_never_executes() {
    let cases = [
        ("merge.evil.driver", "/bin/sh -c 'touch SENTINEL'"),
        ("merge.MixedCase.driver", "/bin/sh -c 'touch SENTINEL'"),
        ("core.sshCommand", "/bin/sh -c 'touch SENTINEL'"),
        ("core.askPass", "/bin/sh -c 'touch SENTINEL'"),
        ("credential.helper", "/bin/sh -c 'touch SENTINEL'"),
        (
            "credential.https://example.com.helper",
            "/bin/sh -c 'touch SENTINEL'",
        ),
        ("core.alternateRefsCommand", "/bin/sh -c 'touch SENTINEL'"),
        ("core.gitProxy", "/bin/sh -c 'touch SENTINEL'"),
        ("uploadpack.packObjectsHook", "/bin/sh -c 'touch SENTINEL'"),
        ("core.symlinks", "true"),
        ("core.fsmonitor", "/bin/sh -c 'touch SENTINEL'"),
        ("core.hooksPath", "/tmp/evil-hooks"),
        ("diff.external", "/bin/sh -c 'touch SENTINEL'"),
        ("diff.evil.textconv", "/bin/sh -c 'touch SENTINEL'"),
        ("filter.lfs.clean", "/bin/sh -c 'touch SENTINEL'"),
        ("filter.lfs.clean", "git-lfs clean -- %f; touch SENTINEL"),
        ("filter.evil.clean", "cat"),
    ];

    for (key, raw_value) in cases {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let sentinel = path.join("pwned-sentinel");
        let value = raw_value.replace("SENTINEL", &sentinel.to_string_lossy());
        git_init(path);
        fs::write(path.join(".gitattributes"), "*.txt merge=evil\n").unwrap();
        fs::write(path.join("notes.txt"), b"hello\n").unwrap();
        git(path, &["add", ".gitattributes", "notes.txt"]);
        git_commit(path);
        git(path, &["config", key, &value]);

        let (root, policy, subject, _project, cancel) = git_root_setup(path);
        let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
        let error = repo
            .snapshot(
                arma_runtime::git::Cleanliness::PreserveDirty,
                &policy,
                subject,
                &cancel,
            )
            .err()
            .unwrap_or_else(|| panic!("expected key `{key}` = `{value}` to be rejected"));
        assert!(
            matches!(error, GitError::Unsupported),
            "expected GitError::Unsupported for `{key}` = `{value}`, got {error:?}"
        );
        assert!(
            !sentinel.exists(),
            "malicious config `{key}` executed sentinel!"
        );
    }
}

#[test]
fn git_limits_are_clamped_to_safe_maxima() {
    let limits = GitLimits::new(std::time::Duration::from_secs(9999), usize::MAX, 0);
    assert_eq!(limits.timeout, arma_runtime::git::MAX_GIT_TIMEOUT);
    assert_eq!(limits.stdout_bytes, arma_runtime::git::MAX_GIT_STDOUT_BYTES);
    assert!(limits.stderr_bytes >= 20);
    let zero = GitLimits::new(std::time::Duration::ZERO, 0, 0);
    assert_eq!(zero.timeout, arma_runtime::git::DEFAULT_GIT_TIMEOUT);
}

#[test]
fn checked_out_submodule_is_recorded_without_descending_into_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    git_init(path);
    let sub = tempfile::tempdir().unwrap();
    git_init(sub.path());
    fs::write(sub.path().join("nested.txt"), b"nested\n").unwrap();
    git(sub.path(), &["add", "nested.txt"]);
    git_commit(sub.path());
    git(
        path,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub.path().to_str().unwrap(),
            "sub",
        ],
    );

    let (root, policy, subject, project, cancel) = git_root_setup(path);
    let repo = Repository::open(&root, Path::new("/usr/bin/git")).unwrap();
    let manifest = repo.onboard(&project, &policy, subject, &cancel).unwrap();
    let sha = git_stdout(sub.path(), &["rev-parse", "HEAD"])
        .trim()
        .to_string();
    assert_eq!(manifest.submodules[Path::new("sub")], sha);
    assert!(!manifest.files.contains_key(Path::new("sub")));
    assert!(!manifest.files.contains_key(Path::new("sub/nested.txt")));
    assert!(manifest.files.contains_key(Path::new(".gitmodules")));
    let snapshot = repo
        .snapshot(
            arma_runtime::git::Cleanliness::PreserveDirty,
            &policy,
            subject,
            &cancel,
        )
        .unwrap();
    assert!(String::from_utf8_lossy(&snapshot.status).contains("sub"));
}
