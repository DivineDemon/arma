use std::{fs, num::NonZeroU32, os::unix::fs::symlink, sync::Arc};

use arma_domain::{
    AttemptId, LeaseId, ProjectId, RootTaskId, SchemaVersion, Sha256Digest, ToolCallId,
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Grants, PermissionPolicy, Subject},
    project_tools,
    tools::{ToolContext, ToolError, ToolRegistry, ToolRequest},
};
use serde_json::{Value, json};

struct Fixture {
    directory: tempfile::TempDir,
    registry: ToolRegistry,
    policy: PermissionPolicy,
    subject: Subject,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join(".git")).unwrap();
        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = Arc::new(
            ProjectRoot::discover(subject.project_id, directory.path(), vec!["hidden".into()])
                .unwrap(),
        );
        let digest = Sha256Digest([9; 32]);
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into()],
                tool: ["read", "search", "list"]
                    .map(|name| project_tools::identity(name, digest))
                    .into(),
                ..Grants::default()
            },
        )
        .unwrap();
        let mut registry = ToolRegistry::default();
        project_tools::register(&mut registry, root, digest).unwrap();
        Self {
            directory,
            registry,
            policy,
            subject,
        }
    }

    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) {
        let path = self.directory.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn invoke(&self, name: &str, args: Value) -> Result<Value, ToolError> {
        self.registry
            .invoke(
                ToolRequest {
                    id: ToolCallId::generate(),
                    name,
                    schema_version: SchemaVersion::V1,
                    arguments: &serde_json::to_vec(&args).unwrap(),
                },
                ToolContext {
                    policy: &self.policy,
                    subject: self.subject,
                },
            )
            .map(|response| response.result().clone())
    }
}

#[test]
fn filters_ignored_nested_linked_and_protected_paths() {
    let project = Fixture::new();
    project.write(".gitignore", "*.tmp\n/skip/\n");
    project.write("src/.gitignore", "!keep.tmp\n/local.txt\n");
    project.write("src/keep.tmp", "target text");
    for path in [
        "skip/file.txt",
        "src/drop.tmp",
        "src/local.txt",
        "hidden/auth",
        "src/.env",
        "src/vendor/.git/HEAD",
        "src/vendor/file.txt",
    ] {
        project.write(path, "target text");
    }
    symlink("keep.tmp", project.directory.path().join("src/alias")).unwrap();
    let listed = project.invoke("list", json!({})).unwrap();
    let paths: Vec<_> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["path"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        [".gitignore", "src", "src/.gitignore", "src/keep.tmp"]
    );
    assert_eq!(
        project.invoke("list", json!({"directory": "src"})).unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let found = project
        .invoke("search", json!({"query": "target text"}))
        .unwrap();
    assert_eq!(found["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["items"][0]["path"], "src/keep.tmp");
    for path in [
        "src/drop.tmp",
        "skip/file.txt",
        "src/local.txt",
        "hidden/auth",
        "src/.env",
        "src/alias",
        "../outside",
        "src/vendor/file.txt",
    ] {
        assert!(
            project.invoke("read", json!({"path": path})).is_err(),
            "{path}"
        );
    }
    assert!(
        project
            .invoke("list", json!({"directory": "skip"}))
            .is_err()
    );
}

#[test]
fn returns_the_same_line_reference_from_read_and_search_and_skips_binary() {
    let project = Fixture::new();
    project.write("src/text.txt", b"first\r\nneedle\r\nlast\n");
    project.write("src/binary.bin", b"needle\0\xff");
    let read = project
        .invoke("read", json!({"path": "src/text.txt", "start_line": 2}))
        .unwrap();
    let search = project
        .invoke("search", json!({"query": "needle"}))
        .unwrap();
    assert_eq!(search["items"].as_array().unwrap().len(), 1);
    assert_eq!(search["items"][0], read["lines"]["items"][0]);
    assert_eq!(search["items"][0]["line"], 2);
    assert_eq!(search["items"][0]["text"], "needle");
    assert_eq!(search["items"][0]["prefix_bytes"], 20);
    let binary = project
        .invoke("read", json!({"path": "src/binary.bin"}))
        .unwrap();
    assert_eq!(binary["kind"], "binary");
    assert_eq!(binary["lines"]["items"], json!([]));
    project.write("src/text.txt", b"first\r\nneedle\r\nchanged\n");
    let changed = project
        .invoke("search", json!({"query": "needle"}))
        .unwrap();
    assert_ne!(
        changed["items"][0]["prefix_sha256"],
        search["items"][0]["prefix_sha256"]
    );
}

#[test]
fn bounds_file_windows_and_serialized_results() {
    let project = Fixture::new();
    project.write(
        "large.txt",
        format!("first\n{}\ntail marker\n", "a".repeat(300_000)),
    );
    let read = project
        .invoke("read", json!({"path": "large.txt"}))
        .unwrap();
    assert_eq!(read["lines"]["truncated"], true);
    assert_eq!(read["lines"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(read["lines"]["items"][0]["prefix_bytes"], 262_144);
    let tail = project
        .invoke("search", json!({"query": "tail marker"}))
        .unwrap();
    assert_eq!(tail["truncated"], true);
    assert_eq!(tail["items"], json!([]));

    project.write(
        "escaped.txt",
        format!("{}\n", "\t".repeat(1000)).repeat(100),
    );
    let read = project
        .invoke("read", json!({"path": "escaped.txt"}))
        .unwrap();
    assert_eq!(read["lines"]["truncated"], true);
    let encoded = serde_json::to_vec(&read["lines"]["items"]).unwrap();
    assert!(encoded.len() <= 16 * 1024);
    assert!(!read["lines"]["items"].as_array().unwrap().is_empty());

    for index in 0..101 {
        project.write(&format!("many/{index:03}.txt"), "");
    }
    let list = project
        .invoke("list", json!({"directory": "many"}))
        .unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 100);
    assert_eq!(list["truncated"], true);
}

#[test]
fn oversized_ignore_rules_fail_closed() {
    let project = Fixture::new();
    project.write(
        ".gitignore",
        format!("{}\nprivate.txt\n", "#".repeat(35_000)),
    );
    project.write("private.txt", "hidden");
    assert!(
        project
            .invoke("read", json!({"path":"private.txt"}))
            .is_err()
    );
    assert!(project.invoke("list", json!({})).is_err());
}
