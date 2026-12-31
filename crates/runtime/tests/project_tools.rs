use std::{fs, num::NonZeroU32, os::unix::fs::symlink, path::PathBuf, sync::Arc};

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
use sha2::{Digest, Sha256};

struct Fixture {
    directory: tempfile::TempDir,
    registry: ToolRegistry,
    policy: PermissionPolicy,
    subject: Subject,
    root_path: PathBuf,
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
        let root_path = root.path().to_path_buf();
        let mut registry = ToolRegistry::default();
        project_tools::register(&mut registry, root, digest).unwrap();
        Self {
            directory,
            registry,
            policy,
            subject,
            root_path,
        }
    }

    /// Invoke a tool with an alternative policy (used to test narrow
    /// directory grants).
    fn invoke_with_policy(
        &self,
        policy: &PermissionPolicy,
        name: &str,
        args: Value,
    ) -> Result<Value, ToolError> {
        self.registry
            .invoke(
                ToolRequest {
                    id: ToolCallId::generate(),
                    name,
                    schema_version: SchemaVersion::V1,
                    arguments: &serde_json::to_vec(&args).unwrap(),
                },
                ToolContext {
                    policy,
                    subject: self.subject,
                },
            )
            .map(|response| response.result().clone())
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

fn full_sha256(bytes: &[u8]) -> Value {
    json!(Sha256Digest(Sha256::digest(bytes).into()))
}

/// Byte offset of the first byte of 1-based `line` in `content`.
fn line_start_offset(content: &str, line: usize) -> u64 {
    let mut offset = 0u64;
    for (index, segment) in content.split_inclusive('\n').enumerate() {
        if index + 1 == line {
            return offset;
        }
        offset += segment.len() as u64;
    }
    panic!("line {line} not found");
}

#[test]
fn returns_the_same_line_reference_from_read_and_search_and_skips_binary() {
    let project = Fixture::new();
    let original = b"first\r\nneedle\r\nlast\n";
    project.write("src/text.txt", original);
    let binary_bytes = b"needle\0\xff";
    project.write("src/binary.bin", binary_bytes);
    let read = project
        .invoke(
            "read",
            json!({"path": "src/text.txt", "start_line": 2, "end_line": 2}),
        )
        .unwrap();
    let search = project
        .invoke("search", json!({"query": "needle"}))
        .unwrap();
    assert_eq!(search["items"].as_array().unwrap().len(), 1);
    assert_eq!(search["items"][0]["line"], 2);
    assert_eq!(search["items"][0]["text"], "needle");
    // Read and search agree on the line identity fields; read adds the offset.
    assert_eq!(
        search["items"][0]["line"],
        read["lines"]["items"][0]["line"]
    );
    assert_eq!(
        search["items"][0]["text"],
        read["lines"]["items"][0]["text"]
    );
    assert_eq!(search["items"][0]["path"], read["path"]);
    assert_eq!(read["lines"]["items"][0]["byte_offset"], 7);

    // File-level metadata appears once at the header; no per-line hash/bytes.
    assert_eq!(read["path"], "src/text.txt");
    assert_eq!(read["sha256"], full_sha256(original));
    assert_eq!(read["bytes"], original.len() as u64);
    assert_eq!(read["total_lines"], 3);
    assert_eq!(read["start_line"], 2);
    assert_eq!(read["end_line"], 2);
    assert_eq!(read["first_byte_offset"], 7);
    assert_eq!(read["returned_lines"], 1);
    for item in read["lines"]["items"].as_array().unwrap() {
        assert!(item.get("prefix_sha256").is_none());
        assert!(item.get("prefix_bytes").is_none());
        assert!(item.get("sha256").is_none());
        assert!(item.get("path").is_none());
    }
    for item in search["items"].as_array().unwrap() {
        assert!(item.get("prefix_sha256").is_none());
        assert!(item.get("prefix_bytes").is_none());
    }

    let binary = project
        .invoke("read", json!({"path": "src/binary.bin"}))
        .unwrap();
    assert_eq!(binary["kind"], "binary");
    assert_eq!(binary["lines"]["items"], json!([]));
    assert_eq!(binary["returned_lines"], 0);
    assert!(binary["first_byte_offset"].is_null());
    assert_eq!(binary["bytes"], binary_bytes.len() as u64);
    assert_eq!(binary["sha256"], full_sha256(binary_bytes));

    let changed = b"first\r\nneedle\r\nchanged\n";
    project.write("src/text.txt", changed);
    let changed_read = project
        .invoke(
            "read",
            json!({"path": "src/text.txt", "start_line": 2, "end_line": 2}),
        )
        .unwrap();
    assert_eq!(changed_read["sha256"], full_sha256(changed));
    assert_ne!(changed_read["sha256"], read["sha256"]);
    let changed_search = project
        .invoke("search", json!({"query": "needle"}))
        .unwrap();
    assert_eq!(changed_search["items"][0]["text"], "needle");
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
    assert_eq!(read["lines"]["items"][0]["line"], 1);
    assert_eq!(read["lines"]["items"][0]["text"], "first");
    // The header hashes and sizes the COMPLETE file, not the 256 KiB window.
    let large_bytes = fs::read(project.directory.path().join("large.txt")).unwrap();
    assert_eq!(read["bytes"], large_bytes.len() as u64);
    assert_eq!(read["sha256"], full_sha256(&large_bytes));
    assert_eq!(read["total_lines"], 3);
    assert_eq!(read["first_byte_offset"], 0);
    assert_eq!(read["returned_lines"], 1);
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

#[test]
fn reads_exact_middle_range_with_offsets_and_full_hash_header() {
    let project = Fixture::new();
    let content: String = (1..=10).map(|index| format!("line {index}\n")).collect();
    project.write("range.txt", content.as_bytes());

    let read = project
        .invoke(
            "read",
            json!({"path": "range.txt", "start_line": 3, "end_line": 5}),
        )
        .unwrap();

    assert_eq!(read["kind"], "text");
    assert_eq!(read["start_line"], 3);
    assert_eq!(read["end_line"], 5);
    assert_eq!(read["total_lines"], 10);
    assert_eq!(read["bytes"], content.len() as u64);
    assert_eq!(read["sha256"], full_sha256(content.as_bytes()));
    assert_eq!(read["first_byte_offset"], line_start_offset(&content, 3));
    assert_eq!(read["returned_lines"], 3);
    assert_eq!(read["lines"]["truncated"], false);

    let items = read["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (offset, line) in [3usize, 4, 5].into_iter().enumerate() {
        assert_eq!(items[offset]["line"], line);
        assert_eq!(items[offset]["text"], format!("line {line}"));
        assert_eq!(
            items[offset]["byte_offset"],
            line_start_offset(&content, line)
        );
    }
}

#[test]
fn end_line_past_eof_returns_available_lines_and_reports_the_end() {
    let project = Fixture::new();
    let content: String = (1..=10).map(|index| format!("line {index}\n")).collect();
    project.write("range.txt", content.as_bytes());

    let read = project
        .invoke(
            "read",
            json!({"path": "range.txt", "start_line": 8, "end_line": 20}),
        )
        .unwrap();

    let items = read["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(read["returned_lines"], 3);
    assert_eq!(read["lines"]["truncated"], false);
    assert_eq!(read["total_lines"], 10);
    assert_eq!(read["first_byte_offset"], line_start_offset(&content, 8));
    assert_eq!(items[0]["line"], 8);
    assert_eq!(items[2]["line"], 10);
    assert_eq!(items[2]["text"], "line 10");
}

#[test]
fn start_line_past_total_returns_empty_and_rejects_bad_ranges_and_unknown_fields() {
    let project = Fixture::new();
    let content: String = (1..=10).map(|index| format!("line {index}\n")).collect();
    project.write("range.txt", content.as_bytes());

    let read = project
        .invoke("read", json!({"path": "range.txt", "start_line": 100}))
        .unwrap();
    assert_eq!(read["kind"], "text");
    assert_eq!(read["lines"]["items"], json!([]));
    assert_eq!(read["returned_lines"], 0);
    assert!(read["first_byte_offset"].is_null());
    assert_eq!(read["total_lines"], 10);
    assert_eq!(read["lines"]["truncated"], false);

    // start_line > end_line is a structured handler error.
    assert!(
        project
            .invoke(
                "read",
                json!({"path": "range.txt", "start_line": 5, "end_line": 2})
            )
            .is_err()
    );
    // Unknown request fields remain denied.
    assert!(
        project
            .invoke("read", json!({"path": "range.txt", "bogus": true}))
            .is_err()
    );
}

#[test]
fn high_start_line_in_large_file_returns_deep_range_bounded() {
    let project = Fixture::new();
    let line = |index: usize| format!("{index:05} {}\n", "x".repeat(60));
    let content: String = (1..=20_000).map(&line).collect();
    project.write("deep.txt", content.as_bytes());

    let read = project
        .invoke(
            "read",
            json!({"path": "deep.txt", "start_line": 15_000, "end_line": 15_002}),
        )
        .unwrap();

    // The deep range is returned directly, not the 256 KiB prefix.
    let items = read["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    for (offset, line_number) in [15_000usize, 15_001, 15_002].into_iter().enumerate() {
        assert_eq!(items[offset]["line"], line_number);
        assert_eq!(items[offset]["text"], line(line_number).trim_end());
        assert_eq!(
            items[offset]["byte_offset"],
            line_start_offset(&content, line_number)
        );
    }
    assert_eq!(
        read["first_byte_offset"],
        line_start_offset(&content, 15_000)
    );
    assert_eq!(read["returned_lines"], 3);
    assert_eq!(read["lines"]["truncated"], false);
    assert_eq!(read["total_lines"], 20_000);
    assert_eq!(read["bytes"], content.len() as u64);
    assert_eq!(read["sha256"], full_sha256(content.as_bytes()));
    let encoded = serde_json::to_vec(items).unwrap();
    assert!(encoded.len() <= 16 * 1024);

    // An open-ended read of the same large file stays item/byte bounded.
    let bounded = project.invoke("read", json!({"path": "deep.txt"})).unwrap();
    let bounded_items = bounded["lines"]["items"].as_array().unwrap();
    assert!(!bounded_items.is_empty());
    assert!(bounded_items.len() <= 100);
    assert_eq!(bounded["lines"]["truncated"], true);
    assert!(serde_json::to_vec(bounded_items).unwrap().len() <= 16 * 1024);
    assert_eq!(bounded_items[0]["line"], 1);
}

#[test]
fn wide_range_truncates_to_a_contiguous_bounded_prefix() {
    let project = Fixture::new();
    let content: String = (1..=200)
        .map(|index| format!("{index:04} {}\n", "y".repeat(180)))
        .collect();
    project.write("wide.txt", content.as_bytes());

    let read = project
        .invoke(
            "read",
            json!({"path": "wide.txt", "start_line": 1, "end_line": 200}),
        )
        .unwrap();

    assert_eq!(read["lines"]["truncated"], true);
    let items = read["lines"]["items"].as_array().unwrap();
    assert!(!items.is_empty());
    assert!(serde_json::to_vec(items).unwrap().len() <= 16 * 1024);
    let numbers: Vec<usize> = items
        .iter()
        .map(|item| item["line"].as_u64().unwrap() as usize)
        .collect();
    assert_eq!(numbers[0], 1);
    for pair in numbers.windows(2) {
        assert_eq!(pair[1], pair[0] + 1, "returned range must be contiguous");
    }
    assert!(*numbers.last().unwrap() < 200);
    // Byte offsets stay consistent with the file even when the range is
    // truncated to a prefix.
    let bytes = content.as_bytes();
    for item in items {
        let line = item["line"].as_u64().unwrap() as usize;
        let text = item["text"].as_str().unwrap();
        let offset = item["byte_offset"].as_u64().unwrap();
        assert_eq!(offset, line_offset(&content, line));
        assert_eq!(
            &bytes[offset as usize..(offset as usize + text.len())],
            text.as_bytes()
        );
    }
}

#[test]
fn overlong_line_truncates_and_skips_later_lines() {
    let project = Fixture::new();
    let content = format!("ok\n{}\nafter\n", "z".repeat(20_000));
    project.write("long-line.txt", content.as_bytes());

    let read = project
        .invoke(
            "read",
            json!({"path": "long-line.txt", "start_line": 1, "end_line": 3}),
        )
        .unwrap();

    assert_eq!(read["lines"]["truncated"], true);
    let items = read["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["line"], 1);
    assert_eq!(items[0]["text"], "ok");
    assert_eq!(read["returned_lines"], 1);
}

fn line_offset(content: &str, line: usize) -> u64 {
    let mut offset = 0u64;
    for (index, segment) in content.split_inclusive('\n').enumerate() {
        if index + 1 == line {
            return offset;
        }
        offset += segment.len() as u64;
    }
    panic!("line {line} not found in {content:?}");
}

fn line_text_of(content: &str, line: usize) -> String {
    content.lines().nth(line - 1).unwrap().to_owned()
}

#[test]
fn read_byte_offsets_cross_check_against_file_bytes() {
    let project = Fixture::new();
    // CRLF line endings, then a final line without a trailing newline.
    let content = "first\r\nneedle\r\nlast";
    project.write("crlf.txt", content.as_bytes());

    let read = project.invoke("read", json!({"path": "crlf.txt"})).unwrap();
    assert_eq!(read["kind"], "text");
    assert_eq!(read["sha256"], full_sha256(content.as_bytes()));
    assert_eq!(read["bytes"], content.len() as u64);
    assert_eq!(read["total_lines"], 3);
    assert_eq!(read["first_byte_offset"], 0);

    let items = read["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let bytes = content.as_bytes();
    for (index, item) in items.iter().enumerate() {
        let line = index + 1;
        assert_eq!(item["line"], line);
        let text = line_text_of(content, line);
        assert_eq!(item["text"], text);
        let offset = item["byte_offset"].as_u64().unwrap();
        assert_eq!(offset, line_offset(content, line));
        // The first bytes at the reported offset must be the line text.
        assert_eq!(
            &bytes[offset as usize..(offset as usize + text.len())],
            text.as_bytes()
        );
    }
}

#[test]
fn read_byte_offsets_for_lines_in_a_file_larger_than_one_scan_chunk() {
    let project = Fixture::new();
    let mut content = String::new();
    for index in 0..1600 {
        let text = format!("line {index:04} {}", "x".repeat(30));
        content.push_str(&text);
        content.push('\n');
    }
    // More than one 64 KiB scan chunk.
    assert!(content.len() > 64 * 1024);
    project.write("wide-chunks.txt", content.as_bytes());

    let read = project
        .invoke(
            "read",
            json!({"path": "wide-chunks.txt", "start_line": 1000, "end_line": 1005}),
        )
        .unwrap();
    let items = read["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 6);
    let bytes = content.as_bytes();
    for (index, item) in items.iter().enumerate() {
        let line = 1000 + index;
        assert_eq!(item["line"], line);
        let text = line_text_of(&content, line);
        assert_eq!(item["text"], text);
        let offset = item["byte_offset"].as_u64().unwrap();
        assert_eq!(offset, line_offset(&content, line));
        assert_eq!(
            &bytes[offset as usize..(offset as usize + text.len())],
            text.as_bytes()
        );
    }
}

#[test]
fn read_first_byte_offset_is_null_when_no_line_is_returned() {
    let project = Fixture::new();
    // One line whose JSON encoding alone exceeds the output byte budget, so
    // no item is returned and there is no "first returned line".
    let content = format!("\"{}\n", "\"".repeat(16300));
    project.write("over-budget-line.txt", content.as_bytes());

    let read = project
        .invoke("read", json!({"path": "over-budget-line.txt"}))
        .unwrap();
    assert_eq!(read["lines"]["items"], json!([]));
    assert_eq!(read["lines"]["truncated"], true);
    assert_eq!(read["returned_lines"], 0);
    assert!(read["first_byte_offset"].is_null());
    assert_eq!(read["total_lines"], 1);
}

#[test]
fn read_validates_utf8_only_for_lines_selected_for_output() {
    let project = Fixture::new();
    let content = b"ok\n\xff\nfine\n";
    project.write("invalid.txt", content);

    // Line 2 contains invalid UTF-8 but is outside the requested range.
    let outside = project
        .invoke(
            "read",
            json!({"path": "invalid.txt", "start_line": 1, "end_line": 1}),
        )
        .unwrap();
    assert_eq!(outside["kind"], "text");
    let items = outside["lines"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["text"], "ok");

    // Selecting the invalid line makes the file binary and drops the items.
    let inside = project
        .invoke(
            "read",
            json!({"path": "invalid.txt", "start_line": 2, "end_line": 2}),
        )
        .unwrap();
    assert_eq!(inside["kind"], "binary");
    assert_eq!(inside["lines"]["items"], json!([]));
    assert_eq!(inside["returned_lines"], 0);
    assert!(inside["first_byte_offset"].is_null());
}

#[test]
fn gitignore_rules_apply_under_a_full_grant_and_survive_a_narrow_directory_grant() {
    let project = Fixture::new();
    project.write(".gitignore", "*.log\n/build\n");
    project.write("src/.gitignore", "generated/\n");
    project.write("debug.log", "x");
    project.write("build/out.txt", "x");
    project.write("src/generated/a.txt", "x");
    project.write("src/keep.txt", "x");
    // Full grant: the root .gitignore rules apply.
    let listed = project.invoke("list", json!({})).unwrap();
    let paths: Vec<String> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["path"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        paths,
        [".gitignore", "src", "src/.gitignore", "src/keep.txt"]
    );
    // Narrow grant: only `src/` is readable, so the root .gitignore is
    // denied; the walk must not error and the src/.gitignore rules apply.
    let narrow = PermissionPolicy::new(
        NonZeroU32::MIN,
        project.subject,
        Grants {
            read: vec![project.root_path.join("src")],
            tool: ["read", "search", "list"]
                .map(|name| project_tools::identity(name, Sha256Digest([9; 32])))
                .into(),
            ..Grants::default()
        },
    )
    .unwrap();
    let listed = project
        .invoke_with_policy(&narrow, "list", json!({"directory": "src"}))
        .unwrap();
    let paths: Vec<String> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["path"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        paths,
        ["src/.gitignore".to_owned(), "src/keep.txt".to_owned()]
    );
}

#[test]
fn search_truncates_overlong_match_lines() {
    let project = Fixture::new();
    // Line 1 has the query near the start; line 2 has it near the end.
    // Each line is well over 20 KiB.
    let head = format!("needle {}", "h".repeat(30_000));
    let tail = format!("{} needle", "t".repeat(30_000));
    project.write("big.txt", format!("{head}\n{tail}\n"));
    let found = project
        .invoke("search", json!({"query": "needle"}))
        .unwrap();
    let items = found["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["line"], 1);
    assert_eq!(items[1]["line"], 2);
    assert_eq!(items[0]["path"], "big.txt");
    for item in items {
        let text = item["text"].as_str().unwrap();
        assert!(
            text.contains("needle"),
            "the bounded snippet must retain the match: {text}"
        );
        assert!(
            text.ends_with("…"),
            "truncated snippet must carry an ellipsis marker"
        );
        assert!(text.len() <= 1024 + "…".len(), "snippet must be bounded");
        // The JSON string must be valid UTF-8 (it came from a &str).
        assert!(!text.contains('\u{FFFD}'));
    }
    // The near-end match must keep the query even though the line prefix does
    // not contain it.
    let second = items[1]["text"].as_str().unwrap();
    assert!(second.contains("needle"));
    assert!(second.starts_with('…'));
    assert_eq!(found["truncated"], true);
}

#[test]
fn nested_gitignore_slash_patterns_are_rooted_at_their_own_directory() {
    let project = Fixture::new();
    // Root rules: an explicitly anchored pattern and a slash-containing
    // pattern (anchored to the ignore file's directory even without a leading
    // slash), plus a basename glob.
    project.write(".gitignore", "/build\nsrc/generated/\n*.log\n");
    // Nested rules: an anchored-to-src pattern and a slash path inside src.
    project.write("src/.gitignore", "/local.txt\nsub/deep.txt\n");
    // Root-level files.
    project.write("build/out.txt", "x"); // ignored by /build
    project.write("app.log", "x"); // ignored by *.log
    project.write("keep.txt", "x");
    // src tree.
    project.write("src/generated/a.txt", "x"); // root /src/generated/
    project.write("src/local.txt", "x"); // src /.local.txt
    project.write("src/sub/deep.txt", "x"); // src sub/deep.txt
    project.write("src/sub/other.txt", "x");
    project.write("src/keep.txt", "x");

    let listed = project.invoke("list", json!({})).unwrap();
    let mut paths: Vec<String> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["path"].as_str().unwrap().to_owned())
        .collect();
    paths.sort();
    // Exact inclusion/exclusion set: ignored files and ignored directories
    // (build, src/generated) are absent; every other entry is present.
    assert_eq!(
        paths,
        [
            ".gitignore",
            "keep.txt",
            "src",
            "src/.gitignore",
            "src/keep.txt",
            "src/sub",
            "src/sub/other.txt",
        ]
    );
}

#[test]
fn narrow_grant_denies_root_gitignore_but_keeps_nested_rules_and_protection() {
    let project = Fixture::new();
    // A root rule that would hide src/keep.txt IF the root ignore were read.
    project.write(".gitignore", "src/keep.txt\n");
    project.write("src/.gitignore", "generated/\n");
    project.write("src/keep.txt", "x");
    project.write("src/generated/a.txt", "x");
    project.write("src/.env", "SECRET=do-not-read");

    // Under a full grant the root rule applies and hides src/keep.txt.
    let full = project.invoke("list", json!({"directory": "src"})).unwrap();
    let full_paths: Vec<String> = full["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["path"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        !full_paths.contains(&"src/keep.txt".to_owned()),
        "full grant must apply root rule: {full_paths:?}"
    );

    // Narrow grant to src only: root .gitignore read is denied, so its rule is
    // skipped (src/keep.txt reappears), while src/.gitignore still applies.
    let narrow = PermissionPolicy::new(
        NonZeroU32::MIN,
        project.subject,
        Grants {
            read: vec![project.root_path.join("src")],
            tool: ["read", "search", "list"]
                .map(|name| project_tools::identity(name, Sha256Digest([9; 32])))
                .into(),
            ..Grants::default()
        },
    )
    .unwrap();

    // Prove the denial path is real: reading the root ignore under the narrow
    // policy is rejected by the runtime (not merely absent).
    let root_ignore_read =
        project.invoke_with_policy(&narrow, "read", json!({"path": ".gitignore"}));
    assert!(
        root_ignore_read.is_err(),
        "root .gitignore must be outside the narrow grant"
    );

    let listed = project
        .invoke_with_policy(&narrow, "list", json!({"directory": "src"}))
        .unwrap();
    let paths: Vec<String> = listed["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["path"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        paths.contains(&"src/keep.txt".to_owned()),
        "denied root rules must not hide src file: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.starts_with("src/generated")),
        "readable nested .gitignore must still apply: {paths:?}"
    );
    assert!(
        !paths.iter().any(|p| p.contains(".env")),
        "protected names stay blocked even when ignore loading is skipped: {paths:?}"
    );

    // Direct read of the protected secret remains blocked under narrow grant.
    let secret_read = project.invoke_with_policy(&narrow, "read", json!({"path": "src/.env"}));
    assert!(secret_read.is_err(), "src/.env read must be denied");
}

#[test]
fn read_argument_decode_error_never_echoes_a_secret_value() {
    let project = Fixture::new();
    let secret = "ghp_9f8e7d6c5b4a_SECRETVALUE_0123456789abcdef";
    // `start_line` must be a positive integer; supplying the secret as a
    // string makes raw serde echo it in its Display.
    let error = project
        .invoke("read", json!({"path": "any.txt", "start_line": secret}))
        .expect_err("wrong-typed start_line must be rejected");
    let detail = match error {
        ToolError::InvalidArguments(detail) => detail,
        other => panic!("expected InvalidArguments, got {other:?}"),
    };
    assert!(!detail.contains(secret), "detail leaked secret: {detail}");
    assert!(
        !detail.contains("ghp_"),
        "no token prefix may survive: {detail}"
    );
    assert!(detail.contains("start_line"), "field named: {detail}");
    assert!(detail.contains("invalid type"), "category kept: {detail}");
    assert!(detail.contains("line 1"), "location kept: {detail}");
    assert!(detail.len() <= 220, "bounded: {}", detail.len());
}
