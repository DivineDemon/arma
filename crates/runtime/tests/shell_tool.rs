//! Integration tests for the sandboxed `shell` builtin tool (todo 2.6).

use std::{
    fs,
    num::NonZeroU32,
    time::{Duration, Instant},
};

use arma_domain::{
    AttemptId, LeaseId, ProjectId, RootTaskId, SchemaVersion, Sha256Digest, ToolCallId,
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Command, Grants, PermissionPolicy, Subject},
    project_tools,
    tools::{ToolContext, ToolRegistry, ToolRequest},
};
use serde_json::{Value, json};

const SHELL_DIGEST: Sha256Digest = Sha256Digest([9; 32]);

struct Fixture {
    _directory: tempfile::TempDir,
    root: std::sync::Arc<ProjectRoot>,
    policy: PermissionPolicy,
    subject: Subject,
    registry: ToolRegistry,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        fs::create_dir_all(project.join(".git")).unwrap();
        fs::create_dir_all(project.join("sub")).unwrap();
        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = std::sync::Arc::new(
            ProjectRoot::discover(subject.project_id, &project, vec![]).unwrap(),
        );
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                tool: [project_tools::identity("shell", SHELL_DIGEST)]
                    .into_iter()
                    .collect(),
                ..Grants::default()
            },
        )
        .unwrap();
        let mut registry = ToolRegistry::default();
        project_tools::register(&mut registry, root.clone(), SHELL_DIGEST).unwrap();
        Self {
            _directory: directory,
            root,
            policy,
            subject,
            registry,
        }
    }

    /// Policy that authorizes the exact sandbox command the tool derives
    /// from `command` and `cwd`.
    fn policy_with_execute(&self, command: &str, cwd: Option<&str>) -> PermissionPolicy {
        let working_dir = match cwd {
            None => self.root.path().to_path_buf(),
            Some(dir) => self.root.path().join(dir),
        };
        let cmd = Command {
            executable: "/bin/bash".into(),
            working_dir,
            args: vec![
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                command.into(),
            ],
        };
        PermissionPolicy::new(
            NonZeroU32::MIN,
            self.subject,
            Grants {
                execute: vec![cmd],
                read: vec![self.root.path().into()],
                write: vec![self.root.path().into()],
                tool: [project_tools::identity("shell", SHELL_DIGEST)]
                    .into_iter()
                    .collect(),
                ..Grants::default()
            },
        )
        .unwrap()
    }

    fn invoke(&self, args: Value) -> Result<Value, arma_runtime::tools::ToolError> {
        self.registry
            .invoke(
                ToolRequest {
                    id: ToolCallId::generate(),
                    name: "shell",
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

    /// Invoke with the policy that authorizes the derived sandbox command.
    fn invoke_ok(
        &self,
        command: &str,
        cwd: Option<&str>,
        extra: Value,
    ) -> Result<Value, arma_runtime::tools::ToolError> {
        let mut args = json!({"command": command});
        if let Some(dir) = cwd {
            args["cwd"] = json!(dir);
        }
        if !extra.is_null() {
            let object = args.as_object_mut().unwrap();
            for (key, value) in extra.as_object().unwrap() {
                object.insert(key.clone(), value.clone());
            }
        }
        let policy = self.policy_with_execute(command, cwd);
        let context = ToolContext {
            policy: &policy,
            subject: self.subject,
        };
        let request = ToolRequest {
            id: ToolCallId::generate(),
            name: "shell",
            schema_version: SchemaVersion::V1,
            arguments: &serde_json::to_vec(&args).unwrap(),
        };
        self.registry
            .invoke(request, context)
            .map(|response| response.result().clone())
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_runs_echo_and_returns_stdout() {
    let fixture = Fixture::new();
    let result = fixture.invoke_ok("echo hello", None, json!({})).unwrap();
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["stdout"], "hello\n");
    assert_eq!(result["stderr"], "");
    assert!(!result["timed_out"].as_bool().unwrap());
    assert!(!result["truncated"].as_bool().unwrap());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_captures_non_zero_exit() {
    let fixture = Fixture::new();
    let result = fixture.invoke_ok("exit 7", None, json!({})).unwrap();
    assert_eq!(result["exit_code"], 7);
    assert!(!result["timed_out"].as_bool().unwrap());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_captures_stderr() {
    let fixture = Fixture::new();
    let result = fixture.invoke_ok("echo err 1>&2", None, json!({})).unwrap();
    assert_eq!(result["exit_code"], 0);
    assert!(result["stderr"].as_str().unwrap().contains("err"));
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_timeout_kills_hanging_command() {
    let fixture = Fixture::new();
    let start = Instant::now();
    let result = fixture
        .invoke_ok("while :; do :; done", None, json!({"timeout_ms": 500}))
        .unwrap();
    let elapsed = start.elapsed();
    assert!(result["timed_out"].as_bool().unwrap());
    assert!(elapsed < Duration::from_secs(5), "elapsed {elapsed:?}");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_output_cap_truncates() {
    let fixture = Fixture::new();
    let long = "x".repeat(1024);
    let result = fixture
        .invoke_ok(&format!("echo {long}"), None, json!({"stdout_bytes": 64}))
        .unwrap();
    assert!(result["truncated"].as_bool().unwrap());
    let stdout = result["stdout"].as_str().unwrap();
    assert!(stdout.len() <= 64, "stdout len {}", stdout.len());
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_cwd_relative_path_works() {
    let fixture = Fixture::new();
    let result = fixture
        .invoke_ok("echo hi > out", Some("sub"), json!({}))
        .unwrap();
    assert_eq!(result["exit_code"], 0);
    let out = fs::read_to_string(fixture.root.path().join("sub").join("out")).unwrap();
    assert_eq!(out, "hi\n");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_default_cwd_reads_root_file_and_writes_new_root_and_sub_files() {
    let fixture = Fixture::new();
    // A pre-existing file at the project root must be readable when the
    // shell runs with its default cwd (the project root).
    fs::write(
        fixture.root.path().join("input.txt"),
        "root-alpha\nroot-beta\n",
    )
    .unwrap();
    // One bash script: read a root file with a bash builtin (the locked Bash
    // tool profile intentionally does not grant exec of host coreutils such
    // as `cat`, so builtin `read` exercises the same sandbox file-read
    // boundary), create a NEW root file via builtin redirection, and create
    // a file inside an existing subdirectory. `set -eu` makes any sandbox
    // denial abort the script and fail the exit-code assertion.
    let script = "set -eu\n\
         while IFS= read -r line; do printf '%s\\n' \"$line\"; done < input.txt\n\
         printf 'root-created\\n' > root-out.txt\n\
         printf 'nested-created\\n' > sub/nested-out.txt\n\
         echo finished\n";
    let result = fixture.invoke_ok(script, None, json!({})).unwrap();
    assert_eq!(
        result["exit_code"],
        0,
        "default root shell must read and write inside the project root; stderr={}",
        result["stderr"].as_str().unwrap_or("")
    );
    assert_eq!(result["stdout"], "root-alpha\nroot-beta\nfinished\n");
    assert_eq!(
        fs::read_to_string(fixture.root.path().join("root-out.txt")).unwrap(),
        "root-created\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.path().join("sub").join("nested-out.txt")).unwrap(),
        "nested-created\n"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_explicit_dot_cwd_matches_default_root_scope() {
    let fixture = Fixture::new();
    fs::write(fixture.root.path().join("dot-input.txt"), b"dot-line\n").unwrap();
    let script = "read -r line < dot-input.txt && printf '%s\\n' \"$line\"";
    let result = fixture.invoke_ok(script, Some("."), json!({})).unwrap();
    assert_eq!(
        result["exit_code"],
        0,
        "cwd \".\" must resolve to the project root; stderr={}",
        result["stderr"].as_str().unwrap_or("")
    );
    assert_eq!(result["stdout"], "dot-line\n");
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_root_scope_keeps_protected_env_read_and_write_denied() {
    let fixture = Fixture::new();
    let env_path = fixture.root.path().join(".env");
    fs::write(&env_path, "SUPER_SECRET_NEEDLE=do-not-leak\n").unwrap();
    // The root scope widens access to the project subtree but must NOT
    // override protected-name masking: `.env` stays unreadable and
    // unwritable through the real sandbox backend. The `read`/redirection
    // builtins are used so the check crosses the file-open boundary itself
    // rather than depending on external coreutils being executable.
    let script = "if read -r secret < .env 2>/dev/null; then echo READ_LEAK; else echo read-denied; fi\n\
         if printf 'tampered\\n' > .env 2>/dev/null; then echo WRITE_ALLOWED; else echo write-denied; fi\n";
    let result = fixture.invoke_ok(script, None, json!({})).unwrap();
    assert_eq!(
        result["exit_code"],
        0,
        "denied accesses are handled inside the script; stderr={}",
        result["stderr"].as_str().unwrap_or("")
    );
    let stdout = result["stdout"].as_str().unwrap();
    assert!(stdout.contains("read-denied"), "stdout was: {stdout}");
    assert!(stdout.contains("write-denied"), "stdout was: {stdout}");
    assert!(
        !stdout.contains("READ_LEAK"),
        "secret read leaked: {stdout}"
    );
    assert!(
        !stdout.contains("WRITE_ALLOWED"),
        "protected .env write was allowed: {stdout}"
    );
    assert!(
        !stdout.contains("do-not-leak"),
        "secret contents leaked into stdout: {stdout}"
    );
    assert_eq!(
        fs::read_to_string(&env_path).unwrap(),
        "SUPER_SECRET_NEEDLE=do-not-leak\n",
        "protected .env must remain unchanged"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_write_outside_project_is_denied() {
    let fixture = Fixture::new();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("escape");
    let command = format!("echo leaked > {}", target.display());
    let result = fixture.invoke_ok(&command, None, json!({})).unwrap();
    assert!(
        !target.exists(),
        "a write outside the project scope must fail"
    );
    assert!(
        !result["exit_code"].is_null(),
        "the outside write must fail"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_rejects_cwd_with_traversal() {
    let fixture = Fixture::new();
    let args = json!({"command": "echo hi", "cwd": "../x"});
    assert!(
        fixture.invoke(args).is_err(),
        "cwd with traversal must be rejected"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_rejects_absolute_cwd() {
    let fixture = Fixture::new();
    let args = json!({"command": "echo hi", "cwd": "/tmp"});
    assert!(
        fixture.invoke(args).is_err(),
        "absolute cwd must be rejected"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_rejects_empty_command() {
    let fixture = Fixture::new();
    let args = json!({"command": ""});
    assert!(
        fixture.invoke(args).is_err(),
        "empty command must be rejected"
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn shell_rejects_oversized_command() {
    let fixture = Fixture::new();
    let args = json!({"command": "x".repeat(9000)});
    assert!(
        fixture.invoke(args).is_err(),
        "oversized command must be rejected"
    );
}
