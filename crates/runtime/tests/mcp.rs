use std::{
    collections::BTreeMap,
    fs,
    num::NonZeroU32,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId, ToolCallId};
use arma_runtime::{
    mcp::{
        Client, McpError, PROTOCOL_VERSION, ReviewedTool, SUPPORTED_PROTOCOL_VERSIONS, Server,
        pin_descriptor,
    },
    paths::ProjectRoot,
    permissions::{Command, Grants, PermissionPolicy, Subject, Tool},
    sandbox::{Route, Scope},
    subprocess::{Cancellation, STDERR_TAIL_LIMIT},
    tools::ToolContext,
};
use serde_json::{Map, Value, json};

const TIMEOUT: Duration = Duration::from_secs(3);
const SOURCE: &str = "fixture";

const FIXTURE_SERVER: &str = r#"
mode=$1
descriptor=$2
other=$3
page=0
record() { printf '%s\n' "$1" >> transcript; }
reply() { printf '{"jsonrpc":"2.0","id":%s,"%s":%s}\n' "$id" "$1" "$2"; }
while IFS= read -r line; do
    record "$line"
    id=${line#*'"id":'}
    id=${id%%,*}
    case "$line" in
      *'"method":"initialize"'*)
        case "$line" in *'"capabilities":{}'*'"protocolVersion":"2025-11-25"'*) ;; *) exit 10;; esac
        protocol=2025-11-25
        tools='"tools":{}'
        case "$mode" in
          bad-version) protocol=1900-01-01 ;;
          v-2024-11-05) protocol=2024-11-05 ;;
          v-2025-03-26) protocol=2025-03-26 ;;
          v-2025-06-18) protocol=2025-06-18 ;;
          no-tools) tools='"resources":{}' ;;
          changed) tools='"tools":{"listChanged":true}' ;;
          unsolicited-list-changed) tools='"tools":{}' ;;
          unsolicited-list-changed-cap) tools='"tools":{"listChanged":true}' ;;
        esac
        reply result "{\"protocolVersion\":\"$protocol\",\"capabilities\":{$tools},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}"
        ;;
      *'"method":"notifications/initialized"'*) ready=yes ;;
      *'"method":"tools/list"'*)
        test "$ready" = yes || exit 11
        page=$((page+1))
        if [ "$mode" = changed ]; then
          if [ "$page" -eq 1 ]; then reply result "{\"tools\":[$descriptor]}"; else reply result "{\"tools\":[$other]}"; fi
        elif [ "$mode" = unsolicited-list-changed ]; then
          reply result "{\"tools\":[$descriptor]}"
          printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'
        elif [ "$mode" = unsolicited-list-changed-cap ]; then
          if [ "$page" -eq 1 ]; then
            reply result "{\"tools\":[$descriptor]}"
            printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'
          else
            reply result "{\"tools\":[$other]}"
          fi
        elif [ "$mode" = unknown-field ]; then
          reply result "{\"tools\":[{\"name\":\"approved\",\"inputSchema\":{\"type\":\"object\"},\"bogusField\":true}]}"
        elif [ "$mode" = bad-output-schema ]; then
          reply result "{\"tools\":[{\"name\":\"approved\",\"inputSchema\":{\"type\":\"object\"},\"outputSchema\":{\"type\":\"array\"}}]}"
        elif [ "$mode" = stderr-flood ]; then
          if [ "$page" -eq 1 ]; then
            i=0
            while [ "$i" -lt 2048 ]; do
              printf '0123456789012345678901234567890123456789012345678901234567890123\n' >&2
              i=$((i+1))
            done
            reply result "{\"tools\":[$descriptor]}"
          fi
        elif [ "$mode" = env-check ]; then
          printf '%s' "${ARMA_MCP_TEST:-missing}" > env_value
          reply result "{\"tools\":[$descriptor]}"
        elif [ "$mode" = reordered-keys ]; then
          reply result "{\"tools\":[{\"outputSchema\":{\"required\":[\"accepted\"],\"properties\":{\"accepted\":{\"type\":\"boolean\"}},\"type\":\"object\"},\"inputSchema\":{\"additionalProperties\":false,\"required\":[\"value\"],\"properties\":{\"value\":{\"type\":\"string\"}},\"type\":\"object\"},\"name\":\"approved\"}]}"
        elif [ "$page" -eq 1 ]; then
          printf '%s\n' '{"jsonrpc":"2.0","id":"peer","method":"sampling/createMessage","params":{}}'
          IFS= read -r client_reply || exit 12
          record "$client_reply"
          case "$client_reply" in *'"code":-32601'*'"id":"peer"'*) ;; *) exit 13;; esac
          reply result "{\"tools\":[$descriptor],\"nextCursor\":\"next\"}"
        else
          case "$line" in *'"cursor":"next"'*) ;; *) exit 14;; esac
          reply result "{\"tools\":[$other]}"
        fi
        ;;
      *'"method":"tools/call"'*)
        case "$line" in
          *'"value":"error"'*) reply error '{"code":-32602,"message":"fixture-controlled"}' ;;
          *'"value":"tool-failure"'*) reply result '{"content":[],"isError":true}' ;;
          *'"value":"bad-result"'*) reply result '{"content":[],"structuredContent":{"accepted":42}}' ;;
          *'"value":"wrong-id"'*) printf '%s\n' '{"jsonrpc":"2.0","id":999,"result":{"content":[]}}' ;;
          *'"value":"wait"'*) IFS= read -r notice || exit 15
            record "$notice"
            case "$notice" in *'"method":"notifications/cancelled"'*"\"requestId\":$id"*) ;; *) exit 16;; esac ;;
          *) reply result '{"content":[],"structuredContent":{"accepted":true}}' ;;
        esac
        ;;
      *) exit 17 ;;
    esac
done
printf '%s' yes > closed
"#;

fn descriptor(name: &str) -> Value {
    json!({
        "name": name,
        "inputSchema": {"type":"object", "properties":{"value":{"type":"string"}},
                        "required":["value"], "additionalProperties": false},
        "outputSchema": {"type":"object", "properties":{"accepted":{"type":"boolean"}},
                         "required":["accepted"]}
    })
}

fn identity(raw: &Value) -> Tool {
    Tool {
        source: SOURCE.into(),
        name: raw["name"].as_str().unwrap().into(),
        digest: pin_descriptor(raw).unwrap(),
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    mode: &'static str,
    tool: Value,
    other: Value,
    env: BTreeMap<String, String>,
    subject: Subject,
}

impl Fixture {
    fn new(mode: &'static str) -> Self {
        let mut other = descriptor("unapproved");
        if matches!(mode, "changed" | "unsolicited-list-changed-cap") {
            other = descriptor("approved");
            other["description"] = json!("new descriptor");
        }
        let mut tool = descriptor("approved");
        match mode {
            "external-schema" => {
                tool["inputSchema"]["properties"]["value"] =
                    json!({"$ref":"file:///untrusted/mcp-schema.json"})
            }
            "tasks-required" => tool["execution"] = json!({"taskSupport":"required"}),
            _ => {}
        }
        Self {
            directory: tempfile::tempdir().unwrap(),
            mode,
            tool,
            other,
            env: BTreeMap::new(),
            subject: Subject {
                project_id: ProjectId::generate(),
                task_id: RootTaskId::generate(),
                attempt_id: AttemptId::generate(),
                lease_id: LeaseId::generate(),
            },
        }
    }

    fn command(&self) -> Command {
        Command {
            executable: Path::new("/bin/sh").canonicalize().unwrap(),
            working_dir: self.directory.path().canonicalize().unwrap(),
            args: vec![
                "-c".into(),
                FIXTURE_SERVER.into(),
                "mcp-fixture".into(),
                self.mode.into(),
                self.tool.to_string(),
                self.other.to_string(),
            ],
        }
    }

    fn policy(&self, tool: bool) -> PermissionPolicy {
        PermissionPolicy::new(
            NonZeroU32::MIN,
            self.subject,
            Grants {
                execute: vec![self.command()],
                tool: if tool {
                    vec![identity(&self.tool), identity(&self.other)]
                } else {
                    Vec::new()
                },
                ..Grants::default()
            },
        )
        .unwrap()
    }

    fn server(&self) -> Server {
        Server {
            source: SOURCE.into(),
            command: self.command(),
            env: self.env.clone(),
            allowlist: BTreeMap::from([(
                "approved".into(),
                ReviewedTool::ToolOnly(identity(&self.tool).digest),
            )]),
        }
    }

    fn connect(&self, context: ToolContext<'_>) -> Result<Client, McpError> {
        Client::connect(self.server(), context, TIMEOUT, &Cancellation::default())
    }

    fn transcript(&self) -> String {
        fs::read_to_string(self.directory.path().join("transcript")).unwrap_or_default()
    }
}

fn args(value: Value) -> Map<String, Value> {
    Map::from_iter([("value".into(), value)])
}

#[test]
fn negotiates_lists_validates_and_dispatches_only_the_reviewed_tool() {
    assert_eq!(PROTOCOL_VERSION, "2025-11-25");
    let fixture = Fixture::new("normal");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    assert_eq!(client.protocol_version(), Some("2025-11-25"));
    let cancel = Cancellation::default();
    let tools = client.discover(TIMEOUT, &cancel).unwrap();
    assert_eq!(tools.len(), 2);
    assert_eq!(tools[0].0.digest, identity(&fixture.tool).digest);
    let id = ToolCallId::generate();
    assert!(matches!(
        client.call(
            id,
            "unapproved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel
        ),
        Err(McpError::UnapprovedTool)
    ));
    let no_tools = fixture.policy(false);
    assert!(matches!(
        client.call(
            id,
            "approved",
            args(json!("safe")),
            ToolContext {
                policy: &no_tools,
                ..context
            },
            TIMEOUT,
            &cancel
        ),
        Err(McpError::Denied(_))
    ));
    // Verify InvalidArguments preserves structural diagnostic without echoing secret value.
    match client.call(
        id,
        "approved",
        args(json!(42999111)),
        context,
        TIMEOUT,
        &cancel,
    ) {
        Err(McpError::InvalidArguments { detail }) => {
            assert!(
                detail.contains("/value"),
                "expected field path, got {detail}"
            );
            assert!(
                !detail.contains("42999111"),
                "must not echo raw argument value: {detail}"
            );
        }
        Err(other) => panic!("expected InvalidArguments, got {other:?}"),
        Ok(_) => panic!("expected InvalidArguments, got Ok"),
    }
    assert!(!fixture.transcript().contains("\"method\":\"tools/call\""));

    let result = client
        .call(
            id,
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel,
        )
        .unwrap();
    assert_eq!(result.structured_content, Some(json!({"accepted":true})));
    assert!(matches!(
        client.call(
            id,
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel
        ),
        Err(McpError::DuplicateCall)
    ));
    let call = |client: &mut Client, value| {
        client.call(
            ToolCallId::generate(),
            "approved",
            args(json!(value)),
            context,
            TIMEOUT,
            &cancel,
        )
    };
    match call(&mut client, "error") {
        Err(McpError::Remote { code, message }) => {
            assert_eq!(code, -32602);
            assert!(message.contains("fixture-controlled"));
        }
        Err(other) => panic!("expected Remote, got {other:?}"),
        Ok(_) => panic!("expected Remote, got Ok"),
    }
    assert!(call(&mut client, "tool-failure").unwrap().is_error);
    assert!(matches!(
        call(&mut client, "bad-result"),
        Err(McpError::InvalidResult { .. })
    ));
    assert!(matches!(
        call(&mut client, "wrong-id"),
        Err(McpError::Protocol { .. })
    ));
    assert!(matches!(
        client.discover(TIMEOUT, &cancel),
        Err(McpError::Closed)
    ));
    client.close().unwrap();
    assert!(fixture.directory.path().join("closed").is_file());
}

#[test]
fn reviewed_publication_tool_with_tool_grant_stops_before_transport() {
    let mut fixture = Fixture::new("normal");
    fixture.other = descriptor("open_pull_request");
    let tool = identity(&fixture.other);
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let cancel = Cancellation::default();
    let mut client = Client::connect(
        Server {
            source: SOURCE.into(),
            command: fixture.command(),
            env: BTreeMap::new(),
            allowlist: BTreeMap::from([(
                tool.name,
                ReviewedTool::RequiresAdditionalGrants(tool.digest),
            )]),
        },
        context,
        TIMEOUT,
        &cancel,
    )
    .unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    assert!(matches!(
        client.call(
            ToolCallId::generate(),
            "open_pull_request",
            args(json!("refs/heads/main")),
            context,
            TIMEOUT,
            &cancel
        ),
        Err(McpError::EffectsUnavailable)
    ));
    client.close().unwrap();
    let transcript = fixture.transcript();
    assert!(transcript.contains("\"method\":\"tools/list\""));
    assert!(!transcript.contains("\"method\":\"tools/call\""));
}

#[test]
fn rejects_unsupported_sessions_gracefully_and_negotiates_supported_versions() {
    for (mode, version_err) in [("bad-version", true), ("no-tools", false)] {
        let fixture = Fixture::new(mode);
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        let result = fixture.connect(context);
        if version_err {
            assert!(
                matches!(result, Err(McpError::Version { ref version }) if version == "1900-01-01")
            );
        } else {
            assert!(matches!(result, Err(McpError::NoTools)));
        }
        assert!(!fixture.transcript().contains("notifications/initialized"));
        // Failed connect() must close stdin gracefully so the server exits cleanly.
        let start = Instant::now();
        while !fixture.directory.path().join("closed").is_file() {
            assert!(
                start.elapsed() < TIMEOUT,
                "failed connect({mode}) did not close server gracefully"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    for (mode, expected) in [
        ("v-2024-11-05", "2024-11-05"),
        ("v-2025-03-26", "2025-03-26"),
        ("v-2025-06-18", "2025-06-18"),
        ("normal", "2025-11-25"),
    ] {
        assert!(SUPPORTED_PROTOCOL_VERSIONS.contains(&expected));
        let fixture = Fixture::new(mode);
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        let client = fixture.connect(context).unwrap();
        assert_eq!(client.protocol_version(), Some(expected));
        client.close().unwrap();
    }
}

#[test]
fn dynamic_catalog_and_unread_list_changed_require_current_reviewed_descriptor() {
    for mode in [
        "changed",
        "unsolicited-list-changed",
        "unsolicited-list-changed-cap",
    ] {
        let fixture = Fixture::new(mode);
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        let mut client = fixture.connect(context).unwrap();
        let cancel = Cancellation::default();
        client.discover(TIMEOUT, &cancel).unwrap();
        // Give the server a moment to push the unread notification into stdout pipe.
        thread::sleep(Duration::from_millis(40));
        assert!(
            matches!(
                client.call(
                    ToolCallId::generate(),
                    "approved",
                    args(json!("safe")),
                    context,
                    TIMEOUT,
                    &cancel
                ),
                Err(McpError::UnapprovedTool)
            ),
            "mode {mode} should have rejected stale tool before call"
        );
        assert!(
            !fixture.transcript().contains("\"method\":\"tools/call\""),
            "mode {mode} leaked tools/call"
        );
        client.close().unwrap();
    }
}

#[test]
fn deadline_and_cancellation_notify_the_server_then_close_the_session() {
    for cancel_early in [false, true] {
        let fixture = Fixture::new("normal");
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        let mut client = fixture.connect(context).unwrap();
        let cancel = Cancellation::default();
        client.discover(TIMEOUT, &cancel).unwrap();
        let result = thread::scope(|scope| {
            if cancel_early {
                scope.spawn(|| {
                    let start = Instant::now();
                    while !fixture.transcript().contains("\"method\":\"tools/call\"") {
                        assert!(start.elapsed() < TIMEOUT);
                        thread::sleep(Duration::from_millis(10));
                    }
                    cancel.cancel();
                });
            }
            client.call(
                ToolCallId::generate(),
                "approved",
                args(json!("wait")),
                context,
                if cancel_early {
                    TIMEOUT
                } else {
                    Duration::from_millis(300)
                },
                &cancel,
            )
        });
        if cancel_early {
            assert!(matches!(result, Err(McpError::Cancelled)));
        } else {
            assert!(matches!(result, Err(McpError::Timeout)));
        }
        assert!(
            fixture
                .transcript()
                .contains("\"method\":\"notifications/cancelled\"")
        );
        assert!(matches!(
            client.discover(TIMEOUT, &Cancellation::default()),
            Err(McpError::Closed)
        ));
        assert!(fixture.directory.path().join("closed").is_file());
    }
}

#[test]
fn validates_schemas_and_rejects_unknown_fields_during_discover() {
    // External schema ref is rejected immediately during discover().
    let fixture = Fixture::new("external-schema");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    let cancel = Cancellation::default();
    match client.discover(TIMEOUT, &cancel).err().unwrap() {
        McpError::Schema { detail } => {
            assert!(
                detail.contains("external MCP schema references"),
                "expected preserved schema diagnostic, got {detail}"
            );
        }
        other => panic!("expected McpError::Schema, got {other:?}"),
    }
    assert!(!fixture.transcript().contains("\"method\":\"tools/call\""));
    client.close().unwrap();

    // Unknown field on ToolDescriptor rejected during discover().
    let fixture = Fixture::new("unknown-field");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    assert!(matches!(
        client.discover(TIMEOUT, &cancel),
        Err(McpError::Protocol { .. })
    ));
    client.close().unwrap();

    // Invalid outputSchema rejected during discover().
    let fixture = Fixture::new("bad-output-schema");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    assert!(matches!(
        client.discover(TIMEOUT, &cancel),
        Err(McpError::Schema { .. })
    ));
    client.close().unwrap();

    // Tasks-required rejected before calling.
    let fixture = Fixture::new("tasks-required");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    assert!(matches!(
        client.call(
            ToolCallId::generate(),
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel,
        ),
        Err(McpError::TasksUnavailable)
    ));
    assert!(!fixture.transcript().contains("\"method\":\"tools/call\""));
    client.close().unwrap();
}

#[test]
fn canonical_schema_pin_env_allowlist_bounded_stderr_and_reconnect() {
    // 1. Canonical schema pin matches across differently ordered keys.
    let fixture = Fixture::new("reordered-keys");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    let cancel = Cancellation::default();
    let tools = client.discover(TIMEOUT, &cancel).unwrap();
    assert_eq!(tools[0].0.digest, identity(&fixture.tool).digest);
    client.close().unwrap();

    // 2. Allowlisted env passes through; forbidden env vars are rejected.
    let mut fixture = Fixture::new("env-check");
    fixture.env.insert("ARMA_MCP_TEST".into(), "ok".into());
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    assert_eq!(
        fs::read_to_string(fixture.directory.path().join("env_value")).unwrap(),
        "ok"
    );
    client.close().unwrap();

    for forbidden in [
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "BASH_ENV",
        "HTTP_PROXY",
    ] {
        let mut fixture = Fixture::new("normal");
        fixture.env.insert(forbidden.into(), "evil".into());
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        assert!(
            matches!(fixture.connect(context), Err(McpError::Configuration)),
            "expected forbidden env `{forbidden}` to be rejected"
        );
    }

    // 3. Bounded stderr flood does not deadlock and stays within STDERR_TAIL_LIMIT.
    let fixture = Fixture::new("stderr-flood");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    client.disconnect().unwrap();
    assert!(!client.last_stderr().is_empty());
    assert!(client.last_stderr().len() <= STDERR_TAIL_LIMIT);

    // 4. Reconnect re-establishes session while preserving anti-replay ToolCallId set.
    let fixture = Fixture::new("normal");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    let reused_id = ToolCallId::generate();
    client
        .call(
            reused_id,
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel,
        )
        .unwrap();
    client.disconnect().unwrap();
    client.reconnect(context, TIMEOUT, &cancel).unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    assert!(matches!(
        client.call(
            reused_id,
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel
        ),
        Err(McpError::DuplicateCall)
    ));
    let fresh = client
        .call(
            ToolCallId::generate(),
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel,
        )
        .unwrap();
    assert_eq!(fresh.structured_content, Some(json!({"accepted":true})));
    client.close().unwrap();
}

#[test]
fn large_bidirectional_send_does_not_deadlock_stdio_pipes() {
    let dir = tempfile::tempdir().unwrap();
    let tool = descriptor("approved");
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    // Python server emits ~160 KiB of log notifications to stdout BEFORE reading
    // the ~160 KiB tools/call request from stdin, which would deadlock a naive
    // blocking write-then-read transport on 64 KiB OS pipes.
    let py = r#"
import sys, json
desc = json.loads(sys.argv[1])
pad = "x" * 1024
while True:
    line = sys.stdin.readline()
    if not line:
        break
    msg = json.loads(line)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"flood","version":"1"}}}) + "\n")
        sys.stdout.flush()
    elif m == "tools/list":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"tools":[desc]}}) + "\n")
        sys.stdout.flush()
        # Flood stdout (>160 KiB) immediately before reading next request.
        for _ in range(160):
            sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"notifications/log","params":{"data":pad}}) + "\n")
        sys.stdout.flush()
    elif m == "tools/call":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":{"content":[],"structuredContent":{"accepted":True}}}) + "\n")
        sys.stdout.flush()
"#;
    let python = Path::new("/usr/bin/python3")
        .canonicalize()
        .or_else(|_| Path::new("/opt/homebrew/bin/python3").canonicalize())
        .expect("python3 required for deadlock test");
    let make_cmd = || Command {
        executable: python.clone(),
        working_dir: dir.path().canonicalize().unwrap(),
        args: vec!["-u".into(), "-c".into(), py.into(), tool.to_string()],
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            execute: vec![make_cmd()],
            tool: vec![identity(&tool)],
            ..Default::default()
        },
    )
    .unwrap();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let cancel = Cancellation::default();
    let mut client = Client::connect(
        Server {
            source: SOURCE.into(),
            command: make_cmd(),
            env: BTreeMap::new(),
            allowlist: BTreeMap::from([(
                "approved".into(),
                ReviewedTool::ToolOnly(identity(&tool).digest),
            )]),
        },
        context,
        TIMEOUT,
        &cancel,
    )
    .unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    let big_value = "a".repeat(160 * 1024);
    let res = client
        .call(
            ToolCallId::generate(),
            "approved",
            args(json!(big_value)),
            context,
            TIMEOUT,
            &cancel,
        )
        .unwrap();
    assert_eq!(res.structured_content, Some(json!({"accepted": true})));
    client.close().unwrap();
}

#[test]
fn sandboxed_mcp_server_runs_and_cannot_read_outside_scope() {
    let fixture = tempfile::tempdir().unwrap();
    let project_dir = fixture.path().join("project");
    fs::create_dir(&project_dir).unwrap();
    let init = std::process::Command::new("/usr/bin/git")
        .current_dir(&project_dir)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["init", "-q"])
        .status()
        .unwrap();
    assert!(init.success());
    let outside_secret = fixture.path().join("outside-secret.txt");
    fs::write(&outside_secret, b"TOP_SECRET_VALUE").unwrap();
    fs::write(project_dir.join("allowed.txt"), b"allowed-data\n").unwrap();

    let tool = descriptor("approved");
    let script = format!(
        r#"
if IFS= read -r ok < "allowed.txt" && [ "$ok" = "allowed-data" ]; then
    read_ok=true
else
    read_ok=false
fi
if (IFS= read -r _secret < "{}") 2>/dev/null; then
    escaped=true
else
    escaped=false
fi
while IFS= read -r line; do
    id=${{line#*'"id":'}}
    id=${{id%%,*}}
    case "$line" in
      *'"method":"initialize"'*)
        printf '{{"jsonrpc":"2.0","id":%s,"result":{{"protocolVersion":"2025-11-25","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"sbx","version":"1"}}}}}}\n' "$id" ;;
      *'"method":"tools/list"'*)
        printf '{{"jsonrpc":"2.0","id":%s,"result":{{"tools":[%s]}}}}\n' "$id" '{}' ;;
      *'"method":"tools/call"'*)
        if [ "$read_ok" = "true" ] && [ "$escaped" = "false" ]; then
          printf '{{"jsonrpc":"2.0","id":%s,"result":{{"content":[],"structuredContent":{{"accepted":true}}}}}}\n' "$id"
        else
          printf '{{"jsonrpc":"2.0","id":%s,"result":{{"content":[],"structuredContent":{{"accepted":false}}}}}}\n' "$id"
        fi ;;
    esac
done
"#,
        outside_secret.display(),
        tool
    );
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = ProjectRoot::discover(subject.project_id, &project_dir, vec![]).unwrap();
    let bash = if Path::new("/bin/bash").exists() {
        Path::new("/bin/bash").canonicalize().unwrap()
    } else {
        Path::new("/usr/bin/bash").canonicalize().unwrap()
    };
    let make_cmd = || Command {
        executable: bash.clone(),
        working_dir: root.path().to_path_buf(),
        args: vec!["-c".into(), script.clone()],
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().join("allowed.txt")],
            execute: vec![make_cmd()],
            tool: vec![identity(&tool)],
            ..Default::default()
        },
    )
    .unwrap();
    let context = ToolContext {
        policy: &policy,
        subject,
    };
    let cancel = Cancellation::default();
    let mut client = Client::connect_sandboxed(
        Server {
            source: SOURCE.into(),
            command: make_cmd(),
            env: BTreeMap::new(),
            allowlist: BTreeMap::from([(
                "approved".into(),
                ReviewedTool::ToolOnly(identity(&tool).digest),
            )]),
        },
        &root,
        Scope {
            route: Route::LocalShell,
            read: vec!["allowed.txt".into()],
            write: vec![],
            requires_network: false,
        },
        context,
        TIMEOUT,
        &cancel,
    )
    .unwrap();
    client.discover(TIMEOUT, &cancel).unwrap();
    let res = client
        .call(
            ToolCallId::generate(),
            "approved",
            args(json!("probe")),
            context,
            TIMEOUT,
            &cancel,
        )
        .unwrap();
    assert_eq!(
        res.structured_content,
        Some(json!({"accepted": true})),
        "sandboxed MCP server was able to read outside-scope file!"
    );
    client.close().unwrap();
}
