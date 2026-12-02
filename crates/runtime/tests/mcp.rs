use std::{
    collections::BTreeMap,
    fs,
    num::NonZeroU32,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId, Sha256Digest, ToolCallId};
use arma_runtime::{
    mcp::{Client, McpError, PROTOCOL_VERSION, ReviewedTool, Server},
    permissions::{Command, Grants, PermissionPolicy, Subject, Tool},
    subprocess::Cancellation,
    tools::ToolContext,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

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
          no-tools) tools='"resources":{}' ;;
          changed) tools='"tools":{"listChanged":true}' ;;
        esac
        reply result "{\"protocolVersion\":\"$protocol\",\"capabilities\":{$tools},\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}"
        ;;
      *'"method":"notifications/initialized"'*) ready=yes ;;
      *'"method":"tools/list"'*)
        test "$ready" = yes || exit 11
        page=$((page+1))
        if [ "$mode" = changed ]; then
          if [ "$page" -eq 1 ]; then reply result "{\"tools\":[$descriptor]}"; else reply result "{\"tools\":[$other]}"; fi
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
        digest: Sha256Digest(Sha256::digest(serde_json::to_vec(raw).unwrap()).into()),
    }
}

struct Fixture {
    directory: tempfile::TempDir,
    mode: &'static str,
    tool: Value,
    other: Value,
    subject: Subject,
}

impl Fixture {
    fn new(mode: &'static str) -> Self {
        let mut other = descriptor("unapproved");
        if mode == "changed" {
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

    fn connect(&self, context: ToolContext<'_>) -> Result<Client, McpError> {
        Client::connect(
            Server {
                source: SOURCE.into(),
                command: self.command(),
                allowlist: BTreeMap::from([(
                    "approved".into(),
                    ReviewedTool::ToolOnly(identity(&self.tool).digest),
                )]),
            },
            context,
            TIMEOUT,
            &Cancellation::default(),
        )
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
    assert!(matches!(
        client.call(id, "approved", args(json!(42)), context, TIMEOUT, &cancel),
        Err(McpError::InvalidArguments)
    ));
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
    assert!(matches!(
        call(&mut client, "error"),
        Err(McpError::Remote(-32602))
    ));
    assert!(call(&mut client, "tool-failure").unwrap().is_error);
    assert!(matches!(
        call(&mut client, "bad-result"),
        Err(McpError::InvalidResult)
    ));
    assert!(matches!(
        call(&mut client, "wrong-id"),
        Err(McpError::Protocol)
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
fn rejects_unsupported_sessions_before_initialization_completes() {
    for (mode, version) in [("bad-version", true), ("no-tools", false)] {
        let fixture = Fixture::new(mode);
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        let result = fixture.connect(context);
        if version {
            assert!(matches!(result, Err(McpError::Version)));
        } else {
            assert!(matches!(result, Err(McpError::NoTools)));
        }
        assert!(!fixture.transcript().contains("notifications/initialized"));
    }
}

#[test]
fn dynamic_catalog_requires_a_current_reviewed_descriptor() {
    let fixture = Fixture::new("changed");
    let policy = fixture.policy(true);
    let context = ToolContext {
        policy: &policy,
        subject: fixture.subject,
    };
    let mut client = fixture.connect(context).unwrap();
    let cancel = Cancellation::default();
    client.discover(TIMEOUT, &cancel).unwrap();
    assert!(matches!(
        client.call(
            ToolCallId::generate(),
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel
        ),
        Err(McpError::UnapprovedTool)
    ));
    assert!(!fixture.transcript().contains("\"method\":\"tools/call\""));
    client.close().unwrap();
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
fn rejects_required_tasks_and_external_schema_references_before_calling() {
    for mode in ["external-schema", "tasks-required"] {
        let fixture = Fixture::new(mode);
        let policy = fixture.policy(true);
        let context = ToolContext {
            policy: &policy,
            subject: fixture.subject,
        };
        let mut client = fixture.connect(context).unwrap();
        let cancel = Cancellation::default();
        client.discover(TIMEOUT, &cancel).unwrap();
        let result = client.call(
            ToolCallId::generate(),
            "approved",
            args(json!("safe")),
            context,
            TIMEOUT,
            &cancel,
        );
        if mode == "external-schema" {
            assert!(matches!(result, Err(McpError::Schema)));
        } else {
            assert!(matches!(result, Err(McpError::TasksUnavailable)));
        }
        assert!(!fixture.transcript().contains("\"method\":\"tools/call\""));
        client.close().unwrap();
    }
}
