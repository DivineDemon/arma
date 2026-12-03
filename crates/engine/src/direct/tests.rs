use std::{collections::VecDeque, fs, num::NonZeroU32, sync::Arc};

use arma_domain::{
    AdapterKind, LeaseId, ModelId, ProjectId, ProviderAccount, ProviderAccountId, ProviderId,
    RootTaskId, Sha256Digest,
};
use arma_providers::{openrouter::ChatToolCall, transport::TransportLimits};
use arma_runtime::{
    paths::{ProjectRoot, edits},
    permissions::{Grants, PermissionPolicy, SpendGrant, Subject},
    project_tools,
};
use tempfile::TempDir;

use super::*;

struct Fixture {
    directory: TempDir,
    registry: ToolRegistry,
    policy: PermissionPolicy,
    subject: Subject,
    tools: Vec<ChatTool>,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join(".git")).unwrap();
        fs::write(directory.path().join("input.txt"), "target marker").unwrap();
        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root =
            Arc::new(ProjectRoot::discover(subject.project_id, directory.path(), vec![]).unwrap());
        let digest = Sha256Digest([1; 32]);
        let names = ["search", "write", "read"];
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: vec![root.path().into()],
                write: vec![root.path().into()],
                tool: names
                    .iter()
                    .map(|name| project_tools::identity(name, digest))
                    .collect(),
                ..Grants::default()
            },
        )
        .unwrap();
        let mut registry = ToolRegistry::default();
        project_tools::register(&mut registry, root.clone(), digest).unwrap();
        edits::register(&mut registry, root, digest).unwrap();
        let tools = names
            .into_iter()
            .map(|name| ChatTool {
                name: name.into(),
                description: None,
                parameters: Default::default(),
            })
            .collect();
        Self {
            directory,
            registry,
            policy,
            subject,
            tools,
        }
    }

    fn tool_loop(&self, rounds: usize, calls: usize) -> ToolLoop<'_> {
        ToolLoop {
            registry: &self.registry,
            context: ToolContext {
                policy: &self.policy,
                subject: self.subject,
            },
            tools: &self.tools,
            limits: ToolLoopLimits {
                duration: Duration::from_secs(5),
                rounds: NonZeroUsize::new(rounds).unwrap(),
                calls: NonZeroUsize::new(calls).unwrap(),
                output_bytes: NonZeroUsize::new(4096).unwrap(),
            },
        }
    }
}

fn call(id: &str, name: &str, args: &str) -> ChatToolCall {
    ChatToolCall::from_arguments(id.into(), name.into(), args.into()).unwrap()
}

fn write(id: &str, path: &str, content: &str) -> ChatToolCall {
    call(
        id,
        "write",
        &json!({"path":path,"expected":{"kind":"absent"},"content":content}).to_string(),
    )
}

fn tool_round(calls: Vec<ChatToolCall>) -> Round {
    Round {
        text: String::new(),
        completion: ChatCompletion {
            finish_reason: FinishReason::ToolCalls,
            native_finish_reason: None,
            tool_calls: calls,
            usage: None,
        },
        metadata: ChatMetadata::default(),
    }
}

fn finished() -> Round {
    Round {
        text: "Verified".into(),
        completion: ChatCompletion {
            finish_reason: FinishReason::Stop,
            native_finish_reason: None,
            tool_calls: Vec::new(),
            usage: None,
        },
        metadata: ChatMetadata::default(),
    }
}

struct Script<'a> {
    rounds: VecDeque<Round>,
    inspect: &'a mut dyn FnMut(&[ChatMessage]),
}

impl RoundModel for Script<'_> {
    async fn complete(
        &mut self,
        messages: &[ChatMessage],
        _: Duration,
    ) -> Result<Round, ToolLoopError> {
        (self.inspect)(messages);
        Ok(self.rounds.pop_front().expect("unexpected model round"))
    }
}

fn user() -> Vec<ChatMessage> {
    vec![ChatMessage::User("Find the marker and record it".into())]
}

fn result(message: &ChatMessage, id: &str) -> Value {
    let ChatMessage::Tool { call_id, content } = message else {
        panic!("expected tool result")
    };
    assert_eq!(call_id, id);
    serde_json::from_str(content).unwrap()
}

#[tokio::test]
async fn drives_search_edit_and_verification_through_typed_tools() {
    let fixture = Fixture::new();
    let mut admissions = Vec::new();
    let script = Script {
        rounds: [
            tool_round(vec![call("find", "search", r#"{"query":"marker"}"#)]),
            tool_round(vec![
                write("edit", "result.txt", "verified marker"),
                call("verify", "read", r#"{"path":"result.txt"}"#),
            ]),
            finished(),
        ]
        .into(),
        inspect: &mut |messages| match messages {
            [ChatMessage::User(_)] => {}
            [_, ChatMessage::Assistant { tool_calls, .. }, search] => {
                assert_eq!(tool_calls[0].id, "find");
                assert_eq!(
                    result(search, "find")["result"]["items"][0]["path"],
                    "input.txt"
                );
            }
            [
                _,
                _,
                _,
                ChatMessage::Assistant { tool_calls, .. },
                edit,
                verify,
            ] => {
                assert_eq!(
                    tool_calls
                        .iter()
                        .map(|call| call.id.as_str())
                        .collect::<Vec<_>>(),
                    ["edit", "verify"]
                );
                assert_eq!(result(edit, "edit")["ok"], true);
                assert_eq!(
                    result(verify, "verify")["result"]["lines"]["items"][0]["text"],
                    "verified marker"
                );
            }
            _ => panic!("unexpected transcript shape"),
        },
    };
    let output = fixture
        .tool_loop(3, 3)
        .drive(
            script,
            user(),
            |round| {
                admissions.push(round);
                true
            },
            |value| Some(value.clone()),
        )
        .await
        .unwrap();
    assert_eq!(admissions, [1, 2, 3]);
    assert_eq!(output.rounds.len(), 3);
    assert_eq!(output.text, "Verified");
    assert_eq!(
        fs::read(fixture.directory.path().join("result.txt")).unwrap(),
        b"verified marker"
    );
}

#[tokio::test]
async fn duplicate_ids_prevent_effect_replay_and_block_the_rest_of_the_batch() {
    let fixture = Fixture::new();
    let script = Script {
        rounds: [
            tool_round(vec![write("edit", "result.txt", "first")]),
            tool_round(vec![
                write("new", "first-in-batch.txt", "must not run"),
                write("edit", "replayed.txt", "must not run"),
            ]),
        ]
        .into(),
        inspect: &mut |_| {},
    };
    assert!(matches!(
        fixture
            .tool_loop(3, 4)
            .drive(script, user(), |_| true, |value| Some(value.clone()))
            .await,
        Err(ToolLoopError::DuplicateCall)
    ));
    let script = Script {
        rounds: [tool_round(vec![write(
            "edit",
            "replayed.txt",
            "must not run",
        )])]
        .into(),
        inspect: &mut |_| {},
    };
    assert!(matches!(
        fixture
            .tool_loop(2, 4)
            .drive(script, user(), |_| true, |value| Some(value.clone()))
            .await,
        Err(ToolLoopError::DuplicateCall)
    ));
    assert!(fixture.directory.path().join("result.txt").is_file());
    assert!(!fixture.directory.path().join("first-in-batch.txt").exists());
    assert!(!fixture.directory.path().join("replayed.txt").exists());
}

#[tokio::test]
async fn round_limit_prevents_effects_and_malformed_arguments_reach_typed_decoder() {
    let fixture = Fixture::new();
    let script = Script {
        rounds: [tool_round(vec![write(
            "write-on-last-round",
            "result.txt",
            "must not run",
        )])]
        .into(),
        inspect: &mut |_| {},
    };
    assert!(matches!(
        fixture
            .tool_loop(1, 1)
            .drive(script, user(), |_| true, |value| Some(value.clone()))
            .await,
        Err(ToolLoopError::RoundLimit)
    ));
    let script = Script {
        rounds: [
            tool_round(vec![call("malformed", "write", r#"{"path":"result.txt","path":"other.txt","expected":{"kind":"absent"},"content":"must not run"}"#)]),
            finished(),
        ].into(),
        inspect: &mut |messages| {
            if let [_, _, tool] = messages {
                assert_eq!(result(tool, "malformed"), json!({"ok":false,"error":"invalid_arguments"}));
            }
        },
    };
    assert!(
        fixture
            .tool_loop(2, 1)
            .drive(script, user(), |_| true, |value| Some(value.clone()))
            .await
            .is_ok()
    );
    assert!(!fixture.directory.path().join("result.txt").exists());
    assert!(!fixture.directory.path().join("other.txt").exists());
}

#[tokio::test]
async fn public_entry_rejects_unknown_spend_before_admission_or_network() {
    let fixture = Fixture::new();
    let account = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("openrouter".into()),
        adapter_kind: AdapterKind::DirectModel,
        credential_ref: None,
    };
    let route = ModelRoute {
        account_id: account.id,
        provider_id: account.provider_id.clone(),
        model_id: ModelId("example/text:free".into()),
    };
    let client = OpenRouterClient::new(
        account,
        None,
        TransportLimits {
            frame_bytes: NonZeroUsize::new(4096).unwrap(),
            timeout: Duration::from_secs(3),
        },
    )
    .unwrap();
    let network_policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        fixture.subject,
        Grants {
            network: vec![NetworkAccess {
                protocol: NetworkProtocol::Https,
                host: "openrouter.ai".into(),
                port: NonZeroU16::new(443).unwrap(),
                operation: NetworkOperation::Send,
                data: DataClass::ProjectPrivate,
            }],
            spend: vec![SpendGrant {
                account_id: route.account_id,
                max_pico_usd: 0,
            }],
            ..Grants::default()
        },
    )
    .unwrap();
    let mut tool_loop = fixture.tool_loop(3, 3);
    tool_loop.context.policy = &network_policy;
    assert!(matches!(
        tool_loop
            .run_openrouter(
                &client,
                OpenRouterRoute {
                    route: &route,
                    endpoint: "example",
                    workspace: None,
                    max_output_tokens: NonZeroU64::MIN,
                    upper_bound_pico_usd: None,
                },
                user(),
                |_| panic!("model round should not be admitted"),
                |_| None
            )
            .await,
        Err(ToolLoopError::Permission(Denial::UnknownSpend))
    ));
}
