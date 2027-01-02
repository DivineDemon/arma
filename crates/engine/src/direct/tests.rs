use std::{collections::VecDeque, fs, num::NonZeroU32, sync::Arc};

use arma_domain::{
    AdapterKind, LeaseId, ModelId, ProjectId, ProviderAccount, ProviderAccountId, ProviderId,
    RootTaskId, Sha256Digest,
};
use arma_providers::{openrouter::ChatToolCall, transport::TransportLimits};
use arma_runtime::{
    paths::ProjectRoot,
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
        project_tools::register_builtin_tools(&mut registry, root.clone(), digest).unwrap();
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
    fn check_context(&mut self, _: &[ChatMessage], _: Duration) -> Result<(), ToolLoopError> {
        Ok(())
    }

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
            |round, completion| {
                if completion.is_none() {
                    admissions.push(round);
                }
                Ok(())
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
            .drive(script, user(), |_, _| Ok(()), |value| Some(value.clone()))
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
            .drive(script, user(), |_, _| Ok(()), |value| Some(value.clone()))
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
            .drive(script, user(), |_, _| Ok(()), |value| Some(value.clone()))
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
                let value = result(tool, "malformed");
                assert_eq!(value["ok"], json!(false));
                assert_eq!(value["error"], json!("invalid_arguments"));
                let detail = value["detail"]
                    .as_str()
                    .expect("sanitized invalid_arguments detail must be surfaced");
                assert!(detail.contains("duplicate field"), "got: {detail}");
                assert!(!detail.contains("result.txt"), "value leaked: {detail}");
            }
        },
    };
    assert!(
        fixture
            .tool_loop(2, 1)
            .drive(script, user(), |_, _| Ok(()), |value| Some(value.clone()))
            .await
            .is_ok()
    );
    assert!(!fixture.directory.path().join("result.txt").exists());
    assert!(!fixture.directory.path().join("other.txt").exists());
}

#[tokio::test]
async fn public_entry_requires_spend_and_context_before_admission_or_network() {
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
    let dirs = arma_store::StateDirs::with_root(fixture.directory.path().join("quota")).unwrap();
    let mut ledger = dirs.open_quota_ledger().unwrap();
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
                &mut ledger,
                &mut ContextGuard::new(|_| None, |_| {}),
                |_, _| panic!("model round should not be admitted"),
                |_| None
            )
            .await,
        Err(ToolLoopError::Permission(Denial::UnknownSpend))
    ));

    let mut tool_loop = fixture.tool_loop(3, 3);
    tool_loop.context.policy = &network_policy;
    let mut guard = ContextGuard::new(
        |candidate: ContextCandidate<'_>| {
            let payload: Value = serde_json::from_slice(candidate.payload).unwrap();
            assert_eq!(payload["messages"][0]["role"], "user");
            assert_eq!(payload["max_completion_tokens"], 1);
            assert_eq!(candidate.route, &route);
            None
        },
        |event| assert_eq!(event.current.signal, crate::context::ContextSignal::Blocked),
    );
    assert!(matches!(
        tool_loop
            .run_openrouter(
                &client,
                OpenRouterRoute {
                    route: &route,
                    endpoint: "example",
                    workspace: None,
                    max_output_tokens: NonZeroU64::MIN,
                    upper_bound_pico_usd: Some(0),
                },
                user(),
                &mut ledger,
                &mut guard,
                |_, _| panic!("model round should not be admitted"),
                |_| None,
            )
            .await,
        Err(ToolLoopError::Context(ContextDispatchError::Unavailable))
    ));
}

fn curator_input(subject: Subject) -> arma_domain::CuratorInput {
    use arma_domain::{
        ContextAssemblyRequest, ContextPackRequest, CuratorInput, EvidenceSource, InstructionLayer,
        Provenance, RootTask, SessionId, TokenCount, TokenizerKey, TranscriptEntry,
        TranscriptEntryId, TranscriptEntryKind, TranscriptRecord, TranscriptSequence,
        artifact_for_bytes, assemble_context, compose_context_pack,
    };
    use std::collections::HashMap;

    let at = UtcTimestamp::from_unix_millis(1);
    let provenance = Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "curator test".into(),
        observed_at: at,
    };
    let task = RootTask {
        id: subject.task_id,
        project_id: subject.project_id,
        objective: "Preserve the task.".into(),
        created_at: at,
    };
    let session = SessionId::generate();
    let mut artifacts = HashMap::new();
    let records: Vec<_> = [
        (
            Some(InstructionLayer::SystemPolicy),
            "Follow harness policy.",
        ),
        (Some(InstructionLayer::ProjectScope), "Only the project."),
        (Some(InstructionLayer::ActivePlan), "Run the checks."),
        (None, "Verify the behavior."),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (layer, text))| {
        let content = artifact_for_bytes(text.as_bytes(), "text/plain", provenance.clone());
        artifacts.insert(content.digest, text.as_bytes().to_vec());
        TranscriptRecord::Entry(TranscriptEntry {
            id: TranscriptEntryId::generate(),
            sequence: TranscriptSequence::new(NonZeroU64::new(index as u64 + 1).unwrap()),
            session_id: session,
            root_task_id: task.id,
            attempt_id: None,
            kind: match layer {
                Some(layer) => TranscriptEntryKind::InstructionPinned { layer, content },
                None => TranscriptEntryKind::UserTurn { content },
            },
            authorization: provenance.clone(),
        })
    })
    .collect();
    let context = assemble_context(ContextAssemblyRequest {
        task: &task,
        session,
        records: &records,
        artifacts: &artifacts,
        evidence: &[],
    })
    .unwrap();
    let key = TokenizerKey {
        model: ModelId("fixture".into()),
        revision: None,
        algorithm: "test-bytes".into(),
    };
    let pack = compose_context_pack(
        &context,
        ContextPackRequest {
            token_budget: u64::MAX,
            tokenizer: &key,
            evidence_priorities: &[],
        },
        |payload| {
            Ok(TokenCount {
                tokens: payload.len() as u64,
                tokenizer: key.to_ref(),
            })
        },
    )
    .unwrap();
    CuratorInput::from_pack(&pack, &[]).unwrap()
}

#[tokio::test]
async fn rejected_checkpoint_still_settles_curator_usage() {
    use arma_domain::{
        BillingAccountId, BillingIdentity, CuratorError, Measurement, QuotaAdmissionClass,
        QuotaBucket, QuotaBudget, QuotaBudgetId, QuotaCharge, QuotaReservation, QuotaScope,
        ScopedQuotaBucketKey, UsageAttribution,
    };

    let fixture = Fixture::new();
    let input = curator_input(fixture.subject);
    let at = UtcTimestamp::from_unix_millis(1);
    let expires = UtcTimestamp::from_unix_millis(i64::MAX);
    let dirs = arma_store::StateDirs::with_root(fixture.directory.path().join("quota")).unwrap();
    let mut store = dirs.open_user().unwrap();
    let mut ledger = dirs.open_quota_ledger().unwrap();
    let billing = BillingIdentity {
        provider_id: ProviderId("openrouter".into()),
        account_id: BillingAccountId::generate(),
    };
    let route = ModelRoute {
        provider_id: billing.provider_id.clone(),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("example/text:free".into()),
    };
    let mut charges = Vec::new();
    for (name, unit, amount) in [
        ("requests", EvidenceUnit::Requests, 1),
        ("input", EvidenceUnit::InputTokens, 100),
        ("output", EvidenceUnit::OutputTokens, 50),
        ("money", EvidenceUnit::PicoUsd, 0),
    ] {
        let bucket = ScopedQuotaBucketKey {
            scope: QuotaScope::SharedPool {
                billing: billing.clone(),
            },
            bucket: name.into(),
        };
        store
            .register_quota_bucket(&QuotaBucket {
                key: bucket.clone(),
                unit: unit.clone(),
                reset: None,
            })
            .unwrap();
        ledger
            .set_capacity(
                &bucket,
                &Quantity {
                    amount: 100,
                    unit: unit.clone(),
                },
                expires,
            )
            .unwrap();
        charges.push(QuotaCharge {
            bucket,
            quantity: Quantity { amount, unit },
        });
    }
    let budget = QuotaBudgetId::generate();
    ledger
        .register_budget(QuotaBudget {
            id: budget,
            parent: None,
            scope: None,
            limits: charges.clone(),
        })
        .unwrap();
    let id = ReservationId::generate();
    ledger
        .reserve(
            QuotaReservation {
                id,
                project: fixture.subject.project_id,
                attempt: fixture.subject.attempt_id,
                round: 1,
                route: route.clone(),
                billing,
                budget,
                charges,
                admission: QuotaAdmissionClass::Ordinary,
                attribution: UsageAttribution {
                    role: Some(Role::Curator),
                    ..Default::default()
                },
            },
            at,
        )
        .unwrap();

    let bounds = QuotaRoundBounds {
        output_tokens: 50,
        pico_usd: 0,
    };
    let round = NonZeroU32::MIN;
    assert!(matches!(
        ledger.authorize_role_round(
            id,
            fixture.subject.project_id,
            fixture.subject.attempt_id,
            &route,
            round,
            bounds,
            Some(Role::Reviewer),
        ),
        Err(StoreError::InvalidTurnScope)
    ));

    let mut completion = finished();
    completion.text = "{}".into();
    completion.completion.usage = Some(
        serde_json::from_value(json!({
            "prompt_tokens": 42, "completion_tokens": 8, "cost": 0
        }))
        .unwrap(),
    );
    let mut tool_loop = fixture.tool_loop(1, 1);
    tool_loop.tools = &[];
    let output = tool_loop
        .run_admitted(
            Script {
                rounds: [completion].into(),
                inspect: &mut |_| {},
            },
            user(),
            &mut ledger,
            |_, actual_round| {
                assert_eq!(actual_round, round);
                Ok(id)
            },
            |_| None,
            &route,
            bounds,
            Some(Role::Curator),
        )
        .await
        .unwrap();
    assert!(matches!(
        input.validate_candidate(&output.text),
        Err(CuratorError::InvalidSchema)
    ));

    let summary = ledger.summarize_usage(expires).unwrap();
    let curator = summary.for_role(Role::Curator);
    assert_eq!(curator.len(), 1);
    assert_eq!(curator[0].reservation, id);
    assert!(curator[0].amounts.iter().any(|amount| {
        amount.unit == EvidenceUnit::InputTokens
            && amount.measurement == Measurement::Exact { value: 42 }
    }));
    assert!(curator[0].amounts.iter().any(|amount| {
        amount.unit == EvidenceUnit::OutputTokens
            && amount.measurement == Measurement::Exact { value: 8 }
    }));
}

#[tokio::test]
async fn curator_requires_configured_route_and_checks_tool_free_payload() {
    use crate::curator::{CuratorRequest, CuratorRunError, curate_openrouter};
    use arma_domain::{Config, ReasoningEffort};

    let fixture = Fixture::new();
    let input = curator_input(fixture.subject);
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
    let other = ModelRoute {
        model_id: ModelId("example/other:free".into()),
        ..route.clone()
    };
    let client = OpenRouterClient::new(
        account,
        None,
        TransportLimits {
            frame_bytes: NonZeroUsize::new(4096).unwrap(),
            timeout: Duration::from_secs(1),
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
    let dirs = arma_store::StateDirs::with_root(fixture.directory.path().join("quota")).unwrap();
    let mut ledger = dirs.open_quota_ledger().unwrap();
    let config = Config {
        roles: vec![RolePolicy {
            role: Role::Curator,
            preferred_route: Some(route.clone()),
            reasoning_effort: Some(ReasoningEffort("high".into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        }],
        ..Default::default()
    };
    let disabled = Config::default();
    let request = |config, route, subject| CuratorRequest {
        config,
        input: &input,
        route: OpenRouterRoute {
            route,
            endpoint: "example",
            workspace: None,
            max_output_tokens: NonZeroU64::new(120).unwrap(),
            upper_bound_pico_usd: Some(0),
        },
        authority: ToolContext {
            policy: &network_policy,
            subject,
        },
        deadline: Duration::from_secs(1),
        max_response_bytes: NonZeroUsize::new(512).unwrap(),
    };
    let mut guard = ContextGuard::new(
        |candidate: ContextCandidate<'_>| {
            let payload: Value = serde_json::from_slice(candidate.payload).unwrap();
            assert_eq!(payload["reasoning"]["effort"], "high");
            assert_eq!(payload["max_completion_tokens"], 120);
            assert_eq!(candidate.min_output_tokens, 120);
            assert!(payload.get("tools").is_none());
            let model_input: Value =
                serde_json::from_str(payload["messages"][1]["content"].as_str().unwrap()).unwrap();
            assert_eq!(model_input["root_task"], json!(fixture.subject.task_id));
            None
        },
        |_| {},
    );
    let reserve =
        |_: &mut QuotaLedger, _: NonZeroU32| panic!("curator must stop before reservation");
    assert!(matches!(
        curate_openrouter(
            &client,
            request(&disabled, &route, fixture.subject),
            &mut ledger,
            &mut guard,
            reserve
        )
        .await,
        Err(CuratorRunError::Disabled)
    ));
    assert!(matches!(
        curate_openrouter(
            &client,
            request(&config, &other, fixture.subject),
            &mut ledger,
            &mut guard,
            reserve
        )
        .await,
        Err(CuratorRunError::Route)
    ));
    assert!(matches!(
        curate_openrouter(
            &client,
            request(
                &config,
                &route,
                Subject {
                    task_id: RootTaskId::generate(),
                    ..fixture.subject
                }
            ),
            &mut ledger,
            &mut guard,
            reserve,
        )
        .await,
        Err(CuratorRunError::Scope)
    ));
    assert!(matches!(
        curate_openrouter(
            &client,
            request(&config, &route, fixture.subject),
            &mut ledger,
            &mut guard,
            reserve
        )
        .await,
        Err(CuratorRunError::Model(ToolLoopError::Context(
            ContextDispatchError::Unavailable
        )))
    ));
}
