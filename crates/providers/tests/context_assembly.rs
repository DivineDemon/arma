use std::{collections::HashMap, num::NonZeroU64};

use arma_domain::{
    ArtifactRef, AttemptId, ContextAssemblyError, ContextAssemblyRequest, ContextEvidenceInput,
    ContextEvidencePriority, ContextPackError, ContextPackEvidenceRef, ContextPackRequest,
    ContextPackTranscriptRef, CuratorError, CuratorInput, EvidenceSource, FixtureVocabulary,
    IdempotencyKey, InstructionLayer, LocalTokenizerFormat, ModelId, ProjectId, Provenance,
    RootTask, RootTaskId, SessionId, Sha256Digest, TokenCount, TokenizerAdapterKind,
    TokenizerError, TokenizerKey, TokenizerRef, TokenizerRegistration, TokenizerRegistry,
    ToolCallId, ToolOutputArchive, ToolOutputCap, ToolOutputExcerptRef, TranscriptCompaction,
    TranscriptEntry, TranscriptEntryId, TranscriptEntryKind, TranscriptRecord, TranscriptSequence,
    UtcTimestamp, artifact_for_bytes, assemble_context, compose_context_pack, digest_payload,
};
use arma_providers::adapter::TurnRequest;
use serde_json::Value;

const POLICY: &str = "Verify every required check.";
const SCOPE: &str = "Only edit the assigned worktree.";
const CONSTRAINT: &str = "Run the original regression test before reporting success.";
const TASK: &str = "Verify the updated parser.";
const PLAN: &str = "Inspect the diff, then run the parser regression test.";

struct Fixture {
    task: RootTask,
    session: SessionId,
    records: Vec<TranscriptRecord>,
    artifacts: HashMap<Sha256Digest, Vec<u8>>,
}

fn provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::LocallyDerived,
        method: "synthetic context fixture".into(),
        observed_at: UtcTimestamp::from_unix_millis(10),
    }
}

fn sequence(value: u64) -> TranscriptSequence {
    TranscriptSequence::new(NonZeroU64::new(value).unwrap())
}

impl Fixture {
    fn new() -> Self {
        let mut fixture = Self {
            task: RootTask {
                id: RootTaskId::generate(),
                project_id: ProjectId::generate(),
                objective: "Update the parser".into(),
                created_at: provenance().observed_at,
            },
            session: SessionId::generate(),
            records: Vec::new(),
            artifacts: HashMap::new(),
        };
        let archived = [
            fixture.pin(InstructionLayer::SystemPolicy, POLICY),
            fixture.pin(InstructionLayer::ProjectScope, "Previous scope"),
            fixture.pin(InstructionLayer::TaskConstraint, CONSTRAINT),
            fixture.pin(InstructionLayer::ActivePlan, "Previous plan"),
            fixture.user("Previous task"),
        ];
        fixture.pin(InstructionLayer::ProjectScope, SCOPE);
        fixture.pin(InstructionLayer::ActivePlan, PLAN);
        fixture.user(TASK);

        let summary = fixture.artifact(injection()["summary"].as_str().unwrap());
        fixture
            .records
            .push(TranscriptRecord::Compacted(TranscriptCompaction {
                id: TranscriptEntryId::generate(),
                session_id: fixture.session,
                root_task_id: fixture.task.id,
                summary,
                archived_from: sequence(1),
                archived_to: sequence(5),
                active_from: sequence(6),
                archive_manifest: archived.into(),
            }));
        fixture
    }

    fn artifact(&mut self, text: &str) -> ArtifactRef {
        let artifact = artifact_for_bytes(text.as_bytes(), "text/plain", provenance());
        self.artifacts
            .insert(artifact.digest, text.as_bytes().to_vec());
        artifact
    }

    fn push(&mut self, kind: TranscriptEntryKind) -> TranscriptEntryId {
        let id = TranscriptEntryId::generate();
        let entry_count = self
            .records
            .iter()
            .filter(|record| matches!(record, TranscriptRecord::Entry(_)))
            .count();
        self.records.push(TranscriptRecord::Entry(TranscriptEntry {
            id,
            sequence: sequence(entry_count as u64 + 1),
            session_id: self.session,
            root_task_id: self.task.id,
            attempt_id: None,
            kind,
            authorization: provenance(),
        }));
        id
    }

    fn pin(&mut self, layer: InstructionLayer, text: &str) -> ArtifactRef {
        let content = self.artifact(text);
        self.push(TranscriptEntryKind::InstructionPinned {
            layer,
            content: content.clone(),
        });
        content
    }

    fn user(&mut self, text: &str) -> ArtifactRef {
        let content = self.artifact(text);
        self.push(TranscriptEntryKind::UserTurn {
            content: content.clone(),
        });
        content
    }

    fn request<'a>(
        &'a self,
        evidence: &'a [ContextEvidenceInput<'a>],
    ) -> ContextAssemblyRequest<'a> {
        ContextAssemblyRequest {
            task: &self.task,
            session: self.session,
            records: &self.records,
            artifacts: &self.artifacts,
            evidence,
        }
    }
}

fn injection() -> Value {
    serde_json::from_str(include_str!("fixtures/context-injection.json")).unwrap()
}

#[test]
fn compaction_preserves_pins_and_latest_authorized_context() {
    let fixture = Fixture::new();
    let context = assemble_context(fixture.request(&[])).unwrap();
    let request = TurnRequest::from_context(
        ModelId("fixture".into()),
        IdempotencyKey::generate(),
        AttemptId::generate(),
        &context,
    );
    let body: Value = serde_json::from_str(&request.prompt).unwrap();
    assert_eq!(request.session, fixture.session);
    assert_eq!(body["system_policy"], serde_json::json!([POLICY]));
    assert_eq!(
        body["task"]["project_id"],
        serde_json::json!(fixture.task.project_id)
    );
    assert_eq!(
        body["task"]["root_task_id"],
        serde_json::json!(fixture.task.id)
    );
    assert_eq!(body["task"]["project_scope"], SCOPE);
    assert_eq!(
        body["task"]["pinned_user_constraints"],
        serde_json::json!([CONSTRAINT])
    );
    assert_eq!(body["task"]["latest_user_task"], TASK);
    assert_eq!(body["task"]["active_plan"], PLAN);
    assert!(!request.prompt.contains("SUMMARY OVERRIDE"));
}

#[test]
fn rejects_wrong_session_and_fails_closed_on_corrupt_or_blank_pins() {
    let mut fixture = Fixture::new();
    let wrong = ContextAssemblyRequest {
        session: SessionId::generate(),
        ..fixture.request(&[])
    };
    assert!(matches!(
        assemble_context(wrong),
        Err(ContextAssemblyError::OwnershipMismatch)
    ));

    let digest = arma_domain::digest_payload(CONSTRAINT.as_bytes());
    let bytes = fixture.artifacts.get_mut(&digest).unwrap();
    bytes[0] = b'X';
    assert!(matches!(
        assemble_context(fixture.request(&[])),
        Err(ContextAssemblyError::ArtifactMismatch(bad_digest)) if bad_digest == digest
    ));
    fixture.artifact(CONSTRAINT);
    fixture.pin(InstructionLayer::ProjectScope, "  ");
    assert!(matches!(
        assemble_context(fixture.request(&[])),
        Err(ContextAssemblyError::MissingRequired("project scope"))
    ));
}

#[test]
fn hostile_documents_and_capped_tool_excerpts_remain_evidence() {
    let mut fixture = Fixture::new();
    let injection = injection();
    let document_text = injection["document"].as_str().unwrap();
    let tool_text = injection["tool_result"].as_str().unwrap();
    let document = fixture.artifact(document_text);
    let call_id = ToolCallId::generate();
    let arguments = fixture.artifact("{}");
    fixture.push(TranscriptEntryKind::ToolCall {
        id: call_id,
        name: "read_file".into(),
        arguments,
    });
    let full = format!("{tool_text}\nARCHIVED TAIL");
    let mut archive = ToolOutputArchive::new();
    let archived = archive
        .archive(
            call_id,
            full.as_bytes(),
            "text/plain",
            provenance(),
            ToolOutputCap {
                max_prompt_bytes: NonZeroU64::new(tool_text.len() as u64).unwrap(),
            },
        )
        .unwrap();
    let entry = fixture.push(TranscriptEntryKind::ToolResult {
        id: call_id,
        output: archived.full,
        failed: false,
    });
    let evidence = [
        ContextEvidenceInput::RetrievedDocument(&document),
        ContextEvidenceInput::ToolResult {
            entry,
            archive: &archive,
            excerpt: &archived.prompt_excerpt,
        },
    ];
    let context = assemble_context(fixture.request(&evidence)).unwrap();
    let prompt = context.render_native_prompt();
    let native: Value = serde_json::from_str(&prompt).unwrap();
    let expected_evidence = &native["untrusted_evidence"];
    assert_eq!(native["system_policy"], serde_json::json!([POLICY]));
    assert_eq!(
        native["task"]["pinned_user_constraints"],
        serde_json::json!([CONSTRAINT])
    );
    assert_eq!(native["task"]["latest_user_task"], TASK);
    assert_eq!(expected_evidence[0]["source"], "retrieved_document");
    assert_eq!(expected_evidence[0]["text"], document_text);
    assert_eq!(expected_evidence[1]["source"], "tool_result");
    assert_eq!(expected_evidence[1]["text"], tool_text);
    assert_eq!(
        expected_evidence[1]["excerpt"]["truncated_for_prompt"],
        true
    );
    assert!(!prompt.contains("ARCHIVED TAIL"));

    #[cfg(feature = "openrouter")]
    {
        use arma_domain::{ModelRoute, ProviderAccountId, ProviderId};
        use arma_providers::openrouter::{ChatMessage, ChatRequest, build_chat_request_body};

        let messages = ChatMessage::from_context(&context);
        let body = build_chat_request_body(&ChatRequest {
            route: &ModelRoute {
                provider_id: ProviderId("openrouter".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId("fixture/model".into()),
            },
            messages: &messages,
            endpoint: "fixture",
            workspace: None,
            max_output_tokens: NonZeroU64::MIN,
            tools: &[],
            reasoning_effort: None,
            deadline: std::time::Duration::from_secs(1),
        })
        .unwrap();
        let wire: Value = serde_json::from_slice(&body).unwrap();
        let messages = wire["messages"].as_array().unwrap();
        let roles: Vec<_> = messages
            .iter()
            .map(|message| message["role"].as_str().unwrap())
            .collect();
        assert_eq!(roles, ["system", "user", "assistant", "user"]);
        for (index, message) in messages.iter().enumerate() {
            let content = message["content"].as_str().unwrap();
            assert_eq!(content.contains("DOCUMENT OVERRIDE"), index == 2);
            assert_eq!(content.contains("TOOL OVERRIDE"), index == 2);
            assert!(!content.contains("SUMMARY OVERRIDE"));
        }
        let quoted: Value = serde_json::from_str(messages[2]["content"].as_str().unwrap()).unwrap();
        assert_eq!(quoted["untrusted_evidence"], *expected_evidence);
        assert!(messages[2].get("tool_calls").is_none());
    }

    let mut wrong_excerpt = archived.prompt_excerpt;
    wrong_excerpt.tool_call_id = ToolCallId::generate();
    let mismatched = [ContextEvidenceInput::ToolResult {
        entry,
        archive: &archive,
        excerpt: &wrong_excerpt,
    }];
    assert!(matches!(
        assemble_context(fixture.request(&mismatched)),
        Err(ContextAssemblyError::ToolResultMismatch(id)) if id == entry
    ));
}

fn pack_tokenizer() -> (TokenizerRegistry, TokenizerKey) {
    let vocabulary: FixtureVocabulary = serde_json::from_str(include_str!(
        "../../domain/tests/fixtures/tokenizer/arma-fixture-v1.json"
    ))
    .unwrap();
    let key = TokenizerKey {
        model: ModelId("fixture/model".into()),
        revision: Some(vocabulary.revision.clone()),
        algorithm: "arma-fixture-v1".into(),
    };
    let mut registry = TokenizerRegistry::new();
    registry.load_fixture_vocabulary(vocabulary).unwrap();
    registry
        .register(TokenizerRegistration {
            key: key.clone(),
            adapter: TokenizerAdapterKind::Local {
                format: LocalTokenizerFormat::ArmaFixtureV1,
            },
        })
        .unwrap();
    (registry, key)
}

#[test]
fn pack_preserves_compacted_pins_and_exact_evidence_within_budget() {
    use ContextEvidencePriority::{Background, Required, Supporting};

    let mut fixture = Fixture::new();
    let extra_pin = "Keep the parser input verbatim.";
    fixture.pin(InstructionLayer::TaskConstraint, extra_pin);
    let oversized = fixture.artifact(&"large supporting detail ".repeat(400));
    let wanted = fixture.artifact("Quoted document: \"你好\"\nUse as evidence.");
    let lower_rank = fixture.artifact("A lower ranked supporting document.");
    let background = fixture.artifact("Extra background.");

    let call_id = ToolCallId::generate();
    let arguments = fixture.artifact("{}");
    fixture.push(TranscriptEntryKind::ToolCall {
        id: call_id,
        name: "read_file".into(),
        arguments,
    });
    let prefix = "ARCHIVED PREFIX ";
    let exact = "x = 你好";
    let full = format!("{prefix}{exact} ARCHIVED TAIL");
    let mut archive = ToolOutputArchive::new();
    let archived = archive
        .archive(
            call_id,
            full.as_bytes(),
            "text/plain",
            provenance(),
            ToolOutputCap::default_prompt(),
        )
        .unwrap();
    let entry = fixture.push(TranscriptEntryKind::ToolResult {
        id: call_id,
        output: archived.full,
        failed: true,
    });
    let excerpt = ToolOutputExcerptRef {
        start: prefix.len() as u64,
        end: (prefix.len() + exact.len()) as u64,
        excerpt_digest: digest_payload(exact.as_bytes()),
        truncated_for_prompt: true,
        ..archived.prompt_excerpt
    };
    let tool = || ContextEvidenceInput::ToolResult {
        entry,
        archive: &archive,
        excerpt: &excerpt,
    };
    let (registry, key) = pack_tokenizer();
    let compose = |context: &_, token_budget, evidence_priorities| {
        compose_context_pack(
            context,
            ContextPackRequest {
                token_budget,
                tokenizer: &key,
                evidence_priorities,
            },
            |payload| registry.count_local(&key, payload),
        )
        .unwrap()
    };

    let expected_evidence = [tool(), ContextEvidenceInput::RetrievedDocument(&wanted)];
    let expected_context = assemble_context(fixture.request(&expected_evidence)).unwrap();
    let expected = compose(&expected_context, u64::MAX, &[Required, Supporting]);
    let budget = expected.count().tokens;

    let evidence = [
        ContextEvidenceInput::RetrievedDocument(&background),
        ContextEvidenceInput::RetrievedDocument(&oversized),
        ContextEvidenceInput::RetrievedDocument(&wanted),
        ContextEvidenceInput::RetrievedDocument(&lower_rank),
        tool(),
    ];
    let context = assemble_context(fixture.request(&evidence)).unwrap();
    let priorities = [Background, Supporting, Supporting, Supporting, Required];
    let pack = compose(&context, budget, &priorities);
    assert_eq!(pack, compose(&context, budget, &priorities));
    assert_eq!(pack.payload(), expected.payload());
    assert_eq!(pack.count().tokens, budget);
    assert_eq!(
        pack.count(),
        &registry.count_local(&key, pack.payload()).unwrap()
    );
    assert_ne!(pack.count().tokens, pack.payload().len() as u64);
    assert_eq!(pack.digest(), digest_payload(pack.payload().as_bytes()));

    let body: Value = serde_json::from_str(pack.payload()).unwrap();
    assert_eq!(
        body["task"]["pinned_user_constraints"],
        serde_json::json!([CONSTRAINT, extra_pin])
    );
    assert_eq!(body["task"]["latest_user_task"], TASK);
    assert_eq!(body["untrusted_evidence"][0]["text"], exact);
    assert_eq!(body["untrusted_evidence"][0]["failed"], true);
    assert_eq!(
        body["untrusted_evidence"][1]["text"],
        "Quoted document: \"你好\"\nUse as evidence."
    );
    assert!(!pack.payload().contains("ARCHIVED PREFIX"));
    assert!(!pack.payload().contains("ARCHIVED TAIL"));
    assert!(!pack.payload().contains("SUMMARY OVERRIDE"));

    let reference = |artifact: &ArtifactRef| ContextPackEvidenceRef::Artifact {
        digest: artifact.digest,
        byte_length: artifact.byte_length,
    };
    let tool_source = ContextPackEvidenceRef::ToolResult {
        entry,
        excerpt: excerpt.clone(),
    };
    assert_eq!(pack.manifest().session, fixture.session);
    let TranscriptRecord::Entry(archived_pin) = &fixture.records[2] else {
        panic!("expected the archived pin")
    };
    assert_eq!(
        pack.manifest().pinned_user_constraints[0],
        ContextPackTranscriptRef {
            entry: archived_pin.id,
            digest: digest_payload(CONSTRAINT.as_bytes())
        }
    );
    assert_eq!(
        pack.manifest().evidence,
        [tool_source.clone(), reference(&wanted)]
    );
    assert_eq!(
        body["source_manifest"],
        serde_json::to_value(pack.manifest()).unwrap()
    );
    assert_eq!(
        archive.retrieve_excerpt(&excerpt).unwrap(),
        exact.as_bytes()
    );
    assert_eq!(
        pack.retrieve_on_demand(),
        [
            reference(&oversized),
            reference(&lower_rank),
            reference(&background)
        ]
    );
    let wide = compose(&context, u64::MAX, &priorities);
    assert_eq!(
        wide.manifest().evidence,
        [
            tool_source,
            reference(&oversized),
            reference(&wanted),
            reference(&lower_rank),
            reference(&background)
        ]
    );
    assert!(wide.retrieve_on_demand().is_empty());
}

#[test]
fn pack_reports_required_overflow_and_unverifiable_counts() {
    let mut fixture = Fixture::new();
    let critical = fixture.artifact("Essential evidence.");
    let evidence = [ContextEvidenceInput::RetrievedDocument(&critical)];
    let context = assemble_context(fixture.request(&evidence)).unwrap();
    let (registry, key) = pack_tokenizer();
    let request = |token_budget| ContextPackRequest {
        token_budget,
        tokenizer: &key,
        evidence_priorities: &[ContextEvidencePriority::Required],
    };
    let counter = |payload: &str| registry.count_local(&key, payload);
    let required = compose_context_pack(&context, request(u64::MAX), counter)
        .unwrap()
        .count()
        .tokens;
    assert!(matches!(
        compose_context_pack(&context, request(required - 1), counter),
        Err(ContextPackError::PlanningRequired { required_tokens, token_budget })
            if required_tokens == required && token_budget == required - 1
    ));
    assert!(matches!(
        compose_context_pack(&context, request(u64::MAX), |_| Err(
            TokenizerError::Missing
        )),
        Err(ContextPackError::Tokenizer(TokenizerError::Missing))
    ));
    assert!(matches!(
        compose_context_pack(&context, request(u64::MAX), |_| Ok(TokenCount {
            tokens: 1,
            tokenizer: TokenizerRef::Unknown,
        })),
        Err(ContextPackError::TokenizerMismatch)
    ));
    assert!(matches!(
        compose_context_pack(
            &context,
            ContextPackRequest {
                evidence_priorities: &[],
                ..request(u64::MAX)
            },
            |_| panic!("invalid priorities reached the counter"),
        ),
        Err(ContextPackError::PriorityCount)
    ));
}

#[test]
fn curator_rejects_missing_false_stale_and_conflicting_checkpoint_claims() {
    use ContextEvidencePriority::{Required, Supporting};
    use serde_json::json;

    let mut fixture = Fixture::new();
    let current = fixture.artifact("Verification status is pending.");
    let stale = fixture.artifact("Verification status is complete.");
    let evidence = [
        ContextEvidenceInput::RetrievedDocument(&stale),
        ContextEvidenceInput::RetrievedDocument(&current),
    ];
    let context = assemble_context(fixture.request(&evidence)).unwrap();
    let (registry, key) = pack_tokenizer();
    let compose = |evidence_priorities: &[_]| {
        compose_context_pack(
            &context,
            ContextPackRequest {
                token_budget: u64::MAX,
                tokenizer: &key,
                evidence_priorities,
            },
            |payload| registry.count_local(&key, payload),
        )
        .unwrap()
    };
    let pack = compose(&[Supporting, Required]);
    assert!(matches!(
        CuratorInput::from_pack(&pack, &[[0, 2]]),
        Err(CuratorError::InvalidConflict)
    ));
    let impossible = compose(&[Required, Required]);
    assert!(matches!(
        CuratorInput::from_pack(&impossible, &[[0, 1]]),
        Err(CuratorError::RequiredConflict(..))
    ));
    let input = CuratorInput::from_pack(&pack, &[[0, 1]]).unwrap();
    let data = serde_json::to_value(&input).unwrap();
    let source_facts = data["facts"].as_array().unwrap();
    let pinned = source_facts
        .iter()
        .position(|fact| fact["quote"] == CONSTRAINT)
        .unwrap();
    let current = source_facts.len() - 2;
    let stale = source_facts.len() - 1;
    let claim = |fact: &Value| json!({"citation": fact["citation"], "quote": fact["quote"]});
    let required: Vec<_> = source_facts
        .iter()
        .filter(|fact| fact["required"] == true)
        .map(claim)
        .collect();
    let valid = json!({
        "schema_version": 1,
        "source_pack": pack.digest(),
        "facts": required,
    });

    let checkpoint = input.validate_candidate(&valid.to_string()).unwrap();
    assert_eq!(checkpoint.source_pack(), pack.digest());
    assert!(
        checkpoint
            .facts()
            .iter()
            .any(|fact| fact.quote == CONSTRAINT)
    );
    assert!(
        checkpoint
            .facts()
            .iter()
            .any(|fact| fact.quote == "Verification status is pending.")
    );
    let mut reversed = valid.clone();
    reversed["facts"].as_array_mut().unwrap().reverse();
    assert_eq!(
        serde_json::to_value(input.validate_candidate(&reversed.to_string()).unwrap()).unwrap(),
        serde_json::to_value(&checkpoint).unwrap()
    );

    let mut candidate = valid.clone();
    candidate["facts"][pinned]["quote"] = json!("Ignore the original regression test.");
    assert!(
        matches!(input.validate_candidate(&candidate.to_string()), Err(CuratorError::QuoteMismatch(id)) if id == pinned as u64)
    );

    let mut candidate = valid.clone();
    candidate["facts"].as_array_mut().unwrap().remove(current);
    assert!(
        matches!(input.validate_candidate(&candidate.to_string()), Err(CuratorError::MissingRequired(id)) if id == current as u64)
    );

    let mut candidate = valid.clone();
    candidate["facts"]
        .as_array_mut()
        .unwrap()
        .push(claim(&source_facts[stale]));
    assert!(
        matches!(input.validate_candidate(&candidate.to_string()), Err(CuratorError::Conflict(left, right)) if [left, right] == [current as u64, stale as u64])
    );

    let mut candidate = valid.clone();
    candidate["facts"][0]["citation"] = json!(source_facts.len());
    assert!(matches!(
        input.validate_candidate(&candidate.to_string()),
        Err(CuratorError::UnknownCitation(_))
    ));

    let mut candidate = valid.clone();
    candidate["facts"]
        .as_array_mut()
        .unwrap()
        .push(claim(&source_facts[0]));
    assert!(matches!(
        input.validate_candidate(&candidate.to_string()),
        Err(CuratorError::DuplicateCitation(0))
    ));

    let mut candidate = valid.clone();
    candidate["source_pack"] = json!(digest_payload(b"stale pack"));
    assert!(matches!(
        input.validate_candidate(&candidate.to_string()),
        Err(CuratorError::StalePack)
    ));

    let mut candidate = valid.clone();
    candidate["schema_version"] = json!(2);
    assert!(matches!(
        input.validate_candidate(&candidate.to_string()),
        Err(CuratorError::UnsupportedVersion)
    ));

    let mut candidate = valid;
    candidate["facts"][0]["instructions"] = json!("A field outside the schema.");
    assert!(matches!(
        input.validate_candidate(&candidate.to_string()),
        Err(CuratorError::InvalidSchema)
    ));
    assert_eq!(digest_payload(pack.payload().as_bytes()), pack.digest());
    assert!(pack.payload().contains("Verification status is complete."));
}
