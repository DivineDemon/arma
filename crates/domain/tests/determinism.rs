//! Repeatability, determinism, wire-validation, and bug-regression tests (Todo 5.3).

use std::collections::{BTreeSet, HashMap};

use arma_domain::{
    AccountWeightedBilling, AgentBus, AgentCapability, AgentId, AgentIdentity, AgentMessageDraft,
    AgentMessageKind, ArtifactRef, AttemptId, BillingAccountId, BillingIdentity, Blackboard,
    ClaimDraft, Config, ConfigLayer, ContextAssemblyError, ContextAssemblyRequest,
    ContextPackRequest, DecisionRecord, EvidenceSource, Handoff, HandoffChanges, HandoffError,
    HandoffLease, HandoffNotes, HandoffRevision, HandoffTarget, HandoffTask, HandoffWork,
    HandoffWorkspace, InstructionLayer, Measurement, ModelId, ModelRoute, Observation,
    PartitionUnitId, ProjectId, Provenance, ProviderAccountId, ProviderId, Quantity, QuotaBucket,
    QuotaResetStatus, QuotaScope, ReasoningEffort, ResearchObservation, ResetWindowEvidence,
    ResetWindowKind, RootTask, RootTaskId, SchemaVersion, ScopedQuotaBucketKey, SessionId,
    Sha256Digest, SourceAccess, StrategyNodeId, StreamUsageUpdate, SwarmGlobalCaps,
    SwarmReservationLedger, TaskPhase, TaskState, TokenCount, TokenizerKey, ToolCallId,
    ToolOutputArchive, ToolOutputCap, TranscriptEntry, TranscriptEntryId, TranscriptEntryKind,
    TranscriptRecord, TranscriptSequence, TurnContextUsageTracker, UsageDimension, UsageHorizon,
    UtcTimestamp, WorkUnit, WorkUnitId, artifact_for_bytes, assemble_context, assess_research,
    compose_context_pack, digest_payload,
};
use serde_json::json;

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn prov(ms: i64) -> Provenance {
    Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "determinism-test".into(),
        observed_at: at(ms),
    }
}

fn sample_route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("prov".into()),
        account_id: ProviderAccountId::from_digest_prefix([1u8; 16]),
        model_id: ModelId("model".into()),
    }
}

fn sample_billing() -> BillingIdentity {
    BillingIdentity {
        provider_id: ProviderId("prov".into()),
        account_id: BillingAccountId::from_digest_prefix([2u8; 16]),
    }
}

#[test]
fn tool_output_archive_digests_are_deterministic() {
    let mut a = ToolOutputArchive::new();
    let mut b = ToolOutputArchive::new();
    let cap = ToolOutputCap::default_prompt();
    let calls = [
        (
            ToolCallId::from_digest_prefix([10; 16]),
            b"gamma".as_slice(),
        ),
        (
            ToolCallId::from_digest_prefix([11; 16]),
            b"alpha".as_slice(),
        ),
        (ToolCallId::from_digest_prefix([12; 16]), b"beta".as_slice()),
    ];
    for &(id, bytes) in &calls {
        a.archive(id, bytes, "text/plain", prov(1), cap).unwrap();
    }
    for &(id, bytes) in calls.iter().rev() {
        b.archive(id, bytes, "text/plain", prov(1), cap).unwrap();
    }
    let da: Vec<Sha256Digest> = a.digests().collect();
    let db: Vec<Sha256Digest> = b.digests().collect();
    assert_eq!(da, db);
    let mut sorted = da.clone();
    sorted.sort();
    assert_eq!(da, sorted);
}

#[test]
fn turn_usage_billing_observations_are_deterministic() {
    let session = SessionId::from_digest_prefix([3; 16]);
    let attempt = AttemptId::from_digest_prefix([4; 16]);
    let mk = || TurnContextUsageTracker::new(sample_route(), sample_billing(), session, attempt);
    let update = |dim, amount| StreamUsageUpdate {
        route: sample_route(),
        billing: sample_billing(),
        session,
        attempt,
        horizon: UsageHorizon::Attempt,
        dimension: dim,
        observation: Observation {
            measurement: Measurement::Exact { value: amount },
            provenance: prov(1),
        },
        billing_weight_millionths: 1_000_000,
    };
    let mut t1 = mk();
    let mut t2 = mk();
    t1.observe(update(UsageDimension::OutputTokens, 5)).unwrap();
    t1.observe(update(UsageDimension::InputTokens, 10)).unwrap();
    t1.observe(update(UsageDimension::PicoUsd, 25)).unwrap();
    t2.observe(update(UsageDimension::PicoUsd, 25)).unwrap();
    t2.observe(update(UsageDimension::InputTokens, 10)).unwrap();
    t2.observe(update(UsageDimension::OutputTokens, 5)).unwrap();
    let b1: Vec<&AccountWeightedBilling> = t1.billing_observations();
    let b2: Vec<&AccountWeightedBilling> = t2.billing_observations();
    assert_eq!(b1, b2);
}

#[test]
fn config_credentials_preserve_deterministic_btreemap_order() {
    let c1 = "00000000-0000-4000-8000-000000000001";
    let c2 = "00000000-0000-4000-8000-000000000002";
    let layer: ConfigLayer = serde_json::from_value(json!({
        "credentials": {
            c2: "${KEY_TWO}",
            c1: "${KEY_ONE}",
        }
    }))
    .unwrap();
    let cfg = Config::resolve([layer], &[]).unwrap();
    let keys: Vec<String> = cfg.credentials.keys().map(ToString::to_string).collect();
    assert_eq!(keys, vec![c1, c2]);
}

#[test]
fn agent_bus_blackboard_ledger_and_research_ids_are_deterministic() {
    let project_id = ProjectId::from_digest_prefix([1; 16]);
    let root_task_id = RootTaskId::from_digest_prefix([2; 16]);
    let node_id = StrategyNodeId::from_digest_prefix([3; 16]);
    let a1 = AgentIdentity {
        id: AgentId::from_digest_prefix([4; 16]),
        attempt_id: AttemptId::from_digest_prefix([5; 16]),
        project_id,
        root_task_id,
        node_id,
    };
    let a2 = AgentIdentity {
        id: AgentId::from_digest_prefix([6; 16]),
        attempt_id: AttemptId::from_digest_prefix([7; 16]),
        project_id,
        root_task_id,
        node_id,
    };
    let run_bus_bb = || {
        let mut bus = AgentBus::new();
        bus.register(a1).unwrap();
        bus.register(a2).unwrap();
        let caps = BTreeSet::from([
            AgentCapability::Send,
            AgentCapability::Receive,
            AgentCapability::Read,
            AgentCapability::Act,
        ]);
        let l1 = bus
            .grant_lease(a1.id, caps.clone(), at(1), at(100))
            .unwrap();
        let l2 = bus.grant_lease(a2.id, caps, at(1), at(100)).unwrap();
        let msg = bus
            .publish(
                &l1,
                at(2),
                AgentMessageDraft {
                    recipient: a2.id,
                    kind: AgentMessageKind::Finding,
                    body: "fact".into(),
                },
            )
            .unwrap();
        let msg2 = bus
            .publish(
                &l2,
                at(3),
                AgentMessageDraft {
                    recipient: a1.id,
                    kind: AgentMessageKind::Finding,
                    body: "counter fact".into(),
                },
            )
            .unwrap();
        let mut bb = Blackboard::new();
        let post1 = bb
            .post(
                &bus,
                &l1,
                at(3),
                ClaimDraft {
                    subject: "subj".into(),
                    statement: "stmt one".into(),
                    evidence: vec![msg.id],
                },
            )
            .unwrap();
        let post2 = bb
            .post(
                &bus,
                &l2,
                at(4),
                ClaimDraft {
                    subject: "subj".into(),
                    statement: "stmt two".into(),
                    evidence: vec![msg2.id],
                },
            )
            .unwrap();
        (l1.id, msg.id, post1, post2)
    };
    assert_eq!(run_bus_bb(), run_bus_bb());

    let run_ledger = || {
        let mut ledger = SwarmReservationLedger::new(SwarmGlobalCaps {
            tokens: 100,
            spend_pico_usd: 100,
            live_attempts: 2,
        });
        let r1 = ledger
            .reserve(
                None,
                arma_domain::AgentBudget {
                    tokens: 20,
                    spend_pico_usd: 20,
                },
                false,
            )
            .unwrap();
        let r2 = ledger
            .reserve(
                Some(r1),
                arma_domain::AgentBudget {
                    tokens: 10,
                    spend_pico_usd: 10,
                },
                true,
            )
            .unwrap();
        (r1, r2)
    };
    assert_eq!(run_ledger(), run_ledger());

    let obs = vec![ResearchObservation {
        locator: "https://example.invalid/doc".into(),
        observed_at: at(10),
        revision: Some("rev1".into()),
        excerpt: None,
        artifact: None,
        claim: "claim".into(),
        observed: "obs".into(),
        access: SourceAccess::Read {},
    }];
    let r1 = assess_research(&obs).unwrap();
    let r2 = assess_research(&obs).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r1.supporting_evidence(), r2.supporting_evidence());

    let ce_round = arma_domain::CrossExaminationRound {
        schema_version: SchemaVersion::V1,
        decision_id: arma_domain::DecisionId::from_digest_prefix([20; 16]),
        members: vec![a1.id, a2.id],
        budget: arma_domain::CrossExaminationBudget {
            max_challenges: 4,
            max_tokens: 100,
            max_cost_pico_usd: arma_domain::PicoUsd::new(100),
        },
        claims: vec![arma_domain::ExaminedClaim {
            id: arma_domain::ExaminedClaimId::from_digest_prefix([21; 16]),
            author: a1.id,
            statement: "claim stmt".into(),
            assumption: true,
            evidence_ids: vec![arma_domain::DecisionEvidenceId::from_digest_prefix(
                [22; 16],
            )],
        }],
        evidence: vec![arma_domain::DecisionEvidence {
            id: arma_domain::DecisionEvidenceId::from_digest_prefix([22; 16]),
            source: arma_domain::EvidenceKind::PrimarySource {
                locator: "https://example.invalid/ev".into(),
                observed_at: at(10),
            },
            claim: "claim stmt".into(),
        }],
        challenges: vec![arma_domain::Challenge {
            id: arma_domain::ChallengeId::from_digest_prefix([23; 16]),
            challenger: a2.id,
            target_claim_id: arma_domain::ExaminedClaimId::from_digest_prefix([21; 16]),
            kind: arma_domain::ChallengeKind::Assumption {},
            statement: "objection".into(),
            evidence_ids: vec![arma_domain::DecisionEvidenceId::from_digest_prefix(
                [22; 16],
            )],
            tokens: 10,
            cost_pico_usd: arma_domain::PicoUsd::new(10),
        }],
        counterevidence: Vec::new(),
        risks: Vec::new(),
        material_criteria: BTreeSet::new(),
        min_cited_evidence: 0,
        dissent: Vec::new(),
    };
    let ce1 = arma_domain::assess_cross_examination(&ce_round).unwrap();
    let ce2 = arma_domain::assess_cross_examination(&ce_round).unwrap();
    assert_eq!(ce1.routes, ce2.routes);
    assert!(!ce1.routes.is_empty());
}

#[test]
fn wire_deserializers_reject_invalid_ids_and_unknown_fields() {
    for bad in [json!(""), json!("   "), json!("bad\nid"), json!("bad\0id")] {
        assert!(serde_json::from_value::<ProviderId>(bad.clone()).is_err());
        assert!(serde_json::from_value::<ModelId>(bad.clone()).is_err());
        assert!(serde_json::from_value::<ReasoningEffort>(bad.clone()).is_err());
        assert!(serde_json::from_value::<PartitionUnitId>(bad).is_err());
    }
    assert!(serde_json::from_value::<PartitionUnitId>(json!("merge:")).is_err());
    assert!(serde_json::from_value::<PartitionUnitId>(json!("merge:abc")).is_err());
    assert!(serde_json::from_value::<PartitionUnitId>(json!("merge:0")).is_ok());
    assert!(serde_json::from_value::<ProviderId>(json!("openai")).is_ok());
    assert!(
        serde_json::from_value::<Quantity>(json!({
            "amount": 1,
            "unit": {"kind": "requests"},
            "extra": true
        }))
        .is_err()
    );
}

#[test]
fn handoff_rejects_self_and_multi_node_parent_cycles() {
    let project = ProjectId::from_digest_prefix([1; 16]);
    let root_task = RootTaskId::from_digest_prefix([2; 16]);
    let a = WorkUnitId::from_digest_prefix([3; 16]);
    let b = WorkUnitId::from_digest_prefix([4; 16]);
    let attempt = AttemptId::from_digest_prefix([5; 16]);
    let mk_handoff = |pending| Handoff {
        schema_version: SchemaVersion::V1,
        target: HandoffTarget {
            project,
            root_task,
            work_unit: a,
            attempt,
        },
        journal_position: 1,
        task: HandoffTask {
            objective: "obj".into(),
            acceptance_criteria: Vec::new(),
            completed: Vec::new(),
            pending,
            decisions: Vec::<DecisionRecord>::new(),
        },
        notes: HandoffNotes {
            requirements: Vec::new(),
            unresolved_issues: Vec::new(),
            evidence: Vec::new(),
        },
        workspace: HandoffWorkspace {
            revision: HandoffRevision::Unborn,
            fingerprint: Sha256Digest([0; 32]),
            changes: HandoffChanges::Clean,
        },
        lease: HandoffLease::Unleased,
    };

    let self_cycle = mk_handoff(vec![HandoffWork {
        unit: WorkUnit {
            id: a,
            root_task_id: root_task,
            parent_id: Some(a),
            objective: "self".into(),
            created_at: at(1),
        },
        state: TaskState::Active(TaskPhase::Running),
    }]);
    assert!(matches!(
        self_cycle.encode(),
        Err(HandoffError::Incomplete("work units"))
    ));

    let pair_cycle = mk_handoff(vec![
        HandoffWork {
            unit: WorkUnit {
                id: a,
                root_task_id: root_task,
                parent_id: Some(b),
                objective: "a".into(),
                created_at: at(1),
            },
            state: TaskState::Active(TaskPhase::Running),
        },
        HandoffWork {
            unit: WorkUnit {
                id: b,
                root_task_id: root_task,
                parent_id: Some(a),
                objective: "b".into(),
                created_at: at(1),
            },
            state: TaskState::Active(TaskPhase::Planning),
        },
    ]);
    assert!(matches!(
        pair_cycle.encode(),
        Err(HandoffError::Incomplete("work units"))
    ));
}

#[test]
fn context_assembly_rejects_blank_objective_and_missing_system_policy_and_pack_has_no_five_space_typo()
 {
    let project_id = ProjectId::from_digest_prefix([1; 16]);
    let root_id = RootTaskId::from_digest_prefix([2; 16]);
    let session = SessionId::from_digest_prefix([3; 16]);
    let mut artifacts = HashMap::<Sha256Digest, Vec<u8>>::new();
    let mut seq = 0u64;
    let mut mk_entry = |kind| {
        seq += 1;
        let id = TranscriptEntryId::from_digest_prefix([seq as u8; 16]);
        TranscriptRecord::Entry(TranscriptEntry {
            id,
            sequence: TranscriptSequence::new(std::num::NonZeroU64::new(seq).unwrap()),
            session_id: session,
            root_task_id: root_id,
            attempt_id: None,
            kind,
            authorization: prov(seq as i64),
        })
    };
    let mut store_art = |text: &str| -> ArtifactRef {
        let bytes = text.as_bytes();
        let art = artifact_for_bytes(bytes, "text/plain", prov(1));
        artifacts.insert(digest_payload(bytes), bytes.to_vec());
        art
    };
    let scope = store_art("scope");
    let user = store_art("user task");
    let plan = store_art("active plan");
    let sys = store_art("system policy");

    let base_records = vec![
        mk_entry(TranscriptEntryKind::InstructionPinned {
            layer: InstructionLayer::ProjectScope,
            content: scope,
        }),
        mk_entry(TranscriptEntryKind::UserTurn { content: user }),
        mk_entry(TranscriptEntryKind::InstructionPinned {
            layer: InstructionLayer::ActivePlan,
            content: plan,
        }),
    ];

    let blank_task = RootTask {
        id: root_id,
        project_id,
        objective: "   ".into(),
        created_at: at(1),
    };
    assert_eq!(
        assemble_context(ContextAssemblyRequest {
            task: &blank_task,
            session,
            records: &base_records,
            artifacts: &artifacts,
            evidence: &[],
        })
        .unwrap_err(),
        ContextAssemblyError::MissingRequired("root objective")
    );

    let ok_task = RootTask {
        id: root_id,
        project_id,
        objective: "fix bug".into(),
        created_at: at(1),
    };
    assert_eq!(
        assemble_context(ContextAssemblyRequest {
            task: &ok_task,
            session,
            records: &base_records,
            artifacts: &artifacts,
            evidence: &[],
        })
        .unwrap_err(),
        ContextAssemblyError::MissingRequired("system policy")
    );

    let mut with_sys = vec![mk_entry(TranscriptEntryKind::InstructionPinned {
        layer: InstructionLayer::SystemPolicy,
        content: sys,
    })];
    // Fix sequences for valid transcript order.
    with_sys.extend(base_records);
    for (idx, record) in with_sys.iter_mut().enumerate() {
        if let TranscriptRecord::Entry(e) = record {
            e.sequence =
                TranscriptSequence::new(std::num::NonZeroU64::new(idx as u64 + 1).unwrap());
        }
    }
    let assembled = assemble_context(ContextAssemblyRequest {
        task: &ok_task,
        session,
        records: &with_sys,
        artifacts: &artifacts,
        evidence: &[],
    })
    .unwrap();
    let tokenizer = TokenizerKey {
        model: sample_route().model_id,
        revision: None,
        algorithm: "arma_fixture_v1".into(),
    };
    let pack = compose_context_pack(
        &assembled,
        ContextPackRequest {
            token_budget: 10_000,
            tokenizer: &tokenizer,
            evidence_priorities: &[],
        },
        |_| {
            Ok(TokenCount {
                tokens: 10,
                tokenizer: tokenizer.to_ref(),
            })
        },
    )
    .unwrap();
    assert!(!pack.payload().contains("     "));
}

#[test]
fn quota_locally_derived_past_reset_returns_unknown() {
    let bucket = QuotaBucket {
        key: ScopedQuotaBucketKey {
            scope: QuotaScope::Provider {
                provider: ProviderId("prov".into()),
            },
            bucket: "b".into(),
        },
        unit: arma_domain::EvidenceUnit::Requests,
        reset: Some(ResetWindowEvidence {
            kind: ResetWindowKind::Fixed,
            resets_at: Some(at(100)),
            provenance: Provenance {
                source: EvidenceSource::LocallyDerived,
                method: "heuristic".into(),
                observed_at: at(10),
            },
        }),
    };
    assert_eq!(
        bucket.reset_status(at(99)),
        QuotaResetStatus::Estimated { at: at(100) }
    );
    assert_eq!(bucket.reset_status(at(100)), QuotaResetStatus::Unknown);
    assert_eq!(bucket.reset_status(at(101)), QuotaResetStatus::Unknown);
}
