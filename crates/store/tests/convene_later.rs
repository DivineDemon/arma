//! P17.10: a later audit overturns a flawed ADR without editing it.

use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{
    AgentId, Alternative, AlternativeId, ArchitectureDecision, ArtifactRef, AuthorContextPolicy,
    CheckOutcome, ConveneLaterId, ConveneLaterRound, CorrelationId, DecisionChallenge,
    DecisionEvidence, DecisionEvidenceId, DecisionId, EventId, EventPayload, EventSequence,
    EventStreamId, EvidenceKind, EvidenceSource, FreshReview, IdempotencyKey, IsolationAttestation,
    Project, ProjectId, Provenance, RejectedOption, ReproducedCheck, ResidualRisk, RootTask,
    RootTaskId, RunEvent, SchemaVersion, Sha256Digest, TaskCandidate, UtcTimestamp, WorkUnit,
    WorkUnitId, assess_convene_later, hash_retrieved_evidence, retrieved_evidence,
};
use arma_store::{ArchitectureDecisionReceipt, ConveneLaterReceipt, StateDirs, Store, StoreError};

const FLAWED: &str = "SQLite fsyncs a committed page.";
const OBSERVED: &str = "A power loss can tear the last SQLite page.";

struct Seed {
    policy: ArtifactRef,
    writer: WorkUnitId,
    readme: WorkUnitId,
    importer: WorkUnitId,
    other_root: RootTaskId,
}

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn artifact(byte: u8) -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([byte; 32]),
        byte_length: 16,
        media_type: format!("application/policy-v{byte}"),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at: at(1),
        },
    }
}

fn event(stream: EventStreamId, position: u64, payload: EventPayload) -> RunEvent {
    RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: stream,
        sequence: EventSequence::new(NonZeroU64::new(position).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at(1),
        payload,
    }
}

fn seed(store: &mut Store, project: ProjectId, root: RootTaskId) -> Seed {
    let policy = artifact(7);
    let writer = WorkUnitId::generate();
    let readme = WorkUnitId::generate();
    let importer = WorkUnitId::generate();
    let other_root = RootTaskId::generate();
    let project_stream = EventStreamId::Project(project);
    let root_stream = EventStreamId::RootTask(root);
    let other_stream = EventStreamId::RootTask(other_root);
    let version = NonZeroU32::MIN;
    for item in [
        event(
            project_stream,
            1,
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "notes".into(),
                created_at: at(1),
            }),
        ),
        event(
            root_stream,
            1,
            EventPayload::RootTaskRecorded(RootTask {
                id: root,
                project_id: project,
                objective: "choose a notes store".into(),
                created_at: at(1),
            }),
        ),
        event(
            other_stream,
            1,
            EventPayload::RootTaskRecorded(RootTask {
                id: other_root,
                project_id: project,
                objective: "import old notes".into(),
                created_at: at(1),
            }),
        ),
        event(
            project_stream,
            2,
            EventPayload::PolicyVersionRecorded {
                version,
                artifact: policy.clone(),
            },
        ),
        event(
            project_stream,
            3,
            EventPayload::PolicyVersionActivated { version },
        ),
        event(
            root_stream,
            2,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: writer,
                root_task_id: root,
                parent_id: None,
                objective: "Write notes with the chosen store.".into(),
                created_at: at(1),
            }),
        ),
        event(
            root_stream,
            3,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: readme,
                root_task_id: root,
                parent_id: None,
                objective: "Document the command names.".into(),
                created_at: at(1),
            }),
        ),
        event(
            other_stream,
            2,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: importer,
                root_task_id: other_root,
                parent_id: None,
                objective: "Import notes under the storage decision.".into(),
                created_at: at(1),
            }),
        ),
    ] {
        store.append_event(&item).unwrap();
    }
    Seed {
        policy,
        writer,
        readme,
        importer,
        other_root,
    }
}

fn choice(
    root: RootTaskId,
    policy: &ArtifactRef,
) -> (ArchitectureDecision, AlternativeId, AlternativeId) {
    let sqlite = AlternativeId::generate();
    let files = AlternativeId::generate();
    let decision = ArchitectureDecision {
        schema_version: SchemaVersion::V1,
        id: DecisionId::generate(),
        root_task_id: root,
        policy_version: NonZeroU32::MIN,
        policy_digest: policy.digest,
        chosen: sqlite,
        reason: "Crash recovery needs one writer and a commit record.".into(),
        alternatives: vec![
            Alternative {
                id: sqlite,
                name: "sqlite".into(),
                summary: "Store notes in one SQLite file.".into(),
            },
            Alternative {
                id: files,
                name: "json-files".into(),
                summary: "Store one JSON file per note.".into(),
            },
        ],
        sources: vec![DecisionEvidence {
            id: DecisionEvidenceId::generate(),
            source: EvidenceKind::PrimarySource {
                locator: "docs/storage.md".into(),
                observed_at: at(1),
            },
            claim: FLAWED.into(),
        }],
        rejected: vec![RejectedOption {
            alternative: files,
            reason: "A crash can tear a JSON file.".into(),
        }],
        residual_risk: ResidualRisk {
            statement: "A failed disk can still drop the database file.".into(),
        },
        supersedes: None,
    };
    (decision, sqlite, files)
}

fn review(
    decision: &ArchitectureDecision,
    seeded: &Seed,
    files: AlternativeId,
    sqlite: AlternativeId,
) -> ConveneLaterRound {
    let mut proposal = decision.clone();
    proposal.id = DecisionId::generate();
    proposal.supersedes = Some(decision.id);
    proposal.chosen = files;
    proposal.reason = "The fsync claim failed when the check was repeated.".into();
    proposal.rejected = vec![RejectedOption {
        alternative: sqlite,
        reason: "The durability claim did not reproduce.".into(),
    }];
    proposal.residual_risk = ResidualRisk {
        statement: "A JSON file can still tear on power loss.".into(),
    };
    proposal.sources = vec![DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::PrimarySource {
            locator: "checks/power-loss.md".into(),
            observed_at: at(2),
        },
        claim: OBSERVED.into(),
    }];
    ConveneLaterRound {
        schema_version: SchemaVersion::V1,
        id: ConveneLaterId::generate(),
        review: FreshReview {
            reviewer: AgentId::generate(),
            evidence_version: hash_retrieved_evidence(&retrieved_evidence(decision)),
            author_context: AuthorContextPolicy::Withhold,
            attestation: IsolationAttestation::Sealed {},
            ambient: vec![],
        },
        checks: vec![ReproducedCheck {
            source_id: decision.sources[0].id,
            outcome: CheckOutcome::Diverged {
                observed: OBSERVED.into(),
            },
        }],
        challenge: DecisionChallenge {
            statement: "The durability claim does not survive a power loss.".into(),
            cited_sources: vec![decision.sources[0].id],
        },
        proposal,
        tasks: vec![
            TaskCandidate {
                root_task_id: decision.root_task_id,
                work_unit_id: Some(seeded.writer),
                cites: vec![],
                implemented: Some(sqlite),
                depends_on: vec![],
            },
            TaskCandidate {
                root_task_id: decision.root_task_id,
                work_unit_id: Some(seeded.readme),
                cites: vec![],
                implemented: None,
                depends_on: vec![],
            },
            TaskCandidate {
                root_task_id: seeded.other_root,
                work_unit_id: Some(seeded.importer),
                cites: vec![decision.id],
                implemented: None,
                depends_on: vec![],
            },
        ],
    }
}

fn stored_json(store: &Store, id: DecisionId) -> String {
    store
        .connection()
        .query_row(
            "SELECT record_json FROM architecture_decisions WHERE decision_id = ?1",
            [id.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

fn audit_rows(store: &Store) -> i64 {
    store
        .connection()
        .query_row("SELECT count(*) FROM convene_later_audits", [], |row| {
            row.get(0)
        })
        .unwrap()
}

#[test]
fn overturns_a_flawed_adr_without_changing_the_original() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let mut store = dirs.open_project(project).unwrap();
    let seeded = seed(&mut store, project, root);
    let (choice, sqlite, files) = choice(root, &seeded.policy);
    let recorded = store
        .record_architecture_decision(&choice, IdempotencyKey::generate(), at(50))
        .unwrap();
    let ArchitectureDecisionReceipt::Recorded(original_event) = recorded else {
        panic!("expected a new decision");
    };
    let original_json = stored_json(&store, choice.id);
    let events_before = store.replay_events().unwrap().len();
    let round = review(&choice, &seeded, files, sqlite);
    let audit_key = IdempotencyKey::generate();
    let proposal_key = IdempotencyKey::generate();

    let receipt = store
        .record_convene_later(choice.id, &round, audit_key, proposal_key, at(80))
        .unwrap();
    let ConveneLaterReceipt::Recorded { audit, proposal } = receipt else {
        panic!("expected a new audit");
    };
    assert_eq!(stored_json(&store, choice.id), original_json);
    assert_eq!(audit_rows(&store), 1);
    assert_eq!(store.replay_events().unwrap().len(), events_before + 2);

    let subject = store.audit_architecture_decision(choice.id).unwrap();
    assert_eq!(subject.decision, choice);
    assert_eq!(subject.superseded_by, Some(round.proposal.id));
    assert_eq!(subject.event_id, original_event.id);
    let successor = store
        .audit_architecture_decision(round.proposal.id)
        .unwrap();
    assert_eq!(successor.decision, round.proposal);
    assert_eq!(successor.decision.supersedes, Some(choice.id));
    assert_eq!(successor.event_id, proposal.id);

    let found = store.audit_convene_later(round.id).unwrap();
    assert_eq!(found.event_id, audit.id);
    assert_eq!(found.proposal_event_id, proposal.id);
    assert_eq!(found.occurred_at, at(80));
    assert_eq!(found.report.original, choice);
    assert_eq!(found.report.retrieved, choice.sources);
    assert_eq!(found.report.proposal, round.proposal);
    let affected: Vec<_> = found
        .report
        .affected
        .iter()
        .map(|task| (task.root_task_id, task.work_unit_id))
        .collect();
    assert!(affected.contains(&(root, None)));
    assert!(affected.contains(&(root, Some(seeded.writer))));
    assert!(affected.contains(&(seeded.other_root, Some(seeded.importer))));
    assert!(!affected.contains(&(root, Some(seeded.readme))));

    let replayed = store
        .record_convene_later(choice.id, &round, audit_key, proposal_key, at(90))
        .unwrap();
    assert!(matches!(replayed, ConveneLaterReceipt::Replayed { .. }));
    assert_eq!(store.replay_events().unwrap().len(), events_before + 2);
    assert_eq!(stored_json(&store, choice.id), original_json);

    let mut rewritten = round.clone();
    rewritten.proposal.reason = "Prefer files for a different reason.".into();
    assert!(matches!(
        store.record_convene_later(choice.id, &rewritten, audit_key, proposal_key, at(100)),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(stored_json(&store, choice.id), original_json);
    assert_eq!(audit_rows(&store), 1);

    drop(store);
    let mut store = dirs.open_project(project).unwrap();
    assert_eq!(stored_json(&store, choice.id), original_json);
    assert_eq!(
        store.audit_convene_later(round.id).unwrap().report.original,
        choice
    );
    store.rebuild_audit_projections().unwrap();
    assert_eq!(stored_json(&store, choice.id), original_json);
    let rebuilt = store.audit_convene_later(round.id).unwrap();
    assert_eq!(rebuilt.report.original, choice);
    assert_eq!(rebuilt.report.affected, found.report.affected);
    assert_eq!(
        store
            .audit_architecture_decision(choice.id)
            .unwrap()
            .decision,
        choice
    );
    let journaled = store
        .replay_events()
        .unwrap()
        .into_iter()
        .find(|event| event.id == original_event.id)
        .unwrap();
    match journaled.payload {
        EventPayload::ArchitectureDecisionRecorded(record) => assert_eq!(record.as_ref(), &choice),
        other => panic!("journal payload changed: {other:?}"),
    }

    store
        .connection()
        .execute(
            "UPDATE architecture_decisions SET record_json = ?1 WHERE decision_id = ?2",
            [
                serde_json::to_string(&round.proposal).unwrap(),
                choice.id.to_string(),
            ],
        )
        .unwrap();
    assert!(matches!(
        store.audit_convene_later(round.id),
        Err(StoreError::DecisionConflict)
    ));
    let journaled = store
        .replay_events()
        .unwrap()
        .into_iter()
        .find(|event| event.id == original_event.id)
        .unwrap();
    match journaled.payload {
        EventPayload::ArchitectureDecisionRecorded(record) => assert_eq!(record.as_ref(), &choice),
        other => panic!("journal payload changed: {other:?}"),
    }
}

#[test]
fn rejects_a_review_that_does_not_identify_a_real_task() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let mut store = dirs.open_project(project).unwrap();
    let seeded = seed(&mut store, project, root);
    let (choice, sqlite, files) = choice(root, &seeded.policy);
    store
        .record_architecture_decision(&choice, IdempotencyKey::generate(), at(50))
        .unwrap();
    let original_json = stored_json(&store, choice.id);
    let events_before = store.replay_events().unwrap().len();
    let mut round = review(&choice, &seeded, files, sqlite);
    round.tasks[0].work_unit_id = Some(WorkUnitId::generate());

    assert!(matches!(
        store.record_convene_later(
            choice.id,
            &round,
            IdempotencyKey::generate(),
            IdempotencyKey::generate(),
            at(80),
        ),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(stored_json(&store, choice.id), original_json);
    assert_eq!(store.replay_events().unwrap().len(), events_before);
    assert_eq!(audit_rows(&store), 0);

    let mut leaked = review(&choice, &seeded, files, sqlite);
    leaked.review.author_context = AuthorContextPolicy::Unverifiable;
    let expected = assess_convene_later(&choice, &leaked).unwrap_err();
    assert!(matches!(
        store.record_convene_later(
            choice.id,
            &leaked,
            IdempotencyKey::generate(),
            IdempotencyKey::generate(),
            at(90),
        ),
        Err(StoreError::ConveneLater(error)) if error == expected
    ));
    assert_eq!(stored_json(&store, choice.id), original_json);
    assert_eq!(audit_rows(&store), 0);
}
