//! P17.09: decision and ADR persistence. The journal payload is the choice.

use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::{
    Alternative, AlternativeId, ArchitectureDecision, ArchitectureDecisionError, ArtifactRef,
    CorrelationId, DecisionEvidence, DecisionEvidenceId, DecisionId, EventId, EventPayload,
    EventSequence, EventStreamId, EvidenceKind, EvidenceSource, IdempotencyKey, Project, ProjectId,
    Provenance, RejectedOption, ResidualRisk, RootTask, RootTaskId, RunEvent, SchemaVersion,
    Sha256Digest, UtcTimestamp,
};
use arma_store::{ArchitectureDecisionReceipt, StateDirs, Store, StoreError};

struct Seed {
    policy_v1: ArtifactRef,
    policy_v2: ArtifactRef,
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
    let policy_v1 = artifact(7);
    let policy_v2 = artifact(8);
    let project_stream = EventStreamId::Project(project);
    let root_stream = EventStreamId::RootTask(root);
    let version = |n| NonZeroU32::new(n).unwrap();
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
            project_stream,
            2,
            EventPayload::PolicyVersionRecorded {
                version: version(1),
                artifact: policy_v1.clone(),
            },
        ),
        event(
            project_stream,
            3,
            EventPayload::PolicyVersionRecorded {
                version: version(2),
                artifact: policy_v2.clone(),
            },
        ),
        event(
            project_stream,
            4,
            EventPayload::PolicyVersionActivated {
                version: version(1),
            },
        ),
    ] {
        store.append_event(&item).unwrap();
    }
    Seed {
        policy_v1,
        policy_v2,
    }
}

fn choice(root: RootTaskId, policy: &ArtifactRef) -> ArchitectureDecision {
    let sqlite = AlternativeId::generate();
    let files = AlternativeId::generate();
    ArchitectureDecision {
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
            claim: "SQLite fsyncs a committed page.".into(),
        }],
        rejected: vec![RejectedOption {
            alternative: files,
            reason: "A crash can tear a JSON file.".into(),
        }],
        residual_risk: ResidualRisk {
            statement: "A failed disk can still drop the database file.".into(),
        },
        supersedes: None,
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

fn active_version(store: &Store, project: ProjectId) -> u32 {
    store
        .connection()
        .query_row(
            "SELECT version FROM active_policies WHERE project_id = ?1",
            [project.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn audits_pinned_choice_and_policy_after_restart_and_supersession() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let mut store = dirs.open_project(project).unwrap();
    let seeded = seed(&mut store, project, root);
    let choice = choice(root, &seeded.policy_v1);
    let key = IdempotencyKey::generate();
    let admitted_at = at(50);

    let recorded = store
        .record_architecture_decision(&choice, key, admitted_at)
        .unwrap();
    assert!(matches!(recorded, ArchitectureDecisionReceipt::Recorded(_)));
    let original_json = stored_json(&store, choice.id);
    let original_events = store.replay_events().unwrap().len();

    let mut early_successor = choice.clone();
    early_successor.id = DecisionId::generate();
    early_successor.policy_version = NonZeroU32::new(2).unwrap();
    early_successor.policy_digest = seeded.policy_v2.digest;
    early_successor.supersedes = Some(choice.id);
    early_successor.chosen = early_successor.rejected[0].alternative;
    early_successor.rejected[0].alternative = choice.chosen;
    assert!(matches!(
        store.record_architecture_decision(&early_successor, IdempotencyKey::generate(), at(60)),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(store.replay_events().unwrap().len(), original_events);
    assert_eq!(stored_json(&store, choice.id), original_json);

    store
        .append_event(&event(
            EventStreamId::Project(project),
            5,
            EventPayload::PolicyVersionActivated {
                version: NonZeroU32::new(2).unwrap(),
            },
        ))
        .unwrap();
    assert_eq!(active_version(&store, project), 2);

    assert!(matches!(
        store
            .record_architecture_decision(&choice, key, at(70))
            .unwrap(),
        ArchitectureDecisionReceipt::Replayed(_)
    ));
    let audit = store.audit_architecture_decision(choice.id).unwrap();
    assert_eq!(audit.occurred_at, admitted_at);
    assert_eq!(audit.decision, choice);
    assert_eq!(audit.decision.policy_version.get(), 1);
    assert_eq!(audit.policy_artifact, seeded.policy_v1);
    assert_eq!(audit.decision.reason, choice.reason);
    assert_eq!(audit.decision.rejected, choice.rejected);
    assert_eq!(audit.decision.sources, choice.sources);
    assert_eq!(audit.decision.residual_risk, choice.residual_risk);
    assert!(audit.superseded_by.is_none());
    assert_eq!(stored_json(&store, choice.id), original_json);

    let mut rewritten = choice.clone();
    rewritten.reason = "Prefer the other layout after the policy change.".into();
    rewritten.policy_version = NonZeroU32::new(2).unwrap();
    rewritten.policy_digest = seeded.policy_v2.digest;
    assert!(matches!(
        store.record_architecture_decision(&rewritten, key, at(80)),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(stored_json(&store, choice.id), original_json);

    let mut successor = early_successor;
    successor.reason = "Portable notes outweigh the tear risk under policy 2.".into();
    successor.rejected[0].reason = "One writer is no longer the binding constraint.".into();
    successor.residual_risk.statement = "Torn JSON writes remain possible.".into();
    successor.sources[0].claim = "The portable layout is one file per note.".into();
    let successor_at = at(90);
    assert!(matches!(
        store
            .record_architecture_decision(&successor, IdempotencyKey::generate(), successor_at)
            .unwrap(),
        ArchitectureDecisionReceipt::Recorded(_)
    ));
    assert_eq!(stored_json(&store, choice.id), original_json);

    let first = store.audit_architecture_decision(choice.id).unwrap();
    let second = store.audit_architecture_decision(successor.id).unwrap();
    assert_eq!(first.decision, choice);
    assert_eq!(first.policy_artifact, seeded.policy_v1);
    assert_eq!(first.superseded_by, Some(successor.id));
    assert_eq!(second.decision, successor);
    assert_eq!(second.policy_artifact, seeded.policy_v2);
    assert_eq!(second.decision.supersedes, Some(choice.id));
    assert_eq!(second.occurred_at, successor_at);
    assert_eq!(
        store.audit_decision_chain(choice.id).unwrap(),
        vec![first.clone(), second.clone()]
    );
    assert_eq!(
        store.audit_decision_chain(successor.id).unwrap(),
        vec![first.clone(), second.clone()]
    );

    drop(store);
    let mut store = dirs.open_project(project).unwrap();
    assert_eq!(active_version(&store, project), 2);
    assert_eq!(stored_json(&store, choice.id), original_json);
    let reopened = store.audit_architecture_decision(choice.id).unwrap();
    assert_eq!(reopened.decision, choice);
    assert_eq!(reopened.policy_artifact, seeded.policy_v1);
    assert_eq!(reopened.occurred_at, admitted_at);
    assert_eq!(reopened.superseded_by, Some(successor.id));
    let reopened_successor = store.audit_architecture_decision(successor.id).unwrap();
    assert_eq!(reopened_successor.decision, successor);
    assert_eq!(reopened_successor.policy_artifact, seeded.policy_v2);
    let journaled = store
        .replay_events()
        .unwrap()
        .into_iter()
        .find(|event| event.id == reopened.event_id)
        .unwrap();
    match journaled.payload {
        EventPayload::ArchitectureDecisionRecorded(record) => assert_eq!(record.as_ref(), &choice),
        other => panic!("journal payload changed: {other:?}"),
    }

    store.rebuild_audit_projections().unwrap();
    assert_eq!(active_version(&store, project), 2);
    assert_eq!(stored_json(&store, choice.id), original_json);
    assert_eq!(
        store
            .audit_architecture_decision(choice.id)
            .unwrap()
            .decision,
        choice
    );
    assert_eq!(
        store
            .audit_architecture_decision(choice.id)
            .unwrap()
            .policy_artifact,
        seeded.policy_v1
    );
    assert_eq!(store.audit_decision_chain(successor.id).unwrap().len(), 2);

    store
        .connection()
        .execute(
            "UPDATE policy_versions SET artifact_json = ?1 WHERE project_id = ?2 AND version = 1",
            [
                serde_json::to_string(&seeded.policy_v2).unwrap(),
                project.to_string(),
            ],
        )
        .unwrap();
    assert!(matches!(
        store.audit_architecture_decision(choice.id),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(stored_json(&store, choice.id), original_json);
}

#[test]
fn rejects_unpinned_policy_and_chain_conflicts() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    assert!(matches!(
        dirs.open_user().unwrap().record_architecture_decision(
            &choice(RootTaskId::generate(), &artifact(1)),
            IdempotencyKey::generate(),
            at(1),
        ),
        Err(StoreError::DecisionConflict)
    ));

    let root = RootTaskId::generate();
    let mut store = dirs.open_project(project).unwrap();
    let seeded = seed(&mut store, project, root);
    let unknown_root = choice(RootTaskId::generate(), &seeded.policy_v1);
    assert!(matches!(
        store.record_architecture_decision(&unknown_root, IdempotencyKey::generate(), at(2)),
        Err(StoreError::DecisionConflict)
    ));
    let mut bad = choice(root, &seeded.policy_v1);
    bad.reason = " ".into();
    let before = store.replay_events().unwrap().len();
    assert!(matches!(
        store.record_architecture_decision(&bad, IdempotencyKey::generate(), at(2)),
        Err(StoreError::ArchitectureDecision(
            ArchitectureDecisionError::BlankReason
        ))
    ));
    assert_eq!(store.replay_events().unwrap().len(), before);

    let mut digest = choice(root, &seeded.policy_v1);
    digest.policy_digest = Sha256Digest([9; 32]);
    assert!(matches!(
        store.record_architecture_decision(&digest, IdempotencyKey::generate(), at(3)),
        Err(StoreError::DecisionConflict)
    ));

    let mut inactive = choice(root, &seeded.policy_v2);
    inactive.policy_version = NonZeroU32::new(2).unwrap();
    assert!(matches!(
        store.record_architecture_decision(&inactive, IdempotencyKey::generate(), at(4)),
        Err(StoreError::DecisionConflict)
    ));

    let mut cycle = choice(root, &seeded.policy_v1);
    cycle.supersedes = Some(cycle.id);
    assert!(matches!(
        store.record_architecture_decision(&cycle, IdempotencyKey::generate(), at(5)),
        Err(StoreError::ArchitectureDecision(
            ArchitectureDecisionError::SupersedesSelf(_)
        ))
    ));

    let recorded = choice(root, &seeded.policy_v1);
    store
        .record_architecture_decision(&recorded, IdempotencyKey::generate(), at(6))
        .unwrap();
    let missing = DecisionId::generate();
    let mut dangling = choice(root, &seeded.policy_v1);
    dangling.supersedes = Some(missing);
    assert!(matches!(
        store.record_architecture_decision(&dangling, IdempotencyKey::generate(), at(7)),
        Err(StoreError::DecisionConflict)
    ));

    store
        .append_event(&event(
            EventStreamId::Project(project),
            5,
            EventPayload::PolicyVersionActivated {
                version: NonZeroU32::new(2).unwrap(),
            },
        ))
        .unwrap();
    let mut first_successor = choice(root, &seeded.policy_v2);
    first_successor.policy_version = NonZeroU32::new(2).unwrap();
    first_successor.supersedes = Some(recorded.id);
    store
        .record_architecture_decision(&first_successor, IdempotencyKey::generate(), at(8))
        .unwrap();
    let original = stored_json(&store, recorded.id);
    let mut second_successor = choice(root, &seeded.policy_v2);
    second_successor.policy_version = NonZeroU32::new(2).unwrap();
    second_successor.supersedes = Some(recorded.id);
    assert!(matches!(
        store.record_architecture_decision(&second_successor, IdempotencyKey::generate(), at(9)),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(stored_json(&store, recorded.id), original);
    assert_eq!(
        store
            .audit_architecture_decision(recorded.id)
            .unwrap()
            .superseded_by,
        Some(first_successor.id)
    );
}
