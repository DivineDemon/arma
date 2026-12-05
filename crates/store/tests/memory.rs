use std::num::NonZeroU64;

use arma_domain::*;
use arma_store::{StateDirs, StoreError};

#[test]
fn memory_preserves_evidence_and_supersession_after_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(tmp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let at = UtcTimestamp::from_unix_millis;
    let event = |sequence, payload| RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::Project(project),
        sequence: EventSequence::new(NonZeroU64::new(sequence).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at(sequence as i64),
        payload,
    };
    let mut store = dirs.open_project(project).unwrap();
    store
        .append_event(&event(
            1,
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "fixture".into(),
                created_at: at(1),
            }),
        ))
        .unwrap();
    let bytes = b"old new";
    let artifact = store
        .put_artifact(
            bytes.as_slice(),
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "fixture".into(),
                observed_at: at(1),
            },
        )
        .unwrap();
    let old = MemoryRecord {
        id: MemoryId::generate(),
        project,
        scope: MemoryScope::Project,
        key: "runtime".into(),
        kind: MemoryKind::Fact,
        statement: "old".into(),
        evidence: MemoryEvidence {
            artifact,
            start: 0,
            end: 3,
        },
        confidence: Confidence::High,
        validated_at: at(2),
        expires_at: None,
        supersedes: None,
    };
    store
        .append_event(&event(
            2,
            EventPayload::StructuredMemoryRecorded(old.clone()),
        ))
        .unwrap();
    let mut new = MemoryRecord {
        id: MemoryId::generate(),
        statement: "new".into(),
        validated_at: at(3),
        expires_at: Some(at(6)),
        supersedes: None,
        ..old.clone()
    };
    new.evidence.start = 4;
    new.evidence.end = 7;
    assert!(matches!(
        store.append_event(&event(
            3,
            EventPayload::StructuredMemoryRecorded(new.clone())
        )),
        Err(StoreError::InvalidMemory)
    ));
    new.supersedes = Some(old.id);
    let mut corrupt = new.clone();
    corrupt.evidence.end = 8;
    assert!(matches!(
        store.append_event(&event(3, EventPayload::StructuredMemoryRecorded(corrupt))),
        Err(StoreError::InvalidMemory)
    ));
    store
        .append_event(&event(
            3,
            EventPayload::StructuredMemoryRecorded(new.clone()),
        ))
        .unwrap();
    let conflict = MemoryRecord {
        id: MemoryId::generate(),
        key: "runtime-conflict".into(),
        kind: MemoryKind::Conflict {
            records: [old.id, new.id],
        },
        validated_at: at(4),
        statement: "Old and new evidence disagree".into(),
        supersedes: None,
        expires_at: None,
        ..new.clone()
    };
    store
        .append_event(&event(
            4,
            EventPayload::StructuredMemoryRecorded(conflict.clone()),
        ))
        .unwrap();
    drop(store);

    let mut store = dirs.open_project(project).unwrap();
    store.rebuild_audit_projections().unwrap();
    assert_eq!(
        store
            .current_memory(project, MemoryScope::Project, at(2))
            .unwrap(),
        std::slice::from_ref(&old)
    );
    assert_eq!(
        store
            .current_memory(project, MemoryScope::Project, at(4))
            .unwrap(),
        [new.clone(), conflict.clone()]
    );
    assert_eq!(
        store
            .current_memory(project, MemoryScope::Project, at(6))
            .unwrap(),
        [conflict]
    );
    let historical = store
        .memory_revision(project, MemoryScope::Project, old.id)
        .unwrap()
        .unwrap();
    assert_eq!(historical, old);
    let content = store.read_artifact(&historical.evidence.artifact).unwrap();
    assert_eq!(
        &content[historical.evidence.start as usize..historical.evidence.end as usize],
        b"old"
    );
    assert!(
        store
            .current_memory(
                project,
                MemoryScope::Task {
                    task: RootTaskId::generate()
                },
                at(4)
            )
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        dirs.open_user()
            .unwrap()
            .current_memory(project, MemoryScope::Project, at(4)),
        Err(StoreError::InvalidMemory)
    ));
    store
        .purge_artifacts(
            &[historical.evidence.artifact.digest],
            at(7),
            "fixture withdrawal",
        )
        .unwrap();
    store.rebuild_audit_projections().unwrap();
    assert!(
        store
            .current_memory(project, MemoryScope::Project, at(7))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .memory_revision(project, MemoryScope::Project, old.id)
            .unwrap(),
        Some(old)
    );
}
