use std::{fs, num::NonZeroU64, slice};

use arma_domain::{
    Attempt, AttemptId, CorrelationId, EventId, EventPayload, EventSequence, EventStreamId,
    EvidenceSource, IdempotencyKey, NativeSessionRef, Project, ProjectId, Provenance,
    ProviderAccountId, ProviderId, RootTask, RootTaskId, RunEvent, SchemaVersion, Session,
    SessionId, TaskPhase, TaskState, UtcTimestamp, WorkUnit, WorkUnitId,
};
use arma_store::{StateDirs, StoreError};

#[test]
fn restores_last_committed_checkpoint_despite_failed_replacements() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let unit = WorkUnitId::generate();
    let attempt = AttemptId::generate();
    let at = UtcTimestamp::from_unix_millis(1);
    let ready = TaskState::Active(TaskPhase::Ready);
    let running = TaskState::Active(TaskPhase::Running);
    let project_stream = EventStreamId::Project(project);
    let task_stream = EventStreamId::RootTask(root);
    let event = |stream_id, sequence, payload| RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id,
        sequence: EventSequence::new(NonZeroU64::new(sequence).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload,
    };
    let native = |native_id: &str| NativeSessionRef {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        native_id: native_id.into(),
    };
    let session_event = |id, predecessor_id, native, seq| {
        event(
            task_stream,
            seq,
            EventPayload::SessionRecorded {
                root_task_id: root,
                session: Session {
                    id,
                    work_unit_id: unit,
                    predecessor_id,
                    created_at: at,
                },
                native: Some(native),
            },
        )
    };
    let first_session = SessionId::generate();
    let first_native = native("first");
    let initial = [
        event(
            project_stream,
            1,
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "fixture".into(),
                created_at: at,
            }),
        ),
        event(
            task_stream,
            1,
            EventPayload::RootTaskRecorded(RootTask {
                id: root,
                project_id: project,
                objective: "recover".into(),
                created_at: at,
            }),
        ),
        event(
            task_stream,
            2,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: unit,
                root_task_id: root,
                parent_id: None,
                objective: "fixture".into(),
                created_at: at,
            }),
        ),
        session_event(first_session, None, first_native.clone(), 3),
        event(
            task_stream,
            4,
            EventPayload::AttemptRecorded {
                root_task_id: root,
                attempt: Attempt {
                    id: attempt,
                    work_unit_id: unit,
                    session_id: Some(first_session),
                    created_at: at,
                },
            },
        ),
        event(task_stream, 5, EventPayload::RootTaskState { state: ready }),
    ];
    let mut store = dirs.open_project(project).unwrap();
    assert!(store.restore_checkpoint(root).unwrap().is_none());
    assert!(
        matches!(store.save_checkpoint(root, &[]), Err(StoreError::CheckpointTaskMissing(id)) if id == root)
    );
    for entry in &initial {
        store.append_event(entry).unwrap();
    }
    let provenance = Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "fixture".into(),
        observed_at: at,
    };
    let previous = store
        .put_artifact(&b"old"[..], "text/plain", provenance.clone())
        .unwrap();
    let replacement = store
        .put_artifact(&b"new"[..], "text/plain", provenance)
        .unwrap();
    let first_position = store
        .save_checkpoint(root, slice::from_ref(&previous))
        .unwrap();
    assert_eq!(first_position, 6);
    let second_session = SessionId::generate();
    let second_native = native("second");
    let tail = [
        event(
            task_stream,
            6,
            EventPayload::RootTaskState { state: running },
        ),
        session_event(
            second_session,
            Some(first_session),
            second_native.clone(),
            7,
        ),
    ];
    store.append_event(&tail[0]).unwrap();
    let unrelated = ProjectId::generate();
    store
        .append_event(&event(
            EventStreamId::Project(unrelated),
            1,
            EventPayload::ProjectRecorded(Project {
                id: unrelated,
                name: "unrelated".into(),
                created_at: at,
            }),
        ))
        .unwrap();
    store.append_event(&tail[1]).unwrap();

    for stage in ["BEFORE", "AFTER"] {
        store
            .connection()
            .execute_batch(&format!(
                "CREATE TEMP TRIGGER fail_checkpoint {stage} UPDATE ON task_checkpoints
             BEGIN SELECT RAISE(FAIL, 'injected checkpoint write failure'); END;"
            ))
            .unwrap();
        assert!(matches!(
            store.save_checkpoint(root, slice::from_ref(&replacement)),
            Err(StoreError::Sqlite(_))
        ));
        drop(store);
        store = dirs.open_project(project).unwrap();
        let restored = store.restore_checkpoint(root).unwrap().unwrap();
        assert_eq!(restored.checkpoint.journal_position, first_position);
        assert_eq!(restored.checkpoint.state, Some(ready));
        assert_eq!(
            restored.checkpoint.native_sessions,
            [(first_session, first_native.clone())]
        );
        let [artifact] = restored.checkpoint.artifacts.as_slice() else {
            panic!("expected one artifact")
        };
        assert_eq!(artifact.reference, previous);
        assert_eq!(fs::read(&artifact.path).unwrap(), b"old");
        assert_eq!(restored.pending_events, tail);
    }

    let position = store
        .save_checkpoint(root, slice::from_ref(&replacement))
        .unwrap();
    assert_eq!(position, first_position + 3);
    let lease = store
        .acquire_attempt_lease(attempt, "worker", at, UtcTimestamp::from_unix_millis(10))
        .unwrap()
        .unwrap();
    store.rebuild_task_projections().unwrap();
    assert_eq!(store.attempt_lease(attempt).unwrap(), Some(lease));
    drop(store);
    let mut store = dirs.open_project(project).unwrap();
    let restored = store.restore_checkpoint(root).unwrap().unwrap();
    assert_eq!(restored.checkpoint.journal_position, position);
    assert_eq!(restored.checkpoint.state, Some(running));
    assert!(
        restored
            .checkpoint
            .native_sessions
            .contains(&(second_session, second_native))
    );
    assert!(restored.pending_events.is_empty());
    let [artifact] = restored.checkpoint.artifacts.as_slice() else {
        panic!("expected one artifact")
    };
    assert_eq!(artifact.reference, replacement);
    assert_eq!(fs::read(&artifact.path).unwrap(), b"new");
    fs::write(&artifact.path, b"bad").unwrap();
    assert!(matches!(
        store.restore_checkpoint(root),
        Err(StoreError::ArtifactIntegrity(_))
    ));
    store
        .purge_artifacts(&[replacement.digest], at, "fixture authorization")
        .unwrap();
    assert!(matches!(
        store.restore_checkpoint(root),
        Err(StoreError::ArtifactPurged(digest)) if digest == replacement.digest
    ));
}
