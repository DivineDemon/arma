use std::num::NonZeroU64;

use arma_domain::{
    Attempt, AttemptId, AttemptState, CorrelationId, EventId, EventPayload, EventSequence,
    EventStreamId, IdempotencyKey, NativeSessionRef, Project, ProjectId, ProviderAccountId,
    ProviderId, RootTask, RootTaskId, RunEvent, SchemaVersion, Session, SessionId, UtcTimestamp,
    WorkUnit, WorkUnitId,
};
use arma_store::{StateDirs, Store, StoreError};

fn snapshot(store: &Store) -> String {
    store
        .connection()
        .query_row(
            "SELECT json_array(
            (SELECT json_array(id, name, created_at_ms) FROM projects),
            (SELECT json_array(id, project_id, objective, created_at_ms) FROM root_tasks),
            (SELECT json_array(id, root_task_id, objective, created_at_ms) FROM work_units),
            (SELECT json_array(id, work_unit_id, native_ref_json) FROM sessions),
            (SELECT json_array(id, session_id, state_json) FROM attempts)
        )",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn projections_replay_identically_and_foreign_key_failure_rolls_back_append() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project_id = ProjectId::generate();
    let root = RootTaskId::generate();
    let work = WorkUnitId::generate();
    let session = SessionId::generate();
    let attempt = AttemptId::generate();
    let at = UtcTimestamp::from_unix_millis(123);
    let root_stream = EventStreamId::RootTask(root);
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

    let mut store = dirs.open_project(project_id).unwrap();
    let task = event(
        root_stream,
        1,
        EventPayload::RootTaskRecorded(RootTask {
            id: root,
            project_id,
            objective: "root objective".into(),
            created_at: at,
        }),
    );
    let Err(StoreError::Sqlite(error)) = store.append_event(&task) else {
        panic!("a missing project must reject the root task");
    };
    assert_eq!(
        error.sqlite_error().unwrap().extended_code,
        rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
    );
    assert!(store.replay_events().unwrap().is_empty());

    let events = [
        event(
            EventStreamId::Project(project_id),
            1,
            EventPayload::ProjectRecorded(Project {
                id: project_id,
                name: "project name".into(),
                created_at: at,
            }),
        ),
        task,
        event(
            root_stream,
            2,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: work,
                root_task_id: root,
                parent_id: None,
                objective: "work objective".into(),
                created_at: at,
            }),
        ),
        event(
            root_stream,
            3,
            EventPayload::SessionRecorded {
                root_task_id: root,
                session: Session {
                    id: session,
                    work_unit_id: work,
                    predecessor_id: None,
                    created_at: at,
                },
                native: Some(NativeSessionRef {
                    provider_id: ProviderId("fixture".into()),
                    account_id: ProviderAccountId::generate(),
                    native_id: "native-thread-123".into(),
                }),
            },
        ),
        event(
            root_stream,
            4,
            EventPayload::AttemptRecorded {
                root_task_id: root,
                attempt: Attempt {
                    id: attempt,
                    work_unit_id: work,
                    session_id: Some(session),
                    created_at: at,
                },
            },
        ),
        event(
            root_stream,
            5,
            EventPayload::AttemptState {
                id: attempt,
                state: AttemptState::Running,
            },
        ),
    ];
    for event in &events {
        store.append_event(event).unwrap();
    }

    let expected = snapshot(&store);
    for value in [
        "project name",
        "root objective",
        "work objective",
        "native-thread-123",
        "running",
    ] {
        assert!(expected.contains(value), "projection is missing {value}");
    }
    drop(store);

    let mut store = dirs.open_project(project_id).unwrap();
    assert_eq!(snapshot(&store), expected);
    store
        .connection()
        .execute_batch("UPDATE projects SET name = 'stale'; DELETE FROM attempts;")
        .unwrap();
    store.rebuild_task_projections().unwrap();
    assert_eq!(snapshot(&store), expected);
    store.rebuild_task_projections().unwrap();
    assert_eq!(snapshot(&store), expected);
    assert_eq!(store.replay_events().unwrap(), events);
}
