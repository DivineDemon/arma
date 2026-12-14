//! P12.11: task plan payloads survive store reopen without rewriting bytes.

use std::num::NonZeroU64;

use arma_domain::{
    CorrelationId, EventId, EventPayload, EventSequence, EventStreamId, IdempotencyKey, Project,
    ProjectId, RootTask, RootTaskId, RunEvent, SchemaVersion, UtcTimestamp,
};
use arma_store::{StateDirs, StoreError};

fn seed(project: ProjectId, root: RootTaskId) -> (tempfile::TempDir, StateDirs) {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let at = UtcTimestamp::from_unix_millis(1);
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
    let mut store = dirs.open_project(project).unwrap();
    store
        .append_event(&event(
            EventStreamId::Project(project),
            1,
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "fixture".into(),
                created_at: at,
            }),
        ))
        .unwrap();
    store
        .append_event(&event(
            EventStreamId::RootTask(root),
            1,
            EventPayload::RootTaskRecorded(RootTask {
                id: root,
                project_id: project,
                objective: "Fix the typo in README.md.".into(),
                created_at: at,
            }),
        ))
        .unwrap();
    (temp, dirs)
}

#[test]
fn reopen_returns_exact_payload_and_version() {
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let (temp, dirs) = seed(project, root);
    let payload = r#"{"original_objective":"Fix the typo in README.md.","current_version_id":"v1","criteria":[{"criterion_id":"AC1","requirement_id":"M1","status":"pending","evidence_links":["sha256:abc"]}]}"#;
    {
        let mut store = dirs.open_project(project).unwrap();
        assert!(store.load_task_plan(root).unwrap().is_none());
        store
            .save_task_plan(root, "v1", payload, UtcTimestamp::from_unix_millis(2))
            .unwrap();
    }
    let reopened = dirs.open_project(project).unwrap();
    let loaded = reopened.load_task_plan(root).unwrap().unwrap();
    assert_eq!(loaded.current_version_id, "v1");
    assert_eq!(loaded.payload, payload);
    assert!(loaded.payload.contains("Fix the typo in README.md."));
    assert!(loaded.payload.contains("AC1"));
    assert!(loaded.payload.contains("sha256:abc"));
    drop(temp);
}

#[test]
fn missing_root_task_and_invalid_payload_fail_closed() {
    let project = ProjectId::generate();
    let root = RootTaskId::generate();
    let (_temp, dirs) = seed(project, root);
    let mut store = dirs.open_project(project).unwrap();
    let missing = RootTaskId::generate();
    assert!(matches!(
        store.save_task_plan(
            missing,
            "v1",
            r#"{"ok":true}"#,
            UtcTimestamp::from_unix_millis(3)
        ),
        Err(StoreError::CheckpointTaskMissing(id)) if id == missing
    ));
    assert!(matches!(
        store.save_task_plan(
            root,
            "",
            r#"{"ok":true}"#,
            UtcTimestamp::from_unix_millis(3)
        ),
        Err(StoreError::InvalidTaskPlan)
    ));
    assert!(matches!(
        store.save_task_plan(root, "v1", "not-json", UtcTimestamp::from_unix_millis(3)),
        Err(StoreError::InvalidTaskPlan)
    ));
}
