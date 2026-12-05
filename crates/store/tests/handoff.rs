use std::num::NonZeroU64;

use arma_domain::{
    AcceptanceCriterion, AcceptanceCriterionId, Attempt, AttemptId, CorrelationId, DecisionId,
    DecisionRecord, EventId, EventPayload, EventSequence, EventStreamId, EvidenceSource,
    HANDOFF_MEDIA_TYPE, Handoff, HandoffChanges, HandoffError, HandoffLease, HandoffNotes,
    HandoffRevision, HandoffTarget, HandoffWorkspace, IdempotencyKey, Project, ProjectId,
    Provenance, RootTask, RootTaskId, RunEvent, SchemaVersion, TaskPhase, TaskState, UtcTimestamp,
    WorkUnit, WorkUnitId, digest_payload,
};
use arma_store::{StateDirs, StoreError};

#[test]
fn structured_handoff_round_trips_and_rejects_stale_or_incomplete_state() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let project = ProjectId::generate();
    let root_task = RootTaskId::generate();
    let parent = WorkUnitId::generate();
    let work_unit = WorkUnitId::generate();
    let attempt = AttemptId::generate();
    let target = HandoffTarget {
        project,
        root_task,
        work_unit,
        attempt,
    };
    let at = UtcTimestamp::from_unix_millis(10);
    let expires = UtcTimestamp::from_unix_millis(30);
    let task_stream = EventStreamId::RootTask(root_task);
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

    let provenance = Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "fixture".into(),
        observed_at: at,
    };
    let evidence = store
        .put_artifact(&b"evidence"[..], "text/plain", provenance.clone())
        .unwrap();
    let diff = store
        .put_artifact(&b"worktree diff"[..], "text/plain", provenance.clone())
        .unwrap();
    let workspace = HandoffWorkspace {
        revision: HandoffRevision::Commit {
            object_id: "a".repeat(40),
        },
        fingerprint: digest_payload(b"worktree snapshot"),
        changes: HandoffChanges::Diff { artifact: diff },
    };
    let notes = HandoffNotes {
        requirements: vec!["Retain source quotations.".into()],
        unresolved_issues: vec!["Recheck the checkpoint.".into()],
        evidence: vec![evidence.clone()],
    };
    let criterion = AcceptanceCriterion {
        id: AcceptanceCriterionId::generate(),
        root_task_id: root_task,
        description: "Verify recovery.".into(),
    };
    let decision = DecisionRecord {
        id: DecisionId::generate(),
        root_task_id: root_task,
        conclusion: "Retain dirty-worktree evidence.".into(),
        rationale: "The worktree contains pending research.".into(),
        alternatives: Vec::new(),
        uncertainty: None,
        evidence: vec![evidence.clone()],
        supersedes: None,
    };
    for (index, payload) in [
        EventPayload::RootTaskRecorded(RootTask {
            id: root_task,
            project_id: project,
            objective: "Resume the verification.".into(),
            created_at: at,
        }),
        EventPayload::WorkUnitRecorded(WorkUnit {
            id: parent,
            root_task_id: root_task,
            parent_id: None,
            objective: "Collect inputs.".into(),
            created_at: at,
        }),
        EventPayload::WorkUnitRecorded(WorkUnit {
            id: work_unit,
            root_task_id: root_task,
            parent_id: Some(parent),
            objective: "Verify.".into(),
            created_at: at,
        }),
        EventPayload::WorkUnitState {
            id: parent,
            state: TaskState::Completed,
        },
        EventPayload::WorkUnitState {
            id: work_unit,
            state: TaskState::Active(TaskPhase::Running),
        },
        EventPayload::AttemptRecorded {
            root_task_id: root_task,
            attempt: Attempt {
                id: attempt,
                work_unit_id: work_unit,
                session_id: None,
                created_at: at,
            },
        },
        EventPayload::CriterionRecorded(criterion.clone()),
        EventPayload::DecisionRecorded(decision.clone()),
    ]
    .into_iter()
    .enumerate()
    {
        store
            .append_event(&event(task_stream, index as u64 + 1, payload))
            .unwrap();
    }
    let lease = store
        .acquire_attempt_lease(attempt, "worker", at, expires)
        .unwrap()
        .unwrap();
    let reference = store
        .save_handoff(target, workspace.clone(), notes.clone(), provenance.clone())
        .unwrap();
    assert_eq!(
        store
            .save_handoff(target, workspace.clone(), notes.clone(), provenance.clone())
            .unwrap(),
        reference
    );
    drop(store);

    let mut store = dirs.open_project(project).unwrap();
    let restored = store
        .restore_handoff(&reference, target, &workspace, at)
        .unwrap();
    assert_eq!(restored.task.objective, "Resume the verification.");
    assert_eq!(restored.task.completed[0].id, parent);
    assert_eq!(restored.task.pending[0].unit.id, work_unit);
    assert_eq!(restored.task.acceptance_criteria, [criterion]);
    assert_eq!(restored.task.decisions, [decision]);
    assert_eq!(restored.notes, notes);
    assert!(matches!(&restored.lease, HandoffLease::Held(saved) if saved.id == lease.id));
    let encoded = restored.encode().unwrap();
    assert_eq!(encoded.digest, reference.digest);
    assert_eq!(encoded.bytes, store.read_artifact(&reference).unwrap());
    assert!(matches!(
        Handoff::decode(b"{}", reference.digest),
        Err(HandoffError::DigestMismatch)
    ));
    assert!(matches!(
        Handoff::decode(b"{}", digest_payload(b"{}")),
        Err(HandoffError::Json(_))
    ));

    let mut incomplete = restored.clone();
    incomplete.task.acceptance_criteria.clear();
    let tampered = incomplete.encode().unwrap();
    let rehashed = store
        .put_artifact(
            tampered.bytes.as_slice(),
            HANDOFF_MEDIA_TYPE,
            provenance.clone(),
        )
        .unwrap();
    assert!(matches!(
        store.restore_handoff(&rehashed, target, &workspace, at),
        Err(StoreError::Handoff(HandoffError::TaskChanged))
    ));

    let wrong_workspace = HandoffWorkspace {
        fingerprint: digest_payload(b"changed"),
        ..workspace.clone()
    };
    assert!(matches!(
        store.restore_handoff(&reference, target, &wrong_workspace, at),
        Err(StoreError::Handoff(HandoffError::WorkspaceChanged))
    ));
    assert!(matches!(
        store.restore_handoff(&reference, target, &workspace, expires),
        Err(StoreError::Handoff(HandoffError::LeaseChanged))
    ));
    assert!(matches!(
        dirs.open_project(ProjectId::generate())
            .unwrap()
            .restore_handoff(&reference, target, &workspace, at),
        Err(StoreError::Handoff(HandoffError::Target))
    ));

    store
        .append_event(&event(
            task_stream,
            9,
            EventPayload::RootTaskState {
                state: TaskState::Paused {
                    checkpoint: TaskPhase::Running,
                },
            },
        ))
        .unwrap();
    assert!(matches!(
        store.restore_handoff(&reference, target, &workspace, at),
        Err(StoreError::Handoff(HandoffError::TaskChanged))
    ));
    let latest = store
        .save_handoff(target, workspace.clone(), notes, provenance)
        .unwrap();
    store
        .purge_artifacts(&[evidence.digest], at, "fixture authorization")
        .unwrap();
    assert!(matches!(
        store.restore_handoff(&latest, target, &workspace, at),
        Err(StoreError::ArtifactPurged(digest)) if digest == evidence.digest
    ));
}
