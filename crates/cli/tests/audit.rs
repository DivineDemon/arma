use std::{fs, os::unix::fs::DirBuilderExt, path::Path, process::Command};

use arma_domain::{
    Attempt, AttemptId, CorrelationId, EventId, EventPayload, EventSequence, EventStreamId,
    EventStreamId as Stream, EvidenceSource, HandoffChanges, HandoffNotes, HandoffRevision,
    HandoffTarget, HandoffWorkspace, IdempotencyKey, Project, ProjectId, Provenance, RootTask,
    RootTaskId, RunEvent, SchemaVersion, UtcTimestamp, WorkUnit, WorkUnitId, digest_payload,
};
use arma_store::StateDirs;

#[test]
fn audit_retrieves_handoff_and_exact_evidence_after_backup_restore_and_process_restart() {
    let temp = tempfile::tempdir().unwrap();
    let source_root = temp.path().join("source");
    let backup = temp.path().join("backup");
    let restored_root = temp.path().join("restored");

    let project = ProjectId::generate();
    let source = source_root.join("projects").join(project.to_string());
    let restored_scope = restored_root.join("projects").join(project.to_string());
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(source.parent().unwrap())
        .unwrap();
    let root = RootTaskId::generate();
    let unit = WorkUnitId::generate();
    let attempt = AttemptId::generate();
    let at = UtcTimestamp::from_unix_millis(42);
    let provenance = Provenance {
        source: EvidenceSource::LocallyMeasured,
        method: "audit fixture".into(),
        observed_at: at,
    };
    let mut store = StateDirs::with_root(&source_root)
        .unwrap()
        .open_project(project)
        .unwrap();
    let event = |stream_id, sequence, payload| RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id,
        sequence: EventSequence::new(std::num::NonZeroU64::new(sequence).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload,
    };
    let project_event = event(
        Stream::Project(project),
        1,
        EventPayload::ProjectRecorded(Project {
            id: project,
            name: "audit project".into(),
            created_at: at,
        }),
    );
    let project_event_id = project_event.id;
    store.append_event(&project_event).unwrap();
    let evidence_bytes = b"exact archived evidence\0with binary suffix";
    let evidence = store
        .put_artifact(
            &evidence_bytes[..],
            "application/octet-stream",
            provenance.clone(),
        )
        .unwrap();
    for (sequence, payload) in [
        EventPayload::RootTaskRecorded(RootTask {
            id: root,
            project_id: project,
            objective: "Recover the audit record".into(),
            created_at: at,
        }),
        EventPayload::WorkUnitRecorded(WorkUnit {
            id: unit,
            root_task_id: root,
            parent_id: None,
            objective: "Inspect retained evidence".into(),
            created_at: at,
        }),
        EventPayload::AttemptRecorded {
            root_task_id: root,
            attempt: Attempt {
                id: attempt,
                work_unit_id: unit,
                session_id: None,
                created_at: at,
            },
        },
    ]
    .into_iter()
    .enumerate()
    {
        store
            .append_event(&event(
                EventStreamId::RootTask(root),
                sequence as u64 + 1,
                payload,
            ))
            .unwrap();
    }
    let workspace = HandoffWorkspace {
        revision: HandoffRevision::Unborn,
        fingerprint: digest_payload(b"workspace"),
        changes: HandoffChanges::Clean,
    };
    let handoff = store
        .save_handoff(
            HandoffTarget {
                project,
                root_task: root,
                work_unit: unit,
                attempt,
            },
            workspace,
            HandoffNotes {
                requirements: vec!["Preserve exact evidence".into()],
                unresolved_issues: vec!["Review the result".into()],
                evidence: vec![evidence.clone()],
            },
            provenance,
        )
        .unwrap();
    drop(store);

    succeed("backup", &[source.as_path(), backup.as_path()]);
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(restored_scope.parent().unwrap())
        .unwrap();
    succeed("restore", &[backup.as_path(), restored_scope.as_path()]);

    // Each invocation starts a new CLI process against the restored scope.
    let handoff_output = succeed(
        "audit",
        &[
            restored_root.as_path(),
            Path::new(&project.to_string()),
            Path::new("handoff"),
            Path::new(&root.to_string()),
        ],
    );
    assert!(handoff_output.contains("Recover the audit record"));
    assert!(handoff_output.contains("Preserve exact evidence"));
    assert!(handoff_output.contains(&hex(handoff.digest.0)));

    let event_output = succeed(
        "audit",
        &[
            restored_root.as_path(),
            Path::new(&project.to_string()),
            Path::new("event"),
            Path::new(&project_event_id.to_string()),
        ],
    );
    assert!(event_output.contains("audit project"));

    let retrieved = run(
        "audit",
        &[
            restored_root.as_path(),
            Path::new(&project.to_string()),
            Path::new("evidence"),
            Path::new(&hex(evidence.digest.0)),
        ],
    );
    assert!(
        retrieved.status.success(),
        "{}",
        String::from_utf8_lossy(&retrieved.stderr)
    );
    assert_eq!(retrieved.stdout, evidence_bytes);

    // A caller knows the exact identifiers from the successful reads above.
    // Selecting a sibling project under the same state root grants no access.
    let sibling = ProjectId::generate().to_string();
    for (kind, id, diagnostic) in [
        ("handoff", root.to_string(), "no retained handoff"),
        (
            "event",
            project_event_id.to_string(),
            "not found in this project scope",
        ),
        (
            "evidence",
            hex(evidence.digest.0),
            "not found in this project scope",
        ),
    ] {
        let denied = run(
            "audit",
            &[
                &restored_root,
                Path::new(&sibling),
                Path::new(kind),
                Path::new(&id),
            ],
        );
        assert!(!denied.status.success());
        assert!(denied.stdout.is_empty());
        let stderr = String::from_utf8(denied.stderr).unwrap();
        assert!(stderr.contains(diagnostic), "{stderr}");
        for private in [
            "Recover the audit record",
            "audit project",
            "exact archived evidence",
        ] {
            assert!(!stderr.contains(private));
        }
    }
}

fn run(command: &str, arguments: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_arma"))
        .arg(command)
        .args(arguments)
        .output()
        .unwrap()
}

fn succeed(command: &str, arguments: &[&Path]) -> String {
    let output = run(command, arguments);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
