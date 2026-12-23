use std::{
    fs,
    num::NonZeroU64,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use arma_domain::*;
use arma_store::StateDirs;

struct Watch(Child);

impl Drop for Watch {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn await_refresh(watch: &mut Watch, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(
            watch.0.try_wait().unwrap().is_none(),
            "exporter exited early"
        );
        assert!(Instant::now() < deadline, "export did not refresh");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn watched_export_replaces_obsolete_facts_and_preserves_user_files() {
    let fixture = tempfile::tempdir().unwrap();
    let state = fixture.path().join("state");
    let workspace = fixture.path().join("workspace");
    fs::create_dir_all(workspace.join(".git")).unwrap();
    let summary = workspace.join("ARMA_PROJECT.md");
    let agents = workspace.join("AGENTS.md");
    let skill = workspace.join(".agents/skills/arma-project/SKILL.md");

    let project = ProjectId::generate();
    let mut store = StateDirs::with_root(state.clone())
        .unwrap()
        .open_project(project)
        .unwrap();
    let at = UtcTimestamp::from_unix_millis(1);
    let event = |sequence, payload| RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::Project(project),
        sequence: EventSequence::new(NonZeroU64::new(sequence).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at,
        payload,
    };
    store
        .append_event(&event(
            1,
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "Example".into(),
                created_at: at,
            }),
        ))
        .unwrap();
    let artifact = store
        .put_artifact(
            &b"evidence"[..],
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "fixture".into(),
                observed_at: at,
            },
        )
        .unwrap();
    let old = MemoryRecord {
        id: MemoryId::generate(),
        project,
        scope: MemoryScope::Project,
        key: "platform".into(),
        kind: MemoryKind::Fact,
        statement: "obsolete platform".into(),
        evidence: MemoryEvidence {
            artifact,
            start: 0,
            end: 8,
        },
        confidence: Confidence::High,
        validated_at: at,
        expires_at: None,
        supersedes: None,
    };
    store
        .append_event(&event(
            2,
            EventPayload::StructuredMemoryRecorded(old.clone()),
        ))
        .unwrap();

    let mut watch = Watch(
        Command::new(env!("CARGO_BIN_EXE_arma"))
            .args(["project", "export"])
            .arg(state)
            .arg(project.to_string())
            .arg(&workspace)
            .arg("--watch")
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    await_refresh(&mut watch, || skill.is_file());
    let original_summary = fs::read_to_string(&summary).unwrap();
    assert!(original_summary.contains("obsolete platform"));
    assert!(original_summary.contains("arma managed v1"));
    assert!(
        fs::read_to_string(&agents)
            .unwrap()
            .contains("ARMA_PROJECT.md")
    );
    fs::write(&agents, "user-owned instructions\n").unwrap();
    let generated_skill = fs::read_to_string(&skill).unwrap();
    assert!(generated_skill.starts_with("---\nname: arma-project\n"));
    assert!(generated_skill.contains("ARMA_PROJECT.md"));
    let edited_skill = format!("{generated_skill}\nuser customization\n");
    fs::write(&skill, &edited_skill).unwrap();

    store
        .append_event(&event(
            3,
            EventPayload::StructuredMemoryRecorded(MemoryRecord {
                id: MemoryId::generate(),
                statement: "current platform".into(),
                supersedes: Some(old.id),
                ..old
            }),
        ))
        .unwrap();
    await_refresh(&mut watch, || {
        fs::read_to_string(&summary).is_ok_and(|text| text.contains("current platform"))
    });
    let updated = fs::read_to_string(&summary).unwrap();
    assert!(!updated.contains("obsolete platform"));
    assert_eq!(
        fs::read_to_string(&agents).unwrap(),
        "user-owned instructions\n"
    );
    assert_eq!(fs::read_to_string(&skill).unwrap(), edited_skill);
}

#[test]
fn symlinked_export_targets_fail_closed_without_modifying_outside_files() {
    use std::os::unix::fs::symlink;

    for target_name in ["ARMA_PROJECT.md", "AGENTS.md"] {
        let fixture = tempfile::tempdir().unwrap();
        let state = fixture.path().join("state");
        let workspace = fixture.path().join("workspace");
        let outside = fixture.path().join("outside.md");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        fs::write(&outside, "external sentinel\n").unwrap();
        symlink(&outside, workspace.join(target_name)).unwrap();

        let project = ProjectId::generate();
        let mut store = StateDirs::with_root(state.clone())
            .unwrap()
            .open_project(project)
            .unwrap();
        let at = UtcTimestamp::from_unix_millis(1);
        store
            .append_event(&RunEvent {
                schema_version: SchemaVersion::V1,
                id: EventId::generate(),
                stream_id: EventStreamId::Project(project),
                sequence: EventSequence::new(NonZeroU64::new(1).unwrap()),
                idempotency_key: IdempotencyKey::generate(),
                correlation_id: CorrelationId::generate(),
                occurred_at: at,
                payload: EventPayload::ProjectRecorded(Project {
                    id: project,
                    name: "Example".into(),
                    created_at: at,
                }),
            })
            .unwrap();

        let output = Command::new(env!("CARGO_BIN_EXE_arma"))
            .args(["project", "export"])
            .arg(&state)
            .arg(project.to_string())
            .arg(&workspace)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "expected failure for symlinked {target_name}, got success"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("symlink") || stderr.contains("alias") || stderr.contains("mount"),
            "unexpected stderr for {target_name}: {stderr}"
        );
        assert_eq!(
            fs::read_to_string(&outside).unwrap(),
            "external sentinel\n",
            "outside file was modified through {target_name}"
        );
    }
}
