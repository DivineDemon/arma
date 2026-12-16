use std::{collections::BTreeSet, fs, os::unix::fs::DirBuilderExt, process::Command};

use arma_domain::*;
use arma_store::{StateDirs, TeamAssignmentOrder, TeamMessageReceipt, TeamRunReceipt};

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

#[test]
fn team_inspect_prints_the_recovered_run_after_restart() {
    let temp = tempfile::tempdir().unwrap();
    let root_dir = temp.path().join("state");
    let project = ProjectId::generate();
    let task = RootTaskId::generate();
    let node = StrategyNodeId::generate();
    let lead = AgentId::generate();
    let employee = AgentId::generate();
    let unit = WorkUnitId::generate();
    let criterion = AcceptanceCriterionId::generate();
    let budget = TeamBudget {
        tokens: 100,
        spend_pico_usd: 0,
        attempts: 2,
        time_ms: 1_000,
    };
    let ceiling = TeamContract {
        edit_scope: BTreeSet::from(["crates".into()]),
        acceptance: BTreeSet::from([criterion]),
        budget,
    };
    let worker_budget = TeamBudget {
        tokens: 40,
        attempts: 1,
        ..budget
    };
    let plan = TeamPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: task,
        node_id: node,
        members: vec![
            TeamMember {
                agent_id: lead,
                manager: None,
                role: Role::Lead,
                contract: ceiling.clone(),
                work_units: vec![],
            },
            TeamMember {
                agent_id: employee,
                manager: Some(lead),
                role: Role::Executor,
                contract: TeamContract {
                    edit_scope: BTreeSet::from(["crates/store".into()]),
                    acceptance: BTreeSet::from([criterion]),
                    budget: worker_budget,
                },
                work_units: vec![unit],
            },
        ],
    };
    let record = TeamRunRecord {
        plan,
        max_members: 2,
        max_depth: 1,
        ceiling,
        units: vec![TeamRunUnit {
            id: unit,
            objective: "Inspect the widget".into(),
            owner: employee,
        }],
        quotes: vec![],
    };
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(root_dir.join("projects"))
        .unwrap();
    let dirs = StateDirs::with_root(&root_dir).unwrap();
    let mut store = dirs.open_project(project).unwrap();
    let event = |stream_id, payload| RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id,
        sequence: EventSequence::FIRST,
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at(10),
        payload,
    };
    store
        .append_event(&event(
            EventStreamId::Project(project),
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "Widgets".into(),
                created_at: at(10),
            }),
        ))
        .unwrap();
    store
        .append_event(&event(
            EventStreamId::RootTask(task),
            EventPayload::RootTaskRecorded(RootTask {
                id: task,
                project_id: project,
                objective: "Recover the team".into(),
                created_at: at(10),
            }),
        ))
        .unwrap();
    assert!(matches!(
        store
            .record_team_run(&record, IdempotencyKey::generate(), at(10))
            .unwrap(),
        TeamRunReceipt::Recorded(_)
    ));
    let hierarchy = record.validate().unwrap();
    let route = ModelRoute {
        provider_id: ProviderId("worker-provider".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("worker-model".into()),
    };
    let work = WorkUnit {
        id: unit,
        root_task_id: task,
        parent_id: None,
        objective: "Inspect the widget".into(),
        created_at: at(10),
    };
    let receipt = store
        .order_team_assignment(
            &hierarchy,
            TeamAssignmentOrder {
                work: &work,
                manager: lead,
                engineer: employee,
                route: &route,
                attempt: AttemptId::generate(),
                effort: Some(ReasoningEffort("high".into())),
                replaces: None,
                key: IdempotencyKey::generate(),
                now: at(10),
                expires_at: at(10_000),
            },
        )
        .unwrap();
    let TeamMessageReceipt::Recorded(assigned) = receipt else {
        panic!("expected a new assignment");
    };
    let EventPayload::TeamTaskMessage(message) = assigned.payload else {
        panic!("expected a team message");
    };
    let worker = message.assignment.worker;
    store
        .record_team_update(
            worker,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    store
        .record_team_update(
            worker,
            IdempotencyKey::generate(),
            at(12),
            TeamWorkerUpdate::Started,
        )
        .unwrap();
    let proof = store
        .put_artifact(
            &b"measured widget row"[..],
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "inspect fixture".into(),
                observed_at: at(13),
            },
        )
        .unwrap();
    store
        .record_team_update(
            worker,
            IdempotencyKey::generate(),
            at(13),
            TeamWorkerUpdate::Progress {
                summary: "Stored the widget".into(),
                evidence: vec![proof.clone()],
            },
        )
        .unwrap();
    drop(store);

    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("arma team inspect"));

    let args = [
        root_dir.to_str().unwrap(),
        &project.to_string(),
        &task.to_string(),
        &node.to_string(),
    ];
    let output = succeed(&["team", "inspect", args[0], args[1], args[2], args[3]]);
    assert!(output.contains(&lead.to_string()), "{output}");
    assert!(output.contains(&employee.to_string()), "{output}");
    assert!(output.contains(&unit.to_string()), "{output}");
    assert!(output.contains("Inspect the widget"), "{output}");
    assert!(output.contains("worker-provider worker-model"), "{output}");
    assert!(output.contains("Effort: high"), "{output}");
    assert!(output.contains("Status: started"), "{output}");
    assert!(output.contains(&hex(proof.digest.0)), "{output}");
    assert!(output.contains("Parent:"), "{output}");
    assert!(output.contains("Employee:"), "{output}");

    let json = succeed(&[
        "team", "inspect", "--json", args[0], args[1], args[2], args[3],
    ]);
    assert!(
        json.contains("\"effort\": \"high\"") || json.contains("\"effort\":\"high\""),
        "{json}"
    );
    assert!(json.contains("\"status\": \"started\""), "{json}");
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_arma"))
        .args(args)
        .output()
        .unwrap()
}

fn succeed(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
