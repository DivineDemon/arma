//! P14.13: the root closes only with required nodes, a local acceptance pass,
//! and evidence pointers. An agent success flag is not a verdict. A change
//! request stores the next contract revision and invalidates impacted nodes.

use std::num::NonZeroU64;

use arma_domain::{
    AcceptanceCriterionId, ArtifactRef, AttemptId, CorrelationId, EventId, EventPayload,
    EventSequence, EventStreamId, EvidenceRequirement, EvidenceSource, ExecutionStyle,
    HandoffChanges, HandoffRevision, HandoffWorkspace, IdempotencyKey, LeaseId, NodeDependency,
    NodeScheduleState, PrerequisiteOutcome, ProjectId, Provenance, Role, RoleBudget, RolePolicy,
    RootTaskId, RunEvent, SchemaVersion, Sha256Digest, StopCondition, StrategyBudget, StrategyNode,
    StrategyNodeId, StrategyPlan, TaskPhase, TaskState, UtcTimestamp, VerificationId,
    VerificationResult, VerificationVerdict, WorkUnitId,
};
use arma_engine::completion::{
    ChangeRequest, CompletionError, CompletionRefusal, CompletionRequest, ContractCriterion,
    NodeReport, complete_root, pin_contract, request_change,
};
use arma_engine::solo::EvidencePointer;
use arma_store::{FlightKind, FlightOpen, StateDirs, Store};
use sha2::{Digest, Sha256};

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_700_000_000_000);

struct Ids {
    node: StrategyNodeId,
    attempt: AttemptId,
    work: WorkUnitId,
    criterion: AcceptanceCriterionId,
    lease: LeaseId,
}

struct Lab {
    _temp: tempfile::TempDir,
    store: Store,
    root_task: RootTaskId,
}

impl Lab {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let project = ProjectId::generate();
        let root_task = RootTaskId::generate();
        let store = dirs.open_user().unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO projects (id, name, created_at_ms) VALUES (?1, 'fixture', 0)",
                [project.to_string()],
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO root_tasks (id, project_id, objective, created_at_ms, state_json)
                 VALUES (?1, ?2, 'finish the note', 0, NULL)",
                (root_task.to_string(), project.to_string()),
            )
            .unwrap();
        Self {
            _temp: temp,
            store,
            root_task,
        }
    }
}

fn ids() -> Ids {
    Ids {
        node: StrategyNodeId::generate(),
        attempt: AttemptId::generate(),
        work: WorkUnitId::generate(),
        criterion: AcceptanceCriterionId::generate(),
        lease: LeaseId::generate(),
    }
}

fn budget() -> StrategyBudget {
    StrategyBudget {
        token_ceiling: None,
        attempt_ceiling: None,
        time_ms_ceiling: None,
        spend: RoleBudget::Inherit {},
    }
}

fn node(ids: &Ids, prerequisite: Option<StrategyNodeId>) -> StrategyNode {
    StrategyNode {
        id: ids.node,
        style: ExecutionStyle::Direct,
        swarm_mode: None,
        roles: vec![arma_domain::NodeRole {
            policy: RolePolicy {
                role: Role::Executor,
                preferred_route: None,
                reasoning_effort: None,
                fallback_routes: Vec::new(),
                budget: RoleBudget::Inherit {},
            },
            agents: std::num::NonZeroU32::MIN,
        }],
        dependencies: prerequisite
            .into_iter()
            .map(|prerequisite| NodeDependency {
                prerequisite,
                required_outcome: PrerequisiteOutcome::Succeeded,
            })
            .collect(),
        acceptance: vec![ids.criterion],
        budget: budget(),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "local stdout".into(),
            criterion_id: ids.criterion,
        }],
        stop_conditions: vec![StopCondition::Success],
        resources: Vec::new(),
    }
}

fn plan(root: RootTaskId, nodes: Vec<StrategyNode>, entries: Vec<StrategyNodeId>) -> StrategyPlan {
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        entry_nodes: entries,
        nodes,
        budget: budget(),
        stop_conditions: vec![StopCondition::Success],
    }
}

fn criterion(ids: &Ids, outcome: &str) -> ContractCriterion {
    ContractCriterion {
        id: ids.criterion,
        contract_id: format!("ac-{}", &ids.criterion.to_string()[..8]),
        outcome: outcome.into(),
        evidence: "stdout artifact".into(),
    }
}

fn insert_unit(lab: &Lab, ids: &Ids, objective: &str, state: Option<&TaskState>) {
    let state_json = state.map(|state| serde_json::to_string(state).unwrap());
    lab.store
        .connection()
        .execute(
            "INSERT INTO work_units
                (id, root_task_id, parent_id, objective, created_at_ms, state_json)
             VALUES (?1, ?2, NULL, ?3, 0, ?4)",
            (
                ids.work.to_string(),
                lab.root_task.to_string(),
                objective,
                state_json,
            ),
        )
        .unwrap();
    lab.store
        .connection()
        .execute(
            "INSERT INTO attempts
                (id, work_unit_id, root_task_id, session_id, created_at_ms, state_json)
             VALUES (?1, ?2, ?3, NULL, 0, NULL)",
            (
                ids.attempt.to_string(),
                ids.work.to_string(),
                lab.root_task.to_string(),
            ),
        )
        .unwrap();
}

fn insert_schedule(lab: &Lab, ids: &Ids, state: &str, running: bool) {
    lab.store
        .connection()
        .execute(
            "INSERT INTO schedule_nodes (
                root_task_id, node_id, state, attempt_id, lease_id, reservation_id, worker,
                dispatched, cancel_requested, critical, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, 1, 0, 0, 0)",
            (
                lab.root_task.to_string(),
                ids.node.to_string(),
                state,
                ids.attempt.to_string(),
                running.then(|| ids.lease.to_string()),
                running.then(|| "worker".to_owned()),
            ),
        )
        .unwrap();
}

fn workspace() -> HandoffWorkspace {
    HandoffWorkspace {
        revision: HandoffRevision::Unborn,
        fingerprint: Sha256Digest(Sha256::digest(b"before").into()),
        changes: HandoffChanges::Clean,
    }
}

fn admit(lab: &mut Lab, ids: &Ids) {
    lab.store
        .admit_flight(&FlightOpen {
            root_task_id: lab.root_task,
            node_id: ids.node,
            attempt_id: ids.attempt,
            lease_id: ids.lease,
            kind: FlightKind::Tool,
            idempotency_key: "effect".into(),
            subject: "note.txt".into(),
            before: workspace(),
            now: T0,
        })
        .unwrap();
}

fn set_flight(lab: &Lab, ids: &Ids, status: &str) {
    lab.store
        .connection()
        .execute(
            "UPDATE schedule_flights SET status = ?2 WHERE attempt_id = ?1",
            (ids.attempt.to_string(), status),
        )
        .unwrap();
}

fn retain(lab: &mut Lab, bytes: &[u8], source: EvidenceSource) -> ArtifactRef {
    lab.store
        .put_artifact(
            bytes,
            "text/plain",
            Provenance {
                source,
                method: "local-shell".into(),
                observed_at: T0,
            },
        )
        .unwrap()
}

fn journal_verification(
    lab: &mut Lab,
    ids: &Ids,
    verdict: VerificationVerdict,
    evidence: Vec<ArtifactRef>,
) {
    let events = lab
        .store
        .replay_stream(EventStreamId::RootTask(lab.root_task))
        .unwrap();
    let next = events
        .last()
        .map(|event| event.sequence.get() + 1)
        .unwrap_or(1);
    lab.store
        .append_event(&RunEvent {
            schema_version: SchemaVersion::V1,
            id: EventId::generate(),
            stream_id: EventStreamId::RootTask(lab.root_task),
            sequence: EventSequence::new(NonZeroU64::new(next).unwrap()),
            idempotency_key: IdempotencyKey::generate(),
            correlation_id: CorrelationId::generate(),
            occurred_at: T0,
            payload: EventPayload::VerificationRecorded(VerificationResult {
                id: VerificationId::generate(),
                root_task_id: lab.root_task,
                criterion_id: ids.criterion,
                verifier_attempt_id: ids.attempt,
                workspace_snapshot: Sha256Digest([7; 32]),
                verdict,
                evidence,
            }),
        })
        .unwrap();
}

fn outcomes(lab: &Lab) -> i64 {
    lab.store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM task_outcomes WHERE root_task_id = ?1",
            [lab.root_task.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

fn pin(lab: &mut Lab, graph: &StrategyPlan, criteria: &[ContractCriterion]) {
    pin_contract(
        &mut lab.store,
        ChangeRequest {
            plan: graph,
            summary: "",
            criteria,
            now: T0,
        },
    )
    .unwrap();
}

#[test]
fn agent_success_without_local_evidence_stays_open() {
    let mut lab = Lab::new();
    let unit = ids();
    insert_unit(&lab, &unit, "write the note", None);
    insert_schedule(&lab, &unit, "succeeded", false);
    let graph = plan(lab.root_task, vec![node(&unit, None)], vec![unit.node]);
    let criteria = vec![criterion(&unit, "note prints proof")];
    pin(&mut lab, &graph, &criteria);
    let error = complete_root(
        &mut lab.store,
        CompletionRequest {
            plan: &graph,
            reports: &[NodeReport {
                node: unit.node,
                agent_succeeded: true,
                pointers: Vec::new(),
            }],
            now: T0,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CompletionError::Refusal(CompletionRefusal::FalsePositive { node, criterion })
            if node == unit.node && criterion == unit.criterion
    ));
    assert_eq!(
        lab.store.root_task_state(lab.root_task).unwrap(),
        TaskState::Active(TaskPhase::Received)
    );
    assert_eq!(outcomes(&lab), 0);

    let artifact = retain(&mut lab, b"proof\n", EvidenceSource::ProviderReported);
    journal_verification(
        &mut lab,
        &unit,
        VerificationVerdict::Passed,
        vec![artifact.clone()],
    );
    let error = complete_root(
        &mut lab.store,
        CompletionRequest {
            plan: &graph,
            reports: &[NodeReport {
                node: unit.node,
                agent_succeeded: true,
                pointers: vec![EvidencePointer {
                    key: "proof".into(),
                    criterion_id: unit.criterion,
                    artifact,
                }],
            }],
            now: T0,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CompletionError::Refusal(CompletionRefusal::FalsePositive { .. })
    ));
    assert_eq!(outcomes(&lab), 0);
    assert_eq!(
        lab.store.root_task_state(lab.root_task).unwrap(),
        TaskState::Active(TaskPhase::Received)
    );
}

#[test]
fn failed_verification_stays_open() {
    let mut lab = Lab::new();
    let unit = ids();
    insert_unit(&lab, &unit, "write the note", None);
    insert_schedule(&lab, &unit, "succeeded", false);
    let graph = plan(lab.root_task, vec![node(&unit, None)], vec![unit.node]);
    pin(&mut lab, &graph, &[criterion(&unit, "note prints proof")]);
    journal_verification(&mut lab, &unit, VerificationVerdict::Failed, Vec::new());
    let error = complete_root(
        &mut lab.store,
        CompletionRequest {
            plan: &graph,
            reports: &[NodeReport {
                node: unit.node,
                agent_succeeded: false,
                pointers: Vec::new(),
            }],
            now: T0,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CompletionError::Refusal(CompletionRefusal::AcceptanceNotPassed { node, criterion })
            if node == unit.node && criterion == unit.criterion
    ));
    assert_eq!(outcomes(&lab), 0);
}

#[test]
fn dispatched_and_divergent_flights_stay_open() {
    struct Case {
        running: bool,
        flight: Option<&'static str>,
        refusal: fn(StrategyNodeId, AttemptId) -> CompletionRefusal,
    }
    let cases = [
        Case {
            running: true,
            flight: None,
            refusal: |node, attempt| CompletionRefusal::Flightless { node, attempt },
        },
        Case {
            running: true,
            flight: Some("open"),
            refusal: |node, attempt| CompletionRefusal::OpenFlight { node, attempt },
        },
        Case {
            running: true,
            flight: Some("divergent"),
            refusal: |node, attempt| CompletionRefusal::DivergentFlight { node, attempt },
        },
        Case {
            running: true,
            flight: Some("reconciled"),
            refusal: |node, attempt| CompletionRefusal::UnfinishedAttempt { node, attempt },
        },
        Case {
            running: false,
            flight: Some("divergent"),
            refusal: |node, attempt| CompletionRefusal::DivergentFlight { node, attempt },
        },
    ];
    for case in cases {
        let mut lab = Lab::new();
        let unit = ids();
        insert_unit(&lab, &unit, "write the note", None);
        insert_schedule(
            &lab,
            &unit,
            if case.running { "running" } else { "succeeded" },
            case.running,
        );
        if case.flight.is_some() {
            admit(&mut lab, &unit);
        }
        if let Some(status) = case.flight.filter(|status| *status != "open") {
            set_flight(&lab, &unit, status);
        }
        let graph = plan(lab.root_task, vec![node(&unit, None)], vec![unit.node]);
        pin(&mut lab, &graph, &[criterion(&unit, "note prints proof")]);
        let error = complete_root(
            &mut lab.store,
            CompletionRequest {
                plan: &graph,
                reports: &[NodeReport {
                    node: unit.node,
                    agent_succeeded: true,
                    pointers: Vec::new(),
                }],
                now: T0,
            },
        )
        .unwrap_err();
        let CompletionError::Refusal(refusal) = error else {
            panic!("running={} flight={:?}: {error}", case.running, case.flight);
        };
        assert_eq!(refusal, (case.refusal)(unit.node, unit.attempt));
        assert_eq!(outcomes(&lab), 0);
        assert_ne!(
            lab.store.root_task_state(lab.root_task).unwrap(),
            TaskState::Completed
        );
    }
}

#[test]
fn local_evidence_completes_the_root_once() {
    let mut lab = Lab::new();
    let unit = ids();
    insert_unit(&lab, &unit, "write the note", None);
    insert_schedule(&lab, &unit, "succeeded", false);
    admit(&mut lab, &unit);
    set_flight(&lab, &unit, "reconciled");
    let artifact = retain(&mut lab, b"proof\n", EvidenceSource::LocallyMeasured);
    journal_verification(
        &mut lab,
        &unit,
        VerificationVerdict::Passed,
        vec![artifact.clone()],
    );
    let graph = plan(lab.root_task, vec![node(&unit, None)], vec![unit.node]);
    pin(&mut lab, &graph, &[criterion(&unit, "note prints proof")]);
    let request = CompletionRequest {
        plan: &graph,
        reports: &[NodeReport {
            node: unit.node,
            agent_succeeded: true,
            pointers: vec![EvidencePointer {
                key: "proof".into(),
                criterion_id: unit.criterion,
                artifact: artifact.clone(),
            }],
        }],
        now: T0,
    };
    let done = complete_root(&mut lab.store, request.clone()).unwrap();
    assert_eq!(done.revision, 1);
    assert_eq!(done.state, TaskState::Completed);
    assert_eq!(done.evidence.len(), 1);
    assert_eq!(done.evidence[0].key, "proof");
    assert_eq!(
        lab.store.root_task_state(lab.root_task).unwrap(),
        TaskState::Completed
    );
    let again = complete_root(&mut lab.store, request).unwrap();
    assert_eq!(again.state, TaskState::Completed);
    assert_eq!(outcomes(&lab), 1);
    let recorded = lab
        .store
        .replay_stream(EventStreamId::RootTask(lab.root_task))
        .unwrap()
        .into_iter()
        .find_map(|event| match event.payload {
            EventPayload::OutcomeRecorded(record) => Some(record),
            _ => None,
        })
        .unwrap();
    assert_eq!(recorded.verdict, VerificationVerdict::Passed);
    assert_eq!(recorded.evidence, vec![artifact]);
    assert!(recorded.summary.contains("revision 1"));
}

#[test]
fn change_request_revises_contract_and_invalidates_dependents() {
    let mut lab = Lab::new();
    let verifying = TaskState::Active(TaskPhase::Verifying);
    let first = ids();
    let second = ids();
    let sibling = ids();
    for (unit, objective) in [
        (&first, "write the note"),
        (&second, "check the note"),
        (&sibling, "leave a marker"),
    ] {
        insert_unit(&lab, unit, objective, Some(&verifying));
        insert_schedule(&lab, unit, "succeeded", false);
    }
    let graph = plan(
        lab.root_task,
        vec![
            node(&first, None),
            node(&second, Some(first.node)),
            node(&sibling, None),
        ],
        vec![first.node, sibling.node],
    );
    let mut criteria = vec![
        criterion(&first, "note prints proof"),
        criterion(&second, "check prints ok"),
        criterion(&sibling, "marker exists"),
    ];
    pin(&mut lab, &graph, &criteria);
    let unchanged = request_change(
        &mut lab.store,
        ChangeRequest {
            plan: &graph,
            summary: "same contract",
            criteria: &criteria,
            now: T0,
        },
    )
    .unwrap_err();
    assert!(matches!(unchanged, CompletionError::UnchangedContract));

    let mut reports = Vec::new();
    for unit in [&first, &second, &sibling] {
        let artifact = retain(
            &mut lab,
            format!("{}\n", unit.node).as_bytes(),
            EvidenceSource::LocallyMeasured,
        );
        journal_verification(
            &mut lab,
            unit,
            VerificationVerdict::Passed,
            vec![artifact.clone()],
        );
        reports.push(NodeReport {
            node: unit.node,
            agent_succeeded: true,
            pointers: vec![EvidencePointer {
                key: "proof".into(),
                criterion_id: unit.criterion,
                artifact,
            }],
        });
    }
    let done = complete_root(
        &mut lab.store,
        CompletionRequest {
            plan: &graph,
            reports: &reports,
            now: T0,
        },
    )
    .unwrap();
    assert_eq!(done.state, TaskState::Completed);

    criteria[0].outcome = "note prints the revised proof".into();
    let revised = request_change(
        &mut lab.store,
        ChangeRequest {
            plan: &graph,
            summary: "record the revised proof",
            criteria: &criteria,
            now: T0,
        },
    )
    .unwrap();
    assert_eq!(revised.revision, 2);
    assert_eq!(revised.supersedes, Some(1));
    assert_eq!(
        revised.change_request.as_deref(),
        Some("record the revised proof")
    );
    assert_eq!(revised.invalidated, vec![first.node, second.node]);
    assert_eq!(revised.root_state, TaskState::Active(TaskPhase::Reopened));
    assert_eq!(
        lab.store.root_task_state(lab.root_task).unwrap(),
        TaskState::Active(TaskPhase::Reopened)
    );
    assert_eq!(
        lab.store
            .work_unit_state(lab.root_task, first.work)
            .unwrap(),
        TaskState::Active(TaskPhase::Planning)
    );
    assert_eq!(
        lab.store
            .work_unit_state(lab.root_task, second.work)
            .unwrap(),
        TaskState::Active(TaskPhase::Planning)
    );
    assert_eq!(
        lab.store
            .work_unit_state(lab.root_task, sibling.work)
            .unwrap(),
        TaskState::Active(TaskPhase::Verifying)
    );
    let remaining = lab.store.schedule_nodes(lab.root_task).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].node_id, sibling.node);
    assert_eq!(remaining[0].state, NodeScheduleState::Succeeded);
    let stored = lab.store.acceptance_revisions(lab.root_task).unwrap();
    assert_eq!(stored.len(), 2);
    assert!(stored[0].change_request.is_none());
    assert_eq!(stored[1].revision, 2);
    let prior: Vec<ContractCriterion> = serde_json::from_str(&stored[0].contract_json).unwrap();
    assert_eq!(prior[0].outcome, "note prints proof");
    let error = complete_root(
        &mut lab.store,
        CompletionRequest {
            plan: &graph,
            reports: &reports,
            now: T0,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        CompletionError::Refusal(CompletionRefusal::IncompleteNode { node }) if node == first.node
    ));
}
