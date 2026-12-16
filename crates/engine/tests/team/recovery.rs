use super::*;

use arma_engine::team_dispatch::{TeamQueueError, TeamQueueOrder, order_team_queue};
use arma_store::{
    Store, StoreError, TeamAssignmentOrder, TeamMessageReceipt, TeamResumeAction, TeamRunReceipt,
    TeamTaskStatus,
};
use serde_json::json;

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

struct Running {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    gold: Gold,
    allocated: TeamAllocation,
}

impl Running {
    fn new() -> Self {
        let mut gold = Gold::new();
        broad_scope(&mut gold);
        for unit in gold.draft["units"].as_array_mut().unwrap() {
            unit["dependencies"] = json!([]);
        }
        let plan = gold.accept(gold.draft.clone()).unwrap();
        let mut employees = [worker(&gold, 0), worker(&gold, 1), worker(&gold, 2)];
        for employee in &mut employees {
            employee.models[0].reasoning = Some(ReasoningOptions {
                offered: vec![ReasoningEffort("high".into())],
                default: Some(ReasoningEffort("high".into())),
            });
        }
        let demands = demands(&plan);
        let allocated = allocate(
            &gold,
            &plan,
            &demands,
            &employees,
            gold.mandate.contract.budget,
        )
        .unwrap();
        assert!(allocated.deferred.is_empty(), "{:?}", allocated.deferred);
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let mut store = dirs.open_project(gold.root.project_id).unwrap();
        for (stream_id, payload) in [
            (
                EventStreamId::Project(gold.root.project_id),
                EventPayload::ProjectRecorded(Project {
                    id: gold.root.project_id,
                    name: "Widgets".into(),
                    created_at: NOW,
                }),
            ),
            (
                EventStreamId::RootTask(gold.root.id),
                EventPayload::RootTaskRecorded(gold.root.clone()),
            ),
        ] {
            store
                .append_event(&RunEvent {
                    schema_version: SchemaVersion::V1,
                    id: EventId::generate(),
                    stream_id,
                    sequence: EventSequence::FIRST,
                    idempotency_key: IdempotencyKey::generate(),
                    correlation_id: CorrelationId::generate(),
                    occurred_at: NOW,
                    payload,
                })
                .unwrap();
        }
        drop(store);
        Self {
            _temp: temp,
            dirs,
            gold,
            allocated,
        }
    }

    fn open(&self) -> Store {
        self.dirs.open_project(self.gold.root.project_id).unwrap()
    }

    fn record(&self, store: &mut Store) -> TeamRunRecord {
        let quotes = self
            .allocated
            .queues
            .values()
            .flat_map(|queue| &queue.work)
            .map(|item| RouteQuote {
                role: Role::Executor,
                route: item.route.clone(),
                effort: Some(ReasoningEffort("high".into())),
                cost: TeamBudget {
                    tokens: 1,
                    spend_pico_usd: 0,
                    attempts: 1,
                    time_ms: 1,
                },
            })
            .collect();
        let record = TeamRunRecord {
            plan: self.allocated.plan.team().clone(),
            max_members: self.gold.mandate.max_members,
            max_depth: self.gold.mandate.max_depth,
            ceiling: self.gold.mandate.contract.clone(),
            units: self
                .allocated
                .plan
                .units()
                .iter()
                .map(|unit| TeamRunUnit {
                    id: unit.work.id,
                    objective: unit.work.objective.clone(),
                    owner: unit.owner,
                })
                .collect(),
            quotes,
        };
        let key = IdempotencyKey::generate();
        let first = store.record_team_run(&record, key, NOW).unwrap();
        assert!(matches!(first, TeamRunReceipt::Recorded(_)));
        assert!(matches!(
            store
                .record_team_run(&record, IdempotencyKey::generate(), NOW)
                .unwrap(),
            TeamRunReceipt::Replayed(_)
        ));
        record
    }
}

fn queue_for(running: &Running, unit: WorkUnitId) -> (AgentId, ModelRoute) {
    running
        .allocated
        .queues
        .iter()
        .find_map(|(engineer, queue)| {
            queue
                .work
                .iter()
                .find(|item| item.unit == unit)
                .map(|item| {
                    assert_eq!(
                        item.effort.as_ref().map(|effort| effort.0.as_str()),
                        Some("high")
                    );
                    (*engineer, item.route.clone())
                })
        })
        .unwrap()
}

fn issue(
    running: &Running,
    store: &mut Store,
    unit: WorkUnitId,
    engineer: AgentId,
    attempt: AttemptId,
    replaces: Option<AttemptId>,
    window: (UtcTimestamp, UtcTimestamp),
) -> TeamWorker {
    let (now, expires_at) = window;
    let event = match order_team_queue(
        store,
        TeamQueueOrder {
            allocation: &running.allocated,
            mandate: &running.gold.mandate,
            manager: running.gold.mandate.lead,
            engineer,
            work: unit,
            verified: &BTreeSet::new(),
            attempt,
            replaces,
            key: IdempotencyKey::generate(),
            now,
            expires_at,
        },
    )
    .unwrap()
    {
        TeamMessageReceipt::Recorded(event) => event,
        TeamMessageReceipt::Replayed(_) => panic!("expected a new assignment"),
    };
    let EventPayload::TeamTaskMessage(message) = event.payload else {
        panic!("expected a team message");
    };
    assert_eq!(
        message
            .assignment
            .effort
            .as_ref()
            .map(|effort| effort.0.as_str()),
        Some("high")
    );
    message.assignment.worker
}

fn evidence(store: &mut Store) -> ArtifactRef {
    store
        .put_artifact(
            &b"widget contract check passed"[..],
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "fixture".into(),
                observed_at: at(22),
            },
        )
        .unwrap()
}

#[test]
fn restart_reconstructs_the_organization_and_skips_completed_or_live_work() {
    let running = Running::new();
    let mut store = running.open();
    let recorded = running.record(&mut store);
    let units: Vec<_> = running
        .allocated
        .plan
        .units()
        .iter()
        .map(|unit| unit.work.id)
        .collect();
    let (started_engineer, _) = queue_for(&running, units[0]);
    let (finished_engineer, _) = queue_for(&running, units[1]);
    let (failed_engineer, failed_route) = queue_for(&running, units[2]);
    let started_attempt = AttemptId::generate();
    let finished_attempt = AttemptId::generate();
    let failed_attempt = AttemptId::generate();
    let started = issue(
        &running,
        &mut store,
        units[0],
        started_engineer,
        started_attempt,
        None,
        (NOW, at(1_000)),
    );
    let finished = issue(
        &running,
        &mut store,
        units[1],
        finished_engineer,
        finished_attempt,
        None,
        (NOW, at(1_000)),
    );
    let failed_unit = running
        .allocated
        .plan
        .units()
        .iter()
        .find(|unit| unit.work.id == units[2])
        .unwrap();
    let hierarchy = running
        .allocated
        .plan
        .team()
        .validate(&running.gold.mandate)
        .unwrap();
    let failed_event = match store
        .order_team_assignment(
            &hierarchy,
            TeamAssignmentOrder {
                work: &failed_unit.work,
                manager: running.gold.mandate.lead,
                engineer: failed_engineer,
                route: &failed_route,
                attempt: failed_attempt,
                effort: None,
                replaces: None,
                key: IdempotencyKey::generate(),
                now: NOW,
                expires_at: at(1_000),
            },
        )
        .unwrap()
    {
        TeamMessageReceipt::Recorded(event) => event,
        TeamMessageReceipt::Replayed(_) => panic!("expected a new assignment"),
    };
    let EventPayload::TeamTaskMessage(message) = &failed_event.payload else {
        panic!("expected a team message");
    };
    let failed = message.assignment.worker;
    assert!(message.assignment.effort.is_none());

    store
        .record_team_update(
            started,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    store
        .record_team_update(
            started,
            IdempotencyKey::generate(),
            at(12),
            TeamWorkerUpdate::Started,
        )
        .unwrap();
    store
        .record_team_update(
            finished,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    store
        .record_team_update(
            finished,
            IdempotencyKey::generate(),
            at(12),
            TeamWorkerUpdate::Started,
        )
        .unwrap();
    let proof = evidence(&mut store);
    store
        .record_team_update(
            finished,
            IdempotencyKey::generate(),
            at(13),
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Succeeded,
                evidence: vec![proof.clone()],
            },
        )
        .unwrap();
    store
        .record_team_update(
            failed,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Failed,
                evidence: vec![],
            },
        )
        .unwrap();
    drop(store);

    let store = running.open();
    let view = store
        .recover_team_run(running.gold.root.id, running.gold.mandate.node_id, at(20))
        .unwrap();
    let again = store
        .recover_team_run(running.gold.root.id, running.gold.mandate.node_id, at(20))
        .unwrap();
    assert_eq!(view, again);
    assert_eq!(view.lead, running.gold.mandate.lead);
    assert_eq!(view.members.len(), recorded.plan.members.len());
    for member in &view.members {
        let planned = recorded
            .plan
            .members
            .iter()
            .find(|planned| planned.agent_id == member.agent)
            .unwrap();
        assert_eq!(member.manager, planned.manager);
        assert_eq!(member.role, planned.role);
    }
    let task = |id: WorkUnitId| view.tasks.iter().find(|task| task.task == id).unwrap();
    let started_task = task(units[0]);
    let finished_task = task(units[1]);
    let failed_task = task(units[2]);
    assert_eq!(started_task.status, TeamTaskStatus::Started);
    assert_eq!(started_task.resume, TeamResumeAction::Hold);
    assert_eq!(started_task.parent, Some(view.lead));
    assert_eq!(started_task.employee, started_engineer);
    assert_eq!(
        started_task.effort.as_ref().map(|effort| effort.0.as_str()),
        Some("high")
    );
    assert_eq!(finished_task.status, TeamTaskStatus::Succeeded);
    assert_eq!(finished_task.resume, TeamResumeAction::Hold);
    assert_eq!(finished_task.evidence.len(), 1);
    assert_eq!(finished_task.evidence[0].artifacts, vec![proof]);
    assert!(!finished_task.evidence[0].late);
    assert_eq!(failed_task.status, TeamTaskStatus::FailedBeforeStart);
    assert_eq!(
        failed_task.resume,
        TeamResumeAction::Reassign(TeamReassignmentReason::FailedBeforeStart)
    );
    assert_eq!(
        failed_task.effort.as_ref().map(|effort| effort.0.as_str()),
        Some("high")
    );
    assert_eq!(
        store
            .current_team_assignment(units[1])
            .unwrap()
            .unwrap()
            .assignment
            .worker
            .attempt,
        finished_attempt
    );

    let mut store = store;
    let refuse = |store: &mut Store, unit, engineer, replaces| {
        let error = order_team_queue(
            store,
            TeamQueueOrder {
                allocation: &running.allocated,
                mandate: &running.gold.mandate,
                manager: running.gold.mandate.lead,
                engineer,
                work: unit,
                verified: &BTreeSet::new(),
                attempt: AttemptId::generate(),
                replaces: Some(replaces),
                key: IdempotencyKey::generate(),
                now: at(20),
                expires_at: at(2_000),
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                TeamQueueError::Store(StoreError::UnsafeTeamReassignment)
            ),
            "{error:?}"
        );
    };
    refuse(&mut store, units[0], started_engineer, started_attempt);
    refuse(&mut store, units[1], finished_engineer, finished_attempt);
    issue(
        &running,
        &mut store,
        units[2],
        failed_engineer,
        AttemptId::generate(),
        Some(failed_attempt),
        (at(20), at(2_000)),
    );
    assert_ne!(
        store
            .current_team_assignment(units[2])
            .unwrap()
            .unwrap()
            .assignment
            .worker
            .attempt,
        failed_attempt
    );
    assert_eq!(
        store
            .current_team_assignment(units[1])
            .unwrap()
            .unwrap()
            .assignment
            .worker
            .attempt,
        finished_attempt
    );
}

#[test]
fn lost_lease_reassigns_after_restart_and_keeps_the_late_result_attributed() {
    let running = Running::new();
    let mut store = running.open();
    running.record(&mut store);
    let unit = running.allocated.plan.units()[0].work.id;
    let (engineer, _) = queue_for(&running, unit);
    let attempt = AttemptId::generate();
    let worker = issue(
        &running,
        &mut store,
        unit,
        engineer,
        attempt,
        None,
        (NOW, at(12)),
    );
    store
        .record_team_update(
            worker,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    drop(store);

    let mut store = running.open();
    let view = store
        .recover_team_run(running.gold.root.id, running.gold.mandate.node_id, at(20))
        .unwrap();
    let task = view.tasks.iter().find(|task| task.task == unit).unwrap();
    assert_eq!(task.status, TeamTaskStatus::Acknowledged);
    assert_eq!(
        task.resume,
        TeamResumeAction::Reassign(TeamReassignmentReason::LeaseLost)
    );
    let replacement = AttemptId::generate();
    issue(
        &running,
        &mut store,
        unit,
        engineer,
        replacement,
        Some(attempt),
        (at(20), at(2_000)),
    );
    let proof = evidence(&mut store);
    store
        .record_team_update(
            worker,
            IdempotencyKey::generate(),
            at(21),
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Succeeded,
                evidence: vec![proof.clone()],
            },
        )
        .unwrap();
    drop(store);

    let store = running.open();
    let view = store
        .recover_team_run(running.gold.root.id, running.gold.mandate.node_id, at(22))
        .unwrap();
    let task = view.tasks.iter().find(|task| task.task == unit).unwrap();
    assert_eq!(task.status, TeamTaskStatus::Assigned);
    assert_eq!(
        store
            .current_team_assignment(unit)
            .unwrap()
            .unwrap()
            .assignment
            .worker
            .attempt,
        replacement
    );
    let late = task
        .evidence
        .iter()
        .find(|item| item.late)
        .expect("late result");
    assert_eq!(late.attempt, attempt);
    assert_eq!(late.artifacts, vec![proof]);
    assert!(
        task.evidence
            .iter()
            .filter(|item| item.late)
            .all(|item| item.attempt == attempt)
    );
}
