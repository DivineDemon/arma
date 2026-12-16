use super::*;

use arma_engine::{
    recovery::unborn_workspace,
    team_dispatch::{TeamQueueError, TeamQueueOrder, order_team_queue},
};
use arma_store::{FlightGate, FlightKind, FlightOpen, Store, StoreError, TeamMessageReceipt};

struct Dispatch {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    gold: Gold,
    allocations: [TeamAllocation; 2],
    work: WorkUnitId,
}

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

impl Dispatch {
    fn new() -> Self {
        let mut gold = Gold::new();
        broad_scope(&mut gold);
        let plan = gold.accept(gold.draft.clone()).unwrap();
        let work = plan.units()[0].work.id;
        let demands = demands(&plan);
        let allocations = [0, 1].map(|index| {
            allocate(
                &gold,
                &plan,
                &demands,
                &[worker(&gold, index)],
                gold.mandate.contract.budget,
            )
            .unwrap()
        });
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
        Self {
            _temp: temp,
            dirs,
            gold,
            allocations,
            work,
        }
    }

    fn open(&self) -> Store {
        self.dirs.open_project(self.gold.root.project_id).unwrap()
    }

    fn issue(
        &self,
        store: &mut Store,
        replacement: Option<AttemptId>,
        attempt: AttemptId,
        key: IdempotencyKey,
        now: UtcTimestamp,
    ) -> Result<TeamMessageReceipt, TeamQueueError> {
        let owner = usize::from(replacement.is_some());
        order_team_queue(
            store,
            TeamQueueOrder {
                allocation: &self.allocations[owner],
                mandate: &self.gold.mandate,
                manager: self.gold.mandate.lead,
                engineer: self.gold.owners[owner],
                work: self.work,
                verified: &BTreeSet::new(),
                attempt,
                replaces: replacement,
                key,
                now,
                expires_at: at(if replacement.is_some() {
                    now.unix_millis() + 20
                } else {
                    20
                }),
            },
        )
    }
}

fn recorded(receipt: TeamMessageReceipt) -> RunEvent {
    let TeamMessageReceipt::Recorded(event) = receipt else {
        panic!("expected a new event")
    };
    event
}

fn message(event: &RunEvent) -> &TeamTaskMessage {
    let EventPayload::TeamTaskMessage(message) = &event.payload else {
        panic!("expected a team message")
    };
    message
}

fn result_evidence(store: &mut Store) -> ArtifactRef {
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
fn expired_pending_assignments_recover_after_reopen_and_keep_late_results_attributed() {
    let fixture = Dispatch::new();
    let mut store = fixture.open();
    let first_attempt = AttemptId::generate();
    let issue_key = IdempotencyKey::generate();
    let initial = recorded(
        fixture
            .issue(&mut store, None, first_attempt, issue_key, NOW)
            .unwrap(),
    );
    let first = message(&initial).assignment.worker;
    assert_eq!(
        fixture
            .issue(&mut store, None, first_attempt, issue_key, NOW)
            .unwrap(),
        TeamMessageReceipt::Replayed(initial.clone())
    );

    let ack_key = IdempotencyKey::generate();
    let ack = recorded(
        store
            .record_team_update(first, ack_key, at(11), TeamWorkerUpdate::Acknowledged)
            .unwrap(),
    );
    store
        .record_team_update(
            first,
            IdempotencyKey::generate(),
            at(12),
            TeamWorkerUpdate::Escalation {
                reason: "Waiting for workspace access".into(),
                evidence: vec![],
            },
        )
        .unwrap();
    assert!(
        store
            .release_unowned_leases(fixture.gold.root.id)
            .unwrap()
            .is_empty()
    );
    assert!(!store.release_orphan_lease(first_attempt).unwrap());
    let next_attempt = AttemptId::generate();
    let next_key = IdempotencyKey::generate();
    assert!(matches!(
        fixture.issue(
            &mut store,
            Some(first_attempt),
            next_attempt,
            next_key,
            at(19)
        ),
        Err(TeamQueueError::Store(StoreError::UnsafeTeamReassignment))
    ));

    drop(store);
    let mut store = fixture.open();
    assert_eq!(
        store
            .current_team_assignment(fixture.work)
            .unwrap()
            .unwrap()
            .phase,
        TeamAttemptPhase::Acknowledged
    );
    let replaced = recorded(
        fixture
            .issue(
                &mut store,
                Some(first_attempt),
                next_attempt,
                next_key,
                at(20),
            )
            .unwrap(),
    );
    let second = message(&replaced).assignment.worker;
    assert_eq!(
        message(&replaced).message,
        TeamMessageKind::Reassigned {
            expires_at: at(40),
            replaces: first_attempt,
            reason: TeamReassignmentReason::LeaseLost,
        }
    );
    assert_eq!(replaced.correlation_id, initial.correlation_id);
    assert_ne!(first.agent, second.agent);
    assert_ne!(first.lease, second.lease);
    assert!(
        store
            .acquire_attempt_lease(first_attempt, "stale", at(21), at(30))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .record_team_update(first, ack_key, at(21), TeamWorkerUpdate::Acknowledged)
            .unwrap(),
        TeamMessageReceipt::Replayed(ack)
    );
    assert!(matches!(
        store.record_team_update(
            first,
            IdempotencyKey::generate(),
            at(21),
            TeamWorkerUpdate::Started
        ),
        Err(StoreError::TeamConflict)
    ));
    assert!(matches!(
        fixture.issue(
            &mut store,
            Some(first_attempt),
            AttemptId::generate(),
            IdempotencyKey::generate(),
            at(22)
        ),
        Err(TeamQueueError::Store(StoreError::TeamConflict))
    ));

    let evidence = result_evidence(&mut store);
    let late = recorded(
        store
            .record_team_update(
                first,
                IdempotencyKey::generate(),
                at(22),
                TeamWorkerUpdate::Result {
                    outcome: TeamResult::Succeeded,
                    evidence: vec![evidence.clone()],
                },
            )
            .unwrap(),
    );
    assert_eq!(message(&late).assignment.worker, first);
    assert!(matches!(
        message(&late).message,
        TeamMessageKind::Worker { late: true, .. }
    ));
    assert_eq!(
        store
            .current_team_assignment(fixture.work)
            .unwrap()
            .unwrap()
            .phase,
        TeamAttemptPhase::Assigned
    );

    store
        .record_team_update(
            second,
            IdempotencyKey::generate(),
            at(23),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    store
        .record_team_update(
            second,
            IdempotencyKey::generate(),
            at(24),
            TeamWorkerUpdate::Started,
        )
        .unwrap();
    store
        .record_team_update(
            second,
            IdempotencyKey::generate(),
            at(25),
            TeamWorkerUpdate::Progress {
                summary: "Storage tests ran".into(),
                evidence: vec![evidence.clone()],
            },
        )
        .unwrap();
    let result = recorded(
        store
            .record_team_update(
                second,
                IdempotencyKey::generate(),
                at(26),
                TeamWorkerUpdate::Result {
                    outcome: TeamResult::Succeeded,
                    evidence: vec![evidence.clone()],
                },
            )
            .unwrap(),
    );
    assert_eq!(message(&result).assignment.worker, second);
    assert!(matches!(
        message(&result).message,
        TeamMessageKind::Worker { late: false, .. }
    ));

    drop(store);
    let store = fixture.open();
    let current = store
        .current_team_assignment(fixture.work)
        .unwrap()
        .unwrap();
    assert_eq!(
        current.phase,
        TeamAttemptPhase::Finished(TeamResult::Succeeded)
    );
    assert_eq!(current.assignment.worker, second);
    let timeline = store.events_by_correlation(initial.correlation_id).unwrap();
    assert!(
        timeline.contains(&initial)
            && timeline.contains(&replaced)
            && timeline.contains(&late)
            && timeline.contains(&result)
    );
    assert!(
        timeline
            .windows(2)
            .all(|pair| pair[0].sequence < pair[1].sequence)
    );
    assert_eq!(
        store.read_artifact(&evidence).unwrap(),
        b"widget contract check passed"
    );
}

#[test]
fn failure_before_work_is_reassignable_but_an_expired_started_attempt_is_fenced() {
    let fixture = Dispatch::new();
    let mut store = fixture.open();
    let attempt = AttemptId::generate();
    let initial = recorded(
        fixture
            .issue(&mut store, None, attempt, IdempotencyKey::generate(), NOW)
            .unwrap(),
    );
    let first = message(&initial).assignment.worker;
    store
        .record_team_update(
            first,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Failed,
                evidence: vec![],
            },
        )
        .unwrap();
    let replaced = recorded(
        fixture
            .issue(
                &mut store,
                Some(attempt),
                AttemptId::generate(),
                IdempotencyKey::generate(),
                at(12),
            )
            .unwrap(),
    );
    assert!(matches!(
        message(&replaced).message,
        TeamMessageKind::Reassigned {
            reason: TeamReassignmentReason::FailedBeforeStart,
            ..
        }
    ));
    let second = message(&replaced).assignment.worker;
    let mut flight = FlightOpen {
        root_task_id: fixture.gold.root.id,
        node_id: fixture.gold.mandate.node_id,
        attempt_id: second.attempt,
        lease_id: second.lease,
        kind: FlightKind::Tool,
        idempotency_key: "record-widget".into(),
        subject: "crates/store/widget.txt".into(),
        before: unborn_workspace(),
        now: at(15),
    };
    assert!(matches!(
        store.admit_flight(&flight),
        Err(StoreError::TeamConflict)
    ));

    store
        .record_team_update(
            second,
            IdempotencyKey::generate(),
            at(13),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    let key = IdempotencyKey::generate();
    let started = recorded(
        store
            .record_team_update(second, key, at(14), TeamWorkerUpdate::Started)
            .unwrap(),
    );
    assert_eq!(
        store
            .record_team_update(second, key, at(15), TeamWorkerUpdate::Started)
            .unwrap(),
        TeamMessageReceipt::Replayed(started)
    );
    assert!(matches!(
        store.record_team_update(
            second,
            IdempotencyKey::generate(),
            at(15),
            TeamWorkerUpdate::Started
        ),
        Err(StoreError::TeamConflict)
    ));
    assert_eq!(store.admit_flight(&flight).unwrap(), FlightGate::Proceed);

    drop(store);
    let mut store = fixture.open();
    assert!(matches!(
        fixture.issue(
            &mut store,
            Some(second.attempt),
            AttemptId::generate(),
            IdempotencyKey::generate(),
            at(40)
        ),
        Err(TeamQueueError::Store(StoreError::UnsafeTeamReassignment))
    ));
    flight.idempotency_key = "second-write".into();
    flight.now = at(41);
    assert!(matches!(
        store.admit_flight(&flight),
        Err(StoreError::TeamConflict)
    ));
    assert_eq!(
        store
            .current_team_assignment(fixture.work)
            .unwrap()
            .unwrap()
            .phase,
        TeamAttemptPhase::Started
    );
}

#[test]
fn only_the_original_assignment_holder_can_update_or_replay_a_message() {
    let fixture = Dispatch::new();
    let mut store = fixture.open();
    let event = recorded(
        fixture
            .issue(
                &mut store,
                None,
                AttemptId::generate(),
                IdempotencyKey::generate(),
                NOW,
            )
            .unwrap(),
    );
    let worker = message(&event).assignment.worker;
    let key = IdempotencyKey::generate();
    store
        .record_team_update(worker, key, at(12), TeamWorkerUpdate::Acknowledged)
        .unwrap();
    for forged in [
        TeamWorker {
            agent: AgentId::generate(),
            ..worker
        },
        TeamWorker {
            lease: LeaseId::generate(),
            ..worker
        },
    ] {
        assert!(matches!(
            store.record_team_update(forged, key, at(13), TeamWorkerUpdate::Acknowledged),
            Err(StoreError::TeamConflict)
        ));
    }
    assert!(matches!(
        store.record_team_update(worker, key, at(13), TeamWorkerUpdate::Started),
        Err(StoreError::TeamConflict)
    ));
    let mut generic = event.clone();
    generic.id = EventId::generate();
    generic.idempotency_key = IdempotencyKey::generate();
    assert!(matches!(
        store.append_event(&generic),
        Err(StoreError::TeamConflict)
    ));
}

#[test]
fn lead_status_replays_scoped_evidence_and_delivers_bounded_deltas() {
    use arma_engine::team_status::{
        TeamStatusError, TeamStatusRequest, TeamStatusSnapshot, TeamStatusUpdate,
    };

    let fixture = Dispatch::new();
    let mut store = fixture.open();
    let plan = &fixture.allocations[0].plan;
    let mut large_gold = Gold::new();
    large_gold.root.clone_from(&fixture.gold.root);
    large_gold.mandate.clone_from(&fixture.gold.mandate);
    large_gold.roster.clone_from(&fixture.gold.roster);
    large_gold.acceptance.clone_from(&fixture.gold.acceptance);
    large_gold.draft.clone_from(&fixture.gold.draft);
    // Keep the original three interfaces and add independent work on the same roster.
    for index in 0..30 {
        let id = format!("check_{index}");
        let mut criterion = large_gold.acceptance.criteria[0].clone();
        criterion.id.clone_from(&id);
        large_gold.acceptance.criteria.push(criterion);
        let mut negative = large_gold.acceptance.negative_cases[0].clone();
        negative.id = format!("{id}_missing");
        negative.criterion_id.clone_from(&id);
        large_gold.acceptance.negative_cases.push(negative);
        large_gold.draft["units"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "key": id, "objective": "Validate a stored widget case",
                "owner": fixture.gold.owners[index % 3],
                "edit_scope": ["crates/store/src"], "criteria": [id], "dependencies": []
            }));
    }
    let large_plan = large_gold.accept(large_gold.draft.clone()).unwrap();
    let replay = |store: &Store, plan: &TeamWorkPlan, resolutions: &BTreeMap<_, _>| {
        TeamStatusSnapshot::replay(
            store,
            TeamStatusRequest {
                project: fixture.gold.root.project_id,
                lead: fixture.gold.mandate.lead,
                mandate: &fixture.gold.mandate,
                plan,
                verified: &BTreeSet::new(),
                resolutions,
            },
        )
    };
    let empty = BTreeMap::new();
    let before = replay(&store, &large_plan, &empty).unwrap();
    let first_attempt = AttemptId::generate();
    let first = recorded(
        fixture
            .issue(
                &mut store,
                None,
                first_attempt,
                IdempotencyKey::generate(),
                NOW,
            )
            .unwrap(),
    );
    let worker = message(&first).assignment.worker;
    let evidence = result_evidence(&mut store);
    let blocker = recorded(
        store
            .record_team_update(
                worker,
                IdempotencyKey::generate(),
                at(11),
                TeamWorkerUpdate::Escalation {
                    reason: "Conflicting storage interface".into(),
                    evidence: vec![evidence.clone()],
                },
            )
            .unwrap(),
    );
    let replacement = AttemptId::generate();
    let second = recorded(
        fixture
            .issue(
                &mut store,
                Some(first_attempt),
                replacement,
                IdempotencyKey::generate(),
                at(20),
            )
            .unwrap(),
    );
    let late = recorded(
        store
            .record_team_update(
                worker,
                IdempotencyKey::generate(),
                at(21),
                TeamWorkerUpdate::Result {
                    outcome: TeamResult::Succeeded,
                    evidence: vec![evidence.clone()],
                },
            )
            .unwrap(),
    );

    let current = message(&second).assignment.worker;
    for update in [TeamWorkerUpdate::Acknowledged, TeamWorkerUpdate::Started] {
        store
            .record_team_update(current, IdempotencyKey::generate(), at(22), update)
            .unwrap();
    }
    for _ in 0..1024 {
        store
            .record_team_update(
                current,
                IdempotencyKey::generate(),
                at(23),
                TeamWorkerUpdate::Progress {
                    summary: "Reading widget storage without any new findings".into(),
                    evidence: vec![],
                },
            )
            .unwrap();
    }
    let before_restart = replay(&store, &large_plan, &empty).unwrap();
    drop(store);
    let store = fixture.open();
    let after = replay(&store, &large_plan, &empty).unwrap();
    assert_eq!(before_restart, after);
    // UTF-8 byte-fallback tokenizer fixture with fixed envelope overhead.
    let key = TokenizerKey {
        model: ModelId("team-status-fixture".into()),
        revision: Some("byte-fallback".into()),
        algorithm: "arma-fixture".into(),
    };
    let mut registry = TokenizerRegistry::new();
    registry
        .register(TokenizerRegistration {
            key: key.clone(),
            adapter: TokenizerAdapterKind::Local {
                format: LocalTokenizerFormat::ArmaFixtureV1,
            },
        })
        .unwrap();
    registry
        .load_fixture_vocabulary(FixtureVocabulary {
            revision: "byte-fallback".into(),
            tokens: vec!["<never-in-serialized-fixture>".into()],
        })
        .unwrap();
    let count = |wire: &str| {
        registry
            .count_local(&key, wire)
            .map(|count| count.tokens + 16)
    };
    let (update, wire) = after.bounded_update(None, 16_000, count).unwrap();
    assert!(matches!(update, TeamStatusUpdate::Snapshot { .. }));
    let body: Value = serde_json::from_str(&wire).unwrap();
    let unit = &body["snapshot"]["units"][fixture.work.to_string()];
    assert_eq!(unit["owner"], json!(current.agent));
    assert_eq!(unit["attempt"], json!(replacement));
    assert_eq!(unit["phase"], "started");
    assert_eq!(unit["verified"], false);
    assert_eq!(
        unit["findings"][0]["reason"],
        "Conflicting storage interface"
    );
    assert_eq!(unit["findings"][0]["event"], json!(blocker.id));
    assert_eq!(unit["findings"][0]["agent"], json!(worker.agent));
    assert_eq!(unit["findings"][1]["attempt"], json!(first_attempt));
    assert_eq!(unit["findings"][1]["event"], json!(late.id));
    assert_eq!(unit["findings"][1]["agent"], json!(worker.agent));
    assert_ne!(unit["owner"], json!(worker.agent));
    assert_eq!(body["snapshot"]["units"].as_object().unwrap().len(), 33);
    assert!(
        body["snapshot"]["units"][plan.units()[1].work.id.to_string()]["waiting_for"]
            .as_array()
            .unwrap()
            .contains(&json!(fixture.work))
    );
    let transcript = serde_json::to_string(
        &store
            .replay_stream(EventStreamId::RootTask(fixture.gold.root.id))
            .unwrap(),
    )
    .unwrap();
    assert!(count(&wire).unwrap() * 10 < count(&transcript).unwrap());
    assert!(matches!(
        after.bounded_update(None, 64, count),
        Err(TeamStatusError::OverBudget { .. })
    ));
    assert!(matches!(
        after
            .bounded_update(Some(&replay(&store, plan, &empty).unwrap()), 16_000, count)
            .unwrap()
            .0,
        TeamStatusUpdate::Snapshot { .. }
    ));
    let (TeamStatusUpdate::Delta { delta }, _) =
        after.bounded_update(Some(&before), 1600, count).unwrap()
    else {
        panic!("expected a bounded delta");
    };
    assert!(matches!(
        delta.apply(&after),
        Err(TeamStatusError::WrongBase)
    ));
    assert_eq!(delta.apply(&before).unwrap(), after);
    let resolved = replay(
        &store,
        &large_plan,
        &BTreeMap::from([(blocker.id, evidence)]),
    )
    .unwrap();
    let (_, wire) = resolved.bounded_update(None, 16_000, count).unwrap();
    assert!(!wire.contains("Conflicting storage interface"));
    assert!(wire.contains(&late.id.to_string()));
}
