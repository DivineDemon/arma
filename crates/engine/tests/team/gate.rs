//! P16.11. One lead, dependent and independent work, a crash, and an interface change.
//!
//! Store and notes have no dependency on each other. API depends on store, and the
//! CLI depends on API. Store and API both edit `crates/shared/types.rs`.

use std::sync::{Arc, Barrier};
use std::thread;

use super::*;
use arma_engine::{
    team_budget::{admit_swarm, admit_team, open_shared_account},
    team_dispatch::{TeamQueueError, TeamQueueOrder, order_team_queue},
    team_handoff::{
        InterfaceAcceptance, InterfaceCriterion, InterfaceCursor, InterfaceDelivery,
        InterfaceDispatch, InterfaceDrift, InterfaceHandoffError, InterfaceLog,
        InterfacePublication, InterfaceReceipt, InterfaceTerms, deliver, receive,
    },
    team_integration::{
        BriefRequest, ConflictEvidence, ConflictKind, IntegratedTestRunner, IntegrationError,
        IntegrationRun, LeadClaim, MeasuredAcceptance, PrivateWorkerHistory, RequiredCheck,
        ScopedSource, SealedIntegrationBrief, StepKind, review_brief,
    },
    team_status::{TeamStatusError, TeamStatusRequest, TeamStatusSnapshot, TeamStatusUpdate},
};
use arma_intelligence::{InterfaceAgreement, TeamInterface};
use arma_store::{StateDirs, Store, StoreError, TeamMessageReceipt};

const ASSUMPTION: &str = "Equal widget ids are ordered by newest write";
const HISTORY: &str = "PRIVATE_HISTORY the notes worker asked for pagination";
const PEER: &str = "PEER_ANSWER keep insertion order";
const PRIOR: &str = "PRIOR_CONCLUSION the store contract is frozen";

struct StandIn {
    calls: Vec<String>,
}

impl IntegratedTestRunner for StandIn {
    fn run_check(&mut self, _revision: Sha256Digest, check: &RequiredCheck) -> bool {
        self.calls.push(check.test_method.clone());
        true
    }
}

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn unit<'a>(plan: &'a TeamWorkPlan, key: &str) -> &'a arma_intelligence::TeamWorkUnit {
    plan.units()
        .iter()
        .find(|unit| unit.key == key)
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn edge<'a>(plan: &'a TeamWorkPlan, key: &str) -> &'a TeamInterface {
    unit(plan, key).dependencies[0]
        .interface
        .as_ref()
        .unwrap_or_else(|| panic!("{key} has no interface"))
}

fn audit_plan() -> (Gold, TeamWorkPlan) {
    let mut gold = Gold::new();
    gold.roster.members[1].contract.edit_scope =
        BTreeSet::from(["crates/store".into(), "crates/shared".into()]);
    gold.roster.members[2].contract.edit_scope = BTreeSet::from([
        "crates/api".into(),
        "crates/cli".into(),
        "crates/shared".into(),
        "crates/notes".into(),
    ]);
    gold.roster.members[3].contract.edit_scope = BTreeSet::from(["crates/notes".into()]);
    let mut criterion = gold.acceptance.criteria[0].clone();
    criterion.id = "notes".into();
    criterion.outcome = "notes lists the widget id column and exits 0".into();
    criterion.test_method = "cargo test -p notes list_ids".into();
    gold.acceptance.criteria.push(criterion);
    let mut negative = gold.acceptance.negative_cases[0].clone();
    negative.id = "notes-missing".into();
    negative.criterion_id = "notes".into();
    gold.acceptance.negative_cases.push(negative);
    gold.draft["units"][0]["edit_scope"] = json!(["crates/store/src", "crates/shared/types.rs"]);
    gold.draft["units"][1]["edit_scope"] = json!(["crates/api/src", "crates/shared/types.rs"]);
    gold.draft["units"][2]["owner"] = json!(gold.owners[1]);
    gold.draft["units"][2]["edit_scope"] = json!(["crates/cli/src"]);
    gold.draft["units"].as_array_mut().unwrap().push(json!({
        "key": "notes",
        "objective": "Document widget ids without reading the store interface",
        "owner": gold.owners[2],
        "edit_scope": ["crates/notes"],
        "criteria": ["notes"],
        "dependencies": [],
    }));
    let plan = gold.accept(gold.draft.clone()).expect("audit plan");
    (gold, plan)
}

fn open_project(gold: &Gold) -> (tempfile::TempDir, StateDirs) {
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
    (temp, dirs)
}

struct IssuedAssignment {
    engineer: AgentId,
    work: WorkUnitId,
    replaces: Option<AttemptId>,
    attempt: AttemptId,
    now: UtcTimestamp,
    expires_at: UtcTimestamp,
}

fn issue(
    store: &mut Store,
    gold: &Gold,
    allocation: &TeamAllocation,
    assignment: IssuedAssignment,
) -> Result<TeamMessageReceipt, TeamQueueError> {
    order_team_queue(
        store,
        TeamQueueOrder {
            allocation,
            mandate: &gold.mandate,
            manager: gold.mandate.lead,
            engineer: assignment.engineer,
            work: assignment.work,
            verified: &BTreeSet::new(),
            attempt: assignment.attempt,
            replaces: assignment.replaces,
            key: IdempotencyKey::generate(),
            now: assignment.now,
            expires_at: assignment.expires_at,
        },
    )
}

fn recorded(receipt: TeamMessageReceipt) -> RunEvent {
    let TeamMessageReceipt::Recorded(event) = receipt else {
        panic!("expected a new team event")
    };
    event
}

fn message(event: &RunEvent) -> &TeamTaskMessage {
    let EventPayload::TeamTaskMessage(message) = &event.payload else {
        panic!("expected a team message")
    };
    message
}

fn artifact(label: &str) -> ArtifactRef {
    artifact_for_bytes(
        label.as_bytes(),
        format!("text/vnd.arma.iface-evidence;label={label}"),
        Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "interface handoff".into(),
            observed_at: NOW,
        },
    )
}

fn seal(
    plan: &TeamWorkPlan,
    interface: &TeamInterface,
    version: u64,
    base: Option<arma_engine::team_handoff::InterfaceVersion>,
    contract: &str,
    evidence: Vec<ArtifactRef>,
) -> arma_engine::team_handoff::SealedPublication {
    InterfacePublication {
        schema_version: SchemaVersion::V1,
        root_task_id: plan.team().root_task_id,
        version,
        base,
        terms: InterfaceTerms {
            dependency: interface.dependency,
            producer: interface.producer,
            consumer: interface.consumer,
            spec: arma_intelligence::InterfaceSpec {
                surface: interface.spec.surface.clone(),
                contract: contract.into(),
                verification: interface.spec.verification.clone(),
            },
            acceptance: InterfaceAcceptance {
                criteria: vec![InterfaceCriterion {
                    id: "store-list".into(),
                    outcome: "Widget ids round-trip in ascending order".into(),
                    test_method: interface.spec.verification.clone(),
                    evidence: "Linked check output matches the recorded digest".into(),
                }],
            },
        },
        evidence,
    }
    .seal()
    .expect("publication")
}

fn agreements<'a>(interface: &'a TeamInterface) -> Vec<InterfaceAgreement<'a>> {
    vec![
        InterfaceAgreement {
            agent: interface.producer,
            interface,
        },
        InterfaceAgreement {
            agent: interface.consumer,
            interface,
        },
    ]
}

fn measured(run: &IntegrationRun, source: EvidenceSource) -> Vec<MeasuredAcceptance> {
    run.steps()
        .iter()
        .flat_map(|step| {
            step.criteria.iter().map(|criterion| MeasuredAcceptance {
                unit: step.work_id,
                criterion_id: criterion.id.clone(),
                verdict: VerificationVerdict::Passed,
                evidence: artifact_for_bytes(
                    criterion.id.as_bytes(),
                    "text/plain",
                    Provenance {
                        source,
                        method: "team integration".into(),
                        observed_at: NOW,
                    },
                ),
            })
        })
        .collect()
}

fn claim(run: &IntegrationRun) -> LeadClaim {
    LeadClaim {
        lead: run.lead(),
        agent_succeeded: true,
    }
}

fn replay(store: &Store, gold: &Gold, plan: &TeamWorkPlan) -> TeamStatusSnapshot {
    TeamStatusSnapshot::replay(
        store,
        TeamStatusRequest {
            project: gold.root.project_id,
            lead: gold.mandate.lead,
            mandate: &gold.mandate,
            plan,
            verified: &BTreeSet::new(),
            resolutions: &BTreeMap::new(),
        },
    )
    .unwrap()
}

fn count_bytes(text: &str) -> Result<u64, TokenizerError> {
    Ok(text.len() as u64)
}

fn agents_in(snapshot: &TeamStatusSnapshot) -> BTreeSet<AgentId> {
    let body: Value = serde_json::to_value(snapshot).unwrap();
    let mut agents = vec![body["scope"]["lead"].clone()];
    for unit in body["units"].as_object().unwrap().values() {
        agents.push(unit["owner"].clone());
        for finding in unit["findings"].as_array().unwrap() {
            agents.push(finding["agent"].clone());
        }
    }
    agents
        .into_iter()
        .map(|value| serde_json::from_value(value).unwrap())
        .collect()
}

fn envelope(tokens: u64) -> TeamBudget {
    TeamBudget {
        tokens,
        spend_pico_usd: tokens,
        attempts: tokens,
        time_ms: 1_000,
    }
}

fn quote(role: Role, model: &str, cost: TeamBudget) -> RouteQuote {
    RouteQuote {
        role,
        route: ModelRoute {
            provider_id: ProviderId("upstream".into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(model.into()),
        },
        effort: Some(ReasoningEffort("low".into())),
        cost,
    }
}

struct Ledger {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    tokens: ScopedQuotaBucketKey,
    account: SharedAccountOpen,
}

impl Ledger {
    fn open(capacity: u64, recursion: u64) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let billing = BillingIdentity {
            account_id: BillingAccountId::generate(),
            provider_id: ProviderId("upstream".into()),
        };
        let mut registry = dirs.open_user().unwrap();
        let mut ledger = dirs.open_quota_ledger().unwrap();
        let mut keys = Vec::new();
        for (name, unit) in [
            ("tokens", EvidenceUnit::InputTokens),
            ("money", EvidenceUnit::PicoUsd),
        ] {
            let bucket = ScopedQuotaBucketKey {
                scope: QuotaScope::SharedPool {
                    billing: billing.clone(),
                },
                bucket: name.into(),
            };
            registry
                .register_quota_bucket(&QuotaBucket {
                    key: bucket.clone(),
                    unit: unit.clone(),
                    reset: None,
                })
                .unwrap();
            ledger
                .set_capacity(
                    &bucket,
                    &Quantity {
                        amount: capacity,
                        unit,
                    },
                    UtcTimestamp::from_unix_millis(i64::MAX),
                )
                .unwrap();
            keys.push(bucket);
        }
        let account = SharedAccountOpen {
            id: ReservationId::generate(),
            budget: envelope(capacity),
            recursion_cap: recursion,
            limits: SubteamLimits {
                max_members: 8,
                max_depth: 4,
            },
            tokens: keys[0].clone(),
            spend: keys[1].clone(),
            admission: QuotaAdmissionClass::Ordinary,
        };
        open_shared_account(&mut ledger, &account, NOW).unwrap();
        Self {
            _temp: temp,
            dirs,
            tokens: keys[0].clone(),
            account,
        }
    }
}

fn nested_error(error: StoreError) -> NestedBudgetError {
    match error {
        StoreError::NestedBudget(error) => error,
        other => panic!("expected a nested budget error, got {other}"),
    }
}

#[test]
fn hierarchical_orchestration_audit() {
    let (gold, plan) = audit_plan();
    let store_unit = unit(&plan, "store");
    let api = unit(&plan, "api");
    let cli = unit(&plan, "cli");
    let notes = unit(&plan, "notes");
    let [store_owner, api_owner, notes_owner] = gold.owners;
    assert_eq!(store_unit.owner, store_owner);
    assert_eq!(api.owner, api_owner);
    assert_eq!(cli.owner, api_owner);
    assert_eq!(notes.owner, notes_owner);
    assert!(store_unit.dependencies.is_empty());
    assert!(notes.dependencies.is_empty());
    assert_eq!(api.dependencies[0].task.prerequisite_id, store_unit.work.id);
    assert_eq!(cli.dependencies[0].task.prerequisite_id, api.work.id);
    assert_ne!(store_owner, api_owner);
    assert_ne!(notes_owner, store_owner);
    assert_ne!(notes_owner, api_owner);

    let hierarchy = gold.roster.validate(&gold.mandate).unwrap();
    assert_eq!(
        hierarchy.retained_budget(gold.mandate.lead).unwrap().tokens,
        15_000
    );
    let mut expanded = gold.roster.clone();
    expanded.members[3]
        .contract
        .edit_scope
        .insert("vendor/secret".into());
    assert!(matches!(
        expanded.validate(&gold.mandate),
        Err(TeamPlanError::ScopeExpansion { path, .. }) if path == "vendor/secret"
    ));
    let mut blown = gold.roster.clone();
    blown.members[1].contract.budget.tokens = gold.mandate.contract.budget.tokens + 1;
    assert!(matches!(
        blown.validate(&gold.mandate),
        Err(TeamPlanError::OverBudget {
            dimension: BudgetDimension::Tokens,
            ..
        })
    ));

    let demands = demands(&plan);
    let employees = [worker(&gold, 0), worker(&gold, 1), worker(&gold, 2)];
    let seated = allocate(
        &gold,
        &plan,
        &demands,
        &employees,
        gold.mandate.contract.budget,
    )
    .unwrap();
    let backup = allocate(
        &gold,
        &plan,
        &demands,
        &[worker(&gold, 1)],
        gold.mandate.contract.budget,
    )
    .unwrap();
    assert_eq!(seated.queues[&store_owner].work[0].unit, store_unit.work.id);
    assert_eq!(seated.queues[&notes_owner].work[0].unit, notes.work.id);
    assert_eq!(backup.queues[&api_owner].work[0].unit, notes.work.id);
    assert_eq!(
        backup.deferred.get(&store_unit.work.id),
        Some(&TeamDeferral::NoEligibleEngineer)
    );
    assert_eq!(unit(&backup.plan, "notes").owner, api_owner);
    assert_eq!(unit(&backup.plan, "store").owner, store_owner);

    let (_temp, dirs) = open_project(&gold);
    let mut store = dirs.open_project(gold.root.project_id).unwrap();
    let store_attempt = AttemptId::generate();
    let store_event = recorded(
        issue(
            &mut store,
            &gold,
            &seated,
            IssuedAssignment {
                engineer: store_owner,
                work: store_unit.work.id,
                replaces: None,
                attempt: store_attempt,
                now: NOW,
                expires_at: at(10_000),
            },
        )
        .unwrap(),
    );
    let store_worker = message(&store_event).assignment.worker;
    assert!(matches!(
        message(&store_event).message,
        TeamMessageKind::Assigned { expires_at } if expires_at > at(20)
    ));
    let notes_attempt = AttemptId::generate();
    let notes_event = recorded(
        issue(
            &mut store,
            &gold,
            &seated,
            IssuedAssignment {
                engineer: notes_owner,
                work: notes.work.id,
                replaces: None,
                attempt: notes_attempt,
                now: NOW,
                expires_at: at(30),
            },
        )
        .unwrap(),
    );
    let notes_worker = message(&notes_event).assignment.worker;
    assert_eq!(notes_worker.agent, notes_owner);
    store
        .record_team_update(
            store_worker,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    store
        .record_team_update(
            notes_worker,
            IdempotencyKey::generate(),
            at(11),
            TeamWorkerUpdate::Acknowledged,
        )
        .unwrap();
    store
        .record_team_update(
            store_worker,
            IdempotencyKey::generate(),
            at(12),
            TeamWorkerUpdate::Started,
        )
        .unwrap();
    assert!(matches!(
        issue(
            &mut store,
            &gold,
            &seated,
            IssuedAssignment {
                engineer: store_owner,
                work: store_unit.work.id,
                replaces: Some(store_attempt),
                attempt: AttemptId::generate(),
                now: at(20),
                expires_at: at(10_000),
            },
        ),
        Err(TeamQueueError::Store(StoreError::UnsafeTeamReassignment))
    ));
    assert_eq!(
        store
            .current_team_assignment(store_unit.work.id)
            .unwrap()
            .unwrap()
            .phase,
        TeamAttemptPhase::Started
    );

    let replacement_attempt = AttemptId::generate();
    let replaced = recorded(
        issue(
            &mut store,
            &gold,
            &backup,
            IssuedAssignment {
                engineer: api_owner,
                work: notes.work.id,
                replaces: Some(notes_attempt),
                attempt: replacement_attempt,
                now: at(30),
                expires_at: at(50),
            },
        )
        .unwrap(),
    );
    assert_eq!(
        message(&replaced).message,
        TeamMessageKind::Reassigned {
            expires_at: at(50),
            replaces: notes_attempt,
            reason: TeamReassignmentReason::LeaseLost,
        }
    );
    let replacement = message(&replaced).assignment.worker;
    assert_eq!(replacement.agent, api_owner);
    assert_ne!(replacement.attempt, notes_attempt);
    assert_eq!(replaced.correlation_id, notes_event.correlation_id);
    let before = replay(&store, &gold, &plan);
    let evidence = store
        .put_artifact(
            &b"notes drafted before the lease expired"[..],
            "text/plain",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "fixture".into(),
                observed_at: at(31),
            },
        )
        .unwrap();
    let late = recorded(
        store
            .record_team_update(
                notes_worker,
                IdempotencyKey::generate(),
                at(31),
                TeamWorkerUpdate::Result {
                    outcome: TeamResult::Succeeded,
                    evidence: vec![evidence],
                },
            )
            .unwrap(),
    );
    assert_eq!(message(&late).assignment.worker.agent, notes_owner);
    assert_eq!(message(&late).assignment.worker.attempt, notes_attempt);
    let notes_status = store
        .current_team_assignment(notes.work.id)
        .unwrap()
        .unwrap();
    assert_eq!(notes_status.phase, TeamAttemptPhase::Assigned);
    assert_eq!(notes_status.assignment.worker.attempt, replacement_attempt);
    let after = replay(&store, &gold, &plan);

    let store_edge = edge(&plan, "api");
    let agreed = seal(
        &plan,
        store_edge,
        1,
        None,
        &store_edge.spec.contract,
        vec![artifact("v1")],
    );
    let revised = seal(
        &plan,
        store_edge,
        2,
        Some(agreed.id()),
        &store_edge.spec.contract,
        vec![artifact("v1"), artifact("v2")],
    );
    let published = InterfaceLog::chain(vec![agreed, revised]).unwrap();
    let cursors = [
        InterfaceCursor {
            agent: store_edge.producer,
            held: None,
        },
        InterfaceCursor {
            agent: store_edge.consumer,
            held: Some(published.get(1).unwrap().id()),
        },
        InterfaceCursor {
            agent: notes_owner,
            held: None,
        },
        InterfaceCursor {
            agent: store_edge.consumer,
            held: Some(published.get(1).unwrap().id()),
        },
    ];
    let InterfaceDispatch::Deliver(deliveries) = deliver(&plan, &published, &cursors).unwrap()
    else {
        panic!("a matching revision is a delta, not a replan");
    };
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].recipient(), api_owner);
    assert!(matches!(deliveries[0], InterfaceDelivery::Delta { .. }));
    let wire = serde_json::to_string(&deliveries[0]).unwrap();
    assert!(wire.contains("label=v2"));
    assert!(!wire.contains("label=v1"));
    assert!(!wire.contains("Document widget ids"));
    assert_eq!(
        receive(
            &plan,
            &published,
            api_owner,
            Some(published.get(1).unwrap()),
            &deliveries[0],
        )
        .unwrap(),
        InterfaceReceipt::Accepted {
            version: published.head().id(),
        }
    );
    assert!(matches!(
        receive(&plan, &published, notes_owner, None, &deliveries[0],),
        Err(InterfaceHandoffError::Unauthorized)
    ));
    let drifted = seal(
        &plan,
        store_edge,
        2,
        Some(published.get(1).unwrap().id()),
        "Return widgets newest-first",
        vec![artifact("v1"), artifact("drift")],
    );
    let drift_log = InterfaceLog::chain(vec![published.get(1).unwrap().clone(), drifted]).unwrap();
    let InterfaceDispatch::Replan { drift, impacted } =
        deliver(&plan, &drift_log, &cursors).unwrap()
    else {
        panic!("a changed contract replans dependents and sends no packet");
    };
    assert_eq!(drift, InterfaceDrift::Spec);
    assert_eq!(
        impacted.into_iter().collect::<BTreeSet<_>>(),
        BTreeSet::from([api.work.id, cli.work.id])
    );
    let verified_work = BTreeSet::from([store_unit.work.id, api.work.id, cli.work.id]);
    assert!(matches!(
        plan.check_integration(api.work.id, &verified_work, &[]),
        Err(TeamIntegrationError::MissingAgreement { .. })
    ));
    let producer_only = agreements(store_edge)
        .into_iter()
        .take(1)
        .collect::<Vec<_>>();
    assert!(matches!(
        plan.check_integration(api.work.id, &verified_work, &producer_only),
        Err(TeamIntegrationError::MissingAgreement { agent, .. }) if agent == api_owner
    ));
    assert!(matches!(
        plan.check_integration(
            api.work.id,
            &BTreeSet::from([api.work.id]),
            &agreements(store_edge),
        ),
        Err(TeamIntegrationError::Unverified(id)) if id == store_unit.work.id
    ));

    let mut run = IntegrationRun::begin(&plan, &gold.root.objective, NOW).unwrap();
    assert_eq!(
        run.steps()
            .iter()
            .map(|step| step.key.as_str())
            .collect::<Vec<_>>(),
        ["notes", "store", "api", "conflict:edit:api--store", "cli",]
    );
    let conflict = run
        .steps()
        .iter()
        .find(|step| step.kind == StepKind::ConflictResolution)
        .unwrap()
        .conflict
        .clone()
        .unwrap();
    let expected = ConflictEvidence {
        kind: ConflictKind::EditScope,
        surfaces: vec!["crates/shared/types.rs".into()],
        contributors: vec![api.work.id, store_unit.work.id],
        contributor_keys: vec!["api".into(), "store".into()],
    };
    assert_eq!(conflict, expected);
    assert_eq!(
        run.steps()
            .iter()
            .find(|step| step.key == "notes")
            .unwrap()
            .prerequisites,
        Vec::<WorkUnitId>::new()
    );
    assert!(
        run.steps()
            .iter()
            .find(|step| step.key == "cli")
            .unwrap()
            .prerequisites
            .contains(&run.steps()[3].work_id)
    );
    let source = ScopedSource {
        schema_version: SchemaVersion::V1,
        id: "store-list".into(),
        path: "crates/store/src/lib.rs".into(),
        assumptions: vec![ASSUMPTION.into(), "Vec<Widget>".into()],
        excerpt: format!("fn list_widgets() -> Vec<Widget> {{ /* {ASSUMPTION} */ }}"),
    };
    let private_history = PrivateWorkerHistory {
        chats: vec![HISTORY.into()],
        peer_answers: vec![PEER.into()],
        prior_conclusions: vec![PRIOR.into()],
    };
    let reviewer = AgentId::generate();
    let sealed = run
        .compose_brief(
            &plan,
            BriefRequest {
                reviewer,
                role: Role::Reviewer,
                sources: std::slice::from_ref(&source),
                open_questions: &["Which revision do the integrated tests pin?"],
                private_history: &private_history,
                base: None,
            },
        )
        .unwrap();
    let brief_bytes = sealed.bytes().to_vec();
    let brief_digest = sealed.id().digest;
    let brief_text = String::from_utf8(brief_bytes.clone()).unwrap();
    for withheld in [ASSUMPTION, HISTORY, PEER, PRIOR, "worker_history"] {
        assert!(
            !brief_text.contains(withheld),
            "{withheld} leaked into the reviewer brief"
        );
    }
    assert_eq!(
        sealed
            .brief()
            .order
            .iter()
            .find(|step| step.kind == StepKind::ConflictResolution)
            .unwrap()
            .conflict
            .as_ref(),
        Some(&conflict)
    );
    let verified: BTreeSet<_> = run.steps().iter().map(|step| step.work_id).collect();
    let refused = run
        .mark_done(
            &plan,
            &verified,
            &[],
            &measured(&run, EvidenceSource::ProviderReported),
            claim(&run),
        )
        .unwrap_err();
    assert!(
        matches!(
            refused,
            IntegrationError::IncompleteEngineerAcceptance { ref criterion, .. }
                if criterion == "notes"
        ),
        "a provider-reported pass is not engineer acceptance"
    );
    let ids: Vec<_> = run.steps().iter().map(|step| step.work_id).collect();
    assert!(matches!(
        run.advance(&plan, ids[1], &verified, &[]),
        Err(IntegrationError::OutOfOrder(_))
    ));
    run.advance(&plan, ids[0], &verified, &[]).unwrap();
    run.advance(&plan, ids[1], &verified, &[]).unwrap();
    let blocked = run.advance(&plan, ids[2], &verified, &[]).unwrap_err();
    assert!(matches!(
        blocked,
        IntegrationError::Plan(TeamIntegrationError::MissingAgreement { .. })
    ));
    let mut store_agreements = agreements(store_edge);
    run.advance(&plan, ids[2], &verified, &store_agreements)
        .unwrap();
    assert!(matches!(
        run.advance(&plan, ids[4], &verified, &store_agreements),
        Err(IntegrationError::OutOfOrder(_))
    ));
    run.advance(&plan, ids[3], &verified, &store_agreements)
        .unwrap();
    let cli_edge = edge(&plan, "cli");
    assert!(matches!(
        run.advance(&plan, ids[4], &verified, &store_agreements),
        Err(IntegrationError::Plan(
            TeamIntegrationError::MissingAgreement { .. }
        ))
    ));
    store_agreements.extend(agreements(cli_edge));
    run.advance(&plan, ids[4], &verified, &store_agreements)
        .unwrap();
    let local = measured(&run, EvidenceSource::LocallyMeasured);
    let unresolved = local
        .iter()
        .filter(|item| item.criterion_id != format!("resolve:{}", run.steps()[3].key))
        .cloned()
        .collect::<Vec<_>>();
    assert!(matches!(
        run.mark_done(
            &plan,
            &verified,
            &store_agreements,
            &unresolved,
            claim(&run)
        ),
        Err(IntegrationError::UnverifiedResolution { .. })
    ));
    assert!(matches!(
        run.mark_done(&plan, &verified, &store_agreements, &local, claim(&run)),
        Err(IntegrationError::TestsNotRun)
    ));
    let revision = Sha256Digest([9; 32]);
    let mut runner = StandIn { calls: Vec::new() };
    let tests = run.run_integrated_tests(revision, &mut runner).unwrap();
    assert!(tests.passed);
    assert_eq!(
        runner.calls,
        [
            "cargo test -p notes list_ids",
            "cargo test -p store restart_widget",
            "cargo test -p api get_widgets",
            "cargo test -p cli list_widgets",
        ]
    );
    let record = run
        .mark_done(&plan, &verified, &store_agreements, &local, claim(&run))
        .unwrap();
    assert!(record.agent_succeeded);
    assert_eq!(record.tests.revision, revision);
    drop(run);
    drop(sealed);
    let opened = SealedIntegrationBrief::open(&brief_bytes, brief_digest).unwrap();
    assert_eq!(
        opened
            .brief()
            .order
            .iter()
            .find(|step| step.kind == StepKind::ConflictResolution)
            .unwrap()
            .conflict
            .clone()
            .unwrap(),
        conflict
    );
    let findings = review_brief(&opened, &[source]).unwrap();
    assert_eq!(findings.reviewer, reviewer);
    assert_eq!(findings.unstated_assumptions.len(), 1);
    assert_eq!(findings.unstated_assumptions[0].statement, ASSUMPTION);
    let rebuilt = IntegrationRun::begin(&plan, &gold.root.objective, NOW).unwrap();
    assert_eq!(
        rebuilt
            .steps()
            .iter()
            .find(|step| step.kind == StepKind::ConflictResolution)
            .unwrap()
            .conflict
            .clone()
            .unwrap(),
        conflict
    );

    let (TeamStatusUpdate::Delta { delta }, _) = after
        .bounded_update(Some(&before), u64::MAX, count_bytes)
        .unwrap()
    else {
        panic!("a held base produces a delta");
    };
    assert_eq!(delta.apply(&before).unwrap(), after);
    assert!(matches!(
        delta.apply(&after),
        Err(TeamStatusError::WrongBase)
    ));
    let (rebuilt_view, wire) = after.bounded_update(None, u64::MAX, count_bytes).unwrap();
    let TeamStatusUpdate::Snapshot { snapshot, .. } = rebuilt_view else {
        panic!("a dropped base rebuilds the full snapshot");
    };
    assert_eq!(snapshot, after);
    let body: Value = serde_json::from_str(&wire).unwrap();
    assert_eq!(body["snapshot"]["units"].as_object().unwrap().len(), 4);
    let notes_view = &body["snapshot"]["units"][notes.work.id.to_string()];
    assert_eq!(notes_view["owner"], json!(api_owner));
    assert_eq!(notes_view["attempt"], json!(replacement_attempt));
    assert_eq!(notes_view["phase"], "assigned");
    assert_eq!(notes_view["findings"][0]["agent"], json!(notes_owner));
    assert_eq!(notes_view["findings"][0]["attempt"], json!(notes_attempt));
    assert_eq!(notes_view["findings"][0]["event"], json!(late.id));
    assert_eq!(notes_view["findings"][0]["outcome"], "succeeded");
    let store_view = &body["snapshot"]["units"][store_unit.work.id.to_string()];
    assert_eq!(store_view["owner"], json!(store_owner));
    assert_eq!(store_view["phase"], "started");
    assert_eq!(store_view["attempt"], json!(store_attempt));
    assert!(
        body["snapshot"]["units"][api.work.id.to_string()]["waiting_for"]
            .as_array()
            .unwrap()
            .contains(&json!(store_unit.work.id))
    );
    assert_eq!(
        agents_in(&snapshot),
        BTreeSet::from([gold.mandate.lead, store_owner, api_owner, notes_owner,])
    );
    drop(store);
    let store = dirs.open_project(gold.root.project_id).unwrap();
    assert_eq!(replay(&store, &gold, &plan), after);

    let nested = Ledger::open(100, 4);
    let mut ledger = nested.dirs.open_quota_ledger().unwrap();
    let parent = admit_team(
        &mut ledger,
        OrchestrationAdmit {
            id: ReservationId::generate(),
            parent: nested.account.id,
            kind: OrchestrationKind::Team,
            budget: envelope(40),
            members: 1,
            routes: vec![quote(Role::Lead, "lead", envelope(10))],
        },
        NOW,
    )
    .unwrap();
    assert_eq!(parent.retained.tokens, 30);
    assert_eq!(ledger.capacity_remaining(&nested.tokens).unwrap(), 60);
    let too_wide = admit_team(
        &mut ledger,
        OrchestrationAdmit {
            id: ReservationId::generate(),
            parent: parent.id,
            kind: OrchestrationKind::Team,
            budget: envelope(31),
            members: 1,
            routes: vec![quote(Role::Executor, "worker", envelope(10))],
        },
        NOW,
    );
    assert_eq!(
        nested_error(too_wide.unwrap_err()),
        NestedBudgetError::OverBudget {
            dimension: BudgetDimension::Tokens,
        }
    );
    assert_eq!(ledger.capacity_remaining(&nested.tokens).unwrap(), 60);
    let child = admit_team(
        &mut ledger,
        OrchestrationAdmit {
            id: ReservationId::generate(),
            parent: parent.id,
            kind: OrchestrationKind::Team,
            budget: envelope(30),
            members: 1,
            routes: vec![quote(Role::Executor, "worker", envelope(10))],
        },
        NOW,
    )
    .unwrap();
    assert_eq!(child.parent_retained.tokens, 0);
    assert_eq!(child.retained.tokens, 20);
    drop(ledger);

    let shared = Ledger::open(100, 3);
    let requests: Vec<_> = (0..6)
        .map(|index| OrchestrationAdmit {
            id: ReservationId::generate(),
            parent: shared.account.id,
            kind: if index % 2 == 0 {
                OrchestrationKind::Team
            } else {
                OrchestrationKind::Swarm
            },
            budget: envelope(40),
            members: 1,
            routes: vec![quote(
                if index % 2 == 0 {
                    Role::Lead
                } else {
                    Role::Executor
                },
                "fitting",
                envelope(40),
            )],
        })
        .collect();
    let barrier = Arc::new(Barrier::new(requests.len()));
    let admitted = thread::scope(|scope| {
        requests
            .into_iter()
            .map(|request| {
                let barrier = Arc::clone(&barrier);
                let dirs = &shared.dirs;
                scope.spawn(move || {
                    barrier.wait();
                    let mut ledger = dirs.open_quota_ledger().unwrap();
                    let admit = if request.kind == OrchestrationKind::Team {
                        admit_team(&mut ledger, request, NOW)
                    } else {
                        admit_swarm(&mut ledger, request, NOW)
                    };
                    match admit {
                        Ok(_) => 1,
                        Err(
                            StoreError::NestedBudget(
                                NestedBudgetError::OverBudget { .. }
                                | NestedBudgetError::RecursionCap,
                            )
                            | StoreError::QuotaUnavailable,
                        ) => 0,
                        Err(error) => panic!("unexpected admission failure: {error}"),
                    }
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .sum::<u64>()
    });
    assert_eq!(admitted, 2);
    let ledger = shared.dirs.open_quota_ledger().unwrap();
    let view = ledger.orchestration_view(shared.account.id).unwrap();
    assert_eq!(view.budget.tokens, 20);
    assert_eq!(view.recursion_free, 1);
    assert_eq!(ledger.capacity_remaining(&shared.tokens).unwrap(), 20);
}
