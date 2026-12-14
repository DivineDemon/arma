//! P14.03: the scheduler starts only ready work, leases it once, and keeps a
//! critical slot across crashes and concurrent schedulers.

use std::{num::NonZeroU32, sync::Barrier, thread};

use arma_domain::{
    AcceptanceCriterionId, AttemptId, AttemptOutcome, AttemptState, BillingAccountId,
    BillingIdentity, EvidenceRequirement, EvidenceUnit, ExecutionStyle, LeaseId, LockMode, ModelId,
    ModelRoute, NodeDependency, NodeRole, NodeScheduleState, PrerequisiteOutcome, ProjectId,
    ProviderAccountId, ProviderId, Quantity, QuotaAdmissionClass, QuotaBucket, QuotaBudget,
    QuotaBudgetId, QuotaCharge, QuotaReservation, QuotaScope, ReservationId, ResourceRequirement,
    Role, RoleBudget, RolePolicy, RootTaskId, SchemaVersion, ScopedQuotaBucketKey, StopCondition,
    StrategyBudget, StrategyNode, StrategyNodeId, StrategyParentCaps, StrategyPlan,
    StrategyScheduleError, TaskPhase, TaskState, UtcTimestamp, WorkUnitId,
};
use arma_engine::scheduler::{
    CancelOutcome, NodeAdmission, ScheduleGrant, ScheduleOutcome, ScheduleRequest,
    authorize_dispatch, cancel, finish, schedule,
};
use arma_store::{PremiumReservePolicy, QuotaLedger, StateDirs, Store, WorkerPoolBounds};

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_000);
const T1: UtcTimestamp = UtcTimestamp::from_unix_millis(5_000);
const T2: UtcTimestamp = UtcTimestamp::from_unix_millis(9_000);
const T3: UtcTimestamp = UtcTimestamp::from_unix_millis(13_000);
const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

#[derive(Clone)]
struct BoundUnit {
    node: StrategyNodeId,
    attempt: AttemptId,
    work: WorkUnitId,
    critical: bool,
    resources: Vec<ResourceRequirement>,
    prerequisite: Option<(StrategyNodeId, PrerequisiteOutcome)>,
    reservation: Option<QuotaReservation>,
}

struct Lab {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    project: ProjectId,
    root: RootTaskId,
}

impl Lab {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let project = ProjectId::generate();
        let root = RootTaskId::generate();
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
                 VALUES (?1, ?2, 'schedule', 0, NULL)",
                (root.to_string(), project.to_string()),
            )
            .unwrap();
        drop(store);
        Self {
            _temp: temp,
            dirs,
            project,
            root,
        }
    }

    fn open(&self) -> Store {
        self.dirs.open_user().unwrap()
    }

    fn unit(&self, critical: bool, resources: Vec<ResourceRequirement>) -> BoundUnit {
        let node = StrategyNodeId::generate();
        let attempt = AttemptId::generate();
        let work = WorkUnitId::generate();
        let store = self.open();
        store
            .connection()
            .execute(
                "INSERT INTO work_units
                    (id, root_task_id, parent_id, objective, created_at_ms, state_json)
                 VALUES (?1, ?2, NULL, 'unit', 0, NULL)",
                (work.to_string(), self.root.to_string()),
            )
            .unwrap();
        store
            .connection()
            .execute(
                "INSERT INTO attempts
                    (id, work_unit_id, root_task_id, session_id, created_at_ms, state_json)
                 VALUES (?1, ?2, ?3, NULL, 0, NULL)",
                (attempt.to_string(), work.to_string(), self.root.to_string()),
            )
            .unwrap();
        BoundUnit {
            node,
            attempt,
            work,
            critical,
            resources,
            prerequisite: None,
            reservation: None,
        }
    }
}

fn pool(capacity: u32, reserve: u32) -> WorkerPoolBounds {
    WorkerPoolBounds {
        capacity: NonZeroU32::new(capacity).unwrap(),
        critical_reserve: reserve,
    }
}

fn plan_of(root: RootTaskId, units: &[BoundUnit]) -> StrategyPlan {
    let nodes = units.iter().map(strategy_node).collect::<Vec<_>>();
    let entry_nodes = nodes
        .iter()
        .filter(|node| node.dependencies.is_empty())
        .map(|node| node.id)
        .collect();
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        entry_nodes,
        nodes,
        budget: empty_budget(),
        stop_conditions: vec![StopCondition::Success],
    }
}

fn admissions(units: &[BoundUnit]) -> Vec<NodeAdmission> {
    units
        .iter()
        .map(|unit| NodeAdmission {
            node: unit.node,
            attempt: unit.attempt,
            work_unit: unit.work,
            critical: unit.critical,
            reservation: unit.reservation.clone(),
        })
        .collect()
}

fn run(
    store: &mut Store,
    ledger: Option<&mut QuotaLedger>,
    plan: &StrategyPlan,
    bounds: WorkerPoolBounds,
    admitted: &[NodeAdmission],
    now: UtcTimestamp,
    expires: UtcTimestamp,
) -> ScheduleOutcome {
    schedule(
        store,
        ledger,
        ScheduleRequest {
            plan,
            parent: &StrategyParentCaps::default(),
            pool: bounds,
            worker: "worker-a",
            now,
            lease_expires_at: expires,
            admissions: admitted,
        },
    )
    .unwrap()
}

fn strategy_node(unit: &BoundUnit) -> StrategyNode {
    let criterion = AcceptanceCriterionId::generate();
    StrategyNode {
        id: unit.node,
        style: ExecutionStyle::Direct,
        swarm_mode: None,
        roles: vec![NodeRole {
            policy: RolePolicy {
                role: Role::Executor,
                preferred_route: None,
                reasoning_effort: None,
                fallback_routes: Vec::new(),
                budget: RoleBudget::Inherit {},
            },
            agents: NonZeroU32::MIN,
        }],
        dependencies: unit
            .prerequisite
            .map(|(prerequisite, required_outcome)| NodeDependency {
                prerequisite,
                required_outcome,
            })
            .into_iter()
            .collect(),
        acceptance: vec![criterion],
        budget: empty_budget(),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "criterion discharged".into(),
            criterion_id: criterion,
        }],
        stop_conditions: vec![StopCondition::Success],
        resources: unit.resources.clone(),
    }
}

fn empty_budget() -> StrategyBudget {
    StrategyBudget {
        token_ceiling: None,
        attempt_ceiling: None,
        time_ms_ceiling: None,
        spend: RoleBudget::Inherit {},
    }
}

fn named(key: &str) -> ResourceRequirement {
    ResourceRequirement::Named {
        key: key.into(),
        mode: LockMode::Exclusive,
    }
}

fn ids(grants: &[ScheduleGrant]) -> Vec<StrategyNodeId> {
    grants.iter().map(|grant| grant.node).collect()
}

fn attempt_state(store: &Store, attempt: AttemptId) -> AttemptState {
    let json: String = store
        .connection()
        .query_row(
            "SELECT state_json FROM attempts WHERE id = ?1",
            [attempt.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_str(&json).unwrap()
}

fn work_state(store: &Store, work: WorkUnitId) -> TaskState {
    let json: String = store
        .connection()
        .query_row(
            "SELECT state_json FROM work_units WHERE id = ?1",
            [work.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_str(&json).unwrap()
}

fn lease_rows(store: &Store, attempt: AttemptId) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT count(*) FROM attempt_leases WHERE attempt_id = ?1",
            [attempt.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn ready_set_grants_eligible_nodes_and_recomputes_before_the_next_lock() {
    let lab = Lab::new();
    let predecessor = lab.unit(false, Vec::new());
    let mut blocked = lab.unit(false, Vec::new());
    blocked.prerequisite = Some((predecessor.node, PrerequisiteOutcome::Succeeded));
    let gpu = lab.unit(false, vec![named("gpu")]);
    let same_gpu = lab.unit(false, vec![named("gpu")]);
    let other_case = lab.unit(false, vec![named("GPU")]);
    let units = [
        predecessor.clone(),
        blocked.clone(),
        gpu.clone(),
        same_gpu.clone(),
        other_case.clone(),
    ];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let bounds = pool(4, 0);
    let mut store = lab.open();

    let first = run(&mut store, None, &plan, bounds, &admitted, T0, T1);
    assert_eq!(
        ids(&first.granted),
        vec![predecessor.node, gpu.node, other_case.node]
    );
    assert!(first.resumed.is_empty());
    assert!(first.reconcile.corrupt.is_none());
    assert_eq!(
        attempt_state(&store, predecessor.attempt),
        AttemptState::Running
    );
    assert_eq!(
        work_state(&store, predecessor.work),
        TaskState::Active(TaskPhase::Running)
    );

    let again = run(&mut store, None, &plan, bounds, &admitted, T0, T1);
    assert!(again.granted.is_empty());
    let mut resumed = ids(&again.resumed);
    let mut granted = ids(&first.granted);
    resumed.sort();
    granted.sort();
    assert_eq!(resumed, granted);

    finish(
        &mut store,
        None,
        lab.root,
        predecessor.node,
        NodeScheduleState::Succeeded,
        T0,
    )
    .unwrap();
    assert_eq!(
        attempt_state(&store, predecessor.attempt),
        AttemptState::Finished(AttemptOutcome::Succeeded)
    );
    assert_eq!(
        work_state(&store, predecessor.work),
        TaskState::Active(TaskPhase::Verifying)
    );

    let second = run(&mut store, None, &plan, bounds, &admitted, T0, T1);
    assert_eq!(ids(&second.granted), vec![blocked.node]);
    assert!(!ids(&second.resumed).contains(&same_gpu.node));

    assert_eq!(
        cancel(&mut store, None, &plan, gpu.node, None, T0).unwrap(),
        CancelOutcome::Cancelled
    );
    assert_eq!(lease_rows(&store, gpu.attempt), 0);
    let third = run(&mut store, None, &plan, bounds, &admitted, T0, T1);
    assert_eq!(ids(&third.granted), vec![same_gpu.node]);
}

#[test]
fn cancellation_before_dispatch_blocks_success_and_terminal_dependents() {
    let lab = Lab::new();
    let predecessor = lab.unit(false, Vec::new());
    let mut on_success = lab.unit(false, Vec::new());
    on_success.prerequisite = Some((predecessor.node, PrerequisiteOutcome::Succeeded));
    let mut on_terminal = lab.unit(false, Vec::new());
    on_terminal.prerequisite = Some((predecessor.node, PrerequisiteOutcome::Terminal));
    let units = [predecessor.clone(), on_success.clone(), on_terminal.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();

    let started = run(&mut store, None, &plan, pool(2, 0), &admitted, T0, T1);
    assert_eq!(ids(&started.granted), vec![predecessor.node]);
    assert_eq!(
        cancel(
            &mut store,
            None,
            &plan,
            predecessor.node,
            Some((predecessor.attempt, predecessor.work)),
            T0,
        )
        .unwrap(),
        CancelOutcome::Cancelled
    );
    assert_eq!(
        attempt_state(&store, predecessor.attempt),
        AttemptState::Finished(AttemptOutcome::Cancelled)
    );
    let next = run(&mut store, None, &plan, pool(2, 0), &admitted, T0, T1);
    assert!(next.granted.is_empty());
    assert!(next.resumed.is_empty());
}

#[test]
fn dispatched_cancellation_keeps_the_node_running() {
    let lab = Lab::new();
    let predecessor = lab.unit(false, Vec::new());
    let mut dependent = lab.unit(false, Vec::new());
    dependent.prerequisite = Some((predecessor.node, PrerequisiteOutcome::Succeeded));
    let units = [predecessor.clone(), dependent.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    let started = run(&mut store, None, &plan, pool(1, 0), &admitted, T0, T1);
    let grant = &started.granted[0];
    authorize_dispatch(&mut store, None, lab.root, grant.node, &grant.lease, T0).unwrap();
    authorize_dispatch(&mut store, None, lab.root, grant.node, &grant.lease, T0).unwrap();
    assert_eq!(
        cancel(&mut store, None, &plan, predecessor.node, None, T0).unwrap(),
        CancelOutcome::DeferredInFlight
    );
    let next = run(&mut store, None, &plan, pool(1, 0), &admitted, T0, T1);
    assert!(next.granted.is_empty());
    assert_eq!(next.in_flight, vec![predecessor.node]);
    let record = store.schedule_nodes(lab.root).unwrap();
    assert_eq!(record[0].state, NodeScheduleState::Running);
    assert!(record[0].cancel_requested);
    assert_eq!(
        attempt_state(&store, predecessor.attempt),
        AttemptState::Running
    );
}

#[test]
fn crash_restart_reclaims_undispatched_work_and_keeps_dispatched_work_running() {
    let lab = Lab::new();
    let unit = lab.unit(false, Vec::new());
    let units = [unit.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let bounds = pool(1, 0);
    let mut store = lab.open();
    let started = run(&mut store, None, &plan, bounds, &admitted, T0, T1);
    let first = started.granted[0].lease.clone();
    drop(store);

    let mut store = lab.open();
    let resumed = run(&mut store, None, &plan, bounds, &admitted, T0, T1);
    assert!(resumed.granted.is_empty());
    assert_eq!(resumed.resumed[0].lease.id, first.id);
    assert!(resumed.in_flight.is_empty());

    let replaced = run(&mut store, None, &plan, bounds, &admitted, T1, T2);
    assert_eq!(replaced.granted.len(), 1);
    assert_ne!(replaced.granted[0].lease.id, first.id);
    assert!(replaced.resumed.is_empty());
    assert_eq!(lease_rows(&store, unit.attempt), 1);
    let second = replaced.granted[0].lease.clone();
    authorize_dispatch(&mut store, None, lab.root, unit.node, &second, T1).unwrap();
    drop(store);

    let mut store = lab.open();
    let in_flight = run(&mut store, None, &plan, bounds, &admitted, T2, T3);
    assert!(in_flight.granted.is_empty());
    assert!(in_flight.resumed.is_empty());
    assert_eq!(in_flight.in_flight, vec![unit.node]);
    assert!(in_flight.reconcile.corrupt.is_none());
    let stored = store.attempt_lease(unit.attempt).unwrap().unwrap();
    assert_eq!(stored.id, second.id);
    assert!(stored.expires_at <= T2);
    assert_eq!(lease_rows(&store, unit.attempt), 1);
    assert_eq!(
        store.schedule_nodes(lab.root).unwrap()[0].state,
        NodeScheduleState::Running
    );
}

#[test]
fn orphan_lease_is_released_before_a_single_grant() {
    let lab = Lab::new();
    let unit = lab.unit(false, Vec::new());
    let units = [unit.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    let stray = store
        .acquire_attempt_lease(unit.attempt, "stray", T0, T1)
        .unwrap()
        .unwrap();
    let outcome = run(&mut store, None, &plan, pool(1, 0), &admitted, T0, T1);
    assert_eq!(outcome.reconcile.orphans_released, vec![unit.attempt]);
    assert_eq!(outcome.granted.len(), 1);
    assert_ne!(outcome.granted[0].lease.id, stray.id);
    assert_eq!(lease_rows(&store, unit.attempt), 1);
    assert!(!store.heartbeat_attempt_lease(&stray, T0, T1).unwrap());
}

#[test]
fn concurrent_schedulers_issue_a_single_lease() {
    let lab = Lab::new();
    let unit = lab.unit(false, Vec::new());
    let units = [unit.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let barrier = Barrier::new(2);
    let mut left = lab.open();
    let mut right = lab.open();
    let (left, right) = thread::scope(|scope| {
        let barrier = &barrier;
        let plan = &plan;
        let admitted = &admitted;
        let first = scope.spawn(|| {
            barrier.wait();
            run(&mut left, None, plan, pool(1, 0), admitted, T0, T1)
        });
        let second = scope.spawn(|| {
            barrier.wait();
            run(&mut right, None, plan, pool(1, 0), admitted, T0, T1)
        });
        (first.join().unwrap(), second.join().unwrap())
    });
    let mut seen = ids(&left.granted);
    seen.extend(ids(&right.granted));
    seen.extend(ids(&left.resumed));
    seen.extend(ids(&right.resumed));
    seen.sort();
    seen.dedup();
    assert_eq!(seen, vec![unit.node]);
    assert!(left.granted.len() + right.granted.len() <= 1);
    let store = lab.open();
    assert_eq!(lease_rows(&store, unit.attempt), 1);
    assert_eq!(
        store
            .schedule_nodes(lab.root)
            .unwrap()
            .iter()
            .filter(|record| record.state == NodeScheduleState::Running)
            .count(),
        1
    );
}

#[test]
fn critical_work_keeps_a_reserved_pool_slot() {
    let lab = Lab::new();
    let ordinary: Vec<_> = (0..4).map(|_| lab.unit(false, Vec::new())).collect();
    let critical = lab.unit(true, Vec::new());
    let mut units = ordinary.clone();
    units.push(critical.clone());
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    let outcome = run(&mut store, None, &plan, pool(2, 1), &admitted, T0, T1);
    assert!(ids(&outcome.granted).contains(&critical.node));
    let ordinary_grants = outcome
        .granted
        .iter()
        .filter(|grant| !grant.critical)
        .count();
    assert_eq!(ordinary_grants, 1);
    assert_eq!(ids(&outcome.granted)[0], critical.node);
    assert_eq!(ids(&outcome.granted)[1], ordinary[0].node);
    let held = run(&mut store, None, &plan, pool(2, 1), &admitted, T0, T1);
    assert!(held.granted.is_empty());
    assert!(ids(&held.resumed).contains(&critical.node));
    assert!(outcome.deferred_pool.contains(&ordinary[1].node));
}

#[test]
fn concurrent_reserve_admits_critical_work_ahead_of_ordinary() {
    let lab = Lab::new();
    let ordinary = lab.unit(false, Vec::new());
    let critical = lab.unit(true, Vec::new());
    let units = [ordinary.clone(), critical.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let barrier = Barrier::new(2);
    let mut left = lab.open();
    let mut right = lab.open();
    thread::scope(|scope| {
        let barrier = &barrier;
        let plan = &plan;
        let admitted = &admitted;
        let first = scope.spawn(|| {
            barrier.wait();
            run(&mut left, None, plan, pool(1, 1), admitted, T0, T1)
        });
        let second = scope.spawn(|| {
            barrier.wait();
            run(&mut right, None, plan, pool(1, 1), admitted, T0, T1)
        });
        first.join().unwrap();
        second.join().unwrap();
    });
    let store = lab.open();
    let running = store.schedule_nodes(lab.root).unwrap();
    assert_eq!(running.len(), 1);
    assert_eq!(running[0].node_id, critical.node);
    assert!(running[0].critical);
    assert_eq!(lease_rows(&store, critical.attempt), 1);
    assert_eq!(lease_rows(&store, ordinary.attempt), 0);
}

#[test]
fn critical_quota_is_not_starved_by_the_ordinary_reserve() {
    let lab = Lab::new();
    let (billing, charges, budget) = install_quota(&lab, 10);
    let mut ordinary = lab.unit(false, Vec::new());
    ordinary.reservation = Some(hold(
        &lab,
        &billing,
        &charges,
        budget,
        ordinary.attempt,
        QuotaAdmissionClass::Ordinary,
        "ordinary",
    ));
    let mut critical = lab.unit(true, Vec::new());
    critical.reservation = Some(hold(
        &lab,
        &billing,
        &charges,
        budget,
        critical.attempt,
        QuotaAdmissionClass::Privileged,
        "critical",
    ));
    let units = [ordinary.clone(), critical.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    let mut ledger = lab.dirs.open_quota_ledger().unwrap();
    let outcome = run(
        &mut store,
        Some(&mut ledger),
        &plan,
        pool(2, 0),
        &admitted,
        T0,
        T1,
    );
    assert_eq!(ids(&outcome.granted), vec![critical.node]);
    assert_eq!(outcome.deferred_quota, vec![ordinary.node]);
    assert_eq!(ledger.capacity_remaining(&charges[0].bucket).unwrap(), 9);
    assert_eq!(lease_rows(&store, ordinary.attempt), 0);

    assert_eq!(
        cancel(
            &mut store,
            Some(&mut ledger),
            &plan,
            critical.node,
            None,
            T0,
        )
        .unwrap(),
        CancelOutcome::Cancelled
    );
    assert_eq!(ledger.capacity_remaining(&charges[0].bucket).unwrap(), 10);
    let retry = run(
        &mut store,
        Some(&mut ledger),
        &plan,
        pool(2, 0),
        &admitted,
        T0,
        T1,
    );
    assert!(retry.granted.is_empty());
    assert_eq!(retry.deferred_quota, vec![ordinary.node]);
    assert_eq!(ledger.capacity_remaining(&charges[0].bucket).unwrap(), 10);
}

#[test]
fn corrupt_dispatched_snapshot_grants_nothing() {
    let lab = Lab::new();
    let parent = lab.unit(false, Vec::new());
    let mut child = lab.unit(false, Vec::new());
    child.prerequisite = Some((parent.node, PrerequisiteOutcome::Succeeded));
    let units = [parent.clone(), child.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    force_running(&store, lab.root, &child, T0, T1, true);
    let outcome = run(&mut store, None, &plan, pool(2, 0), &admitted, T0, T1);
    assert!(outcome.granted.is_empty());
    assert!(matches!(
        outcome.reconcile.corrupt,
        Some(StrategyScheduleError::StartedBeforePrerequisite { node, .. }) if node == child.node
    ));
    assert!(
        store
            .schedule_nodes(lab.root)
            .unwrap()
            .iter()
            .all(|record| record.node_id != parent.node)
    );
}

#[test]
fn corrupt_undispatched_start_is_rolled_back_before_eligible_work_runs() {
    let lab = Lab::new();
    let parent = lab.unit(false, Vec::new());
    let mut child = lab.unit(false, Vec::new());
    child.prerequisite = Some((parent.node, PrerequisiteOutcome::Succeeded));
    let units = [parent.clone(), child.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    force_running(&store, lab.root, &child, T0, T1, false);
    let outcome = run(&mut store, None, &plan, pool(2, 0), &admitted, T0, T1);
    assert!(outcome.reconcile.corrupt.is_none());
    assert!(outcome.reconcile.reclaimed.contains(&child.node));
    assert_eq!(ids(&outcome.granted), vec![parent.node]);
    assert_eq!(lease_rows(&store, child.attempt), 0);
    assert_eq!(lease_rows(&store, parent.attempt), 1);
}

#[test]
fn running_resource_conflict_blocks_new_grants() {
    let lab = Lab::new();
    let left = lab.unit(false, vec![named("gpu")]);
    let right = lab.unit(false, vec![named("gpu")]);
    let other = lab.unit(false, Vec::new());
    let units = [left.clone(), right.clone(), other.clone()];
    let plan = plan_of(lab.root, &units);
    let admitted = admissions(&units);
    let mut store = lab.open();
    force_running(&store, lab.root, &left, T0, T1, true);
    force_running(&store, lab.root, &right, T0, T1, true);
    let outcome = run(&mut store, None, &plan, pool(4, 0), &admitted, T0, T1);
    assert!(outcome.granted.is_empty());
    assert!(matches!(
        outcome.reconcile.corrupt,
        Some(StrategyScheduleError::RunningResourceConflict { .. })
    ));
    assert_eq!(lease_rows(&store, other.attempt), 0);
}

fn force_running(
    store: &Store,
    root: RootTaskId,
    unit: &BoundUnit,
    now: UtcTimestamp,
    expires: UtcTimestamp,
    dispatched: bool,
) {
    let lease = LeaseId::generate();
    let dispatch = ReservationId::generate();
    let status = if dispatched { "dispatched" } else { "reserved" };
    store
        .connection()
        .execute(
            "INSERT INTO attempt_leases
                (attempt_id, lease_id, worker, acquired_at_ms, heartbeat_at_ms, expires_at_ms)
             VALUES (?1, ?2, 'injected', ?3, ?3, ?4)",
            (
                unit.attempt.to_string(),
                lease.to_string(),
                now.unix_millis(),
                expires.unix_millis(),
            ),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO schedule_nodes (
                root_task_id, node_id, state, attempt_id, lease_id, reservation_id, worker,
                dispatched, cancel_requested, critical, updated_at_ms
             ) VALUES (?1, ?2, 'running', ?3, ?4, NULL, 'injected', ?5, 0, 0, ?6)",
            (
                root.to_string(),
                unit.node.to_string(),
                unit.attempt.to_string(),
                lease.to_string(),
                i64::from(u8::from(dispatched)),
                now.unix_millis(),
            ),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO dispatch_reservations (
                id, root_task_id, node_id, attempt_id, lease_id, worker, critical, status,
                created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'injected', 0, ?6, ?7)",
            (
                dispatch.to_string(),
                root.to_string(),
                unit.node.to_string(),
                unit.attempt.to_string(),
                lease.to_string(),
                status.to_string(),
                now.unix_millis(),
            ),
        )
        .unwrap();
}

fn install_quota(lab: &Lab, capacity: u64) -> (BillingIdentity, Vec<QuotaCharge>, QuotaBudgetId) {
    let billing = BillingIdentity {
        account_id: BillingAccountId::generate(),
        provider_id: ProviderId("upstream".into()),
    };
    let mut registry = lab.open();
    let mut ledger = lab.dirs.open_quota_ledger().unwrap();
    let mut charges = Vec::new();
    for (name, unit) in [
        ("requests", EvidenceUnit::Requests),
        ("input", EvidenceUnit::InputTokens),
        ("output", EvidenceUnit::OutputTokens),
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
                    unit: unit.clone(),
                },
                EXPIRY,
            )
            .unwrap();
        ledger
            .set_premium_reserve(
                &bucket,
                PremiumReservePolicy {
                    fraction_millionths: 1_000_000,
                    allow_ordinary: false,
                },
            )
            .unwrap();
        charges.push(QuotaCharge {
            bucket,
            quantity: Quantity { amount: 1, unit },
        });
    }
    let budget = QuotaBudgetId::generate();
    ledger
        .register_budget(QuotaBudget {
            id: budget,
            parent: None,
            scope: None,
            limits: Vec::new(),
        })
        .unwrap();
    (billing, charges, budget)
}

fn hold(
    lab: &Lab,
    billing: &BillingIdentity,
    charges: &[QuotaCharge],
    budget: QuotaBudgetId,
    attempt: AttemptId,
    admission: QuotaAdmissionClass,
    model: &str,
) -> QuotaReservation {
    QuotaReservation {
        id: ReservationId::generate(),
        project: lab.project,
        attempt,
        round: 0,
        route: ModelRoute {
            provider_id: ProviderId("alias".into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(model.into()),
        },
        billing: billing.clone(),
        budget,
        charges: charges.to_vec(),
        admission,
        attribution: arma_domain::UsageAttribution::default(),
    }
}
