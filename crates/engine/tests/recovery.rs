//! P14.12: a kill during a tool does not run it again. Resume waits until the
//! retained artifact digest and the workspace revision agree. Orphan leases
//! are released. A native in-flight attempt stays running.

use std::{
    fs,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use arma_domain::{
    AcceptanceCriterionId, AdapterKind, AttemptId, EvidenceRequirement, ExecutionStyle,
    HandoffChanges, HandoffRevision, HandoffWorkspace, LeaseId, ModelId, ModelRoute,
    NodeScheduleState, ProjectId, ProviderAccountId, ProviderId, ReservationId, Role, RoleBudget,
    RolePolicy, RootTaskId, SchemaVersion, SessionId, Sha256Digest, StopCondition, StrategyBudget,
    StrategyNode, StrategyNodeId, StrategyParentCaps, StrategyPlan, UtcTimestamp, WorkUnitId,
};
#[cfg(target_os = "macos")]
use arma_engine::{recovery::binding_fingerprint, solo::AttemptDisposition};
use arma_engine::{
    recovery::{EffectDecision, FlightInterrupt, RecoveryObservation, reconcile},
    scheduler::{NodeAdmission, ScheduleRequest, schedule},
    solo::{
        AttemptAdapterError, AttemptStep, ExecutableCheck, ScriptedAttemptAdapter, SoloError,
        SoloRequest, SoloTools, execute_solo,
    },
};
use arma_runtime::{
    paths::{ProjectRoot, edits},
    permissions::{Command, Grants, PermissionPolicy, Subject},
    project_tools,
    sandbox::{Route, Scope},
    subprocess::{Cancellation, Limits},
    tools::ToolRegistry,
};
use arma_store::{StateDirs, Store, WorkerPoolBounds};
use serde_json::json;
use sha2::{Digest, Sha256};

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_000);
const T1: UtcTimestamp = UtcTimestamp::from_unix_millis(5_000);
const PROVE: &str = "set -e\nIFS= read -r line < note.txt\n[ \"$line\" = \"solo-proof\" ]\nprintf '%s\\n' \"$line\"\n";

struct Lab {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    project: ProjectId,
    root_task: RootTaskId,
    repo: PathBuf,
}

struct Unit {
    node: StrategyNodeId,
    attempt: AttemptId,
    work: WorkUnitId,
    criterion: AcceptanceCriterionId,
}

struct Ready {
    lab: Lab,
    store: Store,
    root: Arc<ProjectRoot>,
    unit: Unit,
    plan: StrategyPlan,
    grant: arma_engine::scheduler::ScheduleGrant,
}

impl Lab {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let project = ProjectId::generate();
        let root_task = RootTaskId::generate();
        let repo = temp.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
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
                 VALUES (?1, ?2, 'recover the note', 0, NULL)",
                (root_task.to_string(), project.to_string()),
            )
            .unwrap();
        drop(store);
        Self {
            _temp: temp,
            dirs,
            project,
            root_task,
            repo,
        }
    }

    fn open(&self) -> Store {
        self.dirs.open_user().unwrap()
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

fn before_workspace() -> HandoffWorkspace {
    HandoffWorkspace {
        revision: HandoffRevision::Unborn,
        fingerprint: Sha256Digest(Sha256::digest(b"tool-before").into()),
        changes: HandoffChanges::Clean,
    }
}

fn prepare() -> Ready {
    let lab = Lab::new();
    let unit = Unit {
        node: StrategyNodeId::generate(),
        attempt: AttemptId::generate(),
        work: WorkUnitId::generate(),
        criterion: AcceptanceCriterionId::generate(),
    };
    let store = lab.open();
    store
        .connection()
        .execute(
            "INSERT INTO work_units
                (id, root_task_id, parent_id, objective, created_at_ms, state_json)
             VALUES (?1, ?2, NULL, 'write note.txt', 0, NULL)",
            (unit.work.to_string(), lab.root_task.to_string()),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO attempts
                (id, work_unit_id, root_task_id, session_id, created_at_ms, state_json)
             VALUES (?1, ?2, ?3, NULL, 0, NULL)",
            (
                unit.attempt.to_string(),
                unit.work.to_string(),
                lab.root_task.to_string(),
            ),
        )
        .unwrap();
    drop(store);
    let node = StrategyNode {
        id: unit.node,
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
            agents: NonZeroU32::MIN,
        }],
        dependencies: Vec::new(),
        acceptance: vec![unit.criterion],
        budget: budget(),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "note.txt prints solo-proof".into(),
            criterion_id: unit.criterion,
        }],
        stop_conditions: vec![StopCondition::Success],
        resources: Vec::new(),
    };
    let plan = StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: lab.root_task,
        entry_nodes: vec![node.id],
        nodes: vec![node],
        budget: budget(),
        stop_conditions: vec![StopCondition::Success],
    };
    let mut store = lab.open();
    let outcome = schedule(
        &mut store,
        None,
        ScheduleRequest {
            plan: &plan,
            parent: &StrategyParentCaps::default(),
            pool: WorkerPoolBounds {
                capacity: NonZeroU32::MIN,
                critical_reserve: 0,
            },
            worker: "worker-a",
            now: T0,
            lease_expires_at: T1,
            admissions: &[NodeAdmission {
                node: unit.node,
                attempt: unit.attempt,
                work_unit: unit.work,
                critical: false,
                reservation: None,
            }],
        },
    )
    .unwrap();
    let root = Arc::new(ProjectRoot::discover(lab.project, &lab.repo, Vec::new()).unwrap());
    Ready {
        lab,
        store,
        root,
        unit,
        plan,
        grant: outcome.granted[0].clone(),
    }
}

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fake".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("scripted".into()),
    }
}

fn prove(root: &ProjectRoot) -> Command {
    Command {
        executable: "/bin/bash".into(),
        working_dir: root.path().into(),
        args: vec![
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            PROVE.into(),
        ],
    }
}

fn check_for(ready: &Ready) -> ExecutableCheck {
    ExecutableCheck {
        criterion_id: ready.unit.criterion,
        evidence_key: "proof".into(),
        command: prove(&ready.root),
        scope: Scope {
            route: Route::LocalShell,
            read: vec!["note.txt".into()],
            write: Vec::new(),
            requires_network: false,
        },
        limits: Limits {
            timeout: Duration::from_secs(3),
            stdout_bytes: 512,
            stderr_bytes: 2048,
        },
        stdout_contains: "solo-proof".into(),
    }
}

fn write_args() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "path": "note.txt",
        "expected": {"kind": "absent"},
        "content": "solo-proof\n",
    }))
    .unwrap()
}

fn tool_step() -> Result<AttemptStep, AttemptAdapterError> {
    Ok(AttemptStep::Tool {
        name: "write".into(),
        arguments: write_args(),
    })
}

fn method_count(store: &Store, method: &str) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT count(*) FROM artifact_metadata WHERE provenance_json LIKE ?1",
            [format!("%{method}%")],
            |row| row.get(0),
        )
        .unwrap()
}

fn run_tool(
    ready: &mut Ready,
    register_write: bool,
    steps: Vec<Result<AttemptStep, AttemptAdapterError>>,
    interrupt: Option<FlightInterrupt>,
) -> Result<arma_engine::solo::SoloAttemptResult, SoloError> {
    let digest = Sha256Digest(Sha256::digest(b"p14.12").into());
    let mut registry = ToolRegistry::default();
    if register_write {
        edits::register(&mut registry, ready.root.clone(), digest).unwrap();
    }
    let subject = Subject {
        project_id: ready.lab.project,
        task_id: ready.lab.root_task,
        attempt_id: ready.unit.attempt,
        lease_id: ready.grant.lease.id,
    };
    let mut tool_grants = Vec::new();
    if register_write {
        tool_grants.push(project_tools::identity("write", digest));
    }
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![ready.root.path().into()],
            write: vec![ready.root.path().into()],
            execute: vec![prove(&ready.root)],
            tool: tool_grants,
            ..Grants::default()
        },
    )
    .unwrap();
    let check = check_for(ready);
    let mut adapter = ScriptedAttemptAdapter::new(AdapterKind::DirectModel, steps);
    let cancel = Cancellation::default();
    execute_solo(
        &mut ready.store,
        None,
        SoloRequest {
            plan: &ready.plan,
            grant: &ready.grant,
            now: T0,
            route: route(),
            objective: "Write note.txt and prove the line.".into(),
            adapter: &mut adapter,
            tools: SoloTools {
                registry: &registry,
                context: arma_runtime::tools::ToolContext {
                    policy: &policy,
                    subject,
                },
                root: &ready.root,
            },
            checks: std::slice::from_ref(&check),
            cancel: &cancel,
            max_calls: NonZeroUsize::new(4).unwrap(),
            cancel_after_effects: None,
            workspace: before_workspace(),
            interrupt,
        },
    )
}

fn reschedule(ready: &mut Ready) {
    let outcome = schedule(
        &mut ready.store,
        None,
        ScheduleRequest {
            plan: &ready.plan,
            parent: &StrategyParentCaps::default(),
            pool: WorkerPoolBounds {
                capacity: NonZeroU32::MIN,
                critical_reserve: 0,
            },
            worker: "worker-a",
            now: T0,
            lease_expires_at: T1,
            admissions: &[NodeAdmission {
                node: ready.unit.node,
                attempt: ready.unit.attempt,
                work_unit: ready.unit.work,
                critical: false,
                reservation: None,
            }],
        },
    )
    .unwrap();
    assert!(outcome.granted.is_empty());
    assert!(outcome.resumed.is_empty());
    assert_eq!(outcome.in_flight, vec![ready.unit.node]);
}

#[test]
fn killed_tool_is_not_reexecuted() {
    let mut ready = prepare();
    let error = run_tool(
        &mut ready,
        false,
        vec![tool_step()],
        Some(FlightInterrupt::DuringTool),
    )
    .unwrap_err();
    assert!(matches!(error, SoloError::Interrupted));
    assert!(!ready.root.path().join("note.txt").exists());
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 0);
    let again = run_tool(&mut ready, true, vec![tool_step()], None).unwrap_err();
    assert!(matches!(again, SoloError::Unreconciled));
    assert!(!ready.root.path().join("note.txt").exists());
    let report = reconcile(
        &mut ready.store,
        ready.lab.root_task,
        &RecoveryObservation {
            workspace: before_workspace(),
            artifact_digests: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(report.effects.len(), 1);
    assert_eq!(report.effects[0].decision, EffectDecision::HoldUnwritten);
    assert_eq!(report.in_flight.len(), 1);
    assert!(!report.in_flight[0].resume);
    assert!(!report.in_flight[0].native);
    let held = run_tool(&mut ready, true, vec![tool_step()], None).unwrap_err();
    assert!(matches!(held, SoloError::Unreconciled));
    reschedule(&mut ready);
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Running
    );
}

#[cfg(target_os = "macos")]
#[test]
fn visible_tool_resumes_only_when_revision_binds_the_artifact() {
    let mut ready = prepare();
    let lease = ready.grant.lease.id;
    let error = run_tool(
        &mut ready,
        true,
        vec![tool_step()],
        Some(FlightInterrupt::AfterToolVisible),
    )
    .unwrap_err();
    assert!(matches!(error, SoloError::Interrupted));
    assert_eq!(
        fs::read(ready.root.path().join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
    let refused = run_tool(
        &mut ready,
        false,
        vec![tool_step(), Ok(AttemptStep::Stop)],
        None,
    )
    .unwrap_err();
    assert!(matches!(refused, SoloError::Unreconciled));
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);

    let flight = ready
        .store
        .schedule_flights(ready.lab.root_task)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let digest = flight.visible_digest.unwrap();
    let wrong = HandoffRevision::Commit {
        object_id: "a".repeat(40),
    };
    let disagreed = reconcile(
        &mut ready.store,
        ready.lab.root_task,
        &RecoveryObservation {
            workspace: HandoffWorkspace {
                revision: wrong,
                fingerprint: Sha256Digest(Sha256::digest(b"wrong-revision").into()),
                changes: HandoffChanges::Clean,
            },
            artifact_digests: vec![digest],
        },
    )
    .unwrap();
    assert_eq!(disagreed.effects[0].decision, EffectDecision::Divergent);
    assert!(!disagreed.in_flight[0].resume);
    let still = run_tool(&mut ready, false, vec![tool_step()], None).unwrap_err();
    assert!(matches!(still, SoloError::Unreconciled));
    reschedule(&mut ready);
    assert_eq!(
        ready
            .store
            .attempt_lease(ready.unit.attempt)
            .unwrap()
            .unwrap()
            .id,
        lease
    );

    let revision = HandoffRevision::Commit {
        object_id: "b".repeat(40),
    };
    let agreed = reconcile(
        &mut ready.store,
        ready.lab.root_task,
        &RecoveryObservation {
            workspace: HandoffWorkspace {
                fingerprint: binding_fingerprint(&revision, digest),
                revision,
                changes: HandoffChanges::Clean,
            },
            artifact_digests: vec![digest],
        },
    )
    .unwrap();
    assert_eq!(agreed.effects[0].decision, EffectDecision::Resume);
    assert!(agreed.in_flight[0].resume);
    let result = run_tool(
        &mut ready,
        false,
        vec![tool_step(), Ok(AttemptStep::Stop)],
        None,
    )
    .unwrap();
    assert_eq!(result.disposition, AttemptDisposition::Succeeded);
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
    assert_eq!(
        fs::read(ready.root.path().join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Succeeded
    );
}

#[test]
fn orphan_lease_and_native_inflight_are_not_leased_again() {
    let lab = Lab::new();
    let running = insert_attempt(&lab);
    let orphan = insert_attempt(&lab);
    let mut store = lab.open();
    let lease = LeaseId::generate();
    let dispatch = ReservationId::generate();
    store
        .connection()
        .execute(
            "INSERT INTO attempt_leases
                (attempt_id, lease_id, worker, acquired_at_ms, heartbeat_at_ms, expires_at_ms)
             VALUES (?1, ?2, 'native', ?3, ?3, ?4)",
            (
                running.attempt.to_string(),
                lease.to_string(),
                T0.unix_millis(),
                T1.unix_millis(),
            ),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO schedule_nodes (
                root_task_id, node_id, state, attempt_id, lease_id, reservation_id, worker,
                dispatched, cancel_requested, critical, updated_at_ms
             ) VALUES (?1, ?2, 'running', ?3, ?4, NULL, 'native', 1, 0, 0, ?5)",
            (
                lab.root_task.to_string(),
                running.node.to_string(),
                running.attempt.to_string(),
                lease.to_string(),
                T0.unix_millis(),
            ),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO dispatch_reservations (
                id, root_task_id, node_id, attempt_id, lease_id, worker, critical, status,
                created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'native', 0, 'dispatched', ?6)",
            (
                dispatch.to_string(),
                lab.root_task.to_string(),
                running.node.to_string(),
                running.attempt.to_string(),
                lease.to_string(),
                T0.unix_millis(),
            ),
        )
        .unwrap();
    let session = SessionId::generate();
    store
        .connection()
        .execute(
            "INSERT INTO sessions
                (id, work_unit_id, root_task_id, predecessor_id, created_at_ms, native_ref_json)
             VALUES (?1, ?2, ?3, NULL, 0, '{\"native\":true}')",
            (
                session.to_string(),
                running.work.to_string(),
                lab.root_task.to_string(),
            ),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "UPDATE attempts SET session_id = ?1 WHERE id = ?2",
            (session.to_string(), running.attempt.to_string()),
        )
        .unwrap();
    let stray = store
        .acquire_attempt_lease(orphan.attempt, "stray", T0, T1)
        .unwrap()
        .unwrap();
    let plan = plan_for(&lab, &running);
    let report = reconcile(
        &mut store,
        lab.root_task,
        &RecoveryObservation {
            workspace: before_workspace(),
            artifact_digests: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(report.orphans_released, vec![orphan.attempt]);
    assert!(store.attempt_lease(orphan.attempt).unwrap().is_none());
    assert!(!store.heartbeat_attempt_lease(&stray, T0, T1).unwrap());
    assert_eq!(report.in_flight.len(), 1);
    assert!(report.in_flight[0].native);
    assert!(!report.in_flight[0].resume);
    assert!(report.effects.is_empty());
    assert_eq!(report.in_flight[0].attempt, running.attempt);
    let outcome = schedule(
        &mut store,
        None,
        ScheduleRequest {
            plan: &plan,
            parent: &StrategyParentCaps::default(),
            pool: WorkerPoolBounds {
                capacity: NonZeroU32::new(2).unwrap(),
                critical_reserve: 0,
            },
            worker: "worker-a",
            now: T0,
            lease_expires_at: T1,
            admissions: &[NodeAdmission {
                node: running.node,
                attempt: running.attempt,
                work_unit: running.work,
                critical: false,
                reservation: None,
            }],
        },
    )
    .unwrap();
    assert!(outcome.granted.is_empty());
    assert!(outcome.resumed.is_empty());
    assert_eq!(outcome.in_flight, vec![running.node]);
    assert_eq!(
        store.attempt_lease(running.attempt).unwrap().unwrap().id,
        lease
    );
}

fn insert_attempt(lab: &Lab) -> Unit {
    let unit = Unit {
        node: StrategyNodeId::generate(),
        attempt: AttemptId::generate(),
        work: WorkUnitId::generate(),
        criterion: AcceptanceCriterionId::generate(),
    };
    let store = lab.open();
    store
        .connection()
        .execute(
            "INSERT INTO work_units
                (id, root_task_id, parent_id, objective, created_at_ms, state_json)
             VALUES (?1, ?2, NULL, 'unit', 0, NULL)",
            (unit.work.to_string(), lab.root_task.to_string()),
        )
        .unwrap();
    store
        .connection()
        .execute(
            "INSERT INTO attempts
                (id, work_unit_id, root_task_id, session_id, created_at_ms, state_json)
             VALUES (?1, ?2, ?3, NULL, 0, NULL)",
            (
                unit.attempt.to_string(),
                unit.work.to_string(),
                lab.root_task.to_string(),
            ),
        )
        .unwrap();
    unit
}

fn plan_for(lab: &Lab, unit: &Unit) -> StrategyPlan {
    let node = StrategyNode {
        id: unit.node,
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
            agents: NonZeroU32::MIN,
        }],
        dependencies: Vec::new(),
        acceptance: vec![unit.criterion],
        budget: budget(),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "kept".into(),
            criterion_id: unit.criterion,
        }],
        stop_conditions: vec![StopCondition::Success],
        resources: Vec::new(),
    };
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: lab.root_task,
        entry_nodes: vec![node.id],
        nodes: vec![node],
        budget: budget(),
        stop_conditions: vec![StopCondition::Success],
    }
}
