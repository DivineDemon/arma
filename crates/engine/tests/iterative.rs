//! P14.05: a failing check produces a targeted next attempt. The same failed
//! premise stops the loop instead of scheduling another one.

use std::{
    fs,
    num::{NonZeroU32, NonZeroU64, NonZeroUsize},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use arma_domain::{
    AcceptanceCriterionId, AdapterKind, AttemptId, AttemptState, EvidenceRequirement,
    ExecutionStyle, ModelId, ModelRoute, NodeRole, NodeScheduleState, ProjectId, ProviderAccountId,
    ProviderId, Role, RoleBudget, RolePolicy, RootTaskId, SchemaVersion, Sha256Digest,
    StopCondition, StrategyBudget, StrategyNode, StrategyNodeId, StrategyParentCaps, StrategyPlan,
    UtcTimestamp, WorkUnitId,
};
#[cfg(target_os = "macos")]
use arma_domain::{
    AttemptOutcome, EventPayload, EventStreamId, StrategyKind, TaskPhase, TaskState,
    VerificationVerdict,
};
#[cfg(target_os = "macos")]
use arma_engine::iterative::{
    DiagnosisKind, LoopPhase, LoopResult, MeasurableProgress, ProgressEvaluator, ProgressHooks,
};
use arma_engine::{
    iterative::{
        FingerprintProgress, LoopEnvironment, LoopError, LoopRequest, LoopSchedule, LoopStop,
        run_iterative_loop,
    },
    scheduler::{self, NodeAdmission, ScheduleRequest, schedule},
    solo::{AttemptAdapter, AttemptAdapterError, AttemptStep, AttemptTurn, ExecutableCheck},
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Command, Grants},
    sandbox::{Route, Scope},
    subprocess::{Cancellation, Limits},
    tools::ToolRegistry,
};
#[cfg(target_os = "macos")]
use arma_runtime::{paths::edits, project_tools};
use arma_store::{StateDirs, Store, WorkerPoolBounds};
use serde_json::json;
use sha2::{Digest, Sha256};

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_000);
const PROVE: &str = "set -e\nIFS= read -r line < note.txt\n[ \"$line\" = \"loop-proof\" ]\nprintf '%s\\n' \"$line\"\n";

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
}

#[derive(Clone, Copy)]
enum ScriptMode {
    Fix,
    #[cfg(target_os = "macos")]
    Repeat,
    #[cfg(target_os = "macos")]
    Keep,
}

struct Script {
    mode: ScriptMode,
    write_next: bool,
    objectives: Vec<String>,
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
                 VALUES (?1, ?2, 'revise until the note proves', 0, NULL)",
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

impl AttemptAdapter for Script {
    fn kind(&self) -> AdapterKind {
        AdapterKind::DirectModel
    }

    fn next_step(&mut self, turn: &AttemptTurn) -> Result<AttemptStep, AttemptAdapterError> {
        if !self.write_next {
            self.write_next = true;
            return Ok(AttemptStep::Stop);
        }
        self.objectives.push(turn.objective.clone());
        self.write_next = false;
        let targeted = turn.objective.contains("targeted fix:");
        let arguments = match (self.mode, targeted) {
            (ScriptMode::Fix, true) => write_existing("loop-proof\n", "wrong\n"),
            #[cfg(target_os = "macos")]
            (ScriptMode::Repeat, true) => write_existing("wrong\n", "wrong\n"),
            #[cfg(target_os = "macos")]
            (ScriptMode::Keep, _) => write_absent("kept\n"),
            (_, false) => write_absent("wrong\n"),
        };
        Ok(AttemptStep::Tool {
            name: "write".into(),
            arguments,
        })
    }
}

fn budget(attempts: u64) -> StrategyBudget {
    StrategyBudget {
        token_ceiling: None,
        attempt_ceiling: NonZeroU64::new(attempts),
        time_ms_ceiling: None,
        spend: RoleBudget::Inherit {},
    }
}

fn stops(escalate: bool) -> Vec<StopCondition> {
    let mut stops = vec![
        StopCondition::Success,
        StopCondition::Stagnation,
        StopCondition::BudgetExhausted,
        StopCondition::Cancel,
    ];
    if escalate {
        stops.push(StopCondition::Escalation);
    }
    stops
}

fn loop_node(unit: &Unit, attempts: u64, escalate: bool) -> StrategyNode {
    StrategyNode {
        id: unit.node,
        style: ExecutionStyle::Loop,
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
        dependencies: Vec::new(),
        acceptance: vec![unit.criterion],
        budget: budget(attempts),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "note.txt prints loop-proof".into(),
            criterion_id: unit.criterion,
        }],
        stop_conditions: stops(escalate),
        resources: Vec::new(),
    }
}

fn plan_of(root_task: RootTaskId, node: StrategyNode) -> StrategyPlan {
    let stop_conditions = node.stop_conditions.clone();
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root_task,
        entry_nodes: vec![node.id],
        nodes: vec![node],
        budget: budget(8),
        stop_conditions,
    }
}

fn insert_unit(lab: &Lab) -> Unit {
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
    unit
}

fn prepare(attempts: u64, escalate: bool) -> Ready {
    let lab = Lab::new();
    let unit = insert_unit(&lab);
    let plan = plan_of(lab.root_task, loop_node(&unit, attempts, escalate));
    let root = Arc::new(ProjectRoot::discover(lab.project, &lab.repo, Vec::new()).unwrap());
    let store = lab.open();
    Ready {
        lab,
        store,
        root,
        unit,
        plan,
    }
}

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fake".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("scripted".into()),
    }
}

#[cfg(target_os = "macos")]
fn tool_digest() -> Sha256Digest {
    Sha256Digest(Sha256::digest(b"p14.05").into())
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
        stdout_contains: "loop-proof".into(),
    }
}

fn write_absent(content: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "path": "note.txt",
        "expected": {"kind": "absent"},
        "content": content,
    }))
    .unwrap()
}

fn write_existing(content: &str, previous: &str) -> Vec<u8> {
    let sha256 = Sha256Digest(Sha256::digest(previous.as_bytes()).into());
    serde_json::to_vec(&json!({
        "path": "note.txt",
        "expected": {"kind": "existing", "sha256": sha256},
        "content": content,
    }))
    .unwrap()
}

#[cfg(target_os = "macos")]
fn run(
    ready: &mut Ready,
    mode: ScriptMode,
    cancel_after_effects: Option<NonZeroUsize>,
) -> (LoopResult, Script) {
    let progress = FingerprintProgress;
    run_with(ready, mode, cancel_after_effects, &progress)
}

#[cfg(target_os = "macos")]
fn run_with(
    ready: &mut Ready,
    mode: ScriptMode,
    cancel_after_effects: Option<NonZeroUsize>,
    evaluator: &dyn ProgressEvaluator,
) -> (LoopResult, Script) {
    let digest = tool_digest();
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, ready.root.clone(), digest).unwrap();
    let root = ready.root.clone();
    let project = ready.lab.project;
    let grants = move || Grants {
        read: vec![root.path().into()],
        write: vec![root.path().into()],
        execute: vec![prove(&root)],
        tool: vec![
            project_tools::identity("write", digest),
            project_tools::identity("patch", digest),
        ],
        ..Grants::default()
    };
    let check = check_for(ready);
    let mut script = Script {
        mode,
        write_next: true,
        objectives: Vec::new(),
    };
    let cancel = Cancellation::default();
    let parent = StrategyParentCaps::default();
    let result = run_iterative_loop(
        &mut ready.store,
        None,
        LoopRequest {
            plan: &ready.plan,
            node: ready.unit.node,
            first_attempt: ready.unit.attempt,
            work_unit: ready.unit.work,
            critical: false,
            schedule: LoopSchedule {
                parent: &parent,
                pool: WorkerPoolBounds {
                    capacity: NonZeroU32::MIN,
                    critical_reserve: 0,
                },
                worker: "worker-a",
                started_at: T0,
                lease_ms: 4_000,
            },
            route: route(),
            objective: "Write note.txt and prove the line.".into(),
            adapter: &mut script,
            environment: LoopEnvironment {
                registry: &registry,
                root: &ready.root,
                project_id: project,
                grants: &grants,
            },
            checks: std::slice::from_ref(&check),
            cancel: &cancel,
            max_calls: NonZeroUsize::new(4).unwrap(),
            cancel_after_effects,
            evaluator,
        },
    )
    .unwrap();
    (result, script)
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

#[cfg(target_os = "macos")]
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

fn attempt_count(store: &Store, root: RootTaskId) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT count(*) FROM attempts WHERE root_task_id = ?1",
            [root.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[cfg(target_os = "macos")]
fn root_untouched(store: &Store, root: RootTaskId) {
    let state: Option<String> = store
        .connection()
        .query_row(
            "SELECT state_json FROM root_tasks WHERE id = ?1",
            [root.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(state.is_none());
}

#[cfg(target_os = "macos")]
fn phases() -> Vec<LoopPhase> {
    vec![
        LoopPhase::Plan,
        LoopPhase::Act,
        LoopPhase::Observe,
        LoopPhase::Test,
        LoopPhase::Diagnose,
        LoopPhase::Revise,
    ]
}

#[test]
fn a_direct_node_is_rejected_before_a_grant() {
    let mut ready = prepare(4, false);
    ready.plan.nodes[0].style = ExecutionStyle::Direct;
    ready.plan.nodes[0].stop_conditions = vec![StopCondition::Success];
    ready.plan.stop_conditions = vec![StopCondition::Success];
    let registry = ToolRegistry::default();
    let grants = || Grants::default();
    let cancel = Cancellation::default();
    let parent = StrategyParentCaps::default();
    let progress = FingerprintProgress;
    let mut script = Script {
        mode: ScriptMode::Fix,
        write_next: true,
        objectives: Vec::new(),
    };
    let error = run_iterative_loop(
        &mut ready.store,
        None,
        LoopRequest {
            plan: &ready.plan,
            node: ready.unit.node,
            first_attempt: ready.unit.attempt,
            work_unit: ready.unit.work,
            critical: false,
            schedule: LoopSchedule {
                parent: &parent,
                pool: WorkerPoolBounds {
                    capacity: NonZeroU32::MIN,
                    critical_reserve: 0,
                },
                worker: "worker-a",
                started_at: T0,
                lease_ms: 4_000,
            },
            route: route(),
            objective: "direct".into(),
            adapter: &mut script,
            environment: LoopEnvironment {
                registry: &registry,
                root: &ready.root,
                project_id: ready.lab.project,
                grants: &grants,
            },
            checks: &[],
            cancel: &cancel,
            max_calls: NonZeroUsize::MIN,
            cancel_after_effects: None,
            evaluator: &progress,
        },
    )
    .unwrap_err();
    assert!(matches!(error, LoopError::NotLoop(_)));
    assert!(script.objectives.is_empty());
    assert!(
        ready
            .store
            .schedule_nodes(ready.lab.root_task)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_dispatched_grant_is_left_running() {
    let mut ready = prepare(4, false);
    let parent = StrategyParentCaps::default();
    let outcome = schedule(
        &mut ready.store,
        None,
        ScheduleRequest {
            plan: &ready.plan,
            parent: &parent,
            pool: WorkerPoolBounds {
                capacity: NonZeroU32::MIN,
                critical_reserve: 0,
            },
            worker: "worker-a",
            now: T0,
            lease_expires_at: UtcTimestamp::from_unix_millis(5_000),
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
    scheduler::authorize_dispatch(
        &mut ready.store,
        None,
        ready.lab.root_task,
        ready.unit.node,
        &outcome.granted[0].lease,
        T0,
    )
    .unwrap();
    let registry = ToolRegistry::default();
    let grants = || Grants::default();
    let cancel = Cancellation::default();
    let progress = FingerprintProgress;
    let check = check_for(&ready);
    let mut script = Script {
        mode: ScriptMode::Fix,
        write_next: true,
        objectives: Vec::new(),
    };
    let result = run_iterative_loop(
        &mut ready.store,
        None,
        LoopRequest {
            plan: &ready.plan,
            node: ready.unit.node,
            first_attempt: ready.unit.attempt,
            work_unit: ready.unit.work,
            critical: false,
            schedule: LoopSchedule {
                parent: &parent,
                pool: WorkerPoolBounds {
                    capacity: NonZeroU32::MIN,
                    critical_reserve: 0,
                },
                worker: "worker-a",
                started_at: T0,
                lease_ms: 4_000,
            },
            route: route(),
            objective: "Write note.txt and prove the line.".into(),
            adapter: &mut script,
            environment: LoopEnvironment {
                registry: &registry,
                root: &ready.root,
                project_id: ready.lab.project,
                grants: &grants,
            },
            checks: std::slice::from_ref(&check),
            cancel: &cancel,
            max_calls: NonZeroUsize::MIN,
            cancel_after_effects: None,
            evaluator: &progress,
        },
    )
    .unwrap();
    assert_eq!(result.stop, LoopStop::DeferredDispatched);
    assert!(result.iterations.is_empty());
    assert!(script.objectives.is_empty());
    let node = &ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0];
    assert_eq!(node.state, NodeScheduleState::Running);
    assert!(node.dispatched);
    assert_eq!(
        attempt_state(&ready.store, ready.unit.attempt),
        AttemptState::Running
    );
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn a_failing_check_admits_a_targeted_fix() {
    let mut ready = prepare(4, false);
    let (result, script) = run(&mut ready, ScriptMode::Fix, None);
    assert_eq!(result.stop, LoopStop::Success);
    assert_eq!(result.iterations.len(), 2);
    assert_eq!(result.iterations[0].phases, phases());
    assert_eq!(
        result.iterations[0].disposition,
        arma_engine::solo::AttemptDisposition::Failed
    );
    assert!(result.iterations[0].fingerprint.is_some());
    assert!(!result.iterations[0].repeated_premise);
    assert_eq!(result.iterations[0].progress, ProgressHooks::pending());
    let revision = result.iterations[0].revision.clone().unwrap();
    assert!(revision.contains("targeted fix:"));
    assert!(revision.contains("loop-proof"));
    assert!(revision.contains(&ready.unit.attempt.to_string()));
    assert_eq!(result.iterations[1].objective, revision);
    assert_eq!(script.objectives[1], revision);
    assert!(!script.objectives[0].contains("targeted fix:"));
    assert_eq!(script.objectives.len(), 2);
    assert_eq!(
        result.iterations[1].disposition,
        arma_engine::solo::AttemptDisposition::Succeeded
    );
    assert!(result.iterations[1].revision.is_none());
    assert!(result.iterations[1].fingerprint.is_none());
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"loop-proof\n"
    );
    assert_eq!(
        attempt_state(&ready.store, ready.unit.attempt),
        AttemptState::Finished(AttemptOutcome::Failed { retryable: false })
    );
    assert_eq!(
        attempt_state(&ready.store, result.iterations[1].attempt),
        AttemptState::Finished(AttemptOutcome::Succeeded)
    );
    assert_ne!(result.iterations[1].attempt, ready.unit.attempt);
    assert_eq!(
        work_state(&ready.store, ready.unit.work),
        TaskState::Active(TaskPhase::Verifying)
    );
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Succeeded
    );
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 2);
    root_untouched(&ready.store, ready.lab.root_task);
    let records = ready
        .store
        .replay_stream(EventStreamId::RootTask(ready.lab.root_task))
        .unwrap();
    let verdicts: Vec<_> = records
        .into_iter()
        .filter_map(|event| match event.payload {
            EventPayload::VerificationRecorded(result) => Some(result.verdict),
            _ => None,
        })
        .collect();
    assert_eq!(
        verdicts,
        vec![VerificationVerdict::Failed, VerificationVerdict::Passed]
    );
    assert_eq!(
        ready.plan.nodes[0].strategy_kind(),
        Some(StrategyKind::IterativeLoop)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn the_same_failed_premise_stops_without_another_attempt() {
    let mut ready = prepare(8, false);
    let (result, script) = run(&mut ready, ScriptMode::Repeat, None);
    assert_eq!(result.stop, LoopStop::Stagnation);
    assert_eq!(result.iterations.len(), 2);
    assert!(result.iterations[1].repeated_premise);
    assert!(!result.iterations[1].premise_changed);
    assert_eq!(
        result.iterations[0].fingerprint.as_ref().unwrap().digest,
        result.iterations[1].fingerprint.as_ref().unwrap().digest
    );
    assert!(result.iterations[1].revision.is_none());
    assert_eq!(script.objectives.len(), 2);
    assert!(script.objectives[1].contains("targeted fix:"));
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"wrong\n"
    );
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 2);
    assert_eq!(
        attempt_state(&ready.store, result.iterations[1].attempt),
        AttemptState::Finished(AttemptOutcome::Failed { retryable: false })
    );
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Failed
    );
    assert_eq!(work_state(&ready.store, ready.unit.work), TaskState::Failed);
    root_untouched(&ready.store, ready.lab.root_task);
}

#[cfg(target_os = "macos")]
#[test]
fn a_listed_escalation_stop_is_used_for_the_same_premise() {
    let mut ready = prepare(8, true);
    let (result, script) = run(&mut ready, ScriptMode::Repeat, None);
    assert_eq!(result.stop, LoopStop::Escalation);
    assert_eq!(result.iterations.len(), 2);
    assert!(result.iterations[1].repeated_premise);
    assert_eq!(script.objectives.len(), 2);
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 2);
}

#[cfg(target_os = "macos")]
#[test]
fn the_attempt_ceiling_stops_before_a_second_act() {
    let mut ready = prepare(1, false);
    let (result, script) = run(&mut ready, ScriptMode::Fix, None);
    assert_eq!(result.stop, LoopStop::BudgetExhausted);
    assert_eq!(result.iterations.len(), 1);
    assert!(result.iterations[0].revision.is_none());
    assert!(!result.iterations[0].repeated_premise);
    assert_eq!(script.objectives.len(), 1);
    assert!(!script.objectives[0].contains("targeted fix:"));
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 1);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"wrong\n"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn cancellation_keeps_the_edit_and_does_not_admit_another_attempt() {
    let mut ready = prepare(4, false);
    let (result, script) = run(&mut ready, ScriptMode::Keep, NonZeroUsize::new(1));
    assert_eq!(result.stop, LoopStop::Cancel);
    assert_eq!(result.iterations.len(), 1);
    assert_eq!(script.objectives.len(), 1);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"kept\n"
    );
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 1);
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Cancelled
    );
    assert_eq!(
        work_state(&ready.store, ready.unit.work),
        TaskState::Cancelled
    );
    let records = ready
        .store
        .replay_stream(EventStreamId::RootTask(ready.lab.root_task))
        .unwrap();
    let verdicts: Vec<_> = records
        .into_iter()
        .filter_map(|event| match event.payload {
            EventPayload::VerificationRecorded(result) => Some(result.verdict),
            _ => None,
        })
        .collect();
    assert_eq!(verdicts, vec![VerificationVerdict::Inconclusive]);
}

#[cfg(target_os = "macos")]
#[test]
fn measurable_stagnation_diagnoses_and_names_an_alternate() {
    let mut ready = prepare(8, false);
    let progress = MeasurableProgress;
    let (result, script) = run_with(&mut ready, ScriptMode::Repeat, None, &progress);
    assert_eq!(result.stop, LoopStop::Stagnation);
    assert_eq!(result.iterations.len(), 2);
    assert!(result.iterations[1].repeated_premise);
    assert!(result.iterations[0].diagnosis.is_none());
    assert!(result.iterations[0].progress.alternate_strategy.is_none());
    assert_eq!(
        result.iterations[0].progress.acceptance_delta_millionths,
        Some(0)
    );
    let revision = result.iterations[0].revision.clone().unwrap();
    assert!(revision.contains("measured progress:"));
    assert!(revision.contains("acceptance delta 0 millionths"));
    assert!(!revision.to_lowercase().contains("success"));
    assert_eq!(script.objectives[1], revision);
    let diagnosis = result.iterations[1].diagnosis.clone().unwrap();
    assert_eq!(diagnosis.kind, DiagnosisKind::RepeatedHypothesis);
    assert_eq!(
        diagnosis.alternate_strategy,
        Some(StrategyKind::DependencyGraph)
    );
    assert_eq!(
        result.iterations[1].progress.alternate_strategy,
        Some(MeasurableProgress::ALTERNATE)
    );
    assert_eq!(result.iterations[1].progress.regressed, Some(false));
    assert_eq!(
        result.iterations[1].progress.acceptance_delta_millionths,
        Some(0)
    );
    assert!(result.iterations[1].revision.is_none());
    assert!(
        diagnosis
            .detail
            .contains("repeated failed-premise hypothesis")
    );
    assert_eq!(script.objectives.len(), 2);
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 2);
}
