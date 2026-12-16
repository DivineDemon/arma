//! P14.04: a direct/solo grant runs one adapter attempt through the tool
//! runtime, proves it with a bounded command, and journals the result on the
//! root task. Cancellation keeps the edit.

use std::{
    fs,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    sync::Arc,
};

use arma_domain::{
    AcceptanceCriterionId, AdapterKind, AttemptId, AttemptState, EvidenceRequirement,
    ExecutionStyle, ModelId, ModelRoute, NodeRole, ProjectId, ProviderAccountId, ProviderId, Role,
    RoleBudget, RolePolicy, RootTaskId, SchemaVersion, StopCondition, StrategyBudget, StrategyNode,
    StrategyNodeId, StrategyParentCaps, StrategyPlan, TaskState, UtcTimestamp, WorkUnitId,
};
#[cfg(target_os = "macos")]
use arma_domain::{
    AttemptOutcome, EventPayload, EventStreamId, NodeScheduleState, Sha256Digest, TaskPhase,
    VerificationResult, VerificationVerdict,
};
#[cfg(target_os = "macos")]
use arma_engine::solo::{AttemptDisposition, ExecutableCheck, SoloAttemptResult};
use arma_engine::{
    scheduler::{NodeAdmission, ScheduleGrant, ScheduleRequest, schedule},
    solo::{
        AttemptAdapterError, AttemptStep, ScriptedAttemptAdapter, SoloError, SoloRequest,
        SoloTools, execute_solo,
    },
};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Grants, PermissionPolicy, Subject},
    subprocess::Cancellation,
    tools::{ToolContext, ToolRegistry},
};
#[cfg(target_os = "macos")]
use arma_runtime::{
    paths::edits,
    permissions::Command,
    project_tools,
    sandbox::{Route, Scope},
    subprocess::Limits,
};
use arma_store::{StateDirs, Store, WorkerPoolBounds};
use serde_json::json;
#[cfg(target_os = "macos")]
use sha2::{Digest, Sha256};
#[cfg(target_os = "macos")]
use std::time::Duration;

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_000);
const T1: UtcTimestamp = UtcTimestamp::from_unix_millis(5_000);
#[cfg(target_os = "macos")]
const PROVE: &str = "set -e\nIFS= read -r line < note.txt\n[ \"$line\" = \"solo-proof\" ]\nprintf '%s\\n' \"$line\"\n";

struct Lab {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    project: ProjectId,
    root_task: RootTaskId,
    repo: PathBuf,
}

#[derive(Clone, Copy)]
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
    grant: ScheduleGrant,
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
                 VALUES (?1, ?2, 'edit the note and prove it', 0, NULL)",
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

fn direct_node(unit: &Unit) -> StrategyNode {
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
    }
}

fn plan_of(root_task: RootTaskId, node: StrategyNode) -> StrategyPlan {
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root_task,
        entry_nodes: vec![node.id],
        nodes: vec![node],
        budget: budget(),
        stop_conditions: vec![StopCondition::Success],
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

fn prepare() -> Ready {
    let lab = Lab::new();
    let unit = insert_unit(&lab);
    let plan = plan_of(lab.root_task, direct_node(&unit));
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

#[cfg(target_os = "macos")]
fn tool_digest() -> Sha256Digest {
    Sha256Digest(Sha256::digest(b"p14.04").into())
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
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

fn write_args(content: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "path": "note.txt",
        "expected": {"kind": "absent"},
        "content": content,
    }))
    .unwrap()
}

fn tool_step(content: &str) -> Result<AttemptStep, AttemptAdapterError> {
    Ok(AttemptStep::Tool {
        name: "write".into(),
        arguments: write_args(content),
    })
}

#[cfg(target_os = "macos")]
fn run_attempt(
    ready: &mut Ready,
    kind: AdapterKind,
    steps: Vec<Result<AttemptStep, AttemptAdapterError>>,
    cancel_after_effects: Option<NonZeroUsize>,
) -> (arma_engine::solo::SoloAttemptResult, ScriptedAttemptAdapter) {
    let digest = tool_digest();
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, ready.root.clone(), digest).unwrap();
    let subject = Subject {
        project_id: ready.lab.project,
        task_id: ready.lab.root_task,
        attempt_id: ready.unit.attempt,
        lease_id: ready.grant.lease.id,
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![ready.root.path().into()],
            write: vec![ready.root.path().into()],
            execute: vec![prove(&ready.root)],
            tool: vec![
                project_tools::identity("write", digest),
                project_tools::identity("patch", digest),
            ],
            ..Grants::default()
        },
    )
    .unwrap();
    let check = check_for(ready);
    let mut adapter = ScriptedAttemptAdapter::new(kind, steps);
    let cancel = Cancellation::default();
    let result = execute_solo(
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
                context: ToolContext {
                    policy: &policy,
                    subject,
                },
                root: &ready.root,
            },
            checks: std::slice::from_ref(&check),
            cancel: &cancel,
            max_calls: NonZeroUsize::new(4).unwrap(),
            cancel_after_effects,
            workspace: arma_engine::recovery::unborn_workspace(),
            interrupt: None,
        },
    )
    .unwrap();
    (result, adapter)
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

#[cfg(target_os = "macos")]
fn verifications(store: &Store, root: RootTaskId) -> Vec<VerificationResult> {
    store
        .replay_stream(EventStreamId::RootTask(root))
        .unwrap()
        .into_iter()
        .filter_map(|event| match event.payload {
            EventPayload::VerificationRecorded(result) => Some(result),
            _ => None,
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn artifact_with<'a>(result: &'a VerificationResult, method: &str) -> &'a arma_domain::ArtifactRef {
    result
        .evidence
        .iter()
        .find(|artifact| artifact.provenance.method == method)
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

#[test]
fn a_loop_node_is_rejected_before_dispatch() {
    let mut ready = prepare();
    let mut node = direct_node(&ready.unit);
    node.style = ExecutionStyle::Loop;
    node.stop_conditions.push(StopCondition::Stagnation);
    let mut plan = ready.plan.clone();
    plan.nodes[0] = node;
    plan.stop_conditions.push(StopCondition::Stagnation);
    let registry = ToolRegistry::default();
    let subject = Subject {
        project_id: ready.lab.project,
        task_id: ready.lab.root_task,
        attempt_id: ready.unit.attempt,
        lease_id: ready.grant.lease.id,
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![ready.root.path().into()],
            write: vec![ready.root.path().into()],
            ..Grants::default()
        },
    )
    .unwrap();
    let mut adapter = ScriptedAttemptAdapter::new(AdapterKind::DirectModel, Vec::new());
    let cancel = Cancellation::default();
    let error = execute_solo(
        &mut ready.store,
        None,
        SoloRequest {
            plan: &plan,
            grant: &ready.grant,
            now: T0,
            route: route(),
            objective: "loop".into(),
            adapter: &mut adapter,
            tools: SoloTools {
                registry: &registry,
                context: ToolContext {
                    policy: &policy,
                    subject,
                },
                root: &ready.root,
            },
            checks: &[],
            cancel: &cancel,
            max_calls: NonZeroUsize::MIN,
            cancel_after_effects: None,
            workspace: arma_engine::recovery::unborn_workspace(),
            interrupt: None,
        },
    )
    .unwrap_err();
    assert!(matches!(error, SoloError::NotSolo(_)));
    assert!(
        !ready
            .store
            .schedule_grant(ready.lab.root_task, ready.unit.node)
            .unwrap()
            .unwrap()
            .dispatched
    );
}

#[test]
fn an_incomplete_contract_does_not_consume_dispatch() {
    let mut ready = prepare();
    let registry = ToolRegistry::default();
    let subject = Subject {
        project_id: ready.lab.project,
        task_id: ready.lab.root_task,
        attempt_id: ready.unit.attempt,
        lease_id: ready.grant.lease.id,
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![ready.root.path().into()],
            write: vec![ready.root.path().into()],
            ..Grants::default()
        },
    )
    .unwrap();
    let mut adapter =
        ScriptedAttemptAdapter::new(AdapterKind::DirectModel, vec![tool_step("solo-proof\n")]);
    let cancel = Cancellation::default();
    let error = execute_solo(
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
                context: ToolContext {
                    policy: &policy,
                    subject,
                },
                root: &ready.root,
            },
            checks: &[],
            cancel: &cancel,
            max_calls: NonZeroUsize::MIN,
            cancel_after_effects: None,
            workspace: arma_engine::recovery::unborn_workspace(),
            interrupt: None,
        },
    )
    .unwrap_err();
    assert!(matches!(error, SoloError::Contract));
    let grant = ready
        .store
        .schedule_grant(ready.lab.root_task, ready.unit.node)
        .unwrap()
        .unwrap();
    assert!(!grant.dispatched);
    assert_eq!(
        attempt_state(&ready.store, ready.unit.attempt),
        AttemptState::Running
    );
    assert!(adapter.turns.is_empty());
    assert!(!ready.lab.repo.join("note.txt").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn direct_edit_and_command_return_to_the_root_task() {
    let mut ready = prepare();
    let (result, adapter) = run_attempt(
        &mut ready,
        AdapterKind::DirectModel,
        vec![tool_step("solo-proof\n"), Ok(AttemptStep::Stop)],
        None,
    );
    assert_eq!(result.disposition, AttemptDisposition::Succeeded);
    assert_eq!(result.adapter, AdapterKind::DirectModel);
    assert_eq!(adapter.turns.len(), 2);
    assert_eq!(adapter.turns[0].attempt, ready.unit.attempt);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(
        attempt_state(&ready.store, ready.unit.attempt),
        AttemptState::Finished(AttemptOutcome::Succeeded)
    );
    assert_eq!(
        work_state(&ready.store, ready.unit.work),
        TaskState::Active(TaskPhase::Verifying)
    );
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Succeeded
    );
    root_untouched(&ready.store, ready.lab.root_task);
    let records = verifications(&ready.store, ready.lab.root_task);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].verdict, VerificationVerdict::Passed);
    assert_eq!(records[0].criterion_id, ready.unit.criterion);
    assert_eq!(records[0].verifier_attempt_id, ready.unit.attempt);
    assert_eq!(records[0].root_task_id, ready.lab.root_task);
    let stdout = artifact_with(&records[0], "solo.bounded_command.stdout");
    let proof = ready.store.read_artifact(stdout).unwrap();
    assert!(
        proof
            .windows(b"solo-proof".len())
            .any(|window| window == b"solo-proof")
    );
    let preserved = artifact_with(&records[0], "solo.preserved_edit");
    assert_eq!(
        ready.store.read_artifact(preserved).unwrap(),
        b"solo-proof\n"
    );
    let stored = artifact_with(&records[0], "solo.attempt_result");
    let parsed: SoloAttemptResult =
        serde_json::from_slice(&ready.store.read_artifact(stored).unwrap()).unwrap();
    assert_eq!(parsed.disposition, AttemptDisposition::Succeeded);
    assert_eq!(parsed.evidence[0].key, "proof");
    assert_eq!(parsed.evidence[0].criterion_id, ready.unit.criterion);
}

#[cfg(target_os = "macos")]
#[test]
fn cancellation_preserves_the_edit_and_does_not_start_another_attempt() {
    let mut ready = prepare();
    let (result, adapter) = run_attempt(
        &mut ready,
        AdapterKind::NativeAgent,
        vec![
            tool_step("solo-proof\n"),
            tool_step("replaced\n"),
            Ok(AttemptStep::Stop),
        ],
        NonZeroUsize::new(1),
    );
    assert_eq!(result.disposition, AttemptDisposition::Cancelled);
    assert_eq!(result.adapter, AdapterKind::NativeAgent);
    assert_eq!(adapter.remaining(), 2);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(
        attempt_state(&ready.store, ready.unit.attempt),
        AttemptState::Finished(AttemptOutcome::Cancelled)
    );
    assert_eq!(
        work_state(&ready.store, ready.unit.work),
        TaskState::Cancelled
    );
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Cancelled
    );
    let records = verifications(&ready.store, ready.lab.root_task);
    assert_eq!(records[0].verdict, VerificationVerdict::Inconclusive);
    let preserved = artifact_with(&records[0], "solo.preserved_edit");
    assert_eq!(
        ready.store.read_artifact(preserved).unwrap(),
        b"solo-proof\n"
    );
    assert!(
        records[0]
            .evidence
            .iter()
            .all(|artifact| artifact.provenance.method != "solo.bounded_command.stdout")
    );

    let again = schedule(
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
            now: T1,
            lease_expires_at: UtcTimestamp::from_unix_millis(9_000),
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
    assert!(again.granted.is_empty());
    assert!(again.resumed.is_empty());
    assert!(again.in_flight.is_empty());
    assert_eq!(attempt_count(&ready.store, ready.lab.root_task), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn failed_assertion_keeps_the_edit_and_fails_the_attempt() {
    let mut ready = prepare();
    let (result, _) = run_attempt(
        &mut ready,
        AdapterKind::DirectModel,
        vec![tool_step("wrong\n"), Ok(AttemptStep::Stop)],
        None,
    );
    assert_eq!(result.disposition, AttemptDisposition::Failed);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"wrong\n"
    );
    assert_eq!(
        attempt_state(&ready.store, ready.unit.attempt),
        AttemptState::Finished(AttemptOutcome::Failed { retryable: false })
    );
    assert_eq!(work_state(&ready.store, ready.unit.work), TaskState::Failed);
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Failed
    );
    let records = verifications(&ready.store, ready.lab.root_task);
    assert_eq!(records[0].verdict, VerificationVerdict::Failed);
    let preserved = artifact_with(&records[0], "solo.preserved_edit");
    assert_eq!(ready.store.read_artifact(preserved).unwrap(), b"wrong\n");
    root_untouched(&ready.store, ready.lab.root_task);
}
