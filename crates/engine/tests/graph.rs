//! P14.08: graph execution runs direct units in ready-set order, keeps a
//! failed branch from starting its dependent, lets an unrelated branch finish,
//! retries only the failed unit, and merges then reverifies edges before a join.
//!
//! Cases that launch a local shell use the macOS seatbelt. Rejection before
//! dispatch runs on every host.

#[cfg(target_os = "macos")]
use std::num::NonZeroU64;
use std::{
    collections::HashMap,
    fs,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use arma_domain::{
    AdapterKind, Confidence, HandoffWorkspace, ModelId, ModelRoute, ProjectId, ProviderAccountId,
    ProviderId, RootTaskId, Sha256Digest, StrategyNodeId, StrategyParentCaps, UtcTimestamp,
};
#[cfg(target_os = "macos")]
use arma_domain::{
    EventPayload, EventStreamId, HandoffChanges, HandoffRevision, NodeScheduleState, TaskPhase,
    TaskState, VerificationVerdict, WorkUnitId,
};
use arma_engine::{
    graph::{GraphError, GraphExecution, GraphRequest, GraphTools, execute_graph},
    recovery::FlightInterrupt,
    solo::{
        AttemptAdapter, AttemptAdapterError, AttemptStep, ExecutableCheck, ScriptedAttemptAdapter,
    },
};
#[cfg(target_os = "macos")]
use arma_engine::{
    graph::{ReplanReason, UnitStatus, negative_evidence_key},
    recovery::{
        EffectDecision, RecoveryError, RecoveryObservation, admit_effect, binding_fingerprint,
        reconcile,
    },
    solo::AttemptDisposition,
};
use arma_intelligence::{
    AcceptanceContract, AcceptanceCriterion, Ambiguity, ClassifyDisposition, Complexity,
    DecompositionPotential, GraphPlan, GraphPlanRequest, NegativeCase, NegativeKind,
    RequirementConstraint, RequirementsContract, RiskLevel, TaskProfile, TaskType, Uncertainty,
    UserGround, plan_graph,
};
use arma_runtime::{
    paths::{ProjectRoot, edits},
    permissions::{Command, Grants},
    project_tools,
    sandbox::{Route, Scope},
    subprocess::{Cancellation, Limits},
    tools::ToolRegistry,
};
#[cfg(target_os = "macos")]
use arma_store::{FlightKind, FlightOpen, FlightRecord};
use arma_store::{StateDirs, Store, WorkerPoolBounds};
use serde_json::json;
use sha2::{Digest, Sha256};

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_000);
const LEASE_MS: u64 = 4_000;

struct Lab {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    project: ProjectId,
    root_task: RootTaskId,
    repo: PathBuf,
}

struct Ready {
    lab: Lab,
    store: Store,
    root: Arc<ProjectRoot>,
    graph: GraphPlan,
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
                 VALUES (?1, ?2, 'write the branches and merge them', 0, NULL)",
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

fn profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Moderate,
        risk: RiskLevel::Elevated,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: vec![],
        decomposition: DecompositionPotential::Parallel,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec![],
    }
}

fn contracts(negative: Option<NegativeCase>) -> (RequirementsContract, AcceptanceContract) {
    let must = [
        ("A", "Write branch-a.txt so its first line is branch-a."),
        ("B", "Write branch-b.txt so its first line is branch-b."),
        (
            "M",
            "Write merged.txt so its first line is merged. The merge depends on A and depends on B.",
        ),
    ];
    let requirements = RequirementsContract {
        original_request: "Write the branch files and the merged file.".into(),
        user_intent: "Write the branch files and the merged file.".into(),
        must: must
            .iter()
            .map(|(id, statement)| RequirementConstraint {
                id: (*id).into(),
                statement: (*statement).into(),
                ground: UserGround::User,
            })
            .collect(),
        should: vec![],
        out_of_scope: vec![],
        scenarios: vec![],
        assumptions: vec![],
        dependencies: vec![],
        nonfunctional: vec![],
    };
    let acceptance = AcceptanceContract {
        criteria: must
            .iter()
            .map(|(id, statement)| AcceptanceCriterion {
                id: format!("AC-{id}"),
                requirement_id: (*id).into(),
                outcome: (*statement).into(),
                test_method: "Run the unit command and require the expected line.".into(),
                evidence: "process stdout contains the expected line".into(),
            })
            .collect(),
        negative_cases: negative.into_iter().collect(),
    };
    (requirements, acceptance)
}

fn prepare(negative: Option<NegativeCase>) -> Ready {
    let lab = Lab::new();
    let profile = profile();
    let (requirements, acceptance) = contracts(negative);
    let graph = plan_graph(GraphPlanRequest {
        root_task_id: lab.root_task,
        objective: "Write the branch files and the merged file.",
        requirements: &requirements,
        acceptance: &acceptance,
        profile: Some(&profile),
        parent: &StrategyParentCaps::default(),
    })
    .unwrap();
    assert_eq!(
        graph
            .units
            .iter()
            .map(|unit| unit.key.as_str())
            .collect::<Vec<_>>(),
        ["A", "B", "M"]
    );
    let root = Arc::new(ProjectRoot::discover(lab.project, &lab.repo, Vec::new()).unwrap());
    let store = lab.open();
    Ready {
        lab,
        store,
        root,
        graph,
    }
}

#[cfg(target_os = "macos")]
fn raise_attempts(graph: &mut GraphPlan, key: &str, attempts: u64) {
    let node = unit(graph, key).node_id;
    let ceiling = NonZeroU64::new(attempts).unwrap();
    for candidate in &mut graph.plan.nodes {
        if candidate.id == node {
            candidate.budget.attempt_ceiling = Some(ceiling);
        }
    }
    graph.plan.validate(&StrategyParentCaps::default()).unwrap();
}

fn unit<'a>(graph: &'a GraphPlan, key: &str) -> &'a arma_intelligence::PlannedWorkUnit {
    graph.units.iter().find(|unit| unit.key == key).unwrap()
}

fn node_of(graph: &GraphPlan, key: &str) -> StrategyNodeId {
    unit(graph, key).node_id
}

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fake".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("scripted".into()),
    }
}

fn tool_digest() -> arma_domain::Sha256Digest {
    arma_domain::Sha256Digest(Sha256::digest(b"p14.08").into())
}

fn shell(root: &ProjectRoot, script: &str) -> Command {
    Command {
        executable: "/bin/bash".into(),
        working_dir: root.path().into(),
        args: vec![
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            script.into(),
        ],
    }
}

fn line_script(file: &str, line: &str) -> String {
    format!(
        "set -e\nIFS= read -r line < {file}\n[ \"$line\" = \"{line}\" ]\nprintf '%s\\n' \"$line\"\n"
    )
}

fn line_check(
    root: &ProjectRoot,
    criterion: arma_domain::AcceptanceCriterionId,
    key: &str,
    file: &str,
    line: &str,
) -> ExecutableCheck {
    ExecutableCheck {
        criterion_id: criterion,
        evidence_key: key.into(),
        command: shell(root, &line_script(file, line)),
        scope: Scope {
            route: Route::LocalShell,
            read: vec![file.into()],
            write: Vec::new(),
            requires_network: false,
        },
        limits: Limits {
            timeout: Duration::from_secs(3),
            stdout_bytes: 512,
            stderr_bytes: 2048,
        },
        stdout_contains: line.into(),
    }
}

#[cfg(target_os = "macos")]
fn printf_check(
    root: &ProjectRoot,
    criterion: arma_domain::AcceptanceCriterionId,
    key: &str,
    printed: &str,
    expected: &str,
) -> ExecutableCheck {
    ExecutableCheck {
        criterion_id: criterion,
        evidence_key: key.into(),
        command: shell(root, &format!("printf '%s\\n' {printed}\n")),
        scope: Scope {
            route: Route::LocalShell,
            read: Vec::new(),
            write: Vec::new(),
            requires_network: false,
        },
        limits: Limits {
            timeout: Duration::from_secs(3),
            stdout_bytes: 512,
            stderr_bytes: 2048,
        },
        stdout_contains: expected.into(),
    }
}

fn write_step(path: &str, content: &str) -> Result<AttemptStep, AttemptAdapterError> {
    Ok(AttemptStep::Tool {
        name: "write".into(),
        arguments: serde_json::to_vec(&json!({
            "path": path,
            "expected": {"kind": "absent"},
            "content": content,
        }))
        .unwrap(),
    })
}

fn stop() -> Result<AttemptStep, AttemptAdapterError> {
    Ok(AttemptStep::Stop)
}

fn script(steps: Vec<Result<AttemptStep, AttemptAdapterError>>) -> Box<dyn AttemptAdapter> {
    Box::new(ScriptedAttemptAdapter::new(AdapterKind::DirectModel, steps))
}

fn checks_for(
    ready: &Ready,
    negative: Option<ExecutableCheck>,
) -> HashMap<StrategyNodeId, Vec<ExecutableCheck>> {
    let mut negative = negative;
    let mut checks = HashMap::new();
    for (key, file, line) in [
        ("A", "branch-a.txt", "branch-a"),
        ("B", "branch-b.txt", "branch-b"),
        ("M", "merged.txt", "merged"),
    ] {
        let planned = unit(&ready.graph, key);
        let mut node_checks = vec![line_check(
            &ready.root,
            planned.criteria[0].criterion_id,
            &planned.criteria[0].id,
            file,
            line,
        )];
        if key == "B"
            && let Some(extra) = negative.take()
        {
            node_checks.push(extra);
        }
        checks.insert(planned.node_id, node_checks);
    }
    checks
}

fn run(
    ready: &mut Ready,
    adapters: &mut HashMap<StrategyNodeId, Box<dyn AttemptAdapter>>,
    checks: &HashMap<StrategyNodeId, Vec<ExecutableCheck>>,
    scripts: &[String],
    lease_ms: u64,
    before_reverify: Option<&mut dyn FnMut(StrategyNodeId)>,
) -> Result<GraphExecution, GraphError> {
    run_observed(
        ready,
        adapters,
        checks,
        scripts,
        lease_ms,
        arma_engine::recovery::unborn_workspace(),
        None,
        before_reverify,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "fixture exposes execution and fault-injection inputs"
)]
fn run_observed(
    ready: &mut Ready,
    adapters: &mut HashMap<StrategyNodeId, Box<dyn AttemptAdapter>>,
    checks: &HashMap<StrategyNodeId, Vec<ExecutableCheck>>,
    scripts: &[String],
    lease_ms: u64,
    workspace: arma_domain::HandoffWorkspace,
    interrupt: Option<arma_engine::recovery::FlightInterrupt>,
    before_reverify: Option<&mut dyn FnMut(StrategyNodeId)>,
) -> Result<GraphExecution, GraphError> {
    let digest = tool_digest();
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, ready.root.clone(), digest).unwrap();
    let root = ready.root.clone();
    let project = ready.lab.project;
    let scripts: Vec<String> = scripts.to_vec();
    let grants = move || Grants {
        read: vec![root.path().into()],
        write: vec![root.path().into()],
        execute: scripts.iter().map(|script| shell(&root, script)).collect(),
        tool: vec![
            project_tools::identity("write", digest),
            project_tools::identity("patch", digest),
        ],
        ..Grants::default()
    };
    let parent = StrategyParentCaps::default();
    let cancel = Cancellation::default();
    execute_graph(
        &mut ready.store,
        None,
        GraphRequest {
            graph: &ready.graph,
            parent: &parent,
            pool: WorkerPoolBounds {
                capacity: NonZeroU32::new(4).unwrap(),
                critical_reserve: 0,
            },
            worker: "worker-a",
            started_at: T0,
            lease_ms,
            route: route(),
            adapters,
            checks,
            tools: GraphTools {
                registry: &registry,
                root: &ready.root,
                project_id: project,
                grants: &grants,
            },
            cancel: &cancel,
            max_calls: NonZeroUsize::new(4).unwrap(),
            workspace,
            interrupt,
        },
        before_reverify,
    )
}

fn line_scripts() -> Vec<String> {
    vec![
        line_script("branch-a.txt", "branch-a"),
        line_script("branch-b.txt", "branch-b"),
        line_script("merged.txt", "merged"),
    ]
}

fn adapters_success(graph: &GraphPlan) -> HashMap<StrategyNodeId, Box<dyn AttemptAdapter>> {
    let mut adapters = HashMap::new();
    adapters.insert(
        node_of(graph, "A"),
        script(vec![write_step("branch-a.txt", "branch-a\n"), stop()]),
    );
    adapters.insert(
        node_of(graph, "B"),
        script(vec![write_step("branch-b.txt", "branch-b\n"), stop()]),
    );
    adapters.insert(
        node_of(graph, "M"),
        script(vec![write_step("merged.txt", "merged\n"), stop()]),
    );
    adapters
}

#[cfg(target_os = "macos")]
fn status<'a>(execution: &'a GraphExecution, key: &str) -> &'a arma_engine::graph::UnitExecution {
    execution.units.iter().find(|unit| unit.key == key).unwrap()
}

#[cfg(target_os = "macos")]
fn parent_id(store: &Store, work: WorkUnitId) -> Option<String> {
    store
        .connection()
        .query_row(
            "SELECT parent_id FROM work_units WHERE id = ?1",
            [work.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[cfg(target_os = "macos")]
fn attempt_rows(store: &Store, work: WorkUnitId) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT count(*) FROM attempts WHERE work_unit_id = ?1",
            [work.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[cfg(target_os = "macos")]
fn work_json(store: &Store, work: WorkUnitId) -> Option<String> {
    store
        .connection()
        .query_row(
            "SELECT state_json FROM work_units WHERE id = ?1",
            [work.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

#[cfg(target_os = "macos")]
fn schedule_state(
    store: &Store,
    root: RootTaskId,
    node: StrategyNodeId,
) -> Option<NodeScheduleState> {
    store
        .schedule_nodes(root)
        .unwrap()
        .into_iter()
        .find(|record| record.node_id == node)
        .map(|record| record.state)
}

#[cfg(target_os = "macos")]
fn top_level(ready: &Ready, execution: &GraphExecution) {
    for unit in &execution.units {
        assert!(
            parent_id(&ready.store, unit.work_unit).is_none(),
            "{}",
            unit.key
        );
    }
    let recorded = ready
        .store
        .replay_stream(EventStreamId::RootTask(ready.lab.root_task))
        .unwrap();
    let units: Vec<_> = recorded
        .iter()
        .filter_map(|event| match &event.payload {
            EventPayload::WorkUnitRecorded(unit) => Some(unit),
            _ => None,
        })
        .collect();
    assert_eq!(units.len(), 3);
    assert!(units.iter().all(|unit| unit.parent_id.is_none()));
    let state: Option<String> = ready
        .store
        .connection()
        .query_row(
            "SELECT state_json FROM root_tasks WHERE id = ?1",
            [ready.lab.root_task.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(state.is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn branch_failure_blocks_the_dependent_and_the_other_branch_runs() {
    let mut ready = prepare(None);
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    let mut adapters = HashMap::new();
    adapters.insert(branch_a, script(vec![stop()]));
    adapters.insert(
        branch_b,
        script(vec![write_step("branch-b.txt", "branch-b\n"), stop()]),
    );
    adapters.insert(
        merge,
        script(vec![write_step("merged.txt", "merged\n"), stop()]),
    );
    let checks = checks_for(&ready, None);
    let execution = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        None,
    )
    .unwrap();

    assert_eq!(execution.waves.len(), 1);
    assert_eq!(execution.waves[0].granted, vec![branch_a, branch_b]);
    assert!(!execution.started.contains(&merge));
    assert!(execution.integrations.is_empty());

    let failed = status(&execution, "A");
    assert_eq!(failed.status, UnitStatus::Failed);
    assert_eq!(failed.retries, 0);
    assert_eq!(failed.attempts.len(), 1);
    assert_eq!(failed.attempts[0].disposition, AttemptDisposition::Failed);
    assert_eq!(
        failed.attempts[0].verifications[0].criterion_id,
        unit(&ready.graph, "A").criteria[0].criterion_id
    );

    let sibling = status(&execution, "B");
    assert_eq!(sibling.status, UnitStatus::Succeeded);
    assert_eq!(sibling.attempts.len(), 1);
    assert_eq!(sibling.retries, 0);
    assert!(ready.root.path().join("branch-b.txt").is_file());

    let blocked = status(&execution, "M");
    assert_eq!(blocked.status, UnitStatus::Replanned);
    assert!(blocked.attempts.is_empty());
    assert_eq!(attempt_rows(&ready.store, blocked.work_unit), 0);
    assert!(work_json(&ready.store, blocked.work_unit).is_none());
    assert_eq!(execution.replans.len(), 1);
    assert_eq!(
        execution.replans[0].reason,
        ReplanReason::FailedPrerequisite
    );
    assert_eq!(execution.replans[0].failed_node, branch_a);
    assert_eq!(execution.replans[0].dependent, merge);
    assert_eq!(execution.replans[0].edges.len(), 1);
    assert_eq!(execution.replans[0].edges[0].prerequisite, branch_a);
    assert!(execution.replans[0].objective.contains("replan `M`"));
    assert_eq!(
        schedule_state(&ready.store, ready.lab.root_task, merge),
        None
    );
    assert_eq!(
        schedule_state(&ready.store, ready.lab.root_task, branch_a),
        Some(NodeScheduleState::Failed)
    );
    assert_eq!(
        schedule_state(&ready.store, ready.lab.root_task, branch_b),
        Some(NodeScheduleState::Succeeded)
    );
    let sibling_state: TaskState =
        serde_json::from_str(&work_json(&ready.store, sibling.work_unit).unwrap()).unwrap();
    assert_eq!(sibling_state, TaskState::Active(TaskPhase::Verifying));
    top_level(&ready, &execution);
}

#[cfg(target_os = "macos")]
#[test]
fn selective_retry_reruns_only_the_failed_unit() {
    let mut ready = prepare(None);
    raise_attempts(&mut ready.graph, "A", 2);
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    let mut adapters = HashMap::new();
    adapters.insert(
        branch_a,
        script(vec![
            stop(),
            write_step("branch-a.txt", "branch-a\n"),
            stop(),
        ]),
    );
    adapters.insert(
        branch_b,
        script(vec![write_step("branch-b.txt", "branch-b\n"), stop()]),
    );
    adapters.insert(
        merge,
        script(vec![write_step("merged.txt", "merged\n"), stop()]),
    );
    let checks = checks_for(&ready, None);
    let execution = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        None,
    )
    .unwrap();

    assert_eq!(execution.waves.len(), 3);
    assert_eq!(execution.waves[0].granted, vec![branch_a, branch_b]);
    assert_eq!(execution.waves[1].granted, vec![branch_a]);
    assert_eq!(execution.waves[2].granted, vec![merge]);
    assert_eq!(execution.started, vec![branch_a, branch_b, merge]);

    let retried = status(&execution, "A");
    assert_eq!(retried.status, UnitStatus::Succeeded);
    assert_eq!(retried.retries, 1);
    assert_eq!(retried.attempts.len(), 2);
    assert_eq!(retried.attempts[0].disposition, AttemptDisposition::Failed);
    assert_eq!(
        retried.attempts[1].disposition,
        AttemptDisposition::Succeeded
    );
    assert_eq!(attempt_rows(&ready.store, retried.work_unit), 2);
    assert_ne!(retried.attempts[0].attempt, retried.attempts[1].attempt);

    let sibling = status(&execution, "B");
    assert_eq!(sibling.status, UnitStatus::Succeeded);
    assert_eq!(sibling.retries, 0);
    assert_eq!(sibling.attempts.len(), 1);
    assert_eq!(status(&execution, "M").status, UnitStatus::Succeeded);
    assert!(execution.replans.is_empty());
    top_level(&ready, &execution);
}

#[cfg(target_os = "macos")]
#[test]
fn retry_stops_when_the_attempt_ceiling_is_exhausted() {
    let mut ready = prepare(None);
    raise_attempts(&mut ready.graph, "A", 2);
    let branch_a = node_of(&ready.graph, "A");
    let mut adapters = HashMap::new();
    adapters.insert(branch_a, script(vec![stop(), stop(), stop()]));
    adapters.insert(
        node_of(&ready.graph, "B"),
        script(vec![write_step("branch-b.txt", "branch-b\n"), stop()]),
    );
    adapters.insert(
        node_of(&ready.graph, "M"),
        script(vec![write_step("merged.txt", "merged\n"), stop()]),
    );
    let checks = checks_for(&ready, None);
    let execution = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        None,
    )
    .unwrap();

    let failed = status(&execution, "A");
    assert_eq!(failed.status, UnitStatus::Failed);
    assert_eq!(failed.retries, 1);
    assert_eq!(failed.attempts.len(), 2);
    assert_eq!(attempt_rows(&ready.store, failed.work_unit), 2);
    assert_eq!(status(&execution, "B").status, UnitStatus::Succeeded);
    assert_eq!(status(&execution, "B").attempts.len(), 1);
    assert_eq!(status(&execution, "M").status, UnitStatus::Replanned);
    assert!(status(&execution, "M").attempts.is_empty());
    assert_eq!(
        execution.replans[0].reason,
        ReplanReason::FailedPrerequisite
    );
    assert_eq!(execution.replans[0].prerequisite_attempts, 2);
    assert!(!execution.started.contains(&node_of(&ready.graph, "M")));
}

#[cfg(target_os = "macos")]
#[test]
fn merge_reverifies_affected_edges_before_the_dependent_starts() {
    let mut ready = prepare(None);
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    let mut adapters = adapters_success(&ready.graph);
    let checks = checks_for(&ready, None);
    let execution = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        None,
    )
    .unwrap();

    assert_eq!(execution.waves.len(), 2);
    assert_eq!(execution.waves[0].granted, vec![branch_a, branch_b]);
    assert_eq!(execution.waves[1].granted, vec![merge]);
    assert_eq!(*execution.started.last().unwrap(), merge);
    assert!(execution.replans.is_empty());
    assert_eq!(execution.integrations.len(), 1);

    let integration = &execution.integrations[0];
    assert_eq!(integration.dependent, merge);
    assert_eq!(integration.sources, vec![branch_a, branch_b]);
    assert_eq!(integration.edges.len(), 2);
    assert!(integration.edges.iter().all(|edge| edge.passed));
    assert!(integration.edges.iter().all(|edge| {
        edge.checks
            .iter()
            .all(|check| check.passed && check.stdout.is_some())
    }));
    assert!(!integration.evidence.is_empty());
    assert_eq!(integration.preserved.len(), 2);
    assert_eq!(status(&execution, "M").status, UnitStatus::Succeeded);
    assert_eq!(
        status(&execution, "A").attempts[0].verifications[0].criterion_id,
        unit(&ready.graph, "A").criteria[0].criterion_id
    );
    assert!(execution.result_artifact.is_some());
    top_level(&ready, &execution);
}

#[cfg(target_os = "macos")]
#[test]
fn failed_edge_reverify_replans_the_dependent() {
    let mut ready = prepare(None);
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    let mut adapters = adapters_success(&ready.graph);
    let checks = checks_for(&ready, None);
    let path = ready.root.path().join("branch-a.txt");
    let mut hook = move |_node: StrategyNodeId| {
        fs::write(&path, "nope\n").unwrap();
    };
    let execution = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        Some(&mut hook),
    )
    .unwrap();

    assert_eq!(execution.waves.len(), 1);
    assert_eq!(execution.waves[0].granted, vec![branch_a, branch_b]);
    assert!(!execution.started.contains(&merge));
    assert_eq!(status(&execution, "A").status, UnitStatus::Succeeded);
    assert_eq!(status(&execution, "B").status, UnitStatus::Succeeded);
    assert_eq!(status(&execution, "M").status, UnitStatus::Replanned);
    assert!(status(&execution, "M").attempts.is_empty());
    assert_eq!(execution.integrations.len(), 1);
    let integration = &execution.integrations[0];
    assert_eq!(integration.sources, vec![branch_a, branch_b]);
    assert!(!integration.edges[0].passed);
    assert_eq!(integration.edges[0].prerequisite, branch_a);
    assert!(integration.edges[0].checks[0].stdout.is_some());
    assert!(integration.edges[1].passed);
    assert_eq!(execution.replans.len(), 1);
    assert_eq!(
        execution.replans[0].reason,
        ReplanReason::EdgeReverifyFailed
    );
    assert_eq!(execution.replans[0].failed_node, branch_a);
    assert_eq!(execution.replans[0].dependent, merge);
    assert_eq!(
        schedule_state(&ready.store, ready.lab.root_task, merge),
        None
    );
}

#[cfg(target_os = "macos")]
#[test]
fn negative_check_keeps_the_planned_criterion_and_blocks_the_dependent() {
    let negative = NegativeCase {
        id: "NEG-B".into(),
        criterion_id: "AC-B".into(),
        kind: NegativeKind::FailedCondition,
        outcome: "The branch file is rejected when the forbidden line is absent.".into(),
        test_method: "Print rejected when the negative condition holds.".into(),
        evidence: "stdout contains rejected".into(),
    };
    let mut ready = prepare(Some(negative));
    let planned = unit(&ready.graph, "B").clone();
    assert_eq!(planned.negative_cases.len(), 1);
    let criterion = planned.criteria[0].criterion_id;
    let mut adapters = adapters_success(&ready.graph);
    let negative_check = printf_check(
        &ready.root,
        criterion,
        &negative_evidence_key("NEG-B"),
        "nope",
        "rejected",
    );
    let checks = checks_for(&ready, Some(negative_check));
    let mut scripts = line_scripts();
    scripts.push("printf '%s\\n' nope\n".into());
    let execution = run(&mut ready, &mut adapters, &checks, &scripts, LEASE_MS, None).unwrap();

    let branch = status(&execution, "B");
    assert_eq!(branch.status, UnitStatus::Failed);
    assert_eq!(branch.attempts[0].verifications.len(), 2);
    assert!(
        branch.attempts[0]
            .verifications
            .iter()
            .all(|check| check.criterion_id == criterion)
    );
    assert_eq!(
        branch.attempts[0].verifications[0].verdict,
        VerificationVerdict::Passed
    );
    assert_eq!(
        branch.attempts[0].verifications[1].verdict,
        VerificationVerdict::Failed
    );
    assert_eq!(status(&execution, "A").status, UnitStatus::Succeeded);
    assert_eq!(status(&execution, "M").status, UnitStatus::Replanned);
    assert!(!execution.started.contains(&node_of(&ready.graph, "M")));
    assert_eq!(execution.replans[0].failed_node, node_of(&ready.graph, "B"));
}

#[test]
fn lease_beyond_the_clamped_time_ceiling_is_rejected() {
    let mut ready = prepare(None);
    let limit = ready.graph.plan.budget.time_ms_ceiling.unwrap().get();
    let mut adapters = adapters_success(&ready.graph);
    let checks = checks_for(&ready, None);
    let error = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        limit + 1,
        None,
    )
    .unwrap_err();
    assert!(matches!(error, GraphError::Ceiling));
    assert_eq!(attempt_rows_for_root(&ready.store, ready.lab.root_task), 0);
}

#[test]
fn a_missing_negative_check_is_rejected() {
    let negative = NegativeCase {
        id: "NEG-B".into(),
        criterion_id: "AC-B".into(),
        kind: NegativeKind::FailedCondition,
        outcome: "The branch file is rejected when the forbidden line is absent.".into(),
        test_method: "Print rejected when the negative condition holds.".into(),
        evidence: "stdout contains rejected".into(),
    };
    let mut ready = prepare(Some(negative));
    let mut adapters = adapters_success(&ready.graph);
    let checks = checks_for(&ready, None);
    let error = run(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        None,
    )
    .unwrap_err();
    assert!(matches!(error, GraphError::Contract));
}

#[cfg(target_os = "macos")]
fn marked_workspace(label: &[u8]) -> HandoffWorkspace {
    HandoffWorkspace {
        revision: HandoffRevision::Unborn,
        fingerprint: Sha256Digest(Sha256::digest(label).into()),
        changes: HandoffChanges::Clean,
    }
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
fn merge_flight(store: &Store, root: RootTaskId) -> FlightRecord {
    store
        .schedule_flights(root)
        .unwrap()
        .into_iter()
        .find(|flight| flight.kind == FlightKind::Merge)
        .unwrap()
}

#[cfg(target_os = "macos")]
fn flight_open(root: RootTaskId, flight: &FlightRecord, before: &HandoffWorkspace) -> FlightOpen {
    FlightOpen {
        root_task_id: root,
        node_id: flight.node_id,
        attempt_id: flight.attempt_id,
        lease_id: flight.lease_id,
        kind: flight.kind,
        idempotency_key: flight.idempotency_key.clone(),
        subject: flight.subject.clone(),
        before: before.clone(),
        now: T0,
    }
}

#[cfg(target_os = "macos")]
#[test]
fn killed_merge_is_not_reexecuted() {
    let mut ready = prepare(None);
    let before = marked_workspace(b"merge-before");
    let merge = node_of(&ready.graph, "M");
    let mut adapters = adapters_success(&ready.graph);
    let checks = checks_for(&ready, None);
    let error = run_observed(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        before.clone(),
        Some(FlightInterrupt::DuringMerge),
        None,
    )
    .unwrap_err();
    assert!(matches!(error, GraphError::Interrupted));
    assert_eq!(method_count(&ready.store, "graph.edge_reverify.stdout"), 0);
    assert_eq!(method_count(&ready.store, "schedule.flight.merge"), 0);
    let flight = merge_flight(&ready.store, ready.lab.root_task);
    assert!(flight.visible_digest.is_none());
    assert_eq!(flight.node_id, merge);
    let blocked = admit_effect(
        &mut ready.store,
        &flight_open(ready.lab.root_task, &flight, &before),
    )
    .unwrap_err();
    assert!(matches!(blocked, RecoveryError::Blocked));
    let report = reconcile(
        &mut ready.store,
        ready.lab.root_task,
        &RecoveryObservation {
            workspace: before.clone(),
            artifact_digests: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(report.effects.len(), 1);
    assert_eq!(report.effects[0].decision, EffectDecision::HoldUnwritten);
    assert!(report.in_flight.iter().all(|item| !item.resume));
    let blocked = admit_effect(
        &mut ready.store,
        &flight_open(ready.lab.root_task, &flight, &before),
    )
    .unwrap_err();
    assert!(matches!(blocked, RecoveryError::Blocked));
    assert_eq!(method_count(&ready.store, "graph.edge_reverify.stdout"), 0);
    assert!(
        ready
            .store
            .schedule_nodes(ready.lab.root_task)
            .unwrap()
            .iter()
            .all(|node| node.node_id != merge)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn visible_merge_resumes_only_when_revision_binds_the_artifact() {
    let mut ready = prepare(None);
    let before = marked_workspace(b"merge-visible-before");
    let mut adapters = adapters_success(&ready.graph);
    let checks = checks_for(&ready, None);
    let error = run_observed(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        LEASE_MS,
        before.clone(),
        Some(FlightInterrupt::AfterMergeVisible),
        None,
    )
    .unwrap_err();
    assert!(matches!(error, GraphError::Interrupted));
    let stdout = method_count(&ready.store, "graph.edge_reverify.stdout");
    assert!(stdout > 0);
    assert_eq!(method_count(&ready.store, "schedule.flight.merge"), 1);
    let flight = merge_flight(&ready.store, ready.lab.root_task);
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
    let blocked = admit_effect(
        &mut ready.store,
        &flight_open(ready.lab.root_task, &flight, &before),
    )
    .unwrap_err();
    assert!(matches!(blocked, RecoveryError::Blocked));
    assert_eq!(
        method_count(&ready.store, "graph.edge_reverify.stdout"),
        stdout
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
    assert!(matches!(
        admit_effect(
            &mut ready.store,
            &flight_open(ready.lab.root_task, &flight, &before),
        ),
        Ok(arma_engine::recovery::EffectAdmission::Skip)
    ));
    assert_eq!(
        method_count(&ready.store, "graph.edge_reverify.stdout"),
        stdout
    );
    assert_eq!(method_count(&ready.store, "schedule.flight.merge"), 1);
}

fn attempt_rows_for_root(store: &Store, root: RootTaskId) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT count(*) FROM attempts WHERE root_task_id = ?1",
            [root.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}
