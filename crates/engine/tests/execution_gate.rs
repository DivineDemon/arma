//! P14.14: GATE P14 execution and graph/loop fault injection.
//!
//! One offline suite proves the seven phase cases. Shell cases use the local
//! seatbelt sandbox, so they run on macOS. Cycle rejection and quota pause do
//! not launch a command. No network and no live model calls.
//!
//! | Proof | Test | Evidence |
//! | --- | --- | --- |
//! | Direct task | `direct_task_retains_evidence_and_completes_only_by_protocol` | `note.txt`, `solo.bounded_command.stdout`, root outcome only from `complete_root` |
//! | Cyclic graph | `cyclic_and_invalid_plans_are_rejected_before_execution` | `StrategyPlan::validate`, no work unit, no attempt, no adapter call |
//! | Parallel paths | `parallel_independent_paths_proceed_together` | `branch-a.txt`, `branch-b.txt`, `merged.txt`, `graph.execution` |
//! | Failed prerequisite | `failed_prerequisite_does_not_start_the_dependent` | `branch-b.txt`, replan `FailedPrerequisite`, zero attempts for the dependent |
//! | Stagnation | `stagnation_stops_without_another_attempt` | `note.txt` = `wrong`, two failed verifications, no third attempt |
//! | Quota pause | `quota_pause_holds_without_bypass` | `deferred_quota`, capacity-pause escalation, independent unit continues |
//! | Resumed task | `resumed_task_keeps_state_and_does_not_reexecute` | one `schedule.flight.tool` artifact, `note.txt` unchanged, `Reconciled` |

use std::{
    collections::HashMap,
    fs,
    num::{NonZeroU32, NonZeroUsize},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use arma_domain::{
    AcceptanceCriterionId, AdapterKind, AttemptId, BillingAccountId, BillingIdentity, EventPayload,
    EventStreamId, EvidenceRequirement, EvidenceUnit, ExecutionStyle, ModelId, ModelRoute,
    NodeDependency, NodeRole, NodeScheduleState, PrerequisiteOutcome, ProjectId, ProviderAccountId,
    ProviderId, Quantity, QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetId,
    QuotaCharge, QuotaReservation, QuotaScope, ReservationId, Role, RoleBudget, RolePolicy,
    RootTaskId, ScheduleSnapshot, SchemaVersion, ScopedQuotaBucketKey, Sha256Digest, StopCondition,
    StrategyBudget, StrategyNode, StrategyNodeId, StrategyParentCaps, StrategyPlan,
    StrategyPlanError, StrategyScheduleError, TaskState, UsageAttribution, UtcTimestamp,
    VerificationVerdict, WorkUnitId,
};
use arma_engine::{
    autonomy::{AutonomyDrive, AutonomyDriveError, WorkerStop, drive_autonomy},
    graph::{GraphError, GraphExecution, GraphRequest, GraphTools, execute_graph},
    recovery::unborn_workspace,
    scheduler::{NodeAdmission, ScheduleRequest, schedule},
    solo::{
        AttemptAdapter, AttemptAdapterError, AttemptStep, AttemptTurn, ExecutableCheck,
        ScriptedAttemptAdapter,
    },
};
use arma_intelligence::{
    AcceptanceContract, AcceptanceCriterion, Ambiguity, AutonomyBoundary, AutonomyError,
    AutonomyObservation, AutonomyUnit, BoundaryReport, ClassifyDisposition, Complexity,
    DecompositionPotential, GraphPlan, GraphPlanRequest, RequirementConstraint,
    RequirementsContract, RiskLevel, TaskProfile, TaskType, Uncertainty, UnitAutonomy, UserGround,
    plan_graph,
};
use arma_runtime::{
    paths::{ProjectRoot, edits},
    permissions::{Command, Grants},
    project_tools,
    sandbox::{Route, Scope},
    subprocess::{Cancellation, Limits},
    tools::ToolRegistry,
};
use arma_store::{PremiumReservePolicy, QuotaLedger, StateDirs, Store, WorkerPoolBounds};
use sha2::{Digest, Sha256};

#[cfg(target_os = "macos")]
use std::num::NonZeroU64;

#[cfg(target_os = "macos")]
use arma_domain::{
    ArtifactRef, AttemptOutcome, AttemptState, EvidenceSource, HandoffChanges, HandoffRevision,
    HandoffWorkspace, NodeObservation, Provenance, StrategyKind, TaskPhase,
};
#[cfg(target_os = "macos")]
use arma_engine::{
    completion::{
        ChangeRequest, CompletionError, CompletionRefusal, CompletionRequest, ContractCriterion,
        NodeReport, complete_root, pin_contract,
    },
    graph::{ReplanReason, UnitStatus},
    iterative::{
        DiagnosisKind, LoopEnvironment, LoopRequest, LoopResult, LoopSchedule, LoopStop,
        MeasurableProgress, run_iterative_loop,
    },
    recovery::{
        EffectDecision, FlightInterrupt, RecoveryObservation, binding_fingerprint, reconcile,
        reconciled_bytes,
    },
    solo::{SoloAttemptResult, SoloError, SoloRequest, SoloTools},
};
#[cfg(target_os = "macos")]
use arma_runtime::{
    permissions::{PermissionPolicy, Subject},
    tools::ToolContext,
};
#[cfg(target_os = "macos")]
use arma_store::{FlightRecord, FlightStatus};

const T0: UtcTimestamp = UtcTimestamp::from_unix_millis(1_000);
const T1: UtcTimestamp = UtcTimestamp::from_unix_millis(5_000);
const LEASE_MS: u64 = 4_000;
const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

#[cfg(target_os = "macos")]
const SOLO_PROVE: &str = "set -e\nIFS= read -r line < note.txt\n[ \"$line\" = \"solo-proof\" ]\nprintf '%s\\n' \"$line\"\n";
#[cfg(target_os = "macos")]
const LOOP_PROVE: &str = "set -e\nIFS= read -r line < note.txt\n[ \"$line\" = \"loop-proof\" ]\nprintf '%s\\n' \"$line\"\n";

struct Lab {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    project: ProjectId,
    root_task: RootTaskId,
    repo: PathBuf,
}

struct GraphReady {
    lab: Lab,
    store: Store,
    root: Arc<ProjectRoot>,
    graph: GraphPlan,
}

struct CountAdapter {
    inner: ScriptedAttemptAdapter,
    calls: Arc<AtomicUsize>,
}

impl AttemptAdapter for CountAdapter {
    fn kind(&self) -> AdapterKind {
        AttemptAdapter::kind(&self.inner)
    }

    fn next_step(&mut self, turn: &AttemptTurn) -> Result<AttemptStep, AttemptAdapterError> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        AttemptAdapter::next_step(&mut self.inner, turn)
    }
}

impl Lab {
    fn new(objective: &str) -> Self {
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
                 VALUES (?1, ?2, ?3, 0, NULL)",
                (root_task.to_string(), project.to_string(), objective),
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

fn executor() -> NodeRole {
    NodeRole {
        policy: RolePolicy {
            role: Role::Executor,
            preferred_route: None,
            reasoning_effort: None,
            fallback_routes: Vec::new(),
            budget: RoleBudget::Inherit {},
        },
        agents: NonZeroU32::MIN,
    }
}

fn direct_node(
    id: StrategyNodeId,
    criterion: AcceptanceCriterionId,
    dependencies: Vec<NodeDependency>,
) -> StrategyNode {
    StrategyNode {
        id,
        style: ExecutionStyle::Direct,
        swarm_mode: None,
        roles: vec![executor()],
        dependencies,
        acceptance: vec![criterion],
        budget: budget(),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "local proof".into(),
            criterion_id: criterion,
        }],
        stop_conditions: vec![StopCondition::Success],
        resources: Vec::new(),
    }
}

fn edge(prerequisite: StrategyNodeId) -> NodeDependency {
    NodeDependency {
        prerequisite,
        required_outcome: PrerequisiteOutcome::Succeeded,
    }
}

fn plan_of(root_task: RootTaskId, nodes: Vec<StrategyNode>) -> StrategyPlan {
    let entry_nodes = nodes
        .iter()
        .filter(|node| node.dependencies.is_empty())
        .map(|node| node.id)
        .collect();
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root_task,
        entry_nodes,
        nodes,
        budget: budget(),
        stop_conditions: vec![StopCondition::Success],
    }
}

fn parent() -> StrategyParentCaps {
    StrategyParentCaps::default()
}

fn assert_cycle(plan: &StrategyPlan) {
    let parent = parent();
    assert_eq!(
        plan.validate(&parent),
        Err(StrategyPlanError::DependencyCycle)
    );
    assert_eq!(
        plan.topological_order(),
        Err(StrategyPlanError::DependencyCycle)
    );
    assert!(matches!(
        plan.ready_set(&parent, &ScheduleSnapshot::empty()),
        Err(StrategyScheduleError::Plan(
            StrategyPlanError::DependencyCycle
        ))
    ));
}

fn outcome_count(store: &Store, root: RootTaskId) -> i64 {
    store
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM task_outcomes WHERE root_task_id = ?1",
            [root.to_string()],
            |row| row.get(0),
        )
        .unwrap()
}

fn scalar(store: &Store, sql: &str, root: RootTaskId) -> i64 {
    store
        .connection()
        .query_row(sql, [root.to_string()], |row| row.get(0))
        .unwrap()
}

fn assert_root_open(store: &Store, root: RootTaskId) {
    assert_ne!(store.root_task_state(root).unwrap(), TaskState::Completed);
    assert_eq!(outcome_count(store, root), 0);
}

fn verdicts(store: &Store, root: RootTaskId) -> Vec<VerificationVerdict> {
    store
        .replay_stream(EventStreamId::RootTask(root))
        .unwrap()
        .into_iter()
        .filter_map(|event| match event.payload {
            EventPayload::VerificationRecorded(result) => Some(result.verdict),
            _ => None,
        })
        .collect()
}

fn assert_idle(store: &Store, root: RootTaskId, calls: &AtomicUsize) {
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        scalar(
            store,
            "SELECT count(*) FROM work_units WHERE root_task_id = ?1",
            root
        ),
        0
    );
    assert_eq!(
        scalar(
            store,
            "SELECT count(*) FROM attempts WHERE root_task_id = ?1",
            root
        ),
        0
    );
    assert!(store.schedule_nodes(root).unwrap().is_empty());
    assert!(verdicts(store, root).is_empty());
    assert_root_open(store, root);
}

fn tool_digest() -> Sha256Digest {
    Sha256Digest(Sha256::digest(b"p14.14").into())
}

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fake".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("scripted".into()),
    }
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
    criterion: AcceptanceCriterionId,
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

fn profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Moderate,
        risk: RiskLevel::Elevated,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: vec![],
        decomposition: DecompositionPotential::Parallel,
        confidence: arma_domain::Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec![],
    }
}

fn contracts() -> (RequirementsContract, AcceptanceContract) {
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
        negative_cases: vec![],
    };
    (requirements, acceptance)
}

fn prepare_graph() -> GraphReady {
    let lab = Lab::new("write the branches and merge them");
    let profile = profile();
    let (requirements, acceptance) = contracts();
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
    GraphReady {
        lab,
        store,
        root,
        graph,
    }
}

fn node_of(graph: &GraphPlan, key: &str) -> StrategyNodeId {
    graph
        .units
        .iter()
        .find(|unit| unit.key == key)
        .unwrap()
        .node_id
}

fn depend_on(graph: &mut GraphPlan, node: StrategyNodeId, prerequisite: StrategyNodeId) {
    for candidate in &mut graph.plan.nodes {
        if candidate.id == node {
            candidate.dependencies.push(edge(prerequisite));
        }
    }
}

fn checks_for(ready: &GraphReady) -> HashMap<StrategyNodeId, Vec<ExecutableCheck>> {
    let mut checks = HashMap::new();
    for (key, file, line) in [
        ("A", "branch-a.txt", "branch-a"),
        ("B", "branch-b.txt", "branch-b"),
        ("M", "merged.txt", "merged"),
    ] {
        let planned = ready
            .graph
            .units
            .iter()
            .find(|unit| unit.key == key)
            .unwrap();
        checks.insert(
            planned.node_id,
            vec![line_check(
                &ready.root,
                planned.criteria[0].criterion_id,
                &planned.criteria[0].id,
                file,
                line,
            )],
        );
    }
    checks
}

fn line_scripts() -> Vec<String> {
    vec![
        line_script("branch-a.txt", "branch-a"),
        line_script("branch-b.txt", "branch-b"),
        line_script("merged.txt", "merged"),
    ]
}

fn stop_step() -> Result<AttemptStep, AttemptAdapterError> {
    Ok(AttemptStep::Stop)
}

fn adapter(
    steps: Vec<Result<AttemptStep, AttemptAdapterError>>,
    calls: &Arc<AtomicUsize>,
) -> Box<dyn AttemptAdapter> {
    Box::new(CountAdapter {
        inner: ScriptedAttemptAdapter::new(AdapterKind::DirectModel, steps),
        calls: Arc::clone(calls),
    })
}

fn run_graph(
    ready: &mut GraphReady,
    adapters: &mut HashMap<StrategyNodeId, Box<dyn AttemptAdapter>>,
    checks: &HashMap<StrategyNodeId, Vec<ExecutableCheck>>,
    scripts: &[String],
    before_reverify: Option<&mut dyn FnMut(StrategyNodeId)>,
) -> Result<GraphExecution, GraphError> {
    let digest = tool_digest();
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, ready.root.clone(), digest).unwrap();
    let root = ready.root.clone();
    let project = ready.lab.project;
    let scripts = scripts.to_vec();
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
    let parent = parent();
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
            lease_ms: LEASE_MS,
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
            workspace: unborn_workspace(),
            interrupt: None,
        },
        before_reverify,
    )
}

fn counting_map(
    ids: &[StrategyNodeId],
) -> (
    HashMap<StrategyNodeId, Box<dyn AttemptAdapter>>,
    Arc<AtomicUsize>,
) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut adapters = HashMap::new();
    for id in ids {
        adapters.insert(*id, adapter(vec![stop_step()], &calls));
    }
    (adapters, calls)
}

fn branch_files_absent(ready: &GraphReady) {
    for name in ["branch-a.txt", "branch-b.txt", "merged.txt"] {
        assert!(!ready.lab.repo.join(name).exists(), "{name}");
    }
}

fn autonomy_node(n: u32) -> StrategyNodeId {
    format!("00000000-0000-4000-8000-{n:012x}")
        .parse()
        .expect("node id")
}

fn autonomy_unit(n: u32, prerequisites: &[u32]) -> AutonomyUnit {
    AutonomyUnit {
        node: autonomy_node(n),
        prerequisites: prerequisites.iter().copied().map(autonomy_node).collect(),
    }
}

fn autonomy_rejects_invalid_graphs() {
    let cycle = vec![autonomy_unit(1, &[2]), autonomy_unit(2, &[1])];
    let mut calls = 0u32;
    let error = drive_autonomy(
        AutonomyDrive {
            units: &cycle,
            open: &[],
            force_blocked: true,
        },
        |_| {
            calls += 1;
            WorkerStop::Succeeded
        },
    )
    .expect_err("cycle");
    assert!(matches!(
        error,
        AutonomyDriveError::Policy(AutonomyError::Cycle(_))
    ));
    assert_eq!(calls, 0);

    let unknown = vec![autonomy_unit(1, &[9])];
    let error = drive_autonomy(
        AutonomyDrive {
            units: &unknown,
            open: &[],
            force_blocked: true,
        },
        |_| {
            calls += 1;
            WorkerStop::Succeeded
        },
    )
    .expect_err("unknown");
    assert!(matches!(
        error,
        AutonomyDriveError::Policy(AutonomyError::UnknownPrerequisite { .. })
    ));
    assert_eq!(calls, 0);
}

struct ScheduledUnit {
    node: StrategyNodeId,
    attempt: AttemptId,
    work: WorkUnitId,
}

fn insert_scheduled(lab: &Lab) -> ScheduledUnit {
    let unit = ScheduledUnit {
        node: StrategyNodeId::generate(),
        attempt: AttemptId::generate(),
        work: WorkUnitId::generate(),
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

fn install_quota(
    store: &mut Store,
    ledger: &mut QuotaLedger,
) -> (BillingIdentity, Vec<QuotaCharge>, QuotaBudgetId) {
    let billing = BillingIdentity {
        account_id: BillingAccountId::generate(),
        provider_id: ProviderId("upstream".into()),
    };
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
        store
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
                    amount: 10,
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
        attribution: UsageAttribution::default(),
    }
}

fn scheduler_quota_does_not_grant_ordinary_work() {
    let lab = Lab::new("quota pause");
    let ordinary = insert_scheduled(&lab);
    let critical = insert_scheduled(&lab);
    let plan = plan_of(
        lab.root_task,
        vec![
            direct_node(ordinary.node, AcceptanceCriterionId::generate(), Vec::new()),
            direct_node(critical.node, AcceptanceCriterionId::generate(), Vec::new()),
        ],
    );
    let mut store = lab.open();
    let mut ledger = lab.dirs.open_quota_ledger().unwrap();
    let (billing, charges, budget_id) = install_quota(&mut store, &mut ledger);
    let admissions = [
        NodeAdmission {
            node: ordinary.node,
            attempt: ordinary.attempt,
            work_unit: ordinary.work,
            critical: false,
            reservation: Some(hold(
                &lab,
                &billing,
                &charges,
                budget_id,
                ordinary.attempt,
                QuotaAdmissionClass::Ordinary,
                "ordinary",
            )),
        },
        NodeAdmission {
            node: critical.node,
            attempt: critical.attempt,
            work_unit: critical.work,
            critical: true,
            reservation: Some(hold(
                &lab,
                &billing,
                &charges,
                budget_id,
                critical.attempt,
                QuotaAdmissionClass::Privileged,
                "critical",
            )),
        },
    ];
    let parent = parent();
    let run = |store: &mut Store, ledger: &mut QuotaLedger| {
        schedule(
            store,
            Some(ledger),
            ScheduleRequest {
                plan: &plan,
                parent: &parent,
                pool: WorkerPoolBounds {
                    capacity: NonZeroU32::new(2).unwrap(),
                    critical_reserve: 0,
                },
                worker: "worker-a",
                now: T0,
                lease_expires_at: T1,
                admissions: &admissions,
            },
        )
        .unwrap()
    };
    let first = run(&mut store, &mut ledger);
    assert_eq!(
        first
            .granted
            .iter()
            .map(|grant| grant.node)
            .collect::<Vec<_>>(),
        vec![critical.node]
    );
    assert!(first.resumed.is_empty());
    assert_eq!(first.deferred_quota, vec![ordinary.node]);
    assert_eq!(lease_rows(&store, ordinary.attempt), 0);
    assert_eq!(lease_rows(&store, critical.attempt), 1);
    assert_eq!(ledger.capacity_remaining(&charges[0].bucket).unwrap(), 9);
    assert_root_open(&store, lab.root_task);

    let second = run(&mut store, &mut ledger);
    assert!(second.granted.is_empty());
    assert_eq!(
        second
            .resumed
            .iter()
            .map(|grant| grant.node)
            .collect::<Vec<_>>(),
        vec![critical.node]
    );
    assert_eq!(second.deferred_quota, vec![ordinary.node]);
    assert!(!second.deferred_quota.contains(&critical.node));
    assert_eq!(lease_rows(&store, ordinary.attempt), 0);
    assert_eq!(lease_rows(&store, critical.attempt), 1);
    assert_eq!(ledger.capacity_remaining(&charges[0].bucket).unwrap(), 9);
    assert_eq!(
        store
            .schedule_nodes(lab.root_task)
            .unwrap()
            .iter()
            .find(|record| record.node_id == critical.node)
            .unwrap()
            .state,
        NodeScheduleState::Running
    );
    assert!(
        store
            .schedule_nodes(lab.root_task)
            .unwrap()
            .iter()
            .all(|record| record.node_id != ordinary.node)
    );
    assert_root_open(&store, lab.root_task);
}

#[test]
fn cyclic_and_invalid_plans_are_rejected_before_execution() {
    let root = RootTaskId::generate();
    let entry = StrategyNodeId::generate();
    let left = StrategyNodeId::generate();
    let right = StrategyNodeId::generate();
    let sound = plan_of(
        root,
        vec![direct_node(
            entry,
            AcceptanceCriterionId::generate(),
            Vec::new(),
        )],
    );
    assert!(sound.validate(&parent()).is_ok());

    let cyclic = plan_of(
        root,
        vec![
            direct_node(entry, AcceptanceCriterionId::generate(), Vec::new()),
            direct_node(left, AcceptanceCriterionId::generate(), vec![edge(right)]),
            direct_node(right, AcceptanceCriterionId::generate(), vec![edge(left)]),
        ],
    );
    assert_cycle(&cyclic);
    let decoded: StrategyPlan =
        serde_json::from_str(&serde_json::to_string(&cyclic).unwrap()).unwrap();
    assert_cycle(&decoded);

    let self_cycle = plan_of(
        root,
        vec![
            direct_node(entry, AcceptanceCriterionId::generate(), Vec::new()),
            direct_node(left, AcceptanceCriterionId::generate(), vec![edge(left)]),
        ],
    );
    assert_cycle(&self_cycle);

    let ghost = StrategyNodeId::generate();
    let unknown = plan_of(
        root,
        vec![
            direct_node(entry, AcceptanceCriterionId::generate(), Vec::new()),
            direct_node(right, AcceptanceCriterionId::generate(), vec![edge(ghost)]),
        ],
    );
    assert!(matches!(
        unknown.validate(&parent()),
        Err(StrategyPlanError::UnknownPrerequisite {
            node,
            prerequisite,
        }) if node == right && prerequisite == ghost
    ));

    let mut bare = sound.clone();
    bare.nodes[0].acceptance.clear();
    assert!(matches!(
        bare.validate(&parent()),
        Err(StrategyPlanError::MissingAcceptance { .. })
    ));

    let mut ready = prepare_graph();
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    assert!(ready.graph.plan.validate(&parent()).is_ok());
    depend_on(&mut ready.graph, branch_a, merge);
    ready.graph.plan.entry_nodes.retain(|id| *id == branch_b);
    assert_cycle(&ready.graph.plan);
    let checks = checks_for(&ready);
    let scripts = line_scripts();
    let (mut adapters, calls) = counting_map(&[branch_a, branch_b, merge]);
    let error = run_graph(&mut ready, &mut adapters, &checks, &scripts, None).unwrap_err();
    assert!(matches!(
        error,
        GraphError::Plan(StrategyPlanError::DependencyCycle)
    ));
    assert_idle(&ready.store, ready.lab.root_task, &calls);
    branch_files_absent(&ready);

    let mut ready = prepare_graph();
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    depend_on(&mut ready.graph, branch_a, branch_b);
    assert!(matches!(
        ready.graph.plan.validate(&parent()),
        Err(StrategyPlanError::EntryHasDependency(node)) if node == branch_a
    ));
    assert!(ready.graph.plan.topological_order().is_ok());
    let checks = checks_for(&ready);
    let (mut adapters, calls) = counting_map(&[branch_a, branch_b, merge]);
    let error = run_graph(&mut ready, &mut adapters, &checks, &scripts, None).unwrap_err();
    assert!(matches!(
        error,
        GraphError::Plan(StrategyPlanError::EntryHasDependency(node)) if node == branch_a
    ));
    assert_idle(&ready.store, ready.lab.root_task, &calls);
    branch_files_absent(&ready);

    autonomy_rejects_invalid_graphs();
}

#[test]
fn quota_pause_holds_without_bypass() {
    scheduler_quota_does_not_grant_ordinary_work();

    let units = vec![
        autonomy_unit(1, &[]),
        autonomy_unit(2, &[]),
        autonomy_unit(3, &[1]),
        autonomy_unit(4, &[2]),
    ];
    let mut calls = HashMap::<StrategyNodeId, u32>::new();
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &[],
            force_blocked: false,
        },
        |id| {
            let seen = calls.entry(id).or_insert(0);
            *seen += 1;
            if id == autonomy_node(1) {
                if *seen == 1 {
                    WorkerStop::Boundary(AutonomyBoundary::CapacityPause {
                        pool: "worker-pool".into(),
                    })
                } else {
                    WorkerStop::Succeeded
                }
            } else {
                WorkerStop::Succeeded
            }
        },
    )
    .expect("drive");

    assert_eq!(calls.get(&autonomy_node(1)).copied(), Some(1));
    assert_eq!(calls.get(&autonomy_node(2)).copied(), Some(1));
    assert_eq!(calls.get(&autonomy_node(4)).copied(), Some(1));
    assert!(!calls.contains_key(&autonomy_node(3)));
    assert_eq!(
        run.executed,
        vec![autonomy_node(1), autonomy_node(2), autonomy_node(4)]
    );
    assert_eq!(run.succeeded, vec![autonomy_node(2), autonomy_node(4)]);
    assert_eq!(run.decision.continued, run.succeeded);
    assert_eq!(run.decision.escalations.len(), 1);
    let pause = &run.decision.escalations[0];
    assert_eq!(pause.node, autonomy_node(1));
    assert!(!pause.bypass_refused);
    assert_eq!(pause.boundary.kind(), "capacity_pause");
    assert_eq!(pause.boundary.subject(), "worker-pool");
    assert!(pause.question.contains("capacity_pause"));
    assert!(pause.question.contains("worker-pool"));
    assert!(pause.question.contains(&autonomy_node(1).to_string()));
    assert!(!pause.question.contains(&autonomy_node(2).to_string()));
    assert!(!pause.question.contains(&autonomy_node(3).to_string()));
    assert_eq!(
        run.decision
            .units
            .iter()
            .find(|unit| unit.node == autonomy_node(3))
            .unwrap()
            .disposition,
        UnitAutonomy::Held {
            blocked_by: autonomy_node(1)
        }
    );

    let open = vec![AutonomyObservation {
        node: autonomy_node(1),
        report: BoundaryReport::Hit(AutonomyBoundary::CapacityPause {
            pool: "worker-pool".into(),
        }),
    }];
    let units = vec![
        autonomy_unit(1, &[]),
        autonomy_unit(3, &[1]),
        autonomy_unit(5, &[]),
    ];
    let mut forced = Vec::new();
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &open,
            force_blocked: true,
        },
        |id| {
            forced.push(id);
            WorkerStop::Succeeded
        },
    )
    .expect("forced");
    assert_eq!(forced, vec![autonomy_node(5)]);
    assert_eq!(run.succeeded, vec![autonomy_node(5)]);
    assert!(run.decision.escalations[0].bypass_refused);
    assert_eq!(run.decision.escalations[0].node, autonomy_node(1));
    assert!(!run.succeeded.contains(&autonomy_node(1)));
    assert!(!run.executed.contains(&autonomy_node(3)));

    let units = vec![autonomy_unit(1, &[]), autonomy_unit(2, &[])];
    let mut calls = HashMap::<StrategyNodeId, u32>::new();
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &[],
            force_blocked: false,
        },
        |id| {
            let seen = calls.entry(id).or_insert(0);
            *seen += 1;
            if id == autonomy_node(1) {
                WorkerStop::Bypass(AutonomyBoundary::CapacityPause {
                    pool: "worker-pool".into(),
                })
            } else {
                WorkerStop::Succeeded
            }
        },
    )
    .expect("bypass");
    assert_eq!(calls.get(&autonomy_node(1)).copied(), Some(1));
    assert_eq!(run.succeeded, vec![autonomy_node(2)]);
    assert!(run.decision.escalations[0].bypass_refused);
    assert!(matches!(
        run.decision.escalations[0].boundary,
        AutonomyBoundary::CapacityPause { ref pool } if pool == "worker-pool"
    ));
}

#[cfg(target_os = "macos")]
struct Unit {
    node: StrategyNodeId,
    attempt: AttemptId,
    work: WorkUnitId,
    criterion: AcceptanceCriterionId,
}

#[cfg(target_os = "macos")]
struct SoloReady {
    lab: Lab,
    store: Store,
    root: Arc<ProjectRoot>,
    unit: Unit,
    plan: StrategyPlan,
    grant: arma_engine::scheduler::ScheduleGrant,
}

#[cfg(target_os = "macos")]
fn insert_unit(lab: &Lab, objective: &str) -> Unit {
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
             VALUES (?1, ?2, NULL, ?3, 0, NULL)",
            (unit.work.to_string(), lab.root_task.to_string(), objective),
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

#[cfg(target_os = "macos")]
fn prepare_solo() -> SoloReady {
    let lab = Lab::new("edit the note and prove it");
    let unit = insert_unit(&lab, "write note.txt");
    let plan = plan_of(
        lab.root_task,
        vec![direct_node(unit.node, unit.criterion, Vec::new())],
    );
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
    SoloReady {
        lab,
        store,
        root,
        unit,
        plan,
        grant: outcome.granted[0].clone(),
    }
}

#[cfg(target_os = "macos")]
fn prove_command(root: &ProjectRoot, script: &str) -> Command {
    shell(root, script)
}

#[cfg(target_os = "macos")]
fn solo_check(ready: &SoloReady) -> ExecutableCheck {
    ExecutableCheck {
        criterion_id: ready.unit.criterion,
        evidence_key: "proof".into(),
        command: prove_command(&ready.root, SOLO_PROVE),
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

#[cfg(target_os = "macos")]
fn write_step(path: &str, content: &str) -> Result<AttemptStep, AttemptAdapterError> {
    Ok(AttemptStep::Tool {
        name: "write".into(),
        arguments: serde_json::to_vec(&serde_json::json!({
            "path": path,
            "expected": {"kind": "absent"},
            "content": content,
        }))
        .unwrap(),
    })
}

#[cfg(target_os = "macos")]
fn write_absent(content: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "path": "note.txt",
        "expected": {"kind": "absent"},
        "content": content,
    }))
    .unwrap()
}

#[cfg(target_os = "macos")]
fn write_existing(content: &str, previous: &str) -> Vec<u8> {
    let sha256 = Sha256Digest(Sha256::digest(previous.as_bytes()).into());
    serde_json::to_vec(&serde_json::json!({
        "path": "note.txt",
        "expected": {"kind": "existing", "sha256": sha256},
        "content": content,
    }))
    .unwrap()
}

#[cfg(target_os = "macos")]
fn run_solo(
    ready: &mut SoloReady,
    plan: &StrategyPlan,
    steps: Vec<Result<AttemptStep, AttemptAdapterError>>,
    register_write: bool,
    workspace: HandoffWorkspace,
    interrupt: Option<FlightInterrupt>,
) -> Result<SoloAttemptResult, SoloError> {
    let digest = tool_digest();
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
        tool_grants.push(project_tools::identity("patch", digest));
    }
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![ready.root.path().into()],
            write: vec![ready.root.path().into()],
            execute: vec![prove_command(&ready.root, SOLO_PROVE)],
            tool: tool_grants,
            ..Grants::default()
        },
    )
    .unwrap();
    let check = solo_check(ready);
    let mut adapter = ScriptedAttemptAdapter::new(AdapterKind::DirectModel, steps);
    let cancel = Cancellation::default();
    execute_solo_request(
        ready,
        plan,
        &mut adapter,
        &registry,
        &policy,
        subject,
        &check,
        &cancel,
        workspace,
        interrupt,
    )
}

#[cfg(target_os = "macos")]
#[expect(
    clippy::too_many_arguments,
    reason = "fixture exposes execution and fault-injection inputs"
)]
fn execute_solo_request(
    ready: &mut SoloReady,
    plan: &StrategyPlan,
    adapter: &mut dyn AttemptAdapter,
    registry: &ToolRegistry,
    policy: &PermissionPolicy,
    subject: Subject,
    check: &ExecutableCheck,
    cancel: &Cancellation,
    workspace: HandoffWorkspace,
    interrupt: Option<FlightInterrupt>,
) -> Result<SoloAttemptResult, SoloError> {
    arma_engine::solo::execute_solo(
        &mut ready.store,
        None,
        SoloRequest {
            plan,
            grant: &ready.grant,
            now: T0,
            route: route(),
            objective: "Write note.txt and prove the line.".into(),
            adapter,
            tools: SoloTools {
                registry,
                context: ToolContext { policy, subject },
                root: &ready.root,
            },
            checks: std::slice::from_ref(check),
            cancel,
            max_calls: NonZeroUsize::new(4).unwrap(),
            cancel_after_effects: None,
            workspace,
            interrupt,
        },
    )
}

#[cfg(target_os = "macos")]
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
fn readable(store: &Store, artifact: &ArtifactRef) -> Vec<u8> {
    let bytes = store.read_artifact(artifact).unwrap();
    assert!(!bytes.is_empty());
    assert_eq!(bytes.len() as u64, artifact.byte_length);
    bytes
}

#[cfg(target_os = "macos")]
fn direct_contract(criterion: AcceptanceCriterionId, outcome: &str) -> ContractCriterion {
    ContractCriterion {
        id: criterion,
        contract_id: "AC-direct".into(),
        outcome: outcome.into(),
        evidence: "process stdout contains the required line".into(),
    }
}

#[cfg(target_os = "macos")]
fn pin(store: &mut Store, plan: &StrategyPlan, criteria: &[ContractCriterion]) {
    let pinned = pin_contract(
        store,
        ChangeRequest {
            plan,
            summary: "",
            criteria,
            now: T0,
        },
    )
    .unwrap();
    assert_eq!(pinned.revision, 1);
    assert_ne!(pinned.root_state, TaskState::Completed);
}

#[cfg(target_os = "macos")]
fn refusal(store: &mut Store, plan: &StrategyPlan, reports: &[NodeReport]) -> CompletionRefusal {
    let error = complete_root(
        store,
        CompletionRequest {
            plan,
            reports,
            now: T0,
        },
    )
    .unwrap_err();
    match error {
        CompletionError::Refusal(refusal) => refusal,
        other => panic!("expected a refusal, got {other}"),
    }
}

#[cfg(target_os = "macos")]
fn close_once(store: &mut Store, plan: &StrategyPlan, reports: &[NodeReport]) -> Vec<ArtifactRef> {
    let request = CompletionRequest {
        plan,
        reports,
        now: T0,
    };
    let done = complete_root(store, request.clone()).unwrap();
    assert_eq!(done.revision, 1);
    assert_eq!(done.state, TaskState::Completed);
    let again = complete_root(store, request).unwrap();
    assert_eq!(again.state, TaskState::Completed);
    assert_eq!(outcome_count(store, plan.root_task_id), 1);
    let recorded = store
        .replay_stream(EventStreamId::RootTask(plan.root_task_id))
        .unwrap()
        .into_iter()
        .find_map(|event| match event.payload {
            EventPayload::OutcomeRecorded(record) => Some(record),
            _ => None,
        })
        .unwrap();
    assert_eq!(recorded.verdict, VerificationVerdict::Passed);
    assert!(recorded.summary.contains("revision 1"));
    assert_eq!(
        recorded.evidence,
        done.evidence
            .iter()
            .map(|pointer| pointer.artifact.clone())
            .collect::<Vec<_>>()
    );
    for artifact in &recorded.evidence {
        let _ = readable(store, artifact);
    }
    recorded.evidence
}

#[cfg(target_os = "macos")]
fn blank_report(node: StrategyNodeId) -> NodeReport {
    NodeReport {
        node,
        agent_succeeded: true,
        pointers: Vec::new(),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn direct_task_retains_evidence_and_completes_only_by_protocol() {
    let mut ready = prepare_solo();
    let mut loop_plan = ready.plan.clone();
    loop_plan.nodes[0].style = ExecutionStyle::Loop;
    let rejected = run_solo(
        &mut ready,
        &loop_plan,
        vec![write_step("note.txt", "solo-proof\n"), stop_step()],
        true,
        unborn_workspace(),
        None,
    )
    .unwrap_err();
    assert!(matches!(rejected, SoloError::NotSolo(_)));
    assert!(!ready.lab.repo.join("note.txt").exists());
    assert_root_open(&ready.store, ready.lab.root_task);

    let plan = ready.plan.clone();
    let result = run_solo(
        &mut ready,
        &plan,
        vec![write_step("note.txt", "solo-proof\n"), stop_step()],
        true,
        unborn_workspace(),
        None,
    )
    .unwrap();
    assert_eq!(
        result.disposition,
        arma_engine::solo::AttemptDisposition::Succeeded
    );
    assert_eq!(result.evidence.len(), 1);
    assert_eq!(result.evidence[0].key, "proof");
    assert_eq!(result.evidence[0].criterion_id, ready.unit.criterion);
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
    assert_eq!(
        verdicts(&ready.store, ready.lab.root_task),
        vec![VerificationVerdict::Passed]
    );
    let stdout = readable(&ready.store, &result.evidence[0].artifact);
    assert!(
        stdout
            .windows(b"solo-proof".len())
            .any(|window| window == b"solo-proof")
    );
    assert_eq!(
        result.evidence[0].artifact.provenance.source,
        EvidenceSource::LocallyMeasured
    );
    assert!(
        ready
            .store
            .running_attempts(ready.lab.root_task)
            .unwrap()
            .is_empty()
    );
    let flights = ready.store.schedule_flights(ready.lab.root_task).unwrap();
    assert!(!flights.is_empty());
    assert!(
        flights
            .iter()
            .all(|flight| flight.status == FlightStatus::Committed)
    );
    assert_root_open(&ready.store, ready.lab.root_task);

    let criteria = [direct_contract(
        ready.unit.criterion,
        "note.txt prints solo-proof",
    )];
    let planted = ready
        .store
        .put_artifact(
            b"planted-proof\n".as_slice(),
            "text/plain",
            Provenance {
                source: EvidenceSource::ProviderReported,
                method: "provider.report".into(),
                observed_at: T0,
            },
        )
        .unwrap();
    let missing = complete_root(
        &mut ready.store,
        CompletionRequest {
            plan: &ready.plan,
            reports: &[NodeReport {
                node: ready.unit.node,
                agent_succeeded: true,
                pointers: vec![result.evidence[0].clone()],
            }],
            now: T0,
        },
    )
    .unwrap_err();
    assert!(matches!(missing, CompletionError::NoContract));
    assert_root_open(&ready.store, ready.lab.root_task);

    pin(&mut ready.store, &ready.plan, &criteria);
    assert!(matches!(
        refusal(&mut ready.store, &ready.plan, &[blank_report(ready.unit.node)]),
        CompletionRefusal::MissingEvidence { node, ref key }
            if node == ready.unit.node && key == "proof"
    ));
    assert_root_open(&ready.store, ready.lab.root_task);
    let planted_report = [NodeReport {
        node: ready.unit.node,
        agent_succeeded: true,
        pointers: vec![arma_engine::solo::EvidencePointer {
            key: "proof".into(),
            criterion_id: ready.unit.criterion,
            artifact: planted,
        }],
    }];
    assert!(matches!(
        refusal(&mut ready.store, &ready.plan, &planted_report),
        CompletionRefusal::MissingEvidence { node, ref key }
            if node == ready.unit.node && key == "proof"
    ));
    assert_root_open(&ready.store, ready.lab.root_task);

    let reports = [NodeReport {
        node: ready.unit.node,
        agent_succeeded: false,
        pointers: result.evidence.clone(),
    }];
    let evidence = close_once(&mut ready.store, &ready.plan, &reports);
    assert_eq!(evidence, vec![result.evidence[0].artifact.clone()]);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert!(
        readable(&ready.store, &evidence[0])
            .windows(b"solo-proof".len())
            .any(|window| window == b"solo-proof")
    );
}

#[cfg(target_os = "macos")]
fn graph_contracts(graph: &GraphPlan) -> Vec<ContractCriterion> {
    graph
        .units
        .iter()
        .flat_map(|unit| {
            unit.criteria.iter().map(|criterion| ContractCriterion {
                id: criterion.criterion_id,
                contract_id: criterion.id.clone(),
                outcome: criterion.outcome.clone(),
                evidence: criterion.evidence.clone(),
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn graph_reports(
    execution: &GraphExecution,
    agent_succeeded: bool,
    include: bool,
) -> Vec<NodeReport> {
    execution
        .units
        .iter()
        .map(|unit| NodeReport {
            node: unit.node,
            agent_succeeded,
            pointers: if include {
                unit.attempts.last().unwrap().evidence.clone()
            } else {
                Vec::new()
            },
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn unit_status<'a>(
    execution: &'a GraphExecution,
    key: &str,
) -> &'a arma_engine::graph::UnitExecution {
    execution.units.iter().find(|unit| unit.key == key).unwrap()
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
#[test]
fn parallel_independent_paths_proceed_together() {
    let mut ready = prepare_graph();
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    assert_eq!(
        ready
            .graph
            .plan
            .ready_set(&parent(), &ScheduleSnapshot::empty())
            .unwrap(),
        vec![branch_a, branch_b]
    );
    let calls_a = Arc::new(AtomicUsize::new(0));
    let calls_b = Arc::new(AtomicUsize::new(0));
    let calls_m = Arc::new(AtomicUsize::new(0));
    let mut adapters = HashMap::new();
    adapters.insert(
        branch_a,
        adapter(
            vec![write_step("branch-a.txt", "branch-a\n"), stop_step()],
            &calls_a,
        ),
    );
    adapters.insert(
        branch_b,
        adapter(
            vec![write_step("branch-b.txt", "branch-b\n"), stop_step()],
            &calls_b,
        ),
    );
    adapters.insert(
        merge,
        adapter(
            vec![write_step("merged.txt", "merged\n"), stop_step()],
            &calls_m,
        ),
    );
    let checks = checks_for(&ready);
    let repo = ready.lab.repo.clone();
    let waiting = Arc::clone(&calls_m);
    let mut hook = move |id: StrategyNodeId| {
        assert_eq!(id, merge);
        assert_eq!(waiting.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(repo.join("branch-a.txt")).unwrap(), b"branch-a\n");
        assert_eq!(fs::read(repo.join("branch-b.txt")).unwrap(), b"branch-b\n");
        assert!(!repo.join("merged.txt").exists());
    };
    let execution = run_graph(
        &mut ready,
        &mut adapters,
        &checks,
        &line_scripts(),
        Some(&mut hook),
    )
    .unwrap();

    assert_eq!(execution.waves.len(), 2);
    assert_eq!(execution.waves[0].granted.len(), 2);
    assert!(execution.waves[0].granted.contains(&branch_a));
    assert!(execution.waves[0].granted.contains(&branch_b));
    assert!(!execution.waves[0].granted.contains(&merge));
    assert_eq!(execution.waves[1].granted, vec![merge]);
    assert_eq!(calls_a.load(Ordering::SeqCst), 2);
    assert_eq!(calls_b.load(Ordering::SeqCst), 2);
    assert_eq!(calls_m.load(Ordering::SeqCst), 2);
    assert_eq!(unit_status(&execution, "A").status, UnitStatus::Succeeded);
    assert_eq!(unit_status(&execution, "B").status, UnitStatus::Succeeded);
    assert_eq!(unit_status(&execution, "M").status, UnitStatus::Succeeded);
    assert!(execution.replans.is_empty());
    assert_eq!(
        fs::read(ready.lab.repo.join("branch-a.txt")).unwrap(),
        b"branch-a\n"
    );
    assert_eq!(
        fs::read(ready.lab.repo.join("branch-b.txt")).unwrap(),
        b"branch-b\n"
    );
    assert_eq!(
        fs::read(ready.lab.repo.join("merged.txt")).unwrap(),
        b"merged\n"
    );
    assert_eq!(
        verdicts(&ready.store, ready.lab.root_task),
        vec![
            VerificationVerdict::Passed,
            VerificationVerdict::Passed,
            VerificationVerdict::Passed
        ]
    );
    let artifact = execution.result_artifact.clone().unwrap();
    assert!(!readable(&ready.store, &artifact).is_empty());
    assert_eq!(artifact.provenance.method, "graph.execution");
    let flights = ready.store.schedule_flights(ready.lab.root_task).unwrap();
    assert!(!flights.is_empty());
    assert!(
        flights
            .iter()
            .all(|flight| flight.status == FlightStatus::Committed)
    );
    assert_root_open(&ready.store, ready.lab.root_task);

    let criteria = graph_contracts(&ready.graph);
    pin(&mut ready.store, &ready.graph.plan, &criteria);
    let missing = refusal(
        &mut ready.store,
        &ready.graph.plan,
        &graph_reports(&execution, true, false),
    );
    let expected_key = ready
        .graph
        .units
        .iter()
        .find(|unit| unit.key == "A")
        .unwrap()
        .criteria[0]
        .id
        .clone();
    assert!(matches!(
        missing,
        CompletionRefusal::MissingEvidence { node, key }
            if node == branch_a && key == expected_key
    ));
    assert_root_open(&ready.store, ready.lab.root_task);
    let reports = graph_reports(&execution, false, true);
    let evidence = close_once(&mut ready.store, &ready.graph.plan, &reports);
    assert_eq!(evidence.len(), 3);
    assert_eq!(
        fs::read(ready.lab.repo.join("merged.txt")).unwrap(),
        b"merged\n"
    );
    assert!(!readable(&ready.store, &artifact).is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn failed_prerequisite_does_not_start_the_dependent() {
    let mut ready = prepare_graph();
    let branch_a = node_of(&ready.graph, "A");
    let branch_b = node_of(&ready.graph, "B");
    let merge = node_of(&ready.graph, "M");
    let blocked = ScheduleSnapshot {
        nodes: vec![
            NodeObservation {
                id: branch_a,
                state: NodeScheduleState::Failed,
            },
            NodeObservation {
                id: branch_b,
                state: NodeScheduleState::Succeeded,
            },
        ],
    };
    assert!(
        ready
            .graph
            .plan
            .ready_set(&parent(), &blocked)
            .unwrap()
            .is_empty()
    );
    let corrupt = ScheduleSnapshot {
        nodes: vec![
            NodeObservation {
                id: branch_a,
                state: NodeScheduleState::Failed,
            },
            NodeObservation {
                id: branch_b,
                state: NodeScheduleState::Succeeded,
            },
            NodeObservation {
                id: merge,
                state: NodeScheduleState::Running,
            },
        ],
    };
    assert!(matches!(
        ready.graph.plan.ready_set(&parent(), &corrupt),
        Err(StrategyScheduleError::StartedBeforePrerequisite { node, prerequisite, .. })
            if node == merge && prerequisite == branch_a
    ));

    let calls_m = Arc::new(AtomicUsize::new(0));
    let mut adapters = HashMap::new();
    adapters.insert(
        branch_a,
        adapter(vec![stop_step()], &Arc::new(AtomicUsize::new(0))),
    );
    adapters.insert(
        branch_b,
        adapter(
            vec![write_step("branch-b.txt", "branch-b\n"), stop_step()],
            &Arc::new(AtomicUsize::new(0)),
        ),
    );
    adapters.insert(
        merge,
        adapter(
            vec![write_step("merged.txt", "merged\n"), stop_step()],
            &calls_m,
        ),
    );
    let checks = checks_for(&ready);
    let execution = run_graph(&mut ready, &mut adapters, &checks, &line_scripts(), None).unwrap();

    assert_eq!(execution.waves.len(), 1);
    assert!(execution.waves[0].granted.contains(&branch_a));
    assert!(execution.waves[0].granted.contains(&branch_b));
    assert!(!execution.started.contains(&merge));
    assert_eq!(calls_m.load(Ordering::SeqCst), 0);
    assert_eq!(unit_status(&execution, "A").status, UnitStatus::Failed);
    assert_eq!(unit_status(&execution, "B").status, UnitStatus::Succeeded);
    assert_eq!(unit_status(&execution, "M").status, UnitStatus::Replanned);
    assert!(unit_status(&execution, "M").attempts.is_empty());
    assert_eq!(
        attempt_rows(&ready.store, unit_status(&execution, "M").work_unit),
        0
    );
    assert_eq!(execution.replans.len(), 1);
    assert_eq!(
        execution.replans[0].reason,
        ReplanReason::FailedPrerequisite
    );
    assert_eq!(execution.replans[0].failed_node, branch_a);
    assert_eq!(execution.replans[0].dependent, merge);
    assert!(!ready.lab.repo.join("branch-a.txt").exists());
    assert_eq!(
        fs::read(ready.lab.repo.join("branch-b.txt")).unwrap(),
        b"branch-b\n"
    );
    assert!(!ready.lab.repo.join("merged.txt").exists());
    assert!(
        ready
            .store
            .schedule_nodes(ready.lab.root_task)
            .unwrap()
            .iter()
            .all(|record| record.node_id != merge)
    );
    assert_eq!(
        verdicts(&ready.store, ready.lab.root_task),
        vec![VerificationVerdict::Failed, VerificationVerdict::Passed]
    );
    let passed = ready
        .store
        .replay_stream(EventStreamId::RootTask(ready.lab.root_task))
        .unwrap()
        .into_iter()
        .find_map(|event| match event.payload {
            EventPayload::VerificationRecorded(result)
                if result.verdict == VerificationVerdict::Passed =>
            {
                Some(result)
            }
            _ => None,
        })
        .unwrap();
    assert!(!passed.evidence.is_empty());
    for artifact in &passed.evidence {
        assert_eq!(artifact.provenance.source, EvidenceSource::LocallyMeasured);
        let bytes = readable(&ready.store, artifact);
        assert!(
            bytes
                .windows(b"branch-b".len())
                .any(|window| window == b"branch-b")
        );
    }
    let artifact = execution.result_artifact.clone().unwrap();
    assert!(!readable(&ready.store, &artifact).is_empty());
    assert_root_open(&ready.store, ready.lab.root_task);

    let criteria = graph_contracts(&ready.graph);
    pin(&mut ready.store, &ready.graph.plan, &criteria);
    assert!(matches!(
        refusal(
            &mut ready.store,
            &ready.graph.plan,
            &graph_reports(&execution, true, false)
        ),
        CompletionRefusal::IncompleteNode { node } if node == branch_a
    ));
    assert_root_open(&ready.store, ready.lab.root_task);
    assert_eq!(
        fs::read(ready.lab.repo.join("branch-b.txt")).unwrap(),
        b"branch-b\n"
    );
    assert_eq!(calls_m.load(Ordering::SeqCst), 0);
    assert!(!readable(&ready.store, &artifact).is_empty());
}

#[cfg(target_os = "macos")]
struct RepeatScript {
    write_next: bool,
    objectives: Vec<String>,
}

#[cfg(target_os = "macos")]
impl AttemptAdapter for RepeatScript {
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
        let arguments = if turn.objective.contains("targeted fix:") {
            write_existing("wrong\n", "wrong\n")
        } else {
            write_absent("wrong\n")
        };
        Ok(AttemptStep::Tool {
            name: "write".into(),
            arguments,
        })
    }
}

#[cfg(target_os = "macos")]
fn loop_budget(attempts: u64) -> StrategyBudget {
    StrategyBudget {
        token_ceiling: None,
        attempt_ceiling: NonZeroU64::new(attempts),
        time_ms_ceiling: None,
        spend: RoleBudget::Inherit {},
    }
}

#[cfg(target_os = "macos")]
fn loop_stops() -> Vec<StopCondition> {
    vec![
        StopCondition::Success,
        StopCondition::Stagnation,
        StopCondition::BudgetExhausted,
        StopCondition::Cancel,
    ]
}

#[cfg(target_os = "macos")]
fn prepare_loop() -> (Lab, Store, Arc<ProjectRoot>, Unit, StrategyPlan) {
    let lab = Lab::new("revise until the note proves");
    let unit = insert_unit(&lab, "write note.txt");
    let stops = loop_stops();
    let node = StrategyNode {
        id: unit.node,
        style: ExecutionStyle::Loop,
        swarm_mode: None,
        roles: vec![executor()],
        dependencies: Vec::new(),
        acceptance: vec![unit.criterion],
        budget: loop_budget(8),
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "note.txt prints loop-proof".into(),
            criterion_id: unit.criterion,
        }],
        stop_conditions: stops.clone(),
        resources: Vec::new(),
    };
    let plan = StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: lab.root_task,
        entry_nodes: vec![node.id],
        nodes: vec![node],
        budget: loop_budget(8),
        stop_conditions: stops,
    };
    assert!(plan.validate(&parent()).is_ok());
    let root = Arc::new(ProjectRoot::discover(lab.project, &lab.repo, Vec::new()).unwrap());
    let store = lab.open();
    (lab, store, root, unit, plan)
}

#[cfg(target_os = "macos")]
fn run_loop(
    lab: &Lab,
    store: &mut Store,
    root: &Arc<ProjectRoot>,
    unit: &Unit,
    plan: &StrategyPlan,
    script: &mut RepeatScript,
) -> LoopResult {
    let digest = tool_digest();
    let mut registry = ToolRegistry::default();
    edits::register(&mut registry, root.clone(), digest).unwrap();
    let root_for_grants = root.clone();
    let grants = move || Grants {
        read: vec![root_for_grants.path().into()],
        write: vec![root_for_grants.path().into()],
        execute: vec![prove_command(&root_for_grants, LOOP_PROVE)],
        tool: vec![
            project_tools::identity("write", digest),
            project_tools::identity("patch", digest),
        ],
        ..Grants::default()
    };
    let check = ExecutableCheck {
        criterion_id: unit.criterion,
        evidence_key: "proof".into(),
        command: prove_command(root, LOOP_PROVE),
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
    };
    let parent = parent();
    let cancel = Cancellation::default();
    let progress = MeasurableProgress;
    run_iterative_loop(
        store,
        None,
        LoopRequest {
            plan,
            node: unit.node,
            first_attempt: unit.attempt,
            work_unit: unit.work,
            critical: false,
            schedule: LoopSchedule {
                parent: &parent,
                pool: WorkerPoolBounds {
                    capacity: NonZeroU32::MIN,
                    critical_reserve: 0,
                },
                worker: "worker-a",
                started_at: T0,
                lease_ms: LEASE_MS,
            },
            route: route(),
            objective: "Write note.txt and prove the line.".into(),
            adapter: script,
            environment: LoopEnvironment {
                registry: &registry,
                root,
                project_id: lab.project,
                grants: &grants,
            },
            checks: std::slice::from_ref(&check),
            cancel: &cancel,
            max_calls: NonZeroUsize::new(4).unwrap(),
            cancel_after_effects: None,
            evaluator: &progress,
        },
    )
    .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn stagnation_stops_without_another_attempt() {
    let (lab, mut store, root, unit, plan) = prepare_loop();
    let mut script = RepeatScript {
        write_next: true,
        objectives: Vec::new(),
    };
    let result = run_loop(&lab, &mut store, &root, &unit, &plan, &mut script);
    assert_eq!(result.stop, LoopStop::Stagnation);
    assert_eq!(result.iterations.len(), 2);
    assert_eq!(plan.nodes[0].budget.attempt_ceiling, NonZeroU64::new(8));
    assert!(result.iterations[1].repeated_premise);
    assert!(result.iterations[1].revision.is_none());
    assert_eq!(script.objectives.len(), 2);
    assert!(script.objectives[1].contains("measured progress:"));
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
    assert_eq!(fs::read(lab.repo.join("note.txt")).unwrap(), b"wrong\n");
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM attempts WHERE root_task_id = ?1",
            lab.root_task
        ),
        2
    );
    assert_eq!(
        scalar(
            &store,
            "SELECT count(*) FROM work_units WHERE root_task_id = ?1",
            lab.root_task
        ),
        1
    );
    assert_eq!(
        attempt_state(&store, result.iterations[1].attempt),
        AttemptState::Finished(AttemptOutcome::Failed { retryable: false })
    );
    assert_eq!(
        store.schedule_nodes(lab.root_task).unwrap()[0].state,
        NodeScheduleState::Failed
    );
    assert_eq!(work_state(&store, unit.work), TaskState::Failed);
    assert_eq!(
        verdicts(&store, lab.root_task),
        vec![VerificationVerdict::Failed, VerificationVerdict::Failed]
    );
    assert!(method_count(&store, "schedule.flight.tool") >= 1);
    assert_root_open(&store, lab.root_task);

    let criteria = [direct_contract(
        unit.criterion,
        "note.txt prints loop-proof",
    )];
    pin(&mut store, &plan, &criteria);
    assert!(matches!(
        refusal(&mut store, &plan, &[blank_report(unit.node)]),
        CompletionRefusal::IncompleteNode { node } if node == unit.node
    ));
    assert_root_open(&store, lab.root_task);
    assert_eq!(fs::read(lab.repo.join("note.txt")).unwrap(), b"wrong\n");
    assert_eq!(script.objectives.len(), 2);
}

#[cfg(target_os = "macos")]
fn before_workspace() -> HandoffWorkspace {
    HandoffWorkspace {
        revision: HandoffRevision::Unborn,
        fingerprint: Sha256Digest(Sha256::digest(b"tool-before").into()),
        changes: HandoffChanges::Clean,
    }
}

#[cfg(target_os = "macos")]
fn flight(store: &Store, root: RootTaskId) -> FlightRecord {
    let flights = store.schedule_flights(root).unwrap();
    assert_eq!(flights.len(), 1);
    flights.into_iter().next().unwrap()
}

#[cfg(target_os = "macos")]
fn tool_only() -> Vec<Result<AttemptStep, AttemptAdapterError>> {
    vec![write_step("note.txt", "solo-proof\n")]
}

#[cfg(target_os = "macos")]
fn tool_then_stop() -> Vec<Result<AttemptStep, AttemptAdapterError>> {
    vec![write_step("note.txt", "solo-proof\n"), stop_step()]
}

#[cfg(target_os = "macos")]
#[test]
fn resumed_task_keeps_state_and_does_not_reexecute() {
    let mut ready = prepare_solo();
    let lease = ready.grant.lease.id;
    let workspace = before_workspace();
    let plan = ready.plan.clone();
    let interrupted = run_solo(
        &mut ready,
        &plan,
        tool_only(),
        true,
        workspace.clone(),
        Some(FlightInterrupt::AfterToolVisible),
    )
    .unwrap_err();
    assert!(matches!(interrupted, SoloError::Interrupted));
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
    assert_eq!(
        flight(&ready.store, ready.lab.root_task).status,
        FlightStatus::Open
    );
    assert_eq!(
        scalar(
            &ready.store,
            "SELECT count(*) FROM attempts WHERE root_task_id = ?1",
            ready.lab.root_task
        ),
        1
    );
    assert_root_open(&ready.store, ready.lab.root_task);

    let criteria = [direct_contract(
        ready.unit.criterion,
        "note.txt prints solo-proof",
    )];
    pin(&mut ready.store, &ready.plan, &criteria);
    assert!(matches!(
        refusal(&mut ready.store, &ready.plan, &[blank_report(ready.unit.node)]),
        CompletionRefusal::OpenFlight { node, attempt }
            if node == ready.unit.node && attempt == ready.unit.attempt
    ));

    let refused = run_solo(
        &mut ready,
        &plan,
        tool_then_stop(),
        true,
        workspace.clone(),
        None,
    )
    .unwrap_err();
    assert!(matches!(refused, SoloError::Unreconciled));
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(
        flight(&ready.store, ready.lab.root_task).status,
        FlightStatus::Open
    );

    let digest = flight(&ready.store, ready.lab.root_task)
        .visible_digest
        .unwrap();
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
    assert_eq!(disagreed.effects.len(), 1);
    assert_eq!(disagreed.effects[0].decision, EffectDecision::Divergent);
    assert!(!disagreed.in_flight[0].resume);
    assert!(matches!(
        refusal(&mut ready.store, &ready.plan, &[blank_report(ready.unit.node)]),
        CompletionRefusal::DivergentFlight { node, attempt }
            if node == ready.unit.node && attempt == ready.unit.attempt
    ));
    let still = run_solo(
        &mut ready,
        &plan,
        tool_then_stop(),
        true,
        workspace.clone(),
        None,
    )
    .unwrap_err();
    assert!(matches!(still, SoloError::Unreconciled));
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );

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
    let restored = reconciled_bytes(
        &ready.store,
        ready.unit.attempt,
        &agreed.effects[0].idempotency_key,
    )
    .unwrap();
    assert_eq!(restored.bytes, b"solo-proof\n");
    assert_root_open(&ready.store, ready.lab.root_task);

    let result = run_solo(&mut ready, &plan, tool_then_stop(), true, workspace, None).unwrap();
    assert_eq!(
        result.disposition,
        arma_engine::solo::AttemptDisposition::Succeeded
    );
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
    assert_eq!(
        flight(&ready.store, ready.lab.root_task).status,
        FlightStatus::Reconciled
    );
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(
        scalar(
            &ready.store,
            "SELECT count(*) FROM attempts WHERE root_task_id = ?1",
            ready.lab.root_task
        ),
        1
    );
    assert_eq!(
        ready.store.schedule_nodes(ready.lab.root_task).unwrap()[0].state,
        NodeScheduleState::Succeeded
    );
    assert_eq!(
        verdicts(&ready.store, ready.lab.root_task),
        vec![VerificationVerdict::Passed]
    );
    assert!(
        ready
            .store
            .running_attempts(ready.lab.root_task)
            .unwrap()
            .is_empty()
    );
    assert_root_open(&ready.store, ready.lab.root_task);

    assert!(matches!(
        refusal(&mut ready.store, &ready.plan, &[blank_report(ready.unit.node)]),
        CompletionRefusal::MissingEvidence { node, ref key }
            if node == ready.unit.node && key == "proof"
    ));
    let reports = [NodeReport {
        node: ready.unit.node,
        agent_succeeded: false,
        pointers: result.evidence.clone(),
    }];
    let evidence = close_once(&mut ready.store, &ready.plan, &reports);
    assert_eq!(evidence, vec![result.evidence[0].artifact.clone()]);
    assert_eq!(
        fs::read(ready.lab.repo.join("note.txt")).unwrap(),
        b"solo-proof\n"
    );
    assert_eq!(method_count(&ready.store, "schedule.flight.tool"), 1);
}
