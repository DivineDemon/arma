//! Native PStack workflow bridge.
//!
//! Routes a task to a poteto-mode playbook and compiles a validated harness
//! plan: strategy kind, role assignments, ordered steps, and verification
//! obligations. Real loop/graph/swarm/council execution is owned by later
//! phases; this module maps primitives and can dry-run them through a fake
//! workflow adapter.

use std::collections::HashSet;

use arma_domain::{Role, RootTaskId, StrategyKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Upstream poteto-mode playbook identifiers supported by the bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlaybookId {
    BugFix,
    Feature,
    Investigation,
}

impl PlaybookId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BugFix => "bug-fix",
            Self::Feature => "feature",
            Self::Investigation => "investigation",
        }
    }
}

/// Harness orchestration primitive a playbook step maps onto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanPrimitive {
    Solo,
    IterativeLoop,
    DependencyGraph,
    CollaborativeSwarm,
    DecisionCouncil,
    Verification,
}

/// One compiled plan step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    pub id: String,
    pub title: String,
    pub role: Role,
    pub primitive: PlanPrimitive,
    pub skills: Vec<String>,
    pub requires_verification: bool,
}

/// Compiled harness plan produced from a PStack playbook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowPlan {
    pub root_task_id: RootTaskId,
    pub playbook: PlaybookId,
    pub strategy: StrategyKind,
    pub roles: Vec<Role>,
    pub steps: Vec<PlanStep>,
    pub verification_required: bool,
    pub source_playbook: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum BridgeError {
    #[error("task did not match a supported poteto-mode playbook")]
    Unroutable,
    #[error("compiled plan failed validation: {0}")]
    InvalidPlan(String),
    #[error("workflow adapter rejected step `{step}`: {message}")]
    Adapter { step: String, message: String },
}

/// Result of dry-running a plan against a workflow adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowExecution {
    pub completed_steps: Vec<String>,
    pub adapter_events: Vec<String>,
}

/// Adapter surface for mapped orchestration. Later phases bind real engines.
pub trait WorkflowAdapter {
    fn begin(&mut self, plan: &WorkflowPlan) -> Result<(), BridgeError>;
    fn run_step(&mut self, plan: &WorkflowPlan, step: &PlanStep) -> Result<(), BridgeError>;
    fn finish(&mut self, plan: &WorkflowPlan) -> Result<(), BridgeError>;
}

/// In-memory fake adapter used by offline proofs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FakeWorkflowAdapter {
    pub events: Vec<String>,
    pub fail_step: Option<String>,
}

impl WorkflowAdapter for FakeWorkflowAdapter {
    fn begin(&mut self, plan: &WorkflowPlan) -> Result<(), BridgeError> {
        self.events.push(format!(
            "begin:{}:{}",
            plan.playbook.as_str(),
            strategy_name(plan.strategy)
        ));
        Ok(())
    }

    fn run_step(&mut self, _plan: &WorkflowPlan, step: &PlanStep) -> Result<(), BridgeError> {
        if self.fail_step.as_deref() == Some(step.id.as_str()) {
            return Err(BridgeError::Adapter {
                step: step.id.clone(),
                message: "injected failure".into(),
            });
        }
        self.events.push(format!(
            "step:{}:{:?}:{}",
            step.id,
            step.role,
            primitive_name(step.primitive)
        ));
        Ok(())
    }

    fn finish(&mut self, plan: &WorkflowPlan) -> Result<(), BridgeError> {
        self.events.push(format!(
            "finish:{}:verification={}",
            plan.playbook.as_str(),
            plan.verification_required
        ));
        Ok(())
    }
}

/// Route a natural-language task to a supported playbook.
pub fn route_playbook(task: &str) -> Result<PlaybookId, BridgeError> {
    let lower = task.to_ascii_lowercase();
    if is_investigation(&lower) {
        return Ok(PlaybookId::Investigation);
    }
    if is_bug(&lower) {
        return Ok(PlaybookId::BugFix);
    }
    if is_feature(&lower) {
        return Ok(PlaybookId::Feature);
    }
    Err(BridgeError::Unroutable)
}

/// Compile a validated workflow plan for the routed playbook.
pub fn compile_workflow_plan(
    root_task_id: RootTaskId,
    task: &str,
) -> Result<WorkflowPlan, BridgeError> {
    let playbook = route_playbook(task)?;
    let plan = match playbook {
        PlaybookId::BugFix => bug_fix_plan(root_task_id),
        PlaybookId::Feature => feature_plan(root_task_id),
        PlaybookId::Investigation => investigation_plan(root_task_id),
    };
    validate_workflow_plan(&plan)?;
    Ok(plan)
}

/// Fail closed when required roles, steps, or verification are missing.
pub fn validate_workflow_plan(plan: &WorkflowPlan) -> Result<(), BridgeError> {
    if plan.steps.is_empty() {
        return Err(BridgeError::InvalidPlan("plan has no steps".into()));
    }
    if !plan.roles.contains(&Role::Lead) {
        return Err(BridgeError::InvalidPlan("lead role is required".into()));
    }
    let step_roles: HashSet<_> = plan.steps.iter().map(|step| step.role).collect();
    for role in &plan.roles {
        if !step_roles.contains(role) {
            return Err(BridgeError::InvalidPlan(format!(
                "role `{role:?}` is declared but unused"
            )));
        }
    }
    if plan.verification_required {
        let ok = plan.steps.iter().any(|step| {
            step.requires_verification || step.primitive == PlanPrimitive::Verification
        });
        if !ok {
            return Err(BridgeError::InvalidPlan(
                "verification_required without a verification step".into(),
            ));
        }
    }
    if plan.playbook == PlaybookId::Investigation && plan.verification_required {
        return Err(BridgeError::InvalidPlan(
            "investigation plans are read-only and must not require verification gates".into(),
        ));
    }
    let expected = match plan.playbook {
        PlaybookId::BugFix => StrategyKind::IterativeLoop,
        PlaybookId::Feature => StrategyKind::DependencyGraph,
        PlaybookId::Investigation => StrategyKind::Solo,
    };
    if plan.strategy != expected {
        return Err(BridgeError::InvalidPlan(format!(
            "playbook {} expects {:?}",
            plan.playbook.as_str(),
            expected
        )));
    }
    Ok(())
}

/// Dry-run the compiled plan through a workflow adapter.
pub fn execute_workflow_plan(
    plan: &WorkflowPlan,
    adapter: &mut dyn WorkflowAdapter,
) -> Result<WorkflowExecution, BridgeError> {
    validate_workflow_plan(plan)?;
    adapter.begin(plan)?;
    let mut completed_steps = Vec::new();
    for step in &plan.steps {
        adapter.run_step(plan, step)?;
        completed_steps.push(step.id.clone());
    }
    adapter.finish(plan)?;
    Ok(WorkflowExecution {
        completed_steps,
        adapter_events: Vec::new(),
    })
}

fn is_investigation(lower: &str) -> bool {
    lower.contains("don't change any code")
        || lower.contains("do not change any code")
        || lower.contains("how does")
        || lower.contains("why was")
        || lower.contains("architecture question")
        || (lower.contains("read-only") && lower.contains("investigat"))
}

fn is_bug(lower: &str) -> bool {
    lower.contains("bug")
        || lower.contains("repro")
        || lower.contains("regression")
        || lower.contains("broken")
        || lower.contains("fails")
        || lower.contains("failure")
        || lower.contains("two notifications")
        || (lower.contains("fix") && (lower.contains("defect") || lower.contains("issue")))
}

fn is_feature(lower: &str) -> bool {
    lower.contains("add a")
        || lower.contains("implement")
        || lower.contains("feature")
        || lower.contains("new flag")
        || lower.contains("--json")
        || lower.contains("build")
}

fn bug_fix_plan(root_task_id: RootTaskId) -> WorkflowPlan {
    WorkflowPlan {
        root_task_id,
        playbook: PlaybookId::BugFix,
        strategy: StrategyKind::IterativeLoop,
        roles: vec![Role::Lead, Role::Executor, Role::Reviewer],
        source_playbook: "bug-fix".into(),
        verification_required: true,
        steps: vec![
            step(
                "reproduce",
                "Reproduce on the matching surface",
                Role::Lead,
                PlanPrimitive::IterativeLoop,
                &["poteto-mode"],
                false,
            ),
            step(
                "bisect",
                "Binary-search the cause with runtime evidence",
                Role::Researcher,
                PlanPrimitive::IterativeLoop,
                &["why"],
                false,
            ),
            step(
                "architect-fix",
                "Plan the fix; architect across boundaries",
                Role::Lead,
                PlanPrimitive::Solo,
                &["architect"],
                false,
            ),
            step(
                "implement-fix",
                "Delegate scoped implementation",
                Role::Executor,
                PlanPrimitive::Solo,
                &[],
                false,
            ),
            step(
                "verify-fix",
                "Verify original repro on the same surface",
                Role::Reviewer,
                PlanPrimitive::Verification,
                &[],
                true,
            ),
            step(
                "sequence-commits",
                "Stage failing repro before the fix",
                Role::Executor,
                PlanPrimitive::IterativeLoop,
                &["tdd", "principle-sequence-verifiable-units"],
                false,
            ),
            step(
                "open-pr",
                "Run Opening a PR",
                Role::Lead,
                PlanPrimitive::Solo,
                &[],
                false,
            ),
        ],
    }
    .with_roles_from_steps()
}

fn feature_plan(root_task_id: RootTaskId) -> WorkflowPlan {
    WorkflowPlan {
        root_task_id,
        playbook: PlaybookId::Feature,
        strategy: StrategyKind::DependencyGraph,
        roles: vec![Role::Lead, Role::Executor, Role::Reviewer],
        source_playbook: "feature".into(),
        verification_required: true,
        steps: vec![
            step(
                "trace",
                "Trace the affected subsystem",
                Role::Lead,
                PlanPrimitive::Solo,
                &[],
                false,
            ),
            step(
                "architect",
                "Architect the data shape",
                Role::Lead,
                PlanPrimitive::DependencyGraph,
                &["architect", "principle-model-the-domain"],
                false,
            ),
            step(
                "throughput-checkpoint",
                "Write the throughput checkpoint",
                Role::Lead,
                PlanPrimitive::DependencyGraph,
                &["principle-separate-before-serializing-shared-state"],
                false,
            ),
            step(
                "implement",
                "Delegate implementation or arena alternatives",
                Role::Executor,
                PlanPrimitive::CollaborativeSwarm,
                &["arena"],
                false,
            ),
            step(
                "verify",
                "Verify on the matching surface",
                Role::Reviewer,
                PlanPrimitive::Verification,
                &[],
                true,
            ),
            step(
                "sequence-units",
                "Rebase into verifiable units",
                Role::Executor,
                PlanPrimitive::IterativeLoop,
                &["principle-sequence-verifiable-units"],
                false,
            ),
            step(
                "interrogate",
                "Interrogate contested design before shipping",
                Role::Reviewer,
                PlanPrimitive::DecisionCouncil,
                &["interrogate"],
                false,
            ),
            step(
                "open-pr",
                "Run Opening a PR",
                Role::Lead,
                PlanPrimitive::Solo,
                &[],
                false,
            ),
        ],
    }
    .with_roles_from_steps()
}

fn investigation_plan(root_task_id: RootTaskId) -> WorkflowPlan {
    WorkflowPlan {
        root_task_id,
        playbook: PlaybookId::Investigation,
        strategy: StrategyKind::Solo,
        roles: vec![Role::Lead, Role::Researcher],
        source_playbook: "investigation".into(),
        verification_required: false,
        steps: vec![
            step(
                "trace",
                "Trace the code the question is about",
                Role::Researcher,
                PlanPrimitive::Solo,
                &["why"],
                false,
            ),
            step(
                "checkpoint",
                "Record read-only throughput checkpoint",
                Role::Lead,
                PlanPrimitive::Solo,
                &[],
                false,
            ),
            step(
                "answer",
                "Produce the investigation output",
                Role::Lead,
                PlanPrimitive::Solo,
                &[],
                false,
            ),
            step(
                "unslop",
                "Apply unslop to the reply",
                Role::Lead,
                PlanPrimitive::Solo,
                &["unslop"],
                false,
            ),
        ],
    }
    .with_roles_from_steps()
}

fn step(
    id: &str,
    title: &str,
    role: Role,
    primitive: PlanPrimitive,
    skills: &[&str],
    requires_verification: bool,
) -> PlanStep {
    PlanStep {
        id: id.into(),
        title: title.into(),
        role,
        primitive,
        skills: skills.iter().map(|skill| (*skill).to_owned()).collect(),
        requires_verification,
    }
}

impl WorkflowPlan {
    fn with_roles_from_steps(mut self) -> Self {
        let mut roles = HashSet::new();
        roles.insert(Role::Lead);
        for step in &self.steps {
            roles.insert(step.role);
        }
        // Keep a stable lead-first order for validation and snapshots.
        let mut ordered = vec![Role::Lead];
        for role in [
            Role::Researcher,
            Role::Executor,
            Role::Reviewer,
            Role::CouncilChair,
        ] {
            if roles.contains(&role) && role != Role::Lead {
                ordered.push(role);
            }
        }
        self.roles = ordered;
        self
    }
}

fn strategy_name(kind: StrategyKind) -> &'static str {
    match kind {
        StrategyKind::Solo => "solo",
        StrategyKind::IterativeLoop => "iterative_loop",
        StrategyKind::DependencyGraph => "dependency_graph",
        StrategyKind::CollaborativeSwarm => "collaborative_swarm",
        StrategyKind::HierarchicalTeam => "hierarchical_team",
        StrategyKind::CompetitiveExecution => "competitive_execution",
        StrategyKind::DecisionCouncil => "decision_council",
    }
}

fn primitive_name(primitive: PlanPrimitive) -> &'static str {
    match primitive {
        PlanPrimitive::Solo => "solo",
        PlanPrimitive::IterativeLoop => "iterative_loop",
        PlanPrimitive::DependencyGraph => "dependency_graph",
        PlanPrimitive::CollaborativeSwarm => "collaborative_swarm",
        PlanPrimitive::DecisionCouncil => "decision_council",
        PlanPrimitive::Verification => "verification",
    }
}

/// Fill adapter events into the execution result after a successful run.
pub fn execute_workflow_plan_recorded(
    plan: &WorkflowPlan,
    adapter: &mut FakeWorkflowAdapter,
) -> Result<WorkflowExecution, BridgeError> {
    let mut execution = execute_workflow_plan(plan, adapter)?;
    execution.adapter_events = adapter.events.clone();
    Ok(execution)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_common_task_shapes() {
        assert_eq!(
            route_playbook("repro the crash then fix it").unwrap(),
            PlaybookId::BugFix
        );
        assert_eq!(
            route_playbook("add a --json flag and verify").unwrap(),
            PlaybookId::Feature
        );
        assert_eq!(
            route_playbook("how does routing work? don't change any code yet.").unwrap(),
            PlaybookId::Investigation
        );
    }
}
