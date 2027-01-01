//! Dependency-graph execution for a [`GraphPlan`](arma_intelligence::GraphPlan).
//!
//! [`execute_graph`] runs the plan's direct units ([`ExecutionStyle::Direct`],
//! [`StrategyKind::Solo`]) in ready-set order. Each grant is one call to
//! [`execute_solo`](crate::solo::execute_solo). The scheduler leases the node,
//! holds its `req:<key>` lock, and releases that lock when the attempt finishes.
//! Domain work units are top-level: the parent id stays empty, and order comes
//! from plan edges.
//!
//! A dependent is admitted only after every prerequisite has succeeded and the
//! affected edges have been merged and reverified. Reverify re-runs the
//! prerequisite checks, including negative cases on that unit. A failed edge
//! does not start the dependent.
//!
//! A failed attempt is not retryable in place. Selective retry admits a new
//! attempt for that node only, while the started count is below the tightest
//! node, plan, and parent attempt ceiling. Siblings are not reset. When the
//! ceiling is exhausted, or a prerequisite is cancelled, every still-pending
//! dependent that needs that success is replanned and is not started. Unrelated
//! ready units keep their grants.
//!
//! The lease must fit the tightest known time ceiling. Absent ceilings stay
//! unknown and are not treated as zero. This path does not call a model and
//! does not raise a token ceiling. [`complete_root`](crate::completion::complete_root)
//! closes the root; this executor does not. A merge
//! records a flight before its checks. [`crate::recovery`] skips those checks
//! only when the artifact digest and workspace revision agree.
//! [`composition_replan`] copies a blocked dependent into the checkpoint
//! composition input. This executor does not build the replacement strategy.

use std::collections::{HashMap, HashSet};
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};

use arma_domain::{
    AcceptanceCriterionId, ArtifactRef, Attempt, AttemptId, EventId, EventPayload, EventSequence,
    EventStreamId, EvidenceRequirement, EvidenceSource, ExecutionStyle, HandoffWorkspace,
    IdempotencyKey, PrerequisiteOutcome, Provenance, RunEvent, SchemaVersion, Sha256Digest,
    StrategyKind, StrategyNodeId, StrategyParentCaps, StrategyPlan, UtcTimestamp, WorkUnit,
    WorkUnitId,
};
use arma_intelligence::{CompositionReplan, CompositionReplanReason, GraphPlan, PlannedWorkUnit};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Grants, PermissionPolicy, PolicyError, Subject},
    sandbox,
    subprocess::{Cancellation, Outcome, ProcessEvidence},
    tools::{ToolContext, ToolRegistry},
};
use arma_store::{
    FlightKind, FlightOpen, FlightVisible, LoopAttemptAdmission, QuotaLedger, Store, StoreError,
    WorkerPoolBounds,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::recovery::{EffectAdmission, FlightInterrupt, RecoveryError, admit_effect, effect_key};
use crate::scheduler::{self, NodeAdmission, ScheduleGrant, ScheduleRequest};
use crate::solo::{
    AttemptAdapter, AttemptDisposition, EvidencePointer, ExecutableCheck, PreservedEdit,
    SoloAttemptResult, SoloError, SoloRequest, SoloTools, execute_solo,
};

/// Evidence key for a negative case on a planned unit. The check still uses
/// the criterion UUID the planner bound to that case.
pub fn negative_evidence_key(negative_id: &str) -> String {
    format!("neg:{negative_id}")
}

/// Tool runtime shared by every unit. Grants are rebuilt per attempt because
/// the subject carries the attempt and lease.
pub struct GraphTools<'a> {
    pub registry: &'a ToolRegistry,
    pub root: &'a ProjectRoot,
    pub project_id: arma_domain::ProjectId,
    pub grants: &'a dyn Fn() -> Grants,
}

/// Inputs for [`execute_graph`].
pub struct GraphRequest<'a> {
    pub graph: &'a GraphPlan,
    pub parent: &'a StrategyParentCaps,
    pub pool: WorkerPoolBounds,
    pub worker: &'a str,
    pub started_at: UtcTimestamp,
    pub lease_ms: u64,
    pub route: arma_domain::ModelRoute,
    /// One adapter per plan node. A retry continues with the same adapter.
    pub adapters: &'a mut HashMap<StrategyNodeId, Box<dyn AttemptAdapter>>,
    /// Criterion checks plus one `neg:<id>` check for each negative case.
    /// Criterion ids are the UUIDs already stored on the planned unit.
    pub checks: &'a HashMap<StrategyNodeId, Vec<ExecutableCheck>>,
    pub tools: GraphTools<'a>,
    pub cancel: &'a Cancellation,
    pub max_calls: NonZeroUsize,
    /// Workspace observed before tool writes and before a merge.
    pub workspace: HandoffWorkspace,
    /// When set, the matching merge point returns after the flight is durable.
    pub interrupt: Option<FlightInterrupt>,
}

/// Why a pending dependent will not be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplanReason {
    /// A prerequisite failed, was cancelled, or was itself replanned.
    FailedPrerequisite,
    /// Merged results no longer satisfy an incoming edge.
    EdgeReverifyFailed,
}

/// One edge that blocks a dependent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplanEdge {
    pub prerequisite: StrategyNodeId,
    pub dependent: StrategyNodeId,
}

/// Dependent that was not started. The revised objective is an input for
/// [`composition_replan`], not a replacement plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependentReplan {
    pub reason: ReplanReason,
    pub failed_node: StrategyNodeId,
    pub dependent: StrategyNodeId,
    /// Attempts the blocking node already started.
    pub prerequisite_attempts: u64,
    pub edges: Vec<ReplanEdge>,
    pub objective: String,
}

/// Copy a graph replan into the checkpoint composition input.
///
/// The objective, attempt count, and edges become the detail. The caller
/// composes at a checkpoint; this function does not choose a new strategy.
pub fn composition_replan(replan: &DependentReplan) -> CompositionReplan {
    let attempts = replan.prerequisite_attempts;
    let objective = replan.objective.trim();
    let edges = replan
        .edges
        .iter()
        .map(|edge| format!("{}->{}", edge.prerequisite, edge.dependent))
        .collect::<Vec<_>>()
        .join(",");
    let detail = if edges.is_empty() {
        format!("{objective} (prerequisite attempts: {attempts})")
    } else {
        format!("{objective} (prerequisite attempts: {attempts}; edges: {edges})")
    };
    CompositionReplan {
        reason: match replan.reason {
            ReplanReason::FailedPrerequisite => CompositionReplanReason::FailedPrerequisite,
            ReplanReason::EdgeReverifyFailed => CompositionReplanReason::EdgeReverifyFailed,
        },
        failed_node: replan.failed_node,
        dependent: replan.dependent,
        detail,
    }
}

/// One prerequisite check measured again after the merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeCheck {
    pub evidence_key: String,
    pub criterion_id: AcceptanceCriterionId,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<ArtifactRef>,
}

/// An incoming edge after result integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeReverify {
    pub prerequisite: StrategyNodeId,
    pub dependent: StrategyNodeId,
    pub passed: bool,
    pub checks: Vec<EdgeCheck>,
}

/// Integrated prerequisite results for one dependent, then the reverified edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedIntegration {
    pub dependent: StrategyNodeId,
    pub sources: Vec<StrategyNodeId>,
    pub evidence: Vec<EvidencePointer>,
    pub preserved: Vec<PreservedEdit>,
    pub digest: Sha256Digest,
    pub edges: Vec<EdgeReverify>,
}

/// How far one planned unit got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitStatus {
    Succeeded,
    Failed,
    Cancelled,
    /// Not leased. A prerequisite or a reverified edge blocked it.
    Replanned,
}

/// One unit's attempts. `retries` counts new attempts admitted after a failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitExecution {
    pub node: StrategyNodeId,
    pub key: String,
    pub work_unit: WorkUnitId,
    pub status: UnitStatus,
    pub retries: u64,
    pub attempts: Vec<SoloAttemptResult>,
}

/// Nodes leased together before any of them finished.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphWave {
    pub granted: Vec<StrategyNodeId>,
}

/// Structured result of one graph run. The root task stays open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphExecution {
    pub schema_version: SchemaVersion,
    pub planned_order: Vec<StrategyNodeId>,
    pub started: Vec<StrategyNodeId>,
    pub waves: Vec<GraphWave>,
    pub units: Vec<UnitExecution>,
    pub integrations: Vec<MergedIntegration>,
    pub replans: Vec<DependentReplan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_artifact: Option<ArtifactRef>,
}

#[derive(Debug, Error)]
pub enum GraphError {
    #[error("node {0} is not a direct solo work unit")]
    NotDirect(StrategyNodeId),
    #[error("node {node} requires {required} from {prerequisite}")]
    EdgeOutcome {
        node: StrategyNodeId,
        prerequisite: StrategyNodeId,
        required: PrerequisiteOutcome,
    },
    #[error("planned unit {0} does not match the strategy plan")]
    UnitMismatch(StrategyNodeId),
    #[error("graph verification contract does not cover the planned units")]
    Contract,
    #[error("graph lease exceeds the clamped time ceiling")]
    Ceiling,
    #[error("graph schedule clock overflowed")]
    Clock,
    #[error("node {0} has no adapter")]
    MissingAdapter(StrategyNodeId),
    #[error("node {0} was not granted")]
    NotGranted(StrategyNodeId),
    #[error("node {0} is already dispatched")]
    DeferredDispatched(StrategyNodeId),
    #[error("graph execution stalled on {0}")]
    Stalled(StrategyNodeId),
    #[error("the merge flight was killed before it could be reconciled")]
    Interrupted,
    #[error("an uncertain merge was not reexecuted")]
    Unreconciled,
    #[error(transparent)]
    Plan(#[from] arma_domain::StrategyPlanError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Attempt(#[from] SoloError),
    #[error(transparent)]
    Schedule(#[from] crate::scheduler::SchedulerError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotStatus {
    Pending,
    Succeeded,
    Failed,
    Cancelled,
    Replanned,
}

struct Slot {
    node: StrategyNodeId,
    key: String,
    work_unit: WorkUnitId,
    objective: String,
    attempt: Option<AttemptId>,
    lease: Option<arma_domain::LeaseId>,
    used: u64,
    ceiling: u64,
    retries: u64,
    status: SlotStatus,
    reverified: bool,
    results: Vec<SoloAttemptResult>,
}

/// Run a validated graph plan until every unit has succeeded, failed, been
/// cancelled, or been replanned.
///
/// `before_reverify` runs after a dependent's prerequisites have been merged
/// and before their checks run again. The dependent is not leased yet.
pub fn execute_graph(
    store: &mut Store,
    mut ledger: Option<&mut QuotaLedger>,
    request: GraphRequest<'_>,
    mut before_reverify: Option<&mut dyn FnMut(StrategyNodeId)>,
) -> Result<GraphExecution, GraphError> {
    let GraphRequest {
        graph,
        parent,
        pool,
        worker,
        started_at,
        lease_ms,
        route,
        adapters,
        checks,
        tools,
        cancel,
        max_calls,
        workspace,
        interrupt,
    } = request;

    let planned_order = graph.plan.topological_order()?;
    graph.plan.validate(parent)?;
    let execution = execution_plan(graph, checks)?;
    execution.validate(parent)?;
    if lease_ms == 0 {
        return Err(GraphError::Clock);
    }
    if let Some(limit) = time_limit(&execution, parent)
        && lease_ms > limit
    {
        return Err(GraphError::Ceiling);
    }

    let mut slots = slots_for(graph, parent);
    persist_units(store, graph, &slots, started_at)?;

    let mut started: Vec<StrategyNodeId> = Vec::new();
    let mut waves = Vec::new();
    let mut integrations = Vec::new();
    let mut replans = Vec::new();
    let mut wave = 0u64;
    let mut observed_at = started_at;
    let bound = slots
        .iter()
        .fold(slots.len() as u64, |total, slot| {
            total.saturating_add(slot.ceiling)
        })
        .saturating_add(2);

    for _ in 0..bound {
        let replanned = block_dependents(&mut slots, &execution, &mut replans);
        let verified = reverify_ready(
            store,
            &MergeVerification {
                plan: &execution,
                checks,
                tools: &tools,
                cancel,
                workspace: &workspace,
                interrupt,
                now: observed_at,
            },
            &mut slots,
            &mut before_reverify,
            &mut integrations,
            &mut replans,
        )?;
        let admissions = admissions_for(
            store,
            graph.plan.root_task_id,
            &execution,
            &mut slots,
            observed_at,
        )?;
        if admissions.is_empty() {
            if !replanned && !verified {
                break;
            }
            continue;
        }
        let (now, expires) = wave_clock(started_at, wave, lease_ms)?;
        observed_at = now;
        wave = wave.saturating_add(1);
        let outcome = scheduler::schedule(
            store,
            reborrow(&mut ledger),
            ScheduleRequest {
                plan: &execution,
                parent,
                pool,
                worker,
                now,
                lease_expires_at: expires,
                admissions: &admissions,
            },
        )?;
        if let Some(node) = outcome
            .in_flight
            .iter()
            .copied()
            .find(|node| !started.contains(node))
        {
            return Err(GraphError::DeferredDispatched(node));
        }
        let grants: Vec<ScheduleGrant> =
            outcome.granted.into_iter().chain(outcome.resumed).collect();
        if grants.is_empty() {
            if !replanned && !verified {
                break;
            }
            continue;
        }
        waves.push(GraphWave {
            granted: grants.iter().map(|grant| grant.node).collect(),
        });
        for grant in &grants {
            if !started.contains(&grant.node) {
                started.push(grant.node);
            }
            let slot =
                slot_mut(&mut slots, grant.node).ok_or(GraphError::NotGranted(grant.node))?;
            slot.used = slot.used.saturating_add(1);
            slot.lease = Some(grant.lease.id);
            slot.attempt = Some(grant.attempt);
            let subject = Subject {
                project_id: tools.project_id,
                task_id: execution.root_task_id,
                attempt_id: grant.attempt,
                lease_id: grant.lease.id,
            };
            let policy = PermissionPolicy::new(NonZeroU32::MIN, subject, (tools.grants)())?;
            let adapter = adapters
                .get_mut(&grant.node)
                .ok_or(GraphError::MissingAdapter(grant.node))?;
            let node_checks = checks.get(&grant.node).ok_or(GraphError::Contract)?;
            let objective = slot.objective.clone();
            let result = execute_solo(
                store,
                reborrow(&mut ledger),
                SoloRequest {
                    plan: &execution,
                    grant,
                    now,
                    route: route.clone(),
                    objective,
                    adapter: adapter.as_mut(),
                    tools: SoloTools {
                        registry: tools.registry,
                        context: ToolContext {
                            policy: &policy,
                            subject,
                        },
                        root: tools.root,
                    },
                    checks: node_checks,
                    cancel,
                    max_calls,
                    cancel_after_effects: None,
                    workspace: workspace.clone(),
                    interrupt: None,
                },
            )?;
            let retry =
                result.disposition == AttemptDisposition::Failed && slot.used < slot.ceiling;
            let disposition = result.disposition;
            let attempt_id = result.attempt;
            slot.results.push(result);
            match disposition {
                AttemptDisposition::Succeeded => slot.status = SlotStatus::Succeeded,
                AttemptDisposition::Cancelled => slot.status = SlotStatus::Cancelled,
                AttemptDisposition::Failed if retry => {
                    let next = AttemptId::generate();
                    store.admit_next_loop_attempt(&LoopAttemptAdmission {
                        root_task_id: execution.root_task_id,
                        node_id: grant.node,
                        finished_attempt: attempt_id,
                        work_unit_id: grant.work_unit,
                        next_attempt: next,
                        now,
                    })?;
                    slot.attempt = Some(next);
                    slot.retries = slot.retries.saturating_add(1);
                    slot.status = SlotStatus::Pending;
                }
                AttemptDisposition::Failed => slot.status = SlotStatus::Failed,
            }
        }
    }

    block_dependents(&mut slots, &execution, &mut replans);
    if let Some(slot) = slots.iter().find(|slot| slot.status == SlotStatus::Pending) {
        return Err(GraphError::Stalled(slot.node));
    }

    let mut result = GraphExecution {
        schema_version: SchemaVersion::V1,
        planned_order,
        started,
        waves,
        units: slots.iter().map(unit_execution).collect(),
        integrations,
        replans,
        result_artifact: None,
    };
    let encoded = serde_json::to_vec(&result).map_err(StoreError::from)?;
    result.result_artifact = Some(store.put_artifact(
        encoded.as_slice(),
        "application/json",
        Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "graph.execution".to_owned(),
            observed_at,
        },
    )?);
    Ok(result)
}

fn execution_plan(
    graph: &GraphPlan,
    checks: &HashMap<StrategyNodeId, Vec<ExecutableCheck>>,
) -> Result<StrategyPlan, GraphError> {
    if graph.units.len() != graph.plan.nodes.len() {
        return Err(GraphError::UnitMismatch(
            graph
                .plan
                .nodes
                .first()
                .map(|node| node.id)
                .unwrap_or_else(StrategyNodeId::generate),
        ));
    }
    let mut by_key = HashMap::with_capacity(graph.units.len());
    let mut seen = HashSet::with_capacity(graph.units.len());
    for unit in &graph.units {
        if !seen.insert(unit.node_id) || by_key.insert(unit.key.as_str(), unit.node_id).is_some() {
            return Err(GraphError::UnitMismatch(unit.node_id));
        }
    }
    if checks.len() != graph.units.len() {
        return Err(GraphError::Contract);
    }
    let mut plan = graph.plan.clone();
    for node in &mut plan.nodes {
        let unit = graph
            .units
            .iter()
            .find(|unit| unit.node_id == node.id)
            .ok_or(GraphError::UnitMismatch(node.id))?;
        if node.style != ExecutionStyle::Direct || node.strategy_kind() != Some(StrategyKind::Solo)
        {
            return Err(GraphError::NotDirect(node.id));
        }
        align_edges(node, unit, &by_key)?;
        let node_checks = checks.get(&node.id).ok_or(GraphError::Contract)?;
        bind_checks(unit, node_checks)?;
        for negative in &unit.negative_cases {
            let criterion = unit
                .criteria
                .iter()
                .find(|criterion| criterion.id == negative.criterion_id)
                .ok_or(GraphError::Contract)?;
            node.evidence.push(EvidenceRequirement {
                key: negative_evidence_key(&negative.id),
                description: format!(
                    "Negative {}: {} Test: {} Evidence: {}",
                    negative.kind.as_str(),
                    negative.outcome,
                    negative.test_method,
                    negative.evidence
                ),
                criterion_id: criterion.criterion_id,
            });
        }
    }
    Ok(plan)
}

fn align_edges(
    node: &arma_domain::StrategyNode,
    unit: &PlannedWorkUnit,
    by_key: &HashMap<&str, StrategyNodeId>,
) -> Result<(), GraphError> {
    if node.dependencies.len() != unit.prerequisite_keys.len() {
        return Err(GraphError::UnitMismatch(node.id));
    }
    for (edge, key) in node.dependencies.iter().zip(&unit.prerequisite_keys) {
        if edge.required_outcome != PrerequisiteOutcome::Succeeded {
            return Err(GraphError::EdgeOutcome {
                node: node.id,
                prerequisite: edge.prerequisite,
                required: edge.required_outcome,
            });
        }
        if by_key.get(key.as_str()) != Some(&edge.prerequisite) {
            return Err(GraphError::UnitMismatch(node.id));
        }
    }
    Ok(())
}

fn bind_checks(unit: &PlannedWorkUnit, checks: &[ExecutableCheck]) -> Result<(), GraphError> {
    if checks.len() != unit.criteria.len() + unit.negative_cases.len() {
        return Err(GraphError::Contract);
    }
    let mut seen = HashSet::with_capacity(checks.len());
    for check in checks {
        if check.evidence_key.is_empty() || !seen.insert(check.evidence_key.as_str()) {
            return Err(GraphError::Contract);
        }
    }
    for criterion in &unit.criteria {
        let bound = checks
            .iter()
            .find(|check| check.evidence_key == criterion.id)
            .ok_or(GraphError::Contract)?;
        if bound.criterion_id != criterion.criterion_id {
            return Err(GraphError::Contract);
        }
    }
    for negative in &unit.negative_cases {
        let criterion = unit
            .criteria
            .iter()
            .find(|criterion| criterion.id == negative.criterion_id)
            .ok_or(GraphError::Contract)?;
        let bound = checks
            .iter()
            .find(|check| check.evidence_key == negative_evidence_key(&negative.id))
            .ok_or(GraphError::Contract)?;
        if bound.criterion_id != criterion.criterion_id {
            return Err(GraphError::Contract);
        }
    }
    Ok(())
}

fn slots_for(graph: &GraphPlan, parent: &StrategyParentCaps) -> Vec<Slot> {
    graph
        .plan
        .nodes
        .iter()
        .map(|node| {
            let unit = graph
                .units
                .iter()
                .find(|unit| unit.node_id == node.id)
                .expect("execution plan alignment checked the unit");
            Slot {
                node: node.id,
                key: unit.key.clone(),
                work_unit: unit.work_unit_id,
                objective: unit.objective.clone(),
                attempt: None,
                lease: None,
                used: 0,
                ceiling: attempt_limit(&node.budget, &graph.plan.budget, parent),
                retries: 0,
                status: SlotStatus::Pending,
                reverified: node.dependencies.is_empty(),
                results: Vec::new(),
            }
        })
        .collect()
}

fn persist_units(
    store: &mut Store,
    graph: &GraphPlan,
    slots: &[Slot],
    now: UtcTimestamp,
) -> Result<(), GraphError> {
    for slot in slots {
        append_root(
            store,
            graph.plan.root_task_id,
            now,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: slot.work_unit,
                root_task_id: graph.plan.root_task_id,
                parent_id: None,
                objective: slot.objective.clone(),
                created_at: now,
            }),
        )?;
    }
    Ok(())
}

fn admissions_for(
    store: &mut Store,
    root: arma_domain::RootTaskId,
    plan: &StrategyPlan,
    slots: &mut [Slot],
    now: UtcTimestamp,
) -> Result<Vec<NodeAdmission>, GraphError> {
    let mut admissions = Vec::new();
    for node in &plan.nodes {
        let eligible = {
            let slot = slot_ref(slots, node.id).ok_or(GraphError::NotGranted(node.id))?;
            slot.status == SlotStatus::Pending
                && slot.used < slot.ceiling
                && slot.reverified
                && node.dependencies.iter().all(|edge| {
                    slot_ref(slots, edge.prerequisite)
                        .is_some_and(|prereq| prereq.status == SlotStatus::Succeeded)
                })
        };
        if !eligible {
            continue;
        }
        let slot = slot_mut(slots, node.id).ok_or(GraphError::NotGranted(node.id))?;
        if slot.attempt.is_none() {
            let attempt = AttemptId::generate();
            store.append_attempt(
                root,
                Attempt {
                    id: attempt,
                    work_unit_id: slot.work_unit,
                    session_id: None,
                    created_at: now,
                },
                now,
            )?;
            slot.attempt = Some(attempt);
        }
        let attempt = slot.attempt.ok_or(GraphError::NotGranted(node.id))?;
        admissions.push(NodeAdmission {
            node: node.id,
            attempt,
            work_unit: slot.work_unit,
            critical: false,
            reservation: None,
        });
    }
    Ok(admissions)
}

struct MergeVerification<'a> {
    plan: &'a StrategyPlan,
    checks: &'a HashMap<StrategyNodeId, Vec<ExecutableCheck>>,
    tools: &'a GraphTools<'a>,
    cancel: &'a Cancellation,
    workspace: &'a HandoffWorkspace,
    interrupt: Option<FlightInterrupt>,
    now: UtcTimestamp,
}

fn reverify_ready(
    store: &mut Store,
    verification: &MergeVerification<'_>,
    slots: &mut [Slot],
    before_reverify: &mut Option<&mut dyn FnMut(StrategyNodeId)>,
    integrations: &mut Vec<MergedIntegration>,
    replans: &mut Vec<DependentReplan>,
) -> Result<bool, GraphError> {
    let plan = verification.plan;
    let ready: Vec<StrategyNodeId> = plan
        .nodes
        .iter()
        .filter(|node| {
            !node.dependencies.is_empty()
                && slot_ref(slots, node.id)
                    .is_some_and(|slot| slot.status == SlotStatus::Pending && !slot.reverified)
                && node.dependencies.iter().all(|edge| {
                    slot_ref(slots, edge.prerequisite)
                        .is_some_and(|slot| slot.status == SlotStatus::Succeeded)
                })
        })
        .map(|node| node.id)
        .collect();
    if ready.is_empty() {
        return Ok(false);
    }
    for dependent in ready {
        let collected = collect_sources(plan, slots, dependent)?;
        let source = collected
            .merged
            .first()
            .ok_or(GraphError::Stalled(dependent))?;
        let mut material = Vec::new();
        write_field(&mut material, dependent.to_string().as_bytes());
        for node in &collected.sources {
            write_field(&mut material, node.to_string().as_bytes());
        }
        for edit in &collected.preserved {
            write_field(&mut material, edit.path.to_string_lossy().as_bytes());
            write_field(&mut material, &edit.sha256.0);
        }
        let key = effect_key(&material);
        let open = FlightOpen {
            root_task_id: plan.root_task_id,
            node_id: dependent,
            attempt_id: source.attempt,
            lease_id: source.lease,
            kind: FlightKind::Merge,
            idempotency_key: key.clone(),
            subject: dependent.to_string(),
            before: verification.workspace.clone(),
            now: verification.now,
        };
        match admit_effect(store, &open).map_err(recover_merge)? {
            EffectAdmission::Skip => {
                let slot = slot_mut(slots, dependent).ok_or(GraphError::NotGranted(dependent))?;
                slot.reverified = true;
                continue;
            }
            EffectAdmission::Proceed => {}
        }
        if verification.interrupt == Some(FlightInterrupt::DuringMerge) {
            if let Some(hook) = before_reverify.as_mut() {
                hook(dependent);
            }
            return Err(GraphError::Interrupted);
        }
        if let Some(hook) = before_reverify.as_mut() {
            hook(dependent);
        }
        let edges = measure_edges(store, verification, dependent, &collected.merged)?;
        let payload = merge_flight_bytes(&edges);
        let artifact = store.put_artifact(
            payload.as_slice(),
            "application/octet-stream",
            Provenance {
                source: EvidenceSource::LocallyMeasured,
                method: "schedule.flight.merge".to_owned(),
                observed_at: verification.now,
            },
        )?;
        store.note_flight_visible(&FlightVisible {
            attempt_id: source.attempt,
            idempotency_key: key.clone(),
            subject: dependent.to_string(),
            digest: artifact.digest,
            byte_length: artifact.byte_length,
        })?;
        if verification.interrupt == Some(FlightInterrupt::AfterMergeVisible) {
            return Err(GraphError::Interrupted);
        }
        store.commit_flight(source.attempt, &key)?;
        let digest = integration_digest(&collected.sources, slots);
        let integration = MergedIntegration {
            dependent,
            sources: collected.sources,
            evidence: collected.evidence,
            preserved: collected.preserved,
            digest,
            edges,
        };
        let failed_edges: Vec<ReplanEdge> = integration
            .edges
            .iter()
            .filter(|edge| !edge.passed)
            .map(|edge| ReplanEdge {
                prerequisite: edge.prerequisite,
                dependent,
            })
            .collect();
        let failed_node = failed_edges.first().map(|edge| edge.prerequisite);
        let prerequisite_attempts = failed_node
            .and_then(|node| slot_ref(slots, node).map(|slot| slot.used))
            .unwrap_or(0);
        let objective = failed_node
            .map(|node| replan_objective(slots, dependent, node, ReplanReason::EdgeReverifyFailed));
        integrations.push(integration);
        let slot = slot_mut(slots, dependent).ok_or(GraphError::NotGranted(dependent))?;
        if let Some(failed_node) = failed_node {
            replans.push(DependentReplan {
                reason: ReplanReason::EdgeReverifyFailed,
                failed_node,
                dependent,
                prerequisite_attempts,
                edges: failed_edges,
                objective: objective.unwrap_or_default(),
            });
            slot.status = SlotStatus::Replanned;
        } else {
            slot.reverified = true;
        }
    }
    Ok(true)
}

struct MergedSource {
    prerequisite: StrategyNodeId,
    attempt: AttemptId,
    lease: arma_domain::LeaseId,
}

struct CollectedMerge {
    sources: Vec<StrategyNodeId>,
    evidence: Vec<EvidencePointer>,
    preserved: Vec<PreservedEdit>,
    merged: Vec<MergedSource>,
}

fn collect_sources(
    plan: &StrategyPlan,
    slots: &[Slot],
    dependent: StrategyNodeId,
) -> Result<CollectedMerge, GraphError> {
    let node = plan
        .nodes
        .iter()
        .find(|node| node.id == dependent)
        .ok_or(GraphError::NotGranted(dependent))?;
    let mut sources = Vec::new();
    let mut evidence = Vec::new();
    let mut preserved = Vec::new();
    let mut merged = Vec::new();
    for edge in &node.dependencies {
        let source =
            slot_ref(slots, edge.prerequisite).ok_or(GraphError::NotGranted(edge.prerequisite))?;
        let result = source
            .results
            .iter()
            .rev()
            .find(|result| result.disposition == AttemptDisposition::Succeeded)
            .ok_or(GraphError::Stalled(edge.prerequisite))?;
        sources.push(edge.prerequisite);
        evidence.extend(result.evidence.iter().cloned());
        preserved.extend(result.preserved.iter().cloned());
        merged.push(MergedSource {
            prerequisite: edge.prerequisite,
            attempt: result.attempt,
            lease: source.lease.ok_or(GraphError::Stalled(edge.prerequisite))?,
        });
    }
    Ok(CollectedMerge {
        sources,
        evidence,
        preserved,
        merged,
    })
}

fn measure_edges(
    store: &mut Store,
    verification: &MergeVerification<'_>,
    dependent: StrategyNodeId,
    sources: &[MergedSource],
) -> Result<Vec<EdgeReverify>, GraphError> {
    sources
        .iter()
        .map(|source| reverify_edge(store, verification, dependent, source))
        .collect()
}

fn reverify_edge(
    store: &mut Store,
    verification: &MergeVerification<'_>,
    dependent: StrategyNodeId,
    source: &MergedSource,
) -> Result<EdgeReverify, GraphError> {
    let checks = verification
        .checks
        .get(&source.prerequisite)
        .ok_or(GraphError::Contract)?;
    let tools = verification.tools;
    let subject = Subject {
        project_id: tools.project_id,
        task_id: verification.plan.root_task_id,
        attempt_id: source.attempt,
        lease_id: source.lease,
    };
    let policy = PermissionPolicy::new(NonZeroU32::MIN, subject, (tools.grants)())?;
    let mut measured = Vec::with_capacity(checks.len());
    for check in checks {
        let (passed, stdout) = match sandbox::run(
            &check.command,
            &check.scope,
            tools.root,
            &policy,
            subject,
            check.limits,
            verification.cancel,
        ) {
            Ok(evidence) => {
                let passed = command_passed(&evidence, &check.stdout_contains);
                if !passed {
                    eprintln!(
                        "EDGE_CHECK_FAILED key={} exe={:?} exit={:?} stdout={:?} stderr={:?}",
                        check.evidence_key,
                        check.command.executable,
                        evidence.exit,
                        String::from_utf8_lossy(evidence.stdout.content())
                            .chars()
                            .take(500)
                            .collect::<String>(),
                        String::from_utf8_lossy(evidence.stderr.content())
                            .chars()
                            .take(2000)
                            .collect::<String>(),
                    );
                }
                let stdout = store.put_artifact(
                    evidence.stdout.content(),
                    "text/plain",
                    Provenance {
                        source: EvidenceSource::LocallyMeasured,
                        method: "graph.edge_reverify.stdout".to_owned(),
                        observed_at: verification.now,
                    },
                )?;
                (passed, Some(stdout))
            }
            Err(error) => {
                eprintln!(
                    "EDGE_CHECK_SANDBOX_ERROR key={} exe={:?} read={:?} write={:?} error={error:?}",
                    check.evidence_key,
                    check.command.executable,
                    check.scope.read,
                    check.scope.write,
                );
                (false, None)
            }
        };
        measured.push(EdgeCheck {
            evidence_key: check.evidence_key.clone(),
            criterion_id: check.criterion_id,
            passed,
            stdout,
        });
    }
    let passed = !measured.is_empty() && measured.iter().all(|check| check.passed);
    Ok(EdgeReverify {
        prerequisite: source.prerequisite,
        dependent,
        passed,
        checks: measured,
    })
}

fn integration_digest(sources: &[StrategyNodeId], slots: &[Slot]) -> Sha256Digest {
    let mut payload = Vec::new();
    for source in sources {
        write_field(&mut payload, source.to_string().as_bytes());
        let Some(slot) = slot_ref(slots, *source) else {
            continue;
        };
        let Some(result) = slot
            .results
            .iter()
            .rev()
            .find(|result| result.disposition == AttemptDisposition::Succeeded)
        else {
            continue;
        };
        for pointer in &result.evidence {
            write_field(&mut payload, pointer.key.as_bytes());
            write_field(&mut payload, &pointer.artifact.digest.0);
        }
        for edit in &result.preserved {
            write_field(&mut payload, edit.path.to_string_lossy().as_bytes());
            write_field(&mut payload, &edit.sha256.0);
        }
    }
    Sha256Digest(Sha256::digest(payload).into())
}

fn block_dependents(
    slots: &mut [Slot],
    plan: &StrategyPlan,
    replans: &mut Vec<DependentReplan>,
) -> bool {
    let mut changed = false;
    loop {
        let mut found = None;
        for node in &plan.nodes {
            let pending =
                slot_ref(slots, node.id).is_some_and(|slot| slot.status == SlotStatus::Pending);
            if !pending {
                continue;
            }
            for edge in &node.dependencies {
                let blocked =
                    slot_ref(slots, edge.prerequisite).and_then(|slot| match slot.status {
                        SlotStatus::Failed | SlotStatus::Cancelled | SlotStatus::Replanned => {
                            Some(slot.node)
                        }
                        SlotStatus::Pending | SlotStatus::Succeeded => None,
                    });
                if let Some(failed_node) = blocked {
                    found = Some((node.id, failed_node));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some((dependent, failed_node)) = found else {
            break;
        };
        let edges = plan
            .nodes
            .iter()
            .find(|node| node.id == dependent)
            .map(|node| {
                node.dependencies
                    .iter()
                    .filter(|edge| {
                        slot_ref(slots, edge.prerequisite)
                            .is_some_and(|slot| slot.status != SlotStatus::Succeeded)
                    })
                    .map(|edge| ReplanEdge {
                        prerequisite: edge.prerequisite,
                        dependent,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let prerequisite_attempts = slot_ref(slots, failed_node)
            .map(|slot| slot.used)
            .unwrap_or(0);
        let objective = replan_objective(
            slots,
            dependent,
            failed_node,
            ReplanReason::FailedPrerequisite,
        );
        replans.push(DependentReplan {
            reason: ReplanReason::FailedPrerequisite,
            failed_node,
            dependent,
            prerequisite_attempts,
            edges,
            objective,
        });
        if let Some(slot) = slot_mut(slots, dependent) {
            slot.status = SlotStatus::Replanned;
        }
        changed = true;
    }
    changed
}

fn replan_objective(
    slots: &[Slot],
    dependent: StrategyNodeId,
    failed: StrategyNodeId,
    reason: ReplanReason,
) -> String {
    let dependent_slot = slot_ref(slots, dependent);
    let failed_slot = slot_ref(slots, failed);
    let why = match reason {
        ReplanReason::FailedPrerequisite => "failed or was blocked",
        ReplanReason::EdgeReverifyFailed => "failed edge reverify",
    };
    format!(
        "replan `{}`: prerequisite `{}` {why}. do not run this unit until that edge is replanned. previous objective: {}",
        dependent_slot
            .map(|slot| slot.key.as_str())
            .unwrap_or("unit"),
        failed_slot
            .map(|slot| slot.key.as_str())
            .unwrap_or("prerequisite"),
        dependent_slot
            .map(|slot| slot.objective.as_str())
            .unwrap_or("")
    )
}

fn unit_execution(slot: &Slot) -> UnitExecution {
    let status = match slot.status {
        SlotStatus::Succeeded => UnitStatus::Succeeded,
        SlotStatus::Failed => UnitStatus::Failed,
        SlotStatus::Cancelled => UnitStatus::Cancelled,
        SlotStatus::Replanned => UnitStatus::Replanned,
        SlotStatus::Pending => UnitStatus::Failed,
    };
    UnitExecution {
        node: slot.node,
        key: slot.key.clone(),
        work_unit: slot.work_unit,
        status,
        retries: slot.retries,
        attempts: slot.results.clone(),
    }
}

fn attempt_limit(
    node: &arma_domain::StrategyBudget,
    plan: &arma_domain::StrategyBudget,
    parent: &StrategyParentCaps,
) -> u64 {
    [
        node.attempt_ceiling.map(NonZeroU64::get),
        plan.attempt_ceiling.map(NonZeroU64::get),
        parent.attempt_ceiling.map(NonZeroU64::get),
    ]
    .into_iter()
    .flatten()
    .min()
    .unwrap_or(1)
}

fn time_limit(plan: &StrategyPlan, parent: &StrategyParentCaps) -> Option<u64> {
    let mut limits = Vec::new();
    if let Some(limit) = plan.budget.time_ms_ceiling {
        limits.push(limit.get());
    }
    if let Some(limit) = parent.time_ms_ceiling {
        limits.push(limit.get());
    }
    for node in &plan.nodes {
        if let Some(limit) = node.budget.time_ms_ceiling {
            limits.push(limit.get());
        }
    }
    limits.into_iter().min()
}

fn wave_clock(
    start: UtcTimestamp,
    wave: u64,
    lease_ms: u64,
) -> Result<(UtcTimestamp, UtcTimestamp), GraphError> {
    let step = wave.checked_mul(1_000).ok_or(GraphError::Clock)?;
    let now = start
        .unix_millis()
        .checked_add(i64::try_from(step).map_err(|_| GraphError::Clock)?)
        .ok_or(GraphError::Clock)?;
    let expires = now
        .checked_add(i64::try_from(lease_ms).map_err(|_| GraphError::Clock)?)
        .ok_or(GraphError::Clock)?;
    if expires <= now {
        return Err(GraphError::Clock);
    }
    Ok((
        UtcTimestamp::from_unix_millis(now),
        UtcTimestamp::from_unix_millis(expires),
    ))
}

fn slot_ref(slots: &[Slot], node: StrategyNodeId) -> Option<&Slot> {
    slots.iter().find(|slot| slot.node == node)
}

fn slot_mut(slots: &mut [Slot], node: StrategyNodeId) -> Option<&mut Slot> {
    slots.iter_mut().find(|slot| slot.node == node)
}

fn append_root(
    store: &mut Store,
    root: arma_domain::RootTaskId,
    now: UtcTimestamp,
    payload: EventPayload,
) -> Result<(), GraphError> {
    let events = store.replay_stream(EventStreamId::RootTask(root))?;
    let next = events
        .last()
        .map(|event| event.sequence.get().saturating_add(1))
        .unwrap_or(1);
    let sequence = EventSequence::new(
        NonZeroU64::new(next).ok_or(StoreError::InvalidEventField("stream_sequence"))?,
    );
    store.append_event(&RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::RootTask(root),
        sequence,
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: arma_domain::CorrelationId::generate(),
        occurred_at: now,
        payload,
    })?;
    Ok(())
}

fn merge_flight_bytes(edges: &[EdgeReverify]) -> Vec<u8> {
    let mut payload = Vec::new();
    for edge in edges {
        write_field(&mut payload, edge.prerequisite.to_string().as_bytes());
        write_field(&mut payload, edge.dependent.to_string().as_bytes());
        for check in &edge.checks {
            write_field(&mut payload, check.evidence_key.as_bytes());
            if let Some(stdout) = &check.stdout {
                write_field(&mut payload, &stdout.digest.0);
                write_field(&mut payload, &stdout.byte_length.to_be_bytes());
            }
        }
    }
    payload
}

fn recover_merge(error: RecoveryError) -> GraphError {
    match error {
        RecoveryError::Blocked => GraphError::Unreconciled,
        RecoveryError::Store(error) => GraphError::Store(error),
    }
}

fn write_field(payload: &mut Vec<u8>, bytes: &[u8]) {
    payload.extend(bytes);
    payload.push(0);
}

fn reborrow<'a>(ledger: &'a mut Option<&mut QuotaLedger>) -> Option<&'a mut QuotaLedger> {
    ledger.as_mut().map(|ledger| &mut **ledger)
}

fn command_passed(evidence: &ProcessEvidence, needle: &str) -> bool {
    !needle.is_empty()
        && evidence.outcome == Outcome::Exited
        && evidence
            .exit
            .is_some_and(|exit| exit.code == Some(0) && exit.signal.is_none())
        && evidence
            .stdout
            .content()
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
}
