//! Root completion and contract reopen.
//!
//! [`complete_root`] closes a root only when every plan node has succeeded,
//! the latest acceptance revision covers those nodes, and each criterion has
//! a journaled pass whose evidence was measured locally and is still in the
//! artifact store. An agent success flag, a schedule success, or a reconciled
//! flight does not close the root. A dispatched attempt that is still running
//! does not close it either, including when it has no flight, an open flight,
//! or a divergent flight.
//!
//! [`request_change`] stores the next contract revision and invalidates every
//! node whose criterion text changed, plus nodes that depend on those nodes.
//! A completed root is reopened. The invalidated nodes are no longer done.
//!
//! Fault injection for direct execution, cyclic graphs, parallel paths, failed
//! prerequisites, stagnation, quota pause, and resume stays with P14.14. This
//! protocol does not inject those faults and does not treat them as success.

use std::collections::{HashMap, HashSet};

use arma_domain::{
    AcceptanceCriterionId, AttemptId, EventPayload, EventStreamId, EvidenceSource, StrategyNodeId,
    StrategyParentCaps, StrategyPlan, StrategyPlanError, TaskOutcomeRecord, TaskState,
    UtcTimestamp, VerificationResult, VerificationVerdict,
};
use arma_store::{
    FlightRecord, FlightStatus, RunningAttempt, ScheduleNodeRecord, Store, StoreError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::solo::EvidencePointer;

/// One criterion the current contract requires a node to discharge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractCriterion {
    pub id: AcceptanceCriterionId,
    /// Stable id from the acceptance contract. Distinct from [`Self::id`].
    pub contract_id: String,
    pub outcome: String,
    /// What the evidence must show. The pointer is stored separately.
    pub evidence: String,
}

/// Agent report for one node. `agent_succeeded` is not a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeReport {
    pub node: StrategyNodeId,
    pub agent_succeeded: bool,
    pub pointers: Vec<EvidencePointer>,
}

/// Inputs for [`complete_root`].
#[derive(Clone)]
pub struct CompletionRequest<'a> {
    pub plan: &'a StrategyPlan,
    pub reports: &'a [NodeReport],
    pub now: UtcTimestamp,
}

/// Inputs for [`pin_contract`] and [`request_change`].
pub struct ChangeRequest<'a> {
    pub plan: &'a StrategyPlan,
    pub summary: &'a str,
    pub criteria: &'a [ContractCriterion],
    pub now: UtcTimestamp,
}

/// A stored contract revision and the nodes that revision invalidated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractRevision {
    pub revision: u32,
    pub supersedes: Option<u32>,
    pub change_request: Option<String>,
    pub criteria: Vec<ContractCriterion>,
    pub invalidated: Vec<StrategyNodeId>,
    pub root_state: TaskState,
}

/// Root closed against one revision. `evidence` is the retained pointers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootCompletion {
    pub revision: u32,
    pub state: TaskState,
    pub evidence: Vec<EvidencePointer>,
}

/// Why the root stays open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionRefusal {
    IncompleteNode {
        node: StrategyNodeId,
    },
    /// Dispatched, still running, and no flight was recorded.
    Flightless {
        node: StrategyNodeId,
        attempt: AttemptId,
    },
    OpenFlight {
        node: StrategyNodeId,
        attempt: AttemptId,
    },
    DivergentFlight {
        node: StrategyNodeId,
        attempt: AttemptId,
    },
    /// Dispatched and still running after a committed or reconciled flight.
    UnfinishedAttempt {
        node: StrategyNodeId,
        attempt: AttemptId,
    },
    /// Schedule or agent success without a locally measured pass.
    FalsePositive {
        node: StrategyNodeId,
        criterion: AcceptanceCriterionId,
    },
    AcceptanceNotPassed {
        node: StrategyNodeId,
        criterion: AcceptanceCriterionId,
    },
    MissingEvidence {
        node: StrategyNodeId,
        key: String,
    },
    ContractGap {
        criterion: AcceptanceCriterionId,
    },
    UnassignedCriterion {
        criterion: AcceptanceCriterionId,
    },
    InFlight {
        node: StrategyNodeId,
    },
}

#[derive(Debug, Error)]
pub enum CompletionError {
    #[error(transparent)]
    Plan(#[from] StrategyPlanError),
    #[error("root completion refused")]
    Refusal(CompletionRefusal),
    #[error("root task has no acceptance revision")]
    NoContract,
    #[error("change request does not revise the acceptance contract")]
    UnchangedContract,
    #[error("acceptance contract is empty, blank, or repeated")]
    InvalidContract,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Store revision 1 for `criteria`. Does not complete the root.
pub fn pin_contract(
    store: &mut Store,
    request: ChangeRequest<'_>,
) -> Result<ContractRevision, CompletionError> {
    request
        .plan
        .validate(&StrategyParentCaps::default())
        .map_err(CompletionError::Plan)?;
    check_criteria(request.plan, request.criteria)?;
    let contract_json =
        serde_json::to_string(request.criteria).map_err(|_| CompletionError::InvalidContract)?;
    store.pin_acceptance_revision(request.plan.root_task_id, &contract_json, request.now)?;
    Ok(ContractRevision {
        revision: 1,
        supersedes: None,
        change_request: None,
        criteria: request.criteria.to_vec(),
        invalidated: Vec::new(),
        root_state: store.root_task_state(request.plan.root_task_id)?,
    })
}

/// Append a contract revision and invalidate nodes the new text affects.
pub fn request_change(
    store: &mut Store,
    request: ChangeRequest<'_>,
) -> Result<ContractRevision, CompletionError> {
    request
        .plan
        .validate(&StrategyParentCaps::default())
        .map_err(CompletionError::Plan)?;
    let summary = request.summary.trim();
    if summary.is_empty() {
        return Err(CompletionError::InvalidContract);
    }
    check_criteria(request.plan, request.criteria)?;
    let revisions = store.acceptance_revisions(request.plan.root_task_id)?;
    let current = revisions.last().ok_or(CompletionError::NoContract)?;
    let previous: Vec<ContractCriterion> = serde_json::from_str(&current.contract_json)
        .map_err(|_| CompletionError::InvalidContract)?;
    let invalidated = impacted_nodes(request.plan, &previous, request.criteria)?;
    let scheduled = store.schedule_nodes(request.plan.root_task_id)?;
    for node in &invalidated {
        if scheduled.iter().any(|record| {
            record.node_id == *node && record.state == arma_domain::NodeScheduleState::Running
        }) {
            return Err(CompletionError::Refusal(CompletionRefusal::InFlight {
                node: *node,
            }));
        }
    }
    let contract_json =
        serde_json::to_string(request.criteria).map_err(|_| CompletionError::InvalidContract)?;
    let (row, root_state) = store.revise_acceptance(
        request.plan.root_task_id,
        summary,
        &contract_json,
        &invalidated,
        request.now,
    )?;
    Ok(ContractRevision {
        revision: row.revision,
        supersedes: row.supersedes,
        change_request: Some(summary.to_owned()),
        criteria: request.criteria.to_vec(),
        invalidated,
        root_state,
    })
}

/// Close the root when every required node has measured acceptance evidence.
///
/// A second call that still meets the same revision returns the completed
/// state and does not record another outcome.
pub fn complete_root(
    store: &mut Store,
    request: CompletionRequest<'_>,
) -> Result<RootCompletion, CompletionError> {
    request
        .plan
        .validate(&StrategyParentCaps::default())
        .map_err(CompletionError::Plan)?;
    let root = request.plan.root_task_id;
    let revisions = store.acceptance_revisions(root)?;
    let current = revisions.last().ok_or(CompletionError::NoContract)?;
    let criteria: Vec<ContractCriterion> = serde_json::from_str(&current.contract_json)
        .map_err(|_| CompletionError::InvalidContract)?;
    check_criteria(request.plan, &criteria)?;
    reject_duplicate_reports(request.plan, request.reports)?;
    let nodes = store.schedule_nodes(root)?;
    let running = store.running_attempts(root)?;
    let flights = store.schedule_flights(root)?;
    let verifications = journaled_verifications(store, root)?;
    let accepted = evaluate(
        request.plan,
        &nodes,
        &running,
        &flights,
        &verifications,
        request.reports,
    )?;
    for item in &accepted {
        if !evidence_retained(store, &item.pointer.artifact)? {
            return Err(CompletionError::Refusal(
                CompletionRefusal::MissingEvidence {
                    node: item.node,
                    key: item.pointer.key.clone(),
                },
            ));
        }
    }
    let evidence: Vec<EvidencePointer> = accepted.iter().map(|item| item.pointer.clone()).collect();
    let state = store.root_task_state(root)?;
    if state != TaskState::Completed {
        let outcome = TaskOutcomeRecord {
            root_task_id: root,
            verdict: VerificationVerdict::Passed,
            summary: format!(
                "acceptance revision {} passed local checks",
                current.revision
            ),
            evidence: evidence
                .iter()
                .map(|pointer| pointer.artifact.clone())
                .collect(),
        };
        store.complete_root_record(&outcome, request.now)?;
    }
    Ok(RootCompletion {
        revision: current.revision,
        state: store.root_task_state(root)?,
        evidence,
    })
}

fn reject_duplicate_reports(
    plan: &StrategyPlan,
    reports: &[NodeReport],
) -> Result<(), CompletionError> {
    let mut seen = HashSet::new();
    for report in reports {
        if !plan.nodes.iter().any(|node| node.id == report.node) {
            return Err(CompletionError::InvalidContract);
        }
        if !seen.insert(report.node) {
            return Err(CompletionError::InvalidContract);
        }
    }
    Ok(())
}

fn check_criteria(
    plan: &StrategyPlan,
    criteria: &[ContractCriterion],
) -> Result<(), CompletionError> {
    if criteria.is_empty() {
        return Err(CompletionError::InvalidContract);
    }
    let mut by_id = HashMap::new();
    for criterion in criteria {
        if blank(&criterion.contract_id) || blank(&criterion.outcome) || blank(&criterion.evidence)
        {
            return Err(CompletionError::InvalidContract);
        }
        if by_id.insert(criterion.id, criterion).is_some() {
            return Err(CompletionError::InvalidContract);
        }
    }
    let mut required = HashSet::new();
    for node in &plan.nodes {
        for id in &node.acceptance {
            required.insert(*id);
        }
    }
    for id in &required {
        if !by_id.contains_key(id) {
            return Err(CompletionError::Refusal(CompletionRefusal::ContractGap {
                criterion: *id,
            }));
        }
    }
    for id in by_id.keys() {
        if !required.contains(id) {
            return Err(CompletionError::Refusal(
                CompletionRefusal::UnassignedCriterion { criterion: *id },
            ));
        }
    }
    Ok(())
}

fn impacted_nodes(
    plan: &StrategyPlan,
    previous: &[ContractCriterion],
    next: &[ContractCriterion],
) -> Result<Vec<StrategyNodeId>, CompletionError> {
    let previous = index_criteria(previous)?;
    let next = index_criteria(next)?;
    let mut changed = HashSet::new();
    for (id, criterion) in &next {
        match previous.get(id) {
            Some(prior) if same_text(prior, criterion) => {}
            _ => {
                changed.insert(*id);
            }
        }
    }
    for id in previous.keys() {
        if !next.contains_key(id) {
            changed.insert(*id);
        }
    }
    if changed.is_empty() {
        return Err(CompletionError::UnchangedContract);
    }
    let mut hit = HashSet::new();
    for node in &plan.nodes {
        if node.acceptance.iter().any(|id| changed.contains(id)) {
            hit.insert(node.id);
        }
    }
    loop {
        let mut grew = false;
        for node in &plan.nodes {
            if hit.contains(&node.id) {
                continue;
            }
            if node
                .dependencies
                .iter()
                .any(|edge| hit.contains(&edge.prerequisite))
            {
                hit.insert(node.id);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    Ok(plan
        .nodes
        .iter()
        .filter(|node| hit.contains(&node.id))
        .map(|node| node.id)
        .collect())
}

fn index_criteria(
    criteria: &[ContractCriterion],
) -> Result<HashMap<AcceptanceCriterionId, &ContractCriterion>, CompletionError> {
    let mut by_id = HashMap::new();
    for criterion in criteria {
        if by_id.insert(criterion.id, criterion).is_some() {
            return Err(CompletionError::InvalidContract);
        }
    }
    Ok(by_id)
}

fn same_text(left: &ContractCriterion, right: &ContractCriterion) -> bool {
    left.contract_id == right.contract_id
        && left.outcome == right.outcome
        && left.evidence == right.evidence
}

struct AcceptedEvidence {
    node: StrategyNodeId,
    pointer: EvidencePointer,
}

fn evaluate(
    plan: &StrategyPlan,
    nodes: &[ScheduleNodeRecord],
    running: &[RunningAttempt],
    flights: &[FlightRecord],
    verifications: &[VerificationResult],
    reports: &[NodeReport],
) -> Result<Vec<AcceptedEvidence>, CompletionError> {
    if let Some(refusal) = in_flight(running, flights) {
        return Err(CompletionError::Refusal(refusal));
    }
    if let Some(refusal) = uncertain_flight(flights) {
        return Err(CompletionError::Refusal(refusal));
    }
    let mut chosen: HashMap<(AcceptanceCriterionId, AttemptId), &VerificationResult> =
        HashMap::new();
    for result in verifications {
        if result.root_task_id == plan.root_task_id {
            chosen.insert((result.criterion_id, result.verifier_attempt_id), result);
        }
    }
    let mut evidence = Vec::new();
    for node in &plan.nodes {
        let Some(record) = nodes.iter().find(|record| record.node_id == node.id) else {
            return Err(CompletionError::Refusal(
                CompletionRefusal::IncompleteNode { node: node.id },
            ));
        };
        if record.state != arma_domain::NodeScheduleState::Succeeded {
            return Err(CompletionError::Refusal(
                CompletionRefusal::IncompleteNode { node: node.id },
            ));
        }
        let Some(attempt) = record.attempt_id else {
            return Err(CompletionError::Refusal(
                CompletionRefusal::IncompleteNode { node: node.id },
            ));
        };
        let report = reports.iter().find(|report| report.node == node.id);
        let agent_succeeded = report.is_some_and(|report| report.agent_succeeded);
        let pointers = report
            .map(|report| report.pointers.as_slice())
            .unwrap_or(&[]);
        for criterion_id in &node.acceptance {
            let Some(result) = chosen.get(&(*criterion_id, attempt)).copied() else {
                return Err(CompletionError::Refusal(CompletionRefusal::FalsePositive {
                    node: node.id,
                    criterion: *criterion_id,
                }));
            };
            if !locally_passed(Some(result)) {
                if agent_succeeded || result.verdict == VerificationVerdict::Passed {
                    return Err(CompletionError::Refusal(CompletionRefusal::FalsePositive {
                        node: node.id,
                        criterion: *criterion_id,
                    }));
                }
                return Err(CompletionError::Refusal(
                    CompletionRefusal::AcceptanceNotPassed {
                        node: node.id,
                        criterion: *criterion_id,
                    },
                ));
            }
            for requirement in node
                .evidence
                .iter()
                .filter(|requirement| requirement.criterion_id == *criterion_id)
            {
                let pointer = pointers.iter().find(|pointer| {
                    pointer.key == requirement.key && pointer.criterion_id == *criterion_id
                });
                let Some(pointer) = pointer else {
                    return Err(CompletionError::Refusal(
                        CompletionRefusal::MissingEvidence {
                            node: node.id,
                            key: requirement.key.clone(),
                        },
                    ));
                };
                if !result
                    .evidence
                    .iter()
                    .any(|artifact| artifact == &pointer.artifact)
                {
                    return Err(CompletionError::Refusal(
                        CompletionRefusal::MissingEvidence {
                            node: node.id,
                            key: requirement.key.clone(),
                        },
                    ));
                }
                evidence.push(AcceptedEvidence {
                    node: node.id,
                    pointer: pointer.clone(),
                });
            }
        }
    }
    Ok(evidence)
}

fn in_flight(running: &[RunningAttempt], flights: &[FlightRecord]) -> Option<CompletionRefusal> {
    let attempt = running.first()?;
    let related: Vec<&FlightRecord> = flights
        .iter()
        .filter(|flight| flight.attempt_id == attempt.attempt_id)
        .collect();
    if related.is_empty() {
        return Some(CompletionRefusal::Flightless {
            node: attempt.node_id,
            attempt: attempt.attempt_id,
        });
    }
    if related
        .iter()
        .any(|flight| flight.status == FlightStatus::Divergent)
    {
        return Some(CompletionRefusal::DivergentFlight {
            node: attempt.node_id,
            attempt: attempt.attempt_id,
        });
    }
    if related
        .iter()
        .any(|flight| flight.status == FlightStatus::Open)
    {
        return Some(CompletionRefusal::OpenFlight {
            node: attempt.node_id,
            attempt: attempt.attempt_id,
        });
    }
    Some(CompletionRefusal::UnfinishedAttempt {
        node: attempt.node_id,
        attempt: attempt.attempt_id,
    })
}

fn uncertain_flight(flights: &[FlightRecord]) -> Option<CompletionRefusal> {
    for flight in flights {
        match flight.status {
            FlightStatus::Open => {
                return Some(CompletionRefusal::OpenFlight {
                    node: flight.node_id,
                    attempt: flight.attempt_id,
                });
            }
            FlightStatus::Divergent => {
                return Some(CompletionRefusal::DivergentFlight {
                    node: flight.node_id,
                    attempt: flight.attempt_id,
                });
            }
            FlightStatus::Committed | FlightStatus::Reconciled => {}
        }
    }
    None
}

fn locally_passed(result: Option<&VerificationResult>) -> bool {
    let Some(result) = result else {
        return false;
    };
    result.verdict == VerificationVerdict::Passed
        && !result.evidence.is_empty()
        && result.evidence.iter().all(|artifact| {
            artifact.byte_length > 0
                && artifact.provenance.source == EvidenceSource::LocallyMeasured
        })
}

fn journaled_verifications(
    store: &Store,
    root: arma_domain::RootTaskId,
) -> Result<Vec<VerificationResult>, CompletionError> {
    let mut verifications = Vec::new();
    for event in store.replay_stream(EventStreamId::RootTask(root))? {
        if let EventPayload::VerificationRecorded(result) = event.payload {
            verifications.push(result);
        }
    }
    Ok(verifications)
}

fn evidence_retained(
    store: &Store,
    artifact: &arma_domain::ArtifactRef,
) -> Result<bool, CompletionError> {
    match store.read_artifact(artifact) {
        Ok(bytes) => Ok(!bytes.is_empty() && bytes.len() as u64 == artifact.byte_length),
        Err(
            StoreError::ArtifactIntegrity(_)
            | StoreError::ArtifactNotRegistered(_)
            | StoreError::ArtifactPurged(_),
        ) => Ok(false),
        Err(StoreError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(false)
        }
        Err(error) => Err(CompletionError::Store(error)),
    }
}

fn blank(text: &str) -> bool {
    text.trim().is_empty()
}
