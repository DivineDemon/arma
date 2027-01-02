//! Failure classification and repair routing for one root.
//!
//! [`judge_failure_repair`] derives each failure's class, route, and input
//! reduction from the request again. A stored class, route, or verdict is not
//! an input.
//!
//! The class comes from the captured surface and the baseline fingerprint.
//! A test that was absent, or that already failed with the same signature, is
//! a test failure. A requirement in that same position is a requirement miss.
//! A test or requirement that passed before, changed signature, or followed a
//! setup break is a regression. Config stays config, infra stays flaky infra,
//! and a premise stays premise invalidity. Baseline movement does not relabel
//! those three.
//!
//! An isolated repair retry is the route when the failing node has known
//! dependencies and nothing depends on it. Unknown dependencies, or any
//! dependent, reopen the impacted graph. A premise that has failed on at
//! least [`PREMISE_REDESIGN_ATTEMPT`] attempts routes to redesign. Another
//! isolated repair or graph reopen for that premise is churn. Flaky infra is
//! not a repair route.
//!
//! A new test failure or regression is a cascade root when a later new
//! failure with the same signature is downstream of it, and no other new
//! failure explains the root. A diamond groups under the lower-order source.
//! A cycle groups under the lower-order node. A different signature stays
//! independent. A pre-existing same signature stays independent. Cascade
//! members are not routed or reduced on their own.
//!
//! A reproducible failure that is not a cascade member is reduced locally
//! before a model diagnosis. The packet keeps the original input and the
//! smallest proper subsequence that still fails with the same signature.
//! Tokens stay exact. A changed signature, a flake, or a trial past the
//! per-failure budget discards the shrink and returns the original evidence.
//! The original case is retested. Every trial counts as local work, including
//! a trial past the budget. Model turns are not reduction work. A diagnosis
//! is admitted only after that retest, and only when its hashes cite the
//! original and, when a shrink was confirmed, that reproducer.
//!
//! [`bind_failure_evidence`] hashes the normalized evidence.
//! [`bind_reproducer`] hashes one input. Ids, checks, signatures, and setup
//! reasons are trimmed. Tokens and logs stay exact. The report keeps the
//! tokens and does not copy logs, setup reasons, or flaky reasons. This
//! module does not run a model or a test command.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AcceptanceCriterionId, RootTaskId, SchemaVersion, Sha256Digest, content_sha256};

/// Premise failures at this attempt count route to redesign.
pub const PREMISE_REDESIGN_ATTEMPT: u64 = 2;

/// Captured kind of a failure. The class is derived from this and the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureSurface {
    Test,
    Requirement,
    Config,
    Infra,
    Premise,
}

/// Derived failure class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    TestFailure,
    RequirementMiss,
    Regression,
    Config,
    FlakyInfra,
    PremiseInvalidity,
}

/// What the engine does with a classified failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairRoute {
    /// Retry the repair on a node that nothing else depends on.
    IsolatedRepair,
    /// Reopen every node that can be affected.
    ReopenGraph,
    /// Stop repairing the same false premise.
    Redesign,
}

/// How the current signature sits against the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineRelation {
    Absent,
    SameSignature,
    PassedBefore,
    SignatureChanged,
    SetupBecameDefect,
}

/// A check's outcome before the edit.
///
/// Empty struct variants keep unknown keys closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum BaselineOutcome {
    Passed {},
    Failed { signature: String },
    SetupBroken { reason: String },
}

/// Whether a diagnosis is a repair or a redesign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosisKind {
    Repair,
    Redesign,
}

/// One reduction trial's observed result.
///
/// Empty struct variants keep unknown keys closed. A flaky reason is not
/// copied into the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TrialOutcome {
    Passed {},
    Failed { signature: String },
    Flaky { reason: String },
}

/// Why a shrink was not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReductionReturn {
    NoSmaller,
    SignatureChanged,
    Flaky,
    BudgetExhausted,
    OriginalNotRetested,
    OriginalUnstable,
}

/// Result of local reduction for one failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReductionStatus {
    NotRequired {},
    Confirmed {},
    ReturnedOriginal { reason: ReductionReturn },
}

/// Whether the derived routes may proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairCompletion {
    Routed,
    Blocked,
}

impl RepairCompletion {
    pub const fn is_routed(self) -> bool {
        matches!(self, Self::Routed)
    }
}

/// Id family named by an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairIdKind {
    Node,
    Check,
    Failure,
    Premise,
    Input,
    Route,
    Diagnosis,
}

/// One node in the repair graph.
///
/// `deps_known` is false when the node has dependencies this graph does not
/// list. Unknown dependencies cannot take an isolated repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairNode {
    pub name: String,
    pub deps_known: bool,
}

/// `dependent` depends on `dependency`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairEdge {
    pub dependent: String,
    pub dependency: String,
}

/// Graph used to decide isolation and cascades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairGraph {
    pub nodes: Vec<RepairNode>,
    pub edges: Vec<RepairEdge>,
}

/// One pre-edit check. The check id joins a failure's `check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineCheck {
    pub check: String,
    pub outcome: BaselineOutcome,
}

/// One current failure. The log is evidence and is not copied into the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureObservation {
    pub id: String,
    pub check: String,
    pub node: String,
    pub surface: FailureSurface,
    pub signature: String,
    pub reproducible: bool,
    pub order: u32,
    pub premise_id: Option<String>,
    pub premise_attempts: u64,
    pub criterion_id: Option<AcceptanceCriterionId>,
    pub log: String,
}

/// Original input for one reproducible failure. Tokens stay exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureInput {
    pub failure_id: String,
    pub tokens: Vec<String>,
}

/// Per-failure ceiling for local reduction trials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReductionBudget {
    pub max_trials: u64,
    pub max_wall_ms: u64,
}

/// Request the classification is derived from. There is no stored route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureRepairRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub graph: RepairGraph,
    pub baseline: Vec<BaselineCheck>,
    pub failures: Vec<FailureObservation>,
    pub original_inputs: Vec<FailureInput>,
    pub budget: ReductionBudget,
}

/// One local reduction trial.
///
/// `repeat_disagrees` is a flake even when `outcome` names a signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReductionTrial {
    pub failure_id: String,
    pub tokens: Vec<String>,
    pub outcome: TrialOutcome,
    pub wall_ms: u64,
    pub repeat_disagrees: bool,
}

/// Route the engine claims it will take. The derived route is the one that counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteClaim {
    pub failure_id: String,
    pub class: FailureClass,
    pub route: Option<RepairRoute>,
}

/// A model diagnosis submitted after reduction.
///
/// `original_sha256` cites [`bind_reproducer`] of the original input.
/// `reproducer_sha256` cites the confirmed shrink, and is empty when the
/// packet returned to the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosisClaim {
    pub failure_id: String,
    pub kind: DiagnosisKind,
    pub model_turns: u64,
    pub original_sha256: Sha256Digest,
    pub reproducer_sha256: Option<Sha256Digest>,
}

/// Trials, claims, and diagnoses. There is no stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureRepairSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub evidence_sha256: Sha256Digest,
    pub trials: Vec<ReductionTrial>,
    pub claims: Vec<RouteClaim>,
    pub diagnoses: Vec<DiagnosisClaim>,
}

/// One input included in the repair packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputEvidence {
    pub sha256: Sha256Digest,
    pub tokens: Vec<String>,
    pub token_count: u64,
    pub byte_length: u64,
}

/// Original evidence and the reproducer the next step may use.
///
/// `reduced` is true only when `reproducer` is a confirmed smaller input.
/// Otherwise `reproducer` is the original input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidencePacket {
    pub original: InputEvidence,
    pub reproducer: InputEvidence,
    pub reduced: bool,
}

/// Local reduction work for one failure. Model turns are not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReductionAccount {
    pub executions: u64,
    pub wall_ms: u64,
    pub within_budget: u64,
    pub budget_exhausted: bool,
    pub original_retested: bool,
    pub status: ReductionStatus,
}

/// One failure, derived again from the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureJudgment {
    pub id: String,
    pub class: FailureClass,
    pub relation: BaselineRelation,
    pub signature: String,
    pub route: Option<RepairRoute>,
    pub grouped_under: Option<String>,
    pub route_matched: bool,
    pub churn: bool,
    pub evidence: Option<EvidencePacket>,
    pub reduction: ReductionAccount,
    pub model_turns: u64,
    pub diagnosis_admitted: bool,
}

/// Derived repair plan.
///
/// There is no field for private reasoning. Logs, setup reasons, and flaky
/// reasons stay in the request and the trials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureRepairReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bound: bool,
    pub failures: Vec<FailureJudgment>,
    pub reduction_executions: u64,
    pub reduction_wall_ms: u64,
    pub completion: RepairCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum RepairError {
    #[error("unsupported repair schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("repair revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("reduction budget is zero")]
    ZeroBudget,
    #[error("repair request has no failures")]
    NoFailures,
    #[error("{kind:?} id {id:?} is blank or not a slug")]
    InvalidId { kind: RepairIdKind, id: String },
    #[error("duplicate {kind:?} id {id}")]
    DuplicateId { kind: RepairIdKind, id: String },
    #[error("duplicate failure order {0}")]
    DuplicateOrder(u32),
    #[error("duplicate baseline check {0}")]
    DuplicateBaseline(String),
    #[error("unknown node {node}")]
    UnknownNode { node: String },
    #[error("edge on {node} points at itself")]
    SelfEdge { node: String },
    #[error("duplicate edge from {dependent} to {dependency}")]
    DuplicateEdge {
        dependent: String,
        dependency: String,
    },
    #[error("unknown failure {0}")]
    UnknownFailure(String),
    #[error("failure {failure} has a blank signature")]
    BlankSignature { failure: String },
    #[error("baseline check {check} has a blank signature")]
    BlankBaselineSignature { check: String },
    #[error("baseline check {check} has a blank setup reason")]
    BlankSetupReason { check: String },
    #[error("failure {failure} is infra and reproducible")]
    InfraMarkedReproducible { failure: String },
    #[error("failure {failure} is missing its premise")]
    MissingPremise { failure: String },
    #[error("failure {failure} names a premise")]
    UnexpectedPremise { failure: String },
    #[error("failure {failure} has premise attempts that do not match its surface")]
    PremiseAttempts { failure: String },
    #[error("failure {failure} is missing its criterion")]
    MissingCriterion { failure: String },
    #[error("failure {failure} names a criterion")]
    UnexpectedCriterion { failure: String },
    #[error("failure {failure} is missing its original input")]
    MissingInput { failure: String },
    #[error("failure {failure} does not take an original input")]
    UnexpectedInput { failure: String },
    #[error("failure {failure} is not reduced")]
    UnexpectedTrials { failure: String },
    #[error("failure {failure} has no tokens")]
    EmptyTokens { failure: String },
    #[error("failure {failure} has an empty token")]
    BlankToken { failure: String },
    #[error("failure {failure} recorded no reduction time")]
    ZeroWall { failure: String },
    #[error("failure {failure} has a blank flaky reason")]
    BlankFlakyReason { failure: String },
    #[error("diagnosis of {failure} records no model turns")]
    ZeroModelTurns { failure: String },
    #[error("reduction work overflowed")]
    WorkOverflow,
    #[error("failed to serialize canonical failure repair evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of the normalized failure evidence at this revision.
///
/// Ids, checks, signatures, and setup reasons are trimmed. Logs are hashed
/// exactly and are not embedded. Tokens stay exact. Field order of the canon
/// is part of the digest. A different revision does not verify.
pub fn bind_failure_evidence(request: &FailureRepairRequest) -> Result<Sha256Digest, RepairError> {
    Ok(normalize_request(request)?.evidence_sha256)
}

/// SHA-256 of one input at this revision.
///
/// Tokens stay exact. The revision, failure id, and signature are trimmed.
/// A different token byte, including a trailing newline, does not verify.
pub fn bind_reproducer(
    revision: &str,
    failure_id: &str,
    tokens: &[String],
    signature: &str,
) -> Result<Sha256Digest, RepairError> {
    let revision = required_text(revision).ok_or(RepairError::BlankRevision)?;
    let failure_id = slug(failure_id).ok_or_else(|| RepairError::InvalidId {
        kind: RepairIdKind::Failure,
        id: failure_id.trim().to_string(),
    })?;
    let signature = required_text(signature).ok_or_else(|| RepairError::BlankSignature {
        failure: failure_id.clone(),
    })?;
    let tokens = normalize_tokens(&failure_id, tokens)?;
    reproducer_digest(&revision, &failure_id, &tokens, &signature)
}

/// Classify failures, route repairs, and judge local reduction.
///
/// A stored class or route does not replace the derived one. A model
/// diagnosis is admitted only after reduction of a reproducible failure.
pub fn judge_failure_repair(
    request: &FailureRepairRequest,
    submission: &FailureRepairSubmission,
) -> Result<FailureRepairReport, RepairError> {
    let request = normalize_request(request)?;
    let submission = normalize_submission(&request, submission)?;
    judge_normalized(&request, &submission)
}

struct NormNode {
    name: String,
    deps_known: bool,
}

struct NormEdge {
    dependent: String,
    dependency: String,
}

struct NormFailure {
    id: String,
    check: String,
    node: String,
    surface: FailureSurface,
    signature: String,
    reproducible: bool,
    order: u32,
    premise_id: Option<String>,
    premise_attempts: u64,
    criterion_id: Option<AcceptanceCriterionId>,
    log_sha256: Sha256Digest,
}

struct Classified {
    id: String,
    class: FailureClass,
    relation: BaselineRelation,
    signature: String,
    reproducible: bool,
    route: Option<RepairRoute>,
    grouped_under: Option<String>,
}

impl Classified {
    const fn reducible(&self) -> bool {
        self.grouped_under.is_none()
            && self.reproducible
            && !matches!(self.class, FailureClass::FlakyInfra)
    }
}

struct NormalizedRequest {
    root_task_id: RootTaskId,
    revision: String,
    budget: ReductionBudget,
    classified: Vec<Classified>,
    inputs: BTreeMap<String, Vec<String>>,
    evidence_sha256: Sha256Digest,
}

struct NormTrial {
    tokens: Vec<String>,
    outcome: NormOutcome,
    wall_ms: u64,
}

enum NormOutcome {
    Passed,
    Failed(String),
    Flaky,
}

struct NormClaim {
    class: FailureClass,
    route: Option<RepairRoute>,
}

struct NormDiagnosis {
    kind: DiagnosisKind,
    model_turns: u64,
    original_sha256: Sha256Digest,
    reproducer_sha256: Option<Sha256Digest>,
}

struct NormalizedSubmission {
    evidence_sha256: Sha256Digest,
    trials: BTreeMap<String, Vec<NormTrial>>,
    claims: BTreeMap<String, NormClaim>,
    diagnoses: BTreeMap<String, NormDiagnosis>,
}

struct ReductionOutput {
    account: ReductionAccount,
    evidence: Option<EvidencePacket>,
}

fn normalize_request(request: &FailureRepairRequest) -> Result<NormalizedRequest, RepairError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(RepairError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(RepairError::BlankRevision)?;
    if request.budget.max_trials == 0 || request.budget.max_wall_ms == 0 {
        return Err(RepairError::ZeroBudget);
    }
    let nodes = normalize_nodes(&request.graph.nodes)?;
    let edges = normalize_edges(&nodes, &request.graph.edges)?;
    let (baseline_rows, baseline) = normalize_baseline(&request.baseline)?;
    if request.failures.is_empty() {
        return Err(RepairError::NoFailures);
    }
    let failures = normalize_failures(&nodes, &request.failures)?;
    let inputs = normalize_inputs(&failures, &request.original_inputs)?;
    let deps_known: BTreeMap<String, bool> = nodes
        .iter()
        .map(|node| (node.name.clone(), node.deps_known))
        .collect();
    let closures = dependent_closures(&nodes, &edges);
    let classified = classify(&failures, &baseline, &deps_known, &closures);
    check_input_coverage(&classified, &inputs)?;
    let evidence_sha256 = evidence_digest(
        &revision,
        request.budget,
        &nodes,
        &edges,
        &baseline_rows,
        &failures,
        &request_input_order(&failures, &inputs),
    )?;
    Ok(NormalizedRequest {
        root_task_id: request.root_task_id,
        revision,
        budget: request.budget,
        classified,
        inputs,
        evidence_sha256,
    })
}

fn normalize_nodes(nodes: &[RepairNode]) -> Result<Vec<NormNode>, RepairError> {
    let mut normalized = Vec::with_capacity(nodes.len());
    let mut seen = BTreeSet::new();
    for node in nodes {
        let name = slug(&node.name).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Node,
            id: node.name.trim().to_string(),
        })?;
        if !seen.insert(name.clone()) {
            return Err(RepairError::DuplicateId {
                kind: RepairIdKind::Node,
                id: name,
            });
        }
        normalized.push(NormNode {
            name,
            deps_known: node.deps_known,
        });
    }
    Ok(normalized)
}

fn normalize_edges(nodes: &[NormNode], edges: &[RepairEdge]) -> Result<Vec<NormEdge>, RepairError> {
    let known: BTreeSet<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
    let mut normalized = Vec::with_capacity(edges.len());
    let mut seen = BTreeSet::new();
    for edge in edges {
        let dependent = slug(&edge.dependent).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Node,
            id: edge.dependent.trim().to_string(),
        })?;
        let dependency = slug(&edge.dependency).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Node,
            id: edge.dependency.trim().to_string(),
        })?;
        if !known.contains(dependent.as_str()) {
            return Err(RepairError::UnknownNode { node: dependent });
        }
        if !known.contains(dependency.as_str()) {
            return Err(RepairError::UnknownNode { node: dependency });
        }
        if dependent == dependency {
            return Err(RepairError::SelfEdge { node: dependent });
        }
        if !seen.insert((dependent.clone(), dependency.clone())) {
            return Err(RepairError::DuplicateEdge {
                dependent,
                dependency,
            });
        }
        normalized.push(NormEdge {
            dependent,
            dependency,
        });
    }
    Ok(normalized)
}

fn normalize_baseline(
    rows: &[BaselineCheck],
) -> Result<(Vec<BaselineCheck>, BTreeMap<String, BaselineOutcome>), RepairError> {
    let mut ordered = Vec::with_capacity(rows.len());
    let mut index = BTreeMap::new();
    for row in rows {
        let check = slug(&row.check).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Check,
            id: row.check.trim().to_string(),
        })?;
        if index.contains_key(&check) {
            return Err(RepairError::DuplicateBaseline(check));
        }
        let outcome = normalize_baseline_outcome(&check, &row.outcome)?;
        index.insert(check.clone(), outcome.clone());
        ordered.push(BaselineCheck { check, outcome });
    }
    Ok((ordered, index))
}

fn normalize_baseline_outcome(
    check: &str,
    outcome: &BaselineOutcome,
) -> Result<BaselineOutcome, RepairError> {
    match outcome {
        BaselineOutcome::Passed {} => Ok(BaselineOutcome::Passed {}),
        BaselineOutcome::Failed { signature } => {
            let signature =
                required_text(signature).ok_or_else(|| RepairError::BlankBaselineSignature {
                    check: check.to_string(),
                })?;
            Ok(BaselineOutcome::Failed { signature })
        }
        BaselineOutcome::SetupBroken { reason } => {
            let reason = required_text(reason).ok_or_else(|| RepairError::BlankSetupReason {
                check: check.to_string(),
            })?;
            Ok(BaselineOutcome::SetupBroken { reason })
        }
    }
}

fn normalize_failures(
    nodes: &[NormNode],
    failures: &[FailureObservation],
) -> Result<Vec<NormFailure>, RepairError> {
    let known: BTreeSet<&str> = nodes.iter().map(|node| node.name.as_str()).collect();
    let mut normalized = Vec::with_capacity(failures.len());
    let mut ids = BTreeSet::new();
    let mut checks = BTreeSet::new();
    let mut orders = BTreeSet::new();
    for failure in failures {
        let id = slug(&failure.id).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Failure,
            id: failure.id.trim().to_string(),
        })?;
        if !ids.insert(id.clone()) {
            return Err(RepairError::DuplicateId {
                kind: RepairIdKind::Failure,
                id,
            });
        }
        let check = slug(&failure.check).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Check,
            id: failure.check.trim().to_string(),
        })?;
        if !checks.insert(check.clone()) {
            return Err(RepairError::DuplicateId {
                kind: RepairIdKind::Check,
                id: check,
            });
        }
        let node = slug(&failure.node).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Node,
            id: failure.node.trim().to_string(),
        })?;
        if !known.contains(node.as_str()) {
            return Err(RepairError::UnknownNode { node });
        }
        let signature =
            required_text(&failure.signature).ok_or_else(|| RepairError::BlankSignature {
                failure: id.clone(),
            })?;
        if !orders.insert(failure.order) {
            return Err(RepairError::DuplicateOrder(failure.order));
        }
        let premise_id = normalize_premise(&id, failure)?;
        check_surface(&id, failure, premise_id.is_some())?;
        normalized.push(NormFailure {
            id,
            check,
            node,
            surface: failure.surface,
            signature,
            reproducible: failure.reproducible,
            order: failure.order,
            premise_id,
            premise_attempts: failure.premise_attempts,
            criterion_id: failure.criterion_id,
            log_sha256: content_sha256(failure.log.as_bytes()),
        });
    }
    Ok(normalized)
}

fn normalize_premise(
    failure: &str,
    observation: &FailureObservation,
) -> Result<Option<String>, RepairError> {
    match &observation.premise_id {
        None => Ok(None),
        Some(raw) => slug(raw)
            .map(Some)
            .ok_or_else(|| RepairError::InvalidId {
                kind: RepairIdKind::Premise,
                id: raw.trim().to_string(),
            })
            .map_err(|error| match error {
                RepairError::InvalidId { .. } if observation.surface != FailureSurface::Premise => {
                    RepairError::UnexpectedPremise {
                        failure: failure.to_string(),
                    }
                }
                other => other,
            }),
    }
}

fn check_surface(
    failure: &str,
    observation: &FailureObservation,
    has_premise: bool,
) -> Result<(), RepairError> {
    let has_criterion = observation.criterion_id.is_some();
    match observation.surface {
        FailureSurface::Premise => {
            if !has_premise {
                return Err(RepairError::MissingPremise {
                    failure: failure.to_string(),
                });
            }
            if observation.premise_attempts == 0 {
                return Err(RepairError::PremiseAttempts {
                    failure: failure.to_string(),
                });
            }
            if has_criterion {
                return Err(RepairError::UnexpectedCriterion {
                    failure: failure.to_string(),
                });
            }
        }
        FailureSurface::Requirement => {
            if has_premise {
                return Err(RepairError::UnexpectedPremise {
                    failure: failure.to_string(),
                });
            }
            if observation.premise_attempts != 0 {
                return Err(RepairError::PremiseAttempts {
                    failure: failure.to_string(),
                });
            }
            if !has_criterion {
                return Err(RepairError::MissingCriterion {
                    failure: failure.to_string(),
                });
            }
        }
        FailureSurface::Test | FailureSurface::Config | FailureSurface::Infra => {
            if has_premise {
                return Err(RepairError::UnexpectedPremise {
                    failure: failure.to_string(),
                });
            }
            if observation.premise_attempts != 0 {
                return Err(RepairError::PremiseAttempts {
                    failure: failure.to_string(),
                });
            }
            if has_criterion {
                return Err(RepairError::UnexpectedCriterion {
                    failure: failure.to_string(),
                });
            }
            if observation.surface == FailureSurface::Infra && observation.reproducible {
                return Err(RepairError::InfraMarkedReproducible {
                    failure: failure.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn normalize_inputs(
    failures: &[NormFailure],
    inputs: &[FailureInput],
) -> Result<BTreeMap<String, Vec<String>>, RepairError> {
    let known: BTreeSet<&str> = failures.iter().map(|failure| failure.id.as_str()).collect();
    let mut normalized = BTreeMap::new();
    for input in inputs {
        let id = slug(&input.failure_id).ok_or_else(|| RepairError::InvalidId {
            kind: RepairIdKind::Input,
            id: input.failure_id.trim().to_string(),
        })?;
        if !known.contains(id.as_str()) {
            return Err(RepairError::UnknownFailure(id));
        }
        if normalized.contains_key(&id) {
            return Err(RepairError::DuplicateId {
                kind: RepairIdKind::Input,
                id,
            });
        }
        let tokens = normalize_tokens(&id, &input.tokens)?;
        normalized.insert(id, tokens);
    }
    Ok(normalized)
}

fn check_input_coverage(
    classified: &[Classified],
    inputs: &BTreeMap<String, Vec<String>>,
) -> Result<(), RepairError> {
    for row in classified {
        let present = inputs.contains_key(&row.id);
        if row.reducible() && !present {
            return Err(RepairError::MissingInput {
                failure: row.id.clone(),
            });
        }
        if !row.reducible() && present {
            return Err(RepairError::UnexpectedInput {
                failure: row.id.clone(),
            });
        }
    }
    Ok(())
}

fn request_input_order(
    failures: &[NormFailure],
    inputs: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, Vec<String>)> {
    failures
        .iter()
        .filter_map(|failure| {
            inputs
                .get(&failure.id)
                .map(|tokens| (failure.id.clone(), tokens.clone()))
        })
        .collect()
}

fn dependent_closures(
    nodes: &[NormNode],
    edges: &[NormEdge],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut reverse: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in nodes {
        reverse.insert(node.name.clone(), BTreeSet::new());
    }
    for edge in edges {
        reverse
            .entry(edge.dependency.clone())
            .or_default()
            .insert(edge.dependent.clone());
    }
    let mut closures = BTreeMap::new();
    for node in nodes {
        let mut seen = BTreeSet::new();
        let mut stack = vec![node.name.clone()];
        while let Some(current) = stack.pop() {
            let Some(children) = reverse.get(&current) else {
                continue;
            };
            for child in children {
                if seen.insert(child.clone()) {
                    stack.push(child.clone());
                }
            }
        }
        closures.insert(node.name.clone(), seen);
    }
    closures
}

struct Pending {
    id: String,
    node: String,
    class: FailureClass,
    relation: BaselineRelation,
    signature: String,
    order: u32,
    reproducible: bool,
    premise_attempts: u64,
    candidate: bool,
}

fn classify(
    failures: &[NormFailure],
    baseline: &BTreeMap<String, BaselineOutcome>,
    deps_known: &BTreeMap<String, bool>,
    closures: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<Classified> {
    let pending: Vec<Pending> = failures
        .iter()
        .map(|failure| {
            let relation = baseline_relation(baseline.get(&failure.check), &failure.signature);
            let class = classify_one(failure.surface, relation);
            let candidate = matches!(class, FailureClass::TestFailure | FailureClass::Regression)
                && relation != BaselineRelation::SameSignature;
            Pending {
                id: failure.id.clone(),
                node: failure.node.clone(),
                class,
                relation,
                signature: failure.signature.clone(),
                order: failure.order,
                reproducible: failure.reproducible,
                premise_attempts: failure.premise_attempts,
                candidate,
            }
        })
        .collect();
    let views: Vec<CascadeRow<'_>> = pending
        .iter()
        .map(|row| CascadeRow {
            id: &row.id,
            node: &row.node,
            signature: &row.signature,
            order: row.order,
            candidate: row.candidate,
        })
        .collect();
    let grouped = group_cascades(&views, closures);
    pending
        .into_iter()
        .map(|row| {
            let grouped_under = grouped.get(&row.id).cloned();
            let route = route_for(
                row.class,
                row.premise_attempts,
                &row.node,
                grouped_under.is_some(),
                deps_known,
                closures,
            );
            Classified {
                id: row.id,
                class: row.class,
                relation: row.relation,
                signature: row.signature,
                reproducible: row.reproducible,
                route,
                grouped_under,
            }
        })
        .collect()
}

fn baseline_relation(outcome: Option<&BaselineOutcome>, signature: &str) -> BaselineRelation {
    match outcome {
        None => BaselineRelation::Absent,
        Some(BaselineOutcome::Passed {}) => BaselineRelation::PassedBefore,
        Some(BaselineOutcome::SetupBroken { .. }) => BaselineRelation::SetupBecameDefect,
        Some(BaselineOutcome::Failed { signature: prior }) if prior == signature => {
            BaselineRelation::SameSignature
        }
        Some(BaselineOutcome::Failed { .. }) => BaselineRelation::SignatureChanged,
    }
}

fn classify_one(surface: FailureSurface, relation: BaselineRelation) -> FailureClass {
    match surface {
        FailureSurface::Infra => FailureClass::FlakyInfra,
        FailureSurface::Premise => FailureClass::PremiseInvalidity,
        FailureSurface::Config => FailureClass::Config,
        FailureSurface::Requirement => match relation {
            BaselineRelation::PassedBefore
            | BaselineRelation::SignatureChanged
            | BaselineRelation::SetupBecameDefect => FailureClass::Regression,
            BaselineRelation::Absent | BaselineRelation::SameSignature => {
                FailureClass::RequirementMiss
            }
        },
        FailureSurface::Test => match relation {
            BaselineRelation::PassedBefore
            | BaselineRelation::SignatureChanged
            | BaselineRelation::SetupBecameDefect => FailureClass::Regression,
            BaselineRelation::Absent | BaselineRelation::SameSignature => FailureClass::TestFailure,
        },
    }
}

struct CascadeRow<'a> {
    id: &'a str,
    node: &'a str,
    signature: &'a str,
    order: u32,
    candidate: bool,
}

fn group_cascades(
    rows: &[CascadeRow<'_>],
    closures: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, String> {
    let candidates: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row.candidate)
        .map(|(index, _)| index)
        .collect();
    let mut grouped = BTreeMap::new();
    for &member in &candidates {
        let ancestors: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&root| explains(rows, closures, root, member))
            .collect();
        if ancestors.is_empty() {
            continue;
        }
        let upstream: Vec<usize> = ancestors
            .iter()
            .copied()
            .filter(|&root| !explains(rows, closures, member, root))
            .collect();
        let root = if upstream.is_empty() {
            let mut pool = ancestors;
            pool.push(member);
            lowest_order(rows, &pool)
        } else {
            let sources: Vec<usize> = upstream
                .iter()
                .copied()
                .filter(|&root| {
                    !candidates
                        .iter()
                        .any(|&other| explains(rows, closures, other, root))
                })
                .collect();
            let pool = if sources.is_empty() {
                &upstream
            } else {
                &sources
            };
            lowest_order(rows, pool)
        };
        if root != member {
            grouped.insert(rows[member].id.to_string(), rows[root].id.to_string());
        }
    }
    grouped
}

fn lowest_order(rows: &[CascadeRow<'_>], pool: &[usize]) -> usize {
    pool.iter()
        .copied()
        .min_by_key(|&index| rows[index].order)
        .expect("cascade pool is non-empty")
}

fn explains(
    rows: &[CascadeRow<'_>],
    closures: &BTreeMap<String, BTreeSet<String>>,
    root: usize,
    member: usize,
) -> bool {
    root != member
        && rows[root].signature == rows[member].signature
        && closures
            .get(rows[root].node)
            .is_some_and(|closure| closure.contains(rows[member].node))
}

fn route_for(
    class: FailureClass,
    premise_attempts: u64,
    node: &str,
    grouped: bool,
    deps_known: &BTreeMap<String, bool>,
    closures: &BTreeMap<String, BTreeSet<String>>,
) -> Option<RepairRoute> {
    if grouped || class == FailureClass::FlakyInfra {
        return None;
    }
    if class == FailureClass::PremiseInvalidity && premise_attempts >= PREMISE_REDESIGN_ATTEMPT {
        return Some(RepairRoute::Redesign);
    }
    let known = deps_known.get(node).copied().unwrap_or(false);
    let impacted = closures
        .get(node)
        .is_some_and(|closure| !closure.is_empty());
    Some(if known && !impacted {
        RepairRoute::IsolatedRepair
    } else {
        RepairRoute::ReopenGraph
    })
}

fn normalize_submission(
    request: &NormalizedRequest,
    submission: &FailureRepairSubmission,
) -> Result<NormalizedSubmission, RepairError> {
    if submission.schema_version != SchemaVersion::V1 {
        return Err(RepairError::UnsupportedSchema(submission.schema_version));
    }
    if submission.root_task_id != request.root_task_id {
        return Err(RepairError::RootMismatch {
            request: request.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let revision = required_text(&submission.revision).ok_or(RepairError::BlankRevision)?;
    if revision != request.revision {
        return Err(RepairError::RevisionMismatch {
            request: request.revision.clone(),
            submission: revision,
        });
    }
    let known: BTreeSet<&str> = request
        .classified
        .iter()
        .map(|row| row.id.as_str())
        .collect();
    Ok(NormalizedSubmission {
        evidence_sha256: submission.evidence_sha256,
        trials: normalize_trials(&known, &submission.trials)?,
        claims: normalize_claims(&known, &submission.claims)?,
        diagnoses: normalize_diagnoses(&known, &submission.diagnoses)?,
    })
}

fn known_failure(known: &BTreeSet<&str>, raw: &str) -> Result<String, RepairError> {
    let id = slug(raw).ok_or_else(|| RepairError::InvalidId {
        kind: RepairIdKind::Failure,
        id: raw.trim().to_string(),
    })?;
    if !known.contains(id.as_str()) {
        return Err(RepairError::UnknownFailure(id));
    }
    Ok(id)
}

fn normalize_trials(
    known: &BTreeSet<&str>,
    trials: &[ReductionTrial],
) -> Result<BTreeMap<String, Vec<NormTrial>>, RepairError> {
    let mut grouped: BTreeMap<String, Vec<NormTrial>> = BTreeMap::new();
    for trial in trials {
        let id = known_failure(known, &trial.failure_id)?;
        if trial.wall_ms == 0 {
            return Err(RepairError::ZeroWall { failure: id });
        }
        let tokens = normalize_tokens(&id, &trial.tokens)?;
        let outcome = if trial.repeat_disagrees {
            NormOutcome::Flaky
        } else {
            match &trial.outcome {
                TrialOutcome::Passed {} => NormOutcome::Passed,
                TrialOutcome::Failed { signature } => {
                    let signature =
                        required_text(signature).ok_or_else(|| RepairError::BlankSignature {
                            failure: id.clone(),
                        })?;
                    NormOutcome::Failed(signature)
                }
                TrialOutcome::Flaky { reason } => {
                    if required_text(reason).is_none() {
                        return Err(RepairError::BlankFlakyReason { failure: id });
                    }
                    NormOutcome::Flaky
                }
            }
        };
        grouped.entry(id).or_default().push(NormTrial {
            tokens,
            outcome,
            wall_ms: trial.wall_ms,
        });
    }
    Ok(grouped)
}

fn normalize_claims(
    known: &BTreeSet<&str>,
    claims: &[RouteClaim],
) -> Result<BTreeMap<String, NormClaim>, RepairError> {
    let mut normalized = BTreeMap::new();
    for claim in claims {
        let id = known_failure(known, &claim.failure_id)?;
        if normalized.contains_key(&id) {
            return Err(RepairError::DuplicateId {
                kind: RepairIdKind::Route,
                id,
            });
        }
        normalized.insert(
            id,
            NormClaim {
                class: claim.class,
                route: claim.route,
            },
        );
    }
    Ok(normalized)
}

fn normalize_diagnoses(
    known: &BTreeSet<&str>,
    diagnoses: &[DiagnosisClaim],
) -> Result<BTreeMap<String, NormDiagnosis>, RepairError> {
    let mut normalized = BTreeMap::new();
    for diagnosis in diagnoses {
        let id = known_failure(known, &diagnosis.failure_id)?;
        if normalized.contains_key(&id) {
            return Err(RepairError::DuplicateId {
                kind: RepairIdKind::Diagnosis,
                id: id.clone(),
            });
        }
        if diagnosis.model_turns == 0 {
            return Err(RepairError::ZeroModelTurns { failure: id });
        }
        normalized.insert(
            id,
            NormDiagnosis {
                kind: diagnosis.kind,
                model_turns: diagnosis.model_turns,
                original_sha256: diagnosis.original_sha256,
                reproducer_sha256: diagnosis.reproducer_sha256,
            },
        );
    }
    Ok(normalized)
}

fn judge_normalized(
    request: &NormalizedRequest,
    submission: &NormalizedSubmission,
) -> Result<FailureRepairReport, RepairError> {
    let evidence_bound = submission.evidence_sha256 == request.evidence_sha256;
    let mut failures = Vec::with_capacity(request.classified.len());
    let mut reduction_executions: u64 = 0;
    let mut reduction_wall_ms: u64 = 0;
    let mut routed = evidence_bound;
    for row in &request.classified {
        let trials = submission
            .trials
            .get(&row.id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if !row.reducible() && !trials.is_empty() {
            return Err(RepairError::UnexpectedTrials {
                failure: row.id.clone(),
            });
        }
        let claim = submission.claims.get(&row.id);
        let diagnosis = submission.diagnoses.get(&row.id);
        let route_matched =
            claim.is_some_and(|item| item.class == row.class && item.route == row.route);
        let churn = is_churn(row, claim, diagnosis);
        let reduction = if row.reducible() {
            reduce(
                &request.revision,
                &row.id,
                &row.signature,
                &request.inputs[&row.id],
                trials,
                request.budget,
            )?
        } else {
            ReductionOutput::not_required()
        };
        let diagnosis_admitted = admit(evidence_bound, row, &reduction, diagnosis);
        let diagnosis_ok = diagnosis.is_none() || diagnosis_admitted;
        if !route_matched || churn || !diagnosis_ok || !reduction_settled(row, &reduction) {
            routed = false;
        }
        reduction_executions = reduction_executions
            .checked_add(reduction.account.executions)
            .ok_or(RepairError::WorkOverflow)?;
        reduction_wall_ms = reduction_wall_ms
            .checked_add(reduction.account.wall_ms)
            .ok_or(RepairError::WorkOverflow)?;
        failures.push(FailureJudgment {
            id: row.id.clone(),
            class: row.class,
            relation: row.relation,
            signature: row.signature.clone(),
            route: row.route,
            grouped_under: row.grouped_under.clone(),
            route_matched,
            churn,
            model_turns: diagnosis.map(|item| item.model_turns).unwrap_or(0),
            diagnosis_admitted,
            evidence: reduction.evidence,
            reduction: reduction.account,
        });
    }
    Ok(FailureRepairReport {
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        evidence_sha256: request.evidence_sha256,
        evidence_bound,
        failures,
        reduction_executions,
        reduction_wall_ms,
        completion: if routed {
            RepairCompletion::Routed
        } else {
            RepairCompletion::Blocked
        },
    })
}

fn is_churn(
    row: &Classified,
    claim: Option<&NormClaim>,
    diagnosis: Option<&NormDiagnosis>,
) -> bool {
    if row.route != Some(RepairRoute::Redesign) {
        return false;
    }
    let claimed_repair = claim.is_some_and(|item| {
        matches!(
            item.route,
            Some(RepairRoute::IsolatedRepair | RepairRoute::ReopenGraph)
        )
    });
    let diagnosed_repair = diagnosis.is_some_and(|item| item.kind == DiagnosisKind::Repair);
    claimed_repair || diagnosed_repair
}

fn reduction_settled(row: &Classified, reduction: &ReductionOutput) -> bool {
    if !row.reducible() {
        return true;
    }
    reduction.account.original_retested
        && matches!(
            reduction.account.status,
            ReductionStatus::Confirmed {}
                | ReductionStatus::ReturnedOriginal {
                    reason: ReductionReturn::NoSmaller
                        | ReductionReturn::SignatureChanged
                        | ReductionReturn::Flaky
                        | ReductionReturn::BudgetExhausted,
                }
        )
}

fn admit(
    bound: bool,
    row: &Classified,
    reduction: &ReductionOutput,
    diagnosis: Option<&NormDiagnosis>,
) -> bool {
    let Some(diagnosis) = diagnosis else {
        return false;
    };
    let Some(packet) = reduction.evidence.as_ref() else {
        return false;
    };
    if !bound || !row.reducible() || !reduction.account.original_retested {
        return false;
    }
    if diagnosis.original_sha256 != packet.original.sha256 {
        return false;
    }
    let reproducer_ok = if packet.reduced {
        diagnosis.reproducer_sha256.as_ref() == Some(&packet.reproducer.sha256)
    } else {
        diagnosis.reproducer_sha256.is_none()
    };
    if !reproducer_ok {
        return false;
    }
    matches!(
        (row.route, diagnosis.kind),
        (
            Some(RepairRoute::IsolatedRepair | RepairRoute::ReopenGraph),
            DiagnosisKind::Repair
        ) | (Some(RepairRoute::Redesign), DiagnosisKind::Redesign)
    )
}

impl ReductionOutput {
    fn not_required() -> Self {
        Self {
            account: ReductionAccount {
                executions: 0,
                wall_ms: 0,
                within_budget: 0,
                budget_exhausted: false,
                original_retested: false,
                status: ReductionStatus::NotRequired {},
            },
            evidence: None,
        }
    }
}

fn reduce(
    revision: &str,
    failure_id: &str,
    signature: &str,
    original: &[String],
    trials: &[NormTrial],
    budget: ReductionBudget,
) -> Result<ReductionOutput, RepairError> {
    let mut executions: u64 = 0;
    let mut wall_ms: u64 = 0;
    let mut within_budget: u64 = 0;
    let mut within_wall: u64 = 0;
    let mut budget_exhausted = false;
    let mut saw_flake = false;
    let mut saw_signature_change = false;
    let mut retest_seen = false;
    let mut retest_stable = false;
    let mut smallest: Option<Vec<String>> = None;

    for trial in trials {
        executions = executions.checked_add(1).ok_or(RepairError::WorkOverflow)?;
        wall_ms = wall_ms
            .checked_add(trial.wall_ms)
            .ok_or(RepairError::WorkOverflow)?;
        let fits = !budget_exhausted
            && within_budget < budget.max_trials
            && within_wall
                .checked_add(trial.wall_ms)
                .is_some_and(|sum| sum <= budget.max_wall_ms);
        if !fits {
            budget_exhausted = true;
            continue;
        }
        within_budget += 1;
        within_wall += trial.wall_ms;
        if trial.tokens == original {
            let stable = matches!(&trial.outcome, NormOutcome::Failed(found) if found == signature);
            if !retest_seen {
                retest_seen = true;
                retest_stable = stable;
            } else if !stable {
                retest_stable = false;
            }
            continue;
        }
        match &trial.outcome {
            NormOutcome::Flaky => saw_flake = true,
            NormOutcome::Failed(found) if found != signature => saw_signature_change = true,
            NormOutcome::Failed(_) if is_proper_subsequence(&trial.tokens, original) => {
                let replace = smallest
                    .as_ref()
                    .is_none_or(|current| is_smaller(&trial.tokens, current));
                if replace {
                    smallest = Some(trial.tokens.clone());
                }
            }
            _ => {}
        }
    }

    let (status, reproducer_tokens) = reduction_status(
        original,
        saw_flake,
        saw_signature_change,
        budget_exhausted,
        retest_seen,
        retest_stable,
        smallest,
    );
    let reduced = matches!(status, ReductionStatus::Confirmed {});
    let original_evidence = input_evidence(revision, failure_id, original, signature)?;
    let reproducer = if reduced {
        input_evidence(revision, failure_id, &reproducer_tokens, signature)?
    } else {
        original_evidence.clone()
    };
    Ok(ReductionOutput {
        account: ReductionAccount {
            executions,
            wall_ms,
            within_budget,
            budget_exhausted,
            original_retested: retest_seen && retest_stable,
            status,
        },
        evidence: Some(EvidencePacket {
            original: original_evidence,
            reproducer,
            reduced,
        }),
    })
}

fn reduction_status(
    original: &[String],
    saw_flake: bool,
    saw_signature_change: bool,
    budget_exhausted: bool,
    retest_seen: bool,
    retest_stable: bool,
    smallest: Option<Vec<String>>,
) -> (ReductionStatus, Vec<String>) {
    if saw_flake {
        return (
            ReductionStatus::ReturnedOriginal {
                reason: ReductionReturn::Flaky,
            },
            original.to_vec(),
        );
    }
    if saw_signature_change {
        return (
            ReductionStatus::ReturnedOriginal {
                reason: ReductionReturn::SignatureChanged,
            },
            original.to_vec(),
        );
    }
    if budget_exhausted {
        return (
            ReductionStatus::ReturnedOriginal {
                reason: ReductionReturn::BudgetExhausted,
            },
            original.to_vec(),
        );
    }
    if let Some(tokens) = smallest {
        if retest_seen && retest_stable {
            return (ReductionStatus::Confirmed {}, tokens);
        }
        if !retest_seen {
            return (
                ReductionStatus::ReturnedOriginal {
                    reason: ReductionReturn::OriginalNotRetested,
                },
                original.to_vec(),
            );
        }
        return (
            ReductionStatus::ReturnedOriginal {
                reason: ReductionReturn::OriginalUnstable,
            },
            original.to_vec(),
        );
    }
    if !retest_seen {
        return (
            ReductionStatus::ReturnedOriginal {
                reason: ReductionReturn::OriginalNotRetested,
            },
            original.to_vec(),
        );
    }
    if !retest_stable {
        return (
            ReductionStatus::ReturnedOriginal {
                reason: ReductionReturn::OriginalUnstable,
            },
            original.to_vec(),
        );
    }
    (
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::NoSmaller,
        },
        original.to_vec(),
    )
}

fn input_evidence(
    revision: &str,
    failure_id: &str,
    tokens: &[String],
    signature: &str,
) -> Result<InputEvidence, RepairError> {
    Ok(InputEvidence {
        sha256: bind_reproducer(revision, failure_id, tokens, signature)?,
        token_count: u64::try_from(tokens.len()).unwrap_or(u64::MAX),
        byte_length: byte_length(tokens),
        tokens: tokens.to_vec(),
    })
}

fn is_proper_subsequence(candidate: &[String], original: &[String]) -> bool {
    if candidate.is_empty() || candidate.len() >= original.len() {
        return false;
    }
    let mut start = 0;
    for token in candidate {
        let Some(found) = original[start..].iter().position(|item| item == token) else {
            return false;
        };
        start += found + 1;
    }
    true
}

fn is_smaller(candidate: &[String], current: &[String]) -> bool {
    candidate.len() < current.len()
        || (candidate.len() == current.len() && byte_length(candidate) < byte_length(current))
}

fn byte_length(tokens: &[String]) -> u64 {
    tokens.iter().map(|token| token.len() as u64).sum()
}

fn slug(value: &str) -> Option<String> {
    let value = value.trim();
    let mut chars = value.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphanumeric()
        || value.ends_with('-')
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return None;
    }
    Some(value.to_string())
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn normalize_tokens(failure: &str, tokens: &[String]) -> Result<Vec<String>, RepairError> {
    if tokens.is_empty() {
        return Err(RepairError::EmptyTokens {
            failure: failure.to_string(),
        });
    }
    if tokens.iter().any(String::is_empty) {
        return Err(RepairError::BlankToken {
            failure: failure.to_string(),
        });
    }
    Ok(tokens.to_vec())
}

fn evidence_digest(
    revision: &str,
    budget: ReductionBudget,
    nodes: &[NormNode],
    edges: &[NormEdge],
    baseline: &[BaselineCheck],
    failures: &[NormFailure],
    inputs: &[(String, Vec<String>)],
) -> Result<Sha256Digest, RepairError> {
    let canon = EvidenceCanon {
        revision,
        max_trials: budget.max_trials,
        max_wall_ms: budget.max_wall_ms,
        nodes: nodes
            .iter()
            .map(|node| NodeCanon {
                name: &node.name,
                deps_known: node.deps_known,
            })
            .collect(),
        edges: edges
            .iter()
            .map(|edge| EdgeCanon {
                dependent: &edge.dependent,
                dependency: &edge.dependency,
            })
            .collect(),
        baseline,
        failures: failures
            .iter()
            .map(|failure| FailureCanon {
                id: &failure.id,
                check: &failure.check,
                node: &failure.node,
                surface: failure.surface,
                signature: &failure.signature,
                reproducible: failure.reproducible,
                order: failure.order,
                premise_id: failure.premise_id.as_deref(),
                premise_attempts: failure.premise_attempts,
                criterion_id: failure.criterion_id,
                log_sha256: failure.log_sha256,
            })
            .collect(),
        inputs: inputs
            .iter()
            .map(|(failure_id, tokens)| InputCanon { failure_id, tokens })
            .collect(),
    };
    crate::canon::canonical_sha256(&canon)
        .map_err(|error| RepairError::CanonicalSerialization(error.to_string()))
}

fn reproducer_digest(
    revision: &str,
    failure_id: &str,
    tokens: &[String],
    signature: &str,
) -> Result<Sha256Digest, RepairError> {
    let canon = ReproducerCanon {
        revision,
        failure_id,
        signature,
        tokens,
    };
    crate::canon::canonical_sha256(&canon)
        .map_err(|error| RepairError::CanonicalSerialization(error.to_string()))
}

/// Field order is part of the evidence digest.
#[derive(Serialize)]
struct EvidenceCanon<'a> {
    revision: &'a str,
    max_trials: u64,
    max_wall_ms: u64,
    nodes: Vec<NodeCanon<'a>>,
    edges: Vec<EdgeCanon<'a>>,
    baseline: &'a [BaselineCheck],
    failures: Vec<FailureCanon<'a>>,
    inputs: Vec<InputCanon<'a>>,
}

#[derive(Serialize)]
struct NodeCanon<'a> {
    name: &'a str,
    deps_known: bool,
}

#[derive(Serialize)]
struct EdgeCanon<'a> {
    dependent: &'a str,
    dependency: &'a str,
}

#[derive(Serialize)]
struct FailureCanon<'a> {
    id: &'a str,
    check: &'a str,
    node: &'a str,
    surface: FailureSurface,
    signature: &'a str,
    reproducible: bool,
    order: u32,
    premise_id: Option<&'a str>,
    premise_attempts: u64,
    criterion_id: Option<AcceptanceCriterionId>,
    log_sha256: Sha256Digest,
}

#[derive(Serialize)]
struct InputCanon<'a> {
    failure_id: &'a str,
    tokens: &'a [String],
}

#[derive(Serialize)]
struct ReproducerCanon<'a> {
    revision: &'a str,
    failure_id: &'a str,
    signature: &'a str,
    tokens: &'a [String],
}
