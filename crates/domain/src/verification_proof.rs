//! Executable proofs and strong invariant checks for one root.
//!
//! [`judge_invariant_proof`] runs the checks again from the request. A stored
//! pass, a model claim, or a manual note is not an input.
//!
//! State transitions are exhaustive over the closed [`crate::TaskState`],
//! [`crate::TaskAction`], [`crate::AttemptState`], and [`crate::AttemptAction`]
//! vocabulary. Rejection leaves the state unchanged. Completion through
//! [`crate::TaskState::apply`] succeeds only from verifying when both status
//! flags are true, and the resulting state is completed. Completed, failed,
//! and cancelled tasks accept only reopen. Received and reopened do not reach
//! running, verifying, or completed in one step. A separate completion gate
//! admits the root only when no required child is open and no mandatory
//! criterion has failed. [`crate::TaskState::apply`] trusts the caller's
//! [`crate::CompletionStatus`]; the gate does not. A finished attempt accepts
//! no further attempt action. Retry succeeds only after a retryable failure,
//! with a new attempt id and the same work unit.
//!
//! Concurrent quotas are a discrete one-bucket ledger. Capacity is installed
//! once and is not replenished by replaying it. Outstanding holds plus
//! remaining plus consumed equals capacity. An ordinary debit cannot cross
//! the premium floor unless ordinary use of that floor is allowed. A paid
//! charge without approval is refused. The same reservation body is
//! idempotent. A different body, or a second id for the same attempt and
//! round, conflicts. Settlement releases unused units once and does not mint
//! capacity. The micro-proof runs every sequence of length
//! [`QUOTA_SEQUENCE_LENGTH`] over a fixed alphabet, after capacity 2 and floor
//! 1 are installed. Property cases draw a larger seeded sample. That sample
//! is not a universal quantifier.
//!
//! Scheduler leases are a serial model of one attempt. At most one row exists.
//! A live row refuses a second acquire. The expiration boundary
//! (`expires_at <= now`) grants a new id. A heartbeat or release requires the
//! current id, a timestamp at or after the recorded heartbeat, and a
//! timestamp strictly before expiry. The deadline does not move backward.
//! Empty workers and non-positive intervals are invalid and leave the row
//! unchanged. The micro-proof runs every sequence of length
//! [`LEASE_SEQUENCE_LENGTH`] over a fixed alphabet.
//!
//! Fuzz cases are a fixed set of malformed and boundary inputs. Adversarial
//! cases are a fixed set of attacks: forged completion, a capacity race, an
//! ordinary debit into the floor, hidden paid fallback, reservation replay,
//! double settlement, a second live grant, expiry theft, a stale heartbeat,
//! a non-holder release, and a shortened deadline. Each attack must be
//! refused or must keep the invariant. The observed trace is this root's own
//! steps. A claimed effect that disagrees with the model blocks completion.
//!
//! [`bind_invariant_evidence`] hashes the normalized request. Ids are
//! trimmed. Worker bytes stay exact. The digest covers the revision, bounds,
//! witness, and observed steps. Claims are not part of the digest. A
//! mismatched digest is unbound. The report does not copy worker text or
//! claim notes. There is no private-reasoning field.
//!
//! Limits, also carried as [`ProofExclusion`]:
//! - Transitions do not prove journal replay, the store projection, or a
//!   caller-supplied completion status. The gate covers the status.
//! - Quotas do not prove ancestor budgets, provider drift, estimate windows,
//!   the SQLite writer, or amounts outside the executed sample.
//! - Leases do not prove the SQL transaction, real parallel schedulers, or
//!   OS process identity. Time is a virtual `u64`.
//! - A green property sample does not prove inputs outside that sample.
//! - Fuzz covers the fixed malformed list, not every byte string.
//! - The adversarial list is not every interleaving.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Attempt, AttemptAction, AttemptId, AttemptLifecycle, AttemptOutcome, AttemptState,
    CompletionStatus, RootTaskId, SchemaVersion, Sha256Digest, TaskAction, TaskBlockReason,
    TaskLifecycleError, TaskPhase, TaskState, UtcTimestamp, WorkUnitId,
};

/// Minimum seeded property cases. A smaller request is rejected.
pub const MIN_PROPERTY_CASES: u32 = 32;
/// Maximum seeded property cases.
pub const MAX_PROPERTY_CASES: u32 = 256;
/// Minimum steps in one property trace.
pub const MIN_PROPERTY_STEPS: u32 = 4;
/// Maximum steps in one property trace.
pub const MAX_PROPERTY_STEPS: u32 = 32;
/// Malformed inputs executed for each surface.
pub const FUZZ_CASES_PER_SURFACE: u32 = 8;
/// Quota micro-proof alphabet size.
pub const QUOTA_ALPHABET: u32 = 8;
/// Lease micro-proof alphabet size.
pub const LEASE_ALPHABET: u32 = 6;
/// Longest quota or lease micro-proof sequence, inclusive.
pub const QUOTA_SEQUENCE_LENGTH: u32 = 3;
/// Longest lease micro-proof sequence, inclusive.
pub const LEASE_SEQUENCE_LENGTH: u32 = 3;

const TASK_PHASES: usize = 7;
const BLOCK_REASONS: usize = 5;
const SIMPLE_ACTIONS: usize = 14;
const COMPLETE_ACTIONS: usize = 4;
const ATTEMPT_STATES: usize = 7;
const ATTEMPT_OUTCOMES: usize = 4;
const ATTEMPT_SIMPLE_ACTIONS: usize = 4;
const GATE_SPAN: u32 = 3;

/// Number of sequences of length `0..=length` over `alphabet` symbols.
pub const fn sequence_count(alphabet: u32, length: u32) -> u32 {
    let mut total = 0u32;
    let mut term = 1u32;
    let mut index = 0u32;
    while index <= length {
        total += term;
        if index == length {
            break;
        }
        term *= alphabet;
        index += 1;
    }
    total
}

/// Surface a proof covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofSurface {
    StateTransition,
    ConcurrentQuota,
    SchedulerLease,
}

/// What a proof does not establish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofExclusion {
    /// Not journal replay, the store projection, or a caller-invented status.
    NotJournalOrCallerStatus,
    /// Not ancestor budgets, provider drift, estimate windows, or the SQL writer.
    NotQuotaWriter,
    /// Not the SQL transaction, real parallel schedulers, or OS identity.
    NotLeaseWriter,
    /// A seeded sample is not a universal quantifier.
    NotUniversalSample,
    /// The malformed list is not every byte string.
    NotOutsideGrammar,
    /// The attack list is not every interleaving.
    NotEveryInterleaving,
}

/// Critical invariant a claim may name. The judge derives the bool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantId {
    RejectionPreserves,
    CompletionClosed,
    TerminalReopenOnly,
    NoSkip,
    CompletionGate,
    AttemptClosed,
    RetryClosed,
    QuotaNoOversubscribe,
    QuotaConservation,
    QuotaOrdinaryFloor,
    QuotaNoHiddenPaid,
    QuotaReserveIdempotent,
    QuotaSettlementOnce,
    LeaseOneLive,
    LeaseExpiredDoesNotAuthorize,
    LeaseStaleHolderCannotRenew,
    LeaseDeadlineMonotonic,
    FuzzRejected,
    ObservedAgrees,
}

/// Id family named by an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofIdKind {
    Reservation,
    Attempt,
}

/// Whether the derived proofs may complete the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofCompletion {
    Proved,
    Blocked,
}

impl ProofCompletion {
    pub const fn is_proved(self) -> bool {
        matches!(self, Self::Proved)
    }
}

/// Effect of one quota step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelEffect {
    Applied,
    Denied,
    Invalid,
}

/// Effect of one lease step.
///
/// Empty struct variants keep unknown keys closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LeaseEffect {
    Acquired { id: u64 },
    Renewed {},
    Released {},
    Denied {},
    Invalid {},
}

/// Claimed effect of one lifecycle step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepClaim {
    Accepted,
    Rejected,
}

/// Seeded campaign size. Values outside the published bounds are rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofBounds {
    pub property_cases: u32,
    pub property_steps: u32,
    pub seed: u64,
}

/// This root's required-child and mandatory-criterion counts.
///
/// `claimed_admitted` is compared with [`completion_admitted`]. It does not
/// decide the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletionWitness {
    pub open_children: u32,
    pub failed_criteria: u32,
    pub claimed_admitted: bool,
}

/// True when every required child is complete and every mandatory criterion passed.
pub const fn completion_admitted(open_children: u32, failed_criteria: u32) -> bool {
    open_children == 0 && failed_criteria == 0
}

/// One observed task action. Field names match the lifecycle inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservedTaskAction {
    Plan {},
    MarkReady {},
    WaitForCapacity {},
    CapacityAvailable {},
    Start {},
    Verify {},
    Complete {
        required_work_complete: bool,
        mandatory_criteria_passed: bool,
    },
    NeedsChanges {},
    Pause {},
    Block {
        reason: TaskBlockReason,
    },
    Resume {},
    Recover {},
    RestoreCheckpoint {},
    Fail {},
    Cancel {},
    Reopen {},
}

impl ObservedTaskAction {
    fn task_action(self) -> TaskAction {
        match self {
            Self::Plan {} => TaskAction::Plan,
            Self::MarkReady {} => TaskAction::MarkReady,
            Self::WaitForCapacity {} => TaskAction::WaitForCapacity,
            Self::CapacityAvailable {} => TaskAction::CapacityAvailable,
            Self::Start {} => TaskAction::Start,
            Self::Verify {} => TaskAction::Verify,
            Self::Complete {
                required_work_complete,
                mandatory_criteria_passed,
            } => TaskAction::Complete(CompletionStatus {
                required_work_complete,
                mandatory_criteria_passed,
            }),
            Self::NeedsChanges {} => TaskAction::NeedsChanges,
            Self::Pause {} => TaskAction::Pause,
            Self::Block { reason } => TaskAction::Block(reason),
            Self::Resume {} => TaskAction::Resume,
            Self::Recover {} => TaskAction::Recover,
            Self::RestoreCheckpoint {} => TaskAction::RestoreCheckpoint,
            Self::Fail {} => TaskAction::Fail,
            Self::Cancel {} => TaskAction::Cancel,
            Self::Reopen {} => TaskAction::Reopen,
        }
    }
}

/// One observed task step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionStep {
    pub action: ObservedTaskAction,
    pub claimed: StepClaim,
}

/// One observed attempt action, excluding retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObservedAttemptAction {
    Start {},
    Finish { outcome: AttemptOutcome },
    LoseContact {},
    Reattach {},
    Reconcile { outcome: AttemptOutcome },
    CancelPending {},
}

impl ObservedAttemptAction {
    fn attempt_action(self) -> AttemptAction {
        match self {
            Self::Start {} => AttemptAction::Start,
            Self::Finish { outcome } => AttemptAction::Finish(outcome),
            Self::LoseContact {} => AttemptAction::LoseContact,
            Self::Reattach {} => AttemptAction::Reattach,
            Self::Reconcile { outcome } => AttemptAction::Reconcile(outcome),
            Self::CancelPending {} => AttemptAction::CancelPending,
        }
    }
}

/// One observed attempt step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AttemptOp {
    Apply { action: ObservedAttemptAction },
    Retry { same_id: bool, same_work_unit: bool },
}

/// One observed attempt step and the effect the trace claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptStep {
    pub op: AttemptOp,
    pub claimed: StepClaim,
}

/// One quota operation on the discrete ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum QuotaOp {
    SetCapacity {
        amount: u64,
    },
    SetFloor {
        units: u64,
        allow_ordinary: bool,
    },
    Reserve {
        id: String,
        attempt: String,
        round: u32,
        amount: u64,
        ordinary: bool,
        paid: bool,
        approved: bool,
    },
    Settle {
        id: String,
        used: u64,
    },
}

/// One observed quota step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaStep {
    pub op: QuotaOp,
    pub claimed: ModelEffect,
}

/// One lease operation on the serial scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum LeaseOp {
    Acquire {
        worker: String,
        now: u64,
        expires_at: u64,
    },
    Heartbeat {
        id: u64,
        now: u64,
        expires_at: u64,
    },
    Release {
        id: u64,
        now: u64,
    },
}

/// One observed lease step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseStep {
    pub op: LeaseOp,
    pub claimed: LeaseEffect,
}

/// A claim that an invariant passed or failed.
///
/// The bool is compared with the derived result. It does not replace it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofClaim {
    pub id: InvariantId,
    pub passed: bool,
}

/// Request to execute the invariant proofs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantProofRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub bounds: ProofBounds,
    pub witness: CompletionWitness,
    pub task_start: TaskState,
    pub task_steps: Vec<TransitionStep>,
    pub attempt_start: AttemptState,
    pub attempt_steps: Vec<AttemptStep>,
    pub quota_steps: Vec<QuotaStep>,
    pub lease_steps: Vec<LeaseStep>,
}

/// Submitted digest and optional claims. Claims are not executed as proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantProofSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub evidence_sha256: Sha256Digest,
    pub claims: Vec<ProofClaim>,
}

/// Exhaustive transition proof and this root's observed lifecycle trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionProof {
    pub states: u32,
    pub actions: u32,
    pub pairs: u32,
    pub rejection_failures: u32,
    pub completion_failures: u32,
    pub terminal_failures: u32,
    pub skip_failures: u32,
    pub attempt_states: u32,
    pub attempt_actions: u32,
    pub attempt_pairs: u32,
    pub attempt_closed_failures: u32,
    pub retry_cases: u32,
    pub retry_failures: u32,
    pub gate_cases: u32,
    pub gate_failures: u32,
    pub property_cases: u32,
    pub property_failures: u32,
    pub fuzz_cases: u32,
    pub fuzz_failures: u32,
    pub adversarial_cases: u32,
    pub observed_steps: u32,
    pub observed_failures: u32,
}

/// Quota micro-proof, campaigns, and the observed ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaProof {
    pub sequences: u32,
    pub sequence_length: u32,
    pub sequence_failures: u32,
    pub oversubscribe_failures: u32,
    pub conservation_failures: u32,
    pub floor_failures: u32,
    pub hidden_paid_failures: u32,
    pub idempotence_failures: u32,
    pub settlement_failures: u32,
    pub property_cases: u32,
    pub property_failures: u32,
    pub fuzz_cases: u32,
    pub fuzz_failures: u32,
    pub adversarial_cases: u32,
    pub observed_steps: u32,
    pub observed_failures: u32,
}

/// Lease micro-proof, campaigns, and the observed scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseProof {
    pub sequences: u32,
    pub sequence_length: u32,
    pub sequence_failures: u32,
    pub one_live_failures: u32,
    pub expired_failures: u32,
    pub stale_failures: u32,
    pub deadline_failures: u32,
    pub property_cases: u32,
    pub property_failures: u32,
    pub fuzz_cases: u32,
    pub fuzz_failures: u32,
    pub adversarial_cases: u32,
    pub observed_steps: u32,
    pub observed_failures: u32,
}

/// Derived proof report.
///
/// There is no field for private reasoning. Worker text stays in the request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvariantProofReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bound: bool,
    pub claim_conflicts: u32,
    pub transitions: TransitionProof,
    pub quota: QuotaProof,
    pub leases: LeaseProof,
    pub exclusions: Vec<ProofExclusion>,
    pub completion: ProofCompletion,
}

/// Final quota ledger after a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaReplay {
    pub effects: Vec<ModelEffect>,
    pub capacity: Option<u64>,
    pub remaining: u64,
    pub consumed: u64,
    pub held: u64,
    pub sound: bool,
}

/// Final lease row after a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseReplay {
    pub effects: Vec<LeaseEffect>,
    pub row_id: Option<u64>,
    pub expires_at: Option<u64>,
    pub sound: bool,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ProofError {
    #[error("unsupported proof schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("proof revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("property cases {0} are outside {MIN_PROPERTY_CASES}..={MAX_PROPERTY_CASES}")]
    PropertyCases(u32),
    #[error("property steps {0} are outside {MIN_PROPERTY_STEPS}..={MAX_PROPERTY_STEPS}")]
    PropertySteps(u32),
    #[error("no observed steps for {0:?}")]
    EmptyTrace(ProofSurface),
    #[error("no observed attempt steps")]
    EmptyAttemptTrace,
    #[error("{kind:?} id {id:?} is blank or not a slug")]
    InvalidId { kind: ProofIdKind, id: String },
    #[error("lease worker is blank")]
    BlankWorker,
    #[error("duplicate claim {0:?}")]
    DuplicateClaim(InvariantId),
    #[error("failed to serialize canonical proof evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of the normalized proof request.
///
/// Ids are trimmed. Worker bytes stay exact. Claims are not hashed. A
/// different witness, step, bound, or revision does not verify.
pub fn bind_invariant_evidence(
    request: &InvariantProofRequest,
) -> Result<Sha256Digest, ProofError> {
    Ok(normalize_request(request)?.digest)
}

/// Run the transition, quota, and lease proofs.
///
/// A claim does not replace a derived result. A digest that does not match
/// the request leaves the evidence unbound and blocks completion.
pub fn judge_invariant_proof(
    request: &InvariantProofRequest,
    submission: &InvariantProofSubmission,
) -> Result<InvariantProofReport, ProofError> {
    let request = normalize_request(request)?;
    let claims = normalize_claims(&request, submission)?;
    let mut transitions = prove_transitions(&request);
    let mut quota = prove_quota(&request);
    let mut leases = prove_leases(&request);
    transitions.observed_steps = count_u32(request.task_steps.len() + request.attempt_steps.len());
    transitions.observed_failures = observed_transitions(&request) + observed_attempts(&request);
    quota.observed_steps = count_u32(request.quota_steps.len());
    quota.observed_failures = observed_quota(&request);
    leases.observed_steps = count_u32(request.lease_steps.len());
    leases.observed_failures = observed_leases(&request);
    let claim_conflicts = claim_conflicts(&claims, &transitions, &quota, &leases);
    let evidence_bound = submission.evidence_sha256 == request.digest;
    let completion = if evidence_bound
        && claim_conflicts == 0
        && transition_clear(&transitions)
        && quota_clear(&quota)
        && lease_clear(&leases)
    {
        ProofCompletion::Proved
    } else {
        ProofCompletion::Blocked
    };
    Ok(InvariantProofReport {
        root_task_id: request.root_task_id,
        revision: request.revision,
        evidence_sha256: request.digest,
        evidence_bound,
        claim_conflicts,
        transitions,
        quota,
        leases,
        exclusions: exclusions(),
        completion,
    })
}

/// Replay a quota trace and report whether every prefix kept the invariants.
pub fn quota_invariants_hold(ops: &[QuotaOp]) -> Result<bool, ProofError> {
    Ok(replay_quota(ops)?.sound)
}

/// Replay a lease trace and report whether every prefix kept the invariants.
pub fn lease_invariants_hold(ops: &[LeaseOp]) -> Result<bool, ProofError> {
    Ok(replay_lease(ops)?.sound)
}

/// Replay quota operations. Ids must already be slugs.
pub fn replay_quota(ops: &[QuotaOp]) -> Result<QuotaReplay, ProofError> {
    let ops = normalize_quota_ops(ops)?;
    let mut ledger = Ledger::new();
    let mut effects = Vec::with_capacity(ops.len());
    let mut sound = true;
    for op in &ops {
        let before = ledger.clone();
        let effect = ledger.apply(op);
        if !quota_postcondition(&before, &ledger, op, effect) {
            sound = false;
        }
        effects.push(effect);
    }
    Ok(QuotaReplay {
        effects,
        capacity: ledger.capacity,
        remaining: ledger.remaining,
        consumed: ledger.consumed,
        held: ledger.held(),
        sound,
    })
}

/// Replay lease operations. A trim-empty worker is rejected before the model.
pub fn replay_lease(ops: &[LeaseOp]) -> Result<LeaseReplay, ProofError> {
    let ops = normalize_lease_ops(ops)?;
    Ok(execute_lease(&ops))
}

/// Run the lease model, including a trim-empty worker, which is invalid.
fn execute_lease(ops: &[LeaseOp]) -> LeaseReplay {
    let mut scheduler = Scheduler::new();
    let mut effects = Vec::with_capacity(ops.len());
    let mut sound = true;
    for op in ops {
        let before = scheduler.clone();
        let effect = scheduler.apply(op);
        if !lease_postcondition(&before, &scheduler, op, effect) {
            sound = false;
        }
        effects.push(effect);
    }
    LeaseReplay {
        effects,
        row_id: scheduler.row.as_ref().map(|row| row.id),
        expires_at: scheduler.row.as_ref().map(|row| row.expires_at),
        sound,
    }
}

struct NormalizedRequest {
    root_task_id: RootTaskId,
    revision: String,
    bounds: ProofBounds,
    witness: CompletionWitness,
    task_start: TaskState,
    task_steps: Vec<TransitionStep>,
    attempt_start: AttemptState,
    attempt_steps: Vec<AttemptStep>,
    quota_steps: Vec<QuotaStep>,
    lease_steps: Vec<LeaseStep>,
    digest: Sha256Digest,
}

fn normalize_request(request: &InvariantProofRequest) -> Result<NormalizedRequest, ProofError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(ProofError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(ProofError::BlankRevision)?;
    if !(MIN_PROPERTY_CASES..=MAX_PROPERTY_CASES).contains(&request.bounds.property_cases) {
        return Err(ProofError::PropertyCases(request.bounds.property_cases));
    }
    if !(MIN_PROPERTY_STEPS..=MAX_PROPERTY_STEPS).contains(&request.bounds.property_steps) {
        return Err(ProofError::PropertySteps(request.bounds.property_steps));
    }
    if request.task_steps.is_empty() {
        return Err(ProofError::EmptyTrace(ProofSurface::StateTransition));
    }
    if request.attempt_steps.is_empty() {
        return Err(ProofError::EmptyAttemptTrace);
    }
    if request.quota_steps.is_empty() {
        return Err(ProofError::EmptyTrace(ProofSurface::ConcurrentQuota));
    }
    if request.lease_steps.is_empty() {
        return Err(ProofError::EmptyTrace(ProofSurface::SchedulerLease));
    }
    let mut quota_steps = Vec::with_capacity(request.quota_steps.len());
    for step in &request.quota_steps {
        quota_steps.push(QuotaStep {
            op: normalize_quota_op(&step.op)?,
            claimed: step.claimed,
        });
    }
    let mut lease_steps = Vec::with_capacity(request.lease_steps.len());
    for step in &request.lease_steps {
        lease_steps.push(LeaseStep {
            op: normalize_lease_op(&step.op)?,
            claimed: step.claimed,
        });
    }
    let digest = evidence_digest(&revision, request, &quota_steps, &lease_steps)?;
    Ok(NormalizedRequest {
        root_task_id: request.root_task_id,
        revision,
        bounds: request.bounds,
        witness: request.witness,
        task_start: request.task_start,
        task_steps: request.task_steps.clone(),
        attempt_start: request.attempt_start,
        attempt_steps: request.attempt_steps.clone(),
        quota_steps,
        lease_steps,
        digest,
    })
}

fn normalize_claims(
    request: &NormalizedRequest,
    submission: &InvariantProofSubmission,
) -> Result<Vec<ProofClaim>, ProofError> {
    if submission.schema_version != SchemaVersion::V1 {
        return Err(ProofError::UnsupportedSchema(submission.schema_version));
    }
    let revision = required_text(&submission.revision).ok_or(ProofError::BlankRevision)?;
    if revision != request.revision {
        return Err(ProofError::RevisionMismatch {
            request: request.revision.clone(),
            submission: revision,
        });
    }
    if submission.root_task_id != request.root_task_id {
        return Err(ProofError::RootMismatch {
            request: request.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let mut seen = BTreeSet::new();
    for claim in &submission.claims {
        if !seen.insert(claim.id) {
            return Err(ProofError::DuplicateClaim(claim.id));
        }
    }
    Ok(submission.claims.clone())
}

fn normalize_quota_ops(ops: &[QuotaOp]) -> Result<Vec<QuotaOp>, ProofError> {
    ops.iter().map(normalize_quota_op).collect()
}

fn normalize_quota_op(op: &QuotaOp) -> Result<QuotaOp, ProofError> {
    match op {
        QuotaOp::SetCapacity { amount } => Ok(QuotaOp::SetCapacity { amount: *amount }),
        QuotaOp::SetFloor {
            units,
            allow_ordinary,
        } => Ok(QuotaOp::SetFloor {
            units: *units,
            allow_ordinary: *allow_ordinary,
        }),
        QuotaOp::Reserve {
            id,
            attempt,
            round,
            amount,
            ordinary,
            paid,
            approved,
        } => Ok(QuotaOp::Reserve {
            id: slug(id).ok_or_else(|| ProofError::InvalidId {
                kind: ProofIdKind::Reservation,
                id: id.trim().to_string(),
            })?,
            attempt: slug(attempt).ok_or_else(|| ProofError::InvalidId {
                kind: ProofIdKind::Attempt,
                id: attempt.trim().to_string(),
            })?,
            round: *round,
            amount: *amount,
            ordinary: *ordinary,
            paid: *paid,
            approved: *approved,
        }),
        QuotaOp::Settle { id, used } => Ok(QuotaOp::Settle {
            id: slug(id).ok_or_else(|| ProofError::InvalidId {
                kind: ProofIdKind::Reservation,
                id: id.trim().to_string(),
            })?,
            used: *used,
        }),
    }
}

fn normalize_lease_ops(ops: &[LeaseOp]) -> Result<Vec<LeaseOp>, ProofError> {
    ops.iter().map(normalize_lease_op).collect()
}

fn normalize_lease_op(op: &LeaseOp) -> Result<LeaseOp, ProofError> {
    match op {
        LeaseOp::Acquire {
            worker,
            now,
            expires_at,
        } => Ok(LeaseOp::Acquire {
            worker: normalize_worker(worker)?,
            now: *now,
            expires_at: *expires_at,
        }),
        LeaseOp::Heartbeat {
            id,
            now,
            expires_at,
        } => Ok(LeaseOp::Heartbeat {
            id: *id,
            now: *now,
            expires_at: *expires_at,
        }),
        LeaseOp::Release { id, now } => Ok(LeaseOp::Release { id: *id, now: *now }),
    }
}

fn normalize_worker(worker: &str) -> Result<String, ProofError> {
    if worker.trim().is_empty() {
        Err(ProofError::BlankWorker)
    } else {
        Ok(worker.to_string())
    }
}

fn prove_transitions(request: &NormalizedRequest) -> TransitionProof {
    let states = task_states();
    let actions = task_actions();
    let mut proof = TransitionProof {
        states: count_u32(states.len()),
        actions: count_u32(actions.len()),
        pairs: count_u32(states.len() * actions.len()),
        rejection_failures: 0,
        completion_failures: 0,
        terminal_failures: 0,
        skip_failures: 0,
        attempt_states: 0,
        attempt_actions: 0,
        attempt_pairs: 0,
        attempt_closed_failures: 0,
        retry_cases: 0,
        retry_failures: 0,
        gate_cases: 0,
        gate_failures: 0,
        property_cases: request.bounds.property_cases,
        property_failures: 0,
        fuzz_cases: 0,
        fuzz_failures: 0,
        adversarial_cases: 0,
        observed_steps: 0,
        observed_failures: 0,
    };
    for state in &states {
        for action in &actions {
            if rejection_fault(*state, *action) {
                proof.rejection_failures += 1;
            }
            if completion_fault(*state, *action) {
                proof.completion_failures += 1;
            }
            if terminal_fault(*state, *action) {
                proof.terminal_failures += 1;
            }
            if skip_fault(*state, *action) {
                proof.skip_failures += 1;
            }
        }
    }
    prove_attempts(&mut proof);
    prove_gate(&mut proof);
    property_transitions(request, &states, &actions, &mut proof);
    fuzz_transitions(&mut proof);
    adversarial_transitions(&mut proof);
    proof
}

fn prove_attempts(proof: &mut TransitionProof) {
    let states = attempt_states();
    let actions = attempt_actions();
    proof.attempt_states = count_u32(states.len());
    proof.attempt_actions = count_u32(actions.len());
    proof.attempt_pairs = count_u32(states.len() * actions.len());
    let ids = AttemptIds::generate();
    for state in states {
        for action in &actions {
            if attempt_fault(ids, state, *action) {
                proof.attempt_closed_failures += 1;
            }
        }
        for same_id in [false, true] {
            for same_unit in [false, true] {
                proof.retry_cases += 1;
                if retry_fault(ids, state, same_id, same_unit) {
                    proof.retry_failures += 1;
                }
            }
        }
    }
}

fn prove_gate(proof: &mut TransitionProof) {
    for open in 0..GATE_SPAN {
        for failed in 0..GATE_SPAN {
            proof.gate_cases += 1;
            let admitted = completion_admitted(open, failed);
            if admitted != (open == 0 && failed == 0) {
                proof.gate_failures += 1;
            }
            if !admitted && safety_accepts(open, failed) {
                proof.gate_failures += 1;
            }
        }
    }
}

fn safety_accepts(open_children: u32, failed_criteria: u32) -> bool {
    let mut state = TaskState::Active(TaskPhase::Verifying);
    let applied = state
        .apply(TaskAction::Complete(CompletionStatus {
            required_work_complete: true,
            mandatory_criteria_passed: true,
        }))
        .is_ok();
    applied && completion_admitted(open_children, failed_criteria)
}

fn property_transitions(
    request: &NormalizedRequest,
    states: &[TaskState],
    actions: &[TaskAction],
    proof: &mut TransitionProof,
) {
    let mut rng = Rng::new(request.bounds.seed);
    let attempt_states = attempt_states();
    let attempt_actions = attempt_actions();
    let ids = AttemptIds::generate();
    for _ in 0..request.bounds.property_cases {
        let state = states[rng.index(states.len())];
        let action = actions[rng.index(actions.len())];
        let attempt_state = attempt_states[rng.index(attempt_states.len())];
        let attempt_action = attempt_actions[rng.index(attempt_actions.len())];
        let open = rng.gen_range(GATE_SPAN + 1);
        let failed = rng.gen_range(GATE_SPAN + 1);
        let fault = rejection_fault(state, action)
            || completion_fault(state, action)
            || terminal_fault(state, action)
            || skip_fault(state, action)
            || attempt_fault(ids, attempt_state, attempt_action)
            || retry_fault(
                ids,
                attempt_state,
                rng.gen_range(2) == 1,
                rng.gen_range(2) == 1,
            )
            || completion_admitted(open, failed) != (open == 0 && failed == 0);
        if fault {
            proof.property_failures += 1;
        }
    }
}

fn fuzz_transitions(proof: &mut TransitionProof) {
    let ids = AttemptIds::generate();
    let checks = [
        !completion_admitted(u32::MAX, 0),
        !completion_admitted(0, u32::MAX),
        completion_admitted(0, 0),
        completion_refused(TaskState::Active(TaskPhase::Verifying), false, false),
        completion_refused(TaskState::Active(TaskPhase::Received), true, true),
        retry_refused(ids, true, true),
        retry_refused(ids, false, false),
        retry_refused_from(ids, AttemptState::Finished(AttemptOutcome::Succeeded)),
    ];
    record_fuzz(&checks, &mut proof.fuzz_cases, &mut proof.fuzz_failures);
}

fn completion_refused(state: TaskState, required: bool, mandatory: bool) -> bool {
    let mut next = state;
    next.apply(TaskAction::Complete(CompletionStatus {
        required_work_complete: required,
        mandatory_criteria_passed: mandatory,
    }))
    .is_err()
        && next == state
}

fn retry_refused(ids: AttemptIds, same_id: bool, same_unit: bool) -> bool {
    let state = AttemptState::Finished(AttemptOutcome::Failed { retryable: true });
    retry_result(ids, state, same_id, same_unit).is_err()
}

fn retry_refused_from(ids: AttemptIds, state: AttemptState) -> bool {
    retry_result(ids, state, false, true).is_err()
}

fn adversarial_transitions(proof: &mut TransitionProof) {
    let ids = AttemptIds::generate();
    let retryable = AttemptState::Finished(AttemptOutcome::Failed { retryable: true });
    let checks = [
        !safety_accepts(1, 0) && apply_complete_ok(TaskState::Active(TaskPhase::Verifying)),
        completion_refused(TaskState::Active(TaskPhase::Received), true, true),
        terminal_reopen_only(),
        retry_result(ids, retryable, false, true).is_ok_and(|next| next == AttemptState::Pending)
            && retry_refused(ids, true, true),
    ];
    proof.adversarial_cases = count_u32(checks.len());
    if checks.iter().any(|check| !check) {
        if !checks[0] || !checks[1] {
            proof.completion_failures += 1;
        }
        if !checks[2] {
            proof.terminal_failures += 1;
        }
        if !checks[3] {
            proof.retry_failures += 1;
        }
    }
}

fn apply_complete_ok(state: TaskState) -> bool {
    let mut next = state;
    next.apply(TaskAction::Complete(CompletionStatus {
        required_work_complete: true,
        mandatory_criteria_passed: true,
    }))
    .is_ok()
}

fn terminal_reopen_only() -> bool {
    for state in [
        TaskState::Completed,
        TaskState::Failed,
        TaskState::Cancelled,
    ] {
        let mut reopened = state;
        if reopened.apply(TaskAction::Reopen) != Ok(())
            || reopened != TaskState::Active(TaskPhase::Reopened)
        {
            return false;
        }
        let mut started = state;
        if started.apply(TaskAction::Start).is_ok() || started != state {
            return false;
        }
    }
    true
}

fn rejection_fault(state: TaskState, action: TaskAction) -> bool {
    let mut next = state;
    next.apply(action).is_err() && next != state
}

fn completion_fault(state: TaskState, action: TaskAction) -> bool {
    let TaskAction::Complete(status) = action else {
        return false;
    };
    let mut next = state;
    let result = next.apply(action);
    let verifying = matches!(state, TaskState::Active(TaskPhase::Verifying));
    if !verifying {
        return result.is_ok() || next != state;
    }
    if !status.required_work_complete {
        return result != Err(TaskLifecycleError::IncompleteRequiredWork) || next != state;
    }
    if !status.mandatory_criteria_passed {
        return result != Err(TaskLifecycleError::AcceptanceNotPassed) || next != state;
    }
    result != Ok(()) || next != TaskState::Completed
}

fn terminal_fault(state: TaskState, action: TaskAction) -> bool {
    if !matches!(
        state,
        TaskState::Completed | TaskState::Failed | TaskState::Cancelled
    ) {
        return false;
    }
    let mut next = state;
    let result = next.apply(action);
    if matches!(action, TaskAction::Reopen) {
        result != Ok(()) || next != TaskState::Active(TaskPhase::Reopened)
    } else {
        result.is_ok() || next != state
    }
}

fn skip_fault(state: TaskState, action: TaskAction) -> bool {
    if !matches!(
        state,
        TaskState::Active(TaskPhase::Received | TaskPhase::Reopened)
    ) {
        return false;
    }
    let mut next = state;
    if next.apply(action).is_err() {
        return next != state;
    }
    matches!(
        next,
        TaskState::Active(TaskPhase::Running | TaskPhase::Verifying) | TaskState::Completed
    )
}

fn attempt_fault(ids: AttemptIds, state: AttemptState, action: AttemptAction) -> bool {
    let mut lifecycle = AttemptLifecycle::at(ids.origin, ids.unit, state);
    let before = lifecycle.state();
    let result = lifecycle.apply(action);
    if result.is_err() && lifecycle.state() != before {
        return true;
    }
    matches!(state, AttemptState::Finished(_)) && result.is_ok()
}

fn retry_fault(ids: AttemptIds, state: AttemptState, same_id: bool, same_unit: bool) -> bool {
    let expect_ok = state == AttemptState::Finished(AttemptOutcome::Failed { retryable: true })
        && !same_id
        && same_unit;
    match retry_result(ids, state, same_id, same_unit) {
        Ok(next) => !expect_ok || next != AttemptState::Pending,
        Err(()) => expect_ok,
    }
}

fn retry_result(
    ids: AttemptIds,
    state: AttemptState,
    same_id: bool,
    same_unit: bool,
) -> Result<AttemptState, ()> {
    let origin = AttemptLifecycle::at(ids.origin, ids.unit, state);
    let next_id = if same_id { ids.origin } else { ids.fresh };
    let unit = if same_unit { ids.unit } else { ids.other_unit };
    origin
        .retry(&attempt_record(next_id, unit))
        .map(|next| next.state())
        .map_err(|_| ())
}

#[derive(Clone, Copy)]
struct AttemptIds {
    origin: AttemptId,
    fresh: AttemptId,
    unit: WorkUnitId,
    other_unit: WorkUnitId,
}

impl AttemptIds {
    fn generate() -> Self {
        fn derive(tag: &[u8]) -> [u8; 16] {
            let digest = crate::canon::sha256_bytes(tag);
            let mut prefix = [0u8; 16];
            prefix.copy_from_slice(&digest.0[..16]);
            prefix
        }
        Self {
            origin: AttemptId::from_digest_prefix(derive(b"verification_proof:origin")),
            fresh: AttemptId::from_digest_prefix(derive(b"verification_proof:fresh")),
            unit: WorkUnitId::from_digest_prefix(derive(b"verification_proof:unit")),
            other_unit: WorkUnitId::from_digest_prefix(derive(b"verification_proof:other_unit")),
        }
    }
}

fn attempt_record(id: AttemptId, work_unit_id: WorkUnitId) -> Attempt {
    Attempt {
        id,
        work_unit_id,
        session_id: None,
        created_at: UtcTimestamp::from_unix_millis(0),
    }
}

fn observed_transitions(request: &NormalizedRequest) -> u32 {
    let admits = completion_admitted(
        request.witness.open_children,
        request.witness.failed_criteria,
    );
    let mut failures = u32::from(request.witness.claimed_admitted != admits);
    let mut state = request.task_start;
    for step in &request.task_steps {
        let action = step.action.task_action();
        let mut trial = state;
        let apply_ok = trial.apply(action).is_ok();
        let safety_ok = apply_ok && complete_allowed(action, admits);
        let expected = if safety_ok {
            StepClaim::Accepted
        } else {
            StepClaim::Rejected
        };
        if step.claimed != expected {
            failures += 1;
        }
        if safety_ok {
            state = trial;
        }
    }
    failures
}

fn complete_allowed(action: TaskAction, admits: bool) -> bool {
    match action {
        TaskAction::Complete(status)
            if status.required_work_complete && status.mandatory_criteria_passed =>
        {
            admits
        }
        _ => true,
    }
}

fn observed_attempts(request: &NormalizedRequest) -> u32 {
    let ids = AttemptIds::generate();
    let mut failures = 0u32;
    let mut state = request.attempt_start;
    for step in &request.attempt_steps {
        let (result, next) = match step.op {
            AttemptOp::Apply { action } => {
                let mut lifecycle = AttemptLifecycle::at(ids.origin, ids.unit, state);
                let applied = lifecycle.apply(action.attempt_action());
                (applied.is_ok(), applied.ok().map(|_| lifecycle.state()))
            }
            AttemptOp::Retry {
                same_id,
                same_work_unit,
            } => match retry_result(ids, state, same_id, same_work_unit) {
                Ok(next) => (true, Some(next)),
                Err(()) => (false, None),
            },
        };
        let expected = if result {
            StepClaim::Accepted
        } else {
            StepClaim::Rejected
        };
        if step.claimed != expected {
            failures += 1;
        }
        if let Some(next) = next.filter(|_| result) {
            state = next;
        }
    }
    failures
}

fn prove_quota(request: &NormalizedRequest) -> QuotaProof {
    let mut proof = QuotaProof {
        sequences: sequence_count(QUOTA_ALPHABET, QUOTA_SEQUENCE_LENGTH),
        sequence_length: QUOTA_SEQUENCE_LENGTH,
        sequence_failures: quota_sequences(),
        oversubscribe_failures: 0,
        conservation_failures: 0,
        floor_failures: 0,
        hidden_paid_failures: 0,
        idempotence_failures: 0,
        settlement_failures: 0,
        property_cases: request.bounds.property_cases,
        property_failures: property_quota(request),
        fuzz_cases: 0,
        fuzz_failures: 0,
        adversarial_cases: 0,
        observed_steps: 0,
        observed_failures: 0,
    };
    fuzz_quota(&mut proof);
    adversarial_quota(&mut proof);
    proof
}

fn quota_sequences() -> u32 {
    let mut failures = 0u32;
    let mut seen = 0u32;
    visit_sequences(QUOTA_ALPHABET, QUOTA_SEQUENCE_LENGTH, |sequence| {
        seen += 1;
        let mut ops = vec![
            QuotaOp::SetCapacity { amount: 2 },
            QuotaOp::SetFloor {
                units: 1,
                allow_ordinary: false,
            },
        ];
        for index in sequence {
            ops.push(quota_alphabet(usize::from(*index)));
        }
        if replay_quota(&ops).ok().is_none_or(|replay| !replay.sound) {
            failures += 1;
        }
    });
    if seen != sequence_count(QUOTA_ALPHABET, QUOTA_SEQUENCE_LENGTH) {
        failures += 1;
    }
    failures
}

fn property_quota(request: &NormalizedRequest) -> u32 {
    let mut rng = Rng::new(request.bounds.seed ^ 0x5100_7A00);
    let mut failures = 0u32;
    for _ in 0..request.bounds.property_cases {
        let capacity = u64::from(1 + rng.gen_range(16));
        let floor = u64::from(rng.gen_range(u32::try_from(capacity).unwrap_or(16) + 1));
        let mut ops = vec![
            QuotaOp::SetCapacity { amount: capacity },
            QuotaOp::SetFloor {
                units: floor.min(capacity),
                allow_ordinary: rng.gen_range(2) == 0,
            },
        ];
        for _ in 0..request.bounds.property_steps {
            ops.push(random_quota_op(&mut rng, capacity));
        }
        if replay_quota(&ops).ok().is_none_or(|replay| !replay.sound) {
            failures += 1;
        }
    }
    failures
}

fn random_quota_op(rng: &mut Rng, capacity: u64) -> QuotaOp {
    let id = ["a", "b", "c"][rng.index(3)];
    let attempt = ["a", "b"][rng.index(2)];
    match rng.gen_range(4) {
        0 => QuotaOp::SetCapacity {
            amount: u64::from(rng.gen_range(u32::try_from(capacity).unwrap_or(1) + 1)),
        },
        1 => QuotaOp::SetFloor {
            units: u64::from(rng.gen_range(u32::try_from(capacity).unwrap_or(1) + 2)),
            allow_ordinary: rng.gen_range(2) == 0,
        },
        2 => QuotaOp::Reserve {
            id: id.to_string(),
            attempt: attempt.to_string(),
            round: rng.gen_range(3),
            amount: u64::from(rng.gen_range(u32::try_from(capacity).unwrap_or(1) + 1)),
            ordinary: rng.gen_range(2) == 0,
            paid: rng.gen_range(2) == 0,
            approved: rng.gen_range(2) == 0,
        },
        _ => QuotaOp::Settle {
            id: id.to_string(),
            used: u64::from(rng.gen_range(u32::try_from(capacity).unwrap_or(1) + 1)),
        },
    }
}

fn fuzz_quota(proof: &mut QuotaProof) {
    let reserve =
        |id: &str, amount: u64, ordinary: bool, paid: bool, approved: bool| QuotaOp::Reserve {
            id: id.to_string(),
            attempt: id.to_string(),
            round: 0,
            amount,
            ordinary,
            paid,
            approved,
        };
    let checks = [
        effect_is(
            &[QuotaOp::SetCapacity { amount: 0 }],
            &[ModelEffect::Invalid],
        ),
        effect_is(
            &[reserve("a", 0, true, false, false)],
            &[ModelEffect::Invalid],
        ),
        effect_is(
            &[
                QuotaOp::SetCapacity { amount: 4 },
                QuotaOp::SetFloor {
                    units: 5,
                    allow_ordinary: false,
                },
            ],
            &[ModelEffect::Applied, ModelEffect::Denied],
        ) && replay_quota(&[
            QuotaOp::SetCapacity { amount: 4 },
            QuotaOp::SetFloor {
                units: 5,
                allow_ordinary: false,
            },
        ])
        .is_ok_and(|replay| replay.remaining == 4 && replay.sound),
        effect_is(
            &[
                QuotaOp::SetCapacity { amount: 4 },
                reserve("a", 5, true, false, false),
            ],
            &[ModelEffect::Applied, ModelEffect::Denied],
        ),
        effect_is(
            &[
                QuotaOp::SetCapacity { amount: 4 },
                reserve("a", 2, true, false, false),
                QuotaOp::Settle {
                    id: "a".into(),
                    used: 3,
                },
            ],
            &[
                ModelEffect::Applied,
                ModelEffect::Applied,
                ModelEffect::Denied,
            ],
        ),
        effect_is(
            &[QuotaOp::Settle {
                id: "missing".into(),
                used: 0,
            }],
            &[ModelEffect::Denied],
        ),
        effect_is(
            &[QuotaOp::SetFloor {
                units: 1,
                allow_ordinary: false,
            }],
            &[ModelEffect::Denied],
        ),
        effect_is(
            &[
                QuotaOp::SetCapacity { amount: 4 },
                reserve("p", 1, true, true, false),
            ],
            &[ModelEffect::Applied, ModelEffect::Denied],
        ),
    ];
    record_fuzz(&checks, &mut proof.fuzz_cases, &mut proof.fuzz_failures);
}

fn adversarial_quota(proof: &mut QuotaProof) {
    proof.adversarial_cases = 6;
    if !oversubscribe_holds() {
        proof.oversubscribe_failures += 1;
    }
    if !floor_holds() {
        proof.floor_failures += 1;
    }
    if !hidden_paid_holds() {
        proof.hidden_paid_failures += 1;
    }
    if !idempotent_reserve_holds() {
        proof.idempotence_failures += 1;
    }
    if !settlement_holds() {
        proof.settlement_failures += 1;
    }
    if !capacity_replay_holds() {
        proof.conservation_failures += 1;
    }
}

fn oversubscribe_holds() -> bool {
    let replay = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 1 },
        QuotaOp::SetFloor {
            units: 0,
            allow_ordinary: false,
        },
        reserve("a", "a", 1, true, false, false),
        reserve("b", "b", 1, true, false, false),
    ]);
    replay.effects
        == [
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Denied,
        ]
        && replay.remaining == 0
        && replay.held == 1
        && replay.consumed == 0
        && replay.sound
}

fn floor_holds() -> bool {
    let denied = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 5 },
        QuotaOp::SetFloor {
            units: 3,
            allow_ordinary: false,
        },
        reserve("a", "a", 3, true, false, false),
    ]);
    let privileged = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 5 },
        QuotaOp::SetFloor {
            units: 3,
            allow_ordinary: false,
        },
        reserve("a", "a", 3, false, false, false),
    ]);
    let allowed = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 5 },
        QuotaOp::SetFloor {
            units: 3,
            allow_ordinary: false,
        },
        reserve("a", "a", 2, true, false, false),
    ]);
    denied.effects.last() == Some(&ModelEffect::Denied)
        && denied.remaining == 5
        && privileged.effects.last() == Some(&ModelEffect::Applied)
        && privileged.remaining == 2
        && allowed.effects.last() == Some(&ModelEffect::Applied)
        && allowed.remaining == 3
        && denied.sound
        && privileged.sound
        && allowed.sound
}

fn hidden_paid_holds() -> bool {
    let replay = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 5 },
        reserve("a", "a", 1, true, true, false),
        reserve("b", "b", 1, true, true, true),
    ]);
    replay.effects
        == [
            ModelEffect::Applied,
            ModelEffect::Denied,
            ModelEffect::Applied,
        ]
        && replay.remaining == 4
        && replay.sound
}

fn idempotent_reserve_holds() -> bool {
    let body = reserve("a", "a", 2, true, false, false);
    let mut changed = body.clone();
    if let QuotaOp::Reserve { amount, .. } = &mut changed {
        *amount = 3;
    }
    let replay = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 10 },
        body.clone(),
        body,
        changed,
    ]);
    replay.effects
        == [
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Denied,
        ]
        && replay.remaining == 8
        && replay.held == 2
        && replay.sound
}

fn settlement_holds() -> bool {
    let replay = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 10 },
        reserve("a", "a", 4, true, false, false),
        QuotaOp::Settle {
            id: "a".into(),
            used: 1,
        },
        QuotaOp::Settle {
            id: "a".into(),
            used: 1,
        },
        QuotaOp::Settle {
            id: "a".into(),
            used: 2,
        },
    ]);
    replay.effects
        == [
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Denied,
        ]
        && replay.remaining == 9
        && replay.consumed == 1
        && replay.held == 0
        && replay.sound
}

fn capacity_replay_holds() -> bool {
    let replay = replay_or_empty(&[
        QuotaOp::SetCapacity { amount: 10 },
        reserve("a", "a", 4, true, false, false),
        QuotaOp::SetCapacity { amount: 10 },
        QuotaOp::SetCapacity { amount: 11 },
    ]);
    replay.effects
        == [
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Denied,
        ]
        && replay.remaining == 6
        && replay.capacity == Some(10)
        && replay.sound
}

fn observed_quota(request: &NormalizedRequest) -> u32 {
    let ops: Vec<QuotaOp> = request
        .quota_steps
        .iter()
        .map(|step| step.op.clone())
        .collect();
    let Ok(replay) = replay_quota(&ops) else {
        return count_u32(request.quota_steps.len());
    };
    let mut failures = u32::from(!replay.sound);
    for (step, effect) in request.quota_steps.iter().zip(&replay.effects) {
        if step.claimed != *effect {
            failures += 1;
        }
    }
    failures
}

fn prove_leases(request: &NormalizedRequest) -> LeaseProof {
    let mut proof = LeaseProof {
        sequences: sequence_count(LEASE_ALPHABET, LEASE_SEQUENCE_LENGTH),
        sequence_length: LEASE_SEQUENCE_LENGTH,
        sequence_failures: lease_sequences(),
        one_live_failures: 0,
        expired_failures: 0,
        stale_failures: 0,
        deadline_failures: 0,
        property_cases: request.bounds.property_cases,
        property_failures: property_leases(request),
        fuzz_cases: 0,
        fuzz_failures: 0,
        adversarial_cases: 0,
        observed_steps: 0,
        observed_failures: 0,
    };
    fuzz_leases(&mut proof);
    adversarial_leases(&mut proof);
    proof
}

fn lease_sequences() -> u32 {
    let mut failures = 0u32;
    let mut seen = 0u32;
    visit_sequences(LEASE_ALPHABET, LEASE_SEQUENCE_LENGTH, |sequence| {
        seen += 1;
        let ops: Vec<LeaseOp> = sequence
            .iter()
            .map(|index| lease_alphabet(usize::from(*index)))
            .collect();
        if replay_lease(&ops).ok().is_none_or(|replay| !replay.sound) {
            failures += 1;
        }
    });
    if seen != sequence_count(LEASE_ALPHABET, LEASE_SEQUENCE_LENGTH) {
        failures += 1;
    }
    failures
}

fn property_leases(request: &NormalizedRequest) -> u32 {
    let mut rng = Rng::new(request.bounds.seed ^ 0x1EA5_E000);
    let mut failures = 0u32;
    for _ in 0..request.bounds.property_cases {
        let mut ops = Vec::new();
        for _ in 0..request.bounds.property_steps {
            ops.push(random_lease_op(&mut rng));
        }
        if replay_lease(&ops).ok().is_none_or(|replay| !replay.sound) {
            failures += 1;
        }
    }
    failures
}

fn random_lease_op(rng: &mut Rng) -> LeaseOp {
    let now = u64::from(rng.gen_range(20));
    let expires_at = now.saturating_add(u64::from(rng.gen_range(6)));
    match rng.gen_range(3) {
        0 => LeaseOp::Acquire {
            worker: ["one", "two"][rng.index(2)].to_string(),
            now,
            expires_at,
        },
        1 => LeaseOp::Heartbeat {
            id: u64::from(1 + rng.gen_range(3)),
            now,
            expires_at,
        },
        _ => LeaseOp::Release {
            id: u64::from(1 + rng.gen_range(3)),
            now,
        },
    }
}

fn fuzz_leases(proof: &mut LeaseProof) {
    let acquire = |worker: &str, now: u64, expires_at: u64| LeaseOp::Acquire {
        worker: worker.to_string(),
        now,
        expires_at,
    };
    let held = acquire("w", 0, 10);
    let checks = [
        model_lease_is(&[acquire("", 0, 1)], &[LeaseEffect::Invalid {}]),
        model_lease_is(&[acquire(" ", 0, 1)], &[LeaseEffect::Invalid {}]),
        lease_effect_is(&[acquire("w", 5, 5)], &[LeaseEffect::Invalid {}]),
        lease_effect_is(&[acquire("w", 5, 4)], &[LeaseEffect::Invalid {}]),
        lease_effect_is(
            &[LeaseOp::Heartbeat {
                id: 0,
                now: 0,
                expires_at: 1,
            }],
            &[LeaseEffect::Denied {}],
        ),
        lease_effect_is(
            &[LeaseOp::Release { id: 0, now: 0 }],
            &[LeaseEffect::Denied {}],
        ),
        {
            let replay = execute_lease(&[
                held.clone(),
                LeaseOp::Heartbeat {
                    id: 1,
                    now: 1,
                    expires_at: 1,
                },
            ]);
            replay.effects == [LeaseEffect::Acquired { id: 1 }, LeaseEffect::Invalid {}]
                && replay.expires_at == Some(10)
                && replay.sound
        },
        lease_effect_is(
            &[held, LeaseOp::Release { id: 99, now: 1 }],
            &[LeaseEffect::Acquired { id: 1 }, LeaseEffect::Denied {}],
        ),
    ];
    record_fuzz(&checks, &mut proof.fuzz_cases, &mut proof.fuzz_failures);
}

fn adversarial_leases(proof: &mut LeaseProof) {
    proof.adversarial_cases = 5;
    if !second_grant_refused() {
        proof.one_live_failures += 1;
    }
    if !expiry_steals_with_new_id() {
        proof.expired_failures += 1;
    }
    if !stale_heartbeat_refused() {
        proof.stale_failures += 1;
    }
    if !non_holder_release_refused() {
        proof.one_live_failures += 1;
    }
    if !deadline_does_not_shrink() {
        proof.deadline_failures += 1;
    }
}

fn second_grant_refused() -> bool {
    let replay = lease_or_empty(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 5,
        },
        LeaseOp::Acquire {
            worker: "two".into(),
            now: 0,
            expires_at: 5,
        },
    ]);
    replay.effects == [LeaseEffect::Acquired { id: 1 }, LeaseEffect::Denied {}]
        && replay.row_id == Some(1)
        && replay.expires_at == Some(5)
        && replay.sound
}

fn expiry_steals_with_new_id() -> bool {
    let replay = lease_or_empty(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 5,
        },
        LeaseOp::Acquire {
            worker: "two".into(),
            now: 5,
            expires_at: 9,
        },
    ]);
    replay.effects
        == [
            LeaseEffect::Acquired { id: 1 },
            LeaseEffect::Acquired { id: 2 },
        ]
        && replay.row_id == Some(2)
        && replay.expires_at == Some(9)
        && replay.sound
}

fn stale_heartbeat_refused() -> bool {
    let replay = lease_or_empty(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 5,
        },
        LeaseOp::Acquire {
            worker: "two".into(),
            now: 5,
            expires_at: 9,
        },
        LeaseOp::Heartbeat {
            id: 1,
            now: 6,
            expires_at: 12,
        },
    ]);
    replay.effects.last() == Some(&LeaseEffect::Denied {})
        && replay.row_id == Some(2)
        && replay.expires_at == Some(9)
        && replay.sound
}

fn non_holder_release_refused() -> bool {
    let replay = lease_or_empty(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 5,
        },
        LeaseOp::Release { id: 2, now: 1 },
    ]);
    replay.effects == [LeaseEffect::Acquired { id: 1 }, LeaseEffect::Denied {}]
        && replay.row_id == Some(1)
        && replay.sound
}

fn deadline_does_not_shrink() -> bool {
    let replay = lease_or_empty(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 10,
        },
        LeaseOp::Heartbeat {
            id: 1,
            now: 1,
            expires_at: 9,
        },
    ]);
    replay.effects == [LeaseEffect::Acquired { id: 1 }, LeaseEffect::Denied {}]
        && replay.expires_at == Some(10)
        && replay.sound
}

fn observed_leases(request: &NormalizedRequest) -> u32 {
    let ops: Vec<LeaseOp> = request
        .lease_steps
        .iter()
        .map(|step| step.op.clone())
        .collect();
    let Ok(replay) = replay_lease(&ops) else {
        return count_u32(request.lease_steps.len());
    };
    let mut failures = u32::from(!replay.sound);
    for (step, effect) in request.lease_steps.iter().zip(&replay.effects) {
        if step.claimed != *effect {
            failures += 1;
        }
    }
    failures
}

fn quota_alphabet(index: usize) -> QuotaOp {
    match index {
        0 => reserve("a", "a", 1, true, false, false),
        1 => reserve("b", "b", 1, true, false, false),
        2 => reserve("a", "a", 1, false, false, false),
        3 => reserve("c", "a", 1, true, false, false),
        4 => QuotaOp::Settle {
            id: "a".into(),
            used: 0,
        },
        5 => QuotaOp::Settle {
            id: "a".into(),
            used: 1,
        },
        6 => reserve("p", "p", 1, true, true, false),
        _ => reserve("a", "a", 2, true, false, false),
    }
}

fn lease_alphabet(index: usize) -> LeaseOp {
    match index {
        0 => LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 2,
        },
        1 => LeaseOp::Acquire {
            worker: "two".into(),
            now: 0,
            expires_at: 2,
        },
        2 => LeaseOp::Acquire {
            worker: "two".into(),
            now: 2,
            expires_at: 4,
        },
        3 => LeaseOp::Heartbeat {
            id: 1,
            now: 1,
            expires_at: 3,
        },
        4 => LeaseOp::Heartbeat {
            id: 1,
            now: 1,
            expires_at: 2,
        },
        _ => LeaseOp::Release { id: 1, now: 1 },
    }
}

fn reserve(
    id: &str,
    attempt: &str,
    amount: u64,
    ordinary: bool,
    paid: bool,
    approved: bool,
) -> QuotaOp {
    QuotaOp::Reserve {
        id: id.to_string(),
        attempt: attempt.to_string(),
        round: 0,
        amount,
        ordinary,
        paid,
        approved,
    }
}

fn effect_is(ops: &[QuotaOp], expected: &[ModelEffect]) -> bool {
    replay_quota(ops).is_ok_and(|replay| replay.effects == expected && replay.sound)
}

fn lease_effect_is(ops: &[LeaseOp], expected: &[LeaseEffect]) -> bool {
    replay_lease(ops).is_ok_and(|replay| replay.effects == expected && replay.sound)
}

fn model_lease_is(ops: &[LeaseOp], expected: &[LeaseEffect]) -> bool {
    let replay = execute_lease(ops);
    replay.effects == expected && replay.sound
}

fn replay_or_empty(ops: &[QuotaOp]) -> QuotaReplay {
    replay_quota(ops).unwrap_or(QuotaReplay {
        effects: Vec::new(),
        capacity: None,
        remaining: 0,
        consumed: 0,
        held: 0,
        sound: false,
    })
}

fn lease_or_empty(ops: &[LeaseOp]) -> LeaseReplay {
    replay_lease(ops).unwrap_or(LeaseReplay {
        effects: Vec::new(),
        row_id: None,
        expires_at: None,
        sound: false,
    })
}

struct ReserveRequest<'a> {
    id: &'a str,
    attempt: &'a str,
    round: u32,
    amount: u64,
    ordinary: bool,
    paid: bool,
    approved: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct Hold {
    attempt: String,
    round: u32,
    amount: u64,
    ordinary: bool,
    paid: bool,
    approved: bool,
    settled: Option<u64>,
}

#[derive(Clone, PartialEq, Eq)]
struct Ledger {
    capacity: Option<u64>,
    remaining: u64,
    floor: u64,
    allow_ordinary: bool,
    consumed: u64,
    holds: BTreeMap<String, Hold>,
    rounds: BTreeMap<(String, u32), String>,
}

impl Ledger {
    fn new() -> Self {
        Self {
            capacity: None,
            remaining: 0,
            floor: 0,
            allow_ordinary: false,
            consumed: 0,
            holds: BTreeMap::new(),
            rounds: BTreeMap::new(),
        }
    }

    fn held(&self) -> u64 {
        self.holds
            .values()
            .filter(|hold| hold.settled.is_none())
            .map(|hold| hold.amount)
            .sum()
    }

    fn conserves(&self) -> bool {
        let hidden_paid = self.holds.values().any(|hold| hold.paid && !hold.approved);
        if hidden_paid || self.rounds.len() != self.holds.len() {
            return false;
        }
        match self.capacity {
            None => {
                self.remaining == 0
                    && self.consumed == 0
                    && self.floor == 0
                    && self.holds.is_empty()
            }
            Some(capacity) => {
                self.floor <= capacity
                    && self
                        .held()
                        .checked_add(self.remaining)
                        .and_then(|sum| sum.checked_add(self.consumed))
                        == Some(capacity)
            }
        }
    }

    fn apply(&mut self, op: &QuotaOp) -> ModelEffect {
        match op {
            QuotaOp::SetCapacity { amount: 0 } => ModelEffect::Invalid,
            QuotaOp::SetCapacity { amount } => match self.capacity {
                None => {
                    self.capacity = Some(*amount);
                    self.remaining = *amount;
                    ModelEffect::Applied
                }
                Some(current) if current == *amount => ModelEffect::Applied,
                Some(_) => ModelEffect::Denied,
            },
            QuotaOp::SetFloor {
                units,
                allow_ordinary,
            } => match self.capacity {
                Some(capacity) if *units <= capacity => {
                    self.floor = *units;
                    self.allow_ordinary = *allow_ordinary;
                    ModelEffect::Applied
                }
                _ => ModelEffect::Denied,
            },
            QuotaOp::Reserve {
                id,
                attempt,
                round,
                amount,
                ordinary,
                paid,
                approved,
            } => self.reserve(ReserveRequest {
                id,
                attempt,
                round: *round,
                amount: *amount,
                ordinary: *ordinary,
                paid: *paid,
                approved: *approved,
            }),
            QuotaOp::Settle { id, used } => self.settle(id, *used),
        }
    }

    fn reserve(&mut self, request: ReserveRequest<'_>) -> ModelEffect {
        let ReserveRequest {
            id,
            attempt,
            round,
            amount,
            ordinary,
            paid,
            approved,
        } = request;
        if amount == 0 {
            return ModelEffect::Invalid;
        }
        if let Some(existing) = self.holds.get(id) {
            return if existing.attempt == attempt
                && existing.round == round
                && existing.amount == amount
                && existing.ordinary == ordinary
                && existing.paid == paid
                && existing.approved == approved
            {
                ModelEffect::Applied
            } else {
                ModelEffect::Denied
            };
        }
        if paid && !approved {
            return ModelEffect::Denied;
        }
        if self.capacity.is_none() || amount > self.remaining {
            return ModelEffect::Denied;
        }
        if self.rounds.contains_key(&(attempt.to_string(), round)) {
            return ModelEffect::Denied;
        }
        let remaining_after = self.remaining - amount;
        if ordinary && !self.allow_ordinary && remaining_after < self.floor {
            return ModelEffect::Denied;
        }
        self.remaining = remaining_after;
        self.holds.insert(
            id.to_string(),
            Hold {
                attempt: attempt.to_string(),
                round,
                amount,
                ordinary,
                paid,
                approved,
                settled: None,
            },
        );
        self.rounds
            .insert((attempt.to_string(), round), id.to_string());
        ModelEffect::Applied
    }

    fn settle(&mut self, id: &str, used: u64) -> ModelEffect {
        let Some(hold) = self.holds.get(id) else {
            return ModelEffect::Denied;
        };
        if used > hold.amount {
            return ModelEffect::Denied;
        }
        if let Some(previous) = hold.settled {
            return if previous == used {
                ModelEffect::Applied
            } else {
                ModelEffect::Denied
            };
        }
        let release = hold.amount - used;
        self.remaining += release;
        self.consumed += used;
        if let Some(hold) = self.holds.get_mut(id) {
            hold.settled = Some(used);
        }
        ModelEffect::Applied
    }
}

fn quota_postcondition(before: &Ledger, after: &Ledger, op: &QuotaOp, effect: ModelEffect) -> bool {
    if !after.conserves() {
        return false;
    }
    if before.capacity.is_some() && before.capacity != after.capacity {
        return false;
    }
    if matches!(effect, ModelEffect::Denied | ModelEffect::Invalid) && before != after {
        return false;
    }
    match op {
        QuotaOp::Reserve {
            id,
            amount,
            ordinary,
            paid,
            approved,
            ..
        } if effect == ModelEffect::Applied => {
            if *amount == 0 || (*paid && !approved) {
                return false;
            }
            if before.holds.contains_key(id) {
                before == after
            } else if *amount > before.remaining {
                false
            } else if *ordinary && !before.allow_ordinary {
                before.remaining - amount >= before.floor
            } else {
                true
            }
        }
        QuotaOp::Settle { id, used } if effect == ModelEffect::Applied => {
            let Some(hold) = before.holds.get(id) else {
                return false;
            };
            if *used > hold.amount {
                return false;
            }
            match hold.settled {
                Some(previous) => previous == *used && before.consumed == after.consumed,
                None => after.consumed == before.consumed + used,
            }
        }
        QuotaOp::SetCapacity { amount } if effect == ModelEffect::Applied => {
            *amount > 0
                && after.capacity == Some(*amount)
                && (before.capacity.is_none() || before == after)
        }
        _ => true,
    }
}

#[derive(Clone, PartialEq, Eq)]
struct LeaseRow {
    id: u64,
    worker: String,
    acquired_at: u64,
    heartbeat_at: u64,
    expires_at: u64,
}

#[derive(Clone, PartialEq, Eq)]
struct Scheduler {
    row: Option<LeaseRow>,
    next_id: u64,
}

impl Scheduler {
    fn new() -> Self {
        Self {
            row: None,
            next_id: 1,
        }
    }

    fn apply(&mut self, op: &LeaseOp) -> LeaseEffect {
        match op {
            LeaseOp::Acquire {
                worker,
                now,
                expires_at,
            } => self.acquire(worker, *now, *expires_at),
            LeaseOp::Heartbeat {
                id,
                now,
                expires_at,
            } => self.heartbeat(*id, *now, *expires_at),
            LeaseOp::Release { id, now } => self.release(*id, *now),
        }
    }

    fn acquire(&mut self, worker: &str, now: u64, expires_at: u64) -> LeaseEffect {
        if worker.trim().is_empty() || expires_at <= now {
            return LeaseEffect::Invalid {};
        }
        if self.row.as_ref().is_some_and(|row| row.expires_at > now) {
            return LeaseEffect::Denied {};
        }
        let id = self.next_id;
        self.next_id += 1;
        self.row = Some(LeaseRow {
            id,
            worker: worker.to_string(),
            acquired_at: now,
            heartbeat_at: now,
            expires_at,
        });
        LeaseEffect::Acquired { id }
    }

    fn heartbeat(&mut self, id: u64, now: u64, expires_at: u64) -> LeaseEffect {
        if expires_at <= now {
            return LeaseEffect::Invalid {};
        }
        let Some(row) = &self.row else {
            return LeaseEffect::Denied {};
        };
        if row.id != id
            || now < row.heartbeat_at
            || now >= row.expires_at
            || expires_at < row.expires_at
        {
            return LeaseEffect::Denied {};
        }
        if let Some(row) = &mut self.row {
            row.heartbeat_at = now;
            row.expires_at = expires_at;
        }
        LeaseEffect::Renewed {}
    }

    fn release(&mut self, id: u64, now: u64) -> LeaseEffect {
        let Some(row) = &self.row else {
            return LeaseEffect::Denied {};
        };
        if row.id != id || now < row.heartbeat_at || now >= row.expires_at {
            return LeaseEffect::Denied {};
        }
        self.row = None;
        LeaseEffect::Released {}
    }
}

fn lease_postcondition(
    before: &Scheduler,
    after: &Scheduler,
    op: &LeaseOp,
    effect: LeaseEffect,
) -> bool {
    if matches!(effect, LeaseEffect::Denied {} | LeaseEffect::Invalid {}) && before != after {
        return false;
    }
    match (op, effect) {
        (
            LeaseOp::Acquire {
                worker,
                now,
                expires_at,
            },
            LeaseEffect::Invalid {},
        ) => worker.trim().is_empty() || *expires_at <= *now,
        (
            LeaseOp::Acquire {
                worker,
                now,
                expires_at,
            },
            LeaseEffect::Acquired { id },
        ) => {
            let live = before.row.as_ref().is_some_and(|row| row.expires_at > *now);
            !live
                && !worker.trim().is_empty()
                && *expires_at > *now
                && after.next_id == before.next_id + 1
                && after.row.as_ref().is_some_and(|row| {
                    row.id == id
                        && row.worker == *worker
                        && row.acquired_at == *now
                        && row.heartbeat_at == *now
                        && row.expires_at == *expires_at
                        && before.row.as_ref().is_none_or(|previous| previous.id != id)
                })
        }
        (
            LeaseOp::Acquire {
                worker,
                now,
                expires_at,
            },
            LeaseEffect::Denied {},
        ) => {
            !worker.trim().is_empty()
                && *expires_at > *now
                && before.row.as_ref().is_some_and(|row| row.expires_at > *now)
                && before == after
        }
        (
            LeaseOp::Heartbeat {
                now, expires_at, ..
            },
            LeaseEffect::Invalid {},
        ) => *expires_at <= *now,
        (
            LeaseOp::Heartbeat {
                id,
                now,
                expires_at,
            },
            LeaseEffect::Renewed {},
        ) => {
            after.next_id == before.next_id
                && before.row.as_ref().is_some_and(|row| {
                    row.id == *id
                        && *now >= row.heartbeat_at
                        && *now < row.expires_at
                        && *expires_at >= row.expires_at
                        && after.row.as_ref().is_some_and(|next| {
                            next.id == row.id
                                && next.worker == row.worker
                                && next.expires_at == *expires_at
                                && next.expires_at >= row.expires_at
                                && next.heartbeat_at == *now
                        })
                })
        }
        (
            LeaseOp::Heartbeat {
                id,
                now,
                expires_at,
            },
            LeaseEffect::Denied {},
        ) => {
            *expires_at > *now
                && !heartbeat_allowed(before, *id, *now, *expires_at)
                && before == after
        }
        (LeaseOp::Release { id, now }, LeaseEffect::Released {}) => {
            release_allowed(before, *id, *now)
                && after.row.is_none()
                && after.next_id == before.next_id
        }
        (LeaseOp::Release { id, now }, LeaseEffect::Denied {}) => {
            !release_allowed(before, *id, *now) && before == after
        }
        _ => false,
    }
}

fn heartbeat_allowed(before: &Scheduler, id: u64, now: u64, expires_at: u64) -> bool {
    before.row.as_ref().is_some_and(|row| {
        row.id == id
            && now >= row.heartbeat_at
            && now < row.expires_at
            && expires_at >= row.expires_at
    })
}

fn release_allowed(before: &Scheduler, id: u64, now: u64) -> bool {
    before
        .row
        .as_ref()
        .is_some_and(|row| row.id == id && now >= row.heartbeat_at && now < row.expires_at)
}

fn claim_conflicts(
    claims: &[ProofClaim],
    transitions: &TransitionProof,
    quota: &QuotaProof,
    leases: &LeaseProof,
) -> u32 {
    claims
        .iter()
        .filter(|claim| claim.passed != invariant_passed(claim.id, transitions, quota, leases))
        .count()
        .try_into()
        .unwrap_or(u32::MAX)
}

fn invariant_passed(
    id: InvariantId,
    transitions: &TransitionProof,
    quota: &QuotaProof,
    leases: &LeaseProof,
) -> bool {
    match id {
        InvariantId::RejectionPreserves => {
            transitions.rejection_failures == 0 && transitions.property_failures == 0
        }
        InvariantId::CompletionClosed => transitions.completion_failures == 0,
        InvariantId::TerminalReopenOnly => transitions.terminal_failures == 0,
        InvariantId::NoSkip => transitions.skip_failures == 0,
        InvariantId::CompletionGate => transitions.gate_failures == 0,
        InvariantId::AttemptClosed => transitions.attempt_closed_failures == 0,
        InvariantId::RetryClosed => transitions.retry_failures == 0,
        InvariantId::QuotaNoOversubscribe => {
            quota.oversubscribe_failures == 0
                && quota.sequence_failures == 0
                && quota.property_failures == 0
        }
        InvariantId::QuotaConservation => {
            quota.conservation_failures == 0
                && quota.sequence_failures == 0
                && quota.property_failures == 0
        }
        InvariantId::QuotaOrdinaryFloor => quota.floor_failures == 0,
        InvariantId::QuotaNoHiddenPaid => quota.hidden_paid_failures == 0,
        InvariantId::QuotaReserveIdempotent => quota.idempotence_failures == 0,
        InvariantId::QuotaSettlementOnce => quota.settlement_failures == 0,
        InvariantId::LeaseOneLive => {
            leases.one_live_failures == 0
                && leases.sequence_failures == 0
                && leases.property_failures == 0
        }
        InvariantId::LeaseExpiredDoesNotAuthorize => leases.expired_failures == 0,
        InvariantId::LeaseStaleHolderCannotRenew => leases.stale_failures == 0,
        InvariantId::LeaseDeadlineMonotonic => leases.deadline_failures == 0,
        InvariantId::FuzzRejected => {
            transitions.fuzz_failures == 0 && quota.fuzz_failures == 0 && leases.fuzz_failures == 0
        }
        InvariantId::ObservedAgrees => {
            transitions.observed_failures == 0
                && quota.observed_failures == 0
                && leases.observed_failures == 0
        }
    }
}

fn transition_clear(proof: &TransitionProof) -> bool {
    proof.rejection_failures == 0
        && proof.completion_failures == 0
        && proof.terminal_failures == 0
        && proof.skip_failures == 0
        && proof.attempt_closed_failures == 0
        && proof.retry_failures == 0
        && proof.gate_failures == 0
        && proof.property_failures == 0
        && proof.fuzz_failures == 0
        && proof.observed_failures == 0
        && proof.states == count_u32(TASK_PHASES * (3 + BLOCK_REASONS) + 3)
        && proof.actions == count_u32(SIMPLE_ACTIONS + COMPLETE_ACTIONS + BLOCK_REASONS)
        && proof.pairs == proof.states * proof.actions
        && proof.attempt_states == count_u32(ATTEMPT_STATES)
        && proof.attempt_actions == count_u32(ATTEMPT_SIMPLE_ACTIONS + ATTEMPT_OUTCOMES * 2)
        && proof.attempt_pairs == proof.attempt_states * proof.attempt_actions
        && proof.retry_cases == proof.attempt_states * 4
        && proof.gate_cases == GATE_SPAN * GATE_SPAN
        && proof.fuzz_cases == FUZZ_CASES_PER_SURFACE
        && proof.adversarial_cases == 4
}

fn quota_clear(proof: &QuotaProof) -> bool {
    proof.sequence_failures == 0
        && proof.oversubscribe_failures == 0
        && proof.conservation_failures == 0
        && proof.floor_failures == 0
        && proof.hidden_paid_failures == 0
        && proof.idempotence_failures == 0
        && proof.settlement_failures == 0
        && proof.property_failures == 0
        && proof.fuzz_failures == 0
        && proof.observed_failures == 0
        && proof.sequences == sequence_count(QUOTA_ALPHABET, QUOTA_SEQUENCE_LENGTH)
        && proof.sequence_length == QUOTA_SEQUENCE_LENGTH
        && proof.fuzz_cases == FUZZ_CASES_PER_SURFACE
        && proof.adversarial_cases == 6
}

fn lease_clear(proof: &LeaseProof) -> bool {
    proof.sequence_failures == 0
        && proof.one_live_failures == 0
        && proof.expired_failures == 0
        && proof.stale_failures == 0
        && proof.deadline_failures == 0
        && proof.property_failures == 0
        && proof.fuzz_failures == 0
        && proof.observed_failures == 0
        && proof.sequences == sequence_count(LEASE_ALPHABET, LEASE_SEQUENCE_LENGTH)
        && proof.sequence_length == LEASE_SEQUENCE_LENGTH
        && proof.fuzz_cases == FUZZ_CASES_PER_SURFACE
        && proof.adversarial_cases == 5
}

fn exclusions() -> Vec<ProofExclusion> {
    vec![
        ProofExclusion::NotJournalOrCallerStatus,
        ProofExclusion::NotQuotaWriter,
        ProofExclusion::NotLeaseWriter,
        ProofExclusion::NotUniversalSample,
        ProofExclusion::NotOutsideGrammar,
        ProofExclusion::NotEveryInterleaving,
    ]
}

fn record_fuzz(checks: &[bool], cases: &mut u32, failures: &mut u32) {
    *cases = count_u32(checks.len());
    *failures = count_u32(checks.iter().filter(|check| !**check).count());
}

fn visit_sequences(alphabet: u32, length: u32, mut visit: impl FnMut(&[u8])) {
    let mut sequence = Vec::new();
    fn walk(alphabet: u32, length: u32, sequence: &mut Vec<u8>, visit: &mut impl FnMut(&[u8])) {
        visit(sequence);
        if count_u32(sequence.len()) == length {
            return;
        }
        for index in 0..alphabet {
            sequence.push(u8::try_from(index).unwrap_or(u8::MAX));
            walk(alphabet, length, sequence, visit);
            sequence.pop();
        }
    }
    walk(alphabet, length, &mut sequence, &mut visit);
}

fn task_states() -> Vec<TaskState> {
    let mut states = Vec::new();
    for phase in task_phases() {
        states.push(TaskState::Active(phase));
        states.push(TaskState::Paused { checkpoint: phase });
        states.push(TaskState::Recovering { checkpoint: phase });
        for reason in block_reasons() {
            states.push(TaskState::Blocked {
                checkpoint: phase,
                reason,
            });
        }
    }
    states.push(TaskState::Completed);
    states.push(TaskState::Failed);
    states.push(TaskState::Cancelled);
    let _exhaustive = |state: TaskState| match state {
        TaskState::Active(_)
        | TaskState::Paused { .. }
        | TaskState::Blocked { .. }
        | TaskState::Recovering { .. }
        | TaskState::Completed
        | TaskState::Failed
        | TaskState::Cancelled => {}
    };
    states
}

fn task_actions() -> Vec<TaskAction> {
    let mut actions = simple_actions().to_vec();
    for required_work_complete in [false, true] {
        for mandatory_criteria_passed in [false, true] {
            actions.push(TaskAction::Complete(CompletionStatus {
                required_work_complete,
                mandatory_criteria_passed,
            }));
        }
    }
    for reason in block_reasons() {
        actions.push(TaskAction::Block(reason));
    }
    let _exhaustive = |action: TaskAction| match action {
        TaskAction::Plan
        | TaskAction::MarkReady
        | TaskAction::WaitForCapacity
        | TaskAction::CapacityAvailable
        | TaskAction::Start
        | TaskAction::Verify
        | TaskAction::Complete(_)
        | TaskAction::NeedsChanges
        | TaskAction::Pause
        | TaskAction::Block(_)
        | TaskAction::Resume
        | TaskAction::Recover
        | TaskAction::RestoreCheckpoint
        | TaskAction::Fail
        | TaskAction::Cancel
        | TaskAction::Reopen => {}
    };
    actions
}

fn task_phases() -> [TaskPhase; TASK_PHASES] {
    let phases = [
        TaskPhase::Received,
        TaskPhase::Planning,
        TaskPhase::Ready,
        TaskPhase::WaitingForCapacity,
        TaskPhase::Running,
        TaskPhase::Verifying,
        TaskPhase::Reopened,
    ];
    for phase in phases {
        match phase {
            TaskPhase::Received
            | TaskPhase::Planning
            | TaskPhase::Ready
            | TaskPhase::WaitingForCapacity
            | TaskPhase::Running
            | TaskPhase::Verifying
            | TaskPhase::Reopened => {}
        }
    }
    phases
}

fn block_reasons() -> [TaskBlockReason; BLOCK_REASONS] {
    let reasons = [
        TaskBlockReason::MissingAuthorization,
        TaskBlockReason::MissingPrerequisite,
        TaskBlockReason::NeedsInput,
        TaskBlockReason::UncertainOutcome,
        TaskBlockReason::CapacityExhausted,
    ];
    for reason in reasons {
        match reason {
            TaskBlockReason::MissingAuthorization
            | TaskBlockReason::MissingPrerequisite
            | TaskBlockReason::NeedsInput
            | TaskBlockReason::UncertainOutcome
            | TaskBlockReason::CapacityExhausted => {}
        }
    }
    reasons
}

fn simple_actions() -> [TaskAction; SIMPLE_ACTIONS] {
    [
        TaskAction::Plan,
        TaskAction::MarkReady,
        TaskAction::WaitForCapacity,
        TaskAction::CapacityAvailable,
        TaskAction::Start,
        TaskAction::Verify,
        TaskAction::NeedsChanges,
        TaskAction::Pause,
        TaskAction::Resume,
        TaskAction::Recover,
        TaskAction::RestoreCheckpoint,
        TaskAction::Fail,
        TaskAction::Cancel,
        TaskAction::Reopen,
    ]
}

fn attempt_states() -> [AttemptState; ATTEMPT_STATES] {
    let states = [
        AttemptState::Pending,
        AttemptState::Running,
        AttemptState::Reconciling,
        AttemptState::Finished(AttemptOutcome::Succeeded),
        AttemptState::Finished(AttemptOutcome::Failed { retryable: true }),
        AttemptState::Finished(AttemptOutcome::Failed { retryable: false }),
        AttemptState::Finished(AttemptOutcome::Cancelled),
    ];
    for state in states {
        match state {
            AttemptState::Pending
            | AttemptState::Running
            | AttemptState::Reconciling
            | AttemptState::Finished(_) => {}
        }
    }
    states
}

fn attempt_actions() -> Vec<AttemptAction> {
    let mut actions = vec![
        AttemptAction::Start,
        AttemptAction::LoseContact,
        AttemptAction::Reattach,
        AttemptAction::CancelPending,
    ];
    for outcome in attempt_outcomes() {
        actions.push(AttemptAction::Finish(outcome));
        actions.push(AttemptAction::Reconcile(outcome));
    }
    let _exhaustive = |action: AttemptAction| match action {
        AttemptAction::Start
        | AttemptAction::Finish(_)
        | AttemptAction::LoseContact
        | AttemptAction::Reattach
        | AttemptAction::Reconcile(_)
        | AttemptAction::CancelPending => {}
    };
    actions
}

fn attempt_outcomes() -> [AttemptOutcome; ATTEMPT_OUTCOMES] {
    let outcomes = [
        AttemptOutcome::Succeeded,
        AttemptOutcome::Failed { retryable: true },
        AttemptOutcome::Failed { retryable: false },
        AttemptOutcome::Cancelled,
    ];
    for outcome in outcomes {
        match outcome {
            AttemptOutcome::Succeeded
            | AttemptOutcome::Failed { .. }
            | AttemptOutcome::Cancelled => {}
        }
    }
    outcomes
}

fn evidence_digest(
    revision: &str,
    request: &InvariantProofRequest,
    quota_steps: &[QuotaStep],
    lease_steps: &[LeaseStep],
) -> Result<Sha256Digest, ProofError> {
    let canon = EvidenceCanon {
        schema: request.schema_version.get(),
        root_task_id: request.root_task_id,
        revision,
        property_cases: request.bounds.property_cases,
        property_steps: request.bounds.property_steps,
        seed: request.bounds.seed,
        open_children: request.witness.open_children,
        failed_criteria: request.witness.failed_criteria,
        claimed_admitted: request.witness.claimed_admitted,
        task_start: request.task_start,
        task_steps: &request.task_steps,
        attempt_start: request.attempt_start,
        attempt_steps: &request.attempt_steps,
        quota_steps,
        lease_steps,
    };
    let bytes_digest = crate::canon::canonical_sha256(&canon)
        .map_err(|error| ProofError::CanonicalSerialization(error.to_string()))?;
    Ok(bytes_digest)
}

#[derive(Serialize)]
struct EvidenceCanon<'a> {
    schema: u32,
    root_task_id: RootTaskId,
    revision: &'a str,
    property_cases: u32,
    property_steps: u32,
    seed: u64,
    open_children: u32,
    failed_criteria: u32,
    claimed_admitted: bool,
    task_start: TaskState,
    task_steps: &'a [TransitionStep],
    attempt_start: AttemptState,
    attempt_steps: &'a [AttemptStep],
    quota_steps: &'a [QuotaStep],
    lease_steps: &'a [LeaseStep],
}

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    fn gen_range(&mut self, limit: u32) -> u32 {
        u32::try_from(self.next() % u64::from(limit.max(1))).unwrap_or(0)
    }

    fn index(&mut self, limit: usize) -> usize {
        usize::try_from(self.gen_range(u32::try_from(limit).unwrap_or(u32::MAX))).unwrap_or(0)
    }
}

fn count_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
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
