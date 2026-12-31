//! Coalesce simultaneous authorized identical pure reads and memoize immutable
//! results within scope (P19.16).
//!
//! # Keys and validity
//!
//! Every read call is described by a [`ReadKey`]: scope (project or task),
//! tool id and tool version, canonical arguments digest, snapshot digest
//! (which includes worktree dirty content), environment digest, grant id
//! plus the request-time authorization decision, and evidence policy
//! digest. Two calls coalesce only when their keys match and both are
//! eligible.
//!
//! A call is eligible for coalescing (or memo reuse) only when it is a pure
//! read (`pure && read_only`), does not require fresh verification, has no
//! volatile input, has a certain caller identity, is not cancelled, and is
//! authorized at request time.
//!
//! # Execution, coalescing, and denial
//!
//! Every call passes an authorization gate before any underlying read is
//! created. A call executes only when it is not cancelled, its request-time
//! decision is authorized, and its delivery-time grant is present, in scope,
//! not revoked, and not conflicting. A cancelled, request-unauthorized, or
//! delivery-denied call creates no underlying read and joins no execution;
//! it is reported only as a denied delivery.
//!
//! Among authorized calls, eligible concurrent pure reads with the same key
//! share exactly one underlying read execution; the underlying result is the
//! result of the first call (lowest sequence, then call id) and a joining call
//! is accepted only when its result matches. Authorized writes
//! (`read_only == false`), mutable reads (`pure == false`), calls requiring
//! fresh verification, calls with volatile input, and calls with an uncertain
//! identity never coalesce and never reuse a memo: each executes its own
//! independent underlying read.
//!
//! # Reauthorization and grant resolution
//!
//! Every delivery reauthorizes its caller. Grant records are resolved per id:
//! the highest sequence wins; records tied on the highest sequence that
//! disagree on scope or authorization mark the grant conflicting, and a
//! conflicting grant is unauthorized regardless of input order. A delivery
//! is denied as unauthorized when the grant is missing, out of scope, or
//! conflicting, and as revoked when the winning in-scope grant is explicitly
//! unauthorized; a cancelled call is always denied. A call whose request-time
//! authorization decision is false is denied even when a delivery-time grant
//! would otherwise be valid.
//!
//! # Memo lifecycle
//!
//! Immutable pure read results are memoized within scope. A memo entry is
//! bound to its [`ReadKey`] and has a sequence lower bound and an expiry
//! sequence: a later call reuses the memo only when the key matches, the
//! scope matches, the call sequence is greater than the memo sequence and
//! not greater than the expiry, the request-time authorization decision
//! is true, the delivery-time grant is still valid, the call's result
//! matches the memo result, and the call is still a pure read without
//! fresh-verification, volatile, uncertain, or cancellation
//! requirements.
//!
//! A memo lower-bound violation (the call sequence is not greater than
//! the memo sequence) is reported with [`ReuseReason::BeforeMemoSequence`]
//! rather than [`ReuseReason::Expired`]. When the call sequence is within
//! the memo bounds but the call result differs from the memo result, the
//! call does not reuse the memo and the miss is reported with
//! [`ReuseReason::ResultMismatch`].
//!
//! A new underlying read for a key that already has a memo is not
//! memoized: the pre-existing memo entry keeps the key.
//!
//! # Fail-closed rules
//!
//! Unsupported schema versions, blank or duplicate call/memo ids, duplicate
//! memo keys, memo windows whose expiry is not strictly after their sequence
//! (`expires_at <= sequence`), blank tool ids/versions, blank digests
//! (arguments, snapshot, environment, evidence policy) and blank grant ids are
//! rejected. A call that is a write but marked pure is rejected. Memo lookup
//! misses are explicit in the report. Generated memo ids (`memo-N`) skip every
//! id already present in the request memos and every id generated earlier, so
//! memo ids stay unique.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

use crate::{MemoryScope, SchemaVersion};

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn compare_scope(left: &MemoryScope, right: &MemoryScope) -> Ordering {
    match (left, right) {
        (MemoryScope::Project, MemoryScope::Project) => Ordering::Equal,
        (MemoryScope::Project, MemoryScope::Task { .. }) => Ordering::Less,
        (MemoryScope::Task { .. }, MemoryScope::Project) => Ordering::Greater,
        (MemoryScope::Task { task: left_task }, MemoryScope::Task { task: right_task }) => {
            left_task.cmp(right_task)
        }
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Why a read coalescing request is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadCoalescingError {
    #[error("unsupported read coalescing schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("call id {0} is blank")]
    BlankCallId(String),
    #[error("duplicate call id {0}")]
    DuplicateCallId(String),
    #[error("caller id {0} is blank")]
    BlankCallerId(String),
    #[error("tool id {0} is blank")]
    BlankToolId(String),
    #[error("tool version {0} is blank")]
    BlankToolVersion(String),
    #[error("arguments digest {0} is blank")]
    BlankArgsDigest(String),
    #[error("snapshot digest {0} is blank")]
    BlankSnapshotDigest(String),
    #[error("environment digest {0} is blank")]
    BlankEnvironmentDigest(String),
    #[error("evidence policy digest {0} is blank")]
    BlankEvidencePolicyDigest(String),
    #[error("grant id {0} is blank")]
    BlankGrantId(String),
    #[error("pure flag set on a write call {0}")]
    PureRequiresReadOnly(String),
    #[error("memo id {0} is blank")]
    BlankMemoId(String),
    #[error("duplicate memo id {0}")]
    DuplicateMemoId(String),
    #[error("duplicate memo key")]
    DuplicateMemoKey,
    #[error("memo id {0} has an expiry before its sequence")]
    MemoExpiryBeforeSequence(String),
    #[error("memo id {0} is not grant-authorized")]
    UnauthorizedMemo(String),
}

// ---------------------------------------------------------------------------
// Input types
// ---------------------------------------------------------------------------

/// Caller identity of a read call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerIdentity {
    pub id: String,
    /// True when the caller identity cannot be established.
    pub identity_uncertain: bool,
}

/// Immutable payload of one read result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadResult {
    pub payload: String,
}

/// One read request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCall {
    pub id: String,
    pub caller: CallerIdentity,
    pub scope: MemoryScope,
    pub tool_id: String,
    pub tool_version: String,
    /// Digest of the canonical arguments.
    pub args_digest: String,
    /// Digest of the snapshot content, dirty worktree files included.
    pub snapshot_digest: String,
    /// Digest of the execution environment.
    pub environment_digest: String,
    /// Grant id used to authorize the call.
    pub grant_id: String,
    /// Request-time permission decision.
    pub authorized: bool,
    /// Digest of the evidence/redaction policy.
    pub evidence_policy_digest: String,
    /// True when the call may be coalesced or memoized.
    pub pure: bool,
    /// True when the call is a read rather than a write.
    pub read_only: bool,
    /// True when the call requires a fresh verification.
    pub requires_fresh_verification: bool,
    /// True when the call depends on volatile input.
    pub volatile_input: bool,
    /// True when the caller cancelled the call.
    pub cancelled: bool,
    pub sequence: u64,
    pub result: ReadResult,
}

/// A grant snapshot with a permission decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub id: String,
    pub scope: MemoryScope,
    pub authorized: bool,
    pub sequence: u64,
}

/// Binding key of a read: everything a memo or coalescing decision is bound to.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadKey {
    pub scope: MemoryScope,
    pub tool_id: String,
    pub tool_version: String,
    pub args_digest: String,
    pub snapshot_digest: String,
    pub environment_digest: String,
    pub grant_id: String,
    pub grant_authorized: bool,
    pub evidence_policy_digest: String,
}

impl ReadKey {
    /// Build the key of a call.
    pub fn from_call(call: &ReadCall) -> Self {
        Self {
            scope: call.scope,
            tool_id: call.tool_id.clone(),
            tool_version: call.tool_version.clone(),
            args_digest: call.args_digest.clone(),
            snapshot_digest: call.snapshot_digest.clone(),
            environment_digest: call.environment_digest.clone(),
            grant_id: call.grant_id.clone(),
            grant_authorized: call.authorized,
            evidence_policy_digest: call.evidence_policy_digest.clone(),
        }
    }
}

impl PartialEq for ReadKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for ReadKey {}
impl PartialOrd for ReadKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ReadKey {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_scope(&self.scope, &other.scope)
            .then_with(|| self.tool_id.cmp(&other.tool_id))
            .then_with(|| self.tool_version.cmp(&other.tool_version))
            .then_with(|| self.args_digest.cmp(&other.args_digest))
            .then_with(|| self.snapshot_digest.cmp(&other.snapshot_digest))
            .then_with(|| self.environment_digest.cmp(&other.environment_digest))
            .then_with(|| self.grant_id.cmp(&other.grant_id))
            .then_with(|| self.grant_authorized.cmp(&other.grant_authorized))
            .then_with(|| {
                self.evidence_policy_digest
                    .cmp(&other.evidence_policy_digest)
            })
    }
}

/// A memoized immutable read result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoEntry {
    pub id: String,
    pub key: ReadKey,
    pub result: ReadResult,
    /// Sequence lower bound: a reusing call must have a greater sequence.
    pub sequence: u64,
    /// Inclusive sequence upper bound: a reusing call must not exceed it.
    pub expires_at: u64,
}

/// Request for the read coalescing pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCoalescingRequest {
    pub schema_version: SchemaVersion,
    pub calls: Vec<ReadCall>,
    pub memos: Vec<MemoEntry>,
    pub grants: Vec<Grant>,
}

/// One underlying read execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnderlyingRead {
    pub id: String,
    pub key: ReadKey,
    /// Call ids that share this underlying read.
    pub call_ids: Vec<String>,
    pub result: ReadResult,
}

/// One call delivery with its reauthorization outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadDelivery {
    pub call_id: String,
    pub status: DeliveryStatus,
    pub source: Option<DeliverySource>,
    pub reason: Option<DeliveryReason>,
}

/// Status of one call delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliveryStatus {
    Delivered,
    Denied,
}

/// Where a delivered call was served from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DeliverySource {
    UnderlyingRead { id: String },
    MemoEntry { id: String },
}

/// Why a delivery is denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DeliveryReason {
    Cancelled,
    Unauthorized,
    Revoked,
}

/// One memo reuse decision for a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadReuse {
    pub call_id: String,
    pub outcome: ReuseOutcome,
    pub reason: Option<ReuseReason>,
}

/// Memo reuse outcome for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReuseOutcome {
    Reused,
    Missed,
}

/// Why a call did not reuse a memo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReuseReason {
    NotPure,
    RequiresFreshVerification,
    VolatileInput,
    UncertainIdentity,
    Cancelled,
    Unauthorized,
    Revoked,
    Expired,
    BeforeMemoSequence,
    ResultMismatch,
    KeyMismatch,
    ScopeMismatch,
}

/// Report of the read coalescing pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadCoalescingReport {
    pub schema_version: SchemaVersion,
    pub underlying_reads: Vec<UnderlyingRead>,
    pub deliveries: Vec<ReadDelivery>,
    pub memo_entries: Vec<MemoEntry>,
    pub reuse: Vec<ReadReuse>,
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn is_pure_read(call: &ReadCall) -> bool {
    call.pure
        && call.read_only
        && !call.requires_fresh_verification
        && !call.volatile_input
        && !call.caller.identity_uncertain
}

/// Why a call that is not a memo candidate cannot reuse a memo.
fn reuse_reason_for_call(call: &ReadCall) -> ReuseReason {
    if !call.pure || !call.read_only {
        ReuseReason::NotPure
    } else if call.requires_fresh_verification {
        ReuseReason::RequiresFreshVerification
    } else if call.volatile_input {
        ReuseReason::VolatileInput
    } else {
        ReuseReason::UncertainIdentity
    }
}

fn validate_key(key: &ReadKey) -> Result<(), ReadCoalescingError> {
    if blank(&key.tool_id) {
        return Err(ReadCoalescingError::BlankToolId(key.tool_id.clone()));
    }
    if blank(&key.tool_version) {
        return Err(ReadCoalescingError::BlankToolVersion(
            key.tool_version.clone(),
        ));
    }
    if blank(&key.args_digest) {
        return Err(ReadCoalescingError::BlankArgsDigest(
            key.args_digest.clone(),
        ));
    }
    if blank(&key.snapshot_digest) {
        return Err(ReadCoalescingError::BlankSnapshotDigest(
            key.snapshot_digest.clone(),
        ));
    }
    if blank(&key.environment_digest) {
        return Err(ReadCoalescingError::BlankEnvironmentDigest(
            key.environment_digest.clone(),
        ));
    }
    if blank(&key.grant_id) {
        return Err(ReadCoalescingError::BlankGrantId(key.grant_id.clone()));
    }
    if blank(&key.evidence_policy_digest) {
        return Err(ReadCoalescingError::BlankEvidencePolicyDigest(
            key.evidence_policy_digest.clone(),
        ));
    }
    Ok(())
}

fn validate_request(request: &ReadCoalescingRequest) -> Result<(), ReadCoalescingError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(ReadCoalescingError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    let mut call_ids = BTreeSet::new();
    for call in &request.calls {
        if blank(&call.id) {
            return Err(ReadCoalescingError::BlankCallId(call.id.clone()));
        }
        if !call_ids.insert(call.id.clone()) {
            return Err(ReadCoalescingError::DuplicateCallId(call.id.clone()));
        }
        if blank(&call.caller.id) {
            return Err(ReadCoalescingError::BlankCallerId(call.caller.id.clone()));
        }
        if blank(&call.tool_id) {
            return Err(ReadCoalescingError::BlankToolId(call.tool_id.clone()));
        }
        if blank(&call.tool_version) {
            return Err(ReadCoalescingError::BlankToolVersion(
                call.tool_version.clone(),
            ));
        }
        if blank(&call.args_digest) {
            return Err(ReadCoalescingError::BlankArgsDigest(
                call.args_digest.clone(),
            ));
        }
        if blank(&call.snapshot_digest) {
            return Err(ReadCoalescingError::BlankSnapshotDigest(
                call.snapshot_digest.clone(),
            ));
        }
        if blank(&call.environment_digest) {
            return Err(ReadCoalescingError::BlankEnvironmentDigest(
                call.environment_digest.clone(),
            ));
        }
        if blank(&call.evidence_policy_digest) {
            return Err(ReadCoalescingError::BlankEvidencePolicyDigest(
                call.evidence_policy_digest.clone(),
            ));
        }
        if blank(&call.grant_id) {
            return Err(ReadCoalescingError::BlankGrantId(call.grant_id.clone()));
        }
        if call.pure && !call.read_only {
            return Err(ReadCoalescingError::PureRequiresReadOnly(call.id.clone()));
        }
    }
    let mut memo_ids = BTreeSet::new();
    let mut memo_keys = BTreeSet::new();
    for memo in &request.memos {
        if blank(&memo.id) {
            return Err(ReadCoalescingError::BlankMemoId(memo.id.clone()));
        }
        if !memo_ids.insert(memo.id.clone()) {
            return Err(ReadCoalescingError::DuplicateMemoId(memo.id.clone()));
        }
        validate_key(&memo.key)?;
        if !memo_keys.insert(memo.key.clone()) {
            return Err(ReadCoalescingError::DuplicateMemoKey);
        }
        // A zero-length memo window (expires_at == sequence) is invalid:
        // a reusing call must have a sequence greater than the memo
        // sequence and not greater than the expiry.
        if memo.expires_at <= memo.sequence {
            return Err(ReadCoalescingError::MemoExpiryBeforeSequence(
                memo.id.clone(),
            ));
        }
        if !memo.key.grant_authorized {
            return Err(ReadCoalescingError::UnauthorizedMemo(memo.id.clone()));
        }
    }
    for grant in &request.grants {
        if blank(&grant.id) {
            return Err(ReadCoalescingError::BlankGrantId(grant.id.clone()));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Authorization and memo lookup helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthState {
    Authorized,
    Unauthorized,
    Revoked,
}

fn current_authorization(call: &ReadCall, resolved: &BTreeMap<String, ResolvedGrant>) -> AuthState {
    match resolved.get(&call.grant_id) {
        None => AuthState::Unauthorized,
        Some(grant) => {
            if grant.conflicted || grant.scope != call.scope {
                AuthState::Unauthorized
            } else if grant.authorized {
                AuthState::Authorized
            } else {
                AuthState::Revoked
            }
        }
    }
}

/// Effective state of one grant id after resolving conflicting records.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedGrant {
    sequence: u64,
    scope: MemoryScope,
    authorized: bool,
    conflicted: bool,
}

/// Resolve grant records per id: the highest sequence wins. Records that tie
/// on the highest sequence but disagree on scope or authorization make the
/// effective grant unauthorized, so the result never depends on input
/// order.
fn resolve_grants(grants: &[Grant]) -> BTreeMap<String, ResolvedGrant> {
    let mut resolved: BTreeMap<String, ResolvedGrant> = BTreeMap::new();
    for grant in grants {
        match resolved.get_mut(&grant.id) {
            None => {
                resolved.insert(
                    grant.id.clone(),
                    ResolvedGrant {
                        sequence: grant.sequence,
                        scope: grant.scope,
                        authorized: grant.authorized,
                        conflicted: false,
                    },
                );
            }
            Some(existing) => {
                if grant.sequence > existing.sequence {
                    *existing = ResolvedGrant {
                        sequence: grant.sequence,
                        scope: grant.scope,
                        authorized: grant.authorized,
                        conflicted: false,
                    };
                } else if grant.sequence == existing.sequence
                    && (grant.scope != existing.scope || grant.authorized != existing.authorized)
                {
                    existing.conflicted = true;
                }
            }
        }
    }
    resolved
}

fn reuse_reason_from_delivery(reason: DeliveryReason) -> ReuseReason {
    match reason {
        DeliveryReason::Cancelled => ReuseReason::Cancelled,
        DeliveryReason::Unauthorized => ReuseReason::Unauthorized,
        DeliveryReason::Revoked => ReuseReason::Revoked,
    }
}

/// Why a call is denied: it was cancelled, was not authorized at request
/// time, or its delivery-time grant is missing, revoked, or conflicting.
fn delivery_denial(
    call: &ReadCall,
    resolved: &BTreeMap<String, ResolvedGrant>,
) -> Option<DeliveryReason> {
    if call.cancelled {
        return Some(DeliveryReason::Cancelled);
    }
    if !call.authorized {
        return Some(DeliveryReason::Unauthorized);
    }
    match current_authorization(call, resolved) {
        AuthState::Unauthorized => return Some(DeliveryReason::Unauthorized),
        AuthState::Revoked => return Some(DeliveryReason::Revoked),
        AuthState::Authorized => {}
    }
    None
}

fn same_key_identity(left: &ReadKey, right: &ReadKey) -> bool {
    left.tool_id == right.tool_id
        && left.tool_version == right.tool_version
        && left.args_digest == right.args_digest
        && left.snapshot_digest == right.snapshot_digest
        && left.environment_digest == right.environment_digest
        && left.grant_id == right.grant_id
        && left.grant_authorized == right.grant_authorized
        && left.evidence_policy_digest == right.evidence_policy_digest
}

fn memo_miss_reason(call: &ReadCall, memos: &BTreeMap<ReadKey, MemoEntry>) -> ReuseReason {
    let key = ReadKey::from_call(call);
    if let Some(memo) = memos.get(&key) {
        if call.sequence <= memo.sequence {
            // A memo exists for this key but the call sequence is not
            // greater than the memo sequence.
            ReuseReason::BeforeMemoSequence
        } else if call.sequence > memo.expires_at {
            ReuseReason::Expired
        } else {
            // The sequence is inside the memo bounds, so the only
            // remaining cause is a result that differs from the memo.
            ReuseReason::ResultMismatch
        }
    } else if memos
        .values()
        .any(|memo| same_key_identity(&memo.key, &key))
    {
        // A memo exists for the same bindings in another scope.
        ReuseReason::ScopeMismatch
    } else {
        ReuseReason::KeyMismatch
    }
}

// ---------------------------------------------------------------------------
// Internal execution model
// ---------------------------------------------------------------------------

struct Exec {
    key: ReadKey,
    call_indices: Vec<usize>,
    result: ReadResult,
    min_seq: u64,
    max_seq: u64,
    pure: bool,
}

enum SourceRef {
    Memo { id: String },
}

struct CallState {
    reuse: ReuseOutcome,
    reason: Option<ReuseReason>,
    source: Option<SourceRef>,
    exec_index: Option<usize>,
}

fn first_call_id<'a>(exec: &Exec, calls: &'a [ReadCall]) -> &'a str {
    calls[exec.call_indices[0]].id.as_str()
}

/// Find the memo for a call's key that is valid for the call sequence.
fn usable_memo<'a>(
    call: &ReadCall,
    memos: &'a BTreeMap<ReadKey, MemoEntry>,
) -> Option<&'a MemoEntry> {
    let key = ReadKey::from_call(call);
    let memo = memos.get(&key)?;
    if call.sequence > memo.sequence && call.sequence <= memo.expires_at {
        Some(memo)
    } else {
        None
    }
}

fn ensure_exec(
    i: usize,
    call: &ReadCall,
    coalescing: bool,
    execs: &mut Vec<Exec>,
    exec_by_key: &mut BTreeMap<ReadKey, Vec<usize>>,
    conflicted_keys: &mut BTreeSet<ReadKey>,
) -> usize {
    let key = ReadKey::from_call(call);
    if coalescing
        && !conflicted_keys.contains(&key)
        && let Some(indices) = exec_by_key.get(&key)
    {
        if let Some(&ei) = indices.iter().find(|&&ei| execs[ei].result == call.result) {
            // Join the existing underlying read with matching result.
            let exec = &mut execs[ei];
            exec.call_indices.push(i);
            if call.sequence > exec.max_seq {
                exec.max_seq = call.sequence;
            }
            return ei;
        }
        // Distinct results observed for the same key: non-immutable / racing read.
        // Never overwrite earlier executions and never memoize this key.
        conflicted_keys.insert(key.clone());
    }
    let exec = Exec {
        key: key.clone(),
        call_indices: vec![i],
        result: call.result.clone(),
        min_seq: call.sequence,
        max_seq: call.sequence,
        pure: is_pure_read(call),
    };
    let index = execs.len();
    execs.push(exec);
    if coalescing {
        exec_by_key.entry(key).or_default().push(index);
    }
    index
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Coalesce simultaneous authorized identical pure reads and memoize
/// immutable results within scope.
///
/// The request is validated fail-closed. A call creates an underlying read
/// only after passing both the request-time decision and delivery-time grant
/// checks; cancelled or unauthorized calls execute nothing. Eligible
/// concurrent callers with the same [`ReadKey`] share one underlying read
/// execution, each delivery is reauthorized, and immutable pure read results
/// are memoized within scope.
pub fn coalesce_reads(
    request: &ReadCoalescingRequest,
) -> Result<ReadCoalescingReport, ReadCoalescingError> {
    validate_request(request)?;

    // Grant index: the highest sequence per grant id wins. Records that tie
    // on the highest sequence but disagree on scope or authorization make
    // the effective grant unauthorized (fail closed).
    let resolved_grants = resolve_grants(&request.grants);

    // Live memo index, seeded with the request memos.
    let mut memos: BTreeMap<ReadKey, MemoEntry> = BTreeMap::new();
    for memo in &request.memos {
        memos.insert(memo.key.clone(), memo.clone());
    }

    // Calls are processed in (sequence, id) order for determinism.
    let mut calls: Vec<ReadCall> = request.calls.clone();
    calls.sort_by(|a, b| a.sequence.cmp(&b.sequence).then_with(|| a.id.cmp(&b.id)));

    let mut execs: Vec<Exec> = Vec::new();
    let mut exec_by_key: BTreeMap<ReadKey, Vec<usize>> = BTreeMap::new();
    let mut conflicted_keys: BTreeSet<ReadKey> = BTreeSet::new();
    let mut states: Vec<CallState> = Vec::with_capacity(calls.len());

    for (i, call) in calls.iter().enumerate() {
        let mut state = CallState {
            reuse: ReuseOutcome::Missed,
            reason: None,
            source: None,
            exec_index: None,
        };

        if call.cancelled {
            // A cancelled call executes nothing and is never delivered.
            state.reason = Some(ReuseReason::Cancelled);
            states.push(state);
            continue;
        }

        // Every delivery reauthorizes its caller. The call executes only
        // when it was authorized at request time and its grant is still
        // valid for the call's scope at delivery time.
        if !call.authorized
            || current_authorization(call, &resolved_grants) != AuthState::Authorized
        {
            if let Some(reason) = delivery_denial(call, &resolved_grants) {
                state.reason = Some(reuse_reason_from_delivery(reason));
            }
            states.push(state);
            continue;
        }

        if !is_pure_read(call) {
            // Not a coalescing or memo candidate: it executes independently.
            state.reason = Some(reuse_reason_for_call(call));
            let ei = ensure_exec(
                i,
                call,
                false,
                &mut execs,
                &mut exec_by_key,
                &mut conflicted_keys,
            );
            state.exec_index = Some(ei);
            states.push(state);
            continue;
        }

        // Candidate: try memo reuse first. Reuse requires a sequence
        // inside the memo bounds and a call result that matches the memo.
        let memo_hit = usable_memo(call, &memos).filter(|memo| memo.result == call.result);
        if let Some(memo) = memo_hit {
            state.reuse = ReuseOutcome::Reused;
            state.source = Some(SourceRef::Memo {
                id: memo.id.clone(),
            });
            states.push(state);
            continue;
        }

        // Memo miss: the call needs an underlying read. Eligible pure
        // reads coalesce with concurrent calls that share the key and
        // the result.
        state.reason = Some(memo_miss_reason(call, &memos));
        let ei = ensure_exec(
            i,
            call,
            true,
            &mut execs,
            &mut exec_by_key,
            &mut conflicted_keys,
        );
        state.exec_index = Some(ei);
        states.push(state);
    }

    // Memoize immutable pure read results within scope.
    let mut used_memo_ids: BTreeSet<String> = memos.values().map(|memo| memo.id.clone()).collect();
    let mut memo_counter: usize = 1;
    for exec in &execs {
        // A window needs `expires_at > sequence`. When the lower bound is the
        // sequence ceiling no greater representable expiry exists, so emit no
        // memo rather than an invalid zero-length entry. Conflicted keys whose
        // concurrent reads returned different payloads are never memoized.
        if !exec.pure
            || conflicted_keys.contains(&exec.key)
            || memos.contains_key(&exec.key)
            || exec.min_seq == u64::MAX
        {
            continue;
        }
        // Generated ids must not collide with request memo ids.
        let id = loop {
            let candidate = format!("memo-{memo_counter}");
            if used_memo_ids.contains(&candidate) {
                memo_counter += 1;
            } else {
                break candidate;
            }
        };
        used_memo_ids.insert(id.clone());
        memo_counter += 1;
        // The model has no wall-clock TTL: the observed call-sequence range is
        // the only validity window. The reuse rule requires a strictly positive
        // window (`expires_at > sequence`), so a singleton group (min == max)
        // would otherwise emit a zero-length memo that this same validator
        // rejects on feedback. Grant a one-sequence minimum forward window;
        // multi-call groups (max > min) keep their observed upper bound.
        let expires_at = exec.max_seq.max(exec.min_seq.saturating_add(1));
        let entry = MemoEntry {
            id,
            key: exec.key.clone(),
            result: exec.result.clone(),
            sequence: exec.min_seq,
            expires_at,
        };
        memos.insert(entry.key.clone(), entry);
    }

    // Deterministic ordering of underlying reads: by key, then first call id.
    let mut order: Vec<usize> = (0..execs.len()).collect();
    order.sort_by(|&a, &b| {
        execs[a]
            .key
            .cmp(&execs[b].key)
            .then_with(|| first_call_id(&execs[a], &calls).cmp(first_call_id(&execs[b], &calls)))
    });
    let mut exec_id_by_index: Vec<String> = vec![String::new(); execs.len()];
    let mut underlying_reads: Vec<UnderlyingRead> = Vec::new();
    for (position, &ei) in order.iter().enumerate() {
        let id = format!("read-{}", position + 1);
        exec_id_by_index[ei] = id.clone();
        let exec = &execs[ei];
        let mut call_ids: Vec<String> = exec
            .call_indices
            .iter()
            .map(|&i| calls[i].id.clone())
            .collect();
        call_ids.sort();
        underlying_reads.push(UnderlyingRead {
            id,
            key: exec.key.clone(),
            call_ids,
            result: exec.result.clone(),
        });
    }

    // Deliveries: each call is delivered from its memo or underlying read,
    // after reauthorizing the caller.
    let mut deliveries: Vec<ReadDelivery> = Vec::new();
    for (i, call) in calls.iter().enumerate() {
        let state = &states[i];
        let mut delivery = ReadDelivery {
            call_id: call.id.clone(),
            status: DeliveryStatus::Denied,
            source: None,
            reason: None,
        };
        if state.reuse == ReuseOutcome::Reused {
            delivery.status = DeliveryStatus::Delivered;
            if let Some(source) = &state.source {
                delivery.source = Some(match source {
                    SourceRef::Memo { id } => DeliverySource::MemoEntry { id: id.clone() },
                });
            }
        } else if state.exec_index.is_none() {
            // The call was denied: cancelled, not request-time
            // authorized, or its delivery-time grant is missing or revoked.
            if let Some(reason) = delivery_denial(call, &resolved_grants) {
                delivery.reason = Some(reason);
            }
        } else {
            delivery.status = DeliveryStatus::Delivered;
            if let Some(ei) = state.exec_index {
                delivery.source = Some(DeliverySource::UnderlyingRead {
                    id: exec_id_by_index[ei].clone(),
                });
            }
        }
        deliveries.push(delivery);
    }
    deliveries.sort_by(|a, b| a.call_id.cmp(&b.call_id));

    // Reuse records, sorted by call id.
    let mut reuse: Vec<ReadReuse> = Vec::new();
    for (i, call) in calls.iter().enumerate() {
        let state = &states[i];
        reuse.push(ReadReuse {
            call_id: call.id.clone(),
            outcome: state.reuse,
            reason: state.reason,
        });
    }
    reuse.sort_by(|a, b| a.call_id.cmp(&b.call_id));

    let mut memo_entries: Vec<MemoEntry> = memos.into_values().collect();
    memo_entries.sort_by(|a, b| a.id.cmp(&b.id));

    Ok(ReadCoalescingReport {
        schema_version: request.schema_version,
        underlying_reads,
        deliveries,
        memo_entries,
        reuse,
    })
}
