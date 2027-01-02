//! Verification invalidation for one root.
//!
//! [`judge_verification_invalidation`] decides whether a green artifact still
//! covers the current task. A stored verdict is not an input. The request
//! pins the integrated revision, the source digest, the dependency digest,
//! whether that closure is known, the config digest, the model-policy digest,
//! and the inputs a proof must match. The caller hashes those documents. This
//! module does not walk a tree, run a command, or read a policy file.
//!
//! A cached green stays live only when every pin matches, dependencies are
//! known on both sides, and the artifact was recorded at the current
//! revision. A source, dependency, config, or model-policy change invalidates
//! it. Unknown dependencies defeat reuse of a cache or an unrelated proof. A
//! fresh executed retest may still pass when both sides report the closure as
//! unknown; that dependency digest is not compared.
//!
//! A stale green artifact cannot complete the changed task. Another check's
//! live proof does not cover it. A model claim and an unchecked pass do not
//! cover it either, even when a later row is green.
//!
//! An unrelated proof may be reused only when its inputs match and the source,
//! dependency, config, and model-policy pins match, at the same revision, with
//! known dependencies. Matching inputs are required. They do not excuse a
//! different pin. After a merge or a repair, reuse is not a retest.
//!
//! A merge or a repair invalidates prior greens even when those greens were
//! copied forward onto the new revision. Every required check must be
//! retested on the integrated revision. A repair also replays the original
//! failing check and signature. A different check passing does not replay it.
//! A submitted retest is authoritative: a failure, a stale revision, or an
//! unexecuted row does not fall back to the old green.
//!
//! Pin differences are judged in order: source, dependencies, config, model
//! policy, then inputs. Tamper is judged before a stale revision, and a stale
//! revision before the evidence digest. With no retest, a merge or repair is
//! the block reason even when the cached pin also differs.
//!
//! [`bind_invalidation_evidence`] hashes the normalized record. Ids,
//! revisions, and signatures are trimmed. Artifact bytes stay exact, so a
//! trailing newline is a different artifact, and those bytes are not copied
//! into the report. The schema has no private-reasoning field.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{RootTaskId, SchemaVersion, Sha256Digest, content_sha256};

/// Digests that pin one verification. The caller hashes the documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPins {
    pub source_sha256: Sha256Digest,
    pub dependency_sha256: Sha256Digest,
    pub dependencies_known: bool,
    pub config_sha256: Sha256Digest,
    pub model_policy_sha256: Sha256Digest,
    pub input_sha256: Sha256Digest,
}

/// Merge or repair that lands after a prior green.
///
/// `prior_revision` is the revision before the integration. It must differ
/// from the request revision. A repair names the original failing check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum IntegrationEvent {
    Merge {
        prior_revision: String,
    },
    Repair {
        prior_revision: String,
        check_id: String,
        signature: String,
    },
}

/// Request the invalidation is judged from. There is no stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidationRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub pins: VerificationPins,
    pub checks: Vec<String>,
    pub integration: Option<IntegrationEvent>,
}

/// How a recorded proof was produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Cached,
    Retest,
    Reuse,
}

/// Every offer class, including claims that are not recorded proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfferKind {
    ModelClaim,
    UncheckedPass,
    Cached,
    Retest,
    Reuse,
}

impl From<RecordKind> for OfferKind {
    fn from(kind: RecordKind) -> Self {
        match kind {
            RecordKind::Cached => Self::Cached,
            RecordKind::Retest => Self::Retest,
            RecordKind::Reuse => Self::Reuse,
        }
    }
}

/// Which slug failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationIdKind {
    Check,
    Origin,
    Replay,
}

/// Recorded bytes for one cached artifact, retest, or unrelated proof.
///
/// Artifact bytes are exact. `evidence` is [`bind_invalidation_evidence`].
/// A cached row and a reuse row record `executed` false. A retest records
/// whether the command actually ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedProof {
    pub origin_check_id: String,
    pub exit_code: i32,
    pub observed_revision: String,
    pub pins: VerificationPins,
    pub executed: bool,
    pub replayed_check: String,
    pub replayed_signature: String,
    pub artifact_bytes: String,
    pub claimed_artifact_sha256: Sha256Digest,
    pub evidence: Sha256Digest,
}

/// Proof offered for one required check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OfferedProof {
    ModelClaim {},
    UncheckedPass {},
    Cached { body: Box<RecordedProof> },
    Retest { body: Box<RecordedProof> },
    Reuse { body: Box<RecordedProof> },
}

/// One offer. `check_id` is the check this proof is asked to cover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofOffer {
    pub check_id: String,
    pub proof: OfferedProof,
}

/// Offers for the request revision. There is no stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidationSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub offers: Vec<ProofOffer>,
}

/// Bytes that [`bind_invalidation_evidence`] hashes.
///
/// Artifact bytes are exact. Revision, ids, and signatures are trimmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidationBind {
    pub revision: String,
    pub check_id: String,
    pub kind: RecordKind,
    pub origin_check_id: String,
    pub exit_code: i32,
    pub pins: VerificationPins,
    pub executed: bool,
    pub replayed_check: String,
    pub replayed_signature: String,
    pub artifact_bytes: String,
}

/// Why the task no longer matches a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationCause {
    Source,
    Dependency,
    UnknownDependencies,
    Config,
    ModelPolicy,
    Inputs,
    Revision,
    Merge,
    Repair,
}

/// Why a check does not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockReason {
    MissingEvidence,
    ModelClaim,
    UncheckedPass,
    Tampered,
    StaleRevision,
    UnboundEvidence,
    SourceChanged,
    DependencyChanged,
    UnknownDependencies,
    ConfigChanged,
    ModelPolicyChanged,
    InputMismatch,
    NotGreen,
    RetestNotExecuted,
    MergeRetestRequired,
    RepairRetestRequired,
    OriginalCaseNotReplayed,
    ReplaySignatureMismatch,
}

/// How one check was satisfied, or why it was not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckDisposition {
    Cached {},
    Retested {},
    Reused { origin_check_id: String },
    Blocked { reason: BlockReason },
}

impl CheckDisposition {
    pub fn is_satisfied(&self) -> bool {
        matches!(
            self,
            Self::Cached {} | Self::Retested {} | Self::Reused { .. }
        )
    }
}

/// One required check, in request order.
///
/// `stale_green` is true when the blocking offer exited 0 for an invalidation
/// reason. A repaired check does not keep that flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckJudgment {
    pub check_id: String,
    pub disposition: CheckDisposition,
    pub causes: Vec<InvalidationCause>,
    pub stale_green: bool,
}

/// Whether every required check is covered by a live proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationCompletion {
    Accepted,
    Blocked,
}

impl InvalidationCompletion {
    pub const fn is_accepted(self) -> bool {
        matches!(self, Self::Accepted)
    }
}

/// Verdict derived again from the request and the offers.
///
/// There is no field for private reasoning. Artifact bytes and signatures
/// stay in the submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InvalidationReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub causes: Vec<InvalidationCause>,
    pub checks: Vec<CheckJudgment>,
    pub completion: InvalidationCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum InvalidationError {
    #[error("unsupported invalidation schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("invalidation revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("invalidation request has no checks")]
    EmptyChecks,
    #[error("{kind:?} id {id:?} is blank or not a slug")]
    InvalidId {
        kind: InvalidationIdKind,
        id: String,
    },
    #[error("duplicate check {0}")]
    DuplicateCheck(String),
    #[error("check {check} offers {kind:?} more than once")]
    DuplicateOffer { check: String, kind: OfferKind },
    #[error("offer cites unknown check {0}")]
    UnknownCheck(String),
    #[error("integration revision is blank")]
    BlankPriorRevision,
    #[error("integration revision {prior} matches the current revision")]
    IntegrationUnchanged { prior: String },
    #[error("repair signature is blank")]
    BlankSignature,
    #[error("check {check} has a blank observed revision")]
    BlankObservedRevision { check: String },
    #[error("check {check} has empty artifact bytes")]
    EmptyArtifact { check: String },
    #[error("check {check} replay is incomplete")]
    IncompleteReplay { check: String },
    #[error("check {check} {kind:?} carries a replay")]
    UnexpectedReplay { check: String, kind: RecordKind },
    #[error("check {check} {kind:?} origin {origin} does not match the check")]
    InconsistentOrigin {
        check: String,
        kind: RecordKind,
        origin: String,
    },
    #[error("reuse for {check} cites itself")]
    NotUnrelated { check: String },
    #[error("check {check} {kind:?} records executed")]
    InconsistentExecution { check: String, kind: RecordKind },
    #[error("failed to serialize canonical invalidation evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of one proof at this revision.
///
/// Artifact bytes are hashed exactly. A different kind, check, origin, pin,
/// exit, execution flag, replay, or revision does not verify against the
/// previous digest.
pub fn bind_invalidation_evidence(
    input: &InvalidationBind,
) -> Result<Sha256Digest, InvalidationError> {
    let canon = evidence_canon(input)?;
    digest_canon(&canon)
}

/// Judge invalidation from `request` again.
///
/// A stored verdict is not an input. A stale green, a missing retest, or a
/// proof whose inputs differ blocks the root.
pub fn judge_verification_invalidation(
    request: &InvalidationRequest,
    submission: &InvalidationSubmission,
) -> Result<InvalidationReport, InvalidationError> {
    let task = normalize_request(request)?;
    if submission.schema_version != SchemaVersion::V1 {
        return Err(InvalidationError::UnsupportedSchema(
            submission.schema_version,
        ));
    }
    if submission.root_task_id != task.root_task_id {
        return Err(InvalidationError::RootMismatch {
            request: task.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let submitted = required_text(&submission.revision).ok_or(InvalidationError::BlankRevision)?;
    if submitted != task.revision {
        return Err(InvalidationError::RevisionMismatch {
            request: task.revision,
            submission: submitted,
        });
    }
    let offers = index_offers(&task, &submission.offers)?;
    let mut checks = Vec::with_capacity(task.checks.len());
    let mut causes = BTreeSet::new();
    for check_id in &task.checks {
        let slot = offers.get(check_id);
        let judgment = judge_check(&task, check_id, slot)?;
        causes.extend(judgment.causes.iter().copied());
        checks.push(judgment);
    }
    let completion = if checks.iter().all(|check| check.disposition.is_satisfied()) {
        InvalidationCompletion::Accepted
    } else {
        InvalidationCompletion::Blocked
    };
    Ok(InvalidationReport {
        root_task_id: task.root_task_id,
        revision: task.revision,
        causes: causes.into_iter().collect(),
        checks,
        completion,
    })
}

struct NormalizedReplay {
    check_id: String,
    signature: String,
}

enum NormalizedIntegration {
    Merge,
    Repair(NormalizedReplay),
}

struct NormalizedTask {
    root_task_id: RootTaskId,
    revision: String,
    pins: VerificationPins,
    checks: Vec<String>,
    integration: Option<NormalizedIntegration>,
}

struct NormalizedProof {
    origin_check_id: String,
    exit_code: i32,
    observed_revision: String,
    pins: VerificationPins,
    executed: bool,
    replayed_check: String,
    replayed_signature: String,
    artifact_bytes: String,
    claimed_artifact_sha256: Sha256Digest,
    evidence: Sha256Digest,
}

#[derive(Default)]
struct RawSlot {
    model_claim: bool,
    unchecked_pass: bool,
    cached: Option<NormalizedProof>,
    retest: Option<NormalizedProof>,
    reuse: Option<NormalizedProof>,
}

enum Judged {
    Live {
        kind: RecordKind,
        origin_check_id: String,
    },
    Blocked {
        reason: BlockReason,
        cause: Option<InvalidationCause>,
        stale_green: bool,
    },
}

struct JudgedSlot {
    model_claim: bool,
    unchecked_pass: bool,
    cached: Option<Judged>,
    retest: Option<Judged>,
    reuse: Option<Judged>,
}

#[derive(Serialize)]
struct EvidenceCanon {
    revision: String,
    check_id: String,
    kind: RecordKind,
    origin_check_id: String,
    exit_code: i32,
    source_sha256: Sha256Digest,
    dependency_sha256: Sha256Digest,
    dependencies_known: bool,
    config_sha256: Sha256Digest,
    model_policy_sha256: Sha256Digest,
    input_sha256: Sha256Digest,
    executed: bool,
    replayed_check: String,
    replayed_signature: String,
    artifact_sha256: Sha256Digest,
}

fn normalize_request(request: &InvalidationRequest) -> Result<NormalizedTask, InvalidationError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(InvalidationError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(InvalidationError::BlankRevision)?;
    let mut checks = Vec::with_capacity(request.checks.len());
    let mut seen = BTreeSet::new();
    for check in &request.checks {
        let id = slug(check).ok_or_else(|| InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: check.trim().to_string(),
        })?;
        if !seen.insert(id.clone()) {
            return Err(InvalidationError::DuplicateCheck(id));
        }
        checks.push(id);
    }
    let integration = normalize_integration(request.integration.as_ref(), &revision, &mut checks)?;
    if checks.is_empty() {
        return Err(InvalidationError::EmptyChecks);
    }
    Ok(NormalizedTask {
        root_task_id: request.root_task_id,
        revision,
        pins: request.pins,
        checks,
        integration,
    })
}

fn normalize_integration(
    event: Option<&IntegrationEvent>,
    revision: &str,
    checks: &mut Vec<String>,
) -> Result<Option<NormalizedIntegration>, InvalidationError> {
    let Some(event) = event else {
        return Ok(None);
    };
    let (prior, repair) = match event {
        IntegrationEvent::Merge { prior_revision } => (prior_revision, None),
        IntegrationEvent::Repair {
            prior_revision,
            check_id,
            signature,
        } => (prior_revision, Some((check_id, signature))),
    };
    let prior = required_text(prior).ok_or(InvalidationError::BlankPriorRevision)?;
    if prior == revision {
        return Err(InvalidationError::IntegrationUnchanged { prior });
    }
    let Some((check_id, signature)) = repair else {
        return Ok(Some(NormalizedIntegration::Merge));
    };
    let check_id = slug(check_id).ok_or_else(|| InvalidationError::InvalidId {
        kind: InvalidationIdKind::Check,
        id: check_id.trim().to_string(),
    })?;
    let signature = required_text(signature).ok_or(InvalidationError::BlankSignature)?;
    if !checks.iter().any(|check| check == &check_id) {
        checks.push(check_id.clone());
    }
    Ok(Some(NormalizedIntegration::Repair(NormalizedReplay {
        check_id,
        signature,
    })))
}

fn index_offers(
    task: &NormalizedTask,
    offers: &[ProofOffer],
) -> Result<BTreeMap<String, RawSlot>, InvalidationError> {
    let known = task.checks.iter().cloned().collect::<BTreeSet<_>>();
    let mut indexed = BTreeMap::<String, RawSlot>::new();
    for offer in offers {
        let check = slug(&offer.check_id).ok_or_else(|| InvalidationError::InvalidId {
            kind: InvalidationIdKind::Check,
            id: offer.check_id.trim().to_string(),
        })?;
        if !known.contains(&check) {
            return Err(InvalidationError::UnknownCheck(check));
        }
        let slot = indexed.entry(check.clone()).or_default();
        match &offer.proof {
            OfferedProof::ModelClaim {} => {
                set_claim(&mut slot.model_claim, &check, OfferKind::ModelClaim)?;
            }
            OfferedProof::UncheckedPass {} => {
                set_claim(&mut slot.unchecked_pass, &check, OfferKind::UncheckedPass)?;
            }
            OfferedProof::Cached { body } => {
                insert_body(slot, &check, RecordKind::Cached, body)?;
            }
            OfferedProof::Retest { body } => {
                insert_body(slot, &check, RecordKind::Retest, body)?;
            }
            OfferedProof::Reuse { body } => {
                insert_body(slot, &check, RecordKind::Reuse, body)?;
            }
        }
    }
    Ok(indexed)
}

fn set_claim(flag: &mut bool, check: &str, kind: OfferKind) -> Result<(), InvalidationError> {
    if *flag {
        return Err(InvalidationError::DuplicateOffer {
            check: check.to_string(),
            kind,
        });
    }
    *flag = true;
    Ok(())
}

fn insert_body(
    slot: &mut RawSlot,
    check: &str,
    kind: RecordKind,
    body: &RecordedProof,
) -> Result<(), InvalidationError> {
    let proof = normalize_proof(check, kind, body)?;
    insert_recorded(slot, check, kind, proof)
}

fn insert_recorded(
    slot: &mut RawSlot,
    check: &str,
    kind: RecordKind,
    proof: NormalizedProof,
) -> Result<(), InvalidationError> {
    let destination = match kind {
        RecordKind::Cached => &mut slot.cached,
        RecordKind::Retest => &mut slot.retest,
        RecordKind::Reuse => &mut slot.reuse,
    };
    if destination.is_some() {
        return Err(InvalidationError::DuplicateOffer {
            check: check.to_string(),
            kind: kind.into(),
        });
    }
    *destination = Some(proof);
    Ok(())
}

fn normalize_proof(
    check: &str,
    kind: RecordKind,
    body: &RecordedProof,
) -> Result<NormalizedProof, InvalidationError> {
    let origin = slug(&body.origin_check_id).ok_or_else(|| InvalidationError::InvalidId {
        kind: InvalidationIdKind::Origin,
        id: body.origin_check_id.trim().to_string(),
    })?;
    let observed = required_text(&body.observed_revision).ok_or_else(|| {
        InvalidationError::BlankObservedRevision {
            check: check.to_string(),
        }
    })?;
    if body.artifact_bytes.is_empty() {
        return Err(InvalidationError::EmptyArtifact {
            check: check.to_string(),
        });
    }
    let (replayed_check, replayed_signature) =
        normalize_replay(check, &body.replayed_check, &body.replayed_signature)?;
    match kind {
        RecordKind::Cached | RecordKind::Retest if origin != check => {
            return Err(InvalidationError::InconsistentOrigin {
                check: check.to_string(),
                kind,
                origin,
            });
        }
        RecordKind::Reuse if origin == check => {
            return Err(InvalidationError::NotUnrelated {
                check: check.to_string(),
            });
        }
        RecordKind::Cached | RecordKind::Retest | RecordKind::Reuse => {}
    }
    if matches!(kind, RecordKind::Cached | RecordKind::Reuse) && body.executed {
        return Err(InvalidationError::InconsistentExecution {
            check: check.to_string(),
            kind,
        });
    }
    if matches!(kind, RecordKind::Cached | RecordKind::Reuse) && !replayed_check.is_empty() {
        return Err(InvalidationError::UnexpectedReplay {
            check: check.to_string(),
            kind,
        });
    }
    Ok(NormalizedProof {
        origin_check_id: origin,
        exit_code: body.exit_code,
        observed_revision: observed,
        pins: body.pins,
        executed: body.executed,
        replayed_check,
        replayed_signature,
        artifact_bytes: body.artifact_bytes.clone(),
        claimed_artifact_sha256: body.claimed_artifact_sha256,
        evidence: body.evidence,
    })
}

fn normalize_replay(
    check: &str,
    replayed_check: &str,
    replayed_signature: &str,
) -> Result<(String, String), InvalidationError> {
    let replay_id = replayed_check.trim();
    let signature = replayed_signature.trim();
    if replay_id.is_empty() && signature.is_empty() {
        return Ok((String::new(), String::new()));
    }
    if replay_id.is_empty() || signature.is_empty() {
        return Err(InvalidationError::IncompleteReplay {
            check: check.to_string(),
        });
    }
    let replay_id = slug(replay_id).ok_or_else(|| InvalidationError::InvalidId {
        kind: InvalidationIdKind::Replay,
        id: replay_id.to_string(),
    })?;
    Ok((replay_id, signature.to_string()))
}

fn judge_check(
    task: &NormalizedTask,
    check_id: &str,
    slot: Option<&RawSlot>,
) -> Result<CheckJudgment, InvalidationError> {
    let judged = judge_slot(task, check_id, slot)?;
    if judged.model_claim {
        return Ok(finish(
            task,
            blocked_judgment(check_id, BlockReason::ModelClaim, false),
        ));
    }
    if judged.unchecked_pass {
        return Ok(finish(
            task,
            blocked_judgment(check_id, BlockReason::UncheckedPass, false),
        ));
    }
    let judgment = if task.integration.is_some() {
        judge_integrated(task, check_id, &judged)
    } else {
        judge_open(check_id, &judged)
    };
    Ok(finish(task, judgment))
}

fn judge_slot(
    task: &NormalizedTask,
    check_id: &str,
    slot: Option<&RawSlot>,
) -> Result<JudgedSlot, InvalidationError> {
    let Some(slot) = slot else {
        return Ok(JudgedSlot {
            model_claim: false,
            unchecked_pass: false,
            cached: None,
            retest: None,
            reuse: None,
        });
    };
    Ok(JudgedSlot {
        model_claim: slot.model_claim,
        unchecked_pass: slot.unchecked_pass,
        cached: slot
            .cached
            .as_ref()
            .map(|proof| judge_recorded(task, check_id, RecordKind::Cached, proof))
            .transpose()?,
        retest: slot
            .retest
            .as_ref()
            .map(|proof| judge_recorded(task, check_id, RecordKind::Retest, proof))
            .transpose()?,
        reuse: slot
            .reuse
            .as_ref()
            .map(|proof| judge_recorded(task, check_id, RecordKind::Reuse, proof))
            .transpose()?,
    })
}

fn judge_open(check_id: &str, slot: &JudgedSlot) -> CheckJudgment {
    if let Some(retest) = &slot.retest {
        return from_chosen(check_id, retest, slot);
    }
    if let Some(cached) = &slot.cached
        && cached.is_live()
    {
        return from_chosen(check_id, cached, slot);
    }
    if let Some(reuse) = &slot.reuse
        && reuse.is_live()
    {
        return from_chosen(check_id, reuse, slot);
    }
    if let Some(cached) = &slot.cached {
        return from_chosen(check_id, cached, slot);
    }
    if let Some(reuse) = &slot.reuse {
        return from_chosen(check_id, reuse, slot);
    }
    blocked_judgment(check_id, BlockReason::MissingEvidence, false)
}

fn judge_integrated(task: &NormalizedTask, check_id: &str, slot: &JudgedSlot) -> CheckJudgment {
    let Some(retest) = &slot.retest else {
        return blocked_judgment(check_id, retest_required(task), any_green(slot));
    };
    from_chosen(check_id, retest, slot)
}

fn from_chosen(check_id: &str, chosen: &Judged, slot: &JudgedSlot) -> CheckJudgment {
    CheckJudgment {
        check_id: check_id.to_string(),
        disposition: disposition_of(chosen),
        causes: causes_for(chosen, slot).into_iter().collect(),
        stale_green: chosen.stale_green(),
    }
}

fn blocked_judgment(check_id: &str, reason: BlockReason, stale_green: bool) -> CheckJudgment {
    let mut causes = BTreeSet::new();
    if let Some(cause) = cause_of(reason) {
        causes.insert(cause);
    }
    CheckJudgment {
        check_id: check_id.to_string(),
        disposition: CheckDisposition::Blocked { reason },
        causes: causes.into_iter().collect(),
        stale_green,
    }
}

fn finish(task: &NormalizedTask, mut judgment: CheckJudgment) -> CheckJudgment {
    if let Some(cause) = integration_cause(task) {
        let mut causes = judgment.causes.into_iter().collect::<BTreeSet<_>>();
        causes.insert(cause);
        judgment.causes = causes.into_iter().collect();
    }
    judgment
}

fn causes_for(chosen: &Judged, slot: &JudgedSlot) -> BTreeSet<InvalidationCause> {
    let mut causes = BTreeSet::new();
    if matches!(
        chosen,
        Judged::Live {
            kind: RecordKind::Retest | RecordKind::Reuse,
            ..
        }
    ) {
        add_cause(&mut causes, slot.cached.as_ref());
        add_cause(&mut causes, slot.retest.as_ref());
        add_cause(&mut causes, slot.reuse.as_ref());
    } else if let Some(cause) = chosen.cause() {
        causes.insert(cause);
    }
    causes
}

fn add_cause(causes: &mut BTreeSet<InvalidationCause>, judged: Option<&Judged>) {
    if let Some(cause) = judged.and_then(Judged::cause) {
        causes.insert(cause);
    }
}

fn disposition_of(judged: &Judged) -> CheckDisposition {
    match judged {
        Judged::Live {
            kind: RecordKind::Cached,
            ..
        } => CheckDisposition::Cached {},
        Judged::Live {
            kind: RecordKind::Retest,
            ..
        } => CheckDisposition::Retested {},
        Judged::Live {
            kind: RecordKind::Reuse,
            origin_check_id,
        } => CheckDisposition::Reused {
            origin_check_id: origin_check_id.clone(),
        },
        Judged::Blocked { reason, .. } => CheckDisposition::Blocked { reason: *reason },
    }
}

fn judge_recorded(
    task: &NormalizedTask,
    check_id: &str,
    kind: RecordKind,
    proof: &NormalizedProof,
) -> Result<Judged, InvalidationError> {
    if proof.claimed_artifact_sha256 != content_sha256(proof.artifact_bytes.as_bytes()) {
        return Ok(Judged::blocked(BlockReason::Tampered, proof.exit_code));
    }
    if proof.observed_revision != task.revision {
        return Ok(Judged::blocked(BlockReason::StaleRevision, proof.exit_code));
    }
    let digest = evidence_digest(task, check_id, kind, proof)?;
    if proof.evidence != digest {
        return Ok(Judged::blocked(
            BlockReason::UnboundEvidence,
            proof.exit_code,
        ));
    }
    if kind == RecordKind::Retest && !proof.executed {
        return Ok(Judged::blocked(
            BlockReason::RetestNotExecuted,
            proof.exit_code,
        ));
    }
    if let Some(reason) = pin_reason(kind, &task.pins, &proof.pins) {
        return Ok(Judged::blocked(reason, proof.exit_code));
    }
    if proof.exit_code != 0 {
        return Ok(Judged::blocked(BlockReason::NotGreen, proof.exit_code));
    }
    if let Some(reason) = replay_reason(task, check_id, kind, proof) {
        return Ok(Judged::blocked(reason, proof.exit_code));
    }
    Ok(Judged::Live {
        kind,
        origin_check_id: proof.origin_check_id.clone(),
    })
}

fn pin_reason(
    kind: RecordKind,
    task: &VerificationPins,
    proof: &VerificationPins,
) -> Option<BlockReason> {
    if task.source_sha256 != proof.source_sha256 {
        return Some(BlockReason::SourceChanged);
    }
    if let Some(reason) = dependency_reason(kind, task, proof) {
        return Some(reason);
    }
    if task.config_sha256 != proof.config_sha256 {
        return Some(BlockReason::ConfigChanged);
    }
    if task.model_policy_sha256 != proof.model_policy_sha256 {
        return Some(BlockReason::ModelPolicyChanged);
    }
    if task.input_sha256 != proof.input_sha256 {
        return Some(BlockReason::InputMismatch);
    }
    None
}

fn dependency_reason(
    kind: RecordKind,
    task: &VerificationPins,
    proof: &VerificationPins,
) -> Option<BlockReason> {
    match kind {
        RecordKind::Retest => retest_dependency(task, proof),
        RecordKind::Cached | RecordKind::Reuse => reused_dependency(task, proof),
    }
}

fn retest_dependency(task: &VerificationPins, proof: &VerificationPins) -> Option<BlockReason> {
    if task.dependencies_known != proof.dependencies_known {
        return Some(BlockReason::UnknownDependencies);
    }
    if task.dependencies_known && task.dependency_sha256 != proof.dependency_sha256 {
        return Some(BlockReason::DependencyChanged);
    }
    None
}

fn reused_dependency(task: &VerificationPins, proof: &VerificationPins) -> Option<BlockReason> {
    if !task.dependencies_known || !proof.dependencies_known {
        return Some(BlockReason::UnknownDependencies);
    }
    if task.dependency_sha256 != proof.dependency_sha256 {
        return Some(BlockReason::DependencyChanged);
    }
    None
}

fn replay_reason(
    task: &NormalizedTask,
    check_id: &str,
    kind: RecordKind,
    proof: &NormalizedProof,
) -> Option<BlockReason> {
    let Some(NormalizedIntegration::Repair(replay)) = &task.integration else {
        return None;
    };
    if kind != RecordKind::Retest || check_id != replay.check_id {
        return None;
    }
    if proof.replayed_check != replay.check_id {
        return Some(BlockReason::OriginalCaseNotReplayed);
    }
    if proof.replayed_signature != replay.signature {
        return Some(BlockReason::ReplaySignatureMismatch);
    }
    None
}

fn evidence_digest(
    task: &NormalizedTask,
    check_id: &str,
    kind: RecordKind,
    proof: &NormalizedProof,
) -> Result<Sha256Digest, InvalidationError> {
    bind_invalidation_evidence(&InvalidationBind {
        revision: task.revision.clone(),
        check_id: check_id.to_string(),
        kind,
        origin_check_id: proof.origin_check_id.clone(),
        exit_code: proof.exit_code,
        pins: proof.pins,
        executed: proof.executed,
        replayed_check: proof.replayed_check.clone(),
        replayed_signature: proof.replayed_signature.clone(),
        artifact_bytes: proof.artifact_bytes.clone(),
    })
}

fn evidence_canon(input: &InvalidationBind) -> Result<EvidenceCanon, InvalidationError> {
    let revision = required_text(&input.revision).ok_or(InvalidationError::BlankRevision)?;
    let check_id = slug(&input.check_id).ok_or_else(|| InvalidationError::InvalidId {
        kind: InvalidationIdKind::Check,
        id: input.check_id.trim().to_string(),
    })?;
    let origin_check_id =
        slug(&input.origin_check_id).ok_or_else(|| InvalidationError::InvalidId {
            kind: InvalidationIdKind::Origin,
            id: input.origin_check_id.trim().to_string(),
        })?;
    if input.artifact_bytes.is_empty() {
        return Err(InvalidationError::EmptyArtifact { check: check_id });
    }
    let (replayed_check, replayed_signature) =
        normalize_replay(&check_id, &input.replayed_check, &input.replayed_signature)?;
    Ok(EvidenceCanon {
        revision,
        check_id,
        kind: input.kind,
        origin_check_id,
        exit_code: input.exit_code,
        source_sha256: input.pins.source_sha256,
        dependency_sha256: input.pins.dependency_sha256,
        dependencies_known: input.pins.dependencies_known,
        config_sha256: input.pins.config_sha256,
        model_policy_sha256: input.pins.model_policy_sha256,
        input_sha256: input.pins.input_sha256,
        executed: input.executed,
        replayed_check,
        replayed_signature,
        artifact_sha256: content_sha256(input.artifact_bytes.as_bytes()),
    })
}

fn retest_required(task: &NormalizedTask) -> BlockReason {
    match task.integration {
        Some(NormalizedIntegration::Repair(_)) => BlockReason::RepairRetestRequired,
        Some(NormalizedIntegration::Merge) | None => BlockReason::MergeRetestRequired,
    }
}

fn integration_cause(task: &NormalizedTask) -> Option<InvalidationCause> {
    match task.integration {
        Some(NormalizedIntegration::Merge) => Some(InvalidationCause::Merge),
        Some(NormalizedIntegration::Repair(_)) => Some(InvalidationCause::Repair),
        None => None,
    }
}

fn any_green(slot: &JudgedSlot) -> bool {
    slot.cached.as_ref().is_some_and(Judged::counts_as_green)
        || slot.reuse.as_ref().is_some_and(Judged::counts_as_green)
}

const fn cause_of(reason: BlockReason) -> Option<InvalidationCause> {
    match reason {
        BlockReason::StaleRevision => Some(InvalidationCause::Revision),
        BlockReason::SourceChanged => Some(InvalidationCause::Source),
        BlockReason::DependencyChanged => Some(InvalidationCause::Dependency),
        BlockReason::UnknownDependencies => Some(InvalidationCause::UnknownDependencies),
        BlockReason::ConfigChanged => Some(InvalidationCause::Config),
        BlockReason::ModelPolicyChanged => Some(InvalidationCause::ModelPolicy),
        BlockReason::InputMismatch => Some(InvalidationCause::Inputs),
        BlockReason::MergeRetestRequired => Some(InvalidationCause::Merge),
        BlockReason::RepairRetestRequired => Some(InvalidationCause::Repair),
        BlockReason::MissingEvidence
        | BlockReason::ModelClaim
        | BlockReason::UncheckedPass
        | BlockReason::Tampered
        | BlockReason::UnboundEvidence
        | BlockReason::NotGreen
        | BlockReason::RetestNotExecuted
        | BlockReason::OriginalCaseNotReplayed
        | BlockReason::ReplaySignatureMismatch => None,
    }
}

const fn marks_stale_green(reason: BlockReason) -> bool {
    matches!(
        reason,
        BlockReason::StaleRevision
            | BlockReason::SourceChanged
            | BlockReason::DependencyChanged
            | BlockReason::UnknownDependencies
            | BlockReason::ConfigChanged
            | BlockReason::ModelPolicyChanged
            | BlockReason::InputMismatch
            | BlockReason::MergeRetestRequired
            | BlockReason::RepairRetestRequired
    )
}

impl Judged {
    fn blocked(reason: BlockReason, exit_code: i32) -> Self {
        Self::Blocked {
            reason,
            cause: cause_of(reason),
            stale_green: exit_code == 0 && marks_stale_green(reason),
        }
    }

    fn is_live(&self) -> bool {
        matches!(self, Self::Live { .. })
    }

    fn stale_green(&self) -> bool {
        matches!(
            self,
            Self::Blocked {
                stale_green: true,
                ..
            }
        )
    }

    fn counts_as_green(&self) -> bool {
        self.is_live() || self.stale_green()
    }

    fn cause(&self) -> Option<InvalidationCause> {
        match self {
            Self::Blocked { cause, .. } => *cause,
            Self::Live { .. } => None,
        }
    }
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

fn digest_canon(canon: &impl Serialize) -> Result<Sha256Digest, InvalidationError> {
    crate::canon::canonical_sha256(canon)
        .map_err(|error| InvalidationError::CanonicalSerialization(error.to_string()))
}
