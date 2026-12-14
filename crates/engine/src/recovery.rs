//! Reconcile a killed tool or merge before the same attempt continues.
//!
//! A flight is recorded before the side effect. Recovery then compares the
//! caller's workspace with the bytes that were actually retained.
//!
//! Resume requires every one of these:
//! - the flight has a visible artifact digest
//! - that digest is in the observation and the stored bytes hash to it
//! - the workspace fingerprint is [`binding_fingerprint`] of the observed
//!   revision and that digest
//! - a diff, when present, is that same artifact
//! - the observation is not the workspace recorded before the effect
//!
//! Otherwise the attempt stays running and the effect is not started again.
//! No visible digest plus the original workspace is an unwritten hold. Any
//! other disagreement is divergent. Both refuse reexecution. A dispatched
//! attempt with no flight stays running and is not resumed. Orphan leases,
//! which no schedule row and no consumed dispatch own, are released.

use std::collections::HashSet;

use arma_domain::{
    AttemptId, HandoffChanges, HandoffRevision, HandoffWorkspace, LeaseId, RootTaskId,
    Sha256Digest, StrategyNodeId,
};
use arma_store::{
    FlightKind, FlightOpen, FlightRecord, FlightStatus, RunningAttempt, Store, StoreError,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Injected kill after the flight is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightInterrupt {
    /// Before the tool runs.
    DuringTool,
    /// After the tool bytes are retained, before the flight is committed.
    AfterToolVisible,
    /// Before merge reverify commands run.
    DuringMerge,
    /// After merge evidence is retained, before the flight is committed.
    AfterMergeVisible,
}

/// What the caller can see after a restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryObservation {
    pub workspace: HandoffWorkspace,
    pub artifact_digests: Vec<Sha256Digest>,
}

/// Whether the caller may perform the effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectAdmission {
    /// First opening. Perform the effect once.
    Proceed,
    /// State already agrees. Do not perform the effect.
    Skip,
}

/// Why an in-flight effect is not resumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectDecision {
    /// Artifact digest and workspace revision agree. Continue without the effect.
    Resume,
    /// The write is not visible and the workspace is unchanged.
    HoldUnwritten,
    /// The workspace and the artifact do not agree.
    Divergent,
}

/// One dispatched attempt after recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InFlightRecovery {
    pub node: StrategyNodeId,
    pub attempt: AttemptId,
    pub lease: LeaseId,
    pub native: bool,
    /// True only when every flight for this attempt resumed.
    pub resume: bool,
}

/// One tool or merge flight after recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectRecovery {
    pub kind: FlightKind,
    pub node: StrategyNodeId,
    pub attempt: AttemptId,
    pub idempotency_key: String,
    pub decision: EffectDecision,
}

/// Orphan leases released, dispatched attempts, and flight decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryReport {
    pub orphans_released: Vec<AttemptId>,
    pub in_flight: Vec<InFlightRecovery>,
    pub effects: Vec<EffectRecovery>,
}

/// Bytes of a reconciled flight. The subject is the tool path or merge node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciledWrite {
    pub subject: String,
    pub digest: Sha256Digest,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("uncertain effect is still open and was not reexecuted")]
    Blocked,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Workspace with no commit and a zero fingerprint. Callers that have not
/// observed a revision yet still record a flight against it.
pub fn unborn_workspace() -> HandoffWorkspace {
    HandoffWorkspace {
        revision: HandoffRevision::Unborn,
        fingerprint: Sha256Digest([0; 32]),
        changes: HandoffChanges::Clean,
    }
}

/// Fingerprint that binds a workspace revision to one artifact digest.
pub fn binding_fingerprint(revision: &HandoffRevision, digest: Sha256Digest) -> Sha256Digest {
    let mut payload = Vec::new();
    match revision {
        HandoffRevision::Unborn => payload.extend_from_slice(b"unborn"),
        HandoffRevision::Commit { object_id } => {
            payload.extend_from_slice(b"commit");
            payload.push(0);
            payload.extend_from_slice(object_id.as_bytes());
        }
    }
    payload.push(0);
    payload.extend_from_slice(&digest.0);
    Sha256Digest(Sha256::digest(payload).into())
}

/// Stable identity for one tool call or merge inputs.
pub fn effect_key(material: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(material);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

/// Open the flight, or refuse a second execution.
pub fn admit_effect(
    store: &mut Store,
    open: &FlightOpen,
) -> Result<EffectAdmission, RecoveryError> {
    match store.admit_flight(open)? {
        arma_store::FlightGate::Proceed => Ok(EffectAdmission::Proceed),
        arma_store::FlightGate::Skip => Ok(EffectAdmission::Skip),
        arma_store::FlightGate::Blocked => Err(RecoveryError::Blocked),
    }
}

/// Release orphan leases and decide each uncertain flight from `observation`.
/// Dispatched work stays running. This does not grant a new lease.
pub fn reconcile(
    store: &mut Store,
    root_task_id: RootTaskId,
    observation: &RecoveryObservation,
) -> Result<RecoveryReport, RecoveryError> {
    let orphans_released = store.release_unowned_leases(root_task_id)?;
    let running = store.running_attempts(root_task_id)?;
    let running_ids: HashSet<AttemptId> =
        running.iter().map(|attempt| attempt.attempt_id).collect();
    let mut effects = Vec::new();
    for flight in store.schedule_flights(root_task_id)? {
        if !uncertain(&flight, &running_ids) {
            continue;
        }
        let decision = classify(store, &flight, observation)?;
        let status = match decision {
            EffectDecision::Resume => FlightStatus::Reconciled,
            EffectDecision::HoldUnwritten => FlightStatus::Open,
            EffectDecision::Divergent => FlightStatus::Divergent,
        };
        store.set_flight_status(flight.attempt_id, &flight.idempotency_key, status)?;
        effects.push(EffectRecovery {
            kind: flight.kind,
            node: flight.node_id,
            attempt: flight.attempt_id,
            idempotency_key: flight.idempotency_key,
            decision,
        });
    }
    let in_flight = running
        .into_iter()
        .map(|attempt| inflight(attempt, &effects))
        .collect();
    Ok(RecoveryReport {
        orphans_released,
        in_flight,
        effects,
    })
}

/// Bytes retained for a flight whose digest and workspace revision agree.
pub fn reconciled_bytes(
    store: &Store,
    attempt_id: AttemptId,
    idempotency_key: &str,
) -> Result<ReconciledWrite, RecoveryError> {
    let Some(flight) = store.flight(attempt_id, idempotency_key)? else {
        return Err(StoreError::InvalidSchedule.into());
    };
    if flight.status != FlightStatus::Reconciled {
        return Err(StoreError::InvalidSchedule.into());
    }
    let digest = flight.visible_digest.ok_or(StoreError::InvalidSchedule)?;
    let byte_length = flight.visible_bytes.ok_or(StoreError::InvalidSchedule)?;
    let Some(bytes) = read_intact(store, digest, byte_length)? else {
        return Err(StoreError::InvalidSchedule.into());
    };
    Ok(ReconciledWrite {
        subject: flight.subject,
        digest,
        bytes,
    })
}

fn uncertain(flight: &FlightRecord, running: &HashSet<AttemptId>) -> bool {
    match flight.status {
        FlightStatus::Open | FlightStatus::Divergent | FlightStatus::Reconciled => true,
        FlightStatus::Committed => running.contains(&flight.attempt_id),
    }
}

fn inflight(attempt: RunningAttempt, effects: &[EffectRecovery]) -> InFlightRecovery {
    let related: Vec<_> = effects
        .iter()
        .filter(|effect| effect.attempt == attempt.attempt_id)
        .collect();
    let resume = !related.is_empty()
        && related
            .iter()
            .all(|effect| effect.decision == EffectDecision::Resume);
    InFlightRecovery {
        node: attempt.node_id,
        attempt: attempt.attempt_id,
        lease: attempt.lease_id,
        native: attempt.native,
        resume,
    }
}

fn classify(
    store: &Store,
    flight: &FlightRecord,
    observation: &RecoveryObservation,
) -> Result<EffectDecision, RecoveryError> {
    let Some(digest) = flight.visible_digest else {
        return Ok(
            if flight.before.matches_observation(&observation.workspace) {
                EffectDecision::HoldUnwritten
            } else {
                EffectDecision::Divergent
            },
        );
    };
    let byte_length = flight.visible_bytes.ok_or(StoreError::InvalidSchedule)?;
    let listed = observation.artifact_digests.contains(&digest);
    let intact = read_intact(store, digest, byte_length)?.is_some();
    let bound = observation.workspace.fingerprint
        == binding_fingerprint(&observation.workspace.revision, digest);
    let changes_ok = match &observation.workspace.changes {
        HandoffChanges::Clean => true,
        HandoffChanges::Diff { artifact } => {
            artifact.digest == digest && artifact.byte_length == byte_length
        }
    };
    let moved = !flight.before.matches_observation(&observation.workspace);
    if listed && intact && bound && changes_ok && moved {
        Ok(EffectDecision::Resume)
    } else {
        Ok(EffectDecision::Divergent)
    }
}

fn read_intact(
    store: &Store,
    digest: Sha256Digest,
    byte_length: u64,
) -> Result<Option<Vec<u8>>, StoreError> {
    let references = match store.artifact_metadata(digest) {
        Ok(references) => references,
        Err(StoreError::ArtifactPurged(_) | StoreError::ArtifactNotRegistered(_)) => {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    for artifact in references
        .into_iter()
        .filter(|artifact| artifact.byte_length == byte_length)
    {
        match store.read_artifact(&artifact) {
            Ok(bytes)
                if bytes.len() as u64 == byte_length
                    && Sha256Digest(Sha256::digest(&bytes).into()) == digest =>
            {
                return Ok(Some(bytes));
            }
            Ok(_) => {}
            Err(
                StoreError::ArtifactIntegrity(_)
                | StoreError::ArtifactPurged(_)
                | StoreError::ArtifactNotRegistered(_),
            ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}
