//! Apply cooperative patches on the partition owner's behalf and verify the result.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::candidate::{normalize_files, normalize_path};
use crate::{
    AgentBus, AgentBusError, AgentCapability, BaselineSnapshot, CandidateError, CapabilityLease,
    CoordinatorError, IndependentEvaluator, PartitionEditGate, PartitionError, PartitionGraph,
    PartitionUnitId, ProbeResult, SessionId, Sha256Digest, SwarmCoordinator, UtcTimestamp,
    candidate_workspace_digest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollaborativePatch {
    pub path: String,
    /// Exact bytes the author worked from. None represents an absent file.
    pub base: Option<Vec<u8>>,
    /// Full replacement. None removes the file.
    pub replacement: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMerge {
    pub files: BTreeMap<String, Vec<u8>>,
    pub workspace_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub harness_digest: Sha256Digest,
    pub probes: Vec<ProbeResult>,
}

#[derive(Debug, Error)]
pub enum MergeError {
    #[error(transparent)]
    Coordinator(#[from] CoordinatorError),
    #[error(transparent)]
    Partition(#[from] PartitionError),
    #[error(transparent)]
    Bus(#[from] AgentBusError),
    #[error(transparent)]
    Snapshot(#[from] CandidateError),
    #[error("only cooperative implementation supports collaborative merge")]
    NotCooperative,
    #[error("merge does not match the coordinator's active session")]
    ScopeMismatch,
    #[error("unit {unit} requires a live worker in slot {slot}")]
    WrongWorker { unit: PartitionUnitId, slot: u32 },
    #[error("batch contains more than one patch for {0}")]
    DuplicatePath(String),
    #[error("patch for {0} has a stale base")]
    StaleBase(String),
    #[error("file {0} has a parent that is also a file")]
    PathCollision(String),
    #[error("merge still has unfinished partition units")]
    Unfinished,
    #[error("aggregate snapshot failed final verification")]
    VerificationFailed { probes: Vec<ProbeResult> },
}

/// Staged cooperative workspace owned by one coordinator. Workers submit
/// one batch per unit. A dedicated merge unit can inspect the staged bytes,
/// reconcile competing proposals, and submit against the current base.
#[derive(Debug)]
pub struct CollaborativeMerge {
    session: SessionId,
    gate: PartitionEditGate<'static>,
    files: BTreeMap<String, Vec<u8>>,
    evaluator: IndependentEvaluator,
}

impl CollaborativeMerge {
    pub(crate) fn open(
        session: SessionId,
        graph: PartitionGraph,
        baseline: &BaselineSnapshot,
        evaluator: IndependentEvaluator,
    ) -> Result<Self, MergeError> {
        let files = normalize_files(&baseline.files)?;
        check_file_tree(&files)?;
        Ok(Self {
            session,
            gate: graph.into_edit_gate(),
            files,
            evaluator,
        })
    }

    pub fn graph(&self) -> &PartitionGraph {
        self.gate.graph()
    }

    pub fn staged_files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    pub fn ready_units(&self) -> Vec<PartitionUnitId> {
        self.gate.ready()
    }

    /// Reject the entire batch if a worker, path, dependency, or base is wrong.
    /// An empty batch completes a unit whose work requires no file changes.
    /// Submission is a mutating swarm action, so the worker lease must carry
    /// [`AgentCapability::Act`] in addition to holding the unit's slot.
    pub fn submit(
        &mut self,
        coordinator: &SwarmCoordinator,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        unit: &PartitionUnitId,
        patches: &[CollaborativePatch],
    ) -> Result<(), MergeError> {
        coordinator.authorize_merge_session(self.session)?;
        let worker = bus.authorize_capability(lease, now, AgentCapability::Act)?;
        let owner = self
            .graph()
            .owner(unit)
            .ok_or_else(|| PartitionError::UnknownUnit(unit.clone()))?;
        if !coordinator.holds_slot(owner.slot, worker) {
            return Err(MergeError::WrongWorker {
                unit: unit.clone(),
                slot: owner.slot,
            });
        }
        let mut paths = BTreeSet::new();
        let mut staged = self.files.clone();
        for patch in patches {
            if patch.path.trim() != patch.path {
                return Err(PartitionError::InvalidSurface.into());
            }
            let path = normalize_path(&patch.path)?;
            if !paths.insert(path.clone()) {
                return Err(MergeError::DuplicatePath(path));
            }
            self.gate.authorize_edit(unit, &path)?;
            if self.files.get(&path) != patch.base.as_ref() {
                return Err(MergeError::StaleBase(path));
            }
            match &patch.replacement {
                Some(bytes) => {
                    staged.insert(path, bytes.clone());
                }
                None => {
                    staged.remove(&path);
                }
            }
        }
        check_file_tree(&staged)?;
        self.gate.complete(unit)?;
        self.files = staged;
        Ok(())
    }

    /// Only the coordinator can accept a complete snapshot. Run the pinned
    /// harness on the combined bytes and bind the proof to their digest.
    pub fn finalize(
        &self,
        coordinator: &mut SwarmCoordinator,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<VerifiedMerge, MergeError> {
        coordinator.authorize_merge_session(self.session)?;
        coordinator.authorize_coordinator(bus, lease, now)?;
        if !self.gate.is_complete() {
            return Err(MergeError::Unfinished);
        }
        let probes = self
            .evaluator
            .verify_merged_snapshot(&self.files)
            .map_err(|probes| MergeError::VerificationFailed { probes })?;
        coordinator.record_verified_merge();
        Ok(VerifiedMerge {
            files: self.files.clone(),
            workspace_digest: candidate_workspace_digest(&self.files),
            contract_digest: self.evaluator.contract_digest(),
            harness_digest: self.evaluator.harness_digest(),
            probes,
        })
    }
}

fn check_file_tree(files: &BTreeMap<String, Vec<u8>>) -> Result<(), MergeError> {
    for path in files.keys() {
        if path
            .match_indices('/')
            .any(|(index, _)| files.contains_key(&path[..index]))
        {
            return Err(MergeError::PathCollision(path.clone()));
        }
    }
    Ok(())
}
