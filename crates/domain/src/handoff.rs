//! Versioned, content-addressed continuation records.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterion, ArtifactRef, AttemptId, DecisionRecord, LeaseId, ProjectId, RootTaskId,
    SchemaVersion, Sha256Digest, TaskState, UtcTimestamp, WorkUnit, WorkUnitId, digest_payload,
};

pub const HANDOFF_MEDIA_TYPE: &str = "application/vnd.arma.handoff+json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffTarget {
    pub project: ProjectId,
    pub root_task: RootTaskId,
    pub work_unit: WorkUnitId,
    pub attempt: AttemptId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffTask {
    pub objective: String,
    pub acceptance_criteria: Vec<AcceptanceCriterion>,
    pub completed: Vec<WorkUnit>,
    pub pending: Vec<HandoffWork>,
    /// Journal order preserves the history of superseding decisions.
    pub decisions: Vec<DecisionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffWork {
    pub unit: WorkUnit,
    pub state: TaskState,
}

/// Coordinator-supplied facts that do not yet have dedicated journal projections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffNotes {
    pub requirements: Vec<String>,
    pub unresolved_issues: Vec<String>,
    pub evidence: Vec<ArtifactRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandoffRevision {
    Unborn,
    Commit { object_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HandoffChanges {
    Clean,
    /// Retained change data for the captured worktree, supplied by the coordinator.
    Diff {
        artifact: ArtifactRef,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffWorkspace {
    pub revision: HandoffRevision,
    /// Fingerprint covers the complete worktree observation including untracked files.
    pub fingerprint: Sha256Digest,
    pub changes: HandoffChanges,
}

impl HandoffWorkspace {
    pub fn matches_observation(&self, current: &Self) -> bool {
        self.revision == current.revision
            && self.fingerprint == current.fingerprint
            && match (&self.changes, &current.changes) {
                (HandoffChanges::Clean, HandoffChanges::Clean) => true,
                (HandoffChanges::Diff { artifact: a }, HandoffChanges::Diff { artifact: b }) => {
                    a.digest == b.digest && a.byte_length == b.byte_length
                }
                _ => false,
            }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "record",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum HandoffLease {
    Unleased,
    Held(HandoffLeaseRecord),
    Expired(HandoffLeaseRecord),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffLeaseRecord {
    pub id: LeaseId,
    pub worker: String,
    pub acquired_at: UtcTimestamp,
    pub heartbeat_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    pub schema_version: SchemaVersion,
    pub target: HandoffTarget,
    /// Last committed journal position in the root task stream at capture.
    pub journal_position: u64,
    pub task: HandoffTask,
    pub notes: HandoffNotes,
    pub workspace: HandoffWorkspace,
    pub lease: HandoffLease,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedHandoff {
    pub bytes: Vec<u8>,
    pub digest: Sha256Digest,
}

#[derive(Debug, Error)]
pub enum HandoffError {
    #[error("handoff does not match its recorded digest")]
    DigestMismatch,
    #[error("handoff JSON does not match the supported format")]
    Json(#[from] serde_json::Error),
    #[error("handoff has an unsupported schema version")]
    Version,
    #[error("handoff field {0} is incomplete or inconsistent")]
    Incomplete(&'static str),
    #[error("handoff targets a different project, task, work unit, or attempt")]
    Target,
    #[error("handoff workspace has changed")]
    WorkspaceChanged,
    #[error("handoff task journal or recorded task state has changed")]
    TaskChanged,
    #[error("handoff lease state has changed")]
    LeaseChanged,
}

impl Handoff {
    pub fn encode(&self) -> Result<SealedHandoff, HandoffError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        Ok(SealedHandoff {
            digest: digest_payload(&bytes),
            bytes,
        })
    }

    /// Verify the exact serialized bytes. The store additionally checks current
    /// workspace, task and lease state when restoring for continuation.
    pub fn decode(bytes: &[u8], expected_digest: Sha256Digest) -> Result<Self, HandoffError> {
        if digest_payload(bytes) != expected_digest {
            return Err(HandoffError::DigestMismatch);
        }
        let handoff: Self = serde_json::from_slice(bytes)?;
        handoff.validate()?;
        Ok(handoff)
    }

    fn validate(&self) -> Result<(), HandoffError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(HandoffError::Version);
        }
        if self.journal_position == 0 || self.task.objective.trim().is_empty() {
            return Err(HandoffError::Incomplete("task"));
        }
        if self
            .notes
            .requirements
            .iter()
            .chain(&self.notes.unresolved_issues)
            .any(|text| text.trim().is_empty())
        {
            return Err(HandoffError::Incomplete("notes"));
        }

        let root = self.target.root_task;
        let units: Vec<_> = self
            .task
            .completed
            .iter()
            .chain(self.task.pending.iter().map(|work| &work.unit))
            .collect();
        let mut parents: BTreeMap<WorkUnitId, Option<WorkUnitId>> = BTreeMap::new();
        for unit in &units {
            if parents.insert(unit.id, unit.parent_id).is_some() {
                return Err(HandoffError::Incomplete("work units"));
            }
        }
        let can_continue = self.task.pending.iter().any(|work| {
            work.unit.id == self.target.work_unit
                && !matches!(
                    work.state,
                    TaskState::Completed | TaskState::Failed | TaskState::Cancelled
                )
        });
        if !can_continue
            || units.iter().any(|unit| {
                unit.root_task_id != root
                    || unit.objective.trim().is_empty()
                    || unit
                        .parent_id
                        .is_some_and(|parent| !parents.contains_key(&parent))
            })
            || self
                .task
                .pending
                .iter()
                .any(|work| work.state == TaskState::Completed)
        {
            return Err(HandoffError::Incomplete("work units"));
        }
        // Reject self-parent and multi-node parent lineage cycles.
        for unit in &units {
            let mut visited = BTreeSet::new();
            let mut current = Some(unit.id);
            while let Some(id) = current {
                if !visited.insert(id) {
                    return Err(HandoffError::Incomplete("work units"));
                }
                current = parents.get(&id).copied().flatten();
            }
        }
        let mut criteria = BTreeSet::new();
        if self.task.acceptance_criteria.iter().any(|criterion| {
            criterion.root_task_id != root
                || criterion.description.trim().is_empty()
                || !criteria.insert(criterion.id)
        }) {
            return Err(HandoffError::Incomplete("acceptance criteria"));
        }
        let mut decisions = BTreeSet::new();
        if self.task.decisions.iter().any(|decision| {
            decision.root_task_id != root
                || decision.conclusion.trim().is_empty()
                || !decisions.insert(decision.id)
        }) {
            return Err(HandoffError::Incomplete("decisions"));
        }
        if let HandoffRevision::Commit { object_id } = &self.workspace.revision
            && (!matches!(object_id.len(), 40 | 64)
                || !object_id.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(HandoffError::Incomplete("workspace revision"));
        }
        if let HandoffLease::Held(lease) | HandoffLease::Expired(lease) = &self.lease
            && (lease.worker.trim().is_empty()
                || lease.acquired_at > lease.heartbeat_at
                || lease.heartbeat_at >= lease.expires_at)
        {
            return Err(HandoffError::Incomplete("lease"));
        }
        Ok(())
    }
}
