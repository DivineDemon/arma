//! Typed project memory with immutable revisions and byte-addressed evidence.

use serde::{Deserialize, Serialize};

use crate::{ArtifactRef, Confidence, MemoryId, ProjectId, RootTaskId, UtcTimestamp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum MemoryScope {
    Project,
    Task { task: RootTaskId },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum MemoryKind {
    Fact,
    Constraint,
    Convention,
    Architecture,
    UserPreference,
    Lesson,
    Conflict { records: [MemoryId; 2] },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryEvidence {
    pub artifact: ArtifactRef,
    pub start: u64,
    /// Exclusive byte offset within the verified artifact.
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRecord {
    pub id: MemoryId,
    pub project: ProjectId,
    pub scope: MemoryScope,
    /// Stable subject of this revision chain.
    pub key: String,
    pub kind: MemoryKind,
    pub statement: String,
    pub evidence: MemoryEvidence,
    pub confidence: Confidence,
    pub validated_at: UtcTimestamp,
    pub expires_at: Option<UtcTimestamp>,
    /// Required when replacing an existing head for this key and scope.
    pub supersedes: Option<MemoryId>,
}
