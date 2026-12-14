use serde::{Deserialize, Serialize};

use crate::{
    ArtifactRef, HandoffTarget, ModelRoute, NativeSessionRef, ReasoningEffort, Session,
    Sha256Digest, ToolOutputExcerptRef, TranscriptEntryId,
};

/// An authorized selection of evidence from the source checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RolloverEvidence {
    HandoffArtifact {
        digest: Sha256Digest,
    },
    ToolResult {
        entry: TranscriptEntryId,
        excerpt: ToolOutputExcerptRef,
    },
}

/// The committed successor and the immutable inputs for its first prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeRollover {
    pub source: HandoffTarget,
    pub handoff: ArtifactRef,
    pub successor: Session,
    pub native: NativeSessionRef,
    pub route: ModelRoute,
    pub reasoning: Option<ReasoningEffort>,
    pub evidence: Vec<RolloverEvidence>,
    pub prompt_digest: Sha256Digest,
}
