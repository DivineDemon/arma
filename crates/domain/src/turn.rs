use serde::{Deserialize, Serialize};

use crate::{
    ArtifactRef, AttemptId, EventSequence, IdempotencyKey, ModelRoute, ProviderFailure,
    ReservationId, SessionId, Sha256Digest, UsageEvidence,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnIdentity {
    pub key: IdempotencyKey,
    pub attempt: AttemptId,
    pub session: SessionId,
    pub route: ModelRoute,
    pub reservation: ReservationId,
    /// Identifies the input for idempotency checks without persisting the prompt.
    pub prompt_digest: Sha256Digest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCheckpoint {
    pub turn: TurnIdentity,
    pub progress: TurnProgress,
    pub state: TurnState,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnProgress {
    pub sequence: Option<EventSequence>,
    pub native_session: Option<String>,
    pub native_turn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_context_issue: Option<NativeContextIssue>,
    pub usage: Vec<UsageEvidence>,
    pub evidence: Vec<ArtifactRef>,
}

/// Context problems observed within a native turn. A limit supersedes any
/// earlier compaction observation when the turn encounters both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeContextIssue {
    Compacted,
    Limit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    OutputLimit,
    ToolCalls,
    ContentFiltered,
    Cancelled,
    Unknown { native_reason: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TurnState {
    Dispatched,
    Uncertain {
        cause: TurnInterruption,
    },
    Settled {
        outcome: TurnOutcome,
        reconciled_with: Option<ArtifactRef>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnInterruption {
    Timeout,
    CancelRequested,
    LostContact,
    ProviderUncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TurnOutcome {
    Finished { reason: FinishReason },
    Failed { failure: Option<ProviderFailure> },
    NotExecuted,
}
