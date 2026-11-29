use std::{
    collections::{HashMap, HashSet},
    num::NonZeroU64,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterionId, AttemptId, AttemptState, CorrelationId, DecisionId, EvaluationCaseId,
    EventId, IdempotencyKey, ProjectId, Provenance, RootTaskId, SchemaVersion, TaskState,
    UtcTimestamp, VerificationId, WorkUnitId,
};

/// Positive position within a journal stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventSequence(NonZeroU64);

impl EventSequence {
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum EventStreamId {
    Project(ProjectId),
    RootTask(RootTaskId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Digest(pub [u8; 32]);

/// Reference to retained, sanitized content. The store verifies the digest when reading it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub digest: Sha256Digest,
    pub byte_length: u64,
    pub media_type: String,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub id: DecisionId,
    pub root_task_id: RootTaskId,
    pub conclusion: String,
    pub rationale: String,
    pub alternatives: Vec<String>,
    pub uncertainty: Option<String>,
    pub evidence: Vec<ArtifactRef>,
    /// A newer record can supersede an earlier decision without editing it.
    pub supersedes: Option<DecisionId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationVerdict {
    Passed,
    Failed,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationCase {
    pub id: EvaluationCaseId,
    pub description: String,
    pub input: ArtifactRef,
    pub expected_verdict: VerificationVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub id: VerificationId,
    pub root_task_id: RootTaskId,
    pub criterion_id: AcceptanceCriterionId,
    pub verifier_attempt_id: AttemptId,
    /// Digest of the workspace snapshot manifest that was verified.
    pub workspace_snapshot: Sha256Digest,
    pub verdict: VerificationVerdict,
    pub evidence: Vec<ArtifactRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum EventPayload {
    RootTaskState { state: TaskState },
    WorkUnitState { id: WorkUnitId, state: TaskState },
    AttemptState { id: AttemptId, state: AttemptState },
    DecisionRecorded(DecisionRecord),
    EvaluationCaseRecorded(EvaluationCase),
    VerificationRecorded(VerificationResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunEvent {
    pub schema_version: SchemaVersion,
    pub id: EventId,
    pub stream_id: EventStreamId,
    pub sequence: EventSequence,
    pub idempotency_key: IdempotencyKey,
    pub correlation_id: CorrelationId,
    pub occurred_at: UtcTimestamp,
    pub payload: EventPayload,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum EventAdmissionError {
    #[error("unsupported event schema version {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("the event payload does not belong to stream {0:?}")]
    StreamMismatch(EventStreamId),
    #[error("duplicate event ID {0}")]
    DuplicateEvent(EventId),
    #[error("idempotency key {0} is already recorded in this stream")]
    DuplicateIdempotencyKey(IdempotencyKey),
    #[error("sequence {attempted:?} must be greater than {last:?} in this stream")]
    NonIncreasingSequence {
        last: EventSequence,
        attempted: EventSequence,
    },
}

/// Checks journal admission in replay order. A durable writer enforces the same
/// uniqueness and ordering rules in its append transaction.
#[derive(Debug, Default)]
pub struct EventIndex {
    event_ids: HashSet<EventId>,
    idempotency_keys: HashSet<(EventStreamId, IdempotencyKey)>,
    last_sequences: HashMap<EventStreamId, EventSequence>,
}

impl EventIndex {
    /// Admit an event once. Idempotency keys and sequence positions are scoped
    /// to a stream. Gaps are allowed. Rejection leaves every index intact.
    pub fn admit(&mut self, event: &RunEvent) -> Result<(), EventAdmissionError> {
        if event.schema_version != SchemaVersion::V1 {
            return Err(EventAdmissionError::UnsupportedSchema(event.schema_version));
        }
        let stream_matches = match &event.payload {
            EventPayload::DecisionRecorded(record) => {
                event.stream_id == EventStreamId::RootTask(record.root_task_id)
            }
            EventPayload::VerificationRecorded(result) => {
                event.stream_id == EventStreamId::RootTask(result.root_task_id)
            }
            EventPayload::RootTaskState { .. }
            | EventPayload::WorkUnitState { .. }
            | EventPayload::AttemptState { .. } => {
                matches!(event.stream_id, EventStreamId::RootTask(_))
            }
            EventPayload::EvaluationCaseRecorded(_) => true,
        };
        if !stream_matches {
            return Err(EventAdmissionError::StreamMismatch(event.stream_id));
        }
        if self.event_ids.contains(&event.id) {
            return Err(EventAdmissionError::DuplicateEvent(event.id));
        }
        let key = (event.stream_id, event.idempotency_key);
        if self.idempotency_keys.contains(&key) {
            return Err(EventAdmissionError::DuplicateIdempotencyKey(
                event.idempotency_key,
            ));
        }
        if let Some(&last) = self.last_sequences.get(&event.stream_id)
            && event.sequence <= last
        {
            return Err(EventAdmissionError::NonIncreasingSequence {
                last,
                attempted: event.sequence,
            });
        }

        self.event_ids.insert(event.id);
        self.idempotency_keys.insert(key);
        self.last_sequences.insert(event.stream_id, event.sequence);
        Ok(())
    }
}
