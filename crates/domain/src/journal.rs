use std::{
    collections::{BTreeMap, BTreeSet},
    num::{NonZeroU32, NonZeroU64},
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterionId, Attempt, AttemptId, AttemptState, CorrelationId, DecisionId,
    EvaluationCaseId, EventId, IdempotencyKey, Project, ProjectId, Provenance, ProviderAccountId,
    ProviderId, RootTask, RootTaskId, SchemaVersion, Session, TaskState, UtcTimestamp,
    VerificationId, WorkUnit, WorkUnitId,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum EventStreamId {
    Project(ProjectId),
    RootTask(RootTaskId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Digest(pub [u8; 32]);

/// Reference to retained, sanitized content. The store verifies the digest when reading it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub digest: Sha256Digest,
    pub byte_length: u64,
    pub media_type: String,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCriterion {
    pub id: AcceptanceCriterionId,
    pub root_task_id: RootTaskId,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskOutcomeRecord {
    pub root_task_id: RootTaskId,
    pub verdict: VerificationVerdict,
    pub summary: String,
    pub evidence: Vec<ArtifactRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationVerdict {
    Passed,
    Failed,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationCase {
    pub id: EvaluationCaseId,
    pub description: String,
    pub input: ArtifactRef,
    pub expected_verdict: VerificationVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct NativeSessionRef {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub native_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogSnapshot {
    pub account_id: ProviderAccountId,
    pub provider_id: ProviderId,
    pub models: Vec<crate::ModelDescriptor>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    Held,
    Released,
    Settled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub id: crate::ReservationId,
    pub account_id: ProviderAccountId,
    pub bucket: String,
    pub amount: crate::Quantity,
    pub state: ReservationState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum EventPayload {
    AccountRecorded(crate::ProviderAccount),
    ModelRecorded(crate::ModelDescriptor),
    UsageObserved(crate::UsageEvidence),
    QuotaObserved(crate::QuotaEvidence),
    ReservationRecorded(Reservation),
    CatalogRecorded(CatalogSnapshot),
    ProjectRecorded(Project),
    RootTaskRecorded(RootTask),
    WorkUnitRecorded(WorkUnit),
    AttemptRecorded {
        root_task_id: RootTaskId,
        attempt: Attempt,
    },
    SessionRecorded {
        root_task_id: RootTaskId,
        session: Session,
        native: Option<NativeSessionRef>,
    },
    NativeRolloverRecorded(Box<crate::NativeRollover>),
    NativeRolloverRebound(Box<crate::NativeRollover>),
    RootTaskState {
        state: TaskState,
    },
    WorkUnitState {
        id: WorkUnitId,
        state: TaskState,
    },
    AttemptState {
        id: AttemptId,
        state: AttemptState,
    },
    DecisionRecorded(DecisionRecord),
    ArchitectureDecisionRecorded(Box<crate::ArchitectureDecision>),
    ConveneLaterRecorded(Box<crate::ConveneLaterReport>),
    CriterionRecorded(AcceptanceCriterion),
    OutcomeRecorded(TaskOutcomeRecord),
    SkillRecorded {
        name: String,
        artifact: ArtifactRef,
    },
    MemoryRecorded {
        key: String,
        artifact: ArtifactRef,
    },
    StructuredMemoryRecorded(crate::MemoryRecord),
    PolicyVersionRecorded {
        version: NonZeroU32,
        artifact: ArtifactRef,
    },
    PolicyVersionActivated {
        version: NonZeroU32,
    },
    EvaluationCaseRecorded(EvaluationCase),
    VerificationRecorded(VerificationResult),
    TranscriptEntryRecorded(crate::TranscriptEntry),
    TranscriptCompacted(crate::TranscriptCompaction),
    TeamTaskMessage(Box<crate::TeamTaskMessage>),
    TeamRunRecorded(Box<crate::TeamRunRecord>),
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

impl RunEvent {
    /// Check the schema version and whether the payload belongs to this stream.
    pub fn validate_for_journal(&self) -> Result<(), EventAdmissionError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(EventAdmissionError::UnsupportedSchema(self.schema_version));
        }
        let stream_matches = match &self.payload {
            EventPayload::ProjectRecorded(project) => {
                self.stream_id == EventStreamId::Project(project.id)
            }
            EventPayload::RootTaskRecorded(task) => {
                self.stream_id == EventStreamId::RootTask(task.id)
            }
            EventPayload::WorkUnitRecorded(unit) => {
                self.stream_id == EventStreamId::RootTask(unit.root_task_id)
            }
            EventPayload::AttemptRecorded { root_task_id, .. }
            | EventPayload::SessionRecorded { root_task_id, .. } => {
                self.stream_id == EventStreamId::RootTask(*root_task_id)
            }
            EventPayload::NativeRolloverRecorded(record)
            | EventPayload::NativeRolloverRebound(record) => {
                self.stream_id == EventStreamId::RootTask(record.source.root_task)
            }
            EventPayload::DecisionRecorded(record) => {
                self.stream_id == EventStreamId::RootTask(record.root_task_id)
            }
            EventPayload::ArchitectureDecisionRecorded(record) => {
                self.stream_id == EventStreamId::RootTask(record.root_task_id)
            }
            EventPayload::ConveneLaterRecorded(report) => {
                self.stream_id == EventStreamId::RootTask(report.original.root_task_id)
            }
            EventPayload::CriterionRecorded(criterion) => {
                self.stream_id == EventStreamId::RootTask(criterion.root_task_id)
            }
            EventPayload::OutcomeRecorded(outcome) => {
                self.stream_id == EventStreamId::RootTask(outcome.root_task_id)
            }
            EventPayload::StructuredMemoryRecorded(record) => {
                self.stream_id == EventStreamId::Project(record.project)
            }
            EventPayload::SkillRecorded { .. }
            | EventPayload::MemoryRecorded { .. }
            | EventPayload::PolicyVersionRecorded { .. }
            | EventPayload::PolicyVersionActivated { .. } => {
                matches!(self.stream_id, EventStreamId::Project(_))
            }
            EventPayload::VerificationRecorded(result) => {
                self.stream_id == EventStreamId::RootTask(result.root_task_id)
            }
            EventPayload::TranscriptEntryRecorded(entry) => {
                self.stream_id == EventStreamId::RootTask(entry.root_task_id)
            }
            EventPayload::TranscriptCompacted(compaction) => {
                self.stream_id == EventStreamId::RootTask(compaction.root_task_id)
            }
            EventPayload::TeamTaskMessage(message) => {
                self.stream_id == EventStreamId::RootTask(message.assignment.root_task_id)
            }
            EventPayload::TeamRunRecorded(record) => {
                self.stream_id == EventStreamId::RootTask(record.plan.root_task_id)
            }
            EventPayload::RootTaskState { .. }
            | EventPayload::WorkUnitState { .. }
            | EventPayload::AttemptState { .. } => {
                matches!(self.stream_id, EventStreamId::RootTask(_))
            }
            EventPayload::EvaluationCaseRecorded(_)
            | EventPayload::AccountRecorded(_)
            | EventPayload::ModelRecorded(_)
            | EventPayload::UsageObserved(_)
            | EventPayload::QuotaObserved(_)
            | EventPayload::ReservationRecorded(_)
            | EventPayload::CatalogRecorded(_) => true,
        };
        if !stream_matches {
            return Err(EventAdmissionError::StreamMismatch(self.stream_id));
        }
        Ok(())
    }
}

/// Checks journal admission in replay order. A durable writer enforces the same
/// uniqueness and ordering rules in its append transaction.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EventIndex {
    event_ids: BTreeSet<EventId>,
    idempotency_keys: BTreeSet<(EventStreamId, IdempotencyKey)>,
    last_sequences: BTreeMap<EventStreamId, EventSequence>,
}

impl EventIndex {
    /// Admit an event once. Idempotency keys and sequence positions are scoped
    /// to a stream. Gaps are allowed. Rejection leaves every index intact.
    pub fn admit(&mut self, event: &RunEvent) -> Result<(), EventAdmissionError> {
        event.validate_for_journal()?;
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
