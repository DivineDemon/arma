//! Canonical identifiers, state machines, and event and command contracts.

mod identity;

pub use identity::{
    AcceptanceCriterionId, AttemptId, BillingAccountId, CommandId, CorrelationId, CredentialRefId,
    DecisionId, EvaluationCaseId, EventId, IdempotencyKey, LeaseId, ProjectId, ProviderAccountId,
    ReservationId, RootTaskId, SchemaVersion, SessionId, ToolCallId, UtcTimestamp, VerificationId,
    WorkUnitId,
};

mod task;

pub use task::{
    Attempt, Project, RootTask, Session, TaskDependency, TaskRecords, TaskReferenceError, WorkUnit,
};

mod lifecycle;

pub use lifecycle::{
    AttemptAction, AttemptLifecycle, AttemptLifecycleError, AttemptOutcome, AttemptState,
    CompletionStatus, TaskAction, TaskBlockReason, TaskLifecycleError, TaskPhase, TaskState,
};

mod routing;

pub use routing::{
    AdapterKind, BillingIdentity, Capability, Modality, ModelAvailability, ModelCompatibilityError,
    ModelDescriptor, ModelId, ModelRequirements, ModelRoute, PriceQuote, PriceUnit,
    ProviderAccount, ProviderId, QuotaBucketKey, ReasoningEffort, ReasoningOptions, Role,
    RolePolicy, StrategyKind, StrategyPlan,
};

mod evidence;

pub use evidence::{
    Confidence, ContextEvidence, EvidenceSource, EvidenceUnit, Measurement, Observation,
    Provenance, Quantity, QuantityError, QuotaEvidence, UsageEvidence, UsageScope,
};

mod journal;

pub use journal::{
    AcceptanceCriterion, ArtifactRef, CatalogSnapshot, DecisionRecord, EvaluationCase,
    EventAdmissionError, EventIndex, EventPayload, EventSequence, EventStreamId, NativeSessionRef,
    Reservation, ReservationState, RunEvent, Sha256Digest, TaskOutcomeRecord, VerificationResult,
    VerificationVerdict,
};

mod config;

pub use config::{Config, ConfigError, ConfigLayer, EnvironmentRef, Secret, SpendLimit};

mod provider_failure;
pub use provider_failure::{FailureKind, ProviderFailure, ResetHint, RetryPolicy};

mod turn;
pub use turn::{
    FinishReason, TurnCheckpoint, TurnIdentity, TurnInterruption, TurnOutcome, TurnProgress,
    TurnState,
};
