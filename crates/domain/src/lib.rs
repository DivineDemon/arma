//! Canonical identifiers, state machines, and event and command contracts.

mod identity;

pub use identity::{
    AcceptanceCriterionId, AttemptId, CommandId, CorrelationId, CredentialRefId, DecisionId,
    EvaluationCaseId, EventId, IdempotencyKey, ProjectId, ProviderAccountId, RootTaskId,
    SchemaVersion, SessionId, UtcTimestamp, VerificationId, WorkUnitId,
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
    AdapterKind, Capability, ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit,
    ProviderAccount, ProviderId, ReasoningEffort, ReasoningOptions, Role, RolePolicy, StrategyKind,
    StrategyPlan,
};

mod evidence;

pub use evidence::{
    Confidence, ContextEvidence, EvidenceSource, EvidenceUnit, Measurement, Observation,
    Provenance, Quantity, QuantityError, QuotaEvidence, UsageEvidence, UsageScope,
};

mod journal;

pub use journal::{
    ArtifactRef, DecisionRecord, EvaluationCase, EventAdmissionError, EventIndex, EventPayload,
    EventSequence, EventStreamId, RunEvent, Sha256Digest, VerificationResult, VerificationVerdict,
};

mod config;

pub use config::{Config, ConfigError, ConfigLayer, EnvironmentRef, Secret, SpendLimit};
