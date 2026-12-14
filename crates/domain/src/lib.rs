//! Canonical identifiers, state machines, and event and command contracts.

mod identity;

pub use identity::{
    AcceptanceCriterionId, AdjudicationId, AgentId, AgentMessageId, AttemptId, BillingAccountId,
    ClaimId, ClaimVersionId, CommandId, ConflictId, CorrelationId, CredentialRefId, DecisionId,
    EvaluationCaseId, EventId, IdempotencyKey, LeaseId, MemoryId, ProjectId, ProviderAccountId,
    QuotaBudgetId, ReservationId, RootTaskId, SchemaVersion, SessionId, StrategyNodeId, ToolCallId,
    TranscriptEntryId, UtcTimestamp, VerificationId, WorkUnitId,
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
    RoleBudget, RolePolicy, StrategyKind,
};

mod strategy;
mod strategy_schedule;
mod swarm;
pub use strategy::{
    BudgetDimension, EvidenceRequirement, ExecutionStyle, LockMode, NodeDependency, NodeRole,
    PrerequisiteOutcome, ResourceId, ResourceRequirement, StopCondition, StrategyBudget,
    StrategyNode, StrategyParentCaps, StrategyPlan, StrategyPlanError, SwarmMode,
};
pub use strategy_schedule::{
    NodeObservation, NodeScheduleState, ScheduleSnapshot, StrategyScheduleError,
    resource_claims_conflict,
};
pub use swarm::{
    SwarmConflictPolicy, SwarmPlan, SwarmPlanDeclarations, SwarmPlanError, SwarmPlanKind,
    SwarmSelectionCriteria, SwarmStateClass, SwarmStopCondition,
};

mod agent_bus;
pub use agent_bus::{
    AgentBus, AgentBusError, AgentCapability, AgentIdentity, AgentMessage, AgentMessageDraft,
    AgentMessageKind, CapabilityLease,
};

mod blackboard;
pub use blackboard::{
    Adjudication, AdjudicationDraft, AgentContext, Blackboard, BlackboardError, ClaimDraft,
    ClaimOutcome, ClaimPost, ClaimRelation, ClaimVersion, ConflictMarker,
};

mod findings;
pub use findings::{
    AggregateStanding, ContestState, ContradictionReport, DuplicateCluster, FindingConfidence,
    FindingsAggregate, FindingsError, SourceProvenance, StatementAggregate,
};

mod convergence;
mod coordinator;
pub use convergence::{SwarmConvergencePolicy, SwarmObservation, SwarmOutcome, SwarmStop};
pub use coordinator::{
    AgentAssignment, AgentBudget, CoordinatorError, IsolatedWorkspace, ReservationDeferral,
    ReservationRequest, ReservationSchedule, SpawnRequest, SpawnedAgent, SwarmBudgetDimension,
    SwarmCoordinator, SwarmDeferral, SwarmGlobalCaps, SwarmOpen, SwarmReservationLedger,
    SwarmSchedule, SwarmSeat, coordinator_capabilities, worker_capabilities,
};

mod partition;
pub use partition::{
    DependencyReason, OverlapPeer, PartitionDraft, PartitionEdge, PartitionEditGate,
    PartitionError, PartitionGraph, PartitionOverlap, PartitionOwner, PartitionResolution,
    PartitionRole, PartitionUnitDraft, PartitionUnitId,
};

mod candidate;
pub use candidate::{
    BaselineSnapshot, CandidateArtifact, CandidateContext, CandidateError, CandidatePatch,
    ComparisonBudget, ComparisonCharge, ComparisonDimension, ComparisonSlice, CompetitiveRace,
    EvaluationInput, EvaluationRequest, RaceContract, SlotSnapshot, SnapshotFile,
    candidate_workspace_digest,
};

mod collaborative_merge;
mod evaluator;
pub use collaborative_merge::{CollaborativeMerge, CollaborativePatch, MergeError, VerifiedMerge};
pub use evaluator::{
    AcceptanceHarness, CandidateReport, DimensionWitness, EvaluationDecision, EvaluatorError,
    HarnessProbe, IndependentEvaluator, ProbeExpect, ProbeResult, QualityDimension, QualityFloor,
    SCORE_SCALE, SealedCandidate, Selection,
};

mod evidence;

pub use evidence::{
    Confidence, ContextEvidence, EvidenceSource, EvidenceUnit, Measurement, Observation,
    Provenance, Quantity, QuantityError, QuotaEvidence, UsageEvidence, UsageScope,
};

mod ledger;

pub use ledger::{ConversionError, ConversionRule, ResetWindowEvidence, ResetWindowKind, convert};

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
    FinishReason, NativeContextIssue, TurnCheckpoint, TurnIdentity, TurnInterruption, TurnOutcome,
    TurnProgress, TurnState,
};

mod quota;
pub use quota::{
    QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetScope, QuotaCharge,
    QuotaProviderUpdate, QuotaReservation, QuotaResetStatus, QuotaRevision, QuotaScope,
    QuotaSettlement, ScopedQuotaBucketKey, TaskClass, UsageAttribution,
};

mod transcript;
pub use transcript::{
    AuthorizedItem, AuthorizedTranscript, InstructionLayer, TranscriptCompaction, TranscriptEntry,
    TranscriptEntryKind, TranscriptError, TranscriptRecord, TranscriptSequence,
    reconstruct_authorized, validate_transcript,
};

mod prompt_manifest;
pub use prompt_manifest::{
    PromptComponent, PromptManifest, PromptMessageRole, PromptWireKind, TokenizerRef,
    artifact_for_bytes, digest_payload,
};

mod tokenizer;
pub use tokenizer::{
    FixtureVocabulary, LocalTokenizerFormat, ProviderTokenCountResponse, TokenCount,
    TokenizerAdapterKind, TokenizerError, TokenizerKey, TokenizerRegistration, TokenizerRegistry,
};

mod context_accounting;
pub use context_accounting::{
    ContextAccountingError, ContextDimensions, ContextEstimate, ContextEstimateRequest,
    CountDiscrepancy, KnownPayloadCount, OverheadClaim, OverheadKind, estimate_context,
};

mod prompt_budget;
pub use prompt_budget::{
    PromptBudgetError, PromptBudgetPlan, PromptBudgetRequest, PromptBudgetThresholds,
    PromptCapacityBounds, PromptFitLevel, PromptReserves, authorize_prompt_dispatch,
    plan_prompt_budget,
};

mod turn_usage;
pub use turn_usage::{
    AccountWeightedBilling, HorizonUsageView, StreamUsageUpdate, TurnContextUsageTracker,
    TurnUsageError, UsageDimension, UsageHorizon, occupied_from_cumulative,
};

mod tool_output;
pub use tool_output::{
    ArchivedToolOutput, ToolOutputArchive, ToolOutputCap, ToolOutputError, ToolOutputExcerptRef,
};

mod context_assembly;
pub use context_assembly::{
    AssembledContext, ContextAssemblyError, ContextAssemblyRequest, ContextEvidenceInput,
    ContextEvidencePriority, ContextPack, ContextPackError, ContextPackEvidenceRef,
    ContextPackManifest, ContextPackRequest, ContextPackTranscriptRef, assemble_context,
    compose_context_pack,
};

mod memory;
pub use memory::{MemoryEvidence, MemoryKind, MemoryRecord, MemoryScope};

mod curator;
pub use curator::{
    CheckpointFact, CheckpointSource, CuratedCheckpoint, CuratorError, CuratorInput,
};

mod handoff;
mod rollover;
pub use handoff::{
    HANDOFF_MEDIA_TYPE, Handoff, HandoffChanges, HandoffError, HandoffLease, HandoffLeaseRecord,
    HandoffNotes, HandoffRevision, HandoffTarget, HandoffTask, HandoffWork, HandoffWorkspace,
    SealedHandoff,
};
pub use rollover::{NativeRollover, RolloverEvidence};
