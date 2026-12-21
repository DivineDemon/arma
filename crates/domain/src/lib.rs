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

mod nested_budget;
mod strategy;
mod strategy_schedule;
mod swarm;
mod team;
mod team_messages;
pub use nested_budget::{
    NestedBudgetError, OrchestrationAdmit, OrchestrationGrant, OrchestrationKind,
    OrchestrationView, RouteQuote, SharedAccountOpen, SubteamLimits, check_subteam_limits,
    fit_nested, route_under_envelope,
};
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

pub use team::{
    TeamBudget, TeamContract, TeamEscalation, TeamHierarchy, TeamMandate, TeamMember, TeamPlan,
    TeamPlanError,
};

pub use team_messages::{
    TeamAssignment, TeamAssignmentStatus, TeamAttemptPhase, TeamMessageKind,
    TeamReassignmentReason, TeamResult, TeamRunRecord, TeamRunUnit, TeamTaskMessage, TeamWorker,
    TeamWorkerUpdate,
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

mod adr;
mod chair_synthesis;
mod convene_later;
mod council;
mod council_output;
mod cross_examination;
mod debate_stop;
mod decision;
mod evidence_grade;
mod proposal_round;
mod research;
mod verification_acceptance;
mod verification_baseline;
mod verification_coverage;
mod verification_gate;
mod verification_invalidation;
mod verification_measurement;
mod verification_policy;
mod verification_proof;
mod verification_repair;
mod verification_report;
mod verification_review;
mod verification_runner;
pub use adr::{ArchitectureDecision, ArchitectureDecisionError, RejectedOption, ResidualRisk};
pub use chair_synthesis::{
    ChairCitation, ChairSynthesis, ChairSynthesisError, ChairSynthesisReport, RecordedDissent,
    ReviewCondition, TradeOff, assess_chair_synthesis,
};
pub use convene_later::{
    AffectedReason, AffectedTask, CheckOutcome, ConveneLaterDisposition, ConveneLaterError,
    ConveneLaterId, ConveneLaterReport, ConveneLaterRound, DecisionChallenge, FreshReview,
    ReproducedCheck, RetrievedEvidenceCanon, TaskCandidate, assess_convene_later,
    hash_retrieved_evidence, retrieved_evidence,
};
pub use council::{
    CouncilConfig, CouncilDisposition, CouncilGrounds, CouncilMandate, CouncilMember, CouncilPlan,
    CouncilPlanError, CouncilRisk, CouncilRoster, CouncilRosterError, CouncilSeat,
    DiversityOutcome, DiversityPreference, SpecialistPolicy, ValidatedCouncil, plan_council,
};
pub use council_output::{
    CodeChangeGrant, CouncilObjective, CouncilOutput, CouncilOutputError, CouncilOutputMode,
    CouncilOutputReport, ProposedWrite, WriteKind, assess_council_output,
};
pub use cross_examination::{
    Challenge, ChallengeId, ChallengeKind, Contradiction, Counterevidence, CounterevidenceId,
    CrossExamExcerpt, CrossExamSource, CrossExaminationBudget, CrossExaminationError,
    CrossExaminationReport, CrossExaminationRound, ExaminedClaim, ExaminedClaimId,
    RetainedObjection, RetrievedSource, RouteId, RouteSubject, RoutedPacket, SupportDisposition,
    SupportRejection, SupportSubject, UnresolvedRisk, UnresolvedRiskId, assess_cross_examination,
};
pub use debate_stop::{
    CapStatus, DebateBudget, DebateClaim, DebateClaimId, DebateDisposition, DebateEvidence,
    DebateRound, DebateSpend, DebateStop, DebateStopError, DebateStopReport, DebateVote,
    DisagreementReport, DisconfirmingEvidence, MaterialChange, PriorStop, RecordedVote,
    SettlementClaim, StopReason, assess_debate_stop,
};
pub use decision::{
    AdmissibleEvidenceClass, Alternative, AlternativeId, ConflictOfInterest, ConflictOfInterestId,
    CriterionDimension, DecisionEvidence, DecisionEvidenceId, DecisionIntake, DecisionIntakeError,
    DecisionRequest, DecisionScope, Dissent, DissentId, EvaluationCriterion, EvaluationCriterionId,
    EvidenceKind, Falsifier, FalsifierId, FalsifierTarget, Materiality, Stake, StakeId, StakeKind,
    StakeReversibility, Uncertainty, UncertaintyId, ValidatedDecision,
};
pub use evidence_grade::{
    AlternativeRanking, ConfidenceClaim, ConfidenceClaimId, EVIDENCE_SCORE_SCALE,
    EvidenceGradeError, EvidenceGradeReport, EvidenceGradeRound, EvidenceQualityTier,
    GradedConfidence, GradedEvidence, MATRIX_AXES, MatrixAxis, MatrixCell, MatrixCellInput,
    assess_comparison_matrix, assess_evidence_grades,
};
pub use proposal_round::{
    AllowlistCanon, AllowlistSourceCanon, AllowlistedSource, AmbientInjection,
    AmbientInjectionKind, AuthorContextPolicy, BriefCanon, BriefCriterionCanon, ContextObservation,
    IsolationAttestation, IsolationFinding, IsolationLimits, PeerAnswer, ProposalCitation,
    ProposalRound, ProposalRoundDisposition, ProposalRoundError, ProposalRoundReport,
    ProposalSubmission, RecordedIsolationLimits, RecordedProposal, ReviewerProposal,
    SealedProposalContext, SharedBrief, SharedCriterion, SourceRetrieval, VersionedAllowlist,
    assess_proposal_round, hash_allowlist, hash_brief, shared_criteria,
};
pub use research::{
    ResearchAccessCanon, ResearchArtifactCanon, ResearchCitation, ResearchCitationId,
    ResearchConflict, ResearchDisposition, ResearchError, ResearchEvidenceCanon, ResearchExcerpt,
    ResearchExcerptCanon, ResearchObservation, ResearchReport, SourceAccess, UncertaintyCause,
    assess_research, hash_claim, hash_evidence,
};
pub use verification_acceptance::{
    AcceptanceCompletion, AcceptanceError, AcceptanceEvaluationReport, AcceptanceEvaluationRequest,
    AcceptanceProof, AssertionBind, AssertionOp, AssertionResult, BehaviorSurface,
    CriterionChannel, CriterionProof, CriterionSpec, CriterionStatus, DriveBind, DrivePhase,
    EvaluatedCriterion, InaccessibilityReason, MachineAssertion, PinnedFeature, PinnedSkillReport,
    ProofBody, SkillDrive, UnsatisfiedReason, VerifyPhase, VerifySection, VerifySkillPin,
    bind_assertion_evidence, bind_skill_drive, judge_acceptance,
};
pub use verification_baseline::{
    AcceptanceCheck, AcceptanceJudgment, AcceptanceStatus, BaselineCapture, BaselineCompletion,
    BaselineConstraint, BaselineError, BaselineRepairReport, CheckClassification, CheckComparison,
    KnownIssue, KnownIssueId, ObservedCheck, ObservedOutcome, RecheckStatus, RegressionBind,
    RegressionBinding, RegressionKind, RegressionRecheck, RepairObservation, VerificationBaseline,
    capture_verification_baseline, judge_baseline_repair,
};
pub use verification_coverage::{
    ArtifactLink, CommandLink, CoverageBind, CoverageCompletion, CoverageCriterion, CoverageError,
    CoverageEvidence, CoverageProof, CoverageRequirement, CoverageSubmission, CoverageTraceReport,
    CoverageTraceRequest, CoverageVerifier, CriterionTrace, ExactEvidence, GapReason,
    RequirementSource, RequirementTrace, SourceLink, TraceStatus, bind_coverage_evidence,
    command_sha256, judge_coverage_trace,
};
pub use verification_gate::{
    FlakyExam, MergeExam, QualityCompletion, QualityGateError, QualityGateReport,
    QualityGateRequest, RequirementExam, ReviewPacket, SecurityExam, SeedBlock, SeedDisposition,
    SeedJudgment, SeedKind, StaleExam, judge_quality_gate,
};
pub use verification_invalidation::{
    BlockReason, CheckDisposition, CheckJudgment, IntegrationEvent, InvalidationBind,
    InvalidationCause, InvalidationCompletion, InvalidationError, InvalidationIdKind,
    InvalidationReport, InvalidationRequest, InvalidationSubmission, OfferKind, OfferedProof,
    ProofOffer, RecordKind, RecordedProof, VerificationPins, bind_invalidation_evidence,
    judge_verification_invalidation,
};
pub use verification_measurement::{
    ArmAccount, CacheStatus, ComparisonPin, CostAccount, CostJudgment,
    DEFAULT_DETECTION_MARGIN_MILLIONTHS, InputUsage, MeasuredArm, MeasuredAttempt, MeasuredCount,
    MeasuredFamily, MeasuredOutcome, MeasurementClaim, MeasurementCompletion, MeasurementError,
    MeasurementIdKind, MeasurementReport, MeasurementRequest, MeasurementSubmission, ModelRequest,
    OutputUsage, PerformanceJudgment, PinVariable, PremiumCharge, PremiumTotal, Preregistration,
    PromotionDecision, QualityBoundMethod, QualityEndpoint, QualityJudgment, RateAccount,
    RejectReason, RequestKind, ResourceAccount, ResourceProfile, ResourceSample, SavingsMeasure,
    SpeedSurface, TOKEN_LOWER_TAIL_PERCENT, TOKEN_RESAMPLE_DRAWS, ThermalStratum, TokenAccount,
    TokenBoundMethod, TokenJudgment, TokenizerMode, UsageCharge, UsageSample,
    bind_measurement_evidence, judge_measurement, paired_regression_upper_millionths,
};
pub use verification_policy::{
    AcceptanceObligation, CheckGate, CheckSubmission, CompletionDecision, CriterionMapping,
    FailBehavior, GateReport, GateStatus, MappedCheck, RequiredCheck, ReviewerThreshold,
    VerificationCase, VerificationCheck, VerificationEvidenceClass, VerificationJudgeError,
    VerificationOutcome, VerificationPolicy, VerificationPolicyError, VerificationRisk,
    VerificationTaskType, WaiverRule, judge_verification, resolve_verification_policy,
};
pub use verification_proof::{
    AttemptOp, AttemptStep, CompletionWitness, FUZZ_CASES_PER_SURFACE, InvariantId,
    InvariantProofReport, InvariantProofRequest, InvariantProofSubmission, LEASE_ALPHABET,
    LEASE_SEQUENCE_LENGTH, LeaseEffect, LeaseOp, LeaseProof, LeaseReplay, LeaseStep,
    MAX_PROPERTY_CASES, MAX_PROPERTY_STEPS, MIN_PROPERTY_CASES, MIN_PROPERTY_STEPS, ModelEffect,
    ObservedAttemptAction, ObservedTaskAction, ProofBounds, ProofClaim, ProofCompletion,
    ProofError, ProofExclusion, ProofIdKind, ProofSurface, QUOTA_ALPHABET, QUOTA_SEQUENCE_LENGTH,
    QuotaOp, QuotaProof, QuotaReplay, QuotaStep, StepClaim, TransitionProof, TransitionStep,
    bind_invariant_evidence, completion_admitted, judge_invariant_proof, lease_invariants_hold,
    quota_invariants_hold, replay_lease, replay_quota, sequence_count,
};
pub use verification_repair::{
    BaselineCheck, BaselineOutcome, BaselineRelation, DiagnosisClaim, DiagnosisKind,
    EvidencePacket, FailureClass, FailureInput, FailureJudgment, FailureObservation,
    FailureRepairReport, FailureRepairRequest, FailureRepairSubmission, FailureSurface,
    InputEvidence, PREMISE_REDESIGN_ATTEMPT, ReductionAccount, ReductionBudget, ReductionReturn,
    ReductionStatus, ReductionTrial, RepairCompletion, RepairEdge, RepairError, RepairGraph,
    RepairIdKind, RepairNode, RepairRoute, RouteClaim, TrialOutcome, bind_failure_evidence,
    bind_reproducer, judge_failure_repair,
};
pub use verification_report::{
    InternalStyle, ReportChange, ReportChannel, ReportCompletion, ReportCount, ReportCriterion,
    ReportDecision, ReportDetail, ReportExecuted, ReportGap, ReportIdKind, ReportLimitation,
    ReportProof, ReportProofBind, ReportProofBody, ReportStatus, ReportUsage, ReportedChange,
    ReportedCriterion, ReportedProof, TaskReport, TaskReportError, TaskReportRequest,
    TaskReportSubmission, bind_report_proof, judge_task_report, render_task_report,
    render_task_report_with_detail,
};
pub use verification_review::{
    BriefInterface, DerivedFinding, DiffHunk, FindingKind, LensAssessment, LensJudgment,
    ProposedChange, REQUIRED_REVIEW_TOKEN_FLOOR, ReportedFinding, ReviewBinding, ReviewBrief,
    ReviewBudget, ReviewCompletion, ReviewDiffBind, ReviewError, ReviewEvidence, ReviewFloors,
    ReviewIdKind, ReviewLens, ReviewMaterial, ReviewRequirement, ReviewStage, ReviewerIsolation,
    ScopedSource, SeededDefect, StageJudgment, StageReview, StageStatus, StatedAssumption,
    StatedIntent, UNSUPPORTED_INTERFACE_MARKER, VerificationReviewReport,
    VerificationReviewRequest, VerificationReviewSubmission, WorkGate, bind_review_brief,
    bind_review_diff, judge_verification_review,
};
pub use verification_runner::{
    ArtifactBody, ClaimedArtifact, CommandPurpose, CommandSpec, CriterionCheck, CriterionJudgment,
    DependencyGraph, DiagnosticJudgment, DiagnosticRelation, EvidenceInput, GrantKind, GraphEdge,
    GraphNode, LimitKind, NodeKind, PathGrant, PlannedCommand, ResourceLimits, RunCompletion,
    RunObservation, RunPhase, RunRepeat, RunnerError, StepJudgment, StepStatus, VerificationPlan,
    VerificationRunReport, VerificationRunRequest, VerificationSubmission, bind_run_evidence,
    content_sha256, judge_verification_run, plan_verification_run,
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

mod standard_root_policy;
pub use standard_root_policy::StandardRootPolicy;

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

mod estimate_calibration;
mod evaluation_corpus;
mod learning_boundary;
mod lesson_extraction;
mod memory;
mod memory_consolidation;
mod model_performance;
mod outcome_telemetry;
mod recurring_failure_miner;
pub mod skill_draft_generation;
pub mod policy_candidate_evaluation;
pub mod policy_promotion;
pub mod learning_metrics;
pub mod token_policy_selector;
pub mod prompt_prefix_layout;
pub mod read_coalescing;
pub mod typed_projections;
pub mod tool_catalog_discovery;
pub mod read_query_plans;
pub mod repo_navigation;
pub mod anchored_edit_requests;
pub mod cited_extraction;
pub mod record_rendering;
pub mod history_compaction;
pub mod scoped_memory_views;
pub mod output_brevity;
pub mod prompt_fragment_ablation;
pub mod routing_cascades;
pub mod span_reranking_challenger;
pub mod transform_combination_eval;
pub mod verified_semantic_cache;
pub mod provider_prompt_cache;
pub mod event_driven_waiting;
pub mod improvement_intake;
pub mod pstack_bridge_extension;
pub mod self_improvement_loop;
pub mod self_learning_audit;
mod routing_optimizer;
pub use estimate_calibration::{
    AffineCalibration, CalibratedEstimates, CalibrationCoefficients, CalibrationGates,
    CalibrationMetrics, CalibrationObservation, CalibrationPredictionReport,
    CalibrationRejectReason, CalibrationSplit, CalibrationState, EstimateCalibrationError,
    EstimateCalibrationReport, EstimateCalibrationRequest, IDENTITY_SCALE_MILLIONTHS,
    MAX_ABS_BIAS_UNITS, MAX_SCALE_MILLIONTHS, MIN_SCALE_MILLIONTHS, PREDICTION_INTERVAL_PERCENT,
    SignedInterval, StratumCalibration, TargetCalibrationMetrics, UnitInterval, ValueInterval,
    apply_calibration_coefficients, calibrate_estimates, calibration_digest,
};
pub use evaluation_corpus::{
    CohortSummary, ContextMessage, ContextRole, CorpusBaseline, CorpusCohort, CorpusCoverage,
    CorpusCriterionCheck, CorpusFeature, CorpusOrigin, CorpusOriginKind, CorpusTaskReport,
    CorpusTotals, EvaluationCorpusError, EvaluationCorpusReport, EvaluationCorpusRequest,
    EvaluationTask, FeatureCount, GeneratedContext, HistoryEntry, HistoryEntryKind,
    HistoryVisibility, LanguageCount, OriginCount, PairedHistories, SplitDimension,
    SuccessCriterion, TaskLabels, evaluation_corpus_digest, judge_evaluation_corpus,
};
pub use learning_boundary::{
    AdmittedLesson, AttributedProposal, BodyClassification, ClassifiedSpan, ConsentDecision,
    ConsentRecord, DataClass, LearnableField, LearningBoundaryError, LearningBoundaryReport,
    LearningBoundaryRequest, LearningProposal, LearningProvenance, LessonHead, LessonScope,
    PROJECT_PRIVATE_MARKER, PolicyField, PreferenceAuthority, ProposalChannel, ProposalDecision,
    ProposalDisposition, ProtectedSnapshot, RejectionReason, SECRET_MARKER, effective_authority,
    judge_learning_boundary, learning_body_digest, redact_lesson_body,
};
pub use lesson_extraction::{LessonExtractionRequest, LessonRejectionReason, extract_lessons};
pub use memory::{MemoryEvidence, MemoryKind, MemoryRecord, MemoryScope};
pub use memory_consolidation::{
    ConflictResolution, Disposition, DropReason, MemoryConsolidationError,
    MemoryConsolidationReport, MemoryConsolidationRequest, RecordDisposition, RecordSource,
    consolidate_memory,
};
pub use model_performance::{
    ModelPerformanceError, ModelPerformanceReport, ModelPerformanceRequest, PerformanceComplexity,
    PerformanceEstimatorConfig, PerformanceLevel, PerformanceObservation, PerformanceQuery,
    estimate_model_performance,
};
pub use outcome_telemetry::{
    AmountSummary, AttemptOutcomeAccount, AttemptTelemetry, AttemptVerification,
    AttributionAccounts, AttributionTotals, BackgroundAttribution, CacheAttribution,
    CancellationAttribution, CohortTotals, ComponentAttribution, FindingKindCount, FindingSeverity,
    FindingSummary, ModelEffortPin, OutcomeInputUsage, OutcomeMeasure, OutcomeOutputUsage,
    OutcomeRow, OutcomeTelemetryError, OutcomeTelemetryReport, OutcomeTelemetryRequest,
    PerVerifiedTaskMetrics, PolicyAttribution, ProfileVersionPin, ReviewerFinding, ReworkSummary,
    ReworkTelemetry, RoleAttribution, RootOutcome, RootOutcomeAccount, RootTelemetry, RowAccount,
    SkillVersionPin, StrategyVersionPin, TelemetryComponent, ToolExpansionAttribution,
    UsageSummary, evaluate_outcome_telemetry,
};
pub use recurring_failure_miner::{
    DeclaredRule, FailureVariant, GeneratedRule, MIN_RECURRING_FAILURES, MIN_VALIDATED_VARIANTS,
    MinedFailure, RecordedFailure, RecurringFailureMinerError, RecurringFailureMinerReport,
    RecurringFailureMinerRequest, RuleSurface, SkillEntry, SkipReason, SkippedFailure,
    VariantOutcome, mine_recurring_failures, skill_generation_trigger,
};
pub use routing_optimizer::{
    RoutingCandidate, RoutingCandidateReport, RoutingEvaluation, RoutingFloors, RoutingObservation,
    RoutingOptimizerConfig, RoutingOptimizerError, RoutingOptimizerReport, RoutingOptimizerRequest,
    RoutingProjection, RoutingRejectReason, RoutingScenario, RoutingScenarioComparison,
    RoutingScoring, optimize_routing,
};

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
