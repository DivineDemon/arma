//! Model registry, accounting, routing, context, memory, and skills.

mod acceptance;
mod autonomy;
mod candidate_score;
mod capability_overlay;
mod capability_probe;
mod catalog_export;
mod catalog_history;
mod catalog_refresh;
mod classifier;
mod contract_validate;
mod council_select;
mod deadline_schedule;
mod eta;
mod formal_verification_skill;
mod free_eligibility;
mod graph_plan;
mod health;
mod identity;
mod plan_fast_path;
mod plan_persist;
mod preflight;
mod pstack_bridge;
mod pstack_setup;
mod reasoning_normalize;
mod reasoning_policy;
mod replan_triggers;
mod requirements;
mod route_eligibility;
mod route_escalate;
mod route_explain;
mod route_policy;
mod route_preference;
mod route_simulate;
mod skill_compose;
mod skill_index;
mod skill_lifecycle;
mod skill_principles;
mod skill_resolve;
mod skill_trust;
mod skills;
mod spend_authorization;
mod status_projection;
mod strategy_compose;
mod strategy_select;
mod task_features;
mod team_allocate;
mod team_plan;
mod tool_select;
mod uncertainty;
mod verification_skill;

pub use acceptance::{
    AcceptanceContract, AcceptanceCriterion, AcceptanceError, NegativeCase, NegativeKind,
    accept_acceptance, acceptance_objective, acceptance_output_schema,
};
pub use autonomy::{
    AutonomyBoundary, AutonomyDecision, AutonomyError, AutonomyObservation, AutonomyRequest,
    AutonomyUnit, BoundaryReport, HumanEscalation, UnitAutonomy, UnitAutonomyDecision,
    decide_autonomy,
};
pub use candidate_score::{
    CandidateScore, MILLIONTHS, ScoreCandidate, ScorePriors, ScoreRankKey, ScoreUncertainty,
    rank_candidates, score_candidate, select_best_candidate,
};
pub use capability_overlay::{
    CapabilityOverlay, CapabilityOwner, CapabilityStatement, CapabilitySupport, ImpossibleOverride,
    OverlayError, OverrideStatus, UserOverride,
};
pub use capability_probe::{
    BehaviorFinding, BehaviorResult, CacheUse, CapabilityProbes, CapabilitySampler, ProbeBehavior,
    ProbeCatalog, ProbeContext, ProbeDenial, ProbeError, ProbeFunds, ProbePolicy, ProbePolicyError,
    ProbeRecord, ProbeReport, SampleFault, SampleOutcome, SampleRequest,
};
pub use catalog_export::{
    AvailabilityFilter, CatalogExport, CatalogExportError, CatalogExportFilter,
    CatalogExportRequest, default_catalog_stale_after_ms, export_catalog_snapshot,
    parse_catalog_snapshot,
};
pub use catalog_history::{
    CatalogChange, CatalogDiff, CatalogHistory, DispatchDecision, DispatchDenial, HistoryError,
    PublishOutcome, SnapshotPin, SnapshotVersion,
};
pub use catalog_refresh::{
    Admission, CacheValidator, CatalogFetcher, CatalogRefreshScheduler, CatalogScope, FetchBody,
    FetchEffect, FetchFault, FetchRequest, HeldCatalog, RefreshPermit, RefreshPolicy,
    RefreshReport, RefreshTrigger, SchedulerError,
};
pub use classifier::{
    Ambiguity, ClassifyDisposition, ClassifyInput, Complexity, DecompositionPotential,
    DependencyKind, ProfileDependency, ProfileGap, RiskLevel, TaskProfile, TaskType, Uncertainty,
    classify_task,
};
pub use contract_validate::{
    AmendmentOrigin, Contradiction, ContradictionKind, CoverageMatrix, CoverageRow, ObjectiveDrift,
    PlanHistory, PlanReport, PlanValidationError, PlanVersion, PlanVersionError, SupersessionFault,
    UserAmendment, coverage_matrix, plan_contradictions, validate_plan,
};
pub use council_select::{
    CouncilCandidate, CouncilSelectError, CouncilSelectionRequest, council_risk_from_profile,
    select_council,
};
pub use deadline_schedule::{
    DEFAULT_LATENCY_PRIOR_MS, FlaggedInfeasible, RouteEstimate, ScheduleAssumption,
    ScheduleCandidate, ScheduleDecision, SchedulePolicy, ThroughputEstimate,
    estimate_parallel_throughput, resolve_route_estimate, schedule_for_deadline,
};
pub use eta::{
    CalibrationReport, CompletedTask, EstimateKind, EtaEstimate, EtaRequest, ExecutionObservation,
    ModelLatencyStats, PredictedActual, TaskFingerprint, UnknownReason, calibration_error,
    estimate_eta, update_eta,
};
pub use formal_verification_skill::{
    CheckResult, DiscoveredFormalSkill, DiscreteModel, FormalCounterexample, FormalEvalStatus,
    FormalEvaluationReport, FormalPromotionOutcome, FormalTool, FormalVerificationError,
    FormalVerificationInterview, GeneratedFormalSkill, HostToolStatus, InvariantKind,
    ModelTransition, ToolAvailability, ToolProbe, ToolSelection, check_discrete_model,
    discover_formal_verification_skills, evaluate_formal_verification_skill,
    formal_candidates_from_discovered, formal_skill_complete,
    generate_evaluate_and_maybe_promote_formal, generate_formal_verification_skill,
    probe_formal_tools, promote_formal_verification_skill, select_formal_tool,
};
pub use free_eligibility::{
    AccountEntitlement, ENTITLEMENT_STALE_AFTER_MS, EntitlementKind, FreeClassification,
    FreeDenial, FreeInputs, FreeOnlyDecision, FreeOnlyDenial, PRICING_STALE_AFTER_MS, Promotion,
    admit_free_only, classify_free, free_only_fallbacks,
};
pub use graph_plan::{
    ATTEMPTS_PER_UNIT, DecompositionDecision, DecompositionReason, GraphCoverage, GraphPlan,
    GraphPlanError, GraphPlanRequest, PlanEstimate, PlanShape, PlannedCriterion, PlannedNegative,
    PlannedWorkUnit, TIME_MS_PER_CRITERION, TOKENS_PER_CRITERION, UnitEstimate, plan_graph,
};
pub use health::{
    CircuitState, HealthError, HealthFreshness, HealthPolicy, HealthPolicyError, HealthReport,
    HealthTelemetry, RouteOutcome, RoutePosture,
};
pub use identity::{
    Annotated, CanonicalMetadata, CatalogRevision, Eligibility, Fact, IdentityError,
    IdentityRegistry, Ineligibility, MergeEffect, RouteIdentity, RouteObservation, RouteStem,
    UpstreamId,
};
pub use plan_fast_path::{CompactPlan, CompactPlanDenial, try_compact_plan};
pub use plan_persist::{
    CriterionProgress, CriterionStatus, PlanPersistError, RoleIoRecord, TaskPlanRecord,
    decode_task_plan, encode_task_plan,
};
pub use preflight::{
    PreflightInput, PreflightReport, PreflightRoute, RepoSnapshotSummary, RiskKind, RiskSignal,
    TaskCategory, preflight,
};
pub use pstack_bridge::{
    BridgeError, FakeWorkflowAdapter, PlanPrimitive, PlanStep, PlaybookId, WorkflowAdapter,
    WorkflowExecution, WorkflowPlan, compile_workflow_plan, execute_workflow_plan,
    execute_workflow_plan_recorded, route_playbook, validate_workflow_plan,
};
pub use pstack_setup::{
    BudgetTier, CompatibleSkill, RoleBudgetEntry, RoleBudgetOverride, RoleBudgetOverrides,
    SetupAction, SetupError, SetupReport, SetupRequest, SkillOrigin, default_pstack_skill_names,
    default_role_budget_blueprint, generate_role_budgets, load_role_budget_overrides,
    setup_pstack_project,
};
pub use reasoning_normalize::{
    LogicalEffort, NativeReasoningSurface, NormalizedReasoning, ReasoningFamily,
    ReasoningNormalizeError, normalize_labeled, normalize_reasoning,
};
pub use reasoning_policy::{
    ReasoningBudget, ReasoningPolicyDecision, ReasoningPolicyError, ReasoningPolicyRequest,
    propose_initial, select_reasoning,
};
pub use replan_triggers::{
    DEFAULT_MIN_REPLAN_INTERVAL_MS, DEFAULT_STAGNATION_ELAPSED_MS,
    DEFAULT_STAGNATION_MAX_PROGRESS_MILLIONTHS, PendingTrigger, ProgressSample, ReplanCause,
    ReplanEngine, ReplanEvent, ReplanPolicy, ReplanStep, ReplanVerdict, WorkBoundary,
    drive_replan_sequence,
};
pub use requirements::{
    AssumptionGround, NonfunctionalKind, NonfunctionalRequirement, RequirementAssumption,
    RequirementConstraint, RequirementDependency, RequirementScenario, RequirementsContract,
    RequirementsError, RequirementsRequest, UserGround, accept_requirements,
    requirements_objective, requirements_output_schema,
};
pub use route_eligibility::{
    EligibilityCandidate, EligibilityDenial, EligibilityFilter, EligibilityVerdict,
    EligibleLiveRoute, eligible_live_routes, filter_live_routes,
};
pub use route_escalate::{
    DEFAULT_DOWNGRADE_COOLDOWN_MS, DEFAULT_EASY_SUCCESSES_TO_DOWNGRADE,
    DEFAULT_GATE_FAILURES_TO_ESCALATE, DEFAULT_MAX_ESCALATION_STEPS,
    DEFAULT_POOR_STREAK_TO_ESCALATE, EscalateAxis, EscalateCandidate, EscalateDecision,
    EscalateError, EscalateEvent, EscalatePolicy, EscalateState, EscalateStep, OutcomeKind,
    RouteBinding, StageRequirement, TaskStage, drive_escalate_sequence, meets_stage_requirement,
    observe_outcome,
};
pub use route_explain::{
    AlternativeRecord, CandidateRejection, DataSourceKind, DataSourceRef, EstimateRecord,
    ExplainInput, MAX_ALTERNATIVES, MAX_DATA_SOURCES, MAX_ENCODED_BYTES, MAX_REASON_CHARS,
    MAX_REASONS, MAX_REJECTIONS, MaterialSelection, OutcomeLink, ROUTING_EXPLANATION_MEDIA_TYPE,
    ROUTING_EXPLANATION_SCHEMA_VERSION, RejectionCause, RejectionStage, RouteExplainError,
    RoutingExplanation, SelectedRouteRecord, alternative_from_score, build_explanation,
    data_source_from_bytes, decode_explanation, encode_explanation, explanation_digest,
    link_outcome, model_route, native_effort_label, outcome_from_digest,
    reconstruct_material_selection, route_fields,
};
pub use route_policy::{
    AccountAuthorization, ConstraintVerdict, DataPolicy, DeadlineConstraint, EligibleRoute,
    FitConstraints, HardConstraintDenial, HardConstraints, HealthConstraint, ModelRequirementsView,
    PolicyClock, QualityFloor, RouteCandidate, RoutingObjective, SpendConstraint,
    apply_hard_constraints, eligible_routes, policy_version, rank_eligible, select_route,
};
pub use route_preference::{
    PreferenceDecision, PreferencePath, PreferencePolicy, ScorePriorsWire, prefer_route,
    score_under_policy,
};
pub use route_simulate::{
    ROUTE_SIM_SCHEMA_VERSION, RouteSimDiff, RouteSimError, RouteSimReport, RouteSimRun,
    RouteSimScenario, SimBudget, SimCandidate, SimDisposition, SimProfile, SimRole, SimVariant,
    logical_effort_of, native_effort_of, parse_route_sim_scenario, render_route_sim_human,
    render_route_sim_json, simulate_route,
};
pub use skill_compose::{
    ComposeError, ComposedSkill, CompositionConstraints, CompositionEvidence, CompositionKind,
    CompositionRequest, CompositionStep, ConflictRejection, SkillComposition, compose_skills,
};
pub use skill_index::{CandidateQuery, SkillIndexEntry, SkillMetadataIndex, TokenCostHint};
pub use skill_lifecycle::{
    DiffKind, LifecycleOutcome, PinnedSkill, RegressionCheck, RegressionStatus, SkillFileDiff,
    SkillLifecycleError, SkillOverrides, SkillPinStore, SkillRegressionReport, StagedSkill,
    StagedSkillDiff, install_or_update_skill, load_skill_overrides, load_skill_pins,
    promote_staged_skill, regress_staged_skill, rollback_skill, save_skill_overrides, stage_skill,
};
pub use skill_principles::{
    AttemptKind, AttemptOutcome, AttemptRecord, DEFAULT_MAX_PRINCIPLES, DelegateContext,
    PrincipleError, PrincipleEvidence, PrincipleSelection, PrincipleSelectionRequest,
    PrincipleStep, RecommendedAction, SelectedPrinciple, inherit_principles_for_delegate,
    select_principles,
};
pub use skill_resolve::{
    AmbiguousSelection, CandidateSummary, FilesystemBodyLoader, ResolutionEvidence, ResolveBudget,
    ResolveError, SelectedSkill, SelectionModelError, SelectionModelOutcome, SelectionReason,
    SkillBodyLoader, SkillResolution, SkillSelectionModel, resolve_skills,
};
pub use skill_trust::{
    SignaturePin, SkillPin, SkillProvenance, SkillTrustDecision, SkillTrustPolicy,
    SkillTrustReport, SkillTrustState, TrustDenial, evaluate_skill_trust, quarantined_names,
    trusted_names,
};
pub use skills::{
    DiscoveredSkill, DiscoveryFinding, ManifestProblem, SafeCopyError, SkillDiscovery,
    SkillDiscoveryError, SkillMetadata, SkillPackage, SkillProblem, SkillRoots, SkillScope,
    SkillSource, copy_tree_no_symlinks, discover_skills, duplicate_names, hash_skill_tree,
};
pub use spend_authorization::{
    DispatchPurpose, RequestTokenEnvelope, SpendAuthDenial, SpendAuthorization, SpendChannel,
    authorize_dispatch_spend,
};
pub use status_projection::{RouteStatus, StatusError, StatusNotification, StatusProjection};
pub use strategy_compose::{
    AdapterHook, CheckpointObservation, CompletedUnit, CompositionAction, CompositionError,
    CompositionReplan, CompositionReplanReason, FutureAdapter, StrategyAdapters,
    StrategyComposeRequest, StrategyComposition, StrategyReplay, UnitDecision, UnitFingerprint,
    UnitObservation, UnitReuse, VerificationReport, compose_at_checkpoint, digest_bytes,
    replay_checkpoints, unit_fingerprint,
};
pub use strategy_select::{
    ADEQUATE_QUALITY_MILLIONTHS, DecompositionView, DeferredStrategy, HistoricalQuality,
    OverheadEstimate, POOR_QUALITY_BELOW_MILLIONTHS, QUALITY_SCALE_MILLIONTHS, QualityReading,
    RejectedStrategy, SelectionFactor, SelectionFactorKind, StrategyQualityObservation,
    StrategySelectError, StrategySelectRequest, StrategySelection, select_strategy,
};
pub use task_features::{
    ContextFeatures, FeatureCell, FeatureVectorError, ParallelismHint, ReworkEstimate,
    TASK_FEATURE_COLUMNS, TASK_FEATURE_SCHEMA_VERSION, TaskFeatureVector, TokenEstimate,
    ToolFeatures,
};
pub use team_allocate::{
    EmployeeCapacity, EmployeeQueue, QueuedTeamWork, TeamAllocation, TeamAllocationError,
    TeamAllocationRequest, TeamDeferral, TeamWorkDemand, allocate_team,
};
pub use team_plan::{
    InterfaceAgreement, InterfaceSpec, LeadPlanError, LeadPlanRequest, LeadPlanner,
    TeamIntegrationError, TeamInterface, TeamWorkDependency, TeamWorkPlan, TeamWorkUnit,
    lead_output_schema,
};
pub use tool_select::{
    AdmittedToolSchema, ToolCatalog, ToolCatalogEntry, ToolCostTier, ToolPermissionClass,
    ToolPinRegistry, ToolSchemaSelection, ToolSelectError, ToolSelectionAction,
    ToolSelectionEvidence, ToolSelectionRequest, ToolSelectionStep, ToolSourceKind,
    discover_builtin_tools, discover_mcp_tools, select_tools,
};
pub use uncertainty::{
    AMBIGUOUS_DELETION_REASON, ControlChannelAuthorization, FindingSource, GateKind,
    IRREVERSIBLE_GATE_REASON, MISSING_AUTHORIZATION_REASON, ResearchFinding, ResolutionStep,
    UncertaintyDecision, UncertaintyDisposition, UncertaintyInput,
    contains_non_negated_authorization, resolve_uncertainty,
};
pub use verification_skill::{
    DiscoveredVerificationSkill, EvaluationPhase, EvaluationReport, EvaluationStatus,
    GeneratedVerificationSkill, PhaseResult, PromotionOutcome, VerificationFeature,
    VerificationHelper, VerificationInterview, VerificationSkillError, VerificationSurface,
    discover_verification_skills, evaluate_verification_skill, feature_map_sections_present,
    generate_evaluate_and_maybe_promote, generate_verification_skill, promote_verification_skill,
    verification_candidates_from_discovered, verification_skill_complete,
};
