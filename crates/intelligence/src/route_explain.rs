//! Routing explanation records for audit reconstruction.
//!
//! Captures material selection facts: rejection causes, selected route/effort,
//! estimate, ranked alternatives, data-source references, policy version, and
//! an optional link to the actual outcome. Bulk payloads stay behind digests so
//! the explanation stays bounded. Reasons are short structured labels — never
//! hidden chain-of-thought.

use arma_domain::{
    ModelId, ModelRoute, ProviderAccountId, ProviderId, ReasoningEffort, Role, Sha256Digest,
    digest_payload,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    CandidateScore, HardConstraintDenial, LogicalEffort, NormalizedReasoning, PreferenceDecision,
    PreferencePath, QualityFloor, ReasoningPolicyDecision, RouteEstimate, RoutingObjective,
    ScheduleAssumption, ScoreUncertainty, policy_version,
};

/// Schema version embedded in every explanation record.
pub const ROUTING_EXPLANATION_SCHEMA_VERSION: u32 = 1;

/// Media type for stored explanation artifacts.
pub const ROUTING_EXPLANATION_MEDIA_TYPE: &str = "application/vnd.arma.routing-explanation+json";

/// Hard cap on rejected candidates retained in one record.
pub const MAX_REJECTIONS: usize = 64;

/// Hard cap on ranked alternatives retained after the winner.
pub const MAX_ALTERNATIVES: usize = 8;

/// Hard cap on short material reasons per selected route.
pub const MAX_REASONS: usize = 12;

/// Hard cap on data-source references.
pub const MAX_DATA_SOURCES: usize = 24;

/// Maximum characters kept per reason string (truncates with ellipsis).
pub const MAX_REASON_CHARS: usize = 160;

/// Soft upper bound on encoded JSON bytes for one explanation.
pub const MAX_ENCODED_BYTES: usize = 16_384;

/// Which pipeline stage rejected a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionStage {
    HardConstraint,
    Eligibility,
    Preference,
    Schedule,
    Escalation,
}

impl RejectionStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HardConstraint => "hard_constraint",
            Self::Eligibility => "eligibility",
            Self::Preference => "preference",
            Self::Schedule => "schedule",
            Self::Escalation => "escalation",
        }
    }
}

/// Structured rejection cause. Machine-readable; not free-form CoT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RejectionCause {
    QualityFloor {
        required: String,
        capability: String,
    },
    Fit {
        detail: String,
    },
    DataPolicy {
        provider: String,
    },
    AccountUnauthorized {
        account: String,
    },
    Spend {
        detail: String,
    },
    Deadline {
        remaining_ms: u64,
        estimated_latency_ms: u64,
    },
    HealthBlocked,
    RoleOverride {
        role: String,
    },
    Catalog {
        detail: String,
    },
    Registry {
        detail: String,
    },
    Unsupported {
        detail: String,
    },
    Paid {
        detail: String,
    },
    UnknownPrice,
    StaleUnknown {
        age_ms: u64,
    },
    QuotaExhausted,
    PreferenceFloor {
        detail: String,
    },
    ScheduleInfeasible {
        estimated_ms: u64,
        remaining_ms: u64,
    },
    Escalation {
        detail: String,
    },
    Other {
        detail: String,
    },
}

impl RejectionCause {
    pub fn from_hard(denial: &HardConstraintDenial) -> Self {
        match denial {
            HardConstraintDenial::QualityFloor {
                required,
                capability,
            } => Self::QualityFloor {
                required: required.as_str().into(),
                capability: capability.as_str().into(),
            },
            HardConstraintDenial::Fit { detail } => Self::Fit {
                detail: clip_reason(detail),
            },
            HardConstraintDenial::DataPolicy { provider } => Self::DataPolicy {
                provider: provider.0.clone(),
            },
            HardConstraintDenial::AccountUnauthorized { account } => Self::AccountUnauthorized {
                account: account.to_string(),
            },
            HardConstraintDenial::Spend { detail } => Self::Spend {
                detail: clip_reason(detail),
            },
            HardConstraintDenial::Deadline {
                remaining_ms,
                estimated_latency_ms,
            } => Self::Deadline {
                remaining_ms: *remaining_ms,
                estimated_latency_ms: *estimated_latency_ms,
            },
            HardConstraintDenial::HealthBlocked => Self::HealthBlocked,
            HardConstraintDenial::RoleOverride { role } => Self::RoleOverride {
                role: role_label(*role).into(),
            },
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::QualityFloor {
                required,
                capability,
            } => format!("quality floor {required} unmet (capability {capability})"),
            Self::Fit { detail } => format!("fit: {detail}"),
            Self::DataPolicy { provider } => format!("data policy blocked provider {provider}"),
            Self::AccountUnauthorized { account } => format!("account unauthorized {account}"),
            Self::Spend { detail } => format!("spend: {detail}"),
            Self::Deadline {
                remaining_ms,
                estimated_latency_ms,
            } => format!("deadline {remaining_ms}ms < estimate {estimated_latency_ms}ms"),
            Self::HealthBlocked => "health blocked".into(),
            Self::RoleOverride { role } => format!("role override excluded ({role})"),
            Self::Catalog { detail } => format!("catalog: {detail}"),
            Self::Registry { detail } => format!("registry: {detail}"),
            Self::Unsupported { detail } => format!("unsupported: {detail}"),
            Self::Paid { detail } => format!("paid: {detail}"),
            Self::UnknownPrice => "unknown price".into(),
            Self::StaleUnknown { age_ms } => format!("stale unknown age_ms={age_ms}"),
            Self::QuotaExhausted => "quota exhausted".into(),
            Self::PreferenceFloor { detail } => format!("preference: {detail}"),
            Self::ScheduleInfeasible {
                estimated_ms,
                remaining_ms,
            } => format!("schedule infeasible {estimated_ms}ms > {remaining_ms}ms"),
            Self::Escalation { detail } => format!("escalation: {detail}"),
            Self::Other { detail } => detail.clone(),
        }
    }
}

/// One candidate rejection retained for audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateRejection {
    pub candidate_id: String,
    pub stage: RejectionStage,
    pub cause: RejectionCause,
}

/// Selected route and effort as recorded for audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedRouteRecord {
    pub candidate_id: String,
    pub provider_id: String,
    pub account_id: String,
    pub model_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logical_effort: Option<LogicalEffort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference_path: Option<PreferencePath>,
    /// Short material reasons only.
    pub reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utility: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_uncertainty: Option<ScoreUncertainty>,
}

/// Compact wall-clock / token estimate retained on the explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstimateRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_ms: Option<u64>,
    pub assumption: ScheduleAssumption,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rework_millionths: Option<u64>,
}

/// Compact alternative that was not selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlternativeRecord {
    pub candidate_id: String,
    pub free: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_pico_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utility: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_time_ms: Option<u64>,
    /// Why it lost to the winner (short).
    pub note: String,
}

/// Kind of referenced input used for the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSourceKind {
    CatalogSnapshot,
    IdentityRegistry,
    TaskFeatures,
    ScorePriors,
    EtaObservation,
    QuotaLedger,
    HealthTelemetry,
    PolicyConfig,
    PreferencePolicy,
    ReasoningSurface,
    OutcomeArtifact,
}

impl DataSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CatalogSnapshot => "catalog_snapshot",
            Self::IdentityRegistry => "identity_registry",
            Self::TaskFeatures => "task_features",
            Self::ScorePriors => "score_priors",
            Self::EtaObservation => "eta_observation",
            Self::QuotaLedger => "quota_ledger",
            Self::HealthTelemetry => "health_telemetry",
            Self::PolicyConfig => "policy_config",
            Self::PreferencePolicy => "preference_policy",
            Self::ReasoningSurface => "reasoning_surface",
            Self::OutcomeArtifact => "outcome_artifact",
        }
    }
}

/// Reference to an external payload. The explanation never embeds the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataSourceRef {
    pub kind: DataSourceKind,
    /// Opaque locator: digest hex, catalog version, or stable config id.
    pub reference: String,
}

/// Link from the selection record to the actual turn/outcome evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutcomeLink {
    /// SHA-256 of a retained outcome / verification artifact.
    ArtifactDigest { digest_hex: String },
    /// Opaque turn or attempt id retained by the coordinator.
    TurnRef { turn_id: String },
    /// Decision id when the route choice was journaled as a decision.
    DecisionRef { decision_id: String },
}

/// Durable routing explanation. Audit reconstructs selection from this alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingExplanation {
    pub schema_version: u32,
    pub explanation_id: String,
    pub policy_version: String,
    pub objective: RoutingObjective,
    pub quality_floor: QualityFloor,
    pub rejections: Vec<CandidateRejection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected: Option<SelectedRouteRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimate: Option<EstimateRecord>,
    pub alternatives: Vec<AlternativeRecord>,
    pub data_sources: Vec<DataSourceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome_link: Option<OutcomeLink>,
}

/// Audit view rebuilt from an explanation without any hidden CoT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaterialSelection {
    pub explanation_id: String,
    pub policy_version: String,
    pub objective: String,
    pub quality_floor_risk: String,
    pub selected_candidate: Option<String>,
    pub selected_route: Option<String>,
    pub logical_effort: Option<String>,
    pub native_effort: Option<String>,
    pub preference_path: Option<String>,
    pub estimate_ms: Option<u64>,
    pub estimate_assumption: Option<String>,
    pub rejection_count: usize,
    pub rejection_labels: Vec<String>,
    pub alternative_ids: Vec<String>,
    pub data_source_refs: Vec<String>,
    pub outcome_link: Option<String>,
    pub selection_reasons: Vec<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouteExplainError {
    #[error(
        "explanation schema version {found} unsupported (want {ROUTING_EXPLANATION_SCHEMA_VERSION})"
    )]
    UnsupportedSchema { found: u32 },
    #[error("explanation_id is empty")]
    EmptyId,
    #[error("explanation exceeds size bound ({bytes} > {MAX_ENCODED_BYTES})")]
    Oversized { bytes: usize },
    #[error("explanation payload could not be encoded or decoded")]
    Codec,
    #[error("rejection list exceeds {MAX_REJECTIONS}")]
    TooManyRejections,
    #[error("alternative list exceeds {MAX_ALTERNATIVES}")]
    TooManyAlternatives,
    #[error("data source list exceeds {MAX_DATA_SOURCES}")]
    TooManyDataSources,
}

/// Inputs assembled from prior routing stages.
#[derive(Debug, Clone)]
pub struct ExplainInput {
    pub explanation_id: String,
    pub objective: RoutingObjective,
    pub quality_floor: QualityFloor,
    pub rejections: Vec<CandidateRejection>,
    pub selected_route: Option<ModelRoute>,
    pub preference: Option<PreferenceDecision>,
    pub reasoning: Option<ReasoningPolicyDecision>,
    pub estimate: Option<RouteEstimate>,
    pub score: Option<CandidateScore>,
    pub alternatives: Vec<AlternativeRecord>,
    pub data_sources: Vec<DataSourceRef>,
    pub outcome_link: Option<OutcomeLink>,
}

impl ExplainInput {
    pub fn new(
        explanation_id: impl Into<String>,
        objective: RoutingObjective,
        quality_floor: QualityFloor,
    ) -> Self {
        Self {
            explanation_id: explanation_id.into(),
            objective,
            quality_floor,
            rejections: Vec::new(),
            selected_route: None,
            preference: None,
            reasoning: None,
            estimate: None,
            score: None,
            alternatives: Vec::new(),
            data_sources: Vec::new(),
            outcome_link: None,
        }
    }
}

/// Build a bounded routing explanation from stage outputs.
pub fn build_explanation(input: ExplainInput) -> Result<RoutingExplanation, RouteExplainError> {
    if input.explanation_id.trim().is_empty() {
        return Err(RouteExplainError::EmptyId);
    }
    if input.rejections.len() > MAX_REJECTIONS {
        return Err(RouteExplainError::TooManyRejections);
    }
    if input.alternatives.len() > MAX_ALTERNATIVES {
        return Err(RouteExplainError::TooManyAlternatives);
    }
    if input.data_sources.len() > MAX_DATA_SOURCES {
        return Err(RouteExplainError::TooManyDataSources);
    }

    let selected = match (&input.preference, &input.selected_route, &input.score) {
        (
            Some(PreferenceDecision::Selected {
                path,
                score,
                reasons,
            }),
            route,
            _,
        ) => Some(selected_from_preference(
            route.as_ref(),
            score,
            *path,
            reasons,
            input.reasoning.as_ref(),
        )),
        (Some(PreferenceDecision::NoneAvailable { .. }), _, _) => None,
        (None, Some(route), score) => Some(selected_from_route(
            route,
            score.as_ref(),
            input.reasoning.as_ref(),
            &[],
            None,
        )),
        (None, None, Some(score)) => Some(SelectedRouteRecord {
            candidate_id: score.candidate_id.clone(),
            provider_id: String::new(),
            account_id: String::new(),
            model_id: String::new(),
            logical_effort: input.reasoning.as_ref().map(|r| r.logical),
            native_effort: input
                .reasoning
                .as_ref()
                .and_then(|r| native_from_normalized(&r.normalized)),
            preference_path: None,
            reasons: clip_reasons(&score.reasons),
            utility: Some(score.utility),
            score_uncertainty: Some(score.uncertainty),
        }),
        _ => None,
    };

    let estimate = match (&input.estimate, &input.score) {
        (Some(route_est), score) => Some(EstimateRecord {
            estimated_ms: route_est.estimated_ms,
            assumption: route_est.assumption,
            expected_tokens: score.as_ref().map(|s| s.expected_tokens),
            expected_rework_millionths: score.as_ref().map(|s| s.expected_rework_millionths),
        }),
        (None, Some(score)) => Some(EstimateRecord {
            estimated_ms: Some(score.expected_time_ms),
            assumption: ScheduleAssumption::MeasuredLatency,
            expected_tokens: Some(score.expected_tokens),
            expected_rework_millionths: Some(score.expected_rework_millionths),
        }),
        (None, None) => None,
    };

    let mut explanation = RoutingExplanation {
        schema_version: ROUTING_EXPLANATION_SCHEMA_VERSION,
        explanation_id: input.explanation_id,
        policy_version: policy_version().into(),
        objective: input.objective,
        quality_floor: input.quality_floor,
        rejections: input.rejections,
        selected,
        estimate,
        alternatives: input.alternatives,
        data_sources: input.data_sources,
        outcome_link: input.outcome_link,
    };
    enforce_bounds(&mut explanation)?;
    let encoded = encode_explanation(&explanation)?;
    if encoded.len() > MAX_ENCODED_BYTES {
        return Err(RouteExplainError::Oversized {
            bytes: encoded.len(),
        });
    }
    Ok(explanation)
}

/// Attach an outcome link after the turn finishes. Keeps the original selection.
pub fn link_outcome(
    mut explanation: RoutingExplanation,
    link: OutcomeLink,
) -> Result<RoutingExplanation, RouteExplainError> {
    explanation.outcome_link = Some(link);
    enforce_bounds(&mut explanation)?;
    let encoded = encode_explanation(&explanation)?;
    if encoded.len() > MAX_ENCODED_BYTES {
        return Err(RouteExplainError::Oversized {
            bytes: encoded.len(),
        });
    }
    Ok(explanation)
}

/// Encode as compact canonical JSON bytes.
pub fn encode_explanation(record: &RoutingExplanation) -> Result<Vec<u8>, RouteExplainError> {
    serde_json::to_vec(record).map_err(|_| RouteExplainError::Codec)
}

/// Decode and validate schema/size bounds.
pub fn decode_explanation(bytes: &[u8]) -> Result<RoutingExplanation, RouteExplainError> {
    if bytes.len() > MAX_ENCODED_BYTES {
        return Err(RouteExplainError::Oversized { bytes: bytes.len() });
    }
    let record: RoutingExplanation =
        serde_json::from_slice(bytes).map_err(|_| RouteExplainError::Codec)?;
    if record.schema_version != ROUTING_EXPLANATION_SCHEMA_VERSION {
        return Err(RouteExplainError::UnsupportedSchema {
            found: record.schema_version,
        });
    }
    if record.explanation_id.trim().is_empty() {
        return Err(RouteExplainError::EmptyId);
    }
    if record.rejections.len() > MAX_REJECTIONS {
        return Err(RouteExplainError::TooManyRejections);
    }
    if record.alternatives.len() > MAX_ALTERNATIVES {
        return Err(RouteExplainError::TooManyAlternatives);
    }
    if record.data_sources.len() > MAX_DATA_SOURCES {
        return Err(RouteExplainError::TooManyDataSources);
    }
    Ok(record)
}

/// Content digest of the encoded explanation (for artifact registration).
pub fn explanation_digest(record: &RoutingExplanation) -> Result<Sha256Digest, RouteExplainError> {
    Ok(digest_payload(&encode_explanation(record)?))
}

/// Reconstruct material selection facts without any model CoT.
pub fn reconstruct_material_selection(record: &RoutingExplanation) -> MaterialSelection {
    let selected_route = record.selected.as_ref().map(|s| {
        if s.provider_id.is_empty() && s.model_id.is_empty() {
            s.candidate_id.clone()
        } else {
            format!("{}/{}/{}", s.provider_id, s.account_id, s.model_id)
        }
    });
    MaterialSelection {
        explanation_id: record.explanation_id.clone(),
        policy_version: record.policy_version.clone(),
        objective: record.objective.as_str().into(),
        quality_floor_risk: record.quality_floor.min_risk.as_str().into(),
        selected_candidate: record.selected.as_ref().map(|s| s.candidate_id.clone()),
        selected_route,
        logical_effort: record
            .selected
            .as_ref()
            .and_then(|s| s.logical_effort.map(|e| e.as_str().into())),
        native_effort: record
            .selected
            .as_ref()
            .and_then(|s| s.native_effort.clone()),
        preference_path: record
            .selected
            .as_ref()
            .and_then(|s| s.preference_path.map(|p| p.as_str().into())),
        estimate_ms: record.estimate.as_ref().and_then(|e| e.estimated_ms),
        estimate_assumption: record
            .estimate
            .as_ref()
            .map(|e| e.assumption.as_str().into()),
        rejection_count: record.rejections.len(),
        rejection_labels: record
            .rejections
            .iter()
            .map(|r| {
                format!(
                    "{}@{}: {}",
                    r.candidate_id,
                    r.stage.as_str(),
                    r.cause.label()
                )
            })
            .collect(),
        alternative_ids: record
            .alternatives
            .iter()
            .map(|a| a.candidate_id.clone())
            .collect(),
        data_source_refs: record
            .data_sources
            .iter()
            .map(|d| format!("{}:{}", d.kind.as_str(), d.reference))
            .collect(),
        outcome_link: record.outcome_link.as_ref().map(|link| match link {
            OutcomeLink::ArtifactDigest { digest_hex } => format!("artifact:{digest_hex}"),
            OutcomeLink::TurnRef { turn_id } => format!("turn:{turn_id}"),
            OutcomeLink::DecisionRef { decision_id } => format!("decision:{decision_id}"),
        }),
        selection_reasons: record
            .selected
            .as_ref()
            .map(|s| s.reasons.clone())
            .unwrap_or_default(),
    }
}

/// Helper: build an alternative row from a scored candidate that lost.
pub fn alternative_from_score(
    score: &CandidateScore,
    free: bool,
    pico: Option<u64>,
    note: &str,
) -> AlternativeRecord {
    AlternativeRecord {
        candidate_id: score.candidate_id.clone(),
        free,
        known_pico_usd: pico,
        utility: Some(score.utility),
        expected_time_ms: Some(score.expected_time_ms),
        note: clip_reason(note),
    }
}

/// Helper: digest-hex reference for a data source payload.
pub fn data_source_from_bytes(kind: DataSourceKind, bytes: &[u8]) -> DataSourceRef {
    DataSourceRef {
        kind,
        reference: digest_hex(digest_payload(bytes)),
    }
}

/// Helper: outcome link from a digest.
pub fn outcome_from_digest(digest: Sha256Digest) -> OutcomeLink {
    OutcomeLink::ArtifactDigest {
        digest_hex: digest_hex(digest),
    }
}

/// Map a model route into stable string fields.
pub fn route_fields(route: &ModelRoute) -> (String, String, String) {
    (
        route.provider_id.0.clone(),
        route.account_id.to_string(),
        route.model_id.0.clone(),
    )
}

fn selected_from_preference(
    route: Option<&ModelRoute>,
    score: &CandidateScore,
    path: PreferencePath,
    reasons: &[String],
    reasoning: Option<&ReasoningPolicyDecision>,
) -> SelectedRouteRecord {
    let (provider_id, account_id, model_id) = match route {
        Some(route) => route_fields(route),
        None => (String::new(), String::new(), String::new()),
    };
    SelectedRouteRecord {
        candidate_id: score.candidate_id.clone(),
        provider_id,
        account_id,
        model_id,
        logical_effort: reasoning.map(|r| r.logical),
        native_effort: reasoning.and_then(|r| native_from_normalized(&r.normalized)),
        preference_path: Some(path),
        reasons: clip_reasons(reasons),
        utility: Some(score.utility),
        score_uncertainty: Some(score.uncertainty),
    }
}

fn selected_from_route(
    route: &ModelRoute,
    score: Option<&CandidateScore>,
    reasoning: Option<&ReasoningPolicyDecision>,
    reasons: &[String],
    path: Option<PreferencePath>,
) -> SelectedRouteRecord {
    let (provider_id, account_id, model_id) = route_fields(route);
    SelectedRouteRecord {
        candidate_id: score
            .map(|s| s.candidate_id.clone())
            .unwrap_or_else(|| format!("{provider_id}/{model_id}")),
        provider_id,
        account_id,
        model_id,
        logical_effort: reasoning.map(|r| r.logical),
        native_effort: reasoning.and_then(|r| native_from_normalized(&r.normalized)),
        preference_path: path,
        reasons: clip_reasons(reasons),
        utility: score.map(|s| s.utility),
        score_uncertainty: score.map(|s| s.uncertainty),
    }
}

fn native_from_normalized(normalized: &NormalizedReasoning) -> Option<String> {
    match normalized {
        NormalizedReasoning::Exact { native } | NormalizedReasoning::Default { native } => {
            Some(native.0.clone())
        }
        NormalizedReasoning::NoAdjustable => None,
    }
}

fn role_label(role: Role) -> &'static str {
    match role {
        Role::Classifier => "classifier",
        Role::RequirementsPlanner => "requirements_planner",
        Role::AcceptancePlanner => "acceptance_planner",
        Role::Executor => "executor",
        Role::Lead => "lead",
        Role::Reviewer => "reviewer",
        Role::Researcher => "researcher",
        Role::CouncilChair => "council_chair",
        Role::Curator => "curator",
        Role::Learner => "learner",
    }
}

fn enforce_bounds(record: &mut RoutingExplanation) -> Result<(), RouteExplainError> {
    if record.rejections.len() > MAX_REJECTIONS {
        return Err(RouteExplainError::TooManyRejections);
    }
    if record.alternatives.len() > MAX_ALTERNATIVES {
        return Err(RouteExplainError::TooManyAlternatives);
    }
    if record.data_sources.len() > MAX_DATA_SOURCES {
        return Err(RouteExplainError::TooManyDataSources);
    }
    if let Some(selected) = &mut record.selected {
        selected.reasons = clip_reasons(&selected.reasons);
    }
    for alt in &mut record.alternatives {
        alt.note = clip_reason(&alt.note);
    }
    Ok(())
}

fn clip_reasons(reasons: &[String]) -> Vec<String> {
    reasons
        .iter()
        .take(MAX_REASONS)
        .map(|r| clip_reason(r))
        .collect()
}

fn clip_reason(reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.chars().count() <= MAX_REASON_CHARS {
        return trimmed.to_string();
    }
    let mut out: String = trimmed
        .chars()
        .take(MAX_REASON_CHARS.saturating_sub(1))
        .collect();
    out.push('…');
    out
}

fn digest_hex(digest: Sha256Digest) -> String {
    digest.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Convenience constructor for a [`ModelRoute`] in tests and dry-runs.
pub fn model_route(provider: &str, account: ProviderAccountId, model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId(provider.into()),
        account_id: account,
        model_id: ModelId(model.into()),
    }
}

/// Optional native effort string helper for records built outside reasoning policy.
pub fn native_effort_label(effort: &ReasoningEffort) -> String {
    effort.0.clone()
}
