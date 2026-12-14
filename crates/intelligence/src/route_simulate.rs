//! Offline router simulator for dry-run scenarios.
//!
//! Loads a task profile, budget, account availability, and candidate pool,
//! then applies preference + reasoning policy without live dispatch. Named
//! variants mutate quota or the model pool so callers can show how the
//! selection changes. Output includes a [`RoutingExplanation`] and a compact
//! human/JSON report.

use std::collections::BTreeSet;

use arma_domain::{Confidence, ProviderAccountId, Role};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Ambiguity, CandidateRejection, CandidateScore, ClassifyDisposition, DataSourceKind,
    DataSourceRef, DecompositionPotential, ExplainInput, LogicalEffort, MaterialSelection,
    NativeReasoningSurface, NormalizedReasoning, PreferenceDecision, PreferencePolicy,
    QualityFloor, ReasoningBudget, ReasoningPolicyDecision, ReasoningPolicyError,
    ReasoningPolicyRequest, RejectionCause, RejectionStage, RiskLevel, RouteEstimate,
    RoutingExplanation, RoutingObjective, ScheduleAssumption, ScoreCandidate, ScorePriors,
    ScorePriorsWire, TaskFeatureVector, TaskProfile, TaskType, Uncertainty, alternative_from_score,
    build_explanation, data_source_from_bytes, model_route, prefer_route,
    reconstruct_material_selection, score_candidate, select_reasoning,
};

/// Scenario schema version for dry-run fixtures.
pub const ROUTE_SIM_SCHEMA_VERSION: u32 = 1;

/// One candidate in the simulated pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimCandidate {
    pub candidate_id: String,
    pub provider_id: String,
    /// Stable UUID string for the provider account.
    pub account_id: String,
    pub model_id: String,
    pub risk_capability: RiskLevel,
    pub free: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_pico_usd: Option<u64>,
    /// When false the candidate is rejected before preference (account unavailable).
    #[serde(default = "default_true")]
    pub account_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_latency_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_millionths: Option<u64>,
    #[serde(default)]
    pub switching: bool,
}

fn default_true() -> bool {
    true
}

/// Compact profile fields for scenarios (maps onto [`TaskProfile`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimProfile {
    pub task_type: TaskType,
    pub complexity: crate::Complexity,
    pub risk: RiskLevel,
    pub confidence: Confidence,
    pub uncertainty: Uncertainty,
    #[serde(default = "default_clear")]
    pub ambiguity: Ambiguity,
    #[serde(default = "default_sequential")]
    pub decomposition: DecompositionPotential,
    #[serde(default = "default_assessed")]
    pub disposition: SimDisposition,
}

fn default_clear() -> Ambiguity {
    Ambiguity::Clear
}

fn default_sequential() -> DecompositionPotential {
    DecompositionPotential::Sequential
}

fn default_assessed() -> SimDisposition {
    SimDisposition::Assessed
}

/// Wire form of [`ClassifyDisposition`] without gap payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimDisposition {
    Assessed,
}

impl SimDisposition {
    fn into_disposition(self) -> ClassifyDisposition {
        match self {
            Self::Assessed => ClassifyDisposition::Assessed,
        }
    }
}

impl SimProfile {
    pub fn into_task_profile(self) -> TaskProfile {
        TaskProfile {
            complexity: self.complexity,
            risk: self.risk,
            ambiguity: self.ambiguity,
            task_type: self.task_type,
            dependencies: Vec::new(),
            decomposition: self.decomposition,
            confidence: self.confidence,
            uncertainty: self.uncertainty,
            disposition: self.disposition.into_disposition(),
            reasons: vec!["route-sim scenario".into()],
        }
    }
}

/// Budget / preference knobs for one simulation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimBudget {
    pub quality_floor: QualityFloor,
    pub premium_reserve_pico_usd: u64,
    pub remaining_spend_pico_usd: u64,
    #[serde(default)]
    pub priors: ScorePriorsWire,
}

impl SimBudget {
    pub fn preference_policy(&self) -> PreferencePolicy {
        PreferencePolicy {
            quality_floor: self.quality_floor,
            premium_reserve_pico_usd: self.premium_reserve_pico_usd,
            remaining_spend_pico_usd: self.remaining_spend_pico_usd,
            priors: self.priors,
        }
    }
}

/// Variant overlay: change quota and/or candidate pool relative to the base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SimVariant {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_spend_pico_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub premium_reserve_pico_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality_floor: Option<QualityFloor>,
    /// Candidate ids removed from the pool for this variant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_candidates: Vec<String>,
    /// Candidates added (or replacing same id) for this variant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add_candidates: Vec<SimCandidate>,
    /// Force account_available=false for these ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_accounts: Vec<String>,
}

/// Full offline scenario consumed by the simulator and CLI dry-run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSimScenario {
    pub schema_version: u32,
    pub id: String,
    pub profile: SimProfile,
    #[serde(default = "default_executor")]
    pub role: SimRole,
    pub budget: SimBudget,
    pub reasoning_surface: NativeReasoningSurface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<TaskFeatureVector>,
    pub candidates: Vec<SimCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variants: Vec<SimVariant>,
}

fn default_executor() -> SimRole {
    SimRole::Executor
}

/// Role names accepted in scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimRole {
    Executor,
    Reviewer,
    Lead,
    CouncilChair,
    Researcher,
    Classifier,
    RequirementsPlanner,
    AcceptancePlanner,
    Curator,
    Learner,
}

impl SimRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executor => "executor",
            Self::Reviewer => "reviewer",
            Self::Lead => "lead",
            Self::CouncilChair => "council_chair",
            Self::Researcher => "researcher",
            Self::Classifier => "classifier",
            Self::RequirementsPlanner => "requirements_planner",
            Self::AcceptancePlanner => "acceptance_planner",
            Self::Curator => "curator",
            Self::Learner => "learner",
        }
    }

    pub fn into_role(self) -> Role {
        match self {
            Self::Executor => Role::Executor,
            Self::Reviewer => Role::Reviewer,
            Self::Lead => Role::Lead,
            Self::CouncilChair => Role::CouncilChair,
            Self::Researcher => Role::Researcher,
            Self::Classifier => Role::Classifier,
            Self::RequirementsPlanner => Role::RequirementsPlanner,
            Self::AcceptancePlanner => Role::AcceptancePlanner,
            Self::Curator => Role::Curator,
            Self::Learner => Role::Learner,
        }
    }
}

/// One simulated selection (base or variant).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSimRun {
    pub run_id: String,
    pub remaining_spend_pico_usd: u64,
    pub candidate_ids: Vec<String>,
    pub preference: PreferenceDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<ReasoningPolicyDecision>,
    pub explanation: RoutingExplanation,
    pub material: MaterialSelection,
    pub rejections: Vec<CandidateRejection>,
}

/// Diff between the base run and a variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSimDiff {
    pub variant_id: String,
    pub base_selected: Option<String>,
    pub variant_selected: Option<String>,
    pub selection_changed: bool,
    pub base_effort: Option<String>,
    pub variant_effort: Option<String>,
    pub notes: Vec<String>,
}

/// Full simulator report for one scenario file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteSimReport {
    pub scenario_id: String,
    pub schema_version: u32,
    pub base: RouteSimRun,
    pub variants: Vec<RouteSimRun>,
    pub diffs: Vec<RouteSimDiff>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RouteSimError {
    #[error("unsupported route-sim schema version {found} (want {ROUTE_SIM_SCHEMA_VERSION})")]
    UnsupportedSchema { found: u32 },
    #[error("scenario id is empty")]
    EmptyId,
    #[error("scenario has no candidates")]
    EmptyPool,
    #[error("invalid account id `{id}`")]
    BadAccount { id: String },
    #[error("duplicate candidate id `{id}`")]
    DuplicateCandidate { id: String },
    #[error("unknown candidate id `{id}` in variant `{variant}`")]
    UnknownCandidate { variant: String, id: String },
    #[error("feature vector invalid: {0}")]
    Features(String),
    #[error("reasoning policy: {0}")]
    Reasoning(String),
    #[error("explanation: {0}")]
    Explanation(String),
    #[error("scenario payload could not be decoded")]
    Codec,
}

impl From<ReasoningPolicyError> for RouteSimError {
    fn from(value: ReasoningPolicyError) -> Self {
        Self::Reasoning(format!("{value:?}"))
    }
}

/// Parse a scenario JSON document.
pub fn parse_route_sim_scenario(text: &str) -> Result<RouteSimScenario, RouteSimError> {
    serde_json::from_str(text).map_err(|_| RouteSimError::Codec)
}

/// Run the base scenario and every variant; produce explanations and diffs.
pub fn simulate_route(scenario: &RouteSimScenario) -> Result<RouteSimReport, RouteSimError> {
    validate_scenario(scenario)?;
    let base = simulate_one(scenario, "base", &scenario.budget, &scenario.candidates)?;
    let mut variants = Vec::with_capacity(scenario.variants.len());
    let mut diffs = Vec::with_capacity(scenario.variants.len());
    for variant in &scenario.variants {
        let (budget, pool) = apply_variant(scenario, variant)?;
        let run = simulate_one(scenario, &variant.id, &budget, &pool)?;
        diffs.push(diff_runs(&base, &run, &variant.id));
        variants.push(run);
    }
    Ok(RouteSimReport {
        scenario_id: scenario.id.clone(),
        schema_version: scenario.schema_version,
        base,
        variants,
        diffs,
    })
}

/// Human-readable dry-run text.
pub fn render_route_sim_human(report: &RouteSimReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Route dry-run: {}\nPolicy: {}\nObjective: {}\n",
        report.scenario_id, report.base.explanation.policy_version, report.base.material.objective
    ));
    render_run(&mut out, &report.base, "base");
    for run in &report.variants {
        out.push('\n');
        render_run(&mut out, run, &run.run_id);
    }
    if !report.diffs.is_empty() {
        out.push_str("\nChanges vs base:\n");
        for diff in &report.diffs {
            out.push_str(&format!(
                "- {}: selection_changed={} base={} variant={}\n",
                diff.variant_id,
                diff.selection_changed,
                diff.base_selected.as_deref().unwrap_or("(none)"),
                diff.variant_selected.as_deref().unwrap_or("(none)")
            ));
            for note in &diff.notes {
                out.push_str(&format!("    {note}\n"));
            }
        }
    }
    out
}

/// Pretty JSON dry-run report.
pub fn render_route_sim_json(report: &RouteSimReport) -> Result<String, RouteSimError> {
    serde_json::to_string_pretty(report).map_err(|_| RouteSimError::Codec)
}

fn validate_scenario(scenario: &RouteSimScenario) -> Result<(), RouteSimError> {
    if scenario.schema_version != ROUTE_SIM_SCHEMA_VERSION {
        return Err(RouteSimError::UnsupportedSchema {
            found: scenario.schema_version,
        });
    }
    if scenario.id.trim().is_empty() {
        return Err(RouteSimError::EmptyId);
    }
    if scenario.candidates.is_empty() {
        return Err(RouteSimError::EmptyPool);
    }
    let mut seen = BTreeSet::new();
    for candidate in &scenario.candidates {
        if !seen.insert(candidate.candidate_id.clone()) {
            return Err(RouteSimError::DuplicateCandidate {
                id: candidate.candidate_id.clone(),
            });
        }
        parse_account(&candidate.account_id)?;
    }
    if let Some(features) = &scenario.features {
        features
            .validate()
            .map_err(|error| RouteSimError::Features(error.to_string()))?;
    }
    for variant in &scenario.variants {
        for id in &variant.remove_candidates {
            if !scenario.candidates.iter().any(|c| &c.candidate_id == id) {
                return Err(RouteSimError::UnknownCandidate {
                    variant: variant.id.clone(),
                    id: id.clone(),
                });
            }
        }
        for candidate in &variant.add_candidates {
            parse_account(&candidate.account_id)?;
        }
    }
    Ok(())
}

fn parse_account(raw: &str) -> Result<ProviderAccountId, RouteSimError> {
    raw.parse()
        .map_err(|_| RouteSimError::BadAccount { id: raw.into() })
}

fn apply_variant(
    scenario: &RouteSimScenario,
    variant: &SimVariant,
) -> Result<(SimBudget, Vec<SimCandidate>), RouteSimError> {
    let mut budget = scenario.budget.clone();
    if let Some(remaining) = variant.remaining_spend_pico_usd {
        budget.remaining_spend_pico_usd = remaining;
    }
    if let Some(reserve) = variant.premium_reserve_pico_usd {
        budget.premium_reserve_pico_usd = reserve;
    }
    if let Some(floor) = variant.quality_floor {
        budget.quality_floor = floor;
    }

    let remove: BTreeSet<&str> = variant
        .remove_candidates
        .iter()
        .map(String::as_str)
        .collect();
    let unavailable: BTreeSet<&str> = variant
        .unavailable_accounts
        .iter()
        .map(String::as_str)
        .collect();

    let mut pool: Vec<SimCandidate> = scenario
        .candidates
        .iter()
        .filter(|c| !remove.contains(c.candidate_id.as_str()))
        .cloned()
        .collect();

    for candidate in &variant.add_candidates {
        if let Some(existing) = pool
            .iter_mut()
            .find(|c| c.candidate_id == candidate.candidate_id)
        {
            *existing = candidate.clone();
        } else {
            pool.push(candidate.clone());
        }
    }

    for candidate in &mut pool {
        if unavailable.contains(candidate.candidate_id.as_str()) {
            candidate.account_available = false;
        }
    }

    if pool.is_empty() {
        return Err(RouteSimError::EmptyPool);
    }
    Ok((budget, pool))
}

fn simulate_one(
    scenario: &RouteSimScenario,
    run_id: &str,
    budget: &SimBudget,
    pool: &[SimCandidate],
) -> Result<RouteSimRun, RouteSimError> {
    let profile = scenario.profile.clone().into_task_profile();
    let features = scenario
        .features
        .clone()
        .unwrap_or_else(|| TaskFeatureVector::from_profile(&profile));
    features
        .validate()
        .map_err(|error| RouteSimError::Features(error.to_string()))?;

    let mut rejections = Vec::new();
    let mut eligible = Vec::new();
    for candidate in pool {
        if !candidate.account_available {
            rejections.push(CandidateRejection {
                candidate_id: candidate.candidate_id.clone(),
                stage: RejectionStage::Eligibility,
                cause: RejectionCause::AccountUnauthorized {
                    account: candidate.account_id.clone(),
                },
            });
            continue;
        }
        if !candidate.free {
            match candidate.known_pico_usd {
                None => {
                    rejections.push(CandidateRejection {
                        candidate_id: candidate.candidate_id.clone(),
                        stage: RejectionStage::Eligibility,
                        cause: RejectionCause::UnknownPrice,
                    });
                    continue;
                }
                Some(cost) if cost > budget.remaining_spend_pico_usd => {
                    rejections.push(CandidateRejection {
                        candidate_id: candidate.candidate_id.clone(),
                        stage: RejectionStage::Eligibility,
                        cause: RejectionCause::Paid {
                            detail: format!(
                                "cost {cost} exceeds remaining {}",
                                budget.remaining_spend_pico_usd
                            ),
                        },
                    });
                    continue;
                }
                Some(_) => {}
            }
        }
        eligible.push(to_score_candidate(candidate, &features));
    }

    let policy = budget.preference_policy();
    let preference = prefer_route(&policy, &eligible);
    // Capture preference-floor rejections that prefer_route only puts in reasons.
    let preference_reasons = match &preference {
        PreferenceDecision::Selected { reasons, .. }
        | PreferenceDecision::NoneAvailable { reasons } => reasons.as_slice(),
    };
    for reason in preference_reasons {
        if let Some(id) = reason.strip_prefix("rejected ") {
            let id = id.split(':').next().unwrap_or(id).trim();
            if !id.is_empty()
                && !rejections.iter().any(|r| r.candidate_id == id)
                && pool.iter().any(|c| c.candidate_id == id)
            {
                rejections.push(CandidateRejection {
                    candidate_id: id.into(),
                    stage: RejectionStage::Preference,
                    cause: RejectionCause::PreferenceFloor {
                        detail: reason.clone(),
                    },
                });
            }
        }
    }

    let reasoning = select_reasoning(&ReasoningPolicyRequest {
        profile: &profile,
        role: scenario.role.into_role(),
        surface: &scenario.reasoning_surface,
        budget: ReasoningBudget::default(),
        current: None,
        escalate: false,
    })?;

    let selected_id = preference.selected_id().map(str::to_owned);
    let selected_sim = selected_id
        .as_ref()
        .and_then(|id| pool.iter().find(|c| &c.candidate_id == id));
    let selected_route = match selected_sim {
        Some(candidate) => {
            let account = parse_account(&candidate.account_id)?;
            Some(model_route(
                &candidate.provider_id,
                account,
                &candidate.model_id,
            ))
        }
        None => None,
    };

    let score = match &preference {
        PreferenceDecision::Selected { score, .. } => Some(score.clone()),
        PreferenceDecision::NoneAvailable { .. } => None,
    };

    let mut alternatives = Vec::new();
    if let Some(winner) = &selected_id {
        let priors = ScorePriors::from(policy.priors);
        let mut ranked: Vec<CandidateScore> = eligible
            .iter()
            .filter(|c| &c.candidate_id != winner)
            .map(|c| score_candidate(c, &priors))
            .collect();
        ranked.sort_by_key(|s| std::cmp::Reverse(s.rank_key()));
        for item in ranked.into_iter().take(crate::MAX_ALTERNATIVES) {
            let source = eligible
                .iter()
                .find(|c| c.candidate_id == item.candidate_id);
            let free = source.map(|c| c.free).unwrap_or(false);
            let pico = source.and_then(|c| c.known_pico_usd);
            alternatives.push(alternative_from_score(
                &item,
                free,
                pico,
                "ranked below selected route",
            ));
        }
    }

    let estimate = selected_sim.map(|candidate| RouteEstimate {
        candidate_id: candidate.candidate_id.clone(),
        estimated_ms: candidate
            .estimated_latency_ms
            .or_else(|| score.as_ref().map(|s| s.expected_time_ms)),
        assumption: if candidate.estimated_latency_ms.is_some() {
            ScheduleAssumption::MeasuredLatency
        } else {
            ScheduleAssumption::ConservativePrior
        },
        meets_quality_floor: candidate
            .risk_capability
            .satisfies_floor(budget.quality_floor.min_risk),
    });

    let feature_bytes = serde_json::to_vec(&features).map_err(|_| RouteSimError::Codec)?;
    let budget_bytes = serde_json::to_vec(budget).map_err(|_| RouteSimError::Codec)?;
    let data_sources = vec![
        data_source_from_bytes(DataSourceKind::TaskFeatures, &feature_bytes),
        data_source_from_bytes(DataSourceKind::PreferencePolicy, &budget_bytes),
        DataSourceRef {
            kind: DataSourceKind::ScorePriors,
            reference: "score-priors/default".into(),
        },
        DataSourceRef {
            kind: DataSourceKind::ReasoningSurface,
            reference: format!("family:{}", scenario.reasoning_surface.family.as_str()),
        },
    ];

    let mut input = ExplainInput::new(
        format!("{}:{run_id}", scenario.id),
        RoutingObjective::CostEfficientAmongFeasible,
        budget.quality_floor,
    );
    input.rejections = rejections.clone();
    input.selected_route = selected_route;
    input.preference = Some(preference.clone());
    input.reasoning = Some(reasoning.clone());
    input.estimate = estimate;
    input.score = score;
    input.alternatives = alternatives;
    input.data_sources = data_sources;

    let explanation =
        build_explanation(input).map_err(|error| RouteSimError::Explanation(error.to_string()))?;
    let material = reconstruct_material_selection(&explanation);

    Ok(RouteSimRun {
        run_id: run_id.into(),
        remaining_spend_pico_usd: budget.remaining_spend_pico_usd,
        candidate_ids: pool.iter().map(|c| c.candidate_id.clone()).collect(),
        preference,
        reasoning: Some(reasoning),
        explanation,
        material,
        rejections,
    })
}

fn to_score_candidate(candidate: &SimCandidate, features: &TaskFeatureVector) -> ScoreCandidate {
    ScoreCandidate {
        candidate_id: candidate.candidate_id.clone(),
        features: features.clone(),
        risk_capability: candidate.risk_capability,
        free: candidate.free,
        known_pico_usd: candidate.known_pico_usd,
        estimated_latency_ms: candidate.estimated_latency_ms,
        cache_hit_millionths: candidate.cache_hit_millionths,
        switching: candidate.switching,
        remaining_quota_pico_usd: None,
    }
}

fn diff_runs(base: &RouteSimRun, variant: &RouteSimRun, variant_id: &str) -> RouteSimDiff {
    let base_selected = base.material.selected_candidate.clone();
    let variant_selected = variant.material.selected_candidate.clone();
    let selection_changed = base_selected != variant_selected;
    let base_effort = base.material.logical_effort.clone();
    let variant_effort = variant.material.logical_effort.clone();
    let mut notes = Vec::new();
    if selection_changed {
        notes.push(format!(
            "selected route changed from {} to {}",
            base_selected.as_deref().unwrap_or("(none)"),
            variant_selected.as_deref().unwrap_or("(none)")
        ));
    } else {
        notes.push("selected route unchanged".into());
    }
    if base.remaining_spend_pico_usd != variant.remaining_spend_pico_usd {
        notes.push(format!(
            "remaining spend {} → {}",
            base.remaining_spend_pico_usd, variant.remaining_spend_pico_usd
        ));
    }
    let base_pool: BTreeSet<_> = base.candidate_ids.iter().collect();
    let variant_pool: BTreeSet<_> = variant.candidate_ids.iter().collect();
    if base_pool != variant_pool {
        let removed: Vec<_> = base_pool.difference(&variant_pool).cloned().collect();
        let added: Vec<_> = variant_pool.difference(&base_pool).cloned().collect();
        if !removed.is_empty() {
            notes.push(format!("pool removed: {}", join_ids(&removed)));
        }
        if !added.is_empty() {
            notes.push(format!("pool added: {}", join_ids(&added)));
        }
    }
    if !variant.rejections.is_empty() {
        notes.push(format!(
            "variant rejections: {}",
            variant
                .rejections
                .iter()
                .map(|r| r.candidate_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    RouteSimDiff {
        variant_id: variant_id.into(),
        base_selected,
        variant_selected,
        selection_changed,
        base_effort,
        variant_effort,
        notes,
    }
}

fn join_ids(ids: &[&String]) -> String {
    ids.iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn render_run(out: &mut String, run: &RouteSimRun, label: &str) {
    out.push_str(&format!(
        "\n[{label}] remaining_spend_pico_usd={}\n",
        run.remaining_spend_pico_usd
    ));
    out.push_str(&format!("  pool: {}\n", run.candidate_ids.join(", ")));
    match &run.material.selected_candidate {
        Some(id) => {
            out.push_str(&format!(
                "  selected: {id}\n  route: {}\n  preference: {}\n  logical_effort: {}\n  native_effort: {}\n",
                run.material.selected_route.as_deref().unwrap_or("(n/a)"),
                run.material.preference_path.as_deref().unwrap_or("(n/a)"),
                run.material.logical_effort.as_deref().unwrap_or("(n/a)"),
                run.material.native_effort.as_deref().unwrap_or("(n/a)")
            ));
        }
        None => out.push_str("  selected: (none)\n"),
    }
    if let Some(ms) = run.material.estimate_ms {
        out.push_str(&format!(
            "  estimate_ms: {ms} ({})\n",
            run.material
                .estimate_assumption
                .as_deref()
                .unwrap_or("unknown")
        ));
    }
    if !run.material.selection_reasons.is_empty() {
        out.push_str("  reasons:\n");
        for reason in &run.material.selection_reasons {
            out.push_str(&format!("    - {reason}\n"));
        }
    }
    if !run.rejections.is_empty() {
        out.push_str("  rejections:\n");
        for rejection in &run.rejections {
            out.push_str(&format!(
                "    - {} @ {}: {}\n",
                rejection.candidate_id,
                rejection.stage.as_str(),
                rejection.cause.label()
            ));
        }
    }
    if !run.material.alternative_ids.is_empty() {
        out.push_str(&format!(
            "  alternatives: {}\n",
            run.material.alternative_ids.join(", ")
        ));
    }
}

/// Native effort label helper for reports.
pub fn native_effort_of(decision: &ReasoningPolicyDecision) -> Option<&str> {
    match &decision.normalized {
        NormalizedReasoning::Exact { native } | NormalizedReasoning::Default { native } => {
            Some(native.0.as_str())
        }
        NormalizedReasoning::NoAdjustable => None,
    }
}

/// Logical effort from a run, when present.
pub fn logical_effort_of(run: &RouteSimRun) -> Option<LogicalEffort> {
    run.reasoning.as_ref().map(|r| r.logical)
}
