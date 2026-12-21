//! Cost/quality routing optimizer with constrained scoring and bounded safe
//! exploration.
//!
//! [`optimize_routing`] selects at most one candidate route for a task from
//! observed attempts. The request supplies the task requirements, candidate
//! routes with the requirements they support, explicit floors, scoring weights,
//! and observations split into training, held-out, and replay scenarios.
//!
//! Only training observations contribute to selection. Quality is a
//! Beta-binomial posterior in millionths over recency-weighted verified
//! successes, with a strict cold-start prior. Cost, token, latency, and
//! expected-rework metrics come from the same training evidence. A candidate
//! is eligible only when it covers the task requirements and satisfies every
//! explicit floor: maximum observed cost, maximum observed tokens, maximum
//! mean latency, minimum posterior quality, and maximum expected rework.
//! A candidate with no training evidence is ineligible unless
//! `allow_untested` is true and it supplies conservative projections that fit
//! the same floors. A candidate whose observed cost exceeds the baseline's is
//! ineligible unless `allow_higher_spend_than_baseline` is true. If no
//! candidate is eligible the report selects nothing and sets `fail_closed`.
//!
//! Eligible candidates are ranked by a deterministic signed score in
//! millionths: quality reward minus normalized cost, token, latency, and
//! rework penalties. Ties break on lower cost, lower mean latency, lower
//! expected rework, lower tokens, then candidate id. Reports echo only input
//! fields and derived metrics; they never accept a stored score or verdict.
//! The posterior success is bounded to [1, 999999] millionths, its
//! uncertainty is the prior's remaining posterior share in millionths, and
//! a scenario evaluation with no attempts reports the prior failure rate as
//! its expected rework. The baseline and selected candidate are also
//! compared on held-out and replay observations; a comparison delta is
//! reported only when both sides carry data for that metric (attempts > 0),
//! otherwise the delta is `None`. Held-out and replay scenario evaluations
//! include every observation in the scenario; the recency window weights
//! training evidence only.
//!
//! All arithmetic is checked integer arithmetic. Blank identifiers, duplicate
//! observation or candidate ids, duplicate candidate routes, zero or future
//! sequences, unsupported schemas, invalid configuration, requirement or
//! projection overflow, and unknown JSON fields are rejected.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Modality, ModelRequirements, ModelRoute, ReasoningEffort, SchemaVersion};

const MILLION: u64 = 1_000_000;
const MILLION_U128: u128 = 1_000_000;
const MAX_SCORE_WEIGHT_MILLIONTHS: u32 = 1_000_000;
/// The posterior success is clamped into this range, so no quality floor
/// above it can ever be satisfied.
const MAX_POSTERIOR_MILLIONTHS: u32 = 999_999;
const EVALUATION_SCENARIOS: [RoutingScenario; 2] =
    [RoutingScenario::HeldOut, RoutingScenario::Replay];

/// Which observed scenario an attempt belongs to.
///
/// Only [`Self::Training`] observations select a route. [`Self::HeldOut`] and
/// [`Self::Replay`] observations are used only for the baseline comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingScenario {
    Training,
    HeldOut,
    Replay,
}

impl RoutingScenario {
    pub const ALL: [Self; 3] = [Self::Training, Self::HeldOut, Self::Replay];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Training => "training",
            Self::HeldOut => "held_out",
            Self::Replay => "replay",
        }
    }
}

/// Why a candidate is not eligible for selection. Reasons are sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingRejectReason {
    RequirementUnsatisfied,
    NoEvidence,
    MissingProjection,
    CostExceedsFloor,
    TokensExceedFloor,
    LatencyExceedsFloor,
    QualityBelowFloor,
    ReworkExceedsFloor,
    HigherSpendThanBaseline,
}

impl RoutingRejectReason {
    pub const ALL: [Self; 9] = [
        Self::RequirementUnsatisfied,
        Self::NoEvidence,
        Self::MissingProjection,
        Self::CostExceedsFloor,
        Self::TokensExceedFloor,
        Self::LatencyExceedsFloor,
        Self::QualityBelowFloor,
        Self::ReworkExceedsFloor,
        Self::HigherSpendThanBaseline,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequirementUnsatisfied => "requirement_unsatisfied",
            Self::NoEvidence => "no_evidence",
            Self::MissingProjection => "missing_projection",
            Self::CostExceedsFloor => "cost_exceeds_floor",
            Self::TokensExceedFloor => "tokens_exceed_floor",
            Self::LatencyExceedsFloor => "latency_exceeds_floor",
            Self::QualityBelowFloor => "quality_below_floor",
            Self::ReworkExceedsFloor => "rework_exceeds_floor",
            Self::HigherSpendThanBaseline => "higher_spend_than_baseline",
        }
    }
}

/// Fixed-point estimator configuration for quality and recency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingOptimizerConfig {
    pub prior_success_millionths: u32,
    pub prior_strength_millionths: u32,
    pub recency_window: u32,
}

/// Explicit budgets, quality floor, and exploration authorization.
///
/// A candidate is eligible only when it satisfies every floor. The two flags
/// make the remaining risky choices explicit: an untested candidate needs
/// `allow_untested` plus a projection, and a candidate that spends more than
/// the baseline needs `allow_higher_spend_than_baseline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingFloors {
    pub max_total_cost_pico_usd: u64,
    pub max_total_tokens: u64,
    pub max_mean_latency_ms: u64,
    pub min_quality_millionths: u32,
    pub max_expected_rework_millionths: u32,
    pub allow_higher_spend_than_baseline: bool,
    pub allow_untested: bool,
}

/// Fixed-point weights for the constrained score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingScoring {
    pub quality_weight_millionths: u32,
    pub cost_weight_millionths: u32,
    pub token_weight_millionths: u32,
    pub latency_weight_millionths: u32,
    pub rework_weight_millionths: u32,
}

/// Conservative bounds for a candidate without training evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingProjection {
    pub cost_pico_usd: u64,
    pub tokens: u64,
    pub latency_ms: u64,
}

/// One route and effort proposed for the task.
///
/// `requirements` is the envelope this candidate supports; it must cover the
/// request task. `projection` is required only when the candidate has no
/// training evidence and `allow_untested` is true.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingCandidate {
    pub id: String,
    pub route: ModelRoute,
    pub effort: ReasoningEffort,
    pub requirements: ModelRequirements,
    pub projection: Option<RoutingProjection>,
}

/// One observed attempt. `sequence` is the caller's recency ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingObservation {
    pub id: String,
    pub route: ModelRoute,
    pub effort: ReasoningEffort,
    pub scenario: RoutingScenario,
    pub verified_success: bool,
    pub latency_ms: u64,
    pub tokens: u64,
    pub cost_pico_usd: u64,
    pub sequence: u64,
}

/// Input to the optimizer. It carries no derived score, ranking, or verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingOptimizerRequest {
    pub schema_version: SchemaVersion,
    pub optimizer_id: String,
    pub as_of_sequence: u64,
    pub config: RoutingOptimizerConfig,
    pub floors: RoutingFloors,
    pub scoring: RoutingScoring,
    pub task: ModelRequirements,
    pub baseline_id: String,
    pub candidates: Vec<RoutingCandidate>,
    pub observations: Vec<RoutingObservation>,
}

/// Derived metrics for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingCandidateReport {
    pub id: String,
    pub route: ModelRoute,
    pub effort: ReasoningEffort,
    pub requirements: ModelRequirements,
    pub exploration: bool,
    pub baseline: bool,
    pub selected: bool,
    pub eligible: bool,
    pub rank: Option<u32>,
    pub attempts: u32,
    pub successes: u32,
    pub failures: u32,
    pub excluded_observations: u32,
    pub effective_samples_millionths: u64,
    pub posterior_success_millionths: u32,
    pub uncertainty_millionths: u32,
    pub expected_rework_millionths: u32,
    pub total_cost_pico_usd: u64,
    pub mean_cost_pico_usd: Option<u64>,
    pub total_tokens: u64,
    pub mean_tokens: Option<u64>,
    pub mean_latency_ms: Option<u64>,
    pub max_latency_ms: Option<u64>,
    pub score_millionths: Option<i64>,
    pub reject_reasons: Vec<RoutingRejectReason>,
}

/// Derived metrics for one route on one evaluation scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingEvaluation {
    pub attempts: u32,
    pub successes: u32,
    pub failures: u32,
    pub empirical_success_millionths: Option<u32>,
    pub expected_rework_millionths: u32,
    pub total_cost_pico_usd: u64,
    pub mean_cost_pico_usd: Option<u64>,
    pub total_tokens: u64,
    pub mean_tokens: Option<u64>,
    pub mean_latency_ms: Option<u64>,
    pub max_latency_ms: Option<u64>,
}

/// Baseline and selected-candidate metrics on one held-out or replay scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingScenarioComparison {
    pub scenario: RoutingScenario,
    pub baseline: RoutingEvaluation,
    pub selected: Option<RoutingEvaluation>,
    pub quality_delta_millionths: Option<i64>,
    pub cost_delta_pico_usd: Option<i64>,
    pub token_delta: Option<i64>,
    pub latency_delta_ms: Option<i64>,
    pub rework_delta_millionths: Option<i64>,
}

/// Derived selection, candidate ranking, and baseline comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingOptimizerReport {
    pub schema_version: SchemaVersion,
    pub optimizer_id: String,
    pub as_of_sequence: u64,
    pub task: ModelRequirements,
    pub baseline_id: String,
    pub selected_id: Option<String>,
    pub fail_closed: bool,
    pub candidates: Vec<RoutingCandidateReport>,
    pub comparisons: Vec<RoutingScenarioComparison>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RoutingOptimizerError {
    #[error("unsupported routing optimizer schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("routing optimizer field {field} is blank")]
    BlankField { field: &'static str },
    #[error("routing optimizer field {field} sequence is zero")]
    ZeroSequence { field: &'static str },
    #[error("routing optimizer observation {id} is in the future at sequence {sequence}")]
    FutureSequence { id: String, sequence: u64 },
    #[error("routing optimizer observation {0} is duplicated")]
    DuplicateObservation(String),
    #[error("routing optimizer candidate {0} is duplicated")]
    DuplicateCandidate(String),
    #[error("routing optimizer candidate {id} duplicates another candidate route and effort")]
    DuplicateCandidateRoute { id: String },
    #[error("routing optimizer baseline {0} does not match a candidate")]
    UnknownBaseline(String),
    #[error("routing optimizer has no candidates")]
    NoCandidates,
    #[error(
        "prior success {prior_success_millionths} millionths is not strictly between 0 and 1000000"
    )]
    InvalidPriorSuccess { prior_success_millionths: u32 },
    #[error("prior strength is zero")]
    ZeroPriorStrength,
    #[error("recency window is zero")]
    ZeroRecencyWindow,
    #[error("quality floor {min_quality_millionths} millionths is outside 1..=999999")]
    InvalidQualityFloor { min_quality_millionths: u32 },
    #[error("expected rework floor {max_expected_rework_millionths} millionths exceeds 1000000")]
    InvalidReworkFloor { max_expected_rework_millionths: u32 },
    #[error("scoring weight {field} is outside 0..=1000000")]
    InvalidScoringWeight { field: &'static str },
    #[error("all routing scoring weights are zero")]
    ZeroScoringWeights,
    #[error("routing optimizer arithmetic overflowed")]
    Overflow,
}

/// Validate the request and select at most one candidate route.
pub fn optimize_routing(
    request: &RoutingOptimizerRequest,
) -> Result<RoutingOptimizerReport, RoutingOptimizerError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(RoutingOptimizerError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    require_text(&request.optimizer_id, "optimizer_id")?;
    if request.as_of_sequence == 0 {
        return Err(RoutingOptimizerError::ZeroSequence {
            field: "as_of_sequence",
        });
    }
    validate_config(&request.config)?;
    let prior_failure_millionths = 1_000_000 - request.config.prior_success_millionths;
    validate_floors(&request.floors)?;
    validate_scoring(&request.scoring)?;
    validate_requirements(&request.task, "task")?;
    if request.candidates.is_empty() {
        return Err(RoutingOptimizerError::NoCandidates);
    }

    let mut candidates: Vec<&RoutingCandidate> = request.candidates.iter().collect();
    candidates.sort_by(|left, right| left.id.cmp(&right.id));
    let mut seen_ids = BTreeSet::new();
    let mut seen_routes: Vec<(&ModelRoute, &ReasoningEffort)> = Vec::new();
    for candidate in &candidates {
        validate_candidate(candidate)?;
        if !seen_ids.insert(candidate.id.as_str()) {
            return Err(RoutingOptimizerError::DuplicateCandidate(
                candidate.id.clone(),
            ));
        }
        if seen_routes
            .iter()
            .any(|(route, effort)| *route == &candidate.route && *effort == &candidate.effort)
        {
            return Err(RoutingOptimizerError::DuplicateCandidateRoute {
                id: candidate.id.clone(),
            });
        }
        seen_routes.push((&candidate.route, &candidate.effort));
    }

    require_text(&request.baseline_id, "baseline_id")?;
    let baseline = request
        .candidates
        .iter()
        .find(|candidate| candidate.id == request.baseline_id)
        .ok_or_else(|| RoutingOptimizerError::UnknownBaseline(request.baseline_id.clone()))?;

    let mut observations: Vec<&RoutingObservation> = request.observations.iter().collect();
    observations.sort_by(|left, right| left.id.cmp(&right.id));
    let mut seen_observations = BTreeSet::new();
    for observation in &observations {
        validate_observation(observation, request.as_of_sequence)?;
        if !seen_observations.insert(observation.id.as_str()) {
            return Err(RoutingOptimizerError::DuplicateObservation(
                observation.id.clone(),
            ));
        }
    }

    let mut evaluations = Vec::with_capacity(candidates.len());
    for candidate in &candidates {
        evaluations.push(evaluate_candidate(candidate, request, &observations)?);
    }

    let baseline_total_cost = evaluations
        .iter()
        .find(|evaluation| evaluation.candidate.id == request.baseline_id)
        .map(|evaluation| evaluation.metrics.total_cost_pico_usd)
        .ok_or_else(|| RoutingOptimizerError::UnknownBaseline(request.baseline_id.clone()))?;

    let mut reports = Vec::with_capacity(evaluations.len());
    for evaluation in &evaluations {
        let mut reasons = evaluation.reasons.clone();
        if !request.floors.allow_higher_spend_than_baseline
            && evaluation.candidate.id != request.baseline_id
            && evaluation.metrics.total_cost_pico_usd > baseline_total_cost
        {
            reasons.insert(RoutingRejectReason::HigherSpendThanBaseline);
        }
        let eligible = reasons.is_empty();
        let score = if eligible {
            Some(candidate_score(&evaluation.metrics, request)?)
        } else {
            None
        };
        reports.push(RoutingCandidateReport {
            id: evaluation.candidate.id.clone(),
            route: evaluation.candidate.route.clone(),
            effort: evaluation.candidate.effort.clone(),
            requirements: evaluation.candidate.requirements.clone(),
            exploration: evaluation.metrics.exploration,
            baseline: evaluation.candidate.id == request.baseline_id,
            selected: false,
            eligible,
            rank: None,
            attempts: evaluation.metrics.attempts,
            successes: evaluation.metrics.successes,
            failures: evaluation.metrics.failures,
            excluded_observations: evaluation.metrics.excluded_observations,
            effective_samples_millionths: evaluation.metrics.effective_samples_millionths,
            posterior_success_millionths: evaluation.metrics.posterior_success_millionths,
            uncertainty_millionths: evaluation.metrics.uncertainty_millionths,
            expected_rework_millionths: evaluation.metrics.expected_rework_millionths,
            total_cost_pico_usd: evaluation.metrics.total_cost_pico_usd,
            mean_cost_pico_usd: evaluation.metrics.mean_cost_pico_usd,
            total_tokens: evaluation.metrics.total_tokens,
            mean_tokens: evaluation.metrics.mean_tokens,
            mean_latency_ms: evaluation.metrics.mean_latency_ms,
            max_latency_ms: evaluation.metrics.max_latency_ms,
            score_millionths: score,
            reject_reasons: reasons.into_iter().collect(),
        });
    }

    let mut eligible_indices: Vec<usize> = reports
        .iter()
        .enumerate()
        .filter(|(_, report)| report.eligible)
        .map(|(index, _)| index)
        .collect();
    eligible_indices.sort_by(|&left, &right| compare_reports(&reports[left], &reports[right]));
    for (index, &report_index) in eligible_indices.iter().enumerate() {
        reports[report_index].rank =
            Some(u32::try_from(index + 1).map_err(|_| RoutingOptimizerError::Overflow)?);
    }
    let selected_id = eligible_indices
        .first()
        .map(|&index| reports[index].id.clone());
    for report in &mut reports {
        report.selected = selected_id.as_deref() == Some(report.id.as_str());
    }

    let selected_candidate = selected_id.as_deref().and_then(|id| {
        request
            .candidates
            .iter()
            .find(|candidate| candidate.id == id)
    });
    let mut comparisons = Vec::with_capacity(EVALUATION_SCENARIOS.len());
    for scenario in EVALUATION_SCENARIOS {
        comparisons.push(scenario_comparison(
            &observations,
            scenario,
            baseline,
            selected_candidate,
            prior_failure_millionths,
        )?);
    }

    reports.sort_by(|left, right| left.id.cmp(&right.id));
    let fail_closed = selected_id.is_none();

    Ok(RoutingOptimizerReport {
        schema_version: request.schema_version,
        optimizer_id: request.optimizer_id.clone(),
        as_of_sequence: request.as_of_sequence,
        task: request.task.clone(),
        baseline_id: request.baseline_id.clone(),
        selected_id,
        fail_closed,
        candidates: reports,
        comparisons,
    })
}

#[derive(Default)]
struct TrainingAccumulator {
    attempts: u32,
    successes: u32,
    failures: u32,
    excluded_observations: u32,
    effective_samples: u128,
    weighted_successes: u128,
    total_cost: u128,
    total_tokens: u128,
    total_latency: u128,
    max_latency: u64,
}

struct CandidateMetrics {
    exploration: bool,
    attempts: u32,
    successes: u32,
    failures: u32,
    excluded_observations: u32,
    effective_samples_millionths: u64,
    posterior_success_millionths: u32,
    uncertainty_millionths: u32,
    expected_rework_millionths: u32,
    total_cost_pico_usd: u64,
    mean_cost_pico_usd: Option<u64>,
    total_tokens: u64,
    mean_tokens: Option<u64>,
    mean_latency_ms: Option<u64>,
    max_latency_ms: Option<u64>,
}

struct CandidateEvaluation<'a> {
    candidate: &'a RoutingCandidate,
    metrics: CandidateMetrics,
    reasons: BTreeSet<RoutingRejectReason>,
}

fn evaluate_candidate<'a>(
    candidate: &'a RoutingCandidate,
    request: &RoutingOptimizerRequest,
    observations: &[&RoutingObservation],
) -> Result<CandidateEvaluation<'a>, RoutingOptimizerError> {
    let accumulator = accumulate_training(candidate, request, observations)?;
    let mut reasons = BTreeSet::new();
    if !requirements_cover(&candidate.requirements, &request.task) {
        reasons.insert(RoutingRejectReason::RequirementUnsatisfied);
    }

    let metrics = if accumulator.attempts > 0 {
        let effective_samples = u64::try_from(accumulator.effective_samples)
            .map_err(|_| RoutingOptimizerError::Overflow)?;
        let weighted_successes = u64::try_from(accumulator.weighted_successes)
            .map_err(|_| RoutingOptimizerError::Overflow)?;
        let (posterior, uncertainty) =
            posterior(&request.config, effective_samples, weighted_successes)?;
        let expected_rework = expected_rework_millionths(
            accumulator.failures,
            accumulator.attempts,
            request.config.prior_success_millionths,
        )?;
        CandidateMetrics {
            exploration: false,
            attempts: accumulator.attempts,
            successes: accumulator.successes,
            failures: accumulator.failures,
            excluded_observations: accumulator.excluded_observations,
            effective_samples_millionths: effective_samples,
            posterior_success_millionths: posterior,
            uncertainty_millionths: uncertainty,
            expected_rework_millionths: expected_rework,
            total_cost_pico_usd: u64::try_from(accumulator.total_cost)
                .map_err(|_| RoutingOptimizerError::Overflow)?,
            mean_cost_pico_usd: mean(accumulator.total_cost, accumulator.attempts)?,
            total_tokens: u64::try_from(accumulator.total_tokens)
                .map_err(|_| RoutingOptimizerError::Overflow)?,
            mean_tokens: mean(accumulator.total_tokens, accumulator.attempts)?,
            mean_latency_ms: mean(accumulator.total_latency, accumulator.attempts)?,
            max_latency_ms: Some(accumulator.max_latency),
        }
    } else {
        let (posterior, uncertainty) = posterior(&request.config, 0, 0)?;
        let expected_rework = 1_000_000 - request.config.prior_success_millionths;
        let projection = if request.floors.allow_untested {
            candidate.projection.as_ref()
        } else {
            None
        };
        if !request.floors.allow_untested {
            reasons.insert(RoutingRejectReason::NoEvidence);
        } else if projection.is_none() {
            reasons.insert(RoutingRejectReason::MissingProjection);
        }
        match projection {
            Some(projection) => CandidateMetrics {
                exploration: true,
                attempts: 0,
                successes: 0,
                failures: 0,
                excluded_observations: accumulator.excluded_observations,
                effective_samples_millionths: 0,
                posterior_success_millionths: posterior,
                uncertainty_millionths: uncertainty,
                expected_rework_millionths: expected_rework,
                total_cost_pico_usd: projection.cost_pico_usd,
                mean_cost_pico_usd: Some(projection.cost_pico_usd),
                total_tokens: projection.tokens,
                mean_tokens: Some(projection.tokens),
                mean_latency_ms: Some(projection.latency_ms),
                max_latency_ms: Some(projection.latency_ms),
            },
            None => CandidateMetrics {
                exploration: false,
                attempts: 0,
                successes: 0,
                failures: 0,
                excluded_observations: accumulator.excluded_observations,
                effective_samples_millionths: 0,
                posterior_success_millionths: posterior,
                uncertainty_millionths: uncertainty,
                expected_rework_millionths: expected_rework,
                total_cost_pico_usd: 0,
                mean_cost_pico_usd: None,
                total_tokens: 0,
                mean_tokens: None,
                mean_latency_ms: None,
                max_latency_ms: None,
            },
        }
    };

    if metrics.posterior_success_millionths < request.floors.min_quality_millionths {
        reasons.insert(RoutingRejectReason::QualityBelowFloor);
    }
    if metrics.expected_rework_millionths > request.floors.max_expected_rework_millionths {
        reasons.insert(RoutingRejectReason::ReworkExceedsFloor);
    }
    if metrics.total_cost_pico_usd > request.floors.max_total_cost_pico_usd {
        reasons.insert(RoutingRejectReason::CostExceedsFloor);
    }
    if metrics.total_tokens > request.floors.max_total_tokens {
        reasons.insert(RoutingRejectReason::TokensExceedFloor);
    }
    if let Some(mean_latency_ms) = metrics.mean_latency_ms
        && mean_latency_ms > request.floors.max_mean_latency_ms
    {
        reasons.insert(RoutingRejectReason::LatencyExceedsFloor);
    }

    Ok(CandidateEvaluation {
        candidate,
        metrics,
        reasons,
    })
}

fn accumulate_training(
    candidate: &RoutingCandidate,
    request: &RoutingOptimizerRequest,
    observations: &[&RoutingObservation],
) -> Result<TrainingAccumulator, RoutingOptimizerError> {
    let mut accumulator = TrainingAccumulator::default();
    for observation in observations {
        if observation.scenario != RoutingScenario::Training
            || observation.route != candidate.route
            || observation.effort != candidate.effort
        {
            continue;
        }
        let age = request
            .as_of_sequence
            .checked_sub(observation.sequence)
            .ok_or(RoutingOptimizerError::Overflow)?;
        let weight = recency_weight(age, request.config.recency_window)?;
        if weight == 0 {
            accumulator.excluded_observations = add_u32(accumulator.excluded_observations, 1)?;
            continue;
        }
        accumulator.attempts = add_u32(accumulator.attempts, 1)?;
        if observation.verified_success {
            accumulator.successes = add_u32(accumulator.successes, 1)?;
            accumulator.weighted_successes =
                add_u128(accumulator.weighted_successes, u128::from(weight))?;
        } else {
            accumulator.failures = add_u32(accumulator.failures, 1)?;
        }
        accumulator.effective_samples =
            add_u128(accumulator.effective_samples, u128::from(weight))?;
        accumulator.total_cost = add_u128(
            accumulator.total_cost,
            u128::from(observation.cost_pico_usd),
        )?;
        accumulator.total_tokens =
            add_u128(accumulator.total_tokens, u128::from(observation.tokens))?;
        accumulator.total_latency = add_u128(
            accumulator.total_latency,
            u128::from(observation.latency_ms),
        )?;
        accumulator.max_latency = accumulator.max_latency.max(observation.latency_ms);
    }
    Ok(accumulator)
}

fn posterior(
    config: &RoutingOptimizerConfig,
    effective_samples: u64,
    weighted_successes: u64,
) -> Result<(u32, u32), RoutingOptimizerError> {
    let prior_strength = u128::from(config.prior_strength_millionths);
    let prior_mean = u128::from(config.prior_success_millionths);
    let prior_successes = add_u128(
        prior_strength
            .checked_mul(prior_mean)
            .ok_or(RoutingOptimizerError::Overflow)?,
        MILLION_U128 / 2,
    )? / MILLION_U128;
    let effective_samples = u128::from(effective_samples);
    let weighted_successes = u128::from(weighted_successes);
    let denominator = add_u128(prior_strength, effective_samples)?;
    let numerator = add_u128(prior_successes, weighted_successes)?;
    let scaled = add_u128(
        numerator
            .checked_mul(MILLION_U128)
            .ok_or(RoutingOptimizerError::Overflow)?,
        denominator / 2,
    )?;
    let posterior_success = scaled / denominator;
    let posterior_success = u32::try_from(posterior_success.clamp(1, MILLION_U128 - 1))
        .map_err(|_| RoutingOptimizerError::Overflow)?;

    let uncertainty_scaled = add_u128(
        prior_strength
            .checked_mul(MILLION_U128)
            .ok_or(RoutingOptimizerError::Overflow)?,
        denominator / 2,
    )?;
    let uncertainty = u32::try_from((uncertainty_scaled / denominator).min(MILLION_U128))
        .map_err(|_| RoutingOptimizerError::Overflow)?;
    Ok((posterior_success, uncertainty))
}

fn expected_rework_millionths(
    failures: u32,
    attempts: u32,
    prior_success_millionths: u32,
) -> Result<u32, RoutingOptimizerError> {
    if attempts == 0 {
        return Ok(1_000_000 - prior_success_millionths);
    }
    let scaled = add_u128(
        u128::from(failures)
            .checked_mul(MILLION_U128)
            .ok_or(RoutingOptimizerError::Overflow)?,
        u128::from(attempts) / 2,
    )?;
    u32::try_from((scaled / u128::from(attempts)).min(MILLION_U128))
        .map_err(|_| RoutingOptimizerError::Overflow)
}

fn candidate_score(
    metrics: &CandidateMetrics,
    request: &RoutingOptimizerRequest,
) -> Result<i64, RoutingOptimizerError> {
    let quality = u128::from(metrics.posterior_success_millionths);
    let cost = normalized_ratio(
        metrics.total_cost_pico_usd,
        request.floors.max_total_cost_pico_usd,
    )?;
    let tokens = normalized_ratio(metrics.total_tokens, request.floors.max_total_tokens)?;
    let latency = normalized_ratio(
        metrics.mean_latency_ms.unwrap_or(0),
        request.floors.max_mean_latency_ms,
    )?;
    let rework = u128::from(metrics.expected_rework_millionths);

    let quality_component = weighted_component(request.scoring.quality_weight_millionths, quality)?;
    let cost_component = weighted_component(request.scoring.cost_weight_millionths, cost)?;
    let token_component = weighted_component(request.scoring.token_weight_millionths, tokens)?;
    let latency_component = weighted_component(request.scoring.latency_weight_millionths, latency)?;
    let rework_component = weighted_component(request.scoring.rework_weight_millionths, rework)?;

    let penalty = add_u128(
        add_u128(cost_component, token_component)?,
        add_u128(latency_component, rework_component)?,
    )?;
    let quality_component =
        i128::try_from(quality_component).map_err(|_| RoutingOptimizerError::Overflow)?;
    let penalty = i128::try_from(penalty).map_err(|_| RoutingOptimizerError::Overflow)?;
    i64::try_from(
        quality_component
            .checked_sub(penalty)
            .ok_or(RoutingOptimizerError::Overflow)?,
    )
    .map_err(|_| RoutingOptimizerError::Overflow)
}

fn normalized_ratio(value: u64, maximum: u64) -> Result<u128, RoutingOptimizerError> {
    if maximum == 0 {
        return Ok(if value == 0 { 0 } else { MILLION_U128 });
    }
    let scaled = u128::from(value)
        .checked_mul(MILLION_U128)
        .ok_or(RoutingOptimizerError::Overflow)?;
    let ratio = add_u128(scaled, u128::from(maximum) / 2)? / u128::from(maximum);
    Ok(ratio.min(MILLION_U128))
}

fn weighted_component(
    weight_millionths: u32,
    ratio_millionths: u128,
) -> Result<u128, RoutingOptimizerError> {
    let scaled = u128::from(weight_millionths)
        .checked_mul(ratio_millionths)
        .ok_or(RoutingOptimizerError::Overflow)?;
    add_u128(scaled, MILLION_U128 / 2).map(|rounded| rounded / MILLION_U128)
}

fn compare_reports(left: &RoutingCandidateReport, right: &RoutingCandidateReport) -> Ordering {
    right
        .score_millionths
        .cmp(&left.score_millionths)
        .then(left.total_cost_pico_usd.cmp(&right.total_cost_pico_usd))
        .then(
            left.mean_latency_ms
                .unwrap_or(u64::MAX)
                .cmp(&right.mean_latency_ms.unwrap_or(u64::MAX)),
        )
        .then(
            left.expected_rework_millionths
                .cmp(&right.expected_rework_millionths),
        )
        .then(left.total_tokens.cmp(&right.total_tokens))
        .then(left.id.cmp(&right.id))
}

#[derive(Default)]
struct EvaluationAccumulator {
    attempts: u32,
    successes: u32,
    failures: u32,
    total_cost: u128,
    total_tokens: u128,
    total_latency: u128,
    max_latency: u64,
}

fn evaluate_scenario(
    observations: &[&RoutingObservation],
    scenario: RoutingScenario,
    route: &ModelRoute,
    effort: &ReasoningEffort,
    prior_failure_millionths: u32,
) -> Result<RoutingEvaluation, RoutingOptimizerError> {
    let mut accumulator = EvaluationAccumulator::default();
    for observation in observations {
        if observation.scenario != scenario
            || observation.route != *route
            || observation.effort != *effort
        {
            continue;
        }
        accumulator.attempts = add_u32(accumulator.attempts, 1)?;
        if observation.verified_success {
            accumulator.successes = add_u32(accumulator.successes, 1)?;
        } else {
            accumulator.failures = add_u32(accumulator.failures, 1)?;
        }
        accumulator.total_cost = add_u128(
            accumulator.total_cost,
            u128::from(observation.cost_pico_usd),
        )?;
        accumulator.total_tokens =
            add_u128(accumulator.total_tokens, u128::from(observation.tokens))?;
        accumulator.total_latency = add_u128(
            accumulator.total_latency,
            u128::from(observation.latency_ms),
        )?;
        accumulator.max_latency = accumulator.max_latency.max(observation.latency_ms);
    }

    let empirical_success_millionths = if accumulator.attempts == 0 {
        None
    } else {
        Some(rate_millionths(
            accumulator.successes,
            accumulator.attempts,
        )?)
    };
    let expected_rework_millionths = if accumulator.attempts == 0 {
        prior_failure_millionths
    } else {
        rate_millionths(accumulator.failures, accumulator.attempts)?
    };
    Ok(RoutingEvaluation {
        attempts: accumulator.attempts,
        successes: accumulator.successes,
        failures: accumulator.failures,
        empirical_success_millionths,
        expected_rework_millionths,
        total_cost_pico_usd: u64::try_from(accumulator.total_cost)
            .map_err(|_| RoutingOptimizerError::Overflow)?,
        mean_cost_pico_usd: mean(accumulator.total_cost, accumulator.attempts)?,
        total_tokens: u64::try_from(accumulator.total_tokens)
            .map_err(|_| RoutingOptimizerError::Overflow)?,
        mean_tokens: mean(accumulator.total_tokens, accumulator.attempts)?,
        mean_latency_ms: mean(accumulator.total_latency, accumulator.attempts)?,
        max_latency_ms: (accumulator.attempts > 0).then_some(accumulator.max_latency),
    })
}

fn scenario_comparison(
    observations: &[&RoutingObservation],
    scenario: RoutingScenario,
    baseline: &RoutingCandidate,
    selected: Option<&RoutingCandidate>,
    prior_failure_millionths: u32,
) -> Result<RoutingScenarioComparison, RoutingOptimizerError> {
    let baseline_evaluation = evaluate_scenario(
        observations,
        scenario,
        &baseline.route,
        &baseline.effort,
        prior_failure_millionths,
    )?;
    let selected_evaluation = match selected {
        Some(candidate) => Some(evaluate_scenario(
            observations,
            scenario,
            &candidate.route,
            &candidate.effort,
            prior_failure_millionths,
        )?),
        None => None,
    };
    let (
        quality_delta_millionths,
        cost_delta_pico_usd,
        token_delta,
        latency_delta_ms,
        rework_delta_millionths,
    ) = match &selected_evaluation {
        Some(selected_evaluation) => {
            // A delta is reported only when both sides carry data for the
            // metric (attempts > 0); otherwise the comparison is `None`.
            let both_have_data =
                selected_evaluation.attempts > 0 && baseline_evaluation.attempts > 0;
            let (cost_delta_pico_usd, token_delta, rework_delta_millionths) = if both_have_data {
                (
                    Some(u64_delta(
                        selected_evaluation.total_cost_pico_usd,
                        baseline_evaluation.total_cost_pico_usd,
                    )?),
                    Some(u64_delta(
                        selected_evaluation.total_tokens,
                        baseline_evaluation.total_tokens,
                    )?),
                    Some(u32_delta(
                        selected_evaluation.expected_rework_millionths,
                        baseline_evaluation.expected_rework_millionths,
                    )),
                )
            } else {
                (None, None, None)
            };
            (
                option_u32_delta(
                    selected_evaluation.empirical_success_millionths,
                    baseline_evaluation.empirical_success_millionths,
                ),
                cost_delta_pico_usd,
                token_delta,
                option_u64_delta(
                    selected_evaluation.mean_latency_ms,
                    baseline_evaluation.mean_latency_ms,
                )?,
                rework_delta_millionths,
            )
        }
        None => (None, None, None, None, None),
    };
    Ok(RoutingScenarioComparison {
        scenario,
        baseline: baseline_evaluation,
        selected: selected_evaluation,
        quality_delta_millionths,
        cost_delta_pico_usd,
        token_delta,
        latency_delta_ms,
        rework_delta_millionths,
    })
}

fn option_u32_delta(selected: Option<u32>, baseline: Option<u32>) -> Option<i64> {
    match (selected, baseline) {
        (Some(selected), Some(baseline)) => Some(u32_delta(selected, baseline)),
        _ => None,
    }
}

fn option_u64_delta(
    selected: Option<u64>,
    baseline: Option<u64>,
) -> Result<Option<i64>, RoutingOptimizerError> {
    match (selected, baseline) {
        (Some(selected), Some(baseline)) => Ok(Some(u64_delta(selected, baseline)?)),
        _ => Ok(None),
    }
}

fn u32_delta(selected: u32, baseline: u32) -> i64 {
    i64::from(selected) - i64::from(baseline)
}

fn u64_delta(selected: u64, baseline: u64) -> Result<i64, RoutingOptimizerError> {
    let selected = i128::from(selected);
    let baseline = i128::from(baseline);
    i64::try_from(selected - baseline).map_err(|_| RoutingOptimizerError::Overflow)
}

fn rate_millionths(part: u32, total: u32) -> Result<u32, RoutingOptimizerError> {
    let scaled = u128::from(part)
        .checked_mul(MILLION_U128)
        .ok_or(RoutingOptimizerError::Overflow)?;
    let rounded = add_u128(scaled, u128::from(total) / 2)? / u128::from(total);
    u32::try_from(rounded.min(MILLION_U128)).map_err(|_| RoutingOptimizerError::Overflow)
}

fn mean(total: u128, count: u32) -> Result<Option<u64>, RoutingOptimizerError> {
    if count == 0 {
        return Ok(None);
    }
    let count = u128::from(count);
    let scaled = add_u128(total, count / 2)?;
    let mean = scaled / count;
    u64::try_from(mean)
        .map(Some)
        .map_err(|_| RoutingOptimizerError::Overflow)
}

fn recency_weight(age: u64, window: u32) -> Result<u64, RoutingOptimizerError> {
    let window = u64::from(window);
    if age >= window {
        return Ok(0);
    }
    let remaining = window
        .checked_sub(age)
        .ok_or(RoutingOptimizerError::Overflow)?;
    let scaled = remaining
        .checked_mul(MILLION)
        .ok_or(RoutingOptimizerError::Overflow)?;
    Ok((scaled / window).max(1))
}

fn requirements_cover(supported: &ModelRequirements, required: &ModelRequirements) -> bool {
    supported.input_tokens >= required.input_tokens
        && supported.output_tokens >= required.output_tokens
        && required
            .input_modalities
            .iter()
            .all(|modality| supported.input_modalities.contains(modality))
        && required
            .output_modalities
            .iter()
            .all(|modality| supported.output_modalities.contains(modality))
        && required
            .capabilities
            .iter()
            .all(|capability| supported.capabilities.contains(capability))
        && match (&required.reasoning_effort, &supported.reasoning_effort) {
            (None, _) => true,
            (Some(required), Some(supported)) => required == supported,
            (Some(_), None) => false,
        }
}

fn validate_config(config: &RoutingOptimizerConfig) -> Result<(), RoutingOptimizerError> {
    if config.prior_success_millionths == 0 || u64::from(config.prior_success_millionths) >= MILLION
    {
        return Err(RoutingOptimizerError::InvalidPriorSuccess {
            prior_success_millionths: config.prior_success_millionths,
        });
    }
    if config.prior_strength_millionths == 0 {
        return Err(RoutingOptimizerError::ZeroPriorStrength);
    }
    if config.recency_window == 0 {
        return Err(RoutingOptimizerError::ZeroRecencyWindow);
    }
    Ok(())
}

fn validate_floors(floors: &RoutingFloors) -> Result<(), RoutingOptimizerError> {
    if floors.min_quality_millionths == 0
        || floors.min_quality_millionths > MAX_POSTERIOR_MILLIONTHS
    {
        return Err(RoutingOptimizerError::InvalidQualityFloor {
            min_quality_millionths: floors.min_quality_millionths,
        });
    }
    if floors.max_expected_rework_millionths > 1_000_000 {
        return Err(RoutingOptimizerError::InvalidReworkFloor {
            max_expected_rework_millionths: floors.max_expected_rework_millionths,
        });
    }
    Ok(())
}

fn validate_scoring(scoring: &RoutingScoring) -> Result<(), RoutingOptimizerError> {
    let weights = [
        (
            "scoring.quality_weight_millionths",
            scoring.quality_weight_millionths,
        ),
        (
            "scoring.cost_weight_millionths",
            scoring.cost_weight_millionths,
        ),
        (
            "scoring.token_weight_millionths",
            scoring.token_weight_millionths,
        ),
        (
            "scoring.latency_weight_millionths",
            scoring.latency_weight_millionths,
        ),
        (
            "scoring.rework_weight_millionths",
            scoring.rework_weight_millionths,
        ),
    ];
    let mut total = 0_u32;
    for (field, weight) in weights {
        if weight > MAX_SCORE_WEIGHT_MILLIONTHS {
            return Err(RoutingOptimizerError::InvalidScoringWeight { field });
        }
        total = total
            .checked_add(weight)
            .ok_or(RoutingOptimizerError::Overflow)?;
    }
    if total == 0 {
        return Err(RoutingOptimizerError::ZeroScoringWeights);
    }
    Ok(())
}

fn validate_requirements(
    requirements: &ModelRequirements,
    field: &'static str,
) -> Result<(), RoutingOptimizerError> {
    requirements
        .input_tokens
        .checked_add(requirements.output_tokens)
        .ok_or(RoutingOptimizerError::Overflow)?;
    if let Some(effort) = &requirements.reasoning_effort {
        require_text(&effort.0, field)?;
    }
    for modality in &requirements.input_modalities {
        validate_modality(modality, field)?;
    }
    for modality in &requirements.output_modalities {
        validate_modality(modality, field)?;
    }
    Ok(())
}

fn validate_modality(
    modality: &Modality,
    field: &'static str,
) -> Result<(), RoutingOptimizerError> {
    if let Modality::Other(label) = modality {
        require_text(label, field)?;
    }
    Ok(())
}

fn validate_candidate(candidate: &RoutingCandidate) -> Result<(), RoutingOptimizerError> {
    require_text(&candidate.id, "candidate.id")?;
    require_text(
        &candidate.route.provider_id.0,
        "candidate.route.provider_id",
    )?;
    require_text(&candidate.route.model_id.0, "candidate.route.model_id")?;
    require_text(&candidate.effort.0, "candidate.effort")?;
    validate_requirements(&candidate.requirements, "candidate.requirements")
}

fn validate_observation(
    observation: &RoutingObservation,
    as_of_sequence: u64,
) -> Result<(), RoutingOptimizerError> {
    require_text(&observation.id, "observation.id")?;
    require_text(
        &observation.route.provider_id.0,
        "observation.route.provider_id",
    )?;
    require_text(&observation.route.model_id.0, "observation.route.model_id")?;
    require_text(&observation.effort.0, "observation.effort")?;
    if observation.sequence == 0 {
        return Err(RoutingOptimizerError::ZeroSequence {
            field: "observation.sequence",
        });
    }
    if observation.sequence > as_of_sequence {
        return Err(RoutingOptimizerError::FutureSequence {
            id: observation.id.clone(),
            sequence: observation.sequence,
        });
    }
    Ok(())
}

fn require_text(value: &str, field: &'static str) -> Result<(), RoutingOptimizerError> {
    if value.trim().is_empty() {
        return Err(RoutingOptimizerError::BlankField { field });
    }
    Ok(())
}

fn add_u32(left: u32, right: u32) -> Result<u32, RoutingOptimizerError> {
    left.checked_add(right)
        .ok_or(RoutingOptimizerError::Overflow)
}

fn add_u128(left: u128, right: u128) -> Result<u128, RoutingOptimizerError> {
    left.checked_add(right)
        .ok_or(RoutingOptimizerError::Overflow)
}
