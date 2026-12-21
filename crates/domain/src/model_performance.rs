//! Model and effort performance estimator with uncertainty and stratification.
//!
//! [`estimate_model_performance`] derives a success estimate for one route,
//! effort, task category, and complexity from observed attempts. The report is
//! computed only from the request. It does not accept a stored rate, a stored
//! confidence, or a stored verdict.
//!
//! Each observation carries a caller-supplied sequence. The request carries the
//! query's `as_of_sequence`; this module never reads a clock. An observation at
//! the query sequence has full weight. Weight falls linearly with age and
//! reaches zero at `recency_window`, so older evidence contributes less and
//! evidence outside the window contributes nothing. A future sequence is
//! rejected.
//!
//! Quality is a Beta-binomial posterior mean in millionths. The configured
//! cold-start prior has a mean strictly between zero and one and a positive
//! strength in millionths of an observation. A finite history therefore never
//! produces a perfect posterior, even when every observed attempt succeeded.
//! Every observed failure removes weight from the posterior numerator, so a
//! failed route is penalized in proportion to the failure's recency weight and
//! the total evidence. The prior is not a perfect record that can hide a
//! failure.
//!
//! Estimates are stratified. The most specific scope is route plus effort plus
//! category plus complexity. It backs off to route plus effort plus category,
//! route plus effort, category plus complexity, category, and finally the
//! cold-start prior. A scope is used only when its recency-weighted evidence
//! reaches `minimum_evidence_millionths`. The global level is the configured
//! prior alone, so an unseen route, category, or complexity starts
//! conservatively.
//!
//! The report also returns the number of observations, successes, failures,
//! and excluded old observations in the selected scope; the empirical observed
//! rate (which may be exactly zero or one); the posterior mean and standard
//! deviation; the prior's remaining share of posterior weight; and
//! recency-weighted latency, token, and cost totals and means. The posterior
//! standard deviation is the Beta posterior standard deviation in millionths,
//! keeping the full fractional alpha+beta strength in observation units
//! (prior strength plus recency-weighted evidence, scaled from millionths).
//! All arithmetic
//! is checked integer arithmetic. A blank identifier, duplicate observation
//! id, zero or future sequence, invalid configuration value, unsupported
//! schema, unknown JSON field, or arithmetic overflow is rejected.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{ModelRoute, ReasoningEffort, SchemaVersion};

const MILLION: u64 = 1_000_000;
const MILLION_U128: u128 = 1_000_000;

/// Task complexity used to stratify a route's performance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerformanceComplexity {
    Trivial,
    Standard,
    Complex,
}

impl PerformanceComplexity {
    pub const ALL: [Self; 3] = [Self::Trivial, Self::Standard, Self::Complex];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Trivial => "trivial",
            Self::Standard => "standard",
            Self::Complex => "complex",
        }
    }
}

/// Scope that supplied the selected estimate.
///
/// The variants are ordered from the most specific scope to the cold-start
/// prior. [`Self::Global`] carries no observations and returns the configured
/// prior unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerformanceLevel {
    RouteCategoryComplexity,
    RouteCategory,
    Route,
    CategoryComplexity,
    Category,
    Global,
}

impl PerformanceLevel {
    pub const ALL: [Self; 6] = [
        Self::RouteCategoryComplexity,
        Self::RouteCategory,
        Self::Route,
        Self::CategoryComplexity,
        Self::Category,
        Self::Global,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RouteCategoryComplexity => "route_category_complexity",
            Self::RouteCategory => "route_category",
            Self::Route => "route",
            Self::CategoryComplexity => "category_complexity",
            Self::Category => "category",
            Self::Global => "global",
        }
    }

    /// The global level is the configured cold-start prior.
    pub const fn is_cold_start(self) -> bool {
        matches!(self, Self::Global)
    }
}

/// Fixed-point estimator configuration.
///
/// `prior_success_millionths` is the cold-start success rate and must be
/// strictly between zero and one million. `prior_strength_millionths` is the
/// prior's weight in millionths of an observation. `minimum_evidence_millionths`
/// is the recency-weighted evidence needed before a non-global scope is used.
/// `recency_window` is the number of sequence steps after which an observation
/// has zero weight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceEstimatorConfig {
    pub prior_success_millionths: u32,
    pub prior_strength_millionths: u32,
    pub minimum_evidence_millionths: u32,
    pub recency_window: u32,
}

/// Route, effort, category, and complexity being estimated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceQuery {
    pub route: ModelRoute,
    pub effort: ReasoningEffort,
    pub category: String,
    pub complexity: PerformanceComplexity,
}

/// One observed attempt used by the estimator.
///
/// `verified_success` is true only for a verified success. Any other outcome
/// is counted as a failure. `sequence` is the caller's deterministic recency
/// ordering; larger values are newer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceObservation {
    pub id: String,
    pub route: ModelRoute,
    pub effort: ReasoningEffort,
    pub category: String,
    pub complexity: PerformanceComplexity,
    pub verified_success: bool,
    pub latency_ms: u64,
    pub tokens: u64,
    pub cost_pico_usd: u64,
    pub sequence: u64,
}

/// Input to the estimator. It carries no derived estimate or stored verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPerformanceRequest {
    pub schema_version: SchemaVersion,
    pub as_of_sequence: u64,
    pub config: PerformanceEstimatorConfig,
    pub query: PerformanceQuery,
    pub observations: Vec<PerformanceObservation>,
}

/// Derived estimate for the requested route and stratum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPerformanceReport {
    pub schema_version: SchemaVersion,
    pub as_of_sequence: u64,
    pub query: PerformanceQuery,
    pub level: PerformanceLevel,
    pub cold_start: bool,
    pub observations: u32,
    pub successes: u32,
    pub failures: u32,
    pub excluded_observations: u32,
    pub effective_samples_millionths: u64,
    pub empirical_success_millionths: Option<u32>,
    pub posterior_success_millionths: u32,
    pub posterior_stddev_millionths: u32,
    pub uncertainty_millionths: u32,
    pub total_latency_ms: u64,
    pub total_tokens: u64,
    pub total_cost_pico_usd: u64,
    pub mean_latency_ms: Option<u64>,
    pub mean_tokens: Option<u64>,
    pub mean_cost_pico_usd: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModelPerformanceError {
    #[error("unsupported model performance schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("model performance field {field} is blank")]
    BlankField { field: &'static str },
    #[error("model performance field {field} sequence is zero")]
    ZeroSequence { field: &'static str },
    #[error("model performance observation {id} is in the future at sequence {sequence}")]
    FutureSequence { id: String, sequence: u64 },
    #[error("model performance observation {0} is duplicated")]
    DuplicateObservation(String),
    #[error(
        "prior success {prior_success_millionths} millionths is not strictly between 0 and 1000000"
    )]
    InvalidPriorSuccess { prior_success_millionths: u32 },
    #[error("prior strength is zero")]
    ZeroPriorStrength,
    #[error("minimum evidence is zero")]
    ZeroMinimumEvidence,
    #[error("recency window is zero")]
    ZeroRecencyWindow,
    #[error("model performance arithmetic overflowed")]
    Overflow,
}

/// Validate the request and derive the stratified performance estimate.
pub fn estimate_model_performance(
    request: &ModelPerformanceRequest,
) -> Result<ModelPerformanceReport, ModelPerformanceError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(ModelPerformanceError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    if request.as_of_sequence == 0 {
        return Err(ModelPerformanceError::ZeroSequence {
            field: "as_of_sequence",
        });
    }
    validate_config(&request.config)?;
    validate_query(&request.query)?;

    let mut route_category_complexity = EvidenceAccumulator::default();
    let mut route_category = EvidenceAccumulator::default();
    let mut route = EvidenceAccumulator::default();
    let mut category_complexity = EvidenceAccumulator::default();
    let mut category = EvidenceAccumulator::default();
    let mut observation_ids = BTreeSet::new();

    for observation in &request.observations {
        if !observation_ids.insert(observation.id.as_str()) {
            return Err(ModelPerformanceError::DuplicateObservation(
                observation.id.clone(),
            ));
        }
        let age = validate_observation(observation, request.as_of_sequence)?;
        let weight = recency_weight(age, request.config.recency_window)?;

        let same_route =
            observation.route == request.query.route && observation.effort == request.query.effort;
        let same_category = observation.category == request.query.category;
        let same_complexity = observation.complexity == request.query.complexity;

        if same_route && same_category && same_complexity {
            route_category_complexity.add(observation, weight)?;
        }
        if same_route && same_category {
            route_category.add(observation, weight)?;
        }
        if same_route {
            route.add(observation, weight)?;
        }
        if same_category && same_complexity {
            category_complexity.add(observation, weight)?;
        }
        if same_category {
            category.add(observation, weight)?;
        }
    }

    let minimum = u64::from(request.config.minimum_evidence_millionths);
    let candidates = [
        (
            PerformanceLevel::RouteCategoryComplexity,
            route_category_complexity,
        ),
        (PerformanceLevel::RouteCategory, route_category),
        (PerformanceLevel::Route, route),
        (PerformanceLevel::CategoryComplexity, category_complexity),
        (PerformanceLevel::Category, category),
    ];
    let (level, evidence) = candidates
        .into_iter()
        .find(|(_, evidence)| evidence.effective_samples >= minimum)
        .unwrap_or((PerformanceLevel::Global, EvidenceAccumulator::default()));

    let posterior = posterior(&evidence, &request.config)?;
    Ok(ModelPerformanceReport {
        schema_version: request.schema_version,
        as_of_sequence: request.as_of_sequence,
        query: request.query.clone(),
        level,
        cold_start: level.is_cold_start(),
        observations: evidence.observations,
        successes: evidence.successes,
        failures: evidence.failures,
        excluded_observations: evidence.excluded_observations,
        effective_samples_millionths: evidence.effective_samples,
        empirical_success_millionths: posterior.empirical_success_millionths,
        posterior_success_millionths: posterior.posterior_success_millionths,
        posterior_stddev_millionths: posterior.posterior_stddev_millionths,
        uncertainty_millionths: posterior.uncertainty_millionths,
        total_latency_ms: weighted_total(evidence.weighted_latency)?,
        total_tokens: weighted_total(evidence.weighted_tokens)?,
        total_cost_pico_usd: weighted_total(evidence.weighted_cost)?,
        mean_latency_ms: weighted_mean(evidence.weighted_latency, evidence.effective_samples)?,
        mean_tokens: weighted_mean(evidence.weighted_tokens, evidence.effective_samples)?,
        mean_cost_pico_usd: weighted_mean(evidence.weighted_cost, evidence.effective_samples)?,
    })
}

#[derive(Default)]
struct EvidenceAccumulator {
    observations: u32,
    successes: u32,
    failures: u32,
    excluded_observations: u32,
    effective_samples: u64,
    weighted_successes: u64,
    weighted_latency: u128,
    weighted_tokens: u128,
    weighted_cost: u128,
}

impl EvidenceAccumulator {
    fn add(
        &mut self,
        observation: &PerformanceObservation,
        weight: u64,
    ) -> Result<(), ModelPerformanceError> {
        if weight == 0 {
            self.excluded_observations = add_u32(self.excluded_observations, 1)?;
            return Ok(());
        }
        self.observations = add_u32(self.observations, 1)?;
        if observation.verified_success {
            self.successes = add_u32(self.successes, 1)?;
            self.weighted_successes = add_u64(self.weighted_successes, weight)?;
        } else {
            self.failures = add_u32(self.failures, 1)?;
        }
        self.effective_samples = add_u64(self.effective_samples, weight)?;
        self.weighted_latency = add_u128(
            self.weighted_latency,
            u128::from(weight)
                .checked_mul(u128::from(observation.latency_ms))
                .ok_or(ModelPerformanceError::Overflow)?,
        )?;
        self.weighted_tokens = add_u128(
            self.weighted_tokens,
            u128::from(weight)
                .checked_mul(u128::from(observation.tokens))
                .ok_or(ModelPerformanceError::Overflow)?,
        )?;
        self.weighted_cost = add_u128(
            self.weighted_cost,
            u128::from(weight)
                .checked_mul(u128::from(observation.cost_pico_usd))
                .ok_or(ModelPerformanceError::Overflow)?,
        )?;
        Ok(())
    }
}

struct Posterior {
    empirical_success_millionths: Option<u32>,
    posterior_success_millionths: u32,
    posterior_stddev_millionths: u32,
    uncertainty_millionths: u32,
}

fn posterior(
    evidence: &EvidenceAccumulator,
    config: &PerformanceEstimatorConfig,
) -> Result<Posterior, ModelPerformanceError> {
    let prior_strength = u128::from(config.prior_strength_millionths);
    let prior_mean = u128::from(config.prior_success_millionths);
    let prior_successes = add_u128(
        prior_strength
            .checked_mul(prior_mean)
            .ok_or(ModelPerformanceError::Overflow)?,
        MILLION_U128 / 2,
    )? / MILLION_U128;
    let effective_samples = u128::from(evidence.effective_samples);
    let weighted_successes = u128::from(evidence.weighted_successes);
    let denominator = add_u128(prior_strength, effective_samples)?;
    let numerator = add_u128(prior_successes, weighted_successes)?;
    let scaled = add_u128(
        numerator
            .checked_mul(MILLION_U128)
            .ok_or(ModelPerformanceError::Overflow)?,
        denominator / 2,
    )?;
    let posterior_success = scaled / denominator;
    let posterior_success = u32::try_from(posterior_success.clamp(1, MILLION_U128 - 1))
        .map_err(|_| ModelPerformanceError::Overflow)?;

    let empirical_success_millionths = if evidence.effective_samples == 0 {
        None
    } else {
        let scaled = add_u128(
            weighted_successes
                .checked_mul(MILLION_U128)
                .ok_or(ModelPerformanceError::Overflow)?,
            effective_samples / 2,
        )?;
        let empirical = scaled / effective_samples;
        Some(
            u32::try_from(empirical.clamp(0, MILLION_U128))
                .map_err(|_| ModelPerformanceError::Overflow)?,
        )
    };

    let uncertainty_scaled = add_u128(
        prior_strength
            .checked_mul(MILLION_U128)
            .ok_or(ModelPerformanceError::Overflow)?,
        denominator / 2,
    )?;
    let uncertainty = u32::try_from((uncertainty_scaled / denominator).min(MILLION_U128))
        .map_err(|_| ModelPerformanceError::Overflow)?;

    let probability = u128::from(posterior_success);
    let variance_scaled = probability
        .checked_mul(MILLION_U128 - probability)
        .ok_or(ModelPerformanceError::Overflow)?;
    let variance_numerator = variance_scaled
        .checked_mul(MILLION_U128)
        .ok_or(ModelPerformanceError::Overflow)?;
    let variance_denominator = add_u128(denominator, MILLION_U128)?;
    let stddev =
        u32::try_from(sqrt_ratio(variance_numerator, variance_denominator)?.min(MILLION_U128))
            .map_err(|_| ModelPerformanceError::Overflow)?;

    Ok(Posterior {
        empirical_success_millionths,
        posterior_success_millionths: posterior_success,
        posterior_stddev_millionths: stddev,
        uncertainty_millionths: uncertainty,
    })
}

fn weighted_total(weighted: u128) -> Result<u64, ModelPerformanceError> {
    let scaled = add_u128(weighted, MILLION_U128 / 2)?;
    let rounded = scaled / MILLION_U128;
    u64::try_from(rounded).map_err(|_| ModelPerformanceError::Overflow)
}

fn weighted_mean(
    weighted_total: u128,
    effective_samples: u64,
) -> Result<Option<u64>, ModelPerformanceError> {
    if effective_samples == 0 {
        return Ok(None);
    }
    let samples = u128::from(effective_samples);
    let scaled = add_u128(weighted_total, samples / 2)?;
    let mean = scaled / samples;
    u64::try_from(mean)
        .map(Some)
        .map_err(|_| ModelPerformanceError::Overflow)
}

fn recency_weight(age: u64, window: u32) -> Result<u64, ModelPerformanceError> {
    let window = u64::from(window);
    if age >= window {
        return Ok(0);
    }
    let remaining = window
        .checked_sub(age)
        .ok_or(ModelPerformanceError::Overflow)?;
    let scaled = remaining
        .checked_mul(MILLION)
        .ok_or(ModelPerformanceError::Overflow)?;
    Ok((scaled / window).max(1))
}

fn validate_config(config: &PerformanceEstimatorConfig) -> Result<(), ModelPerformanceError> {
    if config.prior_success_millionths == 0 || u64::from(config.prior_success_millionths) >= MILLION
    {
        return Err(ModelPerformanceError::InvalidPriorSuccess {
            prior_success_millionths: config.prior_success_millionths,
        });
    }
    if config.prior_strength_millionths == 0 {
        return Err(ModelPerformanceError::ZeroPriorStrength);
    }
    if config.minimum_evidence_millionths == 0 {
        return Err(ModelPerformanceError::ZeroMinimumEvidence);
    }
    if config.recency_window == 0 {
        return Err(ModelPerformanceError::ZeroRecencyWindow);
    }
    Ok(())
}

fn validate_query(query: &PerformanceQuery) -> Result<(), ModelPerformanceError> {
    require_text(&query.route.provider_id.0, "query.route.provider_id")?;
    require_text(&query.route.model_id.0, "query.route.model_id")?;
    require_text(&query.effort.0, "query.effort")?;
    require_text(&query.category, "query.category")
}

fn validate_observation(
    observation: &PerformanceObservation,
    as_of_sequence: u64,
) -> Result<u64, ModelPerformanceError> {
    require_text(&observation.id, "observation.id")?;
    require_text(
        &observation.route.provider_id.0,
        "observation.route.provider_id",
    )?;
    require_text(&observation.route.model_id.0, "observation.route.model_id")?;
    require_text(&observation.effort.0, "observation.effort")?;
    require_text(&observation.category, "observation.category")?;
    if observation.sequence == 0 {
        return Err(ModelPerformanceError::ZeroSequence {
            field: "observation.sequence",
        });
    }
    if observation.sequence > as_of_sequence {
        return Err(ModelPerformanceError::FutureSequence {
            id: observation.id.clone(),
            sequence: observation.sequence,
        });
    }
    as_of_sequence
        .checked_sub(observation.sequence)
        .ok_or(ModelPerformanceError::Overflow)
}

fn require_text(value: &str, field: &'static str) -> Result<(), ModelPerformanceError> {
    if value.trim().is_empty() {
        return Err(ModelPerformanceError::BlankField { field });
    }
    Ok(())
}

fn add_u32(left: u32, right: u32) -> Result<u32, ModelPerformanceError> {
    left.checked_add(right)
        .ok_or(ModelPerformanceError::Overflow)
}

fn add_u64(left: u64, right: u64) -> Result<u64, ModelPerformanceError> {
    left.checked_add(right)
        .ok_or(ModelPerformanceError::Overflow)
}

fn add_u128(left: u128, right: u128) -> Result<u128, ModelPerformanceError> {
    left.checked_add(right)
        .ok_or(ModelPerformanceError::Overflow)
}

fn integer_sqrt(value: u128) -> u128 {
    if value < 2 {
        return value;
    }
    let mut current = value;
    let mut next = current.div_ceil(2);
    while next < current {
        current = next;
        next = (current + value / current) / 2;
    }
    current
}

/// Floor of the square root of `numerator / denominator`.
fn sqrt_ratio(numerator: u128, denominator: u128) -> Result<u128, ModelPerformanceError> {
    if denominator == 0 {
        return Err(ModelPerformanceError::Overflow);
    }
    let mut root = integer_sqrt(numerator / denominator);
    loop {
        let next = root.checked_add(1).ok_or(ModelPerformanceError::Overflow)?;
        let square = next
            .checked_mul(next)
            .ok_or(ModelPerformanceError::Overflow)?;
        match square.checked_mul(denominator) {
            Some(scaled) if scaled <= numerator => root = next,
            _ => return Ok(root),
        }
    }
}
