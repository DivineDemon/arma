//! Calibration of ETA and token estimates from observed outcomes.
//!
//! [`calibrate_estimates`] derives a candidate pair of fixed-point affine
//! coefficients for ETA and token estimates from training observations only,
//! applies both the current coefficients and the candidate coefficients to
//! held-out observations, and reports predictive error, calibration, and
//! deterministic confidence intervals for each. The caller supplies versioned
//! current coefficients plus a digest; no stored verdict, stored metric, or
//! stored error is an input.
//!
//! Coefficients map a raw estimate to a calibrated value:
//! `round(raw * scale_millionths / 1_000_000) + bias_units`, clamped below at
//! zero. Scales are strictly positive and bounded. Optional category and
//! complexity strata override the global coefficients; every other stratum
//! backs off to the global coefficients. A stratum is fitted only when it has
//! at least the configured minimum number of training observations. The
//! candidate is fitted with deterministic integer ordinary least squares.
//! Degenerate training such as one observation or all-equal predictions
//! keeps an identity scale and fits only the mean offset; a determined
//! slope outside the allowed range is clamped into it.
//!
//! Held-out metrics are derived from the held-out observations. Predictive
//! error is mean absolute error in millionths of a unit. Calibration includes
//! signed mean bias, the mean predicted to mean actual ratio, and coverage of
//! training-derived prediction intervals. The 90th percentile of training
//! absolute residuals sets each prediction interval half-width. Confidence
//! intervals for mean absolute error and mean bias use a deterministic
//! sample-based Student-t construction over the held-out residuals, with a
//! fixed critical-value table (degrees of freedom 0 through 30; larger
//! degrees of freedom use the normal limit of 1.960). They widen with noise
//! and sparse samples, and narrow as sample size grows. An MAE interval's
//! lower bound saturates at 0 when the margin exceeds the MAE.
//!
//! Promotion of the candidate requires every predeclared held-out gate to
//! pass, no metric to regress against the current coefficients, and at least
//! one strict held-out improvement. Only then does the version increment and
//! the updated digest bind the candidate coefficients. A rejected candidate
//! leaves the current version, coefficients, and digest unchanged and returns
//! deterministic rejection reasons. Held-out groups may not overlap training
//! groups, observation ids are unique, and unknown JSON fields including
//! private-reasoning keys are refused.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{PerformanceComplexity, SchemaVersion, Sha256Digest};

/// Scale that leaves the raw estimate unchanged.
pub const IDENTITY_SCALE_MILLIONTHS: u32 = 1_000_000;

/// Smallest valid affine scale. Zero scale is refused.
pub const MIN_SCALE_MILLIONTHS: u32 = 1;

/// Largest valid affine scale, ten times the raw estimate.
pub const MAX_SCALE_MILLIONTHS: u32 = 10_000_000;

/// Absolute bound on a coefficient bias in units.
pub const MAX_ABS_BIAS_UNITS: i64 = 1_000_000_000_000_000_000;

/// Percentile of training absolute residuals used as the prediction interval.
pub const PREDICTION_INTERVAL_PERCENT: u32 = 90;

const MILLION_U32: u32 = 1_000_000;
const MILLION_I128: i128 = 1_000_000;
const MILLION_U128: u128 = 1_000_000;
const MILLION_SQUARED_U128: u128 = 1_000_000_000_000;

/// Which side of an offline calibration comparison an observation belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationSplit {
    Training,
    HeldOut,
}

impl CalibrationSplit {
    pub const ALL: [Self; 2] = [Self::Training, Self::HeldOut];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Training => "training",
            Self::HeldOut => "held_out",
        }
    }
}

/// Fixed-point affine coefficient applied to one raw estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffineCalibration {
    pub scale_millionths: u32,
    pub bias_units: i64,
}

impl AffineCalibration {
    pub const fn identity() -> Self {
        Self {
            scale_millionths: IDENTITY_SCALE_MILLIONTHS,
            bias_units: 0,
        }
    }
}

/// Optional category and complexity override. Other strata back off globally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StratumCalibration {
    pub category: String,
    pub complexity: PerformanceComplexity,
    pub eta: AffineCalibration,
    pub tokens: AffineCalibration,
}

/// Versioned coefficient content. Strata keys are unique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationCoefficients {
    pub eta: AffineCalibration,
    pub tokens: AffineCalibration,
    pub strata: Vec<StratumCalibration>,
}

impl CalibrationCoefficients {
    pub fn identity() -> Self {
        Self {
            eta: AffineCalibration::identity(),
            tokens: AffineCalibration::identity(),
            strata: Vec::new(),
        }
    }
}

/// Versioned canonical coefficient state pinned by its content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationState {
    pub version: NonZeroU32,
    pub coefficients: CalibrationCoefficients,
    pub digest: Sha256Digest,
}

/// Predeclared held-out quality gates and minimum sample sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationGates {
    pub minimum_training_samples: u32,
    pub minimum_held_out_samples: u32,
    /// Zero disables optional category and complexity strata.
    pub minimum_stratum_training_samples: u32,
    pub max_eta_mae_millionths: u64,
    pub max_tokens_mae_millionths: u64,
    pub max_eta_abs_bias_millionths: u64,
    pub max_tokens_abs_bias_millionths: u64,
    pub min_eta_coverage_millionths: u32,
    pub min_tokens_coverage_millionths: u32,
}

/// One observed prediction and its observed outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationObservation {
    pub id: String,
    /// Task family, repository, or other unit that must not cross splits.
    pub group_id: String,
    pub category: String,
    pub complexity: PerformanceComplexity,
    pub split: CalibrationSplit,
    pub predicted_eta_ms: u64,
    pub actual_eta_ms: u64,
    pub predicted_tokens: u64,
    pub actual_tokens: u64,
}

/// Calibration request. It carries no derived metrics or verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstimateCalibrationRequest {
    pub schema_version: SchemaVersion,
    pub calibrator_id: String,
    pub current: CalibrationState,
    pub gates: CalibrationGates,
    pub observations: Vec<CalibrationObservation>,
}

/// Prediction interval around one calibrated estimate, in output units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitInterval {
    pub lower: u64,
    pub upper: u64,
}

/// Unsigned confidence interval in millionths of a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueInterval {
    pub lower_millionths: u64,
    pub upper_millionths: u64,
}

/// Signed confidence interval in millionths of a unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedInterval {
    pub lower_millionths: i64,
    pub upper_millionths: i64,
}

/// Derived held-out metrics for one target (ETA or tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetCalibrationMetrics {
    pub samples: u32,
    /// Mean absolute error, in millionths of one unit.
    pub mae_millionths: u64,
    /// Deterministic 95% confidence interval for the mean absolute error.
    pub mae_interval: Option<ValueInterval>,
    /// Signed mean error (`predicted - actual`) in millionths of one unit.
    pub bias_millionths: i64,
    /// Deterministic 95% confidence interval for the signed mean error.
    pub bias_interval: Option<SignedInterval>,
    /// Mean predicted value in millionths of one unit.
    pub mean_predicted_millionths: u64,
    /// Mean actual value in millionths of one unit.
    pub mean_actual_millionths: u64,
    /// Mean predicted divided by mean actual, in millionths.
    pub calibration_ratio_millionths: Option<u64>,
    /// Share of held-out actuals inside the prediction interval.
    pub coverage_millionths: Option<u32>,
    /// Training-derived prediction interval half-width in units.
    pub interval_half_width_units: Option<u64>,
}

/// Derived held-out metrics for ETA and token estimates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationMetrics {
    pub eta: TargetCalibrationMetrics,
    pub tokens: TargetCalibrationMetrics,
}

/// Derived comparison for one held-out observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationPredictionReport {
    pub id: String,
    pub group_id: String,
    pub category: String,
    pub complexity: PerformanceComplexity,
    pub actual_eta_ms: u64,
    pub actual_tokens: u64,
    pub baseline_eta_ms: u64,
    pub baseline_tokens: u64,
    pub baseline_eta_interval: Option<UnitInterval>,
    pub baseline_tokens_interval: Option<UnitInterval>,
    pub candidate_eta_ms: u64,
    pub candidate_tokens: u64,
    pub candidate_eta_interval: Option<UnitInterval>,
    pub candidate_tokens_interval: Option<UnitInterval>,
}

/// Why a candidate was not promoted. Reasons are sorted and deterministic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationRejectReason {
    InsufficientTrainingSamples,
    InsufficientHeldOutSamples,
    EtaMaeThresholdExceeded,
    TokensMaeThresholdExceeded,
    EtaBiasThresholdExceeded,
    TokensBiasThresholdExceeded,
    EtaCoverageThresholdNotMet,
    TokensCoverageThresholdNotMet,
    EtaMaeRegressed,
    TokensMaeRegressed,
    EtaBiasRegressed,
    TokensBiasRegressed,
    EtaCoverageRegressed,
    TokensCoverageRegressed,
    NoHeldOutImprovement,
}

impl CalibrationRejectReason {
    pub const ALL: [Self; 15] = [
        Self::InsufficientTrainingSamples,
        Self::InsufficientHeldOutSamples,
        Self::EtaMaeThresholdExceeded,
        Self::TokensMaeThresholdExceeded,
        Self::EtaBiasThresholdExceeded,
        Self::TokensBiasThresholdExceeded,
        Self::EtaCoverageThresholdNotMet,
        Self::TokensCoverageThresholdNotMet,
        Self::EtaMaeRegressed,
        Self::TokensMaeRegressed,
        Self::EtaBiasRegressed,
        Self::TokensBiasRegressed,
        Self::EtaCoverageRegressed,
        Self::TokensCoverageRegressed,
        Self::NoHeldOutImprovement,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientTrainingSamples => "insufficient_training_samples",
            Self::InsufficientHeldOutSamples => "insufficient_held_out_samples",
            Self::EtaMaeThresholdExceeded => "eta_mae_threshold_exceeded",
            Self::TokensMaeThresholdExceeded => "tokens_mae_threshold_exceeded",
            Self::EtaBiasThresholdExceeded => "eta_bias_threshold_exceeded",
            Self::TokensBiasThresholdExceeded => "tokens_bias_threshold_exceeded",
            Self::EtaCoverageThresholdNotMet => "eta_coverage_threshold_not_met",
            Self::TokensCoverageThresholdNotMet => "tokens_coverage_threshold_not_met",
            Self::EtaMaeRegressed => "eta_mae_regressed",
            Self::TokensMaeRegressed => "tokens_mae_regressed",
            Self::EtaBiasRegressed => "eta_bias_regressed",
            Self::TokensBiasRegressed => "tokens_bias_regressed",
            Self::EtaCoverageRegressed => "eta_coverage_regressed",
            Self::TokensCoverageRegressed => "tokens_coverage_regressed",
            Self::NoHeldOutImprovement => "no_held_out_improvement",
        }
    }
}

/// Derived calibration comparison and versioned update decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EstimateCalibrationReport {
    pub schema_version: SchemaVersion,
    pub calibrator_id: String,
    pub accepted: bool,
    pub reject_reasons: Vec<CalibrationRejectReason>,
    pub training_samples: u32,
    pub held_out_samples: u32,
    pub strata_fitted: u32,
    pub previous_state: CalibrationState,
    pub candidate_coefficients: CalibrationCoefficients,
    pub candidate_digest: Sha256Digest,
    pub updated_state: CalibrationState,
    pub baseline: CalibrationMetrics,
    pub candidate: CalibrationMetrics,
    pub predictions: Vec<CalibrationPredictionReport>,
}

/// Validated raw estimate after applying coefficients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibratedEstimates {
    pub eta_ms: u64,
    pub tokens: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EstimateCalibrationError {
    #[error("unsupported estimate calibration schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("estimate calibration field {field} is blank")]
    BlankField { field: &'static str },
    #[error("estimate calibration field {field} digest is zero")]
    ZeroDigest { field: &'static str },
    #[error("estimate calibration field {field} digest does not match its coefficients")]
    DigestMismatch { field: &'static str },
    #[error("estimate calibration observation {0} is duplicated")]
    DuplicateObservation(String),
    #[error("estimate calibration group {group} appears in both splits ({first_id}, {second_id})")]
    SplitLeakage {
        group: String,
        first_id: String,
        second_id: String,
    },
    #[error("estimate calibration stratum {category}/{complexity:?} is duplicated")]
    DuplicateStratum {
        category: String,
        complexity: PerformanceComplexity,
    },
    #[error(
        "estimate calibration field {field} scale {scale_millionths} is outside the valid range"
    )]
    InvalidScale {
        field: &'static str,
        scale_millionths: u32,
    },
    #[error("estimate calibration field {field} bias {bias_units} is outside the valid range")]
    BiasOutOfRange {
        field: &'static str,
        bias_units: i64,
    },
    #[error("estimate calibration gate {field} is invalid")]
    InvalidGate { field: &'static str },
    #[error("estimate calibration version cannot be incremented")]
    VersionExhausted,
    #[error("estimate calibration arithmetic overflowed")]
    Overflow,
}

/// Canonical SHA-256 of coefficient content, independent of stratum order.
pub fn calibration_digest(coefficients: &CalibrationCoefficients) -> Sha256Digest {
    fn write_affine(h: &mut crate::canon::CanonJsonHasher, a: &AffineCalibration) {
        h.write_object(|h, first| {
            h.write_key(first, "scale_millionths");
            h.write_u32(a.scale_millionths);
            h.write_key(first, "bias_units");
            h.write_i64(a.bias_units);
        });
    }

    let mut strata: Vec<&StratumCalibration> = coefficients.strata.iter().collect();
    strata.sort_by(|left, right| {
        left.category
            .cmp(&right.category)
            .then(left.complexity.cmp(&right.complexity))
    });
    let mut h = crate::canon::CanonJsonHasher::new();
    h.write_object(|h, first| {
        h.write_key(first, "eta");
        write_affine(h, &coefficients.eta);
        h.write_key(first, "tokens");
        write_affine(h, &coefficients.tokens);
        h.write_key(first, "strata");
        h.write_array(&strata, |h, stratum| {
            h.write_object(|h, first| {
                h.write_key(first, "category");
                h.write_str(&stratum.category);
                h.write_key(first, "complexity");
                h.write_str(stratum.complexity.as_str());
                h.write_key(first, "eta");
                write_affine(h, &stratum.eta);
                h.write_key(first, "tokens");
                write_affine(h, &stratum.tokens);
            });
        });
    });
    h.finish()
}

/// Apply coefficients to one raw estimate with category/complexity backoff.
pub fn apply_calibration_coefficients(
    coefficients: &CalibrationCoefficients,
    category: &str,
    complexity: PerformanceComplexity,
    predicted_eta_ms: u64,
    predicted_tokens: u64,
) -> Result<CalibratedEstimates, EstimateCalibrationError> {
    validate_coefficients(coefficients)?;
    require_text(category, "category")?;
    let stratum = find_stratum(coefficients, category, complexity);
    let (eta_coefficient, token_coefficient) = match stratum {
        Some(stratum) => (&stratum.eta, &stratum.tokens),
        None => (&coefficients.eta, &coefficients.tokens),
    };
    Ok(CalibratedEstimates {
        eta_ms: apply_affine(predicted_eta_ms, eta_coefficient)?,
        tokens: apply_affine(predicted_tokens, token_coefficient)?,
    })
}

/// Fit candidate coefficients from training observations, compare against the
/// current version on held-out observations, and promote only on passing gates.
pub fn calibrate_estimates(
    request: &EstimateCalibrationRequest,
) -> Result<EstimateCalibrationReport, EstimateCalibrationError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(EstimateCalibrationError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    require_text(&request.calibrator_id, "calibrator_id")?;
    validate_gates(&request.gates)?;
    validate_state(&request.current)?;

    // The previous state is canonicalized (strata sorted) so that reports
    // are independent of observation order; coefficient equality holds up
    // to canonical stratum order.
    let previous_coefficients = canonical_coefficients(&request.current.coefficients);
    let previous_state = CalibrationState {
        version: request.current.version,
        coefficients: previous_coefficients.clone(),
        digest: request.current.digest,
    };

    let mut ordered: Vec<&CalibrationObservation> = request.observations.iter().collect();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));

    let mut seen_ids = BTreeSet::new();
    let mut group_splits: BTreeMap<String, (CalibrationSplit, String)> = BTreeMap::new();
    for observation in &ordered {
        require_text(&observation.id, "observation.id")?;
        require_text(&observation.group_id, "observation.group_id")?;
        require_text(&observation.category, "observation.category")?;
        if !seen_ids.insert(observation.id.as_str()) {
            return Err(EstimateCalibrationError::DuplicateObservation(
                observation.id.clone(),
            ));
        }
        match group_splits.get(&observation.group_id) {
            Some((split, first_id)) if *split != observation.split => {
                return Err(EstimateCalibrationError::SplitLeakage {
                    group: observation.group_id.clone(),
                    first_id: first_id.clone(),
                    second_id: observation.id.clone(),
                });
            }
            Some(_) => {}
            None => {
                group_splits.insert(
                    observation.group_id.clone(),
                    (observation.split, observation.id.clone()),
                );
            }
        }
    }

    let training: Vec<&CalibrationObservation> = ordered
        .iter()
        .copied()
        .filter(|observation| observation.split == CalibrationSplit::Training)
        .collect();
    let held_out: Vec<&CalibrationObservation> = ordered
        .iter()
        .copied()
        .filter(|observation| observation.split == CalibrationSplit::HeldOut)
        .collect();
    let training_samples = to_u32(training.len())?;
    let held_out_samples = to_u32(held_out.len())?;

    let candidate_coefficients = if training.is_empty() {
        previous_coefficients.clone()
    } else {
        fit_coefficients(&training, &request.gates)?
    };
    let candidate_digest = calibration_digest(&candidate_coefficients);

    let baseline_eta_width = interval_half_width(&training, &previous_coefficients, true)?;
    let baseline_tokens_width = interval_half_width(&training, &previous_coefficients, false)?;
    let candidate_eta_width = interval_half_width(&training, &candidate_coefficients, true)?;
    let candidate_tokens_width = interval_half_width(&training, &candidate_coefficients, false)?;

    let mut baseline_eta = TargetAccumulator::new(baseline_eta_width);
    let mut baseline_tokens = TargetAccumulator::new(baseline_tokens_width);
    let mut candidate_eta = TargetAccumulator::new(candidate_eta_width);
    let mut candidate_tokens = TargetAccumulator::new(candidate_tokens_width);

    let mut predictions = Vec::with_capacity(held_out.len());
    for observation in &held_out {
        let baseline = apply_observation(&previous_coefficients, observation)?;
        let candidate = apply_observation(&candidate_coefficients, observation)?;

        let baseline_eta_interval = interval_around(baseline.eta_ms, baseline_eta_width)?;
        let baseline_tokens_interval = interval_around(baseline.tokens, baseline_tokens_width)?;
        let candidate_eta_interval = interval_around(candidate.eta_ms, candidate_eta_width)?;
        let candidate_tokens_interval = interval_around(candidate.tokens, candidate_tokens_width)?;

        baseline_eta.record(
            baseline.eta_ms,
            observation.actual_eta_ms,
            baseline_eta_interval,
        )?;
        baseline_tokens.record(
            baseline.tokens,
            observation.actual_tokens,
            baseline_tokens_interval,
        )?;
        candidate_eta.record(
            candidate.eta_ms,
            observation.actual_eta_ms,
            candidate_eta_interval,
        )?;
        candidate_tokens.record(
            candidate.tokens,
            observation.actual_tokens,
            candidate_tokens_interval,
        )?;

        predictions.push(CalibrationPredictionReport {
            id: observation.id.clone(),
            group_id: observation.group_id.clone(),
            category: observation.category.clone(),
            complexity: observation.complexity,
            actual_eta_ms: observation.actual_eta_ms,
            actual_tokens: observation.actual_tokens,
            baseline_eta_ms: baseline.eta_ms,
            baseline_tokens: baseline.tokens,
            baseline_eta_interval,
            baseline_tokens_interval,
            candidate_eta_ms: candidate.eta_ms,
            candidate_tokens: candidate.tokens,
            candidate_eta_interval,
            candidate_tokens_interval,
        });
    }

    let baseline_metrics = CalibrationMetrics {
        eta: baseline_eta.finish()?,
        tokens: baseline_tokens.finish()?,
    };
    let candidate_metrics = CalibrationMetrics {
        eta: candidate_eta.finish()?,
        tokens: candidate_tokens.finish()?,
    };

    let reasons = rejection_reasons(
        &request.gates,
        training_samples,
        held_out_samples,
        &baseline_metrics,
        &candidate_metrics,
    );
    let accepted = reasons.is_empty();
    let updated_state = if accepted {
        let next_version = request
            .current
            .version
            .get()
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(EstimateCalibrationError::VersionExhausted)?;
        CalibrationState {
            version: next_version,
            coefficients: candidate_coefficients.clone(),
            digest: candidate_digest,
        }
    } else {
        previous_state.clone()
    };

    let strata_fitted = if training.is_empty() {
        0
    } else {
        to_u32(candidate_coefficients.strata.len())?
    };

    Ok(EstimateCalibrationReport {
        schema_version: request.schema_version,
        calibrator_id: request.calibrator_id.clone(),
        accepted,
        reject_reasons: reasons,
        training_samples,
        held_out_samples,
        strata_fitted,
        previous_state,
        candidate_coefficients,
        candidate_digest,
        updated_state,
        baseline: baseline_metrics,
        candidate: candidate_metrics,
        predictions,
    })
}

fn validate_gates(gates: &CalibrationGates) -> Result<(), EstimateCalibrationError> {
    if gates.minimum_training_samples == 0 {
        return Err(EstimateCalibrationError::InvalidGate {
            field: "gates.minimum_training_samples",
        });
    }
    if gates.minimum_held_out_samples == 0 {
        return Err(EstimateCalibrationError::InvalidGate {
            field: "gates.minimum_held_out_samples",
        });
    }
    if gates.min_eta_coverage_millionths > MILLION_U32 {
        return Err(EstimateCalibrationError::InvalidGate {
            field: "gates.min_eta_coverage_millionths",
        });
    }
    if gates.min_tokens_coverage_millionths > MILLION_U32 {
        return Err(EstimateCalibrationError::InvalidGate {
            field: "gates.min_tokens_coverage_millionths",
        });
    }
    Ok(())
}

fn validate_state(state: &CalibrationState) -> Result<(), EstimateCalibrationError> {
    if state.digest.0 == [0; 32] {
        return Err(EstimateCalibrationError::ZeroDigest {
            field: "current.digest",
        });
    }
    validate_coefficients(&state.coefficients)?;
    if state.digest != calibration_digest(&state.coefficients) {
        return Err(EstimateCalibrationError::DigestMismatch {
            field: "current.digest",
        });
    }
    Ok(())
}

fn validate_coefficients(
    coefficients: &CalibrationCoefficients,
) -> Result<(), EstimateCalibrationError> {
    validate_affine(
        &coefficients.eta,
        "coefficients.eta.scale_millionths",
        "coefficients.eta.bias_units",
    )?;
    validate_affine(
        &coefficients.tokens,
        "coefficients.tokens.scale_millionths",
        "coefficients.tokens.bias_units",
    )?;
    let mut seen = BTreeSet::new();
    for stratum in &coefficients.strata {
        require_text(&stratum.category, "coefficients.strata.category")?;
        validate_affine(
            &stratum.eta,
            "coefficients.strata.eta.scale_millionths",
            "coefficients.strata.eta.bias_units",
        )?;
        validate_affine(
            &stratum.tokens,
            "coefficients.strata.tokens.scale_millionths",
            "coefficients.strata.tokens.bias_units",
        )?;
        if !seen.insert((stratum.category.as_str(), stratum.complexity)) {
            return Err(EstimateCalibrationError::DuplicateStratum {
                category: stratum.category.clone(),
                complexity: stratum.complexity,
            });
        }
    }
    Ok(())
}

fn validate_affine(
    coefficient: &AffineCalibration,
    scale_field: &'static str,
    bias_field: &'static str,
) -> Result<(), EstimateCalibrationError> {
    if coefficient.scale_millionths < MIN_SCALE_MILLIONTHS
        || coefficient.scale_millionths > MAX_SCALE_MILLIONTHS
    {
        return Err(EstimateCalibrationError::InvalidScale {
            field: scale_field,
            scale_millionths: coefficient.scale_millionths,
        });
    }
    if coefficient.bias_units.unsigned_abs() > MAX_ABS_BIAS_UNITS.unsigned_abs() {
        return Err(EstimateCalibrationError::BiasOutOfRange {
            field: bias_field,
            bias_units: coefficient.bias_units,
        });
    }
    Ok(())
}

fn canonical_coefficients(coefficients: &CalibrationCoefficients) -> CalibrationCoefficients {
    let mut normalized = coefficients.clone();
    normalized.strata.sort_by(|left, right| {
        left.category
            .cmp(&right.category)
            .then(left.complexity.cmp(&right.complexity))
    });
    normalized
}

fn find_stratum<'a>(
    coefficients: &'a CalibrationCoefficients,
    category: &str,
    complexity: PerformanceComplexity,
) -> Option<&'a StratumCalibration> {
    coefficients
        .strata
        .iter()
        .find(|stratum| stratum.category == category && stratum.complexity == complexity)
}

fn fit_coefficients(
    training: &[&CalibrationObservation],
    gates: &CalibrationGates,
) -> Result<CalibrationCoefficients, EstimateCalibrationError> {
    let eta = fit_target(training, true)?;
    let tokens = fit_target(training, false)?;
    let mut strata = Vec::new();
    if gates.minimum_stratum_training_samples > 0 {
        let minimum = usize::try_from(gates.minimum_stratum_training_samples)
            .map_err(|_| EstimateCalibrationError::Overflow)?;
        let mut grouped: BTreeMap<(String, PerformanceComplexity), Vec<&CalibrationObservation>> =
            BTreeMap::new();
        for observation in training {
            grouped
                .entry((observation.category.clone(), observation.complexity))
                .or_default()
                .push(observation);
        }
        for ((category, complexity), group) in grouped {
            if group.len() >= minimum {
                strata.push(StratumCalibration {
                    category,
                    complexity,
                    eta: fit_target(&group, true)?,
                    tokens: fit_target(&group, false)?,
                });
            }
        }
    }
    Ok(CalibrationCoefficients {
        eta,
        tokens,
        strata,
    })
}

fn fit_target(
    training: &[&CalibrationObservation],
    eta: bool,
) -> Result<AffineCalibration, EstimateCalibrationError> {
    let mut count = 0_i128;
    let mut sum_x = 0_i128;
    let mut sum_y = 0_i128;
    let mut sum_xx = 0_i128;
    let mut sum_xy = 0_i128;
    for observation in training {
        let (predicted, actual) = if eta {
            (observation.predicted_eta_ms, observation.actual_eta_ms)
        } else {
            (observation.predicted_tokens, observation.actual_tokens)
        };
        let x = i128::from(predicted);
        let y = i128::from(actual);
        count = count
            .checked_add(1)
            .ok_or(EstimateCalibrationError::Overflow)?;
        sum_x = sum_x
            .checked_add(x)
            .ok_or(EstimateCalibrationError::Overflow)?;
        sum_y = sum_y
            .checked_add(y)
            .ok_or(EstimateCalibrationError::Overflow)?;
        sum_xx = sum_xx
            .checked_add(x.checked_mul(x).ok_or(EstimateCalibrationError::Overflow)?)
            .ok_or(EstimateCalibrationError::Overflow)?;
        sum_xy = sum_xy
            .checked_add(x.checked_mul(y).ok_or(EstimateCalibrationError::Overflow)?)
            .ok_or(EstimateCalibrationError::Overflow)?;
    }
    if count == 0 {
        return Ok(AffineCalibration::identity());
    }
    let denominator = count
        .checked_mul(sum_xx)
        .and_then(|value| value.checked_sub(sum_x.checked_mul(sum_x)?))
        .ok_or(EstimateCalibrationError::Overflow)?;
    let scale_millionths = if denominator > 0 {
        let cross = count
            .checked_mul(sum_xy)
            .and_then(|value| value.checked_sub(sum_x.checked_mul(sum_y)?))
            .ok_or(EstimateCalibrationError::Overflow)?;
        let scaled = cross
            .checked_mul(MILLION_I128)
            .ok_or(EstimateCalibrationError::Overflow)?;
        let slope = div_round_signed(scaled, denominator)?;
        let bounded = slope.clamp(
            i128::from(MIN_SCALE_MILLIONTHS),
            i128::from(MAX_SCALE_MILLIONTHS),
        );
        u32::try_from(bounded).map_err(|_| EstimateCalibrationError::Overflow)?
    } else {
        IDENTITY_SCALE_MILLIONTHS
    };
    let bias_numerator = sum_y
        .checked_mul(MILLION_I128)
        .and_then(|value| {
            i128::from(scale_millionths)
                .checked_mul(sum_x)
                .and_then(|product| value.checked_sub(product))
        })
        .ok_or(EstimateCalibrationError::Overflow)?;
    let bias_denominator = count
        .checked_mul(MILLION_I128)
        .ok_or(EstimateCalibrationError::Overflow)?;
    let bias = div_round_signed(bias_numerator, bias_denominator)?;
    if bias.unsigned_abs() > i128::from(MAX_ABS_BIAS_UNITS).unsigned_abs() {
        return Err(EstimateCalibrationError::Overflow);
    }
    Ok(AffineCalibration {
        scale_millionths,
        bias_units: i64::try_from(bias).map_err(|_| EstimateCalibrationError::Overflow)?,
    })
}

fn apply_observation(
    coefficients: &CalibrationCoefficients,
    observation: &CalibrationObservation,
) -> Result<CalibratedEstimates, EstimateCalibrationError> {
    let stratum = find_stratum(coefficients, &observation.category, observation.complexity);
    let (eta_coefficient, token_coefficient) = match stratum {
        Some(stratum) => (&stratum.eta, &stratum.tokens),
        None => (&coefficients.eta, &coefficients.tokens),
    };
    Ok(CalibratedEstimates {
        eta_ms: apply_affine(observation.predicted_eta_ms, eta_coefficient)?,
        tokens: apply_affine(observation.predicted_tokens, token_coefficient)?,
    })
}

fn apply_affine(
    predicted: u64,
    coefficient: &AffineCalibration,
) -> Result<u64, EstimateCalibrationError> {
    let product = i128::from(predicted)
        .checked_mul(i128::from(coefficient.scale_millionths))
        .ok_or(EstimateCalibrationError::Overflow)?;
    let scaled = product
        .checked_add(MILLION_I128 / 2)
        .ok_or(EstimateCalibrationError::Overflow)?
        / MILLION_I128;
    let value = scaled
        .checked_add(i128::from(coefficient.bias_units))
        .ok_or(EstimateCalibrationError::Overflow)?;
    if value <= 0 {
        return Ok(0);
    }
    u64::try_from(value).map_err(|_| EstimateCalibrationError::Overflow)
}

fn interval_half_width(
    training: &[&CalibrationObservation],
    coefficients: &CalibrationCoefficients,
    eta: bool,
) -> Result<Option<u64>, EstimateCalibrationError> {
    if training.is_empty() {
        return Ok(None);
    }
    let mut residuals = Vec::with_capacity(training.len());
    for observation in training {
        let applied = apply_observation(coefficients, observation)?;
        let (predicted, actual) = if eta {
            (applied.eta_ms, observation.actual_eta_ms)
        } else {
            (applied.tokens, observation.actual_tokens)
        };
        residuals.push(predicted.abs_diff(actual));
    }
    residuals.sort_unstable();
    let count = residuals.len();
    let scaled = count
        .checked_mul(usize::try_from(PREDICTION_INTERVAL_PERCENT).expect("percent fits"))
        .ok_or(EstimateCalibrationError::Overflow)?;
    let rank = scaled.div_ceil(100).saturating_sub(1).min(count - 1);
    Ok(Some(residuals[rank]))
}

fn interval_around(
    predicted: u64,
    half_width: Option<u64>,
) -> Result<Option<UnitInterval>, EstimateCalibrationError> {
    let Some(half_width) = half_width else {
        return Ok(None);
    };
    Ok(Some(UnitInterval {
        lower: predicted.saturating_sub(half_width),
        upper: predicted
            .checked_add(half_width)
            .ok_or(EstimateCalibrationError::Overflow)?,
    }))
}

struct TargetAccumulator {
    half_width: Option<u64>,
    samples: u64,
    errors: Vec<u64>,
    signed_residuals: Vec<i128>,
    sum_predicted: u128,
    sum_actual: u128,
    covered: u64,
}

impl TargetAccumulator {
    fn new(half_width: Option<u64>) -> Self {
        Self {
            half_width,
            samples: 0,
            errors: Vec::new(),
            signed_residuals: Vec::new(),
            sum_predicted: 0,
            sum_actual: 0,
            covered: 0,
        }
    }

    fn record(
        &mut self,
        predicted: u64,
        actual: u64,
        interval: Option<UnitInterval>,
    ) -> Result<(), EstimateCalibrationError> {
        self.samples = self
            .samples
            .checked_add(1)
            .ok_or(EstimateCalibrationError::Overflow)?;
        self.errors.push(predicted.abs_diff(actual));
        self.signed_residuals
            .push(i128::from(predicted) - i128::from(actual));
        self.sum_predicted = self
            .sum_predicted
            .checked_add(u128::from(predicted))
            .ok_or(EstimateCalibrationError::Overflow)?;
        self.sum_actual = self
            .sum_actual
            .checked_add(u128::from(actual))
            .ok_or(EstimateCalibrationError::Overflow)?;
        if let Some(interval) = interval
            && actual >= interval.lower
            && actual <= interval.upper
        {
            self.covered = self
                .covered
                .checked_add(1)
                .ok_or(EstimateCalibrationError::Overflow)?;
        }
        Ok(())
    }

    fn finish(self) -> Result<TargetCalibrationMetrics, EstimateCalibrationError> {
        if self.samples == 0 {
            return Ok(TargetCalibrationMetrics {
                samples: 0,
                mae_millionths: 0,
                mae_interval: None,
                bias_millionths: 0,
                bias_interval: None,
                mean_predicted_millionths: 0,
                mean_actual_millionths: 0,
                calibration_ratio_millionths: None,
                coverage_millionths: None,
                interval_half_width_units: self.half_width,
            });
        }
        let samples =
            u32::try_from(self.samples).map_err(|_| EstimateCalibrationError::Overflow)?;
        let count = u128::from(self.samples);
        let count_signed = i128::from(self.samples);

        let mut sum_error = 0_u128;
        let mut sum_error_sq = 0_u128;
        for &error in &self.errors {
            sum_error = sum_error
                .checked_add(u128::from(error))
                .ok_or(EstimateCalibrationError::Overflow)?;
            let magnitude = u128::from(error);
            let squared = magnitude
                .checked_mul(magnitude)
                .ok_or(EstimateCalibrationError::Overflow)?;
            sum_error_sq = sum_error_sq
                .checked_add(squared)
                .ok_or(EstimateCalibrationError::Overflow)?;
        }
        let mae_scaled = sum_error
            .checked_mul(MILLION_U128)
            .ok_or(EstimateCalibrationError::Overflow)?;
        let mae_rounded = mae_scaled
            .checked_add(count / 2)
            .ok_or(EstimateCalibrationError::Overflow)?
            / count;
        let mae = u64::try_from(mae_rounded).map_err(|_| EstimateCalibrationError::Overflow)?;
        let mae_interval = if self.samples == 1 {
            let upper = mae
                .checked_mul(2)
                .ok_or(EstimateCalibrationError::Overflow)?;
            Some(ValueInterval {
                lower_millionths: 0,
                upper_millionths: upper,
            })
        } else {
            let variance_numerator = count
                .checked_mul(sum_error_sq)
                .and_then(|value| {
                    sum_error
                        .checked_mul(sum_error)
                        .and_then(|square| value.checked_sub(square))
                })
                .ok_or(EstimateCalibrationError::Overflow)?;
            let variance_denominator = count
                .checked_mul(count)
                .and_then(|value| value.checked_mul(count - 1))
                .ok_or(EstimateCalibrationError::Overflow)?;
            let standard_error =
                standard_error_millionths(variance_numerator, variance_denominator)?;
            let critical = t_critical_millionths(self.samples - 1);
            let margin = mul_div_rounded(critical, standard_error, MILLION_U128)?;
            let margin = u64::try_from(margin).map_err(|_| EstimateCalibrationError::Overflow)?;
            Some(ValueInterval {
                lower_millionths: mae.saturating_sub(margin),
                upper_millionths: mae
                    .checked_add(margin)
                    .ok_or(EstimateCalibrationError::Overflow)?,
            })
        };

        let mut sum_signed = 0_i128;
        let mut sum_signed_sq = 0_u128;
        for &residual in &self.signed_residuals {
            sum_signed = sum_signed
                .checked_add(residual)
                .ok_or(EstimateCalibrationError::Overflow)?;
            let magnitude = residual.unsigned_abs();
            let squared = magnitude
                .checked_mul(magnitude)
                .ok_or(EstimateCalibrationError::Overflow)?;
            sum_signed_sq = sum_signed_sq
                .checked_add(squared)
                .ok_or(EstimateCalibrationError::Overflow)?;
        }
        let bias_scaled = sum_signed
            .checked_mul(MILLION_I128)
            .ok_or(EstimateCalibrationError::Overflow)?;
        let bias_rounded = div_round_signed(bias_scaled, count_signed)?;
        let bias_millionths =
            i64::try_from(bias_rounded).map_err(|_| EstimateCalibrationError::Overflow)?;
        let bias_interval = if self.samples == 1 {
            let margin = bias_rounded
                .checked_abs()
                .ok_or(EstimateCalibrationError::Overflow)?;
            let lower = bias_rounded
                .checked_sub(margin)
                .ok_or(EstimateCalibrationError::Overflow)?;
            let upper = bias_rounded
                .checked_add(margin)
                .ok_or(EstimateCalibrationError::Overflow)?;
            Some(SignedInterval {
                lower_millionths: i64::try_from(lower)
                    .map_err(|_| EstimateCalibrationError::Overflow)?,
                upper_millionths: i64::try_from(upper)
                    .map_err(|_| EstimateCalibrationError::Overflow)?,
            })
        } else {
            let abs_sum = sum_signed.unsigned_abs();
            let sum_sq = abs_sum
                .checked_mul(abs_sum)
                .ok_or(EstimateCalibrationError::Overflow)?;
            let variance_numerator = count
                .checked_mul(sum_signed_sq)
                .and_then(|value| value.checked_sub(sum_sq))
                .ok_or(EstimateCalibrationError::Overflow)?;
            let variance_denominator = count
                .checked_mul(count)
                .and_then(|value| value.checked_mul(count - 1))
                .ok_or(EstimateCalibrationError::Overflow)?;
            let standard_error =
                standard_error_millionths(variance_numerator, variance_denominator)?;
            let critical = t_critical_millionths(self.samples - 1);
            let margin = mul_div_rounded(critical, standard_error, MILLION_U128)?;
            let margin = i128::try_from(margin).map_err(|_| EstimateCalibrationError::Overflow)?;
            let lower = bias_rounded
                .checked_sub(margin)
                .ok_or(EstimateCalibrationError::Overflow)?;
            let upper = bias_rounded
                .checked_add(margin)
                .ok_or(EstimateCalibrationError::Overflow)?;
            Some(SignedInterval {
                lower_millionths: i64::try_from(lower)
                    .map_err(|_| EstimateCalibrationError::Overflow)?,
                upper_millionths: i64::try_from(upper)
                    .map_err(|_| EstimateCalibrationError::Overflow)?,
            })
        };

        let mean_predicted_millionths = mean_millionths(self.sum_predicted, count)?;
        let mean_actual_millionths = mean_millionths(self.sum_actual, count)?;
        let calibration_ratio_millionths = if self.sum_actual == 0 {
            None
        } else {
            let scaled = self
                .sum_predicted
                .checked_mul(MILLION_U128)
                .ok_or(EstimateCalibrationError::Overflow)?;
            let rounded = scaled
                .checked_add(self.sum_actual / 2)
                .ok_or(EstimateCalibrationError::Overflow)?
                / self.sum_actual;
            Some(u64::try_from(rounded).map_err(|_| EstimateCalibrationError::Overflow)?)
        };
        let coverage_millionths = if self.half_width.is_some() {
            let scaled = u128::from(self.covered)
                .checked_mul(MILLION_U128)
                .ok_or(EstimateCalibrationError::Overflow)?;
            let rounded = scaled
                .checked_add(count / 2)
                .ok_or(EstimateCalibrationError::Overflow)?
                / count;
            Some(u32::try_from(rounded).map_err(|_| EstimateCalibrationError::Overflow)?)
        } else {
            None
        };

        Ok(TargetCalibrationMetrics {
            samples,
            mae_millionths: mae,
            mae_interval,
            bias_millionths,
            bias_interval,
            mean_predicted_millionths,
            mean_actual_millionths,
            calibration_ratio_millionths,
            coverage_millionths,
            interval_half_width_units: self.half_width,
        })
    }
}

fn mean_millionths(sum: u128, count: u128) -> Result<u64, EstimateCalibrationError> {
    let scaled = sum
        .checked_mul(MILLION_U128)
        .ok_or(EstimateCalibrationError::Overflow)?;
    let rounded = scaled
        .checked_add(count / 2)
        .ok_or(EstimateCalibrationError::Overflow)?
        / count;
    u64::try_from(rounded).map_err(|_| EstimateCalibrationError::Overflow)
}

fn standard_error_millionths(
    numerator: u128,
    denominator: u128,
) -> Result<u128, EstimateCalibrationError> {
    if denominator == 0 {
        return Err(EstimateCalibrationError::Overflow);
    }
    let scaled = numerator
        .checked_mul(MILLION_SQUARED_U128)
        .ok_or(EstimateCalibrationError::Overflow)?;
    Ok(integer_sqrt(scaled / denominator))
}

fn mul_div_rounded(
    left: u128,
    right: u128,
    denominator: u128,
) -> Result<u128, EstimateCalibrationError> {
    if denominator == 0 {
        return Err(EstimateCalibrationError::Overflow);
    }
    left.checked_mul(right)
        .and_then(|product| product.checked_add(denominator / 2))
        .map(|rounded| rounded / denominator)
        .ok_or(EstimateCalibrationError::Overflow)
}

fn t_critical_millionths(degrees_of_freedom: u64) -> u128 {
    let thousandths: u64 = match degrees_of_freedom {
        0 | 1 => 12_706,
        2 => 4_303,
        3 => 3_182,
        4 => 2_776,
        5 => 2_571,
        6 => 2_447,
        7 => 2_365,
        8 => 2_306,
        9 => 2_262,
        10 => 2_228,
        11 => 2_201,
        12 => 2_179,
        13 => 2_160,
        14 => 2_145,
        15 => 2_131,
        16 => 2_120,
        17 => 2_110,
        18 => 2_101,
        19 => 2_093,
        20 => 2_086,
        21 => 2_080,
        22 => 2_074,
        23 => 2_069,
        24 => 2_064,
        25 => 2_060,
        26 => 2_056,
        27 => 2_052,
        28 => 2_048,
        29 => 2_045,
        30 => 2_042,
        // The tabulated critical values cover df 0 through 30; for larger
        // degrees of freedom the critical value approaches the normal limit.
        _ => 1_960,
    };
    u128::from(thousandths) * 1_000
}

fn rejection_reasons(
    gates: &CalibrationGates,
    training_samples: u32,
    held_out_samples: u32,
    baseline: &CalibrationMetrics,
    candidate: &CalibrationMetrics,
) -> Vec<CalibrationRejectReason> {
    let mut reasons = BTreeSet::new();
    if training_samples < gates.minimum_training_samples {
        reasons.insert(CalibrationRejectReason::InsufficientTrainingSamples);
    }
    if held_out_samples < gates.minimum_held_out_samples {
        reasons.insert(CalibrationRejectReason::InsufficientHeldOutSamples);
    }
    if candidate.eta.mae_millionths > gates.max_eta_mae_millionths {
        reasons.insert(CalibrationRejectReason::EtaMaeThresholdExceeded);
    }
    if candidate.tokens.mae_millionths > gates.max_tokens_mae_millionths {
        reasons.insert(CalibrationRejectReason::TokensMaeThresholdExceeded);
    }
    if candidate.eta.bias_millionths.unsigned_abs() > gates.max_eta_abs_bias_millionths {
        reasons.insert(CalibrationRejectReason::EtaBiasThresholdExceeded);
    }
    if candidate.tokens.bias_millionths.unsigned_abs() > gates.max_tokens_abs_bias_millionths {
        reasons.insert(CalibrationRejectReason::TokensBiasThresholdExceeded);
    }
    if candidate
        .eta
        .coverage_millionths
        .is_none_or(|coverage| coverage < gates.min_eta_coverage_millionths)
    {
        reasons.insert(CalibrationRejectReason::EtaCoverageThresholdNotMet);
    }
    if candidate
        .tokens
        .coverage_millionths
        .is_none_or(|coverage| coverage < gates.min_tokens_coverage_millionths)
    {
        reasons.insert(CalibrationRejectReason::TokensCoverageThresholdNotMet);
    }

    let mut improved = false;
    if candidate.eta.mae_millionths > baseline.eta.mae_millionths {
        reasons.insert(CalibrationRejectReason::EtaMaeRegressed);
    } else if candidate.eta.mae_millionths < baseline.eta.mae_millionths {
        improved = true;
    }
    if candidate.tokens.mae_millionths > baseline.tokens.mae_millionths {
        reasons.insert(CalibrationRejectReason::TokensMaeRegressed);
    } else if candidate.tokens.mae_millionths < baseline.tokens.mae_millionths {
        improved = true;
    }
    if candidate.eta.bias_millionths.unsigned_abs() > baseline.eta.bias_millionths.unsigned_abs() {
        reasons.insert(CalibrationRejectReason::EtaBiasRegressed);
    } else if candidate.eta.bias_millionths.unsigned_abs()
        < baseline.eta.bias_millionths.unsigned_abs()
    {
        improved = true;
    }
    if candidate.tokens.bias_millionths.unsigned_abs()
        > baseline.tokens.bias_millionths.unsigned_abs()
    {
        reasons.insert(CalibrationRejectReason::TokensBiasRegressed);
    } else if candidate.tokens.bias_millionths.unsigned_abs()
        < baseline.tokens.bias_millionths.unsigned_abs()
    {
        improved = true;
    }
    match (
        baseline.eta.coverage_millionths,
        candidate.eta.coverage_millionths,
    ) {
        (Some(baseline_coverage), Some(candidate_coverage))
            if candidate_coverage < baseline_coverage =>
        {
            reasons.insert(CalibrationRejectReason::EtaCoverageRegressed);
        }
        (Some(baseline_coverage), Some(candidate_coverage))
            if candidate_coverage > baseline_coverage =>
        {
            improved = true;
        }
        (Some(_), None) => {
            reasons.insert(CalibrationRejectReason::EtaCoverageRegressed);
        }
        _ => {}
    }
    match (
        baseline.tokens.coverage_millionths,
        candidate.tokens.coverage_millionths,
    ) {
        (Some(baseline_coverage), Some(candidate_coverage))
            if candidate_coverage < baseline_coverage =>
        {
            reasons.insert(CalibrationRejectReason::TokensCoverageRegressed);
        }
        (Some(baseline_coverage), Some(candidate_coverage))
            if candidate_coverage > baseline_coverage =>
        {
            improved = true;
        }
        (Some(_), None) => {
            reasons.insert(CalibrationRejectReason::TokensCoverageRegressed);
        }
        _ => {}
    }
    if !improved {
        reasons.insert(CalibrationRejectReason::NoHeldOutImprovement);
    }
    reasons.into_iter().collect()
}

fn require_text(value: &str, field: &'static str) -> Result<(), EstimateCalibrationError> {
    if value.trim().is_empty() {
        return Err(EstimateCalibrationError::BlankField { field });
    }
    Ok(())
}

fn to_u32(value: usize) -> Result<u32, EstimateCalibrationError> {
    u32::try_from(value).map_err(|_| EstimateCalibrationError::Overflow)
}

fn div_round_signed(numerator: i128, denominator: i128) -> Result<i128, EstimateCalibrationError> {
    if denominator <= 0 {
        return Err(EstimateCalibrationError::Overflow);
    }
    if numerator >= 0 {
        numerator
            .checked_add(denominator / 2)
            .map(|value| value / denominator)
            .ok_or(EstimateCalibrationError::Overflow)
    } else {
        let magnitude = numerator
            .checked_neg()
            .ok_or(EstimateCalibrationError::Overflow)?;
        let rounded = magnitude
            .checked_add(denominator / 2)
            .ok_or(EstimateCalibrationError::Overflow)?
            / denominator;
        rounded
            .checked_neg()
            .ok_or(EstimateCalibrationError::Overflow)
    }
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
