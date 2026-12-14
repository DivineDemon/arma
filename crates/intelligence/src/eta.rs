//! Duration estimate for one classified task. Local arithmetic only; no model calls.
//!
//! Inputs are a [`TaskProfile`], completed tasks with the same fingerprint,
//! queue depth, concurrency, and model-round latency. The result is a range
//! or an explicit unknown. [`EtaEstimate::guarantee`] is always `false`: a
//! range is not a deadline, a commitment, or a rewrite of history into a fact.
//!
//! Unknown, in this order:
//! - The profile is escalated or otherwise unassessed.
//! - Profile uncertainty is high or conflicting.
//! - Concurrency is zero, so the task cannot be placed.
//! - Fewer than three usable comparables, even after ignoring risk.
//! - Comparable durations differ by more than 6× (high dispersion).
//!
//! [`update_eta`] revises the remaining range from elapsed time and remaining
//! work. It does not append the observation to history and it does not raise
//! confidence.

use arma_domain::Confidence;
use serde::{Deserialize, Serialize};

use crate::{ClassifyDisposition, Complexity, RiskLevel, TaskProfile, TaskType, Uncertainty};

/// Minimum exact or widened comparables before a number is produced.
const MIN_COMPARABLES: usize = 3;
/// `max > min * DISPERSION` refuses a range.
const DISPERSION: u64 = 6;
/// Remaining-work scale. 1_000_000 is the whole task.
const FULL_MILLIONTHS: u64 = 1_000_000;
/// Below this much completed work, a rate is not trusted.
const MIN_PROGRESS_MILLIONTHS: u64 = 100_000;
/// How many fresh-history parts go into a blended point. The prior is one part.
const HISTORY_BLEND_PARTS: u64 = 3;
const BLEND_PARTS: u64 = 4;

/// Fingerprint used to find comparable completed tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskFingerprint {
    pub task_type: TaskType,
    pub complexity: Complexity,
    pub risk: RiskLevel,
}

impl TaskFingerprint {
    pub fn from_profile(profile: &TaskProfile) -> Self {
        Self {
            task_type: profile.task_type,
            complexity: profile.complexity,
            risk: profile.risk,
        }
    }
}

/// One finished task. Duration is wall time for that task, in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedTask {
    pub duration_ms: u64,
    pub task_type: TaskType,
    pub complexity: Complexity,
    pub risk: RiskLevel,
}

impl CompletedTask {
    fn usable(&self) -> bool {
        self.duration_ms > 0
            && self.task_type != TaskType::Unknown
            && self.complexity != Complexity::Unassessed
            && self.risk != RiskLevel::Unassessed
    }

    fn same_shape(&self, profile: &TaskProfile) -> bool {
        self.task_type == profile.task_type && self.complexity == profile.complexity
    }

    fn exact(&self, profile: &TaskProfile) -> bool {
        self.same_shape(profile) && self.risk == profile.risk
    }
}

/// Typical model round-trip. `sample_count == 0` means the term is omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelLatencyStats {
    pub median_round_ms: u64,
    pub sample_count: u32,
}

impl ModelLatencyStats {
    pub fn unmeasured() -> Self {
        Self {
            median_round_ms: 0,
            sample_count: 0,
        }
    }

    fn overhead_ms(self, complexity: Complexity) -> (u64, bool) {
        if self.sample_count == 0 {
            return (0, true);
        }
        let rounds = match complexity {
            Complexity::Trivial => 1,
            Complexity::Moderate => 2,
            Complexity::High => 4,
            Complexity::Unassessed => 0,
        };
        (self.median_round_ms.saturating_mul(rounds), false)
    }
}

/// What the estimator was given for one prediction.
#[derive(Debug, Clone, Copy)]
pub struct EtaRequest<'a> {
    pub profile: &'a TaskProfile,
    pub history: &'a [CompletedTask],
    /// Tasks ahead of this one. Zero means nothing is waiting in front.
    pub queue_depth: u32,
    /// Parallel slots. Zero cannot be scheduled.
    pub concurrency: u32,
    pub model_latency: ModelLatencyStats,
    /// Earlier range for this same task. Blended into the point only.
    /// It does not shrink the interval or raise confidence.
    pub prior: Option<&'a EtaEstimate>,
}

/// Why no number is produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    EscalatedProfile,
    UnassessedProfile,
    HighUncertainty,
    NoConcurrency,
    InsufficientHistory,
    HighDispersion,
    /// An execution update had too little progress to revise a missing range.
    InsufficientProgress,
}

impl UnknownReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EscalatedProfile => "escalated_profile",
            Self::UnassessedProfile => "unassessed_profile",
            Self::HighUncertainty => "high_uncertainty",
            Self::NoConcurrency => "no_concurrency",
            Self::InsufficientHistory => "insufficient_history",
            Self::HighDispersion => "high_dispersion",
            Self::InsufficientProgress => "insufficient_progress",
        }
    }
}

/// A provisional range can be wrong. Unknown means the caller must not show a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EstimateKind {
    /// Point and interval are a guess. Not a guarantee.
    Provisional,
    /// No duration should be displayed.
    Unknown,
}

/// Remaining-time guess. `guarantee` is always false.
///
/// `point_ms`, `low_ms`, and `high_ms` are set together only for
/// [`EstimateKind::Provisional`]. They are milliseconds from now, not a
/// promise that the task ends inside the range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EtaEstimate {
    /// Always false. Estimates are not deadlines or commitments.
    pub guarantee: bool,
    pub kind: EstimateKind,
    pub point_ms: Option<u64>,
    pub low_ms: Option<u64>,
    pub high_ms: Option<u64>,
    pub confidence: Confidence,
    /// Comparables that were eligible. Zero when the profile was refused first.
    pub comparable_count: u32,
    /// True when risk was ignored to gather enough comparables.
    pub widened_match: bool,
    pub unknown_reason: Option<UnknownReason>,
    /// True when model latency had no samples and was left out of the sum.
    pub latency_unmeasured: bool,
    /// True after [`update_eta`]. History rows are not rewritten.
    pub revised_from_observation: bool,
}

/// Elapsed time and how much of the task is still left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionObservation {
    pub elapsed_ms: u64,
    /// Millionths of the task still left. 0 is finished. 1_000_000 is no progress.
    pub remaining_millionths: u32,
}

/// One prediction scored against a labeled duration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictedActual {
    pub estimate: EtaEstimate,
    pub actual_duration_ms: u64,
}

/// Calibration of provisional ranges. Unknown predictions are counted and not scored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrationReport {
    /// Mean `|point - actual| / actual`, in millionths. Absent when nothing provisional was scored.
    pub mean_absolute_percentage_error_millionths: Option<u64>,
    /// Share of scored ranges that contained `actual`, in millionths.
    pub interval_coverage_millionths: Option<u64>,
    pub provisional_count: u32,
    pub unknown_count: u32,
}

/// Predict remaining time. The range is provisional, or unknown when the rules above fire.
pub fn estimate_eta(request: &EtaRequest<'_>) -> EtaEstimate {
    let (overhead, latency_unmeasured) = request
        .model_latency
        .overhead_ms(request.profile.complexity);
    if let Some(reason) = profile_block(request.profile) {
        return unknown(reason, 0, false, latency_unmeasured);
    }
    if request.concurrency == 0 {
        return unknown(UnknownReason::NoConcurrency, 0, false, latency_unmeasured);
    }
    let (samples, widened) = select_comparables(request.history, request.profile);
    let count = u32::try_from(samples.len()).unwrap_or(u32::MAX);
    if samples.len() < MIN_COMPARABLES {
        return unknown(
            UnknownReason::InsufficientHistory,
            count,
            false,
            latency_unmeasured,
        );
    }
    let mut sorted = samples;
    sorted.sort_unstable();
    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    if max > min.saturating_mul(DISPERSION) {
        return unknown(
            UnknownReason::HighDispersion,
            count,
            widened,
            latency_unmeasured,
        );
    }
    let exec_point = median(&sorted);
    let exec_low = min.saturating_mul(9) / 10;
    let exec_high = max.saturating_mul(11) / 10;
    let low = scale(exec_low, request, overhead);
    let mut point = scale(exec_point, request, overhead);
    let mut high = scale(exec_high, request, overhead);
    let mut confidence = assign_confidence(sorted.len(), widened, latency_unmeasured);
    if let Some(prior) = request
        .prior
        .filter(|prior| prior.kind == EstimateKind::Provisional)
        && let Some(prior_point) = prior.point_ms
    {
        point = point
            .saturating_mul(HISTORY_BLEND_PARTS)
            .saturating_add(prior_point)
            / BLEND_PARTS;
        confidence = lower_of(confidence, prior.confidence);
    }
    if point < low {
        point = low;
    }
    if high < point {
        high = point;
    }
    finish(EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(point),
        low_ms: Some(low),
        high_ms: Some(high),
        confidence,
        comparable_count: count,
        widened_match: widened,
        unknown_reason: None,
        latency_unmeasured,
        revised_from_observation: false,
    })
}

/// Revise remaining time from an execution observation.
///
/// The prior range is not treated as a fact. Confidence is never raised.
/// A finished observation yields remaining time 0 and still `guarantee: false`.
/// Less than 10% progress does not invent a rate. No progress on an unknown
/// prior stays unknown.
pub fn update_eta(prior: &EtaEstimate, observation: &ExecutionObservation) -> EtaEstimate {
    let remaining = u64::from(observation.remaining_millionths.min(1_000_000));
    let elapsed = observation.elapsed_ms;
    if remaining == 0 {
        return finish(EtaEstimate {
            guarantee: false,
            kind: EstimateKind::Provisional,
            point_ms: Some(0),
            low_ms: Some(0),
            high_ms: Some(0),
            confidence: if prior.kind == EstimateKind::Unknown {
                Confidence::Low
            } else {
                prior.confidence
            },
            comparable_count: prior.comparable_count,
            widened_match: prior.widened_match,
            unknown_reason: None,
            latency_unmeasured: prior.latency_unmeasured,
            revised_from_observation: true,
        });
    }
    if remaining == FULL_MILLIONTHS {
        return no_progress(prior, elapsed);
    }
    let completed = FULL_MILLIONTHS - remaining;
    if completed < MIN_PROGRESS_MILLIONTHS {
        return early_progress(prior, elapsed, remaining, completed);
    }
    let remaining_ms = elapsed.saturating_mul(remaining) / completed;
    rate_update(prior, elapsed, completed, remaining_ms)
}

/// Mean absolute percentage error and interval coverage for labeled outcomes.
///
/// Unknown estimates increment `unknown_count` and are left out of both rates.
/// Callers should build each estimate without the labeled duration in history.
pub fn calibration_error(pairs: &[PredictedActual]) -> CalibrationReport {
    let mut unknown_count = 0_u32;
    let mut provisional_count = 0_u32;
    let mut covered = 0_u32;
    let mut percentage_sum: u128 = 0;
    for pair in pairs {
        if pair.estimate.kind != EstimateKind::Provisional {
            unknown_count = unknown_count.saturating_add(1);
            continue;
        }
        let (Some(point), Some(low), Some(high)) = (
            pair.estimate.point_ms,
            pair.estimate.low_ms,
            pair.estimate.high_ms,
        ) else {
            unknown_count = unknown_count.saturating_add(1);
            continue;
        };
        if pair.actual_duration_ms == 0 {
            continue;
        }
        provisional_count = provisional_count.saturating_add(1);
        if pair.actual_duration_ms >= low && pair.actual_duration_ms <= high {
            covered = covered.saturating_add(1);
        }
        let abs = point.abs_diff(pair.actual_duration_ms);
        percentage_sum +=
            u128::from(abs) * u128::from(FULL_MILLIONTHS) / u128::from(pair.actual_duration_ms);
    }
    if provisional_count == 0 {
        return CalibrationReport {
            mean_absolute_percentage_error_millionths: None,
            interval_coverage_millionths: None,
            provisional_count: 0,
            unknown_count,
        };
    }
    let mean = u64::try_from(percentage_sum / u128::from(provisional_count)).unwrap_or(u64::MAX);
    let coverage = u64::from(covered) * FULL_MILLIONTHS / u64::from(provisional_count);
    CalibrationReport {
        mean_absolute_percentage_error_millionths: Some(mean),
        interval_coverage_millionths: Some(coverage),
        provisional_count,
        unknown_count,
    }
}

fn profile_block(profile: &TaskProfile) -> Option<UnknownReason> {
    if !matches!(profile.disposition, ClassifyDisposition::Assessed) {
        return Some(UnknownReason::EscalatedProfile);
    }
    if profile.task_type == TaskType::Unknown
        || profile.complexity == Complexity::Unassessed
        || profile.risk == RiskLevel::Unassessed
    {
        return Some(UnknownReason::UnassessedProfile);
    }
    if matches!(
        profile.uncertainty,
        Uncertainty::High | Uncertainty::Conflicting
    ) {
        return Some(UnknownReason::HighUncertainty);
    }
    None
}

fn select_comparables(history: &[CompletedTask], profile: &TaskProfile) -> (Vec<u64>, bool) {
    let exact: Vec<u64> = history
        .iter()
        .filter(|row| row.usable() && row.exact(profile))
        .map(|row| row.duration_ms)
        .collect();
    if exact.len() >= MIN_COMPARABLES {
        return (exact, false);
    }
    let widened: Vec<u64> = history
        .iter()
        .filter(|row| row.usable() && row.same_shape(profile))
        .map(|row| row.duration_ms)
        .collect();
    if widened.len() >= MIN_COMPARABLES {
        return (widened, true);
    }
    if widened.len() >= exact.len() {
        (widened, false)
    } else {
        (exact, false)
    }
}

fn median(sorted: &[u64]) -> u64 {
    let n = sorted.len();
    if n.is_multiple_of(2) {
        sorted[n / 2 - 1].saturating_add(sorted[n / 2]) / 2
    } else {
        sorted[n / 2]
    }
}

/// Queue waves ahead, then this task's execution, then measured model overhead.
///
/// A wave is `queue_depth / concurrency` (integer). Depth below concurrency
/// means a slot is free, so the wait is zero.
fn scale(exec: u64, request: &EtaRequest<'_>, overhead: u64) -> u64 {
    let wait = if request.queue_depth >= request.concurrency {
        let waves = u64::from(request.queue_depth) / u64::from(request.concurrency);
        exec.saturating_mul(waves)
    } else {
        0
    };
    exec.saturating_add(wait).saturating_add(overhead)
}

fn assign_confidence(count: usize, widened: bool, latency_unmeasured: bool) -> Confidence {
    let mut confidence = if count >= 8 && !widened {
        Confidence::High
    } else if count >= 5 {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    if widened {
        confidence = lower_confidence(confidence);
    }
    if latency_unmeasured {
        confidence = lower_confidence(confidence);
    }
    confidence
}

fn lower_confidence(confidence: Confidence) -> Confidence {
    match confidence {
        Confidence::High => Confidence::Medium,
        Confidence::Medium | Confidence::Low => Confidence::Low,
    }
}

fn lower_of(left: Confidence, right: Confidence) -> Confidence {
    match (left, right) {
        (Confidence::Low, _) | (_, Confidence::Low) => Confidence::Low,
        (Confidence::Medium, _) | (_, Confidence::Medium) => Confidence::Medium,
        (Confidence::High, Confidence::High) => Confidence::High,
    }
}

fn unknown(
    reason: UnknownReason,
    comparable_count: u32,
    widened_match: bool,
    latency_unmeasured: bool,
) -> EtaEstimate {
    finish(EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Unknown,
        point_ms: None,
        low_ms: None,
        high_ms: None,
        confidence: Confidence::Low,
        comparable_count,
        widened_match,
        unknown_reason: Some(reason),
        latency_unmeasured,
        revised_from_observation: false,
    })
}

fn no_progress(prior: &EtaEstimate, elapsed: u64) -> EtaEstimate {
    if prior.kind != EstimateKind::Provisional {
        return revised_unknown(prior, UnknownReason::InsufficientProgress);
    }
    let (Some(point), Some(low), Some(high)) = (prior.point_ms, prior.low_ms, prior.high_ms) else {
        return revised_unknown(prior, UnknownReason::InsufficientProgress);
    };
    if elapsed <= point {
        let mut kept = prior.clone();
        kept.guarantee = false;
        kept.revised_from_observation = true;
        return finish(kept);
    }
    finish(EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(elapsed.saturating_add(point)),
        low_ms: Some(elapsed.saturating_add(low)),
        high_ms: Some(elapsed.saturating_add(high)),
        confidence: lower_confidence(prior.confidence),
        comparable_count: prior.comparable_count,
        widened_match: prior.widened_match,
        unknown_reason: None,
        latency_unmeasured: prior.latency_unmeasured,
        revised_from_observation: true,
    })
}

fn early_progress(
    prior: &EtaEstimate,
    elapsed: u64,
    remaining: u64,
    completed: u64,
) -> EtaEstimate {
    if prior.kind != EstimateKind::Provisional {
        return revised_unknown(prior, UnknownReason::InsufficientProgress);
    }
    let Some(high) = prior.high_ms else {
        return revised_unknown(prior, UnknownReason::InsufficientProgress);
    };
    if elapsed <= high {
        let mut kept = prior.clone();
        kept.guarantee = false;
        kept.revised_from_observation = true;
        return finish(kept);
    }
    let rate_remaining = elapsed.saturating_mul(remaining) / completed;
    let low = prior.low_ms.unwrap_or(0).min(rate_remaining);
    let point = rate_remaining.max(prior.point_ms.unwrap_or(0));
    let high = rate_remaining.saturating_mul(2).max(high).max(point);
    finish(EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(point),
        low_ms: Some(low),
        high_ms: Some(high),
        confidence: Confidence::Low,
        comparable_count: prior.comparable_count,
        widened_match: prior.widened_match,
        unknown_reason: None,
        latency_unmeasured: prior.latency_unmeasured,
        revised_from_observation: true,
    })
}

fn rate_update(
    prior: &EtaEstimate,
    elapsed: u64,
    completed: u64,
    remaining_ms: u64,
) -> EtaEstimate {
    let (low_ratio, high_ratio) = if prior.kind == EstimateKind::Provisional {
        match (prior.point_ms, prior.low_ms, prior.high_ms) {
            (Some(point), Some(low), Some(high)) if point > 0 => {
                let low_ratio = low.saturating_mul(FULL_MILLIONTHS) / point;
                let high_ratio = high.saturating_mul(FULL_MILLIONTHS) / point;
                (low_ratio.min(750_000), high_ratio.max(1_250_000))
            }
            _ => (500_000, 2_000_000),
        }
    } else {
        (500_000, 2_000_000)
    };
    let low = remaining_ms.saturating_mul(low_ratio) / FULL_MILLIONTHS;
    let high = (remaining_ms.saturating_mul(high_ratio) / FULL_MILLIONTHS).max(remaining_ms);
    let implied_total = elapsed.saturating_mul(FULL_MILLIONTHS) / completed;
    let outside = match (prior.low_ms, prior.high_ms) {
        (Some(prior_low), Some(prior_high)) if prior.kind == EstimateKind::Provisional => {
            implied_total < prior_low || implied_total > prior_high
        }
        _ => true,
    };
    let confidence = if outside || prior.kind != EstimateKind::Provisional {
        Confidence::Low
    } else {
        lower_confidence(prior.confidence)
    };
    finish(EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Provisional,
        point_ms: Some(remaining_ms),
        low_ms: Some(low.min(remaining_ms)),
        high_ms: Some(high),
        confidence,
        comparable_count: prior.comparable_count,
        widened_match: prior.widened_match,
        unknown_reason: None,
        latency_unmeasured: prior.latency_unmeasured,
        revised_from_observation: true,
    })
}

fn revised_unknown(prior: &EtaEstimate, reason: UnknownReason) -> EtaEstimate {
    finish(EtaEstimate {
        guarantee: false,
        kind: EstimateKind::Unknown,
        point_ms: None,
        low_ms: None,
        high_ms: None,
        confidence: Confidence::Low,
        comparable_count: prior.comparable_count,
        widened_match: prior.widened_match,
        unknown_reason: Some(reason),
        latency_unmeasured: prior.latency_unmeasured,
        revised_from_observation: true,
    })
}

fn finish(estimate: EtaEstimate) -> EtaEstimate {
    debug_assert!(!estimate.guarantee, "an ETA must not be a guarantee");
    if estimate.kind == EstimateKind::Unknown {
        debug_assert!(estimate.point_ms.is_none());
        debug_assert!(estimate.unknown_reason.is_some());
    }
    if let (Some(low), Some(point), Some(high)) =
        (estimate.low_ms, estimate.point_ms, estimate.high_ms)
    {
        debug_assert!(low <= point && point <= high);
    }
    estimate
}
