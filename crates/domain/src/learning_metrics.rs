//! Learning metrics comparison (P19.13).
//!
//! [`compare_learning_metrics`] compares a baseline metric set against a
//! candidate metric set and produces a deterministic [`LearningMetricsReport`].
//! [`render_learning_metrics_report`] renders the same report as stable,
//! CLI-style text, so the same input always produces byte-identical output.
//!
//! Input: a [`LearningMetricsRequest`] with a `schema_version`, a
//! `baseline` set, and a `candidate` set. Each observation carries an id,
//! a total unit count, a success unit count, and a cost in integer units.
//! Each set carries a version pin id, a version number, its observations,
//! and the evidence ids that must link exactly those observation ids.
//!
//! Validation is fail-closed: the schema version must be
//! [`SchemaVersion::V1`]; set and observation ids and evidence ids must be
//! non-blank and contain no control characters; set and observation ids must
//! be unique within a set, and set ids must be unique across sets; set
//! versions must be positive;
//! observation totals must be positive; success must not exceed total;
//! cost must not exceed [`MAX_COST`]; and the evidence list of a set must
//! contain exactly the observation ids of that set.
//! Rollback arguments are rendered as POSIX shell words: simple identifiers
//! stay unquoted, while any other printable id is single-quoted with embedded
//! single quotes escaped. Flag values use `=` so an id that begins with `-`
//! cannot be parsed as another option.
//!
//! All arithmetic is checked integer arithmetic. Success rates are exact
//! basis points: `success * 10000 / sample_size`. Average cost per sample
//! is `cost / sample_size`. The uncertainty margin of one sample size is
//! the deterministic normal-approximation margin in basis points:
//! `ceil(sqrt(success * (n - success) * 19600^2 / n^3))`, with
//! `19600 = 1.96 * 10000`. A comparison is only produced when both
//! sample sizes reach [`MIN_SAMPLE_SIZE`]; otherwise the verdict is
//! [`ComparisonVerdict::InsufficientData`] and the report displays no
//! improvement.
//!
//! A candidate is [`ComparisonVerdict::Improved`] only when its success
//! rate beats the baseline rate by more than the larger of the two
//! uncertainty margins; it is [`ComparisonVerdict::Worse`] or
//! [`ComparisonVerdict::NoImprovement`] otherwise.
//!
//! Task-level changes pair baseline and candidate observations by id.
//! They are only evaluated when both sample sizes reach
//! [`MIN_SAMPLE_SIZE`]; a change is accepted when the candidate is at
//! least as good and strictly better on success or cost, and its
//! direction is `Improved`, `Worse`, or `Equal`. When the candidate is
//! not clearly better, the report carries a rollback command pinned
//! to the baseline and candidate ids and versions.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

use crate::SchemaVersion;

/// Minimum sample size (total observation units) before a comparison
/// verdict is produced.
pub const MIN_SAMPLE_SIZE: u64 = 2;

/// Scale of success rates in basis points: 10000 basis points = 100%.
pub const BASIS_POINT_SCALE: u64 = 10_000;

/// Critical value of the normal approximation used for the uncertainty
/// margin: 1.96 * 100.
pub const UNCERTAINTY_Z_BASIS: u64 = 196;

/// Largest observation cost (integer cost units) that is accepted.
pub const MAX_COST: u64 = 1_000_000_000;

/// Which side of the baseline vs candidate comparison a report is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ComparisonVerdict {
    InsufficientData,
    Improved,
    Worse,
    NoImprovement,
}

impl ComparisonVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientData => "insufficient_data",
            Self::Improved => "improved",
            Self::Worse => "worse",
            Self::NoImprovement => "no_improvement",
        }
    }
}

/// Direction of one task-level baseline vs candidate change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TrendDelta {
    Improved,
    Worse,
    Equal,
}

impl TrendDelta {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Improved => "improved",
            Self::Worse => "worse",
            Self::Equal => "equal",
        }
    }
}

/// One observed metric: a task id, the total unit count, the successful
/// unit count (which must not exceed the total), and the cost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningMetricObservation {
    pub id: String,
    pub total: u32,
    pub success: u32,
    pub cost: u64,
}

/// One versioned metric set: a version pin id, a version number, its
/// observations, and the evidence ids linking exactly those
/// observation ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningMetricsSet {
    pub id: String,
    pub version: u32,
    pub observations: Vec<LearningMetricObservation>,
    pub evidence: Vec<String>,
}

/// Request for the learning metrics comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningMetricsRequest {
    pub schema_version: SchemaVersion,
    pub baseline: LearningMetricsSet,
    pub candidate: LearningMetricsSet,
}

/// Aggregated metrics of one arm (baseline or candidate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricSummary {
    /// Total observed units (sum of observation totals).
    pub total: u64,
    /// Successful units (sum of observation successes).
    pub success: u64,
    /// Total cost in integer cost units.
    pub cost: u64,
    /// Sample size: the total observed unit count.
    pub sample_size: u64,
    /// Success rate in basis points: `success * 10000 / sample_size`.
    pub success_rate_bp: u64,
    /// Average cost per sample: `cost / sample_size`.
    pub cost_per_sample: u64,
    /// Deterministic uncertainty margin in basis points.
    pub uncertainty_bp: u64,
}

impl MetricSummary {
    /// Derive the summary from one arm's totals.
    pub fn from_totals(total: u64, success: u64, cost: u64) -> Self {
        let sample_size = total;
        let success = success.min(total);
        let success_rate_bp = if sample_size == 0 {
            0
        } else {
            let scaled = u128::from(success) * u128::from(BASIS_POINT_SCALE);
            u64::try_from(scaled / u128::from(sample_size)).unwrap_or(BASIS_POINT_SCALE)
        };
        let cost_per_sample = if sample_size == 0 {
            0
        } else {
            cost / sample_size
        };
        let uncertainty_bp = if sample_size < 2 {
            0
        } else {
            error_margin_bp(sample_size, success)
        };
        Self {
            total,
            success,
            cost,
            sample_size,
            success_rate_bp,
            cost_per_sample,
            uncertainty_bp,
        }
    }
}

/// One task-level change between baseline and candidate, paired by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeRecord {
    pub id: String,
    pub accepted: bool,
    pub direction: TrendDelta,
}

/// One task id with its baseline and candidate summaries and the
/// baseline vs candidate delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrendPoint {
    pub id: String,
    pub baseline: MetricSummary,
    pub candidate: MetricSummary,
    pub delta: TrendDelta,
}

/// Report of the learning metrics comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LearningMetricsReport {
    pub schema_version: SchemaVersion,
    pub baseline_id: String,
    pub baseline_version: u32,
    pub candidate_id: String,
    pub candidate_version: u32,
    pub baseline: MetricSummary,
    pub candidate: MetricSummary,
    pub comparison: ComparisonVerdict,
    pub accepted_changes: u64,
    pub rejected_changes: u64,
    pub changes: Vec<ChangeRecord>,
    pub trend: Vec<TrendPoint>,
    pub evidence: Vec<String>,
    pub rollback: Option<String>,
}

/// Why a learning metrics request is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LearningMetricsError {
    #[error("unsupported learning metrics schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("id {0} is blank")]
    BlankId(String),
    #[error("id {0:?} contains a control character")]
    InvalidId(String),
    #[error("id {0} is duplicated")]
    DuplicateId(String),
    #[error("evidence id {0} is blank")]
    BlankEvidence(String),
    #[error("evidence id {0:?} contains a control character")]
    InvalidEvidence(String),
    #[error("evidence id {0} is duplicated")]
    DuplicateEvidence(String),
    #[error("observation {0} has no evidence link")]
    MissingEvidence(String),
    #[error("evidence {0} matches no observation in its set")]
    UnknownEvidence(String),
    #[error("observation {0} has zero total")]
    InvalidObservationTotal(String),
    #[error("observation {id} has success {success} above total {total}")]
    InconsistentTotal {
        id: String,
        success: u32,
        total: u32,
    },
    #[error("observation {id} cost {cost} is out of range")]
    InvalidCost { id: String, cost: u64 },
    #[error("set {id} version {version} is zero")]
    InvalidVersion { id: String, version: u32 },
    #[error("sample size overflow")]
    CountOverflow,
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn contains_control(value: &str) -> bool {
    value.chars().any(char::is_control)
}

fn validate_request(request: &LearningMetricsRequest) -> Result<(), LearningMetricsError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(LearningMetricsError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    validate_set(&request.baseline)?;
    validate_set(&request.candidate)?;
    // Set ids are unique across both sets.
    let mut ids = BTreeSet::new();
    for set in [&request.baseline, &request.candidate] {
        if !ids.insert(set.id.clone()) {
            return Err(LearningMetricsError::DuplicateId(set.id.clone()));
        }
    }
    Ok(())
}

fn validate_set(set: &LearningMetricsSet) -> Result<(), LearningMetricsError> {
    if blank(&set.id) {
        return Err(LearningMetricsError::BlankId(set.id.clone()));
    }
    if contains_control(&set.id) {
        return Err(LearningMetricsError::InvalidId(set.id.clone()));
    }
    if set.version == 0 {
        return Err(LearningMetricsError::InvalidVersion {
            id: set.id.clone(),
            version: set.version,
        });
    }
    let mut observation_ids = BTreeSet::new();
    for observation in &set.observations {
        if blank(&observation.id) {
            return Err(LearningMetricsError::BlankId(observation.id.clone()));
        }
        if contains_control(&observation.id) {
            return Err(LearningMetricsError::InvalidId(observation.id.clone()));
        }
        if !observation_ids.insert(observation.id.clone()) {
            return Err(LearningMetricsError::DuplicateId(observation.id.clone()));
        }
        if observation.total == 0 {
            return Err(LearningMetricsError::InvalidObservationTotal(
                observation.id.clone(),
            ));
        }
        if observation.success > observation.total {
            return Err(LearningMetricsError::InconsistentTotal {
                id: observation.id.clone(),
                success: observation.success,
                total: observation.total,
            });
        }
        if observation.cost > MAX_COST {
            return Err(LearningMetricsError::InvalidCost {
                id: observation.id.clone(),
                cost: observation.cost,
            });
        }
    }
    let mut evidence_ids = BTreeSet::new();
    for evidence in &set.evidence {
        if blank(evidence) {
            return Err(LearningMetricsError::BlankEvidence(evidence.clone()));
        }
        if contains_control(evidence) {
            return Err(LearningMetricsError::InvalidEvidence(evidence.clone()));
        }
        if !evidence_ids.insert(evidence.clone()) {
            return Err(LearningMetricsError::DuplicateEvidence(evidence.clone()));
        }
    }
    // The evidence list must link exactly the observation ids.
    for observation in &set.observations {
        if !evidence_ids.contains(&observation.id) {
            return Err(LearningMetricsError::MissingEvidence(
                observation.id.clone(),
            ));
        }
    }
    for evidence in &set.evidence {
        if !observation_ids.contains(evidence) {
            return Err(LearningMetricsError::UnknownEvidence(evidence.clone()));
        }
    }
    Ok(())
}

fn set_totals(set: &LearningMetricsSet) -> Result<(u64, u64, u64), LearningMetricsError> {
    let mut total = 0u64;
    let mut success = 0u64;
    let mut cost = 0u64;
    for observation in &set.observations {
        total = total
            .checked_add(u64::from(observation.total))
            .ok_or(LearningMetricsError::CountOverflow)?;
        success = success
            .checked_add(u64::from(observation.success))
            .ok_or(LearningMetricsError::CountOverflow)?;
        cost = cost
            .checked_add(observation.cost)
            .ok_or(LearningMetricsError::CountOverflow)?;
    }
    Ok((total, success, cost))
}

/// Exact 256-bit unsigned integer (little-endian 64-bit limbs) used to compute
/// `error_margin_bp` without `u128` overflow for large sample sizes up to `u64::MAX`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct U256([u64; 4]);

impl U256 {
    fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn mul_u64(self, rhs: u64) -> Self {
        let rhs = u128::from(rhs);
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for (dst, &limb) in out.iter_mut().zip(self.0.iter()) {
            let prod = u128::from(limb) * rhs + carry;
            *dst = prod as u64;
            carry = prod >> 64;
        }
        debug_assert_eq!(carry, 0, "U256 overflow in error_margin_bp");
        Self(out)
    }

    fn cmp_exact(self, other: Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            let ord = self.0[i].cmp(&other.0[i]);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    }
}

fn error_margin_bp(sample_size: u64, success: u64) -> u64 {
    debug_assert!(sample_size >= 2);
    let s = success.min(sample_size);
    if s == 0 || s == sample_size {
        return 0;
    }
    // margin_bp = ceil(sqrt(s * (n - s) * 19600^2 / n^3))
    // Equivalently, smallest y in 0..=9800 with y^2 * n^3 >= s * (n - s) * 19600^2.
    // Max bit-width: y^2 * n^3 < 2^27 * 2^192 = 2^219 < 2^256 (exact, never overflows).
    let z_bp = UNCERTAINTY_Z_BASIS * 100; // 19_600
    let z_sq = z_bp * z_bp; // 384_160_000 (fits in u64)
    let rhs = U256::from_u64(s).mul_u64(sample_size - s).mul_u64(z_sq);
    let n_cubed = U256::from_u64(sample_size)
        .mul_u64(sample_size)
        .mul_u64(sample_size);
    let mut lo: u64 = 0;
    let mut hi: u64 = 9_800;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let lhs = n_cubed.mul_u64(mid * mid);
        if lhs.cmp_exact(rhs) != std::cmp::Ordering::Less {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

/// Direction of one task-level baseline vs candidate delta using exact rate cross-multiplication.
fn task_delta(base: (u64, u64, u64), candidate: (u64, u64, u64)) -> TrendDelta {
    let base_total = u128::from(base.0);
    let cand_total = u128::from(candidate.0);
    let base_succ = u128::from(base.1.min(base.0));
    let cand_succ = u128::from(candidate.1.min(candidate.0));
    match (base_total, cand_total) {
        (0, 0) => TrendDelta::Equal,
        (0, _) => {
            if cand_succ > 0 {
                TrendDelta::Improved
            } else {
                TrendDelta::Equal
            }
        }
        (_, 0) => {
            if base_succ > 0 {
                TrendDelta::Worse
            } else {
                TrendDelta::Equal
            }
        }
        _ => {
            let rate_ord = (cand_succ * base_total).cmp(&(base_succ * cand_total));
            match rate_ord {
                std::cmp::Ordering::Greater => TrendDelta::Improved,
                std::cmp::Ordering::Less => TrendDelta::Worse,
                std::cmp::Ordering::Equal => {
                    let cost_ord = (u128::from(candidate.2) * base_total)
                        .cmp(&(u128::from(base.2) * cand_total));
                    match cost_ord {
                        std::cmp::Ordering::Less => TrendDelta::Improved,
                        std::cmp::Ordering::Greater => TrendDelta::Worse,
                        std::cmp::Ordering::Equal => TrendDelta::Equal,
                    }
                }
            }
        }
    }
}

fn compare_verdicts(base: &MetricSummary, candidate: &MetricSummary) -> ComparisonVerdict {
    // A difference only counts when it exceeds the larger of the two
    // uncertainty margins.
    let threshold = base.uncertainty_bp.max(candidate.uncertainty_bp);
    if candidate.success_rate_bp > base.success_rate_bp.saturating_add(threshold) {
        return ComparisonVerdict::Improved;
    }
    if base.success_rate_bp > candidate.success_rate_bp.saturating_add(threshold) {
        return ComparisonVerdict::Worse;
    }
    ComparisonVerdict::NoImprovement
}

fn shell_word(value: &str) -> String {
    if !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/' | b':')
        })
    {
        return value.to_owned();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for character in value.chars() {
        if character == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    quoted
}

fn rollback_command(baseline: &LearningMetricsSet, candidate: &LearningMetricsSet) -> String {
    format!(
        "rollback --from candidate --to baseline --baseline-id={} --baseline-version={} --candidate-id={} --candidate-version={}",
        shell_word(&baseline.id),
        baseline.version,
        shell_word(&candidate.id),
        candidate.version
    )
}

/// Compare the baseline and candidate metric sets.
///
/// The comparison is computed only from the request: no stored verdict,
/// metric, or rollback decision is an input.
pub fn compare_learning_metrics(
    request: &LearningMetricsRequest,
) -> Result<LearningMetricsReport, LearningMetricsError> {
    validate_request(request)?;
    let (base_total, base_success, base_cost) = set_totals(&request.baseline)?;
    let (cand_total, cand_success, cand_cost) = set_totals(&request.candidate)?;
    let baseline = MetricSummary::from_totals(base_total, base_success, base_cost);
    let candidate = MetricSummary::from_totals(cand_total, cand_success, cand_cost);

    let baseline_observations: BTreeMap<&str, &LearningMetricObservation> = request
        .baseline
        .observations
        .iter()
        .map(|observation| (observation.id.as_str(), observation))
        .collect();
    let candidate_observations: BTreeMap<&str, &LearningMetricObservation> = request
        .candidate
        .observations
        .iter()
        .map(|observation| (observation.id.as_str(), observation))
        .collect();
    // Task ids are the union of both sides, in deterministic order.
    let mut task_ids: BTreeSet<&str> = baseline_observations.keys().copied().collect();
    task_ids.extend(candidate_observations.keys().copied());

    // Task-level changes and the cost/success trend are only evaluated
    // when both sample sizes reach MIN_SAMPLE_SIZE: with insufficient
    // data the report displays no improvement.
    let sufficient =
        baseline.sample_size >= MIN_SAMPLE_SIZE && candidate.sample_size >= MIN_SAMPLE_SIZE;
    let mut changes: Vec<ChangeRecord> = Vec::new();
    let mut trend: Vec<TrendPoint> = Vec::new();
    if sufficient {
        for id in task_ids {
            let base = match baseline_observations.get(id) {
                Some(observation) => (
                    u64::from(observation.total),
                    u64::from(observation.success),
                    observation.cost,
                ),
                None => (0, 0, 0),
            };
            let cand = match candidate_observations.get(id) {
                Some(observation) => (
                    u64::from(observation.total),
                    u64::from(observation.success),
                    observation.cost,
                ),
                None => (0, 0, 0),
            };
            let base_summary = MetricSummary::from_totals(base.0, base.1, base.2);
            let cand_summary = MetricSummary::from_totals(cand.0, cand.1, cand.2);
            let delta = task_delta(base, cand);
            let accepted = delta == TrendDelta::Improved;
            changes.push(ChangeRecord {
                id: id.to_string(),
                accepted,
                direction: delta,
            });
            trend.push(TrendPoint {
                id: id.to_string(),
                baseline: base_summary,
                candidate: cand_summary,
                delta,
            });
        }
    }

    let accepted_changes = changes.iter().filter(|change| change.accepted).count() as u64;
    let rejected_changes = changes.len() as u64 - accepted_changes;
    let comparison = if sufficient {
        compare_verdicts(&baseline, &candidate)
    } else {
        ComparisonVerdict::InsufficientData
    };

    let mut evidence: BTreeSet<String> = BTreeSet::new();
    for set in [&request.baseline, &request.candidate] {
        for id in &set.evidence {
            evidence.insert(id.clone());
        }
    }

    let rollback = if comparison == ComparisonVerdict::Improved {
        None
    } else {
        Some(rollback_command(&request.baseline, &request.candidate))
    };

    Ok(LearningMetricsReport {
        schema_version: request.schema_version,
        baseline_id: request.baseline.id.clone(),
        baseline_version: request.baseline.version,
        candidate_id: request.candidate.id.clone(),
        candidate_version: request.candidate.version,
        baseline,
        candidate,
        comparison,
        accepted_changes,
        rejected_changes,
        changes,
        trend,
        evidence: evidence.into_iter().collect(),
        rollback,
    })
}

fn push_line(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}

fn push_kv_line(out: &mut String, key: &str, value: impl std::fmt::Display) {
    push_line(out, &format!("{key}: {value}"));
}

fn push_summary_lines(out: &mut String, tag: &str, summary: &MetricSummary) {
    push_kv_line(out, &format!("{tag} sample_size"), summary.sample_size);
    push_kv_line(
        out,
        &format!("{tag} success_rate_bp"),
        summary.success_rate_bp,
    );
    push_kv_line(
        out,
        &format!("{tag} cost_per_sample"),
        summary.cost_per_sample,
    );
    push_kv_line(
        out,
        &format!("{tag} uncertainty_bp"),
        summary.uncertainty_bp,
    );
}

/// Render the report as deterministic CLI-style text.
///
/// The same report always renders to the same bytes.
pub fn render_learning_metrics_report(report: &LearningMetricsReport) -> String {
    let mut out = String::new();
    push_line(&mut out, "learning_metrics");
    push_kv_line(&mut out, "schema_version", report.schema_version.get());
    push_kv_line(
        &mut out,
        "baseline",
        format!("{} version {}", report.baseline_id, report.baseline_version),
    );
    push_kv_line(
        &mut out,
        "candidate",
        format!(
            "{} version {}",
            report.candidate_id, report.candidate_version
        ),
    );
    push_summary_lines(&mut out, "baseline", &report.baseline);
    push_summary_lines(&mut out, "candidate", &report.candidate);
    match report.comparison {
        ComparisonVerdict::InsufficientData => {
            push_line(&mut out, "comparison: insufficient_data (no improvement)");
        }
        ComparisonVerdict::Improved => {
            push_line(&mut out, "comparison: improved");
        }
        ComparisonVerdict::Worse => {
            push_line(&mut out, "comparison: worse");
        }
        ComparisonVerdict::NoImprovement => {
            push_line(&mut out, "comparison: no improvement");
        }
    }
    push_kv_line(&mut out, "accepted_changes", report.accepted_changes);
    push_kv_line(&mut out, "rejected_changes", report.rejected_changes);
    for change in &report.changes {
        let disposition = if change.accepted {
            "accepted"
        } else {
            "rejected"
        };
        push_line(&mut out, &format!("change {}: {}", change.id, disposition));
    }
    for point in &report.trend {
        let base = &point.baseline;
        let cand = &point.candidate;
        let mut line = format!(
            "trend {}: baseline success_rate_bp={} cost_per_sample={}; candidate success_rate_bp={} cost_per_sample={}",
            point.id,
            base.success_rate_bp,
            base.cost_per_sample,
            cand.success_rate_bp,
            cand.cost_per_sample
        );
        if report.comparison != ComparisonVerdict::InsufficientData {
            line.push_str(&format!("; delta: {}", point.delta.as_str()));
        }
        push_line(&mut out, &line);
    }
    if report.evidence.is_empty() {
        push_line(&mut out, "evidence: (none)");
    } else {
        push_line(
            &mut out,
            &format!("evidence: {}", report.evidence.join(",")),
        );
    }
    match &report.rollback {
        Some(command) => push_line(&mut out, &format!("rollback: {command}")),
        None => push_line(&mut out, "rollback: none"),
    }
    out
}

#[cfg(test)]
mod shell_quote_tests {
    use super::shell_word;

    /// Reference decoder for the exact POSIX word grammar emitted by
    /// [`shell_word`]: either one run of unquoted safe bytes, or a sequence of
    /// single-quoted segments with the canonical `'\''` quote escape. Returns
    /// `None` if the word contains an unquoted shell metacharacter or an
    /// unterminated quote.
    fn decode_shell_word(word: &str) -> Option<String> {
        let chars: Vec<char> = word.chars().collect();
        let mut out = String::new();
        let mut quoted = false;
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if quoted {
                if c == '\'' {
                    quoted = false;
                } else {
                    out.push(c);
                }
                i += 1;
            } else if c == '\'' {
                quoted = true;
                i += 1;
            } else if c == '\\' && chars.get(i + 1) == Some(&'\'') {
                out.push('\'');
                i += 2;
            } else if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':') {
                out.push(c);
                i += 1;
            } else {
                // An unquoted metacharacter would be interpreted by the shell.
                return None;
            }
        }
        (!quoted).then_some(out)
    }

    #[test]
    fn every_ascii_byte_round_trips_through_a_single_shell_word() {
        for byte in 0u8..=127 {
            let value = (byte as char).to_string();
            let encoded = shell_word(&value);
            assert_eq!(
                decode_shell_word(&encoded).as_deref(),
                Some(value.as_str()),
                "byte {byte:#04x} ({value:?}) encoded as {encoded:?}"
            );
        }
    }

    #[test]
    fn every_listed_metacharacter_is_neutralized_in_context() {
        let metacharacters = [
            ';', '`', '$', '(', ')', '{', '}', '[', ']', '|', '&', '<', '>', '*', '?', '!', '#',
            '~', '"', '\'', '\\', ' ', '\n', '\r', '\t',
        ];
        for c in metacharacters {
            for value in [
                c.to_string(),
                format!("a{c}b"),
                format!("{c}{c}{c}"),
                format!("prefix {c} middle {c} suffix"),
            ] {
                let encoded = shell_word(&value);
                let decoded = decode_shell_word(&encoded)
                    .unwrap_or_else(|| panic!("unsafe word {encoded:?} for {value:?}"));
                assert_eq!(decoded, value, "encoding {encoded:?}");
                // Any character that is not in the unquoted-safe alphabet must
                // not appear outside a quoted region. The decoder above already
                // rejects such a word; assert the encoder actually quoted it.
                if value.bytes().any(|b| {
                    !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
                }) {
                    assert!(
                        encoded.contains('\''),
                        "dangerous value {value:?} was left unquoted: {encoded:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn randomized_strings_round_trip_and_never_have_unquoted_metacharacters() {
        // Deterministic LCG over an alphabet dense in shell metacharacters,
        // quotes, whitespace and non-ASCII text.
        let alphabet: Vec<char> = [
            'a', 'Z', '0', '_', '-', '.', '/', ':', ';', '`', '$', '(', ')', '{', '}', '[', ']',
            '|', '&', '<', '>', '*', '?', '!', '#', '~', '"', '\'', '\\', ' ', '\t', '\n', 'é',
            '＼',
        ]
        .into_iter()
        .collect();
        let mut state: u64 = 0x1234_5678_9abc_def0;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 24) as usize;
            let value: String = (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            let encoded = shell_word(&value);
            let decoded = decode_shell_word(&encoded)
                .unwrap_or_else(|| panic!("unsafe word {encoded:?} for {value:?}"));
            assert_eq!(decoded, value);
        }
    }
}
