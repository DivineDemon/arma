//! Outcome telemetry linked to task, model, effort, strategy, and skill versions.
//!
//! [`evaluate_outcome_telemetry`] derives every account from the recorded
//! roots, attempts, verification records, reviewer findings, and usage rows.
//! A stored total is not an input. Each row belongs to one root and one
//! attempt, carries component, role, policy, cache, tool expansion,
//! cancellation, and background attribution, and is charged once.
//!
//! Inclusive input already includes cache reads and writes. Disjoint input
//! adds uncached, cache read, and cache write once. Inclusive output already
//! includes reasoning; disjoint output adds visible and reasoning once. Cache
//! and reasoning breakouts stay separate from the total and never double
//! count.
//!
//! Actual values, estimates, and unknown fields remain separate counters.
//! Unknown is not zero. A root counts as verified only when it is not
//! abandoned and an attempt passed verification at the root's final revision.
//! Failed attempts and failed or abandoned roots still enter the cohort total
//! and the per-verified-task ratio. A zero verified-root count makes the ratio
//! undefined.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AttemptId, CacheStatus, FindingKind, ModelRoute, ReasoningEffort, Role, RootTaskId,
    SchemaVersion, Sha256Digest, StrategyKind, UtcTimestamp, VerificationId, VerificationVerdict,
};

/// One measured value. Actual, estimated, and unknown remain distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutcomeMeasure {
    Actual { value: u64 },
    Estimated { value: u64 },
    Unknown {},
}

/// Input token layout. Inclusive totals already include cache breakouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutcomeInputUsage {
    Inclusive {
        total: OutcomeMeasure,
        cache_read: OutcomeMeasure,
        cache_write: OutcomeMeasure,
    },
    Disjoint {
        uncached: OutcomeMeasure,
        cache_read: OutcomeMeasure,
        cache_write: OutcomeMeasure,
    },
}

/// Output token layout. Inclusive totals already include reasoning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutcomeOutputUsage {
    Inclusive {
        total: OutcomeMeasure,
        reasoning: OutcomeMeasure,
    },
    Disjoint {
        visible: OutcomeMeasure,
        reasoning: OutcomeMeasure,
    },
}

/// Prompt or work component charged by a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryComponent {
    Instructions,
    ToolDefinitions,
    ToolResults,
    History,
    Evidence,
    Schemas,
    Planning,
    Execution,
    Verification,
    Review,
    Compaction,
    Handoff,
    Other,
}

/// Versioned task profile reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileVersionPin {
    pub version: NonZeroU32,
    pub digest: Sha256Digest,
}

/// Model, route, effort, and model version used by an attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEffortPin {
    pub route: ModelRoute,
    pub model_version: String,
    pub effort: ReasoningEffort,
}

/// Versioned strategy reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyVersionPin {
    pub kind: StrategyKind,
    pub version: NonZeroU32,
    pub digest: Sha256Digest,
}

/// Versioned skill reference loaded by an attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillVersionPin {
    pub name: String,
    pub version: String,
    pub digest: Sha256Digest,
}

/// Verification recorded for one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptVerification {
    pub verification_id: VerificationId,
    pub verdict: VerificationVerdict,
    pub revision: String,
    pub criteria_passed: u32,
    pub criteria_failed: u32,
}

/// Severity of a reviewer finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Minor,
    Major,
    Critical,
}

/// One reviewer finding attached to an attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerFinding {
    pub kind: FindingKind,
    pub severity: FindingSeverity,
    pub resolved: bool,
}

/// Rework counts recorded for one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReworkTelemetry {
    pub retries: u32,
    pub repairs: u32,
    pub reruns: u32,
}

/// One logical request or component charge attributed inside an attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeRow {
    pub id: String,
    pub component: TelemetryComponent,
    pub role: Role,
    pub policy_version: NonZeroU32,
    pub cache: CacheStatus,
    pub tool_expansion: bool,
    pub cancelled: bool,
    pub background: bool,
    pub rework: bool,
    pub input: OutcomeInputUsage,
    pub output: OutcomeOutputUsage,
    pub cost_pico_usd: OutcomeMeasure,
    pub latency_ms: OutcomeMeasure,
}

/// Attempt record with version pins, outcome evidence, and charged rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptTelemetry {
    pub attempt_id: AttemptId,
    pub model: ModelEffortPin,
    pub strategy: StrategyVersionPin,
    pub skills: Vec<SkillVersionPin>,
    pub rework: ReworkTelemetry,
    pub verification: Option<AttemptVerification>,
    pub reviewer_findings: Vec<ReviewerFinding>,
    pub rows: Vec<OutcomeRow>,
}

/// Root record. Failed and abandoned roots stay in the cohort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootTelemetry {
    pub root_task_id: RootTaskId,
    pub profile: ProfileVersionPin,
    pub final_revision: String,
    pub cancelled: bool,
    pub attempts: Vec<AttemptTelemetry>,
}

/// Outcome telemetry request for one cohort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeTelemetryRequest {
    pub schema_version: SchemaVersion,
    pub cohort: String,
    pub as_of: UtcTimestamp,
    pub roots: Vec<RootTelemetry>,
}

/// Actual, estimated, and unknown counters kept separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmountSummary {
    pub actual: u64,
    pub estimated: u64,
    pub unknown_fields: u32,
}

impl AmountSummary {
    pub fn is_complete(&self) -> bool {
        self.unknown_fields == 0
    }

    fn add_measure(&mut self, measure: OutcomeMeasure) -> Result<(), OutcomeTelemetryError> {
        match measure {
            OutcomeMeasure::Actual { value } => self.actual = add_u64(self.actual, value)?,
            OutcomeMeasure::Estimated { value } => {
                self.estimated = add_u64(self.estimated, value)?;
            }
            OutcomeMeasure::Unknown {} => {
                self.unknown_fields = add_u32(self.unknown_fields, 1)?;
            }
        }
        Ok(())
    }

    fn merge(&mut self, other: &Self) -> Result<(), OutcomeTelemetryError> {
        self.actual = add_u64(self.actual, other.actual)?;
        self.estimated = add_u64(self.estimated, other.estimated)?;
        self.unknown_fields = add_u32(self.unknown_fields, other.unknown_fields)?;
        Ok(())
    }
}

/// Reconciled usage for a row, attempt, root, or cohort.
///
/// `total_tokens` is input plus output only. Cache and reasoning breakouts are
/// subsets or disjoint parts already reflected in those totals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageSummary {
    pub input_tokens: AmountSummary,
    pub output_tokens: AmountSummary,
    pub cache_read_tokens: AmountSummary,
    pub cache_write_tokens: AmountSummary,
    pub reasoning_tokens: AmountSummary,
    pub total_tokens: AmountSummary,
}

impl UsageSummary {
    pub fn is_complete(&self) -> bool {
        self.input_tokens.is_complete()
            && self.output_tokens.is_complete()
            && self.cache_read_tokens.is_complete()
            && self.cache_write_tokens.is_complete()
            && self.reasoning_tokens.is_complete()
            && self.total_tokens.is_complete()
    }

    fn merge(&mut self, other: &Self) -> Result<(), OutcomeTelemetryError> {
        self.input_tokens.merge(&other.input_tokens)?;
        self.output_tokens.merge(&other.output_tokens)?;
        self.cache_read_tokens.merge(&other.cache_read_tokens)?;
        self.cache_write_tokens.merge(&other.cache_write_tokens)?;
        self.reasoning_tokens.merge(&other.reasoning_tokens)?;
        let mut total = self.input_tokens;
        total.merge(&self.output_tokens)?;
        self.total_tokens = total;
        Ok(())
    }
}

/// Count of one reviewer finding kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingKindCount {
    pub kind: FindingKind,
    pub count: u32,
}

/// Reviewer findings summarized without losing severity or resolution.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingSummary {
    pub total: u32,
    pub critical: u32,
    pub unresolved: u32,
    pub by_kind: Vec<FindingKindCount>,
}

/// Rework counts and charges. Flagged row usage is a subset of the same
/// scope's total, not an additional charge.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReworkSummary {
    pub retries: u32,
    pub repairs: u32,
    pub reruns: u32,
    pub flagged_rows: u32,
    pub usage: UsageSummary,
    pub cost_pico_usd: AmountSummary,
}

impl ReworkSummary {
    fn merge(&mut self, other: &Self) -> Result<(), OutcomeTelemetryError> {
        self.retries = add_u32(self.retries, other.retries)?;
        self.repairs = add_u32(self.repairs, other.repairs)?;
        self.reruns = add_u32(self.reruns, other.reruns)?;
        self.flagged_rows = add_u32(self.flagged_rows, other.flagged_rows)?;
        self.usage.merge(&other.usage)?;
        self.cost_pico_usd.merge(&other.cost_pico_usd)?;
        Ok(())
    }
}

/// Derived classification of one root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootOutcome {
    Verified,
    Failed,
    Abandoned,
}

/// Derived account for one row with root and attempt attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RowAccount {
    pub id: String,
    pub root_task_id: RootTaskId,
    pub attempt_id: AttemptId,
    pub component: TelemetryComponent,
    pub role: Role,
    pub policy_version: NonZeroU32,
    pub cache: CacheStatus,
    pub tool_expansion: bool,
    pub cancelled: bool,
    pub background: bool,
    pub rework: bool,
    pub usage: UsageSummary,
    pub cost_pico_usd: AmountSummary,
    pub latency_ms: AmountSummary,
}

/// Derived account for one attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptOutcomeAccount {
    pub attempt_id: AttemptId,
    pub model: ModelEffortPin,
    pub strategy: StrategyVersionPin,
    pub skills: Vec<SkillVersionPin>,
    /// True only at the root's final revision on a non-abandoned root.
    pub verified: bool,
    pub verification: Option<AttemptVerification>,
    pub usage: UsageSummary,
    pub cost_pico_usd: AmountSummary,
    pub latency_ms: AmountSummary,
    pub rework: ReworkSummary,
    pub reviewer_findings: FindingSummary,
}

/// Derived account for one root, including failed and abandoned roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootOutcomeAccount {
    pub root_task_id: RootTaskId,
    pub profile: ProfileVersionPin,
    pub final_revision: String,
    pub outcome: RootOutcome,
    pub attempts: Vec<AttemptOutcomeAccount>,
    pub usage: UsageSummary,
    pub cost_pico_usd: AmountSummary,
    pub latency_ms: AmountSummary,
    pub rework: ReworkSummary,
    pub reviewer_findings: FindingSummary,
}

/// Cohort totals across every root, including failures and abandoned work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortTotals {
    pub roots: u32,
    pub verified_roots: u32,
    pub failed_roots: u32,
    pub abandoned_roots: u32,
    pub attempts: u32,
    pub verified_attempts: u32,
    pub failed_attempts: u32,
    pub rows: u32,
    pub usage: UsageSummary,
    pub cost_pico_usd: AmountSummary,
    pub latency_ms: AmountSummary,
    pub rework: ReworkSummary,
    pub reviewer_findings: FindingSummary,
}

/// Per-verified-task ratios. The numerator covers every root; the denominator
/// is the distinct verified roots. Values use floor division and are `None`
/// when there are no verified roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerVerifiedTaskMetrics {
    pub verified_roots: u32,
    pub complete_usage: bool,
    pub complete_cost: bool,
    pub complete_latency: bool,
    pub actual_tokens_per_verified_root: Option<u64>,
    pub estimated_tokens_per_verified_root: Option<u64>,
    pub actual_cost_pico_usd_per_verified_root: Option<u64>,
    pub estimated_cost_pico_usd_per_verified_root: Option<u64>,
    pub actual_latency_ms_per_verified_root: Option<u64>,
    pub estimated_latency_ms_per_verified_root: Option<u64>,
}

/// Totals for one bucket of an attribution dimension.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributionTotals {
    pub rows: u32,
    pub distinct_roots: u32,
    pub distinct_attempts: u32,
    pub usage: UsageSummary,
    pub cost_pico_usd: AmountSummary,
    pub latency_ms: AmountSummary,
}

/// Attribution by prompt or work component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentAttribution {
    pub component: TelemetryComponent,
    pub totals: AttributionTotals,
}

/// Attribution by acting role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleAttribution {
    pub role: Role,
    pub totals: AttributionTotals,
}

/// Attribution by policy version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAttribution {
    pub policy_version: NonZeroU32,
    pub totals: AttributionTotals,
}

/// Attribution by measured cache state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheAttribution {
    pub cache: CacheStatus,
    pub totals: AttributionTotals,
}

/// Attribution by whether tool expansion was charged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolExpansionAttribution {
    pub tool_expansion: bool,
    pub totals: AttributionTotals,
}

/// Attribution by cancellation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancellationAttribution {
    pub cancelled: bool,
    pub totals: AttributionTotals,
}

/// Attribution by background work state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackgroundAttribution {
    pub background: bool,
    pub totals: AttributionTotals,
}

/// Independent breakdowns. Each dimension partitions the same rows once, so
/// each dimension reconciles to the cohort total. Do not add dimensions
/// together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttributionAccounts {
    pub by_component: Vec<ComponentAttribution>,
    pub by_role: Vec<RoleAttribution>,
    pub by_policy: Vec<PolicyAttribution>,
    pub by_cache: Vec<CacheAttribution>,
    pub by_tool_expansion: Vec<ToolExpansionAttribution>,
    pub by_cancellation: Vec<CancellationAttribution>,
    pub by_background: Vec<BackgroundAttribution>,
}

/// Derived telemetry report. No stored total is trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeTelemetryReport {
    pub schema_version: SchemaVersion,
    pub cohort: String,
    pub as_of: UtcTimestamp,
    pub totals: CohortTotals,
    pub per_verified: PerVerifiedTaskMetrics,
    pub roots: Vec<RootOutcomeAccount>,
    pub rows: Vec<RowAccount>,
    pub attribution: AttributionAccounts,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum OutcomeTelemetryError {
    #[error("unsupported outcome telemetry schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("outcome telemetry field {field} is blank")]
    BlankField { field: &'static str },
    #[error("digest for {field} is zero")]
    ZeroDigest { field: &'static str },
    #[error("outcome telemetry has no roots")]
    NoRoots,
    #[error("duplicate root task {0}")]
    DuplicateRoot(RootTaskId),
    #[error("duplicate attempt {0}")]
    DuplicateAttempt(AttemptId),
    #[error("duplicate telemetry row {0}")]
    DuplicateRow(String),
    #[error("duplicate verification {0}")]
    DuplicateVerification(VerificationId),
    #[error("attempt {attempt_id} repeats skill {name}")]
    DuplicateSkill { attempt_id: AttemptId, name: String },
    #[error("telemetry row {row} has a subset larger than its inclusive parent")]
    SubsetExceedsParent { row: String },
    #[error("verification {verification_id} claims a pass with failed criteria")]
    PassedWithFailures { verification_id: VerificationId },
    #[error("verification {verification_id} claims a pass with no passed criterion")]
    PassedWithoutCriteria { verification_id: VerificationId },
    #[error("outcome telemetry total overflowed")]
    Overflow,
}

/// Derive all accounts and efficiency ratios from recorded telemetry.
pub fn evaluate_outcome_telemetry(
    request: &OutcomeTelemetryRequest,
) -> Result<OutcomeTelemetryReport, OutcomeTelemetryError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(OutcomeTelemetryError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    require_text(&request.cohort, "cohort")?;
    if request.roots.is_empty() {
        return Err(OutcomeTelemetryError::NoRoots);
    }

    let mut root_ids = BTreeSet::new();
    let mut attempt_ids = BTreeSet::new();
    let mut row_ids = BTreeSet::new();
    let mut verification_ids = BTreeSet::new();

    let mut roots = Vec::new();
    let mut all_rows = Vec::new();
    let mut cohort_usage = UsageSummary::default();
    let mut cohort_cost = AmountSummary::default();
    let mut cohort_latency = AmountSummary::default();
    let mut cohort_rework = ReworkSummary::default();
    let mut cohort_findings = FindingAccumulator::default();

    let mut verified_roots = 0_u32;
    let mut failed_roots = 0_u32;
    let mut abandoned_roots = 0_u32;
    let mut attempts_count = 0_u32;
    let mut verified_attempts = 0_u32;
    let mut failed_attempts = 0_u32;

    for root in &request.roots {
        if !root_ids.insert(root.root_task_id) {
            return Err(OutcomeTelemetryError::DuplicateRoot(root.root_task_id));
        }
        require_text(&root.final_revision, "final_revision")?;
        require_digest(root.profile.digest, "profile.digest")?;

        let mut root_usage = UsageSummary::default();
        let mut root_cost = AmountSummary::default();
        let mut root_latency = AmountSummary::default();
        let mut root_rework = ReworkSummary::default();
        let mut root_findings = FindingAccumulator::default();
        let mut attempt_accounts = Vec::new();
        let mut root_verified = false;

        for attempt in &root.attempts {
            if !attempt_ids.insert(attempt.attempt_id) {
                return Err(OutcomeTelemetryError::DuplicateAttempt(attempt.attempt_id));
            }
            attempts_count = add_u32(attempts_count, 1)?;
            validate_attempt_pins(attempt)?;

            let mut skill_names = BTreeSet::new();
            for skill in &attempt.skills {
                require_text(&skill.name, "skill.name")?;
                require_text(&skill.version, "skill.version")?;
                require_digest(skill.digest, "skill.digest")?;
                if !skill_names.insert(skill.name.clone()) {
                    return Err(OutcomeTelemetryError::DuplicateSkill {
                        attempt_id: attempt.attempt_id,
                        name: skill.name.clone(),
                    });
                }
            }

            if let Some(verification) = &attempt.verification {
                if !verification_ids.insert(verification.verification_id) {
                    return Err(OutcomeTelemetryError::DuplicateVerification(
                        verification.verification_id,
                    ));
                }
                require_text(&verification.revision, "verification.revision")?;
                if verification.verdict == VerificationVerdict::Passed {
                    if verification.criteria_failed > 0 {
                        return Err(OutcomeTelemetryError::PassedWithFailures {
                            verification_id: verification.verification_id,
                        });
                    }
                    if verification.criteria_passed == 0 {
                        return Err(OutcomeTelemetryError::PassedWithoutCriteria {
                            verification_id: verification.verification_id,
                        });
                    }
                }
            }

            let attempt_verified = !root.cancelled
                && attempt.verification.as_ref().is_some_and(|verification| {
                    verification.verdict == VerificationVerdict::Passed
                        && verification.criteria_failed == 0
                        && verification.criteria_passed > 0
                        && verification.revision == root.final_revision
                });

            let mut attempt_usage = UsageSummary::default();
            let mut attempt_cost = AmountSummary::default();
            let mut attempt_latency = AmountSummary::default();
            let mut attempt_rework = ReworkSummary {
                retries: attempt.rework.retries,
                repairs: attempt.rework.repairs,
                reruns: attempt.rework.reruns,
                ..ReworkSummary::default()
            };
            let mut attempt_findings = FindingAccumulator::default();
            for finding in &attempt.reviewer_findings {
                attempt_findings.absorb(finding)?;
            }

            for row in &attempt.rows {
                require_text(&row.id, "row.id")?;
                if !row_ids.insert(row.id.clone()) {
                    return Err(OutcomeTelemetryError::DuplicateRow(row.id.clone()));
                }
                validate_input_usage(&row.id, &row.input)?;
                validate_output_usage(&row.id, &row.output)?;
                let usage = summarize_usage(&row.input, &row.output)?;
                let mut cost = AmountSummary::default();
                cost.add_measure(row.cost_pico_usd)?;
                let mut latency = AmountSummary::default();
                latency.add_measure(row.latency_ms)?;

                let account = RowAccount {
                    id: row.id.clone(),
                    root_task_id: root.root_task_id,
                    attempt_id: attempt.attempt_id,
                    component: row.component,
                    role: row.role,
                    policy_version: row.policy_version,
                    cache: row.cache,
                    tool_expansion: row.tool_expansion,
                    cancelled: row.cancelled,
                    background: row.background,
                    rework: row.rework,
                    usage,
                    cost_pico_usd: cost,
                    latency_ms: latency,
                };

                attempt_usage.merge(&usage)?;
                attempt_cost.merge(&cost)?;
                attempt_latency.merge(&latency)?;
                if row.rework {
                    attempt_rework.flagged_rows = add_u32(attempt_rework.flagged_rows, 1)?;
                    attempt_rework.usage.merge(&usage)?;
                    attempt_rework.cost_pico_usd.merge(&cost)?;
                }
                all_rows.push(account);
            }

            let findings = attempt_findings.finish();
            let attempt_rework_account = attempt_rework.clone();
            attempt_accounts.push(AttemptOutcomeAccount {
                attempt_id: attempt.attempt_id,
                model: attempt.model.clone(),
                strategy: attempt.strategy.clone(),
                skills: attempt.skills.clone(),
                verified: attempt_verified,
                verification: attempt.verification.clone(),
                usage: attempt_usage,
                cost_pico_usd: attempt_cost,
                latency_ms: attempt_latency,
                rework: attempt_rework,
                reviewer_findings: findings.clone(),
            });

            root_usage.merge(&attempt_usage)?;
            root_cost.merge(&attempt_cost)?;
            root_latency.merge(&attempt_latency)?;
            root_rework.merge(&attempt_rework_account)?;
            root_findings.absorb_summary(&findings)?;

            if attempt_verified {
                root_verified = true;
                verified_attempts = add_u32(verified_attempts, 1)?;
            } else {
                failed_attempts = add_u32(failed_attempts, 1)?;
            }
        }

        let outcome = if root.cancelled {
            abandoned_roots = add_u32(abandoned_roots, 1)?;
            RootOutcome::Abandoned
        } else if root_verified {
            verified_roots = add_u32(verified_roots, 1)?;
            RootOutcome::Verified
        } else {
            failed_roots = add_u32(failed_roots, 1)?;
            RootOutcome::Failed
        };

        let root_finding_summary = root_findings.finish();
        let root_rework_account = root_rework.clone();
        roots.push(RootOutcomeAccount {
            root_task_id: root.root_task_id,
            profile: root.profile.clone(),
            final_revision: root.final_revision.clone(),
            outcome,
            attempts: attempt_accounts,
            usage: root_usage,
            cost_pico_usd: root_cost,
            latency_ms: root_latency,
            rework: root_rework,
            reviewer_findings: root_finding_summary.clone(),
        });

        cohort_usage.merge(&root_usage)?;
        cohort_cost.merge(&root_cost)?;
        cohort_latency.merge(&root_latency)?;
        cohort_rework.merge(&root_rework_account)?;
        cohort_findings.absorb_summary(&root_finding_summary)?;
    }

    let roots_count = u32::try_from(roots.len()).map_err(|_| OutcomeTelemetryError::Overflow)?;
    let rows_count = u32::try_from(all_rows.len()).map_err(|_| OutcomeTelemetryError::Overflow)?;

    let totals = CohortTotals {
        roots: roots_count,
        verified_roots,
        failed_roots,
        abandoned_roots,
        attempts: attempts_count,
        verified_attempts,
        failed_attempts,
        rows: rows_count,
        usage: cohort_usage,
        cost_pico_usd: cohort_cost,
        latency_ms: cohort_latency,
        rework: cohort_rework,
        reviewer_findings: cohort_findings.finish(),
    };
    let per_verified = per_verified_task(&totals);

    let mut by_component: DimensionAccumulator<TelemetryComponent> = DimensionAccumulator::new();
    let mut by_role: DimensionAccumulator<Role> = DimensionAccumulator::new();
    let mut by_policy: DimensionAccumulator<NonZeroU32> = DimensionAccumulator::new();
    let mut by_cache: DimensionAccumulator<CacheStatus> = DimensionAccumulator::new();
    let mut by_tool_expansion: DimensionAccumulator<bool> = DimensionAccumulator::new();
    let mut by_cancellation: DimensionAccumulator<bool> = DimensionAccumulator::new();
    let mut by_background: DimensionAccumulator<bool> = DimensionAccumulator::new();

    for row in &all_rows {
        by_component.absorb(row.component, row)?;
        by_role.absorb(row.role, row)?;
        by_policy.absorb(row.policy_version, row)?;
        by_cache.absorb(row.cache, row)?;
        by_tool_expansion.absorb(row.tool_expansion, row)?;
        by_cancellation.absorb(row.cancelled, row)?;
        by_background.absorb(row.background, row)?;
    }

    let attribution = AttributionAccounts {
        by_component: finish_attribution(by_component.entries, |component, totals| {
            ComponentAttribution { component, totals }
        })?,
        by_role: finish_attribution(by_role.entries, |role, totals| RoleAttribution {
            role,
            totals,
        })?,
        by_policy: finish_attribution(by_policy.entries, |policy_version, totals| {
            PolicyAttribution {
                policy_version,
                totals,
            }
        })?,
        by_cache: finish_attribution(by_cache.entries, |cache, totals| CacheAttribution {
            cache,
            totals,
        })?,
        by_tool_expansion: finish_attribution(
            by_tool_expansion.entries,
            |tool_expansion, totals| ToolExpansionAttribution {
                tool_expansion,
                totals,
            },
        )?,
        by_cancellation: finish_attribution(by_cancellation.entries, |cancelled, totals| {
            CancellationAttribution { cancelled, totals }
        })?,
        by_background: finish_attribution(by_background.entries, |background, totals| {
            BackgroundAttribution { background, totals }
        })?,
    };

    Ok(OutcomeTelemetryReport {
        schema_version: request.schema_version,
        cohort: request.cohort.clone(),
        as_of: request.as_of,
        totals,
        per_verified,
        roots,
        rows: all_rows,
        attribution,
    })
}

fn validate_attempt_pins(attempt: &AttemptTelemetry) -> Result<(), OutcomeTelemetryError> {
    require_text(
        &attempt.model.route.provider_id.0,
        "model.route.provider_id",
    )?;
    require_text(&attempt.model.route.model_id.0, "model.route.model_id")?;
    require_text(&attempt.model.model_version, "model.model_version")?;
    require_text(&attempt.model.effort.0, "model.effort")?;
    require_digest(attempt.strategy.digest, "strategy.digest")?;
    Ok(())
}

fn validate_input_usage(row: &str, input: &OutcomeInputUsage) -> Result<(), OutcomeTelemetryError> {
    if let OutcomeInputUsage::Inclusive {
        total,
        cache_read,
        cache_write,
    } = *input
    {
        subset_within(row, total, cache_read)?;
        subset_within(row, total, cache_write)?;
        if let (Some(total), Some(read), Some(write)) = (
            measure_value(total),
            measure_value(cache_read),
            measure_value(cache_write),
        ) {
            let parts = add_u64(read, write)?;
            if parts > total {
                return Err(OutcomeTelemetryError::SubsetExceedsParent {
                    row: row.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn validate_output_usage(
    row: &str,
    output: &OutcomeOutputUsage,
) -> Result<(), OutcomeTelemetryError> {
    if let OutcomeOutputUsage::Inclusive { total, reasoning } = *output {
        subset_within(row, total, reasoning)?;
    }
    Ok(())
}

fn measure_value(measure: OutcomeMeasure) -> Option<u64> {
    match measure {
        OutcomeMeasure::Actual { value } | OutcomeMeasure::Estimated { value } => Some(value),
        OutcomeMeasure::Unknown {} => None,
    }
}

fn subset_within(
    row: &str,
    parent: OutcomeMeasure,
    child: OutcomeMeasure,
) -> Result<(), OutcomeTelemetryError> {
    if let (Some(parent), Some(child)) = (measure_value(parent), measure_value(child))
        && child > parent
    {
        return Err(OutcomeTelemetryError::SubsetExceedsParent {
            row: row.to_string(),
        });
    }
    Ok(())
}

fn summarize_usage(
    input: &OutcomeInputUsage,
    output: &OutcomeOutputUsage,
) -> Result<UsageSummary, OutcomeTelemetryError> {
    let (input_total, cache_read, cache_write) = match *input {
        OutcomeInputUsage::Inclusive {
            total,
            cache_read,
            cache_write,
        } => (
            measure_summary(total)?,
            measure_summary(cache_read)?,
            measure_summary(cache_write)?,
        ),
        OutcomeInputUsage::Disjoint {
            uncached,
            cache_read,
            cache_write,
        } => {
            let mut total = AmountSummary::default();
            total.add_measure(uncached)?;
            total.add_measure(cache_read)?;
            total.add_measure(cache_write)?;
            (
                total,
                measure_summary(cache_read)?,
                measure_summary(cache_write)?,
            )
        }
    };
    let (output_total, reasoning) = match *output {
        OutcomeOutputUsage::Inclusive { total, reasoning } => {
            (measure_summary(total)?, measure_summary(reasoning)?)
        }
        OutcomeOutputUsage::Disjoint { visible, reasoning } => {
            let mut total = AmountSummary::default();
            total.add_measure(visible)?;
            total.add_measure(reasoning)?;
            (total, measure_summary(reasoning)?)
        }
    };
    let mut total_tokens = input_total;
    total_tokens.merge(&output_total)?;
    Ok(UsageSummary {
        input_tokens: input_total,
        output_tokens: output_total,
        cache_read_tokens: cache_read,
        cache_write_tokens: cache_write,
        reasoning_tokens: reasoning,
        total_tokens,
    })
}

fn measure_summary(measure: OutcomeMeasure) -> Result<AmountSummary, OutcomeTelemetryError> {
    let mut summary = AmountSummary::default();
    summary.add_measure(measure)?;
    Ok(summary)
}

fn per_verified_task(totals: &CohortTotals) -> PerVerifiedTaskMetrics {
    let verified_roots = totals.verified_roots;
    let divide = |value: u64| {
        if verified_roots == 0 {
            None
        } else {
            Some(value / u64::from(verified_roots))
        }
    };
    PerVerifiedTaskMetrics {
        verified_roots,
        complete_usage: totals.usage.is_complete(),
        complete_cost: totals.cost_pico_usd.is_complete(),
        complete_latency: totals.latency_ms.is_complete(),
        actual_tokens_per_verified_root: divide(totals.usage.total_tokens.actual),
        estimated_tokens_per_verified_root: divide(totals.usage.total_tokens.estimated),
        actual_cost_pico_usd_per_verified_root: divide(totals.cost_pico_usd.actual),
        estimated_cost_pico_usd_per_verified_root: divide(totals.cost_pico_usd.estimated),
        actual_latency_ms_per_verified_root: divide(totals.latency_ms.actual),
        estimated_latency_ms_per_verified_root: divide(totals.latency_ms.estimated),
    }
}

#[derive(Default)]
struct FindingAccumulator {
    total: u32,
    critical: u32,
    unresolved: u32,
    by_kind: BTreeMap<FindingKind, u32>,
}

impl FindingAccumulator {
    fn absorb(&mut self, finding: &ReviewerFinding) -> Result<(), OutcomeTelemetryError> {
        self.total = add_u32(self.total, 1)?;
        if finding.severity == FindingSeverity::Critical {
            self.critical = add_u32(self.critical, 1)?;
        }
        if !finding.resolved {
            self.unresolved = add_u32(self.unresolved, 1)?;
        }
        let count = self.by_kind.entry(finding.kind).or_insert(0);
        *count = add_u32(*count, 1)?;
        Ok(())
    }

    fn absorb_summary(&mut self, summary: &FindingSummary) -> Result<(), OutcomeTelemetryError> {
        self.total = add_u32(self.total, summary.total)?;
        self.critical = add_u32(self.critical, summary.critical)?;
        self.unresolved = add_u32(self.unresolved, summary.unresolved)?;
        for item in &summary.by_kind {
            let count = self.by_kind.entry(item.kind).or_insert(0);
            *count = add_u32(*count, item.count)?;
        }
        Ok(())
    }

    fn finish(self) -> FindingSummary {
        FindingSummary {
            total: self.total,
            critical: self.critical,
            unresolved: self.unresolved,
            by_kind: self
                .by_kind
                .into_iter()
                .map(|(kind, count)| FindingKindCount { kind, count })
                .collect(),
        }
    }
}

#[derive(Default)]
struct AttributionAccumulator {
    roots: BTreeSet<RootTaskId>,
    attempts: BTreeSet<AttemptId>,
    rows: u32,
    usage: UsageSummary,
    cost_pico_usd: AmountSummary,
    latency_ms: AmountSummary,
}

impl AttributionAccumulator {
    fn absorb(&mut self, row: &RowAccount) -> Result<(), OutcomeTelemetryError> {
        self.roots.insert(row.root_task_id);
        self.attempts.insert(row.attempt_id);
        self.rows = add_u32(self.rows, 1)?;
        self.usage.merge(&row.usage)?;
        self.cost_pico_usd.merge(&row.cost_pico_usd)?;
        self.latency_ms.merge(&row.latency_ms)?;
        Ok(())
    }

    fn finish(self) -> Result<AttributionTotals, OutcomeTelemetryError> {
        Ok(AttributionTotals {
            rows: self.rows,
            distinct_roots: u32::try_from(self.roots.len())
                .map_err(|_| OutcomeTelemetryError::Overflow)?,
            distinct_attempts: u32::try_from(self.attempts.len())
                .map_err(|_| OutcomeTelemetryError::Overflow)?,
            usage: self.usage,
            cost_pico_usd: self.cost_pico_usd,
            latency_ms: self.latency_ms,
        })
    }
}

fn finish_attribution<K, T>(
    entries: Vec<(K, AttributionAccumulator)>,
    build: impl Fn(K, AttributionTotals) -> T,
) -> Result<Vec<T>, OutcomeTelemetryError> {
    entries
        .into_iter()
        .map(|(key, account)| Ok(build(key, account.finish()?)))
        .collect()
}

struct DimensionAccumulator<K: PartialEq> {
    entries: Vec<(K, AttributionAccumulator)>,
}

impl<K: PartialEq> DimensionAccumulator<K> {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn absorb(&mut self, key: K, row: &RowAccount) -> Result<(), OutcomeTelemetryError> {
        if let Some((_, account)) = self
            .entries
            .iter_mut()
            .find(|(existing, _)| existing == &key)
        {
            account.absorb(row)
        } else {
            let mut account = AttributionAccumulator::default();
            account.absorb(row)?;
            self.entries.push((key, account));
            Ok(())
        }
    }
}

fn require_text(value: &str, field: &'static str) -> Result<(), OutcomeTelemetryError> {
    if value.trim().is_empty() {
        return Err(OutcomeTelemetryError::BlankField { field });
    }
    Ok(())
}

fn require_digest(digest: Sha256Digest, field: &'static str) -> Result<(), OutcomeTelemetryError> {
    if digest.0 == [0; 32] {
        return Err(OutcomeTelemetryError::ZeroDigest { field });
    }
    Ok(())
}

fn add_u64(left: u64, right: u64) -> Result<u64, OutcomeTelemetryError> {
    left.checked_add(right)
        .ok_or(OutcomeTelemetryError::Overflow)
}

fn add_u32(left: u32, right: u32) -> Result<u32, OutcomeTelemetryError> {
    left.checked_add(right)
        .ok_or(OutcomeTelemetryError::Overflow)
}
