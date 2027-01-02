//! Paired measurement of performance, token, and cost claims for one cohort.
//!
//! [`judge_measurement`] derives quality, whole-root tokens, cost, and speed
//! from the recorded runs again. A stored verdict is not an input. The claim
//! is compared with that derivation and does not replace it.
//!
//! The cohort ratio is logical model input plus output, across every
//! attributable request, divided by distinct roots verified at the arm's final
//! revision. Planning, instructions, schemas, helpers, retries, repairs,
//! background work, failed and cancelled roots, evidence, review, tests,
//! compaction, and handoff all count. A request is counted once no matter how
//! many roles observe it. Cumulative stream updates reconcile to the last
//! sample. Shared work is counted once under its rule. Setup, maintenance, and
//! amortization stay inside that total and are also reported alone. Local
//! output bytes, stored evidence, prompt occupancy, and tool-response bytes
//! stay diagnostics.
//!
//! Inclusive input already contains cache reads and writes. Disjoint parts are
//! added once. Reasoning is the same kind of subset or disjoint part of
//! output. Unavailable fields are not zeroes. Estimates are not exact totals.
//! A proxy tokenizer cannot support a total-token claim. Zero verified roots
//! make the ratio undefined. Cold and warm are separate comparisons: warm
//! runs need the same warm-up digest and a measured cache state, and cold
//! runs report cold start on their own.
//!
//! Quality uses the preregistered endpoint. First-try success, success within
//! the attempt budget, and agreement across repeated trials are three
//! different counts. Repeated trials of one family are not extra families.
//! An observed baseline pass that the candidate loses blocks promotion even
//! when the success count or the token ratio improves. With no observed loss,
//! the one-sided 95% Clopper-Pearson upper bound on the per-family regression
//! probability must sit at or under the detection margin. The margin defaults
//! to 2 percentage points and can only be tightened. It never licenses an
//! observed loss.
//!
//! A token claim needs the one-sided 95% lower bound on baseline minus
//! candidate tokens per verified root to exceed zero. The bound resamples
//! matched families together, [`TOKEN_RESAMPLE_DRAWS`] times, and reads the
//! 5th percentile. Shared tokens are added once per draw. An unstable
//! denominator keeps the baseline. Spend and premium per verified root must
//! not increase. A shorter output that is eaten by cache loss, retries, or
//! rereads does not pass. A speedup uses the paired median of repeated runs
//! and must clear the noise floor. The best attempt is not an endpoint.
//!
//! [`bind_measurement_evidence`] hashes the normalized record. Ids, pin text,
//! and revisions are trimmed. Trace bytes stay exact, so a trailing newline
//! is a different record, and traces are not copied into the report. The
//! schema has no private-reasoning field.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{RootTaskId, SchemaVersion, Sha256Digest};

/// Default and maximum detection margin: 2 percentage points, in millionths.
pub const DEFAULT_DETECTION_MARGIN_MILLIONTHS: u32 = 20_000;

/// Paired resamples used for the token lower bound.
pub const TOKEN_RESAMPLE_DRAWS: u32 = 400;

/// One-sided 95% tail as a percent. The lower bound is this rank in the sorted draws.
pub const TOKEN_LOWER_TAIL_PERCENT: u32 = 5;

/// How a provider reported one token field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MeasuredCount {
    Exact { value: u64 },
    Estimated { value: u64 },
    Unavailable {},
}

/// Input tokens, with cache parts either included or disjoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
pub enum InputUsage {
    Inclusive {
        input: MeasuredCount,
        cache_read: MeasuredCount,
        cache_write: MeasuredCount,
    },
    Disjoint {
        uncached: MeasuredCount,
        cache_read: MeasuredCount,
        cache_write: MeasuredCount,
    },
}

/// Output tokens, with reasoning either included or disjoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutputUsage {
    Inclusive {
        output: MeasuredCount,
        reasoning: MeasuredCount,
    },
    Disjoint {
        visible: MeasuredCount,
        reasoning: MeasuredCount,
    },
}

/// One sample in a request stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageSample {
    pub sequence: u32,
    pub cumulative: bool,
    pub input: InputUsage,
    pub output: OutputUsage,
}

/// Settled money, an open charge, or a missing charge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UsageCharge {
    Settled { pico_usd: u64 },
    Unsettled { pico_usd: u64 },
    Missing {},
}

/// Premium units in one bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PremiumCharge {
    pub bucket: String,
    pub units: u64,
}

/// Measured cache state for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheStatus {
    Hit,
    Miss,
    Created,
    Unknown,
}

/// Why a model request was made. Every kind counts in the cohort total.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestKind {
    Planning,
    Instruction,
    Schema,
    Helper,
    Retry,
    Repair,
    Background,
    Evidence,
    Review,
    Test,
    Compaction,
    Handoff,
    Setup,
    Maintenance,
    Amortization,
    Read,
    Tool,
    Model,
}

/// One model request. Observers do not multiply the token count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequest {
    pub id: String,
    pub kind: RequestKind,
    pub observers: Vec<String>,
    pub rule: Option<String>,
    pub samples: Vec<UsageSample>,
    pub cache: CacheStatus,
    pub charge: UsageCharge,
    pub premium: Vec<PremiumCharge>,
    pub premium_known: bool,
    pub local_output_bytes: u64,
    pub stored_evidence_bytes: u64,
    pub prompt_occupancy: MeasuredCount,
    pub tool_response_bytes: u64,
}

/// Outcome of one attempt. Success is derived from these flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredOutcome {
    pub verified: bool,
    pub mandatory_met: bool,
    pub critical_defects: u32,
    pub evidence_revision: String,
}

/// Host and scheduler measurements for one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSample {
    pub wall_ms: u64,
    pub cpu_ms: u64,
    pub peak_rss_bytes: u64,
    pub storage_growth_bytes: u64,
    pub cold_start_ms: u64,
    pub provider_wait_ms: u64,
    pub active_execution_ms: u64,
    pub tool_calls: u32,
    pub retries: u32,
    pub turn_starts: u32,
    pub depth: u32,
    pub pending_reservations: u32,
    pub active_leases: u32,
}

/// One attempt inside a repeated trial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredAttempt {
    pub repetition: u32,
    pub index: u32,
    pub outcome: MeasuredOutcome,
    pub requests: Vec<ModelRequest>,
    /// Trace bytes are evidence. They are hashed exactly and omitted from the report.
    pub trace: String,
    pub resources: ResourceSample,
}

/// One matched task family. Repeated trials stay inside this family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredFamily {
    pub id: String,
    pub input_sha256: Sha256Digest,
    pub seeds: Vec<u64>,
    pub cancelled: bool,
    pub attempts: Vec<MeasuredAttempt>,
}

/// Whether token totals are canonical or a labeled proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenizerMode {
    Canonical,
    Proxy,
}

/// Pins that must match except for the single variable under test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComparisonPin {
    pub harness_revision: String,
    pub permissions: String,
    pub model: String,
    pub effort: String,
    pub rubric: String,
    pub budget: String,
    pub initial_state: String,
    pub suite: String,
    pub seed_set: String,
    pub hardware: String,
    pub toolchain: String,
    pub providers: String,
    pub account_policy: String,
    pub tokenizer: String,
    pub tokenizer_mode: TokenizerMode,
    pub hidden_tokens: Option<u64>,
}

/// One arm of a paired comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredArm {
    pub pin: ComparisonPin,
    pub final_revision: String,
    pub order_seed: u64,
    pub isolated: bool,
    pub warmup: Option<Sha256Digest>,
    pub subscription_pico_usd: u64,
    pub shared_requests: Vec<ModelRequest>,
    pub families: Vec<MeasuredFamily>,
}

/// Which success count the paired quality test uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityEndpoint {
    FirstTry,
    WithinAttemptBudget,
    ConsistentTrials,
}

/// The savings measure this comparison is allowed to promote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SavingsMeasure {
    TokensPerVerifiedRoot,
}

/// Cold and warm are never pooled in one comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalStratum {
    Cold,
    Warm,
}

/// The only pin allowed to differ between arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PinVariable {
    HarnessRevision,
    Permissions,
    Model,
    Effort,
    Rubric,
    Budget,
    InitialState,
    Suite,
    SeedSet,
    Hardware,
    Toolchain,
    Providers,
    AccountPolicy,
    Tokenizer,
}

/// Which clock a speedup claim is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeedSurface {
    EndToEnd,
    ActiveExecution,
    ColdStart,
}

/// Declared ceilings. A p95 target is not the hard cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceProfile {
    pub p95_wall_ms: u64,
    pub p95_rss_bytes: u64,
    pub max_wall_ms: u64,
    pub max_cpu_ms: u64,
    pub max_rss_bytes: u64,
    pub max_storage_growth_bytes: u64,
    pub max_tool_calls: u32,
    pub max_retries: u32,
    pub max_turn_starts: u32,
    pub max_depth: u32,
    pub max_pending_reservations: u32,
    pub max_active_leases: u32,
    pub noise_ms: u64,
}

/// Preregistered comparison. The judge does not widen the margin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preregistration {
    pub workload: String,
    pub slice: String,
    pub stopping_rule: String,
    pub endpoint: QualityEndpoint,
    pub attempt_budget: u32,
    pub margin_millionths: u32,
    pub savings: SavingsMeasure,
    pub stratum: ThermalStratum,
    pub variable: PinVariable,
    pub mechanism: bool,
    pub profile: ResourceProfile,
    pub resample_seed: u64,
}

/// Record the judge reads. It has no verdict field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub preregistration: Preregistration,
    pub baseline: MeasuredArm,
    pub candidate: MeasuredArm,
    pub alternative: Option<MeasuredArm>,
}

/// Claim submitted with the record. It is checked and then discarded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementClaim {
    pub promote: bool,
    pub token_savings: bool,
    pub cost_savings: bool,
    pub speedup: bool,
    pub speed_surface: SpeedSurface,
    pub used_best_attempt: bool,
    pub candidate_tokens: u64,
    pub candidate_verified: u64,
    pub first_try_successes: u32,
    pub within_budget_successes: u32,
    pub consistent_families: u32,
}

/// Claim plus the evidence digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub evidence_sha256: Sha256Digest,
    pub claim: MeasurementClaim,
}

/// Whole-root token account. Breakouts are subsets of `exact_tokens`, not extras.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenAccount {
    pub exact_tokens: u64,
    pub estimated_tokens: u64,
    pub family_tokens: u64,
    pub shared_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
    pub retry_tokens: u64,
    pub read_tokens: u64,
    pub setup_tokens: u64,
    pub maintenance_tokens: u64,
    pub amortization_tokens: u64,
    pub local_output_bytes: u64,
    pub stored_evidence_bytes: u64,
    pub prompt_occupancy_tokens: u64,
    pub tool_response_bytes: u64,
    pub hidden_tokens: Option<u64>,
    pub complete: bool,
    pub estimated: bool,
    pub unavailable: bool,
    pub cache_known: bool,
    pub attempted_roots: u32,
    pub verified_roots: u32,
    pub failed_attempts: u32,
}

/// First-try, budget, and repeated-trial agreement, counted separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateAccount {
    pub first_try_successes: u32,
    pub within_budget_successes: u32,
    pub consistent_families: u32,
    pub repeated_families: u32,
    pub families: u32,
}

/// Resource summary. Cap violations are counted one field at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceAccount {
    pub runs: u32,
    pub cap_violations: u32,
    pub p50_wall_ms: u64,
    pub p95_wall_ms: u64,
    pub p95_rss_bytes: u64,
    pub p95_cold_start_ms: u64,
    pub p50_active_ms: u64,
    pub p50_wait_ms: u64,
}

/// Premium total in one bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PremiumTotal {
    pub bucket: String,
    pub units: u64,
}

/// Money account. Subscription fees stay outside the settled ratio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostAccount {
    pub settled_pico_usd: u64,
    pub unsettled_pico_usd: u64,
    pub provisional: bool,
    pub premium_known: bool,
    pub premium: Vec<PremiumTotal>,
    pub subscription_pico_usd: u64,
}

/// Derived account for one arm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArmAccount {
    pub tokens: TokenAccount,
    pub rates: RateAccount,
    pub resources: ResourceAccount,
    pub cost: CostAccount,
}

/// Quality bound. `ZeroEventClopperPearson` is used only when no loss was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityBoundMethod {
    ZeroEventClopperPearson,
}

/// Token bound. Families are resampled together across arms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenBoundMethod {
    PairedFamilyResample,
}

/// Paired quality result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualityJudgment {
    pub method: QualityBoundMethod,
    pub families: u32,
    pub observed_regressions: u32,
    pub critical_defects: u32,
    pub upper_bound_millionths: Option<u32>,
    pub margin_millionths: u32,
    pub passed: bool,
}

/// Paired token result. Micro-tokens are millionths of one token per verified root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenJudgment {
    pub method: TokenBoundMethod,
    pub draws: u32,
    pub seed: u64,
    pub families: u32,
    pub unstable_draws: u32,
    pub point_micro: Option<i128>,
    pub lower_bound_micro: Option<i128>,
    pub passed: bool,
}

/// Paired cost result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CostJudgment {
    pub defined: bool,
    pub provisional: bool,
    pub increased: bool,
    pub reduced: bool,
    pub premium_increased: bool,
    pub premium_reduced: bool,
    pub allowed: bool,
}

/// Paired speed result. A positive delta means the candidate is faster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerformanceJudgment {
    pub surface: SpeedSurface,
    pub repeated: bool,
    pub median_delta_ms: Option<i64>,
    pub best_delta_ms: Option<i64>,
    pub noise_ms: u64,
    pub supported: bool,
}

/// Why a comparison keeps the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    UnmatchedInputs,
    PinMismatch,
    IsolationMissing,
    OrderNotRandomized,
    ThermalAssumption,
    MissingAlternative,
    ObservedRegression,
    CriticalDefect,
    LostVerifiedRoot,
    InsufficientQualitySample,
    IncompleteUsage,
    EstimateNotExact,
    IncomparableUsage,
    UndefinedRatio,
    UnstableDenominator,
    TokenBoundNotPositive,
    ShorterOutputOffset,
    CostIncreased,
    CostProvisional,
    PremiumIncreased,
    SubscriptionChanged,
    ResourceViolation,
    UnsupportedSpeedup,
    BestAttempt,
}

/// What the evidence itself says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionDecision {
    Promoted,
    KeepBaseline,
}

impl PromotionDecision {
    pub const fn is_promoted(self) -> bool {
        matches!(self, Self::Promoted)
    }
}

/// What the bound submission may be recorded as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementCompletion {
    Promoted,
    BaselineKept,
    Blocked,
}

impl MeasurementCompletion {
    pub const fn is_promoted(self) -> bool {
        matches!(self, Self::Promoted)
    }
}

/// Derived measurement. Traces, prompts, and logs are not fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasurementReport {
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub workload: String,
    pub slice: String,
    pub stopping_rule: String,
    pub evidence_sha256: Sha256Digest,
    pub evidence_bound: bool,
    pub baseline: ArmAccount,
    pub candidate: ArmAccount,
    pub alternative: Option<ArmAccount>,
    pub quality: QualityJudgment,
    pub tokens: TokenJudgment,
    pub cost: CostJudgment,
    pub performance: PerformanceJudgment,
    pub shorter_output_offset: bool,
    pub regression_ids: Vec<String>,
    pub reasons: Vec<RejectReason>,
    pub decision: PromotionDecision,
    pub claim_matched: bool,
    pub completion: MeasurementCompletion,
}

/// Id family named by an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementIdKind {
    Family,
    Request,
    Observer,
    Rule,
    Bucket,
    Seed,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum MeasurementError {
    #[error("unsupported measurement schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("measurement revision is blank")]
    BlankRevision,
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("measurement field {field} is blank")]
    BlankField { field: &'static str },
    #[error("measurement {kind:?} id {id:?} is blank or not a slug")]
    InvalidId { kind: MeasurementIdKind, id: String },
    #[error("duplicate measurement {kind:?} id {id}")]
    DuplicateId { kind: MeasurementIdKind, id: String },
    #[error("detection margin {margin_millionths} is outside the tightenable range")]
    MarginOutOfRange { margin_millionths: u32 },
    #[error("attempt budget is zero")]
    ZeroAttemptBudget,
    #[error("measurement request has no families")]
    NoFamilies,
    #[error("family {family} has no seeds")]
    NoSeeds { family: String },
    #[error("family {family} has no attempts")]
    NoAttempts { family: String },
    #[error("family {family} uses attempt index 0")]
    AttemptIndex { family: String },
    #[error("family {family} uses repetition 0")]
    RepetitionIndex { family: String },
    #[error("family {family} repeats an attempt")]
    DuplicateAttempt { family: String },
    #[error("request {request} has no usage samples")]
    EmptySamples { request: String },
    #[error("request {request} mixes cumulative and delta samples")]
    MixedStream { request: String },
    #[error("request {request} mixes input or output layouts")]
    MixedLayout { request: String },
    #[error("request {request} repeats a sample sequence")]
    DuplicateSequence { request: String },
    #[error("request {request} has a cumulative sample that moves backwards")]
    InconsistentStream { request: String },
    #[error("request {request} reports a cache or reasoning subset larger than its parent")]
    SubsetExceedsParent { request: String },
    #[error("request {request} has no observers")]
    EmptyObservers { request: String },
    #[error("shared request {request} needs a rule")]
    MissingSharedRule { request: String },
    #[error("request {request} has a rule but is not shared")]
    UnexpectedRule { request: String },
    #[error("request {request} marks premium unknown and also lists a charge")]
    ContradictoryPremium { request: String },
    #[error("request {request} has a zero premium charge")]
    ZeroPremium { request: String },
    #[error("canonical tokenizer cannot hide tokens")]
    HiddenOnCanonical,
    #[error("measurement total overflowed")]
    Overflow,
    #[error("failed to serialize canonical measurement evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of the normalized measurement record.
///
/// Ids, pin text, and revisions are trimmed. Trace bytes stay exact. Field
/// order of the normalized request is part of the digest.
pub fn bind_measurement_evidence(
    request: &MeasurementRequest,
) -> Result<Sha256Digest, MeasurementError> {
    Ok(prepare(request)?.digest)
}

/// One-sided 95% Clopper-Pearson upper bound, in millionths, after zero observed regressions.
///
/// The bound is `1 - 0.05^(1/n)`. It upper-bounds the success-rate drop because
/// that drop is at most the probability of a regression. `None` when there are
/// no families.
pub fn paired_regression_upper_millionths(families: u32) -> Option<u32> {
    if families == 0 {
        return None;
    }
    let upper = 1.0 - 0.05_f64.powf(1.0 / f64::from(families));
    if !upper.is_finite() || upper < 0.0 {
        return None;
    }
    let millionths = (upper * 1_000_000.0).ceil();
    if !millionths.is_finite() || millionths < 0.0 {
        return None;
    }
    Some((millionths as u32).min(1_000_000))
}

/// Judge a paired measurement from the record.
///
/// The claim's flags and counts are checked against the derived decision.
/// They do not supply the decision.
pub fn judge_measurement(
    request: &MeasurementRequest,
    submission: &MeasurementSubmission,
) -> Result<MeasurementReport, MeasurementError> {
    let prepared = prepare(request)?;
    check_submission(&prepared, submission)?;
    Ok(decide(&prepared, submission))
}

#[derive(Clone, Copy)]
enum Logical {
    Exact(u64),
    Estimated(u64),
    Unavailable,
}

struct LogicalParts {
    total: Logical,
    output: Logical,
    cache_read: Logical,
    cache_write: Logical,
    cache_known: bool,
}

struct RepMetric {
    end_to_end: u64,
    active: u64,
    cold: u64,
}

struct FamilyInfo {
    id: String,
    input_sha256: Sha256Digest,
    seeds: Vec<u64>,
    verified: bool,
    critical: u32,
    tokens: u64,
    reps: Vec<RepMetric>,
}

struct AttemptTokens {
    ok: bool,
    exact: bool,
    tokens: u64,
}

struct ArmFacts {
    account: ArmAccount,
    families: Vec<FamilyInfo>,
    attempts: Vec<AttemptTokens>,
    thermal_ok: bool,
    warmup: Option<Sha256Digest>,
    pin: ComparisonPin,
    order_seed: u64,
    isolated: bool,
}

struct Prepared {
    request: MeasurementRequest,
    digest: Sha256Digest,
    baseline: ArmFacts,
    candidate: ArmFacts,
    alternative: Option<ArmFacts>,
}

fn prepare(request: &MeasurementRequest) -> Result<Prepared, MeasurementError> {
    let request = clean_request(request)?;
    let baseline = facts(&request.baseline, &request.preregistration)?;
    let candidate = facts(&request.candidate, &request.preregistration)?;
    let alternative = request
        .alternative
        .as_ref()
        .map(|arm| facts(arm, &request.preregistration))
        .transpose()?;
    let digest = digest_of(&request)?;
    Ok(Prepared {
        request,
        digest,
        baseline,
        candidate,
        alternative,
    })
}

fn check_submission(
    prepared: &Prepared,
    submission: &MeasurementSubmission,
) -> Result<(), MeasurementError> {
    if submission.schema_version != SchemaVersion::V1 {
        return Err(MeasurementError::UnsupportedSchema(
            submission.schema_version,
        ));
    }
    let revision = required_text(&submission.revision).ok_or(MeasurementError::BlankRevision)?;
    if revision != prepared.request.revision {
        return Err(MeasurementError::RevisionMismatch {
            request: prepared.request.revision.clone(),
            submission: revision,
        });
    }
    if submission.root_task_id != prepared.request.root_task_id {
        return Err(MeasurementError::RootMismatch {
            request: prepared.request.root_task_id,
            submission: submission.root_task_id,
        });
    }
    Ok(())
}

fn decide(prepared: &Prepared, submission: &MeasurementSubmission) -> MeasurementReport {
    let prereg = &prepared.request.preregistration;
    let paired = pair_facts(&prepared.baseline, &prepared.candidate)
        && prepared
            .alternative
            .as_ref()
            .is_none_or(|arm| pair_facts(&prepared.baseline, arm));
    let controls = control_reasons(prepared);
    let quality = quality_judgment(prepared, prereg, paired);
    let speed = speed_judgment(prepared, prereg, &submission.claim, paired);
    let tokens = token_judgment(prepared, prereg, paired, &controls);
    let cost = cost_judgment(prepared, paired);
    let shorter = shorter_output(prepared, paired, tokens.passed);
    let best_attempt = best_attempt_claim(prepared, &submission.claim, &speed);
    let reasons = reason_list(&GateView {
        prepared,
        paired,
        controls: &controls,
        quality: &quality,
        tokens: &tokens,
        cost: &cost,
        speed: &speed,
        shorter,
        best_attempt,
        claim: &submission.claim,
    });
    let decision = if reasons.is_empty() {
        PromotionDecision::Promoted
    } else {
        PromotionDecision::KeepBaseline
    };
    let claim_matched = claim_matches(
        &submission.claim,
        decision,
        &tokens,
        &cost,
        &speed,
        prepared,
    );
    let evidence_bound = submission.evidence_sha256 == prepared.digest;
    let completion = match (decision, evidence_bound, claim_matched) {
        (PromotionDecision::Promoted, true, true) => MeasurementCompletion::Promoted,
        (PromotionDecision::KeepBaseline, true, true) => MeasurementCompletion::BaselineKept,
        _ => MeasurementCompletion::Blocked,
    };
    MeasurementReport {
        root_task_id: prepared.request.root_task_id,
        revision: prepared.request.revision.clone(),
        workload: prereg.workload.clone(),
        slice: prereg.slice.clone(),
        stopping_rule: prereg.stopping_rule.clone(),
        evidence_sha256: prepared.digest,
        evidence_bound,
        baseline: prepared.baseline.account.clone(),
        candidate: prepared.candidate.account.clone(),
        alternative: prepared.alternative.as_ref().map(|arm| arm.account.clone()),
        quality,
        tokens,
        cost,
        performance: speed,
        shorter_output_offset: shorter,
        regression_ids: regression_ids(prepared, paired),
        reasons,
        decision,
        claim_matched,
        completion,
    }
}

struct Controls {
    tokenizer_ok: bool,
    thermal_ok: bool,
    resources_ok: bool,
}

fn control_reasons(prepared: &Prepared) -> Controls {
    let tokenizer_ok = tokenizer_comparable(prepared);
    let thermal_ok = thermal_comparable(prepared);
    let resources_ok = prepared.baseline.account.resources.cap_violations == 0
        && prepared.candidate.account.resources.cap_violations == 0
        && prepared
            .alternative
            .as_ref()
            .is_none_or(|arm| arm.account.resources.cap_violations == 0);
    Controls {
        tokenizer_ok,
        thermal_ok,
        resources_ok,
    }
}

struct GateView<'a> {
    prepared: &'a Prepared,
    paired: bool,
    controls: &'a Controls,
    quality: &'a QualityJudgment,
    tokens: &'a TokenJudgment,
    cost: &'a CostJudgment,
    speed: &'a PerformanceJudgment,
    shorter: bool,
    best_attempt: bool,
    claim: &'a MeasurementClaim,
}

fn reason_list(view: &GateView<'_>) -> Vec<RejectReason> {
    let prepared = view.prepared;
    let paired = view.paired;
    let controls = view.controls;
    let quality = view.quality;
    let tokens = view.tokens;
    let cost = view.cost;
    let speed = view.speed;
    let shorter = view.shorter;
    let best_attempt = view.best_attempt;
    let claim = view.claim;
    let prereg = &prepared.request.preregistration;
    let mut reasons = BTreeSet::new();
    if !paired {
        reasons.insert(RejectReason::UnmatchedInputs);
    }
    if !pins_match(prepared) {
        reasons.insert(RejectReason::PinMismatch);
    }
    if !prepared.baseline.isolated
        || !prepared.candidate.isolated
        || prepared
            .alternative
            .as_ref()
            .is_some_and(|arm| !arm.isolated)
    {
        reasons.insert(RejectReason::IsolationMissing);
    }
    if !order_randomized(prepared) {
        reasons.insert(RejectReason::OrderNotRandomized);
    }
    if !controls.thermal_ok {
        reasons.insert(RejectReason::ThermalAssumption);
    }
    if prereg.mechanism && prepared.alternative.is_none() {
        reasons.insert(RejectReason::MissingAlternative);
    }
    if paired && quality.observed_regressions > 0 {
        reasons.insert(RejectReason::ObservedRegression);
    }
    if paired && quality.critical_defects > 0 {
        reasons.insert(RejectReason::CriticalDefect);
    }
    if paired
        && prepared.candidate.account.tokens.verified_roots
            < prepared.baseline.account.tokens.verified_roots
    {
        reasons.insert(RejectReason::LostVerifiedRoot);
    }
    if paired && quality.observed_regressions == 0 && !quality_bound_holds(quality) {
        reasons.insert(RejectReason::InsufficientQualitySample);
    }
    push_token_reasons(&mut reasons, prepared, tokens, controls, paired);
    if shorter {
        reasons.insert(RejectReason::ShorterOutputOffset);
    }
    push_cost_reasons(&mut reasons, prepared, cost, paired);
    if !controls.resources_ok {
        reasons.insert(RejectReason::ResourceViolation);
    }
    if claim.speedup && !speed.supported {
        reasons.insert(RejectReason::UnsupportedSpeedup);
    }
    if best_attempt {
        reasons.insert(RejectReason::BestAttempt);
    }
    reasons.into_iter().collect()
}

fn push_token_reasons(
    reasons: &mut BTreeSet<RejectReason>,
    prepared: &Prepared,
    tokens: &TokenJudgment,
    controls: &Controls,
    paired: bool,
) {
    if !paired {
        return;
    }
    if !controls.tokenizer_ok {
        reasons.insert(RejectReason::IncomparableUsage);
    }
    if prepared.baseline.account.tokens.unavailable
        || prepared.candidate.account.tokens.unavailable
        || prepared
            .alternative
            .as_ref()
            .is_some_and(|arm| arm.account.tokens.unavailable)
    {
        reasons.insert(RejectReason::IncompleteUsage);
    }
    if prepared.baseline.account.tokens.estimated
        || prepared.candidate.account.tokens.estimated
        || prepared
            .alternative
            .as_ref()
            .is_some_and(|arm| arm.account.tokens.estimated)
    {
        reasons.insert(RejectReason::EstimateNotExact);
    }
    if controls.tokenizer_ok
        && tokens.families > 0
        && tokens.point_micro.is_none()
        && tokens.draws == 0
    {
        let verified = prepared.baseline.account.tokens.verified_roots == 0
            || prepared.candidate.account.tokens.verified_roots == 0;
        let blocked = prepared.baseline.account.tokens.unavailable
            || prepared.candidate.account.tokens.unavailable
            || prepared.baseline.account.tokens.estimated
            || prepared.candidate.account.tokens.estimated;
        if verified && !blocked {
            reasons.insert(RejectReason::UndefinedRatio);
        }
    }
    if tokens.unstable_draws > 0 {
        reasons.insert(RejectReason::UnstableDenominator);
    } else if tokens.draws > 0 && !tokens.passed {
        reasons.insert(RejectReason::TokenBoundNotPositive);
    }
}

fn push_cost_reasons(
    reasons: &mut BTreeSet<RejectReason>,
    prepared: &Prepared,
    cost: &CostJudgment,
    paired: bool,
) {
    if !paired {
        return;
    }
    if cost.provisional {
        reasons.insert(RejectReason::CostProvisional);
    }
    if cost.increased {
        reasons.insert(RejectReason::CostIncreased);
    }
    if cost.premium_increased {
        reasons.insert(RejectReason::PremiumIncreased);
    }
    if prepared.baseline.account.cost.subscription_pico_usd
        != prepared.candidate.account.cost.subscription_pico_usd
        || prepared.alternative.as_ref().is_some_and(|arm| {
            arm.account.cost.subscription_pico_usd
                != prepared.baseline.account.cost.subscription_pico_usd
        })
    {
        reasons.insert(RejectReason::SubscriptionChanged);
    }
}

fn quality_bound_holds(quality: &QualityJudgment) -> bool {
    quality
        .upper_bound_millionths
        .is_some_and(|bound| bound <= quality.margin_millionths)
}

fn quality_judgment(
    prepared: &Prepared,
    prereg: &Preregistration,
    paired: bool,
) -> QualityJudgment {
    if !paired {
        return QualityJudgment {
            method: QualityBoundMethod::ZeroEventClopperPearson,
            families: 0,
            observed_regressions: 0,
            critical_defects: 0,
            upper_bound_millionths: None,
            margin_millionths: prereg.margin_millionths,
            passed: false,
        };
    }
    let observed = observed_regressions(prepared);
    let critical = prepared
        .candidate
        .families
        .iter()
        .fold(0_u32, |sum, family| sum.saturating_add(family.critical));
    let families = u32::try_from(prepared.baseline.families.len()).unwrap_or(u32::MAX);
    let upper = if observed == 0 {
        paired_regression_upper_millionths(families)
    } else {
        None
    };
    let passed = observed == 0
        && critical == 0
        && upper.is_some_and(|bound| bound <= prereg.margin_millionths);
    QualityJudgment {
        method: QualityBoundMethod::ZeroEventClopperPearson,
        families,
        observed_regressions: observed,
        critical_defects: critical,
        upper_bound_millionths: upper,
        margin_millionths: prereg.margin_millionths,
        passed,
    }
}

fn observed_regressions(prepared: &Prepared) -> u32 {
    prepared
        .baseline
        .families
        .iter()
        .zip(prepared.candidate.families.iter())
        .filter(|(baseline, candidate)| baseline.verified && !candidate.verified)
        .count() as u32
}

fn regression_ids(prepared: &Prepared, paired: bool) -> Vec<String> {
    if !paired {
        return Vec::new();
    }
    prepared
        .baseline
        .families
        .iter()
        .zip(prepared.candidate.families.iter())
        .filter(|(baseline, candidate)| baseline.verified && !candidate.verified)
        .map(|(baseline, _)| baseline.id.clone())
        .collect()
}

fn token_judgment(
    prepared: &Prepared,
    prereg: &Preregistration,
    paired: bool,
    controls: &Controls,
) -> TokenJudgment {
    let empty = TokenJudgment {
        method: TokenBoundMethod::PairedFamilyResample,
        draws: 0,
        seed: prereg.resample_seed,
        families: 0,
        unstable_draws: 0,
        point_micro: None,
        lower_bound_micro: None,
        passed: false,
    };
    if !paired || !controls.tokenizer_ok {
        return empty;
    }
    if !usage_exact(&prepared.baseline) || !usage_exact(&prepared.candidate) {
        return TokenJudgment {
            families: family_count(&prepared.baseline),
            ..empty
        };
    }
    let baseline_tokens = u128::from(prepared.baseline.account.tokens.exact_tokens);
    let candidate_tokens = u128::from(prepared.candidate.account.tokens.exact_tokens);
    let baseline_verified = u128::from(prepared.baseline.account.tokens.verified_roots);
    let candidate_verified = u128::from(prepared.candidate.account.tokens.verified_roots);
    if baseline_verified == 0 || candidate_verified == 0 {
        return TokenJudgment {
            families: family_count(&prepared.baseline),
            ..empty
        };
    }
    let point = ratio_diff_micro(
        baseline_tokens,
        baseline_verified,
        candidate_tokens,
        candidate_verified,
    );
    let Some(point) = point else {
        return TokenJudgment {
            families: family_count(&prepared.baseline),
            ..empty
        };
    };
    let (lower, unstable) = resample_bound(prepared, prereg.resample_seed);
    let passed = unstable == 0 && lower.is_some_and(|bound| bound > 0);
    TokenJudgment {
        method: TokenBoundMethod::PairedFamilyResample,
        draws: TOKEN_RESAMPLE_DRAWS,
        seed: prereg.resample_seed,
        families: family_count(&prepared.baseline),
        unstable_draws: unstable,
        point_micro: Some(point),
        lower_bound_micro: lower,
        passed,
    }
}

fn usage_exact(arm: &ArmFacts) -> bool {
    arm.account.tokens.complete && !arm.account.tokens.estimated
}

fn family_count(arm: &ArmFacts) -> u32 {
    u32::try_from(arm.families.len()).unwrap_or(u32::MAX)
}

fn resample_bound(prepared: &Prepared, seed: u64) -> (Option<i128>, u32) {
    let families = &prepared.baseline.families;
    let candidate = &prepared.candidate.families;
    let n = families.len();
    if n == 0 || candidate.len() != n {
        return (None, 0);
    }
    let baseline_shared = u128::from(prepared.baseline.account.tokens.shared_tokens);
    let candidate_shared = u128::from(prepared.candidate.account.tokens.shared_tokens);
    let mut state = seed;
    let mut diffs = Vec::with_capacity(TOKEN_RESAMPLE_DRAWS as usize);
    let mut unstable = 0_u32;
    for _ in 0..TOKEN_RESAMPLE_DRAWS {
        let mut baseline_tokens = baseline_shared;
        let mut candidate_tokens = candidate_shared;
        let mut baseline_verified = 0_u128;
        let mut candidate_verified = 0_u128;
        for _ in 0..n {
            let index = (next_u64(&mut state) as usize) % n;
            baseline_tokens += u128::from(families[index].tokens);
            candidate_tokens += u128::from(candidate[index].tokens);
            baseline_verified += u128::from(families[index].verified);
            candidate_verified += u128::from(candidate[index].verified);
        }
        if baseline_verified == 0 || candidate_verified == 0 {
            unstable = unstable.saturating_add(1);
            continue;
        }
        match ratio_diff_micro(
            baseline_tokens,
            baseline_verified,
            candidate_tokens,
            candidate_verified,
        ) {
            Some(diff) => diffs.push(diff),
            None => return (None, unstable),
        }
    }
    if unstable > 0 || diffs.is_empty() {
        return (None, unstable);
    }
    diffs.sort_unstable();
    let rank = diffs.len() * usize::try_from(TOKEN_LOWER_TAIL_PERCENT).unwrap_or(0) / 100;
    (diffs.get(rank).copied(), unstable)
}

fn ratio_diff_micro(
    baseline_tokens: u128,
    baseline_verified: u128,
    candidate_tokens: u128,
    candidate_verified: u128,
) -> Option<i128> {
    let left = baseline_tokens.checked_mul(candidate_verified)?;
    let right = candidate_tokens.checked_mul(baseline_verified)?;
    let den = baseline_verified.checked_mul(candidate_verified)?;
    if den == 0 {
        return None;
    }
    let (negative, magnitude) = if left >= right {
        (false, left - right)
    } else {
        (true, right - left)
    };
    let scaled = magnitude.checked_mul(1_000_000)?;
    let rounded = scaled.checked_add(den / 2)? / den;
    let value = i128::try_from(rounded).ok()?;
    Some(if negative { -value } else { value })
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut mixed = *state;
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    mixed ^ (mixed >> 31)
}

fn cost_judgment(prepared: &Prepared, paired: bool) -> CostJudgment {
    let blank = CostJudgment {
        defined: false,
        provisional: false,
        increased: false,
        reduced: false,
        premium_increased: false,
        premium_reduced: false,
        allowed: false,
    };
    if !paired {
        return blank;
    }
    let baseline = &prepared.baseline.account;
    let candidate = &prepared.candidate.account;
    let provisional = baseline.cost.provisional
        || candidate.cost.provisional
        || prepared
            .alternative
            .as_ref()
            .is_some_and(|arm| arm.account.cost.provisional);
    let defined = baseline.tokens.verified_roots > 0 && candidate.tokens.verified_roots > 0;
    if !defined || provisional {
        return CostJudgment {
            defined,
            provisional,
            ..blank
        };
    }
    let increased = per_root_gt(
        candidate.cost.settled_pico_usd,
        candidate.tokens.verified_roots,
        baseline.cost.settled_pico_usd,
        baseline.tokens.verified_roots,
    );
    let reduced = per_root_gt(
        baseline.cost.settled_pico_usd,
        baseline.tokens.verified_roots,
        candidate.cost.settled_pico_usd,
        candidate.tokens.verified_roots,
    );
    let premium_increased = premium_gt(candidate, baseline);
    let premium_reduced = premium_gt(baseline, candidate);
    let subscription_same = baseline.cost.subscription_pico_usd
        == candidate.cost.subscription_pico_usd
        && prepared.alternative.as_ref().is_none_or(|arm| {
            arm.account.cost.subscription_pico_usd == baseline.cost.subscription_pico_usd
        });
    let allowed = !increased && !premium_increased && subscription_same;
    CostJudgment {
        defined: true,
        provisional: false,
        increased,
        reduced,
        premium_increased,
        premium_reduced,
        allowed,
    }
}

fn per_root_gt(left: u64, left_roots: u32, right: u64, right_roots: u32) -> bool {
    u128::from(left) * u128::from(right_roots) > u128::from(right) * u128::from(left_roots)
}

fn premium_gt(left: &ArmAccount, right: &ArmAccount) -> bool {
    let left_map = premium_map(&left.cost.premium);
    let right_map = premium_map(&right.cost.premium);
    let mut buckets = BTreeSet::new();
    buckets.extend(left_map.keys().cloned());
    buckets.extend(right_map.keys().cloned());
    buckets.into_iter().any(|bucket| {
        per_root_gt(
            left_map.get(&bucket).copied().unwrap_or(0),
            left.tokens.verified_roots,
            right_map.get(&bucket).copied().unwrap_or(0),
            right.tokens.verified_roots,
        )
    })
}

fn premium_map(items: &[PremiumTotal]) -> BTreeMap<String, u64> {
    items
        .iter()
        .map(|item| (item.bucket.clone(), item.units))
        .collect()
}

fn shorter_output(prepared: &Prepared, paired: bool, tokens_passed: bool) -> bool {
    if !paired || tokens_passed {
        return false;
    }
    let baseline = &prepared.baseline.account.tokens;
    let candidate = &prepared.candidate.account.tokens;
    if !baseline.complete
        || !candidate.complete
        || candidate.output_tokens >= baseline.output_tokens
    {
        return false;
    }
    let cache_pressure = baseline.cache_known
        && candidate.cache_known
        && (candidate.cache_read_tokens < baseline.cache_read_tokens
            || candidate.cache_write_tokens > baseline.cache_write_tokens);
    cache_pressure
        || candidate.retry_tokens > baseline.retry_tokens
        || candidate.read_tokens > baseline.read_tokens
}

fn speed_judgment(
    prepared: &Prepared,
    prereg: &Preregistration,
    claim: &MeasurementClaim,
    paired: bool,
) -> PerformanceJudgment {
    let mut judgment = PerformanceJudgment {
        surface: claim.speed_surface,
        repeated: false,
        median_delta_ms: None,
        best_delta_ms: None,
        noise_ms: prereg.profile.noise_ms,
        supported: false,
    };
    if !paired {
        return judgment;
    }
    let noise = i64::try_from(prereg.profile.noise_ms).unwrap_or(i64::MAX);
    let mut deltas = Vec::new();
    let mut best = i64::MIN;
    let mut repeated = true;
    for (baseline, candidate) in prepared
        .baseline
        .families
        .iter()
        .zip(prepared.candidate.families.iter())
    {
        if baseline.reps.len() < 2 || candidate.reps.len() < 2 {
            repeated = false;
            break;
        }
        let base_median = upper_median(&mut metric_values(&baseline.reps, claim.speed_surface));
        let candidate_values = metric_values(&candidate.reps, claim.speed_surface);
        let cand_median = upper_median(&mut candidate_values.clone());
        let cand_best = candidate_values.iter().copied().min().unwrap_or(0);
        let delta = i64::try_from(base_median).unwrap_or(i64::MAX)
            - i64::try_from(cand_median).unwrap_or(i64::MAX);
        let best_delta = i64::try_from(base_median).unwrap_or(i64::MAX)
            - i64::try_from(cand_best).unwrap_or(i64::MAX);
        deltas.push(delta);
        best = best.max(best_delta);
    }
    if !repeated || deltas.is_empty() {
        return judgment;
    }
    let median = lower_median(&mut deltas);
    let resources_clear = prepared.baseline.account.resources.cap_violations == 0
        && prepared.candidate.account.resources.cap_violations == 0;
    let illusion = median <= noise && best > noise;
    judgment.repeated = true;
    judgment.median_delta_ms = Some(median);
    judgment.best_delta_ms = Some(best);
    judgment.supported = claim.speedup
        && median > noise
        && !illusion
        && resources_clear
        && thermal_comparable(prepared);
    judgment
}

fn metric_values(reps: &[RepMetric], surface: SpeedSurface) -> Vec<u64> {
    reps.iter()
        .map(|rep| match surface {
            SpeedSurface::EndToEnd => rep.end_to_end,
            SpeedSurface::ActiveExecution => rep.active,
            SpeedSurface::ColdStart => rep.cold,
        })
        .collect()
}

fn upper_median(values: &mut [u64]) -> u64 {
    values.sort_unstable();
    values[values.len() / 2]
}

fn lower_median(values: &mut [i64]) -> i64 {
    values.sort_unstable();
    let len = values.len();
    if len.is_multiple_of(2) {
        values[len / 2 - 1]
    } else {
        values[len / 2]
    }
}

fn best_attempt_claim(
    prepared: &Prepared,
    claim: &MeasurementClaim,
    speed: &PerformanceJudgment,
) -> bool {
    if claim.used_best_attempt {
        return true;
    }
    if claim.speedup
        && speed.repeated
        && speed
            .median_delta_ms
            .is_some_and(|median| median <= i64::try_from(speed.noise_ms).unwrap_or(i64::MAX))
        && speed
            .best_delta_ms
            .is_some_and(|best| best > i64::try_from(speed.noise_ms).unwrap_or(i64::MAX))
    {
        return true;
    }
    cherry_picked_tokens(&prepared.candidate, claim.candidate_tokens)
}

fn cherry_picked_tokens(arm: &ArmFacts, claimed: u64) -> bool {
    let mut saw_ok = false;
    let mut saw_bad = false;
    let mut best: Option<u64> = None;
    for attempt in &arm.attempts {
        if attempt.ok {
            saw_ok = true;
            if attempt.exact {
                best = Some(best.map_or(attempt.tokens, |current| current.min(attempt.tokens)));
            }
        } else {
            saw_bad = true;
        }
    }
    let exact = arm.account.tokens.exact_tokens;
    saw_ok && saw_bad && best.is_some_and(|best| claimed == best && best != exact)
}

fn claim_matches(
    claim: &MeasurementClaim,
    decision: PromotionDecision,
    tokens: &TokenJudgment,
    cost: &CostJudgment,
    speed: &PerformanceJudgment,
    prepared: &Prepared,
) -> bool {
    let candidate = &prepared.candidate.account;
    !claim.used_best_attempt
        && claim.promote == decision.is_promoted()
        && claim.token_savings == tokens.passed
        && claim.cost_savings == cost.reduced
        && claim.speedup == speed.supported
        && claim.candidate_tokens == candidate.tokens.exact_tokens
        && claim.candidate_verified == u64::from(candidate.tokens.verified_roots)
        && claim.first_try_successes == candidate.rates.first_try_successes
        && claim.within_budget_successes == candidate.rates.within_budget_successes
        && claim.consistent_families == candidate.rates.consistent_families
}

fn pins_match(prepared: &Prepared) -> bool {
    let variable = prepared.request.preregistration.variable;
    same_pin(&prepared.baseline.pin, &prepared.candidate.pin, variable)
        && prepared
            .alternative
            .as_ref()
            .is_none_or(|arm| same_pin(&prepared.baseline.pin, &arm.pin, variable))
}

fn same_pin(left: &ComparisonPin, right: &ComparisonPin, variable: PinVariable) -> bool {
    (variable == PinVariable::HarnessRevision || left.harness_revision == right.harness_revision)
        && (variable == PinVariable::Permissions || left.permissions == right.permissions)
        && (variable == PinVariable::Model || left.model == right.model)
        && (variable == PinVariable::Effort || left.effort == right.effort)
        && (variable == PinVariable::Rubric || left.rubric == right.rubric)
        && (variable == PinVariable::Budget || left.budget == right.budget)
        && (variable == PinVariable::InitialState || left.initial_state == right.initial_state)
        && (variable == PinVariable::Suite || left.suite == right.suite)
        && (variable == PinVariable::SeedSet || left.seed_set == right.seed_set)
        && (variable == PinVariable::Hardware || left.hardware == right.hardware)
        && (variable == PinVariable::Toolchain || left.toolchain == right.toolchain)
        && (variable == PinVariable::Providers || left.providers == right.providers)
        && (variable == PinVariable::AccountPolicy || left.account_policy == right.account_policy)
        && (variable == PinVariable::Tokenizer
            || (left.tokenizer == right.tokenizer && left.tokenizer_mode == right.tokenizer_mode))
}

fn tokenizer_comparable(prepared: &Prepared) -> bool {
    let mut pins = vec![&prepared.baseline.pin, &prepared.candidate.pin];
    if let Some(alternative) = &prepared.alternative {
        pins.push(&alternative.pin);
    }
    pins.iter()
        .all(|pin| pin.tokenizer_mode == TokenizerMode::Canonical)
        && pins
            .windows(2)
            .all(|pair| pair[0].tokenizer == pair[1].tokenizer)
}

fn order_randomized(prepared: &Prepared) -> bool {
    let mut seeds = vec![prepared.baseline.order_seed, prepared.candidate.order_seed];
    if let Some(alternative) = &prepared.alternative {
        seeds.push(alternative.order_seed);
    }
    seeds.iter().all(|seed| *seed != 0)
        && seeds.iter().collect::<BTreeSet<_>>().len() == seeds.len()
}

fn thermal_comparable(prepared: &Prepared) -> bool {
    let stratum = prepared.request.preregistration.stratum;
    if !arm_thermal(&prepared.baseline, stratum) || !arm_thermal(&prepared.candidate, stratum) {
        return false;
    }
    if prepared
        .alternative
        .as_ref()
        .is_some_and(|arm| !arm_thermal(arm, stratum))
    {
        return false;
    }
    match stratum {
        ThermalStratum::Cold => true,
        ThermalStratum::Warm => {
            prepared.baseline.warmup == prepared.candidate.warmup
                && prepared
                    .alternative
                    .as_ref()
                    .is_none_or(|arm| arm.warmup == prepared.baseline.warmup)
        }
    }
}

fn arm_thermal(arm: &ArmFacts, stratum: ThermalStratum) -> bool {
    match stratum {
        ThermalStratum::Cold => arm.warmup.is_none() && arm.thermal_ok,
        ThermalStratum::Warm => arm.warmup.is_some() && arm.thermal_ok,
    }
}

fn pair_facts(baseline: &ArmFacts, other: &ArmFacts) -> bool {
    if baseline.families.len() != other.families.len() {
        return false;
    }
    baseline
        .families
        .iter()
        .zip(other.families.iter())
        .all(|(left, right)| {
            left.id == right.id
                && left.input_sha256 == right.input_sha256
                && left.seeds == right.seeds
        })
}

fn clean_request(request: &MeasurementRequest) -> Result<MeasurementRequest, MeasurementError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(MeasurementError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(MeasurementError::BlankRevision)?;
    let preregistration = clean_preregistration(&request.preregistration)?;
    let baseline = clean_arm(&request.baseline)?;
    let candidate = clean_arm(&request.candidate)?;
    let alternative = request.alternative.as_ref().map(clean_arm).transpose()?;
    Ok(MeasurementRequest {
        schema_version: request.schema_version,
        root_task_id: request.root_task_id,
        revision,
        preregistration,
        baseline,
        candidate,
        alternative,
    })
}

fn clean_preregistration(prereg: &Preregistration) -> Result<Preregistration, MeasurementError> {
    if prereg.margin_millionths == 0
        || prereg.margin_millionths > DEFAULT_DETECTION_MARGIN_MILLIONTHS
    {
        return Err(MeasurementError::MarginOutOfRange {
            margin_millionths: prereg.margin_millionths,
        });
    }
    if prereg.attempt_budget == 0 {
        return Err(MeasurementError::ZeroAttemptBudget);
    }
    Ok(Preregistration {
        workload: required_field(&prereg.workload, "workload")?,
        slice: required_field(&prereg.slice, "slice")?,
        stopping_rule: required_field(&prereg.stopping_rule, "stopping_rule")?,
        endpoint: prereg.endpoint,
        attempt_budget: prereg.attempt_budget,
        margin_millionths: prereg.margin_millionths,
        savings: prereg.savings,
        stratum: prereg.stratum,
        variable: prereg.variable,
        mechanism: prereg.mechanism,
        profile: prereg.profile,
        resample_seed: prereg.resample_seed,
    })
}

fn clean_arm(arm: &MeasuredArm) -> Result<MeasuredArm, MeasurementError> {
    if arm.families.is_empty() {
        return Err(MeasurementError::NoFamilies);
    }
    if arm.pin.tokenizer_mode == TokenizerMode::Canonical && arm.pin.hidden_tokens.is_some() {
        return Err(MeasurementError::HiddenOnCanonical);
    }
    let mut seen_requests = BTreeSet::new();
    let mut shared_requests = Vec::new();
    for request in &arm.shared_requests {
        shared_requests.push(clean_request_row(request, true, &mut seen_requests)?);
    }
    let mut families = Vec::new();
    let mut seen_families = BTreeSet::new();
    for family in &arm.families {
        families.push(clean_family(
            family,
            &mut seen_families,
            &mut seen_requests,
        )?);
    }
    families.sort_by(|left, right| left.id.cmp(&right.id));
    shared_requests.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(MeasuredArm {
        pin: clean_pin(&arm.pin)?,
        final_revision: required_field(&arm.final_revision, "final_revision")?,
        order_seed: arm.order_seed,
        isolated: arm.isolated,
        warmup: arm.warmup,
        subscription_pico_usd: arm.subscription_pico_usd,
        shared_requests,
        families,
    })
}

fn clean_pin(pin: &ComparisonPin) -> Result<ComparisonPin, MeasurementError> {
    Ok(ComparisonPin {
        harness_revision: required_field(&pin.harness_revision, "harness_revision")?,
        permissions: required_field(&pin.permissions, "permissions")?,
        model: required_field(&pin.model, "model")?,
        effort: required_field(&pin.effort, "effort")?,
        rubric: required_field(&pin.rubric, "rubric")?,
        budget: required_field(&pin.budget, "budget")?,
        initial_state: required_field(&pin.initial_state, "initial_state")?,
        suite: required_field(&pin.suite, "suite")?,
        seed_set: required_field(&pin.seed_set, "seed_set")?,
        hardware: required_field(&pin.hardware, "hardware")?,
        toolchain: required_field(&pin.toolchain, "toolchain")?,
        providers: required_field(&pin.providers, "providers")?,
        account_policy: required_field(&pin.account_policy, "account_policy")?,
        tokenizer: required_field(&pin.tokenizer, "tokenizer")?,
        tokenizer_mode: pin.tokenizer_mode,
        hidden_tokens: pin.hidden_tokens,
    })
}

fn clean_family(
    family: &MeasuredFamily,
    seen_families: &mut BTreeSet<String>,
    seen_requests: &mut BTreeSet<String>,
) -> Result<MeasuredFamily, MeasurementError> {
    let id = slug(&family.id, MeasurementIdKind::Family)?;
    if !seen_families.insert(id.clone()) {
        return Err(MeasurementError::DuplicateId {
            kind: MeasurementIdKind::Family,
            id,
        });
    }
    if family.attempts.is_empty() {
        return Err(MeasurementError::NoAttempts { family: id });
    }
    if family.seeds.is_empty() {
        return Err(MeasurementError::NoSeeds { family: id });
    }
    let mut seen_seeds = BTreeSet::new();
    for seed in &family.seeds {
        if !seen_seeds.insert(*seed) {
            return Err(MeasurementError::DuplicateId {
                kind: MeasurementIdKind::Seed,
                id: seed.to_string(),
            });
        }
    }
    let mut attempts = Vec::new();
    let mut seen_attempts = BTreeSet::new();
    for attempt in &family.attempts {
        if attempt.repetition == 0 {
            return Err(MeasurementError::RepetitionIndex { family: id });
        }
        if attempt.index == 0 {
            return Err(MeasurementError::AttemptIndex { family: id });
        }
        if !seen_attempts.insert((attempt.repetition, attempt.index)) {
            return Err(MeasurementError::DuplicateAttempt { family: id });
        }
        let mut requests = Vec::new();
        for request in &attempt.requests {
            requests.push(clean_request_row(request, false, seen_requests)?);
        }
        requests.sort_by(|left, right| left.id.cmp(&right.id));
        attempts.push(MeasuredAttempt {
            repetition: attempt.repetition,
            index: attempt.index,
            outcome: MeasuredOutcome {
                verified: attempt.outcome.verified,
                mandatory_met: attempt.outcome.mandatory_met,
                critical_defects: attempt.outcome.critical_defects,
                evidence_revision: attempt.outcome.evidence_revision.trim().to_string(),
            },
            requests,
            trace: attempt.trace.clone(),
            resources: attempt.resources,
        });
    }
    attempts.sort_by(|left, right| {
        left.repetition
            .cmp(&right.repetition)
            .then(left.index.cmp(&right.index))
    });
    Ok(MeasuredFamily {
        id,
        input_sha256: family.input_sha256,
        seeds: seen_seeds.into_iter().collect(),
        cancelled: family.cancelled,
        attempts,
    })
}

fn clean_request_row(
    request: &ModelRequest,
    shared: bool,
    seen: &mut BTreeSet<String>,
) -> Result<ModelRequest, MeasurementError> {
    let id = slug(&request.id, MeasurementIdKind::Request)?;
    if !seen.insert(id.clone()) {
        return Err(MeasurementError::DuplicateId {
            kind: MeasurementIdKind::Request,
            id,
        });
    }
    if request.samples.is_empty() {
        return Err(MeasurementError::EmptySamples { request: id });
    }
    if request.observers.is_empty() {
        return Err(MeasurementError::EmptyObservers { request: id });
    }
    let mut observers = BTreeSet::new();
    for observer in &request.observers {
        let observer = slug(observer, MeasurementIdKind::Observer)?;
        if !observers.insert(observer.clone()) {
            return Err(MeasurementError::DuplicateId {
                kind: MeasurementIdKind::Observer,
                id: observer,
            });
        }
    }
    let rule = match (&request.rule, shared) {
        (Some(rule), true) => Some(slug(rule, MeasurementIdKind::Rule)?),
        (None, true) => return Err(MeasurementError::MissingSharedRule { request: id }),
        (Some(_), false) => return Err(MeasurementError::UnexpectedRule { request: id }),
        (None, false) => None,
    };
    if !request.premium_known && !request.premium.is_empty() {
        return Err(MeasurementError::ContradictoryPremium { request: id });
    }
    let mut premium = BTreeMap::new();
    for charge in &request.premium {
        let bucket = slug(&charge.bucket, MeasurementIdKind::Bucket)?;
        if charge.units == 0 {
            return Err(MeasurementError::ZeroPremium { request: id });
        }
        if premium.insert(bucket.clone(), charge.units).is_some() {
            return Err(MeasurementError::DuplicateId {
                kind: MeasurementIdKind::Bucket,
                id: bucket,
            });
        }
    }
    let mut samples = request.samples.clone();
    let cumulative = samples[0].cumulative;
    let mut sequences = BTreeSet::new();
    for sample in &samples {
        if sample.cumulative != cumulative {
            return Err(MeasurementError::MixedStream { request: id });
        }
        if !same_layout(&samples[0], sample) {
            return Err(MeasurementError::MixedLayout { request: id });
        }
        if !sequences.insert(sample.sequence) {
            return Err(MeasurementError::DuplicateSequence { request: id });
        }
    }
    samples.sort_by_key(|sample| sample.sequence);
    Ok(ModelRequest {
        id,
        kind: request.kind,
        observers: observers.into_iter().collect(),
        rule,
        samples,
        cache: request.cache,
        charge: request.charge,
        premium: premium
            .into_iter()
            .map(|(bucket, units)| PremiumCharge { bucket, units })
            .collect(),
        premium_known: request.premium_known,
        local_output_bytes: request.local_output_bytes,
        stored_evidence_bytes: request.stored_evidence_bytes,
        prompt_occupancy: request.prompt_occupancy,
        tool_response_bytes: request.tool_response_bytes,
    })
}

fn facts(arm: &MeasuredArm, prereg: &Preregistration) -> Result<ArmFacts, MeasurementError> {
    let mut fold = TokenFold::default();
    let mut premium = BTreeMap::new();
    let mut families = Vec::new();
    let mut attempts = Vec::new();
    let mut walls = Vec::new();
    let mut rss = Vec::new();
    let mut colds = Vec::new();
    let mut actives = Vec::new();
    let mut waits = Vec::new();
    let mut violations = 0_u32;
    let mut thermal_ok = true;
    let mut rates = RateFold::default();
    for request in &arm.shared_requests {
        absorb_request(&mut fold, &mut premium, request, true)?;
        if !cache_fits(prereg.stratum, request.cache) {
            thermal_ok = false;
        }
    }
    for family in &arm.families {
        let mut family_tokens = 0_u64;
        let mut family_exact = true;
        let mut critical = 0_u32;
        let mut attempt_rows = Vec::new();
        for attempt in &family.attempts {
            let mut attempt_tokens = 0_u64;
            let mut attempt_exact = true;
            for request in &attempt.requests {
                let parts = absorb_request(&mut fold, &mut premium, request, false)?;
                if !cache_fits(prereg.stratum, request.cache) {
                    thermal_ok = false;
                }
                match parts.total {
                    Logical::Exact(value) => attempt_tokens = add_u64(attempt_tokens, value)?,
                    Logical::Estimated(_) | Logical::Unavailable => attempt_exact = false,
                }
            }
            if attempt_exact {
                family_tokens = add_u64(family_tokens, attempt_tokens)?;
            } else {
                family_exact = false;
            }
            critical = add_u32(critical, attempt.outcome.critical_defects)?;
            let ok = attempt_succeeds(attempt, &arm.final_revision);
            attempt_rows.push((attempt, ok));
            attempts.push(AttemptTokens {
                ok,
                exact: attempt_exact,
                tokens: attempt_tokens,
            });
        }
        let runs = run_groups(&attempt_rows);
        let mut reps = Vec::new();
        for run in &runs {
            let metric = rollup(run, prereg, &mut violations)?;
            if !cold_start_fits(prereg.stratum, metric.cold, metric.saw_first) {
                thermal_ok = false;
            }
            walls.push(metric.wall);
            rss.push(metric.rss);
            colds.push(metric.cold);
            actives.push(metric.active);
            waits.push(metric.wait);
            reps.push(RepMetric {
                end_to_end: metric.wall,
                active: metric.active,
                cold: metric.cold,
            });
        }
        let pattern = pattern_of(&attempt_rows, prereg.attempt_budget);
        let cancelled = family.cancelled;
        let clean = !cancelled && critical == 0;
        let verified = clean
            && match prereg.endpoint {
                QualityEndpoint::FirstTry => pattern.first_try,
                QualityEndpoint::WithinAttemptBudget => pattern.within_budget,
                QualityEndpoint::ConsistentTrials => pattern.all_succeeded && pattern.repeated,
            };
        if !cancelled && pattern.first_try {
            rates.first_try = add_u32(rates.first_try, 1)?;
        }
        if !cancelled && pattern.within_budget {
            rates.within_budget = add_u32(rates.within_budget, 1)?;
        }
        if pattern.repeated {
            rates.repeated = add_u32(rates.repeated, 1)?;
            if !cancelled && pattern.consistent {
                rates.consistent = add_u32(rates.consistent, 1)?;
            }
        }
        rates.failed_attempts = add_u32(rates.failed_attempts, pattern.failed)?;
        families.push(FamilyInfo {
            id: family.id.clone(),
            input_sha256: family.input_sha256,
            seeds: family.seeds.clone(),
            verified,
            critical,
            tokens: if family_exact { family_tokens } else { 0 },
            reps,
        });
    }
    if !walls.is_empty() {
        violations = add_u32(violations, p95_breach(&walls, prereg.profile.p95_wall_ms)?)?;
        violations = add_u32(violations, p95_breach(&rss, prereg.profile.p95_rss_bytes)?)?;
    }
    let premium_known = if fold.cache_seen {
        fold.premium_known
    } else {
        true
    };
    let settled_pico_usd = fold.settled;
    let unsettled_pico_usd = fold.unsettled;
    let provisional = fold.provisional || !premium_known;
    let account = ArmAccount {
        tokens: fold.into_tokens(
            &arm.pin,
            rates.failed_attempts,
            u32::try_from(families.len()).unwrap_or(u32::MAX),
            families.iter().filter(|family| family.verified).count() as u32,
        )?,
        rates: RateAccount {
            first_try_successes: rates.first_try,
            within_budget_successes: rates.within_budget,
            consistent_families: rates.consistent,
            repeated_families: rates.repeated,
            families: u32::try_from(families.len()).unwrap_or(u32::MAX),
        },
        resources: resource_account(&walls, &rss, &colds, &actives, &waits, violations),
        cost: CostAccount {
            settled_pico_usd,
            unsettled_pico_usd,
            provisional,
            premium_known,
            premium: premium
                .into_iter()
                .map(|(bucket, units)| PremiumTotal { bucket, units })
                .collect(),
            subscription_pico_usd: arm.subscription_pico_usd,
        },
    };
    Ok(ArmFacts {
        account,
        families,
        attempts,
        thermal_ok,
        warmup: arm.warmup,
        pin: arm.pin.clone(),
        order_seed: arm.order_seed,
        isolated: arm.isolated,
    })
}

struct Pattern {
    first_try: bool,
    within_budget: bool,
    consistent: bool,
    all_succeeded: bool,
    repeated: bool,
    failed: u32,
}

fn pattern_of(attempts: &[(&MeasuredAttempt, bool)], budget: u32) -> Pattern {
    let runs = run_groups(attempts);
    let first_try = !runs.is_empty()
        && runs
            .iter()
            .all(|run| run.iter().any(|(attempt, ok)| attempt.index == 1 && *ok));
    let within_budget = !runs.is_empty()
        && runs.iter().all(|run| {
            run.iter()
                .any(|(attempt, ok)| attempt.index <= budget && *ok)
        });
    let repeated = attempts.len() >= 2 || runs.len() >= 2;
    let first_ok = attempts.first().is_some_and(|(_, ok)| *ok);
    let consistent = repeated && attempts.iter().all(|(_, ok)| *ok == first_ok);
    let all_succeeded = !attempts.is_empty() && attempts.iter().all(|(_, ok)| *ok);
    let failed = attempts.iter().filter(|(_, ok)| !*ok).count() as u32;
    Pattern {
        first_try,
        within_budget,
        consistent,
        all_succeeded,
        repeated,
        failed,
    }
}

fn run_groups<'a>(
    attempts: &[(&'a MeasuredAttempt, bool)],
) -> Vec<Vec<(&'a MeasuredAttempt, bool)>> {
    let mut runs: Vec<Vec<(&MeasuredAttempt, bool)>> = Vec::new();
    for row in attempts {
        if runs
            .last()
            .is_some_and(|run| run[0].0.repetition == row.0.repetition)
        {
            runs.last_mut().expect("run exists").push(*row);
        } else {
            runs.push(vec![*row]);
        }
    }
    runs
}

struct Rollup {
    wall: u64,
    rss: u64,
    cold: u64,
    active: u64,
    wait: u64,
    saw_first: bool,
}

fn rollup(
    run: &[(&MeasuredAttempt, bool)],
    prereg: &Preregistration,
    violations: &mut u32,
) -> Result<Rollup, MeasurementError> {
    let mut wall = 0_u64;
    let mut cpu = 0_u64;
    let mut rss = 0_u64;
    let mut storage = 0_u64;
    let mut active = 0_u64;
    let mut wait = 0_u64;
    let mut tools = 0_u32;
    let mut retries = 0_u32;
    let mut turns = 0_u32;
    let mut depth = 0_u32;
    let mut pending = 0_u32;
    let mut leases = 0_u32;
    let mut cold = 0_u64;
    let mut saw_first = false;
    for (attempt, _) in run {
        let sample = attempt.resources;
        wall = add_u64(wall, sample.wall_ms)?;
        cpu = add_u64(cpu, sample.cpu_ms)?;
        rss = rss.max(sample.peak_rss_bytes);
        storage = add_u64(storage, sample.storage_growth_bytes)?;
        active = add_u64(active, sample.active_execution_ms)?;
        wait = add_u64(wait, sample.provider_wait_ms)?;
        tools = add_u32(tools, sample.tool_calls)?;
        retries = add_u32(retries, sample.retries)?;
        turns = add_u32(turns, sample.turn_starts)?;
        depth = depth.max(sample.depth);
        pending = pending.max(sample.pending_reservations);
        leases = leases.max(sample.active_leases);
        if attempt.index == 1 {
            cold = sample.cold_start_ms;
            saw_first = true;
        }
    }
    *violations = add_u32(
        *violations,
        cap_hits(
            &RunCaps {
                wall,
                cpu,
                rss,
                storage,
                tools,
                retries,
                turns,
                depth,
                pending,
                leases,
            },
            &prereg.profile,
        )?,
    )?;
    Ok(Rollup {
        wall,
        rss,
        cold,
        active,
        wait,
        saw_first,
    })
}

struct RunCaps {
    wall: u64,
    cpu: u64,
    rss: u64,
    storage: u64,
    tools: u32,
    retries: u32,
    turns: u32,
    depth: u32,
    pending: u32,
    leases: u32,
}

fn cap_hits(run: &RunCaps, profile: &ResourceProfile) -> Result<u32, MeasurementError> {
    let mut hits = 0_u32;
    if run.wall > profile.max_wall_ms {
        hits = add_u32(hits, 1)?;
    }
    if run.cpu > profile.max_cpu_ms {
        hits = add_u32(hits, 1)?;
    }
    if run.rss > profile.max_rss_bytes {
        hits = add_u32(hits, 1)?;
    }
    if run.storage > profile.max_storage_growth_bytes {
        hits = add_u32(hits, 1)?;
    }
    if run.tools > profile.max_tool_calls {
        hits = add_u32(hits, 1)?;
    }
    if run.retries > profile.max_retries {
        hits = add_u32(hits, 1)?;
    }
    if run.turns > profile.max_turn_starts {
        hits = add_u32(hits, 1)?;
    }
    if run.depth > profile.max_depth {
        hits = add_u32(hits, 1)?;
    }
    if run.pending > profile.max_pending_reservations {
        hits = add_u32(hits, 1)?;
    }
    if run.leases > profile.max_active_leases {
        hits = add_u32(hits, 1)?;
    }
    Ok(hits)
}

fn p95_breach(values: &[u64], target: u64) -> Result<u32, MeasurementError> {
    let mut sorted = values.to_vec();
    let found = percentile(&mut sorted, 95, 100);
    if found > target { Ok(1) } else { Ok(0) }
}

fn resource_account(
    walls: &[u64],
    rss: &[u64],
    colds: &[u64],
    actives: &[u64],
    waits: &[u64],
    violations: u32,
) -> ResourceAccount {
    let mut walls = walls.to_vec();
    let mut rss = rss.to_vec();
    let mut colds = colds.to_vec();
    let mut actives = actives.to_vec();
    let mut waits = waits.to_vec();
    ResourceAccount {
        runs: u32::try_from(walls.len()).unwrap_or(u32::MAX),
        cap_violations: violations,
        p50_wall_ms: percentile(&mut walls, 50, 100),
        p95_wall_ms: percentile(&mut walls, 95, 100),
        p95_rss_bytes: percentile(&mut rss, 95, 100),
        p95_cold_start_ms: percentile(&mut colds, 95, 100),
        p50_active_ms: percentile(&mut actives, 50, 100),
        p50_wait_ms: percentile(&mut waits, 50, 100),
    }
}

fn percentile(values: &mut [u64], numerator: usize, denominator: usize) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let rank = numerator
        .saturating_mul(values.len())
        .div_ceil(denominator)
        .saturating_sub(1);
    values[rank.min(values.len() - 1)]
}

fn cache_fits(stratum: ThermalStratum, cache: CacheStatus) -> bool {
    match stratum {
        ThermalStratum::Cold => matches!(cache, CacheStatus::Miss | CacheStatus::Created),
        ThermalStratum::Warm => !matches!(cache, CacheStatus::Unknown),
    }
}

fn cold_start_fits(stratum: ThermalStratum, cold_start: u64, saw_first: bool) -> bool {
    match stratum {
        ThermalStratum::Cold => saw_first && cold_start > 0,
        ThermalStratum::Warm => cold_start == 0,
    }
}

fn attempt_succeeds(attempt: &MeasuredAttempt, final_revision: &str) -> bool {
    attempt.outcome.verified
        && attempt.outcome.mandatory_met
        && attempt.outcome.critical_defects == 0
        && attempt.outcome.evidence_revision == final_revision
}

#[derive(Default)]
struct RateFold {
    first_try: u32,
    within_budget: u32,
    consistent: u32,
    repeated: u32,
    failed_attempts: u32,
}

#[derive(Default)]
struct TokenFold {
    family_tokens: u64,
    shared_tokens: u64,
    estimated_tokens: u64,
    any_estimated: bool,
    any_unavailable: bool,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    cache_known: bool,
    cache_seen: bool,
    retry_tokens: u64,
    read_tokens: u64,
    setup_tokens: u64,
    maintenance_tokens: u64,
    amortization_tokens: u64,
    local_output_bytes: u64,
    stored_evidence_bytes: u64,
    prompt_occupancy_tokens: u64,
    tool_response_bytes: u64,
    settled: u64,
    unsettled: u64,
    provisional: bool,
    premium_known: bool,
}

impl TokenFold {
    fn into_tokens(
        self,
        pin: &ComparisonPin,
        failed_attempts: u32,
        attempted: u32,
        verified: u32,
    ) -> Result<TokenAccount, MeasurementError> {
        Ok(TokenAccount {
            exact_tokens: add_u64(self.family_tokens, self.shared_tokens)?,
            estimated_tokens: self.estimated_tokens,
            family_tokens: self.family_tokens,
            shared_tokens: self.shared_tokens,
            output_tokens: self.output_tokens,
            cache_read_tokens: self.cache_read_tokens,
            cache_write_tokens: self.cache_write_tokens,
            retry_tokens: self.retry_tokens,
            read_tokens: self.read_tokens,
            setup_tokens: self.setup_tokens,
            maintenance_tokens: self.maintenance_tokens,
            amortization_tokens: self.amortization_tokens,
            local_output_bytes: self.local_output_bytes,
            stored_evidence_bytes: self.stored_evidence_bytes,
            prompt_occupancy_tokens: self.prompt_occupancy_tokens,
            tool_response_bytes: self.tool_response_bytes,
            hidden_tokens: pin.hidden_tokens,
            complete: !self.any_estimated && !self.any_unavailable,
            estimated: self.any_estimated,
            unavailable: self.any_unavailable,
            cache_known: self.cache_seen && self.cache_known,
            attempted_roots: attempted,
            verified_roots: verified,
            failed_attempts,
        })
    }
}

fn absorb_request(
    fold: &mut TokenFold,
    premium: &mut BTreeMap<String, u64>,
    request: &ModelRequest,
    shared: bool,
) -> Result<LogicalParts, MeasurementError> {
    if !fold.cache_seen {
        fold.cache_known = true;
        fold.premium_known = true;
        fold.cache_seen = true;
    }
    let parts = reconcile(request)?;
    match parts.total {
        Logical::Exact(value) => {
            if shared {
                fold.shared_tokens = add_u64(fold.shared_tokens, value)?;
            } else {
                fold.family_tokens = add_u64(fold.family_tokens, value)?;
            }
            add_breakout(fold, request.kind, value)?;
        }
        Logical::Estimated(value) => {
            fold.estimated_tokens = add_u64(fold.estimated_tokens, value)?;
            fold.any_estimated = true;
        }
        Logical::Unavailable => fold.any_unavailable = true,
    }
    if let Logical::Exact(value) = parts.output {
        fold.output_tokens = add_u64(fold.output_tokens, value)?;
    }
    if parts.cache_known {
        if let Logical::Exact(value) = parts.cache_read {
            fold.cache_read_tokens = add_u64(fold.cache_read_tokens, value)?;
        }
        if let Logical::Exact(value) = parts.cache_write {
            fold.cache_write_tokens = add_u64(fold.cache_write_tokens, value)?;
        }
    } else {
        fold.cache_known = false;
    }
    fold.local_output_bytes = add_u64(fold.local_output_bytes, request.local_output_bytes)?;
    fold.stored_evidence_bytes =
        add_u64(fold.stored_evidence_bytes, request.stored_evidence_bytes)?;
    fold.tool_response_bytes = add_u64(fold.tool_response_bytes, request.tool_response_bytes)?;
    if let MeasuredCount::Exact { value } = request.prompt_occupancy {
        fold.prompt_occupancy_tokens = add_u64(fold.prompt_occupancy_tokens, value)?;
    }
    match request.charge {
        UsageCharge::Settled { pico_usd } => fold.settled = add_u64(fold.settled, pico_usd)?,
        UsageCharge::Unsettled { pico_usd } => {
            fold.unsettled = add_u64(fold.unsettled, pico_usd)?;
            fold.provisional = true;
        }
        UsageCharge::Missing {} => fold.provisional = true,
    }
    if !request.premium_known {
        fold.premium_known = false;
    }
    for charge in &request.premium {
        let entry = premium.entry(charge.bucket.clone()).or_insert(0);
        *entry = add_u64(*entry, charge.units)?;
    }
    Ok(parts)
}

fn add_breakout(
    fold: &mut TokenFold,
    kind: RequestKind,
    value: u64,
) -> Result<(), MeasurementError> {
    let slot = match kind {
        RequestKind::Retry => &mut fold.retry_tokens,
        RequestKind::Read => &mut fold.read_tokens,
        RequestKind::Setup => &mut fold.setup_tokens,
        RequestKind::Maintenance => &mut fold.maintenance_tokens,
        RequestKind::Amortization => &mut fold.amortization_tokens,
        RequestKind::Planning
        | RequestKind::Instruction
        | RequestKind::Schema
        | RequestKind::Helper
        | RequestKind::Repair
        | RequestKind::Background
        | RequestKind::Evidence
        | RequestKind::Review
        | RequestKind::Test
        | RequestKind::Compaction
        | RequestKind::Handoff
        | RequestKind::Tool
        | RequestKind::Model => return Ok(()),
    };
    *slot = add_u64(*slot, value)?;
    Ok(())
}

fn reconcile(request: &ModelRequest) -> Result<LogicalParts, MeasurementError> {
    let cumulative = request.samples[0].cumulative;
    let usage = if cumulative {
        for pair in request.samples.windows(2) {
            if weakened(&pair[0], &pair[1]) {
                return Err(MeasurementError::InconsistentStream {
                    request: request.id.clone(),
                });
            }
        }
        request.samples.last().expect("samples are non-empty")
    } else {
        return sum_samples(request);
    };
    logical_parts(&usage.input, &usage.output, &request.id)
}

fn sum_samples(request: &ModelRequest) -> Result<LogicalParts, MeasurementError> {
    let mut input = request.samples[0].input;
    let mut output = request.samples[0].output;
    for sample in request.samples.iter().skip(1) {
        input = sum_input(input, sample.input, &request.id)?;
        output = sum_output(output, sample.output, &request.id)?;
    }
    logical_parts(&input, &output, &request.id)
}

fn logical_parts(
    input: &InputUsage,
    output: &OutputUsage,
    request: &str,
) -> Result<LogicalParts, MeasurementError> {
    validate_input(input, request)?;
    validate_output(output, request)?;
    let (input_total, cache_read, cache_write, cache_known) = match *input {
        InputUsage::Inclusive {
            input,
            cache_read,
            cache_write,
        } => (
            logical_count(input),
            logical_count(cache_read),
            logical_count(cache_write),
            is_exact(input) && is_exact(cache_read) && is_exact(cache_write),
        ),
        InputUsage::Disjoint {
            uncached,
            cache_read,
            cache_write,
        } => (
            add_logical(
                add_logical(logical_count(uncached), logical_count(cache_read))?,
                logical_count(cache_write),
            )?,
            logical_count(cache_read),
            logical_count(cache_write),
            is_exact(uncached) && is_exact(cache_read) && is_exact(cache_write),
        ),
    };
    let output_total = match *output {
        OutputUsage::Inclusive { output, .. } => logical_count(output),
        OutputUsage::Disjoint { visible, reasoning } => {
            add_logical(logical_count(visible), logical_count(reasoning))?
        }
    };
    Ok(LogicalParts {
        total: add_logical(input_total, output_total)?,
        output: output_total,
        cache_read,
        cache_write,
        cache_known,
    })
}

fn validate_input(input: &InputUsage, request: &str) -> Result<(), MeasurementError> {
    if let InputUsage::Inclusive {
        input,
        cache_read,
        cache_write,
    } = input
    {
        exact_within(*input, *cache_read, request)?;
        exact_within(*input, *cache_write, request)?;
        if let (
            MeasuredCount::Exact { value: parent },
            MeasuredCount::Exact { value: read },
            MeasuredCount::Exact { value: write },
        ) = (*input, *cache_read, *cache_write)
        {
            let sum = add_u64(read, write)?;
            if sum > parent {
                return Err(MeasurementError::SubsetExceedsParent {
                    request: request.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn validate_output(output: &OutputUsage, request: &str) -> Result<(), MeasurementError> {
    if let OutputUsage::Inclusive { output, reasoning } = output {
        exact_within(*output, *reasoning, request)?;
    }
    Ok(())
}

fn exact_within(
    parent: MeasuredCount,
    child: MeasuredCount,
    request: &str,
) -> Result<(), MeasurementError> {
    if let (MeasuredCount::Exact { value: parent }, MeasuredCount::Exact { value: child }) =
        (parent, child)
        && child > parent
    {
        return Err(MeasurementError::SubsetExceedsParent {
            request: request.to_string(),
        });
    }
    Ok(())
}

fn weakened(previous: &UsageSample, next: &UsageSample) -> bool {
    input_weakened(&previous.input, &next.input) || output_weakened(&previous.output, &next.output)
}

fn input_weakened(previous: &InputUsage, next: &InputUsage) -> bool {
    match (previous, next) {
        (
            InputUsage::Inclusive {
                input: left_input,
                cache_read: left_read,
                cache_write: left_write,
            },
            InputUsage::Inclusive {
                input: right_input,
                cache_read: right_read,
                cache_write: right_write,
            },
        ) => {
            count_weakened(*left_input, *right_input)
                || count_weakened(*left_read, *right_read)
                || count_weakened(*left_write, *right_write)
        }
        (
            InputUsage::Disjoint {
                uncached: left_uncached,
                cache_read: left_read,
                cache_write: left_write,
            },
            InputUsage::Disjoint {
                uncached: right_uncached,
                cache_read: right_read,
                cache_write: right_write,
            },
        ) => {
            count_weakened(*left_uncached, *right_uncached)
                || count_weakened(*left_read, *right_read)
                || count_weakened(*left_write, *right_write)
        }
        _ => true,
    }
}

fn output_weakened(previous: &OutputUsage, next: &OutputUsage) -> bool {
    match (previous, next) {
        (
            OutputUsage::Inclusive {
                output: left_output,
                reasoning: left_reasoning,
            },
            OutputUsage::Inclusive {
                output: right_output,
                reasoning: right_reasoning,
            },
        ) => {
            count_weakened(*left_output, *right_output)
                || count_weakened(*left_reasoning, *right_reasoning)
        }
        (
            OutputUsage::Disjoint {
                visible: left_visible,
                reasoning: left_reasoning,
            },
            OutputUsage::Disjoint {
                visible: right_visible,
                reasoning: right_reasoning,
            },
        ) => {
            count_weakened(*left_visible, *right_visible)
                || count_weakened(*left_reasoning, *right_reasoning)
        }
        _ => true,
    }
}

fn count_weakened(previous: MeasuredCount, next: MeasuredCount) -> bool {
    match (previous, next) {
        (MeasuredCount::Exact { value: previous }, MeasuredCount::Exact { value: next }) => {
            next < previous
        }
        (
            MeasuredCount::Exact { .. },
            MeasuredCount::Estimated { .. } | MeasuredCount::Unavailable {},
        ) => true,
        (
            MeasuredCount::Estimated { value: previous },
            MeasuredCount::Estimated { value: next },
        ) => next < previous,
        (MeasuredCount::Estimated { .. }, MeasuredCount::Unavailable {}) => true,
        _ => false,
    }
}

fn sum_input(
    left: InputUsage,
    right: InputUsage,
    request: &str,
) -> Result<InputUsage, MeasurementError> {
    match (left, right) {
        (
            InputUsage::Inclusive {
                input: left_input,
                cache_read: left_read,
                cache_write: left_write,
            },
            InputUsage::Inclusive {
                input: right_input,
                cache_read: right_read,
                cache_write: right_write,
            },
        ) => Ok(InputUsage::Inclusive {
            input: sum_count(left_input, right_input)?,
            cache_read: sum_count(left_read, right_read)?,
            cache_write: sum_count(left_write, right_write)?,
        }),
        (
            InputUsage::Disjoint {
                uncached: left_uncached,
                cache_read: left_read,
                cache_write: left_write,
            },
            InputUsage::Disjoint {
                uncached: right_uncached,
                cache_read: right_read,
                cache_write: right_write,
            },
        ) => Ok(InputUsage::Disjoint {
            uncached: sum_count(left_uncached, right_uncached)?,
            cache_read: sum_count(left_read, right_read)?,
            cache_write: sum_count(left_write, right_write)?,
        }),
        _ => Err(MeasurementError::MixedLayout {
            request: request.to_string(),
        }),
    }
}

fn sum_output(
    left: OutputUsage,
    right: OutputUsage,
    request: &str,
) -> Result<OutputUsage, MeasurementError> {
    match (left, right) {
        (
            OutputUsage::Inclusive {
                output: left_output,
                reasoning: left_reasoning,
            },
            OutputUsage::Inclusive {
                output: right_output,
                reasoning: right_reasoning,
            },
        ) => Ok(OutputUsage::Inclusive {
            output: sum_count(left_output, right_output)?,
            reasoning: sum_count(left_reasoning, right_reasoning)?,
        }),
        (
            OutputUsage::Disjoint {
                visible: left_visible,
                reasoning: left_reasoning,
            },
            OutputUsage::Disjoint {
                visible: right_visible,
                reasoning: right_reasoning,
            },
        ) => Ok(OutputUsage::Disjoint {
            visible: sum_count(left_visible, right_visible)?,
            reasoning: sum_count(left_reasoning, right_reasoning)?,
        }),
        _ => Err(MeasurementError::MixedLayout {
            request: request.to_string(),
        }),
    }
}

fn sum_count(left: MeasuredCount, right: MeasuredCount) -> Result<MeasuredCount, MeasurementError> {
    Ok(match (left, right) {
        (MeasuredCount::Unavailable {}, _) | (_, MeasuredCount::Unavailable {}) => {
            MeasuredCount::Unavailable {}
        }
        (MeasuredCount::Exact { value: left }, MeasuredCount::Exact { value: right }) => {
            MeasuredCount::Exact {
                value: add_u64(left, right)?,
            }
        }
        (
            MeasuredCount::Exact { value: left } | MeasuredCount::Estimated { value: left },
            MeasuredCount::Exact { value: right } | MeasuredCount::Estimated { value: right },
        ) => MeasuredCount::Estimated {
            value: add_u64(left, right)?,
        },
    })
}

fn logical_count(count: MeasuredCount) -> Logical {
    match count {
        MeasuredCount::Exact { value } => Logical::Exact(value),
        MeasuredCount::Estimated { value } => Logical::Estimated(value),
        MeasuredCount::Unavailable {} => Logical::Unavailable,
    }
}

fn add_logical(left: Logical, right: Logical) -> Result<Logical, MeasurementError> {
    Ok(match (left, right) {
        (Logical::Unavailable, _) | (_, Logical::Unavailable) => Logical::Unavailable,
        (Logical::Exact(left), Logical::Exact(right)) => Logical::Exact(add_u64(left, right)?),
        (
            Logical::Exact(left) | Logical::Estimated(left),
            Logical::Exact(right) | Logical::Estimated(right),
        ) => Logical::Estimated(add_u64(left, right)?),
    })
}

fn is_exact(count: MeasuredCount) -> bool {
    matches!(count, MeasuredCount::Exact { .. })
}

fn same_layout(left: &UsageSample, right: &UsageSample) -> bool {
    input_same(&left.input, &right.input) && output_same(&left.output, &right.output)
}

fn input_same(left: &InputUsage, right: &InputUsage) -> bool {
    matches!(
        (left, right),
        (InputUsage::Inclusive { .. }, InputUsage::Inclusive { .. })
            | (InputUsage::Disjoint { .. }, InputUsage::Disjoint { .. })
    )
}

fn output_same(left: &OutputUsage, right: &OutputUsage) -> bool {
    matches!(
        (left, right),
        (OutputUsage::Inclusive { .. }, OutputUsage::Inclusive { .. })
            | (OutputUsage::Disjoint { .. }, OutputUsage::Disjoint { .. })
    )
}

fn digest_of(request: &MeasurementRequest) -> Result<Sha256Digest, MeasurementError> {
    crate::canon::canonical_sha256(request)
        .map_err(|error| MeasurementError::CanonicalSerialization(error.to_string()))
}

fn slug(value: &str, kind: MeasurementIdKind) -> Result<String, MeasurementError> {
    let value = value.trim();
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return Err(MeasurementError::InvalidId {
            kind,
            id: String::new(),
        });
    };
    if !first.is_ascii_alphanumeric()
        || value.ends_with('-')
        || !value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
    {
        return Err(MeasurementError::InvalidId {
            kind,
            id: value.to_string(),
        });
    }
    Ok(value.to_string())
}

fn required_field(value: &str, field: &'static str) -> Result<String, MeasurementError> {
    required_text(value).ok_or(MeasurementError::BlankField { field })
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn add_u64(left: u64, right: u64) -> Result<u64, MeasurementError> {
    left.checked_add(right).ok_or(MeasurementError::Overflow)
}

fn add_u32(left: u32, right: u32) -> Result<u32, MeasurementError> {
    left.checked_add(right).ok_or(MeasurementError::Overflow)
}
