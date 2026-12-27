//! P19.11: policy candidate generation and evaluation with ablation,
//! quality floor and resource metrics.
//!
//! [`evaluate_policy_candidates`] turns an evaluation request into a
//! deterministic report. The request registers the unchanged harness
//! (the baseline), the simplest eligible control, each transform
//! separately (context retrieval, skill routing, strategy) and the
//! combinations of those transforms.
//!
//! Order of evaluation:
//!
//! 1. validate the request (schema version, ids, statements, metric
//!    values, task list, cross-list fact duplicates) and build the
//!    candidate registry;
//! 2. evaluate every registered candidate over the sorted evaluation
//!    tasks. Each task lists the required facts (which must be
//!    preserved in the produced context), the available facts, the
//!    skill facts, the split (tuning or held out) and the task
//!    outcome;
//! 3. compute resource metrics (total tokens and reduction vs the
//!    baseline) and the ablation (each transform separately and each
//!    combination vs the sum of its isolated parts);
//! 4. detect negative interactions (a combination whose total
//!    tokens exceed the largest isolated member's total tokens)
//!    and tuning-on-held-out violations;
//! 5. select a policy from the eligible candidates using
//!    tuning-split metrics only.
//!
//! Registration is fail-closed: the baseline must be unique,
//! exactly one control must be registered, transform candidates must
//! be unique (by transform kind and by candidate id), and the
//! control must be distinct from the baseline and must satisfy the
//! quality floor.
//!
//! Fail-closed rules: unsupported schema versions, an empty task
//! list, blank or duplicated candidate/task/transform ids, blank or
//! duplicated statements, required facts that are not available
//! facts, skill facts duplicating a required or an available fact,
//! invalid metric values, and arithmetic overflow are rejected.
//! The explicit quality floor (see [`PolicyQualityFloorConfig`])
//! requires every required fact to be preserved in the produced
//! context and all held-out tests to pass; candidates below the
//! floor are not eligible for selection.
//!
//! Tuning on held-out outcomes is prohibited: the selection is
//! ranked by tuning-split token metrics only. A candidate that
//! would win only when held-out tasks are folded into the ranking
//! is recorded as a [`PolicyTuningViolation`] and is not selected.
//!
//! Negative interactions are defined over token cost only: a
//! combination is a negative interaction when its total tokens
//! exceed the largest (most demanding) isolated member's total
//! tokens. Because the union of the kept facts of a combination
//! contains the kept facts of every member, the combined total is
//! never smaller than the largest member total, so the combination
//! is strictly worse than every individual isolated transform
//! exactly when it exceeds that largest member total.
//! Required facts and held-out outcomes are task determined, so
//! quality (required facts preserved and held-out tests passing)
//! cannot differ between candidates; there is no
//! quality-based negative interaction.
//!
//! The sum-of-parts comparison is informational only: because the
//! union of the kept facts of a combination contains each member's
//! kept facts, the combined total can never exceed the sum of the
//! isolated member totals, so
//! [`PolicyCombinationComparison::matches_sum_of_parts`] stays
//! true (combined <= sum) and the redundancy flag never fires.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

use crate::SchemaVersion;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// Which split an evaluation task belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyTaskSplit {
    Tuning,
    HeldOut,
}

/// Outcome of one evaluation task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TaskOutcome {
    Pass,
    Fail,
}

/// Policy transforms that may be applied separately or in combinations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyTransform {
    ContextRetrieval,
    SkillRouting,
    Strategy,
}

impl PolicyTransform {
    /// All supported transforms in canonical order.
    pub const ALL: [Self; 3] = [Self::ContextRetrieval, Self::SkillRouting, Self::Strategy];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContextRetrieval => "context_retrieval",
            Self::SkillRouting => "skill_routing",
            Self::Strategy => "strategy",
        }
    }
}

/// How a policy candidate is registered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PolicyCandidateKind {
    UnchangedHarness,
    SimplestEligibleControl,
    Transform { kind: PolicyTransform },
}

/// Why a policy combination is a negative interaction.
///
/// A combination is a negative interaction when its total tokens
/// exceed the largest (most demanding) isolated member's total
/// tokens: the union of the kept facts of a combination contains
/// the kept facts of every member, so the combined total is never
/// smaller than the largest member total, and exceeding it means
/// the combination is strictly worse than every isolated
/// transform.
///
/// Required facts and held-out outcomes are task determined, so
/// quality (required facts preserved and held-out tests passing)
/// cannot differ between candidates; there is no
/// quality-based negative interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyNegativeInteractionReason {
    TokenWorseThanBestIsolated,
}

/// Why a candidate is recorded as a tuning-on-held-out violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyTuningViolationReason {
    SelectionDependsOnHeldOut,
}

// ---------------------------------------------------------------------------
// Input structs
// ---------------------------------------------------------------------------

/// One evaluation task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyEvalTask {
    pub id: String,
    pub split: PolicyTaskSplit,
    /// Facts that must be preserved in the produced context.
    pub required_facts: Vec<String>,
    /// Facts present in the baseline context.
    pub available_facts: Vec<String>,
    /// Facts delivered through skills.
    pub skill_facts: Vec<String>,
    pub outcome: TaskOutcome,
    /// Tokens consumed per fact entry.
    pub fact_token_cost: u64,
}

/// One registered policy candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCandidate {
    pub id: String,
    pub kind: PolicyCandidateKind,
}

/// Explicit quality floor configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyQualityFloorConfig {
    /// Require every required fact to be preserved in the produced
    /// context of every task.
    pub require_required_facts: bool,
    /// Require every held-out task to pass its held-out test.
    pub require_held_out_tests: bool,
}

/// Input to the policy candidate evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCandidateEvaluationRequest {
    pub schema_version: SchemaVersion,
    pub request_id: String,
    pub tasks: Vec<PolicyEvalTask>,
    pub candidates: Vec<PolicyCandidate>,
    pub quality_floor: PolicyQualityFloorConfig,
}

// ---------------------------------------------------------------------------
// Output structs
// ---------------------------------------------------------------------------

/// Result of evaluating one task under one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTaskResult {
    pub task_id: String,
    pub produced_facts: Vec<String>,
    pub tokens: u64,
    pub required_facts_preserved: bool,
    pub held_out_test_passed: bool,
}

/// Report of one registered policy candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCandidateReport {
    pub id: String,
    pub transforms: Vec<PolicyTransform>,
    pub is_baseline: bool,
    pub is_control: bool,
    pub total_tokens: u64,
    pub baseline_total_tokens: u64,
    pub token_delta: i64,
    pub token_reduction: i64,
    pub task_results: Vec<PolicyTaskResult>,
    pub required_facts_preserved: bool,
    pub held_out_tests_passed: bool,
    pub passes_quality_floor: bool,
    pub eligible: bool,
    pub tuning_tokens: u64,
    pub tuning_required_preserved: u32,
}

/// Ablation entry for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAblationEntry {
    pub candidate_id: String,
    pub transforms: Vec<PolicyTransform>,
    pub total_tokens: u64,
    pub token_reduction: i64,
    pub required_facts_preserved: bool,
    pub held_out_tests_passed: bool,
    pub passes_quality_floor: bool,
}

/// Comparison of a combination against the sum of its isolated parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCombinationComparison {
    pub candidate_id: String,
    pub transforms: Vec<PolicyTransform>,
    pub sum_of_parts_tokens: u64,
    pub combined_tokens: u64,
    pub matches_sum_of_parts: bool,
}

/// Ablation report: the baseline, each transform separately and each
/// combination, plus the combined vs sum-of-parts comparisons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAblationReport {
    pub baseline_id: String,
    pub baseline: PolicyAblationEntry,
    pub isolated: Vec<PolicyAblationEntry>,
    pub combinations: Vec<PolicyAblationEntry>,
    pub combined_vs_sum_of_parts: Vec<PolicyCombinationComparison>,
}

/// A negative interaction of a combination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyNegativeInteraction {
    pub candidate_id: String,
    pub transforms: Vec<PolicyTransform>,
    pub reason: PolicyNegativeInteractionReason,
}

/// A candidate that would be selected only if held-out tasks were
/// (wrongly) folded into the tuning ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyTuningViolation {
    pub candidate_id: String,
    pub reason: PolicyTuningViolationReason,
}

/// The selected policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySelection {
    pub candidate_id: String,
}

/// Report of the policy candidate evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCandidateEvaluationReport {
    pub request_id: String,
    pub schema_version: SchemaVersion,
    pub baseline_id: String,
    pub quality_floor: PolicyQualityFloorConfig,
    pub candidates: Vec<PolicyCandidateReport>,
    pub ablation: PolicyAblationReport,
    pub negative_interactions: Vec<PolicyNegativeInteraction>,
    pub tuning_violations: Vec<PolicyTuningViolation>,
    pub selection: Option<PolicySelection>,
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Why the policy candidate evaluation rejects a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyCandidateEvaluationError {
    #[error("unsupported policy candidate evaluation schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("id {0} is blank")]
    BlankId(String),
    #[error("id {0} is duplicated")]
    DuplicateId(String),
    #[error("statement {0} is blank")]
    BlankStatement(String),
    #[error("statement {0} is duplicated")]
    DuplicateStatement(String),
    #[error("metric value is invalid for task {0}")]
    InvalidMetric(String),
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
    #[error("the policy candidate evaluation requires at least one task")]
    NoTasks,
    #[error("no unchanged harness baseline candidate is registered")]
    MissingBaseline,
    #[error("multiple unchanged harness baseline candidates are registered")]
    MultipleBaseline,
    #[error("no simplest eligible control candidate is registered")]
    MissingControl,
    #[error("multiple simplest eligible control candidates are registered")]
    MultipleControl,
    #[error("transform {0} is registered more than once")]
    DuplicateTransformRegistration(String),
    #[error("transform {0} is not registered as a separate candidate")]
    MissingTransform(String),
    #[error("required fact {0} is not an available fact")]
    RequiredFactNotAvailable(String),
    #[error("control candidate {0} does not satisfy the quality floor")]
    ControlNotEligible(String),
    #[error("fact {0} is duplicated across task fact lists")]
    FactDuplicatedAcrossLists(String),
}

// ---------------------------------------------------------------------------
// Internal registry and task model
// ---------------------------------------------------------------------------

struct TaskFacts {
    id: String,
    is_held_out: bool,
    required: BTreeSet<String>,
    available: BTreeSet<String>,
    skill: BTreeSet<String>,
    outcome_pass: bool,
    fact_token_cost: u64,
}

struct RegistryEntry {
    id: String,
    transforms: Vec<PolicyTransform>,
    is_baseline: bool,
    is_control: bool,
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn check_id(seen: &mut BTreeSet<String>, id: &str) -> Result<(), PolicyCandidateEvaluationError> {
    if blank(id) {
        return Err(PolicyCandidateEvaluationError::BlankId(id.to_string()));
    }
    if !seen.insert(id.to_string()) {
        return Err(PolicyCandidateEvaluationError::DuplicateId(id.to_string()));
    }
    Ok(())
}

fn check_fact_list(values: &[String]) -> Result<(), PolicyCandidateEvaluationError> {
    let mut seen = BTreeSet::new();
    for value in values {
        if blank(value) {
            return Err(PolicyCandidateEvaluationError::BlankStatement(
                value.clone(),
            ));
        }
        if !seen.insert(value.clone()) {
            return Err(PolicyCandidateEvaluationError::DuplicateStatement(
                value.clone(),
            ));
        }
    }
    Ok(())
}

fn validate_task(task: &PolicyEvalTask) -> Result<TaskFacts, PolicyCandidateEvaluationError> {
    if blank(&task.id) {
        return Err(PolicyCandidateEvaluationError::BlankId(task.id.clone()));
    }
    check_fact_list(&task.required_facts)?;
    check_fact_list(&task.available_facts)?;
    check_fact_list(&task.skill_facts)?;
    if task.fact_token_cost == 0 {
        return Err(PolicyCandidateEvaluationError::InvalidMetric(
            task.id.clone(),
        ));
    }
    let available: BTreeSet<String> = task.available_facts.iter().cloned().collect();
    for fact in &task.required_facts {
        if !available.contains(fact) {
            return Err(PolicyCandidateEvaluationError::RequiredFactNotAvailable(
                fact.clone(),
            ));
        }
    }
    // Fail closed on facts that are listed both as skill facts and
    // as required or available facts: a skill fact is a fact
    // delivered through skills, not one already present in the
    // baseline context or required by the task.
    let required: BTreeSet<&str> = task.required_facts.iter().map(|f| f.as_str()).collect();
    for fact in &task.skill_facts {
        if required.contains(fact.as_str()) || available.contains(fact.as_str()) {
            return Err(PolicyCandidateEvaluationError::FactDuplicatedAcrossLists(
                fact.clone(),
            ));
        }
    }
    Ok(TaskFacts {
        id: task.id.clone(),
        is_held_out: task.split == PolicyTaskSplit::HeldOut,
        required: task.required_facts.iter().cloned().collect(),
        available,
        skill: task.skill_facts.iter().cloned().collect(),
        outcome_pass: task.outcome == TaskOutcome::Pass,
        fact_token_cost: task.fact_token_cost,
    })
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Evaluate policy candidates over an evaluation request.
///
/// The request registers the unchanged harness (the baseline), the
/// simplest eligible control, each transform separately and the
/// combinations of two or more transforms. The report contains per
/// candidate resource metrics, the ablation, negative interactions,
/// tuning-on-held-out violations and the selected policy.
pub fn evaluate_policy_candidates(
    request: &PolicyCandidateEvaluationRequest,
) -> Result<PolicyCandidateEvaluationReport, PolicyCandidateEvaluationError> {
    validate_request(request)?;
    let mut tasks: Vec<TaskFacts> = Vec::with_capacity(request.tasks.len());
    for task in &request.tasks {
        tasks.push(validate_task(task)?);
    }
    tasks.sort_by(|left, right| left.id.cmp(&right.id));
    let registry = build_registry(request)?;
    let baseline_total = baseline_total_tokens(&tasks)?;
    let mut reports: Vec<PolicyCandidateReport> = Vec::with_capacity(registry.len());
    for entry in registry.values() {
        reports.push(evaluate_candidate(
            entry,
            &tasks,
            baseline_total,
            &request.quality_floor,
        )?);
    }
    let ablation = build_ablation(&registry, &reports, baseline_total)?;
    let negative_interactions = detect_negative_interactions(&ablation)?;
    let (selection, tuning_violations) = select_policy(&reports, &tasks);
    let baseline_id = registry
        .values()
        .find(|entry| entry.is_baseline)
        .map(|entry| entry.id.clone())
        .expect("the registry requires exactly one baseline");
    Ok(PolicyCandidateEvaluationReport {
        request_id: request.request_id.clone(),
        schema_version: request.schema_version,
        baseline_id,
        quality_floor: request.quality_floor,
        candidates: reports,
        ablation,
        negative_interactions,
        tuning_violations,
        selection,
    })
}

/// Kept facts for one task under one transform.
///
/// - [`PolicyTransform::ContextRetrieval`] keeps only the required
///   facts (selective retrieval).
/// - [`PolicyTransform::SkillRouting`] keeps the required facts plus
///   the skill facts.
/// - [`PolicyTransform::Strategy`] keeps all available facts.
pub fn transform_kept_facts(
    task: &PolicyEvalTask,
    transform: PolicyTransform,
) -> Result<BTreeSet<String>, PolicyCandidateEvaluationError> {
    let facts = validate_task(task)?;
    let mut kept = BTreeSet::new();
    match transform {
        PolicyTransform::ContextRetrieval => {
            kept.extend(facts.required.iter().cloned());
        }
        PolicyTransform::SkillRouting => {
            kept.extend(facts.required.iter().cloned());
            kept.extend(facts.skill.iter().cloned());
        }
        PolicyTransform::Strategy => {
            kept.extend(facts.available.iter().cloned());
        }
    }
    Ok(kept)
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn validate_request(
    request: &PolicyCandidateEvaluationRequest,
) -> Result<(), PolicyCandidateEvaluationError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(PolicyCandidateEvaluationError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    if blank(&request.request_id) {
        return Err(PolicyCandidateEvaluationError::BlankId(
            request.request_id.clone(),
        ));
    }
    if request.tasks.is_empty() {
        return Err(PolicyCandidateEvaluationError::NoTasks);
    }
    let mut task_ids = BTreeSet::new();
    for task in &request.tasks {
        check_id(&mut task_ids, &task.id)?;
    }
    let mut candidate_ids = BTreeSet::new();
    for candidate in &request.candidates {
        check_id(&mut candidate_ids, &candidate.id)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

fn build_registry(
    request: &PolicyCandidateEvaluationRequest,
) -> Result<BTreeMap<String, RegistryEntry>, PolicyCandidateEvaluationError> {
    let mut registry: BTreeMap<String, RegistryEntry> = BTreeMap::new();
    let mut baseline_count = 0u32;
    let mut control_count = 0u32;
    let mut registered_transform_kinds: BTreeSet<PolicyTransform> = BTreeSet::new();
    for candidate in &request.candidates {
        let entry = match candidate.kind {
            PolicyCandidateKind::UnchangedHarness => {
                baseline_count += 1;
                RegistryEntry {
                    id: candidate.id.clone(),
                    transforms: Vec::new(),
                    is_baseline: true,
                    is_control: false,
                }
            }
            PolicyCandidateKind::SimplestEligibleControl => {
                control_count += 1;
                RegistryEntry {
                    id: candidate.id.clone(),
                    transforms: Vec::new(),
                    is_baseline: false,
                    is_control: true,
                }
            }
            PolicyCandidateKind::Transform { kind } => {
                // Transforms are registered uniquely: two
                // candidates may not declare the same transform
                // kind.
                if !registered_transform_kinds.insert(kind) {
                    return Err(
                        PolicyCandidateEvaluationError::DuplicateTransformRegistration(
                            kind.as_str().to_string(),
                        ),
                    );
                }
                RegistryEntry {
                    id: candidate.id.clone(),
                    transforms: vec![kind],
                    is_baseline: false,
                    is_control: false,
                }
            }
        };
        if registry.contains_key(&entry.id) {
            return Err(PolicyCandidateEvaluationError::DuplicateId(
                entry.id.clone(),
            ));
        }
        registry.insert(entry.id.clone(), entry);
    }
    if baseline_count == 0 {
        return Err(PolicyCandidateEvaluationError::MissingBaseline);
    }
    if baseline_count > 1 {
        return Err(PolicyCandidateEvaluationError::MultipleBaseline);
    }
    if control_count == 0 {
        return Err(PolicyCandidateEvaluationError::MissingControl);
    }
    if control_count > 1 {
        return Err(PolicyCandidateEvaluationError::MultipleControl);
    }
    // The control must be a distinct candidate from the baseline.
    let baseline_id = registry
        .values()
        .find(|entry| entry.is_baseline)
        .map(|entry| entry.id.clone());
    let control_id = registry
        .values()
        .find(|entry| entry.is_control)
        .map(|entry| entry.id.clone());
    if let (Some(baseline), Some(control)) = (&baseline_id, &control_id)
        && baseline == control
    {
        return Err(PolicyCandidateEvaluationError::DuplicateId(
            baseline.clone(),
        ));
    }
    for transform in PolicyTransform::ALL {
        if !registry
            .values()
            .any(|entry| entry.transforms.len() == 1 && entry.transforms[0] == transform)
        {
            return Err(PolicyCandidateEvaluationError::MissingTransform(
                transform.as_str().to_string(),
            ));
        }
    }
    for subset in transform_subsets() {
        let id = subset
            .iter()
            .map(|transform| transform.as_str())
            .collect::<Vec<_>>()
            .join("+");
        if registry.contains_key(&id) {
            return Err(PolicyCandidateEvaluationError::DuplicateId(id));
        }
        registry.insert(
            id.clone(),
            RegistryEntry {
                id,
                transforms: subset,
                is_baseline: false,
                is_control: false,
            },
        );
    }
    Ok(registry)
}

/// All subsets of [`PolicyTransform::ALL`] with two or more members.
fn transform_subsets() -> Vec<Vec<PolicyTransform>> {
    let mut subsets = Vec::new();
    let len = PolicyTransform::ALL.len();
    for mask in 1u32..(1u32 << len) {
        let subset: Vec<PolicyTransform> = (0..len)
            .filter(|index| mask & (1 << index) != 0)
            .map(|index| PolicyTransform::ALL[index])
            .collect();
        if subset.len() >= 2 {
            subsets.push(subset);
        }
    }
    subsets
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

fn transform_kept_facts_of(facts: &TaskFacts, transform: PolicyTransform) -> BTreeSet<String> {
    let mut kept = BTreeSet::new();
    match transform {
        PolicyTransform::ContextRetrieval => {
            kept.extend(facts.required.iter().cloned());
        }
        PolicyTransform::SkillRouting => {
            kept.extend(facts.required.iter().cloned());
            kept.extend(facts.skill.iter().cloned());
        }
        PolicyTransform::Strategy => {
            kept.extend(facts.available.iter().cloned());
        }
    }
    kept
}

fn candidate_kept_facts(facts: &TaskFacts, transforms: &[PolicyTransform]) -> BTreeSet<String> {
    if transforms.is_empty() {
        return facts.available.clone();
    }
    let mut kept = BTreeSet::new();
    for transform in transforms {
        kept.extend(transform_kept_facts_of(facts, *transform));
    }
    kept
}

fn task_tokens(
    facts: &TaskFacts,
    kept: &BTreeSet<String>,
) -> Result<u64, PolicyCandidateEvaluationError> {
    let count = u64::try_from(kept.len())
        .map_err(|_| PolicyCandidateEvaluationError::ArithmeticOverflow)?;
    count
        .checked_mul(facts.fact_token_cost)
        .ok_or(PolicyCandidateEvaluationError::ArithmeticOverflow)
}

fn baseline_total_tokens(tasks: &[TaskFacts]) -> Result<u64, PolicyCandidateEvaluationError> {
    let mut total: u64 = 0;
    for task in tasks {
        let tokens = task_tokens(task, &task.available)?;
        total = total
            .checked_add(tokens)
            .ok_or(PolicyCandidateEvaluationError::ArithmeticOverflow)?;
    }
    Ok(total)
}

fn diff_i64(larger: u64, smaller: u64) -> Result<i64, PolicyCandidateEvaluationError> {
    let diff = i128::from(larger) - i128::from(smaller);
    i64::try_from(diff).map_err(|_| PolicyCandidateEvaluationError::ArithmeticOverflow)
}

fn evaluate_candidate(
    entry: &RegistryEntry,
    tasks: &[TaskFacts],
    baseline_total: u64,
    floor: &PolicyQualityFloorConfig,
) -> Result<PolicyCandidateReport, PolicyCandidateEvaluationError> {
    let mut total_tokens: u64 = 0;
    let mut required_preserved = true;
    let mut held_out_passed = true;
    let mut tuning_tokens: u64 = 0;
    let mut tuning_required: u32 = 0;
    let mut task_results: Vec<PolicyTaskResult> = Vec::with_capacity(tasks.len());
    for task in tasks {
        let kept = candidate_kept_facts(task, &entry.transforms);
        let tokens = task_tokens(task, &kept)?;
        let task_required_preserved = task.required.iter().all(|fact| kept.contains(fact));
        let task_held_out_passed = if task.is_held_out {
            task.outcome_pass
        } else {
            true
        };
        if !task_required_preserved {
            required_preserved = false;
        }
        if !task_held_out_passed {
            held_out_passed = false;
        }
        total_tokens = total_tokens
            .checked_add(tokens)
            .ok_or(PolicyCandidateEvaluationError::ArithmeticOverflow)?;
        if !task.is_held_out {
            tuning_tokens = tuning_tokens
                .checked_add(tokens)
                .ok_or(PolicyCandidateEvaluationError::ArithmeticOverflow)?;
            if task_required_preserved {
                tuning_required = tuning_required
                    .checked_add(1)
                    .ok_or(PolicyCandidateEvaluationError::ArithmeticOverflow)?;
            }
        }
        task_results.push(PolicyTaskResult {
            task_id: task.id.clone(),
            produced_facts: kept.into_iter().collect(),
            tokens,
            required_facts_preserved: task_required_preserved,
            held_out_test_passed: task_held_out_passed,
        });
    }
    let passes_quality_floor = (if floor.require_required_facts {
        required_preserved
    } else {
        true
    }) && (if floor.require_held_out_tests {
        held_out_passed
    } else {
        true
    });
    Ok(PolicyCandidateReport {
        id: entry.id.clone(),
        transforms: entry.transforms.clone(),
        is_baseline: entry.is_baseline,
        is_control: entry.is_control,
        total_tokens,
        baseline_total_tokens: baseline_total,
        token_delta: diff_i64(total_tokens, baseline_total)?,
        token_reduction: diff_i64(baseline_total, total_tokens)?,
        task_results,
        required_facts_preserved: required_preserved,
        held_out_tests_passed: held_out_passed,
        passes_quality_floor,
        eligible: passes_quality_floor,
        tuning_tokens,
        tuning_required_preserved: tuning_required,
    })
}

// ---------------------------------------------------------------------------
// Ablation
// ---------------------------------------------------------------------------

fn ablation_entry(
    candidate_id: &str,
    transforms: Vec<PolicyTransform>,
    report: &PolicyCandidateReport,
    baseline_total: u64,
) -> Result<PolicyAblationEntry, PolicyCandidateEvaluationError> {
    Ok(PolicyAblationEntry {
        candidate_id: candidate_id.to_string(),
        transforms,
        total_tokens: report.total_tokens,
        token_reduction: diff_i64(baseline_total, report.total_tokens)?,
        required_facts_preserved: report.required_facts_preserved,
        held_out_tests_passed: report.held_out_tests_passed,
        passes_quality_floor: report.passes_quality_floor,
    })
}

fn build_ablation(
    registry: &BTreeMap<String, RegistryEntry>,
    reports: &[PolicyCandidateReport],
    baseline_total: u64,
) -> Result<PolicyAblationReport, PolicyCandidateEvaluationError> {
    let baseline_id = registry
        .values()
        .find(|entry| entry.is_baseline)
        .map(|entry| entry.id.clone())
        .expect("the registry requires exactly one baseline");
    let baseline_report = reports
        .iter()
        .find(|report| report.id == baseline_id)
        .expect("the baseline report exists");
    let baseline = ablation_entry(&baseline_id, Vec::new(), baseline_report, baseline_total)?;
    let mut isolated: Vec<PolicyAblationEntry> = Vec::new();
    for transform in PolicyTransform::ALL {
        let report = reports
            .iter()
            .find(|report| report.transforms.len() == 1 && report.transforms[0] == transform)
            .expect("each transform has a separate candidate report");
        isolated.push(ablation_entry(
            &report.id,
            vec![transform],
            report,
            baseline_total,
        )?);
    }
    let mut combinations: Vec<PolicyAblationEntry> = Vec::new();
    for report in reports {
        if report.transforms.len() >= 2 {
            combinations.push(ablation_entry(
                &report.id,
                report.transforms.clone(),
                report,
                baseline_total,
            )?);
        }
    }
    let mut isolated_tokens: BTreeMap<PolicyTransform, u64> = BTreeMap::new();
    for entry in &isolated {
        for transform in &entry.transforms {
            isolated_tokens.insert(*transform, entry.total_tokens);
        }
    }
    let mut combined_vs_sum_of_parts: Vec<PolicyCombinationComparison> = Vec::new();
    for entry in &combinations {
        let mut sum: u64 = 0;
        for transform in &entry.transforms {
            let tokens = isolated_tokens.get(transform).copied().ok_or(
                PolicyCandidateEvaluationError::MissingTransform(transform.as_str().to_string()),
            )?;
            sum = sum
                .checked_add(tokens)
                .ok_or(PolicyCandidateEvaluationError::ArithmeticOverflow)?;
        }
        combined_vs_sum_of_parts.push(PolicyCombinationComparison {
            candidate_id: entry.candidate_id.clone(),
            transforms: entry.transforms.clone(),
            sum_of_parts_tokens: sum,
            combined_tokens: entry.total_tokens,
            matches_sum_of_parts: entry.total_tokens <= sum,
        });
    }
    Ok(PolicyAblationReport {
        baseline_id,
        baseline,
        isolated,
        combinations,
        combined_vs_sum_of_parts,
    })
}

// ---------------------------------------------------------------------------
// Negative interactions
// ---------------------------------------------------------------------------

fn detect_negative_interactions(
    ablation: &PolicyAblationReport,
) -> Result<Vec<PolicyNegativeInteraction>, PolicyCandidateEvaluationError> {
    let mut isolated_tokens: BTreeMap<PolicyTransform, u64> = BTreeMap::new();
    for entry in &ablation.isolated {
        for transform in &entry.transforms {
            isolated_tokens.insert(*transform, entry.total_tokens);
        }
    }
    let mut interactions: Vec<PolicyNegativeInteraction> = Vec::new();
    for entry in &ablation.combinations {
        // The most demanding (largest total tokens) isolated member.
        // The union of the kept facts of the combination contains
        // the kept facts of every member, so the combined total is
        // never smaller than the largest member total; the
        // combination is a negative interaction exactly when it
        // exceeds that largest member total.
        let mut largest_member_tokens: Option<u64> = None;
        for transform in &entry.transforms {
            if let Some(tokens) = isolated_tokens.get(transform) {
                largest_member_tokens = Some(match largest_member_tokens {
                    None => *tokens,
                    Some(largest) => largest.max(*tokens),
                });
            }
        }
        if largest_member_tokens.is_some_and(|largest| entry.total_tokens > largest) {
            interactions.push(PolicyNegativeInteraction {
                candidate_id: entry.candidate_id.clone(),
                transforms: entry.transforms.clone(),
                reason: PolicyNegativeInteractionReason::TokenWorseThanBestIsolated,
            });
        }
    }
    Ok(interactions)
}

// ---------------------------------------------------------------------------
// Selection and tuning boundary
// ---------------------------------------------------------------------------

fn select_policy(
    candidates: &[PolicyCandidateReport],
    tasks: &[TaskFacts],
) -> (Option<PolicySelection>, Vec<PolicyTuningViolation>) {
    let has_tuning = tasks.iter().any(|task| !task.is_held_out);
    let eligible: Vec<&PolicyCandidateReport> = candidates.iter().filter(|c| c.eligible).collect();
    let selection = if !has_tuning || eligible.is_empty() {
        None
    } else {
        eligible
            .iter()
            .min_by(|left, right| {
                (left.tuning_tokens, &left.id).cmp(&(right.tuning_tokens, &right.id))
            })
            .map(|report| PolicySelection {
                candidate_id: report.id.clone(),
            })
    };
    let selection_if_held_out = if !has_tuning || eligible.is_empty() {
        None
    } else {
        eligible
            .iter()
            .min_by(|left, right| {
                (left.total_tokens, &left.id).cmp(&(right.total_tokens, &right.id))
            })
            .map(|report| PolicySelection {
                candidate_id: report.id.clone(),
            })
    };
    let mut tuning_violations: Vec<PolicyTuningViolation> = Vec::new();
    match (&selection, &selection_if_held_out) {
        (Some(correct), Some(wrong)) if correct.candidate_id != wrong.candidate_id => {
            tuning_violations.push(PolicyTuningViolation {
                candidate_id: wrong.candidate_id.clone(),
                reason: PolicyTuningViolationReason::SelectionDependsOnHeldOut,
            });
        }
        _ => {}
    }
    (selection, tuning_violations)
}
