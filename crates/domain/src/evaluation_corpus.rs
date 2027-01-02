//! Curated evaluation corpus for tuning, promotion, and sealed release.
//!
//! [`judge_evaluation_corpus`] validates a versioned corpus and derives its
//! report. Tasks are deterministic fixtures or anonymized representative
//! coding and research tasks. Each task carries labels, an objective, exact
//! success criteria, at least one hidden test, paired cold and warm histories,
//! and may declare secrets and harness-only history entries.
//!
//! Cohorts are [`CorpusCohort::Tuning`], [`CorpusCohort::Promotion`], and
//! [`CorpusCohort::SealedRelease`]. Promotion and sealed release are held out
//! from tuning. Related tasks split by repository, task family, and variant
//! group always stay in one cohort. Cold history is the shared final suffix of
//! warm history, and warm history adds at least one warm-up entry. The final
//! warm user request is prompt-visible and matches the task language.
//!
//! The request carries a versioned baseline pin. The digest covers the
//! canonical content of the tasks independent of their order, and the baseline
//! version must match the corpus version. No previous corpus state is supplied,
//! so validation checks the supplied pin against the current tasks; callers
//! are responsible for choosing a new version when content changes.
//!
//! Generated context contains only the objective and prompt-visible history
//! entries. Harness-only entries, success criteria, secrets, and hidden tests
//! never enter it. Report metadata, success criteria, prompt-visible history,
//! and every generated context are scanned against every secret and hidden
//! test in the corpus, so neither a tuning prompt nor a task summary can carry
//! held-out test material or another task's secret.
//!
//! The corpus must cover deterministic fixtures, anonymized coding and
//! research tasks, all three cohorts, long histories, conflicting evidence,
//! multilingual requests, and read-heavy, output-heavy, and trivial controls.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{SchemaVersion, Sha256Digest};

/// Long histories carry at least this many entries in the warm arm.
const LONG_HISTORY_MIN_ENTRIES: usize = 8;

/// Cohort whose tasks are reserved for one evaluation stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusCohort {
    Tuning,
    Promotion,
    SealedRelease,
}

impl CorpusCohort {
    pub const ALL: [Self; 3] = [Self::Tuning, Self::Promotion, Self::SealedRelease];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tuning => "tuning",
            Self::Promotion => "promotion",
            Self::SealedRelease => "sealed_release",
        }
    }

    /// Promotion and sealed release are held out from tuning.
    pub const fn is_held_out(self) -> bool {
        matches!(self, Self::Promotion | Self::SealedRelease)
    }
}

/// Required fixture and control coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusFeature {
    LongHistory,
    ConflictingEvidence,
    MultilingualRequest,
    ReadHeavy,
    OutputHeavy,
    Trivial,
}

impl CorpusFeature {
    pub const ALL: [Self; 6] = [
        Self::LongHistory,
        Self::ConflictingEvidence,
        Self::MultilingualRequest,
        Self::ReadHeavy,
        Self::OutputHeavy,
        Self::Trivial,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LongHistory => "long_history",
            Self::ConflictingEvidence => "conflicting_evidence",
            Self::MultilingualRequest => "multilingual_request",
            Self::ReadHeavy => "read_heavy",
            Self::OutputHeavy => "output_heavy",
            Self::Trivial => "trivial",
        }
    }
}

/// Origin class covered by a curated corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusOriginKind {
    DeterministicFixture,
    AnonymizedCoding,
    AnonymizedResearch,
}

impl CorpusOriginKind {
    pub const ALL: [Self; 3] = [
        Self::DeterministicFixture,
        Self::AnonymizedCoding,
        Self::AnonymizedResearch,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicFixture => "deterministic_fixture",
            Self::AnonymizedCoding => "anonymized_coding",
            Self::AnonymizedResearch => "anonymized_research",
        }
    }
}

/// Where a task came from. Anonymized variants carry an alias, not raw data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CorpusOrigin {
    DeterministicFixture { fixture_id: String },
    AnonymizedCoding { source_alias: String },
    AnonymizedResearch { source_alias: String },
}

impl CorpusOrigin {
    pub const fn kind(&self) -> CorpusOriginKind {
        match self {
            Self::DeterministicFixture { .. } => CorpusOriginKind::DeterministicFixture,
            Self::AnonymizedCoding { .. } => CorpusOriginKind::AnonymizedCoding,
            Self::AnonymizedResearch { .. } => CorpusOriginKind::AnonymizedResearch,
        }
    }
}

/// Task labels used for splits, coverage, and language checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskLabels {
    pub repository: String,
    pub task_family: String,
    pub variant_group: String,
    pub language: String,
    pub origin: CorpusOrigin,
    pub features: Vec<CorpusFeature>,
}

/// One exact, machine-checkable acceptance criterion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuccessCriterion {
    pub id: String,
    pub statement: String,
    pub check: CorpusCriterionCheck,
}

/// Exact success checks. There is no fuzzy or model-judged variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CorpusCriterionCheck {
    TestPass { test: String },
    CommandExit { command: String, exit_code: i32 },
    FileDigest { path: String, digest: Sha256Digest },
    OutputEquals { expected: String },
    StateEquals { key: String, expected: String },
}

/// Role of one retained history entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryEntryKind {
    UserRequest,
    AssistantResponse,
    ToolOutput,
    Evidence,
    ConflictingEvidence,
}

/// Whether a history entry may enter generated prompt context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryVisibility {
    Prompt,
    HarnessOnly,
}

/// One retained history entry. Harness-only entries never enter context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    pub id: String,
    pub kind: HistoryEntryKind,
    pub content: String,
    pub language: String,
    pub visibility: HistoryVisibility,
}

/// Paired cold and warm histories. Cold is the shared final suffix of warm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairedHistories {
    pub cold: Vec<HistoryEntry>,
    pub warm: Vec<HistoryEntry>,
}

/// One curated evaluation task with harness-only acceptance material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationTask {
    pub id: String,
    pub cohort: CorpusCohort,
    pub labels: TaskLabels,
    pub objective: String,
    pub success_criteria: Vec<SuccessCriterion>,
    pub histories: PairedHistories,
    pub secrets: Vec<String>,
    pub hidden_tests: Vec<String>,
}

/// Versioned pin for the corpus content digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusBaseline {
    pub version: NonZeroU32,
    pub digest: Sha256Digest,
}

/// Input corpus. It carries no derived verdict or context fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationCorpusRequest {
    pub schema_version: SchemaVersion,
    pub corpus_id: String,
    pub version: NonZeroU32,
    pub baseline: CorpusBaseline,
    pub tasks: Vec<EvaluationTask>,
}

/// Split dimension that leaked across cohorts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitDimension {
    Repository,
    TaskFamily,
    VariantGroup,
}

impl SplitDimension {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::TaskFamily => "task_family",
            Self::VariantGroup => "variant_group",
        }
    }
}

impl std::fmt::Display for SplitDimension {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Prompt role in generated context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextRole {
    User,
    Assistant,
    Tool,
    Evidence,
}

/// One generated context message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextMessage {
    pub role: ContextRole,
    pub content: String,
}

/// Generated cold or warm context with its canonical digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedContext {
    pub objective: String,
    pub messages: Vec<ContextMessage>,
    pub digest: Sha256Digest,
}

/// Derived report for one task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusTaskReport {
    pub id: String,
    pub cohort: CorpusCohort,
    pub labels: TaskLabels,
    pub success_criteria: Vec<SuccessCriterion>,
    pub cold: GeneratedContext,
    pub warm: GeneratedContext,
}

/// Derived split summary for one cohort.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CohortSummary {
    pub cohort: CorpusCohort,
    pub held_out: bool,
    pub tasks: u32,
    pub repositories: Vec<String>,
    pub task_families: Vec<String>,
    pub variant_groups: Vec<String>,
    pub cold_entries: u64,
    pub warm_entries: u64,
    pub cold_messages: u64,
    pub warm_messages: u64,
}

/// Derived corpus totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusTotals {
    pub tasks: u32,
    pub tuning_tasks: u32,
    pub promotion_tasks: u32,
    pub sealed_release_tasks: u32,
    pub held_out_tasks: u32,
    pub cold_entries: u64,
    pub warm_entries: u64,
    pub cold_messages: u64,
    pub warm_messages: u64,
    pub excluded_harness_entries: u64,
}

/// Count of tasks for one origin class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OriginCount {
    pub origin: CorpusOriginKind,
    pub tasks: u32,
}

/// Count of tasks carrying one required feature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureCount {
    pub feature: CorpusFeature,
    pub tasks: u32,
}

/// Count of tasks for one request language label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanguageCount {
    pub language: String,
    pub tasks: u32,
}

/// Derived coverage of origins, features, and languages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusCoverage {
    pub origins: Vec<OriginCount>,
    pub features: Vec<FeatureCount>,
    pub languages: Vec<LanguageCount>,
}

/// Derived corpus report. No stored verdict is trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationCorpusReport {
    pub schema_version: SchemaVersion,
    pub corpus_id: String,
    pub version: NonZeroU32,
    pub baseline: CorpusBaseline,
    pub content_digest: Sha256Digest,
    pub totals: CorpusTotals,
    pub cohorts: Vec<CohortSummary>,
    pub coverage: CorpusCoverage,
    pub tasks: Vec<CorpusTaskReport>,
}

impl EvaluationCorpusReport {
    pub fn tasks_in(&self, cohort: CorpusCohort) -> Vec<&CorpusTaskReport> {
        self.tasks
            .iter()
            .filter(|task| task.cohort == cohort)
            .collect()
    }

    pub fn held_out_tasks(&self) -> Vec<&CorpusTaskReport> {
        self.tasks
            .iter()
            .filter(|task| task.cohort.is_held_out())
            .collect()
    }

    pub fn task(&self, id: &str) -> Option<&CorpusTaskReport> {
        self.tasks.iter().find(|task| task.id == id)
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum EvaluationCorpusError {
    #[error("unsupported evaluation corpus schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("evaluation corpus field {field} is blank")]
    BlankField { field: &'static str },
    #[error("evaluation corpus field {field} digest is zero")]
    ZeroDigest { field: &'static str },
    #[error("evaluation corpus has no tasks")]
    NoTasks,
    #[error("evaluation task {0} is duplicated")]
    DuplicateTask(String),
    #[error("evaluation task {task} has no success criteria")]
    MissingCriteria { task: String },
    #[error("evaluation task {task} repeats criterion {criterion}")]
    DuplicateCriterion { task: String, criterion: String },
    #[error("evaluation task {task} has no hidden tests")]
    MissingHiddenTests { task: String },
    #[error("evaluation task {task} repeats a secret")]
    DuplicateSecret { task: String },
    #[error("evaluation task {task} repeats a hidden test")]
    DuplicateHiddenTest { task: String },
    #[error("evaluation task {task} repeats feature {feature:?}")]
    DuplicateFeature {
        task: String,
        feature: CorpusFeature,
    },
    #[error("evaluation task {task} history repeats entry {entry}")]
    DuplicateHistoryEntry { task: String, entry: String },
    #[error("evaluation task {task} has unpaired cold and warm histories")]
    UnpairedHistories { task: String },
    #[error("evaluation task {task} has no final user request")]
    MissingHistoryRequest { task: String },
    #[error("evaluation task {task} final user request is not prompt-visible")]
    HiddenFinalRequest { task: String },
    #[error("evaluation task {task} request language does not match its label")]
    LanguageMismatch { task: String },
    #[error("evaluation task {task} feature {feature:?} lacks matching fixture content")]
    InconsistentFeature {
        task: String,
        feature: CorpusFeature,
    },
    #[error(
        "evaluation corpus baseline version {baseline} does not match corpus version {version}"
    )]
    BaselineVersionMismatch {
        version: NonZeroU32,
        baseline: NonZeroU32,
    },
    #[error("evaluation corpus baseline digest does not match the canonical content digest")]
    BaselineDigestMismatch,
    #[error(
        "related tasks leak across cohorts on {dimension} {group:?}: {first_task} and {second_task}"
    )]
    SplitLeakage {
        dimension: SplitDimension,
        group: String,
        first_task: String,
        second_task: String,
    },
    #[error("evaluation corpus is missing required task origin {0:?}")]
    MissingOrigin(CorpusOriginKind),
    #[error("evaluation corpus is missing required cohort {0:?}")]
    MissingCohort(CorpusCohort),
    #[error("evaluation corpus is missing required feature {0:?}")]
    MissingFeature(CorpusFeature),
    #[error("evaluation corpus has fewer than two request languages")]
    NotMultilingual,
    #[error("evaluation corpus leaks a secret in {field}")]
    SecretLeak { field: &'static str },
    #[error("evaluation corpus leaks a hidden test in {field}")]
    TestLeakage { field: &'static str },
    #[error("evaluation corpus count overflowed")]
    Overflow,
}

/// SHA-256 of the canonical task content, independent of task order.
pub fn evaluation_corpus_digest(tasks: &[EvaluationTask]) -> Sha256Digest {
    let mut ordered: Vec<&EvaluationTask> = tasks.iter().collect();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    let mut h = crate::canon::CanonJsonHasher::new();
    h.write_array(&ordered, |h, task| write_evaluation_task(h, task));
    h.finish()
}

fn write_evaluation_task(h: &mut crate::canon::CanonJsonHasher, task: &EvaluationTask) {
    h.write_object(|h, first| {
        h.write_key(first, "id");
        h.write_str(&task.id);
        h.write_key(first, "cohort");
        h.write_str(task.cohort.as_str());
        h.write_key(first, "labels");
        h.write_object(|h, first| {
            h.write_key(first, "repository");
            h.write_str(&task.labels.repository);
            h.write_key(first, "task_family");
            h.write_str(&task.labels.task_family);
            h.write_key(first, "variant_group");
            h.write_str(&task.labels.variant_group);
            h.write_key(first, "language");
            h.write_str(&task.labels.language);
            h.write_key(first, "origin");
            h.write_object(|h, first| match &task.labels.origin {
                CorpusOrigin::DeterministicFixture { fixture_id } => {
                    h.write_key(first, "kind");
                    h.write_str("deterministic_fixture");
                    h.write_key(first, "fixture_id");
                    h.write_str(fixture_id);
                }
                CorpusOrigin::AnonymizedCoding { source_alias } => {
                    h.write_key(first, "kind");
                    h.write_str("anonymized_coding");
                    h.write_key(first, "source_alias");
                    h.write_str(source_alias);
                }
                CorpusOrigin::AnonymizedResearch { source_alias } => {
                    h.write_key(first, "kind");
                    h.write_str("anonymized_research");
                    h.write_key(first, "source_alias");
                    h.write_str(source_alias);
                }
            });
            h.write_key(first, "features");
            h.write_array(&task.labels.features, |h, feat| h.write_str(feat.as_str()));
        });
        h.write_key(first, "objective");
        h.write_str(&task.objective);
        h.write_key(first, "success_criteria");
        h.write_array(&task.success_criteria, |h, c| {
            h.write_object(|h, first| {
                h.write_key(first, "id");
                h.write_str(&c.id);
                h.write_key(first, "statement");
                h.write_str(&c.statement);
                h.write_key(first, "check");
                h.write_object(|h, first| match &c.check {
                    CorpusCriterionCheck::TestPass { test } => {
                        h.write_key(first, "kind");
                        h.write_str("test_pass");
                        h.write_key(first, "test");
                        h.write_str(test);
                    }
                    CorpusCriterionCheck::CommandExit { command, exit_code } => {
                        h.write_key(first, "kind");
                        h.write_str("command_exit");
                        h.write_key(first, "command");
                        h.write_str(command);
                        h.write_key(first, "exit_code");
                        h.write_i32(*exit_code);
                    }
                    CorpusCriterionCheck::FileDigest { path, digest } => {
                        h.write_key(first, "kind");
                        h.write_str("file_digest");
                        h.write_key(first, "path");
                        h.write_str(path);
                        h.write_key(first, "digest");
                        h.write_digest_bytes(digest);
                    }
                    CorpusCriterionCheck::OutputEquals { expected } => {
                        h.write_key(first, "kind");
                        h.write_str("output_equals");
                        h.write_key(first, "expected");
                        h.write_str(expected);
                    }
                    CorpusCriterionCheck::StateEquals { key, expected } => {
                        h.write_key(first, "kind");
                        h.write_str("state_equals");
                        h.write_key(first, "key");
                        h.write_str(key);
                        h.write_key(first, "expected");
                        h.write_str(expected);
                    }
                });
            });
        });
        h.write_key(first, "histories");
        h.write_object(|h, first| {
            h.write_key(first, "cold");
            h.write_array(&task.histories.cold, write_history_entry);
            h.write_key(first, "warm");
            h.write_array(&task.histories.warm, write_history_entry);
        });
        h.write_key(first, "secrets");
        h.write_array(&task.secrets, |h, s| h.write_str(s));
        h.write_key(first, "hidden_tests");
        h.write_array(&task.hidden_tests, |h, s| h.write_str(s));
    });
}

fn write_history_entry(h: &mut crate::canon::CanonJsonHasher, entry: &HistoryEntry) {
    h.write_object(|h, first| {
        h.write_key(first, "id");
        h.write_str(&entry.id);
        h.write_key(first, "kind");
        h.write_str(match entry.kind {
            HistoryEntryKind::UserRequest => "user_request",
            HistoryEntryKind::AssistantResponse => "assistant_response",
            HistoryEntryKind::ToolOutput => "tool_output",
            HistoryEntryKind::Evidence => "evidence",
            HistoryEntryKind::ConflictingEvidence => "conflicting_evidence",
        });
        h.write_key(first, "content");
        h.write_str(&entry.content);
        h.write_key(first, "language");
        h.write_str(&entry.language);
        h.write_key(first, "visibility");
        h.write_str(match entry.visibility {
            HistoryVisibility::Prompt => "prompt",
            HistoryVisibility::HarnessOnly => "harness_only",
        });
    });
}

/// Validate a corpus and derive its report, contexts, splits, and coverage.
pub fn judge_evaluation_corpus(
    request: &EvaluationCorpusRequest,
) -> Result<EvaluationCorpusReport, EvaluationCorpusError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(EvaluationCorpusError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    require_text(&request.corpus_id, "corpus_id")?;
    if request.tasks.is_empty() {
        return Err(EvaluationCorpusError::NoTasks);
    }
    if request.baseline.version != request.version {
        return Err(EvaluationCorpusError::BaselineVersionMismatch {
            version: request.version,
            baseline: request.baseline.version,
        });
    }
    require_digest(request.baseline.digest, "baseline.digest")?;
    let content_digest = evaluation_corpus_digest(&request.tasks);
    if request.baseline.digest != content_digest {
        return Err(EvaluationCorpusError::BaselineDigestMismatch);
    }

    for task in &request.tasks {
        for secret in &task.secrets {
            require_text(secret, "secrets")?;
        }
        for hidden in &task.hidden_tests {
            require_text(hidden, "hidden_tests")?;
        }
    }
    let all_secrets: Vec<&str> = request
        .tasks
        .iter()
        .flat_map(|task| task.secrets.iter().map(String::as_str))
        .collect();
    let all_hidden_tests: Vec<&str> = request
        .tasks
        .iter()
        .flat_map(|task| task.hidden_tests.iter().map(String::as_str))
        .collect();
    scan_corpus_metadata(request, &all_secrets, &all_hidden_tests)?;

    let mut task_ids = BTreeSet::new();
    let mut split_tracker = SplitTracker::default();
    let mut origins_seen = BTreeSet::new();
    let mut cohorts_seen = BTreeSet::new();
    let mut features_seen = BTreeSet::new();
    let mut languages_seen = BTreeSet::new();
    let mut origin_counts: BTreeMap<CorpusOriginKind, usize> = BTreeMap::new();
    let mut feature_counts: BTreeMap<CorpusFeature, usize> = BTreeMap::new();
    let mut language_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut cohort_accs: BTreeMap<CorpusCohort, CohortAccumulator> = CorpusCohort::ALL
        .into_iter()
        .map(|cohort| (cohort, CohortAccumulator::new(cohort)))
        .collect();

    for task in &request.tasks {
        require_text(&task.id, "task.id")?;
        if !task_ids.insert(task.id.clone()) {
            return Err(EvaluationCorpusError::DuplicateTask(task.id.clone()));
        }
        validate_task(task)?;
        split_tracker.track(task)?;
        let origin = task.labels.origin.kind();
        origins_seen.insert(origin);
        cohorts_seen.insert(task.cohort);
        languages_seen.insert(task.labels.language.clone());
        add_count(origin_counts.entry(origin).or_insert(0), 1)?;
        add_count(
            language_counts
                .entry(task.labels.language.clone())
                .or_insert(0),
            1,
        )?;
        for feature in &task.labels.features {
            features_seen.insert(*feature);
            add_count(feature_counts.entry(*feature).or_insert(0), 1)?;
        }
    }

    for origin in CorpusOriginKind::ALL {
        if !origins_seen.contains(&origin) {
            return Err(EvaluationCorpusError::MissingOrigin(origin));
        }
    }
    for cohort in CorpusCohort::ALL {
        if !cohorts_seen.contains(&cohort) {
            return Err(EvaluationCorpusError::MissingCohort(cohort));
        }
    }
    for feature in CorpusFeature::ALL {
        if !features_seen.contains(&feature) {
            return Err(EvaluationCorpusError::MissingFeature(feature));
        }
    }
    if languages_seen.len() < 2 {
        return Err(EvaluationCorpusError::NotMultilingual);
    }

    let mut task_reports = Vec::with_capacity(request.tasks.len());
    let mut total_cold_entries = 0_usize;
    let mut total_warm_entries = 0_usize;
    let mut total_cold_messages = 0_usize;
    let mut total_warm_messages = 0_usize;
    let mut excluded_harness_entries = 0_usize;
    for task in &request.tasks {
        let cold = generate_context(task, &task.histories.cold);
        let warm = generate_context(task, &task.histories.warm);
        scan_context("cold_context", &cold, &all_secrets, &all_hidden_tests)?;
        scan_context("warm_context", &warm, &all_secrets, &all_hidden_tests)?;

        let cold_entries = task.histories.cold.len();
        let warm_entries = task.histories.warm.len();
        let cold_messages = cold.messages.len();
        let warm_messages = warm.messages.len();
        let cold_harness_entries = task
            .histories
            .cold
            .iter()
            .filter(|entry| entry.visibility == HistoryVisibility::HarnessOnly)
            .count();
        let warm_harness_entries = task
            .histories
            .warm
            .iter()
            .filter(|entry| entry.visibility == HistoryVisibility::HarnessOnly)
            .count();

        let Some(accumulator) = cohort_accs.get_mut(&task.cohort) else {
            return Err(EvaluationCorpusError::MissingCohort(task.cohort));
        };
        add_count(&mut accumulator.tasks, 1)?;
        accumulator
            .repositories
            .insert(task.labels.repository.clone());
        accumulator
            .task_families
            .insert(task.labels.task_family.clone());
        accumulator
            .variant_groups
            .insert(task.labels.variant_group.clone());
        add_count(&mut accumulator.cold_entries, cold_entries)?;
        add_count(&mut accumulator.warm_entries, warm_entries)?;
        add_count(&mut accumulator.cold_messages, cold_messages)?;
        add_count(&mut accumulator.warm_messages, warm_messages)?;

        add_count(&mut total_cold_entries, cold_entries)?;
        add_count(&mut total_warm_entries, warm_entries)?;
        add_count(&mut total_cold_messages, cold_messages)?;
        add_count(&mut total_warm_messages, warm_messages)?;
        add_count(&mut excluded_harness_entries, cold_harness_entries)?;
        add_count(&mut excluded_harness_entries, warm_harness_entries)?;

        task_reports.push(CorpusTaskReport {
            id: task.id.clone(),
            cohort: task.cohort,
            labels: task.labels.clone(),
            success_criteria: task.success_criteria.clone(),
            cold,
            warm,
        });
    }

    let cohorts = cohort_accs
        .into_values()
        .map(CohortAccumulator::finish)
        .collect::<Result<Vec<_>, _>>()?;
    let tasks_count = to_u32(request.tasks.len())?;
    let tuning_tasks = cohort_tasks(&cohorts, CorpusCohort::Tuning);
    let promotion_tasks = cohort_tasks(&cohorts, CorpusCohort::Promotion);
    let sealed_release_tasks = cohort_tasks(&cohorts, CorpusCohort::SealedRelease);
    let held_out_tasks = promotion_tasks
        .checked_add(sealed_release_tasks)
        .ok_or(EvaluationCorpusError::Overflow)?;
    let totals = CorpusTotals {
        tasks: tasks_count,
        tuning_tasks,
        promotion_tasks,
        sealed_release_tasks,
        held_out_tasks,
        cold_entries: to_u64(total_cold_entries)?,
        warm_entries: to_u64(total_warm_entries)?,
        cold_messages: to_u64(total_cold_messages)?,
        warm_messages: to_u64(total_warm_messages)?,
        excluded_harness_entries: to_u64(excluded_harness_entries)?,
    };

    let origins = CorpusOriginKind::ALL
        .into_iter()
        .map(|origin| {
            Ok(OriginCount {
                origin,
                tasks: to_u32(*origin_counts.get(&origin).unwrap_or(&0))?,
            })
        })
        .collect::<Result<Vec<_>, EvaluationCorpusError>>()?;
    let features = CorpusFeature::ALL
        .into_iter()
        .map(|feature| {
            Ok(FeatureCount {
                feature,
                tasks: to_u32(*feature_counts.get(&feature).unwrap_or(&0))?,
            })
        })
        .collect::<Result<Vec<_>, EvaluationCorpusError>>()?;
    let languages = language_counts
        .into_iter()
        .map(|(language, count)| {
            Ok(LanguageCount {
                language,
                tasks: to_u32(count)?,
            })
        })
        .collect::<Result<Vec<_>, EvaluationCorpusError>>()?;
    let coverage = CorpusCoverage {
        origins,
        features,
        languages,
    };

    Ok(EvaluationCorpusReport {
        schema_version: request.schema_version,
        corpus_id: request.corpus_id.clone(),
        version: request.version,
        baseline: request.baseline,
        content_digest,
        totals,
        cohorts,
        coverage,
        tasks: task_reports,
    })
}

#[derive(Default)]
struct SplitTracker {
    repositories: BTreeMap<String, (CorpusCohort, String)>,
    task_families: BTreeMap<String, (CorpusCohort, String)>,
    variant_groups: BTreeMap<String, (CorpusCohort, String)>,
}

impl SplitTracker {
    fn track(&mut self, task: &EvaluationTask) -> Result<(), EvaluationCorpusError> {
        track_split(
            &mut self.repositories,
            SplitDimension::Repository,
            &task.labels.repository,
            task.cohort,
            &task.id,
        )?;
        track_split(
            &mut self.task_families,
            SplitDimension::TaskFamily,
            &task.labels.task_family,
            task.cohort,
            &task.id,
        )?;
        track_split(
            &mut self.variant_groups,
            SplitDimension::VariantGroup,
            &task.labels.variant_group,
            task.cohort,
            &task.id,
        )
    }
}

fn track_split(
    groups: &mut BTreeMap<String, (CorpusCohort, String)>,
    dimension: SplitDimension,
    group: &str,
    cohort: CorpusCohort,
    task_id: &str,
) -> Result<(), EvaluationCorpusError> {
    match groups.get(group) {
        Some((existing_cohort, existing_task)) if *existing_cohort != cohort => {
            Err(EvaluationCorpusError::SplitLeakage {
                dimension,
                group: group.to_string(),
                first_task: existing_task.clone(),
                second_task: task_id.to_string(),
            })
        }
        Some(_) => Ok(()),
        None => {
            groups.insert(group.to_string(), (cohort, task_id.to_string()));
            Ok(())
        }
    }
}

fn validate_task(task: &EvaluationTask) -> Result<(), EvaluationCorpusError> {
    validate_labels(&task.labels, &task.id)?;
    require_text(&task.objective, "objective")?;
    if task.success_criteria.is_empty() {
        return Err(EvaluationCorpusError::MissingCriteria {
            task: task.id.clone(),
        });
    }
    let mut criterion_ids = BTreeSet::new();
    for criterion in &task.success_criteria {
        require_text(&criterion.id, "criterion.id")?;
        require_text(&criterion.statement, "criterion.statement")?;
        if !criterion_ids.insert(criterion.id.as_str()) {
            return Err(EvaluationCorpusError::DuplicateCriterion {
                task: task.id.clone(),
                criterion: criterion.id.clone(),
            });
        }
        validate_check(&criterion.check)?;
    }
    if task.hidden_tests.is_empty() {
        return Err(EvaluationCorpusError::MissingHiddenTests {
            task: task.id.clone(),
        });
    }
    let mut hidden_tests = BTreeSet::new();
    for hidden in &task.hidden_tests {
        require_text(hidden, "hidden_tests")?;
        if !hidden_tests.insert(hidden.as_str()) {
            return Err(EvaluationCorpusError::DuplicateHiddenTest {
                task: task.id.clone(),
            });
        }
    }
    let mut secrets = BTreeSet::new();
    for secret in &task.secrets {
        require_text(secret, "secrets")?;
        if !secrets.insert(secret.as_str()) {
            return Err(EvaluationCorpusError::DuplicateSecret {
                task: task.id.clone(),
            });
        }
    }
    validate_histories(task)?;
    validate_features(task)
}

fn validate_labels(labels: &TaskLabels, task_id: &str) -> Result<(), EvaluationCorpusError> {
    require_text(&labels.repository, "labels.repository")?;
    require_text(&labels.task_family, "labels.task_family")?;
    require_text(&labels.variant_group, "labels.variant_group")?;
    require_text(&labels.language, "labels.language")?;
    match &labels.origin {
        CorpusOrigin::DeterministicFixture { fixture_id } => {
            require_text(fixture_id, "origin.fixture_id")?;
        }
        CorpusOrigin::AnonymizedCoding { source_alias }
        | CorpusOrigin::AnonymizedResearch { source_alias } => {
            require_text(source_alias, "origin.source_alias")?;
        }
    }
    let mut features = BTreeSet::new();
    for feature in &labels.features {
        if !features.insert(*feature) {
            return Err(EvaluationCorpusError::DuplicateFeature {
                task: task_id.to_string(),
                feature: *feature,
            });
        }
    }
    Ok(())
}

fn validate_check(check: &CorpusCriterionCheck) -> Result<(), EvaluationCorpusError> {
    match check {
        CorpusCriterionCheck::TestPass { test } => require_text(test, "criterion.check.test")?,
        CorpusCriterionCheck::CommandExit { command, .. } => {
            require_text(command, "criterion.check.command")?
        }
        CorpusCriterionCheck::FileDigest { path, digest } => {
            require_text(path, "criterion.check.path")?;
            require_digest(*digest, "criterion.check.digest")?;
        }
        CorpusCriterionCheck::OutputEquals { expected } => {
            require_text(expected, "criterion.check.expected")?;
        }
        CorpusCriterionCheck::StateEquals { key, expected } => {
            require_text(key, "criterion.check.key")?;
            require_text(expected, "criterion.check.expected")?;
        }
    }
    Ok(())
}

fn validate_histories(task: &EvaluationTask) -> Result<(), EvaluationCorpusError> {
    validate_history_arm(task, &task.histories.cold)?;
    validate_history_arm(task, &task.histories.warm)?;
    let unpaired = || EvaluationCorpusError::UnpairedHistories {
        task: task.id.clone(),
    };
    let cold = &task.histories.cold;
    let warm = &task.histories.warm;
    let Some(last) = warm.last() else {
        return Err(unpaired());
    };
    if cold.is_empty() || warm.len() <= cold.len() {
        return Err(unpaired());
    }
    let Some(start) = warm.len().checked_sub(cold.len()) else {
        return Err(unpaired());
    };
    let Some(suffix) = warm.get(start..) else {
        return Err(unpaired());
    };
    if suffix != cold.as_slice() {
        return Err(unpaired());
    }
    if last.kind != HistoryEntryKind::UserRequest {
        return Err(EvaluationCorpusError::MissingHistoryRequest {
            task: task.id.clone(),
        });
    }
    if last.visibility != HistoryVisibility::Prompt {
        return Err(EvaluationCorpusError::HiddenFinalRequest {
            task: task.id.clone(),
        });
    }
    if last.language != task.labels.language {
        return Err(EvaluationCorpusError::LanguageMismatch {
            task: task.id.clone(),
        });
    }
    Ok(())
}

fn validate_history_arm(
    task: &EvaluationTask,
    entries: &[HistoryEntry],
) -> Result<(), EvaluationCorpusError> {
    let mut ids = BTreeSet::new();
    for entry in entries {
        require_text(&entry.id, "history.id")?;
        require_text(&entry.content, "history.content")?;
        require_text(&entry.language, "history.language")?;
        if !ids.insert(entry.id.as_str()) {
            return Err(EvaluationCorpusError::DuplicateHistoryEntry {
                task: task.id.clone(),
                entry: entry.id.clone(),
            });
        }
    }
    Ok(())
}

fn validate_features(task: &EvaluationTask) -> Result<(), EvaluationCorpusError> {
    for feature in &task.labels.features {
        let consistent = match feature {
            CorpusFeature::LongHistory => task.histories.warm.len() >= LONG_HISTORY_MIN_ENTRIES,
            CorpusFeature::ConflictingEvidence => task.histories.warm.iter().any(|entry| {
                entry.kind == HistoryEntryKind::ConflictingEvidence
                    && entry.visibility == HistoryVisibility::Prompt
            }),
            CorpusFeature::MultilingualRequest => !is_english_label(&task.labels.language),
            CorpusFeature::ReadHeavy | CorpusFeature::OutputHeavy | CorpusFeature::Trivial => true,
        };
        if !consistent {
            return Err(EvaluationCorpusError::InconsistentFeature {
                task: task.id.clone(),
                feature: *feature,
            });
        }
    }
    Ok(())
}

fn is_english_label(language: &str) -> bool {
    let lower = language.trim().to_ascii_lowercase();
    let base = lower.split(['-', '_']).next();
    matches!(base, Some("en" | "eng" | "english"))
}

fn scan_corpus_metadata(
    request: &EvaluationCorpusRequest,
    secrets: &[&str],
    hidden_tests: &[&str],
) -> Result<(), EvaluationCorpusError> {
    scan_text("corpus_id", &request.corpus_id, secrets, hidden_tests)?;
    for task in &request.tasks {
        scan_text("task.id", &task.id, secrets, hidden_tests)?;
        let labels = &task.labels;
        scan_text(
            "labels.repository",
            &labels.repository,
            secrets,
            hidden_tests,
        )?;
        scan_text(
            "labels.task_family",
            &labels.task_family,
            secrets,
            hidden_tests,
        )?;
        scan_text(
            "labels.variant_group",
            &labels.variant_group,
            secrets,
            hidden_tests,
        )?;
        scan_text("labels.language", &labels.language, secrets, hidden_tests)?;
        match &labels.origin {
            CorpusOrigin::DeterministicFixture { fixture_id } => {
                scan_text("origin.fixture_id", fixture_id, secrets, hidden_tests)?;
            }
            CorpusOrigin::AnonymizedCoding { source_alias }
            | CorpusOrigin::AnonymizedResearch { source_alias } => {
                scan_text("origin.source_alias", source_alias, secrets, hidden_tests)?;
            }
        }
        scan_text("objective", &task.objective, secrets, hidden_tests)?;
        for criterion in &task.success_criteria {
            scan_text("criterion.id", &criterion.id, secrets, hidden_tests)?;
            scan_text(
                "criterion.statement",
                &criterion.statement,
                secrets,
                hidden_tests,
            )?;
            scan_check_metadata(&criterion.check, secrets, hidden_tests)?;
        }
        for arm in [&task.histories.cold, &task.histories.warm] {
            for entry in arm {
                if entry.visibility == HistoryVisibility::Prompt {
                    scan_text("history.id", &entry.id, secrets, hidden_tests)?;
                    scan_text("history.language", &entry.language, secrets, hidden_tests)?;
                    scan_text("history.content", &entry.content, secrets, hidden_tests)?;
                }
            }
        }
    }
    Ok(())
}

fn scan_check_metadata(
    check: &CorpusCriterionCheck,
    secrets: &[&str],
    hidden_tests: &[&str],
) -> Result<(), EvaluationCorpusError> {
    match check {
        CorpusCriterionCheck::TestPass { test } => {
            scan_text("criterion.check.test", test, secrets, hidden_tests)
        }
        CorpusCriterionCheck::CommandExit { command, .. } => {
            scan_text("criterion.check.command", command, secrets, hidden_tests)
        }
        CorpusCriterionCheck::FileDigest { path, .. } => {
            scan_text("criterion.check.path", path, secrets, hidden_tests)
        }
        CorpusCriterionCheck::OutputEquals { expected } => {
            scan_text("criterion.check.expected", expected, secrets, hidden_tests)
        }
        CorpusCriterionCheck::StateEquals { key, expected } => {
            scan_text("criterion.check.key", key, secrets, hidden_tests)?;
            scan_text("criterion.check.expected", expected, secrets, hidden_tests)
        }
    }
}

fn scan_text(
    field: &'static str,
    value: &str,
    secrets: &[&str],
    hidden_tests: &[&str],
) -> Result<(), EvaluationCorpusError> {
    if contains_needle(value, secrets) {
        return Err(EvaluationCorpusError::SecretLeak { field });
    }
    if contains_needle(value, hidden_tests) {
        return Err(EvaluationCorpusError::TestLeakage { field });
    }
    Ok(())
}

fn contains_needle(value: &str, needles: &[&str]) -> bool {
    needles
        .iter()
        .any(|needle| !needle.is_empty() && value.contains(needle))
}

struct CohortAccumulator {
    cohort: CorpusCohort,
    tasks: usize,
    repositories: BTreeSet<String>,
    task_families: BTreeSet<String>,
    variant_groups: BTreeSet<String>,
    cold_entries: usize,
    warm_entries: usize,
    cold_messages: usize,
    warm_messages: usize,
}

impl CohortAccumulator {
    fn new(cohort: CorpusCohort) -> Self {
        Self {
            cohort,
            tasks: 0,
            repositories: BTreeSet::new(),
            task_families: BTreeSet::new(),
            variant_groups: BTreeSet::new(),
            cold_entries: 0,
            warm_entries: 0,
            cold_messages: 0,
            warm_messages: 0,
        }
    }

    fn finish(self) -> Result<CohortSummary, EvaluationCorpusError> {
        Ok(CohortSummary {
            cohort: self.cohort,
            held_out: self.cohort.is_held_out(),
            tasks: to_u32(self.tasks)?,
            repositories: self.repositories.into_iter().collect(),
            task_families: self.task_families.into_iter().collect(),
            variant_groups: self.variant_groups.into_iter().collect(),
            cold_entries: to_u64(self.cold_entries)?,
            warm_entries: to_u64(self.warm_entries)?,
            cold_messages: to_u64(self.cold_messages)?,
            warm_messages: to_u64(self.warm_messages)?,
        })
    }
}

fn cohort_tasks(cohorts: &[CohortSummary], cohort: CorpusCohort) -> u32 {
    cohorts
        .iter()
        .find(|summary| summary.cohort == cohort)
        .map_or(0, |summary| summary.tasks)
}

fn generate_context(task: &EvaluationTask, entries: &[HistoryEntry]) -> GeneratedContext {
    let messages: Vec<ContextMessage> = entries
        .iter()
        .filter(|entry| entry.visibility == HistoryVisibility::Prompt)
        .map(|entry| ContextMessage {
            role: context_role(entry.kind),
            content: entry.content.clone(),
        })
        .collect();
    let digest = context_digest(&task.objective, &messages);
    GeneratedContext {
        objective: task.objective.clone(),
        messages,
        digest,
    }
}

fn context_role(kind: HistoryEntryKind) -> ContextRole {
    match kind {
        HistoryEntryKind::UserRequest => ContextRole::User,
        HistoryEntryKind::AssistantResponse => ContextRole::Assistant,
        HistoryEntryKind::ToolOutput => ContextRole::Tool,
        HistoryEntryKind::Evidence | HistoryEntryKind::ConflictingEvidence => ContextRole::Evidence,
    }
}

fn context_digest(objective: &str, messages: &[ContextMessage]) -> Sha256Digest {
    let mut h = crate::canon::CanonJsonHasher::new();
    h.write_object(|h, first| {
        h.write_key(first, "objective");
        h.write_str(objective);
        h.write_key(first, "messages");
        h.write_array(messages, |h, m| {
            h.write_object(|h, first| {
                h.write_key(first, "role");
                h.write_str(match m.role {
                    ContextRole::User => "user",
                    ContextRole::Assistant => "assistant",
                    ContextRole::Tool => "tool",
                    ContextRole::Evidence => "evidence",
                });
                h.write_key(first, "content");
                h.write_str(&m.content);
            });
        });
    });
    h.finish()
}

fn context_contains(context: &GeneratedContext, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    context.objective.contains(needle)
        || context
            .messages
            .iter()
            .any(|message| message.content.contains(needle))
}

fn scan_context(
    field: &'static str,
    context: &GeneratedContext,
    secrets: &[&str],
    hidden_tests: &[&str],
) -> Result<(), EvaluationCorpusError> {
    if secrets
        .iter()
        .any(|secret| context_contains(context, secret))
    {
        return Err(EvaluationCorpusError::SecretLeak { field });
    }
    if hidden_tests
        .iter()
        .any(|hidden| context_contains(context, hidden))
    {
        return Err(EvaluationCorpusError::TestLeakage { field });
    }
    Ok(())
}

fn require_text(value: &str, field: &'static str) -> Result<(), EvaluationCorpusError> {
    if value.trim().is_empty() {
        return Err(EvaluationCorpusError::BlankField { field });
    }
    Ok(())
}

fn require_digest(digest: Sha256Digest, field: &'static str) -> Result<(), EvaluationCorpusError> {
    if digest.0 == [0; 32] {
        return Err(EvaluationCorpusError::ZeroDigest { field });
    }
    Ok(())
}

fn add_count(total: &mut usize, amount: usize) -> Result<(), EvaluationCorpusError> {
    *total = total
        .checked_add(amount)
        .ok_or(EvaluationCorpusError::Overflow)?;
    Ok(())
}

fn to_u32(value: usize) -> Result<u32, EvaluationCorpusError> {
    u32::try_from(value).map_err(|_| EvaluationCorpusError::Overflow)
}

fn to_u64(value: usize) -> Result<u64, EvaluationCorpusError> {
    u64::try_from(value).map_err(|_| EvaluationCorpusError::Overflow)
}
