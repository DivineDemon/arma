//! Verification runner for one root.
//!
//! [`plan_verification_run`] orders typed commands. Fast compiler and lint
//! checks on touched files come first, then affected tests, then mandatory
//! tests a missing dependency edge would have dropped, then the required
//! suite, then a trusted formatter. The suite stays in the plan when the
//! caller names it. A missing edge does not remove a mandatory test.
//!
//! [`judge_verification_run`] plans again from the request. A stored plan is
//! not an input. Each captured run carries limits, logs, an exit code, artifact
//! hashes, and a revision binding from [`bind_run_evidence`]. A timeout, a
//! flaky exit, a stale revision, a tampered hash, or an evidence digest that
//! does not match the captured bytes blocks. A passing exit covers only the
//! criterion bound to that check. Format, compile, and lint passes do not.
//! A green affected subset does not complete a root while the suite is open.
//!
//! Format, compile, and lint commands are admitted only for touched paths
//! already covered by a grant of that kind. This module does not create
//! grants. A rewrite outside the command's paths, and a hook that runs the
//! same command again, are rejected. Any edit changes the revision binding.
//!
//! Diagnostic signatures are compared with the pre-edit baseline. The record
//! has no field for private reasoning. Acceptance assertions and project
//! verify-skill drives are [`crate::judge_acceptance`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AcceptanceCriterionId, ObservedCheck, ObservedOutcome, RootTaskId, SchemaVersion, Sha256Digest,
};

/// Kind of path grant that already exists. The runner does not grant a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantKind {
    Format,
    Compile,
    Lint,
}

impl GrantKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Compile => "compile",
            Self::Lint => "lint",
        }
    }
}

impl fmt::Display for GrantKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What a dependency-graph node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Source,
    Test,
}

/// Why a typed command is in the run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandPurpose {
    AffectedTest,
    RequiredSuite,
    Format,
    Compile,
    Lint,
}

impl CommandPurpose {
    const fn grant(self) -> Option<GrantKind> {
        match self {
            Self::Format => Some(GrantKind::Format),
            Self::Compile => Some(GrantKind::Compile),
            Self::Lint => Some(GrantKind::Lint),
            Self::AffectedTest | Self::RequiredSuite => None,
        }
    }

    const fn is_hook_shaped(self) -> bool {
        self.grant().is_some()
    }
}

/// Where a planned command sits in the run.
///
/// Declaration order is the execution order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunPhase {
    FastCheck,
    Affected,
    RetainedMandatory,
    FinalSuite,
    PostEditFormat,
}

impl RunPhase {
    const fn is_intermediate(self) -> bool {
        matches!(
            self,
            Self::FastCheck | Self::Affected | Self::RetainedMandatory
        )
    }

    const fn compares_diagnostics(self) -> bool {
        matches!(
            self,
            Self::Affected | Self::RetainedMandatory | Self::FinalSuite
        )
    }

    /// A pass in this phase can cover a criterion bound to the same check.
    const fn proves_criterion(self) -> bool {
        self.compares_diagnostics()
    }
}

/// Wall, CPU, memory, and captured-output ceilings. Each must be positive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub wall_ms: u64,
    pub cpu_ms: u64,
    pub memory_bytes: u64,
    pub output_bytes: u64,
}

impl ResourceLimits {
    fn is_positive(&self) -> bool {
        self.wall_ms > 0 && self.cpu_ms > 0 && self.memory_bytes > 0 && self.output_bytes > 0
    }
}

/// Paths an existing grant already allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathGrant {
    pub kind: GrantKind,
    pub paths: Vec<String>,
}

/// One node in the project dependency graph.
///
/// `mandatory` on a test keeps that test in the plan when no edge reaches it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNode {
    pub name: String,
    pub kind: NodeKind,
    pub mandatory: bool,
}

/// `dependent` depends on `dependency`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphEdge {
    pub dependent: String,
    pub dependency: String,
}

/// Project graph used to choose affected tests.
///
/// Node names and touched paths are the same identity. A touched source
/// selects the tests that transitively depend on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// A criterion discharged only by a passing test or suite check of this name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionCheck {
    pub criterion_id: AcceptanceCriterionId,
    pub check: String,
}

/// Typed argv invocation. `program` is one executable, not a shell line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    pub id: String,
    pub purpose: CommandPurpose,
    pub program: String,
    pub args: Vec<String>,
    pub paths: Vec<String>,
    /// Stable check name for ordering, baseline comparison, and criteria.
    pub check: String,
    pub limits: ResourceLimits,
}

/// Request the runner plans and judges. There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRunRequest {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub touched: Vec<String>,
    pub grants: Vec<PathGrant>,
    pub graph: DependencyGraph,
    /// Suite checks that stay required even when they are not affected.
    pub required_suite: Vec<String>,
    pub criteria: Vec<CriterionCheck>,
    pub commands: Vec<CommandSpec>,
    /// Pre-edit observations. Signatures are compared. They do not waive the suite.
    pub baseline: Vec<ObservedCheck>,
}

/// One command in execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCommand {
    pub id: String,
    pub purpose: CommandPurpose,
    pub phase: RunPhase,
    pub check: String,
    pub program: String,
    pub args: Vec<String>,
    pub paths: Vec<String>,
    pub limits: ResourceLimits,
}

/// Plan derived from a request. Construct it with [`plan_verification_run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPlan {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub commands: Vec<PlannedCommand>,
    /// Suite names in request order, including names with no command yet.
    pub preserved_suite: Vec<String>,
    /// Mandatory tests that no dependency edge reached, in name order.
    pub retained_without_edge: Vec<String>,
}

/// Artifact bytes and the hash the capture claims for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimedArtifact {
    pub path: String,
    pub bytes: String,
    pub claimed_sha256: Sha256Digest,
}

/// One captured command. `evidence` is [`bind_run_evidence`] at `revision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunObservation {
    pub command_id: String,
    pub revision: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub triggered_by_hook: bool,
    pub wall_ms: u64,
    pub cpu_ms: u64,
    pub memory_bytes: u64,
    pub stdout: String,
    pub stderr: String,
    pub claimed_stdout_sha256: Sha256Digest,
    pub claimed_stderr_sha256: Sha256Digest,
    pub artifacts: Vec<ClaimedArtifact>,
    /// Defect signature for a non-zero exit. Blank on a pass.
    pub diagnostic: String,
    pub files_rewritten: Vec<String>,
    pub evidence: Sha256Digest,
}

/// Another exit for the same command. A disagreement is a flaky exit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRepeat {
    pub command_id: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

/// Captured runs for the request's revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationSubmission {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub revision: String,
    pub observations: Vec<RunObservation>,
    pub repeats: Vec<RunRepeat>,
}

/// Bytes that [`bind_run_evidence`] hashes. Paths are trimmed. Log bytes are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceInput {
    pub revision: String,
    pub command_id: String,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub triggered_by_hook: bool,
    pub wall_ms: u64,
    pub cpu_ms: u64,
    pub memory_bytes: u64,
    pub diagnostic: String,
    pub stdout: String,
    pub stderr: String,
    pub artifacts: Vec<ArtifactBody>,
    pub files_rewritten: Vec<String>,
}

/// One artifact body included in an evidence binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactBody {
    pub path: String,
    pub bytes: String,
}

/// Which ceiling a run exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    Cpu,
    Memory,
    Output,
}

/// Judgment of one planned or retained check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StepStatus {
    Passed {},
    Failed {
        signature: String,
    },
    TimedOut {},
    Flaky {},
    StaleRevision {
        observed: String,
    },
    Tampered {},
    /// The evidence digest does not match this revision and these bytes.
    UnboundEvidence {},
    UnrelatedRewrite {
        paths: Vec<String>,
    },
    RecursiveHook {},
    LimitExceeded {
        limit: LimitKind,
    },
    Missing {},
}

impl StepStatus {
    pub const fn is_pass(&self) -> bool {
        matches!(self, Self::Passed {})
    }
}

/// How a new diagnostic sits against the baseline observation of the same check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DiagnosticRelation {
    NoBaseline {},
    SameSignature { signature: String },
    ChangedSignature { before: String, after: String },
    NewFailure { signature: String },
    Cleared { before: String },
    UnchangedPass {},
}

/// One step in the judged run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepJudgment {
    /// Absent when a required check had no command.
    pub command_id: Option<String>,
    pub phase: RunPhase,
    pub check: String,
    pub status: StepStatus,
}

/// Baseline comparison for one test or suite check that actually ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticJudgment {
    pub check: String,
    pub relation: DiagnosticRelation,
}

/// Whether the bound check passed as a test or suite command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionJudgment {
    pub criterion_id: AcceptanceCriterionId,
    pub check: String,
    pub covered: bool,
}

/// Whether the captured run completes the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunCompletion {
    Accepted,
    Blocked,
}

/// Plan, step judgments, diagnostic comparison, and completion.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRunReport {
    pub revision: String,
    pub plan: VerificationPlan,
    pub steps: Vec<StepJudgment>,
    pub diagnostics: Vec<DiagnosticJudgment>,
    pub criteria: Vec<CriterionJudgment>,
    /// Affected or fast checks passed, and a required suite check did not.
    pub green_subset: bool,
    pub completion: RunCompletion,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum RunnerError {
    #[error("unsupported verification runner schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("verification revision is blank")]
    BlankRevision,
    #[error("touched path is blank")]
    BlankTouchedPath,
    #[error("duplicate touched path {0}")]
    DuplicateTouchedPath(String),
    #[error("grant path is blank")]
    BlankGrantPath,
    #[error("duplicate {kind} grant for {path}")]
    DuplicateGrantPath { kind: GrantKind, path: String },
    #[error("dependency node name is blank")]
    BlankNode,
    #[error("duplicate dependency node {0}")]
    DuplicateNode(String),
    #[error("edge {dependent} -> {dependency} names an unknown node")]
    UnknownEdge {
        dependent: String,
        dependency: String,
    },
    #[error("dependency node {0} depends on itself")]
    SelfEdge(String),
    #[error("duplicate edge {dependent} -> {dependency}")]
    DuplicateEdge {
        dependent: String,
        dependency: String,
    },
    #[error("required suite check is blank")]
    BlankSuiteCheck,
    #[error("duplicate required suite check {0}")]
    DuplicateSuiteCheck(String),
    #[error("acceptance criterion {0} names a blank check")]
    BlankCriterionCheck(AcceptanceCriterionId),
    #[error("duplicate acceptance criterion {0}")]
    DuplicateCriterion(AcceptanceCriterionId),
    #[error("command id is blank")]
    BlankCommandId,
    #[error("duplicate command {0}")]
    DuplicateCommand(String),
    #[error("command {0} has a blank program")]
    BlankProgram(String),
    #[error("command {0} is a shell invocation")]
    ShellInvocation(String),
    #[error("command {command} has an argument that is not a single typed token")]
    IllegalArgument { command: String },
    #[error("command {0} has a blank check")]
    BlankCheck(String),
    #[error("duplicate check {0}")]
    DuplicateCheck(String),
    #[error("command {command} has a limit that is not positive")]
    NonPositiveLimit { command: String },
    #[error("command {command} names no paths")]
    EmptyCommandPaths { command: String },
    #[error("command {command} has a blank path")]
    BlankCommandPath { command: String },
    #[error("command {command} repeats path {path}")]
    DuplicateCommandPath { command: String, path: String },
    #[error("command {command} names untouched path {path}")]
    UntouchedPath { command: String, path: String },
    #[error("command {command} path {path} is not covered by an existing {kind} grant")]
    MissingGrant {
        command: String,
        kind: GrantKind,
        path: String,
    },
    #[error("command {command} names unknown test {check}")]
    UnknownCommandCheck { command: String, check: String },
    #[error("command {command} does not match its check")]
    PurposeMismatch { command: String },
    #[error("command {command} check {check} is not an affected, mandatory, or criterion test")]
    NotSelected { command: String, check: String },
    #[error("command {command} repeats a format, compile, or lint hook")]
    RecursiveHook { command: String },
    #[error("baseline check name is blank")]
    BlankBaselineCheck,
    #[error("duplicate baseline check {0}")]
    DuplicateBaselineCheck(String),
    #[error("baseline check {0} failed without a signature")]
    BlankBaselineSignature(String),
    #[error("baseline check {0} is missing a reason")]
    BlankBaselineReason(String),
    #[error("submission root {submission} does not match request {request}")]
    RootMismatch {
        request: RootTaskId,
        submission: RootTaskId,
    },
    #[error("submission revision {submission} does not match request {request}")]
    RevisionMismatch { request: String, submission: String },
    #[error("observation names unknown command {0}")]
    UnknownObservation(String),
    #[error("duplicate observation for command {0}")]
    DuplicateObservation(String),
    #[error("repeat names unknown command {0}")]
    UnknownRepeat(String),
    #[error("command {0} has a blank artifact path")]
    BlankArtifactPath(String),
    #[error("command {command} repeats artifact {path}")]
    DuplicateArtifact { command: String, path: String },
    #[error("command {0} rewrites a blank path")]
    BlankRewrittenPath(String),
    #[error("command {0} finished without an exit code")]
    MissingExit(String),
    #[error("command {command} pairs a passing exit with a diagnostic")]
    InconsistentDiagnostic { command: String },
    #[error("command {0} failed without a diagnostic signature")]
    BlankDiagnostic(String),
    #[error("failed to serialize canonical verification run evidence: {0}")]
    CanonicalSerialization(String),
}

/// SHA-256 of the exact bytes.
pub fn content_sha256(bytes: &[u8]) -> Sha256Digest {
    crate::canon::sha256_bytes(bytes)
}

/// SHA-256 of the captured run at this revision.
///
/// Log and artifact bytes are hashed exactly. Revision, command id, diagnostic,
/// and paths are trimmed. A later edit, a different exit, a hook flag, or a
/// different measurement does not verify against the previous digest.
pub fn bind_run_evidence(input: &EvidenceInput) -> Result<Sha256Digest, RunnerError> {
    let revision = required_text(&input.revision).ok_or(RunnerError::BlankRevision)?;
    let command_id = required_text(&input.command_id).ok_or(RunnerError::BlankCommandId)?;
    let diagnostic = input.diagnostic.trim().to_string();
    let mut artifacts = Vec::with_capacity(input.artifacts.len());
    let mut seen = BTreeSet::new();
    for artifact in &input.artifacts {
        let path = required_text(&artifact.path)
            .ok_or(RunnerError::BlankArtifactPath(command_id.clone()))?;
        if !seen.insert(path.clone()) {
            return Err(RunnerError::DuplicateArtifact {
                command: command_id,
                path,
            });
        }
        artifacts.push(ArtifactCanon {
            path,
            sha256: content_sha256(artifact.bytes.as_bytes()),
        });
    }
    artifacts.sort_by(|left, right| left.path.cmp(&right.path));
    let files_rewritten = normalize_names(&input.files_rewritten, || {
        RunnerError::BlankRewrittenPath(command_id.clone())
    })?;
    let canon = EvidenceCanon {
        revision,
        command_id,
        exit_code: input.exit_code,
        timed_out: input.timed_out,
        triggered_by_hook: input.triggered_by_hook,
        wall_ms: input.wall_ms,
        cpu_ms: input.cpu_ms,
        memory_bytes: input.memory_bytes,
        diagnostic,
        stdout_sha256: content_sha256(input.stdout.as_bytes()),
        stderr_sha256: content_sha256(input.stderr.as_bytes()),
        artifacts: &artifacts,
        files_rewritten: &files_rewritten,
    };
    crate::canon::canonical_sha256(&canon)
        .map_err(|error| RunnerError::CanonicalSerialization(error.to_string()))
}

/// Order affected tests first and keep the required suite.
pub fn plan_verification_run(
    request: &VerificationRunRequest,
) -> Result<VerificationPlan, RunnerError> {
    normalize_request(request)?.plan()
}

/// Judge captured runs against a plan derived again from `request`.
pub fn judge_verification_run(
    request: &VerificationRunRequest,
    submission: &VerificationSubmission,
) -> Result<VerificationRunReport, RunnerError> {
    let normalized = normalize_request(request)?;
    if submission.schema_version != SchemaVersion::V1 {
        return Err(RunnerError::UnsupportedSchema(submission.schema_version));
    }
    let plan = normalized.plan()?;
    if submission.root_task_id != normalized.root_task_id {
        return Err(RunnerError::RootMismatch {
            request: normalized.root_task_id,
            submission: submission.root_task_id,
        });
    }
    let revision = required_text(&submission.revision).ok_or(RunnerError::BlankRevision)?;
    if revision != plan.revision {
        return Err(RunnerError::RevisionMismatch {
            request: plan.revision.clone(),
            submission: revision,
        });
    }
    let observations = normalize_observations(&submission.observations, &plan)?;
    let repeats = normalize_repeats(&submission.repeats, &plan)?;
    judge_plan(&normalized, plan, &observations, &repeats)
}

struct Normalized {
    root_task_id: RootTaskId,
    revision: String,
    touched: BTreeSet<String>,
    grants: BTreeMap<GrantKind, BTreeSet<String>>,
    nodes: BTreeMap<String, NodeKind>,
    mandatory: BTreeSet<String>,
    reverse: BTreeMap<String, BTreeSet<String>>,
    suite: Vec<String>,
    suite_set: BTreeSet<String>,
    criteria: Vec<CriterionCheck>,
    criterion_checks: BTreeSet<String>,
    commands: Vec<CommandSpec>,
    baseline: BTreeMap<String, ObservedOutcome>,
}

impl Normalized {
    fn plan(&self) -> Result<VerificationPlan, RunnerError> {
        schedule(self)
    }
}

fn normalize_request(request: &VerificationRunRequest) -> Result<Normalized, RunnerError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(RunnerError::UnsupportedSchema(request.schema_version));
    }
    let revision = required_text(&request.revision).ok_or(RunnerError::BlankRevision)?;
    let touched = unique_names(
        &request.touched,
        || RunnerError::BlankTouchedPath,
        RunnerError::DuplicateTouchedPath,
    )?;
    let grants = normalize_grants(&request.grants)?;
    let graph = normalize_graph(&request.graph)?;
    let suite = unique_names(
        &request.required_suite,
        || RunnerError::BlankSuiteCheck,
        RunnerError::DuplicateSuiteCheck,
    )?;
    let suite_set = suite.iter().cloned().collect();
    let criteria = normalize_criteria(&request.criteria)?;
    let commands = normalize_commands(&request.commands, &suite_set)?;
    let baseline = normalize_baseline(&request.baseline)?;
    Ok(Normalized {
        root_task_id: request.root_task_id,
        revision,
        touched: touched.iter().cloned().collect(),
        grants,
        nodes: graph.nodes,
        mandatory: graph.mandatory,
        reverse: graph.reverse,
        suite_set,
        suite,
        criterion_checks: criteria.iter().map(|item| item.check.clone()).collect(),
        criteria,
        commands,
        baseline,
    })
}

fn normalize_grants(
    grants: &[PathGrant],
) -> Result<BTreeMap<GrantKind, BTreeSet<String>>, RunnerError> {
    let mut index: BTreeMap<GrantKind, BTreeSet<String>> = BTreeMap::new();
    for grant in grants {
        let paths = index.entry(grant.kind).or_default();
        for path in &grant.paths {
            let path = required_text(path).ok_or(RunnerError::BlankGrantPath)?;
            if !paths.insert(path.clone()) {
                return Err(RunnerError::DuplicateGrantPath {
                    kind: grant.kind,
                    path,
                });
            }
        }
    }
    Ok(index)
}

struct GraphIndex {
    nodes: BTreeMap<String, NodeKind>,
    mandatory: BTreeSet<String>,
    reverse: BTreeMap<String, BTreeSet<String>>,
}

fn normalize_graph(graph: &DependencyGraph) -> Result<GraphIndex, RunnerError> {
    let mut nodes = BTreeMap::new();
    let mut mandatory = BTreeSet::new();
    for node in &graph.nodes {
        let name = required_text(&node.name).ok_or(RunnerError::BlankNode)?;
        if nodes.insert(name.clone(), node.kind).is_some() {
            return Err(RunnerError::DuplicateNode(name));
        }
        if node.mandatory && node.kind == NodeKind::Test {
            mandatory.insert(name);
        }
    }
    let mut seen = BTreeSet::new();
    let mut reverse: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in &graph.edges {
        let dependent = required_text(&edge.dependent).ok_or(RunnerError::BlankNode)?;
        let dependency = required_text(&edge.dependency).ok_or(RunnerError::BlankNode)?;
        if !nodes.contains_key(&dependent) || !nodes.contains_key(&dependency) {
            return Err(RunnerError::UnknownEdge {
                dependent,
                dependency,
            });
        }
        if dependent == dependency {
            return Err(RunnerError::SelfEdge(dependent));
        }
        if !seen.insert((dependent.clone(), dependency.clone())) {
            return Err(RunnerError::DuplicateEdge {
                dependent,
                dependency,
            });
        }
        reverse.entry(dependency).or_default().insert(dependent);
    }
    Ok(GraphIndex {
        nodes,
        mandatory,
        reverse,
    })
}

fn normalize_criteria(items: &[CriterionCheck]) -> Result<Vec<CriterionCheck>, RunnerError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(items.len());
    for item in items {
        if !seen.insert(item.criterion_id) {
            return Err(RunnerError::DuplicateCriterion(item.criterion_id));
        }
        let check = required_text(&item.check)
            .ok_or(RunnerError::BlankCriterionCheck(item.criterion_id))?;
        normalized.push(CriterionCheck {
            criterion_id: item.criterion_id,
            check,
        });
    }
    Ok(normalized)
}

fn normalize_commands(
    commands: &[CommandSpec],
    suite: &BTreeSet<String>,
) -> Result<Vec<CommandSpec>, RunnerError> {
    let mut ids = BTreeSet::new();
    let mut checks = BTreeSet::new();
    let mut normalized = Vec::with_capacity(commands.len());
    for command in commands {
        let id = required_text(&command.id).ok_or(RunnerError::BlankCommandId)?;
        if !ids.insert(id.clone()) {
            return Err(RunnerError::DuplicateCommand(id));
        }
        let program =
            required_text(&command.program).ok_or_else(|| RunnerError::BlankProgram(id.clone()))?;
        if shell_program(&program) {
            return Err(RunnerError::ShellInvocation(id));
        }
        if !typed_token(&program) {
            return Err(RunnerError::IllegalArgument { command: id });
        }
        for arg in &command.args {
            if !typed_token(arg) {
                return Err(RunnerError::IllegalArgument { command: id });
            }
        }
        let check =
            required_text(&command.check).ok_or_else(|| RunnerError::BlankCheck(id.clone()))?;
        if !checks.insert(check.clone()) {
            return Err(RunnerError::DuplicateCheck(check));
        }
        if !command.limits.is_positive() {
            return Err(RunnerError::NonPositiveLimit { command: id });
        }
        if command.purpose.grant().is_some() && suite.contains(&check) {
            return Err(RunnerError::PurposeMismatch { command: id });
        }
        let paths = normalize_command_paths(&id, &command.paths)?;
        normalized.push(CommandSpec {
            id,
            purpose: command.purpose,
            program,
            args: command.args.clone(),
            paths,
            check,
            limits: command.limits.clone(),
        });
    }
    Ok(normalized)
}

fn normalize_command_paths(command: &str, paths: &[String]) -> Result<Vec<String>, RunnerError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(paths.len());
    for path in paths {
        let path = required_text(path).ok_or_else(|| RunnerError::BlankCommandPath {
            command: command.to_string(),
        })?;
        if !seen.insert(path.clone()) {
            return Err(RunnerError::DuplicateCommandPath {
                command: command.to_string(),
                path,
            });
        }
        normalized.push(path);
    }
    Ok(normalized)
}

fn normalize_baseline(
    checks: &[ObservedCheck],
) -> Result<BTreeMap<String, ObservedOutcome>, RunnerError> {
    let mut index = BTreeMap::new();
    for check in checks {
        let name = required_text(&check.check).ok_or(RunnerError::BlankBaselineCheck)?;
        let outcome = match &check.outcome {
            ObservedOutcome::Passed {} => ObservedOutcome::Passed {},
            ObservedOutcome::Failed { signature } => {
                let signature = required_text(signature)
                    .ok_or_else(|| RunnerError::BlankBaselineSignature(name.clone()))?;
                ObservedOutcome::Failed { signature }
            }
            ObservedOutcome::SetupBroken { reason } | ObservedOutcome::Inconclusive { reason } => {
                let reason = required_text(reason)
                    .ok_or_else(|| RunnerError::BlankBaselineReason(name.clone()))?;
                match &check.outcome {
                    ObservedOutcome::SetupBroken { .. } => ObservedOutcome::SetupBroken { reason },
                    _ => ObservedOutcome::Inconclusive { reason },
                }
            }
        };
        if index.insert(name.clone(), outcome).is_some() {
            return Err(RunnerError::DuplicateBaselineCheck(name));
        }
    }
    Ok(index)
}

fn schedule(norm: &Normalized) -> Result<VerificationPlan, RunnerError> {
    let affected = affected_tests(&norm.nodes, &norm.reverse, &norm.touched);
    let mut compiles = Vec::new();
    let mut lints = Vec::new();
    let mut affected_cmds = Vec::new();
    let mut retained_cmds = Vec::new();
    let mut suite_cmds = BTreeMap::new();
    let mut formats = Vec::new();
    let mut hooks = BTreeSet::new();
    for command in &norm.commands {
        if let Some(kind) = command.purpose.grant() {
            authorize(command, kind, norm)?;
            reject_repeat_hook(command, &mut hooks)?;
        }
        match command.purpose {
            CommandPurpose::Compile => compiles.push(planned(command, RunPhase::FastCheck)),
            CommandPurpose::Lint => lints.push(planned(command, RunPhase::FastCheck)),
            CommandPurpose::Format => formats.push(planned(command, RunPhase::PostEditFormat)),
            CommandPurpose::RequiredSuite => admit_suite(command, norm, &mut suite_cmds)?,
            CommandPurpose::AffectedTest => {
                admit_test(
                    command,
                    norm,
                    &affected,
                    &mut affected_cmds,
                    &mut retained_cmds,
                )?;
            }
        }
    }
    compiles.sort_by(by_name);
    lints.sort_by(by_name);
    affected_cmds.sort_by(by_name);
    retained_cmds.sort_by(by_name);
    formats.sort_by(by_name);
    let mut commands = Vec::new();
    commands.extend(compiles);
    commands.extend(lints);
    commands.extend(affected_cmds);
    commands.extend(retained_cmds);
    for name in &norm.suite {
        if let Some(command) = suite_cmds.remove(name) {
            commands.push(command);
        }
    }
    commands.extend(formats);
    let retained_without_edge = norm
        .mandatory
        .iter()
        .filter(|name| !affected.contains(*name))
        .cloned()
        .collect();
    Ok(VerificationPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: norm.root_task_id,
        revision: norm.revision.clone(),
        commands,
        preserved_suite: norm.suite.clone(),
        retained_without_edge,
    })
}

fn admit_suite(
    command: &CommandSpec,
    norm: &Normalized,
    suite_cmds: &mut BTreeMap<String, PlannedCommand>,
) -> Result<(), RunnerError> {
    if !norm.suite_set.contains(&command.check) {
        return Err(RunnerError::PurposeMismatch {
            command: command.id.clone(),
        });
    }
    suite_cmds.insert(
        command.check.clone(),
        planned(command, RunPhase::FinalSuite),
    );
    Ok(())
}

fn admit_test(
    command: &CommandSpec,
    norm: &Normalized,
    affected: &BTreeSet<String>,
    affected_cmds: &mut Vec<PlannedCommand>,
    retained_cmds: &mut Vec<PlannedCommand>,
) -> Result<(), RunnerError> {
    if norm.suite_set.contains(&command.check) {
        return Err(RunnerError::PurposeMismatch {
            command: command.id.clone(),
        });
    }
    match norm.nodes.get(&command.check) {
        Some(NodeKind::Test) => {}
        Some(NodeKind::Source) => {
            return Err(RunnerError::PurposeMismatch {
                command: command.id.clone(),
            });
        }
        None => {
            return Err(RunnerError::UnknownCommandCheck {
                command: command.id.clone(),
                check: command.check.clone(),
            });
        }
    }
    let reached = affected.contains(&command.check);
    let kept = reached
        || norm.mandatory.contains(&command.check)
        || norm.criterion_checks.contains(&command.check);
    if !kept {
        return Err(RunnerError::NotSelected {
            command: command.id.clone(),
            check: command.check.clone(),
        });
    }
    let phase = if reached {
        RunPhase::Affected
    } else {
        RunPhase::RetainedMandatory
    };
    let planned = planned(command, phase);
    if reached {
        affected_cmds.push(planned);
    } else {
        retained_cmds.push(planned);
    }
    Ok(())
}

fn authorize(command: &CommandSpec, kind: GrantKind, norm: &Normalized) -> Result<(), RunnerError> {
    if command.paths.is_empty() {
        return Err(RunnerError::EmptyCommandPaths {
            command: command.id.clone(),
        });
    }
    let granted = norm.grants.get(&kind);
    for path in &command.paths {
        if !norm.touched.contains(path) {
            return Err(RunnerError::UntouchedPath {
                command: command.id.clone(),
                path: path.clone(),
            });
        }
        let allowed = granted.is_some_and(|paths| paths.contains(path));
        if !allowed {
            return Err(RunnerError::MissingGrant {
                command: command.id.clone(),
                kind,
                path: path.clone(),
            });
        }
    }
    Ok(())
}

fn reject_repeat_hook(
    command: &CommandSpec,
    hooks: &mut BTreeSet<(CommandPurpose, String, Vec<String>)>,
) -> Result<(), RunnerError> {
    if !command.purpose.is_hook_shaped() {
        return Ok(());
    }
    let mut paths = command.paths.clone();
    paths.sort();
    let key = (command.purpose, command.program.clone(), paths);
    if !hooks.insert(key) {
        return Err(RunnerError::RecursiveHook {
            command: command.id.clone(),
        });
    }
    Ok(())
}

fn affected_tests(
    nodes: &BTreeMap<String, NodeKind>,
    reverse: &BTreeMap<String, BTreeSet<String>>,
    touched: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack: Vec<String> = touched
        .iter()
        .filter(|name| nodes.contains_key(*name))
        .cloned()
        .collect();
    while let Some(name) = stack.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(dependents) = reverse.get(&name) {
            stack.extend(dependents.iter().cloned());
        }
    }
    seen.into_iter()
        .filter(|name| nodes.get(name) == Some(&NodeKind::Test))
        .collect()
}

fn planned(command: &CommandSpec, phase: RunPhase) -> PlannedCommand {
    PlannedCommand {
        id: command.id.clone(),
        purpose: command.purpose,
        phase,
        check: command.check.clone(),
        program: command.program.clone(),
        args: command.args.clone(),
        paths: command.paths.clone(),
        limits: command.limits.clone(),
    }
}

fn by_name(left: &PlannedCommand, right: &PlannedCommand) -> std::cmp::Ordering {
    left.check.cmp(&right.check).then(left.id.cmp(&right.id))
}

fn normalize_observations(
    observations: &[RunObservation],
    plan: &VerificationPlan,
) -> Result<BTreeMap<String, RunObservation>, RunnerError> {
    let known: BTreeSet<&str> = plan
        .commands
        .iter()
        .map(|command| command.id.as_str())
        .collect();
    let mut index = BTreeMap::new();
    for observation in observations {
        let command_id =
            required_text(&observation.command_id).ok_or(RunnerError::BlankCommandId)?;
        if !known.contains(command_id.as_str()) {
            return Err(RunnerError::UnknownObservation(command_id));
        }
        let revision = required_text(&observation.revision).ok_or(RunnerError::BlankRevision)?;
        let artifacts = normalize_artifacts(&command_id, &observation.artifacts)?;
        let files_rewritten = normalize_names(&observation.files_rewritten, || {
            RunnerError::BlankRewrittenPath(command_id.clone())
        })?;
        if index
            .insert(
                command_id.clone(),
                RunObservation {
                    command_id,
                    revision,
                    exit_code: observation.exit_code,
                    timed_out: observation.timed_out,
                    triggered_by_hook: observation.triggered_by_hook,
                    wall_ms: observation.wall_ms,
                    cpu_ms: observation.cpu_ms,
                    memory_bytes: observation.memory_bytes,
                    stdout: observation.stdout.clone(),
                    stderr: observation.stderr.clone(),
                    claimed_stdout_sha256: observation.claimed_stdout_sha256,
                    claimed_stderr_sha256: observation.claimed_stderr_sha256,
                    artifacts,
                    diagnostic: observation.diagnostic.trim().to_string(),
                    files_rewritten,
                    evidence: observation.evidence,
                },
            )
            .is_some()
        {
            return Err(RunnerError::DuplicateObservation(
                observation.command_id.clone(),
            ));
        }
    }
    Ok(index)
}

fn normalize_artifacts(
    command: &str,
    artifacts: &[ClaimedArtifact],
) -> Result<Vec<ClaimedArtifact>, RunnerError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        let path = required_text(&artifact.path)
            .ok_or_else(|| RunnerError::BlankArtifactPath(command.to_string()))?;
        if !seen.insert(path.clone()) {
            return Err(RunnerError::DuplicateArtifact {
                command: command.to_string(),
                path,
            });
        }
        normalized.push(ClaimedArtifact {
            path,
            bytes: artifact.bytes.clone(),
            claimed_sha256: artifact.claimed_sha256,
        });
    }
    Ok(normalized)
}

struct NormalizedRepeat {
    exit_code: Option<i32>,
    timed_out: bool,
}

fn normalize_repeats(
    repeats: &[RunRepeat],
    plan: &VerificationPlan,
) -> Result<BTreeMap<String, Vec<NormalizedRepeat>>, RunnerError> {
    let known: BTreeSet<&str> = plan
        .commands
        .iter()
        .map(|command| command.id.as_str())
        .collect();
    let mut index: BTreeMap<String, Vec<NormalizedRepeat>> = BTreeMap::new();
    for repeat in repeats {
        let command_id = required_text(&repeat.command_id).ok_or(RunnerError::BlankCommandId)?;
        if !known.contains(command_id.as_str()) {
            return Err(RunnerError::UnknownRepeat(command_id));
        }
        index.entry(command_id).or_default().push(NormalizedRepeat {
            exit_code: repeat.exit_code,
            timed_out: repeat.timed_out,
        });
    }
    Ok(index)
}

fn judge_plan(
    norm: &Normalized,
    plan: VerificationPlan,
    observations: &BTreeMap<String, RunObservation>,
    repeats: &BTreeMap<String, Vec<NormalizedRepeat>>,
) -> Result<VerificationRunReport, RunnerError> {
    let mut steps = Vec::new();
    let mut diagnostics = Vec::new();
    for command in plan
        .commands
        .iter()
        .filter(|command| matches!(command.phase, RunPhase::FastCheck | RunPhase::Affected))
    {
        push_command(
            &mut steps,
            &mut diagnostics,
            command,
            norm,
            observations,
            repeats,
        )?;
    }
    push_retained(
        &mut steps,
        &mut diagnostics,
        &plan,
        norm,
        observations,
        repeats,
    )?;
    push_suite(
        &mut steps,
        &mut diagnostics,
        &plan,
        norm,
        observations,
        repeats,
    )?;
    for command in plan
        .commands
        .iter()
        .filter(|command| command.phase == RunPhase::PostEditFormat)
    {
        push_command(
            &mut steps,
            &mut diagnostics,
            command,
            norm,
            observations,
            repeats,
        )?;
    }
    let criteria = judge_criteria(&norm.criteria, &steps);
    let green_subset = green_subset(&steps);
    let blocked = green_subset
        || steps.iter().any(|step| !step.status.is_pass())
        || criteria.iter().any(|item| !item.covered);
    Ok(VerificationRunReport {
        revision: plan.revision.clone(),
        plan,
        steps,
        diagnostics,
        criteria,
        green_subset,
        completion: if blocked {
            RunCompletion::Blocked
        } else {
            RunCompletion::Accepted
        },
    })
}

fn push_retained(
    steps: &mut Vec<StepJudgment>,
    diagnostics: &mut Vec<DiagnosticJudgment>,
    plan: &VerificationPlan,
    norm: &Normalized,
    observations: &BTreeMap<String, RunObservation>,
    repeats: &BTreeMap<String, Vec<NormalizedRepeat>>,
) -> Result<(), RunnerError> {
    let mut names: BTreeSet<&str> = plan
        .commands
        .iter()
        .filter(|command| command.phase == RunPhase::RetainedMandatory)
        .map(|command| command.check.as_str())
        .collect();
    for check in &plan.retained_without_edge {
        names.insert(check.as_str());
    }
    for name in names {
        if let Some(command) = plan
            .commands
            .iter()
            .find(|command| command.phase == RunPhase::RetainedMandatory && command.check == name)
        {
            push_command(steps, diagnostics, command, norm, observations, repeats)?;
        } else {
            steps.push(missing(name, RunPhase::RetainedMandatory));
        }
    }
    Ok(())
}

fn push_suite(
    steps: &mut Vec<StepJudgment>,
    diagnostics: &mut Vec<DiagnosticJudgment>,
    plan: &VerificationPlan,
    norm: &Normalized,
    observations: &BTreeMap<String, RunObservation>,
    repeats: &BTreeMap<String, Vec<NormalizedRepeat>>,
) -> Result<(), RunnerError> {
    for name in &plan.preserved_suite {
        if let Some(command) = plan
            .commands
            .iter()
            .find(|command| command.phase == RunPhase::FinalSuite && command.check == *name)
        {
            push_command(steps, diagnostics, command, norm, observations, repeats)?;
        } else {
            steps.push(missing(name, RunPhase::FinalSuite));
        }
    }
    Ok(())
}

fn push_command(
    steps: &mut Vec<StepJudgment>,
    diagnostics: &mut Vec<DiagnosticJudgment>,
    command: &PlannedCommand,
    norm: &Normalized,
    observations: &BTreeMap<String, RunObservation>,
    repeats: &BTreeMap<String, Vec<NormalizedRepeat>>,
) -> Result<(), RunnerError> {
    let observation = observations.get(&command.id);
    let command_repeats = repeats.get(&command.id).map(Vec::as_slice).unwrap_or(&[]);
    let status = judge_command(command, observation, command_repeats, &norm.revision)?;
    if command.phase.compares_diagnostics()
        && matches!(status, StepStatus::Passed {} | StepStatus::Failed { .. })
    {
        diagnostics.push(DiagnosticJudgment {
            check: command.check.clone(),
            relation: relate(norm.baseline.get(&command.check), &status),
        });
    }
    steps.push(StepJudgment {
        command_id: Some(command.id.clone()),
        phase: command.phase,
        check: command.check.clone(),
        status,
    });
    Ok(())
}

fn judge_command(
    command: &PlannedCommand,
    observation: Option<&RunObservation>,
    repeats: &[NormalizedRepeat],
    revision: &str,
) -> Result<StepStatus, RunnerError> {
    let Some(observation) = observation else {
        return Ok(StepStatus::Missing {});
    };
    match integrity(observation)? {
        Integrity::Tampered => return Ok(StepStatus::Tampered {}),
        Integrity::Unbound => return Ok(StepStatus::UnboundEvidence {}),
        Integrity::Sound => {}
    }
    if observation.revision != revision {
        return Ok(StepStatus::StaleRevision {
            observed: observation.revision.clone(),
        });
    }
    if observation.triggered_by_hook {
        return Ok(StepStatus::RecursiveHook {});
    }
    let rewritten = unrelated(command, &observation.files_rewritten);
    if !rewritten.is_empty() {
        return Ok(StepStatus::UnrelatedRewrite { paths: rewritten });
    }
    if observation.timed_out || observation.wall_ms > command.limits.wall_ms {
        return Ok(StepStatus::TimedOut {});
    }
    if let Some(limit) = exceeded_limit(command, observation) {
        return Ok(StepStatus::LimitExceeded { limit });
    }
    if flaky(observation, repeats) {
        return Ok(StepStatus::Flaky {});
    }
    let Some(exit_code) = observation.exit_code else {
        return Err(RunnerError::MissingExit(command.id.clone()));
    };
    if exit_code == 0 {
        if !observation.diagnostic.is_empty() {
            return Err(RunnerError::InconsistentDiagnostic {
                command: command.id.clone(),
            });
        }
        return Ok(StepStatus::Passed {});
    }
    if observation.diagnostic.is_empty() {
        return Err(RunnerError::BlankDiagnostic(command.id.clone()));
    }
    Ok(StepStatus::Failed {
        signature: observation.diagnostic.clone(),
    })
}

#[derive(PartialEq, Eq)]
enum Integrity {
    Sound,
    Tampered,
    Unbound,
}

fn integrity(observation: &RunObservation) -> Result<Integrity, RunnerError> {
    if content_sha256(observation.stdout.as_bytes()) != observation.claimed_stdout_sha256
        || content_sha256(observation.stderr.as_bytes()) != observation.claimed_stderr_sha256
        || observation
            .artifacts
            .iter()
            .any(|artifact| content_sha256(artifact.bytes.as_bytes()) != artifact.claimed_sha256)
    {
        return Ok(Integrity::Tampered);
    }
    let digest = bind_run_evidence(&evidence_input(observation))?;
    if digest != observation.evidence {
        return Ok(Integrity::Unbound);
    }
    Ok(Integrity::Sound)
}

fn evidence_input(observation: &RunObservation) -> EvidenceInput {
    EvidenceInput {
        revision: observation.revision.clone(),
        command_id: observation.command_id.clone(),
        exit_code: observation.exit_code,
        timed_out: observation.timed_out,
        triggered_by_hook: observation.triggered_by_hook,
        wall_ms: observation.wall_ms,
        cpu_ms: observation.cpu_ms,
        memory_bytes: observation.memory_bytes,
        diagnostic: observation.diagnostic.clone(),
        stdout: observation.stdout.clone(),
        stderr: observation.stderr.clone(),
        artifacts: observation
            .artifacts
            .iter()
            .map(|artifact| ArtifactBody {
                path: artifact.path.clone(),
                bytes: artifact.bytes.clone(),
            })
            .collect(),
        files_rewritten: observation.files_rewritten.clone(),
    }
}

fn unrelated(command: &PlannedCommand, rewritten: &[String]) -> Vec<String> {
    let allowed: BTreeSet<&str> = command.paths.iter().map(String::as_str).collect();
    rewritten
        .iter()
        .filter(|path| !allowed.contains(path.as_str()))
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn exceeded_limit(command: &PlannedCommand, observation: &RunObservation) -> Option<LimitKind> {
    if observation.cpu_ms > command.limits.cpu_ms {
        return Some(LimitKind::Cpu);
    }
    if observation.memory_bytes > command.limits.memory_bytes {
        return Some(LimitKind::Memory);
    }
    let output = byte_len(&observation.stdout).saturating_add(byte_len(&observation.stderr));
    if output > command.limits.output_bytes {
        return Some(LimitKind::Output);
    }
    None
}

fn flaky(observation: &RunObservation, repeats: &[NormalizedRepeat]) -> bool {
    repeats.iter().any(|repeat| {
        repeat.exit_code != observation.exit_code || repeat.timed_out != observation.timed_out
    })
}

fn relate(baseline: Option<&ObservedOutcome>, status: &StepStatus) -> DiagnosticRelation {
    let failure = match status {
        StepStatus::Failed { signature } => Some(signature.as_str()),
        StepStatus::Passed {} => None,
        _ => None,
    };
    match (baseline, failure) {
        (None, None) => DiagnosticRelation::NoBaseline {},
        (None, Some(signature)) => DiagnosticRelation::NewFailure {
            signature: signature.to_string(),
        },
        (Some(ObservedOutcome::Passed {}), None) => DiagnosticRelation::UnchangedPass {},
        (Some(ObservedOutcome::Passed {}), Some(signature)) => DiagnosticRelation::NewFailure {
            signature: signature.to_string(),
        },
        (Some(ObservedOutcome::Failed { signature }), None) => DiagnosticRelation::Cleared {
            before: signature.clone(),
        },
        (Some(ObservedOutcome::Failed { signature }), Some(after)) if signature == after => {
            DiagnosticRelation::SameSignature {
                signature: signature.clone(),
            }
        }
        (Some(ObservedOutcome::Failed { signature }), Some(after)) => {
            DiagnosticRelation::ChangedSignature {
                before: signature.clone(),
                after: after.to_string(),
            }
        }
        (
            Some(ObservedOutcome::SetupBroken { .. } | ObservedOutcome::Inconclusive { .. }),
            None,
        ) => DiagnosticRelation::NoBaseline {},
        (
            Some(ObservedOutcome::SetupBroken { .. } | ObservedOutcome::Inconclusive { .. }),
            Some(signature),
        ) => DiagnosticRelation::NewFailure {
            signature: signature.to_string(),
        },
    }
}

fn judge_criteria(criteria: &[CriterionCheck], steps: &[StepJudgment]) -> Vec<CriterionJudgment> {
    criteria
        .iter()
        .map(|criterion| CriterionJudgment {
            criterion_id: criterion.criterion_id,
            check: criterion.check.clone(),
            covered: steps.iter().any(|step| {
                step.check == criterion.check
                    && step.status.is_pass()
                    && step.phase.proves_criterion()
            }),
        })
        .collect()
}

fn green_subset(steps: &[StepJudgment]) -> bool {
    let intermediate: Vec<&StepJudgment> = steps
        .iter()
        .filter(|step| step.phase.is_intermediate())
        .collect();
    let suite_open = steps
        .iter()
        .any(|step| step.phase == RunPhase::FinalSuite && !step.status.is_pass());
    !intermediate.is_empty() && intermediate.iter().all(|step| step.status.is_pass()) && suite_open
}

fn missing(check: &str, phase: RunPhase) -> StepJudgment {
    StepJudgment {
        command_id: None,
        phase,
        check: check.to_string(),
        status: StepStatus::Missing {},
    }
}

fn byte_len(text: &str) -> u64 {
    u64::try_from(text.len()).unwrap_or(u64::MAX)
}

fn unique_names(
    names: &[String],
    blank: fn() -> RunnerError,
    duplicate: fn(String) -> RunnerError,
) -> Result<Vec<String>, RunnerError> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(names.len());
    for name in names {
        let name = required_text(name).ok_or_else(blank)?;
        if !seen.insert(name.clone()) {
            return Err(duplicate(name));
        }
        normalized.push(name);
    }
    Ok(normalized)
}

fn normalize_names(
    names: &[String],
    blank: impl Fn() -> RunnerError,
) -> Result<Vec<String>, RunnerError> {
    let mut normalized = Vec::with_capacity(names.len());
    for name in names {
        let name = required_text(name).ok_or_else(&blank)?;
        if !normalized.contains(&name) {
            normalized.push(name);
        }
    }
    normalized.sort();
    Ok(normalized)
}

fn required_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn typed_token(value: &str) -> bool {
    !value.is_empty()
        && !value
            .chars()
            .any(|character| character.is_whitespace() || character == '\0')
}

fn shell_program(program: &str) -> bool {
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    matches!(
        base.to_ascii_lowercase().as_str(),
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "cmd"
            | "cmd.exe"
            | "powershell"
            | "pwsh"
            | "powershell.exe"
    )
}

#[derive(Serialize)]
struct EvidenceCanon<'a> {
    revision: String,
    command_id: String,
    exit_code: Option<i32>,
    timed_out: bool,
    triggered_by_hook: bool,
    wall_ms: u64,
    cpu_ms: u64,
    memory_bytes: u64,
    diagnostic: String,
    stdout_sha256: Sha256Digest,
    stderr_sha256: Sha256Digest,
    artifacts: &'a [ArtifactCanon],
    files_rewritten: &'a [String],
}

#[derive(Serialize)]
struct ArtifactCanon {
    path: String,
    sha256: Sha256Digest,
}
