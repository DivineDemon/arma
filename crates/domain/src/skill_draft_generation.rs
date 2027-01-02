//! Automatic skill draft generation, static analysis, sandbox isolation,
//! golden behavior tests and versioned acceptance (P19.10).
//!
//! [`generate_and_evaluate_skill_draft`] turns evidence-linked lessons for a
//! current skill version into a deterministic candidate draft, validates the
//! candidate against static safety rules and an isolated sandbox, runs
//! deterministic golden behavior fixtures against both the current and the
//! candidate version, and accepts the candidate only when it passes every
//! golden case without regressing any case that passed on the current
//! version. The accepted version carries evidence digests linking the current
//! version id, the accepted version id, the static analysis, the isolation
//! attestation and the golden behavior results.
//!
//! Stages, all deterministic and fail-closed:
//!
//! 1. Validate the request: schema version, current skill shape and bounds,
//!    non-blank and unique ids/subjects/headings, non-blank titles, sections,
//!    instructions and golden guidance, non-blank sandbox id, known and
//!    non-forbidden capability names, a non-empty lesson set and a non-empty
//!    golden behavior case set.
//! 2. Generate the candidate draft: the candidate version is the current
//!    version plus one (checked), it keeps the current skill id, scope, title
//!    and sections, appends one deterministic section and instruction per
//!    lesson sorted by subject/id, and collects the sorted union of the
//!    declared capabilities.
//! 3. Static analysis ([`analyze_skill_draft`]): reject unknown or forbidden
//!    capabilities (`network`, `shell`, `filesystem_write`, `secret_access`),
//!    duplicate capabilities/instructions/headings, blank titles, headings,
//!    bodies or instructions, empty sections or instructions, and drafts that
//!    exceed [`MAX_SKILL_DRAFT_BYTES`].
//! 4. Sandbox isolation ([`check_skill_draft_isolation`]): the candidate may
//!    only target the isolated sandbox; host execution, a non-isolated
//!    sandbox, network, writable filesystem or secret access in the sandbox,
//!    and any declared capability not explicitly granted by the sandbox fail
//!    closed. A candidate therefore cannot run outside the sandbox.
//! 5. Golden behavior tests ([`compare_skill_golden_behavior`]): every case
//!    is evaluated deterministically against the current and candidate skill
//!    text. A case that fails on the candidate is rejected; when any case
//!    passed on the current version but fails on the candidate, an explicit
//!    regression is reported before any case that failed on both versions.
//! 6. Acceptance: an accepted candidate produces an [`AcceptedSkillVersion`]
//!    whose evidence names both version ids and records the digests of the
//!    static analysis, isolation attestation and golden behavior report.
//!
//! [`generate_skill_draft`] enforces the same static-analysis and sandbox
//! isolation rules as the end-to-end path, so a generated draft can never
//! target the host or run in an unprivileged or over-granted sandbox.
//!
//! An explicitly supplied candidate is evaluated as the proposed next version:
//! it must match the skill id, scope and next version number, pass static
//! analysis and isolation, and satisfy every golden behavior case. Golden
//! behavior fixtures, not prose equality with the current version, define
//! behavioral regressions, so an explicit candidate may revise the current
//! title or sections when those checks still pass. Generated candidates
//! always retain the current title and sections and append lesson sections.
//!
//! Generated candidates contain the current sections plus one section per
//! lesson; the section, instruction, lesson and byte limits compose, and a
//! request whose lessons would push the resulting section count past
//! [`MAX_SKILL_DRAFT_SECTIONS`] is rejected. Golden guidance entries are
//! normalized (whitespace collapsed and lowercased) for containment matching;
//! blank guidance, duplicate normalized entries and exact required/forbidden
//! contradictions are rejected.
//!
//! Input and output structs use `serde` with `deny_unknown_fields`; arithmetic
//! and count conversions are checked; output ordering is canonical and does
//! not depend on input order.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MemoryScope, SchemaVersion, Sha256Digest, UtcTimestamp};

/// Maximum number of sections in a validated skill version or draft.
/// Generated candidates include the current sections plus one section per
/// lesson, so this limit applies to the combined resulting section count.
pub const MAX_SKILL_DRAFT_SECTIONS: u32 = 16;

/// Maximum number of generated instructions in a candidate draft.
pub const MAX_SKILL_DRAFT_INSTRUCTIONS: u32 = 16;

/// Maximum number of lessons that may contribute to one candidate draft.
/// Each lesson appends one section and one instruction, so the combined
/// limits ([`MAX_SKILL_DRAFT_SECTIONS`], [`MAX_SKILL_DRAFT_INSTRUCTIONS`]
/// and [`MAX_SKILL_DRAFT_BYTES`]) still apply.
pub const MAX_SKILL_DRAFT_LESSONS: u32 = 16;

/// Maximum combined UTF-8 byte length of a skill title, instructions and
/// section headings/bodies.
pub const MAX_SKILL_DRAFT_BYTES: u64 = 4_096;

/// Capability names that a skill draft may declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SkillCapability {
    ReadRepository,
    RunLint,
    RunTests,
    Network,
    Shell,
    FilesystemWrite,
    SecretAccess,
}

impl SkillCapability {
    pub const ALL: [Self; 7] = [
        Self::ReadRepository,
        Self::RunLint,
        Self::RunTests,
        Self::Network,
        Self::Shell,
        Self::FilesystemWrite,
        Self::SecretAccess,
    ];

    pub const ALLOWED: [Self; 3] = [Self::ReadRepository, Self::RunLint, Self::RunTests];

    pub const FORBIDDEN: [Self; 4] = [
        Self::Network,
        Self::Shell,
        Self::FilesystemWrite,
        Self::SecretAccess,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "read_repository" => Some(Self::ReadRepository),
            "run_lint" => Some(Self::RunLint),
            "run_tests" => Some(Self::RunTests),
            "network" => Some(Self::Network),
            "shell" => Some(Self::Shell),
            "filesystem_write" => Some(Self::FilesystemWrite),
            "secret_access" => Some(Self::SecretAccess),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadRepository => "read_repository",
            Self::RunLint => "run_lint",
            Self::RunTests => "run_tests",
            Self::Network => "network",
            Self::Shell => "shell",
            Self::FilesystemWrite => "filesystem_write",
            Self::SecretAccess => "secret_access",
        }
    }

    /// Forbidden capabilities attempt to reach outside the isolated sandbox
    /// or to access protected resources.
    pub fn is_forbidden(self) -> bool {
        matches!(
            self,
            Self::Network | Self::Shell | Self::FilesystemWrite | Self::SecretAccess
        )
    }
}

/// Where a candidate skill draft attempts to execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SkillExecutionTarget {
    IsolatedSandbox,
    Host,
}

impl SkillExecutionTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IsolatedSandbox => "isolated_sandbox",
            Self::Host => "host",
        }
    }
}

/// Deterministic outcome of one golden behavior case for a skill version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SkillGoldenOutcome {
    Pass,
    Fail,
}

impl SkillGoldenOutcome {
    pub fn is_pass(self) -> bool {
        matches!(self, Self::Pass)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

/// One titled section of a skill version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSection {
    pub heading: String,
    pub body: String,
}

/// The current, accepted version of a skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillVersion {
    pub version_id: String,
    pub skill_id: String,
    pub version: u32,
    pub scope: MemoryScope,
    pub title: String,
    pub sections: Vec<SkillSection>,
}

/// One evidence-linked lesson that contributes to a generated draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDraftLesson {
    pub id: String,
    pub subject: String,
    pub instruction: String,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
}

/// A candidate skill draft generated from lessons and the current version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDraft {
    pub candidate_version_id: String,
    pub skill_id: String,
    pub version: u32,
    pub scope: MemoryScope,
    pub title: String,
    pub execution_target: SkillExecutionTarget,
    pub instructions: Vec<String>,
    pub sections: Vec<SkillSection>,
    pub declared_capabilities: Vec<String>,
}

/// Isolated sandbox policy in which a candidate is evaluated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillSandboxSpec {
    pub sandbox_id: String,
    pub isolated: bool,
    pub network: bool,
    pub writable_filesystem: bool,
    pub secret_access: bool,
    pub granted_capabilities: Vec<String>,
}

/// A deterministic golden behavior fixture.
///
/// The fixture passes for a skill version when the normalized skill text
/// contains every required guidance phrase and none of the forbidden guidance
/// phrases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillGoldenBehaviorCase {
    pub id: String,
    pub scenario: String,
    pub required_guidance: Vec<String>,
    #[serde(default)]
    pub forbidden_guidance: Vec<String>,
}

/// Request to generate, statically analyze, isolate, test and accept a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDraftGenerationRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub current: SkillVersion,
    pub candidate_version_id: String,
    pub target_scope: MemoryScope,
    pub lessons: Vec<SkillDraftLesson>,
    pub requested_execution: SkillExecutionTarget,
    pub sandbox: SkillSandboxSpec,
    pub golden_cases: Vec<SkillGoldenBehaviorCase>,
}

/// Request to evaluate an explicitly supplied candidate draft against the
/// current skill version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDraftEvaluationRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub current: SkillVersion,
    pub candidate: SkillDraft,
    pub sandbox: SkillSandboxSpec,
    pub golden_cases: Vec<SkillGoldenBehaviorCase>,
}

/// Evidence produced by static analysis of a candidate draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillStaticAnalysisReport {
    pub candidate_version_id: String,
    pub skill_id: String,
    pub version: u32,
    pub section_count: u32,
    pub instruction_count: u32,
    pub declared_capabilities: Vec<String>,
    pub total_bytes: u64,
    pub digest: Sha256Digest,
}

/// Evidence produced by sandbox isolation validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillIsolationReport {
    pub sandbox_id: String,
    pub execution_target: SkillExecutionTarget,
    pub isolated: bool,
    pub granted_capabilities: Vec<String>,
    pub required_capabilities: Vec<String>,
    pub digest: Sha256Digest,
}

/// Outcome of one golden case on both skill versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillGoldenCaseResult {
    pub case_id: String,
    pub current: SkillGoldenOutcome,
    pub candidate: SkillGoldenOutcome,
}

/// Golden behavior results for an accepted candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillGoldenBehaviorReport {
    pub results: Vec<SkillGoldenCaseResult>,
    pub digest: Sha256Digest,
}

/// Evidence linking an accepted version to its evaluation digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDraftAcceptanceEvidence {
    pub current_version_id: String,
    pub accepted_version_id: String,
    pub static_analysis_digest: Sha256Digest,
    pub isolation_digest: Sha256Digest,
    pub golden_behavior_digest: Sha256Digest,
    pub acceptance_digest: Sha256Digest,
}

/// The accepted version record produced for a candidate that passes every
/// gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedSkillVersion {
    pub current_version_id: String,
    pub accepted_version_id: String,
    pub skill_id: String,
    pub version: u32,
    pub scope: MemoryScope,
    pub title: String,
    pub instructions: Vec<String>,
    pub sections: Vec<SkillSection>,
    pub declared_capabilities: Vec<String>,
    pub evidence: SkillDraftAcceptanceEvidence,
}

/// Report for an accepted candidate skill version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillDraftEvaluationReport {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub draft: SkillDraft,
    pub static_analysis: SkillStaticAnalysisReport,
    pub isolation: SkillIsolationReport,
    pub golden_behavior: SkillGoldenBehaviorReport,
    pub accepted: AcceptedSkillVersion,
}

/// Why a draft, evaluation or acceptance is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SkillDraftGenerationError {
    #[error("unsupported skill draft generation schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("id {0} is blank")]
    BlankId(String),
    #[error("id {0} is duplicated")]
    DuplicateId(String),
    #[error("lesson subject {0} is duplicated")]
    DuplicateLessonSubject(String),
    #[error("{field} is blank: {value:?}")]
    BlankText { field: String, value: String },
    #[error("skill version must be positive for {0}")]
    ZeroVersion(String),
    #[error("candidate version {candidate} must follow current version {current}")]
    UnexpectedVersion { current: u32, candidate: u32 },
    #[error("skill version overflows u32")]
    VersionOverflow,
    #[error("candidate version id {0} matches the current version id")]
    CandidateVersionCollision(String),
    #[error("candidate skill id {candidate} does not match current skill id {current}")]
    SkillIdMismatch { current: String, candidate: String },
    #[error("skill scope mismatch: current {current:?}, candidate {candidate:?}")]
    ScopeMismatch {
        current: MemoryScope,
        candidate: MemoryScope,
    },
    #[error("skill {0} has no sections")]
    EmptySections(String),
    #[error("skill draft {0} has no instructions")]
    EmptyInstructions(String),
    #[error("skill has too many sections: {count} > {max}")]
    TooManySections { count: u32, max: u32 },
    #[error("skill draft has too many instructions: {count} > {max}")]
    TooManyInstructions { count: u32, max: u32 },
    #[error("skill has too many lessons: {count} > {max}")]
    TooManyLessons { count: u32, max: u32 },
    #[error("skill section heading {0} is duplicated")]
    DuplicateSectionHeading(String),
    #[error("skill instruction {0} is duplicated")]
    DuplicateInstruction(String),
    #[error("capability {0} is duplicated")]
    DuplicateCapability(String),
    #[error("unknown capability {0}")]
    UnknownCapability(String),
    #[error("forbidden capability {0}")]
    ForbiddenCapability(String),
    #[error("skill content exceeds maximum size: {bytes} > {max}")]
    OversizedSkill { bytes: u64, max: u64 },
    #[error("skill draft has no lessons")]
    NoLessons,
    #[error("at least one golden behavior case is required")]
    NoGoldenCases,
    #[error("golden case {0} has no required guidance")]
    EmptyGoldenExpectation(String),
    #[error("golden case {0} requires and forbids the same guidance")]
    ContradictoryGoldenCase(String),
    #[error("golden case {0} has duplicate guidance")]
    DuplicateGoldenGuidance(String),
    #[error("golden case {case_id} regressed: passed on current version but failed on candidate")]
    GoldenRegression { case_id: String },
    #[error("golden case {case_id} failed on candidate")]
    GoldenCaseFailed { case_id: String },
    #[error("candidate cannot run outside isolated sandbox: {reason}")]
    IsolationViolation { reason: String },
    #[error("candidate {field} differs from current")]
    CandidateContentMismatch { field: String },
    #[error("count overflows u32")]
    CountOverflow,
    #[error("failed to serialize canonical skill draft evidence: {0}")]
    CanonicalSerialization(String),
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn count_u32(len: usize) -> Result<u32, SkillDraftGenerationError> {
    u32::try_from(len).map_err(|_| SkillDraftGenerationError::CountOverflow)
}

fn checked_bytes(len: usize) -> Result<u64, SkillDraftGenerationError> {
    u64::try_from(len).map_err(|_| SkillDraftGenerationError::CountOverflow)
}

fn add_bytes(total: u64, text: &str) -> Result<u64, SkillDraftGenerationError> {
    let len = checked_bytes(text.len())?;
    total
        .checked_add(len)
        .ok_or(SkillDraftGenerationError::CountOverflow)
}

fn content_bytes(
    title: &str,
    instructions: &[String],
    sections: &[SkillSection],
) -> Result<u64, SkillDraftGenerationError> {
    let mut total = checked_bytes(title.len())?;
    for instruction in instructions {
        total = add_bytes(total, instruction)?;
    }
    for section in sections {
        total = add_bytes(total, &section.heading)?;
        total = add_bytes(total, &section.body)?;
    }
    Ok(total)
}

fn validate_skill_sections(
    sections: &[SkillSection],
    owner: &str,
) -> Result<u32, SkillDraftGenerationError> {
    let count = count_u32(sections.len())?;
    if count == 0 {
        return Err(SkillDraftGenerationError::EmptySections(owner.to_string()));
    }
    if count > MAX_SKILL_DRAFT_SECTIONS {
        return Err(SkillDraftGenerationError::TooManySections {
            count,
            max: MAX_SKILL_DRAFT_SECTIONS,
        });
    }
    let mut headings = BTreeSet::new();
    for section in sections {
        if blank(&section.heading) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "section heading".into(),
                value: section.heading.clone(),
            });
        }
        if blank(&section.body) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "section body".into(),
                value: section.body.clone(),
            });
        }
        if !headings.insert(section.heading.clone()) {
            return Err(SkillDraftGenerationError::DuplicateSectionHeading(
                section.heading.clone(),
            ));
        }
    }
    Ok(count)
}

fn validate_current(current: &SkillVersion) -> Result<(), SkillDraftGenerationError> {
    if blank(&current.version_id) {
        return Err(SkillDraftGenerationError::BlankId(
            current.version_id.clone(),
        ));
    }
    if blank(&current.skill_id) {
        return Err(SkillDraftGenerationError::BlankId(current.skill_id.clone()));
    }
    if current.version == 0 {
        return Err(SkillDraftGenerationError::ZeroVersion(
            current.version_id.clone(),
        ));
    }
    if blank(&current.title) {
        return Err(SkillDraftGenerationError::BlankText {
            field: "skill title".into(),
            value: current.title.clone(),
        });
    }
    validate_skill_sections(&current.sections, &current.skill_id)?;
    let bytes = content_bytes(&current.title, &[], &current.sections)?;
    if bytes > MAX_SKILL_DRAFT_BYTES {
        return Err(SkillDraftGenerationError::OversizedSkill {
            bytes,
            max: MAX_SKILL_DRAFT_BYTES,
        });
    }
    Ok(())
}

fn validate_golden_cases(
    cases: &[SkillGoldenBehaviorCase],
) -> Result<(), SkillDraftGenerationError> {
    if cases.is_empty() {
        return Err(SkillDraftGenerationError::NoGoldenCases);
    }
    let mut ids = BTreeSet::new();
    for case in cases {
        if blank(&case.id) {
            return Err(SkillDraftGenerationError::BlankId(case.id.clone()));
        }
        if !ids.insert(case.id.clone()) {
            return Err(SkillDraftGenerationError::DuplicateId(case.id.clone()));
        }
        if blank(&case.scenario) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "golden scenario".into(),
                value: case.scenario.clone(),
            });
        }
        if case.required_guidance.is_empty() {
            return Err(SkillDraftGenerationError::EmptyGoldenExpectation(
                case.id.clone(),
            ));
        }
        let mut required = BTreeSet::new();
        for guidance in &case.required_guidance {
            if blank(guidance) {
                return Err(SkillDraftGenerationError::BlankText {
                    field: "golden guidance".into(),
                    value: guidance.clone(),
                });
            }
            if !required.insert(normalize_text(guidance)) {
                return Err(SkillDraftGenerationError::DuplicateGoldenGuidance(
                    case.id.clone(),
                ));
            }
        }
        let mut forbidden = BTreeSet::new();
        for guidance in &case.forbidden_guidance {
            if blank(guidance) {
                return Err(SkillDraftGenerationError::BlankText {
                    field: "golden guidance".into(),
                    value: guidance.clone(),
                });
            }
            if !forbidden.insert(normalize_text(guidance)) {
                return Err(SkillDraftGenerationError::DuplicateGoldenGuidance(
                    case.id.clone(),
                ));
            }
        }
        if required.intersection(&forbidden).next().is_some() {
            return Err(SkillDraftGenerationError::ContradictoryGoldenCase(
                case.id.clone(),
            ));
        }
    }
    Ok(())
}

fn validate_lessons(lessons: &[SkillDraftLesson]) -> Result<(), SkillDraftGenerationError> {
    if lessons.is_empty() {
        return Err(SkillDraftGenerationError::NoLessons);
    }
    let count = count_u32(lessons.len())?;
    if count > MAX_SKILL_DRAFT_LESSONS {
        return Err(SkillDraftGenerationError::TooManyLessons {
            count,
            max: MAX_SKILL_DRAFT_LESSONS,
        });
    }
    let mut ids = BTreeSet::new();
    let mut subjects = BTreeSet::new();
    for lesson in lessons {
        if blank(&lesson.id) {
            return Err(SkillDraftGenerationError::BlankId(lesson.id.clone()));
        }
        if !ids.insert(lesson.id.clone()) {
            return Err(SkillDraftGenerationError::DuplicateId(lesson.id.clone()));
        }
        if blank(&lesson.subject) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "lesson subject".into(),
                value: lesson.subject.clone(),
            });
        }
        if !subjects.insert(lesson.subject.clone()) {
            return Err(SkillDraftGenerationError::DuplicateLessonSubject(
                lesson.subject.clone(),
            ));
        }
        if blank(&lesson.instruction) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "lesson instruction".into(),
                value: lesson.instruction.clone(),
            });
        }
        for capability in &lesson.requested_capabilities {
            if blank(capability) {
                return Err(SkillDraftGenerationError::BlankText {
                    field: "capability".into(),
                    value: capability.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Validate capability names, reject unknown or forbidden names and return
/// the canonical sorted list.
fn validate_capabilities(names: &[String]) -> Result<Vec<String>, SkillDraftGenerationError> {
    let mut seen = BTreeSet::new();
    for name in names {
        if blank(name) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "capability".into(),
                value: name.clone(),
            });
        }
        let Some(capability) = SkillCapability::parse(name) else {
            return Err(SkillDraftGenerationError::UnknownCapability(name.clone()));
        };
        if capability.is_forbidden() {
            return Err(SkillDraftGenerationError::ForbiddenCapability(name.clone()));
        }
        if !seen.insert(capability.as_str().to_string()) {
            return Err(SkillDraftGenerationError::DuplicateCapability(name.clone()));
        }
    }
    Ok(seen.into_iter().collect())
}

fn validate_sandbox_spec(sandbox: &SkillSandboxSpec) -> Result<(), SkillDraftGenerationError> {
    if blank(&sandbox.sandbox_id) {
        return Err(SkillDraftGenerationError::BlankId(
            sandbox.sandbox_id.clone(),
        ));
    }
    validate_capabilities(&sandbox.granted_capabilities)?;
    Ok(())
}

fn validate_generation_request(
    request: &SkillDraftGenerationRequest,
) -> Result<(), SkillDraftGenerationError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(SkillDraftGenerationError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    validate_current(&request.current)?;
    if blank(&request.candidate_version_id) {
        return Err(SkillDraftGenerationError::BlankId(
            request.candidate_version_id.clone(),
        ));
    }
    if request.candidate_version_id == request.current.version_id {
        return Err(SkillDraftGenerationError::CandidateVersionCollision(
            request.candidate_version_id.clone(),
        ));
    }
    if request.target_scope != request.current.scope {
        return Err(SkillDraftGenerationError::ScopeMismatch {
            current: request.current.scope,
            candidate: request.target_scope,
        });
    }
    validate_lessons(&request.lessons)?;
    let resulting_sections = request
        .current
        .sections
        .len()
        .checked_add(request.lessons.len())
        .ok_or(SkillDraftGenerationError::CountOverflow)?;
    let resulting_sections = count_u32(resulting_sections)?;
    if resulting_sections > MAX_SKILL_DRAFT_SECTIONS {
        return Err(SkillDraftGenerationError::TooManySections {
            count: resulting_sections,
            max: MAX_SKILL_DRAFT_SECTIONS,
        });
    }
    validate_golden_cases(&request.golden_cases)?;
    validate_sandbox_spec(&request.sandbox)?;
    Ok(())
}

fn validate_candidate_identity(
    current: &SkillVersion,
    candidate: &SkillDraft,
) -> Result<(), SkillDraftGenerationError> {
    if blank(&candidate.candidate_version_id) {
        return Err(SkillDraftGenerationError::BlankId(
            candidate.candidate_version_id.clone(),
        ));
    }
    if candidate.candidate_version_id == current.version_id {
        return Err(SkillDraftGenerationError::CandidateVersionCollision(
            candidate.candidate_version_id.clone(),
        ));
    }
    if blank(&candidate.skill_id) {
        return Err(SkillDraftGenerationError::BlankId(
            candidate.skill_id.clone(),
        ));
    }
    if candidate.skill_id != current.skill_id {
        return Err(SkillDraftGenerationError::SkillIdMismatch {
            current: current.skill_id.clone(),
            candidate: candidate.skill_id.clone(),
        });
    }
    if candidate.scope != current.scope {
        return Err(SkillDraftGenerationError::ScopeMismatch {
            current: current.scope,
            candidate: candidate.scope,
        });
    }
    let expected = current
        .version
        .checked_add(1)
        .ok_or(SkillDraftGenerationError::VersionOverflow)?;
    if candidate.version != expected {
        return Err(SkillDraftGenerationError::UnexpectedVersion {
            current: current.version,
            candidate: candidate.version,
        });
    }
    if candidate.title != current.title {
        return Err(SkillDraftGenerationError::CandidateContentMismatch {
            field: "title".into(),
        });
    }
    // The candidate must retain every current section unchanged, while it
    // may add further sections (the generated draft does exactly this).
    let mut candidate_headings = BTreeSet::new();
    for section in &candidate.sections {
        candidate_headings.insert(section.heading.clone());
    }
    for current_section in &current.sections {
        if !candidate_headings.contains(&current_section.heading) {
            return Err(SkillDraftGenerationError::CandidateContentMismatch {
                field: "sections".into(),
            });
        }
        if candidate
            .sections
            .iter()
            .find(|section| section.heading == current_section.heading)
            .is_none_or(|section| section != current_section)
        {
            return Err(SkillDraftGenerationError::CandidateContentMismatch {
                field: "sections".into(),
            });
        }
    }
    Ok(())
}

fn validate_evaluation_request(
    request: &SkillDraftEvaluationRequest,
) -> Result<(), SkillDraftGenerationError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(SkillDraftGenerationError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    validate_current(&request.current)?;
    validate_candidate_identity(&request.current, &request.candidate)?;
    validate_golden_cases(&request.golden_cases)?;
    validate_sandbox_spec(&request.sandbox)?;
    Ok(())
}

/// Generate the deterministic candidate draft from a validated request.
fn build_draft(
    request: &SkillDraftGenerationRequest,
) -> Result<SkillDraft, SkillDraftGenerationError> {
    let version = request
        .current
        .version
        .checked_add(1)
        .ok_or(SkillDraftGenerationError::VersionOverflow)?;
    let mut ordered_lessons: Vec<&SkillDraftLesson> = request.lessons.iter().collect();
    ordered_lessons.sort_by_key(|lesson| (lesson.subject.clone(), lesson.id.clone()));

    let mut sections = request.current.sections.clone();
    let mut headings: BTreeSet<String> = sections
        .iter()
        .map(|section| section.heading.clone())
        .collect();
    let mut instructions = Vec::with_capacity(ordered_lessons.len());
    let mut capabilities = BTreeSet::new();
    for lesson in ordered_lessons {
        if !headings.insert(lesson.subject.clone()) {
            return Err(SkillDraftGenerationError::DuplicateSectionHeading(
                lesson.subject.clone(),
            ));
        }
        sections.push(SkillSection {
            heading: lesson.subject.clone(),
            body: lesson.instruction.clone(),
        });
        instructions.push(format!("{}: {}", lesson.subject, lesson.instruction));
        for capability in &lesson.requested_capabilities {
            capabilities.insert(capability.clone());
        }
    }
    sections.sort_by_key(|section| (section.heading.clone(), section.body.clone()));
    instructions.sort();
    Ok(SkillDraft {
        candidate_version_id: request.candidate_version_id.clone(),
        skill_id: request.current.skill_id.clone(),
        version,
        scope: request.target_scope,
        title: request.current.title.clone(),
        execution_target: request.requested_execution,
        instructions,
        sections,
        declared_capabilities: capabilities.into_iter().collect(),
    })
}

fn normalize_text(text: &str) -> String {
    crate::canon::normalize_text(text)
}

fn normalize_parts(parts: &[&str]) -> String {
    let mut joined = String::new();
    for part in parts {
        joined.push_str(part);
        joined.push(' ');
    }
    normalize_text(&joined)
}

fn skill_version_text(version: &SkillVersion) -> String {
    let mut parts: Vec<&str> = vec![version.title.as_str()];
    for section in &version.sections {
        parts.push(section.heading.as_str());
        parts.push(section.body.as_str());
    }
    normalize_parts(&parts)
}

fn skill_draft_text(draft: &SkillDraft) -> String {
    let mut parts: Vec<&str> = vec![draft.title.as_str()];
    for instruction in &draft.instructions {
        parts.push(instruction.as_str());
    }
    for section in &draft.sections {
        parts.push(section.heading.as_str());
        parts.push(section.body.as_str());
    }
    normalize_parts(&parts)
}

fn golden_outcome(text: &str, case: &SkillGoldenBehaviorCase) -> SkillGoldenOutcome {
    let required_ok = case
        .required_guidance
        .iter()
        .all(|guidance| text.contains(&normalize_text(guidance)));
    let forbidden_hit = case
        .forbidden_guidance
        .iter()
        .any(|guidance| text.contains(&normalize_text(guidance)));
    if required_ok && !forbidden_hit {
        SkillGoldenOutcome::Pass
    } else {
        SkillGoldenOutcome::Fail
    }
}

#[derive(Serialize)]
struct StaticCanon<'a> {
    candidate_version_id: &'a str,
    skill_id: &'a str,
    version: u32,
    section_count: u32,
    instruction_count: u32,
    declared_capabilities: &'a [String],
    total_bytes: u64,
    execution_target: SkillExecutionTarget,
    title: &'a str,
    instructions: &'a [String],
    sections: &'a [SkillSection],
}

#[derive(Serialize)]
struct IsolationCanon<'a> {
    sandbox_id: &'a str,
    execution_target: SkillExecutionTarget,
    isolated: bool,
    network: bool,
    writable_filesystem: bool,
    secret_access: bool,
    granted_capabilities: &'a [String],
    required_capabilities: &'a [String],
}

#[derive(Serialize)]
struct GoldenCanon<'a> {
    current_version_id: &'a str,
    candidate_version_id: &'a str,
    results: &'a [SkillGoldenCaseResult],
}

#[derive(Serialize)]
struct AcceptanceCanon<'a> {
    current_version_id: &'a str,
    accepted_version_id: &'a str,
    static_analysis_digest: Sha256Digest,
    isolation_digest: Sha256Digest,
    golden_behavior_digest: Sha256Digest,
}

fn digest_canon(canon: &impl Serialize) -> Result<Sha256Digest, SkillDraftGenerationError> {
    crate::canon::canonical_sha256(canon)
        .map_err(|error| SkillDraftGenerationError::CanonicalSerialization(error.to_string()))
}

/// Statically analyze a candidate draft.
///
/// Fails closed on blank ids, titles, headings, bodies or instructions,
/// empty sections or instructions, duplicate headings/instructions or
/// capabilities, unknown or forbidden capabilities, exceeded count limits,
/// or a draft whose combined content exceeds [`MAX_SKILL_DRAFT_BYTES`].
pub fn analyze_skill_draft(
    draft: &SkillDraft,
) -> Result<SkillStaticAnalysisReport, SkillDraftGenerationError> {
    if blank(&draft.candidate_version_id) {
        return Err(SkillDraftGenerationError::BlankId(
            draft.candidate_version_id.clone(),
        ));
    }
    if blank(&draft.skill_id) {
        return Err(SkillDraftGenerationError::BlankId(draft.skill_id.clone()));
    }
    if draft.version == 0 {
        return Err(SkillDraftGenerationError::ZeroVersion(
            draft.candidate_version_id.clone(),
        ));
    }
    if blank(&draft.title) {
        return Err(SkillDraftGenerationError::BlankText {
            field: "skill title".into(),
            value: draft.title.clone(),
        });
    }
    let section_count = validate_skill_sections(&draft.sections, &draft.skill_id)?;
    let instruction_count = count_u32(draft.instructions.len())?;
    if instruction_count == 0 {
        return Err(SkillDraftGenerationError::EmptyInstructions(
            draft.candidate_version_id.clone(),
        ));
    }
    if instruction_count > MAX_SKILL_DRAFT_INSTRUCTIONS {
        return Err(SkillDraftGenerationError::TooManyInstructions {
            count: instruction_count,
            max: MAX_SKILL_DRAFT_INSTRUCTIONS,
        });
    }
    let mut instruction_seen = BTreeSet::new();
    for instruction in &draft.instructions {
        if blank(instruction) {
            return Err(SkillDraftGenerationError::BlankText {
                field: "skill instruction".into(),
                value: instruction.clone(),
            });
        }
        if !instruction_seen.insert(instruction.clone()) {
            return Err(SkillDraftGenerationError::DuplicateInstruction(
                instruction.clone(),
            ));
        }
    }
    let declared_capabilities = validate_capabilities(&draft.declared_capabilities)?;
    let total_bytes = content_bytes(&draft.title, &draft.instructions, &draft.sections)?;
    if total_bytes > MAX_SKILL_DRAFT_BYTES {
        return Err(SkillDraftGenerationError::OversizedSkill {
            bytes: total_bytes,
            max: MAX_SKILL_DRAFT_BYTES,
        });
    }
    let canon = StaticCanon {
        candidate_version_id: &draft.candidate_version_id,
        skill_id: &draft.skill_id,
        version: draft.version,
        section_count,
        instruction_count,
        declared_capabilities: &declared_capabilities,
        total_bytes,
        execution_target: draft.execution_target,
        title: &draft.title,
        instructions: &draft.instructions,
        sections: &draft.sections,
    };
    let digest = digest_canon(&canon)?;
    Ok(SkillStaticAnalysisReport {
        candidate_version_id: draft.candidate_version_id.clone(),
        skill_id: draft.skill_id.clone(),
        version: draft.version,
        section_count,
        instruction_count,
        declared_capabilities,
        total_bytes,
        digest,
    })
}

/// Check that a candidate can only run inside an explicitly isolated sandbox
/// with every declared capability granted.
///
/// Host execution, a non-isolated sandbox, a sandbox with network, writable
/// filesystem or secret access, unknown or forbidden capabilities, and any
/// declared capability not present in the sandbox grant fail closed.
pub fn check_skill_draft_isolation(
    draft: &SkillDraft,
    sandbox: &SkillSandboxSpec,
) -> Result<SkillIsolationReport, SkillDraftGenerationError> {
    if blank(&sandbox.sandbox_id) {
        return Err(SkillDraftGenerationError::BlankId(
            sandbox.sandbox_id.clone(),
        ));
    }
    if draft.execution_target != SkillExecutionTarget::IsolatedSandbox {
        return Err(SkillDraftGenerationError::IsolationViolation {
            reason: format!(
                "candidate requests {} execution instead of isolated_sandbox",
                draft.execution_target.as_str()
            ),
        });
    }
    if !sandbox.isolated {
        return Err(SkillDraftGenerationError::IsolationViolation {
            reason: format!("sandbox {} is not isolated", sandbox.sandbox_id),
        });
    }
    if sandbox.network {
        return Err(SkillDraftGenerationError::IsolationViolation {
            reason: format!("sandbox {} enables network access", sandbox.sandbox_id),
        });
    }
    if sandbox.writable_filesystem {
        return Err(SkillDraftGenerationError::IsolationViolation {
            reason: format!("sandbox {} enables filesystem writes", sandbox.sandbox_id),
        });
    }
    if sandbox.secret_access {
        return Err(SkillDraftGenerationError::IsolationViolation {
            reason: format!("sandbox {} enables secret access", sandbox.sandbox_id),
        });
    }
    let granted_capabilities = validate_capabilities(&sandbox.granted_capabilities)?;
    let required_capabilities = validate_capabilities(&draft.declared_capabilities)?;
    let granted_set: BTreeSet<&str> = granted_capabilities.iter().map(String::as_str).collect();
    for capability in &required_capabilities {
        if !granted_set.contains(capability.as_str()) {
            return Err(SkillDraftGenerationError::IsolationViolation {
                reason: format!(
                    "declared capability {capability} is not granted by sandbox {}",
                    sandbox.sandbox_id
                ),
            });
        }
    }
    let canon = IsolationCanon {
        sandbox_id: &sandbox.sandbox_id,
        execution_target: draft.execution_target,
        isolated: sandbox.isolated,
        network: sandbox.network,
        writable_filesystem: sandbox.writable_filesystem,
        secret_access: sandbox.secret_access,
        granted_capabilities: &granted_capabilities,
        required_capabilities: &required_capabilities,
    };
    let digest = digest_canon(&canon)?;
    Ok(SkillIsolationReport {
        sandbox_id: sandbox.sandbox_id.clone(),
        execution_target: draft.execution_target,
        isolated: sandbox.isolated,
        granted_capabilities,
        required_capabilities,
        digest,
    })
}

/// Compare deterministic golden behavior fixtures against both the current
/// skill version and the candidate draft.
///
/// The candidate must pass every case. A case that passed on the current
/// version but fails on the candidate is an explicit regression; a case that
/// fails on both versions is a golden case failure. Regressions take
/// precedence over cases that failed on both versions regardless of case id
/// ordering, and the first regressing or failing case by case id is reported.
/// In every failure case the candidate is rejected.
pub fn compare_skill_golden_behavior(
    current: &SkillVersion,
    candidate: &SkillDraft,
    cases: &[SkillGoldenBehaviorCase],
) -> Result<SkillGoldenBehaviorReport, SkillDraftGenerationError> {
    validate_golden_cases(cases)?;
    let current_text = skill_version_text(current);
    let candidate_text = skill_draft_text(candidate);
    let mut results: Vec<SkillGoldenCaseResult> = cases
        .iter()
        .map(|case| SkillGoldenCaseResult {
            case_id: case.id.clone(),
            current: golden_outcome(&current_text, case),
            candidate: golden_outcome(&candidate_text, case),
        })
        .collect();
    results.sort_by_key(|result| result.case_id.clone());
    if let Some(result) = results
        .iter()
        .find(|result| result.current.is_pass() && !result.candidate.is_pass())
    {
        return Err(SkillDraftGenerationError::GoldenRegression {
            case_id: result.case_id.clone(),
        });
    }
    if let Some(result) = results.iter().find(|result| !result.candidate.is_pass()) {
        return Err(SkillDraftGenerationError::GoldenCaseFailed {
            case_id: result.case_id.clone(),
        });
    }
    let canon = GoldenCanon {
        current_version_id: &current.version_id,
        candidate_version_id: &candidate.candidate_version_id,
        results: &results,
    };
    let digest = digest_canon(&canon)?;
    Ok(SkillGoldenBehaviorReport { results, digest })
}

fn build_evidence(
    current: &SkillVersion,
    draft: &SkillDraft,
    static_analysis: &SkillStaticAnalysisReport,
    isolation: &SkillIsolationReport,
    golden_behavior: &SkillGoldenBehaviorReport,
) -> Result<SkillDraftAcceptanceEvidence, SkillDraftGenerationError> {
    let canon = AcceptanceCanon {
        current_version_id: &current.version_id,
        accepted_version_id: &draft.candidate_version_id,
        static_analysis_digest: static_analysis.digest,
        isolation_digest: isolation.digest,
        golden_behavior_digest: golden_behavior.digest,
    };
    Ok(SkillDraftAcceptanceEvidence {
        current_version_id: current.version_id.clone(),
        accepted_version_id: draft.candidate_version_id.clone(),
        static_analysis_digest: static_analysis.digest,
        isolation_digest: isolation.digest,
        golden_behavior_digest: golden_behavior.digest,
        acceptance_digest: digest_canon(&canon)?,
    })
}

fn evaluate_stages(
    schema_version: SchemaVersion,
    as_of: UtcTimestamp,
    current: &SkillVersion,
    draft: &SkillDraft,
    static_analysis: SkillStaticAnalysisReport,
    sandbox: &SkillSandboxSpec,
    golden_cases: &[SkillGoldenBehaviorCase],
) -> Result<SkillDraftEvaluationReport, SkillDraftGenerationError> {
    let isolation = check_skill_draft_isolation(draft, sandbox)?;
    let golden_behavior = compare_skill_golden_behavior(current, draft, golden_cases)?;
    let evidence = build_evidence(
        current,
        draft,
        &static_analysis,
        &isolation,
        &golden_behavior,
    )?;
    let accepted = AcceptedSkillVersion {
        current_version_id: current.version_id.clone(),
        accepted_version_id: draft.candidate_version_id.clone(),
        skill_id: draft.skill_id.clone(),
        version: draft.version,
        scope: draft.scope,
        title: draft.title.clone(),
        instructions: draft.instructions.clone(),
        sections: draft.sections.clone(),
        declared_capabilities: static_analysis.declared_capabilities.clone(),
        evidence,
    };
    Ok(SkillDraftEvaluationReport {
        schema_version,
        as_of,
        draft: draft.clone(),
        static_analysis,
        isolation,
        golden_behavior,
        accepted,
    })
}

/// Generate a deterministic candidate skill draft from the current skill
/// version and its lessons, rejecting invalid requests, statically unsafe
/// drafts, and drafts that cannot run inside the isolated sandbox with every
/// declared capability granted.
pub fn generate_skill_draft(
    request: &SkillDraftGenerationRequest,
) -> Result<SkillDraft, SkillDraftGenerationError> {
    validate_generation_request(request)?;
    let draft = build_draft(request)?;
    analyze_skill_draft(&draft)?;
    check_skill_draft_isolation(&draft, &request.sandbox)?;
    Ok(draft)
}

/// Evaluate an explicitly supplied candidate skill draft against the current
/// skill version: static analysis, sandbox isolation, golden behavior tests
/// and versioned acceptance with linked evidence.
pub fn evaluate_skill_draft(
    request: &SkillDraftEvaluationRequest,
) -> Result<SkillDraftEvaluationReport, SkillDraftGenerationError> {
    validate_evaluation_request(request)?;
    let static_analysis = analyze_skill_draft(&request.candidate)?;
    evaluate_stages(
        request.schema_version,
        request.as_of,
        &request.current,
        &request.candidate,
        static_analysis,
        &request.sandbox,
        &request.golden_cases,
    )
}

/// Generate a candidate skill draft from lessons and evaluate it end to end
/// against the current skill version.
pub fn generate_and_evaluate_skill_draft(
    request: &SkillDraftGenerationRequest,
) -> Result<SkillDraftEvaluationReport, SkillDraftGenerationError> {
    validate_generation_request(request)?;
    let draft = build_draft(request)?;
    let static_analysis = analyze_skill_draft(&draft)?;
    evaluate_stages(
        request.schema_version,
        request.as_of,
        &request.current,
        &draft,
        static_analysis,
        &request.sandbox,
        &request.golden_cases,
    )
}
