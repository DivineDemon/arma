//! Recurring failure miner and skill-generation trigger (P19.09).
//!
//! [`mine_recurring_failures`] mines recorded failures (mistakes) for
//! recurrence, validates that a repeated defect still reproduces on unseen
//! variants, and routes each validated repeated mistake through the
//! skill-generation trigger to exactly one of:
//!
//! - an actionable diagnostic, when the subject names neither a declared
//!   lint/test/tool rule nor a skill;
//! - a scoped skill caveat, when the subject names a skill whose scope
//!   matches the failure scope;
//! - a regression fixture, when the subject names a declared deterministic
//!   lint/test/tool rule. The deterministic rule is preferred over textual
//!   instructions (skill caveats and diagnostics).
//!
//! Mining is fail-closed and deterministic:
//!
//! 1. Validate the request and every input: schema version, unique and
//!    non-blank failure, variant, rule and skill ids, non-blank failure
//!    subjects and messages, non-blank variant subjects and rule
//!    subjects, unique rule subjects, and the skill scope of every
//!    failure that names a skill.
//! 2. Group failures by `(project, scope, subject, message)`. A group with
//!    fewer than [`MIN_RECURRING_FAILURES`] failures is skipped: a single
//!    speculative failure never creates a permanent bad rule.
//! 3. A recurring group is validated: at least [`MIN_VALIDATED_VARIANTS`]
//!    unseen variants with the same subject must still reproduce the
//!    failure (`VariantOutcome::Reproduces`). An unseen variant that
//!    passes suppresses the rule for that subject even when other
//!    variants reproduce. A recurring group without such a variant
//!    is skipped and creates no rule.
//! 4. Each validated group is routed by [`skill_generation_trigger`].
//!
//! Input structs use `serde` with `deny_unknown_fields`; arithmetic is
//! checked; ordering is deterministic.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{MemoryScope, ProjectId, SchemaVersion, UtcTimestamp};

/// Minimum number of recorded failures for the same mistake before it is a
/// recurring failure that may create a rule.
pub const MIN_RECURRING_FAILURES: u32 = 2;

/// Minimum number of unseen variants that must still reproduce the defect
/// before the repeated mistake is validated.
pub const MIN_VALIDATED_VARIANTS: u32 = 1;

/// Kinds of deterministic lint/test/tool rule surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RuleSurface {
    Lint,
    Test,
    Tool,
}

impl RuleSurface {
    pub const ALL: [Self; 3] = [Self::Lint, Self::Test, Self::Tool];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lint => "lint",
            Self::Test => "test",
            Self::Tool => "tool",
        }
    }
}

/// Outcome of one unseen variant for a failure subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum VariantOutcome {
    Reproduces,
    Passes,
}

impl VariantOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reproduces => "reproduces",
            Self::Passes => "passes",
        }
    }
}

/// A recorded failure: a mistake observed in a run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedFailure {
    pub id: String,
    pub project: ProjectId,
    pub scope: MemoryScope,
    pub subject: String,
    pub message: String,
    pub recorded_at: UtcTimestamp,
}

/// An unseen variant used to validate that a repeated defect still recurs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureVariant {
    pub id: String,
    pub subject: String,
    pub outcome: VariantOutcome,
}

/// A declared deterministic lint/test/tool rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredRule {
    pub id: String,
    pub subject: String,
    pub surface: RuleSurface,
}

/// A skill that may host a scoped caveat.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillEntry {
    pub id: String,
    pub scope: MemoryScope,
}

/// Request for the recurring failure miner.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecurringFailureMinerRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub failures: Vec<RecordedFailure>,
    pub variants: Vec<FailureVariant>,
    pub rules: Vec<DeclaredRule>,
    pub skills: Vec<SkillEntry>,
}

/// A rule produced by the skill-generation trigger for one validated
/// repeated mistake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GeneratedRule {
    /// An actionable diagnostic for a validated repeated mistake that
    /// names neither a declared lint/test/tool rule nor a skill.
    ActionableDiagnostic { subject: String, diagnostic: String },
    /// A scoped skill caveat for a validated repeated mistake that names
    /// a skill, scoped to the matching skill and failure scope.
    SkillCaveat {
        skill: String,
        scope: MemoryScope,
        subject: String,
        caveat: String,
    },
    /// A regression fixture for a validated repeated mistake on a
    /// declared deterministic lint/test/tool rule.
    RegressionFixture {
        rule: String,
        surface: RuleSurface,
        subject: String,
        scope: MemoryScope,
    },
}

/// One validated recurring mistake and the rule the trigger produced for
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinedFailure {
    pub id: String,
    pub project: ProjectId,
    pub scope: MemoryScope,
    pub subject: String,
    pub message: String,
    pub count: u32,
    pub rule: GeneratedRule,
}

/// Why a recorded failure was not mined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SkipReason {
    BelowRecurrenceThreshold,
    NotValidated,
}

impl SkipReason {
    pub const ALL: [Self; 2] = [Self::BelowRecurrenceThreshold, Self::NotValidated];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::BelowRecurrenceThreshold => "below_recurrence_threshold",
            Self::NotValidated => "not_validated",
        }
    }
}

/// A recorded failure that was not mined, with its skip reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkippedFailure {
    pub id: String,
    pub reason: SkipReason,
}

/// Report of the recurring failure miner.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecurringFailureMinerReport {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub mined: Vec<MinedFailure>,
    pub skipped: Vec<SkippedFailure>,
    pub variants: Vec<FailureVariant>,
}

/// Why the recurring failure miner rejects a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RecurringFailureMinerError {
    #[error("unsupported recurring failure miner schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("id {0} is duplicated")]
    DuplicateId(String),
    #[error("id {0} is blank")]
    BlankId(String),
    #[error("subject {0} is blank")]
    BlankSubject(String),
    #[error("failure message {0} is blank")]
    BlankMessage(String),
    #[error("declared rule id {0} is duplicated")]
    DuplicateRuleId(String),
    #[error("declared rule subject {0} is duplicated")]
    DuplicateRuleSubject(String),
    #[error("skill id {0} is duplicated")]
    DuplicateSkillId(String),
    #[error("skill {skill} does not match the failure scope {scope:?}")]
    SkillScopeMismatch { skill: String, scope: MemoryScope },
    #[error("failure count overflows u32")]
    CountOverflow,
}

/// Group failures by their mistake key: project, scope, subject and message.
type GroupKey = (ProjectId, String, String, String);

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn scope_key(scope: &MemoryScope) -> String {
    match scope {
        MemoryScope::Project => String::new(),
        MemoryScope::Task { task } => task.to_string(),
    }
}

fn scope_text(scope: &MemoryScope) -> String {
    match scope {
        MemoryScope::Project => "project".into(),
        MemoryScope::Task { task } => task.to_string(),
    }
}

fn count_u32(len: usize) -> Result<u32, RecurringFailureMinerError> {
    u32::try_from(len).map_err(|_| RecurringFailureMinerError::CountOverflow)
}

/// Group recorded failures by mistake key.
fn group_key(failure: &RecordedFailure) -> GroupKey {
    (
        failure.project,
        scope_key(&failure.scope),
        failure.subject.clone(),
        failure.message.clone(),
    )
}

fn validate_request(
    request: &RecurringFailureMinerRequest,
) -> Result<(), RecurringFailureMinerError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(RecurringFailureMinerError::UnsupportedSchema(
            request.schema_version,
        ));
    }
    let mut failure_ids = BTreeSet::new();
    for failure in &request.failures {
        if blank(&failure.id) {
            return Err(RecurringFailureMinerError::BlankId(failure.id.clone()));
        }
        if !failure_ids.insert(failure.id.clone()) {
            return Err(RecurringFailureMinerError::DuplicateId(failure.id.clone()));
        }
        if blank(&failure.subject) {
            return Err(RecurringFailureMinerError::BlankSubject(
                failure.subject.clone(),
            ));
        }
        if blank(&failure.message) {
            return Err(RecurringFailureMinerError::BlankMessage(
                failure.message.clone(),
            ));
        }
    }
    let mut variant_ids = BTreeSet::new();
    for variant in &request.variants {
        if blank(&variant.id) {
            return Err(RecurringFailureMinerError::BlankId(variant.id.clone()));
        }
        if !variant_ids.insert(variant.id.clone()) {
            return Err(RecurringFailureMinerError::DuplicateId(variant.id.clone()));
        }
        if blank(&variant.subject) {
            return Err(RecurringFailureMinerError::BlankSubject(
                variant.subject.clone(),
            ));
        }
    }
    let mut rule_ids = BTreeSet::new();
    let mut rule_subjects = BTreeSet::new();
    for rule in &request.rules {
        if blank(&rule.id) {
            return Err(RecurringFailureMinerError::BlankId(rule.id.clone()));
        }
        if !rule_ids.insert(rule.id.clone()) {
            return Err(RecurringFailureMinerError::DuplicateRuleId(rule.id.clone()));
        }
        if blank(&rule.subject) {
            return Err(RecurringFailureMinerError::BlankSubject(
                rule.subject.clone(),
            ));
        }
        if !rule_subjects.insert(rule.subject.clone()) {
            return Err(RecurringFailureMinerError::DuplicateRuleSubject(
                rule.subject.clone(),
            ));
        }
    }
    let mut skill_ids = BTreeSet::new();
    for skill in &request.skills {
        if blank(&skill.id) {
            return Err(RecurringFailureMinerError::BlankId(skill.id.clone()));
        }
        if !skill_ids.insert(skill.id.clone()) {
            return Err(RecurringFailureMinerError::DuplicateSkillId(
                skill.id.clone(),
            ));
        }
    }
    for failure in &request.failures {
        for skill in &request.skills {
            if skill.id == failure.subject && skill.scope != failure.scope {
                return Err(RecurringFailureMinerError::SkillScopeMismatch {
                    skill: skill.id.clone(),
                    scope: skill.scope,
                });
            }
        }
    }
    Ok(())
}

/// Route one validated repeated mistake to its generated rule.
///
/// The deterministic lint/test/tool rule is preferred over textual
/// instructions: a subject that names a declared rule produces a
/// regression fixture; otherwise a subject that names a skill produces a
/// scoped skill caveat (the skill scope must match the failure scope);
/// otherwise the mistake produces an actionable diagnostic.
pub fn skill_generation_trigger(
    failure: &RecordedFailure,
    rules: &[DeclaredRule],
    skills: &[SkillEntry],
) -> Result<GeneratedRule, RecurringFailureMinerError> {
    if let Some(rule) = rules.iter().find(|rule| rule.subject == failure.subject) {
        return Ok(GeneratedRule::RegressionFixture {
            rule: rule.id.clone(),
            surface: rule.surface,
            subject: failure.subject.clone(),
            scope: failure.scope,
        });
    }
    if let Some(skill) = skills.iter().find(|skill| skill.id == failure.subject) {
        if skill.scope != failure.scope {
            return Err(RecurringFailureMinerError::SkillScopeMismatch {
                skill: skill.id.clone(),
                scope: skill.scope,
            });
        }
        let caveat = format!(
            "skill caveat: subject {} repeated as \"{}\" within scope {}",
            failure.subject,
            failure.message,
            scope_text(&skill.scope)
        );
        return Ok(GeneratedRule::SkillCaveat {
            skill: skill.id.clone(),
            scope: skill.scope,
            subject: failure.subject.clone(),
            caveat,
        });
    }
    let diagnostic = format!(
        "subject {} failed as \"{}\"",
        failure.subject, failure.message
    );
    Ok(GeneratedRule::ActionableDiagnostic {
        subject: failure.subject.clone(),
        diagnostic,
    })
}

fn mined_sort_key(failure: &MinedFailure) -> GroupKey {
    (
        failure.project,
        scope_key(&failure.scope),
        failure.subject.clone(),
        failure.id.clone(),
    )
}

/// Mine recorded failures for recurrence, validate the repeats against
/// unseen variants, and route each validated repeat through the
/// skill-generation trigger.
pub fn mine_recurring_failures(
    request: &RecurringFailureMinerRequest,
) -> Result<RecurringFailureMinerReport, RecurringFailureMinerError> {
    validate_request(request)?;
    let mut groups: BTreeMap<GroupKey, Vec<&RecordedFailure>> = BTreeMap::new();
    for failure in &request.failures {
        groups.entry(group_key(failure)).or_default().push(failure);
    }
    let mut mined: Vec<MinedFailure> = Vec::new();
    let mut skipped: Vec<SkippedFailure> = Vec::new();
    for (key, failures) in &groups {
        let count = count_u32(failures.len())?;
        if count < MIN_RECURRING_FAILURES {
            // A single speculative failure never creates a rule.
            for failure in failures {
                skipped.push(SkippedFailure {
                    id: failure.id.clone(),
                    reason: SkipReason::BelowRecurrenceThreshold,
                });
            }
            continue;
        }
        let subject = key.2.clone();
        let mut reproduced: u32 = 0;
        let mut suppressed = false;
        for variant in &request.variants {
            if variant.subject == subject {
                match variant.outcome {
                    VariantOutcome::Reproduces => {
                        reproduced = reproduced
                            .checked_add(1)
                            .ok_or(RecurringFailureMinerError::CountOverflow)?;
                    }
                    VariantOutcome::Passes => {
                        // An unseen variant that passes suppresses the
                        // rule for this subject.
                        suppressed = true;
                    }
                }
            }
        }
        if suppressed || reproduced < MIN_VALIDATED_VARIANTS {
            // The repeat is not validated (no reproduction, or a passing
            // unseen variant suppressed the subject), so no rule is
            // created.
            for failure in failures {
                skipped.push(SkippedFailure {
                    id: failure.id.clone(),
                    reason: SkipReason::NotValidated,
                });
            }
            continue;
        }
        let first = failures
            .iter()
            .min_by(|left, right| left.id.cmp(&right.id))
            .expect("a failure group is non-empty");
        let rule = skill_generation_trigger(first, &request.rules, &request.skills)?;
        mined.push(MinedFailure {
            id: first.id.clone(),
            project: first.project,
            scope: first.scope,
            subject: subject.clone(),
            message: key.3.clone(),
            count,
            rule,
        });
    }
    mined.sort_by_key(mined_sort_key);
    skipped.sort_by(|left, right| left.id.cmp(&right.id));
    let mut variants: Vec<FailureVariant> = request.variants.clone();
    variants.sort_by(|left, right| left.id.cmp(&right.id));
    Ok(RecurringFailureMinerReport {
        schema_version: request.schema_version,
        as_of: request.as_of,
        mined,
        skipped,
        variants,
    })
}
