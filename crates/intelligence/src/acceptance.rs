//! Acceptance formulation contract for [`Role::AcceptancePlanner`](arma_domain::Role).
//!
//! The model sees a summary of linkable requirement ids and this output schema.
//! It does not see the transcript, the original request, assumptions,
//! dependencies, or out-of-scope items. [`accept_acceptance`] rejects a bad
//! payload as given and does not rewrite it.
//!
//! # Coverage policy
//!
//! - Every criterion cites a must, should, scenario, or nonfunctional id from
//!   the [`RequirementsContract`](crate::RequirementsContract). Any other id,
//!   including an assumption, dependency, or out-of-scope id, is an unknown
//!   link. A blank link is missing.
//! - An outcome is unverifiable when it contains an ambiguous phrase such as
//!   "works well" or "should be fast" and has neither an ASCII digit nor a
//!   non-empty double-quoted result. A test method that is only a stub such as
//!   "manual testing", and evidence of "n/a", are unverifiable too.
//! - Every criterion has at least one `failed_condition` negative case citing
//!   that criterion id. A security negative case does not stand in for it.
//! - Each security nonfunctional id has a `security` negative case on a
//!   criterion that cites that id.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::RequirementsContract;

const AMBIGUOUS_PHRASES: &[&str] = &[
    "works well",
    "should be fast",
    "fast enough",
    "user-friendly",
    "user friendly",
    "intuitive",
    "as appropriate",
    "good enough",
    "performs well",
    "perform well",
    "easy to use",
    "seamless",
    "high quality",
    "should work",
    "works correctly",
    "and so on",
    "to be determined",
    "somehow",
    "reasonable time",
    "acceptable performance",
    "quickly",
    "soon enough",
    "robust enough",
    "secure enough",
    "reliable enough",
    "nice to use",
    "feels right",
    "looks good",
    "handles errors properly",
    "works as expected",
    "fails gracefully",
    "fail gracefully",
    "appropriately",
];

const VAGUE_METHODS: &[&str] = &[
    "test",
    "manual",
    "check",
    "verify",
    "test it",
    "manual testing",
    "eyeball",
];

const VAGUE_EVIDENCE: &[&str] = &["none", "n/a", "na", "tbd", "todo", "unknown", "later"];

/// Closed JSON Schema for [`AcceptanceContract`].
pub fn acceptance_output_schema() -> Value {
    let criterion = closed_object(
        &["id", "requirement_id", "outcome", "test_method", "evidence"],
        json!({
            "id": text_schema(),
            "requirement_id": text_schema(),
            "outcome": text_schema(),
            "test_method": text_schema(),
            "evidence": text_schema()
        }),
    );
    let negative = closed_object(
        &[
            "id",
            "criterion_id",
            "kind",
            "outcome",
            "test_method",
            "evidence",
        ],
        json!({
            "id": text_schema(),
            "criterion_id": text_schema(),
            "kind": { "type": "string", "enum": NegativeKind::LABELS },
            "outcome": text_schema(),
            "test_method": text_schema(),
            "evidence": text_schema()
        }),
    );
    closed_object(
        &["criteria", "negative_cases"],
        json!({
            "criteria": array_of(criterion, 1),
            "negative_cases": array_of(negative, 1)
        }),
    )
}

fn text_schema() -> Value {
    json!({ "type": "string", "minLength": 1 })
}

fn closed_object(required: &[&str], properties: Value) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties
    })
}

fn array_of(items: Value, min_items: usize) -> Value {
    json!({
        "type": "array",
        "minItems": min_items,
        "items": items
    })
}

/// Objective passed to [`Role::AcceptancePlanner`](arma_domain::Role).
///
/// The schema travels separately. The text lists linkable requirement ids and
/// their statements. It omits the transcript and non-linkable sections.
pub fn acceptance_objective(requirements: &RequirementsContract) -> String {
    let mut text = String::from(
        "Role: acceptance planner.\n\
Write criteria with stable ids. Each criterion has a requirement_id, a specific observable outcome, a test method, and required evidence.\n\
requirement_id must be one of the ids listed below. Out-of-scope, assumption, and dependency ids are not links.\n\
Every criterion needs a failed_condition negative case citing that criterion id.\n\
When a security id is listed, include a security negative case on a criterion that cites that id.\n\
An outcome that says works well, or should be fast without a number or quoted result, is rejected.\n\
Requirements:\n",
    );
    for item in &requirements.must {
        push_line(&mut text, "must", &item.id, &item.statement);
    }
    for item in &requirements.should {
        push_line(&mut text, "should", &item.id, &item.statement);
    }
    for item in &requirements.scenarios {
        let statement = format!(
            "{} | given {} | when {} | then {}",
            item.title, item.given, item.when, item.then
        );
        push_line(&mut text, "scenario", &item.id, &statement);
    }
    for item in &requirements.nonfunctional {
        let statement = format!("({}) {}", item.kind.as_str(), item.statement);
        push_line(&mut text, "nonfunctional", &item.id, &statement);
    }
    text.push_str("security ids:");
    let mut security = requirements.security_requirement_ids();
    if let Some(first) = security.next() {
        text.push(' ');
        text.push_str(first);
        for id in security {
            text.push(' ');
            text.push_str(id);
        }
    } else {
        text.push_str(" none");
    }
    text.push('\n');
    text
}

fn push_line(text: &mut String, kind: &str, id: &str, statement: &str) {
    text.push_str(kind);
    text.push(' ');
    text.push_str(id);
    text.push_str(": ");
    text.push_str(statement);
    text.push('\n');
}

/// Why a schema-shaped payload is not a usable acceptance contract.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AcceptanceError {
    #[error("acceptance output does not match the contract")]
    Shape,
    #[error("acceptance contract is incomplete")]
    Incomplete,
    #[error("acceptance contract repeats an id")]
    DuplicateId,
    #[error("criterion has no requirement link")]
    MissingLink,
    #[error("criterion links to an unknown requirement id")]
    UnknownRequirement,
    #[error("negative case cites an unknown criterion")]
    UnknownCriterion,
    #[error("outcome is unverifiable or ambiguous")]
    Unverifiable,
    #[error("criterion is missing a failed-condition test")]
    MissingFailedCondition,
    #[error("security requirement is missing a security negative case")]
    MissingSecurityNegative,
}

/// Whether the negative case is a failed condition or a security case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NegativeKind {
    FailedCondition,
    Security,
}

impl NegativeKind {
    const LABELS: &'static [&'static str] = &["failed_condition", "security"];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailedCondition => "failed_condition",
            Self::Security => "security",
        }
    }
}

/// One testable criterion tied to a requirement id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceCriterion {
    pub id: String,
    pub requirement_id: String,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

/// A failed-condition or security-negative test for one criterion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeCase {
    pub id: String,
    pub criterion_id: String,
    pub kind: NegativeKind,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

/// Structured acceptance criteria. Ids are unique across criteria and negative cases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceContract {
    pub criteria: Vec<AcceptanceCriterion>,
    pub negative_cases: Vec<NegativeCase>,
}

/// Parse `payload` and accept it only when every criterion is testable.
///
/// `requirements` supplies the legal link ids and the security ids that need a
/// negative case. The returned contract is the model payload, not a repaired copy.
pub fn accept_acceptance(
    requirements: &RequirementsContract,
    payload: &Value,
) -> Result<AcceptanceContract, AcceptanceError> {
    let contract: AcceptanceContract =
        serde_json::from_value(payload.clone()).map_err(|_| AcceptanceError::Shape)?;
    validate_acceptance(requirements, &contract)?;
    Ok(contract)
}

pub(crate) fn validate_acceptance(
    requirements: &RequirementsContract,
    contract: &AcceptanceContract,
) -> Result<(), AcceptanceError> {
    if contract.criteria.is_empty() || contract.negative_cases.is_empty() {
        return Err(AcceptanceError::Incomplete);
    }
    let mut ids = BTreeSet::new();
    for criterion in &contract.criteria {
        if blank(&criterion.id)
            || blank(&criterion.outcome)
            || blank(&criterion.test_method)
            || blank(&criterion.evidence)
        {
            return Err(AcceptanceError::Incomplete);
        }
        if !ids.insert(criterion.id.clone()) {
            return Err(AcceptanceError::DuplicateId);
        }
    }
    for case in &contract.negative_cases {
        if blank(&case.id)
            || blank(&case.criterion_id)
            || blank(&case.outcome)
            || blank(&case.test_method)
            || blank(&case.evidence)
        {
            return Err(AcceptanceError::Incomplete);
        }
        if !ids.insert(case.id.clone()) {
            return Err(AcceptanceError::DuplicateId);
        }
    }
    for criterion in &contract.criteria {
        if blank(&criterion.requirement_id) {
            return Err(AcceptanceError::MissingLink);
        }
    }
    let allowed: BTreeSet<&str> = requirements.acceptance_requirement_ids().collect();
    for criterion in &contract.criteria {
        if !allowed.contains(criterion.requirement_id.as_str()) {
            return Err(AcceptanceError::UnknownRequirement);
        }
    }
    let criterion_ids: BTreeSet<&str> = contract
        .criteria
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    for case in &contract.negative_cases {
        if !criterion_ids.contains(case.criterion_id.as_str()) {
            return Err(AcceptanceError::UnknownCriterion);
        }
    }
    for criterion in &contract.criteria {
        if unverifiable(
            &criterion.outcome,
            &criterion.test_method,
            &criterion.evidence,
        ) {
            return Err(AcceptanceError::Unverifiable);
        }
    }
    for case in &contract.negative_cases {
        if unverifiable(&case.outcome, &case.test_method, &case.evidence) {
            return Err(AcceptanceError::Unverifiable);
        }
    }
    for criterion in &contract.criteria {
        let covered = contract.negative_cases.iter().any(|case| {
            case.kind == NegativeKind::FailedCondition && case.criterion_id == criterion.id
        });
        if !covered {
            return Err(AcceptanceError::MissingFailedCondition);
        }
    }
    for security_id in requirements.security_requirement_ids() {
        let covered = contract.negative_cases.iter().any(|case| {
            case.kind == NegativeKind::Security
                && contract.criteria.iter().any(|criterion| {
                    criterion.id == case.criterion_id && criterion.requirement_id == security_id
                })
        });
        if !covered {
            return Err(AcceptanceError::MissingSecurityNegative);
        }
    }
    Ok(())
}

fn blank(text: &str) -> bool {
    text.trim().is_empty()
}

fn unverifiable(outcome: &str, test_method: &str, evidence: &str) -> bool {
    listed(test_method, VAGUE_METHODS)
        || listed(evidence, VAGUE_EVIDENCE)
        || unverifiable_outcome(outcome)
}

fn unverifiable_outcome(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    let ambiguous = AMBIGUOUS_PHRASES
        .iter()
        .any(|phrase| contains_phrase(&lowered, phrase));
    ambiguous && !has_measure(text)
}

fn listed(text: &str, labels: &[&str]) -> bool {
    let lowered = text.trim().to_ascii_lowercase();
    labels.iter().any(|label| *label == lowered)
}

fn has_measure(text: &str) -> bool {
    text.chars().any(|ch| ch.is_ascii_digit()) || has_quoted_result(text)
}

fn has_quoted_result(text: &str) -> bool {
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('"') else {
            return false;
        };
        if end > 0 {
            return true;
        }
        rest = &rest[end + 1..];
    }
    false
}

fn contains_phrase(haystack: &str, phrase: &str) -> bool {
    if phrase.is_empty() {
        return false;
    }
    haystack.match_indices(phrase).any(|(index, _)| {
        let before = index == 0 || !haystack.as_bytes()[index - 1].is_ascii_alphanumeric();
        let after = index + phrase.len();
        let after_ok =
            after >= haystack.len() || !haystack.as_bytes()[after].is_ascii_alphanumeric();
        before && after_ok
    })
}
