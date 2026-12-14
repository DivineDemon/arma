//! Requirements formulation contract for [`Role::RequirementsPlanner`](arma_domain::Role).
//!
//! The model sees the user request and this output schema, plus an optional
//! one-line task profile. [`accept_requirements`] keeps that request verbatim
//! and refuses a contract that copies an assumption into a user constraint.
//! Callers retry or escalate that output; this module does not rewrite it.

use std::collections::BTreeSet;

use arma_domain::Confidence;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::{ClassifyDisposition, TaskProfile};

/// User request the requirements planner formulates. `objective` is the
/// original text. A contract is accepted only when `original_request` equals it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementsRequest {
    pub objective: String,
    /// Classifier reading. It is context for the planner, not a user fact.
    pub profile: Option<TaskProfile>,
}

/// Closed JSON Schema for [`RequirementsContract`].
pub fn requirements_output_schema() -> Value {
    let user_constraint = closed_object(
        &["id", "statement", "ground"],
        json!({
            "id": text_schema(),
            "statement": text_schema(),
            "ground": { "type": "string", "enum": ["user"] }
        }),
    );
    let scenario = closed_object(
        &["id", "title", "given", "when", "then"],
        json!({
            "id": text_schema(),
            "title": text_schema(),
            "given": text_schema(),
            "when": text_schema(),
            "then": text_schema()
        }),
    );
    let assumption = closed_object(
        &["id", "statement", "ground"],
        json!({
            "id": text_schema(),
            "statement": text_schema(),
            "ground": { "type": "string", "enum": ["assumption"] }
        }),
    );
    let dependency = closed_object(
        &["id", "name", "detail"],
        json!({
            "id": text_schema(),
            "name": text_schema(),
            "detail": text_schema()
        }),
    );
    let nonfunctional = closed_object(
        &["id", "kind", "statement"],
        json!({
            "id": text_schema(),
            "kind": { "type": "string", "enum": NonfunctionalKind::LABELS },
            "statement": text_schema()
        }),
    );
    closed_object(
        &[
            "original_request",
            "user_intent",
            "must",
            "should",
            "out_of_scope",
            "scenarios",
            "assumptions",
            "dependencies",
            "nonfunctional",
        ],
        json!({
            "original_request": text_schema(),
            "user_intent": text_schema(),
            "must": array_of(user_constraint.clone(), 1),
            "should": array_of(user_constraint.clone(), 0),
            "out_of_scope": array_of(user_constraint, 0),
            "scenarios": array_of(scenario, 1),
            "assumptions": array_of(assumption, 0),
            "dependencies": array_of(dependency, 0),
            "nonfunctional": array_of(nonfunctional, 0)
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

/// Objective passed to [`Role::RequirementsPlanner`]. The schema travels separately.
pub fn requirements_objective(request: &RequirementsRequest) -> String {
    let mut text = String::from(
        "Role: requirements planner.\n\
Copy the user request into original_request unchanged.\n\
must, should, and out_of_scope restate user facts only, each with ground \"user\".\n\
Put inferences only in assumptions, each with ground \"assumption\".\n\
Do not treat the task profile as a user fact.\n\
User request:\n",
    );
    text.push_str(&request.objective);
    if let Some(profile) = &request.profile {
        text.push_str("\nTask profile (not a user fact):\n");
        text.push_str(&summarize_profile(profile));
    }
    text
}

fn summarize_profile(profile: &TaskProfile) -> String {
    format!(
        "type={} complexity={} risk={} ambiguity={} uncertainty={} confidence={} disposition={} decomposition={}",
        profile.task_type.as_str(),
        profile.complexity.as_str(),
        profile.risk.as_str(),
        profile.ambiguity.as_str(),
        profile.uncertainty.as_str(),
        confidence_label(profile.confidence),
        disposition_label(profile.disposition),
        profile.decomposition.as_str(),
    )
}

fn confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "low",
        Confidence::Medium => "medium",
        Confidence::High => "high",
    }
}

fn disposition_label(disposition: ClassifyDisposition) -> String {
    match disposition {
        ClassifyDisposition::Assessed => "assessed".into(),
        ClassifyDisposition::NeedsPlanning { reason } => {
            format!("needs_planning:{}", reason.as_str())
        }
        ClassifyDisposition::Escalate { reason } => format!("escalate:{}", reason.as_str()),
    }
}

/// Why a schema-shaped payload is not a usable requirements contract.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RequirementsError {
    #[error("original request was dropped or rewritten")]
    OriginalRequest,
    #[error("assumption was copied into a user constraint")]
    AssumptionPromoted,
    #[error("requirements contract is incomplete")]
    Incomplete,
    #[error("requirements contract repeats an id")]
    DuplicateId,
    #[error("requirements output does not match the contract")]
    Shape,
}

/// Ground of a user constraint. The only legal value is a user fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserGround {
    User,
}

/// Ground of an assumption. The only legal value marks it as an assumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionGround {
    Assumption,
}

/// A must, should, or out-of-scope constraint restated from the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementConstraint {
    pub id: String,
    pub statement: String,
    pub ground: UserGround,
}

/// An inference. It stays in the assumptions list and is not a user fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementAssumption {
    pub id: String,
    pub statement: String,
    pub ground: AssumptionGround,
}

/// One observable situation the request implies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementScenario {
    pub id: String,
    pub title: String,
    pub given: String,
    pub when: String,
    pub then: String,
}

/// Something the work depends on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementDependency {
    pub id: String,
    pub name: String,
    pub detail: String,
}

/// Quality bar that is not a functional must/should.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonfunctionalKind {
    Performance,
    Reliability,
    Security,
    Operability,
    Compatibility,
    Maintainability,
}

impl NonfunctionalKind {
    const LABELS: &'static [&'static str] = &[
        "performance",
        "reliability",
        "security",
        "operability",
        "compatibility",
        "maintainability",
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Performance => "performance",
            Self::Reliability => "reliability",
            Self::Security => "security",
            Self::Operability => "operability",
            Self::Compatibility => "compatibility",
            Self::Maintainability => "maintainability",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NonfunctionalRequirement {
    pub id: String,
    pub kind: NonfunctionalKind,
    pub statement: String,
}

/// Structured requirements. `original_request` is the user's text, unchanged.
///
/// `must`, `should`, and `out_of_scope` are user facts. `assumptions` are
/// inferences and carry [`AssumptionGround::Assumption`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequirementsContract {
    pub original_request: String,
    pub user_intent: String,
    pub must: Vec<RequirementConstraint>,
    pub should: Vec<RequirementConstraint>,
    pub out_of_scope: Vec<RequirementConstraint>,
    pub scenarios: Vec<RequirementScenario>,
    pub assumptions: Vec<RequirementAssumption>,
    pub dependencies: Vec<RequirementDependency>,
    pub nonfunctional: Vec<NonfunctionalRequirement>,
}

impl RequirementsContract {
    pub fn user_constraints(&self) -> impl Iterator<Item = &RequirementConstraint> {
        self.must
            .iter()
            .chain(self.should.iter())
            .chain(self.out_of_scope.iter())
    }

    /// Ids an acceptance criterion may cite.
    ///
    /// Must, should, scenario, and nonfunctional ids are link targets.
    /// Out-of-scope, assumption, and dependency ids are not.
    pub fn acceptance_requirement_ids(&self) -> impl Iterator<Item = &str> {
        self.must
            .iter()
            .map(|item| item.id.as_str())
            .chain(self.should.iter().map(|item| item.id.as_str()))
            .chain(self.scenarios.iter().map(|item| item.id.as_str()))
            .chain(self.nonfunctional.iter().map(|item| item.id.as_str()))
    }

    /// Nonfunctional ids of kind [`NonfunctionalKind::Security`].
    pub fn security_requirement_ids(&self) -> impl Iterator<Item = &str> {
        self.nonfunctional
            .iter()
            .filter(|item| item.kind == NonfunctionalKind::Security)
            .map(|item| item.id.as_str())
    }

    /// Assumptions stay marked as assumptions and do not repeat a constraint.
    pub fn assumptions_stay_out_of_constraints(&self) -> bool {
        let constraints: Vec<&str> = self
            .user_constraints()
            .map(|item| item.statement.as_str())
            .collect();
        self.user_constraints()
            .all(|item| item.ground == UserGround::User)
            && self.assumptions.iter().all(|assumption| {
                assumption.ground == AssumptionGround::Assumption
                    && constraints
                        .iter()
                        .all(|statement| !same_claim(assumption.statement.as_str(), statement))
            })
    }
}

/// Parse `payload` and accept it only when it preserves `original_request`.
///
/// A mismatch or a promoted assumption is an error. The returned contract is
/// the model payload, not a repaired copy.
pub fn accept_requirements(
    original_request: &str,
    payload: &Value,
) -> Result<RequirementsContract, RequirementsError> {
    let contract: RequirementsContract =
        serde_json::from_value(payload.clone()).map_err(|_| RequirementsError::Shape)?;
    if contract.original_request != original_request {
        return Err(RequirementsError::OriginalRequest);
    }
    if !filled(&contract.user_intent) || contract.must.is_empty() || contract.scenarios.is_empty() {
        return Err(RequirementsError::Incomplete);
    }
    if !sections_filled(&contract) {
        return Err(RequirementsError::Incomplete);
    }
    let mut ids = BTreeSet::new();
    for id in contract_ids(&contract) {
        if !filled(id) {
            return Err(RequirementsError::Incomplete);
        }
        if !ids.insert(id.to_owned()) {
            return Err(RequirementsError::DuplicateId);
        }
    }
    if !contract.assumptions_stay_out_of_constraints() {
        return Err(RequirementsError::AssumptionPromoted);
    }
    Ok(contract)
}

fn sections_filled(contract: &RequirementsContract) -> bool {
    contract
        .user_constraints()
        .all(|item| filled(&item.statement))
        && contract.scenarios.iter().all(|item| {
            filled(&item.title) && filled(&item.given) && filled(&item.when) && filled(&item.then)
        })
        && contract
            .assumptions
            .iter()
            .all(|item| filled(&item.statement))
        && contract
            .dependencies
            .iter()
            .all(|item| filled(&item.name) && filled(&item.detail))
        && contract
            .nonfunctional
            .iter()
            .all(|item| filled(&item.statement))
}

fn contract_ids(contract: &RequirementsContract) -> impl Iterator<Item = &str> {
    contract
        .user_constraints()
        .map(|item| item.id.as_str())
        .chain(contract.scenarios.iter().map(|item| item.id.as_str()))
        .chain(contract.assumptions.iter().map(|item| item.id.as_str()))
        .chain(contract.dependencies.iter().map(|item| item.id.as_str()))
        .chain(contract.nonfunctional.iter().map(|item| item.id.as_str()))
}

fn filled(text: &str) -> bool {
    !text.trim().is_empty()
}

fn same_claim(left: &str, right: &str) -> bool {
    let left = left.trim();
    let right = right.trim();
    !left.is_empty() && left == right
}
