//! Coverage, contradiction, and objective checks for one requirements and
//! acceptance pair.
//!
//! [`validate_plan`] does not call a model and does not rewrite either
//! contract. Linkable requirement ids are the must, should, scenario, and
//! nonfunctional ids from [`RequirementsContract::acceptance_requirement_ids`].
//! Assumptions, dependencies, and out-of-scope ids are not coverage targets.
//!
//! A [`PlanVersion`] is append-only. [`PlanHistory`] keeps every version it
//! has recorded. A later version names the prior one with [`UserAmendment`];
//! recording that version does not change the prior text. Only an amendment
//! minted by the authenticated user control channel may authorize dropping a
//! requirement or replacing the pinned objective.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AcceptanceContract, RequirementsContract};

const STOP_WORDS: &[&str] = &[
    "a", "after", "also", "an", "and", "are", "be", "before", "by", "command", "do", "does", "for",
    "from", "in", "into", "is", "it", "its", "must", "of", "on", "only", "or", "shall", "should",
    "that", "the", "their", "then", "this", "to", "user", "when", "will", "with",
];

/// One linkable requirement and the criterion ids that cite it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageRow {
    pub requirement_id: String,
    pub criterion_ids: Vec<String>,
}

/// Linkable requirements in contract order, plus criterion ids that cite something else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageMatrix {
    pub rows: Vec<CoverageRow>,
    /// Criterion ids whose `requirement_id` is not a linkable requirement.
    /// [`crate::accept_acceptance`] already rejects these as unknown links.
    /// The matrix still reports them when a contract is checked directly.
    pub orphan_criteria: Vec<String>,
}

impl CoverageMatrix {
    /// Linkable requirement ids that have no criterion.
    pub fn missing_criteria(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|row| row.criterion_ids.is_empty())
            .map(|row| row.requirement_id.clone())
            .collect()
    }
}

/// How two statements in one plan disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContradictionKind {
    /// A must and an out-of-scope item state the same claim, or one negates the other.
    MustVsOutOfScope,
    /// One must negates another must.
    MustVsMust,
    /// A criterion outcome negates a must.
    OutcomeContradictsMust,
}

/// One detected disagreement. `left_id` is the must or criterion. `right_id` is the other must or the out-of-scope id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contradiction {
    pub kind: ContradictionKind,
    pub left_id: String,
    pub right_id: String,
}

/// Pinned objective fields that differ from the candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectiveDrift {
    pub baseline_id: String,
    pub request_changed: bool,
    pub intent_changed: bool,
}

/// Why an amendment does not replace the pinned objective.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SupersessionFault {
    #[error("amendment has no prior version")]
    NoPrior,
    #[error("amendment does not name the prior version")]
    PriorMismatch,
    #[error("amendment request is not the candidate original request")]
    RequestMismatch,
    #[error("amendment intent is not the candidate user intent")]
    IntentMismatch,
    #[error("amendment version id is blank")]
    BlankVersion,
    #[error("amendment version repeats the prior version")]
    SameVersion,
    #[error("amendment repeats the pinned objective")]
    UnchangedObjective,
    #[error("amendment origin is not the authenticated user control channel")]
    UnauthenticatedOrigin,
}

/// Collected reasons [`validate_plan`] rejected a candidate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanValidationError {
    pub matrix: CoverageMatrix,
    pub missing_criteria: Vec<String>,
    pub contradictions: Vec<Contradiction>,
    pub dropped_requirements: Vec<String>,
    pub objective_drift: Option<ObjectiveDrift>,
    pub supersession: Option<SupersessionFault>,
}

impl std::fmt::Display for PlanValidationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "plan validation failed: {} missing criteria, {} orphan criteria, {} contradictions, {} dropped requirements",
            self.missing_criteria.len(),
            self.matrix.orphan_criteria.len(),
            self.contradictions.len(),
            self.dropped_requirements.len(),
        )?;
        if self.objective_drift.is_some() {
            write!(formatter, ", objective drift")?;
        }
        if let Some(fault) = self.supersession {
            write!(formatter, ", {fault}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PlanValidationError {}

impl PlanValidationError {
    fn has_findings(&self) -> bool {
        !self.missing_criteria.is_empty()
            || !self.matrix.orphan_criteria.is_empty()
            || !self.contradictions.is_empty()
            || !self.dropped_requirements.is_empty()
            || self.objective_drift.is_some()
            || self.supersession.is_some()
    }
}

/// Where a [`UserAmendment`] claim came from.
///
/// Only an amendment minted through [`UserAmendment::authenticated`] by the
/// authenticated user control channel may authorize dropping requirements or
/// rewriting the pinned objective. Deserialized, model-proposed, or otherwise
/// forged amendments carry [`AmendmentOrigin::Untrusted`] and are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AmendmentOrigin {
    /// Delivered through the authenticated local user control channel.
    AuthenticatedUser,
    /// Parsed or proposed by a model, repository note, or other untrusted input.
    #[default]
    Untrusted,
}

/// Explicit user replacement of a pinned objective.
///
/// `request` must equal the candidate `original_request`. `intent` must equal
/// the candidate `user_intent`. At least one of those must differ from the
/// prior version. The prior version stays in [`PlanHistory`].
///
/// Only amendments minted by [`UserAmendment::authenticated`] authorize a
/// dropped requirement or objective change. Serde deserialization produces an
/// unauthenticated claim and never grants that authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserAmendment {
    version_id: String,
    supersedes: String,
    request: String,
    intent: String,
    #[serde(skip)]
    origin: AmendmentOrigin,
}

impl UserAmendment {
    /// Mint an amendment from the authenticated user control channel.
    ///
    /// Only the trusted control channel should call this constructor after
    /// receiving the replacement request and intent from the user.
    pub fn authenticated(
        version_id: impl Into<String>,
        supersedes: impl Into<String>,
        request: impl Into<String>,
        intent: impl Into<String>,
    ) -> Self {
        Self {
            version_id: version_id.into(),
            supersedes: supersedes.into(),
            request: request.into(),
            intent: intent.into(),
            origin: AmendmentOrigin::AuthenticatedUser,
        }
    }

    /// Build an untrusted amendment claim, such as one parsed from model
    /// output or repository text. It cannot drop requirements or rewrite the
    /// objective.
    pub fn untrusted(
        version_id: impl Into<String>,
        supersedes: impl Into<String>,
        request: impl Into<String>,
        intent: impl Into<String>,
    ) -> Self {
        Self {
            version_id: version_id.into(),
            supersedes: supersedes.into(),
            request: request.into(),
            intent: intent.into(),
            origin: AmendmentOrigin::Untrusted,
        }
    }

    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    pub fn supersedes(&self) -> &str {
        &self.supersedes
    }

    pub fn request(&self) -> &str {
        &self.request
    }

    pub fn intent(&self) -> &str {
        &self.intent
    }

    /// Origin recorded at construction. Serialization round-trips only the
    /// claim data and never preserves authentication.
    pub fn origin(&self) -> AmendmentOrigin {
        self.origin
    }

    /// True only for an amendment minted by the authenticated control channel.
    pub fn is_authenticated(&self) -> bool {
        self.origin == AmendmentOrigin::AuthenticatedUser
    }
}

/// One readable plan snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanVersion {
    pub id: String,
    pub requirements: RequirementsContract,
    pub acceptance: AcceptanceContract,
    /// Prior version this snapshot replaces. Absent on the first pin.
    pub supersedes: Option<String>,
}

impl PlanVersion {
    /// First pin. `supersedes` is empty.
    pub fn pin(
        id: impl Into<String>,
        requirements: RequirementsContract,
        acceptance: AcceptanceContract,
    ) -> Self {
        Self {
            id: id.into(),
            requirements,
            acceptance,
            supersedes: None,
        }
    }

    /// Later snapshot. Requires an authenticated [`UserAmendment`].
    pub fn amended(
        amendment: &UserAmendment,
        requirements: RequirementsContract,
        acceptance: AcceptanceContract,
    ) -> Result<Self, SupersessionFault> {
        if !amendment.is_authenticated() {
            return Err(SupersessionFault::UnauthenticatedOrigin);
        }
        Ok(Self {
            id: amendment.version_id.clone(),
            requirements,
            acceptance,
            supersedes: Some(amendment.supersedes.clone()),
        })
    }
}

/// Version log. Recording a new id appends. It does not replace a stored version.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanHistory {
    versions: Vec<PlanVersion>,
}

impl PlanHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Store the first version. Fails when the id is already stored or the snapshot names a prior.
    pub fn pin(&mut self, version: PlanVersion) -> Result<(), PlanVersionError> {
        self.reserve(&version)?;
        if version.supersedes.is_some() {
            return Err(PlanVersionError::UnexpectedSupersession);
        }
        self.versions.push(version);
        Ok(())
    }

    /// Append a version that names a stored prior. The prior snapshot is left as it was.
    pub fn supersede(&mut self, version: PlanVersion) -> Result<(), PlanVersionError> {
        self.reserve(&version)?;
        let Some(prior_id) = version.supersedes.as_deref() else {
            return Err(PlanVersionError::MissingSupersession);
        };
        if prior_id.trim().is_empty() || prior_id == version.id {
            return Err(PlanVersionError::MissingSupersession);
        }
        if self.get(prior_id).is_none() {
            return Err(PlanVersionError::UnknownPrior);
        }
        self.versions.push(version);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&PlanVersion> {
        self.versions.iter().find(|version| version.id == id)
    }

    pub fn versions(&self) -> &[PlanVersion] {
        &self.versions
    }

    fn reserve(&self, version: &PlanVersion) -> Result<(), PlanVersionError> {
        if version.id.trim().is_empty() {
            return Err(PlanVersionError::BlankId);
        }
        if self.get(&version.id).is_some() {
            return Err(PlanVersionError::AlreadyExists);
        }
        Ok(())
    }
}

/// Why [`PlanHistory`] refused a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PlanVersionError {
    #[error("plan version id is blank")]
    BlankId,
    #[error("plan version already exists")]
    AlreadyExists,
    #[error("plan version does not name a prior version")]
    MissingSupersession,
    #[error("superseded plan version is unknown")]
    UnknownPrior,
    #[error("first plan version cannot supersede another")]
    UnexpectedSupersession,
}

/// Result of a passing [`validate_plan`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanReport {
    pub matrix: CoverageMatrix,
    pub prior_id: Option<String>,
    /// Set when a [`UserAmendment`] authorized this candidate.
    pub version_id: Option<String>,
    pub supersedes: Option<String>,
}

/// Map every linkable requirement id to the criterion ids that cite it.
pub fn coverage_matrix(
    requirements: &RequirementsContract,
    acceptance: &AcceptanceContract,
) -> CoverageMatrix {
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for id in requirements.acceptance_requirement_ids() {
        if seen.insert(id) {
            order.push(id.to_owned());
        }
    }
    let linkable: BTreeSet<&str> = order.iter().map(String::as_str).collect();
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut orphan_criteria = Vec::new();
    for criterion in &acceptance.criteria {
        if linkable.contains(criterion.requirement_id.as_str()) {
            grouped
                .entry(criterion.requirement_id.clone())
                .or_default()
                .push(criterion.id.clone());
        } else {
            orphan_criteria.push(criterion.id.clone());
        }
    }
    let rows = order
        .into_iter()
        .map(|requirement_id| {
            let criterion_ids = grouped.remove(&requirement_id).unwrap_or_default();
            CoverageRow {
                requirement_id,
                criterion_ids,
            }
        })
        .collect();
    CoverageMatrix {
        rows,
        orphan_criteria,
    }
}

/// Must against out-of-scope, must against must, and criterion outcomes against musts.
///
/// A negation is a polarity change (`not`, `never`, `without`) whose remaining
/// significant words are the other claim, or at least half of that claim.
/// Failed-condition and security cases are not outcomes, so a negative test
/// may say "does not" without becoming a contradiction.
pub fn plan_contradictions(
    requirements: &RequirementsContract,
    acceptance: &AcceptanceContract,
) -> Vec<Contradiction> {
    let mut found = Vec::new();
    for must in &requirements.must {
        for excluded in &requirements.out_of_scope {
            if same_claim(&must.statement, &excluded.statement)
                || negates(&must.statement, &excluded.statement)
            {
                found.push(Contradiction {
                    kind: ContradictionKind::MustVsOutOfScope,
                    left_id: must.id.clone(),
                    right_id: excluded.id.clone(),
                });
            }
        }
    }
    for (index, left) in requirements.must.iter().enumerate() {
        for right in requirements.must.iter().skip(index + 1) {
            if negates(&left.statement, &right.statement) {
                found.push(Contradiction {
                    kind: ContradictionKind::MustVsMust,
                    left_id: left.id.clone(),
                    right_id: right.id.clone(),
                });
            }
        }
    }
    for criterion in &acceptance.criteria {
        for must in &requirements.must {
            if negates(&criterion.outcome, &must.statement) {
                found.push(Contradiction {
                    kind: ContradictionKind::OutcomeContradictsMust,
                    left_id: criterion.id.clone(),
                    right_id: must.id.clone(),
                });
            }
        }
    }
    found.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then(left.left_id.cmp(&right.left_id))
            .then(left.right_id.cmp(&right.right_id))
    });
    found.dedup();
    found
}

/// Check coverage, contradictions, dropped requirements, and objective drift.
///
/// `prior` is the pinned baseline. When it is absent, the candidate is the
/// first pin and only coverage and contradictions apply.
///
/// Dropped linkable ids and changes to `original_request` or `user_intent`
/// fail unless `amendment` comes from the authenticated user control channel
/// (`UserAmendment::authenticated`), names `prior.id`, and restates the
/// candidate request and intent, with at least one of those different from the
/// prior version. An amendment does not excuse a missing criterion, an orphan
/// criterion, or a contradiction.
pub fn validate_plan(
    requirements: &RequirementsContract,
    acceptance: &AcceptanceContract,
    prior: Option<&PlanVersion>,
    amendment: Option<&UserAmendment>,
) -> Result<PlanReport, Box<PlanValidationError>> {
    let matrix = coverage_matrix(requirements, acceptance);
    let missing_criteria = matrix.missing_criteria();
    let contradictions = plan_contradictions(requirements, acceptance);
    let mut report = PlanReport {
        matrix: matrix.clone(),
        prior_id: None,
        version_id: None,
        supersedes: None,
    };
    let mut dropped_requirements = Vec::new();
    let mut objective_drift = None;
    let mut supersession = None;

    if let Some(prior) = prior {
        report.prior_id = Some(prior.id.clone());
        let authorized = match amendment {
            None => false,
            Some(amendment) => match authorize(prior, requirements, amendment) {
                Ok(()) => {
                    report.version_id = Some(amendment.version_id.clone());
                    report.supersedes = Some(amendment.supersedes.clone());
                    true
                }
                Err(fault) => {
                    supersession = Some(fault);
                    false
                }
            },
        };
        if !authorized {
            dropped_requirements = dropped_requirements_of(&prior.requirements, requirements);
            objective_drift = objective_drift_of(&prior.id, &prior.requirements, requirements);
        }
    } else if amendment.is_some() {
        supersession = Some(SupersessionFault::NoPrior);
    }

    let error = PlanValidationError {
        matrix,
        missing_criteria,
        contradictions,
        dropped_requirements,
        objective_drift,
        supersession,
    };
    if error.has_findings() {
        Err(Box::new(error))
    } else {
        Ok(report)
    }
}

fn authorize(
    prior: &PlanVersion,
    requirements: &RequirementsContract,
    amendment: &UserAmendment,
) -> Result<(), SupersessionFault> {
    if !amendment.is_authenticated() {
        return Err(SupersessionFault::UnauthenticatedOrigin);
    }
    if amendment.version_id.trim().is_empty() || amendment.supersedes.trim().is_empty() {
        return Err(SupersessionFault::BlankVersion);
    }
    if amendment.version_id == amendment.supersedes || amendment.version_id == prior.id {
        return Err(SupersessionFault::SameVersion);
    }
    if amendment.supersedes != prior.id {
        return Err(SupersessionFault::PriorMismatch);
    }
    if amendment.request != requirements.original_request {
        return Err(SupersessionFault::RequestMismatch);
    }
    if amendment.intent != requirements.user_intent {
        return Err(SupersessionFault::IntentMismatch);
    }
    if amendment.request == prior.requirements.original_request
        && amendment.intent == prior.requirements.user_intent
    {
        return Err(SupersessionFault::UnchangedObjective);
    }
    Ok(())
}

fn dropped_requirements_of(
    prior: &RequirementsContract,
    current: &RequirementsContract,
) -> Vec<String> {
    let current_ids: BTreeSet<&str> = current.acceptance_requirement_ids().collect();
    let mut seen = BTreeSet::new();
    let mut dropped = Vec::new();
    for id in prior.acceptance_requirement_ids() {
        if seen.insert(id) && !current_ids.contains(id) {
            dropped.push(id.to_owned());
        }
    }
    dropped
}

fn objective_drift_of(
    baseline_id: &str,
    prior: &RequirementsContract,
    current: &RequirementsContract,
) -> Option<ObjectiveDrift> {
    let request_changed = prior.original_request != current.original_request;
    let intent_changed = prior.user_intent != current.user_intent;
    if !request_changed && !intent_changed {
        return None;
    }
    Some(ObjectiveDrift {
        baseline_id: baseline_id.to_owned(),
        request_changed,
        intent_changed,
    })
}

fn tokens(text: &str) -> Vec<String> {
    let folded = text
        .to_ascii_lowercase()
        .replace('’', "'")
        .replace("don't", "do not")
        .replace("can't", "can not")
        .replace("cannot", "can not");
    folded
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn claim(text: &str) -> (bool, Vec<String>) {
    let mut negated = false;
    let mut core = Vec::new();
    for token in tokens(text) {
        if matches!(
            token.as_str(),
            "not" | "never" | "without" | "dont" | "cant"
        ) {
            negated = true;
            continue;
        }
        if token.len() < 2 || STOP_WORDS.contains(&token.as_str()) {
            continue;
        }
        core.push(token);
    }
    (negated, core)
}

fn same_claim(left: &str, right: &str) -> bool {
    let (left_negated, left_core) = claim(left);
    let (right_negated, right_core) = claim(right);
    left_negated == right_negated && !left_core.is_empty() && left_core == right_core
}

fn negates(left: &str, right: &str) -> bool {
    let (left_negated, left_core) = claim(left);
    let (right_negated, right_core) = claim(right);
    if left_negated == right_negated || left_core.is_empty() || right_core.is_empty() {
        return false;
    }
    let (shorter, longer) = if left_core.len() <= right_core.len() {
        (left_core.as_slice(), right_core.as_slice())
    } else {
        (right_core.as_slice(), left_core.as_slice())
    };
    if shorter.len() < 2 && shorter.iter().all(|token| token.len() < 4) {
        return false;
    }
    shorter.len() * 2 >= longer.len() && shorter.iter().all(|token| longer.contains(token))
}
