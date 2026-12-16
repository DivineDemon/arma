//! Council decision intake for one root task.
//!
//! [`DecisionIntake`] binds a [`DecisionRequest`] to the public grounds for a
//! recommendation: stakes, alternatives, criteria, admissible evidence, dissent,
//! conflicts of interest, uncertainty, materiality, and falsifiers. Citations
//! are collected by [`crate::assess_research`]. Cross-examination is
//! [`crate::assess_cross_examination`]. Scoring is
//! [`crate::assess_evidence_grades`]. Chair synthesis is
//! [`crate::assess_chair_synthesis`]. Debate stopping is
//! [`crate::assess_debate_stop`]. Material ADR persistence is
//! [`crate::ArchitectureDecision`].
//! Council membership is a separate mandate and roster.
//!
//! This is not the journal [`crate::DecisionRecord`]. That payload stays a thin
//! event.
//!
//! [`DecisionIntake::validate`] requires an explicit in-scope and out-of-scope
//! list and at least one falsifier of the conclusion or a scope assumption.
//! The record has no field for private reasoning. [`Uncertainty::confidence`]
//! bounds a known unknown and is not evidence. Public rationale, structured
//! claims, and evidence references are the only justification it can carry.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    AgentId, ArtifactRef, Confidence, DecisionId, Role, RootTaskId, SchemaVersion, StrategyNodeId,
    UtcTimestamp,
};

macro_rules! decision_id {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
            #[serde(transparent)]
            pub struct $name(Uuid);

            impl $name {
                pub fn generate() -> Self {
                    Self(Uuid::new_v4())
                }
            }

            impl fmt::Display for $name {
                fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    self.0.fmt(formatter)
                }
            }

            impl FromStr for $name {
                type Err = uuid::Error;

                fn from_str(value: &str) -> Result<Self, Self::Err> {
                    value.parse().map(Self)
                }
            }
        )+
    };
}

decision_id!(
    StakeId,
    AlternativeId,
    EvaluationCriterionId,
    DecisionEvidenceId,
    DissentId,
    ConflictOfInterestId,
    UncertaintyId,
    FalsifierId,
);

/// What this decision settles and what it leaves untouched.
/// Both lists are required and must be disjoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionScope {
    pub included: Vec<String>,
    pub excluded: Vec<String>,
}

/// Kind of consequence used to justify a council against a solo decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeKind {
    Security,
    Spend,
    Architecture,
    Correctness,
    Operability,
}

/// How hard it is to undo the choice. Independent of [`StakeKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StakeReversibility {
    Reversible,
    CostlyToReverse,
    Irreversible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stake {
    pub id: StakeId,
    pub kind: StakeKind,
    pub reversibility: StakeReversibility,
    pub summary: String,
}

/// One identifiable option under consideration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alternative {
    pub id: AlternativeId,
    pub name: String,
    pub summary: String,
}

/// Dimension a criterion compares. Matrix scores are [`crate::assess_evidence_grades`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CriterionDimension {
    Requirements,
    Risk,
    Cost,
    Complexity,
    Reproducibility,
    Security,
}

/// Named criterion. The record stores the dimension, not a score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationCriterion {
    pub id: EvaluationCriterionId,
    pub dimension: CriterionDimension,
    pub name: String,
    pub statement: String,
}

/// Closed vocabulary of evidence a decision may cite.
///
/// [`crate::assess_research`] collects these. A citation has to use one of
/// the classes the request admits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissibleEvidenceClass {
    PrimarySource,
    CommitOrVersion,
    QuotedExcerpt,
    ArtifactDigest,
    Benchmark,
}

/// Typed source for one claim. Bounds are inclusive positions in `locator`
/// and are not checked against a fetched body here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidenceKind {
    PrimarySource {
        locator: String,
        observed_at: UtcTimestamp,
    },
    CommitOrVersion {
        revision: String,
    },
    QuotedExcerpt {
        locator: String,
        start: u64,
        end: u64,
        quote: String,
    },
    ArtifactDigest {
        artifact: ArtifactRef,
    },
    Benchmark {
        name: String,
        artifact: Option<ArtifactRef>,
    },
}

impl EvidenceKind {
    pub fn class(&self) -> AdmissibleEvidenceClass {
        match self {
            Self::PrimarySource { .. } => AdmissibleEvidenceClass::PrimarySource,
            Self::CommitOrVersion { .. } => AdmissibleEvidenceClass::CommitOrVersion,
            Self::QuotedExcerpt { .. } => AdmissibleEvidenceClass::QuotedExcerpt,
            Self::ArtifactDigest { .. } => AdmissibleEvidenceClass::ArtifactDigest,
            Self::Benchmark { .. } => AdmissibleEvidenceClass::Benchmark,
        }
    }

    fn check(&self, id: DecisionEvidenceId) -> Result<(), DecisionIntakeError> {
        let valid = match self {
            Self::PrimarySource { locator, .. } => !blank(locator),
            Self::CommitOrVersion { revision } => !blank(revision),
            Self::QuotedExcerpt {
                locator,
                start,
                end,
                quote,
            } => !blank(locator) && !blank(quote) && end >= start,
            Self::ArtifactDigest { .. } => true,
            Self::Benchmark { name, .. } => !blank(name),
        };
        if valid {
            return Ok(());
        }
        Err(match self {
            Self::QuotedExcerpt { .. } => DecisionIntakeError::InvalidExcerpt { id },
            _ => DecisionIntakeError::BlankEvidence(id),
        })
    }
}

/// One admissible citation and the public claim it supports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionEvidence {
    pub id: DecisionEvidenceId,
    pub source: EvidenceKind,
    pub claim: String,
}

/// Disagreement that stays on the record when it is not the recommendation.
/// It must name an alternative, a criterion, or cited evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dissent {
    pub id: DissentId,
    pub author: AgentId,
    pub statement: String,
    pub alternative_id: Option<AlternativeId>,
    pub criterion_id: Option<EvaluationCriterionId>,
    pub evidence_ids: Vec<DecisionEvidenceId>,
}

/// Interest that could bias a member. One declaration per member and alternative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictOfInterest {
    pub id: ConflictOfInterestId,
    pub member: AgentId,
    /// Declared strategy role. Seat selection lives on the council roster.
    pub role: Role,
    pub interest: String,
    pub alternative_id: Option<AlternativeId>,
}

/// A known unknown. [`Confidence`] is a bound, not proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uncertainty {
    pub id: UncertaintyId,
    pub unknown: String,
    /// Bound on this unknown. It cannot satisfy [`Materiality::min_cited_evidence`].
    pub confidence: Confidence,
    pub bound: String,
}

/// What would reopen the decision, and how much evidence a material objection needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Materiality {
    pub reopen_when: Vec<String>,
    pub material_criteria: BTreeSet<EvaluationCriterionId>,
    /// Evidence ids a dissent on a material criterion must cite.
    pub min_cited_evidence: u32,
}

/// An observation that would falsify the conclusion, a scope assumption, or an alternative.
///
/// The intake needs at least one conclusion or scope falsifier. A scope
/// assumption must match an included or excluded statement exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Falsifier {
    pub id: FalsifierId,
    pub observation: String,
    pub target: FalsifierTarget,
}

/// Empty struct variants so unknown keys fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FalsifierTarget {
    Conclusion {},
    Scope { assumption: String },
    Alternative { id: AlternativeId },
}

/// The question, its scope, and the options and standards used to compare them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    pub id: DecisionId,
    pub root_task_id: RootTaskId,
    /// Set when the council is bound to a strategy node.
    pub node_id: Option<StrategyNodeId>,
    pub question: String,
    pub scope: DecisionScope,
    pub stakes: Vec<Stake>,
    pub alternatives: Vec<Alternative>,
    pub criteria: Vec<EvaluationCriterion>,
    pub admissible_evidence: BTreeSet<AdmissibleEvidenceClass>,
}

/// Validated council intake. Scope and falsifiers are mandatory.
/// There is no field for a private reasoning transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionIntake {
    pub schema_version: SchemaVersion,
    pub request: DecisionRequest,
    /// Public rationale. Not a reasoning transcript.
    pub rationale: String,
    /// Recommended alternative. `None` declines to recommend.
    pub recommendation: Option<AlternativeId>,
    pub evidence: Vec<DecisionEvidence>,
    pub dissent: Vec<Dissent>,
    pub conflicts: Vec<ConflictOfInterest>,
    pub uncertainty: Vec<Uncertainty>,
    pub materiality: Materiality,
    pub falsifiers: Vec<Falsifier>,
    /// Earlier decision this record challenges. The earlier record is not edited.
    pub supersedes: Option<DecisionId>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum DecisionIntakeError {
    #[error("unsupported decision schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("decision question is blank")]
    BlankQuestion,
    #[error("decision scope has no included statements")]
    EmptyScopeInclusion,
    #[error("decision scope has no excluded statements")]
    EmptyScopeExclusion,
    #[error("decision scope statement is blank")]
    BlankScopeStatement,
    #[error("decision scope statement {0:?} is repeated")]
    DuplicateScopeStatement(String),
    #[error("decision declares no stakes")]
    MissingStakes,
    #[error("stake {0} is blank")]
    BlankStake(StakeId),
    #[error("stake {0} is listed more than once")]
    DuplicateStake(StakeId),
    #[error("a decision needs at least two alternatives")]
    TooFewAlternatives,
    #[error("alternative {0} is blank")]
    BlankAlternative(AlternativeId),
    #[error("alternative {0} is listed more than once")]
    DuplicateAlternative(AlternativeId),
    #[error("alternative name {0:?} is listed more than once")]
    DuplicateAlternativeName(String),
    #[error("decision declares no evaluation criteria")]
    MissingCriteria,
    #[error("criterion {0} is blank")]
    BlankCriterion(EvaluationCriterionId),
    #[error("criterion {0} is listed more than once")]
    DuplicateCriterion(EvaluationCriterionId),
    #[error("criterion name {0:?} is listed more than once")]
    DuplicateCriterionName(String),
    #[error("decision admits no evidence class")]
    NoAdmissibleEvidence,
    #[error("evidence {0} is listed more than once")]
    DuplicateEvidence(DecisionEvidenceId),
    #[error("evidence {id} has inadmissible class {class:?}")]
    InadmissibleEvidence {
        id: DecisionEvidenceId,
        class: AdmissibleEvidenceClass,
    },
    #[error("evidence {0} is blank")]
    BlankEvidence(DecisionEvidenceId),
    #[error("evidence {id} has an invalid excerpt")]
    InvalidExcerpt { id: DecisionEvidenceId },
    #[error("alternative {0} is not in this decision")]
    UnknownAlternative(AlternativeId),
    #[error("criterion {0} is not in this decision")]
    UnknownCriterion(EvaluationCriterionId),
    #[error("evidence {0} is not in this decision")]
    UnknownEvidence(DecisionEvidenceId),
    #[error("dissent {0} is listed more than once")]
    DuplicateDissent(DissentId),
    #[error("dissent {0} is blank")]
    BlankDissent(DissentId),
    #[error("dissent {dissent} repeats evidence {evidence}")]
    DuplicateDissentEvidence {
        dissent: DissentId,
        evidence: DecisionEvidenceId,
    },
    #[error("dissent {0} names no alternative, criterion, or evidence")]
    UnscopedDissent(DissentId),
    #[error("dissent {dissent} cites {cited} evidence items but materiality requires {required}")]
    MaterialObjectionFloor {
        dissent: DissentId,
        cited: usize,
        required: u32,
    },
    #[error("conflict {0} is listed more than once")]
    DuplicateConflict(ConflictOfInterestId),
    #[error("conflict {0} is blank")]
    BlankConflict(ConflictOfInterestId),
    #[error("agent {member} already declared a conflict for {alternative:?}")]
    RepeatedConflict {
        member: AgentId,
        alternative: Option<AlternativeId>,
    },
    #[error("decision declares no uncertainty")]
    MissingUncertainty,
    #[error("uncertainty {0} is listed more than once")]
    DuplicateUncertainty(UncertaintyId),
    #[error("uncertainty {0} is blank")]
    BlankUncertainty(UncertaintyId),
    #[error("decision has no reopen condition")]
    EmptyReopenConditions,
    #[error("reopen condition is blank")]
    BlankReopenCondition,
    #[error("material criterion {0} is not in this decision")]
    UnknownMaterialCriterion(EvaluationCriterionId),
    #[error("decision has no falsifier")]
    MissingFalsifier,
    #[error("falsifier {0} is listed more than once")]
    DuplicateFalsifier(FalsifierId),
    #[error("falsifier {0} is blank")]
    BlankFalsifier(FalsifierId),
    #[error("no falsifier targets the conclusion or a scope assumption")]
    DecisionNotFalsifiable,
    #[error("scope assumption {0:?} is not in this decision")]
    UnknownScopeAssumption(String),
    #[error("public rationale is blank")]
    BlankRationale,
    #[error("recommendation {0} is not an alternative")]
    UnknownRecommendation(AlternativeId),
    #[error("decision {0} supersedes itself")]
    SupersedesSelf(DecisionId),
}

/// A decision that passed validation. Scope and falsifiers are available here
/// only after those checks succeed.
#[derive(Debug, Clone, Copy)]
pub struct ValidatedDecision<'a> {
    intake: &'a DecisionIntake,
}

impl<'a> ValidatedDecision<'a> {
    pub fn intake(&self) -> &'a DecisionIntake {
        self.intake
    }

    pub fn root_task_id(&self) -> RootTaskId {
        self.intake.request.root_task_id
    }

    pub fn node_id(&self) -> Option<StrategyNodeId> {
        self.intake.request.node_id
    }

    pub fn question(&self) -> &'a str {
        &self.intake.request.question
    }

    pub fn scope(&self) -> &'a DecisionScope {
        &self.intake.request.scope
    }

    pub fn falsifiers(&self) -> &'a [Falsifier] {
        &self.intake.falsifiers
    }

    pub fn recommendation(&self) -> Option<AlternativeId> {
        self.intake.recommendation
    }

    pub fn dissent(&self) -> &'a [Dissent] {
        &self.intake.dissent
    }

    pub fn uncertainty(&self) -> &'a [Uncertainty] {
        &self.intake.uncertainty
    }

    pub fn materiality(&self) -> &'a Materiality {
        &self.intake.materiality
    }

    /// A dissent on a material criterion. The evidence floor was already applied.
    /// Disagreement with the recommendation does not remove it.
    pub fn is_material_objection(&self, dissent: &Dissent) -> bool {
        dissent
            .criterion_id
            .is_some_and(|id| self.materiality().material_criteria.contains(&id))
    }
}

struct RequestIndex {
    alternatives: BTreeSet<AlternativeId>,
    criteria: BTreeSet<EvaluationCriterionId>,
    scope: BTreeSet<String>,
}

impl DecisionRequest {
    fn validate(&self) -> Result<RequestIndex, DecisionIntakeError> {
        if blank(&self.question) {
            return Err(DecisionIntakeError::BlankQuestion);
        }
        let scope = validate_scope(&self.scope)?;
        validate_stakes(&self.stakes)?;
        let alternatives = validate_alternatives(&self.alternatives)?;
        let criteria = validate_criteria(&self.criteria)?;
        if self.admissible_evidence.is_empty() {
            return Err(DecisionIntakeError::NoAdmissibleEvidence);
        }
        Ok(RequestIndex {
            alternatives,
            criteria,
            scope,
        })
    }
}

impl DecisionIntake {
    pub fn validate(&self) -> Result<ValidatedDecision<'_>, DecisionIntakeError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(DecisionIntakeError::UnsupportedSchema(self.schema_version));
        }
        let index = self.request.validate()?;
        if blank(&self.rationale) {
            return Err(DecisionIntakeError::BlankRationale);
        }
        if let Some(id) = self.recommendation
            && !index.alternatives.contains(&id)
        {
            return Err(DecisionIntakeError::UnknownRecommendation(id));
        }
        let evidence = validate_evidence(&self.evidence, &self.request.admissible_evidence)?;
        validate_materiality(&self.materiality, &index.criteria)?;
        validate_dissent(
            &self.dissent,
            &index.alternatives,
            &index.criteria,
            &evidence,
            &self.materiality,
        )?;
        validate_conflicts(&self.conflicts, &index.alternatives)?;
        validate_uncertainty(&self.uncertainty)?;
        validate_falsifiers(&self.falsifiers, &index.scope, &index.alternatives)?;
        if self.supersedes == Some(self.request.id) {
            return Err(DecisionIntakeError::SupersedesSelf(self.request.id));
        }
        Ok(ValidatedDecision { intake: self })
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn validate_scope(scope: &DecisionScope) -> Result<BTreeSet<String>, DecisionIntakeError> {
    let mut seen = BTreeSet::new();
    extend_scope(
        &scope.included,
        DecisionIntakeError::EmptyScopeInclusion,
        &mut seen,
    )?;
    extend_scope(
        &scope.excluded,
        DecisionIntakeError::EmptyScopeExclusion,
        &mut seen,
    )?;
    Ok(seen)
}

fn extend_scope(
    items: &[String],
    empty: DecisionIntakeError,
    seen: &mut BTreeSet<String>,
) -> Result<(), DecisionIntakeError> {
    if items.is_empty() {
        return Err(empty);
    }
    for item in items {
        if blank(item) {
            return Err(DecisionIntakeError::BlankScopeStatement);
        }
        if !seen.insert(item.clone()) {
            return Err(DecisionIntakeError::DuplicateScopeStatement(item.clone()));
        }
    }
    Ok(())
}

fn validate_stakes(stakes: &[Stake]) -> Result<(), DecisionIntakeError> {
    if stakes.is_empty() {
        return Err(DecisionIntakeError::MissingStakes);
    }
    let mut ids = BTreeSet::new();
    for stake in stakes {
        if !ids.insert(stake.id) {
            return Err(DecisionIntakeError::DuplicateStake(stake.id));
        }
        if blank(&stake.summary) {
            return Err(DecisionIntakeError::BlankStake(stake.id));
        }
    }
    Ok(())
}

fn validate_alternatives(
    alternatives: &[Alternative],
) -> Result<BTreeSet<AlternativeId>, DecisionIntakeError> {
    if alternatives.len() < 2 {
        return Err(DecisionIntakeError::TooFewAlternatives);
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for alternative in alternatives {
        if !ids.insert(alternative.id) {
            return Err(DecisionIntakeError::DuplicateAlternative(alternative.id));
        }
        if blank(&alternative.name) || blank(&alternative.summary) {
            return Err(DecisionIntakeError::BlankAlternative(alternative.id));
        }
        if !names.insert(alternative.name.as_str()) {
            return Err(DecisionIntakeError::DuplicateAlternativeName(
                alternative.name.clone(),
            ));
        }
    }
    Ok(ids)
}

fn validate_criteria(
    criteria: &[EvaluationCriterion],
) -> Result<BTreeSet<EvaluationCriterionId>, DecisionIntakeError> {
    if criteria.is_empty() {
        return Err(DecisionIntakeError::MissingCriteria);
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for criterion in criteria {
        if !ids.insert(criterion.id) {
            return Err(DecisionIntakeError::DuplicateCriterion(criterion.id));
        }
        if blank(&criterion.name) || blank(&criterion.statement) {
            return Err(DecisionIntakeError::BlankCriterion(criterion.id));
        }
        if !names.insert(criterion.name.as_str()) {
            return Err(DecisionIntakeError::DuplicateCriterionName(
                criterion.name.clone(),
            ));
        }
    }
    Ok(ids)
}

fn validate_evidence(
    evidence: &[DecisionEvidence],
    admissible: &BTreeSet<AdmissibleEvidenceClass>,
) -> Result<BTreeSet<DecisionEvidenceId>, DecisionIntakeError> {
    let mut ids = BTreeSet::new();
    for item in evidence {
        if !ids.insert(item.id) {
            return Err(DecisionIntakeError::DuplicateEvidence(item.id));
        }
        item.source.check(item.id)?;
        let class = item.source.class();
        if !admissible.contains(&class) {
            return Err(DecisionIntakeError::InadmissibleEvidence { id: item.id, class });
        }
        if blank(&item.claim) {
            return Err(DecisionIntakeError::BlankEvidence(item.id));
        }
    }
    Ok(ids)
}

fn validate_materiality(
    materiality: &Materiality,
    criteria: &BTreeSet<EvaluationCriterionId>,
) -> Result<(), DecisionIntakeError> {
    if materiality.reopen_when.is_empty() {
        return Err(DecisionIntakeError::EmptyReopenConditions);
    }
    for condition in &materiality.reopen_when {
        if blank(condition) {
            return Err(DecisionIntakeError::BlankReopenCondition);
        }
    }
    for id in &materiality.material_criteria {
        if !criteria.contains(id) {
            return Err(DecisionIntakeError::UnknownMaterialCriterion(*id));
        }
    }
    Ok(())
}

fn validate_dissent(
    dissent: &[Dissent],
    alternatives: &BTreeSet<AlternativeId>,
    criteria: &BTreeSet<EvaluationCriterionId>,
    evidence: &BTreeSet<DecisionEvidenceId>,
    materiality: &Materiality,
) -> Result<(), DecisionIntakeError> {
    let mut ids = BTreeSet::new();
    for item in dissent {
        if !ids.insert(item.id) {
            return Err(DecisionIntakeError::DuplicateDissent(item.id));
        }
        if blank(&item.statement) {
            return Err(DecisionIntakeError::BlankDissent(item.id));
        }
        if let Some(id) = item.alternative_id.filter(|id| !alternatives.contains(id)) {
            return Err(DecisionIntakeError::UnknownAlternative(id));
        }
        if let Some(id) = item.criterion_id.filter(|id| !criteria.contains(id)) {
            return Err(DecisionIntakeError::UnknownCriterion(id));
        }
        let mut cited = BTreeSet::new();
        for evidence_id in &item.evidence_ids {
            if !cited.insert(*evidence_id) {
                return Err(DecisionIntakeError::DuplicateDissentEvidence {
                    dissent: item.id,
                    evidence: *evidence_id,
                });
            }
            if !evidence.contains(evidence_id) {
                return Err(DecisionIntakeError::UnknownEvidence(*evidence_id));
            }
        }
        let linked =
            item.alternative_id.is_some() || item.criterion_id.is_some() || !cited.is_empty();
        if !linked {
            return Err(DecisionIntakeError::UnscopedDissent(item.id));
        }
        let material = item
            .criterion_id
            .is_some_and(|id| materiality.material_criteria.contains(&id));
        let cited_count = u32::try_from(cited.len()).unwrap_or(u32::MAX);
        if material && cited_count < materiality.min_cited_evidence {
            return Err(DecisionIntakeError::MaterialObjectionFloor {
                dissent: item.id,
                cited: cited.len(),
                required: materiality.min_cited_evidence,
            });
        }
    }
    Ok(())
}

fn validate_conflicts(
    conflicts: &[ConflictOfInterest],
    alternatives: &BTreeSet<AlternativeId>,
) -> Result<(), DecisionIntakeError> {
    let mut ids = BTreeSet::new();
    let mut declarations = BTreeSet::new();
    for conflict in conflicts {
        if !ids.insert(conflict.id) {
            return Err(DecisionIntakeError::DuplicateConflict(conflict.id));
        }
        if blank(&conflict.interest) {
            return Err(DecisionIntakeError::BlankConflict(conflict.id));
        }
        if let Some(id) = conflict
            .alternative_id
            .filter(|id| !alternatives.contains(id))
        {
            return Err(DecisionIntakeError::UnknownAlternative(id));
        }
        if !declarations.insert((conflict.member, conflict.alternative_id)) {
            return Err(DecisionIntakeError::RepeatedConflict {
                member: conflict.member,
                alternative: conflict.alternative_id,
            });
        }
    }
    Ok(())
}

fn validate_uncertainty(uncertainty: &[Uncertainty]) -> Result<(), DecisionIntakeError> {
    if uncertainty.is_empty() {
        return Err(DecisionIntakeError::MissingUncertainty);
    }
    let mut ids = BTreeSet::new();
    for item in uncertainty {
        if !ids.insert(item.id) {
            return Err(DecisionIntakeError::DuplicateUncertainty(item.id));
        }
        if blank(&item.unknown) || blank(&item.bound) {
            return Err(DecisionIntakeError::BlankUncertainty(item.id));
        }
    }
    Ok(())
}

fn validate_falsifiers(
    falsifiers: &[Falsifier],
    scope: &BTreeSet<String>,
    alternatives: &BTreeSet<AlternativeId>,
) -> Result<(), DecisionIntakeError> {
    if falsifiers.is_empty() {
        return Err(DecisionIntakeError::MissingFalsifier);
    }
    let mut ids = BTreeSet::new();
    let mut targets_decision = false;
    for falsifier in falsifiers {
        if !ids.insert(falsifier.id) {
            return Err(DecisionIntakeError::DuplicateFalsifier(falsifier.id));
        }
        if blank(&falsifier.observation) {
            return Err(DecisionIntakeError::BlankFalsifier(falsifier.id));
        }
        match &falsifier.target {
            FalsifierTarget::Conclusion {} => targets_decision = true,
            FalsifierTarget::Scope { assumption } => {
                if !scope.contains(assumption) {
                    return Err(DecisionIntakeError::UnknownScopeAssumption(
                        assumption.clone(),
                    ));
                }
                targets_decision = true;
            }
            FalsifierTarget::Alternative { id } => {
                if !alternatives.contains(id) {
                    return Err(DecisionIntakeError::UnknownAlternative(*id));
                }
            }
        }
    }
    if !targets_decision {
        return Err(DecisionIntakeError::DecisionNotFalsifiable);
    }
    Ok(())
}
