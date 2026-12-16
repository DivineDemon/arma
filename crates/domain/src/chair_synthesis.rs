//! Chair synthesis for one council decision.
//!
//! [`assess_chair_synthesis`] checks the chair's public recommendation against
//! records already on the round. The recommendation names one of at least two
//! alternatives, states a non-blank justification, and records a trade-off for
//! every alternative. Each supporting citation must be a [`DecisionEvidenceId`],
//! an [`crate::ArtifactRef`] digest, a [`ResearchCitationId`], or a
//! [`CounterevidenceId`] present on the supplied records. A digest counts only
//! when it is on decision evidence, a supporting research artifact, or
//! counterevidence. An uncertain research citation cannot support the
//! recommendation.
//!
//! [`Confidence`] is recorded and is not proof. [`ChairSynthesisReport::admits_as_proof`]
//! is always false, including for [`Confidence::High`]. Empty citations fail
//! even when confidence is high.
//!
//! Review conditions may be empty only when `uncertainty` is empty and no
//! retained objection is material. Otherwise each uncertainty id and each
//! material retained dissent id must appear on at least one condition. Every
//! material retained objection must also be acknowledged. Acknowledged dissent
//! ids must exist in the supplied dissent list.
//!
//! This does not run a model. It does not write the journal
//! [`crate::DecisionRecord`]. Material ADR persistence is
//! [`crate::ArchitectureDecision`]. The record has
//! no field for private reasoning.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AgentId, Alternative, AlternativeId, Confidence, Counterevidence, CounterevidenceId,
    DecisionEvidence, DecisionEvidenceId, DecisionId, Dissent, DissentId, EvidenceKind,
    ResearchCitation, ResearchCitationId, RetainedObjection, SchemaVersion, Sha256Digest,
    Uncertainty, UncertaintyId,
};

/// One side of a public trade-off. Both alternatives are under consideration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TradeOff {
    pub accepts: AlternativeId,
    pub declines: AlternativeId,
    pub statement: String,
}

/// When the recommendation must be reviewed or reopened.
///
/// `uncertainty_id` and `dissent_id` are set when the condition answers that
/// record. A condition with neither id does not cover an open uncertainty or
/// a material dissent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewCondition {
    pub statement: String,
    pub uncertainty_id: Option<UncertaintyId>,
    pub dissent_id: Option<DissentId>,
}

/// A source id the chair cites. Each variant must resolve to a supplied record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChairCitation {
    DecisionEvidence { id: DecisionEvidenceId },
    ArtifactDigest { digest: Sha256Digest },
    ResearchCitation { id: ResearchCitationId },
    Counterevidence { id: CounterevidenceId },
}

/// Chair recommendation and the round records it may cite.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChairSynthesis {
    pub schema_version: SchemaVersion,
    pub chair: AgentId,
    pub decision_id: DecisionId,
    pub alternatives: Vec<Alternative>,
    pub recommendation: AlternativeId,
    /// Public rationale. Not a reasoning transcript.
    pub justification: String,
    pub trade_offs: Vec<TradeOff>,
    /// Bound on the recommendation. It cannot satisfy a missing citation.
    pub confidence: Confidence,
    /// Dissent ids the chair keeps. Each one must exist in [`Self::dissent`].
    pub acknowledged_dissent: Vec<DissentId>,
    pub review_conditions: Vec<ReviewCondition>,
    /// Supporting references. Every id must exist on the supplied records.
    pub citations: Vec<ChairCitation>,
    pub evidence: Vec<DecisionEvidence>,
    pub research: Vec<ResearchCitation>,
    pub counterevidence: Vec<Counterevidence>,
    pub dissent: Vec<Dissent>,
    pub retained_objections: Vec<RetainedObjection>,
    pub uncertainty: Vec<Uncertainty>,
}

/// Dissent the chair kept, with retention taken from the round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedDissent {
    pub dissent_id: DissentId,
    pub statement: String,
    pub retained: bool,
    pub material: bool,
}

/// Validated chair recommendation. Confidence does not prove it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChairSynthesisReport {
    pub schema_version: SchemaVersion,
    pub chair: AgentId,
    pub decision_id: DecisionId,
    pub alternatives: Vec<Alternative>,
    pub recommendation: AlternativeId,
    pub justification: String,
    pub trade_offs: Vec<TradeOff>,
    pub confidence: Confidence,
    /// Always false. [`Confidence`] does not prove the recommendation.
    pub admits_as_proof: bool,
    pub citations: Vec<ChairCitation>,
    pub dissent: Vec<RecordedDissent>,
    pub review_conditions: Vec<ReviewCondition>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ChairSynthesisError {
    #[error("unsupported chair synthesis schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("chair synthesis lists fewer than two alternatives")]
    TooFewAlternatives,
    #[error("alternative {0} is listed more than once")]
    DuplicateAlternative(AlternativeId),
    #[error("alternative {0} has a blank name or summary")]
    BlankAlternative(AlternativeId),
    #[error("alternative name {0:?} is repeated")]
    DuplicateAlternativeName(String),
    #[error("recommendation {0} is not an alternative under consideration")]
    RecommendationNotListed(AlternativeId),
    #[error("chair justification is blank")]
    BlankJustification,
    #[error("chair synthesis lists no trade-offs")]
    MissingTradeOffs,
    #[error("trade-off alternative {0} is the same on both sides")]
    TradeOffSameAlternative(AlternativeId),
    #[error("trade-off names unknown alternative {0}")]
    UnknownTradeOffAlternative(AlternativeId),
    #[error("trade-off between {accepts} and {declines} is blank")]
    BlankTradeOff {
        accepts: AlternativeId,
        declines: AlternativeId,
    },
    #[error("trade-off between {left} and {right} is listed more than once")]
    DuplicateTradeOff {
        left: AlternativeId,
        right: AlternativeId,
    },
    #[error("alternative {0} is missing from trade-offs")]
    AlternativeMissingTradeOff(AlternativeId),
    #[error("evidence {0} is listed more than once")]
    DuplicateEvidence(DecisionEvidenceId),
    #[error("evidence {0} has a blank claim")]
    BlankEvidenceClaim(DecisionEvidenceId),
    #[error("research citation {0} is listed more than once")]
    DuplicateResearchCitation(ResearchCitationId),
    #[error("research citation {0} has a blank locator or claim")]
    BlankResearchCitation(ResearchCitationId),
    #[error("counterevidence {0} is listed more than once")]
    DuplicateCounterevidence(CounterevidenceId),
    #[error("counterevidence {0} has a blank statement or locator")]
    BlankCounterevidence(CounterevidenceId),
    #[error("dissent {0} is listed more than once")]
    DuplicateDissent(DissentId),
    #[error("dissent {0} is blank")]
    BlankDissent(DissentId),
    #[error("dissent {dissent} cites unknown evidence {evidence}")]
    UnknownDissentEvidence {
        dissent: DissentId,
        evidence: DecisionEvidenceId,
    },
    #[error("dissent {dissent} repeats evidence {evidence}")]
    DuplicateDissentEvidence {
        dissent: DissentId,
        evidence: DecisionEvidenceId,
    },
    #[error("uncertainty {0} is listed more than once")]
    DuplicateUncertainty(UncertaintyId),
    #[error("uncertainty {0} is blank")]
    BlankUncertainty(UncertaintyId),
    #[error("retained objection {0} is listed more than once")]
    DuplicateRetainedObjection(DissentId),
    #[error("retained objection {0} names unknown dissent")]
    UnknownRetainedDissent(DissentId),
    #[error("retained objection {0} is blank")]
    BlankRetainedObjection(DissentId),
    #[error("recommendation cites no source")]
    MissingCitations,
    #[error("citation is listed more than once")]
    DuplicateCitation,
    #[error("citation names unknown evidence {0}")]
    UnknownEvidence(DecisionEvidenceId),
    #[error("citation names unknown research citation {0}")]
    UnknownResearchCitation(ResearchCitationId),
    #[error("research citation {0} is uncertain and cannot support the recommendation")]
    ResearchCitationNotSupporting(ResearchCitationId),
    #[error("citation names unknown counterevidence {0}")]
    UnknownCounterevidence(CounterevidenceId),
    #[error("citation names artifact digest {digest:?} that is not on a supplied source")]
    UnknownArtifact { digest: Sha256Digest },
    #[error("acknowledged dissent {0} is not in the supplied dissent")]
    UnknownDissent(DissentId),
    #[error("acknowledged dissent {0} is listed more than once")]
    DuplicateAcknowledgedDissent(DissentId),
    #[error("material dissent {0} is not acknowledged")]
    MaterialDissentOmitted(DissentId),
    #[error("review conditions are required while uncertainty or material dissent remains")]
    MissingReviewConditions,
    #[error("review condition is blank")]
    BlankReviewCondition,
    #[error("review condition names unknown uncertainty {0}")]
    UnknownReviewUncertainty(UncertaintyId),
    #[error("review condition names unknown dissent {0}")]
    UnknownReviewDissent(DissentId),
    #[error("uncertainty {0} has no review condition")]
    UncoveredUncertainty(UncertaintyId),
    #[error("material dissent {0} has no review condition")]
    UncoveredMaterialDissent(DissentId),
}

struct Catalog {
    evidence: BTreeSet<DecisionEvidenceId>,
    research: BTreeMap<ResearchCitationId, bool>,
    counterevidence: BTreeSet<CounterevidenceId>,
    digests: HashSet<[u8; 32]>,
    dissent: BTreeMap<DissentId, String>,
    retained: BTreeMap<DissentId, bool>,
    uncertainty: BTreeSet<UncertaintyId>,
}

/// Validate a chair recommendation against the round's actual source ids.
pub fn assess_chair_synthesis(
    input: &ChairSynthesis,
) -> Result<ChairSynthesisReport, ChairSynthesisError> {
    if input.schema_version != SchemaVersion::V1 {
        return Err(ChairSynthesisError::UnsupportedSchema(input.schema_version));
    }
    let alternatives = validate_alternatives(&input.alternatives)?;
    if !alternatives.contains(&input.recommendation) {
        return Err(ChairSynthesisError::RecommendationNotListed(
            input.recommendation,
        ));
    }
    if blank(&input.justification) {
        return Err(ChairSynthesisError::BlankJustification);
    }
    let trade_offs = validate_trade_offs(&input.trade_offs, &alternatives)?;
    let catalog = validate_catalog(input)?;
    validate_citations(&input.citations, &catalog)?;
    let dissent = validate_acknowledged(&input.acknowledged_dissent, &catalog)?;
    let review_conditions = validate_review(&input.review_conditions, &catalog)?;

    Ok(ChairSynthesisReport {
        schema_version: SchemaVersion::V1,
        chair: input.chair,
        decision_id: input.decision_id,
        alternatives: input.alternatives.clone(),
        recommendation: input.recommendation,
        justification: input.justification.trim().to_owned(),
        trade_offs,
        confidence: input.confidence,
        admits_as_proof: false,
        citations: input.citations.clone(),
        dissent,
        review_conditions,
    })
}

fn validate_alternatives(
    alternatives: &[Alternative],
) -> Result<BTreeSet<AlternativeId>, ChairSynthesisError> {
    if alternatives.len() < 2 {
        return Err(ChairSynthesisError::TooFewAlternatives);
    }
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for alternative in alternatives {
        if !ids.insert(alternative.id) {
            return Err(ChairSynthesisError::DuplicateAlternative(alternative.id));
        }
        if blank(&alternative.name) || blank(&alternative.summary) {
            return Err(ChairSynthesisError::BlankAlternative(alternative.id));
        }
        if !names.insert(alternative.name.as_str()) {
            return Err(ChairSynthesisError::DuplicateAlternativeName(
                alternative.name.clone(),
            ));
        }
    }
    Ok(ids)
}

fn validate_trade_offs(
    trade_offs: &[TradeOff],
    alternatives: &BTreeSet<AlternativeId>,
) -> Result<Vec<TradeOff>, ChairSynthesisError> {
    if trade_offs.is_empty() {
        return Err(ChairSynthesisError::MissingTradeOffs);
    }
    let mut pairs = BTreeSet::new();
    let mut covered = BTreeSet::new();
    let mut recorded = Vec::with_capacity(trade_offs.len());
    for trade in trade_offs {
        if trade.accepts == trade.declines {
            return Err(ChairSynthesisError::TradeOffSameAlternative(trade.accepts));
        }
        if !alternatives.contains(&trade.accepts) {
            return Err(ChairSynthesisError::UnknownTradeOffAlternative(
                trade.accepts,
            ));
        }
        if !alternatives.contains(&trade.declines) {
            return Err(ChairSynthesisError::UnknownTradeOffAlternative(
                trade.declines,
            ));
        }
        if blank(&trade.statement) {
            return Err(ChairSynthesisError::BlankTradeOff {
                accepts: trade.accepts,
                declines: trade.declines,
            });
        }
        let pair = ordered_pair(trade.accepts, trade.declines);
        if !pairs.insert(pair) {
            return Err(ChairSynthesisError::DuplicateTradeOff {
                left: pair.0,
                right: pair.1,
            });
        }
        covered.insert(trade.accepts);
        covered.insert(trade.declines);
        recorded.push(TradeOff {
            accepts: trade.accepts,
            declines: trade.declines,
            statement: trade.statement.trim().to_owned(),
        });
    }
    for id in alternatives {
        if !covered.contains(id) {
            return Err(ChairSynthesisError::AlternativeMissingTradeOff(*id));
        }
    }
    Ok(recorded)
}

fn validate_catalog(input: &ChairSynthesis) -> Result<Catalog, ChairSynthesisError> {
    let mut evidence = BTreeSet::new();
    let mut digests = HashSet::new();
    for item in &input.evidence {
        if !evidence.insert(item.id) {
            return Err(ChairSynthesisError::DuplicateEvidence(item.id));
        }
        if blank(&item.claim) {
            return Err(ChairSynthesisError::BlankEvidenceClaim(item.id));
        }
        if let Some(digest) = evidence_digest(&item.source) {
            digests.insert(digest.0);
        }
    }

    let mut research = BTreeMap::new();
    for citation in &input.research {
        let admits = citation.disposition.admits_as_proof();
        if research.insert(citation.id, admits).is_some() {
            return Err(ChairSynthesisError::DuplicateResearchCitation(citation.id));
        }
        if blank(&citation.locator) || blank(&citation.claim) {
            return Err(ChairSynthesisError::BlankResearchCitation(citation.id));
        }
        if admits && let Some(artifact) = &citation.artifact {
            digests.insert(artifact.digest.0);
        }
    }

    let mut counterevidence = BTreeSet::new();
    for item in &input.counterevidence {
        if !counterevidence.insert(item.id) {
            return Err(ChairSynthesisError::DuplicateCounterevidence(item.id));
        }
        if blank(&item.statement) || blank(&item.source.locator) {
            return Err(ChairSynthesisError::BlankCounterevidence(item.id));
        }
        if let Some(digest) = item.source.digest {
            digests.insert(digest.0);
        }
    }

    let mut dissent = BTreeMap::new();
    for item in &input.dissent {
        if dissent.contains_key(&item.id) {
            return Err(ChairSynthesisError::DuplicateDissent(item.id));
        }
        if blank(&item.statement) {
            return Err(ChairSynthesisError::BlankDissent(item.id));
        }
        let mut cited = BTreeSet::new();
        for evidence_id in &item.evidence_ids {
            if !cited.insert(*evidence_id) {
                return Err(ChairSynthesisError::DuplicateDissentEvidence {
                    dissent: item.id,
                    evidence: *evidence_id,
                });
            }
            if !evidence.contains(evidence_id) {
                return Err(ChairSynthesisError::UnknownDissentEvidence {
                    dissent: item.id,
                    evidence: *evidence_id,
                });
            }
        }
        dissent.insert(item.id, item.statement.clone());
    }

    let mut uncertainty = BTreeSet::new();
    for item in &input.uncertainty {
        if !uncertainty.insert(item.id) {
            return Err(ChairSynthesisError::DuplicateUncertainty(item.id));
        }
        if blank(&item.unknown) || blank(&item.bound) {
            return Err(ChairSynthesisError::BlankUncertainty(item.id));
        }
    }

    let mut retained = BTreeMap::new();
    for item in &input.retained_objections {
        if retained.contains_key(&item.dissent_id) {
            return Err(ChairSynthesisError::DuplicateRetainedObjection(
                item.dissent_id,
            ));
        }
        if !dissent.contains_key(&item.dissent_id) {
            return Err(ChairSynthesisError::UnknownRetainedDissent(item.dissent_id));
        }
        if blank(&item.statement) {
            return Err(ChairSynthesisError::BlankRetainedObjection(item.dissent_id));
        }
        retained.insert(item.dissent_id, item.material);
    }

    Ok(Catalog {
        evidence,
        research,
        counterevidence,
        digests,
        dissent,
        retained,
        uncertainty,
    })
}

fn validate_citations(
    citations: &[ChairCitation],
    catalog: &Catalog,
) -> Result<(), ChairSynthesisError> {
    if citations.is_empty() {
        return Err(ChairSynthesisError::MissingCitations);
    }
    let mut seen = HashSet::new();
    for citation in citations {
        if !seen.insert(*citation) {
            return Err(ChairSynthesisError::DuplicateCitation);
        }
        match *citation {
            ChairCitation::DecisionEvidence { id } => {
                if !catalog.evidence.contains(&id) {
                    return Err(ChairSynthesisError::UnknownEvidence(id));
                }
            }
            ChairCitation::ResearchCitation { id } => match catalog.research.get(&id).copied() {
                None => return Err(ChairSynthesisError::UnknownResearchCitation(id)),
                Some(false) => {
                    return Err(ChairSynthesisError::ResearchCitationNotSupporting(id));
                }
                Some(true) => {}
            },
            ChairCitation::Counterevidence { id } => {
                if !catalog.counterevidence.contains(&id) {
                    return Err(ChairSynthesisError::UnknownCounterevidence(id));
                }
            }
            ChairCitation::ArtifactDigest { digest } => {
                if !catalog.digests.contains(&digest.0) {
                    return Err(ChairSynthesisError::UnknownArtifact { digest });
                }
            }
        }
    }
    Ok(())
}

fn validate_acknowledged(
    acknowledged: &[DissentId],
    catalog: &Catalog,
) -> Result<Vec<RecordedDissent>, ChairSynthesisError> {
    let mut seen = BTreeSet::new();
    let mut recorded = Vec::with_capacity(acknowledged.len());
    for id in acknowledged {
        if !seen.insert(*id) {
            return Err(ChairSynthesisError::DuplicateAcknowledgedDissent(*id));
        }
        let Some(statement) = catalog.dissent.get(id) else {
            return Err(ChairSynthesisError::UnknownDissent(*id));
        };
        let material = catalog.retained.get(id).copied();
        recorded.push(RecordedDissent {
            dissent_id: *id,
            statement: statement.clone(),
            retained: material.is_some(),
            material: material.unwrap_or(false),
        });
    }
    for (id, material) in &catalog.retained {
        if *material && !seen.contains(id) {
            return Err(ChairSynthesisError::MaterialDissentOmitted(*id));
        }
    }
    Ok(recorded)
}

fn validate_review(
    conditions: &[ReviewCondition],
    catalog: &Catalog,
) -> Result<Vec<ReviewCondition>, ChairSynthesisError> {
    let material: BTreeSet<DissentId> = catalog
        .retained
        .iter()
        .filter_map(|(id, material)| material.then_some(*id))
        .collect();
    if conditions.is_empty() && (!catalog.uncertainty.is_empty() || !material.is_empty()) {
        return Err(ChairSynthesisError::MissingReviewConditions);
    }

    let mut covered_uncertainty = BTreeSet::new();
    let mut covered_dissent = BTreeSet::new();
    let mut recorded = Vec::with_capacity(conditions.len());
    for condition in conditions {
        if blank(&condition.statement) {
            return Err(ChairSynthesisError::BlankReviewCondition);
        }
        if let Some(id) = condition.uncertainty_id {
            if !catalog.uncertainty.contains(&id) {
                return Err(ChairSynthesisError::UnknownReviewUncertainty(id));
            }
            covered_uncertainty.insert(id);
        }
        if let Some(id) = condition.dissent_id {
            if !catalog.dissent.contains_key(&id) {
                return Err(ChairSynthesisError::UnknownReviewDissent(id));
            }
            covered_dissent.insert(id);
        }
        recorded.push(ReviewCondition {
            statement: condition.statement.trim().to_owned(),
            uncertainty_id: condition.uncertainty_id,
            dissent_id: condition.dissent_id,
        });
    }
    for id in &catalog.uncertainty {
        if !covered_uncertainty.contains(id) {
            return Err(ChairSynthesisError::UncoveredUncertainty(*id));
        }
    }
    for id in &material {
        if !covered_dissent.contains(id) {
            return Err(ChairSynthesisError::UncoveredMaterialDissent(*id));
        }
    }
    Ok(recorded)
}

fn evidence_digest(source: &EvidenceKind) -> Option<Sha256Digest> {
    match source {
        EvidenceKind::ArtifactDigest { artifact } => Some(artifact.digest),
        EvidenceKind::Benchmark {
            artifact: Some(artifact),
            ..
        } => Some(artifact.digest),
        _ => None,
    }
}

fn ordered_pair(left: AlternativeId, right: AlternativeId) -> (AlternativeId, AlternativeId) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
