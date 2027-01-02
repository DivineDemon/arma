//! Cross-examination round for one council decision.
//!
//! [`assess_cross_examination`] records challenges to assumptions, disconfirming
//! evidence, and unresolved risks. Changed claims and counterevidence are
//! routed by id to the members who authored or challenged them, inside one
//! shared budget. An assertion without cited evidence cannot support a claim.
//! Contradictions and dissent stay on the report. Deduplication collapses
//! paraphrase clusters by normalized statement text, but a material objection
//! is kept even when it is the minority statement.
//!
//! This does not run a model. Evidence grading is [`crate::assess_evidence_grades`].
//! Material ADR persistence is [`crate::ArchitectureDecision`]. The record has
//! no field for private reasoning.
//!
//! # Source retrieval
//!
//! Each counterevidence item binds a locator and optional revision, digest,
//! and excerpt. [`CrossExaminationReport::retrieve_source`] returns that exact
//! recorded citation by [`CounterevidenceId`].

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AgentId, ChallengeId, CounterevidenceId, DecisionEvidence, DecisionEvidenceId, DecisionId,
    Dissent, DissentId, EvaluationCriterionId, ExaminedClaimId, PicoUsd, RouteId, SchemaVersion,
    Sha256Digest, UnresolvedRiskId, UtcTimestamp, canon::normalize_statement_ascii,
};

/// Inclusive quote bounds in a counterevidence locator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossExamExcerpt {
    pub start: u64,
    pub end: u64,
    pub quote: String,
}

/// Exact source recorded for one counterevidence item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossExamSource {
    pub locator: String,
    pub observed_at: UtcTimestamp,
    pub revision: Option<String>,
    pub digest: Option<Sha256Digest>,
    pub excerpt: Option<CrossExamExcerpt>,
}

/// Shared token, cost, and challenge caps for the whole round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossExaminationBudget {
    /// Inclusive cap on challenge count across all members.
    pub max_challenges: u32,
    /// Inclusive cap on the sum of challenge and counterevidence tokens.
    pub max_tokens: u64,
    /// Inclusive cap on the sum of challenge and counterevidence cost in pico-USD.
    pub max_cost_pico_usd: PicoUsd,
}

/// What a challenge attacks.
///
/// Empty struct variants keep unknown keys closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChallengeKind {
    Assumption {},
    DisconfirmingEvidence {},
    UnresolvedRisk {},
}

/// A claim under examination. Empty `evidence_ids` is an evidence-free assertion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExaminedClaim {
    pub id: ExaminedClaimId,
    pub author: AgentId,
    pub statement: String,
    /// True when the claim is treated as an assumption open to challenge.
    pub assumption: bool,
    pub evidence_ids: Vec<DecisionEvidenceId>,
}

/// One member's challenge against a claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub id: ChallengeId,
    pub challenger: AgentId,
    pub target_claim_id: ExaminedClaimId,
    pub kind: ChallengeKind,
    pub statement: String,
    pub evidence_ids: Vec<DecisionEvidenceId>,
    pub tokens: u64,
    pub cost_pico_usd: PicoUsd,
}

/// Disconfirming evidence bound to a claim and optional challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counterevidence {
    pub id: CounterevidenceId,
    pub author: AgentId,
    pub claim_id: ExaminedClaimId,
    pub challenge_id: Option<ChallengeId>,
    pub source: CrossExamSource,
    pub statement: String,
    pub evidence_ids: Vec<DecisionEvidenceId>,
    pub tokens: u64,
    pub cost_pico_usd: PicoUsd,
}

/// A residual risk that remains after challenges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnresolvedRisk {
    pub id: UnresolvedRiskId,
    pub raised_by: AgentId,
    pub statement: String,
    pub related_claim_ids: Vec<ExaminedClaimId>,
    pub evidence_ids: Vec<DecisionEvidenceId>,
}

/// Subject routed to members who must respond.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RouteSubject {
    ChangedClaim { id: ExaminedClaimId },
    Counterevidence { id: CounterevidenceId },
}

/// Input to a cross-examination round.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossExaminationRound {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub members: Vec<AgentId>,
    pub budget: CrossExaminationBudget,
    pub claims: Vec<ExaminedClaim>,
    /// Evidence registry cited by claims, challenges, counterevidence, risks, and dissent.
    pub evidence: Vec<DecisionEvidence>,
    pub challenges: Vec<Challenge>,
    pub counterevidence: Vec<Counterevidence>,
    pub risks: Vec<UnresolvedRisk>,
    /// Criteria whose objections must meet [`Self::min_cited_evidence`].
    pub material_criteria: BTreeSet<EvaluationCriterionId>,
    /// Evidence ids a material objection must cite.
    pub min_cited_evidence: u32,
    pub dissent: Vec<Dissent>,
}

/// Why an assertion cannot support a claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupportRejection {
    EvidenceFreeClaim {
        claim_id: ExaminedClaimId,
    },
    EvidenceFreeChallenge {
        challenge_id: ChallengeId,
    },
    EvidenceFreeCounterevidence {
        counterevidence_id: CounterevidenceId,
    },
}

/// Whether a claim, challenge, or counterevidence may count as support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupportDisposition {
    Supporting { subject: SupportSubject },
    Rejected { reason: SupportRejection },
}

/// What a supporting disposition covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SupportSubject {
    Claim { id: ExaminedClaimId },
    Challenge { id: ChallengeId },
    Counterevidence { id: CounterevidenceId },
}

/// A challenge that contradicts a claim, with any attached counterevidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Contradiction {
    pub claim_id: ExaminedClaimId,
    pub challenge_id: ChallengeId,
    pub counterevidence_ids: Vec<CounterevidenceId>,
}

/// One packet that delivers a changed claim or counterevidence by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutedPacket {
    pub id: RouteId,
    pub subject: RouteSubject,
    /// Members who authored or challenged the subject, excluding the sender.
    pub recipients: Vec<AgentId>,
}

/// One objection kept after paraphrase clustering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedObjection {
    pub dissent_id: DissentId,
    pub statement: String,
    /// Distinct authors whose normalized statements matched this cluster.
    pub agreeing_authors: Vec<AgentId>,
    pub material: bool,
}

/// Counterevidence citation indexed for exact retrieval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievedSource {
    pub id: CounterevidenceId,
    pub source: CrossExamSource,
}

/// Contradictions, dissent, routes, support rulings, and recoverable sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossExaminationReport {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub contradictions: Vec<Contradiction>,
    pub dissent: Vec<Dissent>,
    pub unresolved_risks: Vec<UnresolvedRisk>,
    pub routes: Vec<RoutedPacket>,
    pub support: Vec<SupportDisposition>,
    pub retained_objections: Vec<RetainedObjection>,
    pub sources: Vec<RetrievedSource>,
}

impl CrossExaminationReport {
    /// Exact source recorded for `id`, when present.
    pub fn retrieve_source(&self, id: CounterevidenceId) -> Option<&CrossExamSource> {
        self.sources
            .iter()
            .find(|item| item.id == id)
            .map(|item| &item.source)
    }
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CrossExaminationError {
    #[error("unsupported cross-examination schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("cross-examination has no members")]
    NoMembers,
    #[error("member {0} is listed more than once")]
    DuplicateMember(AgentId),
    #[error("cross-examination has no claims")]
    NoClaims,
    #[error("claim {0} is listed more than once")]
    DuplicateClaim(ExaminedClaimId),
    #[error("claim {0} has a blank statement")]
    BlankClaim(ExaminedClaimId),
    #[error("claim {claim} author {author} is not a round member")]
    UnknownClaimAuthor {
        claim: ExaminedClaimId,
        author: AgentId,
    },
    #[error("claim {claim} cites unknown evidence {evidence}")]
    UnknownClaimEvidence {
        claim: ExaminedClaimId,
        evidence: DecisionEvidenceId,
    },
    #[error("claim {claim} repeats evidence {evidence}")]
    DuplicateClaimEvidence {
        claim: ExaminedClaimId,
        evidence: DecisionEvidenceId,
    },
    #[error("evidence {0} is listed more than once")]
    DuplicateEvidence(DecisionEvidenceId),
    #[error("evidence {0} has a blank claim")]
    BlankEvidenceClaim(DecisionEvidenceId),
    #[error("challenge {0} is listed more than once")]
    DuplicateChallenge(ChallengeId),
    #[error("challenge {0} has a blank statement")]
    BlankChallenge(ChallengeId),
    #[error("challenge {challenge} challenger {challenger} is not a round member")]
    UnknownChallenger {
        challenge: ChallengeId,
        challenger: AgentId,
    },
    #[error("challenge {challenge} targets unknown claim {claim}")]
    UnknownChallengeTarget {
        challenge: ChallengeId,
        claim: ExaminedClaimId,
    },
    #[error("challenge {challenge} cites unknown evidence {evidence}")]
    UnknownChallengeEvidence {
        challenge: ChallengeId,
        evidence: DecisionEvidenceId,
    },
    #[error("challenge {challenge} repeats evidence {evidence}")]
    DuplicateChallengeEvidence {
        challenge: ChallengeId,
        evidence: DecisionEvidenceId,
    },
    #[error("assumption challenge {challenge} targets non-assumption claim {claim}")]
    NonAssumptionTarget {
        challenge: ChallengeId,
        claim: ExaminedClaimId,
    },
    #[error("counterevidence {0} is listed more than once")]
    DuplicateCounterevidence(CounterevidenceId),
    #[error("counterevidence {0} has a blank statement")]
    BlankCounterevidence(CounterevidenceId),
    #[error("counterevidence {id} author {author} is not a round member")]
    UnknownCounterevidenceAuthor {
        id: CounterevidenceId,
        author: AgentId,
    },
    #[error("counterevidence {id} names unknown claim {claim}")]
    UnknownCounterevidenceClaim {
        id: CounterevidenceId,
        claim: ExaminedClaimId,
    },
    #[error("counterevidence {id} names unknown challenge {challenge}")]
    UnknownCounterevidenceChallenge {
        id: CounterevidenceId,
        challenge: ChallengeId,
    },
    #[error("counterevidence {0} has a blank locator")]
    BlankLocator(CounterevidenceId),
    #[error("counterevidence {0} has a blank revision")]
    BlankRevision(CounterevidenceId),
    #[error("counterevidence {0} has an excerpt end before its start")]
    ExcerptBounds(CounterevidenceId),
    #[error("counterevidence {0} has a blank excerpt quote")]
    BlankQuote(CounterevidenceId),
    #[error("counterevidence {id} cites unknown evidence {evidence}")]
    UnknownCounterevidenceEvidence {
        id: CounterevidenceId,
        evidence: DecisionEvidenceId,
    },
    #[error("counterevidence {id} repeats evidence {evidence}")]
    DuplicateCounterevidenceEvidence {
        id: CounterevidenceId,
        evidence: DecisionEvidenceId,
    },
    #[error("unresolved risk {0} is listed more than once")]
    DuplicateRisk(UnresolvedRiskId),
    #[error("unresolved risk {0} has a blank statement")]
    BlankRisk(UnresolvedRiskId),
    #[error("unresolved risk {risk} raised by {member} who is not a round member")]
    UnknownRiskAuthor {
        risk: UnresolvedRiskId,
        member: AgentId,
    },
    #[error("unresolved risk {risk} names unknown claim {claim}")]
    UnknownRiskClaim {
        risk: UnresolvedRiskId,
        claim: ExaminedClaimId,
    },
    #[error("unresolved risk {risk} cites unknown evidence {evidence}")]
    UnknownRiskEvidence {
        risk: UnresolvedRiskId,
        evidence: DecisionEvidenceId,
    },
    #[error("unresolved risk {risk} repeats evidence {evidence}")]
    DuplicateRiskEvidence {
        risk: UnresolvedRiskId,
        evidence: DecisionEvidenceId,
    },
    #[error("dissent {0} is listed more than once")]
    DuplicateDissent(DissentId),
    #[error("dissent {0} is blank")]
    BlankDissent(DissentId),
    #[error("dissent {dissent} author {author} is not a round member")]
    UnknownDissentAuthor { dissent: DissentId, author: AgentId },
    #[error("dissent {0} names no alternative, criterion, or evidence")]
    EmptyDissent(DissentId),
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
    #[error("dissent {dissent} cites {cited} evidence items but materiality requires {required}")]
    MaterialObjectionFloor {
        dissent: DissentId,
        cited: u32,
        required: u32,
    },
    #[error("round used {challenges} challenges but the limit is {max_challenges}")]
    ChallengesExceeded {
        challenges: u32,
        max_challenges: u32,
    },
    #[error("round used {tokens} tokens but the limit is {max_tokens}")]
    TokensExceeded { tokens: u64, max_tokens: u64 },
    #[error("round spent {cost_pico_usd} pico-USD but the limit is {max_cost_pico_usd} pico-USD")]
    CostExceeded {
        cost_pico_usd: PicoUsd,
        max_cost_pico_usd: PicoUsd,
    },
}

/// Validate the round, reject evidence-free support, route subjects, and keep
/// contradictions, dissent, and material objections.
pub fn assess_cross_examination(
    round: &CrossExaminationRound,
) -> Result<CrossExaminationReport, CrossExaminationError> {
    if round.schema_version != SchemaVersion::V1 {
        return Err(CrossExaminationError::UnsupportedSchema(
            round.schema_version,
        ));
    }
    let prepared = prepare(round)?;
    let support = support_dispositions(&prepared);
    let contradictions = contradictions_for(&prepared);
    let routes = routes_for(&prepared);
    let retained_objections = retain_objections(&prepared);
    let sources = prepared
        .counterevidence
        .iter()
        .map(|item| RetrievedSource {
            id: item.id,
            source: item.source.clone(),
        })
        .collect();

    Ok(CrossExaminationReport {
        schema_version: SchemaVersion::V1,
        decision_id: prepared.decision_id,
        contradictions,
        dissent: prepared.dissent.clone(),
        unresolved_risks: prepared.risks.clone(),
        routes,
        support,
        retained_objections,
        sources,
    })
}

struct PreparedRound {
    decision_id: DecisionId,
    claims: Vec<ExaminedClaim>,
    challenges: Vec<Challenge>,
    counterevidence: Vec<Counterevidence>,
    risks: Vec<UnresolvedRisk>,
    material_criteria: BTreeSet<EvaluationCriterionId>,
    min_cited_evidence: u32,
    dissent: Vec<Dissent>,
}

fn prepare(round: &CrossExaminationRound) -> Result<PreparedRound, CrossExaminationError> {
    if round.members.is_empty() {
        return Err(CrossExaminationError::NoMembers);
    }
    let mut members = BTreeSet::new();
    for member in &round.members {
        if !members.insert(*member) {
            return Err(CrossExaminationError::DuplicateMember(*member));
        }
    }

    let mut evidence_ids = BTreeSet::new();
    for item in &round.evidence {
        if !evidence_ids.insert(item.id) {
            return Err(CrossExaminationError::DuplicateEvidence(item.id));
        }
        if blank(&item.claim) {
            return Err(CrossExaminationError::BlankEvidenceClaim(item.id));
        }
    }

    if round.claims.is_empty() {
        return Err(CrossExaminationError::NoClaims);
    }
    let mut claims = Vec::with_capacity(round.claims.len());
    let mut claim_ids = BTreeSet::new();
    for claim in &round.claims {
        if !claim_ids.insert(claim.id) {
            return Err(CrossExaminationError::DuplicateClaim(claim.id));
        }
        if blank(&claim.statement) {
            return Err(CrossExaminationError::BlankClaim(claim.id));
        }
        if !members.contains(&claim.author) {
            return Err(CrossExaminationError::UnknownClaimAuthor {
                claim: claim.id,
                author: claim.author,
            });
        }
        check_evidence_refs(
            &claim.evidence_ids,
            &evidence_ids,
            |evidence| CrossExaminationError::UnknownClaimEvidence {
                claim: claim.id,
                evidence,
            },
            |evidence| CrossExaminationError::DuplicateClaimEvidence {
                claim: claim.id,
                evidence,
            },
        )?;
        claims.push(ExaminedClaim {
            id: claim.id,
            author: claim.author,
            statement: claim.statement.trim().to_owned(),
            assumption: claim.assumption,
            evidence_ids: claim.evidence_ids.clone(),
        });
    }
    let claim_index: BTreeMap<ExaminedClaimId, &ExaminedClaim> =
        claims.iter().map(|claim| (claim.id, claim)).collect();

    let mut challenges = Vec::with_capacity(round.challenges.len());
    let mut challenge_ids = BTreeSet::new();
    let mut tokens = 0u64;
    let mut cost = 0u64;
    for challenge in &round.challenges {
        if !challenge_ids.insert(challenge.id) {
            return Err(CrossExaminationError::DuplicateChallenge(challenge.id));
        }
        if blank(&challenge.statement) {
            return Err(CrossExaminationError::BlankChallenge(challenge.id));
        }
        if !members.contains(&challenge.challenger) {
            return Err(CrossExaminationError::UnknownChallenger {
                challenge: challenge.id,
                challenger: challenge.challenger,
            });
        }
        let Some(target) = claim_index.get(&challenge.target_claim_id) else {
            return Err(CrossExaminationError::UnknownChallengeTarget {
                challenge: challenge.id,
                claim: challenge.target_claim_id,
            });
        };
        if matches!(challenge.kind, ChallengeKind::Assumption {}) && !target.assumption {
            return Err(CrossExaminationError::NonAssumptionTarget {
                challenge: challenge.id,
                claim: challenge.target_claim_id,
            });
        }
        check_evidence_refs(
            &challenge.evidence_ids,
            &evidence_ids,
            |evidence| CrossExaminationError::UnknownChallengeEvidence {
                challenge: challenge.id,
                evidence,
            },
            |evidence| CrossExaminationError::DuplicateChallengeEvidence {
                challenge: challenge.id,
                evidence,
            },
        )?;
        tokens = tokens.saturating_add(challenge.tokens);
        cost = cost.saturating_add(challenge.cost_pico_usd.get());
        challenges.push(Challenge {
            id: challenge.id,
            challenger: challenge.challenger,
            target_claim_id: challenge.target_claim_id,
            kind: challenge.kind.clone(),
            statement: challenge.statement.trim().to_owned(),
            evidence_ids: challenge.evidence_ids.clone(),
            tokens: challenge.tokens,
            cost_pico_usd: challenge.cost_pico_usd,
        });
    }

    let challenge_count = u32::try_from(challenges.len()).unwrap_or(u32::MAX);
    if challenge_count > round.budget.max_challenges {
        return Err(CrossExaminationError::ChallengesExceeded {
            challenges: challenge_count,
            max_challenges: round.budget.max_challenges,
        });
    }

    let mut counterevidence = Vec::with_capacity(round.counterevidence.len());
    let mut counter_ids = BTreeSet::new();
    for item in &round.counterevidence {
        if !counter_ids.insert(item.id) {
            return Err(CrossExaminationError::DuplicateCounterevidence(item.id));
        }
        if blank(&item.statement) {
            return Err(CrossExaminationError::BlankCounterevidence(item.id));
        }
        if !members.contains(&item.author) {
            return Err(CrossExaminationError::UnknownCounterevidenceAuthor {
                id: item.id,
                author: item.author,
            });
        }
        if !claim_ids.contains(&item.claim_id) {
            return Err(CrossExaminationError::UnknownCounterevidenceClaim {
                id: item.id,
                claim: item.claim_id,
            });
        }
        if let Some(challenge_id) = item.challenge_id
            && !challenge_ids.contains(&challenge_id)
        {
            return Err(CrossExaminationError::UnknownCounterevidenceChallenge {
                id: item.id,
                challenge: challenge_id,
            });
        }
        let source = prepare_source(item.id, &item.source)?;
        check_evidence_refs(
            &item.evidence_ids,
            &evidence_ids,
            |evidence| CrossExaminationError::UnknownCounterevidenceEvidence {
                id: item.id,
                evidence,
            },
            |evidence| CrossExaminationError::DuplicateCounterevidenceEvidence {
                id: item.id,
                evidence,
            },
        )?;
        tokens = tokens.saturating_add(item.tokens);
        cost = cost.saturating_add(item.cost_pico_usd.get());
        counterevidence.push(Counterevidence {
            id: item.id,
            author: item.author,
            claim_id: item.claim_id,
            challenge_id: item.challenge_id,
            source,
            statement: item.statement.trim().to_owned(),
            evidence_ids: item.evidence_ids.clone(),
            tokens: item.tokens,
            cost_pico_usd: item.cost_pico_usd,
        });
    }

    if tokens > round.budget.max_tokens {
        return Err(CrossExaminationError::TokensExceeded {
            tokens,
            max_tokens: round.budget.max_tokens,
        });
    }
    if cost > round.budget.max_cost_pico_usd.get() {
        return Err(CrossExaminationError::CostExceeded {
            cost_pico_usd: PicoUsd::new(cost),
            max_cost_pico_usd: round.budget.max_cost_pico_usd,
        });
    }

    let mut risks = Vec::with_capacity(round.risks.len());
    let mut risk_ids = BTreeSet::new();
    for risk in &round.risks {
        if !risk_ids.insert(risk.id) {
            return Err(CrossExaminationError::DuplicateRisk(risk.id));
        }
        if blank(&risk.statement) {
            return Err(CrossExaminationError::BlankRisk(risk.id));
        }
        if !members.contains(&risk.raised_by) {
            return Err(CrossExaminationError::UnknownRiskAuthor {
                risk: risk.id,
                member: risk.raised_by,
            });
        }
        for claim_id in &risk.related_claim_ids {
            if !claim_ids.contains(claim_id) {
                return Err(CrossExaminationError::UnknownRiskClaim {
                    risk: risk.id,
                    claim: *claim_id,
                });
            }
        }
        check_evidence_refs(
            &risk.evidence_ids,
            &evidence_ids,
            |evidence| CrossExaminationError::UnknownRiskEvidence {
                risk: risk.id,
                evidence,
            },
            |evidence| CrossExaminationError::DuplicateRiskEvidence {
                risk: risk.id,
                evidence,
            },
        )?;
        risks.push(UnresolvedRisk {
            id: risk.id,
            raised_by: risk.raised_by,
            statement: risk.statement.trim().to_owned(),
            related_claim_ids: risk.related_claim_ids.clone(),
            evidence_ids: risk.evidence_ids.clone(),
        });
    }

    let mut dissent = Vec::with_capacity(round.dissent.len());
    let mut dissent_ids = BTreeSet::new();
    for item in &round.dissent {
        if !dissent_ids.insert(item.id) {
            return Err(CrossExaminationError::DuplicateDissent(item.id));
        }
        if blank(&item.statement) {
            return Err(CrossExaminationError::BlankDissent(item.id));
        }
        if !members.contains(&item.author) {
            return Err(CrossExaminationError::UnknownDissentAuthor {
                dissent: item.id,
                author: item.author,
            });
        }
        if item.alternative_id.is_none()
            && item.criterion_id.is_none()
            && item.evidence_ids.is_empty()
        {
            return Err(CrossExaminationError::EmptyDissent(item.id));
        }
        check_evidence_refs(
            &item.evidence_ids,
            &evidence_ids,
            |evidence| CrossExaminationError::UnknownDissentEvidence {
                dissent: item.id,
                evidence,
            },
            |evidence| CrossExaminationError::DuplicateDissentEvidence {
                dissent: item.id,
                evidence,
            },
        )?;
        let cited = u32::try_from(item.evidence_ids.len()).unwrap_or(u32::MAX);
        let material = item
            .criterion_id
            .is_some_and(|criterion| round.material_criteria.contains(&criterion));
        if material && cited < round.min_cited_evidence {
            return Err(CrossExaminationError::MaterialObjectionFloor {
                dissent: item.id,
                cited,
                required: round.min_cited_evidence,
            });
        }
        dissent.push(Dissent {
            id: item.id,
            author: item.author,
            statement: item.statement.trim().to_owned(),
            alternative_id: item.alternative_id,
            criterion_id: item.criterion_id,
            evidence_ids: item.evidence_ids.clone(),
        });
    }

    Ok(PreparedRound {
        decision_id: round.decision_id,
        claims,
        challenges,
        counterevidence,
        risks,
        material_criteria: round.material_criteria.clone(),
        min_cited_evidence: round.min_cited_evidence,
        dissent,
    })
}

fn prepare_source(
    id: CounterevidenceId,
    source: &CrossExamSource,
) -> Result<CrossExamSource, CrossExaminationError> {
    let locator = source.locator.trim();
    if locator.is_empty() {
        return Err(CrossExaminationError::BlankLocator(id));
    }
    let revision = match source.revision.as_deref() {
        None => None,
        Some(value) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Err(CrossExaminationError::BlankRevision(id));
            }
            Some(trimmed.to_owned())
        }
    };
    let excerpt = match &source.excerpt {
        None => None,
        Some(excerpt) => {
            if excerpt.end < excerpt.start {
                return Err(CrossExaminationError::ExcerptBounds(id));
            }
            let quote = excerpt.quote.trim();
            if quote.is_empty() {
                return Err(CrossExaminationError::BlankQuote(id));
            }
            Some(CrossExamExcerpt {
                start: excerpt.start,
                end: excerpt.end,
                quote: quote.to_owned(),
            })
        }
    };
    Ok(CrossExamSource {
        locator: locator.to_owned(),
        observed_at: source.observed_at,
        revision,
        digest: source.digest,
        excerpt,
    })
}

fn check_evidence_refs(
    ids: &[DecisionEvidenceId],
    known: &BTreeSet<DecisionEvidenceId>,
    unknown: impl Fn(DecisionEvidenceId) -> CrossExaminationError,
    duplicate: impl Fn(DecisionEvidenceId) -> CrossExaminationError,
) -> Result<(), CrossExaminationError> {
    let mut seen = BTreeSet::new();
    for id in ids {
        if !known.contains(id) {
            return Err(unknown(*id));
        }
        if !seen.insert(*id) {
            return Err(duplicate(*id));
        }
    }
    Ok(())
}

fn support_dispositions(prepared: &PreparedRound) -> Vec<SupportDisposition> {
    let mut support = Vec::new();
    for claim in &prepared.claims {
        if claim.evidence_ids.is_empty() {
            support.push(SupportDisposition::Rejected {
                reason: SupportRejection::EvidenceFreeClaim { claim_id: claim.id },
            });
        } else {
            support.push(SupportDisposition::Supporting {
                subject: SupportSubject::Claim { id: claim.id },
            });
        }
    }
    for challenge in &prepared.challenges {
        if challenge.evidence_ids.is_empty() {
            support.push(SupportDisposition::Rejected {
                reason: SupportRejection::EvidenceFreeChallenge {
                    challenge_id: challenge.id,
                },
            });
        } else {
            support.push(SupportDisposition::Supporting {
                subject: SupportSubject::Challenge { id: challenge.id },
            });
        }
    }
    for item in &prepared.counterevidence {
        if item.evidence_ids.is_empty() {
            support.push(SupportDisposition::Rejected {
                reason: SupportRejection::EvidenceFreeCounterevidence {
                    counterevidence_id: item.id,
                },
            });
        } else {
            support.push(SupportDisposition::Supporting {
                subject: SupportSubject::Counterevidence { id: item.id },
            });
        }
    }
    support
}

fn contradictions_for(prepared: &PreparedRound) -> Vec<Contradiction> {
    let mut contradictions = Vec::new();
    for challenge in &prepared.challenges {
        let counterevidence_ids: Vec<CounterevidenceId> = prepared
            .counterevidence
            .iter()
            .filter(|item| {
                item.claim_id == challenge.target_claim_id
                    && item.challenge_id == Some(challenge.id)
            })
            .map(|item| item.id)
            .collect();
        let challenge_supported = !challenge.evidence_ids.is_empty();
        let has_counter = !counterevidence_ids.is_empty()
            && prepared.counterevidence.iter().any(|item| {
                counterevidence_ids.contains(&item.id) && !item.evidence_ids.is_empty()
            });
        if challenge_supported || has_counter {
            contradictions.push(Contradiction {
                claim_id: challenge.target_claim_id,
                challenge_id: challenge.id,
                counterevidence_ids,
            });
        }
    }
    contradictions
}

fn routes_for(prepared: &PreparedRound) -> Vec<RoutedPacket> {
    let mut routes = Vec::new();
    let challenged: BTreeSet<ExaminedClaimId> = prepared
        .challenges
        .iter()
        .map(|challenge| challenge.target_claim_id)
        .collect();

    for claim in &prepared.claims {
        if !challenged.contains(&claim.id) {
            continue;
        }
        let mut recipients = BTreeSet::new();
        for challenge in &prepared.challenges {
            if challenge.target_claim_id == claim.id {
                recipients.insert(challenge.challenger);
            }
        }
        recipients.remove(&claim.author);
        if recipients.is_empty() {
            continue;
        }
        let mut id_input = Vec::with_capacity(64);
        id_input.extend_from_slice(b"cross_exam:route:claim:");
        id_input.extend_from_slice(prepared.decision_id.to_string().as_bytes());
        id_input.extend_from_slice(claim.id.to_string().as_bytes());
        let id_digest = crate::canon::sha256_bytes(&id_input);
        let mut id_prefix = [0u8; 16];
        id_prefix.copy_from_slice(&id_digest.0[..16]);
        routes.push(RoutedPacket {
            id: RouteId::from_digest_prefix(id_prefix),
            subject: RouteSubject::ChangedClaim { id: claim.id },
            recipients: recipients.into_iter().collect(),
        });
    }

    for item in &prepared.counterevidence {
        let mut recipients = BTreeSet::new();
        if let Some(claim) = prepared
            .claims
            .iter()
            .find(|claim| claim.id == item.claim_id)
        {
            recipients.insert(claim.author);
        }
        if let Some(challenge_id) = item.challenge_id
            && let Some(challenge) = prepared
                .challenges
                .iter()
                .find(|challenge| challenge.id == challenge_id)
        {
            recipients.insert(challenge.challenger);
        }
        recipients.remove(&item.author);
        if recipients.is_empty() {
            continue;
        }
        let mut id_input = Vec::with_capacity(64);
        id_input.extend_from_slice(b"cross_exam:route:counterevidence:");
        id_input.extend_from_slice(prepared.decision_id.to_string().as_bytes());
        id_input.extend_from_slice(item.id.to_string().as_bytes());
        let id_digest = crate::canon::sha256_bytes(&id_input);
        let mut id_prefix = [0u8; 16];
        id_prefix.copy_from_slice(&id_digest.0[..16]);
        routes.push(RoutedPacket {
            id: RouteId::from_digest_prefix(id_prefix),
            subject: RouteSubject::Counterevidence { id: item.id },
            recipients: recipients.into_iter().collect(),
        });
    }

    routes
}

fn retain_objections(prepared: &PreparedRound) -> Vec<RetainedObjection> {
    let mut clusters: BTreeMap<String, Vec<&Dissent>> = BTreeMap::new();
    let mut order = Vec::new();
    for item in &prepared.dissent {
        let key = normalize_statement(&item.statement);
        if !clusters.contains_key(&key) {
            order.push(key.clone());
        }
        clusters.entry(key).or_default().push(item);
    }

    let mut retained = Vec::new();
    for key in order {
        let cluster = &clusters[&key];
        let material_members: Vec<&Dissent> = cluster
            .iter()
            .copied()
            .filter(|item| is_material(item, prepared))
            .collect();

        if material_members.is_empty() {
            let representative = cluster[0];
            retained.push(RetainedObjection {
                dissent_id: representative.id,
                statement: representative.statement.clone(),
                agreeing_authors: unique_authors(cluster),
                material: false,
            });
            continue;
        }

        // Material objections are never collapsed away, including a singleton
        // minority objection amid a larger paraphrase cluster.
        for item in material_members {
            retained.push(RetainedObjection {
                dissent_id: item.id,
                statement: item.statement.clone(),
                agreeing_authors: vec![item.author],
                material: true,
            });
        }
    }
    retained
}

fn is_material(item: &Dissent, prepared: &PreparedRound) -> bool {
    let Some(criterion) = item.criterion_id else {
        return false;
    };
    if !prepared.material_criteria.contains(&criterion) {
        return false;
    }
    let cited = u32::try_from(item.evidence_ids.len()).unwrap_or(u32::MAX);
    cited >= prepared.min_cited_evidence
}

fn unique_authors(cluster: &[&Dissent]) -> Vec<AgentId> {
    let mut authors = BTreeSet::new();
    let mut ordered = Vec::new();
    for item in cluster {
        if authors.insert(item.author) {
            ordered.push(item.author);
        }
    }
    ordered
}

fn normalize_statement(statement: &str) -> String {
    normalize_statement_ascii(statement)
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::normalize_statement;

    #[test]
    fn normalize_collapses_case_and_whitespace() {
        assert_eq!(normalize_statement("  Rollback  Risk  "), "rollback risk");
    }
}
