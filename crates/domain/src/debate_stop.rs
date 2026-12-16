//! Bounded stopping rules for one council debate.
//!
//! [`assess_debate_stop`] decides whether another round is admitted. The first
//! round is the baseline and does not grant a further round. A later round
//! grants one only when it changes a material claim or the evidence and every
//! cap still has room. Optional rounds stop when they add no material claim or
//! evidence. A repeated paraphrase, including a case or whitespace variant, is
//! not a material change and does not buy another round. Token, cost, round,
//! and agent caps bound the debate. Reaching a cap stops it. Crossing a cap
//! rejects the round, except that new disconfirming evidence may reopen a
//! stopped decision past the round cap. Spend and agent caps still reject that
//! reopen.
//!
//! Incomplete evidence does not become agreement. When the debate stops with
//! evidence still missing, the disposition is termination and the dissent stays
//! on the disagreement report. A vote tally is recorded and [`DebateStopReport::admits_as_proof`]
//! is always false. [`SettlementClaim::ForcedConsensus`] and
//! [`SettlementClaim::VotingAsProof`] are rejected. Escalation is admitted only
//! when the caller asks and at least one unresolved stake is costly or
//! irreversible. A reversible stake does not justify it.
//!
//! A previously stopped decision stays stopped until disconfirming evidence
//! arrives whose statement is not a paraphrase of the closed record or of an
//! earlier round. That reopen names the same decision. It does not grant
//! another debate round.
//!
//! This does not run a model. It does not write the journal
//! [`crate::DecisionRecord`]. The record has no field for private reasoning.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    AgentId, Alternative, AlternativeId, CounterevidenceId, DecisionEvidenceId, DecisionId,
    Dissent, DissentId, SchemaVersion, Stake, StakeId, StakeReversibility,
};

macro_rules! debate_id {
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

debate_id!(DebateClaimId);

/// Inclusive caps for the whole debate, including earlier rounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateBudget {
    pub max_rounds: u32,
    pub max_agents: u32,
    pub max_tokens: u64,
    pub max_cost: u64,
}

/// One claim in a round. Only a new material statement can extend the debate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateClaim {
    pub id: DebateClaimId,
    pub author: AgentId,
    pub statement: String,
    /// When false, a new statement is recorded and does not buy another round.
    pub material: bool,
}

/// Evidence cited in a round. The statement is the paraphrase key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateEvidence {
    pub id: DecisionEvidenceId,
    pub statement: String,
    pub locator: String,
}

/// Disconfirming evidence. A new statement can reopen a stopped decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisconfirmingEvidence {
    pub id: CounterevidenceId,
    pub author: AgentId,
    pub statement: String,
    pub locator: String,
}

/// A tally. It is never proof, including when one side has every vote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateVote {
    pub alternative_id: AlternativeId,
    pub count: u32,
    /// The caller is offering this tally as proof. That is always rejected.
    pub offered_as_proof: bool,
}

/// One debate round. Indexes start at 1 and increase by one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateRound {
    pub index: u32,
    /// Optional rounds stop when no material claim or evidence changes.
    pub optional: bool,
    pub agents: Vec<AgentId>,
    pub claims: Vec<DebateClaim>,
    pub evidence: Vec<DebateEvidence>,
    pub disconfirming: Vec<DisconfirmingEvidence>,
    pub dissent: Vec<Dissent>,
    pub votes: Vec<DebateVote>,
    pub tokens: u64,
    pub cost: u64,
}

/// A decision that already stopped. Paraphrases of `statements` do not reopen it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorStop {
    pub decision_id: DecisionId,
    pub statements: Vec<String>,
}

/// How the caller wants the round settled. Consensus and votes are not outcomes.
///
/// Empty struct variants keep unknown keys closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SettlementClaim {
    Open {},
    ForcedConsensus {},
    VotingAsProof {},
    Escalate {},
}

/// The debate under assessment, including earlier rounds and any prior stop.
///
/// There is no field for private reasoning, consensus, or a proof-bearing vote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateStop {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub budget: DebateBudget,
    pub stakes: Vec<Stake>,
    /// Stakes the caller still treats as unresolved. Escalation reads this list.
    pub unresolved_stake_ids: Vec<StakeId>,
    pub evidence_incomplete: bool,
    pub prior_rounds: Vec<DebateRound>,
    pub round: DebateRound,
    pub prior_stop: Option<PriorStop>,
    pub settlement: SettlementClaim,
    pub alternatives: Vec<Alternative>,
}

/// Which inclusive caps the admitted spend has reached.
///
/// A true field means the spend is at the cap, so another round is not granted.
/// Spend past a cap is an error, except a round past [`DebateBudget::max_rounds`]
/// that reopens on new disconfirming evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapStatus {
    pub rounds: bool,
    pub tokens: bool,
    pub cost: bool,
    pub agents: bool,
}

impl CapStatus {
    fn blocks_continue(self) -> bool {
        self.rounds || self.tokens || self.cost || self.agents
    }
}

/// Spend counted across every round, including the one under assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateSpend {
    pub rounds: u32,
    pub agents: u32,
    pub tokens: u64,
    pub cost: u64,
}

/// A statement or source that was not already in the debate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MaterialChange {
    Claim { id: DebateClaimId },
    Evidence { id: DecisionEvidenceId },
    Disconfirming { id: CounterevidenceId },
}

/// Why a debate that is not continuing, reopening, or escalating has stopped.
///
/// Empty struct variants keep unknown keys closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StopReason {
    /// An optional round, or any round after the first, added nothing material.
    NoMaterialChange {},
    /// A cap was reached, so no further round is admitted.
    BudgetExhausted {},
    /// Evidence is still missing. Dissent stays on the report.
    EvidenceIncomplete {},
    /// Evidence is complete and dissent remains. The dissent is not dropped.
    DissentRemains {},
    /// The decision was already stopped, and nothing new disconfirms it.
    DecisionRemainsStopped {},
    /// No dissent was submitted and the evidence is complete.
    NoDisagreement {},
}

/// What the council does with this round.
///
/// There is no consensus variant. Votes cannot select one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DebateDisposition {
    Continue {},
    Terminate { reason: StopReason },
    Reopen { decision_id: DecisionId },
    Escalate { stakes: Vec<StakeId> },
}

/// A vote copied onto the disagreement report. `admits_as_proof` is always false.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedVote {
    pub alternative_id: AlternativeId,
    pub count: u32,
    /// Always false. A tally does not prove the alternative.
    pub admits_as_proof: bool,
}

/// Dissent, votes, and unresolved stakes kept when the debate stops.
///
/// `vote_admits_as_proof` is always false.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisagreementReport {
    pub dissent: Vec<Dissent>,
    pub votes: Vec<RecordedVote>,
    pub vote_admits_as_proof: bool,
    pub evidence_incomplete: bool,
    pub unresolved_stakes: Vec<StakeId>,
    pub material_changes: Vec<MaterialChange>,
}

/// Stopping decision for one debate. Confidence and votes do not prove it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DebateStopReport {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub disposition: DebateDisposition,
    /// True only when this round authorizes another one.
    ///
    /// Paraphrases, the opening round, a reached cap, escalation, a reopen, and
    /// a prior stop leave this false.
    pub extra_round_granted: bool,
    /// Always false. Neither agreement nor a vote tally is proof.
    pub admits_as_proof: bool,
    pub disagreement: DisagreementReport,
    pub spent: DebateSpend,
    pub caps: CapStatus,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum DebateStopError {
    #[error("unsupported debate stop schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("debate round cap must be at least 1")]
    RoundsCapZero,
    #[error("debate agent cap must be at least 1")]
    AgentCapZero,
    #[error("debate has too many rounds to index")]
    TooManyRounds,
    #[error("round index {found} does not follow {expected}")]
    RoundIndexGap { expected: u32, found: u32 },
    #[error("round {round} names no agents")]
    EmptyAgents { round: u32 },
    #[error("round {round} lists agent {agent} more than once")]
    DuplicateAgent { round: u32, agent: AgentId },
    #[error("round {round} attributes work to {agent} who is not seated")]
    AuthorNotSeated { round: u32, agent: AgentId },
    #[error("claim {0} is listed more than once")]
    DuplicateClaim(DebateClaimId),
    #[error("claim {0} is blank")]
    BlankClaim(DebateClaimId),
    #[error("evidence {0} is listed more than once")]
    DuplicateEvidence(DecisionEvidenceId),
    #[error("evidence {0} has a blank statement")]
    BlankEvidence(DecisionEvidenceId),
    #[error("evidence {0} has a blank locator")]
    BlankEvidenceLocator(DecisionEvidenceId),
    #[error("disconfirming evidence {0} is listed more than once")]
    DuplicateDisconfirming(CounterevidenceId),
    #[error("disconfirming evidence {0} is blank")]
    BlankDisconfirming(CounterevidenceId),
    #[error("disconfirming evidence {0} has a blank locator")]
    BlankDisconfirmingLocator(CounterevidenceId),
    #[error("dissent {0} is listed more than once")]
    DuplicateDissent(DissentId),
    #[error("dissent {0} is blank")]
    BlankDissent(DissentId),
    #[error("dissent {0} names no alternative, criterion, or evidence")]
    UnscopedDissent(DissentId),
    #[error("dissent {dissent} repeats evidence {evidence}")]
    DuplicateDissentEvidence {
        dissent: DissentId,
        evidence: DecisionEvidenceId,
    },
    #[error("dissent {dissent} cites unknown evidence {evidence}")]
    UnknownDissentEvidence {
        dissent: DissentId,
        evidence: DecisionEvidenceId,
    },
    #[error("dissent {dissent} names unknown alternative {alternative}")]
    UnknownDissentAlternative {
        dissent: DissentId,
        alternative: AlternativeId,
    },
    #[error("stake {0} is listed more than once")]
    DuplicateStake(StakeId),
    #[error("stake {0} is blank")]
    BlankStake(StakeId),
    #[error("unresolved stake {0} is listed more than once")]
    DuplicateUnresolvedStake(StakeId),
    #[error("unresolved stake {0} is not on the debate")]
    UnknownStake(StakeId),
    #[error("prior stop repeats a blank statement")]
    BlankClosedStatement,
    #[error("prior stop names decision {stopped} but the debate is {debate}")]
    AffectedDecisionMismatch {
        stopped: DecisionId,
        debate: DecisionId,
    },
    #[error("alternative {0} is listed more than once")]
    DuplicateAlternative(AlternativeId),
    #[error("alternative {0} has a blank name or summary")]
    BlankAlternative(AlternativeId),
    #[error("alternative name {0:?} is repeated")]
    DuplicateAlternativeName(String),
    #[error("vote for {0} is listed more than once")]
    DuplicateVote(AlternativeId),
    #[error("vote for {0} has an empty tally")]
    EmptyVote(AlternativeId),
    #[error("vote names unknown alternative {0}")]
    UnknownVoteAlternative(AlternativeId),
    #[error("token spend overflowed u64")]
    TokenOverflow,
    #[error("cost spend overflowed u64")]
    CostOverflow,
    #[error("debate used {rounds} rounds but the limit is {max_rounds}")]
    RoundsExceeded { rounds: u32, max_rounds: u32 },
    #[error("debate spent {tokens} tokens but the limit is {max_tokens}")]
    TokensExceeded { tokens: u64, max_tokens: u64 },
    #[error("debate spent {cost} but the limit is {max_cost}")]
    CostExceeded { cost: u64, max_cost: u64 },
    #[error("debate seated {agents} agents but the limit is {max_agents}")]
    AgentCapExceeded { agents: u32, max_agents: u32 },
    #[error("forced consensus is not a debate outcome")]
    ForcedConsensus,
    #[error("a vote tally is not proof")]
    VotingAsProof,
    #[error("escalation requires an unresolved stake that is costly or irreversible")]
    EscalationNotJustified,
}

struct Catalog {
    claims: BTreeSet<DebateClaimId>,
    evidence: BTreeSet<DecisionEvidenceId>,
    disconfirming: BTreeSet<CounterevidenceId>,
    dissent_ids: BTreeSet<DissentId>,
    agents: BTreeSet<AgentId>,
    corpus: BTreeSet<String>,
    dissent: Vec<Dissent>,
    tokens: u64,
    cost: u64,
}

struct Prepared {
    dissent: Vec<Dissent>,
    votes: Vec<RecordedVote>,
    corpus: BTreeSet<String>,
    spent: DebateSpend,
    stakes: BTreeMap<StakeId, StakeReversibility>,
    unresolved: Vec<StakeId>,
}

/// Apply the stopping rules and build the disagreement report.
pub fn assess_debate_stop(input: &DebateStop) -> Result<DebateStopReport, DebateStopError> {
    if input.schema_version != SchemaVersion::V1 {
        return Err(DebateStopError::UnsupportedSchema(input.schema_version));
    }
    check_budget_shape(&input.budget)?;
    let prepared = prepare(input)?;
    let changes = material_changes(&input.round, &prepared.corpus);
    let reopen = input.prior_stop.is_some()
        && changes
            .iter()
            .any(|change| matches!(change, MaterialChange::Disconfirming { .. }));
    check_caps(&prepared.spent, &input.budget, reopen)?;
    let caps = cap_status(&prepared.spent, &input.budget);
    let material_change = !changes.is_empty();
    let budget_blocked = caps.blocks_continue();
    // The opening round is the baseline. Only a later material change can buy
    // another round, and only while every cap still has room.
    let extra_round_granted = material_change
        && input.round.index > 1
        && !budget_blocked
        && input.prior_stop.is_none()
        && matches!(input.settlement, SettlementClaim::Open {});
    let disposition = disposition(
        input,
        &prepared,
        material_change,
        extra_round_granted,
        reopen,
        budget_blocked,
    )?;
    Ok(DebateStopReport {
        schema_version: SchemaVersion::V1,
        decision_id: input.decision_id,
        disposition,
        extra_round_granted,
        admits_as_proof: false,
        disagreement: DisagreementReport {
            dissent: prepared.dissent,
            votes: prepared.votes,
            vote_admits_as_proof: false,
            evidence_incomplete: input.evidence_incomplete,
            unresolved_stakes: prepared.unresolved,
            material_changes: changes,
        },
        spent: prepared.spent,
        caps,
    })
}

fn disposition(
    input: &DebateStop,
    prepared: &Prepared,
    material_change: bool,
    extra_round_granted: bool,
    reopen: bool,
    budget_blocked: bool,
) -> Result<DebateDisposition, DebateStopError> {
    if reopen {
        return Ok(DebateDisposition::Reopen {
            decision_id: input.decision_id,
        });
    }
    if matches!(input.settlement, SettlementClaim::Escalate {}) {
        return Ok(DebateDisposition::Escalate {
            stakes: justifying(&prepared.stakes, &prepared.unresolved)?,
        });
    }
    if extra_round_granted {
        return Ok(DebateDisposition::Continue {});
    }
    Ok(DebateDisposition::Terminate {
        reason: stop_reason(
            input,
            prepared.dissent.len(),
            material_change,
            budget_blocked,
        ),
    })
}

fn stop_reason(
    input: &DebateStop,
    dissent_count: usize,
    material_change: bool,
    budget_blocked: bool,
) -> StopReason {
    if input.prior_stop.is_some() {
        return StopReason::DecisionRemainsStopped {};
    }
    if !material_change && (input.round.optional || input.round.index > 1) {
        return StopReason::NoMaterialChange {};
    }
    if input.evidence_incomplete {
        return StopReason::EvidenceIncomplete {};
    }
    if dissent_count > 0 {
        return StopReason::DissentRemains {};
    }
    if budget_blocked && input.round.index > 1 {
        return StopReason::BudgetExhausted {};
    }
    StopReason::NoDisagreement {}
}

fn justifying(
    stakes: &BTreeMap<StakeId, StakeReversibility>,
    unresolved: &[StakeId],
) -> Result<Vec<StakeId>, DebateStopError> {
    let mut justifying = Vec::new();
    for id in unresolved {
        let Some(reversibility) = stakes.get(id) else {
            return Err(DebateStopError::UnknownStake(*id));
        };
        if justifies(*reversibility) {
            justifying.push(*id);
        }
    }
    if justifying.is_empty() {
        return Err(DebateStopError::EscalationNotJustified);
    }
    Ok(justifying)
}

fn justifies(reversibility: StakeReversibility) -> bool {
    matches!(
        reversibility,
        StakeReversibility::CostlyToReverse | StakeReversibility::Irreversible
    )
}

fn check_budget_shape(budget: &DebateBudget) -> Result<(), DebateStopError> {
    if budget.max_rounds == 0 {
        return Err(DebateStopError::RoundsCapZero);
    }
    if budget.max_agents == 0 {
        return Err(DebateStopError::AgentCapZero);
    }
    Ok(())
}

fn check_caps(
    spent: &DebateSpend,
    budget: &DebateBudget,
    reopen: bool,
) -> Result<(), DebateStopError> {
    if spent.rounds > budget.max_rounds && !reopen {
        return Err(DebateStopError::RoundsExceeded {
            rounds: spent.rounds,
            max_rounds: budget.max_rounds,
        });
    }
    if spent.tokens > budget.max_tokens {
        return Err(DebateStopError::TokensExceeded {
            tokens: spent.tokens,
            max_tokens: budget.max_tokens,
        });
    }
    if spent.cost > budget.max_cost {
        return Err(DebateStopError::CostExceeded {
            cost: spent.cost,
            max_cost: budget.max_cost,
        });
    }
    if spent.agents > budget.max_agents {
        return Err(DebateStopError::AgentCapExceeded {
            agents: spent.agents,
            max_agents: budget.max_agents,
        });
    }
    Ok(())
}

fn cap_status(spent: &DebateSpend, budget: &DebateBudget) -> CapStatus {
    CapStatus {
        rounds: spent.rounds >= budget.max_rounds,
        tokens: spent.tokens >= budget.max_tokens,
        cost: spent.cost >= budget.max_cost,
        agents: spent.agents >= budget.max_agents,
    }
}

fn prepare(input: &DebateStop) -> Result<Prepared, DebateStopError> {
    let alternatives = check_alternatives(&input.alternatives)?;
    let (stakes, unresolved) = check_stakes(input)?;
    reject_settlement(input)?;
    let mut catalog = Catalog {
        claims: BTreeSet::new(),
        evidence: BTreeSet::new(),
        disconfirming: BTreeSet::new(),
        dissent_ids: BTreeSet::new(),
        agents: BTreeSet::new(),
        corpus: BTreeSet::new(),
        dissent: Vec::new(),
        tokens: 0,
        cost: 0,
    };
    for (offset, round) in input.prior_rounds.iter().enumerate() {
        let expected = u32::try_from(offset)
            .ok()
            .and_then(|index| index.checked_add(1))
            .ok_or(DebateStopError::TooManyRounds)?;
        if round.index != expected {
            return Err(DebateStopError::RoundIndexGap {
                expected,
                found: round.index,
            });
        }
        validate_round(round, &alternatives, &mut catalog, true)?;
    }
    if let Some(stop) = &input.prior_stop {
        absorb_stop(input.decision_id, stop, &mut catalog.corpus)?;
    }
    let next_index = u32::try_from(input.prior_rounds.len())
        .ok()
        .and_then(|len| len.checked_add(1))
        .ok_or(DebateStopError::TooManyRounds)?;
    if input.round.index != next_index {
        return Err(DebateStopError::RoundIndexGap {
            expected: next_index,
            found: input.round.index,
        });
    }
    let votes = validate_round(&input.round, &alternatives, &mut catalog, false)?;
    let agents = u32::try_from(catalog.agents.len()).unwrap_or(u32::MAX);
    Ok(Prepared {
        dissent: catalog.dissent,
        votes,
        corpus: catalog.corpus,
        spent: DebateSpend {
            rounds: input.round.index,
            agents,
            tokens: catalog.tokens,
            cost: catalog.cost,
        },
        stakes,
        unresolved,
    })
}

fn reject_settlement(input: &DebateStop) -> Result<(), DebateStopError> {
    if matches!(input.settlement, SettlementClaim::ForcedConsensus {}) {
        return Err(DebateStopError::ForcedConsensus);
    }
    if matches!(input.settlement, SettlementClaim::VotingAsProof {}) {
        return Err(DebateStopError::VotingAsProof);
    }
    let rounds = input
        .prior_rounds
        .iter()
        .chain(std::iter::once(&input.round));
    for round in rounds {
        for vote in &round.votes {
            if vote.offered_as_proof {
                return Err(DebateStopError::VotingAsProof);
            }
        }
    }
    Ok(())
}

fn check_stakes(
    input: &DebateStop,
) -> Result<(BTreeMap<StakeId, StakeReversibility>, Vec<StakeId>), DebateStopError> {
    let mut stakes = BTreeMap::new();
    for stake in &input.stakes {
        if blank(&stake.summary) {
            return Err(DebateStopError::BlankStake(stake.id));
        }
        if stakes.insert(stake.id, stake.reversibility).is_some() {
            return Err(DebateStopError::DuplicateStake(stake.id));
        }
    }
    let mut seen = BTreeSet::new();
    for id in &input.unresolved_stake_ids {
        if !seen.insert(*id) {
            return Err(DebateStopError::DuplicateUnresolvedStake(*id));
        }
        if !stakes.contains_key(id) {
            return Err(DebateStopError::UnknownStake(*id));
        }
    }
    Ok((stakes, input.unresolved_stake_ids.clone()))
}

fn check_alternatives(
    alternatives: &[Alternative],
) -> Result<BTreeSet<AlternativeId>, DebateStopError> {
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    for alternative in alternatives {
        if blank(&alternative.name) || blank(&alternative.summary) {
            return Err(DebateStopError::BlankAlternative(alternative.id));
        }
        if !ids.insert(alternative.id) {
            return Err(DebateStopError::DuplicateAlternative(alternative.id));
        }
        if !names.insert(alternative.name.clone()) {
            return Err(DebateStopError::DuplicateAlternativeName(
                alternative.name.clone(),
            ));
        }
    }
    Ok(ids)
}

fn absorb_stop(
    decision_id: DecisionId,
    stop: &PriorStop,
    corpus: &mut BTreeSet<String>,
) -> Result<(), DebateStopError> {
    if stop.decision_id != decision_id {
        return Err(DebateStopError::AffectedDecisionMismatch {
            stopped: stop.decision_id,
            debate: decision_id,
        });
    }
    for statement in &stop.statements {
        if blank(statement) {
            return Err(DebateStopError::BlankClosedStatement);
        }
        corpus.insert(normalize_statement(statement));
    }
    Ok(())
}

fn validate_round(
    round: &DebateRound,
    alternatives: &BTreeSet<AlternativeId>,
    catalog: &mut Catalog,
    absorb: bool,
) -> Result<Vec<RecordedVote>, DebateStopError> {
    if round.agents.is_empty() {
        return Err(DebateStopError::EmptyAgents { round: round.index });
    }
    let mut seated = BTreeSet::new();
    for agent in &round.agents {
        if !seated.insert(*agent) {
            return Err(DebateStopError::DuplicateAgent {
                round: round.index,
                agent: *agent,
            });
        }
        catalog.agents.insert(*agent);
    }
    for claim in &round.claims {
        push_claim(round.index, claim, &seated, catalog, absorb)?;
    }
    for evidence in &round.evidence {
        push_evidence(evidence, catalog, absorb)?;
    }
    for item in &round.disconfirming {
        push_disconfirming(round.index, item, &seated, catalog, absorb)?;
    }
    for dissent in &round.dissent {
        push_dissent(round.index, dissent, &seated, alternatives, catalog, absorb)?;
    }
    let votes = record_votes(round, alternatives)?;
    catalog.tokens = catalog
        .tokens
        .checked_add(round.tokens)
        .ok_or(DebateStopError::TokenOverflow)?;
    catalog.cost = catalog
        .cost
        .checked_add(round.cost)
        .ok_or(DebateStopError::CostOverflow)?;
    Ok(votes)
}

fn push_claim(
    round: u32,
    claim: &DebateClaim,
    seated: &BTreeSet<AgentId>,
    catalog: &mut Catalog,
    absorb: bool,
) -> Result<(), DebateStopError> {
    if !seated.contains(&claim.author) {
        return Err(DebateStopError::AuthorNotSeated {
            round,
            agent: claim.author,
        });
    }
    if blank(&claim.statement) {
        return Err(DebateStopError::BlankClaim(claim.id));
    }
    if !catalog.claims.insert(claim.id) {
        return Err(DebateStopError::DuplicateClaim(claim.id));
    }
    if absorb {
        catalog.corpus.insert(normalize_statement(&claim.statement));
    }
    Ok(())
}

fn push_evidence(
    evidence: &DebateEvidence,
    catalog: &mut Catalog,
    absorb: bool,
) -> Result<(), DebateStopError> {
    if blank(&evidence.statement) {
        return Err(DebateStopError::BlankEvidence(evidence.id));
    }
    if blank(&evidence.locator) {
        return Err(DebateStopError::BlankEvidenceLocator(evidence.id));
    }
    if !catalog.evidence.insert(evidence.id) {
        return Err(DebateStopError::DuplicateEvidence(evidence.id));
    }
    if absorb {
        catalog
            .corpus
            .insert(normalize_statement(&evidence.statement));
    }
    Ok(())
}

fn push_disconfirming(
    round: u32,
    item: &DisconfirmingEvidence,
    seated: &BTreeSet<AgentId>,
    catalog: &mut Catalog,
    absorb: bool,
) -> Result<(), DebateStopError> {
    if !seated.contains(&item.author) {
        return Err(DebateStopError::AuthorNotSeated {
            round,
            agent: item.author,
        });
    }
    if blank(&item.statement) {
        return Err(DebateStopError::BlankDisconfirming(item.id));
    }
    if blank(&item.locator) {
        return Err(DebateStopError::BlankDisconfirmingLocator(item.id));
    }
    if !catalog.disconfirming.insert(item.id) {
        return Err(DebateStopError::DuplicateDisconfirming(item.id));
    }
    if absorb {
        catalog.corpus.insert(normalize_statement(&item.statement));
    }
    Ok(())
}

fn push_dissent(
    round: u32,
    dissent: &Dissent,
    seated: &BTreeSet<AgentId>,
    alternatives: &BTreeSet<AlternativeId>,
    catalog: &mut Catalog,
    absorb: bool,
) -> Result<(), DebateStopError> {
    if !seated.contains(&dissent.author) {
        return Err(DebateStopError::AuthorNotSeated {
            round,
            agent: dissent.author,
        });
    }
    if blank(&dissent.statement) {
        return Err(DebateStopError::BlankDissent(dissent.id));
    }
    if let Some(alternative) = dissent.alternative_id
        && !alternatives.contains(&alternative)
    {
        return Err(DebateStopError::UnknownDissentAlternative {
            dissent: dissent.id,
            alternative,
        });
    }
    if !catalog.dissent_ids.insert(dissent.id) {
        return Err(DebateStopError::DuplicateDissent(dissent.id));
    }
    let mut cited = BTreeSet::new();
    for evidence_id in &dissent.evidence_ids {
        if !cited.insert(*evidence_id) {
            return Err(DebateStopError::DuplicateDissentEvidence {
                dissent: dissent.id,
                evidence: *evidence_id,
            });
        }
        if !catalog.evidence.contains(evidence_id) {
            return Err(DebateStopError::UnknownDissentEvidence {
                dissent: dissent.id,
                evidence: *evidence_id,
            });
        }
    }
    let linked =
        dissent.alternative_id.is_some() || dissent.criterion_id.is_some() || !cited.is_empty();
    if !linked {
        return Err(DebateStopError::UnscopedDissent(dissent.id));
    }
    if absorb {
        catalog
            .corpus
            .insert(normalize_statement(&dissent.statement));
    }
    catalog.dissent.push(dissent.clone());
    Ok(())
}

fn record_votes(
    round: &DebateRound,
    alternatives: &BTreeSet<AlternativeId>,
) -> Result<Vec<RecordedVote>, DebateStopError> {
    let mut seen = BTreeSet::new();
    let mut votes = Vec::with_capacity(round.votes.len());
    for vote in &round.votes {
        if vote.count == 0 {
            return Err(DebateStopError::EmptyVote(vote.alternative_id));
        }
        if !seen.insert(vote.alternative_id) {
            return Err(DebateStopError::DuplicateVote(vote.alternative_id));
        }
        if !alternatives.contains(&vote.alternative_id) {
            return Err(DebateStopError::UnknownVoteAlternative(vote.alternative_id));
        }
        votes.push(RecordedVote {
            alternative_id: vote.alternative_id,
            count: vote.count,
            admits_as_proof: false,
        });
    }
    Ok(votes)
}

fn material_changes(round: &DebateRound, corpus: &BTreeSet<String>) -> Vec<MaterialChange> {
    let mut seen = corpus.clone();
    let mut changes = Vec::new();
    for claim in &round.claims {
        let fresh = seen.insert(normalize_statement(&claim.statement));
        if claim.material && fresh {
            changes.push(MaterialChange::Claim { id: claim.id });
        }
    }
    for evidence in &round.evidence {
        if seen.insert(normalize_statement(&evidence.statement)) {
            changes.push(MaterialChange::Evidence { id: evidence.id });
        }
    }
    for item in &round.disconfirming {
        if seen.insert(normalize_statement(&item.statement)) {
            changes.push(MaterialChange::Disconfirming { id: item.id });
        }
    }
    changes
}

fn normalize_statement(statement: &str) -> String {
    statement
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
