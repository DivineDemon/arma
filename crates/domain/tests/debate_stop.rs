//! P17.11: bounded debate stopping. Offline fixtures only; no model calls.

use std::num::NonZeroU32;

use arma_domain::{
    AgentId, Alternative, AlternativeId, CounterevidenceId, DebateBudget, DebateClaim,
    DebateClaimId, DebateDisposition, DebateEvidence, DebateRound, DebateStop, DebateStopError,
    DebateVote, DecisionEvidenceId, DecisionId, DisconfirmingEvidence, Dissent, DissentId,
    MaterialChange, PriorStop, SchemaVersion, SettlementClaim, Stake, StakeId, StakeKind,
    StakeReversibility, StopReason, assess_debate_stop,
};

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

struct Fixture {
    input: DebateStop,
    agent: AgentId,
    sqlite: AlternativeId,
    postgres: AlternativeId,
}

fn alternative(name: &str) -> Alternative {
    Alternative {
        id: AlternativeId::generate(),
        name: name.into(),
        summary: format!("{name} summary"),
    }
}

fn claim(author: AgentId, statement: &str, material: bool) -> DebateClaim {
    DebateClaim {
        id: DebateClaimId::generate(),
        author,
        statement: statement.into(),
        material,
    }
}

fn evidence(statement: &str) -> DebateEvidence {
    DebateEvidence {
        id: DecisionEvidenceId::generate(),
        statement: statement.into(),
        locator: "crates/store/src/journal.rs".into(),
    }
}

fn objection(
    author: AgentId,
    alternative: AlternativeId,
    evidence: DecisionEvidenceId,
    statement: &str,
) -> Dissent {
    Dissent {
        id: DissentId::generate(),
        author,
        statement: statement.into(),
        alternative_id: Some(alternative),
        criterion_id: None,
        evidence_ids: vec![evidence],
    }
}

fn seated(index: u32, optional: bool, agent: AgentId) -> DebateRound {
    DebateRound {
        index,
        optional,
        agents: vec![agent],
        claims: vec![claim(agent, "Rollback risk remains.", true)],
        evidence: vec![evidence("SQLite stores the journal in one file.")],
        disconfirming: Vec::new(),
        dissent: Vec::new(),
        votes: Vec::new(),
        tokens: 10,
        cost_pico_usd: arma_domain::PicoUsd::new(4),
    }
}

fn stake(kind: StakeKind, reversibility: StakeReversibility, summary: &str) -> Stake {
    Stake {
        id: StakeId::generate(),
        kind,
        reversibility,
        summary: summary.into(),
    }
}

fn fixture() -> Fixture {
    let agent = AgentId::generate();
    let sqlite = alternative("sqlite");
    let postgres = alternative("postgres");
    let sqlite_id = sqlite.id;
    let postgres_id = postgres.id;
    Fixture {
        agent,
        sqlite: sqlite_id,
        postgres: postgres_id,
        input: DebateStop {
            schema_version: SchemaVersion::V1,
            decision_id: DecisionId::generate(),
            budget: DebateBudget {
                max_rounds: 4,
                max_agents: 4,
                max_tokens: 1_000,
                max_cost_pico_usd: arma_domain::PicoUsd::new(1_000),
            },
            stakes: Vec::new(),
            unresolved_stake_ids: Vec::new(),
            evidence_incomplete: false,
            prior_rounds: Vec::new(),
            round: seated(1, false, agent),
            prior_stop: None,
            settlement: SettlementClaim::Open {},
            alternatives: vec![sqlite, postgres],
        },
    }
}

/// Move the current round into history and mint fresh ids for the next one.
fn push_prior(input: &mut DebateStop) {
    let prior = input.round.clone();
    let next_index = prior.index + 1;
    input.prior_rounds.push(prior);
    input.round.index = next_index;
    input.round.claims[0].id = DebateClaimId::generate();
    input.round.evidence[0].id = DecisionEvidenceId::generate();
    input.round.dissent.clear();
    input.round.votes.clear();
    input.round.disconfirming.clear();
}

#[test]
fn incomplete_evidence_terminates_with_dissent() {
    let mut fx = fixture();
    fx.input.evidence_incomplete = true;
    let evidence_id = fx.input.round.evidence[0].id;
    fx.input.round.dissent.push(objection(
        fx.agent,
        fx.sqlite,
        evidence_id,
        "Durability is not shown.",
    ));
    fx.input.round.votes = vec![
        DebateVote {
            alternative_id: fx.sqlite,
            count: 9,
            offered_as_proof: false,
        },
        DebateVote {
            alternative_id: fx.postgres,
            count: 1,
            offered_as_proof: false,
        },
    ];

    let report = assess_debate_stop(&fx.input).unwrap();
    assert_eq!(report, assess_debate_stop(&fx.input).unwrap());
    assert!(!report.admits_as_proof);
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::EvidenceIncomplete {}
        }
    ));
    assert_eq!(report.disagreement.dissent.len(), 1);
    assert_eq!(
        report.disagreement.dissent[0].statement,
        "Durability is not shown."
    );
    assert!(report.disagreement.evidence_incomplete);
    assert!(!report.disagreement.vote_admits_as_proof);
    assert_eq!(report.disagreement.votes[0].count, 9);
    assert_eq!(report.disagreement.votes[1].count, 1);
    assert!(
        report
            .disagreement
            .votes
            .iter()
            .all(|vote| !vote.admits_as_proof)
    );
}

#[test]
fn consensus_and_votes_are_not_proof() {
    let mut fx = fixture();
    fx.input.evidence_incomplete = true;
    let evidence_id = fx.input.round.evidence[0].id;
    fx.input.round.dissent.push(objection(
        fx.agent,
        fx.sqlite,
        evidence_id,
        "Durability is not shown.",
    ));
    fx.input.settlement = SettlementClaim::ForcedConsensus {};
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::ForcedConsensus)
    );

    fx.input.settlement = SettlementClaim::VotingAsProof {};
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::VotingAsProof)
    );

    fx.input.settlement = SettlementClaim::Open {};
    fx.input.round.votes = vec![DebateVote {
        alternative_id: fx.sqlite,
        count: 9,
        offered_as_proof: true,
    }];
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::VotingAsProof)
    );

    fx.input.round.votes.clear();
    fx.input.round.dissent.clear();
    fx.input.evidence_incomplete = false;
    fx.input.settlement = SettlementClaim::ForcedConsensus {};
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::ForcedConsensus)
    );
}

#[test]
fn repeated_paraphrases_buy_no_extra_round() {
    let mut fx = fixture();
    fx.input.evidence_incomplete = true;
    let evidence_id = fx.input.round.evidence[0].id;
    fx.input.round.dissent.push(objection(
        fx.agent,
        fx.sqlite,
        evidence_id,
        "Durability is not shown.",
    ));
    push_prior(&mut fx.input);
    fx.input.round.optional = true;
    fx.input.round.claims[0].statement = "  ROLLBACK   risk   remains. ".into();
    fx.input.round.evidence[0].statement = "sqlite   STORES the journal in ONE file.".into();
    fx.input.round.evidence[0].locator = "notes/other.rs".into();
    let new_evidence = fx.input.round.evidence[0].id;
    fx.input.round.dissent.push(objection(
        fx.agent,
        fx.postgres,
        new_evidence,
        "A second reading still disagrees.",
    ));

    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    assert!(report.disagreement.material_changes.is_empty());
    assert_eq!(report.disagreement.dissent.len(), 2);
    assert!(report.disagreement.evidence_incomplete);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::NoMaterialChange {}
        }
    ));

    fx.input.round.claims[0].statement = "Failover is a different question.".into();
    fx.input.round.claims[0].material = false;
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(report.disagreement.material_changes.is_empty());
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::NoMaterialChange {}
        }
    ));
}

#[test]
fn material_change_continues_until_a_cap() {
    let mut fx = fixture();
    fx.input.evidence_incomplete = true;
    push_prior(&mut fx.input);
    fx.input.round.optional = true;
    fx.input.round.claims[0].statement = "Managed failover is not in the journal path.".into();
    let evidence_id = fx.input.round.evidence[0].id;
    fx.input.round.dissent.push(objection(
        fx.agent,
        fx.sqlite,
        evidence_id,
        "The path was not opened.",
    ));

    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(report.extra_round_granted);
    assert!(report.disagreement.evidence_incomplete);
    assert_eq!(report.disagreement.dissent.len(), 1);
    assert!(matches!(report.disposition, DebateDisposition::Continue {}));
    assert!(matches!(
        report.disagreement.material_changes[0],
        MaterialChange::Claim { .. }
    ));

    fx.input.round.claims[0].statement = "Rollback risk remains.".into();
    fx.input.round.evidence[0].statement = "The journal file is one SQLite database.".into();
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(report.extra_round_granted);
    assert!(matches!(
        report.disagreement.material_changes[0],
        MaterialChange::Evidence { .. }
    ));

    fx.input.round.evidence[0].statement = "SQLite stores the journal in one file.".into();
    fx.input.round.disconfirming.push(DisconfirmingEvidence {
        id: CounterevidenceId::generate(),
        author: fx.agent,
        statement: "The cited path has no failover branch.".into(),
        locator: "crates/store/src/journal.rs".into(),
    });
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(matches!(report.disposition, DebateDisposition::Continue {}));
    assert!(matches!(
        report.disagreement.material_changes[0],
        MaterialChange::Disconfirming { .. }
    ));

    fx.input.round.disconfirming.clear();
    fx.input.round.claims[0].statement = "Managed failover is not in the journal path.".into();
    fx.input.budget.max_rounds = fx.input.round.index;
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    assert!(report.caps.rounds);
    assert_eq!(report.disagreement.dissent.len(), 1);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::EvidenceIncomplete {}
        }
    ));
}

#[test]
fn new_disconfirming_evidence_reopens_the_decision() {
    let mut fx = fixture();
    push_prior(&mut fx.input);
    fx.input.prior_stop = Some(PriorStop {
        decision_id: fx.input.decision_id,
        statements: vec!["Managed failover is absent.".into()],
    });
    fx.input.round.disconfirming.push(DisconfirmingEvidence {
        id: CounterevidenceId::generate(),
        author: fx.agent,
        statement: "The journal module never opens a replica.".into(),
        locator: "crates/store/src/journal.rs".into(),
    });

    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    match report.disposition {
        DebateDisposition::Reopen { decision_id } => {
            assert_eq!(decision_id, fx.input.decision_id);
        }
        other => panic!("expected reopen, got {other:?}"),
    }

    fx.input.round.disconfirming[0].statement = "  managed   FAILOVER is absent. ".into();
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::DecisionRemainsStopped {}
        }
    ));

    let mut capped = fx.input.clone();
    capped.budget.max_rounds = 1;
    assert!(matches!(
        assess_debate_stop(&capped),
        Err(DebateStopError::RoundsExceeded {
            rounds: 2,
            max_rounds: 1
        })
    ));

    fx.input.round.disconfirming.clear();
    fx.input.round.claims[0].statement = "A fresh architecture claim.".into();
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::DecisionRemainsStopped {}
        }
    ));

    fx.input.budget.max_rounds = 1;
    fx.input.round.disconfirming.push(DisconfirmingEvidence {
        id: CounterevidenceId::generate(),
        author: fx.agent,
        statement: "Replication is absent from the storage path.".into(),
        locator: "crates/store/src/lib.rs".into(),
    });
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(matches!(
        report.disposition,
        DebateDisposition::Reopen { .. }
    ));
    assert!(!report.extra_round_granted);

    fx.input.budget.max_tokens = 1;
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::TokensExceeded { .. })
    ));

    fx.input.budget.max_tokens = 1_000;
    fx.input.budget.max_rounds = 4;
    fx.input.prior_stop.as_mut().unwrap().decision_id = DecisionId::generate();
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::AffectedDecisionMismatch { .. })
    ));
}

#[test]
fn escalation_only_when_unresolved_stakes_justify_it() {
    let mut fx = fixture();
    let irreversible = stake(
        StakeKind::Security,
        StakeReversibility::Irreversible,
        "Losing the journal cannot be undone.",
    );
    let costly = stake(
        StakeKind::Spend,
        StakeReversibility::CostlyToReverse,
        "A storage migration is expensive to undo.",
    );
    let reversible = stake(
        StakeKind::Operability,
        StakeReversibility::Reversible,
        "The log format can be switched back.",
    );
    let irreversible_id = irreversible.id;
    let costly_id = costly.id;
    let reversible_id = reversible.id;
    fx.input.stakes = vec![irreversible, costly, reversible];
    fx.input.unresolved_stake_ids = vec![reversible_id];
    fx.input.settlement = SettlementClaim::Escalate {};
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::EscalationNotJustified)
    );

    fx.input.unresolved_stake_ids = vec![reversible_id, irreversible_id, costly_id];
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    assert_eq!(
        report.disagreement.unresolved_stakes,
        vec![reversible_id, irreversible_id, costly_id]
    );
    match report.disposition {
        DebateDisposition::Escalate { stakes } => {
            assert_eq!(stakes, vec![irreversible_id, costly_id]);
        }
        other => panic!("expected escalation, got {other:?}"),
    }

    fx.input.settlement = SettlementClaim::Open {};
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::NoDisagreement {}
        }
    ));

    push_prior(&mut fx.input);
    fx.input.round.optional = true;
    fx.input.settlement = SettlementClaim::Escalate {};
    fx.input.unresolved_stake_ids = vec![irreversible_id];
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(!report.extra_round_granted);
    assert!(report.disagreement.material_changes.is_empty());
    match report.disposition {
        DebateDisposition::Escalate { stakes } => assert_eq!(stakes, vec![irreversible_id]),
        other => panic!("expected escalation, got {other:?}"),
    }
}

#[test]
fn budget_and_agent_caps_bound_the_debate() {
    let mut fx = fixture();
    fx.input.budget.max_rounds = 0;
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::RoundsCapZero)
    );

    fx.input.budget.max_rounds = 4;
    fx.input.budget.max_agents = 0;
    assert_eq!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::AgentCapZero)
    );

    fx.input.budget.max_agents = 4;
    fx.input.budget.max_tokens = 9;
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::TokensExceeded {
            tokens: 10,
            max_tokens: 9
        })
    ));

    fx.input.budget.max_tokens = 1_000;
    fx.input.budget.max_cost_pico_usd = arma_domain::PicoUsd::new(3);
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::CostExceeded {
            cost_pico_usd,
            max_cost_pico_usd,
        }) if cost_pico_usd.get() == 4 && max_cost_pico_usd.get() == 3
    ));

    // FreeOnly: zero budget allows zero-cost rounds without triggering BudgetExhausted.
    fx.input.budget.max_cost_pico_usd = arma_domain::PicoUsd::ZERO;
    fx.input.round.cost_pico_usd = arma_domain::PicoUsd::ZERO;
    let free_report = assess_debate_stop(&fx.input).unwrap();
    assert!(!free_report.caps.cost);

    // FreeOnly: any positive spend fails closed with CostExceeded.
    fx.input.round.cost_pico_usd = arma_domain::PicoUsd::new(1);
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::CostExceeded {
            cost_pico_usd,
            max_cost_pico_usd,
        }) if cost_pico_usd.get() == 1 && max_cost_pico_usd.get() == 0
    ));

    fx.input.round.cost_pico_usd = arma_domain::PicoUsd::new(4);
    fx.input.budget.max_cost_pico_usd = arma_domain::PicoUsd::new(1_000);
    let second = AgentId::generate();
    let third = AgentId::generate();
    fx.input.round.agents = vec![fx.agent, second, third];
    fx.input.budget.max_agents = 2;
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::AgentCapExceeded {
            agents: 3,
            max_agents: 2
        })
    ));

    fx.input.round.agents = vec![fx.agent];
    fx.input.budget.max_agents = 1;
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(report.caps.agents);
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::NoDisagreement {}
        }
    ));

    push_prior(&mut fx.input);
    fx.input.round.claims[0].statement = "Managed failover is not in the journal path.".into();
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(report.caps.agents);
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::BudgetExhausted {}
        }
    ));

    fx.input.budget.max_agents = 4;
    fx.input.budget.max_tokens = 20;
    let report = assess_debate_stop(&fx.input).unwrap();
    assert!(report.caps.tokens);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::BudgetExhausted {}
        }
    ));

    fx.input.budget.max_tokens = 1_000;
    fx.input.budget.max_rounds = 1;
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::RoundsExceeded {
            rounds: 2,
            max_rounds: 1
        })
    ));
}

#[test]
fn rejected_records_fail_closed() {
    let mut fx = fixture();
    fx.input.round.claims[0].statement = "  ".into();
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::BlankClaim(_))
    ));

    let mut fx = fixture();
    fx.input.round.dissent.push(Dissent {
        id: DissentId::generate(),
        author: fx.agent,
        statement: "No anchor.".into(),
        alternative_id: None,
        criterion_id: None,
        evidence_ids: Vec::new(),
    });
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::UnscopedDissent(_))
    ));

    let mut fx = fixture();
    let evidence_id = fx.input.round.evidence[0].id;
    fx.input.round.dissent.push(objection(
        fx.agent,
        fx.sqlite,
        evidence_id,
        "Durability is not shown.",
    ));
    fx.input.round.dissent[0].evidence_ids = vec![DecisionEvidenceId::generate()];
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::UnknownDissentEvidence { .. })
    ));

    let mut fx = fixture();
    fx.input.round.index = 2;
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::RoundIndexGap {
            expected: 1,
            found: 2
        })
    ));

    let mut fx = fixture();
    fx.input.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        assess_debate_stop(&fx.input),
        Err(DebateStopError::UnsupportedSchema(_))
    ));
}

#[test]
fn unknown_keys_are_rejected() {
    let fx = fixture();
    for key in PRIVATE_KEYS {
        let mut value = serde_json::to_value(&fx.input).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert((*key).into(), serde_json::json!("secret"));
        assert!(
            serde_json::from_value::<DebateStop>(value).is_err(),
            "{key} must be rejected"
        );
    }

    let mut consensus = serde_json::to_value(&fx.input).unwrap();
    consensus
        .as_object_mut()
        .unwrap()
        .insert("consensus".into(), serde_json::json!(true));
    assert!(serde_json::from_value::<DebateStop>(consensus).is_err());

    let mut vote = serde_json::to_value(DebateVote {
        alternative_id: fx.sqlite,
        count: 1,
        offered_as_proof: false,
    })
    .unwrap();
    vote.as_object_mut()
        .unwrap()
        .insert("score".into(), serde_json::json!(1));
    assert!(serde_json::from_value::<DebateVote>(vote).is_err());

    let mut round = serde_json::to_value(&fx.input.round).unwrap();
    round["claims"][0]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<DebateRound>(round).is_err());

    let mut settlement = serde_json::to_value(&SettlementClaim::Open {}).unwrap();
    settlement
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), serde_json::json!("hidden"));
    assert!(serde_json::from_value::<SettlementClaim>(settlement).is_err());

    let report = assess_debate_stop(&fx.input).unwrap();
    let mut recorded = serde_json::to_value(&report).unwrap();
    recorded
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), serde_json::json!("hidden"));
    assert!(serde_json::from_value::<arma_domain::DebateStopReport>(recorded).is_err());
}
