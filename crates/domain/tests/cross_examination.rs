//! P17.05: cross-examination round. Offline fixtures only; no model calls.

use std::collections::BTreeSet;

use arma_domain::{
    AgentId, Challenge, ChallengeId, ChallengeKind, Counterevidence, CounterevidenceId,
    CrossExamExcerpt, CrossExamSource, CrossExaminationBudget, CrossExaminationError,
    CrossExaminationRound, DecisionEvidence, DecisionEvidenceId, DecisionId, Dissent, DissentId,
    EvaluationCriterionId, EvidenceKind, ExaminedClaim, ExaminedClaimId, RouteSubject,
    SchemaVersion, SupportDisposition, SupportRejection, SupportSubject, UnresolvedRisk,
    UnresolvedRiskId, UtcTimestamp, assess_cross_examination,
};

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

const SOURCE: &str = "crates/domain/src/decision.rs";
const QUOTE: &str = "material objection must cite evidence";
const POPULAR: &str = "Prefer the majority storage engine.";
const UNPOPULAR: &str = "Rollback risk under quorum remains unresolved.";

fn at() -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(1_700_000_000_000)
}

fn evidence(claim: &str) -> DecisionEvidence {
    DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::PrimarySource {
            locator: SOURCE.into(),
            observed_at: at(),
        },
        claim: claim.into(),
    }
}

fn source() -> CrossExamSource {
    CrossExamSource {
        locator: format!("  {SOURCE}  "),
        observed_at: at(),
        revision: Some(" abc123 ".into()),
        digest: None,
        excerpt: Some(CrossExamExcerpt {
            start: 10,
            end: 40,
            quote: format!("  {QUOTE}  "),
        }),
    }
}

fn budget() -> CrossExaminationBudget {
    CrossExaminationBudget {
        max_challenges: 4,
        max_tokens: 100,
        max_cost_pico_usd: arma_domain::PicoUsd::new(50),
    }
}

struct Fixture {
    chair: AgentId,
    critic: AgentId,
    claim_id: ExaminedClaimId,
    challenge_id: ChallengeId,
    counter_id: CounterevidenceId,
    round: CrossExaminationRound,
}

fn fixture() -> Fixture {
    let chair = AgentId::generate();
    let critic = AgentId::generate();
    let specialist = AgentId::generate();
    let claim_id = ExaminedClaimId::generate();
    let challenge_id = ChallengeId::generate();
    let counter_id = CounterevidenceId::generate();
    let material_criterion = EvaluationCriterionId::generate();

    let support_evidence = evidence("SQLite is durable enough.");
    let challenge_evidence = evidence("Durability claims omit quorum failure.");
    let counter_evidence = evidence(QUOTE);
    let popular_a = evidence(POPULAR);
    let popular_b = evidence(POPULAR);
    let unpopular_evidence = evidence(UNPOPULAR);

    let round = CrossExaminationRound {
        schema_version: SchemaVersion::V1,
        decision_id: DecisionId::generate(),
        members: vec![chair, critic, specialist],
        budget: budget(),
        claims: vec![ExaminedClaim {
            id: claim_id,
            author: chair,
            statement: "  SQLite is durable enough for notes.  ".into(),
            assumption: true,
            evidence_ids: vec![support_evidence.id],
        }],
        evidence: vec![
            support_evidence.clone(),
            challenge_evidence.clone(),
            counter_evidence.clone(),
            popular_a.clone(),
            popular_b.clone(),
            unpopular_evidence.clone(),
        ],
        challenges: vec![Challenge {
            id: challenge_id,
            challenger: critic,
            target_claim_id: claim_id,
            kind: ChallengeKind::Assumption {},
            statement: "  Durability assumes single-writer recovery.  ".into(),
            evidence_ids: vec![challenge_evidence.id],
            tokens: 10,
            cost_pico_usd: arma_domain::PicoUsd::new(4),
        }],
        counterevidence: vec![Counterevidence {
            id: counter_id,
            author: specialist,
            claim_id,
            challenge_id: Some(challenge_id),
            source: source(),
            statement: "  Quorum loss drops acknowledged writes.  ".into(),
            evidence_ids: vec![counter_evidence.id],
            tokens: 8,
            cost_pico_usd: arma_domain::PicoUsd::new(3),
        }],
        risks: vec![UnresolvedRisk {
            id: UnresolvedRiskId::generate(),
            raised_by: critic,
            statement: "  Operator rollback under split brain.  ".into(),
            related_claim_ids: vec![claim_id],
            evidence_ids: vec![counter_evidence.id],
        }],
        material_criteria: BTreeSet::from([material_criterion]),
        min_cited_evidence: 1,
        dissent: vec![
            Dissent {
                id: DissentId::generate(),
                author: chair,
                statement: format!("  {POPULAR}  "),
                alternative_id: None,
                criterion_id: None,
                evidence_ids: vec![popular_a.id],
            },
            Dissent {
                id: DissentId::generate(),
                author: specialist,
                statement: POPULAR.into(),
                alternative_id: None,
                criterion_id: None,
                evidence_ids: vec![popular_b.id],
            },
            Dissent {
                id: DissentId::generate(),
                author: critic,
                statement: format!("  {UNPOPULAR}  "),
                alternative_id: None,
                criterion_id: Some(material_criterion),
                evidence_ids: vec![unpopular_evidence.id],
            },
        ],
    };

    Fixture {
        chair,
        critic,
        claim_id,
        challenge_id,
        counter_id,
        round,
    }
}

#[test]
fn contradictions_and_dissent_persist_with_routes() {
    let fx = fixture();
    let report = assess_cross_examination(&fx.round).unwrap();

    assert_eq!(report.schema_version, SchemaVersion::V1);
    assert_eq!(report.decision_id, fx.round.decision_id);
    assert_eq!(report.contradictions.len(), 1);
    assert_eq!(report.contradictions[0].claim_id, fx.claim_id);
    assert_eq!(report.contradictions[0].challenge_id, fx.challenge_id);
    assert_eq!(
        report.contradictions[0].counterevidence_ids,
        vec![fx.counter_id]
    );
    assert_eq!(report.dissent.len(), 3);
    assert_eq!(report.dissent[2].statement, UNPOPULAR);
    assert_eq!(report.unresolved_risks.len(), 1);
    assert_eq!(
        report.unresolved_risks[0].statement,
        "Operator rollback under split brain."
    );

    assert_eq!(report.routes.len(), 2);
    match &report.routes[0].subject {
        RouteSubject::ChangedClaim { id } => assert_eq!(*id, fx.claim_id),
        other => panic!("expected changed claim route, got {other:?}"),
    }
    assert_eq!(report.routes[0].recipients, vec![fx.critic]);
    match &report.routes[1].subject {
        RouteSubject::Counterevidence { id } => assert_eq!(*id, fx.counter_id),
        other => panic!("expected counterevidence route, got {other:?}"),
    }
    let recipients: BTreeSet<_> = report.routes[1].recipients.iter().copied().collect();
    assert_eq!(recipients, BTreeSet::from([fx.chair, fx.critic]));

    let wire = serde_json::to_value(&report).unwrap();
    for key in PRIVATE_KEYS {
        assert!(wire.get(key).is_none(), "leaked {key}");
    }
}

#[test]
fn evidence_free_assertion_rejected_as_support() {
    let mut fx = fixture();
    let bare_claim = ExaminedClaimId::generate();
    let bare_challenge = ChallengeId::generate();
    fx.round.claims.push(ExaminedClaim {
        id: bare_claim,
        author: fx.chair,
        statement: "Postgres is always better.".into(),
        assumption: false,
        evidence_ids: Vec::new(),
    });
    fx.round.challenges.push(Challenge {
        id: bare_challenge,
        challenger: fx.critic,
        target_claim_id: fx.claim_id,
        kind: ChallengeKind::DisconfirmingEvidence {},
        statement: "I disagree without sources.".into(),
        evidence_ids: Vec::new(),
        tokens: 1,
        cost_pico_usd: arma_domain::PicoUsd::new(1),
    });

    let report = assess_cross_examination(&fx.round).unwrap();
    assert!(report.support.iter().any(|item| {
        matches!(
            item,
            SupportDisposition::Rejected {
                reason: SupportRejection::EvidenceFreeClaim { claim_id }
            } if *claim_id == bare_claim
        )
    }));
    assert!(report.support.iter().any(|item| {
        matches!(
            item,
            SupportDisposition::Rejected {
                reason: SupportRejection::EvidenceFreeChallenge { challenge_id }
            } if *challenge_id == bare_challenge
        )
    }));
    assert!(report.support.iter().any(|item| {
        matches!(
            item,
            SupportDisposition::Supporting {
                subject: SupportSubject::Claim { id }
            } if *id == fx.claim_id
        )
    }));
    // Evidence-free challenge does not create a contradiction on its own.
    assert!(
        report
            .contradictions
            .iter()
            .all(|item| item.challenge_id != bare_challenge)
    );
}

#[test]
fn retrieval_recovers_exact_sources() {
    let fx = fixture();
    let report = assess_cross_examination(&fx.round).unwrap();
    let recovered = report.retrieve_source(fx.counter_id).unwrap();

    assert_eq!(recovered.locator, SOURCE);
    assert_eq!(recovered.revision.as_deref(), Some("abc123"));
    assert_eq!(recovered.observed_at, at());
    let excerpt = recovered.excerpt.as_ref().unwrap();
    assert_eq!(excerpt.start, 10);
    assert_eq!(excerpt.end, 40);
    assert_eq!(excerpt.quote, QUOTE);
    assert_eq!(report.sources.len(), 1);
    assert_eq!(report.sources[0].id, fx.counter_id);
}

#[test]
fn unpopular_material_objection_survives_deduplication() {
    let fx = fixture();
    let report = assess_cross_examination(&fx.round).unwrap();

    let popular = report
        .retained_objections
        .iter()
        .find(|item| item.statement == POPULAR)
        .unwrap();
    assert!(!popular.material);
    assert_eq!(popular.agreeing_authors.len(), 2);

    let unpopular = report
        .retained_objections
        .iter()
        .find(|item| item.statement == UNPOPULAR)
        .unwrap();
    assert!(unpopular.material);
    assert_eq!(unpopular.agreeing_authors, vec![fx.critic]);
    assert_eq!(unpopular.dissent_id, fx.round.dissent[2].id);

    // Popular paraphrases collapse; the singleton material objection remains.
    assert_eq!(report.retained_objections.len(), 2);
    assert!(
        report
            .dissent
            .iter()
            .any(|item| item.statement == UNPOPULAR)
    );
}

#[test]
fn shared_budget_rejects_overflow() {
    let mut fx = fixture();
    fx.round.budget.max_challenges = 0;
    assert!(matches!(
        assess_cross_examination(&fx.round),
        Err(CrossExaminationError::ChallengesExceeded {
            challenges: 1,
            max_challenges: 0
        })
    ));

    let mut fx = fixture();
    fx.round.budget.max_tokens = 10;
    assert!(matches!(
        assess_cross_examination(&fx.round),
        Err(CrossExaminationError::TokensExceeded {
            tokens: 18,
            max_tokens: 10
        })
    ));

    let mut fx = fixture();
    fx.round.budget.max_cost_pico_usd = arma_domain::PicoUsd::new(5);
    assert!(matches!(
        assess_cross_examination(&fx.round),
        Err(CrossExaminationError::CostExceeded {
            cost_pico_usd,
            max_cost_pico_usd,
        }) if cost_pico_usd.get() == 7 && max_cost_pico_usd.get() == 5
    ));
}

#[test]
fn material_floor_and_unknown_keys_reject() {
    let mut fx = fixture();
    fx.round.min_cited_evidence = 2;
    assert!(matches!(
        assess_cross_examination(&fx.round),
        Err(CrossExaminationError::MaterialObjectionFloor {
            cited: 1,
            required: 2,
            ..
        })
    ));

    let mut value = serde_json::to_value(&fx.round).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), serde_json::json!("secret"));
    assert!(serde_json::from_value::<CrossExaminationRound>(value).is_err());

    let mut challenge = serde_json::to_value(&fx.round.challenges[0]).unwrap();
    challenge
        .as_object_mut()
        .unwrap()
        .insert("score".into(), serde_json::json!(1));
    assert!(serde_json::from_value::<Challenge>(challenge).is_err());
}

#[test]
fn assumption_challenge_requires_assumption_claim() {
    let mut fx = fixture();
    fx.round.claims[0].assumption = false;
    assert!(matches!(
        assess_cross_examination(&fx.round),
        Err(CrossExaminationError::NonAssumptionTarget { .. })
    ));
}
