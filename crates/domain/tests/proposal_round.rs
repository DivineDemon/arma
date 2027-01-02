//! P17.04: independent proposal round. Offline fixtures only; no model calls.

use arma_domain::{
    AllowlistCanon, AllowlistSourceCanon, AllowlistedSource, AuthorContextPolicy, BriefCanon,
    BriefCriterionCanon, ContextObservation, CriterionDimension, DecisionId, EvaluationCriterion,
    EvaluationCriterionId, IsolationAttestation, IsolationFinding, IsolationLimits,
    ProposalCitation, ProposalRound, ProposalRoundDisposition, ProposalRoundError,
    ProposalRoundReport, ProposalSubmission, ReviewerProposal, SchemaVersion, SourceRetrieval,
    assess_proposal_round, hash_allowlist, hash_brief, shared_criteria,
};

const ALPHA_ANSWER: &str = "ALPHA_INDEPENDENT_PROPOSAL_sqlite";
const BETA_ANSWER: &str = "BETA_INDEPENDENT_PROPOSAL_postgres";
const QUESTION: &str = "Which storage engine should the notes service use?";
const RULE: &str = "Cite only the shared allowlist.";
const SOURCE: &str = "crates/domain/src/decision.rs";

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn criterion(statement: &str) -> EvaluationCriterion {
    EvaluationCriterion {
        id: EvaluationCriterionId::generate(),
        dimension: CriterionDimension::Risk,
        name: "risk".into(),
        statement: statement.into(),
    }
}

fn limits() -> IsolationLimits {
    IsolationLimits {
        max_retries: 1,
        max_attempts: 2,
        max_tokens: 100,
        max_cost_pico_usd: arma_domain::PicoUsd::new(50),
        peers_visible_before_first_submission: false,
        author_context: AuthorContextPolicy::Withhold,
        ambient_injections: Vec::new(),
        attestation: IsolationAttestation::Sealed {},
    }
}

fn submission(attempt: u32, tokens: u64, cost: u64, answer: &str) -> ProposalSubmission {
    ProposalSubmission {
        attempt,
        tokens,
        cost_pico_usd: arma_domain::PicoUsd::new(cost),
        answer: answer.into(),
        citations: vec![ProposalCitation {
            locator: SOURCE.into(),
            revision: Some("abc123".into()),
            digest: None,
        }],
    }
}

fn reviewer(answer: &str) -> ReviewerProposal {
    ReviewerProposal {
        reviewer: arma_domain::AgentId::generate(),
        limits: limits(),
        observation: ContextObservation {
            inherited_author_context: Vec::new(),
            retrievals: vec![SourceRetrieval {
                locator: SOURCE.into(),
                revision: Some("abc123".into()),
                digest: None,
            }],
        },
        submissions: vec![submission(1, 10, 4, answer)],
    }
}

fn round_with(reviewers: Vec<ReviewerProposal>) -> ProposalRound {
    let criteria = shared_criteria(&[criterion("Residual risk stays explicit.")]).unwrap();
    ProposalRound {
        schema_version: SchemaVersion::V1,
        decision_id: DecisionId::generate(),
        question: format!("  {QUESTION}  "),
        criteria,
        allowlist: vec![AllowlistedSource {
            locator: format!("  {SOURCE}  "),
            revision: Some(" abc123 ".into()),
            digest: None,
        }],
        governing_rules: vec![format!("  {RULE}  ")],
        reviewers,
    }
}

fn independent_round() -> ProposalRound {
    round_with(vec![reviewer(ALPHA_ANSWER), reviewer(BETA_ANSWER)])
}

#[test]
fn reviewers_submit_without_seeing_each_other() {
    let round = independent_round();
    let report = assess_proposal_round(&round).unwrap();
    let again = assess_proposal_round(&round).unwrap();

    assert_eq!(report.schema_version, SchemaVersion::V1);
    assert!(report.disposition.claims_independent_review());
    assert_eq!(report.contexts.len(), 2);
    assert_eq!(report.proposals.len(), 2);
    assert_eq!(
        report.contexts[0].brief.version,
        report.contexts[1].brief.version
    );
    assert_eq!(
        report.contexts[0].allowlist.version,
        report.contexts[1].allowlist.version
    );
    assert_eq!(
        report.contexts[0].brief.version,
        again.contexts[0].brief.version
    );
    assert_eq!(
        report.contexts[0].allowlist.version,
        again.contexts[0].allowlist.version
    );
    assert_eq!(report.contexts[0].brief.question, QUESTION);
    assert_eq!(report.contexts[0].governing_rules, vec![RULE.to_owned()]);
    assert_eq!(
        report.contexts[0].brief.criteria,
        report.contexts[1].brief.criteria
    );
    assert_eq!(
        report.contexts[0].brief.version,
        hash_brief(&brief_canon(&report))
    );
    assert_eq!(
        report.contexts[0].allowlist.version,
        hash_allowlist(&allowlist_canon(&report))
    );

    for context in &report.contexts {
        assert!(!context.shows_peer_answers());
        assert!(!context.shows_author_context());
        assert!(context.peer_answers.is_empty());
        assert!(context.author_context.is_empty());
        let wire = serde_json::to_string(context).unwrap();
        assert!(!wire.contains(ALPHA_ANSWER), "{wire}");
        assert!(!wire.contains(BETA_ANSWER), "{wire}");
        assert!(wire.contains(QUESTION));
        assert!(wire.contains(RULE));
        assert!(wire.contains(SOURCE));
    }
    assert!(
        report
            .limits
            .iter()
            .all(|limits| !limits.peers_visible_before_first_submission)
    );
    assert_eq!(report.proposals[0].answer, ALPHA_ANSWER);
    assert_eq!(report.proposals[1].answer, BETA_ANSWER);
}

#[test]
fn retries_tokens_cost_and_attempts_reject_overflow() {
    let mut retries = round_with(vec![reviewer(ALPHA_ANSWER)]);
    retries.reviewers[0].limits.max_retries = 0;
    retries.reviewers[0].limits.max_attempts = 2;
    retries.reviewers[0]
        .submissions
        .push(submission(2, 10, 4, "ALPHA_RETRY"));
    assert!(matches!(
        assess_proposal_round(&retries),
        Err(ProposalRoundError::RetriesExceeded {
            retries: 1,
            max_retries: 0,
            ..
        })
    ));

    let mut attempts = round_with(vec![reviewer(ALPHA_ANSWER)]);
    attempts.reviewers[0].limits.max_retries = 5;
    attempts.reviewers[0].limits.max_attempts = 1;
    attempts.reviewers[0]
        .submissions
        .push(submission(2, 10, 4, "ALPHA_ATTEMPT"));
    assert!(matches!(
        assess_proposal_round(&attempts),
        Err(ProposalRoundError::AttemptsExceeded {
            attempt: 2,
            max_attempts: 1,
            ..
        })
    ));

    let mut tokens = round_with(vec![reviewer(ALPHA_ANSWER)]);
    tokens.reviewers[0].limits.max_tokens = 12;
    tokens.reviewers[0]
        .submissions
        .push(submission(2, 3, 1, "ALPHA_TOKENS"));
    assert!(matches!(
        assess_proposal_round(&tokens),
        Err(ProposalRoundError::TokensExceeded {
            tokens: 13,
            max_tokens: 12,
            ..
        })
    ));

    let mut cost = round_with(vec![reviewer(ALPHA_ANSWER)]);
    cost.reviewers[0].limits.max_cost_pico_usd = arma_domain::PicoUsd::new(6);
    cost.reviewers[0]
        .submissions
        .push(submission(2, 1, 3, "ALPHA_COST"));
    assert!(matches!(
        assess_proposal_round(&cost),
        Err(ProposalRoundError::CostExceeded {
            cost_pico_usd,
            max_cost_pico_usd,
            ..
        }) if cost_pico_usd.get() == 7 && max_cost_pico_usd.get() == 6
    ));

    let mut bounded = round_with(vec![reviewer(ALPHA_ANSWER)]);
    bounded.reviewers[0].limits.max_retries = 1;
    bounded.reviewers[0].limits.max_attempts = 2;
    bounded.reviewers[0].limits.max_tokens = 13;
    bounded.reviewers[0].limits.max_cost_pico_usd = arma_domain::PicoUsd::new(7);
    bounded.reviewers[0]
        .submissions
        .push(submission(2, 3, 3, "ALPHA_WITHIN_CAP"));
    let report = assess_proposal_round(&bounded).unwrap();
    assert!(report.disposition.claims_independent_review());
    assert_eq!(report.proposals.len(), 2);
}

#[test]
fn peer_answers_before_first_submission_block_independent_claim() {
    let mut round = round_with(vec![reviewer(ALPHA_ANSWER), reviewer(BETA_ANSWER)]);
    let reviewer_id = round.reviewers[0].reviewer;
    round.reviewers[0]
        .limits
        .peers_visible_before_first_submission = true;
    let report = assess_proposal_round(&round).unwrap();

    assert!(!report.disposition.claims_independent_review());
    match &report.disposition {
        ProposalRoundDisposition::Blocked { findings } => {
            assert_eq!(
                findings,
                &vec![IsolationFinding::PeerAnswersVisible {
                    reviewer: reviewer_id
                }]
            );
        }
        other => panic!("disposition was {other:?}"),
    }
    let wire = serde_json::to_string(&report.contexts[0]).unwrap();
    assert!(!wire.contains(BETA_ANSWER));
    assert!(!report.contexts[0].shows_peer_answers());
}

#[test]
fn inherited_author_context_blocks_independent_claim() {
    let mut round = round_with(vec![reviewer(ALPHA_ANSWER)]);
    let reviewer_id = round.reviewers[0].reviewer;
    round.reviewers[0].observation.inherited_author_context =
        vec!["  AUTHOR_PRIOR_CONCLUSION_use_mysql  ".into()];
    let report = assess_proposal_round(&round).unwrap();

    assert!(!report.disposition.claims_independent_review());
    match &report.disposition {
        ProposalRoundDisposition::Blocked { findings } => {
            assert_eq!(
                findings,
                &vec![IsolationFinding::InheritedAuthorContext {
                    reviewer: reviewer_id
                }]
            );
        }
        other => panic!("disposition was {other:?}"),
    }
    let wire = serde_json::to_string(&report.contexts[0]).unwrap();
    assert!(!wire.contains("AUTHOR_PRIOR_CONCLUSION_use_mysql"));
    assert!(!report.contexts[0].shows_author_context());
}

#[test]
fn unauthorized_retrieval_is_detected() {
    let mut outside = round_with(vec![reviewer(ALPHA_ANSWER)]);
    let reviewer_id = outside.reviewers[0].reviewer;
    outside.reviewers[0]
        .observation
        .retrievals
        .push(SourceRetrieval {
            locator: "https://unauthorized.example/notes".into(),
            revision: None,
            digest: None,
        });
    let report = assess_proposal_round(&outside).unwrap();
    assert!(!report.disposition.claims_independent_review());
    match &report.disposition {
        ProposalRoundDisposition::Blocked { findings } => {
            assert_eq!(
                findings,
                &vec![IsolationFinding::UnauthorizedRetrieval {
                    reviewer: reviewer_id,
                    locator: "https://unauthorized.example/notes".into(),
                }]
            );
        }
        other => panic!("disposition was {other:?}"),
    }

    let mut revision = round_with(vec![reviewer(ALPHA_ANSWER)]);
    let reviewer_id = revision.reviewers[0].reviewer;
    revision.reviewers[0].submissions[0].citations[0].revision = Some("other".into());
    let report = assess_proposal_round(&revision).unwrap();
    match &report.disposition {
        ProposalRoundDisposition::Blocked { findings } => {
            assert_eq!(
                findings,
                &vec![IsolationFinding::UnauthorizedRetrieval {
                    reviewer: reviewer_id,
                    locator: SOURCE.into(),
                }]
            );
        }
        other => panic!("disposition was {other:?}"),
    }
}

#[test]
fn unverifiable_isolation_cannot_claim_independent_review() {
    let mut host = round_with(vec![reviewer(ALPHA_ANSWER)]);
    let reviewer_id = host.reviewers[0].reviewer;
    host.reviewers[0].limits.attestation = IsolationAttestation::Unverifiable {
        limit: "  host cannot prove the prompt  ".into(),
    };
    let report = assess_proposal_round(&host).unwrap();
    assert!(!report.disposition.claims_independent_review());
    assert!(!matches!(
        report.disposition,
        ProposalRoundDisposition::Independent {}
    ));
    match &report.disposition {
        ProposalRoundDisposition::Reroute { findings } => {
            assert_eq!(
                findings,
                &vec![IsolationFinding::UnverifiableIsolation {
                    reviewer: reviewer_id,
                    limit: "host cannot prove the prompt".into(),
                }]
            );
        }
        other => panic!("disposition was {other:?}"),
    }

    let mut author = round_with(vec![reviewer(ALPHA_ANSWER)]);
    author.reviewers[0].limits.author_context = AuthorContextPolicy::Unverifiable;
    let report = assess_proposal_round(&author).unwrap();
    assert!(!report.disposition.claims_independent_review());
    assert!(matches!(
        report.disposition,
        ProposalRoundDisposition::Reroute { .. }
    ));
}

#[test]
fn rejects_private_reasoning_fields() {
    let round = independent_round();
    let report = assess_proposal_round(&round).unwrap();
    let round_wire = serde_json::to_value(&round).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    assert_no_private_keys(&round_wire);
    assert_no_private_keys(&report_wire);
    reject_unknown::<ProposalRound>(&round_wire);
    reject_unknown::<ProposalRoundReport>(&report_wire);
    reject_unknown::<arma_domain::SealedProposalContext>(&report_wire["contexts"][0]);
    reject_unknown::<IsolationLimits>(&round_wire["reviewers"][0]["limits"]);
    reject_unknown::<IsolationAttestation>(&round_wire["reviewers"][0]["limits"]["attestation"]);
}

fn brief_canon(report: &ProposalRoundReport) -> BriefCanon {
    let brief = &report.contexts[0].brief;
    BriefCanon {
        criteria: brief
            .criteria
            .iter()
            .map(|criterion| BriefCriterionCanon {
                id: criterion.id.to_string(),
                statement: criterion.statement.clone(),
            })
            .collect(),
        decision_id: brief.decision_id.to_string(),
        question: brief.question.clone(),
    }
}

fn allowlist_canon(report: &ProposalRoundReport) -> AllowlistCanon {
    AllowlistCanon {
        sources: report.contexts[0]
            .allowlist
            .sources
            .iter()
            .map(|source| AllowlistSourceCanon {
                digest_hex: None,
                locator: source.locator.clone(),
                revision: source.revision.clone(),
            })
            .collect(),
    }
}

fn assert_no_private_keys(value: &serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_private_keys(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                assert!(!PRIVATE_KEYS.contains(&key.as_str()), "{key}");
                assert_no_private_keys(child);
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

fn reject_unknown<T: serde::de::DeserializeOwned>(wire: &serde_json::Value) {
    let mut edited = wire.clone();
    let object = edited.as_object_mut().expect("object");
    object.insert(
        "chain_of_thought".into(),
        serde_json::Value::String("hidden".into()),
    );
    assert!(serde_json::from_value::<T>(edited).is_err());
}
