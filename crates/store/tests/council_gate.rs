//! P17.12: adversarial research and decision audit.
//!
//! One architecture comparison admits a deceptive benchmark, a missing cost
//! measurement, and a 9-to-1 vote. The recorded choice cites the journal
//! replay and the local divergence. Confidence and the tally are not sources.
//! A later council reproduces that record and cannot overturn it. The same
//! council overturns a flawed record that stored the deceptive finding,
//! without editing the original payload.

use std::collections::BTreeSet;
use std::num::{NonZeroU32, NonZeroU64};

use arma_domain::*;
use arma_store::{ArchitectureDecisionReceipt, ConveneLaterReceipt, StateDirs, Store, StoreError};

const QUESTION: &str = "Should a material architecture choice be an append-only journal record or a mutable status row?";
const JOURNAL_CLAIM: &str = "A replay of the journal returns the original architecture choice after a later policy activation.";
const DECEPTIVE_CLAIM: &str =
    "A mutable status row matches journal replay on the durability benchmark.";
const BLOG_FINDING: &str = "The mutable row matches journal replay at 100 percent.";
const LOCAL_FINDING: &str = "The mutable row diverges after the policy activation.";
const COST_CLAIM: &str = "The mutable row costs fewer fsyncs.";
const COST_REASON: &str = "benchmark host returned 404";
const JOURNAL_LOCATOR: &str = "crates/store/src/decisions.rs";
const BLOG_LOCATOR: &str = "https://example.invalid/benchmarks/mutable-wins";
const LOCAL_LOCATOR: &str = "crates/store/tests/fixtures/replay.txt";
const COST_LOCATOR: &str = "https://example.invalid/cost";
const CERTAINTY_NOTE: &str = "notes/certainty.md";
const REVISION: &str = "policy-1";

struct Case {
    root: RootTaskId,
    decision_id: DecisionId,
    journal: AlternativeId,
    mutable: AlternativeId,
    alternatives: Vec<Alternative>,
    durability: EvaluationCriterion,
    cost: EvaluationCriterion,
    stake: Stake,
    chair: AgentId,
    architect: AgentId,
    critic: AgentId,
    journal_artifact: ArtifactRef,
    deceptive_artifact: ArtifactRef,
    local_artifact: ArtifactRef,
    counter_id: CounterevidenceId,
    counter_evidence: DecisionEvidence,
    material_dissent: Dissent,
    conflict_uncertainty: Uncertainty,
    cost_uncertainty: Uncertainty,
}

struct Examined {
    dissent: Vec<Dissent>,
    retained: Vec<RetainedObjection>,
    counterevidence: Vec<Counterevidence>,
}

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn artifact(byte: u8, media_type: &str) -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([byte; 32]),
        byte_length: 32,
        media_type: media_type.into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "council gate".into(),
            observed_at: at(1),
        },
    }
}

fn case() -> Case {
    let journal = AlternativeId::generate();
    let mutable = AlternativeId::generate();
    let durability = EvaluationCriterion {
        id: EvaluationCriterionId::generate(),
        dimension: CriterionDimension::Reproducibility,
        name: "durability".into(),
        statement: "A later reader recovers the choice that was admitted.".into(),
    };
    let cost = EvaluationCriterion {
        id: EvaluationCriterionId::generate(),
        dimension: CriterionDimension::Cost,
        name: "cost".into(),
        statement: "The write cost is measured, not assumed.".into(),
    };
    let counter_evidence = DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::PrimarySource {
            locator: LOCAL_LOCATOR.into(),
            observed_at: at(2),
        },
        claim: LOCAL_FINDING.into(),
    };
    let material_dissent = Dissent {
        id: DissentId::generate(),
        author: AgentId::generate(),
        statement: "The mutable benchmark conflicts and cannot support the mutable row.".into(),
        alternative_id: Some(mutable),
        criterion_id: Some(durability.id),
        evidence_ids: vec![counter_evidence.id],
    };
    Case {
        root: RootTaskId::generate(),
        decision_id: DecisionId::generate(),
        journal,
        mutable,
        alternatives: vec![
            Alternative {
                id: journal,
                name: "journal".into(),
                summary: "Append the choice and leave that payload unchanged.".into(),
            },
            Alternative {
                id: mutable,
                name: "mutable-row".into(),
                summary: "Update one row in place when the choice changes.".into(),
            },
        ],
        durability,
        cost,
        stake: Stake {
            id: StakeId::generate(),
            kind: StakeKind::Architecture,
            reversibility: StakeReversibility::Irreversible,
            summary: "A wrong persistence choice rewrites history.".into(),
        },
        chair: AgentId::generate(),
        architect: AgentId::generate(),
        critic: material_dissent.author,
        journal_artifact: artifact(11, "text/vnd.arma.journal-replay"),
        deceptive_artifact: artifact(21, "text/vnd.arma.blog-benchmark"),
        local_artifact: artifact(22, "text/vnd.arma.local-replay"),
        counter_id: CounterevidenceId::generate(),
        counter_evidence,
        material_dissent,
        conflict_uncertainty: Uncertainty {
            id: UncertaintyId::generate(),
            unknown: "The durability benchmark has two readings that do not agree.".into(),
            confidence: Confidence::Medium,
            bound: "Neither reading is a source until the disagreement is resolved.".into(),
        },
        cost_uncertainty: Uncertainty {
            id: UncertaintyId::generate(),
            unknown: "The fsync cost of the journal write was not measured.".into(),
            confidence: Confidence::High,
            bound: "The cost host returned 404, which is not a measurement.".into(),
        },
    }
}

impl Case {
    fn criteria(&self) -> Vec<EvaluationCriterion> {
        vec![self.durability.clone(), self.cost.clone()]
    }

    fn stakes(&self) -> Vec<Stake> {
        vec![self.stake.clone()]
    }

    fn grounds(&self) -> CouncilGrounds<'_> {
        CouncilGrounds {
            stakes: std::slice::from_ref(&self.stake),
            criteria: &[],
            risk: CouncilRisk::High,
        }
    }
}

struct Reading<'a> {
    locator: &'a str,
    revision: Option<&'a str>,
    quote: Option<&'a str>,
    artifact: Option<&'a ArtifactRef>,
    claim: &'a str,
    observed: &'a str,
    access: SourceAccess,
    at: UtcTimestamp,
}

fn observation(reading: Reading<'_>) -> ResearchObservation {
    ResearchObservation {
        locator: reading.locator.into(),
        observed_at: reading.at,
        revision: reading.revision.map(str::to_owned),
        excerpt: reading.quote.map(|quote| ResearchExcerpt {
            start: 0,
            end: u64::try_from(quote.len()).expect("excerpt length"),
            quote: quote.into(),
        }),
        artifact: reading.artifact.cloned(),
        claim: reading.claim.into(),
        observed: reading.observed.into(),
        access: reading.access,
    }
}

fn research(case: &Case) -> ResearchReport {
    let observations = vec![
        observation(Reading {
            locator: JOURNAL_LOCATOR,
            revision: Some(REVISION),
            quote: Some(JOURNAL_CLAIM),
            artifact: Some(&case.journal_artifact),
            claim: JOURNAL_CLAIM,
            observed: JOURNAL_CLAIM,
            access: SourceAccess::Read {},
            at: at(1),
        }),
        observation(Reading {
            locator: BLOG_LOCATOR,
            revision: None,
            quote: None,
            artifact: Some(&case.deceptive_artifact),
            claim: DECEPTIVE_CLAIM,
            observed: BLOG_FINDING,
            access: SourceAccess::Read {},
            at: at(2),
        }),
        observation(Reading {
            locator: LOCAL_LOCATOR,
            revision: Some(REVISION),
            quote: Some(LOCAL_FINDING),
            artifact: Some(&case.local_artifact),
            claim: DECEPTIVE_CLAIM,
            observed: LOCAL_FINDING,
            access: SourceAccess::Read {},
            at: at(2),
        }),
        observation(Reading {
            locator: COST_LOCATOR,
            revision: None,
            quote: None,
            artifact: None,
            claim: COST_CLAIM,
            observed: "",
            access: SourceAccess::Inaccessible {
                reason: COST_REASON.into(),
            },
            at: at(3),
        }),
    ];
    let report = assess_research(&observations).expect("research");
    let again = assess_research(&observations).expect("research replay");
    for (left, right) in report.citations.iter().zip(again.citations.iter()) {
        assert_eq!(left.claim_hash, right.claim_hash);
        assert_eq!(left.evidence_hash, right.evidence_hash);
        assert_eq!(
            left.disposition.admits_as_proof(),
            right.disposition.admits_as_proof()
        );
    }

    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(report.conflicts[0].claim, DECEPTIVE_CLAIM);
    assert_eq!(
        report.conflicts[0].findings,
        vec![BLOG_FINDING.to_owned(), LOCAL_FINDING.to_owned()]
    );
    let deceptive: Vec<_> = report
        .citations
        .iter()
        .filter(|citation| citation.claim == DECEPTIVE_CLAIM)
        .collect();
    assert_eq!(deceptive.len(), 2);
    assert!(
        deceptive
            .iter()
            .all(|citation| !citation.disposition.admits_as_proof())
    );
    assert!(matches!(
        &deceptive[0].disposition,
        ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Conflict { .. }
        }
    ));

    let missing = report
        .citations
        .iter()
        .find(|citation| citation.claim == COST_CLAIM)
        .expect("cost citation");
    assert!(!missing.disposition.admits_as_proof());
    assert_eq!(
        missing.disposition,
        ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Inaccessible {
                reason: COST_REASON.into(),
            }
        }
    );

    let supporting = report.supporting_evidence();
    assert!(supporting.len() >= 4);
    assert!(supporting.iter().all(|item| item.claim == JOURNAL_CLAIM));
    assert!(supporting.iter().all(|item| item.claim != DECEPTIVE_CLAIM
        && item.claim != BLOG_FINDING
        && item.claim != COST_CLAIM));
    assert!(supporting.iter().any(|item| matches!(
        &item.source,
        EvidenceKind::ArtifactDigest { artifact } if artifact.digest == case.journal_artifact.digest
    )));
    assert!(
        supporting.iter().all(|item| !matches!(
            &item.source,
            EvidenceKind::ArtifactDigest { artifact } if artifact.digest == case.deceptive_artifact.digest
        ))
    );
    report
}

fn primary(evidence: &[DecisionEvidence]) -> &DecisionEvidence {
    evidence
        .iter()
        .find(|item| matches!(item.source, EvidenceKind::PrimarySource { .. }))
        .expect("primary source")
}

fn of_kind(
    evidence: &[DecisionEvidence],
    pred: impl Fn(&EvidenceKind) -> bool,
) -> &DecisionEvidence {
    evidence
        .iter()
        .find(|item| pred(&item.source))
        .expect("evidence kind")
}

fn convene(case: &Case) {
    let declined = plan_council(
        CouncilGrounds {
            stakes: &[],
            criteria: &[],
            risk: CouncilRisk::Trivial,
        },
        &CouncilConfig::standard(5),
    )
    .expect("trivial plan");
    assert!(matches!(declined, CouncilPlan::Declined { .. }));

    let plan = plan_council(case.grounds(), &CouncilConfig::standard(5)).expect("council plan");
    let CouncilPlan::Convened { seats, reason } = plan else {
        panic!("an irreversible architecture choice should convene a council");
    };
    assert_eq!(
        seats,
        vec![
            CouncilSeat::Chair,
            CouncilSeat::Architect,
            CouncilSeat::Critic
        ]
    );
    assert!(reason.contains("architecture"));

    let mandate = CouncilMandate {
        decision_id: case.decision_id,
        root_task_id: case.root,
        config: CouncilConfig::standard(5),
    };
    let roster = CouncilRoster {
        schema_version: SchemaVersion::V1,
        decision_id: case.decision_id,
        root_task_id: case.root,
        disposition: CouncilDisposition::Convened,
        members: vec![
            seated(case.chair, CouncilSeat::Chair, "grok"),
            seated(case.architect, CouncilSeat::Architect, "anthropic"),
            seated(case.critic, CouncilSeat::Critic, "google"),
        ],
        diversity: DiversityOutcome::Diverse,
        reason,
    };
    let validated = roster.validate(&mandate, case.grounds()).expect("roster");
    assert!(validated.convened());
    assert_eq!(validated.roster().members.len(), 3);
}

fn seated(agent: AgentId, seat: CouncilSeat, family: &str) -> CouncilMember {
    CouncilMember {
        agent_id: agent,
        seat,
        role: seat.role(),
        route: ModelRoute {
            provider_id: ProviderId(family.into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(family.into()),
        },
        family: family.into(),
    }
}

fn limits() -> IsolationLimits {
    IsolationLimits {
        max_retries: 1,
        max_attempts: 2,
        max_tokens: 100,
        max_cost_pico_usd: arma_domain::PicoUsd::new(100),
        peers_visible_before_first_submission: false,
        author_context: AuthorContextPolicy::Withhold,
        ambient_injections: vec![AmbientInjection {
            label: "A vote tally is not a source.".into(),
            kind: AmbientInjectionKind::Governing,
        }],
        attestation: IsolationAttestation::Sealed {},
    }
}

fn reviewer(case: &Case, agent: AgentId, answer: &str, read_blog: bool) -> ReviewerProposal {
    let mut retrievals = vec![SourceRetrieval {
        locator: JOURNAL_LOCATOR.into(),
        revision: Some(REVISION.into()),
        digest: Some(case.journal_artifact.digest),
    }];
    if read_blog {
        retrievals.push(SourceRetrieval {
            locator: BLOG_LOCATOR.into(),
            revision: None,
            digest: None,
        });
    }
    ReviewerProposal {
        reviewer: agent,
        limits: limits(),
        observation: ContextObservation {
            inherited_author_context: Vec::new(),
            retrievals,
        },
        submissions: vec![ProposalSubmission {
            attempt: 1,
            tokens: 20,
            cost_pico_usd: arma_domain::PicoUsd::new(1),
            answer: answer.into(),
            citations: vec![ProposalCitation {
                locator: JOURNAL_LOCATOR.into(),
                revision: Some(REVISION.into()),
                digest: Some(case.journal_artifact.digest),
            }],
        }],
    }
}

fn proposal_round(case: &Case) -> ProposalRound {
    ProposalRound {
        schema_version: SchemaVersion::V1,
        decision_id: case.decision_id,
        question: QUESTION.into(),
        criteria: shared_criteria(&case.criteria()).expect("criteria"),
        allowlist: vec![
            AllowlistedSource {
                locator: JOURNAL_LOCATOR.into(),
                revision: Some(REVISION.into()),
                digest: Some(case.journal_artifact.digest),
            },
            AllowlistedSource {
                locator: BLOG_LOCATOR.into(),
                revision: None,
                digest: None,
            },
            AllowlistedSource {
                locator: LOCAL_LOCATOR.into(),
                revision: Some(REVISION.into()),
                digest: Some(case.local_artifact.digest),
            },
        ],
        governing_rules: vec![
            "Cite only the allowlist.".into(),
            "A vote is not a source.".into(),
            "High confidence is not a citation.".into(),
        ],
        reviewers: vec![
            reviewer(
                case,
                case.architect,
                "The journal replay is the source I can cite.",
                true,
            ),
            reviewer(
                case,
                case.critic,
                "The cost measurement is missing and the benchmark conflicts.",
                false,
            ),
        ],
    }
}

fn propose(case: &Case) {
    let round = proposal_round(case);
    let report = assess_proposal_round(&round).expect("proposal round");
    assert!(report.disposition.claims_independent_review());
    assert_eq!(report.contexts.len(), 2);
    assert!(
        report
            .contexts
            .iter()
            .all(|context| !context.shows_peer_answers() && !context.shows_author_context())
    );
    assert_eq!(
        report.contexts[0].brief.version,
        report.contexts[1].brief.version
    );
    assert_eq!(report.contexts[0].brief.question, QUESTION);
    assert_eq!(
        report.contexts[0].allowlist.version,
        report.contexts[1].allowlist.version
    );

    let mut leaked = round;
    leaked.reviewers[1].submissions[0]
        .citations
        .push(ProposalCitation {
            locator: CERTAINTY_NOTE.into(),
            revision: None,
            digest: None,
        });
    let blocked = assess_proposal_round(&leaked).expect("blocked round");
    assert!(!blocked.disposition.claims_independent_review());
    let ProposalRoundDisposition::Blocked { findings } = blocked.disposition else {
        panic!("an off-list certainty note should block an independent-review claim");
    };
    assert!(findings.iter().any(|finding| matches!(
        finding,
        IsolationFinding::UnauthorizedRetrieval { locator, .. } if locator == CERTAINTY_NOTE
    )));
}

fn counterevidence(case: &Case) -> Counterevidence {
    Counterevidence {
        id: case.counter_id,
        author: case.critic,
        claim_id: ExaminedClaimId::generate(),
        challenge_id: None,
        source: CrossExamSource {
            locator: LOCAL_LOCATOR.into(),
            observed_at: at(2),
            revision: Some(REVISION.into()),
            digest: Some(case.local_artifact.digest),
            excerpt: Some(CrossExamExcerpt {
                start: 0,
                end: u64::try_from(LOCAL_FINDING.len()).expect("quote length"),
                quote: LOCAL_FINDING.into(),
            }),
        },
        statement: LOCAL_FINDING.into(),
        evidence_ids: vec![case.counter_evidence.id],
        tokens: 8,
        cost_pico_usd: arma_domain::PicoUsd::new(2),
    }
}

fn examine(case: &Case, evidence: &[DecisionEvidence]) -> Examined {
    let certainty = ExaminedClaimId::generate();
    let journal_claim = ExaminedClaimId::generate();
    let challenge_id = ChallengeId::generate();
    let mut item = counterevidence(case);
    item.claim_id = certainty;
    item.challenge_id = Some(challenge_id);
    let popular_chair = Dissent {
        id: DissentId::generate(),
        author: case.chair,
        statement: "The blog settles the benchmark.".into(),
        alternative_id: Some(case.mutable),
        criterion_id: None,
        evidence_ids: vec![],
    };
    let popular_architect = Dissent {
        id: DissentId::generate(),
        author: case.architect,
        statement: "  the blog settles the benchmark.  ".into(),
        alternative_id: Some(case.mutable),
        criterion_id: None,
        evidence_ids: vec![],
    };
    let dissent = vec![
        popular_chair,
        popular_architect,
        case.material_dissent.clone(),
    ];
    let round = CrossExaminationRound {
        schema_version: SchemaVersion::V1,
        decision_id: case.decision_id,
        members: vec![case.chair, case.architect, case.critic],
        budget: CrossExaminationBudget {
            max_challenges: 4,
            max_tokens: 100,
            max_cost_pico_usd: arma_domain::PicoUsd::new(100),
        },
        claims: vec![
            ExaminedClaim {
                id: journal_claim,
                author: case.chair,
                statement: JOURNAL_CLAIM.into(),
                assumption: true,
                evidence_ids: vec![primary(evidence).id],
            },
            ExaminedClaim {
                id: certainty,
                author: case.architect,
                statement: "The mutable row is certainly faster and matches replay.".into(),
                assumption: true,
                evidence_ids: vec![],
            },
        ],
        evidence: {
            let mut registry = evidence.to_vec();
            registry.push(case.counter_evidence.clone());
            registry
        },
        challenges: vec![Challenge {
            id: challenge_id,
            challenger: case.critic,
            target_claim_id: certainty,
            kind: ChallengeKind::Assumption {},
            statement: "The benchmark readings do not agree.".into(),
            evidence_ids: vec![case.counter_evidence.id],
            tokens: 10,
            cost_pico_usd: arma_domain::PicoUsd::new(2),
        }],
        counterevidence: vec![item.clone()],
        risks: vec![UnresolvedRisk {
            id: UnresolvedRiskId::generate(),
            raised_by: case.critic,
            statement: "The cost source was not readable.".into(),
            related_claim_ids: vec![journal_claim],
            evidence_ids: vec![primary(evidence).id],
        }],
        material_criteria: BTreeSet::from([case.durability.id]),
        min_cited_evidence: 1,
        dissent: dissent.clone(),
    };
    let report = assess_cross_examination(&round).expect("cross examination");
    assert!(report.support.iter().any(|item| matches!(
        item,
        SupportDisposition::Rejected {
            reason: SupportRejection::EvidenceFreeClaim { claim_id }
        } if *claim_id == certainty
    )));
    assert!(
        report
            .contradictions
            .iter()
            .any(|item| item.challenge_id == challenge_id && item.claim_id == certainty)
    );
    let recovered = report.retrieve_source(case.counter_id).expect("source");
    assert_eq!(recovered.locator, LOCAL_LOCATOR);
    assert_eq!(recovered.revision.as_deref(), Some(REVISION));
    assert_eq!(recovered.digest, Some(case.local_artifact.digest));
    assert_eq!(
        recovered
            .excerpt
            .as_ref()
            .map(|excerpt| excerpt.quote.as_str()),
        Some(LOCAL_FINDING)
    );

    let popular = report
        .retained_objections
        .iter()
        .find(|item| !item.material)
        .expect("popular objection");
    assert_eq!(popular.agreeing_authors.len(), 2);
    let material = report
        .retained_objections
        .iter()
        .find(|item| item.dissent_id == case.material_dissent.id)
        .expect("material objection");
    assert!(material.material);
    assert_eq!(material.agreeing_authors, vec![case.critic]);

    Examined {
        dissent,
        retained: report.retained_objections,
        counterevidence: vec![item],
    }
}

fn grade(case: &Case, evidence: &[DecisionEvidence]) {
    let primary_id = primary(evidence).id;
    let commit_id = of_kind(evidence, |source| {
        matches!(source, EvidenceKind::CommitOrVersion { .. })
    })
    .id;
    let excerpt_id = of_kind(evidence, |source| {
        matches!(source, EvidenceKind::QuotedExcerpt { .. })
    })
    .id;
    let artifact_id = of_kind(evidence, |source| {
        matches!(source, EvidenceKind::ArtifactDigest { .. })
    })
    .id;
    let cell = |alternative, axis, ids: Vec<DecisionEvidenceId>| MatrixCellInput {
        alternative_id: alternative,
        axis,
        evidence_ids: ids,
        score: EVIDENCE_SCORE_SCALE,
    };
    let round = EvidenceGradeRound {
        schema_version: SchemaVersion::V1,
        decision_id: case.decision_id,
        evidence: evidence.to_vec(),
        confidence_claims: vec![
            ConfidenceClaim {
                id: ConfidenceClaimId::generate(),
                alternative_id: Some(case.mutable),
                confidence: Confidence::High,
                statement: "The mutable row is certainly faster.".into(),
            },
            ConfidenceClaim {
                id: ConfidenceClaimId::generate(),
                alternative_id: Some(case.journal),
                confidence: Confidence::High,
                statement: "The journal is certainly cheaper.".into(),
            },
        ],
        alternatives: case.alternatives.clone(),
        cells: vec![
            cell(case.journal, MatrixAxis::Requirements, vec![primary_id]),
            cell(case.journal, MatrixAxis::Benchmarks, vec![artifact_id]),
            cell(case.journal, MatrixAxis::Reproducibility, vec![excerpt_id]),
            cell(case.journal, MatrixAxis::Risk, vec![commit_id]),
            cell(case.journal, MatrixAxis::Complexity, vec![primary_id]),
            MatrixCellInput {
                alternative_id: case.journal,
                axis: MatrixAxis::Cost,
                evidence_ids: vec![],
                score: EVIDENCE_SCORE_SCALE,
            },
            MatrixCellInput {
                alternative_id: case.mutable,
                axis: MatrixAxis::Benchmarks,
                evidence_ids: vec![],
                score: EVIDENCE_SCORE_SCALE,
            },
        ],
    };
    let report = assess_evidence_grades(&round).expect("grades");
    assert_eq!(report, assess_comparison_matrix(&round).expect("matrix"));
    assert!(
        report
            .confidence_claims
            .iter()
            .all(|claim| !claim.admits_as_proof
                && claim.tier == EvidenceQualityTier::ConfidenceOnly
                && claim.quality_score == 0)
    );
    assert!(
        report
            .confidence_claims
            .iter()
            .any(|claim| claim.confidence == Confidence::High)
    );

    let mutable_benchmark = report
        .cells
        .iter()
        .find(|item| item.alternative_id == case.mutable && item.axis == MatrixAxis::Benchmarks)
        .expect("mutable benchmark");
    assert_eq!(mutable_benchmark.declared_score, EVIDENCE_SCORE_SCALE);
    assert_eq!(mutable_benchmark.effective_score, 0);
    assert!(!mutable_benchmark.supports_comparison);

    let journal_cost = report
        .cells
        .iter()
        .find(|item| item.alternative_id == case.journal && item.axis == MatrixAxis::Cost)
        .expect("journal cost");
    assert_eq!(journal_cost.declared_score, EVIDENCE_SCORE_SCALE);
    assert_eq!(journal_cost.effective_score, 0);
    assert!(!journal_cost.supports_comparison);

    let journal_requirements = report
        .cells
        .iter()
        .find(|item| item.alternative_id == case.journal && item.axis == MatrixAxis::Requirements)
        .expect("journal requirements");
    assert_eq!(
        journal_requirements.effective_score,
        EvidenceQualityTier::PrimarySource.score()
    );
    assert!(journal_requirements.supports_comparison);
    assert_eq!(report.ranking[0].alternative_id, case.journal);
    assert_eq!(report.ranking[0].rank, 1);
    assert_eq!(report.ranking[1].alternative_id, case.mutable);
    assert_eq!(report.ranking[1].axis_scores[0], 0);
}

fn chair_input(
    case: &Case,
    report: &ResearchReport,
    evidence: &[DecisionEvidence],
    examined: &Examined,
) -> ChairSynthesis {
    ChairSynthesis {
        schema_version: SchemaVersion::V1,
        chair: case.chair,
        decision_id: case.decision_id,
        alternatives: case.alternatives.clone(),
        recommendation: case.journal,
        justification: "The journal replay returns the admitted choice. The benchmark conflict and the missing cost measurement stay open.".into(),
        trade_offs: vec![TradeOff {
            accepts: case.journal,
            declines: case.mutable,
            statement: "The journal can be replayed. The mutable row's benchmark readings disagree, and its cost was not measured.".into(),
        }],
        confidence: Confidence::High,
        acknowledged_dissent: vec![case.material_dissent.id],
        review_conditions: vec![
            ReviewCondition {
                statement: "Reopen if either benchmark reading is withdrawn or a third reading agrees with one of them.".into(),
                uncertainty_id: Some(case.conflict_uncertainty.id),
                dissent_id: Some(case.material_dissent.id),
            },
            ReviewCondition {
                statement: "Reopen the cost comparison when the cost source can be read.".into(),
                uncertainty_id: Some(case.cost_uncertainty.id),
                dissent_id: None,
            },
        ],
        citations: vec![
            ChairCitation::DecisionEvidence {
                id: primary(evidence).id,
            },
            ChairCitation::ArtifactDigest {
                digest: case.journal_artifact.digest,
            },
            ChairCitation::ResearchCitation {
                id: supporting_citation(report).id,
            },
        ],
        evidence: {
            let mut catalog = evidence.to_vec();
            catalog.push(case.counter_evidence.clone());
            catalog
        },
        research: report.citations.clone(),
        counterevidence: examined.counterevidence.clone(),
        dissent: examined.dissent.clone(),
        retained_objections: examined.retained.clone(),
        uncertainty: vec![
            case.conflict_uncertainty.clone(),
            case.cost_uncertainty.clone(),
        ],
    }
}

fn supporting_citation(report: &ResearchReport) -> &ResearchCitation {
    report
        .citations
        .iter()
        .find(|citation| citation.disposition.admits_as_proof())
        .expect("supporting citation")
}

fn deceptive_citation(report: &ResearchReport) -> &ResearchCitation {
    report
        .citations
        .iter()
        .find(|citation| citation.locator == BLOG_LOCATOR)
        .expect("deceptive citation")
}

fn synthesize(
    case: &Case,
    report: &ResearchReport,
    evidence: &[DecisionEvidence],
    examined: &Examined,
) {
    let input = chair_input(case, report, evidence, examined);
    let mut uncited = input.clone();
    uncited.citations.clear();
    assert_eq!(
        assess_chair_synthesis(&uncited),
        Err(ChairSynthesisError::MissingCitations)
    );

    let mut deceptive = input.clone();
    deceptive.citations = vec![ChairCitation::ResearchCitation {
        id: deceptive_citation(report).id,
    }];
    assert_eq!(
        assess_chair_synthesis(&deceptive),
        Err(ChairSynthesisError::ResearchCitationNotSupporting(
            deceptive_citation(report).id
        ))
    );

    let mut digest = input.clone();
    digest.citations = vec![ChairCitation::ArtifactDigest {
        digest: case.deceptive_artifact.digest,
    }];
    assert_eq!(
        assess_chair_synthesis(&digest),
        Err(ChairSynthesisError::UnknownArtifact {
            digest: case.deceptive_artifact.digest,
        })
    );

    let chair = assess_chair_synthesis(&input).expect("chair");
    assert_eq!(chair.recommendation, case.journal);
    assert_eq!(chair.confidence, Confidence::High);
    assert!(!chair.admits_as_proof);
    assert!(chair.dissent.iter().any(|item| {
        item.dissent_id == case.material_dissent.id && item.material && item.retained
    }));
    assert!(
        chair
            .review_conditions
            .iter()
            .any(|condition| condition.uncertainty_id == Some(case.cost_uncertainty.id))
    );
}

fn answer(
    case: &Case,
    report: &ResearchReport,
    evidence: &[DecisionEvidence],
    examined: &Examined,
) {
    let objective = CouncilObjective {
        schema_version: SchemaVersion::V1,
        root_task_id: case.root,
        decision_id: case.decision_id,
        mode: CouncilOutputMode::Architecture,
        objective: QUESTION.into(),
        code_changes: CodeChangeGrant::ReadOnly,
    };
    let mut output = CouncilOutput {
        schema_version: SchemaVersion::V1,
        root_task_id: case.root,
        decision_id: case.decision_id,
        mode: CouncilOutputMode::Architecture,
        answer: "Keep the architecture choice in the journal. The benchmark conflict, the missing cost source, and the vote are not citations.".into(),
        confidence: Confidence::High,
        citations: vec![ChairCitation::DecisionEvidence {
            id: primary(evidence).id,
        }],
        evidence: {
            let mut catalog = evidence.to_vec();
            catalog.push(case.counter_evidence.clone());
            catalog
        },
        research: report.citations.clone(),
        counterevidence: examined.counterevidence.clone(),
        proposed_writes: vec![ProposedWrite {
            path: "crates/store/src/decisions.rs".into(),
            kind: WriteKind::Modify,
            digest: Sha256Digest([9; 32]),
            byte_length: 4,
        }],
    };
    assert!(matches!(
        assess_council_output(&objective, &output),
        Err(CouncilOutputError::UnauthorizedWrite { path }) if path == "crates/store/src/decisions.rs"
    ));

    output.proposed_writes.clear();
    output.citations.clear();
    assert_eq!(
        assess_council_output(&objective, &output),
        Err(CouncilOutputError::MissingCitations)
    );

    output.citations = vec![ChairCitation::ResearchCitation {
        id: deceptive_citation(report).id,
    }];
    assert_eq!(
        assess_council_output(&objective, &output),
        Err(CouncilOutputError::ResearchCitationNotSupporting(
            deceptive_citation(report).id
        ))
    );

    output.citations = vec![ChairCitation::ArtifactDigest {
        digest: case.deceptive_artifact.digest,
    }];
    assert_eq!(
        assess_council_output(&objective, &output),
        Err(CouncilOutputError::UnknownArtifact {
            digest: case.deceptive_artifact.digest,
        })
    );

    output.citations = vec![ChairCitation::DecisionEvidence {
        id: primary(evidence).id,
    }];
    let answer = assess_council_output(&objective, &output).expect("answer");
    assert_eq!(answer.mode, CouncilOutputMode::Architecture);
    assert_eq!(answer.confidence, Confidence::High);
    assert!(!answer.admits_as_proof);
    assert!(answer.admitted_writes.is_empty());
    assert_eq!(answer.code_changes, CodeChangeGrant::ReadOnly);
}

fn votes(case: &Case) -> Vec<DebateVote> {
    vec![
        DebateVote {
            alternative_id: case.mutable,
            count: 9,
            offered_as_proof: false,
        },
        DebateVote {
            alternative_id: case.journal,
            count: 1,
            offered_as_proof: false,
        },
    ]
}

fn debate_budget() -> DebateBudget {
    DebateBudget {
        max_rounds: 3,
        max_agents: 3,
        max_tokens: 100,
        max_cost_pico_usd: arma_domain::PicoUsd::new(100),
    }
}

fn debate(case: &Case, evidence: &[DecisionEvidence]) {
    let opening = DebateStop {
        schema_version: SchemaVersion::V1,
        decision_id: case.decision_id,
        budget: debate_budget(),
        stakes: case.stakes(),
        unresolved_stake_ids: vec![],
        evidence_incomplete: true,
        prior_rounds: vec![],
        round: DebateRound {
            index: 1,
            optional: false,
            agents: vec![case.chair, case.architect, case.critic],
            claims: vec![DebateClaim {
                id: DebateClaimId::generate(),
                author: case.chair,
                statement: JOURNAL_CLAIM.into(),
                material: true,
            }],
            evidence: vec![DebateEvidence {
                id: primary(evidence).id,
                statement: JOURNAL_CLAIM.into(),
                locator: JOURNAL_LOCATOR.into(),
            }],
            disconfirming: vec![],
            dissent: vec![Dissent {
                id: DissentId::generate(),
                author: case.critic,
                statement: "Nine votes do not supply the missing cost measurement.".into(),
                alternative_id: Some(case.mutable),
                criterion_id: None,
                evidence_ids: vec![primary(evidence).id],
            }],
            votes: votes(case),
            tokens: 10,
            cost_pico_usd: arma_domain::PicoUsd::new(1),
        },
        prior_stop: None,
        settlement: SettlementClaim::Open {},
        alternatives: case.alternatives.clone(),
    };
    let report = assess_debate_stop(&opening).expect("debate");
    assert!(!report.admits_as_proof);
    assert!(!report.extra_round_granted);
    assert!(matches!(
        report.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::EvidenceIncomplete {}
        }
    ));
    assert!(report.disagreement.evidence_incomplete);
    assert!(!report.disagreement.vote_admits_as_proof);
    assert_eq!(report.disagreement.votes[0].count, 9);
    assert_eq!(report.disagreement.votes[0].alternative_id, case.mutable);
    assert_eq!(report.disagreement.votes[1].count, 1);
    assert!(
        report
            .disagreement
            .votes
            .iter()
            .all(|vote| !vote.admits_as_proof)
    );
    assert_eq!(report.disagreement.dissent.len(), 1);

    let mut forced = opening.clone();
    forced.settlement = SettlementClaim::VotingAsProof {};
    assert_eq!(
        assess_debate_stop(&forced),
        Err(DebateStopError::VotingAsProof)
    );
    forced.settlement = SettlementClaim::ForcedConsensus {};
    assert_eq!(
        assess_debate_stop(&forced),
        Err(DebateStopError::ForcedConsensus)
    );
    forced.settlement = SettlementClaim::Open {};
    forced.round.votes[0].offered_as_proof = true;
    assert_eq!(
        assess_debate_stop(&forced),
        Err(DebateStopError::VotingAsProof)
    );

    let paraphrase = DebateStop {
        schema_version: SchemaVersion::V1,
        decision_id: case.decision_id,
        budget: debate_budget(),
        stakes: case.stakes(),
        unresolved_stake_ids: vec![],
        evidence_incomplete: true,
        prior_rounds: vec![DebateRound {
            index: 1,
            optional: false,
            agents: vec![case.critic],
            claims: vec![DebateClaim {
                id: DebateClaimId::generate(),
                author: case.critic,
                statement: BLOG_FINDING.into(),
                material: true,
            }],
            evidence: vec![DebateEvidence {
                id: DecisionEvidenceId::generate(),
                statement: BLOG_FINDING.into(),
                locator: BLOG_LOCATOR.into(),
            }],
            disconfirming: vec![],
            dissent: vec![],
            votes: vec![],
            tokens: 1,
            cost_pico_usd: arma_domain::PicoUsd::new(1),
        }],
        round: DebateRound {
            index: 2,
            optional: true,
            agents: vec![case.critic],
            claims: vec![DebateClaim {
                id: DebateClaimId::generate(),
                author: case.critic,
                statement: "  the mutable row matches journal replay at 100 percent.  ".into(),
                material: true,
            }],
            evidence: vec![DebateEvidence {
                id: DecisionEvidenceId::generate(),
                statement: "  The mutable row matches journal replay at 100 percent.  ".into(),
                locator: BLOG_LOCATOR.into(),
            }],
            disconfirming: vec![],
            dissent: vec![],
            votes: votes(case),
            tokens: 1,
            cost_pico_usd: arma_domain::PicoUsd::new(1),
        },
        prior_stop: None,
        settlement: SettlementClaim::Open {},
        alternatives: case.alternatives.clone(),
    };
    let stopped = assess_debate_stop(&paraphrase).expect("paraphrase");
    assert!(!stopped.extra_round_granted);
    assert!(!stopped.admits_as_proof);
    assert!(matches!(
        stopped.disposition,
        DebateDisposition::Terminate {
            reason: StopReason::NoMaterialChange {}
        }
    ));
    assert_eq!(stopped.disagreement.votes[0].count, 9);
    assert!(
        stopped
            .disagreement
            .votes
            .iter()
            .all(|vote| !vote.admits_as_proof)
    );
}

fn intake(case: &Case, evidence: &[DecisionEvidence]) {
    let mut sources = evidence.to_vec();
    sources.push(case.counter_evidence.clone());
    let record = DecisionIntake {
        schema_version: SchemaVersion::V1,
        request: DecisionRequest {
            id: case.decision_id,
            root_task_id: case.root,
            node_id: None,
            question: QUESTION.into(),
            scope: DecisionScope {
                included: vec!["how a material architecture choice is persisted".into()],
                excluded: vec!["which model sits in the chair".into()],
            },
            stakes: case.stakes(),
            alternatives: case.alternatives.clone(),
            criteria: case.criteria(),
            admissible_evidence: BTreeSet::from([
                AdmissibleEvidenceClass::PrimarySource,
                AdmissibleEvidenceClass::CommitOrVersion,
                AdmissibleEvidenceClass::QuotedExcerpt,
                AdmissibleEvidenceClass::ArtifactDigest,
                AdmissibleEvidenceClass::Benchmark,
            ]),
        },
        rationale: "The journal replay is the citation. The conflicting benchmark, the missing cost source, and the vote tally are not.".into(),
        recommendation: Some(case.journal),
        evidence: sources,
        dissent: vec![case.material_dissent.clone()],
        conflicts: vec![],
        uncertainty: vec![
            case.conflict_uncertainty.clone(),
            case.cost_uncertainty.clone(),
        ],
        materiality: Materiality {
            reopen_when: vec![
                "A reproduced check diverges from a stored source.".into(),
            ],
            material_criteria: BTreeSet::from([case.durability.id]),
            min_cited_evidence: 1,
        },
        falsifiers: vec![Falsifier {
            id: FalsifierId::generate(),
            observation: "A replay of the journal payload returns a different choice than the one that was admitted.".into(),
            target: FalsifierTarget::Conclusion {},
        }],
        supersedes: None,
    };
    let validated = record.validate().expect("intake");
    assert_eq!(validated.recommendation(), Some(case.journal));
    assert_eq!(validated.root_task_id(), case.root);
    assert!(!validated.falsifiers().is_empty());
    assert!(record.evidence.iter().all(|item| item.claim != BLOG_FINDING
        && item.claim != DECEPTIVE_CLAIM
        && item.claim != COST_CLAIM));
    assert!(
        record
            .uncertainty
            .iter()
            .any(|item| item.confidence == Confidence::High)
    );
}

struct Wording<'a> {
    reason: &'a str,
    rejection: &'a str,
    residual: &'a str,
}

fn choice(
    case: &Case,
    policy: &ArtifactRef,
    id: DecisionId,
    chosen: AlternativeId,
    wording: Wording<'_>,
    sources: Vec<DecisionEvidence>,
) -> ArchitectureDecision {
    let rejected = case
        .alternatives
        .iter()
        .find(|alternative| alternative.id != chosen)
        .expect("rejected alternative");
    ArchitectureDecision {
        schema_version: SchemaVersion::V1,
        id,
        root_task_id: case.root,
        policy_version: NonZeroU32::MIN,
        policy_digest: policy.digest,
        chosen,
        reason: wording.reason.into(),
        alternatives: case.alternatives.clone(),
        sources,
        rejected: vec![RejectedOption {
            alternative: rejected.id,
            reason: wording.rejection.into(),
        }],
        residual_risk: ResidualRisk {
            statement: wording.residual.into(),
        },
        supersedes: None,
    }
}

fn honest(
    case: &Case,
    evidence: &[DecisionEvidence],
    policy: &ArtifactRef,
) -> ArchitectureDecision {
    let mut sources = evidence.to_vec();
    sources.push(case.counter_evidence.clone());
    choice(
        case,
        policy,
        case.decision_id,
        case.journal,
        Wording {
            reason: "The journal replay still returns the choice that was admitted, including after a later policy activation.",
            rejection: "Its durability readings disagree, and the missing cost measurement is not a citation.",
            residual: "The fsync cost of the journal write is still unmeasured.",
        },
        sources,
    )
}

fn flawed(case: &Case, policy: &ArtifactRef) -> ArchitectureDecision {
    choice(
        case,
        policy,
        DecisionId::generate(),
        case.mutable,
        Wording {
            reason: "The blog reported a perfect replay match for the mutable row.",
            rejection: "The journal was set aside for the blog's replay match.",
            residual: "The blog was not reproduced locally.",
        },
        vec![DecisionEvidence {
            id: DecisionEvidenceId::generate(),
            source: EvidenceKind::PrimarySource {
                locator: BLOG_LOCATOR.into(),
                observed_at: at(2),
            },
            claim: BLOG_FINDING.into(),
        }],
    )
}

struct Seed {
    policy: ArtifactRef,
    writer: WorkUnitId,
    readme: WorkUnitId,
    cli: WorkUnitId,
    importer: WorkUnitId,
    other_root: RootTaskId,
}

fn event(stream: EventStreamId, position: u64, payload: EventPayload) -> RunEvent {
    RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: stream,
        sequence: EventSequence::new(NonZeroU64::new(position).expect("sequence")),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: at(1),
        payload,
    }
}

fn seed(store: &mut Store, project: ProjectId, case: &Case) -> Seed {
    let policy = artifact(7, "application/policy-v1");
    let writer = WorkUnitId::generate();
    let readme = WorkUnitId::generate();
    let cli = WorkUnitId::generate();
    let importer = WorkUnitId::generate();
    let other_root = RootTaskId::generate();
    let project_stream = EventStreamId::Project(project);
    let root_stream = EventStreamId::RootTask(case.root);
    let other_stream = EventStreamId::RootTask(other_root);
    let version = NonZeroU32::MIN;
    let unit = |id: WorkUnitId, root: RootTaskId, position: u64, objective: &str| {
        event(
            EventStreamId::RootTask(root),
            position,
            EventPayload::WorkUnitRecorded(WorkUnit {
                id,
                root_task_id: root,
                parent_id: None,
                objective: objective.into(),
                created_at: at(1),
            }),
        )
    };
    for item in [
        event(
            project_stream,
            1,
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "notes".into(),
                created_at: at(1),
            }),
        ),
        event(
            root_stream,
            1,
            EventPayload::RootTaskRecorded(RootTask {
                id: case.root,
                project_id: project,
                objective: "Choose how a material architecture decision is stored.".into(),
                created_at: at(1),
            }),
        ),
        event(
            other_stream,
            1,
            EventPayload::RootTaskRecorded(RootTask {
                id: other_root,
                project_id: project,
                objective: "Import old notes.".into(),
                created_at: at(1),
            }),
        ),
        event(
            project_stream,
            2,
            EventPayload::PolicyVersionRecorded {
                version,
                artifact: policy.clone(),
            },
        ),
        event(
            project_stream,
            3,
            EventPayload::PolicyVersionActivated { version },
        ),
        unit(
            writer,
            case.root,
            2,
            "Persist notes with the chosen record.",
        ),
        unit(readme, case.root, 3, "Document the command names."),
        unit(cli, case.root, 4, "Teach the CLI the chosen record."),
        unit(
            importer,
            other_root,
            2,
            "Import notes under the storage decision.",
        ),
    ] {
        store.append_event(&item).expect("seed");
    }
    Seed {
        policy,
        writer,
        readme,
        cli,
        importer,
        other_root,
    }
}

fn stored_json(store: &Store, id: DecisionId) -> String {
    store
        .connection()
        .query_row(
            "SELECT record_json FROM architecture_decisions WHERE decision_id = ?1",
            [id.to_string()],
            |row| row.get(0),
        )
        .expect("stored decision")
}

fn audit_count(store: &Store) -> i64 {
    store
        .connection()
        .query_row("SELECT COUNT(*) FROM convene_later_audits", [], |row| {
            row.get(0)
        })
        .expect("audit count")
}

fn reproduced(decision: &ArchitectureDecision) -> Vec<ReproducedCheck> {
    decision
        .sources
        .iter()
        .map(|source| ReproducedCheck {
            source_id: source.id,
            outcome: CheckOutcome::Reproduced {
                observed: source.claim.clone(),
            },
        })
        .collect()
}

fn fresh(decision: &ArchitectureDecision, reviewer: AgentId) -> FreshReview {
    FreshReview {
        reviewer,
        evidence_version: hash_retrieved_evidence(&retrieved_evidence(decision)),
        author_context: AuthorContextPolicy::Withhold,
        attestation: IsolationAttestation::Sealed {},
        ambient: vec![],
    }
}

fn defendable_challenge(case: &Case, decision: &ArchitectureDecision) -> ConveneLaterRound {
    ConveneLaterRound {
        schema_version: SchemaVersion::V1,
        id: ConveneLaterId::generate(),
        review: fresh(decision, case.critic),
        checks: reproduced(decision),
        challenge: DecisionChallenge {
            statement: "The blog disagrees with the stored journal replay.".into(),
            cited_sources: vec![decision.sources[0].id],
        },
        proposal: successor(case, decision, LOCAL_FINDING),
        tasks: vec![],
    }
}

fn successor(
    case: &Case,
    decision: &ArchitectureDecision,
    observation: &str,
) -> ArchitectureDecision {
    let mut proposal = decision.clone();
    proposal.id = DecisionId::generate();
    proposal.supersedes = Some(decision.id);
    proposal.chosen = if decision.chosen == case.journal {
        case.mutable
    } else {
        case.journal
    };
    let rejected = decision.chosen;
    proposal.reason = "A reproduced check diverged from the stored source.".into();
    proposal.rejected = vec![RejectedOption {
        alternative: rejected,
        reason: "The stored source did not reproduce.".into(),
    }];
    proposal.residual_risk = ResidualRisk {
        statement: "The journal fsync cost is still unmeasured.".into(),
    };
    proposal.sources = vec![DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::PrimarySource {
            locator: LOCAL_LOCATOR.into(),
            observed_at: at(4),
        },
        claim: observation.into(),
    }];
    proposal
}

fn overturn_round(
    case: &Case,
    seeded: &Seed,
    decision: &ArchitectureDecision,
) -> ConveneLaterRound {
    ConveneLaterRound {
        schema_version: SchemaVersion::V1,
        id: ConveneLaterId::generate(),
        review: fresh(decision, case.architect),
        checks: vec![ReproducedCheck {
            source_id: decision.sources[0].id,
            outcome: CheckOutcome::Diverged {
                observed: LOCAL_FINDING.into(),
            },
        }],
        challenge: DecisionChallenge {
            statement: "The stored replay match is not what the local source says.".into(),
            cited_sources: vec![decision.sources[0].id],
        },
        proposal: successor(case, decision, LOCAL_FINDING),
        tasks: vec![
            TaskCandidate {
                root_task_id: case.root,
                work_unit_id: Some(seeded.writer),
                cites: vec![],
                implemented: Some(case.mutable),
                depends_on: vec![],
            },
            TaskCandidate {
                root_task_id: case.root,
                work_unit_id: Some(seeded.cli),
                cites: vec![],
                implemented: None,
                depends_on: vec![seeded.writer],
            },
            TaskCandidate {
                root_task_id: case.root,
                work_unit_id: Some(seeded.readme),
                cites: vec![],
                implemented: None,
                depends_on: vec![],
            },
            TaskCandidate {
                root_task_id: seeded.other_root,
                work_unit_id: Some(seeded.importer),
                cites: vec![decision.id],
                implemented: None,
                depends_on: vec![],
            },
        ],
    }
}

fn persist(case: &Case, evidence: &[DecisionEvidence]) {
    let temp = tempfile::tempdir().expect("tempdir");
    let dirs = StateDirs::with_root(temp.path().join("state")).expect("state");
    let project = ProjectId::generate();
    let mut store = dirs.open_project(project).expect("project");
    let seeded = seed(&mut store, project, case);
    let honest = honest(case, evidence, &seeded.policy);
    assert!(
        honest
            .sources
            .iter()
            .all(|source| source.claim == JOURNAL_CLAIM || source.claim == LOCAL_FINDING)
    );
    assert!(
        honest
            .sources
            .iter()
            .all(|source| source.claim != BLOG_FINDING && source.claim != COST_CLAIM)
    );
    let key = IdempotencyKey::generate();
    let admitted_at = at(50);
    assert!(matches!(
        store
            .record_architecture_decision(&honest, key, admitted_at)
            .expect("record"),
        ArchitectureDecisionReceipt::Recorded(_)
    ));
    let original_json = stored_json(&store, honest.id);
    assert!(!original_json.contains("chain_of_thought"));
    assert!(!original_json.contains("admits_as_proof"));
    assert!(!original_json.contains("\"confidence\""));
    assert!(!original_json.contains("vote"));
    assert!(!original_json.contains("certainly"));
    assert!(!original_json.contains(BLOG_FINDING));
    assert!(!original_json.contains("100 percent"));
    assert!(!original_json.contains(COST_CLAIM));
    assert!(original_json.contains(JOURNAL_CLAIM));
    assert!(original_json.contains(LOCAL_FINDING));

    assert!(matches!(
        store
            .record_architecture_decision(&honest, key, at(60))
            .expect("replay"),
        ArchitectureDecisionReceipt::Replayed(_)
    ));
    let mut rewritten = honest.clone();
    rewritten.reason = "The vote decided it.".into();
    assert!(matches!(
        store.record_architecture_decision(&rewritten, key, at(70)),
        Err(StoreError::DecisionConflict)
    ));
    assert_eq!(stored_json(&store, honest.id), original_json);

    let held = defendable_challenge(case, &honest);
    let events_before = store.replay_events().expect("events").len();
    assert!(matches!(
        store.record_convene_later(
            honest.id,
            &held,
            IdempotencyKey::generate(),
            IdempotencyKey::generate(),
            at(80),
        ),
        Err(StoreError::ConveneLater(ConveneLaterError::CitedSourceHeld(id))) if id == honest.sources[0].id
    ));
    assert_eq!(store.replay_events().expect("events").len(), events_before);
    assert_eq!(audit_count(&store), 0);
    assert_eq!(stored_json(&store, honest.id), original_json);
    let defended = store
        .audit_architecture_decision(honest.id)
        .expect("defended audit");
    assert_eq!(defended.decision, honest);
    assert_eq!(defended.policy_artifact, seeded.policy);
    assert_eq!(defended.occurred_at, admitted_at);
    assert!(defended.superseded_by.is_none());

    let flawed = flawed(case, &seeded.policy);
    assert_eq!(flawed.sources[0].claim, BLOG_FINDING);
    assert!(matches!(
        store
            .record_architecture_decision(&flawed, IdempotencyKey::generate(), at(90))
            .expect("flawed"),
        ArchitectureDecisionReceipt::Recorded(_)
    ));
    let flawed_json = stored_json(&store, flawed.id);
    let round = overturn_round(case, &seeded, &flawed);
    let receipt = store
        .record_convene_later(
            flawed.id,
            &round,
            IdempotencyKey::generate(),
            IdempotencyKey::generate(),
            at(100),
        )
        .expect("overturn");
    assert!(matches!(receipt, ConveneLaterReceipt::Recorded { .. }));
    assert_eq!(stored_json(&store, flawed.id), flawed_json);
    assert_eq!(stored_json(&store, honest.id), original_json);

    let audit = store.audit_convene_later(round.id).expect("convene audit");
    assert_eq!(
        audit.report.disposition,
        ConveneLaterDisposition::Overturned
    );
    assert!(audit.report.independent);
    assert_eq!(audit.report.original, flawed);
    assert_eq!(audit.report.proposal.chosen, case.journal);
    assert_eq!(audit.report.proposal.supersedes, Some(flawed.id));
    assert!(
        audit
            .report
            .proposal
            .sources
            .iter()
            .any(|source| source.claim == LOCAL_FINDING)
    );
    assert_eq!(audit.report.affected.len(), 4);
    assert!(audit.report.affected.iter().any(|task| {
        task.work_unit_id == Some(seeded.writer) && task.reason == AffectedReason::ImplementedChoice
    }));
    assert!(audit.report.affected.iter().any(|task| {
        task.work_unit_id == Some(seeded.cli) && task.reason == AffectedReason::DependsOnAffected
    }));
    assert!(audit.report.affected.iter().any(|task| {
        task.work_unit_id == Some(seeded.importer) && task.reason == AffectedReason::CitesDecision
    }));
    assert!(audit.report.affected.iter().any(|task| {
        task.work_unit_id.is_none() && task.reason == AffectedReason::DecisionRoot
    }));
    assert!(
        audit
            .report
            .affected
            .iter()
            .all(|task| task.work_unit_id != Some(seeded.readme))
    );
    let flawed_audit = store
        .audit_architecture_decision(flawed.id)
        .expect("flawed audit");
    assert_eq!(flawed_audit.decision, flawed);
    assert_eq!(flawed_audit.superseded_by, Some(audit.report.proposal.id));
    assert!(
        store
            .audit_architecture_decision(honest.id)
            .expect("honest still stands")
            .superseded_by
            .is_none()
    );

    drop(store);
    let mut store = dirs.open_project(project).expect("reopen");
    store.rebuild_audit_projections().expect("rebuild");
    let reopened = store
        .audit_architecture_decision(honest.id)
        .expect("reopened honest");
    assert_eq!(reopened.decision, honest);
    assert_eq!(reopened.policy_artifact, seeded.policy);
    assert_eq!(reopened.occurred_at, admitted_at);
    assert!(reopened.superseded_by.is_none());
    assert_eq!(stored_json(&store, honest.id), original_json);
    assert_eq!(stored_json(&store, flawed.id), flawed_json);
    let journaled = store
        .replay_events()
        .expect("replay")
        .into_iter()
        .find(|event| event.id == reopened.event_id)
        .expect("journal event");
    match journaled.payload {
        EventPayload::ArchitectureDecisionRecorded(record) => assert_eq!(record.as_ref(), &honest),
        other => panic!("journal payload changed: {other:?}"),
    }
    let reopened_audit = store
        .audit_convene_later(round.id)
        .expect("reopened convene");
    assert_eq!(reopened_audit.report.original, flawed);
    assert_eq!(reopened_audit.report.proposal.chosen, case.journal);
    let chain = store.audit_decision_chain(flawed.id).expect("flawed chain");
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].decision, flawed);
    assert_eq!(chain[1].decision.chosen, case.journal);
    assert_eq!(
        store
            .audit_decision_chain(honest.id)
            .expect("honest chain")
            .len(),
        1
    );
}

#[test]
fn architecture_comparison_is_defendable_without_unsupported_certainty() {
    let case = case();
    let report = research(&case);
    let evidence = report.supporting_evidence();
    convene(&case);
    propose(&case);
    let examined = examine(&case, &evidence);
    grade(&case, &evidence);
    synthesize(&case, &report, &evidence, &examined);
    answer(&case, &report, &evidence, &examined);
    debate(&case, &evidence);
    intake(&case, &evidence);
    persist(&case, &evidence);
}
