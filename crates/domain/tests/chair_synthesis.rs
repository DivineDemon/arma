//! P17.07: chair synthesis. Offline fixtures only; no model calls.

use std::num::NonZeroU32;

use arma_domain::{
    AgentId, Alternative, AlternativeId, ArtifactRef, ChairCitation, ChairSynthesis,
    ChairSynthesisError, Confidence, Counterevidence, CounterevidenceId, CrossExamSource,
    DecisionEvidence, DecisionEvidenceId, DecisionId, Dissent, DissentId, EvidenceKind,
    EvidenceSource, ExaminedClaimId, Provenance, ResearchCitation, ResearchCitationId,
    ResearchObservation, RetainedObjection, ReviewCondition, SchemaVersion, Sha256Digest,
    SourceAccess, TradeOff, Uncertainty, UncertaintyId, UtcTimestamp, assess_chair_synthesis,
    assess_research,
};

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn at() -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(1_700_000_000_000)
}

fn artifact(byte: u8) -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([byte; 32]),
        byte_length: 64,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: "fixture".into(),
            observed_at: at(),
        },
    }
}

fn alternative(name: &str) -> Alternative {
    Alternative {
        id: AlternativeId::generate(),
        name: name.into(),
        summary: format!("{name} summary"),
    }
}

fn research(byte: Option<u8>, access: SourceAccess, observed: &str) -> ResearchCitation {
    let observations = vec![ResearchObservation {
        locator: "crates/domain/src/decision.rs".into(),
        observed_at: at(),
        revision: Some("p17.07".into()),
        excerpt: None,
        artifact: byte.map(artifact),
        claim: "SQLite keeps the journal in one file.".into(),
        observed: observed.into(),
        access,
    }];
    assess_research(&observations)
        .unwrap()
        .citations
        .into_iter()
        .next()
        .unwrap()
}

fn counterevidence(byte: u8) -> Counterevidence {
    Counterevidence {
        id: CounterevidenceId::generate(),
        author: AgentId::generate(),
        claim_id: ExaminedClaimId::generate(),
        challenge_id: None,
        source: CrossExamSource {
            locator: "crates/domain/src/journal.rs".into(),
            observed_at: at(),
            revision: Some("p17.07".into()),
            digest: Some(Sha256Digest([byte; 32])),
            excerpt: None,
        },
        statement: "Managed failover is not in the cited journal path.".into(),
        evidence_ids: Vec::new(),
        tokens: 1,
        cost_pico_usd: arma_domain::PicoUsd::new(1),
    }
}

struct Fixture {
    synthesis: ChairSynthesis,
    evidence_id: DecisionEvidenceId,
    artifact_digest: Sha256Digest,
    benchmark_digest: Sha256Digest,
    research_id: ResearchCitationId,
    research_digest: Sha256Digest,
    counterevidence_id: CounterevidenceId,
    counter_digest: Sha256Digest,
    dissent_id: DissentId,
    uncertainty_id: UncertaintyId,
    sqlite: AlternativeId,
    postgres: AlternativeId,
}

fn fixture() -> Fixture {
    let sqlite = alternative("sqlite");
    let postgres = alternative("postgres");
    let evidence_artifact = artifact(9);
    let evidence = DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::ArtifactDigest {
            artifact: evidence_artifact.clone(),
        },
        claim: "SQLite durability path digest.".into(),
    };
    let benchmark_artifact = artifact(8);
    let benchmark = DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::Benchmark {
            name: "notes-engine".into(),
            artifact: Some(benchmark_artifact.clone()),
        },
        claim: "Named benchmark with retained bytes.".into(),
    };
    let researched = research(Some(4), SourceAccess::Read {}, "The enum stores one file.");
    let research_digest = researched.artifact.as_ref().unwrap().digest;
    let counter = counterevidence(7);
    let counter_digest = counter.source.digest.unwrap();
    let dissent = Dissent {
        id: DissentId::generate(),
        author: AgentId::generate(),
        statement: "Managed failover is still unresolved.".into(),
        alternative_id: Some(postgres.id),
        criterion_id: None,
        evidence_ids: vec![evidence.id],
    };
    let uncertainty = Uncertainty {
        id: UncertaintyId::generate(),
        unknown: "Failover time is unmeasured.".into(),
        confidence: Confidence::Low,
        bound: "No benchmark covers failover.".into(),
    };
    let synthesis = ChairSynthesis {
        schema_version: SchemaVersion::V1,
        chair: AgentId::generate(),
        decision_id: DecisionId::generate(),
        recommendation: sqlite.id,
        justification: "SQLite matches the cited durability artifact and keeps operations small."
            .into(),
        trade_offs: vec![TradeOff {
            accepts: sqlite.id,
            declines: postgres.id,
            statement: "SQLite is simpler to operate and gives up managed failover.".into(),
        }],
        confidence: Confidence::High,
        acknowledged_dissent: vec![dissent.id],
        review_conditions: vec![
            ReviewCondition {
                statement: "Reopen when failover time is measured.".into(),
                uncertainty_id: Some(uncertainty.id),
                dissent_id: None,
            },
            ReviewCondition {
                statement: "Review if the failover objection gains a reproducing benchmark.".into(),
                uncertainty_id: None,
                dissent_id: Some(dissent.id),
            },
        ],
        citations: vec![
            ChairCitation::DecisionEvidence { id: evidence.id },
            ChairCitation::ArtifactDigest {
                digest: evidence_artifact.digest,
            },
            ChairCitation::ArtifactDigest {
                digest: benchmark_artifact.digest,
            },
            ChairCitation::ResearchCitation { id: researched.id },
            ChairCitation::ArtifactDigest {
                digest: research_digest,
            },
            ChairCitation::Counterevidence { id: counter.id },
            ChairCitation::ArtifactDigest {
                digest: counter_digest,
            },
        ],
        alternatives: vec![sqlite.clone(), postgres.clone()],
        evidence: vec![evidence.clone(), benchmark],
        research: vec![researched.clone()],
        counterevidence: vec![counter.clone()],
        dissent: vec![dissent.clone()],
        retained_objections: vec![RetainedObjection {
            dissent_id: dissent.id,
            statement: dissent.statement.clone(),
            agreeing_authors: vec![dissent.author],
            material: true,
        }],
        uncertainty: vec![uncertainty.clone()],
    };

    Fixture {
        synthesis,
        evidence_id: evidence.id,
        artifact_digest: evidence_artifact.digest,
        benchmark_digest: benchmark_artifact.digest,
        research_id: researched.id,
        research_digest,
        counterevidence_id: counter.id,
        counter_digest,
        dissent_id: dissent.id,
        uncertainty_id: uncertainty.id,
        sqlite: sqlite.id,
        postgres: postgres.id,
    }
}

#[test]
fn accepts_actual_source_ids() {
    let fixture = fixture();
    let report = assess_chair_synthesis(&fixture.synthesis).unwrap();
    let again = assess_chair_synthesis(&fixture.synthesis).unwrap();
    assert_eq!(report, again);

    assert_eq!(report.schema_version, SchemaVersion::V1);
    assert_eq!(report.recommendation, fixture.sqlite);
    assert_eq!(report.alternatives.len(), 2);
    assert_eq!(report.confidence, Confidence::High);
    assert!(!report.admits_as_proof);
    assert_eq!(report.citations, fixture.synthesis.citations);
    assert!(report.citations.iter().any(|citation| {
        matches!(citation, ChairCitation::DecisionEvidence { id } if *id == fixture.evidence_id)
    }));
    assert!(report.citations.iter().any(|citation| {
        matches!(citation, ChairCitation::ArtifactDigest { digest } if *digest == fixture.artifact_digest)
    }));
    assert!(report.citations.iter().any(|citation| {
        matches!(citation, ChairCitation::ArtifactDigest { digest } if *digest == fixture.benchmark_digest)
    }));
    assert!(report.citations.iter().any(|citation| {
        matches!(citation, ChairCitation::ResearchCitation { id } if *id == fixture.research_id)
    }));
    assert!(report.citations.iter().any(|citation| {
        matches!(citation, ChairCitation::ArtifactDigest { digest } if *digest == fixture.research_digest)
    }));
    assert!(report.citations.iter().any(|citation| {
        matches!(
            citation,
            ChairCitation::Counterevidence { id } if *id == fixture.counterevidence_id
        )
    }));
    assert!(report.citations.iter().any(|citation| {
        matches!(citation, ChairCitation::ArtifactDigest { digest } if *digest == fixture.counter_digest)
    }));
    assert_eq!(report.dissent.len(), 1);
    assert_eq!(report.dissent[0].dissent_id, fixture.dissent_id);
    assert!(report.dissent[0].retained);
    assert!(report.dissent[0].material);
    assert_eq!(report.review_conditions.len(), 2);

    let wire = serde_json::to_value(&report).unwrap();
    assert_eq!(wire["admits_as_proof"], false);
    for key in PRIVATE_KEYS {
        assert!(wire.get(key).is_none(), "leaked {key}");
    }

    let roundtrip: ChairSynthesis =
        serde_json::from_value(serde_json::to_value(&fixture.synthesis).unwrap()).unwrap();
    assert_eq!(assess_chair_synthesis(&roundtrip).unwrap(), report);
}

#[test]
fn rejects_fabricated_evidence() {
    let fixture = fixture();

    let mut unknown_evidence = fixture.synthesis.clone();
    unknown_evidence.citations = vec![ChairCitation::DecisionEvidence {
        id: DecisionEvidenceId::generate(),
    }];
    assert!(matches!(
        assess_chair_synthesis(&unknown_evidence),
        Err(ChairSynthesisError::UnknownEvidence(_))
    ));

    let mut unknown_research = fixture.synthesis.clone();
    unknown_research.citations = vec![ChairCitation::ResearchCitation {
        id: ResearchCitationId::generate(),
    }];
    assert!(matches!(
        assess_chair_synthesis(&unknown_research),
        Err(ChairSynthesisError::UnknownResearchCitation(_))
    ));

    let mut unknown_counter = fixture.synthesis.clone();
    unknown_counter.citations = vec![ChairCitation::Counterevidence {
        id: CounterevidenceId::generate(),
    }];
    assert!(matches!(
        assess_chair_synthesis(&unknown_counter),
        Err(ChairSynthesisError::UnknownCounterevidence(_))
    ));

    let mut unknown_digest = fixture.synthesis.clone();
    unknown_digest.citations = vec![ChairCitation::ArtifactDigest {
        digest: Sha256Digest([0; 32]),
    }];
    assert!(matches!(
        assess_chair_synthesis(&unknown_digest),
        Err(ChairSynthesisError::UnknownArtifact { .. })
    ));

    let uncertain = research(
        Some(3),
        SourceAccess::Inaccessible {
            reason: "connection refused".into(),
        },
        "",
    );
    let uncertain_digest = uncertain.artifact.as_ref().unwrap().digest;
    let mut uncertain_support = fixture.synthesis.clone();
    uncertain_support.research.push(uncertain.clone());
    uncertain_support.citations = vec![ChairCitation::ResearchCitation { id: uncertain.id }];
    assert!(matches!(
        assess_chair_synthesis(&uncertain_support),
        Err(ChairSynthesisError::ResearchCitationNotSupporting(id)) if id == uncertain.id
    ));

    let mut uncertain_artifact = fixture.synthesis.clone();
    uncertain_artifact.research.push(uncertain);
    uncertain_artifact.citations = vec![ChairCitation::ArtifactDigest {
        digest: uncertain_digest,
    }];
    assert!(matches!(
        assess_chair_synthesis(&uncertain_artifact),
        Err(ChairSynthesisError::UnknownArtifact { digest }) if digest == uncertain_digest
    ));

    let mut dissent_evidence = fixture.synthesis.clone();
    let fabricated = DecisionEvidenceId::generate();
    dissent_evidence.dissent[0].evidence_ids.push(fabricated);
    assert!(matches!(
        assess_chair_synthesis(&dissent_evidence),
        Err(ChairSynthesisError::UnknownDissentEvidence { evidence, .. }) if evidence == fabricated
    ));

    let mut duplicated = fixture.synthesis.clone();
    let first = duplicated.citations[0];
    duplicated.citations.push(first);
    assert!(matches!(
        assess_chair_synthesis(&duplicated),
        Err(ChairSynthesisError::DuplicateCitation)
    ));
}

#[test]
fn rejects_missing_hard_constraints() {
    let fixture = fixture();

    let mut one = fixture.synthesis.clone();
    one.alternatives.pop();
    assert!(matches!(
        assess_chair_synthesis(&one),
        Err(ChairSynthesisError::TooFewAlternatives)
    ));

    let mut other = fixture.synthesis.clone();
    let foreign = AlternativeId::generate();
    other.recommendation = foreign;
    assert!(matches!(
        assess_chair_synthesis(&other),
        Err(ChairSynthesisError::RecommendationNotListed(id)) if id == foreign
    ));

    let mut blank = fixture.synthesis.clone();
    blank.justification = "   ".into();
    assert!(matches!(
        assess_chair_synthesis(&blank),
        Err(ChairSynthesisError::BlankJustification)
    ));

    let mut no_trade = fixture.synthesis.clone();
    no_trade.trade_offs.clear();
    assert!(matches!(
        assess_chair_synthesis(&no_trade),
        Err(ChairSynthesisError::MissingTradeOffs)
    ));

    let mut unknown_trade = fixture.synthesis.clone();
    unknown_trade.trade_offs[0].declines = AlternativeId::generate();
    assert!(matches!(
        assess_chair_synthesis(&unknown_trade),
        Err(ChairSynthesisError::UnknownTradeOffAlternative(_))
    ));

    let mut same = fixture.synthesis.clone();
    same.trade_offs[0].declines = same.trade_offs[0].accepts;
    assert!(matches!(
        assess_chair_synthesis(&same),
        Err(ChairSynthesisError::TradeOffSameAlternative(_))
    ));

    let mut blank_trade = fixture.synthesis.clone();
    blank_trade.trade_offs[0].statement = " ".into();
    assert!(matches!(
        assess_chair_synthesis(&blank_trade),
        Err(ChairSynthesisError::BlankTradeOff { .. })
    ));

    let mut uncovered = fixture.synthesis.clone();
    let third = alternative("mysql");
    uncovered.alternatives.push(third.clone());
    assert!(matches!(
        assess_chair_synthesis(&uncovered),
        Err(ChairSynthesisError::AlternativeMissingTradeOff(id)) if id == third.id
    ));

    let mut swapped = fixture.synthesis.clone();
    swapped.trade_offs.push(TradeOff {
        accepts: fixture.postgres,
        declines: fixture.sqlite,
        statement: "The same pair in the other order.".into(),
    });
    assert!(matches!(
        assess_chair_synthesis(&swapped),
        Err(ChairSynthesisError::DuplicateTradeOff { .. })
    ));

    let mut uncited = fixture.synthesis.clone();
    uncited.citations.clear();
    uncited.confidence = Confidence::High;
    assert!(matches!(
        assess_chair_synthesis(&uncited),
        Err(ChairSynthesisError::MissingCitations)
    ));

    let mut version = fixture.synthesis.clone();
    version.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        assess_chair_synthesis(&version),
        Err(ChairSynthesisError::UnsupportedSchema(_))
    ));

    let mut duplicated = fixture.synthesis.clone();
    duplicated.alternatives[1].id = duplicated.alternatives[0].id;
    assert!(matches!(
        assess_chair_synthesis(&duplicated),
        Err(ChairSynthesisError::DuplicateAlternative(_))
    ));

    let mut unnamed = fixture.synthesis.clone();
    unnamed.alternatives[0].name = " ".into();
    assert!(matches!(
        assess_chair_synthesis(&unnamed),
        Err(ChairSynthesisError::BlankAlternative(_))
    ));
}

#[test]
fn review_conditions_follow_uncertainty_and_material_dissent() {
    let fixture = fixture();

    let mut unknown = fixture.synthesis.clone();
    unknown.acknowledged_dissent = vec![DissentId::generate()];
    assert!(matches!(
        assess_chair_synthesis(&unknown),
        Err(ChairSynthesisError::UnknownDissent(_))
    ));

    let mut omitted = fixture.synthesis.clone();
    omitted.acknowledged_dissent.clear();
    assert!(matches!(
        assess_chair_synthesis(&omitted),
        Err(ChairSynthesisError::MaterialDissentOmitted(id)) if id == fixture.dissent_id
    ));

    let mut empty = fixture.synthesis.clone();
    empty.review_conditions.clear();
    assert!(matches!(
        assess_chair_synthesis(&empty),
        Err(ChairSynthesisError::MissingReviewConditions)
    ));

    let mut missed_uncertainty = fixture.synthesis.clone();
    missed_uncertainty.review_conditions[0].uncertainty_id = None;
    assert!(matches!(
        assess_chair_synthesis(&missed_uncertainty),
        Err(ChairSynthesisError::UncoveredUncertainty(id)) if id == fixture.uncertainty_id
    ));

    let mut missed_dissent = fixture.synthesis.clone();
    missed_dissent.review_conditions[1].dissent_id = None;
    assert!(matches!(
        assess_chair_synthesis(&missed_dissent),
        Err(ChairSynthesisError::UncoveredMaterialDissent(id)) if id == fixture.dissent_id
    ));

    let mut blank_condition = fixture.synthesis.clone();
    blank_condition.review_conditions[0].statement = "  ".into();
    assert!(matches!(
        assess_chair_synthesis(&blank_condition),
        Err(ChairSynthesisError::BlankReviewCondition)
    ));

    let mut unknown_uncertainty = fixture.synthesis.clone();
    unknown_uncertainty.review_conditions[0].uncertainty_id = Some(UncertaintyId::generate());
    assert!(matches!(
        assess_chair_synthesis(&unknown_uncertainty),
        Err(ChairSynthesisError::UnknownReviewUncertainty(_))
    ));

    let mut repeated = fixture.synthesis.clone();
    repeated.acknowledged_dissent.push(fixture.dissent_id);
    assert!(matches!(
        assess_chair_synthesis(&repeated),
        Err(ChairSynthesisError::DuplicateAcknowledgedDissent(_))
    ));

    let mut orphan = fixture.synthesis.clone();
    let orphan_id = DissentId::generate();
    orphan.retained_objections.push(RetainedObjection {
        dissent_id: orphan_id,
        statement: "No matching dissent.".into(),
        agreeing_authors: vec![AgentId::generate()],
        material: false,
    });
    assert!(matches!(
        assess_chair_synthesis(&orphan),
        Err(ChairSynthesisError::UnknownRetainedDissent(id)) if id == orphan_id
    ));

    let mut settled = fixture.synthesis.clone();
    settled.uncertainty.clear();
    settled.retained_objections[0].material = false;
    settled.acknowledged_dissent.clear();
    settled.review_conditions.clear();
    let report = assess_chair_synthesis(&settled).unwrap();
    assert!(report.review_conditions.is_empty());
    assert!(report.dissent.is_empty());
    assert!(!report.admits_as_proof);
}

#[test]
fn rejects_unknown_keys() {
    let fixture = fixture();
    let mut value = serde_json::to_value(&fixture.synthesis).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), serde_json::json!("secret"));
    assert!(serde_json::from_value::<ChairSynthesis>(value).is_err());

    let mut trade = serde_json::to_value(&fixture.synthesis).unwrap();
    trade["trade_offs"][0]["private_reasoning"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ChairSynthesis>(trade).is_err());

    let mut citation = serde_json::to_value(&fixture.synthesis).unwrap();
    citation["citations"][0]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ChairSynthesis>(citation).is_err());

    let mut condition = serde_json::to_value(&fixture.synthesis).unwrap();
    condition["review_conditions"][0]["reasoning_transcript"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ChairSynthesis>(condition).is_err());
}
