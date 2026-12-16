//! P17.08: high-level council output. Offline fixtures only; no model calls
//! and no workspace writes.

use std::num::NonZeroU32;

use arma_domain::{
    AgentId, ArtifactRef, ChairCitation, CodeChangeGrant, Confidence, CouncilObjective,
    CouncilOutput, CouncilOutputError, CouncilOutputMode, Counterevidence, CounterevidenceId,
    CrossExamSource, DecisionEvidence, DecisionEvidenceId, DecisionId, EvidenceKind,
    EvidenceSource, ExaminedClaimId, Provenance, ResearchObservation, SchemaVersion, Sha256Digest,
    SourceAccess, UtcTimestamp, WriteKind, assess_council_output, assess_research,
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

fn research(access: SourceAccess, observed: &str) -> arma_domain::ResearchCitation {
    let observations = vec![ResearchObservation {
        locator: "crates/domain/src/decision.rs".into(),
        observed_at: at(),
        revision: Some("p17.08".into()),
        excerpt: None,
        artifact: Some(artifact(4)),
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
            revision: Some("p17.08".into()),
            digest: Some(Sha256Digest([byte; 32])),
            excerpt: None,
        },
        statement: "Managed failover is not in the cited journal path.".into(),
        evidence_ids: Vec::new(),
        tokens: 1,
        cost: 1,
    }
}

fn write(path: &str) -> arma_domain::ProposedWrite {
    arma_domain::ProposedWrite {
        path: path.into(),
        kind: WriteKind::Modify,
        digest: Sha256Digest([9; 32]),
        byte_length: 32,
    }
}

struct Fixture {
    objective: CouncilObjective,
    output: CouncilOutput,
    evidence_id: DecisionEvidenceId,
}

fn fixture(mode: CouncilOutputMode, grant: CodeChangeGrant) -> Fixture {
    let evidence_artifact = artifact(9);
    let evidence = DecisionEvidence {
        id: DecisionEvidenceId::generate(),
        source: EvidenceKind::ArtifactDigest {
            artifact: evidence_artifact.clone(),
        },
        claim: "SQLite durability path digest.".into(),
    };
    let researched = research(SourceAccess::Read {}, "The enum stores one file.");
    let counter = counterevidence(7);
    let decision_id = DecisionId::generate();
    let root_task_id = arma_domain::RootTaskId::generate();
    let objective = CouncilObjective {
        schema_version: SchemaVersion::V1,
        root_task_id,
        decision_id,
        mode,
        objective: "Compare journal storage and recommend one approach. Do not edit code.".into(),
        code_changes: grant,
    };
    let output = CouncilOutput {
        schema_version: SchemaVersion::V1,
        root_task_id,
        decision_id,
        mode,
        answer: " Keep the journal in one SQLite file. The cited artifact and source agree, \
                  and failover stays unresolved. "
            .into(),
        confidence: Confidence::Medium,
        citations: vec![
            ChairCitation::DecisionEvidence { id: evidence.id },
            ChairCitation::ResearchCitation { id: researched.id },
            ChairCitation::ArtifactDigest {
                digest: evidence_artifact.digest,
            },
            ChairCitation::Counterevidence { id: counter.id },
        ],
        evidence: vec![evidence.clone()],
        research: vec![researched.clone()],
        counterevidence: vec![counter.clone()],
        proposed_writes: Vec::new(),
    };
    Fixture {
        objective,
        output,
        evidence_id: evidence.id,
    }
}

#[test]
fn read_only_council_fixture_produces_sourced_answer_and_no_writes() {
    for mode in [
        CouncilOutputMode::Question,
        CouncilOutputMode::Architecture,
        CouncilOutputMode::Research,
    ] {
        let fixture = fixture(mode, CodeChangeGrant::ReadOnly);
        let report = assess_council_output(&fixture.objective, &fixture.output).unwrap();
        let again = assess_council_output(&fixture.objective, &fixture.output).unwrap();
        assert_eq!(report, again);
        assert_eq!(report.mode, mode);
        assert_eq!(report.code_changes, CodeChangeGrant::ReadOnly);
        assert_eq!(
            report.answer,
            "Keep the journal in one SQLite file. The cited artifact and source agree, \
             and failover stays unresolved."
        );
        assert!(!report.answer.is_empty());
        assert_eq!(report.citations.len(), 4);
        assert!(report.admitted_writes.is_empty());
        assert!(!report.admits_as_proof);
        assert_eq!(report.confidence, Confidence::Medium);
    }
}

#[test]
fn writes_follow_the_objective_grant() {
    let mut read_only = fixture(CouncilOutputMode::Architecture, CodeChangeGrant::ReadOnly);
    read_only.output.proposed_writes = vec![write("src/lib.rs"), write("src/main.rs")];
    assert!(matches!(
        assess_council_output(&read_only.objective, &read_only.output),
        Err(CouncilOutputError::UnauthorizedWrite { path }) if path == "src/lib.rs"
    ));

    let mut authorized = fixture(CouncilOutputMode::Research, CodeChangeGrant::Authorized);
    authorized.objective.objective = "Apply the cited journal layout in src/lib.rs.".into();
    authorized.output.proposed_writes = vec![write(" src/lib.rs ")];
    let report = assess_council_output(&authorized.objective, &authorized.output).unwrap();
    assert_eq!(report.code_changes, CodeChangeGrant::Authorized);
    assert_eq!(report.admitted_writes.len(), 1);
    assert_eq!(report.admitted_writes[0].path, "src/lib.rs");
    assert!(!report.answer.is_empty());
    assert!(!report.citations.is_empty());

    let mut untouched = fixture(CouncilOutputMode::Question, CodeChangeGrant::Authorized);
    untouched.objective.objective = "Code changes are allowed, but answer first.".into();
    let report = assess_council_output(&untouched.objective, &untouched.output).unwrap();
    assert!(report.admitted_writes.is_empty());

    let mut blank_path = authorized.output.clone();
    blank_path.proposed_writes = vec![write("  ")];
    assert!(matches!(
        assess_council_output(&authorized.objective, &blank_path),
        Err(CouncilOutputError::BlankWritePath)
    ));

    let mut duplicated = authorized.output.clone();
    duplicated.proposed_writes = vec![write("src/lib.rs"), write(" src/lib.rs")];
    assert!(matches!(
        assess_council_output(&authorized.objective, &duplicated),
        Err(CouncilOutputError::DuplicateWritePath(path)) if path == "src/lib.rs"
    ));
}

#[test]
fn citations_must_resolve_and_confidence_is_not_proof() {
    let fixture = fixture(CouncilOutputMode::Architecture, CodeChangeGrant::ReadOnly);

    let mut uncited = fixture.output.clone();
    uncited.citations.clear();
    uncited.confidence = Confidence::High;
    assert!(matches!(
        assess_council_output(&fixture.objective, &uncited),
        Err(CouncilOutputError::MissingCitations)
    ));

    let mut unknown_evidence = fixture.output.clone();
    unknown_evidence.citations = vec![ChairCitation::DecisionEvidence {
        id: DecisionEvidenceId::generate(),
    }];
    assert!(matches!(
        assess_council_output(&fixture.objective, &unknown_evidence),
        Err(CouncilOutputError::UnknownEvidence(_))
    ));

    let mut unknown_research = fixture.output.clone();
    unknown_research.citations = vec![ChairCitation::ResearchCitation {
        id: arma_domain::ResearchCitationId::generate(),
    }];
    assert!(matches!(
        assess_council_output(&fixture.objective, &unknown_research),
        Err(CouncilOutputError::UnknownResearchCitation(_))
    ));

    let mut uncertain = fixture.output.clone();
    let inaccessible = research(
        SourceAccess::Inaccessible {
            reason: "missing file".into(),
        },
        "",
    );
    uncertain.research = vec![inaccessible.clone()];
    uncertain.citations = vec![ChairCitation::ResearchCitation {
        id: inaccessible.id,
    }];
    assert!(matches!(
        assess_council_output(&fixture.objective, &uncertain),
        Err(CouncilOutputError::ResearchCitationNotSupporting(id)) if id == inaccessible.id
    ));

    let mut unknown_counter = fixture.output.clone();
    unknown_counter.citations = vec![ChairCitation::Counterevidence {
        id: CounterevidenceId::generate(),
    }];
    assert!(matches!(
        assess_council_output(&fixture.objective, &unknown_counter),
        Err(CouncilOutputError::UnknownCounterevidence(_))
    ));

    let mut unknown_artifact = fixture.output.clone();
    unknown_artifact.citations = vec![ChairCitation::ArtifactDigest {
        digest: Sha256Digest([1; 32]),
    }];
    assert!(matches!(
        assess_council_output(&fixture.objective, &unknown_artifact),
        Err(CouncilOutputError::UnknownArtifact { .. })
    ));

    let mut repeated = fixture.output.clone();
    repeated.citations = vec![
        ChairCitation::DecisionEvidence {
            id: fixture.evidence_id,
        },
        ChairCitation::DecisionEvidence {
            id: fixture.evidence_id,
        },
    ];
    assert!(matches!(
        assess_council_output(&fixture.objective, &repeated),
        Err(CouncilOutputError::DuplicateCitation)
    ));

    let mut high = fixture.output.clone();
    high.confidence = Confidence::High;
    let report = assess_council_output(&fixture.objective, &high).unwrap();
    assert_eq!(report.confidence, Confidence::High);
    assert!(!report.admits_as_proof);
    assert!(report.admitted_writes.is_empty());
}

#[test]
fn objective_and_answer_must_bind() {
    let fixture = fixture(CouncilOutputMode::Question, CodeChangeGrant::ReadOnly);

    let mut other_decision = fixture.output.clone();
    other_decision.decision_id = DecisionId::generate();
    assert!(matches!(
        assess_council_output(&fixture.objective, &other_decision),
        Err(CouncilOutputError::DecisionMismatch { .. })
    ));

    let mut other_task = fixture.output.clone();
    other_task.root_task_id = arma_domain::RootTaskId::generate();
    assert!(matches!(
        assess_council_output(&fixture.objective, &other_task),
        Err(CouncilOutputError::TaskMismatch { .. })
    ));

    let mut other_mode = fixture.output.clone();
    other_mode.mode = CouncilOutputMode::Research;
    assert!(matches!(
        assess_council_output(&fixture.objective, &other_mode),
        Err(CouncilOutputError::ModeMismatch { .. })
    ));

    let mut blank_objective = fixture.objective.clone();
    blank_objective.objective = "  ".into();
    assert!(matches!(
        assess_council_output(&blank_objective, &fixture.output),
        Err(CouncilOutputError::BlankObjective)
    ));

    let mut blank_answer = fixture.output.clone();
    blank_answer.answer = " ".into();
    assert!(matches!(
        assess_council_output(&fixture.objective, &blank_answer),
        Err(CouncilOutputError::BlankAnswer)
    ));

    let mut version = fixture.objective.clone();
    version.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        assess_council_output(&version, &fixture.output),
        Err(CouncilOutputError::UnsupportedSchema(_))
    ));

    let mut answer_version = fixture.output.clone();
    answer_version.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        assess_council_output(&fixture.objective, &answer_version),
        Err(CouncilOutputError::UnsupportedSchema(_))
    ));

    let mut duplicated_evidence = fixture.output.clone();
    duplicated_evidence
        .evidence
        .push(duplicated_evidence.evidence[0].clone());
    assert!(matches!(
        assess_council_output(&fixture.objective, &duplicated_evidence),
        Err(CouncilOutputError::DuplicateEvidence(_))
    ));

    let mut blank_claim = fixture.output.clone();
    blank_claim.evidence[0].claim = " ".into();
    assert!(matches!(
        assess_council_output(&fixture.objective, &blank_claim),
        Err(CouncilOutputError::BlankEvidenceClaim(_))
    ));
}

#[test]
fn rejects_unknown_keys() {
    let fixture = fixture(CouncilOutputMode::Architecture, CodeChangeGrant::ReadOnly);
    for key in PRIVATE_KEYS {
        let mut value = serde_json::to_value(&fixture.output).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert((*key).into(), serde_json::json!("secret"));
        assert!(
            serde_json::from_value::<CouncilOutput>(value).is_err(),
            "{key} must be rejected on the answer"
        );

        let mut objective = serde_json::to_value(&fixture.objective).unwrap();
        objective
            .as_object_mut()
            .unwrap()
            .insert((*key).into(), serde_json::json!("secret"));
        assert!(
            serde_json::from_value::<CouncilObjective>(objective).is_err(),
            "{key} must be rejected on the objective"
        );
    }

    let mut grant = serde_json::to_value(&fixture.output).unwrap();
    grant
        .as_object_mut()
        .unwrap()
        .insert("code_changes".into(), serde_json::json!("authorized"));
    assert!(serde_json::from_value::<CouncilOutput>(grant).is_err());

    let mut write = serde_json::to_value(write("src/lib.rs")).unwrap();
    write
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), serde_json::json!("hidden"));
    assert!(serde_json::from_value::<arma_domain::ProposedWrite>(write).is_err());

    let mut citation = serde_json::to_value(&fixture.output).unwrap();
    citation["citations"][0]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<CouncilOutput>(citation).is_err());
}
