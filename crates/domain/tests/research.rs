//! P17.03: structured research citations. Offline fixtures only; no model calls.

use arma_domain::{
    AdmissibleEvidenceClass, ArtifactRef, DecisionEvidence, EvidenceKind, EvidenceSource,
    Provenance, ResearchDisposition, ResearchError, ResearchExcerpt, ResearchObservation,
    ResearchReport, SchemaVersion, Sha256Digest, SourceAccess, UncertaintyCause, UtcTimestamp,
    assess_research, hash_claim, hash_evidence,
};

const CLAIM: &str = "The vocabulary is closed.";

fn at() -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(1_700_000_000_000)
}

fn artifact(byte: u8, method: &str) -> ArtifactRef {
    ArtifactRef {
        digest: Sha256Digest([byte; 32]),
        byte_length: 16,
        media_type: "text/plain".into(),
        provenance: Provenance {
            source: EvidenceSource::LocallyMeasured,
            method: method.into(),
            observed_at: at(),
        },
    }
}

fn observation(
    locator: &str,
    revision: Option<&str>,
    excerpt: Option<ResearchExcerpt>,
    artifact: Option<ArtifactRef>,
    observed: &str,
    access: SourceAccess,
) -> ResearchObservation {
    ResearchObservation {
        locator: locator.into(),
        observed_at: at(),
        revision: revision.map(str::to_owned),
        excerpt,
        artifact,
        claim: format!("  {CLAIM}  "),
        observed: observed.into(),
        access,
    }
}

fn classes(evidence: &[DecisionEvidence]) -> Vec<AdmissibleEvidenceClass> {
    evidence.iter().map(|item| item.source.class()).collect()
}

fn sample() -> Vec<ResearchObservation> {
    vec![
        observation(
            "https://example.test/evidence-kind",
            None,
            None,
            None,
            "The enum lists PrimarySource and ArtifactDigest.",
            SourceAccess::Read {},
        ),
        observation(
            "crates/domain/src/decision.rs",
            Some("abc123"),
            Some(ResearchExcerpt {
                start: 10,
                end: 28,
                quote: "  atomic commit  ".into(),
            }),
            Some(artifact(7, "fixture")),
            "The enum lists PrimarySource and ArtifactDigest.",
            SourceAccess::Read {},
        ),
    ]
}

#[test]
fn primary_source_and_code_artifact_hash_stably() {
    let observations = sample();
    let report = assess_research(&observations).unwrap();
    let again = assess_research(&observations).unwrap();

    assert_eq!(report.schema_version, SchemaVersion::V1);
    assert!(report.conflicts.is_empty());
    assert_eq!(report.citations.len(), 2);
    for (citation, repeat) in report.citations.iter().zip(&again.citations) {
        assert_eq!(citation.claim, CLAIM);
        assert_eq!(citation.claim_hash, hash_claim(CLAIM));
        assert_eq!(citation.claim_hash, hash_claim(&format!("  {CLAIM}  ")));
        assert_eq!(citation.claim_hash, repeat.claim_hash);
        assert_eq!(citation.evidence_hash, repeat.evidence_hash);
        assert_eq!(
            citation.evidence_hash,
            hash_evidence(&citation.evidence_canon())
        );
        assert!(citation.disposition.admits_as_proof());
    }

    let evidence = report.supporting_evidence();
    assert_eq!(
        classes(&evidence),
        vec![
            AdmissibleEvidenceClass::PrimarySource,
            AdmissibleEvidenceClass::PrimarySource,
            AdmissibleEvidenceClass::CommitOrVersion,
            AdmissibleEvidenceClass::QuotedExcerpt,
            AdmissibleEvidenceClass::ArtifactDigest,
        ]
    );
    assert!(evidence.iter().all(|item| item.claim == CLAIM));

    match &evidence[0].source {
        EvidenceKind::PrimarySource {
            locator,
            observed_at,
        } => {
            assert_eq!(locator, "https://example.test/evidence-kind");
            assert_eq!(*observed_at, at());
        }
        other => panic!("url citation was {other:?}"),
    }
    match &evidence[2].source {
        EvidenceKind::CommitOrVersion { revision } => assert_eq!(revision, "abc123"),
        other => panic!("revision was {other:?}"),
    }
    match &evidence[3].source {
        EvidenceKind::QuotedExcerpt {
            locator,
            start,
            end,
            quote,
        } => {
            assert_eq!(locator, "crates/domain/src/decision.rs");
            assert_eq!(*start, 10);
            assert_eq!(*end, 28);
            assert_eq!(quote, "atomic commit");
        }
        other => panic!("excerpt was {other:?}"),
    }
    match &evidence[4].source {
        EvidenceKind::ArtifactDigest { artifact } => {
            assert_eq!(artifact.digest, Sha256Digest([7; 32]));
            assert_eq!(artifact.byte_length, 16);
        }
        other => panic!("artifact was {other:?}"),
    }

    let mut relabeled = observations.clone();
    let code = relabeled[1].artifact.as_mut().unwrap();
    code.provenance.method = "other-method".into();
    code.media_type = "text/rust".into();
    let relabeled = assess_research(&relabeled).unwrap();
    assert_eq!(
        report.citations[1].evidence_hash,
        relabeled.citations[1].evidence_hash
    );

    let mut requoted = observations;
    requoted[1].excerpt.as_mut().unwrap().quote = "different quote".into();
    let requoted = assess_research(&requoted).unwrap();
    assert_eq!(
        report.citations[1].claim_hash,
        requoted.citations[1].claim_hash
    );
    assert_ne!(
        report.citations[1].evidence_hash,
        requoted.citations[1].evidence_hash
    );
}

#[test]
fn rejects_invalid_excerpt_bounds() {
    let mut observations = sample();
    observations[1].excerpt = Some(ResearchExcerpt {
        start: 8,
        end: 3,
        quote: "atomic commit".into(),
    });
    assert_eq!(
        assess_research(&observations).unwrap_err(),
        ResearchError::ExcerptBounds(1)
    );

    observations[1].excerpt = Some(ResearchExcerpt {
        start: 0,
        end: 0,
        quote: "   ".into(),
    });
    assert_eq!(
        assess_research(&observations).unwrap_err(),
        ResearchError::BlankQuote(1)
    );

    observations[1].excerpt = Some(ResearchExcerpt {
        start: 4,
        end: 4,
        quote: "a".into(),
    });
    let report = assess_research(&observations).unwrap();
    match &report.supporting_evidence()[3].source {
        EvidenceKind::QuotedExcerpt {
            start, end, quote, ..
        } => {
            assert_eq!((*start, *end, quote.as_str()), (4, 4, "a"));
        }
        other => panic!("excerpt was {other:?}"),
    }
}

#[test]
fn inaccessible_source_is_uncertain() {
    let mut observations = sample();
    observations.push(observation(
        "https://example.invalid/spec",
        None,
        None,
        None,
        "",
        SourceAccess::Inaccessible {
            reason: " connection refused ".into(),
        },
    ));
    let report = assess_research(&observations).unwrap();
    let unread = &report.citations[2];
    assert!(!unread.disposition.admits_as_proof());
    match &unread.disposition {
        ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Inaccessible { reason },
        } => assert_eq!(reason, "connection refused"),
        other => panic!("disposition was {other:?}"),
    }
    assert!(report.citations[0].disposition.admits_as_proof());
    assert!(report.conflicts.is_empty());
    assert!(
        report
            .supporting_evidence()
            .iter()
            .all(|item| match &item.source {
                EvidenceKind::PrimarySource { locator, .. } =>
                    locator != "https://example.invalid/spec",
                EvidenceKind::QuotedExcerpt { locator, .. } =>
                    locator != "https://example.invalid/spec",
                _ => true,
            })
    );
}

#[test]
fn contradictory_findings_stay_uncertain() {
    let claim_text = "The notes service commits atomically.";
    let mut zeta = observation(
        "https://example.test/zeta",
        None,
        None,
        None,
        "zeta: commits are atomic",
        SourceAccess::Read {},
    );
    zeta.claim = claim_text.into();
    let mut alpha = observation(
        "docs/notes.md",
        Some("deadbeef"),
        Some(ResearchExcerpt {
            start: 0,
            end: 5,
            quote: "never".into(),
        }),
        Some(artifact(3, "fixture")),
        "alpha: commits are not atomic",
        SourceAccess::Read {},
    );
    alpha.claim = claim_text.into();
    let mut unread = observation(
        "https://example.invalid/notes",
        None,
        None,
        None,
        "",
        SourceAccess::Inaccessible {
            reason: "timeout".into(),
        },
    );
    unread.claim = claim_text.into();

    let report = assess_research(&[zeta, alpha, unread]).unwrap();
    assert!(report.supporting_evidence().is_empty());
    assert_eq!(report.conflicts.len(), 1);
    assert_eq!(
        report.conflicts[0].findings,
        vec![
            "zeta: commits are atomic".to_owned(),
            "alpha: commits are not atomic".to_owned(),
        ]
    );
    assert_eq!(
        report.conflicts[0].citations,
        vec![report.citations[0].id, report.citations[1].id]
    );
    assert!(!report.citations[0].disposition.admits_as_proof());
    assert!(!report.citations[1].disposition.admits_as_proof());
    match &report.citations[0].disposition {
        ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Conflict { counterparts },
        } => assert_eq!(counterparts, &vec![report.citations[1].id]),
        other => panic!("zeta disposition was {other:?}"),
    }
    match &report.citations[1].disposition {
        ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Conflict { counterparts },
        } => assert_eq!(counterparts, &vec![report.citations[0].id]),
        other => panic!("alpha disposition was {other:?}"),
    }
    match &report.citations[2].disposition {
        ResearchDisposition::Uncertain {
            cause: UncertaintyCause::Inaccessible { reason },
        } => assert_eq!(reason, "timeout"),
        other => panic!("unread disposition was {other:?}"),
    }
}

#[test]
fn rejects_private_reasoning_fields() {
    let observation = &sample()[0];
    let mut value = serde_json::to_value(observation).unwrap();
    value["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ResearchObservation>(value).is_err());

    let report = assess_research(&sample()).unwrap();
    let mut value = serde_json::to_value(&report).unwrap();
    value["private_reasoning"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ResearchReport>(value).is_err());

    let mut value = serde_json::to_value(&report).unwrap();
    value["citations"][0]["reasoning_transcript"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ResearchReport>(value).is_err());

    let mut value = serde_json::to_value(&report).unwrap();
    value["citations"][0]["access"]["scratchpad"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ResearchReport>(value).is_err());
}
