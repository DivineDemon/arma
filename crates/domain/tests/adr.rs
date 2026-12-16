//! P17.09: material architecture decisions. Offline fixtures only.

use std::num::NonZeroU32;

use arma_domain::{
    Alternative, AlternativeId, ArchitectureDecision, ArchitectureDecisionError, DecisionEvidence,
    DecisionEvidenceId, DecisionId, EvidenceKind, RejectedOption, ResidualRisk, RootTaskId,
    SchemaVersion, Sha256Digest, UtcTimestamp,
};

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn choice() -> (ArchitectureDecision, AlternativeId, AlternativeId) {
    let sqlite = AlternativeId::generate();
    let files = AlternativeId::generate();
    let observed = UtcTimestamp::from_unix_millis(1_700_000_000_000);
    let decision = ArchitectureDecision {
        schema_version: SchemaVersion::V1,
        id: DecisionId::generate(),
        root_task_id: RootTaskId::generate(),
        policy_version: NonZeroU32::new(1).unwrap(),
        policy_digest: Sha256Digest([4; 32]),
        chosen: sqlite,
        reason: "A crash must not tear a committed note.".into(),
        alternatives: vec![
            Alternative {
                id: sqlite,
                name: "sqlite".into(),
                summary: "One local database file.".into(),
            },
            Alternative {
                id: files,
                name: "json-files".into(),
                summary: "One JSON file per note.".into(),
            },
        ],
        sources: vec![DecisionEvidence {
            id: DecisionEvidenceId::generate(),
            source: EvidenceKind::PrimarySource {
                locator: "docs/storage.md".into(),
                observed_at: observed,
            },
            claim: "SQLite fsyncs a committed page.".into(),
        }],
        rejected: vec![RejectedOption {
            alternative: files,
            reason: "A crash can tear a JSON file.".into(),
        }],
        residual_risk: ResidualRisk {
            statement: "A failed disk can still drop the database file.".into(),
        },
        supersedes: None,
    };
    (decision, sqlite, files)
}

#[test]
fn material_choice_records_reason_alternatives_sources_rejections_and_risk() {
    let (decision, sqlite, files) = choice();
    decision.validate().unwrap();
    assert_eq!(decision.chosen, sqlite);
    assert_eq!(decision.rejected[0].alternative, files);
    assert!(!decision.reason.trim().is_empty());
    assert!(!decision.sources.is_empty());
    assert!(!decision.residual_risk.statement.trim().is_empty());

    let wire = serde_json::to_value(&decision).unwrap();
    for key in PRIVATE_KEYS {
        assert!(wire.get(*key).is_none(), "leaked {key}");
    }
    let roundtrip: ArchitectureDecision = serde_json::from_value(wire).unwrap();
    assert_eq!(roundtrip, decision);
    roundtrip.validate().unwrap();
}

#[test]
fn rejects_incomplete_choices_and_private_fields() {
    let (decision, sqlite, files) = choice();

    let mut blank_reason = decision.clone();
    blank_reason.reason = " ".into();
    assert_eq!(
        blank_reason.validate().unwrap_err(),
        ArchitectureDecisionError::BlankReason
    );

    let mut one = decision.clone();
    one.alternatives.pop();
    assert_eq!(
        one.validate().unwrap_err(),
        ArchitectureDecisionError::TooFewAlternatives
    );

    let mut missing = decision.clone();
    missing.chosen = AlternativeId::generate();
    assert_eq!(
        missing.validate().unwrap_err(),
        ArchitectureDecisionError::UnknownChoice(missing.chosen)
    );

    let mut keeps_choice = decision.clone();
    keeps_choice.rejected[0].alternative = sqlite;
    assert_eq!(
        keeps_choice.validate().unwrap_err(),
        ArchitectureDecisionError::RejectedChoice(sqlite)
    );

    let mut silent = decision.clone();
    silent.rejected.clear();
    assert_eq!(
        silent.validate().unwrap_err(),
        ArchitectureDecisionError::MissingRejected(files)
    );

    let mut unsourced = decision.clone();
    unsourced.sources.clear();
    assert_eq!(
        unsourced.validate().unwrap_err(),
        ArchitectureDecisionError::MissingSources
    );

    let mut excerpt = decision.clone();
    let source_id = excerpt.sources[0].id;
    excerpt.sources[0].source = EvidenceKind::QuotedExcerpt {
        locator: "docs/storage.md".into(),
        start: 8,
        end: 2,
        quote: "fsync".into(),
    };
    assert_eq!(
        excerpt.validate().unwrap_err(),
        ArchitectureDecisionError::InvalidExcerpt(source_id)
    );

    let mut risk = decision.clone();
    risk.residual_risk.statement = " ".into();
    assert_eq!(
        risk.validate().unwrap_err(),
        ArchitectureDecisionError::BlankResidualRisk
    );

    let mut cycle = decision.clone();
    cycle.supersedes = Some(cycle.id);
    assert_eq!(
        cycle.validate().unwrap_err(),
        ArchitectureDecisionError::SupersedesSelf(cycle.id)
    );

    let mut future = decision.clone();
    future.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        future.validate().unwrap_err(),
        ArchitectureDecisionError::UnsupportedSchema(future.schema_version)
    );

    for key in PRIVATE_KEYS {
        let mut value = serde_json::to_value(&decision).unwrap();
        value[key] = serde_json::json!("hidden");
        assert!(
            serde_json::from_value::<ArchitectureDecision>(value).is_err(),
            "accepted {key}"
        );
    }
    let mut rejected = serde_json::to_value(&decision).unwrap();
    rejected["rejected"][0]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ArchitectureDecision>(rejected).is_err());
    let mut risk_key = serde_json::to_value(&decision).unwrap();
    risk_key["residual_risk"]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<ArchitectureDecision>(risk_key).is_err());
}
