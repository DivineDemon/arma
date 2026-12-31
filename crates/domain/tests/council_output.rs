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
use proptest::prelude::*;
use std::path::Path;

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

#[test]
fn unsafe_write_paths_are_rejected_and_outer_whitespace_is_trimmed() {
    let mut f = fixture(CouncilOutputMode::Architecture, CodeChangeGrant::Authorized);
    f.objective.objective = "Apply the cited journal layout in src/lib.rs.".into();

    // Blank paths are reported as blank.
    for path in ["", "   ", "\t"] {
        let mut output = f.output.clone();
        output.proposed_writes = vec![write(path)];
        assert!(
            matches!(
                assess_council_output(&f.objective, &output),
                Err(CouncilOutputError::BlankWritePath)
            ),
            "{path:?} must be blank"
        );
    }

    // Unsafe paths are rejected as invalid.
    for path in [
        "../escape",
        "src/../lib.rs",
        "src/./lib.rs",
        "./x",
        ".",
        "..",
        "a//b",
        "a/",
        "/abs",
        "a\\b",
        "C:/x",
        "C:\\x",
        "\\\\server\\share",
        "src/lib.rs\u{0}",
        "src/li\nb",
    ] {
        let mut output = f.output.clone();
        output.proposed_writes = vec![write(path)];
        assert!(
            matches!(
                assess_council_output(&f.objective, &output),
                Err(CouncilOutputError::InvalidWritePath(_))
            ),
            "{path:?} must be an invalid write path"
        );
    }

    // Outer whitespace is trimmed, so padded duplicates collapse.
    let mut output = f.output.clone();
    output.proposed_writes = vec![write(" src/lib.rs "), write("src/lib.rs")];
    assert!(matches!(
        assess_council_output(&f.objective, &output),
        Err(CouncilOutputError::DuplicateWritePath(path)) if path == "src/lib.rs"
    ));

    // Whitespace inside a component is not canonicalization.
    let mut output = f.output.clone();
    output.proposed_writes = vec![write(" src / lib.rs ")];
    assert!(matches!(
        assess_council_output(&f.objective, &output),
        Err(CouncilOutputError::InvalidWritePath(_))
    ));

    // A safe padded path is admitted with the trimmed path.
    let mut output = f.output.clone();
    output.proposed_writes = vec![write(" src/lib.rs ")];
    let report = assess_council_output(&f.objective, &output).unwrap();
    assert_eq!(report.admitted_writes.len(), 1);
    assert_eq!(report.admitted_writes[0].path, "src/lib.rs");
}

// ---------------------------------------------------------------------------
// Gauntlet 1.14: adversarial safe-relative-path validation.
// ---------------------------------------------------------------------------

fn assess_one_write_path(
    path: &str,
) -> Result<arma_domain::CouncilOutputReport, CouncilOutputError> {
    let fixture = fixture(CouncilOutputMode::Architecture, CodeChangeGrant::Authorized);
    let mut output = fixture.output.clone();
    output.proposed_writes = vec![write(path)];
    assess_council_output(&fixture.objective, &output)
}

/// Every admitted path must satisfy the documented canonical contract.
fn assert_canonical_relative(path: &str) {
    assert!(!path.is_empty(), "admitted path must not be empty");
    assert!(!path.starts_with('/'), "absolute path admitted: {path:?}");
    assert!(!path.contains('\\'), "backslash admitted: {path:?}");
    assert!(!path.contains(':'), "drive/ADS prefix admitted: {path:?}");
    assert!(
        !path.chars().any(char::is_control),
        "control character admitted: {path:?}"
    );
    for component in path.split('/') {
        assert!(!component.is_empty(), "empty component in {path:?}");
        assert_ne!(component, ".", "dot component in {path:?}");
        assert_ne!(component, "..", "parent component in {path:?}");
        assert_eq!(
            component.trim(),
            component,
            "untrimmed component in {path:?}"
        );
    }
}

#[test]
fn traversal_and_escape_path_corpus_is_rejected() {
    // Whitespace-only paths are blank.
    for path in ["", "   ", "\t", "\n", " \u{00a0} ", "\u{0009}\u{000a}"] {
        assert!(
            matches!(
                assess_one_write_path(path),
                Err(CouncilOutputError::BlankWritePath)
            ),
            "{path:?} must be blank"
        );
    }

    // Every input that could escape the workspace root or smuggle a
    // separator / prefix / control byte is invalid.
    let invalid = [
        "../escape",
        "../",
        "/..",
        "/etc/passwd",
        "//server/share",
        "///x",
        "src/../lib.rs",
        "src/./lib.rs",
        "./x",
        ".",
        "..",
        "a//b",
        "a/",
        "a//",
        "a/./",
        "src/./../lib",
        "a/b/../../c",
        "a\\b",
        "..\\escape",
        "\\\\server\\share",
        "C:/x",
        "C:foo",
        "c:foo",
        "C:\\x",
        "src/lib.rs\u{0}",
        "src/li\nb",
        "src/li\rb",
        "src/li\tb",
        "foo\u{7f}bar",
        "foo\u{1b}bar",
        ".. ",
        " ..",
        ".. /x",
        "a/ /b",
        "a/ b/c",
        "a/b /c",
    ];
    for path in invalid {
        assert!(
            matches!(
                assess_one_write_path(path),
                Err(CouncilOutputError::InvalidWritePath(_))
            ),
            "{path:?} must be rejected as invalid"
        );
    }
}

#[test]
fn non_escaping_trick_names_are_admitted_but_stay_confined() {
    // Windows reserved device names, trailing dots/spaces, protected dirs/files,
    // BiDi overrides, and case-folded duplicates are rejected fail-closed (S0.8).
    let blocked = [
        "CON",
        "NUL",
        "COM1",
        "LPT1",
        "con.txt",
        "NUL.md",
        "COM7.log",
        "LPT9",
        "CON.",
        "foo.",
        "foo/bar.",
        ".git/hooks/pre-commit",
        ".GIT/config",
        ".arma/state.db",
        ".env",
        ".env.local",
        "sub/.ENV.prod",
        "src/\u{202e}gnp.rs",
        "src/\u{200f}file.rs",
        "...",
        "a/.../b",
    ];
    for raw in blocked {
        assert!(
            matches!(
                assess_one_write_path(raw),
                Err(CouncilOutputError::InvalidWritePath(_))
            ),
            "{raw:?} must be rejected fail-closed"
        );
    }

    // Case-folded duplicate write paths collide.
    let f = fixture(CouncilOutputMode::Architecture, CodeChangeGrant::Authorized);
    let mut dup_out = f.output.clone();
    dup_out.proposed_writes = vec![write("src/Foo.rs"), write("src/foo.rs")];
    assert!(matches!(
        assess_council_output(&f.objective, &dup_out),
        Err(CouncilOutputError::DuplicateWritePath(_))
    ));

    // These names contain no separator, reserved name, trailing dot, BiDi char,
    // or protected component and stay confined to root.
    let contained = [
        "~user",
        "$HOME",
        "~",
        "$HOME/x",
        "%2e%2e/x",
        "%2Fetc",
        "..%2f..%2fetc",
        "café",
        "cafe\u{301}",
        "＼＼server",
        "．．／x",
        "a／b",
        "com0",
        "lpt0",
        "COM¹",
        "normal/path/file.rs",
        "a-b_c.d/e",
        " src/lib.rs ",
        // BOM-prefixed dots are a literal name, not the parent component.
        "\u{feff}..",
    ];
    let root = Path::new("/workspace/root");
    for raw in contained {
        let report = assess_one_write_path(raw)
            .unwrap_or_else(|error| panic!("{raw:?} should be admitted, got {error:?}"));
        assert_eq!(report.admitted_writes.len(), 1);
        let admitted = &report.admitted_writes[0].path;
        assert_canonical_relative(admitted);
        let joined = root.join(admitted);
        assert!(
            joined.starts_with(root),
            "joining {admitted:?} escaped the root: {}",
            joined.display()
        );
        // The canonical output is a fixed point.
        let again = assess_one_write_path(admitted)
            .unwrap_or_else(|error| panic!("canonical {admitted:?} re-rejected: {error:?}"));
        assert_eq!(&again.admitted_writes[0].path, admitted);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// For ANY string, a single Authorized write either fails path
    /// validation or admits a canonical path that can never lexically escape
    /// a workspace root and is stable on re-validation.
    #[test]
    fn admitted_paths_are_always_confined(raw in any::<String>()) {
        let root = Path::new("/workspace/root");
        match assess_one_write_path(&raw) {
            Ok(report) => {
                prop_assert_eq!(report.admitted_writes.len(), 1);
                let admitted = &report.admitted_writes[0].path;
                assert_canonical_relative(admitted);
                prop_assert!(
                    root.join(admitted).starts_with(root),
                    "{} escapes root for raw {:?}",
                    root.join(admitted).display(),
                    raw
                );
                let again = assess_one_write_path(admitted)
                    .expect("canonical admitted path must re-validate");
                prop_assert_eq!(&again.admitted_writes[0].path, admitted);
            }
            Err(error) => prop_assert!(
                matches!(
                    error,
                    CouncilOutputError::BlankWritePath
                        | CouncilOutputError::InvalidWritePath(_)
                ),
                "unexpected error {error:?} for raw {raw:?}"
            ),
        }
    }
}
