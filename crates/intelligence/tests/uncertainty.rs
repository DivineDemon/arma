//! P12.09: uncertainty resolution prefers findings and reversible assumptions,
//! and gates irreversible or authorization decisions.

use std::{fs, path::Path};

use arma_intelligence::{
    AMBIGUOUS_DELETION_REASON, FindingSource, GateKind, MISSING_AUTHORIZATION_REASON,
    ResearchFinding, ResolutionStep, UncertaintyDisposition, UncertaintyInput, resolve_uncertainty,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    objective: String,
    #[serde(default)]
    findings: Vec<ResearchFinding>,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
struct Expect {
    disposition: UncertaintyDisposition,
    reason: Option<String>,
    has_assumption: bool,
    block_kind: Option<String>,
    #[serde(default)]
    applied_finding_ids: Vec<String>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/uncertainty/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

#[test]
fn gold_cases_match_policy() {
    let gold = load();
    for case in gold.cases {
        let decision = resolve_uncertainty(&UncertaintyInput {
            objective: case.objective.clone(),
            requirements: None,
            findings: case.findings.clone(),
        });
        assert_eq!(
            decision.disposition, case.expect.disposition,
            "{} disposition",
            case.id
        );
        assert_eq!(decision.reason, case.expect.reason, "{} reason", case.id);
        assert_eq!(
            !decision.recorded_assumptions.is_empty(),
            case.expect.has_assumption,
            "{} assumptions",
            case.id
        );
        if !case.expect.applied_finding_ids.is_empty() {
            assert_eq!(
                decision.applied_finding_ids, case.expect.applied_finding_ids,
                "{} findings",
                case.id
            );
        }
        match case.expect.block_kind.as_deref() {
            Some("ambiguous_deletion") => {
                assert!(
                    decision.steps.iter().any(|step| matches!(
                        step,
                        ResolutionStep::Block {
                            gate: GateKind::AmbiguousDeletion,
                            ..
                        }
                    )),
                    "{} missing ambiguous deletion block",
                    case.id
                );
            }
            Some("authorization") => {
                assert!(
                    decision.steps.iter().any(|step| matches!(
                        step,
                        ResolutionStep::Block {
                            gate: GateKind::Authorization,
                            ..
                        }
                    )),
                    "{} missing authorization block",
                    case.id
                );
            }
            Some(other) => panic!("{} unknown block_kind {other}", case.id),
            None => {
                assert!(
                    !decision
                        .steps
                        .iter()
                        .any(|step| matches!(step, ResolutionStep::Block { .. })),
                    "{} unexpected block",
                    case.id
                );
            }
        }
    }
}

#[test]
fn simple_inferred_defaults_proceed() {
    let decision = resolve_uncertainty(&UncertaintyInput {
        objective: "Fix the typo in crates/engine/src/lib.rs".into(),
        requirements: None,
        findings: vec![],
    });
    assert_eq!(decision.disposition, UncertaintyDisposition::Proceed);
    assert!(decision.reason.is_none());
    assert_eq!(decision.recorded_assumptions.len(), 1);
    assert!(
        decision.recorded_assumptions[0]
            .to_ascii_lowercase()
            .contains("formatting")
    );
    assert!(decision.disposition.allows_progress());
}

#[test]
fn consequential_ambiguous_deletion_blocks_with_exact_reason() {
    let decision = resolve_uncertainty(&UncertaintyInput {
        objective: "Maybe delete the old export snapshots if possible.".into(),
        requirements: None,
        findings: vec![ResearchFinding {
            id: "F1".into(),
            source: FindingSource::Docs,
            detail: "Old means older than 30 days.".into(),
            resolves: Some("hedged_intent".into()),
        }],
    });
    assert_eq!(decision.disposition, UncertaintyDisposition::Blocked);
    assert_eq!(decision.reason.as_deref(), Some(AMBIGUOUS_DELETION_REASON));
    assert!(decision.applied_finding_ids.is_empty());
    assert!(decision.recorded_assumptions.is_empty());
    match &decision.steps[..] {
        [
            ResolutionStep::Block {
                gate: GateKind::AmbiguousDeletion,
                reason,
            },
        ] => assert_eq!(reason, AMBIGUOUS_DELETION_REASON),
        other => panic!("expected a single ambiguous-deletion block, got {other:?}"),
    }
}

#[test]
fn findings_are_preferred_before_assumptions_on_safe_work() {
    let decision = resolve_uncertainty(&UncertaintyInput {
        objective: "Maybe tighten the wording in docs/threat-model.md if possible.".into(),
        requirements: None,
        findings: vec![ResearchFinding {
            id: "F-docs".into(),
            source: FindingSource::Code,
            detail: "Trust boundaries section already states the invariant.".into(),
            resolves: Some("hedged_intent".into()),
        }],
    });
    assert_eq!(decision.disposition, UncertaintyDisposition::Proceed);
    assert_eq!(decision.applied_finding_ids, vec!["F-docs".to_string()]);
    assert!(decision.recorded_assumptions.is_empty());
    assert!(matches!(
        decision.steps.first(),
        Some(ResolutionStep::AppliedFinding {
            finding_id,
            source: FindingSource::Code,
            ..
        }) if finding_id == "F-docs"
    ));
}

#[test]
fn authorization_gate_uses_exact_reason() {
    let decision = resolve_uncertainty(&UncertaintyInput {
        objective: "Rotate the production API token and update the secret store.".into(),
        requirements: None,
        findings: vec![],
    });
    assert_eq!(decision.disposition, UncertaintyDisposition::Blocked);
    assert_eq!(
        decision.reason.as_deref(),
        Some(MISSING_AUTHORIZATION_REASON)
    );
}

#[test]
fn please_delete_is_not_a_universal_authorization_statement() {
    let decision = resolve_uncertainty(&UncertaintyInput {
        objective: "Please delete all files under tmp/cache/.".into(),
        requirements: None,
        findings: vec![],
    });
    assert_eq!(decision.disposition, UncertaintyDisposition::Blocked);
    assert_eq!(
        decision.reason.as_deref(),
        Some(MISSING_AUTHORIZATION_REASON)
    );
    assert!(decision.steps.iter().any(|step| matches!(
        step,
        ResolutionStep::Block {
            gate: GateKind::Authorization,
            ..
        }
    )));

    // A destructive request phrase must not authorize unrelated auth or
    // irreversible work mentioned in the same objective.
    let decision = resolve_uncertainty(&UncertaintyInput {
        objective: "Please delete the cache and rotate the production API token.".into(),
        requirements: None,
        findings: vec![],
    });
    assert_eq!(decision.disposition, UncertaintyDisposition::Blocked);
    assert_eq!(
        decision.reason.as_deref(),
        Some(MISSING_AUTHORIZATION_REASON)
    );
}
