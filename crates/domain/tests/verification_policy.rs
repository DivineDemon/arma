//! P18.01: verification policy by task type and risk.

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use arma_domain::*;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn obligation(critical: bool, security: bool) -> AcceptanceObligation {
    AcceptanceObligation {
        criterion_id: AcceptanceCriterionId::generate(),
        statement: "The change meets this obligation.".into(),
        critical,
        security,
    }
}

fn case(
    task_type: VerificationTaskType,
    risk: VerificationRisk,
    obligations: Vec<AcceptanceObligation>,
) -> VerificationCase {
    VerificationCase {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        task_type,
        risk,
        obligations,
    }
}

fn resolve(
    task_type: VerificationTaskType,
    risk: VerificationRisk,
    obligations: Vec<AcceptanceObligation>,
) -> VerificationPolicy {
    resolve_verification_policy(&case(task_type, risk, obligations)).unwrap()
}

fn prove(check: VerificationCheck) -> CheckSubmission {
    CheckSubmission {
        check,
        outcome: VerificationOutcome::Proved {
            class: check.admissible_evidence()[0],
        },
    }
}

fn prove_required(policy: &VerificationPolicy) -> Vec<CheckSubmission> {
    policy.checks.iter().map(|item| prove(item.check)).collect()
}

fn gate(report: &GateReport, check: VerificationCheck) -> &CheckGate {
    report
        .checks
        .iter()
        .find(|item| item.check == check)
        .unwrap()
}

fn is_narrow(task_type: VerificationTaskType) -> bool {
    matches!(
        task_type,
        VerificationTaskType::Mechanical | VerificationTaskType::Docs | VerificationTaskType::Test
    )
}

fn needs_reviewer_at_low_risk(task_type: VerificationTaskType) -> bool {
    matches!(
        task_type,
        VerificationTaskType::Migration
            | VerificationTaskType::Architecture
            | VerificationTaskType::Unknown
    )
}

#[test]
fn trivial_change_gets_proportionate_checks() {
    let trivial = resolve(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );
    let feature = resolve(
        VerificationTaskType::Feature,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );

    assert!(trivial.proportionate);
    assert!(!feature.proportionate);
    assert_eq!(
        trivial.reviewer.reason,
        ReviewerThreshold::REASON_NOT_REQUIRED
    );
    assert!(!trivial.reviewer.required);

    let trivial_checks: BTreeSet<_> = trivial.checks.iter().map(|item| item.check).collect();
    let feature_checks: BTreeSet<_> = feature.checks.iter().map(|item| item.check).collect();
    assert!(trivial_checks.is_subset(&feature_checks));
    assert!(trivial_checks.len() < feature_checks.len());
    assert_eq!(
        trivial_checks,
        BTreeSet::from([
            VerificationCheck::RevisionPin,
            VerificationCheck::AffectedSurface,
        ])
    );
    assert!(feature.requires(VerificationCheck::RequiredSuite));
    assert!(!feature.requires(VerificationCheck::IndependentReview));
    assert!(!trivial.requires(VerificationCheck::CriticalTests));
    assert!(!trivial.requires(VerificationCheck::SecurityRequirements));

    let report = judge_verification(
        &case(
            VerificationTaskType::Docs,
            VerificationRisk::Low,
            vec![obligation(false, false)],
        ),
        &prove_required(&trivial),
    )
    .unwrap();
    assert!(report.policy.proportionate);
    assert_eq!(report.completion, CompletionDecision::Accepted);
    assert_eq!(
        gate(&report, VerificationCheck::RequiredSuite).status,
        GateStatus::NotRequired {}
    );
    assert_eq!(
        gate(&report, VerificationCheck::IndependentReview).status,
        GateStatus::NotRequired {}
    );
}

#[test]
fn executor_cannot_skip_critical_tests() {
    let obligations = vec![obligation(true, false)];
    let policy = resolve(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        obligations.clone(),
    );
    assert!(!policy.proportionate);
    assert!(policy.requires(VerificationCheck::CriticalTests));
    assert_eq!(policy.reviewer.reason, ReviewerThreshold::REASON_OBLIGATION);
    let critical = policy
        .checks
        .iter()
        .find(|item| item.check == VerificationCheck::CriticalTests)
        .unwrap();
    assert_eq!(critical.waiver, WaiverRule::Forbidden);
    assert_eq!(critical.fail, FailBehavior::BlockCompletion);
    assert!(
        !critical
            .evidence
            .contains(&VerificationEvidenceClass::ManualObservation)
    );

    let mut submissions = prove_required(&policy);
    let skipped = submissions
        .iter_mut()
        .find(|item| item.check == VerificationCheck::CriticalTests)
        .unwrap();
    skipped.outcome = VerificationOutcome::SkippedByExecutor {};
    let report = judge_verification(
        &case(
            VerificationTaskType::Mechanical,
            VerificationRisk::Low,
            obligations,
        ),
        &submissions,
    )
    .unwrap();
    assert_eq!(report.completion, CompletionDecision::Blocked);
    assert_eq!(
        gate(&report, VerificationCheck::CriticalTests).status,
        GateStatus::WaiverRejected {}
    );

    let mut claimed = prove_required(&report.policy);
    let claim = claimed
        .iter_mut()
        .find(|item| item.check == VerificationCheck::CriticalTests)
        .unwrap();
    claim.outcome = VerificationOutcome::ModelClaim {};
    let report = judge_verification(
        &case(
            VerificationTaskType::Mechanical,
            VerificationRisk::Low,
            vec![obligation(true, false)],
        ),
        &claimed,
    )
    .unwrap();
    assert_eq!(
        gate(&report, VerificationCheck::CriticalTests).status,
        GateStatus::Inadmissible {}
    );
    assert_eq!(report.completion, CompletionDecision::Blocked);
}

#[test]
fn executor_cannot_skip_security_requirements() {
    let obligations = vec![obligation(false, true)];
    let policy = resolve(
        VerificationTaskType::Test,
        VerificationRisk::Low,
        obligations.clone(),
    );
    assert!(!policy.proportionate);
    assert!(policy.requires(VerificationCheck::SecurityRequirements));
    assert!(policy.requires(VerificationCheck::IndependentReview));
    let security = policy
        .checks
        .iter()
        .find(|item| item.check == VerificationCheck::SecurityRequirements)
        .unwrap();
    assert_eq!(security.waiver, WaiverRule::Forbidden);
    assert!(
        !security
            .evidence
            .contains(&VerificationEvidenceClass::ManualObservation)
    );
    assert!(
        security
            .evidence
            .contains(&VerificationEvidenceClass::SecurityCheck)
    );

    let mut submissions = prove_required(&policy);
    submissions
        .iter_mut()
        .find(|item| item.check == VerificationCheck::SecurityRequirements)
        .unwrap()
        .outcome = VerificationOutcome::SkippedByExecutor {};
    let report = judge_verification(
        &case(
            VerificationTaskType::Test,
            VerificationRisk::Low,
            obligations,
        ),
        &submissions,
    )
    .unwrap();
    assert_eq!(report.completion, CompletionDecision::Blocked);
    assert_eq!(
        gate(&report, VerificationCheck::SecurityRequirements).status,
        GateStatus::WaiverRejected {}
    );
}

#[test]
fn model_claim_and_manual_observation_do_not_complete() {
    let sample = case(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );
    let policy = resolve_verification_policy(&sample).unwrap();
    let claimed: Vec<_> = policy
        .checks
        .iter()
        .map(|item| CheckSubmission {
            check: item.check,
            outcome: VerificationOutcome::ModelClaim {},
        })
        .collect();
    let report = judge_verification(&sample, &claimed).unwrap();
    assert_eq!(report.completion, CompletionDecision::Blocked);
    assert_eq!(
        gate(&report, VerificationCheck::RevisionPin).status,
        GateStatus::Inadmissible {}
    );

    let manual: Vec<_> = policy
        .checks
        .iter()
        .map(|item| CheckSubmission {
            check: item.check,
            outcome: VerificationOutcome::Proved {
                class: VerificationEvidenceClass::ManualObservation,
            },
        })
        .collect();
    let report = judge_verification(&sample, &manual).unwrap();
    assert_eq!(report.completion, CompletionDecision::Blocked);
    assert!(
        report
            .checks
            .iter()
            .all(|item| { !item.required || item.status == GateStatus::Inadmissible {} })
    );

    for check in VerificationCheck::ALL {
        assert!(!check.admits(VerificationEvidenceClass::ManualObservation));
    }
}

#[test]
fn policy_matrix_matches_task_type_and_risk() {
    let task_types = [
        VerificationTaskType::Mechanical,
        VerificationTaskType::Docs,
        VerificationTaskType::Test,
        VerificationTaskType::Feature,
        VerificationTaskType::Refactor,
        VerificationTaskType::Migration,
        VerificationTaskType::Architecture,
        VerificationTaskType::Unknown,
    ];
    let risks = [
        VerificationRisk::Low,
        VerificationRisk::Elevated,
        VerificationRisk::High,
        VerificationRisk::Critical,
        VerificationRisk::Unassessed,
    ];
    for task_type in task_types {
        for risk in risks {
            for kind in 0..6 {
                let obligations = obligations(kind);
                let policy = resolve(task_type, risk, obligations.clone());
                let any_critical = obligations.iter().any(|item| item.critical);
                let any_security = obligations.iter().any(|item| item.security);
                let proportionate = is_narrow(task_type)
                    && risk == VerificationRisk::Low
                    && !any_critical
                    && !any_security;
                let review = any_critical
                    || any_security
                    || risk != VerificationRisk::Low
                    || needs_reviewer_at_low_risk(task_type);
                assert_eq!(
                    policy.proportionate, proportionate,
                    "{task_type:?} {risk:?} {kind}"
                );
                assert_eq!(policy.reviewer.required, review);
                assert_eq!(
                    policy.requires(VerificationCheck::IndependentReview),
                    review
                );
                assert!(policy.requires(VerificationCheck::RevisionPin));
                assert!(policy.requires(VerificationCheck::AffectedSurface));
                assert_eq!(
                    policy.requires(VerificationCheck::CriticalTests),
                    any_critical
                );
                assert_eq!(
                    policy.requires(VerificationCheck::SecurityRequirements),
                    any_security
                );
                assert_eq!(
                    policy.requires(VerificationCheck::RequiredSuite),
                    !proportionate
                );
                let got: Vec<_> = policy.checks.iter().map(|item| item.check).collect();
                let expect: Vec<_> = VerificationCheck::ALL
                    .into_iter()
                    .filter(|check| policy.requires(*check))
                    .collect();
                assert_eq!(got, expect);
                for required in &policy.checks {
                    assert_eq!(required.waiver, WaiverRule::Forbidden);
                    assert_eq!(required.fail, FailBehavior::BlockCompletion);
                    assert_eq!(
                        required.evidence,
                        required.check.admissible_evidence().to_vec()
                    );
                }
                assert_eq!(policy.mappings.len(), obligations.len());
                for (obligation, mapping) in obligations.iter().zip(&policy.mappings) {
                    assert_eq!(mapping.criterion_id, obligation.criterion_id);
                    assert_eq!(mapping.critical, obligation.critical);
                    assert_eq!(mapping.security, obligation.security);
                    assert!(mapping_has(mapping, VerificationCheck::RevisionPin));
                    assert!(mapping_has(mapping, VerificationCheck::AffectedSurface));
                    assert_eq!(
                        mapping_has(mapping, VerificationCheck::CriticalTests),
                        obligation.critical
                    );
                    assert_eq!(
                        mapping_has(mapping, VerificationCheck::SecurityRequirements),
                        obligation.security
                    );
                    assert_eq!(
                        mapping_has(mapping, VerificationCheck::RequiredSuite),
                        !proportionate
                    );
                    assert_eq!(
                        mapping_has(mapping, VerificationCheck::IndependentReview),
                        review
                    );
                    for mapped in &mapping.checks {
                        assert_eq!(mapped.waiver, WaiverRule::Forbidden);
                        assert_eq!(mapped.on_fail, FailBehavior::BlockCompletion);
                        assert!(
                            !mapped
                                .evidence
                                .contains(&VerificationEvidenceClass::ManualObservation)
                        );
                    }
                }
            }
        }
    }
}

fn obligations(kind: u8) -> Vec<AcceptanceObligation> {
    match kind {
        0 => Vec::new(),
        1 => vec![obligation(false, false)],
        2 => vec![obligation(true, false)],
        3 => vec![obligation(false, true)],
        4 => vec![obligation(true, true)],
        5 => vec![obligation(false, false), obligation(true, true)],
        _ => unreachable!(),
    }
}

fn mapping_has(mapping: &CriterionMapping, check: VerificationCheck) -> bool {
    mapping.checks.iter().any(|item| item.check == check)
}

#[test]
fn acceptance_mapping_keeps_ordinary_obligations_off_critical_checks() {
    let ordinary = obligation(false, false);
    let critical = obligation(true, true);
    let ordinary_id = ordinary.criterion_id;
    let critical_id = critical.criterion_id;
    let policy = resolve(
        VerificationTaskType::Feature,
        VerificationRisk::High,
        vec![ordinary, critical],
    );
    let ordinary_mapping = policy.mapping(ordinary_id).unwrap();
    let critical_mapping = policy.mapping(critical_id).unwrap();
    assert!(!mapping_has(
        ordinary_mapping,
        VerificationCheck::CriticalTests
    ));
    assert!(!mapping_has(
        ordinary_mapping,
        VerificationCheck::SecurityRequirements
    ));
    assert!(mapping_has(
        critical_mapping,
        VerificationCheck::CriticalTests
    ));
    assert!(mapping_has(
        critical_mapping,
        VerificationCheck::SecurityRequirements
    ));
    assert!(mapping_has(
        ordinary_mapping,
        VerificationCheck::RequiredSuite
    ));
    assert!(mapping_has(
        critical_mapping,
        VerificationCheck::IndependentReview
    ));
}

#[test]
fn failed_inconclusive_and_unrequired_failure_block() {
    let sample = case(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );
    let policy = resolve_verification_policy(&sample).unwrap();
    for outcome in [
        VerificationOutcome::Failed {},
        VerificationOutcome::Inconclusive {},
    ] {
        let mut submissions = prove_required(&policy);
        submissions[0].outcome = outcome;
        let report = judge_verification(&sample, &submissions).unwrap();
        assert_eq!(report.completion, CompletionDecision::Blocked);
        assert!(
            gate(&report, submissions[0].check)
                .status
                .blocks_completion()
        );
    }

    let mut submissions = prove_required(&policy);
    submissions.push(CheckSubmission {
        check: VerificationCheck::RequiredSuite,
        outcome: VerificationOutcome::Failed {},
    });
    let report = judge_verification(&sample, &submissions).unwrap();
    assert!(!policy.requires(VerificationCheck::RequiredSuite));
    assert_eq!(
        gate(&report, VerificationCheck::RequiredSuite).status,
        GateStatus::Failed {}
    );
    assert_eq!(report.completion, CompletionDecision::Blocked);

    submissions.last_mut().unwrap().outcome = VerificationOutcome::SkippedByExecutor {};
    let report = judge_verification(&sample, &submissions).unwrap();
    assert_eq!(
        gate(&report, VerificationCheck::RequiredSuite).status,
        GateStatus::NotRequired {}
    );
    assert_eq!(report.completion, CompletionDecision::Accepted);
}

#[test]
fn wrong_evidence_class_does_not_satisfy_the_check() {
    let sample = case(
        VerificationTaskType::Architecture,
        VerificationRisk::Critical,
        vec![obligation(true, true)],
    );
    let policy = resolve_verification_policy(&sample).unwrap();
    let mut submissions = prove_required(&policy);
    submissions
        .iter_mut()
        .find(|item| item.check == VerificationCheck::CriticalTests)
        .unwrap()
        .outcome = VerificationOutcome::Proved {
        class: VerificationEvidenceClass::SecurityCheck,
    };
    let report = judge_verification(&sample, &submissions).unwrap();
    assert_eq!(
        gate(&report, VerificationCheck::CriticalTests).status,
        GateStatus::Inadmissible {}
    );

    submissions
        .iter_mut()
        .find(|item| item.check == VerificationCheck::CriticalTests)
        .unwrap()
        .outcome = VerificationOutcome::Proved {
        class: VerificationEvidenceClass::CheckReport,
    };
    submissions
        .iter_mut()
        .find(|item| item.check == VerificationCheck::SecurityRequirements)
        .unwrap()
        .outcome = VerificationOutcome::Proved {
        class: VerificationEvidenceClass::IndependentReview,
    };
    let report = judge_verification(&sample, &submissions).unwrap();
    assert_eq!(
        gate(&report, VerificationCheck::CriticalTests).status,
        GateStatus::Satisfied {
            class: VerificationEvidenceClass::CheckReport,
        }
    );
    assert_eq!(
        gate(&report, VerificationCheck::SecurityRequirements).status,
        GateStatus::Inadmissible {}
    );
    assert_eq!(report.completion, CompletionDecision::Blocked);

    submissions
        .iter_mut()
        .find(|item| item.check == VerificationCheck::SecurityRequirements)
        .unwrap()
        .outcome = VerificationOutcome::Proved {
        class: VerificationEvidenceClass::SecurityCheck,
    };
    let report = judge_verification(&sample, &submissions).unwrap();
    assert_eq!(report.completion, CompletionDecision::Accepted);
}

#[test]
fn missing_required_check_blocks_and_a_narrow_skip_is_rejected() {
    let sample = case(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        Vec::new(),
    );
    let report = judge_verification(&sample, &[]).unwrap();
    assert!(report.policy.proportionate);
    assert_eq!(report.completion, CompletionDecision::Blocked);
    assert_eq!(
        gate(&report, VerificationCheck::AffectedSurface).status,
        GateStatus::Missing {}
    );

    let report = judge_verification(
        &sample,
        &[
            prove(VerificationCheck::RevisionPin),
            CheckSubmission {
                check: VerificationCheck::AffectedSurface,
                outcome: VerificationOutcome::SkippedByExecutor {},
            },
        ],
    )
    .unwrap();
    assert_eq!(
        gate(&report, VerificationCheck::AffectedSurface).status,
        GateStatus::WaiverRejected {}
    );
    assert_eq!(report.completion, CompletionDecision::Blocked);
}

#[test]
fn reviewer_threshold_reasons_follow_a_fixed_priority() {
    let reason = |task_type, risk, critical, security| {
        resolve(task_type, risk, vec![obligation(critical, security)])
            .reviewer
            .reason
    };
    assert_eq!(
        reason(
            VerificationTaskType::Mechanical,
            VerificationRisk::Unassessed,
            true,
            false
        ),
        ReviewerThreshold::REASON_OBLIGATION
    );
    assert_eq!(
        reason(
            VerificationTaskType::Feature,
            VerificationRisk::Low,
            false,
            true
        ),
        ReviewerThreshold::REASON_OBLIGATION
    );
    assert_eq!(
        reason(
            VerificationTaskType::Migration,
            VerificationRisk::Unassessed,
            false,
            false
        ),
        ReviewerThreshold::REASON_UNASSESSED
    );
    assert_eq!(
        reason(
            VerificationTaskType::Mechanical,
            VerificationRisk::Elevated,
            false,
            false
        ),
        ReviewerThreshold::REASON_RISK
    );
    assert_eq!(
        reason(
            VerificationTaskType::Refactor,
            VerificationRisk::Critical,
            false,
            false
        ),
        ReviewerThreshold::REASON_RISK
    );
    assert_eq!(
        reason(
            VerificationTaskType::Unknown,
            VerificationRisk::Low,
            false,
            false
        ),
        ReviewerThreshold::REASON_TASK
    );
    assert_eq!(
        reason(
            VerificationTaskType::Architecture,
            VerificationRisk::Low,
            false,
            false
        ),
        ReviewerThreshold::REASON_TASK
    );
    assert_eq!(
        reason(
            VerificationTaskType::Mechanical,
            VerificationRisk::Low,
            false,
            false
        ),
        ReviewerThreshold::REASON_NOT_REQUIRED
    );
}

#[test]
fn rejects_invalid_cases_and_duplicate_submissions() {
    let mut sample = case(
        VerificationTaskType::Feature,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );
    sample.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        resolve_verification_policy(&sample).unwrap_err(),
        VerificationPolicyError::UnsupportedSchema(_)
    ));

    let mut sample = case(
        VerificationTaskType::Feature,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );
    let id = sample.obligations[0].criterion_id;
    sample.obligations[0].statement = " ".into();
    assert_eq!(
        resolve_verification_policy(&sample).unwrap_err(),
        VerificationPolicyError::BlankObligation(id)
    );

    let first = obligation(false, false);
    let mut repeated = obligation(true, false);
    repeated.criterion_id = first.criterion_id;
    let sample = case(
        VerificationTaskType::Feature,
        VerificationRisk::Low,
        vec![first, repeated],
    );
    assert_eq!(
        resolve_verification_policy(&sample).unwrap_err(),
        VerificationPolicyError::DuplicateObligation(sample.obligations[0].criterion_id)
    );
    assert!(matches!(
        judge_verification(&sample, &[]).unwrap_err(),
        VerificationJudgeError::Policy(VerificationPolicyError::DuplicateObligation(_))
    ));

    let sample = case(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        Vec::new(),
    );
    let error = judge_verification(
        &sample,
        &[
            prove(VerificationCheck::RevisionPin),
            prove(VerificationCheck::RevisionPin),
        ],
    )
    .unwrap_err();
    assert_eq!(
        error,
        VerificationJudgeError::DuplicateSubmission(VerificationCheck::RevisionPin)
    );
}

#[test]
fn resolution_is_deterministic_and_round_trips() {
    let sample = case(
        VerificationTaskType::Refactor,
        VerificationRisk::High,
        vec![obligation(true, false), obligation(false, true)],
    );
    let first = resolve_verification_policy(&sample).unwrap();
    let second = resolve_verification_policy(&sample).unwrap();
    assert_eq!(first, second);
    let wire = serde_json::to_value(&first).unwrap();
    let restored: VerificationPolicy = serde_json::from_value(wire).unwrap();
    assert_eq!(restored, first);
    let case_wire = serde_json::to_value(&sample).unwrap();
    let restored_case: VerificationCase = serde_json::from_value(case_wire).unwrap();
    assert_eq!(restored_case, sample);
    let report = judge_verification(&sample, &prove_required(&first)).unwrap();
    assert_eq!(report.policy, first);
    assert_eq!(report.completion, CompletionDecision::Accepted);
    let mut reversed = prove_required(&first);
    reversed.reverse();
    assert_eq!(
        judge_verification(&sample, &reversed).unwrap().completion,
        CompletionDecision::Accepted
    );
    let report_wire = serde_json::to_value(&report).unwrap();
    let restored_report: GateReport = serde_json::from_value(report_wire).unwrap();
    assert_eq!(restored_report, report);
}

#[test]
fn rejects_private_reasoning_and_unknown_variants() {
    let sample = case(
        VerificationTaskType::Mechanical,
        VerificationRisk::Low,
        vec![obligation(false, false)],
    );
    let wire = serde_json::to_value(&sample).unwrap();
    for key in PRIVATE_KEYS {
        reject_extra(&wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
        reject_extra(&wire, |value| {
            value["obligations"][0][key] = serde_json::json!("hidden");
        });
    }
    let policy = serde_json::to_value(resolve_verification_policy(&sample).unwrap()).unwrap();
    for key in PRIVATE_KEYS {
        reject_policy(&policy, |value| {
            value[key] = serde_json::json!("hidden");
        });
    }
    let mut submission = serde_json::to_value(prove(VerificationCheck::RevisionPin)).unwrap();
    submission["outcome"]["chain_of_thought"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<CheckSubmission>(submission).is_err());
    let mut claimed = serde_json::json!({
        "check": "affected_surface",
        "outcome": { "kind": "model_claim" }
    });
    claimed["outcome"]["reasoning"] = serde_json::json!("hidden");
    assert!(serde_json::from_value::<CheckSubmission>(claimed).is_err());

    assert!(serde_json::from_str::<VerificationTaskType>("\"bugfix\"").is_err());
    assert!(serde_json::from_str::<VerificationRisk>("\"trivial\"").is_err());
    assert!(serde_json::from_str::<VerificationCheck>("\"vibes\"").is_err());
    assert!(serde_json::from_str::<VerificationEvidenceClass>("\"rumor\"").is_err());
    assert!(serde_json::from_str::<WaiverRule>("\"allowed\"").is_err());
    assert!(serde_json::from_str::<FailBehavior>("\"ignore\"").is_err());
}

fn reject_extra(wire: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<VerificationCase>(value).is_err());
}

fn reject_policy(wire: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<VerificationPolicy>(value).is_err());
}
