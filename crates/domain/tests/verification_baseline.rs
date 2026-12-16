//! P18.02: baseline verification capture before edits.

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

fn issue(summary: &str, reproducible: bool) -> KnownIssue {
    KnownIssue {
        id: KnownIssueId::generate(),
        summary: summary.into(),
        reproducible,
    }
}

fn failed(check: &str, signature: &str) -> ObservedCheck {
    ObservedCheck {
        check: check.into(),
        outcome: ObservedOutcome::Failed {
            signature: signature.into(),
        },
    }
}

fn passed(check: &str) -> ObservedCheck {
    ObservedCheck {
        check: check.into(),
        outcome: ObservedOutcome::Passed {},
    }
}

fn setup(check: &str, reason: &str) -> ObservedCheck {
    ObservedCheck {
        check: check.into(),
        outcome: ObservedOutcome::SetupBroken {
            reason: reason.into(),
        },
    }
}

fn inconclusive(check: &str, reason: &str) -> ObservedCheck {
    ObservedCheck {
        check: check.into(),
        outcome: ObservedOutcome::Inconclusive {
            reason: reason.into(),
        },
    }
}

fn constraint(name: &str, value: &str) -> BaselineConstraint {
    BaselineConstraint {
        name: name.into(),
        value: value.into(),
    }
}

fn acceptance(check: &str) -> AcceptanceCheck {
    AcceptanceCheck {
        criterion_id: AcceptanceCriterionId::generate(),
        check: check.into(),
    }
}

fn capture(
    revision: &str,
    environment: Vec<BaselineConstraint>,
    known_issues: Vec<KnownIssue>,
    observations: Vec<ObservedCheck>,
    acceptance: Vec<AcceptanceCheck>,
    regression_binds: Vec<RegressionBind>,
) -> BaselineCapture {
    BaselineCapture {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: revision.into(),
        environment,
        known_issues,
        observations,
        acceptance,
        regression_binds,
    }
}

fn repair(
    baseline: &VerificationBaseline,
    revision: &str,
    observations: Vec<ObservedCheck>,
) -> RepairObservation {
    RepairObservation {
        schema_version: SchemaVersion::V1,
        root_task_id: baseline.root_task_id,
        revision: revision.into(),
        environment: baseline.environment.clone(),
        observations,
    }
}

fn comparison<'a>(report: &'a BaselineRepairReport, check: &str) -> &'a CheckComparison {
    report
        .checks
        .iter()
        .find(|item| item.check == check)
        .unwrap_or_else(|| panic!("missing check {check}"))
}

fn judgment<'a>(report: &'a BaselineRepairReport, check: &str) -> &'a AcceptanceJudgment {
    report
        .acceptance
        .iter()
        .find(|item| item.check == check)
        .unwrap_or_else(|| panic!("missing acceptance {check}"))
}

#[test]
fn capture_records_revision_failures_constraints_and_known_issues() {
    let defect = issue("counter returns 0", true);
    let known = issue("docs drift", false);
    let baseline = capture_verification_baseline(&capture(
        "  rev-before  ",
        vec![
            constraint(" rustc ", " 1.89.0 "),
            constraint("network", "denied"),
        ],
        vec![defect.clone(), known.clone()],
        vec![
            failed("  bug::repro  ", " expected 1 got 0 "),
            passed("bug::neighbor"),
            setup("harness", "missing fixture"),
        ],
        vec![acceptance("bug::repro")],
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap();

    assert_eq!(baseline.revision, "rev-before");
    assert_eq!(
        baseline.environment,
        vec![
            constraint("rustc", "1.89.0"),
            constraint("network", "denied"),
        ]
    );
    assert_eq!(baseline.known_issues[0].summary, "counter returns 0");
    assert!(baseline.known_issues[0].reproducible);
    assert_eq!(baseline.known_issues[1].id, known.id);
    assert!(!baseline.known_issues[1].reproducible);
    assert_eq!(
        baseline
            .failed_checks()
            .map(|item| (
                item.check.as_str(),
                match &item.outcome {
                    ObservedOutcome::Failed { signature } => signature.as_str(),
                    _ => panic!("failed_checks yielded a non-failure"),
                }
            ))
            .collect::<Vec<_>>(),
        vec![("bug::repro", "expected 1 got 0")]
    );
    assert_eq!(baseline.acceptance[0].check, "bug::repro");
    assert_eq!(baseline.bindings.len(), 1);
    assert_eq!(baseline.bindings[0].issue_id, defect.id);
    assert_eq!(baseline.bindings[0].check, "bug::repro");
    assert_eq!(baseline.bindings[0].signature, "expected 1 got 0");
    assert_eq!(baseline.bindings[0].revision, "rev-before");
}

#[test]
fn same_signature_is_preexisting_and_a_different_failure_is_a_regression() {
    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        Vec::new(),
        vec![
            failed("alpha", "old"),
            passed("beta"),
            failed("gamma", "left"),
        ],
        Vec::new(),
        Vec::new(),
    ))
    .unwrap();

    let introduced = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![
                failed("alpha", "old"),
                failed("beta", "new"),
                failed("gamma", "right"),
                failed("epsilon", "fresh"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        comparison(&introduced, "alpha").classification,
        CheckClassification::PreExistingFailure {
            signature: "old".into(),
        }
    );
    assert_eq!(
        comparison(&introduced, "beta").classification,
        CheckClassification::Regression {
            regression: RegressionKind::WasPassing {
                signature: "new".into(),
            },
        }
    );
    assert_eq!(
        comparison(&introduced, "gamma").classification,
        CheckClassification::Regression {
            regression: RegressionKind::ChangedSignature {
                before: "left".into(),
                after: "right".into(),
            },
        }
    );
    assert_eq!(
        comparison(&introduced, "epsilon").classification,
        CheckClassification::Regression {
            regression: RegressionKind::NewCheck {
                signature: "fresh".into(),
            },
        }
    );
    assert_eq!(introduced.completion, BaselineCompletion::Blocked);

    let held = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![failed("alpha", "old"), passed("beta"), passed("gamma")],
        ),
    )
    .unwrap();
    assert_eq!(
        comparison(&held, "alpha").classification,
        CheckClassification::PreExistingFailure {
            signature: "old".into(),
        }
    );
    assert_eq!(
        comparison(&held, "beta").classification,
        CheckClassification::UnchangedPass {}
    );
    assert_eq!(
        comparison(&held, "gamma").classification,
        CheckClassification::Repaired {}
    );
    assert!(
        !comparison(&held, "alpha")
            .classification
            .blocks_completion(false)
    );
    assert!(
        comparison(&held, "alpha")
            .classification
            .blocks_completion(true)
    );
    assert_eq!(held.completion, BaselineCompletion::Accepted);

    let omitted = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![passed("beta"), passed("gamma")],
        ),
    )
    .unwrap();
    assert!(omitted.checks.iter().all(|item| item.check != "alpha"));
    assert_eq!(omitted.completion, BaselineCompletion::Accepted);
}

#[test]
fn baseline_does_not_excuse_unmet_acceptance() {
    let owed = acceptance("alpha");
    let fresh = acceptance("gamma");
    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        Vec::new(),
        vec![failed("alpha", "old"), failed("beta", "old-beta")],
        vec![owed.clone(), fresh.clone()],
        Vec::new(),
    ))
    .unwrap();

    let still_owed = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![
                failed("alpha", "old"),
                failed("beta", "old-beta"),
                passed("gamma"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        comparison(&still_owed, "alpha").classification,
        CheckClassification::PreExistingFailure {
            signature: "old".into(),
        }
    );
    assert_eq!(
        judgment(&still_owed, "alpha").status,
        AcceptanceStatus::UnmetPreExisting {
            signature: "old".into(),
        }
    );
    assert_eq!(
        judgment(&still_owed, "gamma").status,
        AcceptanceStatus::Met {}
    );
    assert_eq!(
        comparison(&still_owed, "beta").classification,
        CheckClassification::PreExistingFailure {
            signature: "old-beta".into(),
        }
    );
    assert_eq!(still_owed.completion, BaselineCompletion::Blocked);

    let skipped = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![failed("beta", "old-beta"), passed("gamma")],
        ),
    )
    .unwrap();
    assert_eq!(
        judgment(&skipped, "alpha").status,
        AcceptanceStatus::Missing {}
    );
    assert_eq!(
        comparison(&skipped, "alpha").classification,
        CheckClassification::NotRechecked {}
    );
    assert_eq!(skipped.completion, BaselineCompletion::Blocked);

    let setup_owed = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![
                setup("alpha", "missing fixture"),
                failed("beta", "old-beta"),
                passed("gamma"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        judgment(&setup_owed, "alpha").status,
        AcceptanceStatus::UnmetSetup {
            reason: "missing fixture".into(),
        }
    );
    assert_eq!(
        comparison(&setup_owed, "alpha").classification,
        CheckClassification::BrokenSetup {
            reason: "missing fixture".into(),
        }
    );
    assert_eq!(setup_owed.completion, BaselineCompletion::Blocked);

    let wrong_failure = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![
                passed("alpha"),
                failed("beta", "old-beta"),
                failed("gamma", "nope"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        judgment(&wrong_failure, "alpha").status,
        AcceptanceStatus::Met {}
    );
    assert_eq!(
        judgment(&wrong_failure, "gamma").status,
        AcceptanceStatus::UnmetFailed {
            signature: "nope".into(),
        }
    );
    assert_eq!(
        comparison(&wrong_failure, "gamma").classification,
        CheckClassification::Regression {
            regression: RegressionKind::NewCheck {
                signature: "nope".into(),
            },
        }
    );
    assert_eq!(wrong_failure.completion, BaselineCompletion::Blocked);

    let cleared = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![passed("alpha"), failed("beta", "old-beta"), passed("gamma")],
        ),
    )
    .unwrap();
    assert!(judgment(&cleared, "alpha").status.is_met());
    assert!(judgment(&cleared, "gamma").status.is_met());
    assert_eq!(
        comparison(&cleared, "beta").classification,
        CheckClassification::PreExistingFailure {
            signature: "old-beta".into(),
        }
    );
    assert_eq!(cleared.completion, BaselineCompletion::Accepted);
    assert_eq!(cleared.acceptance[0].criterion_id, owed.criterion_id);
    assert_eq!(cleared.acceptance[1].criterion_id, fresh.criterion_id);
}

#[test]
fn bind_rejects_an_already_passing_check() {
    let defect = issue("counter returns 0", true);
    let error = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![passed("bug::repro")],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap_err();
    assert_eq!(
        error,
        BaselineError::AlreadyPassing {
            issue: defect.id,
            check: "bug::repro".into(),
        }
    );
}

#[test]
fn bind_rejects_a_broken_setup() {
    let defect = issue("counter returns 0", true);
    let error = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![setup("bug::repro", "missing fixture")],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap_err();
    assert_eq!(
        error,
        BaselineError::BrokenSetup {
            issue: defect.id,
            check: "bug::repro".into(),
            reason: "missing fixture".into(),
        }
    );
}

#[test]
fn bind_rejects_an_inconclusive_check() {
    let defect = issue("counter returns 0", true);
    let error = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![inconclusive("bug::repro", "runner timed out")],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap_err();
    assert_eq!(
        error,
        BaselineError::InconclusiveCheck {
            issue: defect.id,
            check: "bug::repro".into(),
            reason: "runner timed out".into(),
        }
    );
}

#[test]
fn bind_rejects_an_issue_that_is_not_reproducible() {
    let defect = issue("intermittent timeout", false);
    let error = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![failed("bug::repro", "timed out")],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap_err();
    assert_eq!(error, BaselineError::NotReproducible(defect.id));

    let recorded = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![failed("bug::repro", "timed out")],
        Vec::new(),
        Vec::new(),
    ))
    .unwrap();
    assert!(recorded.bindings.is_empty());
    assert_eq!(recorded.known_issues[0].id, defect.id);
    assert_eq!(recorded.failed_checks().next().unwrap().check, "bug::repro");
}

#[test]
fn repair_passes_only_when_the_same_check_passes() {
    let defect = issue("counter returns 0", true);
    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        vec![constraint("rustc", "1.89.0")],
        vec![defect.clone()],
        vec![
            failed("bug::repro", "expected 1 got 0"),
            passed("bug::other"),
        ],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: " bug::repro ".into(),
        }],
    ))
    .unwrap();
    assert_eq!(baseline.bindings[0].check, "bug::repro");
    assert_eq!(baseline.bindings[0].revision, "rev-before");

    let repaired = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![passed("bug::repro"), passed("bug::other")],
        ),
    )
    .unwrap();
    assert_eq!(repaired.baseline_revision, "rev-before");
    assert_eq!(repaired.repair_revision, "rev-after");
    assert_eq!(
        repaired.regressions_rechecked,
        vec![RegressionRecheck {
            issue_id: defect.id,
            check: "bug::repro".into(),
            signature: "expected 1 got 0".into(),
            status: RecheckStatus::Repaired {},
        }]
    );
    assert_eq!(
        comparison(&repaired, "bug::repro").classification,
        CheckClassification::Repaired {}
    );
    assert_eq!(repaired.completion, BaselineCompletion::Accepted);

    let different_check = judge_baseline_repair(
        &baseline,
        &repair(&baseline, "rev-after", vec![passed("bug::other")]),
    )
    .unwrap();
    assert_eq!(
        comparison(&different_check, "bug::repro").classification,
        CheckClassification::NotRechecked {}
    );
    assert_eq!(
        different_check.regressions_rechecked[0].status,
        RecheckStatus::Missing {}
    );
    assert_eq!(different_check.completion, BaselineCompletion::Blocked);

    let still_red = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![failed("bug::repro", "expected 1 got 0")],
        ),
    )
    .unwrap();
    assert_eq!(
        comparison(&still_red, "bug::repro").classification,
        CheckClassification::PreExistingFailure {
            signature: "expected 1 got 0".into(),
        }
    );
    assert_eq!(
        still_red.regressions_rechecked[0].status,
        RecheckStatus::StillFailing {
            signature: "expected 1 got 0".into(),
        }
    );
    assert_eq!(still_red.completion, BaselineCompletion::Blocked);

    let changed = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![failed("bug::repro", "expected 1 got 2")],
        ),
    )
    .unwrap();
    assert_eq!(
        changed.regressions_rechecked[0].signature,
        "expected 1 got 0"
    );
    assert_eq!(
        changed.regressions_rechecked[0].status,
        RecheckStatus::ChangedFailure {
            signature: "expected 1 got 2".into(),
        }
    );
    assert_eq!(
        comparison(&changed, "bug::repro").classification,
        CheckClassification::Regression {
            regression: RegressionKind::ChangedSignature {
                before: "expected 1 got 0".into(),
                after: "expected 1 got 2".into(),
            },
        }
    );
    assert_eq!(changed.completion, BaselineCompletion::Blocked);

    let setup_instead = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![setup("bug::repro", "missing fixture")],
        ),
    )
    .unwrap();
    assert_eq!(
        setup_instead.regressions_rechecked[0].status,
        RecheckStatus::BrokenSetup {
            reason: "missing fixture".into(),
        }
    );
    assert_eq!(
        comparison(&setup_instead, "bug::repro").classification,
        CheckClassification::BrokenSetup {
            reason: "missing fixture".into(),
        }
    );
    assert_eq!(setup_instead.completion, BaselineCompletion::Blocked);
}

#[test]
fn environment_drift_blocks_an_otherwise_clean_repair() {
    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        vec![constraint("rustc", "1.89.0"), constraint("os", "macos")],
        Vec::new(),
        vec![passed("bug::repro")],
        Vec::new(),
        Vec::new(),
    ))
    .unwrap();
    let mut reordered = repair(&baseline, "rev-after", vec![passed("bug::repro")]);
    reordered.environment.reverse();
    let same = judge_baseline_repair(&baseline, &reordered).unwrap();
    assert!(same.environment_matches);
    assert_eq!(same.completion, BaselineCompletion::Accepted);

    let mut drifted = repair(&baseline, "rev-after", vec![passed("bug::repro")]);
    drifted.environment[0].value = "1.90.0".into();
    let drifted = judge_baseline_repair(&baseline, &drifted).unwrap();
    assert!(!drifted.environment_matches);
    assert_eq!(
        comparison(&drifted, "bug::repro").classification,
        CheckClassification::UnchangedPass {}
    );
    assert_eq!(drifted.completion, BaselineCompletion::Blocked);
}

#[test]
fn setup_and_inconclusive_results_stay_distinct_from_defect_failures() {
    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        Vec::new(),
        vec![
            setup("offline", "no network"),
            inconclusive("slow", "timeout"),
            passed("neighbor"),
        ],
        Vec::new(),
        Vec::new(),
    ))
    .unwrap();
    let same = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![
                setup("offline", "no network"),
                inconclusive("slow", "timeout"),
                passed("neighbor"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        comparison(&same, "offline").classification,
        CheckClassification::PreExistingSetup {
            reason: "no network".into(),
        }
    );
    assert_eq!(
        comparison(&same, "slow").classification,
        CheckClassification::PreExistingInconclusive {
            reason: "timeout".into(),
        }
    );
    assert_eq!(same.completion, BaselineCompletion::Accepted);

    let broken = judge_baseline_repair(
        &baseline,
        &repair(
            &baseline,
            "rev-after",
            vec![
                setup("offline", "disk full"),
                inconclusive("slow", "timeout"),
                setup("neighbor", "no network"),
            ],
        ),
    )
    .unwrap();
    assert_eq!(
        comparison(&broken, "offline").classification,
        CheckClassification::BrokenSetup {
            reason: "disk full".into(),
        }
    );
    assert_eq!(
        comparison(&broken, "neighbor").classification,
        CheckClassification::BrokenSetup {
            reason: "no network".into(),
        }
    );
    assert_eq!(broken.completion, BaselineCompletion::Blocked);

    let became = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        Vec::new(),
        vec![setup("harness", "missing fixture")],
        Vec::new(),
        Vec::new(),
    ))
    .unwrap();
    let failed = judge_baseline_repair(
        &became,
        &repair(&became, "rev-after", vec![failed("harness", "assert")]),
    )
    .unwrap();
    assert_eq!(
        comparison(&failed, "harness").classification,
        CheckClassification::Regression {
            regression: RegressionKind::BecameFailure {
                signature: "assert".into(),
            },
        }
    );
    assert_eq!(failed.completion, BaselineCompletion::Blocked);
}

#[test]
fn rejects_invalid_records_and_private_reasoning() {
    let defect = issue("counter returns 0", true);
    let other = issue("second defect", true);
    let mut sample = capture(
        "rev-before",
        vec![constraint("rustc", "1.89.0")],
        vec![defect.clone()],
        vec![failed("bug::repro", "expected 1 got 0")],
        vec![acceptance("bug::repro")],
        Vec::new(),
    );
    sample.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::UnsupportedSchema(_)
    ));

    sample.schema_version = SchemaVersion::V1;
    sample.revision = " ".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankRevision
    );

    sample.revision = "rev-before".into();
    sample.observations[0].check = " ".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankCheck
    );

    sample.observations[0].check = "bug::repro".into();
    sample.observations.push(failed("bug::repro", "again"));
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::DuplicateCheck("bug::repro".into())
    );

    sample.observations.pop();
    sample.observations[0].outcome = ObservedOutcome::Failed {
        signature: " ".into(),
    };
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankFailureSignature("bug::repro".into())
    );
    sample.observations[0].outcome = ObservedOutcome::SetupBroken { reason: " ".into() };
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankSetupReason("bug::repro".into())
    );
    sample.observations[0].outcome = ObservedOutcome::Inconclusive { reason: " ".into() };
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankInconclusiveReason("bug::repro".into())
    );
    sample.observations[0].outcome = ObservedOutcome::Failed {
        signature: "expected 1 got 0".into(),
    };

    sample.environment[0].name = " ".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankConstraintName
    );
    sample.environment[0].name = "rustc".into();
    sample.environment[0].value = " ".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankConstraintValue("rustc".into())
    );
    sample.environment[0].value = "1.89.0".into();
    sample.environment.push(constraint("rustc", "1.90.0"));
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::DuplicateConstraint("rustc".into())
    );
    sample.environment.pop();

    sample.known_issues[0].summary = " ".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankIssueSummary(defect.id)
    );
    sample.known_issues[0].summary = "counter returns 0".into();
    sample.known_issues.push(defect.clone());
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::DuplicateIssue(defect.id)
    );
    sample.known_issues.pop();

    let owed = sample.acceptance[0].criterion_id;
    sample.acceptance[0].check = " ".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::BlankAcceptanceCheck(owed)
    );
    sample.acceptance[0].check = "bug::repro".into();
    sample.acceptance.push(AcceptanceCheck {
        criterion_id: owed,
        check: "bug::other".into(),
    });
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::DuplicateAcceptance(owed)
    );
    sample.acceptance.pop();

    sample.regression_binds.push(RegressionBind {
        issue_id: KnownIssueId::generate(),
        check: "bug::repro".into(),
    });
    assert!(matches!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::UnknownIssue(_)
    ));
    sample.regression_binds[0].issue_id = defect.id;
    sample.regression_binds[0].check = "missing".into();
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::CheckNotObserved {
            issue: defect.id,
            check: "missing".into(),
        }
    );
    sample.known_issues.push(other.clone());
    sample.regression_binds = vec![
        RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        },
        RegressionBind {
            issue_id: other.id,
            check: "bug::repro".into(),
        },
    ];
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::DuplicateBindCheck("bug::repro".into())
    );
    sample.regression_binds[1].issue_id = defect.id;
    assert_eq!(
        capture_verification_baseline(&sample).unwrap_err(),
        BaselineError::DuplicateBind(defect.id)
    );

    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![failed("bug::repro", "expected 1 got 0")],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap();
    let mut other_root = repair(&baseline, "rev-after", vec![passed("bug::repro")]);
    other_root.root_task_id = RootTaskId::generate();
    assert_eq!(
        judge_baseline_repair(&baseline, &other_root).unwrap_err(),
        BaselineError::RootMismatch {
            baseline: baseline.root_task_id,
            repair: other_root.root_task_id,
        }
    );
    let mut blank_revision = repair(&baseline, " ", vec![passed("bug::repro")]);
    blank_revision.revision = " ".into();
    assert_eq!(
        judge_baseline_repair(&baseline, &blank_revision).unwrap_err(),
        BaselineError::BlankRepairRevision
    );
    let duplicate = repair(
        &baseline,
        "rev-after",
        vec![passed("bug::repro"), passed("bug::repro")],
    );
    assert_eq!(
        judge_baseline_repair(&baseline, &duplicate).unwrap_err(),
        BaselineError::DuplicateCheck("bug::repro".into())
    );
    let mut bad_schema = repair(&baseline, "rev-after", vec![passed("bug::repro")]);
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_baseline_repair(&baseline, &bad_schema).unwrap_err(),
        BaselineError::UnsupportedSchema(_)
    ));

    let wire = serde_json::to_value(capture(
        "rev-before",
        vec![constraint("rustc", "1.89.0")],
        vec![defect.clone()],
        vec![failed("bug::repro", "expected 1 got 0")],
        vec![acceptance("bug::repro")],
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap();
    for key in PRIVATE_KEYS {
        reject_capture(&wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
        reject_capture(&wire, |value| {
            value["observations"][0][key] = serde_json::json!("hidden");
        });
        reject_capture(&wire, |value| {
            value["observations"][0]["outcome"][key] = serde_json::json!("hidden");
        });
        reject_capture(&wire, |value| {
            value["known_issues"][0][key] = serde_json::json!("hidden");
        });
        reject_capture(&wire, |value| {
            value["acceptance"][0][key] = serde_json::json!("hidden");
        });
        reject_capture(&wire, |value| {
            value["regression_binds"][0][key] = serde_json::json!("hidden");
        });
    }
    assert!(serde_json::from_str::<ObservedOutcome>(r#"{"kind":"model_claim"}"#).is_err());
    assert!(serde_json::from_str::<ObservedOutcome>(r#"{"kind":"skipped"}"#).is_err());
    assert!(serde_json::from_str::<CheckClassification>(r#"{"kind":"guess"}"#).is_err());
    assert!(serde_json::from_str::<RegressionKind>(r#"{"kind":"rumor"}"#).is_err());

    let stored = serde_json::to_value(&baseline).unwrap();
    for key in PRIVATE_KEYS {
        reject_baseline(&stored, |value| {
            value[key] = serde_json::json!("hidden");
        });
        reject_baseline(&stored, |value| {
            value["bindings"][0][key] = serde_json::json!("hidden");
        });
    }
    let report = judge_baseline_repair(
        &baseline,
        &repair(&baseline, "rev-after", vec![passed("bug::repro")]),
    )
    .unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    for key in PRIVATE_KEYS {
        reject_report(&report_wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
    }
}

#[test]
fn capture_and_judgment_round_trip() {
    let defect = issue("counter returns 0", true);
    let sample = capture(
        "rev-before",
        vec![constraint("rustc", "1.89.0")],
        vec![defect.clone()],
        vec![failed("bug::repro", "expected 1 got 0")],
        vec![acceptance("bug::repro")],
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    );
    let first = capture_verification_baseline(&sample).unwrap();
    let second = capture_verification_baseline(&sample).unwrap();
    assert_eq!(first, second);
    let restored: VerificationBaseline =
        serde_json::from_value(serde_json::to_value(&first).unwrap()).unwrap();
    assert_eq!(restored, first);
    let report = judge_baseline_repair(
        &restored,
        &repair(&restored, "rev-after", vec![passed("bug::repro")]),
    )
    .unwrap();
    assert_eq!(report.completion, BaselineCompletion::Accepted);
    let restored_report: BaselineRepairReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored_report, report);
}

#[test]
fn tampered_binding_does_not_match_the_observation() {
    let defect = issue("counter returns 0", true);
    let baseline = capture_verification_baseline(&capture(
        "rev-before",
        Vec::new(),
        vec![defect.clone()],
        vec![failed("bug::repro", "expected 1 got 0")],
        Vec::new(),
        vec![RegressionBind {
            issue_id: defect.id,
            check: "bug::repro".into(),
        }],
    ))
    .unwrap();
    let repair = repair(&baseline, "rev-after", vec![passed("bug::repro")]);

    let mut signature = baseline.clone();
    signature.bindings[0].signature = "other".into();
    assert_eq!(
        judge_baseline_repair(&signature, &repair).unwrap_err(),
        BaselineError::InconsistentBinding
    );

    let mut revision = baseline.clone();
    revision.bindings[0].revision = "rev-forged".into();
    assert_eq!(
        judge_baseline_repair(&revision, &repair).unwrap_err(),
        BaselineError::InconsistentBinding
    );

    let mut passed_early = baseline.clone();
    passed_early.observations[0].outcome = ObservedOutcome::Passed {};
    assert_eq!(
        judge_baseline_repair(&passed_early, &repair).unwrap_err(),
        BaselineError::AlreadyPassing {
            issue: defect.id,
            check: "bug::repro".into(),
        }
    );

    let mut padded = baseline.clone();
    padded.revision = " rev-before ".into();
    assert_eq!(
        judge_baseline_repair(&padded, &repair).unwrap_err(),
        BaselineError::InconsistentBaseline
    );
}

fn reject_capture(wire: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<BaselineCapture>(value).is_err());
}

fn reject_baseline(wire: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<VerificationBaseline>(value).is_err());
}

fn reject_report(wire: &serde_json::Value, edit: impl FnOnce(&mut serde_json::Value)) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<BaselineRepairReport>(value).is_err());
}
