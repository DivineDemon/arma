//! P19.11: policy candidate evaluation with ablation, quality floor and
//! resource metrics, selective retrieval, skill routing and the
//! tuning-on-held-out boundary.

use arma_domain::SchemaVersion;
use arma_domain::policy_candidate_evaluation::*;
use serde_json::Value;
use std::num::NonZeroU32;

fn task(
    id: &str,
    split: PolicyTaskSplit,
    required: &[&str],
    available: &[&str],
    outcome: TaskOutcome,
    cost: u64,
) -> PolicyEvalTask {
    PolicyEvalTask {
        id: id.to_string(),
        split,
        required_facts: required.iter().map(|s| s.to_string()).collect(),
        available_facts: available.iter().map(|s| s.to_string()).collect(),
        skill_facts: Vec::new(),
        outcome,
        fact_token_cost: cost,
    }
}

fn task_with_skills(
    id: &str,
    split: PolicyTaskSplit,
    required: &[&str],
    available: &[&str],
    skills: &[&str],
    outcome: TaskOutcome,
    cost: u64,
) -> PolicyEvalTask {
    PolicyEvalTask {
        id: id.to_string(),
        split,
        required_facts: required.iter().map(|s| s.to_string()).collect(),
        available_facts: available.iter().map(|s| s.to_string()).collect(),
        skill_facts: skills.iter().map(|s| s.to_string()).collect(),
        outcome,
        fact_token_cost: cost,
    }
}

fn candidate(id: &str, kind: PolicyCandidateKind) -> PolicyCandidate {
    PolicyCandidate {
        id: id.to_string(),
        kind,
    }
}

fn standard_candidates() -> Vec<PolicyCandidate> {
    vec![
        candidate("harness", PolicyCandidateKind::UnchangedHarness),
        candidate("control", PolicyCandidateKind::SimplestEligibleControl),
        candidate(
            "context_retrieval",
            PolicyCandidateKind::Transform {
                kind: PolicyTransform::ContextRetrieval,
            },
        ),
        candidate(
            "skill_routing",
            PolicyCandidateKind::Transform {
                kind: PolicyTransform::SkillRouting,
            },
        ),
        candidate(
            "strategy",
            PolicyCandidateKind::Transform {
                kind: PolicyTransform::Strategy,
            },
        ),
    ]
}

fn make_request(
    tasks: Vec<PolicyEvalTask>,
    candidates: Vec<PolicyCandidate>,
) -> PolicyCandidateEvaluationRequest {
    PolicyCandidateEvaluationRequest {
        schema_version: SchemaVersion::V1,
        request_id: "p19.11".to_string(),
        tasks,
        candidates,
        quality_floor: PolicyQualityFloorConfig {
            require_required_facts: true,
            require_held_out_tests: true,
        },
    }
}

fn proof_tasks() -> Vec<PolicyEvalTask> {
    vec![
        task(
            "t1",
            PolicyTaskSplit::Tuning,
            &["req.a"],
            &["req.a", "extra.b", "extra.c"],
            TaskOutcome::Pass,
            10,
        ),
        task(
            "t2",
            PolicyTaskSplit::Tuning,
            &["req.d"],
            &["req.d", "extra.e"],
            TaskOutcome::Pass,
            10,
        ),
        task(
            "t3",
            PolicyTaskSplit::HeldOut,
            &["req.f"],
            &["req.f", "extra.g"],
            TaskOutcome::Pass,
            10,
        ),
        task(
            "t4",
            PolicyTaskSplit::HeldOut,
            &["req.h"],
            &["req.h"],
            TaskOutcome::Pass,
            10,
        ),
    ]
}

fn report_for<'a>(
    report: &'a PolicyCandidateEvaluationReport,
    id: &str,
) -> &'a PolicyCandidateReport {
    report
        .candidates
        .iter()
        .find(|candidate| candidate.id == id)
        .unwrap_or_else(|| panic!("candidate {id} is registered"))
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

#[test]
fn registers_baseline_control_and_each_transform_separately() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    let ids: Vec<&str> = report.candidates.iter().map(|c| c.id.as_str()).collect();
    for expected in [
        "harness",
        "control",
        "context_retrieval",
        "skill_routing",
        "strategy",
        "context_retrieval+skill_routing",
        "context_retrieval+strategy",
        "skill_routing+strategy",
        "context_retrieval+skill_routing+strategy",
    ] {
        assert!(ids.contains(&expected), "missing candidate {expected}");
    }
    let base = report_for(&report, "harness");
    assert!(base.is_baseline);
    assert!(base.transforms.is_empty());
    assert_eq!(base.token_reduction, 0);
    let control = report_for(&report, "control");
    assert!(control.is_control);
    for transform in PolicyTransform::ALL {
        let entry = report
            .candidates
            .iter()
            .find(|c| c.transforms.len() == 1 && c.transforms[0] == transform)
            .unwrap_or_else(|| panic!("transform {} is registered separately", transform.as_str()));
        assert_eq!(entry.transforms, vec![transform]);
    }
    assert_eq!(report.ablation.isolated.len(), 3);
    assert_eq!(report.ablation.combinations.len(), 4);
    assert_eq!(report.ablation.combined_vs_sum_of_parts.len(), 4);
    assert!(
        report
            .ablation
            .combined_vs_sum_of_parts
            .iter()
            .all(|comparison| comparison.matches_sum_of_parts)
    );
}

// ---------------------------------------------------------------------------
// Proof: selective retrieval and skill routing reduce tokens
// ---------------------------------------------------------------------------

#[test]
fn selective_retrieval_and_skill_routing_reduce_tokens_while_preserving_required_facts() {
    let tasks = proof_tasks();
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    let base = report_for(&report, "harness");
    let retrieval = report_for(&report, "context_retrieval");
    let skill_routing = report_for(&report, "skill_routing");
    assert_eq!(base.total_tokens, 80);
    assert_eq!(retrieval.total_tokens, 40);
    assert_eq!(skill_routing.total_tokens, 40);
    assert!(retrieval.total_tokens < base.total_tokens);
    assert!(skill_routing.total_tokens < base.total_tokens);
    for task in &proof_tasks() {
        for candidate in &report.candidates {
            let result = candidate
                .task_results
                .iter()
                .find(|result| result.task_id == task.id)
                .expect("every task has a result");
            for fact in &task.required_facts {
                assert!(
                    result.produced_facts.contains(fact),
                    "{} lost required fact {fact}",
                    candidate.id
                );
            }
            if task.split == PolicyTaskSplit::HeldOut {
                assert!(result.held_out_test_passed);
            }
        }
    }
    assert!(report.candidates.iter().all(|c| c.passes_quality_floor));
    assert!(report.candidates.iter().all(|c| c.eligible));
    assert_eq!(
        report.selection,
        Some(PolicySelection {
            candidate_id: "context_retrieval".to_string()
        })
    );
    assert!(report.tuning_violations.is_empty());
}

#[test]
fn skill_routing_keeps_skill_facts() {
    let tasks = vec![task_with_skills(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a", "extra.b"],
        &["sk.1"],
        TaskOutcome::Pass,
        10,
    )];
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    let baseline = report_for(&report, "harness");
    let retrieval = report_for(&report, "context_retrieval");
    let skill_routing = report_for(&report, "skill_routing");
    assert_eq!(baseline.task_results[0].tokens, 20);
    assert_eq!(retrieval.task_results[0].tokens, 10);
    assert_eq!(skill_routing.task_results[0].tokens, 20);
    let produced: Vec<&str> = skill_routing.task_results[0]
        .produced_facts
        .iter()
        .map(|s| s.as_str())
        .collect();
    assert!(produced.contains(&"sk.1"));
}

// ---------------------------------------------------------------------------
// Negative interactions and ablation
// ---------------------------------------------------------------------------

#[test]
fn negative_interaction_detected_for_combination() {
    let tasks = vec![task_with_skills(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a", "extra.b"],
        &["sk.1"],
        TaskOutcome::Pass,
        10,
    )];
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    let interaction = report
        .negative_interactions
        .iter()
        .find(|interaction| interaction.candidate_id == "skill_routing+strategy")
        .expect("the pair costs more than its largest member");
    assert_eq!(
        interaction.reason,
        PolicyNegativeInteractionReason::TokenWorseThanBestIsolated
    );
    let comparison = report
        .ablation
        .combined_vs_sum_of_parts
        .iter()
        .find(|comparison| comparison.candidate_id == "skill_routing+strategy")
        .expect("the pair has a sum-of-parts comparison");
    assert_eq!(comparison.sum_of_parts_tokens, 40);
    assert_eq!(comparison.combined_tokens, 30);
    assert!(comparison.matches_sum_of_parts);
}

#[test]
fn ablation_reports_baseline_isolated_and_combinations() {
    let tasks = proof_tasks();
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    assert_eq!(report.ablation.baseline_id, "harness");
    assert_eq!(report.ablation.baseline.total_tokens, 80);
    assert_eq!(
        report.ablation.baseline.transforms,
        Vec::<PolicyTransform>::new()
    );
    assert_eq!(report.ablation.isolated.len(), 3);
    assert_eq!(report.ablation.combinations.len(), 4);
    for entry in &report.ablation.isolated {
        assert_eq!(entry.transforms.len(), 1);
    }
    for entry in &report.ablation.combinations {
        assert!(entry.transforms.len() >= 2);
    }
    for interaction in &report.negative_interactions {
        assert!(interaction.candidate_id.contains('+'));
    }
}

// ---------------------------------------------------------------------------
// Selection and tuning boundary
// ---------------------------------------------------------------------------

#[test]
fn selection_uses_tuning_metrics_only_and_flags_held_out_dependent_candidate() {
    let tasks = vec![
        task(
            "t1",
            PolicyTaskSplit::Tuning,
            &["req.a"],
            &["req.a"],
            TaskOutcome::Pass,
            10,
        ),
        task(
            "t2",
            PolicyTaskSplit::HeldOut,
            &["req.d"],
            &["req.d", "extra.e"],
            TaskOutcome::Pass,
            10,
        ),
    ];
    let candidates = vec![
        candidate("a_base", PolicyCandidateKind::UnchangedHarness),
        candidate("b_control", PolicyCandidateKind::SimplestEligibleControl),
        candidate(
            "c_retrieval",
            PolicyCandidateKind::Transform {
                kind: PolicyTransform::ContextRetrieval,
            },
        ),
        candidate(
            "d_skill",
            PolicyCandidateKind::Transform {
                kind: PolicyTransform::SkillRouting,
            },
        ),
        candidate(
            "e_strategy",
            PolicyCandidateKind::Transform {
                kind: PolicyTransform::Strategy,
            },
        ),
    ];
    let report =
        evaluate_policy_candidates(&make_request(tasks, candidates)).expect("evaluation succeeds");
    // Every candidate ties on tuning tokens (t1 only), so the
    // selection tie-breaks on id: a_base.
    assert_eq!(
        report.selection,
        Some(PolicySelection {
            candidate_id: "a_base".to_string()
        })
    );
    // c_retrieval has the lowest total tokens (held-out reduction),
    // so it would win if held-out tasks were folded into the
    // tuning ranking.
    assert_eq!(report_for(&report, "c_retrieval").total_tokens, 20);
    let violation = report
        .tuning_violations
        .iter()
        .find(|violation| violation.candidate_id == "c_retrieval")
        .expect("c_retrieval is a tuning-on-held-out violation");
    assert_eq!(
        violation.reason,
        PolicyTuningViolationReason::SelectionDependsOnHeldOut
    );
}

#[test]
fn selection_is_none_without_tuning_tasks() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::HeldOut,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    assert!(report.selection.is_none());
}

// ---------------------------------------------------------------------------
// Quality floor
// ---------------------------------------------------------------------------

#[test]
fn required_fact_that_is_not_available_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a", "missing.f"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::RequiredFactNotAvailable(_)
    ));
}

#[test]
fn quality_floor_rejects_held_out_task_with_failing_outcome() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::HeldOut,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Fail,
        10,
    )];
    let report = evaluate_policy_candidates(&make_request(tasks, standard_candidates()))
        .expect("evaluation succeeds");
    for candidate in &report.candidates {
        assert!(!candidate.held_out_tests_passed);
        assert!(!candidate.passes_quality_floor);
        assert!(!candidate.eligible);
    }
    assert!(report.selection.is_none());
}

// ---------------------------------------------------------------------------
// Fail-closed validation
// ---------------------------------------------------------------------------

#[test]
fn unsupported_schema_version_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let mut request = make_request(tasks, standard_candidates());
    request.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    let error = evaluate_policy_candidates(&request).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::UnsupportedSchema(_)
    ));
}

#[test]
fn duplicate_task_id_is_rejected() {
    let tasks = vec![
        task(
            "t1",
            PolicyTaskSplit::Tuning,
            &["req.a"],
            &["req.a"],
            TaskOutcome::Pass,
            10,
        ),
        task(
            "t1",
            PolicyTaskSplit::Tuning,
            &["req.b"],
            &["req.b"],
            TaskOutcome::Pass,
            10,
        ),
    ];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::DuplicateId(_)
    ));
}

#[test]
fn duplicate_candidate_id_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let mut candidates = standard_candidates();
    candidates.push(candidate(
        "harness",
        PolicyCandidateKind::SimplestEligibleControl,
    ));
    let error = evaluate_policy_candidates(&make_request(tasks, candidates)).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::DuplicateId(_)
    ));
}

#[test]
fn blank_id_is_rejected() {
    let tasks = vec![task(
        "",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(error, PolicyCandidateEvaluationError::BlankId(_)));
    let mut candidates = standard_candidates();
    candidates[0].id = String::new();
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let error = evaluate_policy_candidates(&make_request(tasks, candidates)).unwrap_err();
    assert!(matches!(error, PolicyCandidateEvaluationError::BlankId(_)));
}

#[test]
fn blank_or_duplicate_statement_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &[""],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::BlankStatement(_)
    ));
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a", "req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::DuplicateStatement(_)
    ));
}

#[test]
fn invalid_metric_value_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        0,
    )];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::InvalidMetric(_)
    ));
}

#[test]
fn token_overflow_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &[],
        &["a", "b"],
        TaskOutcome::Pass,
        u64::MAX,
    )];
    let error =
        evaluate_policy_candidates(&make_request(tasks, standard_candidates())).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::ArithmeticOverflow
    ));
}

#[test]
fn missing_transform_registration_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let mut candidates = standard_candidates();
    candidates.retain(|candidate| candidate.id != "skill_routing");
    let error = evaluate_policy_candidates(&make_request(tasks, candidates)).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::MissingTransform(_)
    ));
}

#[test]
fn combination_id_collision_is_rejected() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let mut candidates = standard_candidates();
    candidates[1].id = "context_retrieval+skill_routing".to_string();
    let error = evaluate_policy_candidates(&make_request(tasks, candidates)).unwrap_err();
    assert!(matches!(
        error,
        PolicyCandidateEvaluationError::DuplicateId(_)
    ));
}

// ---------------------------------------------------------------------------
// Serde and determinism
// ---------------------------------------------------------------------------

#[test]
fn serde_rejects_unknown_fields() {
    let tasks = vec![task(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    )];
    let request = make_request(tasks, standard_candidates());
    let json = serde_json::to_string(&request).unwrap();
    let mut value: Value = serde_json::from_str(&json).unwrap();
    value["unexpected_field"] = serde_json::json!(1);
    let text = serde_json::to_string(&value).unwrap();
    let parsed: Result<PolicyCandidateEvaluationRequest, _> = serde_json::from_str(&text);
    assert!(parsed.is_err());
    let report = evaluate_policy_candidates(&request).unwrap();
    let json = serde_json::to_string(&report).unwrap();
    let mut value: Value = serde_json::from_str(&json).unwrap();
    value["unexpected_field"] = serde_json::json!(1);
    let text = serde_json::to_string(&value).unwrap();
    let parsed: Result<PolicyCandidateEvaluationReport, _> = serde_json::from_str(&text);
    assert!(parsed.is_err());
}

#[test]
fn output_is_order_independent() {
    let tasks_a = proof_tasks();
    let mut tasks_b = proof_tasks();
    tasks_b.reverse();
    let mut candidates = standard_candidates();
    candidates.reverse();
    let report_a = evaluate_policy_candidates(&make_request(tasks_a, standard_candidates()))
        .expect("evaluation succeeds");
    let report_b = evaluate_policy_candidates(&make_request(tasks_b, candidates))
        .expect("evaluation succeeds");
    assert_eq!(report_a, report_b);
}

// ---------------------------------------------------------------------------
// transform_kept_facts helper
// ---------------------------------------------------------------------------

#[test]
fn transform_kept_facts_helper_selects_required_skill_and_all_facts() {
    let task_entry = task_with_skills(
        "t1",
        PolicyTaskSplit::Tuning,
        &["req.a"],
        &["req.a", "extra.b"],
        &["sk.1"],
        TaskOutcome::Pass,
        10,
    );
    let retrieval = transform_kept_facts(&task_entry, PolicyTransform::ContextRetrieval)
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(retrieval, vec!["req.a".to_string()]);
    let skill = transform_kept_facts(&task_entry, PolicyTransform::SkillRouting)
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(skill, vec!["req.a".to_string(), "sk.1".to_string()]);
    let strategy = transform_kept_facts(&task_entry, PolicyTransform::Strategy)
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(strategy, vec!["extra.b".to_string(), "req.a".to_string()]);
    let bad = task(
        "t1",
        PolicyTaskSplit::Tuning,
        &[""],
        &["req.a"],
        TaskOutcome::Pass,
        10,
    );
    assert!(transform_kept_facts(&bad, PolicyTransform::ContextRetrieval).is_err());
}
