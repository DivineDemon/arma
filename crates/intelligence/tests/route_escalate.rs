//! P13.10: repeated poor output escalates; a bounded easy follow-up may use a
//! cheaper route after hysteresis; a failed stage gate cannot be waived.

use std::{fs, path::Path};

use arma_intelligence::{
    EscalateAxis, EscalateCandidate, EscalateDecision, EscalateError, EscalateEvent,
    EscalatePolicy, EscalateState, EscalateStep, LogicalEffort, OutcomeKind, TaskStage,
    drive_escalate_sequence, meets_stage_requirement, observe_outcome,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct Scenario {
    stage: TaskStage,
    candidate_id: String,
    effort: LogicalEffort,
    #[serde(default)]
    last_change_at_ms: Option<u64>,
    events: Vec<EscalateEvent>,
}

#[derive(Debug, Deserialize)]
struct GoldFile {
    policy: EscalatePolicy,
    candidates: Vec<EscalateCandidate>,
    repeated_poor: Scenario,
    easy_follow_up: Scenario,
    gate_cannot_waive: Scenario,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/escalate/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn has_reason(decision: &EscalateDecision, needle: &str) -> bool {
    decision
        .reasons()
        .iter()
        .any(|reason| reason.contains(needle))
}

fn run(
    policy: &EscalatePolicy,
    candidates: &[EscalateCandidate],
    scenario: &Scenario,
) -> (EscalateState, Vec<EscalateStep>) {
    let mut state = EscalateState::try_start(
        policy.clone(),
        scenario.stage,
        &scenario.candidate_id,
        scenario.effort,
        candidates,
        scenario.last_change_at_ms,
    )
    .unwrap_or_else(|err| panic!("start {scenario:?}: {err}"));
    let steps = drive_escalate_sequence(&mut state, candidates, &scenario.events)
        .unwrap_or_else(|err| panic!("drive: {err}"));
    (state, steps)
}

#[test]
fn escalate_gold_policy_matches_verified_stage_defaults() {
    let gold = load();
    assert_eq!(gold.policy, EscalatePolicy::verified_defaults());
}

#[test]
fn repeated_poor_output_escalates_effort_model_then_provider_until_retry_cap() {
    let gold = load();
    let (state, steps) = run(&gold.policy, &gold.candidates, &gold.repeated_poor);
    assert_eq!(steps.len(), 8, "{steps:?}");

    match &steps[0].decision {
        EscalateDecision::Hold {
            binding,
            poor_streak,
            escalation_steps,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "cheap");
            assert_eq!(binding.effort, LogicalEffort::Low);
            assert_eq!(*poor_streak, 1);
            assert_eq!(*escalation_steps, 0);
            assert!(!*gate_blocked);
            assert!(has_reason(&steps[0].decision, "holding for hysteresis"));
        }
        other => panic!("single poor output must not escalate: {other:?}"),
    }

    match &steps[1].decision {
        EscalateDecision::Escalate {
            from,
            to,
            axis,
            poor_streak,
            escalation_steps,
            gate_blocked,
            ..
        } => {
            assert_eq!(*axis, EscalateAxis::Effort);
            assert_eq!(from.candidate_id, "cheap");
            assert_eq!(from.effort, LogicalEffort::Low);
            assert_eq!(to.candidate_id, "cheap");
            assert_eq!(to.provider_id, from.provider_id);
            assert_eq!(to.model_id, from.model_id);
            assert_eq!(to.effort, LogicalEffort::Medium);
            assert_eq!(*poor_streak, 2);
            assert_eq!(*escalation_steps, 1);
            assert!(!*gate_blocked);
        }
        other => panic!("expected effort escalate: {other:?}"),
    }

    match &steps[3].decision {
        EscalateDecision::Escalate {
            from,
            to,
            axis,
            escalation_steps,
            gate_blocked,
            ..
        } => {
            assert_eq!(*axis, EscalateAxis::Model);
            assert_eq!(from.candidate_id, "cheap");
            assert_eq!(to.candidate_id, "mid");
            assert_eq!(to.provider_id, "local");
            assert_eq!(from.model_id, "small");
            assert_eq!(to.model_id, "medium");
            assert_eq!(*escalation_steps, 2);
            assert!(!*gate_blocked);
        }
        other => panic!("expected model escalate: {other:?}"),
    }

    match &steps[5].decision {
        EscalateDecision::Escalate {
            from,
            to,
            axis,
            escalation_steps,
            gate_blocked,
            ..
        } => {
            assert_eq!(*axis, EscalateAxis::Provider);
            assert_eq!(from.candidate_id, "mid");
            assert_eq!(from.provider_id, "local");
            assert_eq!(to.candidate_id, "premium");
            assert_eq!(to.provider_id, "premium");
            assert_eq!(to.model_id, "large");
            assert_eq!(to.effort, LogicalEffort::High);
            assert_eq!(*escalation_steps, 3);
            assert!(!*gate_blocked);
            assert!(steps[5].decision.selected_binding().unwrap().candidate_id == "premium");
        }
        other => panic!("expected provider escalate: {other:?}"),
    }

    match &steps[7].decision {
        EscalateDecision::Exhausted {
            binding,
            escalation_steps,
            escalate_to_human,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "premium");
            assert_eq!(binding.effort, LogicalEffort::High);
            assert_eq!(*escalation_steps, 3);
            assert!(*escalate_to_human);
            assert!(!*gate_blocked);
            assert!(has_reason(&steps[7].decision, "retry cap"));
            assert!(has_reason(&steps[7].decision, "escalate to human"));
            assert!(steps[7].decision.selected_binding().is_none());
        }
        other => panic!("expected exhaustion at the retry cap: {other:?}"),
    }

    assert_eq!(state.candidate_id, "premium");
    assert_eq!(state.effort, LogicalEffort::High);
    assert_eq!(state.escalation_steps, 3);
}

#[test]
fn escalate_downgrades_bounded_easy_follow_up_to_cheaper_route() {
    let gold = load();
    let (state, steps) = run(&gold.policy, &gold.candidates, &gold.easy_follow_up);
    assert_eq!(steps.len(), 4, "{steps:?}");

    match &steps[0].decision {
        EscalateDecision::Hold {
            binding,
            easy_success_streak,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "premium");
            assert_eq!(*easy_success_streak, 1);
            assert!(!*gate_blocked);
            assert!(has_reason(&steps[0].decision, "holding for hysteresis"));
        }
        other => panic!("one easy success must not downgrade: {other:?}"),
    }

    match &steps[1].decision {
        EscalateDecision::Hold {
            binding,
            easy_success_streak,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "premium");
            assert_eq!(*easy_success_streak, 2);
            assert!(!*gate_blocked);
            assert!(has_reason(
                &steps[1].decision,
                "downgrade cooldown until 5000ms"
            ));
        }
        other => panic!("cooldown must block the cheaper route: {other:?}"),
    }

    match &steps[2].decision {
        EscalateDecision::Downgrade {
            from,
            to,
            axis,
            gate_blocked,
            escalation_steps,
            ..
        } => {
            assert_eq!(*axis, EscalateAxis::Provider);
            assert_eq!(from.candidate_id, "premium");
            assert_eq!(from.provider_id, "premium");
            assert_eq!(from.effort, LogicalEffort::High);
            assert_eq!(to.candidate_id, "mid");
            assert_eq!(to.provider_id, "local");
            assert_eq!(to.model_id, "medium");
            assert!(to.candidate_id != "cheap");
            let from_pico = from.known_pico_usd.unwrap();
            let to_pico = to.known_pico_usd.unwrap();
            assert!(to_pico < from_pico);
            assert!(!*gate_blocked);
            assert_eq!(*escalation_steps, 0);
            assert!(has_reason(&steps[2].decision, "cheaper route still meets"));
            assert_eq!(
                steps[2].decision.selected_binding().unwrap().candidate_id,
                "mid"
            );
        }
        other => panic!("expected cheaper-route downgrade: {other:?}"),
    }

    match &steps[3].decision {
        EscalateDecision::Hold {
            binding,
            poor_streak,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "mid");
            assert_eq!(*poor_streak, 1);
            assert!(!*gate_blocked);
        }
        other => panic!("one poor outcome after downgrade must not flap upward: {other:?}"),
    }

    assert_eq!(state.candidate_id, "mid");
    assert_eq!(state.effort, LogicalEffort::Medium);
}

#[test]
fn escalate_rejects_failed_gate_waiver_for_cheaper_route() {
    let gold = load();
    let acceptance = gold.policy.requirement(TaskStage::Acceptance).unwrap();
    let (state, steps) = run(&gold.policy, &gold.candidates, &gold.gate_cannot_waive);
    assert_eq!(steps.len(), 1);

    match &steps[0].decision {
        EscalateDecision::Escalate {
            from,
            to,
            axis,
            gate_fail_streak,
            escalation_steps,
            gate_blocked,
            ..
        } => {
            assert!(from.free);
            assert_eq!(from.candidate_id, "cheap");
            assert_eq!(from.known_pico_usd, Some(0));
            assert!(!meets_stage_requirement(
                from.risk_capability,
                from.effort,
                &acceptance
            ));
            assert_eq!(*axis, EscalateAxis::Provider);
            assert_eq!(to.candidate_id, "premium");
            assert!(!to.free);
            assert_eq!(to.effort, LogicalEffort::High);
            assert!(meets_stage_requirement(
                to.risk_capability,
                to.effort,
                &acceptance
            ));
            assert_eq!(*gate_fail_streak, 1);
            assert_eq!(*escalation_steps, 1);
            assert!(*gate_blocked);
            assert!(has_reason(
                &steps[0].decision,
                "failed gate cannot be waived"
            ));
            assert!(
                steps[0]
                    .decision
                    .reasons()
                    .iter()
                    .any(|reason| reason.contains("cheap") && reason.contains("rejected"))
            );
            assert!(steps[0].decision.reasons().iter().any(|reason| {
                reason.contains("mid")
                    && reason.contains("rejected")
                    && reason.contains("cost 100")
                    && !reason.contains("free route preferred for cost")
            }));
            assert!(steps[0].decision.reasons().iter().any(|reason| {
                reason.contains("cheap") && reason.contains("free route preferred for cost")
            }));
        }
        other => panic!("gate must escalate off the cheap route: {other:?}"),
    }

    assert_eq!(state.candidate_id, "premium");
    assert_eq!(state.effort, LogicalEffort::High);
}

#[test]
fn escalate_floor_unmet_when_failed_gate_has_no_adequate_route() {
    let gold = load();
    let cheap_only = &gold.candidates[..1];
    let mut state = EscalateState::try_start(
        gold.policy.clone(),
        TaskStage::Acceptance,
        "cheap",
        LogicalEffort::Low,
        cheap_only,
        None,
    )
    .unwrap();
    let decision = observe_outcome(&mut state, 0, OutcomeKind::GateFailed, cheap_only).unwrap();
    match &decision {
        EscalateDecision::FloorUnmet {
            binding,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "cheap");
            assert!(*gate_blocked);
            assert!(decision.selected_binding().is_none());
            assert!(has_reason(&decision, "failed gate cannot be waived"));
            assert!(has_reason(&decision, "refusing to waive"));
        }
        other => panic!("inadequate ladder must fail closed: {other:?}"),
    }
    assert_eq!(state.candidate_id, "cheap");
    assert_eq!(state.effort, LogicalEffort::Low);
    assert_eq!(state.escalation_steps, 0);
}

#[test]
fn escalate_retry_cap_does_not_waive_an_unmet_stage_floor() {
    let gold = load();
    let mut policy = gold.policy.clone();
    policy.max_escalation_steps = 0;
    let mut state = EscalateState::try_start(
        policy,
        TaskStage::Acceptance,
        "cheap",
        LogicalEffort::Low,
        &gold.candidates,
        None,
    )
    .unwrap();
    let decision =
        observe_outcome(&mut state, 0, OutcomeKind::GateFailed, &gold.candidates).unwrap();
    assert!(
        matches!(decision, EscalateDecision::FloorUnmet { .. }),
        "cap must not leave the cheap route looking selected: {decision:?}"
    );
    assert!(decision.selected_binding().is_none());
    assert!(decision.gate_blocked());
    assert!(has_reason(&decision, "retry cap"));
    assert!(has_reason(&decision, "failed gate cannot be waived"));
    assert!(has_reason(&decision, "refusing to waive"));
    assert_eq!(state.candidate_id, "cheap");
    assert_ne!(state.candidate_id, "premium");
}

#[test]
fn escalate_downgrade_blocked_when_cheaper_route_misses_stage_floor() {
    let gold = load();
    let mut state = EscalateState::try_start(
        gold.policy.clone(),
        TaskStage::Verify,
        "mid",
        LogicalEffort::Medium,
        &gold.candidates,
        None,
    )
    .unwrap();
    let first = observe_outcome(&mut state, 0, OutcomeKind::EasySuccess, &gold.candidates).unwrap();
    assert!(matches!(
        first,
        EscalateDecision::Hold {
            gate_blocked: false,
            ..
        }
    ));
    let second =
        observe_outcome(&mut state, 10, OutcomeKind::EasySuccess, &gold.candidates).unwrap();
    match &second {
        EscalateDecision::Hold {
            binding,
            gate_blocked,
            ..
        } => {
            assert_eq!(binding.candidate_id, "mid");
            assert_eq!(binding.effort, LogicalEffort::Medium);
            assert!(*gate_blocked);
            assert!(has_reason(&second, "stage floor cannot be waived"));
            assert!(has_reason(&second, "cheap"));
        }
        other => panic!("cheaper route below the verify floor must be rejected: {other:?}"),
    }
    assert_eq!(state.candidate_id, "mid");
}

#[test]
fn escalate_when_stage_floor_rises_even_after_success() {
    let gold = load();
    let mut state = EscalateState::try_start(
        gold.policy.clone(),
        TaskStage::Draft,
        "cheap",
        LogicalEffort::Low,
        &gold.candidates,
        None,
    )
    .unwrap();
    state.set_stage(TaskStage::Acceptance).unwrap();
    let decision = observe_outcome(&mut state, 0, OutcomeKind::Success, &gold.candidates).unwrap();
    match &decision {
        EscalateDecision::Escalate {
            from,
            to,
            gate_blocked,
            ..
        } => {
            assert_eq!(from.candidate_id, "cheap");
            assert_eq!(to.candidate_id, "premium");
            assert!(*gate_blocked);
            assert!(has_reason(&decision, "stage floor cannot be waived"));
            assert!(!has_reason(&decision, "failed gate cannot be waived"));
        }
        other => panic!("success must not keep a binding under the new floor: {other:?}"),
    }
}

#[test]
fn critical_stage_escalates_effort_instead_of_dropping_route() {
    let gold = load();
    let mut state = EscalateState::try_start(
        gold.policy.clone(),
        TaskStage::Critical,
        "premium",
        LogicalEffort::High,
        &gold.candidates,
        None,
    )
    .unwrap();
    let decision =
        observe_outcome(&mut state, 0, OutcomeKind::GateFailed, &gold.candidates).unwrap();
    match &decision {
        EscalateDecision::Escalate {
            from,
            to,
            axis,
            gate_blocked,
            ..
        } => {
            assert_eq!(*axis, EscalateAxis::Effort);
            assert_eq!(from.candidate_id, "premium");
            assert_eq!(from.effort, LogicalEffort::High);
            assert_eq!(to.candidate_id, "premium");
            assert_eq!(to.provider_id, from.provider_id);
            assert_eq!(to.model_id, from.model_id);
            assert_eq!(to.effort, LogicalEffort::XHigh);
            assert!(*gate_blocked);
            assert!(has_reason(&decision, "failed gate cannot be waived"));
            assert_ne!(to.candidate_id, "cheap");
            assert_ne!(to.candidate_id, "mid");
        }
        other => panic!("critical floor must raise effort, not waive: {other:?}"),
    }
}

#[test]
fn escalate_on_repeated_verification_failures() {
    let gold = load();
    let mut state = EscalateState::try_start(
        gold.policy.clone(),
        TaskStage::Draft,
        "cheap",
        LogicalEffort::Low,
        &gold.candidates,
        None,
    )
    .unwrap();
    let first = observe_outcome(
        &mut state,
        0,
        OutcomeKind::VerificationFailed,
        &gold.candidates,
    )
    .unwrap();
    assert!(matches!(
        first,
        EscalateDecision::Hold { poor_streak: 1, .. }
    ));
    assert!(has_reason(&first, "verification failure"));
    let second = observe_outcome(
        &mut state,
        1,
        OutcomeKind::VerificationFailed,
        &gold.candidates,
    )
    .unwrap();
    match second {
        EscalateDecision::Escalate {
            axis,
            poor_streak,
            to,
            ..
        } => {
            assert_eq!(axis, EscalateAxis::Effort);
            assert_eq!(poor_streak, 2);
            assert_eq!(to.effort, LogicalEffort::Medium);
        }
        other => panic!("repeated verification failure must escalate: {other:?}"),
    }
}

#[test]
fn escalate_policy_plain_success_does_not_downgrade() {
    let gold = load();
    let mut state = EscalateState::try_start(
        gold.policy.clone(),
        TaskStage::Draft,
        "premium",
        LogicalEffort::High,
        &gold.candidates,
        None,
    )
    .unwrap();
    for _ in 0..2 {
        let decision =
            observe_outcome(&mut state, 0, OutcomeKind::Success, &gold.candidates).unwrap();
        assert!(matches!(
            decision,
            EscalateDecision::Hold {
                easy_success_streak: 0,
                gate_blocked: false,
                ..
            }
        ));
    }
    assert_eq!(state.candidate_id, "premium");
    assert_eq!(state.effort, LogicalEffort::High);
}

#[test]
fn escalate_policy_fails_closed_on_unverified_stage() {
    let gold = load();
    let mut policy = gold.policy.clone();
    policy.poor_streak_to_escalate = 0;
    let invalid = EscalateState::try_start(
        policy,
        TaskStage::Draft,
        "cheap",
        LogicalEffort::Low,
        &gold.candidates,
        None,
    )
    .unwrap_err();
    assert!(matches!(invalid, EscalateError::InvalidPolicy { .. }));

    let mut missing = gold.policy.clone();
    missing
        .stages
        .retain(|stage| stage.stage != TaskStage::Critical);
    let unverified = EscalateState::try_start(
        missing,
        TaskStage::Critical,
        "premium",
        LogicalEffort::XHigh,
        &gold.candidates,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        unverified,
        EscalateError::UnverifiedStage {
            stage: TaskStage::Critical
        }
    ));

    let mut broken = gold.candidates.clone();
    broken[0].efforts = vec![LogicalEffort::Medium, LogicalEffort::Low];
    let unordered = EscalateState::try_start(
        gold.policy,
        TaskStage::Draft,
        "cheap",
        LogicalEffort::Low,
        &broken,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        unordered,
        EscalateError::NonMonotonicEfforts { .. }
    ));
}
