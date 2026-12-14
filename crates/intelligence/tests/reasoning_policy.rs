//! P13.05: risk-aware initial reasoning and per-turn escalation.

use std::{fs, path::Path};

use arma_domain::{Confidence, Role};
use arma_intelligence::{
    Ambiguity, ClassifyDisposition, Complexity, DecompositionPotential, LogicalEffort,
    NativeReasoningSurface, NormalizedReasoning, ReasoningBudget, ReasoningPolicyRequest,
    RiskLevel, TaskProfile, TaskType, Uncertainty, propose_initial, select_reasoning,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    surface: NativeReasoningSurface,
    limited_surface: NativeReasoningSurface,
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    role: String,
    escalate: bool,
    profile: GoldProfile,
    expect_logical: String,
    expect_native: String,
    reason_contains: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GoldProfile {
    task_type: TaskType,
    complexity: Complexity,
    risk: RiskLevel,
    confidence: Confidence,
    uncertainty: Uncertainty,
    disposition: String,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/reasoning/policy.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn role(name: &str) -> Role {
    match name {
        "executor" => Role::Executor,
        "reviewer" => Role::Reviewer,
        "lead" => Role::Lead,
        "council_chair" => Role::CouncilChair,
        "researcher" => Role::Researcher,
        other => panic!("unknown role {other}"),
    }
}

fn profile(gold: &GoldProfile) -> TaskProfile {
    let disposition = match gold.disposition.as_str() {
        "assessed" => ClassifyDisposition::Assessed,
        other => panic!("unsupported disposition {other}"),
    };
    TaskProfile {
        complexity: gold.complexity,
        risk: gold.risk,
        ambiguity: Ambiguity::Clear,
        task_type: gold.task_type,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Sequential,
        confidence: gold.confidence,
        uncertainty: gold.uncertainty,
        disposition,
        reasons: vec!["fixture".into()],
    }
}

fn native_token(decision: &arma_intelligence::ReasoningPolicyDecision) -> &str {
    match &decision.normalized {
        NormalizedReasoning::Exact { native } | NormalizedReasoning::Default { native } => {
            native.0.as_str()
        }
        NormalizedReasoning::NoAdjustable => "no_adjustable",
    }
}

#[test]
fn gold_fixtures_select_mechanical_low_moderate_medium_and_critical_high_or_xhigh() {
    let gold = load();
    assert!(gold.cases.iter().any(|case| case.id == "mechanical-low"));
    assert!(gold.cases.iter().any(|case| case.id == "moderate-medium"));
    assert!(
        gold.cases
            .iter()
            .any(|case| case.id == "critical-high-when-clear")
    );
    assert!(
        gold.cases
            .iter()
            .any(|case| case.id == "critical-xhigh-when-warranted")
    );

    for case in &gold.cases {
        let profile = profile(&case.profile);
        let decision = select_reasoning(&ReasoningPolicyRequest {
            profile: &profile,
            role: role(&case.role),
            surface: &gold.surface,
            budget: ReasoningBudget::default(),
            current: None,
            escalate: case.escalate,
        })
        .unwrap_or_else(|error| panic!("{}: {error:?}", case.id));
        assert_eq!(
            decision.logical.as_str(),
            case.expect_logical,
            "{}",
            case.id
        );
        assert_eq!(native_token(&decision), case.expect_native, "{}", case.id);
        for needle in &case.reason_contains {
            assert!(
                decision
                    .reasons
                    .iter()
                    .any(|reason| reason.contains(needle)),
                "{} missing reason {needle:?} in {:?}",
                case.id,
                decision.reasons
            );
        }
    }
}

#[test]
fn per_turn_escalation_steps_up_and_records_reason() {
    let gold = load();
    let profile = profile(&gold.cases[0].profile); // mechanical
    let initial = select_reasoning(&ReasoningPolicyRequest {
        profile: &profile,
        role: Role::Executor,
        surface: &gold.surface,
        budget: ReasoningBudget::default(),
        current: None,
        escalate: false,
    })
    .unwrap();
    assert_eq!(initial.logical, LogicalEffort::Low);

    let escalated = select_reasoning(&ReasoningPolicyRequest {
        profile: &profile,
        role: Role::Executor,
        surface: &gold.surface,
        budget: ReasoningBudget::default(),
        current: Some(LogicalEffort::Low),
        escalate: true,
    })
    .unwrap();
    assert_eq!(escalated.logical, LogicalEffort::Medium);
    assert_eq!(escalated.escalated_from, Some(LogicalEffort::Low));
    assert!(
        escalated
            .reasons
            .iter()
            .any(|reason| reason.contains("escalated from low to medium"))
    );
}

#[test]
fn unsupported_effort_is_handled_by_explicit_downgrade() {
    let gold = load();
    let profile = profile(
        &gold
            .cases
            .iter()
            .find(|case| case.id == "critical-xhigh-when-warranted")
            .unwrap()
            .profile,
    );
    // Limited OpenCode surface has no xhigh; policy must downgrade with a reason.
    let decision = select_reasoning(&ReasoningPolicyRequest {
        profile: &profile,
        role: Role::Executor,
        surface: &gold.limited_surface,
        budget: ReasoningBudget::default(),
        current: None,
        escalate: false,
    })
    .unwrap();
    assert_eq!(decision.logical, LogicalEffort::High);
    assert_eq!(decision.downgraded_from, Some(LogicalEffort::XHigh));
    assert_eq!(native_token(&decision), "high");
    assert!(
        decision
            .reasons
            .iter()
            .any(|reason| reason.contains("handled unsupported xhigh by selecting offered high"))
    );
}

#[test]
fn budget_ceiling_caps_proposal() {
    let gold = load();
    let profile = profile(
        &gold
            .cases
            .iter()
            .find(|case| case.id == "critical-xhigh-when-warranted")
            .unwrap()
            .profile,
    );
    let mut reasons = Vec::new();
    let level = propose_initial(
        &profile,
        Role::Executor,
        ReasoningBudget {
            max_effort: Some(LogicalEffort::Medium),
        },
        &mut reasons,
    );
    assert_eq!(level, LogicalEffort::Medium);
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("budget ceiling caps"))
    );
}
