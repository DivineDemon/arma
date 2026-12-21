//! P19.06: cost/quality routing optimizer.

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const AS_OF: u64 = 100;

fn account(n: u128) -> ProviderAccountId {
    format!("00000000-0000-0000-0000-{n:012}").parse().unwrap()
}

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("opencode".into()),
        account_id: account(1),
        model_id: ModelId(model.into()),
    }
}

fn supported_requirements() -> ModelRequirements {
    ModelRequirements {
        input_tokens: 2_000,
        output_tokens: 1_000,
        input_modalities: vec![Modality::Text, Modality::Image],
        output_modalities: vec![Modality::Text],
        capabilities: vec![Capability::ToolCalls, Capability::StructuredOutput],
        reasoning_effort: Some(ReasoningEffort("high".into())),
    }
}

fn task() -> ModelRequirements {
    ModelRequirements {
        input_tokens: 1_000,
        output_tokens: 500,
        input_modalities: vec![Modality::Text],
        output_modalities: vec![Modality::Text],
        capabilities: vec![Capability::ToolCalls, Capability::StructuredOutput],
        reasoning_effort: Some(ReasoningEffort("high".into())),
    }
}

fn candidate(id: &str, model: &str) -> RoutingCandidate {
    RoutingCandidate {
        id: id.into(),
        route: route(model),
        effort: ReasoningEffort("high".into()),
        requirements: supported_requirements(),
        projection: None,
    }
}

fn config() -> RoutingOptimizerConfig {
    RoutingOptimizerConfig {
        prior_success_millionths: 500_000,
        prior_strength_millionths: 4_000_000,
        recency_window: 16,
    }
}

fn floors() -> RoutingFloors {
    RoutingFloors {
        max_total_cost_pico_usd: 10_000,
        max_total_tokens: 100_000,
        max_mean_latency_ms: 5_000,
        min_quality_millionths: 400_000,
        max_expected_rework_millionths: 600_000,
        allow_higher_spend_than_baseline: false,
        allow_untested: false,
    }
}

fn scoring() -> RoutingScoring {
    RoutingScoring {
        quality_weight_millionths: 600_000,
        cost_weight_millionths: 200_000,
        token_weight_millionths: 100_000,
        latency_weight_millionths: 50_000,
        rework_weight_millionths: 50_000,
    }
}

#[allow(clippy::too_many_arguments)]
fn observation(
    id: &str,
    route: &ModelRoute,
    effort: &str,
    scenario: RoutingScenario,
    verified_success: bool,
    latency_ms: u64,
    tokens: u64,
    cost_pico_usd: u64,
    sequence: u64,
) -> RoutingObservation {
    RoutingObservation {
        id: id.into(),
        route: route.clone(),
        effort: ReasoningEffort(effort.into()),
        scenario,
        verified_success,
        latency_ms,
        tokens,
        cost_pico_usd,
        sequence,
    }
}

#[allow(clippy::too_many_arguments)]
fn batch(
    prefix: &str,
    route: &ModelRoute,
    scenario: RoutingScenario,
    successes: u32,
    attempts: u32,
    latency_ms: u64,
    tokens: u64,
    cost_pico_usd: u64,
) -> Vec<RoutingObservation> {
    (0..attempts)
        .map(|index| {
            observation(
                &format!("{prefix}-{index:02}"),
                route,
                "high",
                scenario,
                index < successes,
                latency_ms,
                tokens,
                cost_pico_usd,
                AS_OF - u64::from(index),
            )
        })
        .collect()
}

fn routing_request(
    baseline_id: &str,
    candidates: Vec<RoutingCandidate>,
    observations: Vec<RoutingObservation>,
) -> RoutingOptimizerRequest {
    RoutingOptimizerRequest {
        schema_version: SchemaVersion::V1,
        optimizer_id: "optimizer-p19-06".into(),
        as_of_sequence: AS_OF,
        config: config(),
        floors: floors(),
        scoring: scoring(),
        task: task(),
        baseline_id: baseline_id.into(),
        candidates,
        observations,
    }
}

fn base_request() -> RoutingOptimizerRequest {
    let candidate = candidate("candidate", "model-a");
    let observation = observation(
        "obs-1",
        &candidate.route,
        "high",
        RoutingScenario::Training,
        true,
        100,
        1_000,
        100,
        AS_OF,
    );
    routing_request("candidate", vec![candidate], vec![observation])
}

fn assert_unit_name<T>(value: &T, name: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
    let restored: T = serde_json::from_str(&format!("\"{name}\"")).unwrap();
    assert_eq!(&restored, value);
}

fn report_candidate<'a>(
    report: &'a RoutingOptimizerReport,
    id: &str,
) -> &'a RoutingCandidateReport {
    report
        .candidates
        .iter()
        .find(|candidate| candidate.id == id)
        .expect("candidate report exists")
}

#[test]
fn constrained_selection_prefers_balanced_candidate_and_compares_scenarios() {
    let premium = candidate("premium", "model-premium");
    let balanced = candidate("balanced", "model-balanced");
    let cheap = candidate("cheap", "model-cheap");

    let mut observations = Vec::new();
    observations.extend(batch(
        "premium",
        &premium.route,
        RoutingScenario::Training,
        4,
        4,
        300,
        1_500,
        500,
    ));
    observations.extend(batch(
        "balanced",
        &balanced.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "cheap",
        &cheap.route,
        RoutingScenario::Training,
        2,
        4,
        80,
        500,
        50,
    ));
    observations.extend(batch(
        "premium-held",
        &premium.route,
        RoutingScenario::HeldOut,
        1,
        2,
        300,
        1_500,
        500,
    ));
    observations.extend(batch(
        "balanced-held",
        &balanced.route,
        RoutingScenario::HeldOut,
        2,
        2,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "cheap-held",
        &cheap.route,
        RoutingScenario::HeldOut,
        1,
        2,
        80,
        500,
        50,
    ));
    observations.extend(batch(
        "premium-replay",
        &premium.route,
        RoutingScenario::Replay,
        0,
        2,
        300,
        1_500,
        500,
    ));
    observations.extend(batch(
        "balanced-replay",
        &balanced.route,
        RoutingScenario::Replay,
        2,
        2,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "cheap-replay",
        &cheap.route,
        RoutingScenario::Replay,
        1,
        2,
        80,
        500,
        50,
    ));

    let report = optimize_routing(&routing_request(
        "premium",
        vec![premium, balanced, cheap],
        observations,
    ))
    .unwrap();

    assert_eq!(report.selected_id.as_deref(), Some("balanced"));
    assert!(!report.fail_closed);
    let ids: Vec<&str> = report
        .candidates
        .iter()
        .map(|candidate| candidate.id.as_str())
        .collect();
    assert_eq!(ids, ["balanced", "cheap", "premium"]);

    let balanced_report = report_candidate(&report, "balanced");
    assert!(balanced_report.selected);
    assert!(!balanced_report.baseline);
    assert!(balanced_report.eligible);
    assert_eq!(balanced_report.rank, Some(1));
    assert_eq!(balanced_report.attempts, 4);
    assert_eq!(balanced_report.successes, 4);
    assert_eq!(balanced_report.failures, 0);
    assert_eq!(balanced_report.excluded_observations, 0);
    assert_eq!(balanced_report.posterior_success_millionths, 737_705);
    assert_eq!(balanced_report.expected_rework_millionths, 0);
    assert_eq!(balanced_report.total_cost_pico_usd, 400);
    assert_eq!(balanced_report.mean_cost_pico_usd, Some(100));
    assert_eq!(balanced_report.total_tokens, 4_000);
    assert_eq!(balanced_report.mean_tokens, Some(1_000));
    assert_eq!(balanced_report.mean_latency_ms, Some(100));
    assert_eq!(balanced_report.max_latency_ms, Some(100));
    assert!(balanced_report.score_millionths.is_some());
    assert!(balanced_report.reject_reasons.is_empty());

    let premium_report = report_candidate(&report, "premium");
    assert!(premium_report.baseline);
    assert!(!premium_report.selected);
    assert!(premium_report.eligible);
    assert_eq!(premium_report.rank, Some(2));

    let cheap_report = report_candidate(&report, "cheap");
    assert!(!cheap_report.baseline);
    assert!(!cheap_report.selected);
    assert!(cheap_report.eligible);
    assert_eq!(cheap_report.rank, Some(3));
    assert_eq!(cheap_report.posterior_success_millionths, 516_393);
    assert_eq!(cheap_report.expected_rework_millionths, 500_000);

    assert_eq!(report.comparisons.len(), 2);
    let held_out = &report.comparisons[0];
    assert_eq!(held_out.scenario, RoutingScenario::HeldOut);
    assert_eq!(held_out.baseline.attempts, 2);
    assert_eq!(held_out.baseline.successes, 1);
    assert_eq!(
        held_out.baseline.empirical_success_millionths,
        Some(500_000)
    );
    assert_eq!(held_out.baseline.total_cost_pico_usd, 1_000);
    assert_eq!(held_out.baseline.total_tokens, 3_000);
    assert_eq!(held_out.baseline.mean_latency_ms, Some(300));
    assert_eq!(held_out.baseline.max_latency_ms, Some(300));
    assert_eq!(held_out.baseline.expected_rework_millionths, 500_000);
    let selected_held_out = held_out.selected.as_ref().unwrap();
    assert_eq!(selected_held_out.attempts, 2);
    assert_eq!(selected_held_out.successes, 2);
    assert_eq!(
        selected_held_out.empirical_success_millionths,
        Some(1_000_000)
    );
    assert_eq!(selected_held_out.total_cost_pico_usd, 200);
    assert_eq!(selected_held_out.total_tokens, 2_000);
    assert_eq!(selected_held_out.mean_latency_ms, Some(100));
    assert_eq!(selected_held_out.expected_rework_millionths, 0);
    assert_eq!(held_out.quality_delta_millionths, Some(500_000));
    assert_eq!(held_out.cost_delta_pico_usd, Some(-800));
    assert_eq!(held_out.token_delta, Some(-1_000));
    assert_eq!(held_out.latency_delta_ms, Some(-200));
    assert_eq!(held_out.rework_delta_millionths, Some(-500_000));

    let replay = &report.comparisons[1];
    assert_eq!(replay.scenario, RoutingScenario::Replay);
    assert_eq!(replay.baseline.empirical_success_millionths, Some(0));
    assert_eq!(replay.baseline.expected_rework_millionths, 1_000_000);
    let selected_replay = replay.selected.as_ref().unwrap();
    assert_eq!(
        selected_replay.empirical_success_millionths,
        Some(1_000_000)
    );
    assert_eq!(selected_replay.expected_rework_millionths, 0);
    assert_eq!(replay.quality_delta_millionths, Some(1_000_000));
    assert_eq!(replay.rework_delta_millionths, Some(-1_000_000));
}

#[test]
fn over_budget_over_token_and_over_latency_candidates_are_excluded() {
    let fast = candidate("fast", "model-fast");
    let pricey = candidate("pricey", "model-pricey");
    let token_hog = candidate("token-hog", "model-token-hog");
    let slow = candidate("slow", "model-slow");

    let mut observations = Vec::new();
    observations.extend(batch(
        "fast",
        &fast.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "pricey",
        &pricey.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        20_000,
    ));
    observations.extend(batch(
        "token-hog",
        &token_hog.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        200_000,
        100,
    ));
    observations.extend(batch(
        "slow",
        &slow.route,
        RoutingScenario::Training,
        4,
        4,
        10_000,
        1_000,
        100,
    ));

    let mut request = routing_request("fast", vec![fast, pricey, token_hog, slow], observations);
    request.floors.allow_higher_spend_than_baseline = true;
    let report = optimize_routing(&request).unwrap();

    assert_eq!(report.selected_id.as_deref(), Some("fast"));
    assert!(!report.fail_closed);
    let fast_report = report_candidate(&report, "fast");
    assert!(fast_report.eligible);
    assert_eq!(fast_report.rank, Some(1));

    let pricey_report = report_candidate(&report, "pricey");
    assert!(!pricey_report.eligible);
    assert_eq!(
        pricey_report.reject_reasons,
        vec![RoutingRejectReason::CostExceedsFloor]
    );
    assert_eq!(pricey_report.total_cost_pico_usd, 80_000);

    let token_report = report_candidate(&report, "token-hog");
    assert!(!token_report.eligible);
    assert_eq!(
        token_report.reject_reasons,
        vec![RoutingRejectReason::TokensExceedFloor]
    );
    assert_eq!(token_report.total_tokens, 800_000);

    let slow_report = report_candidate(&report, "slow");
    assert!(!slow_report.eligible);
    assert_eq!(
        slow_report.reject_reasons,
        vec![RoutingRejectReason::LatencyExceedsFloor]
    );
    assert_eq!(slow_report.mean_latency_ms, Some(10_000));
}

#[test]
fn quality_and_rework_floors_fail_closed() {
    let weak = candidate("weak", "model-weak");
    let weak_observations = batch(
        "weak",
        &weak.route,
        RoutingScenario::Training,
        1,
        4,
        100,
        1_000,
        100,
    );
    let report = optimize_routing(&routing_request("weak", vec![weak], weak_observations)).unwrap();

    assert!(report.fail_closed);
    assert_eq!(report.selected_id, None);
    let weak_report = report_candidate(&report, "weak");
    assert!(!weak_report.eligible);
    assert!(!weak_report.selected);
    assert_eq!(weak_report.rank, None);
    assert!(weak_report.score_millionths.is_none());
    assert_eq!(weak_report.posterior_success_millionths, 393_443);
    assert_eq!(weak_report.expected_rework_millionths, 750_000);
    assert_eq!(
        weak_report.reject_reasons,
        vec![
            RoutingRejectReason::QualityBelowFloor,
            RoutingRejectReason::ReworkExceedsFloor,
        ]
    );
    assert_eq!(report.comparisons.len(), 2);
    assert!(report.comparisons[0].selected.is_none());
    assert!(report.comparisons[0].quality_delta_millionths.is_none());
    assert!(report.comparisons[1].selected.is_none());

    let boundary = candidate("boundary", "model-boundary");
    let boundary_observations = batch(
        "boundary",
        &boundary.route,
        RoutingScenario::Training,
        2,
        4,
        100,
        1_000,
        100,
    );
    let report = optimize_routing(&routing_request(
        "boundary",
        vec![boundary],
        boundary_observations,
    ))
    .unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("boundary"));
    assert!(!report.fail_closed);
    let boundary_report = report_candidate(&report, "boundary");
    assert_eq!(boundary_report.posterior_success_millionths, 516_393);
    assert_eq!(boundary_report.expected_rework_millionths, 500_000);
    assert!(boundary_report.eligible);
}

#[test]
fn higher_spend_requires_explicit_authorization() {
    let cheap = candidate("cheap", "model-cheap");
    let premium = candidate("premium", "model-premium");
    let mut observations = Vec::new();
    observations.extend(batch(
        "cheap",
        &cheap.route,
        RoutingScenario::Training,
        2,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "premium",
        &premium.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        500,
    ));
    let mut request = routing_request("cheap", vec![cheap, premium], observations);

    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("cheap"));
    let premium_report = report_candidate(&report, "premium");
    assert!(!premium_report.eligible);
    assert!(
        premium_report
            .reject_reasons
            .contains(&RoutingRejectReason::HigherSpendThanBaseline)
    );
    assert_eq!(premium_report.total_cost_pico_usd, 2_000);

    request.floors.allow_higher_spend_than_baseline = true;
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("premium"));
    let premium_report = report_candidate(&report, "premium");
    assert!(premium_report.eligible);
    assert!(premium_report.reject_reasons.is_empty());
    assert_eq!(premium_report.rank, Some(1));
}

#[test]
fn untested_candidates_need_explicit_bounded_projection() {
    let known = candidate("known", "model-known");
    let mut new = candidate("new", "model-new");
    new.projection = Some(RoutingProjection {
        cost_pico_usd: 200,
        tokens: 1_000,
        latency_ms: 100,
    });
    let mut observations = Vec::new();
    observations.extend(batch(
        "known",
        &known.route,
        RoutingScenario::Training,
        2,
        4,
        100,
        1_000,
        300,
    ));

    let mut request = routing_request(
        "known",
        vec![known.clone(), new.clone()],
        observations.clone(),
    );
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("known"));
    let new_report = report_candidate(&report, "new");
    assert!(!new_report.eligible);
    assert!(!new_report.exploration);
    assert_eq!(
        new_report.reject_reasons,
        vec![RoutingRejectReason::NoEvidence]
    );

    request.floors.allow_untested = true;
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("new"));
    let new_report = report_candidate(&report, "new");
    assert!(new_report.eligible);
    assert!(new_report.exploration);
    assert_eq!(new_report.rank, Some(1));
    assert_eq!(new_report.attempts, 0);
    assert_eq!(new_report.successes, 0);
    assert_eq!(new_report.failures, 0);
    assert_eq!(new_report.posterior_success_millionths, 500_000);
    assert_eq!(new_report.expected_rework_millionths, 500_000);
    assert_eq!(new_report.total_cost_pico_usd, 200);
    assert_eq!(new_report.mean_cost_pico_usd, Some(200));
    assert_eq!(new_report.total_tokens, 1_000);
    assert_eq!(new_report.mean_tokens, Some(1_000));
    assert_eq!(new_report.mean_latency_ms, Some(100));
    assert_eq!(new_report.max_latency_ms, Some(100));

    let missing = candidate("missing", "model-missing");
    let mut request = routing_request("known", vec![known.clone(), missing], observations.clone());
    request.floors.allow_untested = true;
    let report = optimize_routing(&request).unwrap();
    let missing_report = report_candidate(&report, "missing");
    assert_eq!(
        missing_report.reject_reasons,
        vec![RoutingRejectReason::MissingProjection]
    );

    let mut pricey_new = candidate("pricey-new", "model-pricey-new");
    pricey_new.projection = Some(RoutingProjection {
        cost_pico_usd: 20_000,
        tokens: 1_000,
        latency_ms: 100,
    });
    let mut request = routing_request("known", vec![known, pricey_new], observations);
    request.floors.allow_untested = true;
    request.floors.allow_higher_spend_than_baseline = true;
    let report = optimize_routing(&request).unwrap();
    let pricey_report = report_candidate(&report, "pricey-new");
    assert_eq!(
        pricey_report.reject_reasons,
        vec![RoutingRejectReason::CostExceedsFloor]
    );
}

#[test]
fn candidate_requirements_must_cover_the_task() {
    let covered = candidate("covered", "model-covered");
    let mut missing_capability = candidate("missing-capability", "model-missing-capability");
    missing_capability.requirements.capabilities = vec![Capability::ToolCalls];
    let mut missing_tokens = candidate("missing-tokens", "model-missing-tokens");
    missing_tokens.requirements.input_tokens = 100;
    missing_tokens.requirements.output_tokens = 100;

    let mut observations = Vec::new();
    observations.extend(batch(
        "covered",
        &covered.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "missing-capability",
        &missing_capability.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "missing-tokens",
        &missing_tokens.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));

    let report = optimize_routing(&routing_request(
        "covered",
        vec![covered, missing_capability, missing_tokens],
        observations,
    ))
    .unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("covered"));
    assert!(report_candidate(&report, "covered").eligible);
    assert_eq!(
        report_candidate(&report, "missing-capability").reject_reasons,
        vec![RoutingRejectReason::RequirementUnsatisfied]
    );
    assert_eq!(
        report_candidate(&report, "missing-tokens").reject_reasons,
        vec![RoutingRejectReason::RequirementUnsatisfied]
    );
}

#[test]
fn order_independence_and_report_round_trip() {
    let a = candidate("a", "model-a");
    let b = candidate("b", "model-b");
    let c = candidate("c", "model-c");
    let mut observations = Vec::new();
    observations.extend(batch(
        "a",
        &a.route,
        RoutingScenario::Training,
        3,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "b",
        &b.route,
        RoutingScenario::Training,
        4,
        4,
        200,
        1_500,
        300,
    ));
    observations.extend(batch(
        "c",
        &c.route,
        RoutingScenario::Training,
        2,
        4,
        80,
        500,
        50,
    ));
    observations.extend(batch(
        "a-held",
        &a.route,
        RoutingScenario::HeldOut,
        1,
        1,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "b-held",
        &b.route,
        RoutingScenario::HeldOut,
        1,
        1,
        200,
        1_500,
        300,
    ));
    observations.extend(batch(
        "a-replay",
        &a.route,
        RoutingScenario::Replay,
        1,
        1,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "b-replay",
        &b.route,
        RoutingScenario::Replay,
        1,
        1,
        200,
        1_500,
        300,
    ));
    let request = routing_request("b", vec![a, b, c], observations);
    let report = optimize_routing(&request).unwrap();

    let mut reversed = request.clone();
    reversed.candidates.reverse();
    reversed.observations.reverse();
    let reversed_report = optimize_routing(&reversed).unwrap();
    assert_eq!(reversed_report, report);
    assert_eq!(
        serde_json::to_string(&reversed_report).unwrap(),
        serde_json::to_string(&report).unwrap()
    );

    let request_round_trip: RoutingOptimizerRequest =
        serde_json::from_value(serde_json::to_value(&request).unwrap()).unwrap();
    assert_eq!(request_round_trip, request);
    let report_round_trip: RoutingOptimizerReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(report_round_trip, report);

    for scenario in RoutingScenario::ALL {
        assert_unit_name(&scenario, scenario.as_str());
    }
    for reason in RoutingRejectReason::ALL {
        assert_unit_name(&reason, reason.as_str());
    }
}

#[test]
fn invalid_requests_rejected_fail_closed() {
    let base = base_request();
    let expect_error = |mutate: &dyn Fn(&mut RoutingOptimizerRequest),
                        expected: RoutingOptimizerError| {
        let mut request = base.clone();
        mutate(&mut request);
        assert_eq!(optimize_routing(&request).unwrap_err(), expected);
    };

    expect_error(
        &|request| {
            request.schema_version = SchemaVersion::new(std::num::NonZeroU32::new(2).unwrap())
        },
        RoutingOptimizerError::UnsupportedSchema(SchemaVersion::new(
            std::num::NonZeroU32::new(2).unwrap(),
        )),
    );
    for (field, mutate) in [
        (
            "optimizer_id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.optimizer_id = " ".into();
            }) as Box<dyn Fn(&mut RoutingOptimizerRequest)>,
        ),
        (
            "baseline_id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.baseline_id = " ".into();
            }),
        ),
        (
            "candidate.id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.candidates[0].id = " ".into();
            }),
        ),
        (
            "candidate.route.provider_id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.candidates[0].route.provider_id = ProviderId(" ".into());
            }),
        ),
        (
            "candidate.route.model_id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.candidates[0].route.model_id = ModelId(" ".into());
            }),
        ),
        (
            "candidate.effort",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.candidates[0].effort = ReasoningEffort(" ".into());
            }),
        ),
        (
            "observation.id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.observations[0].id = " ".into();
            }),
        ),
        (
            "observation.route.provider_id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.observations[0].route.provider_id = ProviderId(" ".into());
            }),
        ),
        (
            "observation.route.model_id",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.observations[0].route.model_id = ModelId(" ".into());
            }),
        ),
        (
            "observation.effort",
            Box::new(|request: &mut RoutingOptimizerRequest| {
                request.observations[0].effort = ReasoningEffort(" ".into());
            }),
        ),
    ] {
        expect_error(mutate.as_ref(), RoutingOptimizerError::BlankField { field });
    }

    expect_error(
        &|request| {
            let copy = request.observations[0].clone();
            request.observations.push(copy);
        },
        RoutingOptimizerError::DuplicateObservation("obs-1".into()),
    );
    expect_error(
        &|request| {
            let mut copy = request.candidates[0].clone();
            copy.route = route("model-b");
            request.candidates.push(copy);
        },
        RoutingOptimizerError::DuplicateCandidate("candidate".into()),
    );
    expect_error(
        &|request| {
            let mut copy = request.candidates[0].clone();
            copy.id = "candidate-2".into();
            request.candidates.push(copy);
        },
        RoutingOptimizerError::DuplicateCandidateRoute {
            id: "candidate-2".into(),
        },
    );
    expect_error(
        &|request| request.baseline_id = "missing".into(),
        RoutingOptimizerError::UnknownBaseline("missing".into()),
    );
    expect_error(
        &|request| request.candidates.clear(),
        RoutingOptimizerError::NoCandidates,
    );
    expect_error(
        &|request| request.as_of_sequence = 0,
        RoutingOptimizerError::ZeroSequence {
            field: "as_of_sequence",
        },
    );
    expect_error(
        &|request| request.observations[0].sequence = 0,
        RoutingOptimizerError::ZeroSequence {
            field: "observation.sequence",
        },
    );
    expect_error(
        &|request| request.observations[0].sequence = AS_OF + 1,
        RoutingOptimizerError::FutureSequence {
            id: "obs-1".into(),
            sequence: AS_OF + 1,
        },
    );
    expect_error(
        &|request| request.config.prior_success_millionths = 0,
        RoutingOptimizerError::InvalidPriorSuccess {
            prior_success_millionths: 0,
        },
    );
    expect_error(
        &|request| request.config.prior_success_millionths = 1_000_000,
        RoutingOptimizerError::InvalidPriorSuccess {
            prior_success_millionths: 1_000_000,
        },
    );
    expect_error(
        &|request| request.config.prior_strength_millionths = 0,
        RoutingOptimizerError::ZeroPriorStrength,
    );
    expect_error(
        &|request| request.config.recency_window = 0,
        RoutingOptimizerError::ZeroRecencyWindow,
    );
    expect_error(
        &|request| request.floors.min_quality_millionths = 0,
        RoutingOptimizerError::InvalidQualityFloor {
            min_quality_millionths: 0,
        },
    );
    expect_error(
        &|request| request.floors.min_quality_millionths = 1_000_001,
        RoutingOptimizerError::InvalidQualityFloor {
            min_quality_millionths: 1_000_001,
        },
    );
    expect_error(
        &|request| request.floors.max_expected_rework_millionths = 1_000_001,
        RoutingOptimizerError::InvalidReworkFloor {
            max_expected_rework_millionths: 1_000_001,
        },
    );
    expect_error(
        &|request| request.scoring.quality_weight_millionths = 1_000_001,
        RoutingOptimizerError::InvalidScoringWeight {
            field: "scoring.quality_weight_millionths",
        },
    );
    expect_error(
        &|request| {
            request.scoring = RoutingScoring {
                quality_weight_millionths: 0,
                cost_weight_millionths: 0,
                token_weight_millionths: 0,
                latency_weight_millionths: 0,
                rework_weight_millionths: 0,
            };
        },
        RoutingOptimizerError::ZeroScoringWeights,
    );

    expect_error(
        &|request| {
            request.task.input_tokens = u64::MAX;
            request.task.output_tokens = 1;
        },
        RoutingOptimizerError::Overflow,
    );
    expect_error(
        &|request| {
            request.candidates[0].requirements.input_tokens = u64::MAX;
            request.candidates[0].requirements.output_tokens = 1;
        },
        RoutingOptimizerError::Overflow,
    );

    let mut overflow = base;
    overflow.observations[0].cost_pico_usd = u64::MAX;
    let mut second = overflow.observations[0].clone();
    second.id = "obs-2".into();
    second.sequence = AS_OF - 1;
    second.cost_pico_usd = 1;
    overflow.observations.push(second);
    assert_eq!(
        optimize_routing(&overflow).unwrap_err(),
        RoutingOptimizerError::Overflow
    );
}

#[test]
fn schema_rejects_unknown_fields_and_private_reasoning() {
    let base = base_request();
    let round_trip: RoutingOptimizerRequest =
        serde_json::from_value(serde_json::to_value(&base).unwrap()).unwrap();
    assert_eq!(round_trip, base);

    let mut request_value = serde_json::to_value(&base).unwrap();
    request_value
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<RoutingOptimizerRequest>(request_value).is_err());

    let mut config_value = serde_json::to_value(base.config).unwrap();
    config_value
        .as_object_mut()
        .unwrap()
        .insert("reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<RoutingOptimizerConfig>(config_value).is_err());

    let mut floors_value = serde_json::to_value(base.floors).unwrap();
    floors_value
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("trusted"));
    assert!(serde_json::from_value::<RoutingFloors>(floors_value).is_err());

    let mut scoring_value = serde_json::to_value(base.scoring).unwrap();
    scoring_value
        .as_object_mut()
        .unwrap()
        .insert("score".into(), json!(1));
    assert!(serde_json::from_value::<RoutingScoring>(scoring_value).is_err());

    let mut task_value = serde_json::to_value(&base.task).unwrap();
    task_value
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<ModelRequirements>(task_value).is_err());

    let mut candidate_value = serde_json::to_value(&base.candidates[0]).unwrap();
    candidate_value
        .as_object_mut()
        .unwrap()
        .insert("selected".into(), json!(true));
    assert!(serde_json::from_value::<RoutingCandidate>(candidate_value).is_err());

    let mut projection_candidate = base.candidates[0].clone();
    projection_candidate.projection = Some(RoutingProjection {
        cost_pico_usd: 1,
        tokens: 1,
        latency_ms: 1,
    });
    let mut projection_value = serde_json::to_value(&projection_candidate).unwrap();
    projection_value["projection"]
        .as_object_mut()
        .unwrap()
        .insert("score".into(), json!(1));
    assert!(serde_json::from_value::<RoutingCandidate>(projection_value).is_err());

    let mut observation_value = serde_json::to_value(&base.observations[0]).unwrap();
    observation_value
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), json!("hidden"));
    assert!(serde_json::from_value::<RoutingObservation>(observation_value).is_err());

    let mut nested_route = serde_json::to_value(&base.observations[0]).unwrap();
    nested_route["route"]
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("trusted"));
    assert!(serde_json::from_value::<RoutingObservation>(nested_route).is_err());

    let report = optimize_routing(&base).unwrap();
    let mut report_value = serde_json::to_value(&report).unwrap();
    report_value
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("hidden"));
    assert!(serde_json::from_value::<RoutingOptimizerReport>(report_value).is_err());

    let mut candidate_report_value = serde_json::to_value(&report.candidates[0]).unwrap();
    candidate_report_value
        .as_object_mut()
        .unwrap()
        .insert("score".into(), json!(1));
    assert!(serde_json::from_value::<RoutingCandidateReport>(candidate_report_value).is_err());

    let mut evaluation_value = serde_json::to_value(&report.comparisons[0].baseline).unwrap();
    evaluation_value
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("hidden"));
    assert!(serde_json::from_value::<RoutingEvaluation>(evaluation_value).is_err());

    let mut comparison_value = serde_json::to_value(&report.comparisons[0]).unwrap();
    comparison_value
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), json!(1));
    assert!(serde_json::from_value::<RoutingScenarioComparison>(comparison_value).is_err());

    assert!(serde_json::from_str::<RoutingScenario>("\"extreme\"").is_err());
    assert!(serde_json::from_str::<RoutingRejectReason>("\"unknown\"").is_err());
}

#[test]
fn zero_metrics_and_recency_exclusion_are_handled() {
    let free = candidate("free", "model-free");
    let free_observations = batch(
        "free",
        &free.route,
        RoutingScenario::Training,
        4,
        4,
        0,
        0,
        0,
    );
    let mut request = routing_request("free", vec![free], free_observations);
    request.floors.max_total_cost_pico_usd = 0;
    request.floors.max_total_tokens = 0;
    request.floors.max_mean_latency_ms = 0;
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("free"));
    let free_report = report_candidate(&report, "free");
    assert_eq!(free_report.total_cost_pico_usd, 0);
    assert_eq!(free_report.mean_cost_pico_usd, Some(0));
    assert_eq!(free_report.total_tokens, 0);
    assert_eq!(free_report.mean_tokens, Some(0));
    assert_eq!(free_report.mean_latency_ms, Some(0));
    assert_eq!(free_report.max_latency_ms, Some(0));

    let stale = candidate("stale", "model-stale");
    let stale_observation = observation(
        "stale-1",
        &stale.route,
        "high",
        RoutingScenario::Training,
        true,
        100,
        1_000,
        100,
        AS_OF - 20,
    );
    let report = optimize_routing(&routing_request(
        "stale",
        vec![stale],
        vec![stale_observation],
    ))
    .unwrap();
    assert!(report.fail_closed);
    let stale_report = report_candidate(&report, "stale");
    assert_eq!(stale_report.attempts, 0);
    assert_eq!(stale_report.excluded_observations, 1);
    assert_eq!(
        stale_report.reject_reasons,
        vec![RoutingRejectReason::NoEvidence]
    );
    assert_eq!(stale_report.posterior_success_millionths, 500_000);
}

#[test]
fn quality_floor_above_posterior_cap_is_rejected() {
    let request = base_request();
    let mut request = request;
    request.floors.min_quality_millionths = 1_000_000;
    let error = optimize_routing(&request).unwrap_err();
    assert!(matches!(
        error,
        RoutingOptimizerError::InvalidQualityFloor { .. }
    ));
}

#[test]
fn posterior_bounds_uncertainty_and_effective_samples_are_reported() {
    let request = base_request();
    let report = optimize_routing(&request).unwrap();
    let candidate = report_candidate(&report, "candidate");
    assert_eq!(candidate.effective_samples_millionths, 1_000_000);
    assert_eq!(candidate.posterior_success_millionths, 600_000);
    assert_eq!(candidate.uncertainty_millionths, 800_000);
}

#[test]
fn scenario_comparison_deltas_are_none_when_either_side_has_no_data() {
    let baseline = candidate("base", "model-base");
    let selected = candidate("sel", "model-sel");
    let mut observations = Vec::new();
    observations.extend(batch(
        "sel",
        &selected.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "base",
        &baseline.route,
        RoutingScenario::Training,
        2,
        4,
        200,
        2_000,
        200,
    ));
    observations.extend(batch(
        "base-held",
        &baseline.route,
        RoutingScenario::HeldOut,
        1,
        2,
        200,
        2_000,
        200,
    ));
    let request = routing_request("base", vec![baseline, selected], observations);
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("sel"));
    let comparison = report
        .comparisons
        .iter()
        .find(|comparison| matches!(comparison.scenario, RoutingScenario::HeldOut))
        .expect("held-out comparison");
    assert!(comparison.selected.is_some());
    assert!(comparison.quality_delta_millionths.is_none());
    assert!(comparison.cost_delta_pico_usd.is_none());
    assert!(comparison.token_delta.is_none());
    assert!(comparison.latency_delta_ms.is_none());
    assert!(comparison.rework_delta_millionths.is_none());
    let selected_evaluation = comparison.selected.as_ref().expect("selected evaluation");
    assert_eq!(selected_evaluation.attempts, 0);
    assert_eq!(selected_evaluation.expected_rework_millionths, 500_000);
}

#[test]
fn scenario_comparison_deltas_are_none_when_baseline_has_no_data() {
    let baseline = candidate("base", "model-base");
    let selected = candidate("sel", "model-sel");
    let mut observations = Vec::new();
    observations.extend(batch(
        "sel",
        &selected.route,
        RoutingScenario::Training,
        4,
        4,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "base",
        &baseline.route,
        RoutingScenario::Training,
        2,
        4,
        200,
        2_000,
        200,
    ));
    observations.extend(batch(
        "sel-held",
        &selected.route,
        RoutingScenario::HeldOut,
        1,
        2,
        100,
        1_000,
        100,
    ));
    let request = routing_request("base", vec![baseline, selected], observations);
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("sel"));
    let comparison = report
        .comparisons
        .iter()
        .find(|comparison| matches!(comparison.scenario, RoutingScenario::HeldOut))
        .expect("held-out comparison");
    assert!(comparison.selected.is_some());
    assert!(comparison.quality_delta_millionths.is_none());
    assert!(comparison.cost_delta_pico_usd.is_none());
    assert!(comparison.token_delta.is_none());
    assert!(comparison.latency_delta_ms.is_none());
    assert!(comparison.rework_delta_millionths.is_none());
    let baseline_evaluation = &comparison.baseline;
    assert_eq!(baseline_evaluation.attempts, 0);
    assert_eq!(baseline_evaluation.expected_rework_millionths, 500_000);
}

#[test]
fn tie_break_prefers_lower_id_when_scores_and_penalties_are_equal() {
    let first = candidate("a", "model-a");
    let second = candidate("b", "model-b");
    let mut observations = Vec::new();
    observations.extend(batch(
        "a",
        &first.route,
        RoutingScenario::Training,
        2,
        2,
        100,
        1_000,
        100,
    ));
    observations.extend(batch(
        "b",
        &second.route,
        RoutingScenario::Training,
        2,
        2,
        100,
        1_000,
        100,
    ));
    let request = routing_request("a", vec![first, second], observations);
    let report = optimize_routing(&request).unwrap();
    assert_eq!(report.selected_id.as_deref(), Some("a"));
}

#[test]
fn quality_floor_of_posterior_cap_is_accepted() {
    let request = base_request();
    let mut request = request;
    request.floors.min_quality_millionths = 999_999;
    let report = optimize_routing(&request).unwrap();
    assert!(report.fail_closed);
    assert!(report.selected_id.is_none());
}

#[test]
fn projection_is_ignored_for_candidate_with_training_evidence() {
    let mut request = base_request();
    let index = request
        .candidates
        .iter()
        .position(|candidate| candidate.id == "candidate")
        .expect("candidate exists");
    request.candidates[index].projection = Some(RoutingProjection {
        cost_pico_usd: 20_000,
        tokens: 500_000,
        latency_ms: 9_000,
    });
    let report = optimize_routing(&request).unwrap();
    let candidate = report_candidate(&report, "candidate");
    assert!(candidate.eligible);
    assert_eq!(candidate.total_cost_pico_usd, 100);
    assert_eq!(candidate.total_tokens, 1_000);
    assert_eq!(candidate.mean_latency_ms, Some(100));
}
