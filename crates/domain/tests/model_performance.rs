//! P19.04: model and effort performance estimator.

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const AS_OF: u64 = 100;

fn route(provider: &str, model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId(provider.into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn query(
    route: ModelRoute,
    effort: &str,
    category: &str,
    complexity: PerformanceComplexity,
) -> PerformanceQuery {
    PerformanceQuery {
        route,
        effort: ReasoningEffort(effort.into()),
        category: category.into(),
        complexity,
    }
}

fn config(
    prior_success_millionths: u32,
    prior_strength_millionths: u32,
    minimum_evidence_millionths: u32,
    recency_window: u32,
) -> PerformanceEstimatorConfig {
    PerformanceEstimatorConfig {
        prior_success_millionths,
        prior_strength_millionths,
        minimum_evidence_millionths,
        recency_window,
    }
}

fn base_config() -> PerformanceEstimatorConfig {
    config(400_000, 4_000_000, 1_000_000, 16)
}

#[allow(clippy::too_many_arguments)]
fn observation(
    id: &str,
    route: &ModelRoute,
    effort: &str,
    category: &str,
    complexity: PerformanceComplexity,
    verified_success: bool,
    sequence: u64,
) -> PerformanceObservation {
    PerformanceObservation {
        id: id.into(),
        route: route.clone(),
        effort: ReasoningEffort(effort.into()),
        category: category.into(),
        complexity,
        verified_success,
        latency_ms: 100,
        tokens: 1_000,
        cost_pico_usd: 10,
        sequence,
    }
}

fn request(
    as_of_sequence: u64,
    config: PerformanceEstimatorConfig,
    query: PerformanceQuery,
    observations: Vec<PerformanceObservation>,
) -> ModelPerformanceRequest {
    ModelPerformanceRequest {
        schema_version: SchemaVersion::V1,
        as_of_sequence,
        config,
        query,
        observations,
    }
}

fn estimate(request: &ModelPerformanceRequest) -> ModelPerformanceReport {
    estimate_model_performance(request).unwrap()
}

fn base_request() -> ModelPerformanceRequest {
    let route = route("opencode", "model-a");
    let query = query(
        route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let observation = observation(
        "obs-1",
        &route,
        "high",
        "coding",
        PerformanceComplexity::Standard,
        true,
        AS_OF,
    );
    request(AS_OF, base_config(), query, vec![observation])
}

fn assert_unit_name<T>(value: &T, name: &str)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    assert_eq!(serde_json::to_string(value).unwrap(), format!("\"{name}\""));
    let restored: T = serde_json::from_str(&format!("\"{name}\"")).unwrap();
    assert_eq!(&restored, value);
}

#[test]
fn sparse_history_never_claims_perfect_quality() {
    let route = route("opencode", "model-a");
    let query = query(
        route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let config = base_config();
    let one_success = request(
        AS_OF,
        config,
        query.clone(),
        vec![observation(
            "obs-success",
            &route,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            true,
            AS_OF,
        )],
    );
    let report = estimate(&one_success);
    assert_eq!(report.level, PerformanceLevel::RouteCategoryComplexity);
    assert!(!report.cold_start);
    assert_eq!(report.observations, 1);
    assert_eq!(report.successes, 1);
    assert_eq!(report.failures, 0);
    assert_eq!(report.excluded_observations, 0);
    assert_eq!(report.empirical_success_millionths, Some(1_000_000));
    assert_eq!(report.posterior_success_millionths, 520_000);
    assert!(report.posterior_success_millionths < 1_000_000);
    assert!(report.posterior_success_millionths > config.prior_success_millionths);
    assert!(report.posterior_stddev_millionths > 0);
    assert!(report.uncertainty_millionths > 0);
    assert!(report.uncertainty_millionths < 1_000_000);

    let empty = request(AS_OF, config, query.clone(), Vec::new());
    let cold = estimate(&empty);
    assert_eq!(cold.level, PerformanceLevel::Global);
    assert!(cold.cold_start);
    assert_eq!(cold.observations, 0);
    assert_eq!(cold.successes, 0);
    assert_eq!(cold.failures, 0);
    assert_eq!(cold.empirical_success_millionths, None);
    assert_eq!(cold.posterior_success_millionths, 400_000);
    assert_eq!(cold.uncertainty_millionths, 1_000_000);
    assert_eq!(cold.mean_latency_ms, None);
    assert_eq!(cold.mean_tokens, None);
    assert_eq!(cold.mean_cost_pico_usd, None);
    assert_eq!(cold.total_latency_ms, 0);
    assert_eq!(cold.total_tokens, 0);
    assert_eq!(cold.total_cost_pico_usd, 0);

    let all_failures = request(
        AS_OF,
        config,
        query.clone(),
        (0..8)
            .map(|index| {
                observation(
                    &format!("fail-{index}"),
                    &route,
                    "high",
                    "coding",
                    PerformanceComplexity::Standard,
                    false,
                    AS_OF - index,
                )
            })
            .collect(),
    );
    let failed = estimate(&all_failures);
    assert_eq!(failed.level, PerformanceLevel::RouteCategoryComplexity);
    assert_eq!(failed.failures, 8);
    assert_eq!(failed.empirical_success_millionths, Some(0));
    assert!(failed.posterior_success_millionths > 0);
    assert!(failed.posterior_success_millionths < config.prior_success_millionths);

    let all_successes = request(
        AS_OF,
        config,
        query.clone(),
        (0..8)
            .map(|index| {
                observation(
                    &format!("pass-{index}"),
                    &route,
                    "high",
                    "coding",
                    PerformanceComplexity::Standard,
                    true,
                    AS_OF - index,
                )
            })
            .collect(),
    );
    let succeeded = estimate(&all_successes);
    assert_eq!(succeeded.successes, 8);
    assert_eq!(succeeded.empirical_success_millionths, Some(1_000_000));
    assert!(succeeded.posterior_success_millionths < 1_000_000);

    let minimal_failure = estimate(&request(
        AS_OF,
        PerformanceEstimatorConfig {
            prior_success_millionths: 1,
            prior_strength_millionths: 1,
            minimum_evidence_millionths: 1,
            recency_window: 16,
        },
        query.clone(),
        vec![observation(
            "minimal-failure",
            &route,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            false,
            AS_OF,
        )],
    ));
    assert_eq!(minimal_failure.posterior_success_millionths, 1);

    let saturated_success = estimate(&request(
        AS_OF,
        PerformanceEstimatorConfig {
            prior_success_millionths: 999_999,
            prior_strength_millionths: 1,
            minimum_evidence_millionths: 1,
            recency_window: 16,
        },
        query,
        vec![observation(
            "saturated-success",
            &route,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            true,
            AS_OF,
        )],
    ));
    assert_eq!(saturated_success.posterior_success_millionths, 999_999);
}

#[test]
fn known_failed_routes_are_penalized_proportionately() {
    let route = route("opencode", "model-a");
    let query = query(
        route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let estimator_config = config(500_000, 4_000_000, 1_000_000, 16);
    let sample = |failures: usize| {
        let observations = (0..4)
            .map(|index| {
                observation(
                    &format!("obs-{index}"),
                    &route,
                    "high",
                    "coding",
                    PerformanceComplexity::Standard,
                    index < 4 - failures,
                    AS_OF,
                )
            })
            .collect();
        estimate(&request(
            AS_OF,
            estimator_config,
            query.clone(),
            observations,
        ))
    };

    let none = sample(0);
    let one = sample(1);
    let two = sample(2);
    let four = sample(4);
    assert_eq!(none.posterior_success_millionths, 750_000);
    assert_eq!(one.posterior_success_millionths, 625_000);
    assert_eq!(two.posterior_success_millionths, 500_000);
    assert_eq!(four.posterior_success_millionths, 250_000);
    assert_eq!(
        none.posterior_success_millionths - one.posterior_success_millionths,
        125_000
    );
    assert_eq!(
        one.posterior_success_millionths - two.posterior_success_millionths,
        125_000
    );
    assert_eq!(
        two.posterior_success_millionths - four.posterior_success_millionths,
        250_000
    );
    assert_eq!(
        two.posterior_success_millionths - four.posterior_success_millionths,
        2 * (none.posterior_success_millionths - one.posterior_success_millionths)
    );
    assert!(four.posterior_success_millionths > 0);

    let recent_failure = estimate(&request(
        AS_OF,
        estimator_config,
        query.clone(),
        vec![
            observation(
                "recent-failure",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                false,
                AS_OF,
            ),
            observation(
                "pass-1",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 1,
            ),
            observation(
                "pass-2",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 2,
            ),
            observation(
                "pass-3",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 3,
            ),
        ],
    ));
    let old_failure = estimate(&request(
        AS_OF,
        estimator_config,
        query.clone(),
        vec![
            observation(
                "pass-4",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF,
            ),
            observation(
                "pass-5",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 1,
            ),
            observation(
                "pass-6",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 2,
            ),
            observation(
                "old-failure",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                false,
                AS_OF - 15,
            ),
        ],
    ));
    assert_eq!(recent_failure.failures, 1);
    assert_eq!(old_failure.failures, 1);
    assert!(recent_failure.posterior_success_millionths < old_failure.posterior_success_millionths);

    let high_prior = config(900_000, 4_000_000, 1_000_000, 16);
    let high_prior_failures = estimate(&request(
        AS_OF,
        high_prior,
        query,
        (0..4)
            .map(|index| {
                observation(
                    &format!("high-fail-{index}"),
                    &route,
                    "high",
                    "coding",
                    PerformanceComplexity::Standard,
                    false,
                    AS_OF,
                )
            })
            .collect(),
    ));
    assert_eq!(high_prior_failures.posterior_success_millionths, 450_000);
    assert!(high_prior_failures.posterior_success_millionths < high_prior.prior_success_millionths);
}

#[test]
fn uncertainty_narrows_with_more_evidence() {
    let route = route("opencode", "model-a");
    let query = query(
        route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let config = config(500_000, 4_000_000, 1_000_000, 32);
    let sample = |count: u64| {
        let observations = (0..count)
            .map(|index| {
                observation(
                    &format!("obs-{index}"),
                    &route,
                    "high",
                    "coding",
                    PerformanceComplexity::Standard,
                    index % 2 == 0,
                    AS_OF - index,
                )
            })
            .collect();
        estimate(&request(AS_OF, config, query.clone(), observations))
    };

    let one = sample(1);
    let eight = sample(8);
    let sixteen = sample(16);
    assert_eq!(one.observations, 1);
    assert_eq!(eight.observations, 8);
    assert_eq!(sixteen.observations, 16);
    assert!(one.effective_samples_millionths < eight.effective_samples_millionths);
    assert!(eight.effective_samples_millionths < sixteen.effective_samples_millionths);
    assert!(one.uncertainty_millionths > eight.uncertainty_millionths);
    assert!(eight.uncertainty_millionths > sixteen.uncertainty_millionths);
    assert!(one.posterior_stddev_millionths > eight.posterior_stddev_millionths);
    assert!(eight.posterior_stddev_millionths > sixteen.posterior_stddev_millionths);
    assert!(sixteen.posterior_success_millionths > 0);
    assert!(sixteen.posterior_success_millionths < 1_000_000);
}

#[test]
fn posterior_stddev_uses_full_beta_strength() {
    let route = route("opencode", "model-a");
    let query = query(
        route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let successes: Vec<_> = (0..4)
        .map(|index| {
            observation(
                &format!("std-{index}"),
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF,
            )
        })
        .collect();
    let four = estimate(&request(
        AS_OF,
        config(500_000, 4_000_000, 1_000_000, 32),
        query.clone(),
        successes,
    ));
    assert_eq!(four.posterior_success_millionths, 750_000);
    assert_eq!(four.posterior_stddev_millionths, 144_337);

    let fractional = estimate(&request(
        AS_OF,
        config(400_000, 500_000, 1, 16),
        query,
        vec![observation(
            "frac",
            &route,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            true,
            AS_OF,
        )],
    ));
    assert_eq!(fractional.posterior_success_millionths, 800_000);
    assert_eq!(fractional.posterior_stddev_millionths, 252_982);
}

#[test]
fn recency_favors_recent_outcomes_and_excludes_old_evidence() {
    let route = route("opencode", "model-a");
    let query = query(
        route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let short_window = config(500_000, 4_000_000, 1_000_000, 2);
    let recent_success = estimate(&request(
        AS_OF,
        short_window,
        query.clone(),
        vec![
            observation(
                "old-failure",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                false,
                1,
            ),
            observation(
                "recent-success",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF,
            ),
        ],
    ));
    let recent_failure = estimate(&request(
        AS_OF,
        short_window,
        query.clone(),
        vec![
            observation(
                "old-success",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                1,
            ),
            observation(
                "recent-failure",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                false,
                AS_OF,
            ),
        ],
    ));
    assert_eq!(recent_success.observations, 1);
    assert_eq!(recent_success.successes, 1);
    assert_eq!(recent_success.failures, 0);
    assert_eq!(recent_success.excluded_observations, 1);
    assert_eq!(recent_failure.observations, 1);
    assert_eq!(recent_failure.successes, 0);
    assert_eq!(recent_failure.failures, 1);
    assert_eq!(recent_failure.excluded_observations, 1);
    assert!(
        recent_success.posterior_success_millionths > recent_failure.posterior_success_millionths
    );

    let weighted_config = config(500_000, 4_000_000, 1_000_000, 4);
    let mut recent_values = observation(
        "recent-success",
        &route,
        "high",
        "coding",
        PerformanceComplexity::Standard,
        true,
        AS_OF,
    );
    recent_values.latency_ms = 1_000;
    recent_values.tokens = 10_000;
    recent_values.cost_pico_usd = 100;
    let mut older_values = observation(
        "older-failure",
        &route,
        "high",
        "coding",
        PerformanceComplexity::Standard,
        false,
        AS_OF - 2,
    );
    older_values.latency_ms = 10;
    older_values.tokens = 100;
    older_values.cost_pico_usd = 1;
    let weighted_recent_success = estimate(&request(
        AS_OF,
        weighted_config,
        query.clone(),
        vec![recent_values, older_values],
    ));
    assert_eq!(weighted_recent_success.total_latency_ms, 1_005);
    assert_eq!(weighted_recent_success.total_tokens, 10_050);
    assert_eq!(weighted_recent_success.total_cost_pico_usd, 101);
    assert_eq!(weighted_recent_success.mean_latency_ms, Some(670));
    assert_eq!(weighted_recent_success.mean_tokens, Some(6_700));
    assert_eq!(weighted_recent_success.mean_cost_pico_usd, Some(67));
    let weighted_recent_failure = estimate(&request(
        AS_OF,
        weighted_config,
        query.clone(),
        vec![
            observation(
                "recent-failure",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                false,
                AS_OF,
            ),
            observation(
                "older-success",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 2,
            ),
        ],
    ));
    assert_eq!(weighted_recent_success.observations, 2);
    assert_eq!(weighted_recent_success.excluded_observations, 0);
    assert!(
        weighted_recent_success.posterior_success_millionths
            > weighted_recent_failure.posterior_success_millionths
    );

    let edge = estimate(&request(
        AS_OF,
        weighted_config,
        query.clone(),
        vec![
            observation(
                "edge-success",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - 4,
            ),
            observation(
                "recent-failure",
                &route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                false,
                AS_OF,
            ),
        ],
    ));
    assert_eq!(edge.observations, 1);
    assert_eq!(edge.failures, 1);
    assert_eq!(edge.excluded_observations, 1);

    let huge_window_config = config(500_000, 4_000_000, 1, u32::MAX);
    let huge_as_of = u64::from(u32::MAX) - 1;
    let huge_window = estimate(&request(
        huge_as_of,
        huge_window_config,
        query,
        vec![observation(
            "nearly-expired",
            &route,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            false,
            1,
        )],
    ));
    assert_eq!(huge_window.observations, 1);
    assert_eq!(huge_window.failures, 1);
    assert_eq!(huge_window.excluded_observations, 0);
    assert_eq!(huge_window.effective_samples_millionths, 1);
}

#[test]
fn stratification_uses_matching_stratum_and_backs_off_when_sparse() {
    let route_a = route("opencode", "model-a");
    let route_b = route("opencode", "model-b");
    let config = config(400_000, 4_000_000, 2_000_000, 16);
    let mut observations = Vec::new();
    for (index, sequence) in [AS_OF, AS_OF - 1, AS_OF - 2].into_iter().enumerate() {
        observations.push(observation(
            &format!("coding-standard-{index}"),
            &route_a,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            true,
            sequence,
        ));
    }
    observations.push(observation(
        "coding-complex-failure",
        &route_a,
        "high",
        "coding",
        PerformanceComplexity::Complex,
        false,
        AS_OF,
    ));
    observations.push(observation(
        "docs-standard-pass",
        &route_a,
        "high",
        "docs",
        PerformanceComplexity::Standard,
        true,
        AS_OF,
    ));
    let request = request(
        AS_OF,
        config,
        query(
            route_a.clone(),
            "high",
            "coding",
            PerformanceComplexity::Standard,
        ),
        observations,
    );

    let matching = estimate(&request);
    assert_eq!(matching.level, PerformanceLevel::RouteCategoryComplexity);
    assert_eq!(matching.observations, 3);
    assert_eq!(matching.successes, 3);
    assert_eq!(matching.failures, 0);

    let mut complex = request.clone();
    complex.query.complexity = PerformanceComplexity::Complex;
    let backed_off = estimate(&complex);
    assert_eq!(backed_off.level, PerformanceLevel::RouteCategory);
    assert_eq!(backed_off.observations, 4);
    assert_eq!(backed_off.successes, 3);
    assert_eq!(backed_off.failures, 1);
    assert!(backed_off.posterior_success_millionths < matching.posterior_success_millionths);

    let mut docs = request.clone();
    docs.query.category = "docs".into();
    let route_level = estimate(&docs);
    assert_eq!(route_level.level, PerformanceLevel::Route);
    assert_eq!(route_level.observations, 5);
    assert_eq!(route_level.successes, 4);
    assert_eq!(route_level.failures, 1);

    let mut category_level = request.clone();
    category_level.query.route = route_b.clone();
    let category_estimate = estimate(&category_level);
    assert_eq!(
        category_estimate.level,
        PerformanceLevel::CategoryComplexity
    );
    assert_eq!(category_estimate.observations, 3);
    assert_eq!(category_estimate.successes, 3);

    let mut category_backoff = request.clone();
    category_backoff.query.route = route_b.clone();
    category_backoff.query.complexity = PerformanceComplexity::Complex;
    let category_estimate = estimate(&category_backoff);
    assert_eq!(category_estimate.level, PerformanceLevel::Category);
    assert_eq!(category_estimate.observations, 4);
    assert_eq!(category_estimate.successes, 3);
    assert_eq!(category_estimate.failures, 1);

    let mut cold = request;
    cold.query.route = route_b;
    cold.query.category = "research".into();
    cold.query.complexity = PerformanceComplexity::Complex;
    let cold_estimate = estimate(&cold);
    assert_eq!(cold_estimate.level, PerformanceLevel::Global);
    assert!(cold_estimate.cold_start);
    assert_eq!(cold_estimate.observations, 0);
    assert_eq!(cold_estimate.posterior_success_millionths, 400_000);
}

#[test]
fn cold_start_priors_are_conservative_and_distinct_from_observed_routes() {
    let strong_route = route("opencode", "model-a");
    let unseen_route = route("opencode", "model-b");
    let config = config(350_000, 4_000_000, 1_000_000, 16);
    let strong_query = query(
        strong_route.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let observations: Vec<_> = (0..8)
        .map(|index| {
            observation(
                &format!("strong-{index}"),
                &strong_route,
                "high",
                "coding",
                PerformanceComplexity::Standard,
                true,
                AS_OF - index,
            )
        })
        .collect();
    let request = request(AS_OF, config, strong_query, observations);

    let strong = estimate(&request);
    assert_eq!(strong.level, PerformanceLevel::RouteCategoryComplexity);
    assert!(strong.posterior_success_millionths > config.prior_success_millionths);

    let mut cold = request.clone();
    cold.query = query(
        unseen_route.clone(),
        "low",
        "research",
        PerformanceComplexity::Complex,
    );
    let cold = estimate(&cold);
    assert_eq!(cold.level, PerformanceLevel::Global);
    assert!(cold.cold_start);
    assert_eq!(cold.posterior_success_millionths, 350_000);
    assert_eq!(cold.empirical_success_millionths, None);
    assert_eq!(cold.uncertainty_millionths, 1_000_000);
    assert!(cold.posterior_success_millionths < strong.posterior_success_millionths);

    let mut known_category = request;
    known_category.query = query(
        unseen_route,
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let known_category = estimate(&known_category);
    assert_eq!(known_category.level, PerformanceLevel::CategoryComplexity);
    assert!(!known_category.cold_start);
    assert!(known_category.posterior_success_millionths > config.prior_success_millionths);
}

#[test]
fn order_independence_ties_and_report_round_trip() {
    let route_a = route("opencode", "model-a");
    let route_b = route("opencode", "model-b");
    let query = query(
        route_a.clone(),
        "high",
        "coding",
        PerformanceComplexity::Standard,
    );
    let config = config(450_000, 3_000_000, 1_000_000, 8);
    let observations = vec![
        observation(
            "a",
            &route_a,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            true,
            AS_OF,
        ),
        observation(
            "b",
            &route_a,
            "high",
            "coding",
            PerformanceComplexity::Standard,
            false,
            AS_OF,
        ),
        observation(
            "c",
            &route_a,
            "high",
            "coding",
            PerformanceComplexity::Complex,
            true,
            AS_OF - 1,
        ),
        observation(
            "d",
            &route_b,
            "low",
            "coding",
            PerformanceComplexity::Standard,
            false,
            AS_OF - 2,
        ),
        observation(
            "e",
            &route_a,
            "medium",
            "coding",
            PerformanceComplexity::Standard,
            true,
            AS_OF - 3,
        ),
    ];
    let request = request(AS_OF, config, query, observations);
    let report = estimate(&request);
    assert_eq!(report.level, PerformanceLevel::RouteCategoryComplexity);
    assert_eq!(report.observations, 2);
    assert_eq!(report.successes, 1);
    assert_eq!(report.failures, 1);

    let mut reversed = request.clone();
    reversed.observations.reverse();
    let reversed_report = estimate(&reversed);
    assert_eq!(reversed_report, report);
    assert_eq!(
        serde_json::to_string(&reversed_report).unwrap(),
        serde_json::to_string(&report).unwrap()
    );

    let request_round_trip: ModelPerformanceRequest =
        serde_json::from_value(serde_json::to_value(&request).unwrap()).unwrap();
    assert_eq!(request_round_trip, request);
    let report_round_trip: ModelPerformanceReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(report_round_trip, report);

    for level in PerformanceLevel::ALL {
        assert_unit_name(&level, level.as_str());
        assert_eq!(level.is_cold_start(), level == PerformanceLevel::Global);
    }
    for complexity in PerformanceComplexity::ALL {
        assert_unit_name(&complexity, complexity.as_str());
    }
}

#[test]
fn invalid_requests_rejected_fail_closed() {
    let base = base_request();
    let expect_error = |mutate: &dyn Fn(&mut ModelPerformanceRequest),
                        expected: ModelPerformanceError| {
        let mut request = base.clone();
        mutate(&mut request);
        assert_eq!(estimate_model_performance(&request).unwrap_err(), expected);
    };

    expect_error(
        &|request| {
            request.schema_version = SchemaVersion::new(std::num::NonZeroU32::new(2).unwrap())
        },
        ModelPerformanceError::UnsupportedSchema(SchemaVersion::new(
            std::num::NonZeroU32::new(2).unwrap(),
        )),
    );
    for (field, mutate) in [
        (
            "query.route.provider_id",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.query.route.provider_id = ProviderId(" ".into());
            }) as Box<dyn Fn(&mut ModelPerformanceRequest)>,
        ),
        (
            "query.route.model_id",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.query.route.model_id = ModelId(" ".into());
            }),
        ),
        (
            "query.effort",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.query.effort = ReasoningEffort(" ".into());
            }),
        ),
        (
            "query.category",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.query.category = " ".into();
            }),
        ),
        (
            "observation.id",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.observations[0].id = " ".into();
            }),
        ),
        (
            "observation.route.provider_id",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.observations[0].route.provider_id = ProviderId(" ".into());
            }),
        ),
        (
            "observation.route.model_id",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.observations[0].route.model_id = ModelId(" ".into());
            }),
        ),
        (
            "observation.effort",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.observations[0].effort = ReasoningEffort(" ".into());
            }),
        ),
        (
            "observation.category",
            Box::new(|request: &mut ModelPerformanceRequest| {
                request.observations[0].category = " ".into();
            }),
        ),
    ] {
        expect_error(mutate.as_ref(), ModelPerformanceError::BlankField { field });
    }

    expect_error(
        &|request| {
            let copy = request.observations[0].clone();
            request.observations.push(copy);
        },
        ModelPerformanceError::DuplicateObservation("obs-1".into()),
    );
    expect_error(
        &|request| request.as_of_sequence = 0,
        ModelPerformanceError::ZeroSequence {
            field: "as_of_sequence",
        },
    );
    expect_error(
        &|request| request.observations[0].sequence = 0,
        ModelPerformanceError::ZeroSequence {
            field: "observation.sequence",
        },
    );
    expect_error(
        &|request| request.observations[0].sequence = AS_OF + 1,
        ModelPerformanceError::FutureSequence {
            id: "obs-1".into(),
            sequence: AS_OF + 1,
        },
    );

    expect_error(
        &|request| request.config.prior_success_millionths = 0,
        ModelPerformanceError::InvalidPriorSuccess {
            prior_success_millionths: 0,
        },
    );
    expect_error(
        &|request| request.config.prior_success_millionths = 1_000_000,
        ModelPerformanceError::InvalidPriorSuccess {
            prior_success_millionths: 1_000_000,
        },
    );
    expect_error(
        &|request| request.config.prior_success_millionths = 1_000_001,
        ModelPerformanceError::InvalidPriorSuccess {
            prior_success_millionths: 1_000_001,
        },
    );
    expect_error(
        &|request| request.config.prior_strength_millionths = 0,
        ModelPerformanceError::ZeroPriorStrength,
    );
    expect_error(
        &|request| request.config.minimum_evidence_millionths = 0,
        ModelPerformanceError::ZeroMinimumEvidence,
    );
    expect_error(
        &|request| request.config.recency_window = 0,
        ModelPerformanceError::ZeroRecencyWindow,
    );

    let mut overflow = base;
    overflow.observations[0].cost_pico_usd = u64::MAX;
    let mut second = overflow.observations[0].clone();
    second.id = "obs-2".into();
    second.sequence = AS_OF - 1;
    second.cost_pico_usd = 1;
    overflow.observations.push(second);
    assert_eq!(
        estimate_model_performance(&overflow).unwrap_err(),
        ModelPerformanceError::Overflow
    );
}

#[test]
fn schema_rejects_unknown_fields_and_private_reasoning() {
    let base = base_request();
    let round_trip: ModelPerformanceRequest =
        serde_json::from_value(serde_json::to_value(&base).unwrap()).unwrap();
    assert_eq!(round_trip, base);

    let mut request_value = serde_json::to_value(&base).unwrap();
    request_value
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<ModelPerformanceRequest>(request_value).is_err());

    let mut config_value = serde_json::to_value(base.config).unwrap();
    config_value
        .as_object_mut()
        .unwrap()
        .insert("reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<PerformanceEstimatorConfig>(config_value).is_err());

    let mut query_value = serde_json::to_value(&base.query).unwrap();
    query_value
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("trusted"));
    assert!(serde_json::from_value::<PerformanceQuery>(query_value).is_err());

    let mut nested_route_query = serde_json::to_value(&base.query).unwrap();
    nested_route_query["route"]
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<PerformanceQuery>(nested_route_query).is_err());

    let mut nested_route_observation = serde_json::to_value(&base.observations[0]).unwrap();
    nested_route_observation["route"]
        .as_object_mut()
        .unwrap()
        .insert("verdict".into(), json!("trusted"));
    assert!(serde_json::from_value::<PerformanceObservation>(nested_route_observation).is_err());

    let mut observation_value = serde_json::to_value(&base.observations[0]).unwrap();
    observation_value
        .as_object_mut()
        .unwrap()
        .insert("chain_of_thought".into(), json!("hidden"));
    assert!(serde_json::from_value::<PerformanceObservation>(observation_value).is_err());

    let mut observation_value = serde_json::to_value(&base.observations[0]).unwrap();
    observation_value
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<PerformanceObservation>(observation_value).is_err());

    assert!(serde_json::from_str::<PerformanceComplexity>("\"extreme\"").is_err());
    assert!(serde_json::from_str::<PerformanceLevel>("\"unknown\"").is_err());
}
