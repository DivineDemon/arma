//! Virtual-clock health fixtures. No test sleeps or calls a provider.

use std::time::Duration;

use arma_domain::{
    BillingAccountId, BillingIdentity, CatalogSnapshot, EvidenceSource, Measurement,
    ModelAvailability, ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit, Provenance,
    ProviderAccountId, ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, CatalogHistory, CatalogRevision, CatalogScope, CircuitState,
    DispatchDecision, DispatchDenial, Eligibility, EntitlementKind, Fact, FreeDenial, FreeInputs,
    FreeOnlyDecision, FreeOnlyDenial, HealthError, HealthFreshness, HealthPolicy,
    HealthPolicyError, HealthReport, HealthTelemetry, IdentityError, IdentityRegistry,
    Ineligibility, Promotion, PublishOutcome, RouteIdentity, RouteObservation, RouteOutcome,
    UpstreamId, admit_free_only, classify_free,
};
use arma_providers::fake::VirtualClock;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn stamp(clock: &VirtualClock) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(i64::try_from(clock.elapsed().as_millis()).unwrap())
}

fn advance(clock: &mut VirtualClock, duration: Duration) -> UtcTimestamp {
    clock.advance(duration).unwrap();
    stamp(clock)
}

fn account(suffix: &str) -> ProviderAccountId {
    format!("00000000-0000-4000-8000-{suffix}").parse().unwrap()
}

fn billing_account(suffix: &str) -> BillingAccountId {
    format!("00000000-0000-4000-8000-{suffix}").parse().unwrap()
}

fn provenance(source: EvidenceSource, method: &str, millis: i64) -> Provenance {
    Provenance {
        source,
        method: method.into(),
        observed_at: at(millis),
    }
}

fn identity(
    provider: &str,
    account_id: ProviderAccountId,
    upstream: &str,
    model: &str,
    revision: &str,
) -> RouteIdentity {
    RouteIdentity {
        provider_id: ProviderId(provider.into()),
        account_id,
        upstream: UpstreamId(upstream.into()),
        model_id: ModelId(model.into()),
        revision: CatalogRevision(revision.into()),
    }
}

fn billing(provider: &str, suffix: &str) -> BillingIdentity {
    BillingIdentity {
        provider_id: ProviderId(provider.into()),
        account_id: billing_account(suffix),
    }
}

fn quote(unit: PriceUnit, pico_usd: u64) -> PriceQuote {
    PriceQuote { unit, pico_usd }
}

fn scope_for(route: &RouteIdentity) -> CatalogScope {
    CatalogScope {
        provider_id: route.provider_id.clone(),
        account_id: route.account_id,
        partition: "default".into(),
    }
}

fn descriptor(route: &RouteIdentity) -> ModelDescriptor {
    ModelDescriptor {
        route: ModelRoute {
            provider_id: route.provider_id.clone(),
            account_id: route.account_id,
            model_id: route.model_id.clone(),
        },
        display_name: Some(route.model_id.0.clone()),
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: None,
        reasoning: None,
        prices: None,
        availability: Some(ModelAvailability::Listed),
        provenance: None,
    }
}

fn snapshot(scope: &CatalogScope, routes: &[RouteIdentity]) -> CatalogSnapshot {
    CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: routes.iter().map(descriptor).collect(),
    }
}

fn publish(scope: &CatalogScope, routes: &[RouteIdentity]) -> CatalogHistory {
    let history = CatalogHistory::new();
    let body = snapshot(scope, routes);
    match history.publish(scope, body, None).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    history
}

fn latency_of(registry: &IdentityRegistry, route: &RouteIdentity) -> Option<Measurement<u64>> {
    registry
        .get(route)
        .and_then(|route| route.latency.as_ref())
        .and_then(|latency| latency.value.clone())
}

fn record(
    health: &mut HealthTelemetry,
    registry: &mut IdentityRegistry,
    route: &RouteIdentity,
    outcome: RouteOutcome,
    now: UtcTimestamp,
) -> HealthReport {
    health.record(registry, route, outcome, now).unwrap()
}

#[test]
fn rate_limit_fixture_transitions_open_half_open_closed_without_blocking_the_other_route() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a1");
    let limited = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/alpha",
        "catalog-1",
    );
    let sibling = identity(
        "openrouter",
        account_id,
        "together",
        "author/alpha",
        "catalog-1",
    );
    let unseen = identity(
        "openrouter",
        account_id,
        "other",
        "author/gamma",
        "catalog-1",
    );
    let scope = scope_for(&limited);
    let history = publish(&scope, std::slice::from_ref(&limited));
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let now = stamp(&clock);

    let first = record(
        &mut health,
        &mut registry,
        &limited,
        RouteOutcome::RateLimited { latency: None },
        now,
    );
    assert_eq!(first.circuit, CircuitState::Closed);
    assert!(!first.blocks());
    assert!(!first.is_success());
    let opened = record(
        &mut health,
        &mut registry,
        &limited,
        RouteOutcome::RateLimited { latency: None },
        now,
    );
    let open_until = at(i64::try_from(HealthPolicy::DEFAULT_OPEN_FOR.as_millis()).unwrap());
    assert_eq!(opened.circuit, CircuitState::Open { until: open_until });
    assert!(opened.blocks());
    assert!(!opened.is_success());

    record(
        &mut health,
        &mut registry,
        &sibling,
        RouteOutcome::Success { latency: None },
        now,
    );
    let sibling_open = health.posture(&history, &scope, &sibling, now).unwrap();
    assert!(!sibling_open.health.blocks());
    assert!(sibling_open.health.is_success());
    assert!(sibling_open.dispatchable);
    assert!(matches!(
        sibling_open.catalog,
        DispatchDecision::Eligible { .. }
    ));
    let limited_open = health.posture(&history, &scope, &limited, now).unwrap();
    assert!(!limited_open.dispatchable);
    assert!(matches!(
        limited_open.catalog,
        DispatchDecision::Eligible { .. }
    ));
    let missing = health.status(&unseen, now).unwrap();
    assert_eq!(missing.freshness, HealthFreshness::Missing);
    assert!(!missing.is_success());
    assert!(!missing.blocks());
    assert_eq!(missing.latency_ms, None);
    assert_eq!(missing.success_millionths, 0);

    let during = advance(&mut clock, Duration::from_millis(1));
    let still_open = record(
        &mut health,
        &mut registry,
        &limited,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(40)),
        },
        during,
    );
    assert_eq!(still_open.circuit, CircuitState::Open { until: open_until });
    assert!(still_open.blocks());

    let before = advance(&mut clock, Duration::from_millis(29_998));
    assert_eq!(before, at(29_999));
    let not_yet = health.status(&limited, before).unwrap();
    assert_eq!(not_yet.circuit, CircuitState::Open { until: open_until });
    assert!(not_yet.blocks());
    assert!(!health.status(&sibling, before).unwrap().blocks());

    let half = advance(&mut clock, Duration::from_millis(1));
    assert_eq!(half, open_until);
    let trial = health.status(&limited, half).unwrap();
    assert_eq!(trial.circuit, CircuitState::HalfOpen);
    assert!(!trial.blocks());
    assert!(!trial.is_success());
    let trial_posture = health.posture(&history, &scope, &limited, half).unwrap();
    assert!(trial_posture.dispatchable);
    assert!(
        health
            .posture(&history, &scope, &sibling, half)
            .unwrap()
            .dispatchable
    );

    let closed = record(
        &mut health,
        &mut registry,
        &limited,
        RouteOutcome::Success { latency: None },
        half,
    );
    assert_eq!(closed.circuit, CircuitState::Closed);
    assert!(!closed.blocks());
    assert_eq!(closed.half_open_successes, 0);
    let sibling_end = health.status(&sibling, half).unwrap();
    assert_eq!(sibling_end.circuit, CircuitState::Closed);
    assert!(!sibling_end.blocks());
    assert!(sibling_end.is_success());
    assert_eq!(sibling_end.success_millionths, 707_106);
    assert!(
        health
            .posture(&history, &scope, &sibling, half)
            .unwrap()
            .dispatchable
    );
    assert!(
        health
            .posture(&history, &scope, &limited, half)
            .unwrap()
            .dispatchable
    );
}

#[test]
fn overload_fixture_transitions_open_half_open_closed_without_blocking_the_other_route() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a1");
    let limited = identity(
        "openrouter",
        account_id,
        "google",
        "author/beta",
        "catalog-1",
    );
    let sibling = identity(
        "openrouter",
        account_id,
        "anthropic",
        "author/beta",
        "catalog-1",
    );
    let scope = scope_for(&limited);
    let history = publish(&scope, std::slice::from_ref(&limited));
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let now = stamp(&clock);

    for _ in 0..2 {
        record(
            &mut health,
            &mut registry,
            &limited,
            RouteOutcome::Overloaded { latency: None },
            now,
        );
    }
    record(
        &mut health,
        &mut registry,
        &sibling,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(80)),
        },
        now,
    );
    let opened = health.status(&limited, now).unwrap();
    assert!(matches!(opened.circuit, CircuitState::Open { .. }));
    assert!(opened.blocks());
    assert!(!health.status(&sibling, now).unwrap().blocks());
    assert!(
        health
            .posture(&history, &scope, &sibling, now)
            .unwrap()
            .dispatchable
    );
    assert!(
        !health
            .posture(&history, &scope, &limited, now)
            .unwrap()
            .dispatchable
    );

    let half = advance(&mut clock, HealthPolicy::DEFAULT_OPEN_FOR);
    assert_eq!(
        health.status(&limited, half).unwrap().circuit,
        CircuitState::HalfOpen
    );
    assert!(!health.status(&sibling, half).unwrap().blocks());

    let reopened = record(
        &mut health,
        &mut registry,
        &limited,
        RouteOutcome::Overloaded { latency: None },
        half,
    );
    let again = at(i64::try_from((HealthPolicy::DEFAULT_OPEN_FOR * 2).as_millis()).unwrap());
    assert_eq!(reopened.circuit, CircuitState::Open { until: again });
    assert!(reopened.blocks());
    assert!(!health.status(&sibling, half).unwrap().blocks());

    let still = advance(
        &mut clock,
        HealthPolicy::DEFAULT_OPEN_FOR - Duration::from_millis(1),
    );
    assert!(health.status(&limited, still).unwrap().blocks());
    let second_half = advance(&mut clock, Duration::from_millis(1));
    assert_eq!(second_half, again);
    assert_eq!(
        health.status(&limited, second_half).unwrap().circuit,
        CircuitState::HalfOpen
    );

    let closed = record(
        &mut health,
        &mut registry,
        &limited,
        RouteOutcome::Success { latency: None },
        second_half,
    );
    assert_eq!(closed.circuit, CircuitState::Closed);
    assert!(!closed.blocks());
    let sibling_end = health.status(&sibling, second_half).unwrap();
    assert_eq!(sibling_end.circuit, CircuitState::Closed);
    assert!(!sibling_end.blocks());
    assert!(sibling_end.is_success());
    assert_eq!(
        sibling_end.success_millionths,
        HealthReport::FRESH_MILLIONTHS / 2
    );
    assert_eq!(sibling_end.latency_ms, Some(80));
    assert_eq!(
        health.status(&limited, second_half).unwrap().latency_ms,
        None
    );
    assert!(
        health
            .posture(&history, &scope, &sibling, second_half)
            .unwrap()
            .dispatchable
    );
    assert!(
        health
            .posture(&history, &scope, &limited, second_half)
            .unwrap()
            .dispatchable
    );
}

#[test]
fn success_and_error_weights_decay_on_the_virtual_clock() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/decay",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_secs(1),
            Duration::from_secs(3_600),
            Duration::from_secs(3_600),
            2,
            1,
        )
        .unwrap(),
    );
    let start = stamp(&clock);
    record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success { latency: None },
        start,
    );
    record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Error { latency: None },
        start,
    );

    let one = advance(&mut clock, Duration::from_secs(1));
    let halved = health.status(&route, one).unwrap();
    assert_eq!(
        halved.success_millionths,
        HealthReport::FRESH_MILLIONTHS / 2
    );
    assert_eq!(halved.error_millionths, HealthReport::FRESH_MILLIONTHS / 2);
    assert!(!halved.is_success());
    assert_eq!(halved.circuit, CircuitState::Closed);

    let two = advance(&mut clock, Duration::from_secs(1));
    let quartered = health.status(&route, two).unwrap();
    assert_eq!(
        quartered.success_millionths,
        HealthReport::FRESH_MILLIONTHS / 4
    );
    assert_eq!(
        quartered.error_millionths,
        HealthReport::FRESH_MILLIONTHS / 4
    );

    let gone = advance(&mut clock, Duration::from_secs(20));
    let expired = health.status(&route, gone).unwrap();
    assert_eq!(expired.success_millionths, 0);
    assert_eq!(expired.error_millionths, 0);
    assert!(!expired.is_success());
    assert!(matches!(expired.freshness, HealthFreshness::Current { .. }));

    let fresh_error = record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Error { latency: None },
        gone,
    );
    assert_eq!(fresh_error.success_millionths, 0);
    assert_eq!(fresh_error.error_millionths, HealthReport::FRESH_MILLIONTHS);
    assert!(!fresh_error.is_success());
    assert_eq!(fresh_error.circuit, CircuitState::Closed);
    assert!(!fresh_error.blocks());
}

#[test]
fn old_rate_limits_decay_below_the_open_threshold() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a1");
    let aged = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/aged",
        "catalog-1",
    );
    let fresh = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/fresh",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_secs(1),
            Duration::from_secs(3_600),
            Duration::from_secs(30),
            2,
            1,
        )
        .unwrap(),
    );
    let start = stamp(&clock);
    let once = record(
        &mut health,
        &mut registry,
        &aged,
        RouteOutcome::RateLimited { latency: None },
        start,
    );
    assert_eq!(once.circuit, CircuitState::Closed);

    let later = advance(&mut clock, Duration::from_secs(2));
    let decayed = record(
        &mut health,
        &mut registry,
        &aged,
        RouteOutcome::RateLimited { latency: None },
        later,
    );
    assert_eq!(decayed.circuit, CircuitState::Closed);
    assert!(!decayed.blocks());
    assert_eq!(
        decayed.error_millionths,
        HealthReport::FRESH_MILLIONTHS / 4 + HealthReport::FRESH_MILLIONTHS
    );

    let burst = record(
        &mut health,
        &mut registry,
        &fresh,
        RouteOutcome::RateLimited { latency: None },
        later,
    );
    assert_eq!(burst.circuit, CircuitState::Closed);
    let opened = record(
        &mut health,
        &mut registry,
        &fresh,
        RouteOutcome::RateLimited { latency: None },
        later,
    );
    assert!(matches!(opened.circuit, CircuitState::Open { .. }));
    assert!(opened.blocks());
    assert!(!health.status(&aged, later).unwrap().blocks());
}

#[test]
fn a_half_step_uses_the_square_root_decay() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/half",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_millis(1_024),
            Duration::from_secs(3_600),
            Duration::from_secs(30),
            2,
            1,
        )
        .unwrap(),
    );
    record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success { latency: None },
        stamp(&clock),
    );
    let half = advance(&mut clock, Duration::from_millis(512));
    assert_eq!(
        health.status(&route, half).unwrap().success_millionths,
        707_106
    );
}

#[test]
fn missing_health_is_not_success_and_stale_status_is_explicit() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a1");
    let route = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/stale",
        "catalog-1",
    );
    let unseen = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/unseen",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_secs(60),
            Duration::from_secs(10),
            Duration::from_secs(30),
            2,
            1,
        )
        .unwrap(),
    );
    let start = stamp(&clock);
    assert_eq!(
        health.status(&route, start).unwrap().freshness,
        HealthFreshness::Missing
    );
    assert!(!health.status(&route, start).unwrap().is_success());

    record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(15)),
        },
        start,
    );
    let inside = advance(&mut clock, Duration::from_secs(10));
    let current = health.status(&route, inside).unwrap();
    assert_eq!(
        current.freshness,
        HealthFreshness::Current { observed_at: start }
    );
    assert!(current.is_success());
    assert_eq!(current.latency_ms, Some(15));

    let outside = advance(&mut clock, Duration::from_millis(1));
    let stale = health.status(&route, outside).unwrap();
    assert_eq!(
        stale.freshness,
        HealthFreshness::Stale { observed_at: start }
    );
    assert!(!stale.is_success());
    assert_eq!(stale.circuit, CircuitState::Closed);
    assert!(!stale.blocks());
    assert_eq!(stale.latency_ms, Some(15));
    assert_ne!(stale.latency_ms, Some(0));
    let missing = health.status(&unseen, outside).unwrap();
    assert_eq!(missing.freshness, HealthFreshness::Missing);
    assert!(!missing.is_success());
    assert!(!missing.blocks());
}

#[test]
fn a_stale_open_circuit_still_blocks_only_that_route() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a1");
    let limited = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/limited",
        "catalog-1",
    );
    let sibling = identity(
        "openrouter",
        account_id,
        "together",
        "author/sibling",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_secs(60),
            Duration::from_secs(1),
            Duration::from_secs(30),
            2,
            1,
        )
        .unwrap(),
    );
    let now = stamp(&clock);
    for _ in 0..2 {
        record(
            &mut health,
            &mut registry,
            &limited,
            RouteOutcome::RateLimited { latency: None },
            now,
        );
    }
    record(
        &mut health,
        &mut registry,
        &sibling,
        RouteOutcome::Success { latency: None },
        now,
    );
    let stale_at = advance(&mut clock, Duration::from_millis(1_001));
    let limited_status = health.status(&limited, stale_at).unwrap();
    assert!(matches!(
        limited_status.freshness,
        HealthFreshness::Stale { .. }
    ));
    assert!(matches!(limited_status.circuit, CircuitState::Open { .. }));
    assert!(limited_status.blocks());
    assert!(!limited_status.is_success());
    let refreshed = record(
        &mut health,
        &mut registry,
        &sibling,
        RouteOutcome::Success { latency: None },
        stale_at,
    );
    assert_eq!(
        refreshed.freshness,
        HealthFreshness::Current {
            observed_at: stale_at
        }
    );
    assert!(refreshed.is_success());
    assert!(!refreshed.blocks());
    assert_eq!(refreshed.circuit, CircuitState::Closed);
    let still_limited = health.status(&limited, stale_at).unwrap();
    assert!(still_limited.blocks());
    assert!(!still_limited.is_success());
}

#[test]
fn half_open_closes_only_after_the_required_successes() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/trial",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_secs(60),
            Duration::from_secs(3_600),
            Duration::from_secs(1),
            2,
            2,
        )
        .unwrap(),
    );
    let now = stamp(&clock);
    for _ in 0..2 {
        record(
            &mut health,
            &mut registry,
            &route,
            RouteOutcome::Overloaded { latency: None },
            now,
        );
    }
    let half = advance(&mut clock, Duration::from_secs(1));
    assert_eq!(
        health.status(&route, half).unwrap().circuit,
        CircuitState::HalfOpen
    );

    let errored = record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Error { latency: None },
        half,
    );
    assert_eq!(errored.circuit, CircuitState::HalfOpen);
    assert_eq!(errored.half_open_successes, 0);
    assert!(!errored.blocks());

    let once = record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success { latency: None },
        half,
    );
    assert_eq!(once.circuit, CircuitState::HalfOpen);
    assert_eq!(once.half_open_successes, 1);
    let twice = record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success { latency: None },
        half,
    );
    assert_eq!(twice.circuit, CircuitState::Closed);
    assert_eq!(twice.half_open_successes, 0);
    assert!(!twice.blocks());
}

#[test]
fn harness_latency_stays_on_its_revision_and_outranks_advertised_latency() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a1");
    let payer = billing("openrouter", "0000000000b1");
    let revision = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/model",
        "catalog-1",
    );
    let next = identity(
        "openrouter",
        account_id,
        "baidu",
        "author/model",
        "catalog-2",
    );
    let mut registry = IdentityRegistry::new();
    let prices = vec![
        quote(PriceUnit::InputToken, 15),
        quote(PriceUnit::OutputToken, 60),
    ];
    let eligibility = Fact::Known {
        value: Eligibility::Ineligible {
            cause: Ineligibility::Price,
        },
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    registry
        .observe(RouteObservation {
            identity: revision.clone(),
            billing: Some(payer.clone()),
            latency: Fact::Known {
                value: Measurement::Exact { value: 999 },
                provenance: provenance(EvidenceSource::LocallyDerived, "label", 5),
            },
            pricing: Fact::Known {
                value: prices.clone(),
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            eligibility: eligibility.clone(),
            observed_at: at(5),
        })
        .unwrap();
    registry
        .observe(RouteObservation {
            identity: revision.clone(),
            billing: None,
            latency: Fact::Known {
                value: Measurement::Exact { value: 800 },
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            pricing: Fact::Absent,
            eligibility: Fact::Absent,
            observed_at: at(10),
        })
        .unwrap();
    assert_eq!(
        latency_of(&registry, &revision),
        Some(Measurement::Exact { value: 800 })
    );

    let mut health = HealthTelemetry::new(
        HealthPolicy::try_new(
            Duration::from_secs(3_600),
            Duration::from_secs(3_600),
            Duration::from_secs(30),
            2,
            1,
        )
        .unwrap(),
    );
    let sample = advance(&mut clock, Duration::from_millis(20));
    record(
        &mut health,
        &mut registry,
        &revision,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(120)),
        },
        sample,
    );
    let measured = registry.get(&revision).unwrap();
    assert_eq!(measured.admitted_at, at(5));
    assert_eq!(measured.billing.as_ref(), Some(&payer));
    assert_eq!(
        measured
            .pricing
            .as_ref()
            .and_then(|price| price.value.as_ref()),
        Some(&prices)
    );
    assert_eq!(measured.eligibility, Some(eligibility_annotated()));
    let latency = measured.latency.as_ref().unwrap();
    assert_eq!(latency.value, Some(Measurement::Exact { value: 120 }));
    assert_eq!(latency.provenance.source, EvidenceSource::LocallyMeasured);
    assert_eq!(latency.provenance.method, "health-telemetry");
    assert_eq!(latency.provenance.observed_at, sample);

    registry
        .observe(RouteObservation {
            identity: revision.clone(),
            billing: None,
            latency: Fact::Known {
                value: Measurement::Exact { value: 50 },
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 30),
            },
            pricing: Fact::Absent,
            eligibility: Fact::Absent,
            observed_at: at(30),
        })
        .unwrap();
    registry
        .observe(RouteObservation {
            identity: revision.clone(),
            billing: None,
            latency: Fact::Known {
                value: Measurement::Exact { value: 10 },
                provenance: provenance(EvidenceSource::LocallyDerived, "label", 35),
            },
            pricing: Fact::Absent,
            eligibility: Fact::Absent,
            observed_at: at(35),
        })
        .unwrap();
    assert_eq!(
        latency_of(&registry, &revision),
        Some(Measurement::Exact { value: 120 })
    );

    let newer = advance(&mut clock, Duration::from_millis(20));
    record(
        &mut health,
        &mut registry,
        &revision,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(90)),
        },
        newer,
    );
    registry
        .observe(RouteObservation {
            identity: revision.clone(),
            billing: None,
            latency: Fact::Unknown {
                provenance: provenance(EvidenceSource::LocallyMeasured, "health-telemetry", 40),
            },
            pricing: Fact::Absent,
            eligibility: Fact::Absent,
            observed_at: newer,
        })
        .unwrap();
    assert_eq!(
        latency_of(&registry, &revision),
        Some(Measurement::Exact { value: 90 })
    );

    let without_latency = advance(&mut clock, Duration::from_millis(10));
    let kept = record(
        &mut health,
        &mut registry,
        &revision,
        RouteOutcome::Success { latency: None },
        without_latency,
    );
    assert_eq!(kept.latency_ms, Some(90));
    assert_eq!(
        latency_of(&registry, &revision),
        Some(Measurement::Exact { value: 90 })
    );
    assert_ne!(
        latency_of(&registry, &revision),
        Some(Measurement::Exact { value: 0 })
    );

    assert_eq!(
        health.status(&next, without_latency).unwrap().freshness,
        HealthFreshness::Missing
    );
    assert!(registry.get(&next).is_none());
    registry
        .observe(RouteObservation {
            identity: next.clone(),
            billing: Some(payer),
            latency: Fact::Absent,
            pricing: Fact::Known {
                value: prices,
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 60),
            },
            eligibility: Fact::Absent,
            observed_at: at(60),
        })
        .unwrap();
    assert!(registry.get(&next).unwrap().latency.is_none());
    let next_sample = advance(&mut clock, Duration::from_millis(20));
    record(
        &mut health,
        &mut registry,
        &next,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(15)),
        },
        next_sample,
    );
    assert_eq!(
        latency_of(&registry, &revision),
        Some(Measurement::Exact { value: 90 })
    );
    assert_eq!(
        latency_of(&registry, &next),
        Some(Measurement::Exact { value: 15 })
    );
    assert_eq!(
        health
            .status(&revision, next_sample)
            .unwrap()
            .success_millionths,
        3 * HealthReport::FRESH_MILLIONTHS
    );
    assert_eq!(
        health
            .status(&next, next_sample)
            .unwrap()
            .success_millionths,
        HealthReport::FRESH_MILLIONTHS
    );
    assert_eq!(
        health.status(&revision, next_sample).unwrap().circuit,
        CircuitState::Closed
    );
    assert!(!health.status(&next, next_sample).unwrap().blocks());
}

fn eligibility_annotated() -> arma_intelligence::Annotated<Eligibility> {
    arma_intelligence::Annotated {
        value: Some(Eligibility::Ineligible {
            cause: Ineligibility::Price,
        }),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    }
}

#[test]
fn healthy_paid_route_is_not_free_and_a_removed_model_stays_ineligible() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "google",
        "author/paid",
        "catalog-1",
    );
    let scope = scope_for(&route);
    let history = CatalogHistory::new();
    let listed = snapshot(&scope, std::slice::from_ref(&route));
    match history.publish(&scope, listed.clone(), None).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    let payer = billing("openrouter", "0000000000b1");
    let prices = vec![
        quote(PriceUnit::InputToken, 15),
        quote(PriceUnit::OutputToken, 60),
    ];
    let mut registry = IdentityRegistry::new();
    registry
        .observe(RouteObservation {
            identity: route.clone(),
            billing: Some(payer.clone()),
            latency: Fact::Known {
                value: Measurement::Exact { value: 800 },
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            pricing: Fact::Known {
                value: prices.clone(),
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            eligibility: Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 10),
            },
            observed_at: at(10),
        })
        .unwrap();
    let inputs = FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Included,
            provenance: provenance(EvidenceSource::ProviderReported, "allowance", 20),
        },
        promotion: Promotion::None,
        free_label: Some("free".into()),
    };
    let before = classify_free(
        registry.get(&route).unwrap().pricing.as_ref(),
        Some(&inputs),
        at(10),
    );
    assert_eq!(before.denial, Some(FreeDenial::PayablePrice));
    assert!(!before.is_free());

    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let now = advance(&mut clock, Duration::from_millis(30));
    for _ in 0..3 {
        record(
            &mut health,
            &mut registry,
            &route,
            RouteOutcome::Success {
                latency: Some(Duration::from_millis(100)),
            },
            now,
        );
    }
    let healthy = health.status(&route, now).unwrap();
    assert!(healthy.is_success());
    assert_eq!(healthy.circuit, CircuitState::Closed);
    assert!(!healthy.blocks());
    let stored = registry.get(&route).unwrap();
    assert_eq!(stored.admitted_at, at(10));
    assert_eq!(stored.billing.as_ref(), Some(&payer));
    assert_eq!(
        stored
            .pricing
            .as_ref()
            .and_then(|price| price.value.as_ref()),
        Some(&prices)
    );
    assert_eq!(
        stored.eligibility.as_ref().and_then(|fact| fact.value),
        Some(Eligibility::Eligible)
    );
    assert_eq!(
        stored
            .eligibility
            .as_ref()
            .map(|fact| fact.provenance.method.as_str()),
        Some("free-label")
    );
    assert_eq!(
        stored.latency.as_ref().and_then(|fact| fact.value.clone()),
        Some(Measurement::Exact { value: 100 })
    );
    assert_eq!(
        stored.latency.as_ref().map(|fact| fact.provenance.source),
        Some(EvidenceSource::LocallyMeasured)
    );
    let after = classify_free(stored.pricing.as_ref(), Some(&inputs), now);
    assert_eq!(after.denial, Some(FreeDenial::PayablePrice));
    assert!(!after.is_free());
    assert_eq!(after.free_label.as_deref(), Some("free"));
    assert!(matches!(
        admit_free_only(&history, &scope, &registry, &route, Some(&inputs), now).unwrap(),
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::Classification(FreeDenial::PayablePrice),
            version: Some(version),
        } if version.get() == 1
    ));
    let listed_posture = health.posture(&history, &scope, &route, now).unwrap();
    assert!(listed_posture.dispatchable);
    assert!(matches!(
        listed_posture.catalog,
        DispatchDecision::Eligible { .. }
    ));

    let removed = snapshot(&scope, &[]);
    match history.publish(&scope, removed, Some(listed)).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    assert!(matches!(
        history.admit_dispatch(&scope, &route.model_id).unwrap(),
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    let posture = health.posture(&history, &scope, &route, now).unwrap();
    assert!(!posture.dispatchable);
    assert!(matches!(
        posture.catalog,
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    assert!(posture.health.is_success());
    assert!(matches!(
        admit_free_only(&history, &scope, &registry, &route, Some(&inputs), now).unwrap(),
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::Catalog(DispatchDenial::Removed),
            ..
        }
    ));
    assert_eq!(
        classify_free(
            registry.get(&route).unwrap().pricing.as_ref(),
            Some(&inputs),
            now
        )
        .denial,
        Some(FreeDenial::PayablePrice)
    );

    let other_scope = CatalogScope {
        provider_id: ProviderId("opencode".into()),
        account_id: route.account_id,
        partition: "default".into(),
    };
    assert_eq!(
        health
            .posture(&history, &other_scope, &route, now)
            .unwrap_err(),
        HealthError::ScopeMismatch
    );
}

#[test]
fn clock_rewind_does_not_change_the_recorded_outcome() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/clock",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let now = advance(&mut clock, Duration::from_millis(10));
    record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(12)),
        },
        now,
    );
    let earlier = at(9);
    assert_eq!(
        health
            .record(
                &mut registry,
                &route,
                RouteOutcome::Error { latency: None },
                earlier,
            )
            .unwrap_err(),
        HealthError::ClockRewind {
            last: now,
            now: earlier
        }
    );
    assert_eq!(
        health.status(&route, earlier).unwrap_err(),
        HealthError::ClockRewind {
            last: now,
            now: earlier
        }
    );
    let kept = health.status(&route, now).unwrap();
    assert!(kept.is_success());
    assert_eq!(kept.success_millionths, HealthReport::FRESH_MILLIONTHS);
    assert_eq!(kept.error_millionths, 0);
    assert_eq!(kept.latency_ms, Some(12));
}

#[test]
fn conflicting_latency_sample_does_not_count_a_second_outcome() {
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/conflict",
        "catalog-1",
    );
    let clock = VirtualClock::default();
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let now = stamp(&clock);
    record(
        &mut health,
        &mut registry,
        &route,
        RouteOutcome::Success {
            latency: Some(Duration::from_millis(10)),
        },
        now,
    );
    assert_eq!(
        health
            .record(
                &mut registry,
                &route,
                RouteOutcome::Success {
                    latency: Some(Duration::from_millis(11)),
                },
                now,
            )
            .unwrap_err(),
        HealthError::Identity(IdentityError::Conflict { field: "latency" })
    );
    let kept = health.status(&route, now).unwrap();
    assert_eq!(kept.success_millionths, HealthReport::FRESH_MILLIONTHS);
    assert_eq!(kept.latency_ms, Some(10));
    assert_eq!(
        latency_of(&registry, &route),
        Some(Measurement::Exact { value: 10 })
    );
}

#[test]
fn an_invalid_route_is_rejected() {
    let mut route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model",
        "catalog-1",
    );
    route.model_id.0.clear();
    let mut registry = IdentityRegistry::new();
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let now = UtcTimestamp::from_unix_millis(0);
    assert_eq!(
        health
            .record(
                &mut registry,
                &route,
                RouteOutcome::Success { latency: None },
                now,
            )
            .unwrap_err(),
        HealthError::Identity(IdentityError::InvalidComponent { field: "model" })
    );
    assert_eq!(
        health.status(&route, now).unwrap().freshness,
        HealthFreshness::Missing
    );
    assert!(registry.get(&route).is_none());
}

#[test]
fn policy_rejects_a_non_positive_window() {
    let second = Duration::from_secs(1);
    assert_eq!(
        HealthPolicy::try_new(Duration::ZERO, second, second, 2, 1),
        Err(HealthPolicyError::HalfLife)
    );
    assert_eq!(
        HealthPolicy::try_new(second, Duration::ZERO, second, 2, 1),
        Err(HealthPolicyError::StaleWindow)
    );
    assert_eq!(
        HealthPolicy::try_new(second, second, Duration::ZERO, 2, 1),
        Err(HealthPolicyError::OpenWindow)
    );
    assert_eq!(
        HealthPolicy::try_new(Duration::MAX, second, second, 2, 1),
        Err(HealthPolicyError::HalfLife)
    );
    assert_eq!(
        HealthPolicy::try_new(second, second, second, 0, 1),
        Err(HealthPolicyError::OpenAfter)
    );
    assert_eq!(
        HealthPolicy::try_new(second, second, second, 1, 0),
        Err(HealthPolicyError::CloseAfter)
    );
    let policy = HealthPolicy::standard();
    assert_eq!(policy.half_life(), HealthPolicy::DEFAULT_HALF_LIFE);
    assert_eq!(policy.stale_after(), HealthPolicy::DEFAULT_STALE_AFTER);
    assert_eq!(policy.open_for(), HealthPolicy::DEFAULT_OPEN_FOR);
    assert_eq!(policy.open_after(), 2);
    assert_eq!(policy.close_after(), 1);
}
