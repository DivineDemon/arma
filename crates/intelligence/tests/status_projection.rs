//! Virtual-clock projection fixtures. No test sleeps or calls a provider.

use std::time::Duration;

use arma_domain::{
    CatalogSnapshot, EvidenceSource, ModelAvailability, ModelDescriptor, ModelId, ModelRoute,
    PriceQuote, PriceUnit, Provenance, ProviderAccountId, ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, CatalogHistory, CatalogRevision, CatalogScope, CircuitState,
    DispatchDecision, DispatchDenial, EntitlementKind, Fact, FreeDenial, FreeInputs,
    FreeOnlyDecision, FreeOnlyDenial, HealthError, HealthFreshness, HealthPolicy, HealthTelemetry,
    IdentityRegistry, Promotion, PublishOutcome, RouteIdentity, RouteObservation, RouteOutcome,
    RouteStatus, StatusError, StatusNotification, StatusProjection, UpstreamId, classify_free,
};
use arma_providers::fake::VirtualClock;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn stamp(clock: &VirtualClock) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(1_000 + i64::try_from(clock.elapsed().as_millis()).unwrap())
}

fn advance(clock: &mut VirtualClock, duration: Duration) -> UtcTimestamp {
    clock.advance(duration).unwrap();
    stamp(clock)
}

fn account(suffix: &str) -> ProviderAccountId {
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

fn quote(unit: PriceUnit, pico_usd: u64) -> PriceQuote {
    PriceQuote { unit, pico_usd }
}

fn zero_prices() -> Vec<PriceQuote> {
    vec![
        quote(PriceUnit::InputToken, 0),
        quote(PriceUnit::OutputToken, 0),
    ]
}

fn paid_prices() -> Vec<PriceQuote> {
    vec![
        quote(PriceUnit::InputToken, 15),
        quote(PriceUnit::OutputToken, 60),
    ]
}

fn provider_prices(quotes: Vec<PriceQuote>, millis: i64) -> Fact<Vec<PriceQuote>> {
    Fact::Known {
        value: quotes,
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", millis),
    }
}

fn unknown_price(millis: i64) -> Fact<Vec<PriceQuote>> {
    Fact::Unknown {
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", millis),
    }
}

fn included() -> AccountEntitlement {
    AccountEntitlement::Observed {
        kind: EntitlementKind::Included,
        provenance: provenance(EvidenceSource::ProviderReported, "allowance", 20),
    }
}

fn inputs(promotion: Promotion) -> FreeInputs {
    FreeInputs {
        entitlement: included(),
        promotion,
        free_label: Some("free".into()),
    }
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

fn publish(
    history: &CatalogHistory,
    scope: &CatalogScope,
    previous: Option<CatalogSnapshot>,
    routes: &[RouteIdentity],
) -> CatalogSnapshot {
    let next = snapshot(scope, routes);
    match history.publish(scope, next.clone(), previous).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    next
}

fn observe(
    registry: &mut IdentityRegistry,
    route: RouteIdentity,
    pricing: Fact<Vec<PriceQuote>>,
    observed_at: i64,
) {
    registry
        .observe(RouteObservation {
            identity: route,
            billing: None,
            latency: Fact::Absent,
            pricing,
            eligibility: Fact::Absent,
            observed_at: at(observed_at),
        })
        .unwrap();
}

fn watch(route: &RouteIdentity, evidence: FreeInputs) -> StatusProjection {
    let mut projection = StatusProjection::new(scope_for(route));
    projection.watch(route.clone(), evidence).unwrap();
    projection
}

fn sync_at(
    projection: &mut StatusProjection,
    history: &CatalogHistory,
    registry: &IdentityRegistry,
    health: &HealthTelemetry,
    now: UtcTimestamp,
) {
    projection.sync(history, registry, health, now).unwrap();
}

fn query_at(
    projection: &StatusProjection,
    history: &CatalogHistory,
    registry: &IdentityRegistry,
    health: &HealthTelemetry,
    route: &RouteIdentity,
    now: UtcTimestamp,
) -> RouteStatus {
    projection
        .query(history, registry, health, route, now)
        .unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RemovalRun {
    listed_free: RouteStatus,
    notes_before_any: Vec<StatusNotification>,
    removed: RouteStatus,
    restored: RouteStatus,
    notes_before_removal: Vec<StatusNotification>,
    notifications: Vec<StatusNotification>,
    removed_price_still_free: bool,
    restored_price_free: bool,
}

fn run_removal() -> RemovalRun {
    let now = at(1_000);
    let account_id = account("0000000000a1");
    let sibling = identity(
        "openrouter",
        account_id,
        "nvidia",
        "author/alpha",
        "catalog-1",
    );
    let free = identity(
        "openrouter",
        account_id,
        "nvidia",
        "author/free",
        "catalog-1",
    );
    let scope = scope_for(&free);
    let history = CatalogHistory::new();
    let mut registry = IdentityRegistry::new();
    let evidence = inputs(Promotion::None);
    for route in [&sibling, &free] {
        observe(
            &mut registry,
            route.clone(),
            provider_prices(zero_prices(), 10),
            10,
        );
    }
    let health = HealthTelemetry::new(HealthPolicy::standard());
    let mut projection = StatusProjection::new(scope.clone());
    projection.watch(sibling.clone(), evidence.clone()).unwrap();
    projection.watch(free.clone(), evidence.clone()).unwrap();

    let listed = publish(&history, &scope, None, &[sibling.clone(), free.clone()]);
    let listed_free = query_at(&projection, &history, &registry, &health, &free, now);
    let notes_before_any = projection.notifications().to_vec();
    sync_at(&mut projection, &history, &registry, &health, now);
    let notes_before_removal = projection.notifications().to_vec();

    let removed_body = publish(
        &history,
        &scope,
        Some(listed),
        std::slice::from_ref(&sibling),
    );
    let removed = query_at(&projection, &history, &registry, &health, &free, now);
    let removed_price_still_free = classify_free(
        registry.get(&free).unwrap().pricing.as_ref(),
        Some(&evidence),
        now,
    )
    .is_free();
    sync_at(&mut projection, &history, &registry, &health, now);

    publish(
        &history,
        &scope,
        Some(removed_body),
        &[sibling.clone(), free.clone()],
    );
    let restored = query_at(&projection, &history, &registry, &health, &free, now);
    let restored_price_free = classify_free(
        registry.get(&free).unwrap().pricing.as_ref(),
        Some(&evidence),
        now,
    )
    .is_free();
    sync_at(&mut projection, &history, &registry, &health, now);
    let notifications = projection.notifications().to_vec();
    sync_at(&mut projection, &history, &registry, &health, now);

    RemovalRun {
        listed_free,
        notes_before_any,
        removed,
        restored,
        notes_before_removal,
        notifications,
        removed_price_still_free,
        restored_price_free,
    }
}

#[test]
fn removed_free_model_is_ineligible_before_its_notice_and_restores_only_if_still_free() {
    let run = run_removal();
    let again = run_removal();
    assert_eq!(run, again);

    assert!(run.listed_free.is_free());
    assert!(run.notes_before_any.is_empty());
    assert!(run.removed_price_still_free);
    assert!(!run.removed.is_free());
    assert!(matches!(
        run.removed.catalog,
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    assert!(matches!(
        run.removed.free,
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::Catalog(DispatchDenial::Removed),
            ..
        }
    ));
    assert!(
        run.notes_before_removal
            .iter()
            .all(|notice| !notice.is_free_removal())
    );
    assert!(run.restored_price_free);
    assert!(run.restored.is_free());
    assert!(matches!(
        run.restored.catalog,
        DispatchDecision::Eligible { .. }
    ));

    let removal = run
        .notifications
        .iter()
        .find(|notice| notice.is_free_removal())
        .unwrap();
    let restoration = run
        .notifications
        .iter()
        .find(|notice| notice.is_free_restoration())
        .unwrap();
    assert!(removal.sequence < restoration.sequence);
    assert_eq!(removal.status, run.removed);
    assert_eq!(restoration.status, run.restored);
    assert_eq!(
        run.notifications
            .iter()
            .map(|notice| notice.sequence)
            .collect::<Vec<_>>(),
        vec![1, 2, 3, 4]
    );
    assert_eq!(run.notifications[0].route.model_id.0, "author/alpha");
    assert!(run.notifications[0].is_eligible_update());
    assert_eq!(run.notifications[1].route.model_id.0, "author/free");
    assert!(run.notifications[1].is_eligible_update());
    assert!(!run.notifications[1].is_free_restoration());
}

#[test]
fn repeated_sync_does_not_append_the_same_eligibility_update() {
    let now = at(1_000);
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "nvidia",
        "author/free",
        "catalog-1",
    );
    let scope = scope_for(&route);
    let history = CatalogHistory::new();
    publish(&history, &scope, None, std::slice::from_ref(&route));
    let mut registry = IdentityRegistry::new();
    observe(
        &mut registry,
        route.clone(),
        provider_prices(zero_prices(), 10),
        10,
    );
    let health = HealthTelemetry::new(HealthPolicy::standard());
    let mut projection = watch(&route, inputs(Promotion::None));
    sync_at(&mut projection, &history, &registry, &health, now);
    let first = projection.notifications().to_vec();
    sync_at(&mut projection, &history, &registry, &health, now);
    assert_eq!(projection.notifications(), first.as_slice());
}

fn restoration_notices(
    initial_price: Fact<Vec<PriceQuote>>,
    restored_price: Option<Fact<Vec<PriceQuote>>>,
    initial_inputs: FreeInputs,
    restored_inputs: Option<FreeInputs>,
) -> (RouteStatus, Vec<StatusNotification>) {
    let now = at(1_000);
    let route = identity(
        "openrouter",
        account("0000000000a2"),
        "google",
        "author/reappeared",
        "catalog-1",
    );
    let scope = scope_for(&route);
    let history = CatalogHistory::new();
    let mut registry = IdentityRegistry::new();
    observe(&mut registry, route.clone(), initial_price, 10);
    let health = HealthTelemetry::new(HealthPolicy::standard());
    let mut projection = watch(&route, initial_inputs.clone());
    let listed = publish(&history, &scope, None, std::slice::from_ref(&route));
    sync_at(&mut projection, &history, &registry, &health, now);
    let removed = publish(&history, &scope, Some(listed), &[]);
    let while_removed = query_at(&projection, &history, &registry, &health, &route, now);
    assert!(!while_removed.is_free());
    assert!(matches!(
        while_removed.catalog,
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    sync_at(&mut projection, &history, &registry, &health, now);
    if let Some(price) = restored_price {
        observe(&mut registry, route.clone(), price, 50);
    }
    if let Some(evidence) = restored_inputs {
        projection.watch(route.clone(), evidence).unwrap();
    }
    publish(
        &history,
        &scope,
        Some(removed),
        std::slice::from_ref(&route),
    );
    let status = query_at(&projection, &history, &registry, &health, &route, now);
    sync_at(&mut projection, &history, &registry, &health, now);
    (status, projection.notifications().to_vec())
}

#[test]
fn paid_or_unknown_reappearance_does_not_emit_an_eligible_update() {
    let label = inputs(Promotion::None);
    let cases = [
        (
            provider_prices(paid_prices(), 10),
            None,
            label.clone(),
            None,
            false,
            FreeDenial::PayablePrice,
        ),
        (
            unknown_price(10),
            None,
            label.clone(),
            None,
            false,
            FreeDenial::UnknownPrice,
        ),
        (
            provider_prices(zero_prices(), 10),
            Some(provider_prices(paid_prices(), 50)),
            label.clone(),
            None,
            true,
            FreeDenial::PayablePrice,
        ),
        (
            provider_prices(zero_prices(), 10),
            Some(unknown_price(50)),
            label.clone(),
            None,
            true,
            FreeDenial::UnknownPrice,
        ),
        (
            provider_prices(zero_prices(), 10),
            None,
            inputs(Promotion::Until {
                name: "launch".into(),
                expires_at: at(1_001),
            }),
            Some(inputs(Promotion::Until {
                name: "launch".into(),
                expires_at: at(1_000),
            })),
            true,
            FreeDenial::ExpiredPromotion,
        ),
    ];

    for (initial, restored, initial_inputs, restored_inputs, started_free, denial) in cases {
        let (status, notes) = restoration_notices(
            initial.clone(),
            restored.clone(),
            initial_inputs.clone(),
            restored_inputs.clone(),
        );
        assert!(!status.is_free());
        assert!(matches!(status.catalog, DispatchDecision::Eligible { .. }));
        assert!(matches!(
            status.free,
            FreeOnlyDecision::Deny {
                reason: FreeOnlyDenial::Classification(reason),
                ..
            } if reason == denial
        ));
        assert!(notes.iter().all(|notice| !notice.is_free_restoration()));
        let last = notes
            .iter()
            .rev()
            .find(|notice| notice.eligibility_changed)
            .unwrap();
        assert!(!last.is_eligible_update());
        assert_eq!(last.status.free, status.free);
        if started_free {
            let removal = notes
                .iter()
                .position(|notice| notice.is_free_removal())
                .unwrap();
            let returned = notes
                .iter()
                .rposition(|notice| notice.eligibility_changed && !notice.is_eligible_update())
                .unwrap();
            assert!(removal < returned);
        } else {
            assert!(notes.iter().all(|notice| !notice.is_eligible_update()));
            assert!(notes.iter().all(|notice| !notice.is_free_removal()));
        }
        let repeated = restoration_notices(
            initial.clone(),
            restored.clone(),
            initial_inputs.clone(),
            restored_inputs.clone(),
        );
        assert_eq!(repeated.0, status);
        assert_eq!(repeated.1, notes);
    }
}

#[test]
fn open_or_stale_health_is_visible_and_does_not_change_free_eligibility() {
    let mut clock = VirtualClock::default();
    let account_id = account("0000000000a3");
    let free = identity(
        "openrouter",
        account_id,
        "nvidia",
        "author/free",
        "catalog-1",
    );
    let paid = identity(
        "openrouter",
        account_id,
        "google",
        "author/paid",
        "catalog-1",
    );
    let scope = scope_for(&free);
    let history = CatalogHistory::new();
    publish(&history, &scope, None, &[free.clone(), paid.clone()]);
    let mut registry = IdentityRegistry::new();
    observe(
        &mut registry,
        free.clone(),
        provider_prices(zero_prices(), 10),
        10,
    );
    observe(
        &mut registry,
        paid.clone(),
        provider_prices(paid_prices(), 10),
        11,
    );
    registry
        .observe(RouteObservation {
            identity: paid.clone(),
            billing: None,
            latency: Fact::Absent,
            pricing: Fact::Absent,
            eligibility: Fact::Known {
                value: arma_intelligence::Eligibility::Eligible,
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 11),
            },
            observed_at: at(12),
        })
        .unwrap();
    let policy = HealthPolicy::try_new(
        Duration::from_secs(60),
        Duration::from_secs(5),
        Duration::from_secs(30),
        2,
        1,
    )
    .unwrap();
    let mut health = HealthTelemetry::new(policy);
    let evidence = inputs(Promotion::None);
    let mut projection = StatusProjection::new(scope.clone());
    projection.watch(free.clone(), evidence.clone()).unwrap();
    projection.watch(paid.clone(), evidence.clone()).unwrap();
    let now = stamp(&clock);
    sync_at(&mut projection, &history, &registry, &health, now);

    let open_at = now;
    for _ in 0..2 {
        health
            .record(
                &mut registry,
                &free,
                RouteOutcome::Overloaded { latency: None },
                open_at,
            )
            .unwrap();
    }
    health
        .record(
            &mut registry,
            &paid,
            RouteOutcome::Success { latency: None },
            open_at,
        )
        .unwrap();
    let price_before = registry.get(&free).unwrap().pricing.clone();
    let paid_price_before = registry.get(&paid).unwrap().pricing.clone();
    let paid_label = registry.get(&paid).unwrap().eligibility.clone();
    let free_now = query_at(&projection, &history, &registry, &health, &free, open_at);
    let paid_now = query_at(&projection, &history, &registry, &health, &paid, open_at);
    assert!(free_now.is_free());
    assert!(free_now.health.blocks());
    assert_eq!(
        free_now.health.freshness,
        HealthFreshness::Current {
            observed_at: open_at
        }
    );
    assert!(!paid_now.is_free());
    assert!(!paid_now.health.blocks());
    assert!(paid_now.health.is_success());
    assert!(
        projection
            .notifications()
            .iter()
            .filter(|notice| notice.route == free)
            .all(|notice| !notice.status.health.blocks())
    );
    sync_at(&mut projection, &history, &registry, &health, open_at);
    let opened = projection
        .notifications()
        .iter()
        .rev()
        .find(|notice| notice.route == free)
        .unwrap();
    assert!(opened.health_changed);
    assert!(!opened.eligibility_changed);
    assert_eq!(opened.previous_free, Some(opened.status.free));
    assert!(opened.status.is_free());
    assert!(opened.status.health.blocks());
    assert!(!opened.is_eligible_update());

    let stale_at = advance(&mut clock, Duration::from_secs(6));
    let free_stale = query_at(&projection, &history, &registry, &health, &free, stale_at);
    let paid_stale = query_at(&projection, &history, &registry, &health, &paid, stale_at);
    assert!(free_stale.is_free());
    assert!(free_stale.health.blocks());
    assert!(matches!(
        free_stale.health.freshness,
        HealthFreshness::Stale { .. }
    ));
    assert!(!paid_stale.is_free());
    assert!(!paid_stale.health.blocks());
    assert!(matches!(
        paid_stale.health.freshness,
        HealthFreshness::Stale { .. }
    ));
    assert!(
        classify_free(
            registry.get(&free).unwrap().pricing.as_ref(),
            Some(&evidence),
            stale_at,
        )
        .is_free()
    );
    assert_eq!(
        classify_free(
            registry.get(&paid).unwrap().pricing.as_ref(),
            Some(&evidence),
            stale_at,
        )
        .denial,
        Some(FreeDenial::PayablePrice)
    );
    let before_stale_sync = projection.notifications().len();
    sync_at(&mut projection, &history, &registry, &health, stale_at);
    assert!(projection.notifications().len() > before_stale_sync);
    assert!(
        projection
            .notifications()
            .iter()
            .skip(before_stale_sync)
            .all(|notice| !notice.eligibility_changed && !notice.is_eligible_update())
    );
    sync_at(&mut projection, &history, &registry, &health, stale_at);
    assert_eq!(projection.notifications().len(), before_stale_sync + 2);
    assert_eq!(registry.get(&free).unwrap().pricing, price_before);
    assert_eq!(registry.get(&paid).unwrap().pricing, paid_price_before);
    assert_eq!(registry.get(&paid).unwrap().eligibility, paid_label);

    let rewind = projection
        .sync(&history, &registry, &health, at(-1))
        .unwrap_err();
    assert!(matches!(
        rewind,
        StatusError::Health(HealthError::ClockRewind { .. })
    ));
    assert_eq!(projection.notifications().len(), before_stale_sync + 2);
}

#[test]
fn a_newer_revision_does_not_inherit_free_eligibility_or_an_open_circuit() {
    let now = at(1_000);
    let account_id = account("0000000000a4");
    let current = identity(
        "openrouter",
        account_id,
        "nvidia",
        "author/revised",
        "rev-1",
    );
    let newer = identity(
        "openrouter",
        account_id,
        "nvidia",
        "author/revised",
        "rev-2",
    );
    let scope = scope_for(&current);
    let history = CatalogHistory::new();
    publish(&history, &scope, None, std::slice::from_ref(&current));
    let mut registry = IdentityRegistry::new();
    observe(
        &mut registry,
        current.clone(),
        provider_prices(zero_prices(), 10),
        10,
    );
    observe(&mut registry, newer.clone(), unknown_price(20), 20);
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    for _ in 0..2 {
        health
            .record(
                &mut registry,
                &current,
                RouteOutcome::RateLimited { latency: None },
                now,
            )
            .unwrap();
    }
    let evidence = inputs(Promotion::None);
    let mut projection = StatusProjection::new(scope);
    projection.watch(current.clone(), evidence.clone()).unwrap();
    projection.watch(newer.clone(), evidence).unwrap();
    let older_status = query_at(&projection, &history, &registry, &health, &current, now);
    let newer_status = query_at(&projection, &history, &registry, &health, &newer, now);
    assert!(matches!(
        older_status.free,
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::Superseded,
            ..
        }
    ));
    assert!(older_status.health.blocks());
    assert!(!newer_status.is_free());
    assert!(matches!(
        newer_status.free,
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::Classification(FreeDenial::UnknownPrice),
            ..
        }
    ));
    assert!(matches!(
        newer_status.catalog,
        DispatchDecision::Eligible { .. }
    ));
    assert_eq!(newer_status.health.freshness, HealthFreshness::Missing);
    assert!(!newer_status.health.blocks());
    assert_eq!(newer_status.health.circuit, CircuitState::Closed);
    assert_eq!(newer_status.health.success_millionths, 0);
    sync_at(&mut projection, &history, &registry, &health, now);
    let newer_notice = projection
        .notifications()
        .iter()
        .find(|notice| notice.route == newer)
        .unwrap();
    assert!(!newer_notice.is_eligible_update());
    assert!(!newer_notice.status.health.blocks());
}

#[test]
fn health_notices_do_not_drop_the_removal_and_restoration_pair() {
    let mut clock = VirtualClock::default();
    let start = advance(&mut clock, Duration::from_millis(1_000));
    let route = identity(
        "openrouter",
        account("0000000000a5"),
        "nvidia",
        "author/free",
        "catalog-1",
    );
    let scope = scope_for(&route);
    let history = CatalogHistory::new();
    let mut registry = IdentityRegistry::new();
    observe(
        &mut registry,
        route.clone(),
        provider_prices(zero_prices(), 10),
        10,
    );
    let mut health = HealthTelemetry::new(HealthPolicy::standard());
    let mut projection = watch(&route, inputs(Promotion::None));
    let listed = publish(&history, &scope, None, std::slice::from_ref(&route));
    sync_at(&mut projection, &history, &registry, &health, start);
    let removed = publish(&history, &scope, Some(listed), &[]);
    assert!(!query_at(&projection, &history, &registry, &health, &route, start).is_free());
    sync_at(&mut projection, &history, &registry, &health, start);
    publish(
        &history,
        &scope,
        Some(removed),
        std::slice::from_ref(&route),
    );
    assert!(query_at(&projection, &history, &registry, &health, &route, start).is_free());
    sync_at(&mut projection, &history, &registry, &health, start);

    for _ in 0..6 {
        let now = stamp(&clock);
        for _ in 0..2 {
            health
                .record(
                    &mut registry,
                    &route,
                    RouteOutcome::RateLimited { latency: None },
                    now,
                )
                .unwrap();
        }
        sync_at(&mut projection, &history, &registry, &health, now);
        let half = advance(&mut clock, HealthPolicy::DEFAULT_OPEN_FOR);
        sync_at(&mut projection, &history, &registry, &health, half);
        health
            .record(
                &mut registry,
                &route,
                RouteOutcome::Success { latency: None },
                half,
            )
            .unwrap();
        sync_at(&mut projection, &history, &registry, &health, half);
    }

    let eligibility: Vec<_> = projection
        .notifications()
        .iter()
        .filter(|notice| notice.eligibility_changed)
        .collect();
    assert_eq!(eligibility.len(), 3);
    assert!(eligibility[0].is_eligible_update());
    assert!(eligibility[1].is_free_removal());
    assert!(eligibility[2].is_free_restoration());
    assert!(eligibility[0].sequence < eligibility[1].sequence);
    assert!(eligibility[1].sequence < eligibility[2].sequence);
    let health_only = projection
        .notifications()
        .iter()
        .filter(|notice| !notice.eligibility_changed)
        .count();
    assert!(health_only > 0);
    assert!(health_only <= 16);
    let mut sequences = projection
        .notifications()
        .iter()
        .map(|notice| notice.sequence);
    let mut previous = sequences.next().unwrap();
    for sequence in sequences {
        assert!(sequence > previous);
        previous = sequence;
    }
    let end = stamp(&clock);
    assert!(query_at(&projection, &history, &registry, &health, &route, end).is_free());
}

#[test]
fn unpublished_invalid_and_unwatched_routes_fail_closed() {
    let now = at(1_000);
    let route = identity(
        "openrouter",
        account("0000000000a6"),
        "nvidia",
        "author/free",
        "catalog-1",
    );
    let scope = scope_for(&route);
    let mut projection = StatusProjection::new(scope);
    let blank = identity("openrouter", route.account_id, "nvidia", "", "catalog-1");
    let invalid = projection
        .watch(blank, inputs(Promotion::None))
        .unwrap_err();
    assert_eq!(invalid, StatusError::InvalidRoute { field: "model" });
    let other = identity(
        "openrouter",
        account("0000000000a7"),
        "nvidia",
        "author/free",
        "catalog-1",
    );
    let mismatch = projection
        .watch(other, inputs(Promotion::None))
        .unwrap_err();
    assert_eq!(mismatch, StatusError::ScopeMismatch);

    projection
        .watch(route.clone(), inputs(Promotion::None))
        .unwrap();
    let history = CatalogHistory::new();
    let registry = IdentityRegistry::new();
    let health = HealthTelemetry::new(HealthPolicy::standard());
    let unpublished = projection
        .sync(&history, &registry, &health, now)
        .unwrap_err();
    assert!(matches!(
        unpublished,
        StatusError::History(arma_intelligence::HistoryError::Unpublished)
    ));
    assert!(projection.notifications().is_empty());
    let still_unpublished = projection
        .query(&history, &registry, &health, &route, now)
        .unwrap_err();
    assert!(matches!(
        still_unpublished,
        StatusError::History(arma_intelligence::HistoryError::Unpublished)
    ));
    let unseen = identity(
        "openrouter",
        route.account_id,
        "nvidia",
        "author/other",
        "catalog-1",
    );
    let missing = projection
        .query(&history, &registry, &health, &unseen, now)
        .unwrap_err();
    assert_eq!(missing, StatusError::Unwatched);
}
