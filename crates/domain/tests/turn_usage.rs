use arma_domain::{
    AttemptId, BillingAccountId, BillingIdentity, EvidenceSource, Measurement, ModelId, ModelRoute,
    Observation, Provenance, ProviderAccountId, ProviderId, SessionId, StreamUsageUpdate,
    TurnContextUsageTracker, TurnUsageError, UsageDimension, UsageHorizon, UsageScope,
    UtcTimestamp, occupied_from_cumulative,
};

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn billing() -> BillingIdentity {
    BillingIdentity {
        provider_id: ProviderId("fixture".into()),
        account_id: BillingAccountId::generate(),
    }
}

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn exact(value: u64, method: &str) -> Observation<u64> {
    Observation {
        measurement: Measurement::Exact { value },
        provenance: Provenance {
            source: EvidenceSource::ProviderReported,
            method: method.into(),
            observed_at: at(10),
        },
    }
}

struct Ids {
    session: SessionId,
    attempt: AttemptId,
}

fn tracker(ids: &Ids, billing: BillingIdentity) -> TurnContextUsageTracker {
    TurnContextUsageTracker::new(route("primary"), billing, ids.session, ids.attempt)
}

fn sample(
    ids: &Ids,
    route: ModelRoute,
    billing: BillingIdentity,
    horizon: UsageHorizon,
    dimension: UsageDimension,
    value: u64,
) -> StreamUsageUpdate {
    StreamUsageUpdate {
        route,
        billing,
        session: ids.session,
        attempt: ids.attempt,
        horizon,
        dimension,
        observation: exact(value, "fixture stream"),
        billing_weight_millionths: 1_000_000,
    }
}

#[test]
fn fixtures_prevent_mixing_session_totals_with_current_window() {
    let ids = Ids {
        session: SessionId::generate(),
        attempt: AttemptId::generate(),
    };
    let billing = billing();
    let mut tracker = tracker(&ids, billing.clone());

    tracker
        .observe(sample(
            &ids,
            route("primary"),
            billing.clone(),
            UsageHorizon::SessionCumulative,
            UsageDimension::InputTokens,
            1_000,
        ))
        .unwrap();
    tracker
        .observe(sample(
            &ids,
            route("primary"),
            billing.clone(),
            UsageHorizon::SessionCumulative,
            UsageDimension::OutputTokens,
            500,
        ))
        .unwrap();

    assert_eq!(
        tracker.session_cumulative().input_tokens,
        Measurement::Exact { value: 1_000 }
    );
    assert_eq!(tracker.occupied_tokens(), &Measurement::Unknown);
    assert_eq!(
        tracker.current_window().occupied_tokens,
        Measurement::Unknown
    );
    assert_eq!(
        occupied_from_cumulative(tracker.session_cumulative()),
        Err(TurnUsageError::MixedHorizons)
    );

    tracker
        .observe(sample(
            &ids,
            route("primary"),
            billing,
            UsageHorizon::CurrentWindow,
            UsageDimension::OccupiedTokens,
            42,
        ))
        .unwrap();
    assert_eq!(tracker.occupied_tokens(), &Measurement::Exact { value: 42 });
    // Cumulative totals remain independent of occupancy.
    assert_eq!(
        tracker.session_cumulative().input_tokens,
        Measurement::Exact { value: 1_000 }
    );
    assert_eq!(
        tracker.session_cumulative().occupied_tokens,
        Measurement::Unknown
    );

    let context = tracker.context_evidence(at(20));
    assert_eq!(context.occupied_tokens, Measurement::Exact { value: 42 });
    assert_eq!(context.session_id, ids.session);
}

#[test]
fn cache_and_hidden_reasoning_are_tracked_separately() {
    let ids = Ids {
        session: SessionId::generate(),
        attempt: AttemptId::generate(),
    };
    let billing = billing();
    let mut tracker = tracker(&ids, billing.clone());

    for (dimension, value) in [
        (UsageDimension::InputTokens, 100),
        (UsageDimension::CacheReadTokens, 40),
        (UsageDimension::CacheWriteTokens, 5),
        (UsageDimension::ReasoningTokens, 12),
        (UsageDimension::HiddenReasoningTokens, 7),
        (UsageDimension::OccupiedTokens, 55),
    ] {
        let horizon = if dimension == UsageDimension::OccupiedTokens {
            UsageHorizon::CurrentWindow
        } else {
            UsageHorizon::Attempt
        };
        tracker
            .observe(sample(
                &ids,
                route("primary"),
                billing.clone(),
                horizon,
                dimension,
                value,
            ))
            .unwrap();
    }

    let attempt = tracker.attempt_usage();
    assert_eq!(attempt.input_tokens, Measurement::Exact { value: 100 });
    assert_eq!(attempt.cache_read_tokens, Measurement::Exact { value: 40 });
    assert_eq!(attempt.cache_write_tokens, Measurement::Exact { value: 5 });
    assert_eq!(attempt.reasoning_tokens, Measurement::Exact { value: 12 });
    assert_eq!(
        attempt.hidden_reasoning_tokens,
        Measurement::Exact { value: 7 }
    );
    // Occupied is only on the current-window view; attempt input is not occupancy.
    assert_eq!(attempt.occupied_tokens, Measurement::Unknown);
    assert_eq!(
        tracker.current_window().occupied_tokens,
        Measurement::Exact { value: 55 }
    );
    assert_eq!(
        tracker.current_window().cache_read_tokens,
        Measurement::Unknown
    );
    assert_eq!(
        tracker.current_window().hidden_reasoning_tokens,
        Measurement::Unknown
    );

    assert_eq!(
        tracker.observe(sample(
            &ids,
            route("primary"),
            billing,
            UsageHorizon::SessionCumulative,
            UsageDimension::OccupiedTokens,
            99,
        )),
        Err(TurnUsageError::OccupiedOutsideCurrentWindow)
    );
}

#[test]
fn account_weighted_billing_merges_route_aliases() {
    let ids = Ids {
        session: SessionId::generate(),
        attempt: AttemptId::generate(),
    };
    let billing = billing();
    let mut tracker = tracker(&ids, billing.clone());

    tracker
        .observe(StreamUsageUpdate {
            route: route("alias-a"),
            billing: billing.clone(),
            session: ids.session,
            attempt: ids.attempt,
            horizon: UsageHorizon::SessionCumulative,
            dimension: UsageDimension::PicoUsd,
            observation: exact(1_000, "alias a"),
            billing_weight_millionths: 1_000_000,
        })
        .unwrap();
    tracker
        .observe(StreamUsageUpdate {
            route: route("alias-b"),
            billing: billing.clone(),
            session: ids.session,
            attempt: ids.attempt,
            horizon: UsageHorizon::SessionCumulative,
            dimension: UsageDimension::PicoUsd,
            observation: exact(1_200, "alias b"),
            billing_weight_millionths: 500_000,
        })
        .unwrap();

    let observations = tracker.billing_observations();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].billing, billing);
    assert_eq!(
        observations[0].observation.measurement,
        Measurement::Exact { value: 1_200 }
    );
    // Stricter weight wins; aliases do not create a second bill.
    assert_eq!(observations[0].billing_weight_millionths, 500_000);

    let evidence = tracker.usage_evidence();
    assert!(evidence.iter().any(|item| {
        matches!(item.scope, UsageScope::SessionCumulative { id } if id == ids.session)
            && item
                .usage
                .measurement
                .exact_value()
                .is_some_and(|quantity| quantity.amount == 1_200)
    }));
    assert!(!evidence.iter().any(|item| {
        matches!(item.scope, UsageScope::Attempt { .. })
            && item.usage.measurement.exact_value().is_some()
    }));
}

#[test]
fn hidden_compaction_and_model_switch_invalidate_previous_window_only() {
    let ids = Ids {
        session: SessionId::generate(),
        attempt: AttemptId::generate(),
    };
    let billing = billing();
    let mut tracker = tracker(&ids, billing.clone());
    let first = tracker.route().clone();
    let mut update = sample(
        &ids,
        first.clone(),
        billing.clone(),
        UsageHorizon::CurrentWindow,
        UsageDimension::OccupiedTokens,
        900,
    );
    tracker.observe(update.clone()).unwrap();
    update.observation.measurement = Measurement::Unknown;
    tracker.observe(update.clone()).unwrap();
    assert_eq!(tracker.occupied_tokens(), &Measurement::Unknown);
    update.observation.measurement = Measurement::Exact { value: 150 };
    tracker.observe(update).unwrap();
    assert_eq!(
        tracker.occupied_tokens(),
        &Measurement::Exact { value: 150 }
    );
    tracker
        .observe(sample(
            &ids,
            route("smaller"),
            billing,
            UsageHorizon::SessionCumulative,
            UsageDimension::InputTokens,
            1500,
        ))
        .unwrap();
    assert_eq!(tracker.occupied_tokens(), &Measurement::Unknown);
    assert_eq!(
        tracker.session_cumulative().input_tokens.exact_value(),
        Some(&1500)
    );
}
