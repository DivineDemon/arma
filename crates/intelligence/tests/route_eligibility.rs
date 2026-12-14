//! P13.03: adversarial live eligibility eliminates removed, unavailable,
//! unsupported, paid, and stale unknown routes.

use std::num::NonZeroU64;

use arma_domain::{
    BillingAccountId, BillingIdentity, Capability, CatalogSnapshot, EvidenceSource, Modality,
    ModelAvailability, ModelDescriptor, ModelId, ModelRequirements, ModelRoute, PriceQuote,
    PriceUnit, Provenance, ProviderAccountId, ProviderId, SpendLimit, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, CatalogHistory, CatalogRevision, CatalogScope, DispatchDenial, Eligibility,
    EligibilityCandidate, EligibilityDenial, EligibilityFilter, EntitlementKind, Fact, FreeInputs,
    IdentityRegistry, Promotion, PublishOutcome, RouteIdentity, RouteObservation, UpstreamId,
    eligible_live_routes, filter_live_routes,
};

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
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

fn identity(model: &str, revision: &str) -> RouteIdentity {
    RouteIdentity {
        provider_id: ProviderId("openrouter".into()),
        account_id: account("0000000000a1"),
        upstream: UpstreamId("openrouter".into()),
        model_id: ModelId(model.into()),
        revision: CatalogRevision(revision.into()),
    }
}

fn scope_for(route: &RouteIdentity) -> CatalogScope {
    CatalogScope {
        provider_id: route.provider_id.clone(),
        account_id: route.account_id,
        partition: "default".into(),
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
        quote(PriceUnit::InputToken, 1),
        quote(PriceUnit::OutputToken, 2),
    ]
}

fn included() -> AccountEntitlement {
    AccountEntitlement::Observed {
        kind: EntitlementKind::Included,
        provenance: provenance(EvidenceSource::ProviderReported, "allowance", 20),
    }
}

fn free_inputs() -> FreeInputs {
    FreeInputs {
        entitlement: included(),
        promotion: Promotion::None,
        free_label: Some("free".into()),
    }
}

fn billed_inputs() -> FreeInputs {
    FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Billed,
            provenance: provenance(EvidenceSource::ProviderReported, "billing", 20),
        },
        promotion: Promotion::None,
        free_label: None,
    }
}

fn record(registry: &mut IdentityRegistry, route: RouteIdentity, prices: Vec<PriceQuote>) {
    registry
        .observe(RouteObservation {
            identity: route.clone(),
            billing: Some(BillingIdentity {
                provider_id: route.provider_id.clone(),
                account_id: billing_account("0000000000b1"),
            }),
            latency: Fact::Absent,
            pricing: Fact::Known {
                value: prices,
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            eligibility: Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            observed_at: at(10),
        })
        .unwrap();
}

fn descriptor(
    route: &RouteIdentity,
    availability: Option<ModelAvailability>,
    prices: Option<Vec<PriceQuote>>,
    context: Option<u64>,
    caps: Option<Vec<Capability>>,
    observed_at: Option<i64>,
) -> ModelDescriptor {
    ModelDescriptor {
        route: ModelRoute {
            provider_id: route.provider_id.clone(),
            account_id: route.account_id,
            model_id: route.model_id.clone(),
        },
        display_name: Some(route.model_id.0.clone()),
        context_window_tokens: context.and_then(NonZeroU64::new),
        max_output_tokens: context.and_then(|value| NonZeroU64::new(value / 2)),
        input_modalities: Some(vec![Modality::Text]),
        output_modalities: Some(vec![Modality::Text]),
        capabilities: caps,
        reasoning: None,
        prices,
        availability,
        provenance: observed_at
            .map(|millis| provenance(EvidenceSource::ProviderReported, "catalog", millis)),
    }
}

fn publish(models: Vec<ModelDescriptor>) -> (CatalogHistory, CatalogScope) {
    let scope = scope_for(&identity("anchor", "1"));
    let history = CatalogHistory::new();
    let snapshot = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models,
    };
    match history.publish(&scope, snapshot, None).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    (history, scope)
}

fn requirements() -> ModelRequirements {
    ModelRequirements {
        input_tokens: 1_000,
        output_tokens: 500,
        input_modalities: vec![Modality::Text],
        output_modalities: vec![Modality::Text],
        capabilities: vec![Capability::StructuredOutput],
        reasoning_effort: None,
    }
}

fn filter_free(now: UtcTimestamp) -> EligibilityFilter {
    EligibilityFilter {
        spend: SpendLimit::FreeOnly,
        remaining_pico_usd: 0,
        account_quota_ok: true,
        requirements: requirements(),
        now,
        stale_after_ms: 60_000,
    }
}

fn candidate(route: RouteIdentity, inputs: FreeInputs) -> EligibilityCandidate {
    EligibilityCandidate {
        route,
        inputs: Some(inputs),
        upper_bound_pico_usd: None,
    }
}

#[test]
fn adversarial_filter_eliminates_removed_unavailable_unsupported_paid_and_stale_unknown() {
    let now = at(100_000);
    let good = identity("author/good", "1");
    let removed = identity("author/removed", "1");
    let unavailable = identity("author/down", "1");
    let unsupported = identity("author/weak", "1");
    let paid = identity("author/paid", "1");
    let stale_unknown = identity("author/stale", "1");

    let (history, scope) = publish(vec![
        descriptor(
            &good,
            Some(ModelAvailability::Listed),
            Some(zero_prices()),
            Some(8_000),
            Some(vec![Capability::StructuredOutput]),
            Some(90_000),
        ),
        descriptor(
            &unavailable,
            Some(ModelAvailability::Unavailable),
            Some(zero_prices()),
            Some(8_000),
            Some(vec![Capability::StructuredOutput]),
            Some(90_000),
        ),
        descriptor(
            &unsupported,
            Some(ModelAvailability::Listed),
            Some(zero_prices()),
            Some(8_000),
            Some(vec![Capability::ToolCalls]), // missing StructuredOutput
            Some(90_000),
        ),
        descriptor(
            &paid,
            Some(ModelAvailability::Listed),
            Some(paid_prices()),
            Some(8_000),
            Some(vec![Capability::StructuredOutput]),
            Some(90_000),
        ),
        descriptor(
            &stale_unknown,
            Some(ModelAvailability::Listed),
            Some(zero_prices()), // price agrees so free-only can admit
            None,                // unknown context window (required)
            None,                // unknown capabilities (required)
            Some(1_000),         // age >> stale_after_ms
        ),
    ]);

    let mut registry = IdentityRegistry::default();
    record(&mut registry, good.clone(), zero_prices());
    record(&mut registry, unavailable.clone(), zero_prices());
    record(&mut registry, unsupported.clone(), zero_prices());
    record(&mut registry, paid.clone(), paid_prices());
    record(&mut registry, stale_unknown.clone(), zero_prices());
    // removed is never published and never recorded as current catalog entry

    let filter = filter_free(now);
    let candidates = vec![
        candidate(removed.clone(), free_inputs()),
        candidate(unavailable.clone(), free_inputs()),
        candidate(unsupported.clone(), free_inputs()),
        candidate(paid.clone(), billed_inputs()),
        candidate(stale_unknown.clone(), free_inputs()),
        candidate(good.clone(), free_inputs()),
    ];

    let verdicts = filter_live_routes(&history, &scope, &registry, &filter, &candidates).unwrap();
    assert_eq!(verdicts.len(), 6);

    assert!(
        matches!(
            &verdicts[0].outcome,
            Err(EligibilityDenial::Catalog(DispatchDenial::Removed))
        ),
        "removed: {:?}",
        verdicts[0].outcome
    );
    assert!(
        matches!(
            &verdicts[1].outcome,
            Err(EligibilityDenial::Catalog(DispatchDenial::Unavailable))
        ),
        "unavailable: {:?}",
        verdicts[1].outcome
    );
    assert!(
        matches!(
            &verdicts[2].outcome,
            Err(EligibilityDenial::Unsupported { .. })
        ),
        "unsupported: {:?}",
        verdicts[2].outcome
    );
    assert!(
        matches!(&verdicts[3].outcome, Err(EligibilityDenial::Paid { .. })),
        "paid: {:?}",
        verdicts[3].outcome
    );
    assert!(
        matches!(
            &verdicts[4].outcome,
            Err(EligibilityDenial::StaleUnknown { age_ms }) if *age_ms > 60_000
        ),
        "stale unknown: {:?}",
        verdicts[4].outcome
    );
    assert!(
        verdicts[5].outcome.is_ok(),
        "good route should survive: {:?}",
        verdicts[5].outcome
    );

    let survivors =
        eligible_live_routes(&history, &scope, &registry, &filter, &candidates).unwrap();
    assert_eq!(survivors.len(), 1);
    assert_eq!(survivors[0].route, good);
}

#[test]
fn unknown_price_and_quota_exhaustion_fail_closed() {
    let now = at(50_000);
    let unknown = identity("author/unknown-price", "1");
    let (history, scope) = publish(vec![descriptor(
        &unknown,
        Some(ModelAvailability::Listed),
        Some(zero_prices()),
        Some(8_000),
        Some(vec![Capability::StructuredOutput]),
        Some(40_000),
    )]);
    let mut registry = IdentityRegistry::default();
    // Record with explicit unknown pricing.
    registry
        .observe(RouteObservation {
            identity: unknown.clone(),
            billing: None,
            latency: Fact::Absent,
            pricing: Fact::Unknown {
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            eligibility: Fact::Absent,
            observed_at: at(10),
        })
        .unwrap();

    let filter = filter_free(now);
    let verdicts = filter_live_routes(
        &history,
        &scope,
        &registry,
        &filter,
        &[candidate(unknown.clone(), free_inputs())],
    )
    .unwrap();
    assert!(matches!(
        verdicts[0].outcome,
        Err(EligibilityDenial::UnknownPrice)
    ));

    let mut exhausted = filter_free(now);
    exhausted.account_quota_ok = false;
    let good = identity("author/quota", "1");
    let (history, scope) = publish(vec![descriptor(
        &good,
        Some(ModelAvailability::Listed),
        Some(zero_prices()),
        Some(8_000),
        Some(vec![Capability::StructuredOutput]),
        Some(40_000),
    )]);
    let mut registry = IdentityRegistry::default();
    record(&mut registry, good.clone(), zero_prices());
    let verdicts = filter_live_routes(
        &history,
        &scope,
        &registry,
        &exhausted,
        &[candidate(good, free_inputs())],
    )
    .unwrap();
    assert!(matches!(
        verdicts[0].outcome,
        Err(EligibilityDenial::QuotaExhausted)
    ));
}
