use std::collections::HashMap;

use arma_domain::{
    BillingAccountId, BillingIdentity, CatalogSnapshot, EvidenceSource, ModelAvailability,
    ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit, Provenance, ProviderAccountId,
    ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, CatalogHistory, CatalogRevision, CatalogScope, DispatchDecision,
    DispatchDenial, Eligibility, EntitlementKind, Fact, FreeDenial, FreeInputs, FreeOnlyDecision,
    FreeOnlyDenial, IdentityRegistry, Ineligibility, Promotion, PublishOutcome, RouteIdentity,
    RouteObservation, UpstreamId, admit_free_only, classify_free, free_only_fallbacks,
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

fn quote(unit: PriceUnit, pico_usd: u64) -> PriceQuote {
    PriceQuote { unit, pico_usd }
}

fn zero_token_prices() -> Vec<PriceQuote> {
    vec![
        quote(PriceUnit::InputToken, 0),
        quote(PriceUnit::OutputToken, 0),
    ]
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

fn included(method: &str) -> AccountEntitlement {
    AccountEntitlement::Observed {
        kind: EntitlementKind::Included,
        provenance: provenance(EvidenceSource::ProviderReported, method, 20),
    }
}

fn inputs(
    entitlement: AccountEntitlement,
    promotion: Promotion,
    label: Option<&str>,
) -> FreeInputs {
    FreeInputs {
        entitlement,
        promotion,
        free_label: label.map(str::to_owned),
    }
}

fn record(
    registry: &mut IdentityRegistry,
    route: RouteIdentity,
    payer: Option<BillingIdentity>,
    pricing: Fact<Vec<PriceQuote>>,
    eligibility: Fact<Eligibility>,
) {
    registry
        .observe(RouteObservation {
            identity: route,
            billing: payer,
            latency: Fact::Absent,
            pricing,
            eligibility,
            observed_at: at(10),
        })
        .unwrap();
}

fn provider_prices(quotes: Vec<PriceQuote>) -> Fact<Vec<PriceQuote>> {
    Fact::Known {
        value: quotes,
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    }
}

fn scope_for(route: &RouteIdentity) -> CatalogScope {
    CatalogScope {
        provider_id: route.provider_id.clone(),
        account_id: route.account_id,
        partition: "default".into(),
    }
}

fn descriptor(route: &RouteIdentity, availability: Option<ModelAvailability>) -> ModelDescriptor {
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
        availability,
        provenance: None,
    }
}

fn publish(route: &RouteIdentity, names: &[&RouteIdentity]) -> CatalogHistory {
    let history = CatalogHistory::new();
    let scope = scope_for(route);
    let snapshot = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: names
            .iter()
            .map(|route| descriptor(route, Some(ModelAvailability::Listed)))
            .collect(),
    };
    match history.publish(&scope, snapshot, None).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    history
}

#[test]
fn unknown_or_expired_promotion_fails_free_only() {
    let now = at(1_000);
    let prices = arma_intelligence::Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let included = included("allowance");
    let unknown = inputs(
        included.clone(),
        Promotion::Unknown {
            name: "free-weekend".into(),
        },
        Some("free"),
    );
    let expired = inputs(
        included.clone(),
        Promotion::Until {
            name: "free-weekend".into(),
            expires_at: now,
        },
        Some("free"),
    );
    let active = inputs(
        included,
        Promotion::Until {
            name: "free-weekend".into(),
            expires_at: at(1_001),
        },
        Some("free"),
    );

    let unknown = classify_free(Some(&prices), Some(&unknown), now);
    let expired = classify_free(Some(&prices), Some(&expired), now);
    let active = classify_free(Some(&prices), Some(&active), now);

    assert_eq!(unknown.denial, Some(FreeDenial::UnknownPromotion));
    assert_eq!(
        unknown.eligibility,
        Eligibility::Ineligible {
            cause: Ineligibility::Policy
        }
    );
    assert_eq!(expired.denial, Some(FreeDenial::ExpiredPromotion));
    assert_eq!(expired.free_label.as_deref(), Some("free"));
    assert!(active.is_free());
    assert_eq!(active.free_label.as_deref(), Some("free"));
}

#[test]
fn free_label_cannot_make_unknown_or_nonzero_price_free() {
    let now = at(1_000);
    let claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    let derived_zero = arma_intelligence::Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 10),
    };
    let unknown = arma_intelligence::Annotated {
        value: None,
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let payable_prices = arma_intelligence::Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 0),
            quote(PriceUnit::OutputToken, 15),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let input_only = arma_intelligence::Annotated {
        value: Some(vec![quote(PriceUnit::InputToken, 0)]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let stored_eligible = Eligibility::Eligible;

    let derived = classify_free(Some(&derived_zero), Some(&claim), now);
    let unknown = classify_free(Some(&unknown), Some(&claim), now);
    let payable = classify_free(Some(&payable_prices), Some(&claim), now);
    let partial = classify_free(Some(&input_only), Some(&claim), now);
    let unlabeled = classify_free(
        Some(&payable_prices),
        Some(&inputs(included("allowance"), Promotion::None, None)),
        now,
    );

    assert_eq!(derived.denial, Some(FreeDenial::UnknownPrice));
    assert_eq!(unknown.denial, Some(FreeDenial::UnknownPrice));
    assert_eq!(partial.denial, Some(FreeDenial::UnknownPrice));
    assert_eq!(payable.denial, Some(FreeDenial::PayablePrice));
    assert_eq!(payable.eligibility, unlabeled.eligibility);
    assert_eq!(payable.free_label.as_deref(), Some(":free"));
    assert_ne!(payable.eligibility, stored_eligible);
    assert_eq!(
        classify_free(None, Some(&claim), now).denial,
        Some(FreeDenial::UnknownPrice)
    );
}

#[test]
fn missing_or_billed_entitlement_is_not_included_capacity() {
    let now = at(1_000);
    let prices = arma_intelligence::Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let missing = inputs(AccountEntitlement::Missing, Promotion::None, Some("free"));
    let unknown = inputs(
        AccountEntitlement::Observed {
            kind: EntitlementKind::Unknown,
            provenance: provenance(EvidenceSource::ProviderReported, "key", 20),
        },
        Promotion::None,
        Some("free"),
    );
    let billed = inputs(
        AccountEntitlement::Observed {
            kind: EntitlementKind::Billed,
            provenance: provenance(EvidenceSource::ProviderReported, "key", 20),
        },
        Promotion::None,
        None,
    );
    let blank = inputs(
        AccountEntitlement::Observed {
            kind: EntitlementKind::Included,
            provenance: provenance(EvidenceSource::ProviderReported, "", 20),
        },
        Promotion::None,
        None,
    );

    assert_eq!(
        classify_free(Some(&prices), Some(&missing), now).denial,
        Some(FreeDenial::MissingEntitlement)
    );
    assert_eq!(
        classify_free(Some(&prices), None, now).denial,
        Some(FreeDenial::MissingEntitlement)
    );
    assert_eq!(
        classify_free(Some(&prices), Some(&unknown), now).denial,
        Some(FreeDenial::UnknownEntitlement)
    );
    assert_eq!(
        classify_free(Some(&prices), Some(&billed), now).denial,
        Some(FreeDenial::BilledUsage)
    );
    assert_eq!(
        classify_free(Some(&prices), Some(&blank), now).eligibility,
        Eligibility::Ineligible {
            cause: Ineligibility::Entitlement
        }
    );
}

#[test]
fn free_alias_cannot_force_a_paid_fallback() {
    let now = at(1_000);
    let openrouter = account("0000000000a1");
    let payer = billing("openrouter", "0000000000b1");
    let free_route = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    let paid_route = identity(
        "openrouter",
        openrouter,
        "google",
        "google/gemma-4-26b-a4b-it",
        "catalog-1",
    );
    let other_free = identity(
        "openrouter",
        openrouter,
        "together",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    record(
        &mut registry,
        free_route.clone(),
        Some(payer.clone()),
        provider_prices(zero_token_prices()),
        Fact::Known {
            value: Eligibility::Eligible,
            provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 10),
        },
    );
    record(
        &mut registry,
        paid_route.clone(),
        Some(payer.clone()),
        provider_prices(vec![
            quote(PriceUnit::InputToken, 20),
            quote(PriceUnit::OutputToken, 40),
        ]),
        Fact::Known {
            value: Eligibility::Eligible,
            provenance: provenance(EvidenceSource::LocallyDerived, "free-alias", 10),
        },
    );
    record(
        &mut registry,
        other_free.clone(),
        Some(payer),
        provider_prices(zero_token_prices()),
        Fact::Absent,
    );

    let free_claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    let paid_claim = inputs(
        included("allowance"),
        Promotion::Until {
            name: "free-weekend".into(),
            expires_at: at(5_000),
        },
        Some(":free"),
    );
    let mut claims = HashMap::new();
    claims.insert(free_route.clone(), free_claim.clone());
    claims.insert(paid_route.clone(), paid_claim.clone());
    claims.insert(other_free.clone(), free_claim.clone());

    let history = publish(&free_route, &[&free_route, &paid_route]);
    let scope = scope_for(&free_route);
    let fallbacks =
        free_only_fallbacks(&history, &scope, &registry, &free_route, &claims, now).unwrap();
    assert_eq!(
        fallbacks
            .iter()
            .map(|route| route.identity.clone())
            .collect::<Vec<_>>(),
        vec![other_free.clone()]
    );

    assert_eq!(
        history
            .admit_dispatch(&scope, &paid_route.model_id)
            .unwrap(),
        DispatchDecision::Eligible {
            version: history
                .admit_dispatch(&scope, &free_route.model_id)
                .unwrap()
                .version()
        }
    );
    assert_eq!(
        admit_free_only(
            &history,
            &scope,
            &registry,
            &paid_route,
            Some(&paid_claim),
            now,
        )
        .unwrap(),
        FreeOnlyDecision::Deny {
            version: Some(
                history
                    .admit_dispatch(&scope, &paid_route.model_id)
                    .unwrap()
                    .version()
            ),
            reason: FreeOnlyDenial::Classification(FreeDenial::PayablePrice),
        }
    );
    assert!(matches!(
        admit_free_only(
            &history,
            &scope,
            &registry,
            &free_route,
            Some(&free_claim),
            now,
        )
        .unwrap(),
        FreeOnlyDecision::Admit { .. }
    ));

    let expired = inputs(
        included("allowance"),
        Promotion::Until {
            name: "free-weekend".into(),
            expires_at: now,
        },
        Some(":free"),
    );
    claims.insert(free_route.clone(), expired.clone());
    let after_expiry =
        free_only_fallbacks(&history, &scope, &registry, &free_route, &claims, now).unwrap();
    assert_eq!(
        after_expiry
            .iter()
            .map(|route| &route.identity)
            .collect::<Vec<_>>(),
        vec![&other_free]
    );
    assert_eq!(
        classify_free(
            registry.get(&paid_route).unwrap().pricing.as_ref(),
            Some(&expired),
            now,
        )
        .denial,
        Some(FreeDenial::PayablePrice)
    );
}

#[test]
fn removed_model_stays_ineligible_before_free_classification() {
    let now = at(1_000);
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    record(
        &mut registry,
        route.clone(),
        Some(billing("openrouter", "0000000000b1")),
        provider_prices(zero_token_prices()),
        Fact::Absent,
    );
    let history = CatalogHistory::new();
    let scope = scope_for(&route);
    let listed = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: vec![descriptor(&route, Some(ModelAvailability::Listed))],
    };
    match history.publish(&scope, listed.clone(), None).unwrap() {
        PublishOutcome::Published(_) => {}
        PublishOutcome::Unchanged { .. } => {
            panic!("first catalog did not publish")
        }
    }
    let removed = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: Vec::new(),
    };
    match history.publish(&scope, removed, Some(listed)).unwrap() {
        PublishOutcome::Published(_) => {}
        PublishOutcome::Unchanged { .. } => panic!("removal did not publish"),
    }

    let claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    let presence = history.admit_dispatch(&scope, &route.model_id).unwrap();
    assert!(matches!(
        presence,
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    assert_eq!(
        admit_free_only(&history, &scope, &registry, &route, Some(&claim), now).unwrap(),
        FreeOnlyDecision::Deny {
            version: Some(presence.version()),
            reason: FreeOnlyDenial::Catalog(DispatchDenial::Removed),
        }
    );
}

#[test]
fn free_admission_requires_provider_evidence_available_at_decision_time() {
    let prices = arma_intelligence::Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    for (source, time, expected) in [
        (
            EvidenceSource::ProviderReported,
            9,
            FreeDenial::UnknownPrice,
        ),
        (
            EvidenceSource::ProviderReported,
            10,
            FreeDenial::UnknownEntitlement,
        ),
        (
            EvidenceSource::LocallyDerived,
            20,
            FreeDenial::UnknownEntitlement,
        ),
    ] {
        let claim = inputs(
            AccountEntitlement::Observed {
                kind: EntitlementKind::Included,
                provenance: provenance(source, "entitlement", 20),
            },
            Promotion::None,
            Some("free"),
        );
        assert_eq!(
            classify_free(Some(&prices), Some(&claim), at(time)).denial,
            Some(expected)
        );
    }
}

#[test]
fn stale_pricing_evidence_is_treated_as_unknown() {
    let prices = arma_intelligence::Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let claim = inputs(included("allowance"), Promotion::None, Some("free"));
    let ttl = i64::try_from(arma_intelligence::PRICING_STALE_AFTER_MS).unwrap();
    assert_eq!(
        classify_free(Some(&prices), Some(&claim), at(10 + ttl)).denial,
        None
    );
    assert_eq!(
        classify_free(Some(&prices), Some(&claim), at(11 + ttl)).denial,
        Some(FreeDenial::UnknownPrice)
    );
}

#[test]
fn multiset_collision_and_duplicate_price_units_are_denied() {
    let now = at(1_000);
    let route = identity(
        "openrouter",
        account("0000000000a9"),
        "upstream",
        "author/colliding:free",
        "v1",
    );
    let mut registry = IdentityRegistry::new();
    let route_prices = vec![
        quote(PriceUnit::InputToken, 0),
        quote(PriceUnit::OutputToken, 0),
        quote(PriceUnit::CacheReadToken, 0),
    ];
    record(
        &mut registry,
        route.clone(),
        None,
        provider_prices(route_prices),
        Fact::Absent,
    );

    let history = CatalogHistory::new();
    let scope = scope_for(&route);
    let mut desc = descriptor(&route, Some(ModelAvailability::Listed));
    // Catalog carries a duplicate OutputToken(0) to collide in length, or a payable Request(500).
    desc.prices = Some(vec![
        quote(PriceUnit::InputToken, 0),
        quote(PriceUnit::OutputToken, 0),
        quote(PriceUnit::OutputToken, 0),
    ]);
    desc.provenance = Some(provenance(EvidenceSource::ProviderReported, "catalog", 20));
    assert!(matches!(
        history
            .publish(
                &scope,
                CatalogSnapshot {
                    account_id: scope.account_id,
                    provider_id: scope.provider_id.clone(),
                    models: vec![desc],
                },
                None,
            )
            .unwrap(),
        PublishOutcome::Published(_)
    ));

    let claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    assert!(matches!(
        admit_free_only(&history, &scope, &registry, &route, Some(&claim), now).unwrap(),
        FreeOnlyDecision::Deny {
            reason: FreeOnlyDenial::Classification(FreeDenial::UnknownPrice),
            ..
        }
    ));

    // Duplicate PriceUnit directly in classify_free must also fail closed.
    let annotated_dup = arma_intelligence::Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 0),
            quote(PriceUnit::OutputToken, 0),
            quote(PriceUnit::OutputToken, 0),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    assert_eq!(
        classify_free(Some(&annotated_dup), Some(&claim), now).denial,
        Some(FreeDenial::UnknownPrice)
    );
}

#[test]
fn stale_entitlement_evidence_fails_closed() {
    let ttl = i64::try_from(arma_intelligence::ENTITLEMENT_STALE_AFTER_MS).unwrap();
    let now = at(21 + ttl);
    // Fresh pricing at `now`, but entitlement observed at t=20 is past TTL.
    let fresh_prices = arma_intelligence::Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 21 + ttl),
    };
    let stale_claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    assert_eq!(
        classify_free(Some(&fresh_prices), Some(&stale_claim), now).denial,
        Some(FreeDenial::UnknownEntitlement)
    );
}
