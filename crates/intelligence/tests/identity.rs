use arma_domain::{
    BillingAccountId, BillingIdentity, Confidence, EvidenceSource, Measurement, ModelId,
    PriceQuote, PriceUnit, Provenance, ProviderAccountId, ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    CanonicalMetadata, CatalogRevision, Eligibility, Fact, IdentityError, IdentityRegistry,
    Ineligibility, MergeEffect, RouteIdentity, RouteObservation, UpstreamId,
};

fn account(suffix: &str) -> ProviderAccountId {
    format!("00000000-0000-4000-8000-{suffix}").parse().unwrap()
}

fn billing_account(suffix: &str) -> BillingAccountId {
    format!("00000000-0000-4000-8000-{suffix}").parse().unwrap()
}

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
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

fn observation(
    route: RouteIdentity,
    payer: Option<BillingIdentity>,
    latency: Fact<Measurement<u64>>,
    pricing: Fact<Vec<PriceQuote>>,
    eligibility: Fact<Eligibility>,
    observed_at: i64,
) -> RouteObservation {
    RouteObservation {
        identity: route,
        billing: payer,
        latency,
        pricing,
        eligibility,
        observed_at: at(observed_at),
    }
}

fn prices_of(route: &CanonicalMetadata) -> Option<&[PriceQuote]> {
    route
        .pricing
        .as_ref()
        .and_then(|pricing| pricing.value.as_deref())
}

fn latency_of(route: &CanonicalMetadata) -> Option<&Measurement<u64>> {
    route
        .latency
        .as_ref()
        .and_then(|latency| latency.value.as_ref())
}

#[test]
fn same_model_keeps_distinct_latency_pricing_and_eligibility() {
    let mut registry = IdentityRegistry::new();
    let model = "google/gemma-4-26b-a4b-it:free";
    let openrouter = account("0000000000a1");
    let opencode = account("0000000000a2");
    let payer = billing("openrouter", "0000000000b1");

    let baidu = identity("openrouter", openrouter, "baidu", model, "catalog-1");
    let together = identity("openrouter", openrouter, "together", model, "catalog-1");
    let via_opencode = identity("opencode", opencode, "openrouter/baidu", model, "catalog-1");

    registry
        .observe(observation(
            baidu.clone(),
            Some(payer.clone()),
            Fact::Known {
                value: Measurement::Exact { value: 120 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 10),
            },
            Fact::Known {
                value: vec![quote(PriceUnit::InputToken, 0)],
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            },
            10,
        ))
        .unwrap();
    registry
        .observe(observation(
            together.clone(),
            Some(payer.clone()),
            Fact::Known {
                value: Measurement::Exact { value: 480 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 11),
            },
            Fact::Known {
                value: vec![quote(PriceUnit::InputToken, 15)],
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 11),
            },
            Fact::Known {
                value: Eligibility::Ineligible {
                    cause: Ineligibility::Price,
                },
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 11),
            },
            11,
        ))
        .unwrap();
    registry
        .observe(observation(
            via_opencode.clone(),
            Some(payer.clone()),
            Fact::Known {
                value: Measurement::Exact { value: 900 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "acp-turn", 12),
            },
            Fact::Unknown {
                provenance: provenance(EvidenceSource::ProviderReported, "picker", 12),
            },
            Fact::Unknown {
                provenance: provenance(EvidenceSource::ProviderReported, "picker", 12),
            },
            12,
        ))
        .unwrap();

    let baidu_meta = registry.get(&baidu).unwrap();
    let together_meta = registry.get(&together).unwrap();
    let opencode_meta = registry.get(&via_opencode).unwrap();
    assert_eq!(
        latency_of(baidu_meta),
        Some(&Measurement::Exact { value: 120 })
    );
    assert_eq!(
        latency_of(together_meta),
        Some(&Measurement::Exact { value: 480 })
    );
    assert_eq!(
        latency_of(opencode_meta),
        Some(&Measurement::Exact { value: 900 })
    );
    assert_eq!(
        prices_of(baidu_meta),
        Some([quote(PriceUnit::InputToken, 0)].as_slice())
    );
    assert_eq!(
        prices_of(together_meta),
        Some([quote(PriceUnit::InputToken, 15)].as_slice())
    );
    assert!(opencode_meta.pricing.as_ref().unwrap().value.is_none());
    assert_eq!(
        baidu_meta.eligibility.as_ref().unwrap().value,
        Some(Eligibility::Eligible)
    );
    assert_eq!(
        together_meta.eligibility.as_ref().unwrap().value,
        Some(Eligibility::Ineligible {
            cause: Ineligibility::Price
        })
    );
    assert!(opencode_meta.eligibility.as_ref().unwrap().value.is_none());

    let group = registry.billing_group(&payer);
    assert_eq!(
        group
            .iter()
            .map(|route| route.identity.clone())
            .collect::<Vec<_>>(),
        vec![via_opencode, baidu, together]
    );
    assert_ne!(prices_of(group[1]), prices_of(group[2]));
}

#[test]
fn billing_aliases_group_and_unresolved_routes_stay_out() {
    let mut registry = IdentityRegistry::new();
    let openrouter = account("0000000000a1");
    let payer = billing("openrouter", "0000000000b1");
    let other_payer = billing("openrouter", "0000000000b2");

    let canonical = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    let renamed = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/gemma-renamed:free",
        "catalog-1",
    );
    let unresolved = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/gemma-unbound:free",
        "catalog-1",
    );
    let other_account = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/other:free",
        "catalog-1",
    );

    for (route, payer, price) in [
        (canonical.clone(), Some(payer.clone()), 0),
        (renamed.clone(), Some(payer.clone()), 0),
        (other_account.clone(), Some(other_payer.clone()), 4),
    ] {
        registry
            .observe(observation(
                route,
                payer,
                Fact::Absent,
                Fact::Known {
                    value: vec![quote(PriceUnit::OutputToken, price)],
                    provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 20),
                },
                Fact::Absent,
                20,
            ))
            .unwrap();
    }
    registry
        .observe(observation(
            unresolved.clone(),
            None,
            Fact::Known {
                value: Measurement::Exact { value: 50 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "probe", 20),
            },
            Fact::Absent,
            Fact::Absent,
            21,
        ))
        .unwrap();

    let group = registry.billing_group(&payer);
    assert_eq!(group.len(), 2);
    assert_eq!(group[0].identity, canonical);
    assert_eq!(group[1].identity, renamed);
    assert!(
        registry
            .billing_group(&payer)
            .iter()
            .all(|route| route.identity != unresolved)
    );
    assert_eq!(
        registry
            .billing_group(&other_payer)
            .iter()
            .map(|route| route.identity.model_id.0.as_str())
            .collect::<Vec<_>>(),
        vec!["google/other:free"]
    );
    assert_eq!(latency_of(registry.get(&canonical).unwrap()), None);
    assert_eq!(
        latency_of(registry.get(&unresolved).unwrap()),
        Some(&Measurement::Exact { value: 50 })
    );
}

#[test]
fn merge_uses_source_rank_and_does_not_clear_absent_fields() {
    let mut registry = IdentityRegistry::new();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    registry
        .observe(observation(
            route.clone(),
            None,
            Fact::Known {
                value: Measurement::Estimated {
                    value: 300,
                    confidence: Confidence::Low,
                },
                provenance: provenance(EvidenceSource::LocallyDerived, "label", 1),
            },
            Fact::Known {
                value: vec![quote(PriceUnit::InputToken, 0)],
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 1),
            },
            Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 1),
            },
            1,
        ))
        .unwrap();

    let cleared = registry
        .observe(observation(
            route.clone(),
            None,
            Fact::Known {
                value: Measurement::Exact { value: 80 },
                provenance: provenance(EvidenceSource::ProviderReported, "advertised", 2),
            },
            Fact::Unknown {
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 2),
            },
            Fact::Known {
                value: Eligibility::Ineligible {
                    cause: Ineligibility::Entitlement,
                },
                provenance: provenance(EvidenceSource::ProviderReported, "key", 2),
            },
            2,
        ))
        .unwrap();
    assert_eq!(cleared, MergeEffect::Updated);
    let current = registry.get(&route).unwrap();
    assert!(current.pricing.as_ref().unwrap().value.is_none());
    assert_eq!(
        current.eligibility.as_ref().unwrap().value,
        Some(Eligibility::Ineligible {
            cause: Ineligibility::Entitlement
        })
    );
    assert_eq!(latency_of(current), Some(&Measurement::Exact { value: 80 }));

    registry
        .observe(observation(
            route.clone(),
            None,
            Fact::Known {
                value: Measurement::Exact { value: 140 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 3),
            },
            Fact::Known {
                value: vec![
                    quote(PriceUnit::OutputToken, 0),
                    quote(PriceUnit::InputToken, 0),
                ],
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 3),
            },
            Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 4),
            },
            3,
        ))
        .unwrap();
    let current = registry.get(&route).unwrap();
    assert_eq!(
        prices_of(current),
        Some(
            [
                quote(PriceUnit::InputToken, 0),
                quote(PriceUnit::OutputToken, 0),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        latency_of(current),
        Some(&Measurement::Exact { value: 140 })
    );
    assert_eq!(
        current.eligibility.as_ref().unwrap().value,
        Some(Eligibility::Ineligible {
            cause: Ineligibility::Entitlement
        })
    );

    let unchanged = registry
        .observe(observation(
            route.clone(),
            None,
            Fact::Known {
                value: Measurement::Exact { value: 999 },
                provenance: provenance(EvidenceSource::ProviderReported, "advertised", 5),
            },
            Fact::Known {
                value: vec![quote(PriceUnit::InputToken, 9)],
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 6),
            },
            Fact::Absent,
            4,
        ))
        .unwrap();
    assert_eq!(unchanged, MergeEffect::Unchanged);
    let current = registry.get(&route).unwrap();
    assert_eq!(
        latency_of(current),
        Some(&Measurement::Exact { value: 140 })
    );
    assert_eq!(prices_of(current).unwrap()[0].pico_usd, 0);

    let conflict = registry.observe(observation(
        route.clone(),
        None,
        Fact::Absent,
        Fact::Known {
            value: vec![quote(PriceUnit::InputToken, 9)],
            provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 3),
        },
        Fact::Absent,
        5,
    ));
    assert_eq!(conflict, Err(IdentityError::Conflict { field: "pricing" }));
    assert_eq!(
        prices_of(registry.get(&route).unwrap()).unwrap()[0].pico_usd,
        0
    );
}

#[test]
fn newer_revision_does_not_inherit_price_eligibility_or_old_group_membership() {
    let mut registry = IdentityRegistry::new();
    let openrouter = account("0000000000a1");
    let payer = billing("openrouter", "0000000000b1");
    let previous = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    let next = identity(
        "openrouter",
        openrouter,
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-2",
    );
    registry
        .observe(observation(
            previous.clone(),
            Some(payer.clone()),
            Fact::Known {
                value: Measurement::Exact { value: 100 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 1),
            },
            Fact::Known {
                value: vec![quote(PriceUnit::Request, 0)],
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 1),
            },
            Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 1),
            },
            1,
        ))
        .unwrap();
    registry
        .observe(observation(
            next.clone(),
            None,
            Fact::Absent,
            Fact::Unknown {
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 2),
            },
            Fact::Absent,
            2,
        ))
        .unwrap();

    assert!(registry.billing_group(&payer).is_empty());
    let current = registry.current(&next.stem()).unwrap();
    assert_eq!(current.identity, next);
    assert!(current.billing.is_none());
    assert!(current.pricing.as_ref().unwrap().value.is_none());
    assert!(current.eligibility.is_none());
    assert!(current.latency.is_none());

    let retained = registry.get(&previous).unwrap();
    assert_eq!(retained.billing.as_ref(), Some(&payer));
    assert_eq!(
        prices_of(retained),
        Some([quote(PriceUnit::Request, 0)].as_slice())
    );
    assert_eq!(
        retained.eligibility.as_ref().unwrap().value,
        Some(Eligibility::Eligible)
    );

    let ambiguous = registry.observe(observation(
        identity(
            "openrouter",
            openrouter,
            "baidu",
            "google/gemma-4-26b-a4b-it:free",
            "catalog-3",
        ),
        Some(payer),
        Fact::Absent,
        Fact::Absent,
        Fact::Absent,
        2,
    ));
    assert_eq!(ambiguous, Err(IdentityError::AmbiguousRevision));
    assert_eq!(registry.current(&next.stem()).unwrap().identity, next);
}

#[test]
fn weaker_or_older_latency_does_not_replace_an_explicit_unknown() {
    let mut registry = IdentityRegistry::new();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model",
        "catalog-1",
    );
    registry
        .observe(observation(
            route.clone(),
            None,
            Fact::Unknown {
                provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 5),
            },
            Fact::Absent,
            Fact::Absent,
            5,
        ))
        .unwrap();
    assert_eq!(
        registry.observe(observation(
            route.clone(),
            None,
            Fact::Known {
                value: Measurement::Exact { value: 40 },
                provenance: provenance(EvidenceSource::LocallyDerived, "label", 6),
            },
            Fact::Absent,
            Fact::Absent,
            6,
        )),
        Ok(MergeEffect::Unchanged)
    );
    assert_eq!(
        registry.observe(observation(
            route.clone(),
            None,
            Fact::Known {
                value: Measurement::Exact { value: 40 },
                provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 4),
            },
            Fact::Absent,
            Fact::Absent,
            6,
        )),
        Ok(MergeEffect::Unchanged)
    );
    assert!(
        registry
            .get(&route)
            .unwrap()
            .latency
            .as_ref()
            .unwrap()
            .value
            .is_none()
    );
}

#[test]
fn billing_binding_is_idempotent_and_rejects_a_different_payer() {
    let mut registry = IdentityRegistry::new();
    let route = identity(
        "opencode",
        account("0000000000a2"),
        "opencode-go",
        "opencode-go/deepseek",
        "picker-1",
    );
    let payer = billing("opencode-go", "0000000000b1");
    registry
        .observe(observation(
            route.clone(),
            Some(payer.clone()),
            Fact::Absent,
            Fact::Absent,
            Fact::Absent,
            1,
        ))
        .unwrap();
    assert_eq!(
        registry.observe(observation(
            route.clone(),
            Some(payer),
            Fact::Absent,
            Fact::Absent,
            Fact::Absent,
            2,
        )),
        Ok(MergeEffect::Unchanged)
    );
    let conflict = registry.observe(observation(
        route.clone(),
        Some(billing("openrouter", "0000000000b9")),
        Fact::Known {
            value: Measurement::Exact { value: 10 },
            provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 3),
        },
        Fact::Absent,
        Fact::Absent,
        3,
    ));
    assert_eq!(conflict, Err(IdentityError::BillingConflict));
    assert!(registry.get(&route).unwrap().latency.is_none());
}

#[test]
fn invalid_identity_and_price_shapes_are_rejected() {
    let mut registry = IdentityRegistry::new();
    let mut route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model",
        "r1",
    );
    route.upstream.0.clear();
    assert_eq!(
        registry.observe(observation(
            route,
            None,
            Fact::Absent,
            Fact::Absent,
            Fact::Absent,
            1
        )),
        Err(IdentityError::InvalidComponent { field: "upstream" })
    );

    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model",
        "r1",
    );
    assert_eq!(
        registry.observe(observation(
            route.clone(),
            None,
            Fact::Absent,
            Fact::Known {
                value: vec![],
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 1),
            },
            Fact::Absent,
            1,
        )),
        Err(IdentityError::EmptyPrice)
    );
    assert_eq!(
        registry.observe(observation(
            route.clone(),
            None,
            Fact::Absent,
            Fact::Known {
                value: vec![
                    quote(PriceUnit::InputToken, 0),
                    quote(PriceUnit::InputToken, 1),
                ],
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 1),
            },
            Fact::Absent,
            1,
        )),
        Err(IdentityError::DuplicatePriceUnit)
    );
    assert!(registry.get(&route).is_none());
}

#[test]
fn canonical_metadata_round_trips() {
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model:free",
        "catalog-1",
    );
    let metadata = CanonicalMetadata {
        identity: route,
        billing: Some(billing("openrouter", "0000000000b1")),
        latency: None,
        pricing: None,
        eligibility: Some(arma_intelligence::Annotated {
            value: Some(Eligibility::Ineligible {
                cause: Ineligibility::Unavailable,
            }),
            provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 4),
        }),
        admitted_at: at(4),
    };
    let encoded = serde_json::to_value(&metadata).unwrap();
    let decoded: CanonicalMetadata = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, metadata);
}

#[test]
fn latency_merge_agrees_when_observations_arrive_out_of_order() {
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model",
        "catalog-1",
    );
    let known = observation(
        route.clone(),
        None,
        Fact::Known {
            value: Measurement::Exact { value: 40 },
            provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 4),
        },
        Fact::Absent,
        Fact::Absent,
        1,
    );
    let unknown = observation(
        route.clone(),
        None,
        Fact::Unknown {
            provenance: provenance(EvidenceSource::LocallyMeasured, "turn-latency", 5),
        },
        Fact::Absent,
        Fact::Absent,
        1,
    );

    let mut in_order = IdentityRegistry::new();
    in_order.observe(known.clone()).unwrap();
    in_order.observe(unknown.clone()).unwrap();
    let mut out_of_order = IdentityRegistry::new();
    out_of_order.observe(unknown).unwrap();
    out_of_order.observe(known).unwrap();

    assert_eq!(in_order.get(&route), out_of_order.get(&route));
    assert!(latency_of(in_order.get(&route).unwrap()).is_none());
}
