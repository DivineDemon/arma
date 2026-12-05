use arma_domain::{
    BillingAccountId, BillingIdentity, Capability, CatalogSnapshot, EvidenceSource,
    ModelAvailability, ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit, Provenance,
    ProviderAccountId, ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, Annotated, CapabilityOverlay, CapabilityOwner, CapabilityStatement,
    CapabilitySupport, CatalogHistory, CatalogRevision, CatalogScope, DispatchDecision,
    DispatchDenial, Eligibility, EntitlementKind, Fact, FreeDenial, FreeInputs, FreeOnlyDecision,
    FreeOnlyDenial, IdentityRegistry, ImpossibleOverride, MergeEffect, OverlayError,
    OverrideStatus, Promotion, PublishOutcome, RouteIdentity, RouteObservation, UpstreamId,
    admit_free_only, classify_free,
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

fn catalog_route(revision: &str) -> RouteIdentity {
    identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model",
        revision,
    )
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

fn statement(
    route: RouteIdentity,
    supported: Option<Vec<Capability>>,
    source: EvidenceSource,
    owner: CapabilityOwner,
    method: &str,
    millis: i64,
) -> CapabilityStatement {
    CapabilityStatement {
        identity: route,
        supported,
        provenance: provenance(source, method, millis),
        owner,
    }
}

fn provider(
    route: RouteIdentity,
    supported: Option<Vec<Capability>>,
    millis: i64,
) -> CapabilityStatement {
    statement(
        route,
        supported,
        EvidenceSource::ProviderReported,
        CapabilityOwner::Provider,
        "models",
        millis,
    )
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

fn descriptor(route: &RouteIdentity, capabilities: Option<Vec<Capability>>) -> ModelDescriptor {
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
        capabilities,
        reasoning: None,
        prices: None,
        availability: Some(ModelAvailability::Listed),
        provenance: Some(provenance(EvidenceSource::ProviderReported, "models", 5)),
    }
}

#[test]
fn impossible_override_is_rejected_and_preserves_observed_metadata() {
    let mut overlay = CapabilityOverlay::new();
    let known = catalog_route("catalog-known");
    overlay
        .observe(provider(
            known.clone(),
            Some(vec![Capability::ToolCalls]),
            10,
        ))
        .unwrap();
    let original = overlay.observed(&known).unwrap().clone();

    let rejected = overlay.apply_override(
        known.clone(),
        vec![Capability::ToolCalls, Capability::StructuredOutput],
    );
    assert_eq!(
        rejected,
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::OutsideObservedSet,
        })
    );
    assert_eq!(overlay.observed(&known), Some(&original));
    assert!(overlay.user_override(&known).is_none());
    assert_eq!(
        overlay.support(&known, Capability::ToolCalls),
        CapabilitySupport::Supported
    );
    assert_eq!(
        overlay.support(&known, Capability::StructuredOutput),
        CapabilitySupport::Unsupported
    );

    let unknown = catalog_route("catalog-unknown");
    overlay
        .observe(provider(unknown.clone(), None, 11))
        .unwrap();
    let original_unknown = overlay.observed(&unknown).unwrap().clone();
    let rejected = overlay.apply_override(unknown.clone(), vec![Capability::ToolCalls]);
    assert_eq!(
        rejected,
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::UnknownCapabilities,
        })
    );
    assert_eq!(overlay.observed(&unknown), Some(&original_unknown));
    assert_eq!(
        overlay.support(&unknown, Capability::ToolCalls),
        CapabilitySupport::Unknown
    );

    let empty = catalog_route("catalog-empty");
    overlay
        .observe(provider(empty.clone(), Some(Vec::new()), 12))
        .unwrap();
    let original_empty = overlay.observed(&empty).unwrap().clone();
    let rejected = overlay.apply_override(empty.clone(), vec![Capability::UsageReporting]);
    assert_eq!(
        rejected,
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::OutsideObservedSet,
        })
    );
    assert_eq!(overlay.observed(&empty), Some(&original_empty));
    assert_eq!(
        overlay.support(&empty, Capability::UsageReporting),
        CapabilitySupport::Unsupported
    );

    let missing = catalog_route("catalog-missing");
    let rejected = overlay.apply_override(missing.clone(), Vec::new());
    assert_eq!(
        rejected,
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::Unobserved,
        })
    );
    assert!(overlay.observed(&missing).is_none());
    assert_eq!(
        overlay.support(&missing, Capability::ToolCalls),
        CapabilitySupport::Unobserved
    );
}

#[test]
fn applied_override_preserves_observed_metadata() {
    let mut overlay = CapabilityOverlay::new();
    let known = catalog_route("catalog-known");
    assert_eq!(
        overlay.observe(provider(
            known.clone(),
            Some(vec![
                Capability::StructuredOutput,
                Capability::ToolCalls,
                Capability::ToolCalls,
            ]),
            10,
        )),
        Err(OverlayError::DuplicateCapability {
            capability: Capability::ToolCalls,
        })
    );
    assert!(overlay.observed(&known).is_none());
    overlay
        .observe(provider(
            known.clone(),
            Some(vec![Capability::StructuredOutput, Capability::ToolCalls]),
            10,
        ))
        .unwrap();
    let original = overlay.observed(&known).unwrap().clone();
    assert_eq!(
        original.supported.as_deref(),
        Some([Capability::ToolCalls, Capability::StructuredOutput,].as_slice())
    );

    overlay
        .apply_override(
            known.clone(),
            vec![Capability::StructuredOutput, Capability::ToolCalls],
        )
        .unwrap();
    overlay
        .apply_override(known.clone(), vec![Capability::ToolCalls])
        .unwrap();
    assert_eq!(overlay.observed(&known), Some(&original));
    assert_eq!(original.owner, CapabilityOwner::Provider);
    assert_eq!(
        original.provenance,
        provenance(EvidenceSource::ProviderReported, "models", 10)
    );
    let selection = overlay.user_override(&known).unwrap();
    assert_eq!(selection.supported, vec![Capability::ToolCalls]);
    assert_eq!(selection.status, OverrideStatus::Applied);
    assert_eq!(
        overlay.support(&known, Capability::ToolCalls),
        CapabilitySupport::Supported
    );
    assert_eq!(
        overlay.support(&known, Capability::StructuredOutput),
        CapabilitySupport::Supported
    );

    let rejected = overlay.apply_override(
        known.clone(),
        vec![Capability::ToolCalls, Capability::NativeSessionResume],
    );
    assert_eq!(
        rejected,
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::OutsideObservedSet,
        })
    );
    assert_eq!(overlay.observed(&known), Some(&original));
    assert_eq!(
        overlay.user_override(&known).unwrap().supported,
        vec![Capability::ToolCalls]
    );

    let empty = catalog_route("catalog-empty");
    overlay
        .observe(provider(empty.clone(), Some(Vec::new()), 12))
        .unwrap();
    let original_empty = overlay.observed(&empty).unwrap().clone();
    overlay.apply_override(empty.clone(), Vec::new()).unwrap();
    assert_eq!(overlay.observed(&empty), Some(&original_empty));
    assert_eq!(
        overlay.user_override(&empty).unwrap().status,
        OverrideStatus::Applied
    );
    assert!(original_empty.supported.as_ref().unwrap().is_empty());
    assert_eq!(
        overlay.support(&empty, Capability::ToolCalls),
        CapabilitySupport::Unsupported
    );
}

#[test]
fn source_and_ownership_precedence_keeps_the_stronger_statement() {
    let mut overlay = CapabilityOverlay::new();
    let current = catalog_route("catalog-1");
    let derived = statement(
        current.clone(),
        Some(vec![Capability::ToolCalls, Capability::StructuredOutput]),
        EvidenceSource::LocallyDerived,
        CapabilityOwner::Harness,
        "free-label",
        1,
    );
    let measured = statement(
        current.clone(),
        Some(vec![Capability::ToolCalls, Capability::QuotaReporting]),
        EvidenceSource::LocallyMeasured,
        CapabilityOwner::Harness,
        "sample",
        50,
    );
    let reported = provider(current.clone(), Some(vec![Capability::ToolCalls]), 2);

    overlay.observe(derived.clone()).unwrap();
    overlay.observe(measured.clone()).unwrap();
    assert_eq!(
        overlay.observed(&current).unwrap().supported.as_deref(),
        Some([Capability::ToolCalls, Capability::QuotaReporting].as_slice())
    );
    assert_eq!(
        overlay.support(&current, Capability::StructuredOutput),
        CapabilitySupport::Unsupported
    );

    overlay.observe(reported.clone()).unwrap();
    let winner = overlay.observed(&current).unwrap().clone();
    assert_eq!(
        winner.supported.as_deref(),
        Some([Capability::ToolCalls].as_slice())
    );
    assert_eq!(winner.owner, CapabilityOwner::Provider);
    assert_eq!(winner.provenance.source, EvidenceSource::ProviderReported);
    overlay.observe(measured.clone()).unwrap();
    overlay.observe(derived).unwrap();
    assert_eq!(overlay.observed(&current), Some(&winner));
    assert_eq!(
        overlay.apply_override(current.clone(), vec![Capability::QuotaReporting]),
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::OutsideObservedSet,
        })
    );
    assert_eq!(overlay.observed(&current), Some(&winner));
    assert_eq!(
        overlay.observe(provider(
            current.clone(),
            Some(vec![Capability::StructuredOutput]),
            2,
        )),
        Err(OverlayError::Conflict)
    );
    assert_eq!(overlay.observed(&current), Some(&winner));
    assert_eq!(
        overlay
            .observe(statement(
                current.clone(),
                Some(vec![Capability::ToolCalls]),
                EvidenceSource::ProviderReported,
                CapabilityOwner::Provider,
                "endpoints",
                2,
            ))
            .unwrap(),
        MergeEffect::Updated
    );
    assert_eq!(
        overlay.observed(&current).unwrap().provenance.method,
        "endpoints"
    );
    assert_eq!(
        overlay.observed(&current).unwrap().supported.as_deref(),
        Some([Capability::ToolCalls].as_slice())
    );
    assert_eq!(
        overlay.observe(reported.clone()).unwrap(),
        MergeEffect::Unchanged
    );
    assert_eq!(
        overlay.observed(&current).unwrap().provenance.method,
        "endpoints"
    );

    let cleared = provider(current.clone(), None, 3);
    assert_eq!(overlay.observe(cleared).unwrap(), MergeEffect::Updated);
    let unknown = overlay.observed(&current).unwrap().clone();
    assert!(unknown.supported.is_none());
    assert_eq!(unknown.owner, CapabilityOwner::Provider);
    assert_eq!(unknown.provenance.observed_at, at(3));
    overlay.observe(measured).unwrap();
    overlay
        .observe(provider(
            current.clone(),
            Some(vec![Capability::ToolCalls]),
            1,
        ))
        .unwrap();
    assert_eq!(overlay.observed(&current), Some(&unknown));
    assert_eq!(
        overlay.support(&current, Capability::ToolCalls),
        CapabilitySupport::Unknown
    );

    let other = catalog_route("catalog-other");
    let mismatched = statement(
        other.clone(),
        Some(vec![Capability::ToolCalls]),
        EvidenceSource::ProviderReported,
        CapabilityOwner::Harness,
        "models",
        4,
    );
    assert_eq!(
        overlay.observe(mismatched),
        Err(OverlayError::OwnershipMismatch)
    );
    assert!(overlay.observed(&other).is_none());
    assert_eq!(overlay.observed(&current), Some(&unknown));
}

#[test]
fn stale_override_does_not_hide_a_stronger_unknown() {
    let mut overlay = CapabilityOverlay::new();
    let route = catalog_route("catalog-1");
    overlay
        .observe(statement(
            route.clone(),
            Some(vec![Capability::ToolCalls, Capability::StructuredOutput]),
            EvidenceSource::LocallyDerived,
            CapabilityOwner::Harness,
            "matrix",
            1,
        ))
        .unwrap();
    overlay
        .apply_override(route.clone(), vec![Capability::ToolCalls])
        .unwrap();
    let selected = overlay.user_override(&route).unwrap().supported.clone();

    overlay.observe(provider(route.clone(), None, 2)).unwrap();
    let observed = overlay.observed(&route).unwrap();
    assert!(observed.supported.is_none());
    assert_eq!(observed.owner, CapabilityOwner::Provider);
    assert_eq!(observed.provenance.source, EvidenceSource::ProviderReported);
    let stored = overlay.user_override(&route).unwrap();
    assert_eq!(stored.supported, selected);
    assert_eq!(stored.status, OverrideStatus::Suppressed);
    assert_eq!(
        overlay.support(&route, Capability::ToolCalls),
        CapabilitySupport::Unknown
    );
    assert_eq!(
        overlay.apply_override(route.clone(), vec![Capability::ToolCalls]),
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::UnknownCapabilities,
        })
    );
    assert!(overlay.observed(&route).unwrap().supported.is_none());
    assert_eq!(
        overlay.user_override(&route).unwrap().status,
        OverrideStatus::Suppressed
    );
}

#[test]
fn revision_and_route_do_not_inherit_capabilities() {
    let mut overlay = CapabilityOverlay::new();
    let previous = catalog_route("catalog-1");
    let next = catalog_route("catalog-2");
    let other_upstream = identity(
        "openrouter",
        previous.account_id,
        "together",
        "author/model",
        "catalog-2",
    );
    overlay
        .observe(provider(
            previous.clone(),
            Some(vec![Capability::ToolCalls, Capability::UsageReporting]),
            1,
        ))
        .unwrap();
    overlay
        .apply_override(previous.clone(), vec![Capability::UsageReporting])
        .unwrap();

    assert_eq!(
        overlay.support(&next, Capability::ToolCalls),
        CapabilitySupport::Unobserved
    );
    assert_eq!(
        overlay.apply_override(next.clone(), vec![Capability::ToolCalls]),
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::Unobserved,
        })
    );
    overlay.observe(provider(next.clone(), None, 2)).unwrap();
    assert_eq!(
        overlay.support(&next, Capability::ToolCalls),
        CapabilitySupport::Unknown
    );
    assert_eq!(
        overlay.support(&previous, Capability::ToolCalls),
        CapabilitySupport::Supported
    );
    assert_eq!(
        overlay.user_override(&previous).unwrap().supported,
        vec![Capability::UsageReporting]
    );
    assert!(overlay.user_override(&next).is_none());
    assert_eq!(
        overlay.support(&other_upstream, Capability::UsageReporting),
        CapabilitySupport::Unobserved
    );
}

#[test]
fn descriptor_observation_keeps_unknown_distinct_from_an_empty_set() {
    let mut overlay = CapabilityOverlay::new();
    let unknown = catalog_route("catalog-unknown");
    let known = catalog_route("catalog-known");
    assert_eq!(
        overlay.observe_descriptor(
            unknown.clone(),
            &descriptor(&unknown, None),
            CapabilityOwner::Provider
        ),
        Ok(MergeEffect::Inserted)
    );
    let observed = overlay.observed(&unknown).unwrap();
    assert!(observed.supported.is_none());
    assert_eq!(observed.owner, CapabilityOwner::Provider);
    assert_eq!(
        overlay.support(&unknown, Capability::StructuredOutput),
        CapabilitySupport::Unknown
    );

    let mut listed = descriptor(
        &known,
        Some(vec![Capability::StructuredOutput, Capability::ToolCalls]),
    );
    overlay
        .observe_descriptor(known.clone(), &listed, CapabilityOwner::Provider)
        .unwrap();
    assert_eq!(
        overlay.observed(&known).unwrap().supported.as_deref(),
        Some([Capability::ToolCalls, Capability::StructuredOutput].as_slice())
    );
    let original = overlay.observed(&known).unwrap().clone();

    listed.route.model_id = ModelId("author/other".into());
    assert_eq!(
        overlay.observe_descriptor(known.clone(), &listed, CapabilityOwner::Provider),
        Err(OverlayError::RouteMismatch)
    );
    listed.route.model_id = known.model_id.clone();
    listed.provenance = None;
    assert_eq!(
        overlay.observe_descriptor(known.clone(), &listed, CapabilityOwner::Provider),
        Err(OverlayError::MissingProvenance)
    );
    assert_eq!(overlay.observed(&known), Some(&original));

    let empty = catalog_route("catalog-empty");
    overlay
        .observe_descriptor(
            empty.clone(),
            &descriptor(&empty, Some(Vec::new())),
            CapabilityOwner::Provider,
        )
        .unwrap();
    assert_eq!(
        overlay.observed(&empty).unwrap().supported.as_deref(),
        Some([].as_slice())
    );
    assert_eq!(
        overlay.support(&empty, Capability::ToolCalls),
        CapabilitySupport::Unsupported
    );
}

#[test]
fn override_does_not_change_free_classification_or_catalog_dispatch() {
    let now = at(1_000);
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "google/gemma-4-26b-a4b-it:free",
        "catalog-1",
    );
    let mut registry = IdentityRegistry::new();
    registry
        .observe(RouteObservation {
            identity: route.clone(),
            billing: Some(BillingIdentity {
                provider_id: ProviderId("openrouter".into()),
                account_id: billing_account("0000000000b1"),
            }),
            latency: Fact::Absent,
            pricing: Fact::Known {
                value: zero_token_prices(),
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
            provenance: provenance(EvidenceSource::ProviderReported, "allowance", 10),
        },
        promotion: Promotion::None,
        free_label: Some("free".into()),
    };
    let derived_price = Annotated {
        value: Some(zero_token_prices()),
        provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 10),
    };
    let provider_price = registry.get(&route).unwrap().pricing.clone();
    let free_before = classify_free(provider_price.as_ref(), Some(&inputs), now);
    let derived_before = classify_free(Some(&derived_price), Some(&inputs), now);
    assert!(free_before.is_free());
    assert_eq!(derived_before.denial, Some(FreeDenial::UnknownPrice));
    assert_eq!(
        registry
            .get(&route)
            .unwrap()
            .eligibility
            .as_ref()
            .unwrap()
            .value,
        Some(Eligibility::Eligible)
    );

    let history = CatalogHistory::new();
    let scope = CatalogScope {
        provider_id: route.provider_id.clone(),
        account_id: route.account_id,
        partition: "default".into(),
    };
    let listed = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: vec![descriptor(&route, Some(vec![Capability::ToolCalls]))],
    };
    match history.publish(&scope, listed.clone(), None).unwrap() {
        PublishOutcome::Published(_) => {}
        PublishOutcome::Unchanged { .. } => panic!("first catalog did not publish"),
    }
    let admitted =
        admit_free_only(&history, &scope, &registry, &route, Some(&inputs), now).unwrap();
    assert!(matches!(admitted, FreeOnlyDecision::Admit { .. }));

    let mut overlay = CapabilityOverlay::new();
    overlay
        .observe_descriptor(
            route.clone(),
            &descriptor(&route, Some(vec![Capability::ToolCalls])),
            CapabilityOwner::Provider,
        )
        .unwrap();
    let original = overlay.observed(&route).unwrap().clone();
    overlay
        .apply_override(route.clone(), vec![Capability::ToolCalls])
        .unwrap();
    assert_eq!(
        overlay.apply_override(route.clone(), vec![Capability::QuotaReporting]),
        Err(OverlayError::Impossible {
            reason: ImpossibleOverride::OutsideObservedSet,
        })
    );
    assert_eq!(overlay.observed(&route), Some(&original));
    assert_eq!(
        classify_free(provider_price.as_ref(), Some(&inputs), now),
        free_before
    );
    assert_eq!(
        classify_free(Some(&derived_price), Some(&inputs), now),
        derived_before
    );
    assert_eq!(
        admit_free_only(&history, &scope, &registry, &route, Some(&inputs), now).unwrap(),
        admitted
    );
    assert_eq!(
        registry
            .get(&route)
            .unwrap()
            .eligibility
            .as_ref()
            .unwrap()
            .value,
        Some(Eligibility::Eligible)
    );

    let removed = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: Vec::new(),
    };
    match history.publish(&scope, removed, Some(listed)).unwrap() {
        PublishOutcome::Published(_) => {}
        PublishOutcome::Unchanged { .. } => panic!("removal did not publish"),
    }
    let presence = history.admit_dispatch(&scope, &route.model_id).unwrap();
    assert!(matches!(
        presence,
        DispatchDecision::Ineligible {
            cause: DispatchDenial::Removed,
            ..
        }
    ));
    assert_eq!(
        admit_free_only(&history, &scope, &registry, &route, Some(&inputs), now).unwrap(),
        FreeOnlyDecision::Deny {
            version: Some(presence.version()),
            reason: FreeOnlyDenial::Catalog(DispatchDenial::Removed),
        }
    );
    assert_eq!(overlay.observed(&route), Some(&original));
    assert_eq!(
        overlay.support(&route, Capability::ToolCalls),
        CapabilitySupport::Supported
    );
}

#[test]
fn duplicate_override_does_not_replace_a_valid_selection() {
    let mut overlay = CapabilityOverlay::new();
    let route = catalog_route("catalog-1");
    overlay
        .observe(provider(
            route.clone(),
            Some(vec![Capability::ToolCalls, Capability::UsageReporting]),
            4,
        ))
        .unwrap();
    let original = overlay.observed(&route).unwrap().clone();
    overlay
        .apply_override(route.clone(), vec![Capability::UsageReporting])
        .unwrap();
    let rejected = overlay.apply_override(
        route.clone(),
        vec![Capability::UsageReporting, Capability::UsageReporting],
    );
    assert_eq!(
        rejected,
        Err(OverlayError::DuplicateCapability {
            capability: Capability::UsageReporting,
        })
    );
    assert_eq!(overlay.observed(&route), Some(&original));
    assert_eq!(
        overlay.user_override(&route).unwrap().supported,
        vec![Capability::UsageReporting]
    );
}
