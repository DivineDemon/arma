//! In-memory capability probes. No test opens a socket or calls a provider.

use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};

use arma_domain::{
    BillingAccountId, BillingIdentity, Capability, CatalogSnapshot, Confidence, EvidenceSource,
    ModelAvailability, ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit, Provenance,
    ProviderAccountId, ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, BehaviorResult, CacheUse, CapabilityOverlay, CapabilityOwner,
    CapabilityProbes, CapabilitySampler, CapabilityStatement, CapabilitySupport, CatalogHistory,
    CatalogRevision, CatalogScope, DispatchDenial, EntitlementKind, Fact, FreeDenial, FreeInputs,
    ProbeBehavior, ProbeCatalog, ProbeContext, ProbeDenial, ProbeError, ProbeFunds, ProbePolicy,
    ProbePolicyError, Promotion, PublishOutcome, RouteIdentity, RouteObservation, SampleFault,
    SampleOutcome, SampleRequest, UpstreamId, free_only_fallbacks,
};
use arma_providers::fake::VirtualClock;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn stamp(clock: &VirtualClock) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(1_000 + i64::try_from(clock.elapsed().as_millis()).unwrap())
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

fn provider_prices(quotes: Vec<PriceQuote>) -> Fact<Vec<PriceQuote>> {
    Fact::Known {
        value: quotes,
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    }
}

fn record_at(
    registry: &mut arma_intelligence::IdentityRegistry,
    route: RouteIdentity,
    payer: Option<BillingIdentity>,
    pricing: Fact<Vec<PriceQuote>>,
    observed_at: i64,
) {
    registry
        .observe(RouteObservation {
            identity: route,
            billing: payer,
            latency: Fact::Absent,
            pricing,
            eligibility: Fact::Known {
                value: arma_intelligence::Eligibility::Eligible,
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 10),
            },
            observed_at: at(observed_at),
        })
        .unwrap();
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

fn publish(routes: &[(&RouteIdentity, Option<ModelAvailability>)]) -> CatalogHistory {
    let history = CatalogHistory::new();
    let scope = scope_for(routes[0].0);
    let snapshot = CatalogSnapshot {
        account_id: scope.account_id,
        provider_id: scope.provider_id.clone(),
        models: routes
            .iter()
            .map(|(route, availability)| descriptor(route, *availability))
            .collect(),
    };
    match history.publish(&scope, snapshot, None).unwrap() {
        PublishOutcome::Published(_) | PublishOutcome::Unchanged { .. } => {}
    }
    history
}

fn policy(samples: u32, cooldown_secs: u64) -> ProbePolicy {
    ProbePolicy::try_new(samples, Duration::from_secs(cooldown_secs), 64, 32).unwrap()
}

fn catalog<'a>(
    history: &'a CatalogHistory,
    scope: &'a CatalogScope,
    registry: &'a arma_intelligence::IdentityRegistry,
    now: UtcTimestamp,
) -> ProbeCatalog<'a> {
    ProbeCatalog {
        history,
        scope,
        registry,
        now,
    }
}

struct Script {
    calls: Vec<SampleRequest>,
    outcomes: VecDeque<Result<SampleOutcome, SampleFault>>,
}

impl Script {
    fn new() -> Self {
        Self {
            calls: Vec::new(),
            outcomes: VecDeque::new(),
        }
    }

    fn push(&mut self, outcome: Result<SampleOutcome, SampleFault>) {
        self.outcomes.push_back(outcome);
    }

    fn demonstrate_all(&mut self) {
        for _ in 0..3 {
            self.push(Ok(SampleOutcome::Demonstrated));
        }
    }
}

impl CapabilitySampler for Script {
    fn sample(&mut self, request: &SampleRequest) -> Result<SampleOutcome, SampleFault> {
        self.calls.push(request.clone());
        self.outcomes
            .pop_front()
            .expect("probe sent a sample the test did not script")
    }
}

#[test]
fn free_probe_is_cached_until_the_virtual_cooldown_ends() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model:free",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        route.clone(),
        None,
        provider_prices(zero_token_prices()),
        10,
    );
    let history = publish(&[(&route, Some(ModelAvailability::Listed))]);
    let scope = scope_for(&route);
    let claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    let overlay = CapabilityOverlay::new();
    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();
    script.demonstrate_all();

    let first = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();

    assert_eq!(first.cache, CacheUse::Measured);
    assert_eq!(first.samples_sent, 3);
    assert_eq!(first.record.confidence, Confidence::Medium);
    assert_ne!(first.record.confidence, Confidence::High);
    assert_eq!(
        first.record.provenance.source,
        EvidenceSource::LocallyMeasured
    );
    assert_eq!(first.record.provenance.method, "capability-probe");
    assert_eq!(
        first
            .record
            .findings
            .iter()
            .map(|finding| finding.behavior)
            .collect::<Vec<_>>(),
        vec![
            ProbeBehavior::ToolCalling,
            ProbeBehavior::Reasoning,
            ProbeBehavior::Schema,
        ]
    );
    assert!(
        first
            .record
            .findings
            .iter()
            .all(|finding| { finding.result == BehaviorResult::Demonstrated })
    );
    assert_eq!(script.calls.len(), 3);
    assert!(script.calls.iter().all(|call| {
        call.route == route && call.max_input_tokens == 64 && call.max_output_tokens == 32
    }));
    assert!(overlay.observed(&route).is_none());
    assert_eq!(
        overlay.support(&route, Capability::ToolCalls),
        CapabilitySupport::Unobserved
    );
    assert_eq!(probes.cached(&route), Some(&first.record));
    assert_eq!(probes.funds().remaining_pico_usd(), None);

    clock.advance(Duration::from_secs(59)).unwrap();
    let cached = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(cached.cache, CacheUse::Cached);
    assert_eq!(cached.samples_sent, 0);
    assert_eq!(cached.record, first.record);
    assert_eq!(script.calls.len(), 3);

    clock.advance(Duration::from_secs(1)).unwrap();
    script.demonstrate_all();
    let again = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(again.cache, CacheUse::Measured);
    assert_eq!(again.samples_sent, 3);
    assert_eq!(again.record.probed_at, stamp(&clock));
    assert_eq!(script.calls.len(), 6);
}

#[test]
fn free_only_refuses_paid_unknown_and_missing_entitlement() {
    let now = at(1_000);
    let openrouter = account("0000000000a1");
    let paid = identity(
        "openrouter",
        openrouter,
        "google",
        "author/paid",
        "catalog-1",
    );
    let unknown = identity(
        "openrouter",
        openrouter,
        "google",
        "author/unknown",
        "catalog-1",
    );
    let missing = identity(
        "openrouter",
        openrouter,
        "google",
        "author/missing",
        "catalog-1",
    );
    let derived = identity(
        "openrouter",
        openrouter,
        "google",
        "author/derived",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        paid.clone(),
        None,
        provider_prices(vec![
            quote(PriceUnit::InputToken, 20),
            quote(PriceUnit::OutputToken, 40),
        ]),
        10,
    );
    record_at(
        &mut registry,
        unknown.clone(),
        None,
        Fact::Unknown {
            provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
        },
        11,
    );
    record_at(
        &mut registry,
        missing.clone(),
        None,
        provider_prices(zero_token_prices()),
        12,
    );
    record_at(
        &mut registry,
        derived.clone(),
        None,
        Fact::Known {
            value: zero_token_prices(),
            provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 10),
        },
        13,
    );
    let history = publish(&[
        (&paid, Some(ModelAvailability::Listed)),
        (&unknown, Some(ModelAvailability::Listed)),
        (&missing, Some(ModelAvailability::Listed)),
        (&derived, Some(ModelAvailability::Listed)),
    ]);
    let scope = scope_for(&paid);
    let labeled = inputs(included("allowance"), Promotion::None, Some(":free"));
    let missing_inputs = inputs(AccountEntitlement::Missing, Promotion::None, Some(":free"));
    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();
    let cases = [
        (&paid, Some(&labeled), FreeDenial::PayablePrice),
        (&unknown, Some(&labeled), FreeDenial::UnknownPrice),
        (
            &missing,
            Some(&missing_inputs),
            FreeDenial::MissingEntitlement,
        ),
        (&derived, Some(&labeled), FreeDenial::UnknownPrice),
        (&missing, None, FreeDenial::MissingEntitlement),
    ];

    for (route, claim, denial) in cases {
        let error = probes
            .probe(
                route,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, now),
                    inputs: claim,
                },
                &mut script,
            )
            .unwrap_err();
        assert_eq!(
            error,
            ProbeError::Denied(ProbeDenial::NotAuthorized(denial))
        );
        assert!(probes.cached(route).is_none());
    }
    assert!(script.calls.is_empty());
}

#[test]
fn budget_does_not_authorize_unknown_or_unmodeled_prices() {
    let now = at(1_000);
    let openrouter = account("0000000000a1");
    let payable = identity(
        "openrouter",
        openrouter,
        "google",
        "author/payable",
        "catalog-1",
    );
    let unknown = identity(
        "openrouter",
        openrouter,
        "google",
        "author/unknown",
        "catalog-1",
    );
    let missing = identity(
        "openrouter",
        openrouter,
        "google",
        "author/missing",
        "catalog-1",
    );
    let image = identity(
        "openrouter",
        openrouter,
        "google",
        "author/image",
        "catalog-1",
    );
    let partial = identity(
        "openrouter",
        openrouter,
        "google",
        "author/partial",
        "catalog-1",
    );
    let expired = identity(
        "openrouter",
        openrouter,
        "google",
        "author/expired",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    let payable_quotes = vec![
        quote(PriceUnit::InputToken, 10),
        quote(PriceUnit::OutputToken, 20),
        quote(PriceUnit::Request, 5),
    ];
    record_at(
        &mut registry,
        payable.clone(),
        None,
        provider_prices(payable_quotes),
        10,
    );
    record_at(&mut registry, unknown.clone(), None, Fact::Absent, 11);
    record_at(
        &mut registry,
        missing.clone(),
        None,
        provider_prices(zero_token_prices()),
        12,
    );
    record_at(
        &mut registry,
        image.clone(),
        None,
        provider_prices(vec![
            quote(PriceUnit::InputToken, 0),
            quote(PriceUnit::OutputToken, 0),
            quote(PriceUnit::Image, 1),
        ]),
        13,
    );
    record_at(
        &mut registry,
        partial.clone(),
        None,
        provider_prices(vec![quote(PriceUnit::OutputToken, 20)]),
        14,
    );
    record_at(
        &mut registry,
        expired.clone(),
        None,
        provider_prices(zero_token_prices()),
        15,
    );
    let history = publish(&[
        (&payable, Some(ModelAvailability::Listed)),
        (&unknown, Some(ModelAvailability::Listed)),
        (&missing, Some(ModelAvailability::Listed)),
        (&image, Some(ModelAvailability::Listed)),
        (&partial, Some(ModelAvailability::Listed)),
        (&expired, Some(ModelAvailability::Listed)),
    ]);
    let scope = scope_for(&payable);
    let claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    let missing_inputs = inputs(AccountEntitlement::Missing, Promotion::None, Some(":free"));
    let expired_inputs = inputs(
        included("allowance"),
        Promotion::Until {
            name: "free-weekend".into(),
            expires_at: now,
        },
        Some(":free"),
    );
    let mut probes = CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted(u64::MAX));
    let mut script = Script::new();

    let without_opt_in = probes
        .probe(
            &payable,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, now),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap_err();
    assert_eq!(
        without_opt_in,
        ProbeError::Denied(ProbeDenial::FundsOptInRequired {
            cause: FreeDenial::PayablePrice,
        })
    );

    let mut probes =
        CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted_opt_in(u64::MAX));
    let denied = [
        (
            &payable,
            Some(&missing_inputs),
            ProbeDenial::NotAuthorized(FreeDenial::MissingEntitlement),
        ),
        (
            &payable,
            Some(&expired_inputs),
            ProbeDenial::NotAuthorized(FreeDenial::ExpiredPromotion),
        ),
        (
            &unknown,
            Some(&claim),
            ProbeDenial::NotAuthorized(FreeDenial::UnknownPrice),
        ),
        (
            &missing,
            Some(&missing_inputs),
            ProbeDenial::NotAuthorized(FreeDenial::MissingEntitlement),
        ),
        (&image, Some(&claim), ProbeDenial::UnmodeledPrice),
        (
            &partial,
            Some(&claim),
            ProbeDenial::NotAuthorized(FreeDenial::UnknownPrice),
        ),
        (
            &expired,
            Some(&expired_inputs),
            ProbeDenial::NotAuthorized(FreeDenial::ExpiredPromotion),
        ),
    ];
    for (route, inputs, denial) in denied {
        assert_eq!(
            probes
                .probe(
                    route,
                    ProbeContext {
                        catalog: catalog(&history, &scope, &registry, now),
                        inputs,
                    },
                    &mut script,
                )
                .unwrap_err(),
            ProbeError::Denied(denial)
        );
    }
    assert!(script.calls.is_empty());
    assert_eq!(probes.funds().remaining_pico_usd(), Some(u64::MAX));
}

#[test]
fn opt_in_budget_probes_a_known_price_and_cooldown_does_not_debit() {
    let mut clock = VirtualClock::default();
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "google",
        "author/payable",
        "catalog-1",
    );
    let free_route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/free",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        route.clone(),
        None,
        provider_prices(vec![
            quote(PriceUnit::InputToken, 10),
            quote(PriceUnit::OutputToken, 20),
            quote(PriceUnit::Request, 5),
        ]),
        10,
    );
    record_at(
        &mut registry,
        free_route.clone(),
        None,
        provider_prices(zero_token_prices()),
        11,
    );
    let history = publish(&[
        (&route, Some(ModelAvailability::Listed)),
        (&free_route, Some(ModelAvailability::Listed)),
    ]);
    let scope = scope_for(&route);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let per_sample = 64 * 10 + 32 * 20 + 5;
    let total = per_sample * 3;
    let mut probes =
        CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted_opt_in(total - 1));
    let mut script = Script::new();

    let short = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap_err();
    assert_eq!(
        short,
        ProbeError::Denied(ProbeDenial::BudgetExceeded {
            required_pico_usd: total,
            remaining_pico_usd: total - 1,
        })
    );
    assert!(script.calls.is_empty());
    assert_eq!(probes.funds().remaining_pico_usd(), Some(total - 1));

    let mut probes =
        CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted_opt_in(total));
    script.demonstrate_all();
    let measured = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(measured.samples_sent, 3);
    assert_eq!(measured.record.confidence, Confidence::Medium);
    assert_eq!(probes.funds().remaining_pico_usd(), Some(0));

    script.demonstrate_all();
    let cached = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(cached.cache, CacheUse::Cached);
    assert_eq!(cached.samples_sent, 0);
    assert_eq!(script.calls.len(), 3);
    assert_eq!(probes.funds().remaining_pico_usd(), Some(0));

    script.demonstrate_all();
    let free = probes
        .probe(
            &free_route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(free.samples_sent, 3);
    assert_eq!(probes.funds().remaining_pico_usd(), Some(0));
    assert_eq!(script.calls.len(), 6);

    clock.advance(Duration::from_secs(60)).unwrap();
    let expired = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap_err();
    assert_eq!(
        expired,
        ProbeError::Denied(ProbeDenial::BudgetExceeded {
            required_pico_usd: total,
            remaining_pico_usd: 0,
        })
    );
    assert_eq!(script.calls.len(), 6);
    assert_eq!(probes.funds().remaining_pico_usd(), Some(0));
}

#[test]
fn free_only_does_not_probe_paid_or_unknown_fallbacks() {
    let now = at(1_000);
    let openrouter = account("0000000000a1");
    let payer = billing("openrouter", "0000000000b1");
    let free_route = identity(
        "openrouter",
        openrouter,
        "baidu",
        "author/model:free",
        "catalog-1",
    );
    let paid_route = identity(
        "openrouter",
        openrouter,
        "google",
        "author/model",
        "catalog-1",
    );
    let unknown_route = identity(
        "openrouter",
        openrouter,
        "together",
        "author/model:promo",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        free_route.clone(),
        Some(payer.clone()),
        provider_prices(zero_token_prices()),
        10,
    );
    record_at(
        &mut registry,
        paid_route.clone(),
        Some(payer.clone()),
        provider_prices(vec![
            quote(PriceUnit::InputToken, 20),
            quote(PriceUnit::OutputToken, 40),
        ]),
        11,
    );
    record_at(
        &mut registry,
        unknown_route.clone(),
        Some(payer.clone()),
        Fact::Unknown {
            provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
        },
        12,
    );
    let history = publish(&[
        (&free_route, Some(ModelAvailability::Listed)),
        (&paid_route, Some(ModelAvailability::Listed)),
        (&unknown_route, Some(ModelAvailability::Listed)),
    ]);
    let scope = scope_for(&free_route);
    let claim = inputs(included("allowance"), Promotion::None, Some(":free"));
    let mut claims = HashMap::new();
    claims.insert(free_route.clone(), claim.clone());
    claims.insert(paid_route.clone(), claim.clone());
    claims.insert(unknown_route.clone(), claim.clone());

    let fallbacks =
        free_only_fallbacks(&history, &scope, &registry, &paid_route, &claims, now).unwrap();
    assert_eq!(
        fallbacks
            .iter()
            .map(|route| &route.identity)
            .collect::<Vec<_>>(),
        vec![&free_route]
    );
    let group = registry
        .billing_group(&payer)
        .into_iter()
        .map(|route| route.identity.clone())
        .collect::<Vec<_>>();
    assert_eq!(group.len(), 3);

    let probes = CapabilityProbes::new(policy(3, 60));
    let allowed = probes
        .allowed_routes(&catalog(&history, &scope, &registry, now), &group, &claims)
        .unwrap();
    assert_eq!(allowed, vec![free_route.clone()]);

    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();
    for route in [&paid_route, &unknown_route] {
        let error = probes
            .probe(
                route,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, now),
                    inputs: Some(&claim),
                },
                &mut script,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            ProbeError::Denied(ProbeDenial::NotAuthorized(_))
        ));
    }
    assert!(script.calls.is_empty());

    script.demonstrate_all();
    let report = probes
        .probe(
            &free_route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, now),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(report.samples_sent, 3);
    assert!(script.calls.iter().all(|call| call.route == free_route));
}

#[test]
fn probe_does_not_replace_provider_or_original_capability() {
    let now = at(1_000);
    let openrouter = account("0000000000a1");
    let provider_route = identity(
        "openrouter",
        openrouter,
        "baidu",
        "author/provider",
        "catalog-1",
    );
    let unknown_route = identity(
        "openrouter",
        openrouter,
        "baidu",
        "author/unknown-cap",
        "catalog-1",
    );
    let derived_route = identity(
        "openrouter",
        openrouter,
        "baidu",
        "author/derived-cap",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    for (offset, route) in [
        (10, &provider_route),
        (11, &unknown_route),
        (12, &derived_route),
    ] {
        record_at(
            &mut registry,
            route.clone(),
            None,
            provider_prices(zero_token_prices()),
            offset,
        );
    }
    let history = publish(&[
        (&provider_route, Some(ModelAvailability::Listed)),
        (&unknown_route, Some(ModelAvailability::Listed)),
        (&derived_route, Some(ModelAvailability::Listed)),
    ]);
    let scope = scope_for(&provider_route);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let mut overlay = CapabilityOverlay::new();
    overlay
        .observe(CapabilityStatement {
            identity: provider_route.clone(),
            supported: Some(vec![Capability::ToolCalls]),
            provenance: provenance(EvidenceSource::ProviderReported, "models", 10),
            owner: CapabilityOwner::Provider,
        })
        .unwrap();
    overlay
        .apply_override(provider_route.clone(), vec![Capability::ToolCalls])
        .unwrap();
    overlay
        .observe(CapabilityStatement {
            identity: unknown_route.clone(),
            supported: None,
            provenance: provenance(EvidenceSource::ProviderReported, "models", 10),
            owner: CapabilityOwner::Provider,
        })
        .unwrap();
    overlay
        .observe(CapabilityStatement {
            identity: derived_route.clone(),
            supported: Some(vec![Capability::StructuredOutput]),
            provenance: provenance(EvidenceSource::LocallyDerived, "catalog-hint", 10),
            owner: CapabilityOwner::Harness,
        })
        .unwrap();
    overlay
        .apply_override(derived_route.clone(), vec![Capability::StructuredOutput])
        .unwrap();
    let provider_original = overlay.observed(&provider_route).unwrap().clone();
    let provider_selection = overlay.user_override(&provider_route).cloned();
    let unknown_original = overlay.observed(&unknown_route).unwrap().clone();
    let derived_original = overlay.observed(&derived_route).unwrap().clone();
    let derived_selection = overlay.user_override(&derived_route).cloned();

    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();
    script.push(Ok(SampleOutcome::Unavailable));
    script.push(Ok(SampleOutcome::Demonstrated));
    script.push(Ok(SampleOutcome::Demonstrated));
    let provider_report = probes
        .probe(
            &provider_route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, now),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    script.demonstrate_all();
    let unknown_report = probes
        .probe(
            &unknown_route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, now),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    script.push(Ok(SampleOutcome::Demonstrated));
    script.push(Ok(SampleOutcome::Demonstrated));
    script.push(Ok(SampleOutcome::Unavailable));
    let derived_report = probes
        .probe(
            &derived_route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, now),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();

    assert_eq!(overlay.observed(&provider_route), Some(&provider_original));
    assert_eq!(
        overlay.user_override(&provider_route),
        provider_selection.as_ref()
    );
    assert_eq!(
        overlay.support(&provider_route, Capability::ToolCalls),
        CapabilitySupport::Supported
    );
    assert_eq!(
        overlay.support(&provider_route, Capability::StructuredOutput),
        CapabilitySupport::Unsupported
    );
    assert_eq!(
        provider_report.record.findings[0].result,
        BehaviorResult::Unavailable
    );
    assert_eq!(
        provider_report.record.findings[2].result,
        BehaviorResult::Demonstrated
    );
    assert_eq!(provider_report.record.confidence, Confidence::Medium);
    assert_eq!(
        provider_report.record.provenance.source,
        EvidenceSource::LocallyMeasured
    );

    assert_eq!(overlay.observed(&unknown_route), Some(&unknown_original));
    assert_eq!(
        overlay.support(&unknown_route, Capability::ToolCalls),
        CapabilitySupport::Unknown
    );
    assert_eq!(
        unknown_report.record.findings[0].result,
        BehaviorResult::Demonstrated
    );
    assert!(overlay.user_override(&unknown_route).is_none());

    assert_eq!(overlay.observed(&derived_route), Some(&derived_original));
    assert_eq!(
        overlay.user_override(&derived_route),
        derived_selection.as_ref()
    );
    assert_eq!(
        overlay.support(&derived_route, Capability::StructuredOutput),
        CapabilitySupport::Supported
    );
    assert_eq!(
        derived_report.record.findings[2].result,
        BehaviorResult::Unavailable
    );
    assert_eq!(derived_report.record.confidence, Confidence::Medium);
}

#[test]
fn removed_or_unavailable_model_is_not_probed() {
    let now = at(1_000);
    let listed = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/listed",
        "catalog-1",
    );
    let gone = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/removed",
        "catalog-1",
    );
    let unavailable = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/unavailable",
        "catalog-1",
    );
    let other_account = identity(
        "openrouter",
        account("0000000000a2"),
        "baidu",
        "author/listed",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    for (offset, route) in [
        (10, &listed),
        (11, &gone),
        (12, &unavailable),
        (13, &other_account),
    ] {
        record_at(
            &mut registry,
            route.clone(),
            None,
            provider_prices(zero_token_prices()),
            offset,
        );
    }
    let history = publish(&[
        (&listed, Some(ModelAvailability::Listed)),
        (&unavailable, Some(ModelAvailability::Unavailable)),
    ]);
    let scope = scope_for(&listed);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();

    assert_eq!(
        probes
            .probe(
                &gone,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, now),
                    inputs: Some(&claim),
                },
                &mut script,
            )
            .unwrap_err(),
        ProbeError::Denied(ProbeDenial::Catalog(DispatchDenial::Removed))
    );
    assert_eq!(
        probes
            .probe(
                &unavailable,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, now),
                    inputs: Some(&claim),
                },
                &mut script,
            )
            .unwrap_err(),
        ProbeError::Denied(ProbeDenial::Catalog(DispatchDenial::Unavailable))
    );
    assert_eq!(
        probes
            .probe(
                &other_account,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, now),
                    inputs: Some(&claim),
                },
                &mut script,
            )
            .unwrap_err(),
        ProbeError::Denied(ProbeDenial::ScopeMismatch)
    );
    assert!(script.calls.is_empty());
}

#[test]
fn sample_cap_bounds_requests_and_lowers_confidence() {
    let cooldown = Duration::from_secs(60);
    assert_eq!(
        ProbePolicy::try_new(0, cooldown, 64, 32),
        Err(ProbePolicyError::SampleCap)
    );
    assert_eq!(
        ProbePolicy::try_new(4, cooldown, 64, 32),
        Err(ProbePolicyError::SampleCap)
    );
    assert_eq!(
        ProbePolicy::try_new(3, Duration::ZERO, 64, 32),
        Err(ProbePolicyError::Cooldown)
    );
    assert_eq!(
        ProbePolicy::try_new(3, Duration::from_millis(u64::MAX), 1, 1),
        Err(ProbePolicyError::Cooldown)
    );
    assert_eq!(
        ProbePolicy::try_new(3, cooldown, 0, 32),
        Err(ProbePolicyError::TokenCap)
    );
    assert_eq!(
        ProbePolicy::try_new(3, cooldown, 64, 257),
        Err(ProbePolicyError::TokenCap)
    );
    let cheap = ProbePolicy::cheap();
    assert_eq!(cheap.max_samples(), ProbePolicy::SAMPLE_CAP);
    assert_eq!(cheap.cooldown(), ProbePolicy::DEFAULT_COOLDOWN);
    assert!(cheap.max_input_tokens() <= ProbePolicy::TOKEN_CAP);
    assert!(cheap.max_output_tokens() <= ProbePolicy::TOKEN_CAP);

    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "baidu",
        "author/model:free",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        route.clone(),
        None,
        provider_prices(zero_token_prices()),
        10,
    );
    let history = publish(&[(&route, Some(ModelAvailability::Listed))]);
    let scope = scope_for(&route);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let mut probes = CapabilityProbes::new(policy(1, 60));
    let mut script = Script::new();
    script.push(Err(SampleFault::NotSent));
    assert_eq!(
        probes
            .probe(
                &route,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, at(1_000)),
                    inputs: Some(&claim),
                },
                &mut script,
            )
            .unwrap_err(),
        ProbeError::Sampler(SampleFault::NotSent)
    );
    assert!(probes.cached(&route).is_none());

    script.push(Ok(SampleOutcome::Demonstrated));
    let report = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, at(1_000)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(report.samples_sent, 1);
    assert_eq!(report.record.confidence, Confidence::Low);
    assert_eq!(
        report
            .record
            .findings
            .iter()
            .map(|finding| (finding.behavior, finding.result))
            .collect::<Vec<_>>(),
        vec![
            (ProbeBehavior::ToolCalling, BehaviorResult::Demonstrated),
            (ProbeBehavior::Reasoning, BehaviorResult::NotSampled),
            (ProbeBehavior::Schema, BehaviorResult::NotSampled),
        ]
    );
    assert_eq!(script.calls.len(), 2);
    assert_eq!(script.calls[1].behavior, ProbeBehavior::ToolCalling);
}

#[test]
fn newer_revision_does_not_reuse_the_probe_cache() {
    let clock = VirtualClock::default();
    let openrouter = account("0000000000a1");
    let first = identity(
        "openrouter",
        openrouter,
        "baidu",
        "author/model:free",
        "catalog-1",
    );
    let second = identity(
        "openrouter",
        openrouter,
        "baidu",
        "author/model:free",
        "catalog-2",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        first.clone(),
        None,
        provider_prices(zero_token_prices()),
        10,
    );
    let history = publish(&[(&first, Some(ModelAvailability::Listed))]);
    let scope = scope_for(&first);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();
    script.demonstrate_all();
    let first_report = probes
        .probe(
            &first,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    record_at(
        &mut registry,
        second.clone(),
        None,
        provider_prices(zero_token_prices()),
        11,
    );
    script.demonstrate_all();
    let second_report = probes
        .probe(
            &second,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    let cached = probes
        .probe(
            &first,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();

    assert_eq!(first_report.samples_sent, 3);
    assert_eq!(second_report.samples_sent, 3);
    assert_ne!(first_report.record.identity, second_report.record.identity);
    assert_eq!(cached.cache, CacheUse::Cached);
    assert_eq!(cached.record, first_report.record);
    assert_eq!(script.calls.len(), 6);
    assert_eq!(probes.cached(&second), Some(&second_report.record));
}

#[test]
fn billed_zero_price_requires_opt_in_and_attempted_spend_is_cached() {
    let clock = VirtualClock::default();
    let billed = identity(
        "openrouter",
        account("0000000000a1"),
        "google",
        "author/billed-zero",
        "catalog-1",
    );
    let payable = identity(
        "openrouter",
        account("0000000000a1"),
        "google",
        "author/payable",
        "catalog-1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        billed.clone(),
        None,
        provider_prices(zero_token_prices()),
        10,
    );
    record_at(
        &mut registry,
        payable.clone(),
        None,
        provider_prices(vec![
            quote(PriceUnit::InputToken, 10),
            quote(PriceUnit::OutputToken, 20),
            quote(PriceUnit::Request, 5),
        ]),
        11,
    );
    let history = publish(&[
        (&billed, Some(ModelAvailability::Listed)),
        (&payable, Some(ModelAvailability::Listed)),
    ]);
    let scope = scope_for(&billed);
    let billed_inputs = inputs(
        AccountEntitlement::Observed {
            kind: EntitlementKind::Billed,
            provenance: provenance(EvidenceSource::ProviderReported, "key", 20),
        },
        Promotion::None,
        None,
    );
    let included_inputs = inputs(included("allowance"), Promotion::None, None);
    let mut script = Script::new();
    let mut probes = CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted(0));
    assert_eq!(
        probes
            .probe(
                &billed,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                    inputs: Some(&billed_inputs),
                },
                &mut script,
            )
            .unwrap_err(),
        ProbeError::Denied(ProbeDenial::FundsOptInRequired {
            cause: FreeDenial::BilledUsage,
        })
    );

    let mut probes = CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted_opt_in(0));
    assert_eq!(
        probes
            .probe(
                &billed,
                ProbeContext {
                    catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                    inputs: Some(&billed_inputs),
                },
                &mut script,
            )
            .unwrap_err(),
        ProbeError::Denied(ProbeDenial::NotAuthorized(FreeDenial::BilledUsage))
    );
    assert_eq!(probes.funds().remaining_pico_usd(), Some(0));
    assert!(script.calls.is_empty());

    let per_sample = 64 * 10 + 32 * 20 + 5;
    let mut probes =
        CapabilityProbes::with_funds(policy(3, 60), ProbeFunds::budgeted_opt_in(per_sample * 3));
    script.push(Err(SampleFault::Attempted));
    let attempted = probes
        .probe(
            &payable,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&included_inputs),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(attempted.samples_sent, 1);
    assert_eq!(attempted.record.confidence, Confidence::Low);
    assert_eq!(
        attempted.record.findings[0].result,
        BehaviorResult::Inconclusive
    );
    assert_eq!(
        probes.funds().remaining_pico_usd(),
        Some(per_sample * 3 - per_sample)
    );

    let cached = probes
        .probe(
            &payable,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, stamp(&clock)),
                inputs: Some(&included_inputs),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(cached.cache, CacheUse::Cached);
    assert_eq!(cached.samples_sent, 0);
    assert_eq!(script.calls.len(), 1);
    assert_eq!(
        probes.funds().remaining_pico_usd(),
        Some(per_sample * 3 - per_sample)
    );
}

#[test]
fn removing_a_route_after_one_sample_stops_the_probe_batch() {
    struct RemoveOnFirst<'a> {
        history: &'a CatalogHistory,
        scope: CatalogScope,
    }
    impl CapabilitySampler for RemoveOnFirst<'_> {
        fn sample(&mut self, _: &SampleRequest) -> Result<SampleOutcome, SampleFault> {
            let previous = self.history.pin(&self.scope).unwrap().snapshot().clone();
            assert_eq!(previous.models.len(), 1);
            let mut empty = previous.clone();
            empty.models.clear();
            assert!(matches!(
                self.history
                    .publish(&self.scope, empty, Some(previous))
                    .unwrap(),
                PublishOutcome::Published(_)
            ));
            Ok(SampleOutcome::Demonstrated)
        }
    }
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "upstream",
        "author/free",
        "v1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        route.clone(),
        None,
        provider_prices(zero_token_prices()),
        10,
    );
    let history = publish(&[(&route, Some(ModelAvailability::Listed))]);
    let scope = scope_for(&route);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let report = CapabilityProbes::new(policy(3, 60))
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, at(1000)),
                inputs: Some(&claim),
            },
            &mut RemoveOnFirst {
                history: &history,
                scope: scope.clone(),
            },
        )
        .unwrap();
    assert_eq!(report.samples_sent, 1);
    assert_eq!(report.record.confidence, Confidence::Low);
}

#[test]
fn probe_rejects_scope_mismatch_before_reading_cache_and_handles_clock_rollback() {
    let route = identity(
        "openrouter",
        account("0000000000a1"),
        "upstream",
        "author/free",
        "v1",
    );
    let mut registry = arma_intelligence::IdentityRegistry::new();
    record_at(
        &mut registry,
        route.clone(),
        None,
        provider_prices(zero_token_prices()),
        10,
    );
    let history = publish(&[(&route, Some(ModelAvailability::Listed))]);
    let scope = scope_for(&route);
    let claim = inputs(included("allowance"), Promotion::None, None);
    let mut probes = CapabilityProbes::new(policy(3, 60));
    let mut script = Script::new();
    script.demonstrate_all();

    let first = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, at(1_000)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(first.cache, CacheUse::Measured);

    // Mismatched scope must fail closed BEFORE reading cached record.
    let foreign_scope = CatalogScope {
        provider_id: route.provider_id.clone(),
        account_id: account("0000000000ff"),
        partition: "default".into(),
    };
    let err = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &foreign_scope, &registry, at(1_005)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap_err();
    assert_eq!(err, ProbeError::Denied(ProbeDenial::ScopeMismatch));

    // Clock rollback (now < probed_at) must not serve stale/future cache.
    script.demonstrate_all();
    let rolled_back = probes
        .probe(
            &route,
            ProbeContext {
                catalog: catalog(&history, &scope, &registry, at(500)),
                inputs: Some(&claim),
            },
            &mut script,
        )
        .unwrap();
    assert_eq!(rolled_back.cache, CacheUse::Measured);
    assert_eq!(rolled_back.samples_sent, 3);
    assert_eq!(rolled_back.record.probed_at, at(500));
}
