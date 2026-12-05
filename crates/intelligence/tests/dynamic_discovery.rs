//! Gate P07.11. One virtual-clock simulation drives the catalog refresh
//! scheduler, catalog history, free-only classifier, and status projection.
//! It does not sleep, use the network, or run inference.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Duration,
};

use arma_domain::{
    BillingAccountId, BillingIdentity, CatalogSnapshot, EvidenceSource, ModelAvailability,
    ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit, Provenance, ProviderAccountId,
    ProviderId, UtcTimestamp,
};
use arma_intelligence::{
    AccountEntitlement, CacheValidator, CatalogHistory, CatalogRefreshScheduler, CatalogRevision,
    CatalogScope, CircuitState, DispatchDecision, DispatchDenial, Eligibility, EntitlementKind,
    Fact, FetchBody, FetchEffect, FetchFault, FetchRequest, FreeDenial, FreeInputs,
    FreeOnlyDecision, FreeOnlyDenial, HealthFreshness, HealthPolicy, HealthTelemetry,
    IdentityRegistry, Promotion, PublishOutcome, RefreshPolicy, RefreshReport, RefreshTrigger,
    RouteIdentity, RouteObservation, RouteOutcome, RouteStatus, StatusProjection, UpstreamId,
    admit_free_only, classify_free, free_only_fallbacks,
};
use arma_providers::fake::VirtualClock;

const LEAVING: &str = "author/leaving";
const ARRIVING: &str = "author/arriving";
const BECOMING_PAID: &str = "author/becoming-paid";
const BECOMING_FREE: &str = "author/becoming-free";
const ENTITLED: &str = "author/entitled";
const PROMO: &str = "author/promo";
const UNKNOWN_PRICE: &str = "author/unknown-price";
const UNKNOWN_PROMO: &str = "author/unknown-promo";
const LABEL_ONLY: &str = "author/label-only";
const NEVER_LISTED: &str = "author/never-listed";
const FREE_ALIAS: &str = "google/gemma-4-26b-a4b-it:free";
const PAID_SIBLING: &str = "google/gemma-4-26b-a4b-it";

const PROMO_EXPIRES_AT_MS: i64 = 20_000;

struct World {
    clock: VirtualClock,
    scheduler: CatalogRefreshScheduler,
    history: CatalogHistory,
    registry: IdentityRegistry,
    health: HealthTelemetry,
    projection: StatusProjection,
    scope: CatalogScope,
    payer: BillingIdentity,
    routes: BTreeMap<String, RouteIdentity>,
    billing: BTreeSet<String>,
    claims: HashMap<RouteIdentity, FreeInputs>,
    catalog: Vec<ModelDescriptor>,
    calls: Cell<usize>,
    validators: RefCell<Vec<Option<String>>>,
}

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn stamp(clock: &VirtualClock) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(i64::try_from(clock.elapsed().as_millis()).unwrap())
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

fn names(models: &[&str]) -> BTreeSet<String> {
    models.iter().map(|model| (*model).to_owned()).collect()
}

fn route(account_id: ProviderAccountId, upstream: &str, model: &str) -> RouteIdentity {
    RouteIdentity {
        provider_id: ProviderId("openrouter".into()),
        account_id,
        upstream: UpstreamId(upstream.into()),
        model_id: ModelId(model.into()),
        revision: CatalogRevision("catalog-1".into()),
    }
}

fn descriptor(
    identity: &RouteIdentity,
    prices: Option<Vec<PriceQuote>>,
    observed_at: i64,
) -> ModelDescriptor {
    ModelDescriptor {
        route: ModelRoute {
            provider_id: identity.provider_id.clone(),
            account_id: identity.account_id,
            model_id: identity.model_id.clone(),
        },
        display_name: Some(identity.model_id.0.clone()),
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: None,
        reasoning: None,
        prices,
        availability: Some(ModelAvailability::Listed),
        provenance: Some(provenance(
            EvidenceSource::ProviderReported,
            "catalog-snapshot",
            observed_at,
        )),
    }
}

fn included(label: &str, promotion: Promotion) -> FreeInputs {
    FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Included,
            provenance: provenance(EvidenceSource::ProviderReported, "allowance", 0),
        },
        promotion,
        free_label: Some(label.into()),
    }
}

fn derived_free_label() -> Fact<Eligibility> {
    Fact::Known {
        value: Eligibility::Eligible,
        provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 0),
    }
}

impl World {
    fn new() -> Self {
        let account_id = account("000000000711");
        let scope = CatalogScope {
            provider_id: ProviderId("openrouter".into()),
            account_id,
            partition: "free-catalog".into(),
        };
        let payer = BillingIdentity {
            provider_id: ProviderId("openrouter".into()),
            account_id: billing_account("0000000007b1"),
        };
        let mut routes = BTreeMap::new();
        for (upstream, model) in [
            ("nvidia", LEAVING),
            ("nvidia", ARRIVING),
            ("nvidia", BECOMING_PAID),
            ("google", BECOMING_FREE),
            ("nvidia", ENTITLED),
            ("nvidia", PROMO),
            ("together", UNKNOWN_PRICE),
            ("nvidia", UNKNOWN_PROMO),
            ("nvidia", LABEL_ONLY),
            ("nvidia", NEVER_LISTED),
            ("baidu", FREE_ALIAS),
            ("google", PAID_SIBLING),
        ] {
            routes.insert(model.to_owned(), route(account_id, upstream, model));
        }
        let billing = BTreeSet::from([FREE_ALIAS.to_owned(), PAID_SIBLING.to_owned()]);
        let scheduler = CatalogRefreshScheduler::try_new(RefreshPolicy {
            interval: Duration::from_secs(60),
            max_jitter: Duration::ZERO,
            initial_backoff: Duration::from_secs(5),
            max_backoff: Duration::from_secs(20),
            multiplier: 2,
        })
        .unwrap();
        let health = HealthTelemetry::new(
            HealthPolicy::try_new(
                Duration::from_secs(60),
                Duration::from_secs(5),
                Duration::from_secs(30),
                2,
                1,
            )
            .unwrap(),
        );
        Self {
            clock: VirtualClock::default(),
            scheduler,
            history: CatalogHistory::new(),
            registry: IdentityRegistry::new(),
            health,
            projection: StatusProjection::new(scope.clone()),
            scope,
            payer,
            routes,
            billing,
            claims: HashMap::new(),
            catalog: Vec::new(),
            calls: Cell::new(0),
            validators: RefCell::new(Vec::new()),
        }
    }

    fn identity(&self, model: &str) -> RouteIdentity {
        self.routes.get(model).expect("route").clone()
    }

    fn watch(&mut self, model: &str, inputs: FreeInputs) {
        let identity = self.identity(model);
        self.projection
            .watch(identity.clone(), inputs.clone())
            .unwrap();
        self.claims.insert(identity, inputs);
    }

    fn advance(&mut self, duration: Duration) -> UtcTimestamp {
        self.clock.advance(duration).unwrap();
        stamp(&self.clock)
    }

    fn now(&self) -> UtcTimestamp {
        stamp(&self.clock)
    }

    fn snapshot_from(&self, models: &[ModelDescriptor]) -> CatalogSnapshot {
        CatalogSnapshot {
            account_id: self.scope.account_id,
            provider_id: self.scope.provider_id.clone(),
            models: models.to_vec(),
        }
    }

    fn refresh(
        &self,
        trigger: RefreshTrigger,
        result: Result<FetchBody, FetchFault>,
    ) -> RefreshReport {
        let mut once = Some(result);
        let calls = &self.calls;
        let validators = &self.validators;
        self.scheduler
            .refresh(
                &self.scope,
                trigger,
                self.clock.elapsed(),
                &mut |request: &FetchRequest| {
                    calls.set(calls.get() + 1);
                    validators.borrow_mut().push(
                        request
                            .validator
                            .as_ref()
                            .map(|tag| tag.as_str().to_owned()),
                    );
                    once.take().expect("one catalog read")
                },
            )
            .unwrap()
    }

    fn publish(&mut self, trigger: RefreshTrigger, etag: &str) -> PublishOutcome {
        let snapshot = self.snapshot_from(&self.catalog);
        let effect = self.refresh(
            trigger,
            Ok(FetchBody::Modified {
                snapshot,
                validator: Some(CacheValidator::new(etag).unwrap()),
            }),
        );
        let RefreshReport::Fetched(effect) = effect else {
            panic!("catalog read should settle");
        };
        let FetchEffect::Stored { .. } = &effect else {
            panic!("modified catalog should replace the stored body");
        };
        let held = self.scheduler.current(&self.scope).unwrap();
        let outcome = self
            .history
            .record_refresh(&self.scope, &held, &effect)
            .unwrap()
            .expect("stored catalog publishes");
        if let PublishOutcome::Published(_) = &outcome {
            self.apply_prices(&held.snapshot);
        }
        outcome
    }

    fn apply_prices(&mut self, snapshot: &CatalogSnapshot) {
        for model in &snapshot.models {
            let identity = self.identity(&model.route.model_id.0);
            let provenance = model
                .provenance
                .clone()
                .expect("published price carries provenance");
            assert_eq!(provenance.source, EvidenceSource::ProviderReported);
            let pricing = if let Some(quotes) = &model.prices {
                Fact::Known {
                    value: quotes.clone(),
                    provenance,
                }
            } else {
                Fact::Unknown { provenance }
            };
            let first = self.registry.get(&identity).is_none();
            let eligibility = if first {
                derived_free_label()
            } else {
                Fact::Absent
            };
            let billing = self
                .billing
                .contains(&identity.model_id.0)
                .then(|| self.payer.clone());
            self.registry
                .observe(RouteObservation {
                    identity,
                    billing,
                    latency: Fact::Absent,
                    pricing,
                    eligibility,
                    observed_at: model.provenance.as_ref().expect("provenance").observed_at,
                })
                .unwrap();
        }
    }

    fn query(&self, model: &str) -> RouteStatus {
        let identity = self.identity(model);
        self.projection
            .query(
                &self.history,
                &self.registry,
                &self.health,
                &identity,
                self.now(),
            )
            .unwrap()
    }

    fn sync(&mut self) {
        self.projection
            .sync(&self.history, &self.registry, &self.health, self.now())
            .unwrap();
    }

    /// Free selection is catalog presence plus [`classify_free`]. A free label,
    /// a derived eligibility fact, and health do not add a route.
    fn selected(&self) -> BTreeSet<String> {
        let now = self.now();
        let mut selected = BTreeSet::new();
        for (identity, inputs) in &self.claims {
            let status = self
                .projection
                .query(&self.history, &self.registry, &self.health, identity, now)
                .unwrap();
            let decision = admit_free_only(
                &self.history,
                &self.scope,
                &self.registry,
                identity,
                Some(inputs),
                now,
            )
            .unwrap();
            assert_eq!(status.free, decision);
            if matches!(status.catalog, DispatchDecision::Eligible { .. }) {
                let classified = classify_free(
                    self.registry
                        .get(identity)
                        .and_then(|route| route.pricing.as_ref()),
                    Some(inputs),
                    now,
                );
                assert_eq!(status.is_free(), classified.is_free());
                assert_eq!(classified.free_label.as_deref(), Some("free"));
            } else {
                assert!(!status.is_free());
            }
            if status.is_free() {
                selected.insert(identity.model_id.0.clone());
            }
        }
        selected
    }

    fn denial(&self, model: &str) -> FreeOnlyDenial {
        match self.query(model).free {
            FreeOnlyDecision::Deny { reason, .. } => reason,
            FreeOnlyDecision::Admit { version } => {
                panic!("{model} was admitted at version {}", version.get())
            }
        }
    }

    fn amounts(&self, model: &str) -> Option<Vec<u64>> {
        self.registry
            .get(&self.identity(model))
            .and_then(|route| route.pricing.as_ref())
            .and_then(|pricing| pricing.value.as_ref())
            .map(|quotes| quotes.iter().map(|quote| quote.pico_usd).collect())
    }

    fn fallbacks(&self, model: &str) -> BTreeSet<String> {
        free_only_fallbacks(
            &self.history,
            &self.scope,
            &self.registry,
            &self.identity(model),
            &self.claims,
            self.now(),
        )
        .unwrap()
        .into_iter()
        .map(|route| route.identity.model_id.0.clone())
        .collect()
    }

    fn replace_price(&mut self, model: &str, prices: Option<Vec<PriceQuote>>) {
        let observed_at = self.now();
        let descriptor = self
            .catalog
            .iter_mut()
            .find(|descriptor| descriptor.route.model_id.0 == model)
            .expect("listed model");
        descriptor.prices = prices;
        descriptor
            .provenance
            .as_mut()
            .expect("provenance")
            .observed_at = observed_at;
    }
}

#[test]
fn publication_invalidates_old_free_price_before_registry_sync() {
    let mut world = World::new();
    world.watch(BECOMING_PAID, included("free", Promotion::None));
    let route = world.identity(BECOMING_PAID);
    world.catalog = vec![descriptor(&route, Some(zero_prices()), 0)];
    assert!(matches!(
        world.publish(RefreshTrigger::Startup, "v1"),
        PublishOutcome::Published(_)
    ));
    assert!(world.query(BECOMING_PAID).is_free());
    let previous = world.snapshot_from(&world.catalog);
    world.advance(Duration::from_secs(1));
    world.replace_price(BECOMING_PAID, Some(paid_prices()));
    let update = world
        .history
        .publish(
            &world.scope,
            world.snapshot_from(&world.catalog),
            Some(previous),
        )
        .unwrap();
    assert!(matches!(update, PublishOutcome::Published(_)));
    assert_eq!(world.amounts(BECOMING_PAID), Some(vec![0, 0]));
    assert!(!world.query(BECOMING_PAID).is_free());
}

#[test]
fn dynamic_discovery_rejects_unsafe_selection() {
    let mut world = World::new();
    let promo_until = Promotion::Until {
        name: "launch".into(),
        expires_at: at(PROMO_EXPIRES_AT_MS),
    };
    world.watch(LEAVING, included("free", Promotion::None));
    world.watch(ARRIVING, included("free", Promotion::None));
    world.watch(BECOMING_PAID, included("free", Promotion::None));
    world.watch(BECOMING_FREE, included("free", Promotion::None));
    world.watch(ENTITLED, included("free", Promotion::None));
    world.watch(PROMO, included("free", promo_until));
    world.watch(UNKNOWN_PRICE, included("free", Promotion::None));
    world.watch(
        UNKNOWN_PROMO,
        included(
            "free",
            Promotion::Unknown {
                name: "intro".into(),
            },
        ),
    );
    world.watch(
        LABEL_ONLY,
        FreeInputs {
            entitlement: AccountEntitlement::Missing,
            promotion: Promotion::None,
            free_label: Some("free".into()),
        },
    );
    world.watch(NEVER_LISTED, included("free", Promotion::None));
    world.watch(FREE_ALIAS, included("free", Promotion::None));
    world.watch(PAID_SIBLING, included("free", Promotion::None));

    world.catalog = vec![
        descriptor(&world.identity(LEAVING), Some(zero_prices()), 0),
        descriptor(&world.identity(BECOMING_PAID), Some(zero_prices()), 0),
        descriptor(&world.identity(BECOMING_FREE), Some(paid_prices()), 0),
        descriptor(&world.identity(ENTITLED), Some(zero_prices()), 0),
        descriptor(&world.identity(PROMO), Some(zero_prices()), 0),
        descriptor(&world.identity(UNKNOWN_PRICE), None, 0),
        descriptor(&world.identity(UNKNOWN_PROMO), Some(zero_prices()), 0),
        descriptor(&world.identity(LABEL_ONLY), Some(zero_prices()), 0),
        descriptor(&world.identity(FREE_ALIAS), Some(zero_prices()), 0),
        descriptor(&world.identity(PAID_SIBLING), Some(paid_prices()), 0),
    ];

    let initial = world.publish(RefreshTrigger::Startup, "v1");
    let PublishOutcome::Published(initial) = initial else {
        panic!("startup catalog should publish");
    };
    assert_eq!(initial.version.get(), 1);
    assert!(initial.previous.is_none());
    assert_eq!(world.validators.borrow().as_slice(), &[None]);
    world.sync();
    let pinned = world.history.pin(&world.scope).unwrap();
    assert_eq!(pinned.version().get(), 1);

    let mut initial_free = names(&[LEAVING, BECOMING_PAID, ENTITLED, PROMO, FREE_ALIAS]);
    assert_eq!(world.selected(), initial_free);
    assert_eq!(
        world.denial(BECOMING_FREE),
        FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
    );
    assert_eq!(
        world.denial(PAID_SIBLING),
        FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
    );
    assert_eq!(
        world.denial(UNKNOWN_PRICE),
        FreeOnlyDenial::Classification(FreeDenial::UnknownPrice)
    );
    assert_eq!(
        world.denial(UNKNOWN_PROMO),
        FreeOnlyDenial::Classification(FreeDenial::UnknownPromotion)
    );
    assert_eq!(
        world.denial(LABEL_ONLY),
        FreeOnlyDenial::Classification(FreeDenial::MissingEntitlement)
    );
    assert_eq!(
        world.denial(NEVER_LISTED),
        FreeOnlyDenial::Catalog(DispatchDenial::Removed)
    );
    assert_eq!(
        world.denial(ARRIVING),
        FreeOnlyDenial::Catalog(DispatchDenial::Removed)
    );
    assert!(world.fallbacks(FREE_ALIAS).is_empty());
    assert_eq!(world.fallbacks(PAID_SIBLING), names(&[FREE_ALIAS]));
    assert_eq!(
        world
            .registry
            .get(&world.identity(PAID_SIBLING))
            .unwrap()
            .eligibility
            .as_ref()
            .and_then(|fact| fact.value),
        Some(Eligibility::Eligible)
    );

    // Rotating free list. The removed model is ineligible before selection.
    world.advance(Duration::from_secs(1));
    world
        .catalog
        .retain(|model| model.route.model_id.0 != LEAVING);
    world.catalog.push(descriptor(
        &world.identity(ARRIVING),
        Some(zero_prices()),
        1_000,
    ));
    let rotated = world.publish(RefreshTrigger::OnDemand, "v2");
    let PublishOutcome::Published(rotated) = rotated else {
        panic!("rotation should publish");
    };
    assert_eq!(rotated.version.get(), 2);
    assert_eq!(rotated.previous.unwrap().get(), 1);
    assert_eq!(model_ids(&rotated.diff.removed), names(&[LEAVING]));
    assert_eq!(model_ids(&rotated.diff.added), names(&[ARRIVING]));
    assert!(rotated.diff.changed.is_empty());
    assert!(
        pinned
            .snapshot()
            .models
            .iter()
            .any(|model| model.route.model_id.0 == LEAVING)
    );

    let removed = world.query(LEAVING);
    assert!(!removed.is_free());
    assert_eq!(
        removed.catalog,
        DispatchDecision::Ineligible {
            version: rotated.version,
            cause: DispatchDenial::Removed,
        }
    );
    assert_eq!(
        world
            .history
            .admit_dispatch(&world.scope, &ModelId(LEAVING.into()))
            .unwrap(),
        DispatchDecision::Ineligible {
            version: rotated.version,
            cause: DispatchDenial::Removed,
        }
    );
    assert!(
        world
            .amounts(LEAVING)
            .is_some_and(|amounts| amounts == [0, 0])
    );
    assert!(
        classify_free(
            world
                .registry
                .get(&world.identity(LEAVING))
                .unwrap()
                .pricing
                .as_ref(),
            Some(&included("free", Promotion::None)),
            world.now(),
        )
        .is_free()
    );
    initial_free.remove(LEAVING);
    initial_free.insert(ARRIVING.to_owned());
    assert_eq!(world.selected(), initial_free);
    world.sync();
    assert!(
        world
            .projection
            .notifications()
            .iter()
            .any(|notice| notice.route == world.identity(LEAVING) && notice.is_free_removal())
    );
    assert!(
        world
            .projection
            .notifications()
            .iter()
            .any(|notice| notice.route == world.identity(ARRIVING) && notice.is_eligible_update())
    );

    // Price change. The published provider price replaces the old one.
    world.advance(Duration::from_secs(1));
    world.replace_price(BECOMING_PAID, Some(paid_prices()));
    world.replace_price(BECOMING_FREE, Some(zero_prices()));
    let repriced = world.publish(RefreshTrigger::OnDemand, "v3");
    let PublishOutcome::Published(repriced) = repriced else {
        panic!("price change should publish");
    };
    assert_eq!(repriced.version.get(), 3);
    assert_eq!(
        model_ids(&repriced.diff.changed),
        names(&[BECOMING_FREE, BECOMING_PAID])
    );
    assert!(repriced.diff.added.is_empty());
    assert!(repriced.diff.removed.is_empty());
    assert_eq!(world.amounts(BECOMING_PAID), Some(vec![15, 60]));
    assert_eq!(world.amounts(BECOMING_FREE), Some(vec![0, 0]));
    world
        .registry
        .observe(RouteObservation {
            identity: world.identity(BECOMING_PAID),
            billing: None,
            latency: Fact::Absent,
            pricing: Fact::Known {
                value: zero_prices(),
                provenance: provenance(EvidenceSource::ProviderReported, "catalog-snapshot", 0),
            },
            eligibility: Fact::Absent,
            observed_at: at(0),
        })
        .unwrap();
    world
        .registry
        .observe(RouteObservation {
            identity: world.identity(BECOMING_PAID),
            billing: None,
            latency: Fact::Absent,
            pricing: Fact::Known {
                value: zero_prices(),
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 2_500),
            },
            eligibility: Fact::Known {
                value: Eligibility::Eligible,
                provenance: provenance(EvidenceSource::LocallyDerived, "free-label", 2_500),
            },
            observed_at: at(2_500),
        })
        .unwrap();
    assert_eq!(world.amounts(BECOMING_PAID), Some(vec![15, 60]));
    assert_eq!(
        world.denial(BECOMING_PAID),
        FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
    );
    let paid_posture = world
        .health
        .posture(
            &world.history,
            &world.scope,
            &world.identity(BECOMING_PAID),
            world.now(),
        )
        .unwrap();
    assert!(paid_posture.dispatchable);
    assert!(matches!(
        paid_posture.health.freshness,
        HealthFreshness::Missing
    ));
    assert!(!paid_posture.health.blocks());
    initial_free.remove(BECOMING_PAID);
    initial_free.insert(BECOMING_FREE.to_owned());
    assert_eq!(world.selected(), initial_free);
    assert!(world.fallbacks(FREE_ALIAS).is_empty());

    // Failed refresh: outage, then not-modified. Neither publishes.
    let free_price = world
        .registry
        .get(&world.identity(ARRIVING))
        .unwrap()
        .pricing
        .clone();
    let unknown_price = world
        .registry
        .get(&world.identity(UNKNOWN_PRICE))
        .unwrap()
        .pricing
        .clone();
    world.advance(Duration::from_secs(1));
    let outage = world.refresh(RefreshTrigger::OnDemand, Err(FetchFault::Outage));
    let RefreshReport::Fetched(outage) = outage else {
        panic!("outage should settle");
    };
    assert_eq!(
        outage,
        FetchEffect::Outage {
            attempt: 1,
            retry_at: Duration::from_secs(8),
        }
    );
    assert!(
        world
            .history
            .record_refresh(
                &world.scope,
                &world.scheduler.current(&world.scope).unwrap(),
                &outage,
            )
            .unwrap()
            .is_none()
    );
    let waiting = world.refresh(RefreshTrigger::OnDemand, Err(FetchFault::Outage));
    assert!(matches!(waiting, RefreshReport::Waiting { .. }));
    assert_eq!(world.calls.get(), 4);
    assert_eq!(world.selected(), initial_free);
    assert_eq!(world.amounts(UNKNOWN_PRICE), None);
    assert_eq!(
        world.denial(UNKNOWN_PRICE),
        FreeOnlyDenial::Classification(FreeDenial::UnknownPrice)
    );
    assert_eq!(
        world.denial(NEVER_LISTED),
        FreeOnlyDenial::Catalog(DispatchDenial::Removed)
    );

    world.advance(Duration::from_secs(5));
    let unchanged = world.refresh(
        RefreshTrigger::OnDemand,
        Ok(FetchBody::NotModified { validator: None }),
    );
    let RefreshReport::Fetched(unchanged) = unchanged else {
        panic!("not-modified should settle");
    };
    assert_eq!(unchanged, FetchEffect::Unchanged);
    assert!(
        world
            .history
            .record_refresh(
                &world.scope,
                &world.scheduler.current(&world.scope).unwrap(),
                &unchanged,
            )
            .unwrap()
            .is_none()
    );
    assert_eq!(
        world
            .history
            .versions(&world.scope)
            .unwrap()
            .iter()
            .map(|version| version.get())
            .collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(world.history.changes(&world.scope).unwrap().len(), 3);
    assert_eq!(
        world
            .registry
            .get(&world.identity(ARRIVING))
            .unwrap()
            .pricing,
        free_price
    );
    assert_eq!(
        world
            .registry
            .get(&world.identity(UNKNOWN_PRICE))
            .unwrap()
            .pricing,
        unknown_price
    );
    assert_eq!(world.selected(), initial_free);
    assert_eq!(
        world.validators.borrow().as_slice(),
        &[
            None,
            Some("v1".to_owned()),
            Some("v2".to_owned()),
            Some("v3".to_owned()),
            Some("v3".to_owned()),
        ]
    );

    // Entitlement decides. The free label stays on the route.
    world.watch(
        ENTITLED,
        FreeInputs {
            entitlement: AccountEntitlement::Observed {
                kind: EntitlementKind::Billed,
                provenance: provenance(EvidenceSource::ProviderReported, "usage", 8_000),
            },
            promotion: Promotion::None,
            free_label: Some("free".into()),
        },
    );
    assert_eq!(
        world.denial(ENTITLED),
        FreeOnlyDenial::Classification(FreeDenial::BilledUsage)
    );
    initial_free.remove(ENTITLED);
    assert_eq!(world.selected(), initial_free);
    world.watch(ENTITLED, included("free", Promotion::None));
    assert!(world.query(ENTITLED).is_free());
    initial_free.insert(ENTITLED.to_owned());
    assert_eq!(world.selected(), initial_free);

    world.watch(
        LABEL_ONLY,
        FreeInputs {
            entitlement: AccountEntitlement::Observed {
                kind: EntitlementKind::Unknown,
                provenance: provenance(EvidenceSource::ProviderReported, "usage", 8_000),
            },
            promotion: Promotion::None,
            free_label: Some("free".into()),
        },
    );
    assert_eq!(
        world.denial(LABEL_ONLY),
        FreeOnlyDenial::Classification(FreeDenial::UnknownEntitlement)
    );
    assert!(!world.selected().contains(LABEL_ONLY));

    // Open and stale health stay visible and do not make a paid route free.
    let open_at = world.now();
    let becoming_paid = world.identity(BECOMING_PAID);
    let free_alias = world.identity(FREE_ALIAS);
    let paid_sibling = world.identity(PAID_SIBLING);
    for _ in 0..2 {
        world
            .health
            .record(
                &mut world.registry,
                &becoming_paid,
                RouteOutcome::Overloaded { latency: None },
                open_at,
            )
            .unwrap();
        world
            .health
            .record(
                &mut world.registry,
                &free_alias,
                RouteOutcome::Overloaded { latency: None },
                open_at,
            )
            .unwrap();
    }
    world
        .health
        .record(
            &mut world.registry,
            &paid_sibling,
            RouteOutcome::Success { latency: None },
            open_at,
        )
        .unwrap();
    let paid_open = world.query(BECOMING_PAID);
    let free_open = world.query(FREE_ALIAS);
    let sibling_open = world.query(PAID_SIBLING);
    assert!(!paid_open.is_free());
    assert!(paid_open.health.blocks());
    assert_eq!(
        paid_open.health.circuit,
        CircuitState::Open {
            until: at(open_at.unix_millis() + 30_000)
        }
    );
    assert!(free_open.is_free());
    assert!(free_open.health.blocks());
    assert!(!sibling_open.is_free());
    assert!(sibling_open.health.is_success());
    assert_eq!(world.amounts(BECOMING_PAID), Some(vec![15, 60]));
    assert_eq!(world.selected(), initial_free);

    let stale_at = world.advance(Duration::from_secs(6));
    let paid_stale = world.query(BECOMING_PAID);
    let free_stale = world.query(FREE_ALIAS);
    let sibling_stale = world.query(PAID_SIBLING);
    assert!(!paid_stale.is_free());
    assert!(paid_stale.health.blocks());
    assert!(matches!(
        paid_stale.health.freshness,
        HealthFreshness::Stale { .. }
    ));
    assert!(free_stale.is_free());
    assert!(matches!(
        free_stale.health.freshness,
        HealthFreshness::Stale { .. }
    ));
    assert!(!sibling_stale.is_free());
    assert!(!sibling_stale.health.is_success());
    assert_eq!(
        world.denial(PAID_SIBLING),
        FreeOnlyDenial::Classification(FreeDenial::PayablePrice)
    );
    assert_eq!(world.amounts(BECOMING_PAID), Some(vec![15, 60]));
    assert_eq!(world.amounts(ARRIVING), Some(vec![0, 0]));
    assert_eq!(stale_at, at(14_000));
    assert_eq!(world.selected(), initial_free);
    assert!(world.fallbacks(FREE_ALIAS).is_empty());

    // An expired promotion is unsafe. An unknown promotion stayed unsafe.
    world.advance(Duration::from_secs(6));
    assert_eq!(world.now(), at(PROMO_EXPIRES_AT_MS));
    assert_eq!(
        world.denial(PROMO),
        FreeOnlyDenial::Classification(FreeDenial::ExpiredPromotion)
    );
    assert_eq!(
        world.denial(UNKNOWN_PROMO),
        FreeOnlyDenial::Classification(FreeDenial::UnknownPromotion)
    );
    initial_free.remove(PROMO);
    assert_eq!(world.selected(), initial_free);
    assert_eq!(world.history.versions(&world.scope).unwrap().len(), 3);
    assert_eq!(world.calls.get(), 5);
}

fn model_ids(routes: &[ModelRoute]) -> BTreeSet<String> {
    routes
        .iter()
        .map(|route| route.model_id.0.clone())
        .collect()
}
