//! P08.12 accounting and race-condition gate.
//!
//! Models coordinator admission: spend authorization first, then shared-pool
//! reservation. Covers concurrent alias stress, missing capacity, retry after
//! reopen, crash-held debits, expired free routes, and externally exhausted
//! accounts. No network.

use std::{num::NonZeroU32, sync::Barrier, thread, time::Duration};

use arma_domain::*;
use arma_intelligence::{
    AccountEntitlement, Annotated, DispatchPurpose, EntitlementKind, FreeDenial, FreeInputs,
    Promotion, RequestTokenEnvelope, SpendAuthDenial, SpendChannel, authorize_dispatch_spend,
};
use arma_store::{QuotaLedger, QuotaRoundBounds, StateDirs, StoreError};

const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);
const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(100);
const REFRESH_TTL: Duration = Duration::from_millis(50);

struct Fixture {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    billing: BillingIdentity,
    charges: Vec<QuotaCharge>,
}

impl Fixture {
    fn new(capacity: u64) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let billing = BillingIdentity {
            account_id: BillingAccountId::generate(),
            provider_id: ProviderId("upstream".into()),
        };
        let mut registry = dirs.open_user().unwrap();
        let mut ledger = dirs.open_quota_ledger().unwrap();
        let mut charges = Vec::new();
        for (name, unit) in [
            ("requests", EvidenceUnit::Requests),
            ("input", EvidenceUnit::InputTokens),
            ("output", EvidenceUnit::OutputTokens),
            ("money", EvidenceUnit::PicoUsd),
        ] {
            let bucket = ScopedQuotaBucketKey {
                scope: QuotaScope::SharedPool {
                    billing: billing.clone(),
                },
                bucket: name.into(),
            };
            registry
                .register_quota_bucket(&QuotaBucket {
                    key: bucket.clone(),
                    unit: unit.clone(),
                    reset: None,
                })
                .unwrap();
            if capacity > 0 {
                ledger
                    .set_capacity(
                        &bucket,
                        &Quantity {
                            amount: capacity,
                            unit: unit.clone(),
                        },
                        EXPIRY,
                    )
                    .unwrap();
            }
            charges.push(QuotaCharge {
                bucket,
                quantity: Quantity { amount: 1, unit },
            });
        }
        Self {
            _temp: temp,
            dirs,
            billing,
            charges,
        }
    }

    fn budget(&self) -> QuotaBudgetId {
        let id = QuotaBudgetId::generate();
        self.dirs
            .open_quota_ledger()
            .unwrap()
            .register_budget(QuotaBudget {
                id,
                parent: None,
                scope: None,
                limits: vec![],
            })
            .unwrap();
        id
    }

    fn hold(&self, budget: QuotaBudgetId, amount: u64, route: ModelRoute) -> QuotaReservation {
        let mut charges = self.charges.clone();
        for charge in &mut charges {
            charge.quantity.amount = amount;
        }
        QuotaReservation {
            id: ReservationId::generate(),
            project: ProjectId::generate(),
            attempt: AttemptId::generate(),
            round: 1,
            route,
            billing: self.billing.clone(),
            budget,
            charges,
            admission: QuotaAdmissionClass::Ordinary,
            attribution: UsageAttribution::default(),
        }
    }

    fn alias(&self, provider: &str, model: &str) -> ModelRoute {
        ModelRoute {
            provider_id: ProviderId(provider.into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(model.into()),
        }
    }
}

fn tick(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn authorize(ledger: &mut QuotaLedger, hold: &QuotaReservation) -> Result<(), StoreError> {
    ledger.authorize_round(
        hold.id,
        hold.project,
        hold.attempt,
        &hold.route,
        NonZeroU32::new(hold.round).unwrap(),
        QuotaRoundBounds {
            output_tokens: hold.charges[2].quantity.amount,
            pico_usd: hold.charges[3].quantity.amount,
        },
    )
}

fn provenance(observed: i64) -> Provenance {
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: "p08-gate".into(),
        observed_at: tick(observed),
    }
}

fn zero_prices() -> Annotated<Vec<PriceQuote>> {
    Annotated {
        value: Some(vec![
            PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 0,
            },
            PriceQuote {
                unit: PriceUnit::OutputToken,
                pico_usd: 0,
            },
        ]),
        provenance: provenance(10),
    }
}

fn paid_prices() -> Annotated<Vec<PriceQuote>> {
    Annotated {
        value: Some(vec![
            PriceQuote {
                unit: PriceUnit::InputToken,
                pico_usd: 1,
            },
            PriceQuote {
                unit: PriceUnit::OutputToken,
                pico_usd: 2,
            },
        ]),
        provenance: provenance(10),
    }
}

fn included() -> FreeInputs {
    FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Included,
            provenance: provenance(10),
        },
        promotion: Promotion::None,
        free_label: Some(":free".into()),
    }
}

fn provider_sample(charge: &QuotaCharge, observed_ms: i64, amount: u64) -> QuotaProviderUpdate {
    let provenance = provenance(observed_ms);
    QuotaProviderUpdate {
        bucket: charge.bucket.clone(),
        remaining: Some(Observation {
            measurement: Measurement::Exact {
                value: Quantity {
                    amount,
                    unit: EvidenceUnit::Requests,
                },
            },
            provenance: provenance.clone(),
        }),
        reset: None,
    }
}

fn admit_then_reserve(
    ledger: &mut QuotaLedger,
    hold: QuotaReservation,
    spend: SpendLimit,
    pricing: &Annotated<Vec<PriceQuote>>,
    inputs: &FreeInputs,
    purpose: DispatchPurpose,
    now: UtcTimestamp,
) -> Result<(), SpendAuthDenial> {
    let auth = authorize_dispatch_spend(
        spend,
        Some(pricing),
        Some(inputs),
        RequestTokenEnvelope {
            input_tokens: 1,
            output_tokens: 1,
        },
        Some(0),
        0,
        purpose,
        now,
    )?;
    assert_eq!(auth.channel, SpendChannel::SubscriptionAllowance);
    ledger.reserve(hold, now).map_err(|error| {
        panic!("authorized free route must reach the ledger: {error:?}");
    })?;
    Ok(())
}

#[test]
fn zero_spend_blocks_payable_and_expired_free_before_any_hold() {
    let fixture = Fixture::new(20);
    let budget = fixture.budget();
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let purposes = [
        DispatchPurpose::Primary,
        DispatchPurpose::Fallback,
        DispatchPurpose::Probe,
        DispatchPurpose::Research,
    ];

    for purpose in purposes {
        let hold = fixture.hold(budget, 1, fixture.alias("alias-a", "paid"));
        let denied = authorize_dispatch_spend(
            SpendLimit::FreeOnly,
            Some(&paid_prices()),
            Some(&included()),
            RequestTokenEnvelope {
                input_tokens: 1,
                output_tokens: 1,
            },
            Some(0),
            0,
            purpose,
            NOW,
        );
        assert!(matches!(
            denied,
            Err(SpendAuthDenial::ApiSpendInZeroSpend {
                cause: FreeDenial::PayablePrice,
                purpose: denied_purpose,
            }) if denied_purpose == purpose
        ));
        // Coordinator must not reserve after spend denial.
        assert!(denied.is_err());
        let _ = hold;
    }

    let promo = FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Included,
            provenance: provenance(10),
        },
        promotion: Promotion::Until {
            name: "weekend-free".into(),
            expires_at: tick(50),
        },
        free_label: Some(":free".into()),
    };
    let hold = fixture.hold(budget, 1, fixture.alias("alias-b", "promo"));
    assert!(matches!(
        admit_then_reserve(
            &mut ledger,
            hold,
            SpendLimit::FreeOnly,
            &zero_prices(),
            &promo,
            DispatchPurpose::Primary,
            tick(50),
        ),
        Err(SpendAuthDenial::Classification(
            FreeDenial::ExpiredPromotion
        ))
    ));
    assert!(ledger.summarize_usage(EXPIRY).unwrap().records.is_empty());

    // Still-valid promotion may fund a hold.
    let live = FreeInputs {
        promotion: Promotion::Until {
            name: "weekend-free".into(),
            expires_at: tick(200),
        },
        ..promo
    };
    let hold = fixture.hold(budget, 1, fixture.alias("alias-c", "promo"));
    admit_then_reserve(
        &mut ledger,
        hold.clone(),
        SpendLimit::FreeOnly,
        &zero_prices(),
        &live,
        DispatchPurpose::Primary,
        NOW,
    )
    .unwrap();
    authorize(&mut ledger, &hold).unwrap();
    ledger
        .settle(
            hold.id,
            QuotaSettlement::Reported(vec![Quantity {
                amount: 1,
                unit: EvidenceUnit::Requests,
            }]),
        )
        .unwrap();
}

#[test]
fn missing_capacity_and_unregistered_bucket_refuse_reservation() {
    let empty = Fixture::new(0);
    let budget = empty.budget();
    let mut ledger = empty.dirs.open_quota_ledger().unwrap();
    let hold = empty.hold(budget, 1, empty.alias("a", "m"));
    assert!(matches!(
        ledger.reserve(hold, NOW),
        Err(StoreError::QuotaUnavailable)
    ));

    let fixture = Fixture::new(5);
    let budget = fixture.budget();
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let mut hold = fixture.hold(budget, 1, fixture.alias("a", "m"));
    hold.charges[0].bucket = ScopedQuotaBucketKey {
        scope: QuotaScope::SharedPool {
            billing: fixture.billing.clone(),
        },
        bucket: "never-registered".into(),
    };
    assert!(matches!(
        ledger.reserve(hold, NOW),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn concurrent_shared_pool_aliases_never_oversubscribe() {
    let fixture = Fixture::new(6);
    let budget = fixture.budget();
    let barrier = Barrier::new(4);
    let admitted = thread::scope(|scope| {
        let handles: Vec<_> = (0..4)
            .map(|index| {
                let route = fixture.alias(&format!("alias-{index}"), "shared");
                let hold = fixture.hold(budget, 2, route);
                let dirs = &fixture.dirs;
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut ledger = dirs.open_quota_ledger().unwrap();
                    barrier.wait();
                    match ledger.reserve(hold, NOW) {
                        Ok(()) => 1,
                        Err(StoreError::QuotaUnavailable | StoreError::QuotaBudgetExceeded) => 0,
                        Err(error) => panic!("{error:?}"),
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(admitted, 3);
}

#[test]
fn crash_reopen_keeps_held_debit_until_settlement_retry() {
    let fixture = Fixture::new(10);
    let budget = fixture.budget();
    let hold = fixture.hold(budget, 3, fixture.alias("a", "m"));
    {
        let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
        ledger.reserve(hold.clone(), NOW).unwrap();
        authorize(&mut ledger, &hold).unwrap();
        // Crash before settlement: drop the connection with the debit held.
    }

    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    assert!(matches!(
        ledger.reserve(fixture.hold(budget, 8, fixture.alias("b", "m")), NOW),
        Err(StoreError::QuotaUnavailable)
    ));
    // Retry settles once; a conflicting second settlement is rejected.
    ledger
        .settle(
            hold.id,
            QuotaSettlement::Reported(vec![Quantity {
                amount: 1,
                unit: EvidenceUnit::Requests,
            }]),
        )
        .unwrap();
    assert!(matches!(
        ledger.settle(hold.id, QuotaSettlement::NotExecuted),
        Err(StoreError::QuotaConflict)
    ));
    ledger
        .reserve(fixture.hold(budget, 7, fixture.alias("c", "m")), NOW)
        .unwrap();
}

#[test]
fn externally_exhausted_account_blocks_held_dispatch() {
    let fixture = Fixture::new(100);
    let budget = fixture.budget();
    let hold = fixture.hold(budget, 4, fixture.alias("a", "m"));
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(hold.clone(), NOW).unwrap();

    let wall = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let read = ledger.begin_provider_read(tick(wall)).unwrap();
    ledger
        .reconcile_provider_read(
            read,
            tick(wall),
            REFRESH_TTL,
            vec![provider_sample(&fixture.charges[0], wall, 0)],
        )
        .unwrap();
    assert!(matches!(
        authorize(&mut ledger, &hold),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn concurrent_settlement_retries_apply_once() {
    let fixture = Fixture::new(10);
    let budget = fixture.budget();
    let hold = fixture.hold(budget, 2, fixture.alias("a", "m"));
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(hold.clone(), NOW).unwrap();
    authorize(&mut ledger, &hold).unwrap();
    drop(ledger);

    let report = QuotaSettlement::Reported(vec![Quantity {
        amount: 1,
        unit: EvidenceUnit::Requests,
    }]);
    let barrier = Barrier::new(2);
    let outcomes = thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let hold = hold.clone();
                let report = report.clone();
                let dirs = &fixture.dirs;
                let barrier = &barrier;
                scope.spawn(move || {
                    let mut ledger = dirs.open_quota_ledger().unwrap();
                    barrier.wait();
                    match ledger.settle(hold.id, report) {
                        Ok(()) => "ok",
                        Err(StoreError::QuotaConflict) => "conflict",
                        Err(error) => panic!("{error:?}"),
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(outcomes.iter().filter(|&&o| o == "ok").count(), 2);
    // Identical settlement replay is idempotent; both threads observe success.
    let summary = fixture
        .dirs
        .open_quota_ledger()
        .unwrap()
        .summarize_usage(EXPIRY)
        .unwrap();
    assert_eq!(summary.records.len(), 1);
    assert_eq!(summary.by_billing.len(), 1);
}
