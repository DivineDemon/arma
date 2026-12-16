use std::{
    num::NonZeroU32,
    sync::{Arc, Barrier},
    thread,
};

use arma_domain::*;
use arma_store::{QuotaRoundBounds, StateDirs, StoreError};

const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(3);
const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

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

    fn budget(&self, parent: Option<QuotaBudgetId>, limits: Vec<QuotaCharge>) -> QuotaBudgetId {
        let id = QuotaBudgetId::generate();
        self.dirs
            .open_quota_ledger()
            .unwrap()
            .register_budget(QuotaBudget {
                id,
                parent,
                scope: None,
                limits,
            })
            .unwrap();
        id
    }

    fn request(&self, budget: QuotaBudgetId, amount: u64) -> QuotaReservation {
        let mut charges = self.charges.clone();
        for charge in &mut charges {
            charge.quantity.amount = amount;
        }
        QuotaReservation {
            id: ReservationId::generate(),
            project: ProjectId::generate(),
            attempt: AttemptId::generate(),
            round: 1,
            route: ModelRoute {
                provider_id: ProviderId("alias".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId("model".into()),
            },
            billing: self.billing.clone(),
            budget,
            charges,
            admission: QuotaAdmissionClass::Ordinary,
            attribution: UsageAttribution::default(),
        }
    }
}

#[test]
fn simultaneous_aliases_cannot_exceed_shared_capacity_or_a_parent_budget() {
    for (capacity, parent_limit, per_attempt) in [(13, 20, 3), (20, 13, 3), (7, 7, 2), (3, 9, 4)] {
        let fixture = Fixture::new(capacity);
        let mut limit = fixture.charges[3].clone();
        limit.quantity.amount = parent_limit;
        let parent = fixture.budget(None, vec![limit]);
        let requests = (0..8)
            .map(|_| {
                let child = fixture.budget(Some(parent), vec![]);
                fixture.request(child, per_attempt)
            })
            .collect::<Vec<_>>();
        let barrier = Arc::new(Barrier::new(requests.len()));
        let admitted = thread::scope(|scope| {
            let handles = requests
                .into_iter()
                .map(|request| {
                    let barrier = Arc::clone(&barrier);
                    let dirs = &fixture.dirs;
                    scope.spawn(move || {
                        barrier.wait();
                        let mut ledger = dirs.open_quota_ledger().unwrap();
                        match ledger.reserve(request.clone(), NOW) {
                            Ok(()) => {
                                // A retry with reordered charges cannot consume capacity again.
                                let mut retry = request.clone();
                                retry.charges.reverse();
                                ledger.reserve(retry, NOW).unwrap();
                                let mut rival = request;
                                rival.id = ReservationId::generate();
                                assert!(matches!(
                                    ledger.reserve(rival, NOW),
                                    Err(StoreError::QuotaConflict)
                                ));
                                1
                            }
                            Err(StoreError::QuotaUnavailable | StoreError::QuotaBudgetExceeded) => {
                                0
                            }
                            Err(error) => panic!("unexpected reservation failure: {error:?}"),
                        }
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .sum::<u64>()
        });
        assert_eq!(admitted, capacity.min(parent_limit) / per_attempt);
        // Failed transactions cannot debit any ancestor or any capacity row.
        let leftover = capacity.min(parent_limit) - admitted * per_attempt;
        if leftover > 0 {
            let final_request = fixture.request(parent, leftover);
            fixture
                .dirs
                .open_quota_ledger()
                .unwrap()
                .reserve(final_request, NOW)
                .unwrap();
        }
    }
}

#[test]
fn only_one_dispatcher_can_use_a_hold_and_other_rounds_need_their_own() {
    let fixture = Fixture::new(4);
    let request = fixture.request(fixture.budget(None, vec![]), 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(request.clone(), NOW).unwrap();
    let mut next = request.clone();
    next.round = 2;
    next.id = ReservationId::generate();
    ledger.reserve(next.clone(), NOW).unwrap();
    let authorize = |ledger: &mut arma_store::QuotaLedger, slot: &QuotaReservation, round| {
        ledger.authorize_round(
            slot.id,
            slot.project,
            slot.attempt,
            &slot.route,
            NonZeroU32::new(round).unwrap(),
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 1,
            },
        )
    };
    assert!(matches!(
        authorize(&mut ledger, &request, 2),
        Err(StoreError::InvalidTurnScope)
    ));
    assert!(matches!(
        ledger.authorize_round(
            request.id,
            request.project,
            request.attempt,
            &request.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 2,
                pico_usd: 1
            },
        ),
        Err(StoreError::QuotaUnavailable)
    ));
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let start = || {
            let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
            barrier.wait();
            authorize(&mut ledger, &request, 1)
        };
        let first = scope.spawn(start);
        let second = scope.spawn(start);
        let results = [first.join().unwrap(), second.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(StoreError::InvalidTurnScope)))
                .count(),
            1
        );
    });
    authorize(&mut ledger, &next, 2).unwrap();
    assert!(matches!(
        ledger.reserve(fixture.request(request.budget, 1), EXPIRY),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn a_reset_boundary_discovered_after_reservation_blocks_dispatch() {
    let fixture = Fixture::new(2);
    let request = fixture.request(fixture.budget(None, vec![]), 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(request.clone(), NOW).unwrap();

    let mut registry = fixture.dirs.open_user().unwrap();
    let mut bucket = registry
        .quota_bucket(&request.charges[0].bucket)
        .unwrap()
        .unwrap();
    bucket.reset = Some(ResetWindowEvidence {
        kind: ResetWindowKind::Fixed,
        resets_at: Some(UtcTimestamp::from_unix_millis(5)),
        provenance: Provenance {
            source: EvidenceSource::ProviderReported,
            method: "fixture".into(),
            observed_at: NOW,
        },
    });
    registry.register_quota_bucket(&bucket).unwrap();

    assert!(matches!(
        ledger.authorize_round(
            request.id,
            request.project,
            request.attempt,
            &request.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 1
            },
        ),
        Err(StoreError::QuotaUnavailable)
    ));
}

fn authorize(ledger: &mut arma_store::QuotaLedger, request: &QuotaReservation) {
    ledger
        .authorize_round(
            request.id,
            request.project,
            request.attempt,
            &request.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 1,
            },
        )
        .unwrap();
}

#[test]
fn concurrent_reconciliation_releases_unused_capacity_and_parent_budget_once() {
    let fixture = Fixture::new(5);
    let mut limit = fixture.charges[3].clone();
    limit.quantity.amount = 3;
    let parent = fixture.budget(None, vec![limit]);
    let child = fixture.budget(Some(parent), vec![]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let request = fixture.request(child, 3);
    ledger.reserve(request.clone(), NOW).unwrap();
    authorize(&mut ledger, &request);

    assert!(matches!(
        ledger.reserve(fixture.request(child, 1), NOW),
        Err(StoreError::QuotaBudgetExceeded)
    ));
    let reports = QuotaSettlement::Reported(vec![
        Quantity {
            unit: EvidenceUnit::PicoUsd,
            amount: 1,
        },
        Quantity {
            unit: EvidenceUnit::InputTokens,
            amount: 2,
        },
    ]);
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
        let settle = || {
            let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
            barrier.wait();
            ledger.settle(request.id, reports.clone()).unwrap();
        };
        let first = scope.spawn(settle);
        let second = scope.spawn(settle);
        first.join().unwrap();
        second.join().unwrap();
    });

    assert!(matches!(
        ledger.settle(request.id, QuotaSettlement::NotExecuted),
        Err(StoreError::QuotaConflict)
    ));
    ledger.reserve(fixture.request(child, 2), NOW).unwrap();
    assert!(matches!(
        ledger.reserve(fixture.request(child, 1), NOW),
        Err(StoreError::QuotaBudgetExceeded)
    ));
    let mut missing_actual = fixture.request(fixture.budget(None, vec![]), 1);
    missing_actual.charges[3].quantity.amount = 0;
    assert!(matches!(
        ledger.reserve(missing_actual, NOW),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn a_reported_overrun_blocks_admission_until_debt_is_covered() {
    let fixture = Fixture::new(5);
    let parent = fixture.budget(None, vec![]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let held = fixture.request(parent, 3);
    let pending = fixture.request(parent, 2);
    ledger.reserve(held.clone(), NOW).unwrap();
    ledger.reserve(pending.clone(), NOW).unwrap();
    authorize(&mut ledger, &held);
    ledger
        .settle(
            held.id,
            QuotaSettlement::Reported(vec![Quantity {
                unit: EvidenceUnit::PicoUsd,
                amount: 4,
            }]),
        )
        .unwrap();
    assert!(matches!(
        ledger.reserve(fixture.request(parent, 1), NOW),
        Err(StoreError::QuotaUnavailable)
    ));
    ledger
        .settle(pending.id, QuotaSettlement::NotExecuted)
        .unwrap();
    assert!(matches!(
        ledger.reserve(fixture.request(parent, 2), NOW),
        Err(StoreError::QuotaUnavailable)
    ));
    ledger.reserve(fixture.request(parent, 1), NOW).unwrap();
    assert!(matches!(
        ledger.authorize_round(
            pending.id,
            pending.project,
            pending.attempt,
            &pending.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 1
            },
        ),
        Err(StoreError::InvalidTurnScope)
    ));
}

const REFRESH_TTL: std::time::Duration = std::time::Duration::from_millis(50);

fn tick(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn provider_sample(
    charge: &QuotaCharge,
    observed_ms: i64,
    measurement: Measurement<Quantity>,
    reset_ms: Option<i64>,
) -> QuotaProviderUpdate {
    let provenance = Provenance {
        source: EvidenceSource::ProviderReported,
        method: "fixture/quota".into(),
        observed_at: tick(observed_ms),
    };
    QuotaProviderUpdate {
        bucket: charge.bucket.clone(),
        remaining: Some(Observation {
            measurement,
            provenance: provenance.clone(),
        }),
        reset: reset_ms.map(|at| ResetWindowEvidence {
            kind: ResetWindowKind::Fixed,
            resets_at: Some(tick(at)),
            provenance,
        }),
    }
}

fn exact_requests(amount: u64) -> Measurement<Quantity> {
    Measurement::Exact {
        value: Quantity {
            amount,
            unit: EvidenceUnit::Requests,
        },
    }
}

#[test]
fn provider_refresh_preserves_sparse_fields_and_rejects_older_observations() {
    let fixture = Fixture::new(100);
    let bucket = &fixture.charges[0];
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();

    let slow_read = ledger.begin_provider_read(tick(10)).unwrap();
    let fast_read = ledger.begin_provider_read(tick(20)).unwrap();
    let [(key, first)] = ledger
        .reconcile_provider_read(
            fast_read,
            tick(22),
            REFRESH_TTL,
            vec![provider_sample(bucket, 21, exact_requests(80), Some(72))],
        )
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(key, bucket.bucket);
    assert_eq!(first.version, 1);
    assert_eq!(first.recorded_at, tick(22));
    assert_eq!(first.drift, Some(-20));

    let mut reset_only = provider_sample(bucket, 24, Measurement::Unknown, Some(75));
    reset_only.remaining = None;
    let read = ledger.begin_provider_read(tick(23)).unwrap();
    ledger
        .reconcile_provider_read(read, tick(25), REFRESH_TTL, vec![reset_only])
        .unwrap();
    assert!(
        ledger
            .reconcile_provider_read(
                slow_read,
                tick(26),
                REFRESH_TTL,
                vec![provider_sample(bucket, 11, exact_requests(99), None)]
            )
            .unwrap()
            .is_empty()
    );

    let read = ledger.begin_provider_read(tick(27)).unwrap();
    assert!(
        ledger
            .reconcile_provider_read(read, tick(28), REFRESH_TTL, vec![])
            .unwrap()
            .is_empty()
    );
    drop(ledger);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let saved = ledger.provider_quota(&bucket.bucket).unwrap().unwrap();
    assert_eq!(saved.version, 2);
    assert_eq!(saved.remaining, first.remaining);
    assert_eq!(saved.drift, first.drift);
    assert_eq!(saved.reset.unwrap().resets_at, Some(tick(75)));

    let read = ledger.begin_provider_read(tick(30)).unwrap();
    let readback = provider_sample(bucket, 21, exact_requests(80), None);
    assert!(
        ledger
            .reconcile_provider_read(read, tick(31), REFRESH_TTL, vec![readback])
            .unwrap()
            .is_empty()
    );
    let budget = fixture.budget(None, vec![]);
    assert!(matches!(
        ledger.reserve(fixture.request(budget, 1), tick(71)),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn provider_refresh_keeps_uncertainty_and_rejects_bad_batches_atomically() {
    let fixture = Fixture::new(100);
    let bucket = &fixture.charges[0];
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let read = ledger.begin_provider_read(tick(10)).unwrap();
    assert!(matches!(
        ledger.reconcile_provider_read(
            read,
            tick(12),
            REFRESH_TTL,
            vec![
                provider_sample(bucket, 11, exact_requests(9), None),
                provider_sample(&fixture.charges[1], 11, exact_requests(9), None),
            ]
        ),
        Err(StoreError::InvalidEventField("quota quantity"))
    ));
    assert!(ledger.provider_quota(&bucket.bucket).unwrap().is_none());

    let estimated = Measurement::Estimated {
        value: Quantity {
            amount: 99,
            unit: EvidenceUnit::Requests,
        },
        confidence: Confidence::Low,
    };
    for (ms, measurement) in [(20, estimated), (30, Measurement::Unknown)] {
        let read = ledger.begin_provider_read(tick(ms)).unwrap();
        let update = provider_sample(bucket, ms, measurement, None);
        ledger
            .reconcile_provider_read(read, tick(ms + 1), REFRESH_TTL, vec![update])
            .unwrap();
        let saved = ledger.provider_quota(&bucket.bucket).unwrap().unwrap();
        assert_eq!(saved.reconciled_remaining, None);
        assert_eq!(saved.drift, None);
        let budget = fixture.budget(None, vec![]);
        assert!(matches!(
            ledger.reserve(fixture.request(budget, 1), tick(ms + 1)),
            Err(StoreError::QuotaUnavailable)
        ));
    }
    assert!(matches!(
        ledger.set_capacity(&bucket.bucket, &bucket.quantity, EXPIRY),
        Err(StoreError::QuotaConflict)
    ));
}

#[test]
fn provider_refresh_accounts_for_holds_and_usage_settled_during_the_read() {
    let fixture = Fixture::new(100);
    let budget = fixture.budget(None, vec![]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let mut concurrently = fixture.dirs.open_quota_ledger().unwrap();
    let open_hold = fixture.request(budget, 4);
    let in_flight = fixture.request(budget, 8);
    ledger.reserve(open_hold.clone(), NOW).unwrap();
    ledger.reserve(in_flight.clone(), NOW).unwrap();
    ledger
        .authorize_round(
            in_flight.id,
            in_flight.project,
            in_flight.attempt,
            &in_flight.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 8,
                pico_usd: 8,
            },
        )
        .unwrap();

    let read = ledger.begin_provider_read(tick(10)).unwrap();
    concurrently
        .settle(
            in_flight.id,
            QuotaSettlement::Reported(vec![Quantity {
                amount: 5,
                unit: EvidenceUnit::Requests,
            }]),
        )
        .unwrap();

    let bucket = &fixture.charges[0];
    let revision = ledger
        .reconcile_provider_read(
            read,
            tick(12),
            REFRESH_TTL,
            vec![provider_sample(bucket, 11, exact_requests(20), None)],
        )
        .unwrap()
        .pop()
        .unwrap()
        .1;
    assert_eq!(revision.local_before, Some(91));
    assert_eq!(revision.reconciled_remaining, Some(11));
    assert_eq!(revision.drift, Some(-80));
    assert!(matches!(
        ledger.reserve(fixture.request(budget, 12), tick(12)),
        Err(StoreError::QuotaUnavailable)
    ));

    concurrently
        .settle(open_hold.id, QuotaSettlement::NotExecuted)
        .unwrap();
    concurrently
        .settle(open_hold.id, QuotaSettlement::NotExecuted)
        .unwrap();
    assert!(matches!(
        ledger.reserve(fixture.request(budget, 16), tick(12)),
        Err(StoreError::QuotaUnavailable)
    ));
    ledger
        .reserve(fixture.request(budget, 15), tick(12))
        .unwrap();
}

#[test]
fn refresh_that_exhausts_a_bucket_blocks_previously_reserved_dispatch() {
    let fixture = Fixture::new(100);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let budget = fixture.budget(None, vec![]);
    let request = fixture.request(budget, 4);
    ledger.reserve(request.clone(), NOW).unwrap();

    let wall = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let read = ledger.begin_provider_read(tick(wall)).unwrap();
    let update = provider_sample(&fixture.charges[0], wall, exact_requests(0), None);
    let new = ledger
        .reconcile_provider_read(
            read,
            tick(wall),
            std::time::Duration::from_secs(60),
            vec![update],
        )
        .unwrap();
    assert_eq!(new[0].1.reconciled_remaining, Some(-4));

    assert!(matches!(
        ledger.authorize_round(
            request.id,
            request.project,
            request.attempt,
            &request.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 4,
                pico_usd: 4
            }
        ),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn provider_refresh_after_schema_upgrade_preserves_legacy_debits() {
    let fixture = Fixture::new(100);
    let budget = fixture.budget(None, vec![]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let pending = fixture.request(budget, 3);
    ledger.reserve(pending.clone(), NOW).unwrap();
    let settled = fixture.request(budget, 7);
    ledger.reserve(settled.clone(), NOW).unwrap();
    ledger
        .authorize_round(
            settled.id,
            settled.project,
            settled.attempt,
            &settled.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 7,
                pico_usd: 7,
            },
        )
        .unwrap();
    // Usage reported only input tokens. The request debit is still unresolved.
    ledger
        .settle(
            settled.id,
            QuotaSettlement::Reported(vec![Quantity {
                amount: 4,
                unit: EvidenceUnit::InputTokens,
            }]),
        )
        .unwrap();
    drop(ledger);

    let db = fixture.dirs.open_user().unwrap();
    db.connection()
        .execute_batch(
            "DROP TABLE convene_later_audits; DROP TABLE architecture_decisions; DROP TABLE team_runs; DROP TABLE orchestration_envelopes; DROP TABLE team_attempts; DROP TABLE acceptance_invalidations; DROP TABLE acceptance_revisions;
             DROP TABLE IF EXISTS schedule_flights; DROP TABLE IF EXISTS dispatch_reservations; DROP TABLE IF EXISTS schedule_nodes; DROP TABLE IF EXISTS schedule_pools; DROP TABLE IF EXISTS task_plans; DROP TABLE search_retrieval_metadata; DROP TABLE memory_revisions; DROP TABLE search_documents; DROP TABLE search_collections; DROP TABLE quota_premium_reserves; DROP TABLE quota_rate_schedules; DROP TABLE quota_rate_policies;
         DROP TABLE quota_throttles; DROP TABLE quota_provider_revisions;
         DROP INDEX quota_settlement_sequence;
         ALTER TABLE quota_settlements DROP COLUMN sequence;
         ALTER TABLE quota_holds DROP COLUMN dispatched_at_ms;
         ALTER TABLE quota_holds DROP COLUMN succeeded_at_ms;
         ALTER TABLE quota_settlements DROP COLUMN recorded_at_ms;
         DELETE FROM schema_migrations WHERE version >= 16;
         PRAGMA user_version = 15;",
        )
        .unwrap();
    drop(db);

    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let read = ledger.begin_provider_read(tick(10)).unwrap();
    let result = ledger
        .reconcile_provider_read(
            read,
            tick(12),
            REFRESH_TTL,
            vec![provider_sample(
                &fixture.charges[0],
                11,
                exact_requests(20),
                None,
            )],
        )
        .unwrap();
    assert_eq!(result[0].1.reconciled_remaining, Some(10));
    ledger
        .settle(pending.id, QuotaSettlement::NotExecuted)
        .unwrap();
    ledger
        .reserve(fixture.request(budget, 13), tick(12))
        .unwrap();
}

fn estimate_window(charge: &QuotaCharge, cap: Option<u64>) -> arma_store::QuotaEstimateWindow {
    arma_store::QuotaEstimateWindow {
        bucket: charge.bucket.clone(),
        start: tick(100),
        end: tick(200),
        public_limit: cap.map(|amount| Observation {
            measurement: Measurement::Exact {
                value: Quantity {
                    unit: charge.quantity.unit.clone(),
                    amount,
                },
            },
            provenance: Provenance {
                source: EvidenceSource::ProviderReported,
                method: "fixture published account window".into(),
                observed_at: tick(90),
            },
        }),
    }
}

#[test]
fn public_ceiling_without_funded_capacity_is_only_an_upper_bound() {
    use arma_store::RemainingQuota;
    let fixture = Fixture::new(12);
    let mut charge = fixture.charges[0].clone();
    charge.bucket.bucket = "opaque".into();
    fixture
        .dirs
        .open_user()
        .unwrap()
        .register_quota_bucket(&QuotaBucket {
            key: charge.bucket.clone(),
            unit: charge.quantity.unit.clone(),
            reset: None,
        })
        .unwrap();
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let opaque = ledger
        .estimate_quota(estimate_window(&charge, None), tick(125))
        .unwrap();
    assert_eq!(opaque.remaining, RemainingQuota::Unknown);
    assert_eq!(opaque.observed_usage_floor, None);
    assert_eq!(opaque.planning_rate, Measurement::Unknown);
    assert!(!opaque.eligible_for_reservation(&charge));

    let window = estimate_window(&charge, Some(10));
    let bounded = ledger.estimate_quota(window.clone(), tick(125)).unwrap();
    assert_eq!(
        bounded.remaining,
        RemainingQuota::Estimated {
            lower: 0,
            upper: 10
        }
    );
    assert_eq!(bounded.reservable, None);
    assert_eq!(bounded.usage_rate, Measurement::Unknown);
    let expired = ledger.estimate_quota(window, tick(200)).unwrap();
    assert_eq!(expired.remaining, RemainingQuota::Unknown);
    assert!(!expired.eligible_for_reservation(&charge));

    let zero = ledger
        .estimate_quota(estimate_window(&charge, Some(0)), tick(125))
        .unwrap();
    assert_eq!(zero.remaining, RemainingQuota::Known(0));
}

#[test]
fn fresh_report_is_known_at_capture_and_stays_timestamped_afterwards() {
    use arma_store::RemainingQuota;
    let fixture = Fixture::new(30);
    let charge = &fixture.charges[0];
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let read = ledger.begin_provider_read(tick(100)).unwrap();
    ledger
        .reconcile_provider_read(
            read,
            tick(101),
            REFRESH_TTL,
            vec![provider_sample(charge, 101, exact_requests(7), None)],
        )
        .unwrap();
    let window = estimate_window(charge, None);
    let known = ledger.estimate_quota(window.clone(), tick(101)).unwrap();
    assert_eq!(known.remaining, RemainingQuota::Known(7));
    assert!(known.eligible_for_reservation(charge));
    let old = ledger.estimate_quota(window, tick(151)).unwrap();
    assert_eq!(old.remaining, RemainingQuota::Unknown);
    assert_eq!(
        old.last_provider_remaining.unwrap().provenance.observed_at,
        tick(101)
    );
    assert_eq!(old.reservable, None);
}

#[test]
fn estimate_uses_dated_disjoint_usage_and_keeps_unresolved_debits() {
    use arma_store::{QuotaRate, RemainingQuota};
    let fixture = Fixture::new(100);
    let budget = fixture.budget(None, vec![]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let settled = fixture.request(budget, 7);
    ledger.reserve(settled.clone(), NOW).unwrap();
    ledger
        .authorize_round(
            settled.id,
            settled.project,
            settled.attempt,
            &settled.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 7,
                pico_usd: 7,
            },
        )
        .unwrap();
    for _ in 0..2 {
        ledger
            .record_quota_success(settled.id, settled.project, settled.attempt, settled.round)
            .unwrap();
        ledger
            .settle(
                settled.id,
                QuotaSettlement::Reported(vec![Quantity {
                    amount: 4,
                    unit: EvidenceUnit::InputTokens,
                }]),
            )
            .unwrap();
    }
    // Replay the real hold and settlement on a fixed virtual timeline.
    let db = fixture.dirs.open_user().unwrap();
    db.connection()
        .execute(
            "UPDATE quota_holds SET dispatched_at_ms = 110, succeeded_at_ms = 120 WHERE id = ?1",
            [settled.id.to_string()],
        )
        .unwrap();
    db.connection()
        .execute(
            "UPDATE quota_settlements SET recorded_at_ms = 120 WHERE reservation_id = ?1",
            [settled.id.to_string()],
        )
        .unwrap();
    ledger
        .reserve(fixture.request(budget, 2), tick(121))
        .unwrap();

    let window = estimate_window(&fixture.charges[1], Some(10));
    let estimate = ledger.estimate_quota(window.clone(), tick(150)).unwrap();
    assert_eq!(estimate.observed_usage_floor, Some(4));
    assert_eq!(estimate.successes, 1);
    assert_eq!(
        estimate.remaining,
        RemainingQuota::Estimated { lower: 0, upper: 6 }
    );
    assert_eq!(estimate.reservable, Some(4));
    assert_eq!(
        estimate.usage_rate,
        Measurement::Estimated {
            value: QuotaRate {
                units: 4,
                elapsed_ms: 50
            },
            confidence: Confidence::Low
        }
    );
    // Missing request usage allows one observed direct acceptance. The ledger
    // still carries seven requests plus the two-request pending hold.
    let requests = ledger
        .estimate_quota(estimate_window(&fixture.charges[0], Some(10)), tick(150))
        .unwrap();
    assert_eq!(requests.observed_usage_floor, Some(1));
    assert_eq!(requests.reservable, Some(1));

    let mut crossing = window;
    crossing.start = tick(115);
    let crossing = ledger.estimate_quota(crossing, tick(150)).unwrap();
    assert_eq!(crossing.observed_usage_floor, None);
    assert_eq!(crossing.successes, 0);
    assert_eq!(crossing.reservable, Some(4));
}

#[test]
fn shared_throttle_defers_one_meter_and_does_not_fabricate_a_balance() {
    use arma_store::{QuotaRate, RemainingQuota};
    let fixture = Fixture::new(100);
    let budget = fixture.budget(None, vec![]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let hold = fixture.request(budget, 2);
    ledger.reserve(hold.clone(), NOW).unwrap();
    ledger
        .authorize_round(
            hold.id,
            hold.project,
            hold.attempt,
            &hold.route,
            NonZeroU32::MIN,
            QuotaRoundBounds {
                output_tokens: 2,
                pico_usd: 2,
            },
        )
        .unwrap();
    for _ in 0..2 {
        ledger
            .record_shared_throttle(hold.id, "upstream", "requests")
            .unwrap();
    }
    fixture
        .dirs
        .open_user()
        .unwrap()
        .connection()
        .execute(
            "UPDATE quota_throttles SET observed_at_ms = 130 WHERE reservation_id = ?1",
            [hold.id.to_string()],
        )
        .unwrap();
    drop(ledger);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    let window = estimate_window(&fixture.charges[0], None);
    let before = ledger.estimate_quota(window.clone(), tick(129)).unwrap();
    assert_eq!(before.throttles, 0);
    let after = ledger.estimate_quota(window.clone(), tick(130)).unwrap();
    assert_eq!(after.throttles, 1);
    assert_eq!(after.remaining, RemainingQuota::Unknown);
    assert_eq!(after.reservable, None);
    assert_eq!(
        after.planning_rate,
        Measurement::Estimated {
            value: QuotaRate {
                units: 0,
                elapsed_ms: 1
            },
            confidence: Confidence::Low
        }
    );
    assert!(matches!(
        ledger.reserve_with_quota_windows(fixture.request(budget, 1), tick(131), &[window]),
        Err(StoreError::QuotaUnavailable)
    ));
    let unrelated = ledger
        .estimate_quota(estimate_window(&fixture.charges[1], None), tick(130))
        .unwrap();
    assert!(unrelated.eligible_for_reservation(&fixture.charges[1]));
}

#[test]
fn window_headroom_is_checked_under_the_reservation_lock() {
    let fixture = Fixture::new(50);
    let budget = fixture.budget(None, vec![]);
    let window = estimate_window(&fixture.charges[0], Some(5));
    let barrier = Barrier::new(2);
    let accepted = thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let hold = fixture.request(budget, 3);
                scope.spawn(|| {
                    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
                    barrier.wait();
                    match ledger.reserve_with_quota_windows(
                        hold,
                        tick(120),
                        std::slice::from_ref(&window),
                    ) {
                        Ok(()) => 1,
                        Err(StoreError::QuotaUnavailable) => 0,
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
    assert_eq!(accepted, 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    assert_eq!(
        ledger
            .estimate_quota(window.clone(), tick(121))
            .unwrap()
            .reservable,
        Some(2)
    );
    let mut wrong = window;
    wrong.public_limit.as_mut().unwrap().measurement = Measurement::Exact {
        value: Quantity {
            amount: 10,
            unit: EvidenceUnit::Credits,
        },
    };
    assert!(ledger.estimate_quota(wrong, tick(121)).is_err());
}
