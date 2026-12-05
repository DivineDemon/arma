use std::{
    num::{NonZeroU32, NonZeroU64},
    sync::Barrier,
    thread,
    time::Instant,
};

use arma_domain::*;
use arma_store::{
    BucketRatePolicy, QuotaDeferReason, QuotaLedger, QuotaRetryAfter, QuotaRoundBounds, StateDirs,
    StoreError,
};

const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

fn tick(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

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

    fn policy(
        &self,
        starts: u32,
        in_flight: u32,
        window_ms: u64,
        jitter_ms: u64,
    ) -> BucketRatePolicy {
        BucketRatePolicy {
            max_in_flight: NonZeroU32::new(in_flight).unwrap(),
            max_starts: NonZeroU32::new(starts).unwrap(),
            window_ms: NonZeroU64::new(window_ms).unwrap(),
            initial_backoff_ms: NonZeroU64::new(1_000).unwrap(),
            max_backoff_ms: NonZeroU64::new(8_000).unwrap(),
            multiplier: NonZeroU32::new(2).unwrap(),
            max_jitter_ms: jitter_ms,
        }
    }

    fn configure(&self, policy: BucketRatePolicy) {
        self.dirs
            .open_quota_ledger()
            .unwrap()
            .set_bucket_rate_policy(&self.charges[0].bucket, policy)
            .unwrap();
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

    fn hold(&self, budget: QuotaBudgetId, amount: u64) -> QuotaReservation {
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

    fn authorize(
        ledger: &mut QuotaLedger,
        hold: &QuotaReservation,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        ledger.authorize_round_at(
            hold,
            QuotaRoundBounds {
                output_tokens: hold.charges[2].quantity.amount,
                pico_usd: hold.charges[3].quantity.amount,
            },
            now,
        )
    }
}

#[test]
fn burst_respects_rate_and_concurrency_without_sleeping() {
    let fixture = Fixture::new(100);
    fixture.configure(fixture.policy(2, 2, 1_000, 0));
    let budget = fixture.budget();
    let holds: Vec<_> = (0..5).map(|_| fixture.hold(budget, 1)).collect();
    for hold in &holds {
        fixture
            .dirs
            .open_quota_ledger()
            .unwrap()
            .reserve(hold.clone(), tick(1_000))
            .unwrap();
    }
    let barrier = Barrier::new(holds.len());
    let started = Instant::now();
    let outcomes = thread::scope(|scope| {
        let handles: Vec<_> = holds
            .iter()
            .map(|hold| {
                scope.spawn(|| {
                    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
                    barrier.wait();
                    match Fixture::authorize(&mut ledger, hold, tick(1_000)) {
                        Ok(()) => Ok(()),
                        Err(StoreError::QuotaDeferred { until }) => Err(until),
                        Err(error) => panic!("{error:?}"),
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert!(
        started.elapsed().as_millis() < 500,
        "admit path slept or spun"
    );
    let admitted = outcomes.iter().filter(|outcome| outcome.is_ok()).count();
    let deferred = outcomes.iter().filter(|outcome| outcome.is_err()).count();
    assert_eq!(admitted, 2);
    assert_eq!(deferred, 3);
}

#[test]
fn rate_window_defers_until_oldest_start_exits() {
    let fixture = Fixture::new(50);
    fixture.configure(fixture.policy(1, 4, 100, 0));
    let budget = fixture.budget();
    let first = fixture.hold(budget, 1);
    let second = fixture.hold(budget, 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(first.clone(), tick(1_000)).unwrap();
    ledger.reserve(second.clone(), tick(1_000)).unwrap();
    Fixture::authorize(&mut ledger, &first, tick(1_000)).unwrap();
    ledger
        .settle(first.id, QuotaSettlement::Reported(vec![]))
        .unwrap();
    match Fixture::authorize(&mut ledger, &second, tick(1_050)) {
        Err(StoreError::QuotaDeferred { until: Some(until) }) => assert_eq!(until, tick(1_100)),
        other => panic!("{other:?}"),
    }
    Fixture::authorize(&mut ledger, &second, tick(1_100)).unwrap();
}

#[test]
fn concurrency_cap_defers_without_a_timer_deadline() {
    let fixture = Fixture::new(50);
    fixture.configure(fixture.policy(10, 1, 1_000, 0));
    let budget = fixture.budget();
    let first = fixture.hold(budget, 1);
    let second = fixture.hold(budget, 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(first.clone(), tick(2_000)).unwrap();
    ledger.reserve(second.clone(), tick(2_000)).unwrap();
    Fixture::authorize(&mut ledger, &first, tick(2_000)).unwrap();
    assert!(matches!(
        Fixture::authorize(&mut ledger, &second, tick(2_000)),
        Err(StoreError::QuotaDeferred { until: None })
    ));
    assert_eq!(
        ledger
            .bucket_dispatch_deferral(&fixture.charges[0].bucket, tick(2_000))
            .unwrap()
            .unwrap()
            .reason,
        QuotaDeferReason::Concurrency
    );
    ledger
        .settle(first.id, QuotaSettlement::NotExecuted)
        .unwrap();
    Fixture::authorize(&mut ledger, &second, tick(2_001)).unwrap();
}

#[test]
fn retry_after_sets_a_floor_and_backoff_can_extend_it() {
    let fixture = Fixture::new(50);
    fixture.configure(fixture.policy(10, 10, 1_000, 0));
    let budget = fixture.budget();
    let hold = fixture.hold(budget, 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(hold.clone(), tick(3_000)).unwrap();
    Fixture::authorize(&mut ledger, &hold, tick(3_000)).unwrap();
    let deferral = ledger
        .record_shared_throttle_at(
            hold.id,
            "upstream",
            "requests",
            tick(3_000),
            Some(QuotaRetryAfter::DelayMs(5_000)),
        )
        .unwrap()
        .unwrap();
    assert_eq!(deferral.reason, QuotaDeferReason::RetryAfter);
    assert_eq!(deferral.until, Some(tick(8_000)));
    let blocked = fixture.hold(budget, 1);
    ledger.reserve(blocked.clone(), tick(3_000)).unwrap();
    assert!(matches!(
        Fixture::authorize(&mut ledger, &blocked, tick(7_999)),
        Err(StoreError::QuotaDeferred {
            until: Some(until)
        }) if until == tick(8_000)
    ));
    ledger
        .settle(hold.id, QuotaSettlement::NotExecuted)
        .unwrap();
    Fixture::authorize(&mut ledger, &blocked, tick(8_000)).unwrap();
}

#[test]
fn jitter_is_deterministic_and_never_advances_retry_after() {
    let fixture = Fixture::new(50);
    fixture.configure(fixture.policy(10, 10, 10_000, 250));
    let budget = fixture.budget();
    let hold = fixture.hold(budget, 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(hold.clone(), tick(4_000)).unwrap();
    Fixture::authorize(&mut ledger, &hold, tick(4_000)).unwrap();
    // Retry-After at 4500, local backoff to 5000: floor is 5000, then +[0,250] jitter.
    let first = ledger
        .schedule_bucket_retry(
            &fixture.charges[0].bucket,
            tick(4_000),
            Some(QuotaRetryAfter::At(tick(4_500))),
        )
        .unwrap();
    let first_at = first.until.unwrap().unix_millis();
    assert!(first_at >= 5_000);
    assert!(first_at <= 5_250);
    let again = ledger
        .bucket_dispatch_deferral(&fixture.charges[0].bucket, tick(4_000))
        .unwrap()
        .unwrap();
    assert_eq!(again.until.unwrap().unix_millis(), first_at);
    let second = ledger
        .schedule_bucket_retry(&fixture.charges[0].bucket, tick(4_000), None)
        .unwrap();
    assert!(second.until.unwrap() >= first.until.unwrap());
}

#[test]
fn success_clears_backoff_so_dispatch_can_resume() {
    let fixture = Fixture::new(50);
    fixture.configure(fixture.policy(10, 10, 1_000, 0));
    let budget = fixture.budget();
    let hold = fixture.hold(budget, 1);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(hold.clone(), tick(5_000)).unwrap();
    Fixture::authorize(&mut ledger, &hold, tick(5_000)).unwrap();
    ledger
        .schedule_bucket_retry(&fixture.charges[0].bucket, tick(5_000), None)
        .unwrap();
    let next = fixture.hold(budget, 1);
    ledger.reserve(next.clone(), tick(5_000)).unwrap();
    assert!(matches!(
        Fixture::authorize(&mut ledger, &next, tick(5_500)),
        Err(StoreError::QuotaDeferred { .. })
    ));
    ledger
        .record_quota_success(hold.id, hold.project, hold.attempt, hold.round)
        .unwrap();
    ledger
        .settle(hold.id, QuotaSettlement::NotExecuted)
        .unwrap();
    Fixture::authorize(&mut ledger, &next, tick(5_500)).unwrap();
}
