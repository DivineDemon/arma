use arma_domain::*;
use arma_store::{QuotaRoundBounds, StateDirs, StoreError, TransferReconciliation};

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

    fn reservation(&self, budget: QuotaBudgetId, amount: u64, model: &str) -> QuotaReservation {
        let mut charges = self.charges.clone();
        for charge in &mut charges {
            charge.quantity.amount = amount;
        }
        QuotaReservation {
            id: ReservationId::generate(),
            project: ProjectId::generate(),
            attempt: AttemptId::generate(),
            round: 0,
            route: ModelRoute {
                provider_id: ProviderId("alias".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId(model.into()),
            },
            billing: self.billing.clone(),
            budget,
            charges,
            admission: QuotaAdmissionClass::Ordinary,
            attribution: UsageAttribution::default(),
        }
    }

    fn remaining(&self) -> u64 {
        self.dirs
            .open_quota_ledger()
            .unwrap()
            .capacity_remaining(&self.charges[0].bucket)
            .unwrap()
    }
}

fn retarget(from: &QuotaReservation, model: &str, amount: u64) -> QuotaReservation {
    let mut to = from.clone();
    to.id = ReservationId::generate();
    to.attempt = AttemptId::generate();
    to.route.model_id = ModelId(model.into());
    for charge in &mut to.charges {
        charge.quantity.amount = amount;
    }
    to
}

#[test]
fn transfer_is_atomic_retry_safe_and_blocks_dispatch_until_authorized() {
    let fixture = Fixture::new(10);
    let budget = fixture.budget();
    let from = fixture.reservation(budget, 4, "current");
    let to = retarget(&from, "next", 4);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(from.clone(), NOW).unwrap();
    assert_eq!(fixture.remaining(), 6);

    ledger.transfer_reservation(&from, &to, NOW).unwrap();
    ledger.transfer_reservation(&from, &to, NOW).unwrap();
    assert_eq!(fixture.remaining(), 6, "capacity stays singly held");
    let source = ledger.inspect_hold(from.id).unwrap().unwrap();
    let destination = ledger.inspect_hold(to.id).unwrap().unwrap();
    assert!(source.settled);
    assert!(!source.dispatched);
    assert!(!destination.settled);
    assert!(!destination.dispatched);
    assert_eq!(destination.valid_until_ms, 0);
    assert_eq!(destination.request.route.model_id.0, "next");
    let elsewhere = retarget(&from, "other", 4);
    assert!(matches!(
        ledger.transfer_reservation(&from, &elsewhere, NOW),
        Err(StoreError::QuotaConflict)
    ));
    assert!(ledger.inspect_hold(elsewhere.id).unwrap().is_none());
    assert!(matches!(
        ledger.authorize_round_at(
            &to,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 0,
            },
            NOW,
        ),
        Err(StoreError::QuotaUnavailable)
    ));

    ledger.authorize_transfer(&to, NOW).unwrap();
    ledger.authorize_transfer(&to, NOW).unwrap();
    let authorized = ledger.inspect_hold(to.id).unwrap().unwrap();
    assert!(authorized.valid_until_ms > NOW.unix_millis());
    ledger
        .authorize_round_at(
            &to,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 0,
            },
            NOW,
        )
        .unwrap();
    assert!(ledger.inspect_hold(to.id).unwrap().unwrap().dispatched);
    assert_eq!(fixture.remaining(), 6);
}

#[test]
fn failed_transfer_leaves_the_source_hold_and_reconcile_restores_it() {
    let fixture = Fixture::new(10);
    let budget = fixture.budget();
    let from = fixture.reservation(budget, 4, "current");
    let too_big = retarget(&from, "next", 11);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(from.clone(), NOW).unwrap();
    assert!(matches!(
        ledger.transfer_reservation(&from, &too_big, NOW),
        Err(StoreError::QuotaUnavailable)
    ));
    assert_eq!(fixture.remaining(), 6);
    let source = ledger.inspect_hold(from.id).unwrap().unwrap();
    assert!(!source.settled);
    assert!(ledger.inspect_hold(too_big.id).unwrap().is_none());

    ledger
        .authorize_round_at(
            &from,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 0,
            },
            NOW,
        )
        .unwrap();
    let same_route = retarget(&from, "current", 4);
    assert!(matches!(
        ledger.transfer_reservation(&from, &same_route, NOW),
        Err(StoreError::QuotaConflict)
    ));
    assert_eq!(fixture.remaining(), 6);

    let pending_from = fixture.reservation(budget, 4, "current");
    let pending_to = retarget(&pending_from, "next", 4);
    ledger.reserve(pending_from.clone(), NOW).unwrap();
    assert_eq!(fixture.remaining(), 2);
    ledger
        .transfer_reservation(&pending_from, &pending_to, NOW)
        .unwrap();
    assert_eq!(fixture.remaining(), 2);
    assert_eq!(
        ledger
            .reconcile_transfer(&pending_from, &pending_to, NOW)
            .unwrap(),
        TransferReconciliation::Restored
    );
    assert_eq!(
        ledger
            .reconcile_transfer(&pending_from, &pending_to, NOW)
            .unwrap(),
        TransferReconciliation::Restored
    );
    assert_eq!(fixture.remaining(), 2);
    let restored = ledger.inspect_hold(pending_from.id).unwrap().unwrap();
    assert!(!restored.settled);
    assert!(!restored.dispatched);
    assert!(restored.valid_until_ms > NOW.unix_millis());
    assert_eq!(restored.request.route.model_id.0, "current");
    assert!(ledger.inspect_hold(pending_to.id).unwrap().is_none());
    ledger.authorize_transfer(&pending_to, NOW).unwrap_err();
    ledger
        .authorize_round_at(
            &pending_from,
            QuotaRoundBounds {
                output_tokens: 1,
                pico_usd: 0,
            },
            NOW,
        )
        .unwrap();
}

#[test]
fn authorized_transfer_is_not_rolled_back() {
    let fixture = Fixture::new(10);
    let budget = fixture.budget();
    let from = fixture.reservation(budget, 4, "current");
    let to = retarget(&from, "next", 4);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(from.clone(), NOW).unwrap();
    ledger.transfer_reservation(&from, &to, NOW).unwrap();
    ledger.authorize_transfer(&to, NOW).unwrap();
    assert_eq!(
        ledger.reconcile_transfer(&from, &to, NOW).unwrap(),
        TransferReconciliation::AlreadyAuthorized
    );
    assert!(ledger.inspect_hold(to.id).unwrap().unwrap().valid_until_ms > 0);
    assert!(ledger.inspect_hold(from.id).unwrap().unwrap().settled);
    assert_eq!(fixture.remaining(), 6);
}
