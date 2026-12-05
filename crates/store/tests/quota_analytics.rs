use std::num::NonZeroU32;

use arma_domain::*;
use arma_store::{
    QuotaLedger, QuotaRoundBounds, StateDirs, UsageAmount, UsageSummary, exact_ledger_totals,
};

const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);
const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(50);
const LATER: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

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

    fn hold(
        &self,
        budget: QuotaBudgetId,
        amount: u64,
        route: ModelRoute,
        attribution: UsageAttribution,
    ) -> QuotaReservation {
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
            attribution,
        }
    }

    fn alias(&self, name: &str, model: &str) -> ModelRoute {
        ModelRoute {
            provider_id: ProviderId(name.into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(model.into()),
        }
    }
}

fn authorize(ledger: &mut QuotaLedger, hold: &QuotaReservation) {
    ledger
        .authorize_round(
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
        .unwrap();
}

fn exact(unit: EvidenceUnit, amount: u64) -> UsageAmount {
    UsageAmount {
        unit,
        measurement: Measurement::Exact { value: amount },
        source: EvidenceSource::ProviderReported,
        method: "quota settlement report",
    }
}

fn estimated(unit: EvidenceUnit, amount: u64) -> UsageAmount {
    UsageAmount {
        unit,
        measurement: Measurement::Estimated {
            value: amount,
            confidence: Confidence::Low,
        },
        source: EvidenceSource::LocallyDerived,
        method: "retained reservation debit",
    }
}

fn settle_reported(ledger: &mut QuotaLedger, hold: &QuotaReservation, actuals: Vec<Quantity>) {
    authorize(ledger, hold);
    ledger
        .settle(hold.id, QuotaSettlement::Reported(actuals))
        .unwrap();
}

#[test]
fn ledger_totals_reconcile_with_provider_reports_and_mark_uncertainty() {
    let fixture = Fixture::new(40);
    let budget = fixture.budget();
    let work = WorkUnitId::generate();
    let mut first = fixture.hold(
        budget,
        5,
        fixture.alias("codex", "gpt"),
        UsageAttribution {
            work_unit: Some(work),
            role: Some(Role::Executor),
            task_class: Some(TaskClass::Standard),
        },
    );
    let second = fixture.hold(
        budget,
        4,
        fixture.alias("opencode", "claude"),
        UsageAttribution {
            work_unit: Some(work),
            role: Some(Role::Reviewer),
            task_class: Some(TaskClass::Verification),
        },
    );
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(first.clone(), NOW).unwrap();
    ledger.reserve(second.clone(), NOW).unwrap();

    settle_reported(
        &mut ledger,
        &first,
        vec![
            Quantity {
                unit: EvidenceUnit::Requests,
                amount: 1,
            },
            Quantity {
                unit: EvidenceUnit::InputTokens,
                amount: 3,
            },
            Quantity {
                unit: EvidenceUnit::PicoUsd,
                amount: 2,
            },
        ],
    );
    // Second report omits output so the hold amount stays estimated.
    settle_reported(
        &mut ledger,
        &second,
        vec![
            Quantity {
                unit: EvidenceUnit::Requests,
                amount: 1,
            },
            Quantity {
                unit: EvidenceUnit::InputTokens,
                amount: 2,
            },
            Quantity {
                unit: EvidenceUnit::OutputTokens,
                amount: 4,
            },
            Quantity {
                unit: EvidenceUnit::PicoUsd,
                amount: 1,
            },
        ],
    );

    let summary = ledger.summarize_usage(LATER).unwrap();
    assert_eq!(summary.records.len(), 2);

    assert_eq!(
        exact_ledger_totals(&summary.records).unwrap(),
        vec![
            (EvidenceUnit::InputTokens, 5),
            (EvidenceUnit::OutputTokens, 4),
            (EvidenceUnit::PicoUsd, 3),
            (EvidenceUnit::Requests, 2),
        ]
    );

    let first_row = summary
        .records
        .iter()
        .find(|row| row.reservation == first.id)
        .unwrap();
    assert_eq!(first_row.work_unit, Some(work));
    assert_eq!(first_row.role, Some(Role::Executor));
    assert_eq!(first_row.task_class, Some(TaskClass::Standard));
    assert!(
        first_row
            .amounts
            .contains(&exact(EvidenceUnit::Requests, 1))
    );
    assert!(
        first_row
            .amounts
            .contains(&exact(EvidenceUnit::InputTokens, 3))
    );
    assert!(
        first_row
            .amounts
            .contains(&estimated(EvidenceUnit::OutputTokens, 5))
    );
    assert!(first_row.amounts.contains(&exact(EvidenceUnit::PicoUsd, 2)));

    assert_eq!(summary.for_work_unit(work).len(), 2);
    assert_eq!(summary.for_role(Role::Reviewer).len(), 1);
    assert_eq!(summary.for_task_class(TaskClass::Verification).len(), 1);
    assert_eq!(summary.for_model(&ModelId("claude".into())).len(), 1);
    assert_eq!(summary.for_provider(&ProviderId("codex".into())).len(), 1);

    // Mutating the local first hold copy must not affect the ledger projection.
    first.attribution.role = Some(Role::Lead);
    let again = ledger.summarize_usage(LATER).unwrap();
    assert_eq!(
        again
            .records
            .iter()
            .find(|row| row.reservation == first.id)
            .unwrap()
            .role,
        Some(Role::Executor)
    );
}

#[test]
fn shared_billing_identity_is_counted_once_across_alias_routes() {
    let fixture = Fixture::new(20);
    let budget = fixture.budget();
    let left = fixture.hold(
        budget,
        2,
        fixture.alias("alias-a", "model-a"),
        UsageAttribution::default(),
    );
    let right = fixture.hold(
        budget,
        3,
        fixture.alias("alias-b", "model-b"),
        UsageAttribution::default(),
    );
    assert_ne!(left.route.provider_id, right.route.provider_id);
    assert_eq!(left.billing, right.billing);

    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(left.clone(), NOW).unwrap();
    ledger.reserve(right.clone(), NOW).unwrap();
    settle_reported(
        &mut ledger,
        &left,
        vec![Quantity {
            unit: EvidenceUnit::Requests,
            amount: 1,
        }],
    );
    settle_reported(
        &mut ledger,
        &right,
        vec![Quantity {
            unit: EvidenceUnit::Requests,
            amount: 2,
        }],
    );

    let summary = ledger.summarize_usage(LATER).unwrap();
    assert_eq!(summary.by_billing.len(), 1);
    let rollup = summary.billing_rollup(&fixture.billing).unwrap();
    assert_eq!(rollup.reservations.len(), 2);
    assert!(rollup.reservations.contains(&left.id));
    assert!(rollup.reservations.contains(&right.id));
    assert!(rollup.amounts.contains(&exact(EvidenceUnit::Requests, 3)));
    // Estimated retained units for the three other charge dimensions: 2+3 each.
    assert!(
        rollup
            .amounts
            .contains(&estimated(EvidenceUnit::InputTokens, 5))
    );
    assert_eq!(
        exact_ledger_totals(&summary.records).unwrap(),
        vec![(EvidenceUnit::Requests, 3)]
    );

    // NotExecuted contributes no usage and does not invent a second billing row.
    let cancelled = fixture.hold(
        budget,
        1,
        fixture.alias("alias-c", "model-c"),
        UsageAttribution::default(),
    );
    ledger.reserve(cancelled.clone(), NOW).unwrap();
    ledger
        .settle(cancelled.id, QuotaSettlement::NotExecuted)
        .unwrap();
    let after = ledger.summarize_usage(LATER).unwrap();
    assert_eq!(after.by_billing.len(), 1);
    assert_eq!(after.records.len(), 3);
    assert!(
        after
            .records
            .iter()
            .find(|row| row.reservation == cancelled.id)
            .unwrap()
            .amounts
            .is_empty()
    );
    assert_eq!(
        after
            .billing_rollup(&fixture.billing)
            .unwrap()
            .reservations
            .len(),
        3
    );
}

#[test]
fn unsettled_holds_and_future_settlements_are_excluded() {
    let fixture = Fixture::new(10);
    let budget = fixture.budget();
    let open = fixture.hold(
        budget,
        1,
        fixture.alias("open", "m"),
        UsageAttribution::default(),
    );
    let settled = fixture.hold(
        budget,
        1,
        fixture.alias("done", "m"),
        UsageAttribution::default(),
    );
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger.reserve(open.clone(), NOW).unwrap();
    ledger.reserve(settled.clone(), NOW).unwrap();
    settle_reported(
        &mut ledger,
        &settled,
        vec![Quantity {
            unit: EvidenceUnit::Requests,
            amount: 1,
        }],
    );

    let as_of = UtcTimestamp::from_unix_millis(0);
    let empty: UsageSummary = ledger.summarize_usage(as_of).unwrap();
    assert!(empty.records.is_empty());

    let summary = ledger.summarize_usage(LATER).unwrap();
    assert_eq!(summary.records.len(), 1);
    assert_eq!(summary.records[0].reservation, settled.id);
}
