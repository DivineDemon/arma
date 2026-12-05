use arma_domain::*;
use arma_store::{PremiumReservePolicy, StateDirs, StoreError};

const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);
const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(10);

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

    fn budget(
        &self,
        parent: Option<QuotaBudgetId>,
        scope: Option<QuotaBudgetScope>,
        limits: Vec<QuotaCharge>,
    ) -> QuotaBudgetId {
        let id = QuotaBudgetId::generate();
        self.dirs
            .open_quota_ledger()
            .unwrap()
            .register_budget(QuotaBudget {
                id,
                parent,
                scope,
                limits,
            })
            .unwrap();
        id
    }

    fn request(
        &self,
        budget: QuotaBudgetId,
        amount: u64,
        admission: QuotaAdmissionClass,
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
            route: ModelRoute {
                provider_id: ProviderId("alias".into()),
                account_id: ProviderAccountId::generate(),
                model_id: ModelId("model".into()),
            },
            billing: self.billing.clone(),
            budget,
            charges,
            admission,
            attribution: UsageAttribution::default(),
        }
    }
}

#[test]
fn ordinary_work_cannot_exhaust_the_premium_reserve() {
    let fixture = Fixture::new(10);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    // 20% of 10 rounds up to 2 protected units on every charged bucket.
    ledger
        .set_premium_reserve(
            &fixture.charges[0].bucket,
            PremiumReservePolicy {
                fraction_millionths: 200_000,
                allow_ordinary: false,
            },
        )
        .unwrap();
    for charge in &fixture.charges[1..] {
        ledger
            .set_premium_reserve(
                &charge.bucket,
                PremiumReservePolicy {
                    fraction_millionths: 200_000,
                    allow_ordinary: false,
                },
            )
            .unwrap();
    }
    let budget = fixture.budget(None, None, vec![]);
    ledger
        .reserve(
            fixture.request(budget, 8, QuotaAdmissionClass::Ordinary),
            NOW,
        )
        .unwrap();
    assert!(matches!(
        ledger.reserve(
            fixture.request(budget, 1, QuotaAdmissionClass::Ordinary),
            NOW
        ),
        Err(StoreError::QuotaReserveProtected)
    ));
    ledger
        .reserve(
            fixture.request(budget, 2, QuotaAdmissionClass::Privileged),
            NOW,
        )
        .unwrap();
    assert!(matches!(
        ledger.reserve(
            fixture.request(budget, 1, QuotaAdmissionClass::Privileged),
            NOW
        ),
        Err(StoreError::QuotaUnavailable)
    ));
}

#[test]
fn explicit_policy_lets_ordinary_work_enter_the_reserve() {
    let fixture = Fixture::new(10);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    for charge in &fixture.charges {
        ledger
            .set_premium_reserve(
                &charge.bucket,
                PremiumReservePolicy {
                    fraction_millionths: 200_000,
                    allow_ordinary: true,
                },
            )
            .unwrap();
    }
    let budget = fixture.budget(None, None, vec![]);
    ledger
        .reserve(
            fixture.request(budget, 9, QuotaAdmissionClass::Ordinary),
            NOW,
        )
        .unwrap();
    ledger
        .reserve(
            fixture.request(budget, 1, QuotaAdmissionClass::Ordinary),
            NOW,
        )
        .unwrap();
}

#[test]
fn account_project_task_role_agent_budgets_nest_and_inherit_limits() {
    let fixture = Fixture::new(100);
    let mut limit = fixture.charges[3].clone();
    limit.quantity.amount = 5;
    let account = fixture.budget(
        None,
        Some(QuotaBudgetScope::Account {
            billing: fixture.billing.clone(),
        }),
        vec![limit.clone()],
    );
    let project = fixture.budget(
        Some(account),
        Some(QuotaBudgetScope::Project {
            project: ProjectId::generate(),
        }),
        vec![],
    );
    let task = fixture.budget(
        Some(project),
        Some(QuotaBudgetScope::Task {
            task: RootTaskId::generate(),
        }),
        vec![],
    );
    let role = fixture.budget(
        Some(task),
        Some(QuotaBudgetScope::Role {
            role: Role::Reviewer,
        }),
        vec![],
    );
    let agent = fixture.budget(
        Some(role),
        Some(QuotaBudgetScope::Agent {
            attempt: AttemptId::generate(),
        }),
        vec![],
    );
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    ledger
        .reserve(
            fixture.request(agent, 4, QuotaAdmissionClass::Ordinary),
            NOW,
        )
        .unwrap();
    assert!(matches!(
        ledger.reserve(
            fixture.request(agent, 2, QuotaAdmissionClass::Ordinary),
            NOW
        ),
        Err(StoreError::QuotaBudgetExceeded)
    ));
}

#[test]
fn scoped_budgets_reject_skipped_hierarchy_levels() {
    let fixture = Fixture::new(20);
    let account = fixture.budget(
        None,
        Some(QuotaBudgetScope::Account {
            billing: fixture.billing.clone(),
        }),
        vec![],
    );
    let id = QuotaBudgetId::generate();
    assert!(matches!(
        fixture
            .dirs
            .open_quota_ledger()
            .unwrap()
            .register_budget(QuotaBudget {
                id,
                parent: Some(account),
                scope: Some(QuotaBudgetScope::Role {
                    role: Role::Executor,
                }),
                limits: vec![],
            }),
        Err(StoreError::InvalidEventField("budget scope hierarchy"))
    ));
    assert!(matches!(
        fixture
            .dirs
            .open_quota_ledger()
            .unwrap()
            .register_budget(QuotaBudget {
                id: QuotaBudgetId::generate(),
                parent: None,
                scope: Some(QuotaBudgetScope::Project {
                    project: ProjectId::generate(),
                }),
                limits: vec![],
            }),
        Err(StoreError::InvalidEventField("root budget scope"))
    ));
}
