use std::sync::{Arc, Barrier};
use std::thread;

use arma_domain::*;
use arma_engine::team_budget::{
    admit_swarm, admit_team, open_shared_account, release_orchestration,
};
use arma_store::{PremiumReservePolicy, StateDirs, StoreError};

const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(10);
const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

struct Fixture {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    tokens: ScopedQuotaBucketKey,
    spend: ScopedQuotaBucketKey,
    account: SharedAccountOpen,
}

impl Fixture {
    fn new(capacity: u64, recursion: u64, limits: SubteamLimits) -> Self {
        Self::open(capacity, recursion, limits, QuotaAdmissionClass::Ordinary)
    }

    fn open(
        capacity: u64,
        recursion: u64,
        limits: SubteamLimits,
        admission: QuotaAdmissionClass,
    ) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let billing = BillingIdentity {
            account_id: BillingAccountId::generate(),
            provider_id: ProviderId("upstream".into()),
        };
        let mut registry = dirs.open_user().unwrap();
        let mut ledger = dirs.open_quota_ledger().unwrap();
        let mut keys = Vec::new();
        for (name, unit) in [
            ("tokens", EvidenceUnit::InputTokens),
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
                        unit,
                    },
                    EXPIRY,
                )
                .unwrap();
            keys.push(bucket);
        }
        let account = SharedAccountOpen {
            id: ReservationId::generate(),
            budget: envelope(capacity, capacity, 1_000),
            recursion_cap: recursion,
            limits,
            tokens: keys[0].clone(),
            spend: keys[1].clone(),
            admission,
        };
        open_shared_account(&mut ledger, &account, NOW).unwrap();
        Self {
            _temp: temp,
            dirs,
            tokens: keys[0].clone(),
            spend: keys[1].clone(),
            account,
        }
    }

    fn admit(
        &self,
        kind: OrchestrationKind,
        parent: ReservationId,
        budget: TeamBudget,
        members: u64,
        routes: Vec<RouteQuote>,
    ) -> Result<OrchestrationGrant, StoreError> {
        let request = OrchestrationAdmit {
            id: ReservationId::generate(),
            parent,
            kind,
            budget,
            members,
            routes,
        };
        let mut ledger = self.dirs.open_quota_ledger().unwrap();
        match kind {
            OrchestrationKind::Team => admit_team(&mut ledger, request, NOW),
            OrchestrationKind::Swarm => admit_swarm(&mut ledger, request, NOW),
            OrchestrationKind::Account => panic!("the account is opened, not admitted"),
        }
    }
}

fn envelope(tokens: u64, attempts: u64, time_ms: u64) -> TeamBudget {
    TeamBudget {
        tokens,
        spend_pico_usd: tokens,
        attempts,
        time_ms,
    }
}

fn quote(role: Role, model: &str, effort: &str, cost: TeamBudget) -> RouteQuote {
    RouteQuote {
        role,
        route: ModelRoute {
            provider_id: ProviderId("upstream".into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(model.into()),
        },
        effort: Some(ReasoningEffort(effort.into())),
        cost,
    }
}

fn budget_error(error: StoreError) -> NestedBudgetError {
    match error {
        StoreError::NestedBudget(error) => error,
        other => panic!("expected a nested budget error, got {other:?}"),
    }
}

fn limits(max_members: u64, max_depth: u64) -> SubteamLimits {
    SubteamLimits {
        max_members,
        max_depth,
    }
}

#[test]
fn concurrent_team_and_swarm_cannot_overbook_shared_account_or_recursion() {
    for (capacity, recursion, per) in [(100, 10, 40), (1_000, 2, 10), (13, 20, 3), (7, 7, 4)] {
        let fixture = Fixture::new(capacity, recursion, limits(8, 4));
        let requests: Vec<_> = (0..8)
            .map(|index| {
                let kind = if index % 2 == 0 {
                    OrchestrationKind::Team
                } else {
                    OrchestrationKind::Swarm
                };
                let role = if kind == OrchestrationKind::Team {
                    Role::Lead
                } else {
                    Role::Executor
                };
                let budget = envelope(per, per, 10);
                OrchestrationAdmit {
                    id: ReservationId::generate(),
                    parent: fixture.account.id,
                    kind,
                    budget,
                    members: 1,
                    routes: vec![
                        quote(role, "expensive", "high", envelope(per + 1, 1, 10)),
                        quote(role, "fitting", "low", budget),
                    ],
                }
            })
            .collect();
        let barrier = Arc::new(Barrier::new(requests.len()));
        let admitted = thread::scope(|scope| {
            requests
                .into_iter()
                .map(|request| {
                    let barrier = Arc::clone(&barrier);
                    let dirs = &fixture.dirs;
                    scope.spawn(move || {
                        barrier.wait();
                        let mut ledger = dirs.open_quota_ledger().unwrap();
                        let admit = if request.kind == OrchestrationKind::Team {
                            admit_team(&mut ledger, request.clone(), NOW)
                        } else {
                            admit_swarm(&mut ledger, request.clone(), NOW)
                        };
                        match admit {
                            Ok(grant) => {
                                assert_eq!(grant.depth, 1);
                                assert_eq!(grant.kind, request.kind);
                                assert_eq!(grant.route.route.model_id.0, "fitting");
                                assert_eq!(grant.route.effort.unwrap().0, "low");
                                assert_eq!(grant.route.cost, request.budget);
                                let retry = if request.kind == OrchestrationKind::Team {
                                    admit_team(&mut ledger, request, NOW)
                                } else {
                                    admit_swarm(&mut ledger, request, NOW)
                                };
                                assert_eq!(retry.unwrap().id, grant.id);
                                1
                            }
                            Err(
                                StoreError::NestedBudget(
                                    NestedBudgetError::OverBudget { .. }
                                    | NestedBudgetError::RecursionCap,
                                )
                                | StoreError::QuotaUnavailable,
                            ) => 0,
                            Err(error) => panic!("unexpected admission failure: {error:?}"),
                        }
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .sum::<u64>()
        });
        let expected = (capacity / per).min(recursion);
        assert_eq!(
            admitted, expected,
            "capacity {capacity} recursion {recursion}"
        );
        let ledger = fixture.dirs.open_quota_ledger().unwrap();
        let view = ledger.orchestration_view(fixture.account.id).unwrap();
        let left = capacity - expected * per;
        assert_eq!(view.budget.tokens, left);
        assert_eq!(view.budget.spend_pico_usd, left);
        assert_eq!(view.budget.attempts, left);
        assert_eq!(view.held.tokens, capacity);
        assert_eq!(view.recursion_free, recursion - expected);
        assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), left);
        assert_eq!(ledger.capacity_remaining(&fixture.spend).unwrap(), left);
        if left > 0 && view.recursion_free > 0 {
            let leftover = envelope(left, left, 10);
            let grant = fixture
                .admit(
                    OrchestrationKind::Swarm,
                    fixture.account.id,
                    leftover,
                    1,
                    vec![quote(Role::Executor, "fitting", "low", leftover)],
                )
                .unwrap();
            assert_eq!(grant.parent_retained.tokens, 0);
            assert!(
                fixture
                    .admit(
                        OrchestrationKind::Team,
                        fixture.account.id,
                        envelope(1, 1, 10),
                        1,
                        vec![quote(Role::Lead, "fitting", "low", envelope(1, 1, 10),)],
                    )
                    .is_err()
            );
        }
    }
}

#[test]
fn nested_routes_fit_the_parent_remainder_without_charging_the_pool_twice() {
    let fixture = Fixture::new(100, 10, limits(3, 2));
    open_shared_account(
        &mut fixture.dirs.open_quota_ledger().unwrap(),
        &fixture.account,
        NOW,
    )
    .unwrap();
    let team_budget = TeamBudget {
        tokens: 80,
        spend_pico_usd: 70,
        attempts: 6,
        time_ms: 100,
    };
    let lead_cost = TeamBudget {
        tokens: 30,
        spend_pico_usd: 10,
        attempts: 2,
        time_ms: 40,
    };
    let lead_routes = vec![quote(Role::Lead, "lead-high", "high", lead_cost)];
    let team = fixture
        .admit(
            OrchestrationKind::Team,
            fixture.account.id,
            team_budget,
            1,
            lead_routes.clone(),
        )
        .unwrap();
    assert_eq!(team.route.role, Role::Lead);
    assert_eq!(team.route.effort.unwrap().0, "high");
    assert_eq!(team.retained.tokens, 50);
    assert_eq!(team.retained.spend_pico_usd, 60);
    assert_eq!(team.retained.attempts, 4);
    assert_eq!(team.parent_retained.tokens, 20);
    assert_eq!(team.recursion_free, 9);

    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 20);
    assert_eq!(ledger.capacity_remaining(&fixture.spend).unwrap(), 30);
    let mut replay = OrchestrationAdmit {
        id: team.id,
        parent: fixture.account.id,
        kind: OrchestrationKind::Team,
        budget: team_budget,
        members: 1,
        routes: lead_routes,
    };
    replay.budget.tokens -= 1;
    assert!(matches!(
        admit_team(&mut ledger, replay.clone(), NOW),
        Err(StoreError::QuotaConflict)
    ));
    replay.budget = team_budget;
    assert_eq!(admit_team(&mut ledger, replay, NOW).unwrap().id, team.id);
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 20);

    let worker_budget = TeamBudget {
        tokens: 50,
        spend_pico_usd: 60,
        attempts: 4,
        time_ms: 100,
    };
    let worker = fixture
        .admit(
            OrchestrationKind::Team,
            team.id,
            worker_budget,
            1,
            vec![
                quote(Role::Executor, "worker-high", "high", envelope(51, 1, 10)),
                quote(
                    Role::Executor,
                    "worker-low",
                    "low",
                    TeamBudget {
                        tokens: 15,
                        spend_pico_usd: 5,
                        attempts: 1,
                        time_ms: 10,
                    },
                ),
            ],
        )
        .unwrap();
    assert_eq!(worker.route.route.model_id.0, "worker-low");
    assert_eq!(worker.route.effort.unwrap().0, "low");
    assert_eq!(worker.route.role, Role::Executor);
    assert_ne!(worker.route.route.model_id, team.route.route.model_id);
    assert_eq!(worker.parent_retained.tokens, 0);
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 20);
    assert_eq!(
        ledger
            .orchestration_view(fixture.account.id)
            .unwrap()
            .recursion_free,
        8
    );

    let over_route = fixture.admit(
        OrchestrationKind::Swarm,
        fixture.account.id,
        envelope(10, 1, 10),
        1,
        vec![quote(
            Role::Executor,
            "too-big",
            "high",
            envelope(11, 1, 10),
        )],
    );
    assert!(matches!(
        over_route,
        Err(StoreError::NestedBudget(
            NestedBudgetError::RouteExceedsEnvelope
        ))
    ));
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 20);

    let swarm = fixture
        .admit(
            OrchestrationKind::Swarm,
            fixture.account.id,
            TeamBudget {
                tokens: 20,
                spend_pico_usd: 30,
                attempts: 4,
                time_ms: 100,
            },
            1,
            vec![quote(
                Role::Researcher,
                "swarm-low",
                "low",
                TeamBudget {
                    tokens: 5,
                    spend_pico_usd: 5,
                    attempts: 1,
                    time_ms: 10,
                },
            )],
        )
        .unwrap();
    assert_eq!(swarm.kind, OrchestrationKind::Swarm);
    assert_eq!(swarm.parent_retained.tokens, 0);
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 0);
    assert_eq!(ledger.capacity_remaining(&fixture.spend).unwrap(), 0);
    assert!(
        fixture
            .admit(
                OrchestrationKind::Team,
                fixture.account.id,
                envelope(1, 1, 10),
                1,
                vec![quote(Role::Lead, "more", "low", envelope(1, 1, 10))],
            )
            .is_err()
    );
}

#[test]
fn subteam_depth_and_size_fail_closed_without_debiting() {
    let fixture = Fixture::new(50, 5, limits(2, 1));
    let ledger = fixture.dirs.open_quota_ledger().unwrap();
    let before = ledger.capacity_remaining(&fixture.tokens).unwrap();
    for (members, budget, error) in [
        (0, envelope(1, 1, 10), NestedBudgetError::EmptyNest),
        (3, envelope(1, 1, 10), NestedBudgetError::SubteamSize),
        (
            1,
            envelope(1, 1, 1_001),
            NestedBudgetError::OverBudget {
                dimension: BudgetDimension::TimeMs,
            },
        ),
        (
            1,
            envelope(1, 1_001, 10),
            NestedBudgetError::OverBudget {
                dimension: BudgetDimension::Attempts,
            },
        ),
    ] {
        let failed = fixture.admit(
            OrchestrationKind::Team,
            fixture.account.id,
            budget,
            members,
            vec![quote(Role::Lead, "lead", "low", budget)],
        );
        assert_eq!(budget_error(failed.unwrap_err()), error);
        assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), before);
    }
    assert!(matches!(
        fixture.admit(
            OrchestrationKind::Swarm,
            ReservationId::generate(),
            envelope(1, 1, 10),
            1,
            vec![quote(Role::Executor, "swarm", "low", envelope(1, 1, 10))],
        ),
        Err(StoreError::UnknownOrchestration(_))
    ));

    let team = fixture
        .admit(
            OrchestrationKind::Team,
            fixture.account.id,
            envelope(10, 2, 10),
            2,
            vec![quote(Role::Lead, "lead", "low", envelope(4, 1, 10))],
        )
        .unwrap();
    assert_eq!(team.depth, 1);
    let nested = fixture.admit(
        OrchestrationKind::Swarm,
        team.id,
        envelope(1, 1, 10),
        1,
        vec![quote(Role::Executor, "deep", "low", envelope(1, 1, 10))],
    );
    assert!(matches!(
        nested,
        Err(StoreError::NestedBudget(NestedBudgetError::SubteamDepth))
    ));
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 40);
    assert_eq!(
        ledger
            .orchestration_view(fixture.account.id)
            .unwrap()
            .recursion_free,
        3
    );
}

#[test]
fn release_restores_the_shared_account_and_recursion_cap() {
    let fixture = Fixture::new(100, 2, limits(4, 3));
    let team = fixture
        .admit(
            OrchestrationKind::Team,
            fixture.account.id,
            envelope(40, 4, 10),
            1,
            vec![quote(Role::Lead, "lead", "high", envelope(10, 1, 10))],
        )
        .unwrap();
    let worker = fixture
        .admit(
            OrchestrationKind::Team,
            team.id,
            envelope(15, 1, 10),
            1,
            vec![quote(Role::Executor, "worker", "low", envelope(5, 1, 10))],
        )
        .unwrap();
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 60);
    assert!(matches!(
        release_orchestration(&mut ledger, team.id),
        Err(StoreError::OrchestrationInUse(_))
    ));
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 60);
    release_orchestration(&mut ledger, worker.id).unwrap();
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 60);
    assert_eq!(
        ledger.orchestration_view(team.id).unwrap().budget.tokens,
        30
    );
    release_orchestration(&mut ledger, team.id).unwrap();
    let view = ledger.orchestration_view(fixture.account.id).unwrap();
    assert_eq!(view.budget.tokens, 100);
    assert_eq!(view.recursion_free, 2);
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 100);

    let held = fixture
        .admit(
            OrchestrationKind::Swarm,
            fixture.account.id,
            envelope(70, 1, 10),
            2,
            vec![quote(Role::Executor, "swarm", "low", envelope(10, 1, 10))],
        )
        .unwrap();
    assert_eq!(held.recursion_free, 0);
    assert!(matches!(
        fixture.admit(
            OrchestrationKind::Team,
            fixture.account.id,
            envelope(10, 1, 10),
            1,
            vec![quote(Role::Lead, "blocked", "low", envelope(1, 1, 10))],
        ),
        Err(StoreError::NestedBudget(NestedBudgetError::RecursionCap))
    ));
    release_orchestration(&mut ledger, held.id).unwrap();
    let restored = fixture
        .admit(
            OrchestrationKind::Team,
            fixture.account.id,
            envelope(70, 1, 10),
            2,
            vec![quote(Role::Lead, "after", "low", envelope(10, 1, 10))],
        )
        .unwrap();
    assert_eq!(restored.recursion_free, 0);
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 30);
}

#[test]
fn ordinary_orchestration_cannot_cross_the_shared_premium_floor() {
    let fixture = Fixture::new(10, 4, limits(4, 2));
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    for key in [&fixture.tokens, &fixture.spend] {
        ledger
            .set_premium_reserve(
                key,
                PremiumReservePolicy {
                    fraction_millionths: 200_000,
                    allow_ordinary: false,
                },
            )
            .unwrap();
    }
    let blocked = fixture.admit(
        OrchestrationKind::Team,
        fixture.account.id,
        envelope(9, 1, 10),
        1,
        vec![quote(Role::Lead, "lead", "high", envelope(1, 1, 10))],
    );
    assert!(matches!(blocked, Err(StoreError::QuotaReserveProtected)));
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 10);
    assert_eq!(
        ledger
            .orchestration_view(fixture.account.id)
            .unwrap()
            .budget
            .tokens,
        10
    );
    fixture
        .admit(
            OrchestrationKind::Swarm,
            fixture.account.id,
            envelope(8, 1, 10),
            1,
            vec![quote(Role::Executor, "swarm", "low", envelope(1, 1, 10))],
        )
        .unwrap();
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 2);
    assert!(matches!(
        fixture.admit(
            OrchestrationKind::Team,
            fixture.account.id,
            envelope(1, 1, 10),
            1,
            vec![quote(Role::Lead, "more", "low", envelope(1, 1, 10))],
        ),
        Err(StoreError::QuotaReserveProtected)
    ));

    let mut privileged = fixture.account.clone();
    privileged.id = ReservationId::generate();
    privileged.admission = QuotaAdmissionClass::Privileged;
    privileged.budget = envelope(2, 2, 1_000);
    privileged.recursion_cap = 1;
    open_shared_account(&mut ledger, &privileged, NOW).unwrap();
    let grant = fixture
        .admit(
            OrchestrationKind::Swarm,
            privileged.id,
            envelope(2, 1, 10),
            1,
            vec![quote(
                Role::Executor,
                "privileged",
                "low",
                envelope(1, 1, 10),
            )],
        )
        .unwrap();
    assert_eq!(grant.parent_retained.tokens, 0);
    assert_eq!(ledger.capacity_remaining(&fixture.tokens).unwrap(), 0);
}

#[test]
fn shared_account_cannot_open_above_pool_capacity() {
    let fixture = Fixture::new(10, 1, limits(2, 1));
    let mut open = fixture.account.clone();
    open.id = ReservationId::generate();
    open.budget.tokens = 11;
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    assert!(matches!(
        open_shared_account(&mut ledger, &open, NOW),
        Err(StoreError::QuotaUnavailable)
    ));
    assert!(matches!(
        ledger.orchestration_view(open.id),
        Err(StoreError::UnknownOrchestration(_))
    ));
}
