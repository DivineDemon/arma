//! P13.01: hard constraints filter before ranking; price cannot override
//! quality floors or permissions.

use std::{collections::BTreeSet, num::NonZeroU64};

use arma_domain::{
    Capability, EvidenceSource, ModelDescriptor, ModelId, ModelRoute, PriceQuote, PriceUnit,
    Provenance, ProviderAccountId, ProviderId, Role, RoleBudget, RolePolicy, SpendLimit,
    UtcTimestamp,
};
use arma_intelligence::{
    AccountAuthorization, DataPolicy, DeadlineConstraint, EligibleRoute, FitConstraints,
    HardConstraintDenial, HardConstraints, HealthConstraint, ModelRequirementsView,
    PRICING_STALE_AFTER_MS, PolicyClock, QualityFloor, RiskLevel, RouteCandidate, RoutingObjective,
    SpendConstraint, apply_hard_constraints, eligible_routes, policy_version, rank_eligible,
    select_route,
};

fn account(n: u8) -> ProviderAccountId {
    format!("00000000-0000-4000-8000-0000000000{n:02x}")
        .parse()
        .unwrap()
}

fn route(provider: &str, account_n: u8, model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId(provider.into()),
        account_id: account(account_n),
        model_id: ModelId(model.into()),
    }
}

fn fresh_provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: "endpoints".into(),
        observed_at: UtcTimestamp::from_unix_millis(10),
    }
}

fn descriptor(selected: ModelRoute, context: u64, caps: Vec<Capability>) -> ModelDescriptor {
    ModelDescriptor {
        route: selected,
        display_name: None,
        context_window_tokens: NonZeroU64::new(context),
        max_output_tokens: NonZeroU64::new(context / 2),
        input_modalities: Some(vec![arma_domain::Modality::Text]),
        output_modalities: Some(vec![arma_domain::Modality::Text]),
        capabilities: Some(caps),
        reasoning: None,
        prices: Some(zero_quotes()),
        availability: Some(arma_domain::ModelAvailability::Listed),
        provenance: Some(fresh_provenance()),
    }
}

fn base_constraints(accounts: BTreeSet<ProviderAccountId>) -> HardConstraints {
    HardConstraints {
        quality_floor: QualityFloor {
            min_risk: RiskLevel::High,
        },
        fit: FitConstraints {
            requirements: ModelRequirementsView {
                input_tokens: 1_000,
                output_tokens: 500,
                input_modalities: vec![arma_domain::Modality::Text],
                output_modalities: vec![arma_domain::Modality::Text],
                capabilities: vec![Capability::StructuredOutput],
                reasoning_effort: None,
            },
        },
        data_policy: DataPolicy::Unrestricted {},
        account: AccountAuthorization {
            allowed_accounts: accounts,
        },
        spend: SpendConstraint {
            spend: SpendLimit::Capped {
                task_pico_usd: NonZeroU64::new(1_000).unwrap(),
                utc_day_pico_usd: NonZeroU64::new(10_000).unwrap(),
                utc_month_per_account_pico_usd: NonZeroU64::new(100_000).unwrap(),
            },
            remaining_pico_usd: 500,
        },
        deadline: None,
        health: HealthConstraint {
            reject_blocked: true,
        },
        role_override: None,
        clock: PolicyClock {
            now: UtcTimestamp::from_unix_millis(100),
        },
    }
}

fn capable(selected: ModelRoute, risk: RiskLevel, pico: u64, free: bool) -> RouteCandidate {
    let mut desc = descriptor(
        selected,
        8_000,
        vec![Capability::StructuredOutput, Capability::ToolCalls],
    );
    desc.prices = Some(if free && pico == 0 {
        zero_quotes()
    } else {
        vec![
            quote(PriceUnit::InputToken, 0),
            quote(PriceUnit::OutputToken, 0),
            quote(PriceUnit::Request, pico),
        ]
    });
    RouteCandidate {
        descriptor: desc,
        risk_capability: risk,
        account_authorized: true,
        known_pico_usd: Some(pico),
        free,
        health_blocked: false,
        estimated_latency_ms: Some(1_000),
        upper_bound_pico_usd: Some(pico),
    }
}

#[test]
fn risk_floor_helper_rejects_unassessed_capability() {
    assert!(RiskLevel::Critical.satisfies_floor(RiskLevel::High));
    assert!(RiskLevel::High.satisfies_floor(RiskLevel::High));
    assert!(!RiskLevel::Elevated.satisfies_floor(RiskLevel::High));
    assert!(!RiskLevel::Unassessed.satisfies_floor(RiskLevel::Low));
    assert!(RiskLevel::Low.satisfies_floor(RiskLevel::Unassessed));
}

#[test]
fn hard_constraints_run_before_ranking_and_price_cannot_waive_quality() {
    let cheap = route("bargain", 1, "cheap/weak");
    let strong = route("premium", 2, "premium/strong");
    let accounts = BTreeSet::from([cheap.account_id, strong.account_id]);
    let constraints = base_constraints(accounts);

    let cheap_candidate = capable(cheap.clone(), RiskLevel::Low, 1, true);
    let strong_candidate = capable(strong.clone(), RiskLevel::Critical, 100, false);
    let candidates = vec![cheap_candidate.clone(), strong_candidate.clone()];

    let verdicts = apply_hard_constraints(&constraints, &candidates);
    assert_eq!(verdicts.len(), 2);
    assert!(matches!(
        &verdicts[0].outcome,
        Err(HardConstraintDenial::QualityFloor {
            required: RiskLevel::High,
            capability: RiskLevel::Low
        })
    ));
    assert!(verdicts[1].outcome.is_ok());

    let eligible = eligible_routes(&constraints, &candidates);
    assert_eq!(eligible.len(), 1);
    assert_eq!(eligible[0].candidate.descriptor.route, strong);

    // Ranking only sees survivors: the free/cheap reject is absent, so price
    // cannot resurrect it even under a free-first objective.
    let ranked = rank_eligible(RoutingObjective::CostEfficientAmongFeasible, &eligible);
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].candidate.descriptor.route, strong);

    let selected = select_route(
        RoutingObjective::CostEfficientAmongFeasible,
        &constraints,
        &candidates,
    )
    .unwrap();
    assert_eq!(selected.candidate.descriptor.route, strong);
    assert!(!selected.candidate.free);
    assert_eq!(policy_version(), "route-policy/v1");
}

#[test]
fn price_cannot_override_account_or_data_policy_permissions() {
    let allowed = route("trusted", 3, "trusted/ok");
    let foreign = route("shadow", 4, "shadow/free");
    let denied_provider = route("blocked-host", 3, "blocked/free");

    let mut constraints = base_constraints(BTreeSet::from([allowed.account_id]));
    constraints.quality_floor.min_risk = RiskLevel::Low;
    constraints.data_policy = DataPolicy::DenyProviders {
        providers: BTreeSet::from([ProviderId("blocked-host".into())]),
    };

    let ok = capable(allowed.clone(), RiskLevel::Low, 50, false);
    let mut unauthorized = capable(foreign.clone(), RiskLevel::Critical, 0, true);
    unauthorized.account_authorized = true; // account not in allow-list still fails
    let denied = capable(denied_provider.clone(), RiskLevel::Critical, 0, true);

    let verdicts = apply_hard_constraints(&constraints, &[ok.clone(), unauthorized, denied]);
    assert!(verdicts[0].outcome.is_ok());
    assert!(matches!(
        verdicts[1].outcome,
        Err(HardConstraintDenial::AccountUnauthorized { .. })
    ));
    assert!(matches!(
        verdicts[2].outcome,
        Err(HardConstraintDenial::DataPolicy { .. })
    ));

    let selected = select_route(
        RoutingObjective::CostEfficientAmongFeasible,
        &constraints,
        &[
            capable(foreign, RiskLevel::Critical, 0, true),
            ok,
            capable(denied_provider, RiskLevel::Critical, 0, true),
        ],
    )
    .unwrap();
    assert_eq!(selected.candidate.descriptor.route, allowed);
}

#[test]
fn role_override_and_health_and_deadline_are_hard_gates() {
    let preferred = route("alpha", 5, "alpha/exec");
    let fallback = route("beta", 6, "beta/exec");
    let other = route("gamma", 7, "gamma/cheap");
    let accounts = BTreeSet::from([preferred.account_id, fallback.account_id, other.account_id]);
    let mut constraints = base_constraints(accounts);
    constraints.quality_floor.min_risk = RiskLevel::Low;
    constraints.role_override = Some(RolePolicy {
        role: Role::Executor,
        preferred_route: Some(preferred.clone()),
        reasoning_effort: None,
        fallback_routes: vec![fallback.clone()],
        budget: RoleBudget::Inherit {},
    });
    constraints.deadline = Some(DeadlineConstraint {
        remaining_ms: 2_000,
    });

    let mut preferred_c = capable(preferred.clone(), RiskLevel::Low, 40, false);
    preferred_c.estimated_latency_ms = Some(1_500);
    let mut fallback_c = capable(fallback.clone(), RiskLevel::Low, 10, true);
    fallback_c.estimated_latency_ms = Some(500);
    let mut other_c = capable(other.clone(), RiskLevel::Critical, 1, true);
    other_c.estimated_latency_ms = Some(100);
    let mut sick = capable(preferred.clone(), RiskLevel::Low, 1, true);
    sick.health_blocked = true;
    sick.estimated_latency_ms = Some(100);
    let mut slow = capable(fallback.clone(), RiskLevel::Low, 1, true);
    slow.estimated_latency_ms = Some(5_000);

    let verdicts = apply_hard_constraints(
        &constraints,
        &[preferred_c.clone(), fallback_c.clone(), other_c, sick, slow],
    );
    assert!(verdicts[0].outcome.is_ok());
    assert!(verdicts[1].outcome.is_ok());
    assert!(matches!(
        verdicts[2].outcome,
        Err(HardConstraintDenial::RoleOverride {
            role: Role::Executor
        })
    ));
    assert!(matches!(
        verdicts[3].outcome,
        Err(HardConstraintDenial::HealthBlocked)
    ));
    assert!(matches!(
        verdicts[4].outcome,
        Err(HardConstraintDenial::Deadline { .. })
    ));

    // Among role-allowed survivors, free-first ranking prefers the fallback.
    let selected = select_route(
        RoutingObjective::CostEfficientAmongFeasible,
        &constraints,
        &[preferred_c, fallback_c],
    )
    .unwrap();
    assert_eq!(selected.candidate.descriptor.route, fallback);
}

#[test]
fn free_only_spend_rejects_payable_even_when_cheaper_than_nothing() {
    let free = route("free", 8, "free/ok");
    let paid = route("paid", 9, "paid/ok");
    let mut constraints = base_constraints(BTreeSet::from([free.account_id, paid.account_id]));
    constraints.quality_floor.min_risk = RiskLevel::Low;
    constraints.spend = SpendConstraint {
        spend: SpendLimit::FreeOnly,
        remaining_pico_usd: 0,
    };

    let free_c = capable(free.clone(), RiskLevel::Low, 0, true);
    let mut paid_c = capable(paid.clone(), RiskLevel::Critical, 1, false);
    paid_c.upper_bound_pico_usd = Some(1);

    let verdicts = apply_hard_constraints(&constraints, &[paid_c, free_c]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
    assert!(verdicts[1].outcome.is_ok());
    assert_eq!(
        select_route(
            RoutingObjective::CostEfficientAmongFeasible,
            &constraints,
            &[
                capable(paid, RiskLevel::Critical, 1, false),
                capable(free.clone(), RiskLevel::Low, 0, true),
            ],
        )
        .unwrap()
        .candidate
        .descriptor
        .route,
        free
    );
}

#[test]
fn fit_constraints_reject_insufficient_context_before_price_ranking() {
    let tiny = route("tiny", 10, "tiny/model");
    let wide = route("wide", 11, "wide/model");
    let accounts = BTreeSet::from([tiny.account_id, wide.account_id]);
    let mut constraints = base_constraints(accounts);
    constraints.quality_floor.min_risk = RiskLevel::Low;
    constraints.fit.requirements.input_tokens = 10_000;
    constraints.fit.requirements.output_tokens = 2_000;

    let mut small = capable(tiny.clone(), RiskLevel::Critical, 0, true);
    small.descriptor = descriptor(tiny.clone(), 4_000, vec![Capability::StructuredOutput]);
    let mut large = capable(wide.clone(), RiskLevel::Low, 100, false);
    large.descriptor = descriptor(wide.clone(), 32_000, vec![Capability::StructuredOutput]);
    large.descriptor.prices = Some(vec![
        quote(PriceUnit::InputToken, 0),
        quote(PriceUnit::OutputToken, 0),
        quote(PriceUnit::Request, 100),
    ]);

    let verdicts = apply_hard_constraints(&constraints, &[small, large.clone()]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Fit { .. })
    ));
    assert!(verdicts[1].outcome.is_ok());
    assert_eq!(
        select_route(
            RoutingObjective::CostEfficientAmongFeasible,
            &constraints,
            &[capable(tiny, RiskLevel::Critical, 0, true), large,],
        )
        .unwrap()
        .candidate
        .descriptor
        .route,
        wide
    );
}

fn quote(unit: PriceUnit, pico_usd: u64) -> PriceQuote {
    PriceQuote { unit, pico_usd }
}

fn with_prices(
    mut candidate: RouteCandidate,
    prices: Option<Vec<PriceQuote>>,
    provenance: Option<Provenance>,
) -> RouteCandidate {
    candidate.descriptor.prices = prices;
    candidate.descriptor.provenance = provenance;
    candidate
}

fn capped_constraints(
    accounts: BTreeSet<ProviderAccountId>,
    task: u64,
    day: u64,
    month: u64,
    remaining: u64,
) -> HardConstraints {
    let mut constraints = base_constraints(accounts);
    constraints.quality_floor.min_risk = RiskLevel::Low;
    constraints.spend = SpendConstraint {
        spend: SpendLimit::Capped {
            task_pico_usd: NonZeroU64::new(task).unwrap(),
            utc_day_pico_usd: NonZeroU64::new(day).unwrap(),
            utc_month_per_account_pico_usd: NonZeroU64::new(month).unwrap(),
        },
        remaining_pico_usd: remaining,
    };
    constraints
}

fn zero_quotes() -> Vec<PriceQuote> {
    vec![
        quote(PriceUnit::InputToken, 0),
        quote(PriceUnit::OutputToken, 0),
    ]
}

#[test]
fn raw_free_flag_requires_consistent_zero_pricing_evidence() {
    let spoof = route("spoof", 12, "spoof/free");
    let constraints = capped_constraints(
        BTreeSet::from([spoof.account_id]),
        100_000,
        100_000,
        100_000,
        100_000,
    );

    let inconsistent = with_prices(
        capable(spoof.clone(), RiskLevel::Low, 0, true),
        Some(vec![
            quote(PriceUnit::InputToken, 1),
            quote(PriceUnit::OutputToken, 1),
        ]),
        None,
    );
    let verdicts = apply_hard_constraints(&constraints, std::slice::from_ref(&inconsistent));
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let mut free_only = constraints.clone();
    free_only.spend.spend = SpendLimit::FreeOnly;
    free_only.spend.remaining_pico_usd = 0;
    let verdicts = apply_hard_constraints(&free_only, std::slice::from_ref(&inconsistent));
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let unverified = with_prices(
        capable(spoof.clone(), RiskLevel::Low, 0, true),
        Some(zero_quotes()),
        Some(Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "guess".into(),
            observed_at: UtcTimestamp::from_unix_millis(10),
        }),
    );
    let verdicts = apply_hard_constraints(&constraints, &[unverified]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let genuine = with_prices(
        capable(spoof, RiskLevel::Low, 0, true),
        Some(zero_quotes()),
        Some(Provenance {
            source: EvidenceSource::ProviderReported,
            method: "endpoints".into(),
            observed_at: UtcTimestamp::from_unix_millis(10),
        }),
    );
    let verdicts = apply_hard_constraints(&constraints, std::slice::from_ref(&genuine));
    assert!(verdicts[0].outcome.is_ok());
    let verdicts = apply_hard_constraints(&free_only, &[genuine]);
    assert!(verdicts[0].outcome.is_ok());
}

#[test]
fn upper_bound_is_derived_from_descriptor_prices_and_validated() {
    let paid = route("priced", 13, "priced/paid");
    let accounts = BTreeSet::from([paid.account_id]);
    let prices = vec![
        quote(PriceUnit::InputToken, 2),
        quote(PriceUnit::OutputToken, 4),
    ];
    // Requirements are 1000 input / 500 output => derived bound 4000.
    let mut candidate = with_prices(
        capable(paid.clone(), RiskLevel::Low, 100, false),
        Some(prices.clone()),
        Some(fresh_provenance()),
    );
    candidate.upper_bound_pico_usd = Some(1);

    let strict = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 3_999);
    let verdicts = apply_hard_constraints(&strict, std::slice::from_ref(&candidate));
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let exact = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 4_000);
    let verdicts = apply_hard_constraints(&exact, std::slice::from_ref(&candidate));
    assert!(verdicts[0].outcome.is_ok());

    let mut missing = candidate.clone();
    missing.upper_bound_pico_usd = None;
    let verdicts = apply_hard_constraints(&exact, &[missing]);
    assert!(verdicts[0].outcome.is_ok());

    let with_request = vec![
        quote(PriceUnit::InputToken, 2),
        quote(PriceUnit::OutputToken, 4),
        quote(PriceUnit::Request, 50),
    ];
    let request_candidate = with_prices(
        capable(paid.clone(), RiskLevel::Low, 100, false),
        Some(with_request),
        Some(fresh_provenance()),
    );
    let short = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 4_049);
    let verdicts = apply_hard_constraints(&short, std::slice::from_ref(&request_candidate));
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
    let enough = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 4_050);
    let verdicts = apply_hard_constraints(&enough, &[request_candidate]);
    assert!(verdicts[0].outcome.is_ok());

    let unmodeled = with_prices(
        capable(paid.clone(), RiskLevel::Low, 100, false),
        Some(vec![
            quote(PriceUnit::InputToken, 2),
            quote(PriceUnit::OutputToken, 4),
            quote(PriceUnit::CacheReadToken, 1),
        ]),
        Some(fresh_provenance()),
    );
    let wide = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 100_000);
    let verdicts = apply_hard_constraints(&wide, &[unmodeled]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let unverified = with_prices(
        capable(paid, RiskLevel::Low, 100, false),
        Some(prices),
        Some(Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "guess".into(),
            observed_at: UtcTimestamp::from_unix_millis(10),
        }),
    );
    let verdicts = apply_hard_constraints(&wide, &[unverified]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
}

#[test]
fn zero_bound_and_cap_ceilings_are_enforced() {
    let paid = route("caps", 14, "caps/paid");
    let accounts = BTreeSet::from([paid.account_id]);
    let prices = vec![
        quote(PriceUnit::InputToken, 1),
        quote(PriceUnit::OutputToken, 2),
    ];

    let zero_bound = with_prices(
        capable(paid.clone(), RiskLevel::Low, 0, false),
        Some(prices.clone()),
        None,
    );
    let wide = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 100_000);
    let verdicts = apply_hard_constraints(&wide, &[zero_bound]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let mut derived_zero = with_prices(
        capable(paid.clone(), RiskLevel::Low, 1_000, false),
        Some(zero_quotes()),
        None,
    );
    derived_zero.upper_bound_pico_usd = None;
    let verdicts = apply_hard_constraints(&wide, &[derived_zero]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let candidate = with_prices(
        capable(paid.clone(), RiskLevel::Low, 2_000, false),
        Some(prices),
        Some(fresh_provenance()),
    );
    for (task, day, month) in [
        (1_999, 10_000, 10_000),
        (10_000, 1_999, 10_000),
        (10_000, 10_000, 1_999),
    ] {
        let constraints = capped_constraints(accounts.clone(), task, day, month, 100_000);
        let verdicts = apply_hard_constraints(&constraints, std::slice::from_ref(&candidate));
        assert!(
            matches!(verdicts[0].outcome, Err(HardConstraintDenial::Spend { .. })),
            "task={task} day={day} month={month}: {:?}",
            verdicts[0].outcome
        );
    }
    let exact = capped_constraints(accounts.clone(), 2_000, 10_000, 10_000, 100_000);
    let verdicts = apply_hard_constraints(&exact, std::slice::from_ref(&candidate));
    assert!(verdicts[0].outcome.is_ok());

    let mut larger_bound = candidate;
    larger_bound.upper_bound_pico_usd = Some(5_000);
    let tighter = capped_constraints(accounts, 4_000, 10_000, 10_000, 100_000);
    let verdicts = apply_hard_constraints(&tighter, &[larger_bound]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
}

#[test]
fn ranking_ignores_raw_free_flag_without_zero_cost_evidence() {
    let spoof_route = route("rank-spoof", 15, "rank/spoof");
    let paid_route = route("rank-paid", 16, "rank/paid");
    let free_route = route("rank-free", 17, "rank/free");

    let mut spoof = capable(spoof_route.clone(), RiskLevel::Low, 0, true);
    spoof.known_pico_usd = Some(100);
    let paid = capable(paid_route.clone(), RiskLevel::Low, 10, false);
    let free = capable(free_route.clone(), RiskLevel::Low, 0, true);

    let eligible: Vec<EligibleRoute> = [spoof, paid, free]
        .into_iter()
        .map(|candidate| EligibleRoute { candidate })
        .collect();
    let ranked = rank_eligible(RoutingObjective::CostEfficientAmongFeasible, &eligible);
    let order: Vec<_> = ranked
        .iter()
        .map(|route| route.candidate.descriptor.route.clone())
        .collect();
    assert_eq!(order, vec![free_route, paid_route, spoof_route]);
}

#[test]
fn account_authorization_requires_boolean_and_allowlist() {
    let allowed = route("allowed", 18, "allowed/model");
    let constraints = capped_constraints(
        BTreeSet::from([allowed.account_id]),
        100_000,
        100_000,
        100_000,
        100_000,
    );
    let mut candidate = capable(allowed, RiskLevel::Low, 10, false);
    candidate.account_authorized = false;
    let verdicts = apply_hard_constraints(&constraints, &[candidate]);
    assert!(matches!(
        verdicts[0].outcome,
        Err(HardConstraintDenial::AccountUnauthorized { .. })
    ));
}

#[test]
fn none_provenance_none_prices_and_stale_clock_fail_closed() {
    let target = route("strict", 19, "strict/model");
    let accounts = BTreeSet::from([target.account_id]);
    let capped = capped_constraints(accounts.clone(), 100_000, 100_000, 100_000, 100_000);
    let mut free_only = capped.clone();
    free_only.spend.spend = SpendLimit::FreeOnly;
    free_only.spend.remaining_pico_usd = 0;

    // 1. None provenance denied for both free and paid candidates.
    let free_no_prov = with_prices(
        capable(target.clone(), RiskLevel::Low, 0, true),
        Some(zero_quotes()),
        None,
    );
    assert!(matches!(
        apply_hard_constraints(&free_only, &[free_no_prov])[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
    let paid_no_prov = with_prices(
        capable(target.clone(), RiskLevel::Low, 10, false),
        Some(vec![
            quote(PriceUnit::InputToken, 1),
            quote(PriceUnit::OutputToken, 1),
        ]),
        None,
    );
    assert!(matches!(
        apply_hard_constraints(&capped, &[paid_no_prov])[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    // 2. None prices denied for both free and paid candidates.
    let free_no_prices = with_prices(
        capable(target.clone(), RiskLevel::Low, 0, true),
        None,
        Some(fresh_provenance()),
    );
    assert!(matches!(
        apply_hard_constraints(&free_only, &[free_no_prices])[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
    let paid_no_prices = with_prices(
        capable(target.clone(), RiskLevel::Low, 10, false),
        None,
        Some(fresh_provenance()),
    );
    assert!(matches!(
        apply_hard_constraints(&capped, &[paid_no_prices])[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    // 3. Stale or future provenance rejected against PolicyClock.
    let ttl = i64::try_from(PRICING_STALE_AFTER_MS).unwrap();
    let mut stale_constraints = free_only.clone();
    stale_constraints.clock = PolicyClock {
        now: UtcTimestamp::from_unix_millis(10 + ttl + 1),
    };
    let fresh_free = capable(target.clone(), RiskLevel::Low, 0, true);
    assert!(matches!(
        apply_hard_constraints(&stale_constraints, std::slice::from_ref(&fresh_free))[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));

    let mut future_constraints = free_only;
    future_constraints.clock = PolicyClock {
        now: UtcTimestamp::from_unix_millis(9),
    };
    assert!(matches!(
        apply_hard_constraints(&future_constraints, &[fresh_free])[0].outcome,
        Err(HardConstraintDenial::Spend { .. })
    ));
}
