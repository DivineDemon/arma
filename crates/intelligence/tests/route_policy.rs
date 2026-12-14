//! P13.01: hard constraints filter before ranking; price cannot override
//! quality floors or permissions.

use std::{collections::BTreeSet, num::NonZeroU64};

use arma_domain::{
    Capability, ModelDescriptor, ModelId, ModelRoute, ProviderAccountId, ProviderId, Role,
    RoleBudget, RolePolicy, SpendLimit,
};
use arma_intelligence::{
    AccountAuthorization, DataPolicy, DeadlineConstraint, FitConstraints, HardConstraintDenial,
    HardConstraints, HealthConstraint, ModelRequirementsView, QualityFloor, RiskLevel,
    RouteCandidate, RoutingObjective, SpendConstraint, apply_hard_constraints, eligible_routes,
    policy_version, rank_eligible, select_route,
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
        prices: None,
        availability: None,
        provenance: None,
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
    }
}

fn capable(selected: ModelRoute, risk: RiskLevel, pico: u64, free: bool) -> RouteCandidate {
    RouteCandidate {
        descriptor: descriptor(
            selected,
            8_000,
            vec![Capability::StructuredOutput, Capability::ToolCalls],
        ),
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
