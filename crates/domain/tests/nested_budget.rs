use arma_domain::*;

fn budget(tokens: u64, attempts: u64, time_ms: u64) -> TeamBudget {
    TeamBudget {
        tokens,
        spend_pico_usd: tokens,
        attempts,
        time_ms,
    }
}

fn quote(tokens: u64, effort: &str) -> RouteQuote {
    RouteQuote {
        role: Role::Executor,
        route: ModelRoute {
            provider_id: ProviderId("upstream".into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(effort.into()),
        },
        effort: Some(ReasoningEffort(effort.into())),
        cost: budget(tokens, 1, 10),
    }
}

#[test]
fn child_allocation_fits_parent_consumables_and_time_ceiling() {
    let parent = budget(u64::MAX, u64::MAX, 50);
    let child = budget(1, 2, 50);
    let retained = fit_nested(parent, child).unwrap();
    assert_eq!(retained.tokens, u64::MAX - 1);
    assert_eq!(retained.spend_pico_usd, u64::MAX - 1);
    assert_eq!(retained.attempts, u64::MAX - 2);
    assert_eq!(retained.time_ms, 50);

    assert_eq!(
        fit_nested(budget(5, 5, 50), budget(6, 1, 50)).unwrap_err(),
        NestedBudgetError::OverBudget {
            dimension: BudgetDimension::Tokens
        }
    );
    assert_eq!(
        fit_nested(budget(5, 1, 50), budget(1, 2, 50)).unwrap_err(),
        NestedBudgetError::OverBudget {
            dimension: BudgetDimension::Attempts
        }
    );
    assert_eq!(
        fit_nested(budget(5, 5, 50), budget(1, 1, 51)).unwrap_err(),
        NestedBudgetError::OverBudget {
            dimension: BudgetDimension::TimeMs
        }
    );
}

#[test]
fn routing_keeps_the_first_quote_that_fits_the_envelope() {
    let envelope = budget(20, 2, 30);
    let quotes = [quote(21, "high"), quote(20, "low"), quote(1, "minimal")];
    let selected = route_under_envelope(envelope, &quotes).unwrap();
    assert_eq!(selected.effort.as_ref().unwrap().0, "low");
    assert_eq!(selected.cost.tokens, 20);

    assert_eq!(
        route_under_envelope(envelope, &[quote(30, "high")]).unwrap_err(),
        NestedBudgetError::RouteExceedsEnvelope
    );
    assert_eq!(
        route_under_envelope(envelope, &[]).unwrap_err(),
        NestedBudgetError::RouteExceedsEnvelope
    );
}

#[test]
fn subteam_limits_fail_closed_on_depth_size_and_recursion() {
    let limits = SubteamLimits {
        max_members: 2,
        max_depth: 1,
    };
    assert_eq!(
        check_subteam_limits(OrchestrationKind::Team, 2, 1, 4, limits).unwrap_err(),
        NestedBudgetError::SubteamDepth
    );
    assert_eq!(
        check_subteam_limits(OrchestrationKind::Swarm, 2, 1, 4, limits).unwrap_err(),
        NestedBudgetError::SubteamDepth
    );
    assert_eq!(
        check_subteam_limits(OrchestrationKind::Team, 1, 3, 4, limits).unwrap_err(),
        NestedBudgetError::SubteamSize
    );
    check_subteam_limits(OrchestrationKind::Swarm, 1, 3, 4, limits).unwrap();
    assert_eq!(
        check_subteam_limits(OrchestrationKind::Swarm, 1, 5, 4, limits).unwrap_err(),
        NestedBudgetError::RecursionCap
    );
    assert_eq!(
        check_subteam_limits(OrchestrationKind::Team, 1, 0, 4, limits).unwrap_err(),
        NestedBudgetError::EmptyNest
    );
    check_subteam_limits(OrchestrationKind::Team, 1, 2, 2, limits).unwrap();
}
