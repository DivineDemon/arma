use arma_domain::{ModelDescriptor, PriceUnit, ProviderAccount, Role, StrategyKind, StrategyPlan};
use serde_json::{Value, json};

fn route() -> Value {
    json!({
        "provider_id": "custom-adapter",
        "account_id": "00000000-0000-4000-8000-000000000001",
        "model_id": "example/model"
    })
}

#[test]
fn omitted_metadata_stays_unknown() {
    let model: ModelDescriptor = serde_json::from_value(json!({ "route": route() })).unwrap();
    assert!(model.display_name.is_none());
    assert!(model.context_window_tokens.is_none());
    assert!(model.max_output_tokens.is_none());
    assert!(model.capabilities.is_none());
    assert!(model.reasoning.is_none());
    assert!(model.prices.is_none());

    let account: ProviderAccount = serde_json::from_value(json!({
        "id": model.route.account_id,
        "provider_id": model.route.provider_id,
        "adapter_kind": "direct_model"
    }))
    .unwrap();
    assert!(account.credential_ref.is_none());
}

#[test]
fn price_requires_a_recognized_unit() {
    for quote in [
        json!({"pico_usd": 0}),
        json!({"unit": "per_word", "pico_usd": 0}),
    ] {
        assert!(
            serde_json::from_value::<ModelDescriptor>(json!({
                "route": route(), "prices": [quote]
            }))
            .is_err()
        );
    }

    let model: ModelDescriptor = serde_json::from_value(json!({
        "route": route(), "prices": [{"unit": "input_token", "pico_usd": 0}]
    }))
    .unwrap();
    let quote = model.prices.unwrap()[0];
    assert_eq!((quote.unit, quote.pico_usd), (PriceUnit::InputToken, 0));
}

#[test]
fn role_and_strategy_round_trip_with_native_effort() {
    let plan: StrategyPlan = serde_json::from_value(json!({
        "root_task_id": "00000000-0000-4000-8000-000000000002",
        "kind": "decision_council",
        "roles": [{
            "role": "council_chair",
            "preferred_route": route(),
            "reasoning_effort": "provider-specific-tier"
        }]
    }))
    .unwrap();
    assert_eq!(plan.kind, StrategyKind::DecisionCouncil);
    assert_eq!(plan.roles[0].role, Role::CouncilChair);
    assert!(plan.roles[0].fallback_routes.is_empty());
    assert_eq!(
        serde_json::from_value::<StrategyPlan>(serde_json::to_value(&plan).unwrap()).unwrap(),
        plan
    );
}
