use arma_domain::{
    ModelDescriptor, PriceUnit, ProviderAccount, Role, RoleBudget, RolePolicy, StrategyKind,
};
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
fn role_and_strategy_kind_round_trip_with_native_effort() {
    let wires = [
        (StrategyKind::Solo, "solo"),
        (StrategyKind::IterativeLoop, "iterative_loop"),
        (StrategyKind::DependencyGraph, "dependency_graph"),
        (StrategyKind::CollaborativeSwarm, "collaborative_swarm"),
        (StrategyKind::HierarchicalTeam, "hierarchical_team"),
        (StrategyKind::CompetitiveExecution, "competitive_execution"),
        (StrategyKind::DecisionCouncil, "decision_council"),
    ];
    for (kind, wire) in wires {
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(wire));
        assert_eq!(
            serde_json::from_value::<StrategyKind>(json!(wire)).unwrap(),
            kind
        );
    }

    let policy: RolePolicy = serde_json::from_value(json!({
        "role": "council_chair",
        "preferred_route": route(),
        "reasoning_effort": "provider-specific-tier"
    }))
    .unwrap();
    assert_eq!(policy.role, Role::CouncilChair);
    assert!(policy.fallback_routes.is_empty());
    assert_eq!(policy.budget, RoleBudget::Inherit {});
    assert_eq!(
        serde_json::from_value::<RolePolicy>(serde_json::to_value(&policy).unwrap()).unwrap(),
        policy
    );
}

#[test]
fn validates_task_requirements_against_reported_metadata() {
    use arma_domain::{
        Capability, Modality, ModelCompatibilityError as Error, ModelRequirements, ReasoningEffort,
        UtcTimestamp,
    };

    let model: ModelDescriptor = serde_json::from_value(json!({
        "route": route(),
        "context_window_tokens": 100,
        "max_output_tokens": 25,
        "input_modalities": ["text", "image", "provider_extra"],
        "output_modalities": ["text"],
        "capabilities": ["tool_calls", "structured_output"],
        "reasoning": {"offered": ["provider-specific-tier"], "default": null},
        "availability": "listed",
        "provenance": {"source": "provider_reported", "method": "test", "observed_at": 123}
    }))
    .unwrap();
    let task = ModelRequirements {
        input_tokens: 75,
        output_tokens: 25,
        input_modalities: vec![Modality::Image, Modality::Other("provider_extra".into())],
        output_modalities: vec![Modality::Text],
        capabilities: vec![Capability::ToolCalls, Capability::StructuredOutput],
        reasoning_effort: Some(ReasoningEffort("provider-specific-tier".into())),
    };
    assert_eq!(model.validate_task(&task), Ok(()));
    assert_eq!(
        model.observation_age_ms(UtcTimestamp::from_unix_millis(183)),
        Some(60)
    );
    assert_eq!(
        model.observation_age_ms(UtcTimestamp::from_unix_millis(122)),
        None
    );
    assert_eq!(
        serde_json::from_value::<ModelDescriptor>(serde_json::to_value(&model).unwrap()).unwrap(),
        model
    );
    for (task, expected) in [
        (
            ModelRequirements {
                input_tokens: 76,
                ..task.clone()
            },
            Error::TokenLimit("context window"),
        ),
        (
            ModelRequirements {
                input_tokens: u64::MAX,
                ..task.clone()
            },
            Error::TokenLimit("context window"),
        ),
        (
            ModelRequirements {
                input_tokens: 74,
                output_tokens: 26,
                ..task.clone()
            },
            Error::TokenLimit("output limit"),
        ),
        (
            ModelRequirements {
                input_modalities: vec![Modality::Audio],
                ..task.clone()
            },
            Error::Unsupported("input modalities"),
        ),
        (
            ModelRequirements {
                output_modalities: vec![Modality::Image],
                ..task.clone()
            },
            Error::Unsupported("output modalities"),
        ),
        (
            ModelRequirements {
                capabilities: vec![Capability::NativeSessionResume],
                ..task.clone()
            },
            Error::Unsupported("capabilities"),
        ),
        (
            ModelRequirements {
                reasoning_effort: Some(ReasoningEffort("high".into())),
                ..task.clone()
            },
            Error::Unsupported("reasoning effort"),
        ),
    ] {
        assert_eq!(model.validate_task(&task), Err(expected));
    }
}

#[test]
fn distinguishes_unknown_unsupported_and_unavailable() {
    use arma_domain::{
        Capability, ModelAvailability, ModelCompatibilityError as Error, ModelRequirements,
        UtcTimestamp,
    };

    let mut model: ModelDescriptor = serde_json::from_value(json!({ "route": route() })).unwrap();
    let task = ModelRequirements {
        capabilities: vec![Capability::StructuredOutput],
        ..ModelRequirements::default()
    };
    assert_eq!(
        model.validate_task(&task),
        Err(Error::Unknown("availability"))
    );
    assert_eq!(
        model.observation_age_ms(UtcTimestamp::from_unix_millis(0)),
        None
    );
    let serialized = serde_json::to_value(&model).unwrap();
    for field in [
        "input_modalities",
        "output_modalities",
        "availability",
        "provenance",
    ] {
        assert_eq!(serialized.get(field), Some(&Value::Null));
    }

    model.availability = Some(ModelAvailability::Listed);
    assert_eq!(
        model.validate_task(&task),
        Err(Error::Unknown("capabilities"))
    );
    model.capabilities = Some(vec![Capability::ToolCalls]);
    assert_eq!(
        model.validate_task(&task),
        Err(Error::Unsupported("capabilities"))
    );
    model.prices = Some(vec![
        arma_domain::PriceQuote {
            unit: PriceUnit::InputToken,
            pico_usd: 10,
        },
        arma_domain::PriceQuote {
            unit: PriceUnit::InputToken,
            pico_usd: 20,
        },
    ]);
    assert_eq!(
        model.validate_task(&ModelRequirements::default()),
        Err(Error::DuplicatePriceUnit(PriceUnit::InputToken))
    );
    model.availability = Some(ModelAvailability::Unavailable);
    assert_eq!(
        model.validate_task(&ModelRequirements::default()),
        Err(Error::Unavailable)
    );
}
