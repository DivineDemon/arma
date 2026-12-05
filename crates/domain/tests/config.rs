use arma_domain::{
    Config, ConfigError, ConfigLayer, EnvironmentRef, ModelDescriptor, Role, SpendLimit,
};
use serde_json::{Value, from_value, json};

fn layer(value: Value) -> ConfigLayer {
    from_value(value).unwrap()
}

#[test]
fn defaults_and_ordered_layers() {
    let default = Config::resolve([], &[]).unwrap();
    assert_eq!(default.spend, SpendLimit::FreeOnly);
    assert!(default.state_dir.is_none());

    let config = Config::resolve(
        [
            layer(json!({
                "state_dir": "/home/example/state",
                "spend": {
                    "mode": "capped",
                    "task_pico_usd": 1,
                    "utc_day_pico_usd": 2,
                    "utc_month_per_account_pico_usd": 3
                }
            })),
            layer(json!({"state_dir":"/tmp/arma-override"})),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(
        config.state_dir.unwrap().to_str(),
        Some("/tmp/arma-override")
    );
    assert!(matches!(config.spend, SpendLimit::Capped { .. }));
}

#[test]
fn invalid_paths_and_spend_caps_are_rejected() {
    for dir in ["", "/", "/.", "./state", "/tmp/../state", "/tmp/a\0b"] {
        assert_eq!(
            Config::resolve([layer(json!({"state_dir": dir}))], &[]),
            Err(ConfigError::InvalidStateDir),
        );
    }
    for invalid in [json!(0), json!(-1), json!(1.5), json!("1")] {
        let error = from_value::<ConfigLayer>(json!({
            "spend": {
                "mode": "capped", "task_pico_usd": invalid,
                "utc_day_pico_usd": 2, "utc_month_per_account_pico_usd": 3
            }
        }))
        .unwrap_err();
        assert!(error.to_string().contains("invalid"));
    }
}

#[test]
fn effort_must_be_offered_by_the_selected_route() {
    let route = json!({
        "provider_id":"example", "model_id":"example/model",
        "account_id":"00000000-0000-4000-8000-000000000001"
    });
    let model: ModelDescriptor = from_value(json!({
        "route": route, "reasoning":{"offered":["native-tier"]}
    }))
    .unwrap();
    let policy = |effort| {
        layer(json!({
            "roles":[{"role":"executor","preferred_route":route,"reasoning_effort":effort}]
        }))
    };
    let catalog = [model];
    assert!(Config::resolve([policy("native-tier")], &catalog).is_ok());
    assert_eq!(
        Config::resolve([policy("invented")], &catalog),
        Err(ConfigError::UnsupportedEffort(Role::Executor))
    );
    assert_eq!(
        Config::resolve([policy("native-tier")], &[]),
        Err(ConfigError::UnknownModelRoute(Role::Executor))
    );
}

#[test]
fn credentials_expand_only_at_the_boundary_and_debug_redacts() {
    let raw = "sentinel-secret";
    let error = from_value::<EnvironmentRef>(json!(raw)).unwrap_err();
    assert!(!error.to_string().contains(raw));
    let reference: EnvironmentRef = from_value(json!("${ARMA_KEY}")).unwrap();
    let secret = reference
        .resolve(|name| {
            assert_eq!(name, "ARMA_KEY");
            Some(raw.into())
        })
        .unwrap();
    assert_eq!(secret.expose(), raw);
    assert_eq!(format!("{secret:?}"), "[redacted]");
    assert!(matches!(
        reference.resolve(|_| None),
        Err(ConfigError::UnavailableCredential)
    ));
}
