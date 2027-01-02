use std::num::NonZeroU64;

use arma_domain::{
    Config, ConfigError, ConfigLayer, EnvironmentRef, ModelDescriptor, Role, RoleBudget, SpendLimit,
};
use serde_json::{Value, from_value, json};

fn layer(value: Value) -> ConfigLayer {
    from_value(value).unwrap()
}

fn route(provider: &str, model_id: &str) -> Value {
    json!({
        "provider_id": provider,
        "account_id": "00000000-0000-4000-8000-000000000001",
        "model_id": model_id,
    })
}

fn model(route: &Value, offered: &[&str]) -> ModelDescriptor {
    from_value(json!({
        "route": route,
        "reasoning": {"offered": offered},
    }))
    .unwrap()
}

fn capped_spend(task_pico_usd: u64) -> Value {
    json!({
        "mode": "capped",
        "task_pico_usd": task_pico_usd,
        "utc_day_pico_usd": 1_000,
        "utc_month_per_account_pico_usd": 1_000,
    })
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
    let cost_error = from_value::<ConfigLayer>(json!({
        "spend": {
            "mode": "capped",
            "task_pico_usd": 100,
            "utc_day_pico_usd": 50,
            "utc_month_per_account_pico_usd": 200,
        }
    }))
    .unwrap();
    assert_eq!(
        Config::resolve([cost_error], &[]),
        Err(ConfigError::InvalidSpendCapHierarchy {
            task_pico_usd: 100,
            utc_day_pico_usd: 50,
            utc_month_per_account_pico_usd: 200,
        })
    );
    for (task, day, month) in [(10, 9, 20), (10, 30, 20), (30, 20, 10)] {
        assert_eq!(
            Config::resolve(
                [layer(json!({
                    "spend": {
                        "mode": "capped",
                        "task_pico_usd": task,
                        "utc_day_pico_usd": day,
                        "utc_month_per_account_pico_usd": month,
                    }
                }))],
                &[]
            ),
            Err(ConfigError::InvalidSpendCapHierarchy {
                task_pico_usd: task,
                utc_day_pico_usd: day,
                utc_month_per_account_pico_usd: month,
            })
        );
    }
    assert!(
        Config::resolve(
            [layer(json!({
                "spend": {
                    "mode": "capped",
                    "task_pico_usd": 10,
                    "utc_day_pico_usd": 10,
                    "utc_month_per_account_pico_usd": 10,
                }
            }))],
            &[]
        )
        .is_ok()
    );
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
    fn assert_zeroize_on_drop<T: zeroize::Zeroize + zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<arma_domain::Secret>();

    let raw = "sentinel-secret";
    let error = from_value::<EnvironmentRef>(json!(raw)).unwrap_err();
    assert!(!error.to_string().contains(raw));
    let reference: EnvironmentRef = from_value(json!("${ARMA_KEY}")).unwrap();
    let mut secret = reference
        .resolve(|name| {
            assert_eq!(name, "ARMA_KEY");
            Some(raw.into())
        })
        .unwrap();
    assert_eq!(secret.expose(), raw);
    assert_eq!(format!("{secret:?}"), "[redacted]");
    zeroize::Zeroize::zeroize(&mut secret);
    assert!(secret.expose().is_empty());

    assert!(matches!(
        reference.resolve(|_| None),
        Err(ConfigError::UnavailableCredential)
    ));
    assert!(matches!(
        reference.resolve(|_| Some(String::new())),
        Err(ConfigError::UnavailableCredential)
    ));
    for invalid in ["a", "1234567", "validlen\0bad"] {
        assert!(
            matches!(
                arma_domain::Secret::from_value(invalid.into()),
                Err(ConfigError::InvalidSecret)
            ),
            "expected InvalidSecret for {invalid:?}"
        );
    }
    assert!(arma_domain::Secret::from_value("12345678".into()).is_ok());
}

#[test]
fn roles_configure_models_independently_and_inherit_task_caps() {
    let alpha = route("alpha", "alpha/fast");
    let beta = route("beta", "beta/strong");
    let catalog = [model(&alpha, &["low", "medium"]), model(&beta, &["high"])];
    let config = Config::resolve(
        [layer(json!({
            "spend": capped_spend(100),
            "roles": [
                {
                    "role": "classifier",
                    "preferred_route": alpha.clone(),
                    "reasoning_effort": "low",
                    "budget": {"mode": "inherit"},
                    "fallback_routes": [beta.clone()],
                },
                {
                    "role": "reviewer",
                    "preferred_route": beta.clone(),
                    "reasoning_effort": "high",
                    "budget": {"mode": "capped", "pico_usd": 25},
                    "fallback_routes": [alpha.clone(), beta],
                },
                {"role": "executor", "preferred_route": alpha},
            ]
        }))],
        &catalog,
    )
    .unwrap();

    let classifier = &config.roles[0];
    let reviewer = &config.roles[1];
    let executor = &config.roles[2];
    let classifier_route = classifier.preferred_route.as_ref().unwrap();
    let reviewer_route = reviewer.preferred_route.as_ref().unwrap();
    assert_eq!(classifier_route.provider_id.0, "alpha");
    assert_eq!(classifier_route.model_id.0, "alpha/fast");
    assert_eq!(reviewer_route.provider_id.0, "beta");
    assert_eq!(reviewer_route.model_id.0, "beta/strong");
    assert_ne!(classifier_route, reviewer_route);
    assert_eq!(classifier.reasoning_effort.as_ref().unwrap().0, "low");
    assert_eq!(reviewer.reasoning_effort.as_ref().unwrap().0, "high");
    assert!(executor.reasoning_effort.is_none());
    assert_eq!(classifier.budget, RoleBudget::Inherit {});
    assert_eq!(
        reviewer.budget,
        RoleBudget::Capped {
            pico_usd: NonZeroU64::new(25).unwrap()
        }
    );
    assert_eq!(executor.budget, RoleBudget::Inherit {});
    assert_eq!(
        classifier
            .fallback_routes
            .iter()
            .map(|item| item.model_id.0.as_str())
            .collect::<Vec<_>>(),
        ["beta/strong"]
    );
    assert_eq!(
        reviewer
            .fallback_routes
            .iter()
            .map(|item| item.model_id.0.as_str())
            .collect::<Vec<_>>(),
        ["alpha/fast", "beta/strong"]
    );
    assert!(executor.fallback_routes.is_empty());
    assert_eq!(
        executor.preferred_route.as_ref().unwrap().model_id.0,
        "alpha/fast"
    );
    assert_eq!(classifier.effective_pico_usd(config.spend).unwrap(), 100);
    assert_eq!(reviewer.effective_pico_usd(config.spend).unwrap(), 25);
    assert_eq!(executor.effective_pico_usd(config.spend).unwrap(), 100);

    let names = [
        "classifier",
        "requirements_planner",
        "acceptance_planner",
        "executor",
        "lead",
        "reviewer",
        "researcher",
        "council_chair",
        "curator",
        "learner",
    ];
    let inherited = Config::resolve(
        [layer(json!({
            "roles": names.into_iter().map(|role| json!({"role": role})).collect::<Vec<_>>()
        }))],
        &[],
    )
    .unwrap();
    assert_eq!(inherited.spend, SpendLimit::FreeOnly);
    assert_eq!(
        inherited
            .roles
            .iter()
            .map(|policy| policy.role)
            .collect::<Vec<_>>(),
        [
            Role::Classifier,
            Role::RequirementsPlanner,
            Role::AcceptancePlanner,
            Role::Executor,
            Role::Lead,
            Role::Reviewer,
            Role::Researcher,
            Role::CouncilChair,
            Role::Curator,
            Role::Learner,
        ]
    );
    for policy in &inherited.roles {
        assert_eq!(policy.budget, RoleBudget::Inherit {});
        assert_eq!(policy.effective_pico_usd(inherited.spend).unwrap(), 0);
    }

    let at_ceiling = Config::resolve(
        [layer(json!({
            "spend": capped_spend(100),
            "roles": [{
                "role": "acceptance_planner",
                "budget": {"mode": "capped", "pico_usd": 100}
            }]
        }))],
        &[],
    )
    .unwrap();
    assert_eq!(
        at_ceiling.roles[0]
            .effective_pico_usd(at_ceiling.spend)
            .unwrap(),
        100
    );
}

#[test]
fn unsupported_roles_and_over_cap_budgets_fail_validation() {
    for value in [
        json!({"roles":[{"role":"conductor"}]}),
        json!({"roles":[{"role":"learner","budget_tier":"large"}]}),
        json!({"roles":[{"role":"learner","budget":{"mode":"unlimited"}}]}),
        json!({"roles":[{"role":"learner","budget":{"mode":"free_only"}}]}),
        json!({"roles":[{"role":"learner","budget":{"mode":"inherit","pico_usd":1}}]}),
        json!({
            "roles":[{
                "role":"learner",
                "budget":{"mode":"capped","pico_usd":1,"utc_day_pico_usd":2}
            }]
        }),
        json!({"roles":[{"role":"learner","budget":{"mode":"capped","pico_usd":0}}]}),
        json!({"roles":[{"role":"learner","budget":{"mode":"capped"}}]}),
        json!({"roles":[{"role":"learner","budget":4}]}),
        json!({"roles":[{"role":"learner","budget":null}]}),
    ] {
        assert!(from_value::<ConfigLayer>(value.clone()).is_err(), "{value}");
    }

    assert_eq!(
        Config::resolve(
            [layer(
                json!({"roles":[{"role":"executor"},{"role":"executor"}]})
            )],
            &[],
        ),
        Err(ConfigError::DuplicateRole(Role::Executor))
    );
    assert_eq!(
        Config::resolve(
            [layer(
                json!({"roles":[{"role":"executor","reasoning_effort":"low"}]})
            )],
            &[],
        ),
        Err(ConfigError::EffortWithoutRoute(Role::Executor))
    );

    let known = route("alpha", "alpha/fast");
    let missing = route("alpha", "missing");
    assert_eq!(
        Config::resolve(
            [layer(json!({
                "roles": [{
                    "role": "researcher",
                    "preferred_route": known,
                    "fallback_routes": [missing],
                }]
            }))],
            &[model(&route("alpha", "alpha/fast"), &["low"])],
        ),
        Err(ConfigError::UnknownModelRoute(Role::Researcher))
    );

    let over_task = layer(json!({
        "spend": capped_spend(100),
        "roles": [{"role": "reviewer", "budget": {"mode": "capped", "pico_usd": 150}}]
    }));
    assert_eq!(
        Config::resolve([over_task], &[]),
        Err(ConfigError::RoleBudgetOverCap {
            role: Role::Reviewer,
            requested: 150,
            ceiling: 100,
        })
    );
    assert_eq!(
        Config::resolve(
            [
                layer(json!({
                    "spend": capped_spend(100),
                    "roles": [{"role": "learner", "budget": {"mode": "capped", "pico_usd": 40}}]
                })),
                layer(json!({"spend": capped_spend(30)})),
            ],
            &[],
        ),
        Err(ConfigError::RoleBudgetOverCap {
            role: Role::Learner,
            requested: 40,
            ceiling: 30,
        })
    );
    assert_eq!(
        Config::resolve(
            [
                layer(json!({
                    "spend": capped_spend(100),
                    "roles": [{"role": "curator", "budget": {"mode": "capped", "pico_usd": 1}}]
                })),
                layer(json!({"spend": {"mode": "free_only"}})),
            ],
            &[],
        ),
        Err(ConfigError::RoleBudgetOverCap {
            role: Role::Curator,
            requested: 1,
            ceiling: 0,
        })
    );
}
