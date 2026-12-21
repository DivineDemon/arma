use std::num::NonZeroU64;

use arma_domain::{
    Confidence, ContextDimensions, ContextEstimate, EvidenceSource, Measurement, ModelId,
    ModelRoute, PromptBudgetError, PromptBudgetRequest, PromptBudgetThresholds,
    PromptCapacityBounds, PromptFitLevel, PromptReserves, Provenance, ProviderAccountId,
    ProviderId, TokenizerRef, UtcTimestamp, authorize_prompt_dispatch, plan_prompt_budget,
};
use proptest::prelude::*;

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture/model".into()),
    }
}

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn estimate(occupied: Measurement<u64>) -> ContextEstimate {
    ContextEstimate {
        route: route(),
        tokenizer: TokenizerRef::Unknown,
        native_prompt_digest: None,
        payload_digest: None,
        dimensions: ContextDimensions {
            known_exact: occupied.clone(),
            provider_reported: Measurement::Unknown,
            estimated_overhead: Measurement::Unknown,
            hidden_framing: Measurement::Unknown,
        },
        occupied,
        discrepancy: None,
        provenance: Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "fixture".into(),
            observed_at: at(1),
        },
    }
}

fn capacity(window: u64, compaction: Option<u64>, headroom: u64) -> PromptCapacityBounds {
    PromptCapacityBounds {
        context_window_tokens: NonZeroU64::new(window).unwrap(),
        auto_compaction_threshold_tokens: compaction.map(|value| NonZeroU64::new(value).unwrap()),
        headroom_tokens: headroom,
    }
}

#[test]
fn default_thresholds_are_the_initial_policy() {
    let thresholds = PromptBudgetThresholds::DEFAULT;
    assert_eq!(thresholds.warn_basis_points, 7_000);
    assert_eq!(thresholds.prepare_basis_points, 8_000);
    assert_eq!(thresholds.hard_safe_basis_points, 9_000);
    assert_eq!(PromptBudgetThresholds::default(), thresholds);
}

#[test]
fn reserves_output_reasoning_and_tool_capacity_against_window() {
    let estimate = estimate(Measurement::Exact { value: 50 });
    let plan = plan_prompt_budget(PromptBudgetRequest {
        estimate: &estimate,
        capacity: capacity(200, None, 0),
        reserves: PromptReserves {
            reasoning_tokens: 10,
            output_tokens: 20,
            predicted_tool_result_tokens: 30,
        },
        thresholds: PromptBudgetThresholds::DEFAULT,
        observed_at: at(2),
    })
    .unwrap();

    assert_eq!(plan.effective_capacity_tokens, 200);
    assert_eq!(plan.conservative_limit_tokens, 180); // 90% of 200
    assert_eq!(plan.reserved_tokens, 60);
    assert_eq!(plan.projected_tokens, 110);
    assert_eq!(plan.fit, PromptFitLevel::Fits);
    assert!(plan.dispatch_allowed);
    assert_eq!(authorize_prompt_dispatch(&plan), Ok(()));
}

#[test]
fn auto_compaction_and_headroom_shrink_effective_capacity() {
    let estimate = estimate(Measurement::Exact { value: 40 });
    let plan = plan_prompt_budget(PromptBudgetRequest {
        estimate: &estimate,
        capacity: capacity(1_000, Some(200), 20),
        reserves: PromptReserves {
            reasoning_tokens: 0,
            output_tokens: 10,
            predicted_tool_result_tokens: 0,
        },
        thresholds: PromptBudgetThresholds::DEFAULT,
        observed_at: at(2),
    })
    .unwrap();

    // min(1000, 200) - 20 = 180; hard safe 90% = 162
    assert_eq!(plan.effective_capacity_tokens, 180);
    assert_eq!(plan.conservative_limit_tokens, 162);
    assert_eq!(plan.projected_tokens, 50);
    assert_eq!(plan.fit, PromptFitLevel::Fits);
}

#[test]
fn thresholds_signal_warn_prepare_and_block() {
    let warn_estimate = estimate(Measurement::Exact { value: 71 });
    let warn = plan_prompt_budget(PromptBudgetRequest {
        estimate: &warn_estimate,
        capacity: capacity(100, None, 0),
        reserves: PromptReserves::default(),
        thresholds: PromptBudgetThresholds::DEFAULT,
        observed_at: at(2),
    })
    .unwrap();
    assert_eq!(warn.fit, PromptFitLevel::Warn);
    assert!(warn.dispatch_allowed);

    let prepare_estimate = estimate(Measurement::Exact { value: 81 });
    let prepare = plan_prompt_budget(PromptBudgetRequest {
        estimate: &prepare_estimate,
        capacity: capacity(100, None, 0),
        reserves: PromptReserves::default(),
        thresholds: PromptBudgetThresholds::DEFAULT,
        observed_at: at(2),
    })
    .unwrap();
    assert_eq!(prepare.fit, PromptFitLevel::PrepareRollover);
    assert!(prepare.dispatch_allowed);

    let blocked_estimate = estimate(Measurement::Exact { value: 91 });
    let blocked = plan_prompt_budget(PromptBudgetRequest {
        estimate: &blocked_estimate,
        capacity: capacity(100, None, 0),
        reserves: PromptReserves::default(),
        thresholds: PromptBudgetThresholds::DEFAULT,
        observed_at: at(2),
    })
    .unwrap();
    assert_eq!(blocked.fit, PromptFitLevel::Blocked);
    assert!(!blocked.dispatch_allowed);
    assert_eq!(
        authorize_prompt_dispatch(&blocked),
        Err(PromptBudgetError::DispatchBlocked {
            projected: 91,
            limit: 90,
        })
    );
}

#[test]
fn unknown_occupied_and_invalid_thresholds_fail_closed() {
    let unknown = estimate(Measurement::Unknown);
    assert_eq!(
        plan_prompt_budget(PromptBudgetRequest {
            estimate: &unknown,
            capacity: capacity(100, None, 0),
            reserves: PromptReserves::default(),
            thresholds: PromptBudgetThresholds::DEFAULT,
            observed_at: at(2),
        }),
        Err(PromptBudgetError::UnknownOccupied)
    );

    let known = estimate(Measurement::Exact { value: 1 });
    assert_eq!(
        plan_prompt_budget(PromptBudgetRequest {
            estimate: &known,
            capacity: capacity(100, None, 0),
            reserves: PromptReserves::default(),
            thresholds: PromptBudgetThresholds {
                warn_basis_points: 9_000,
                prepare_basis_points: 8_000,
                hard_safe_basis_points: 9_000,
            },
            observed_at: at(2),
        }),
        Err(PromptBudgetError::InvalidThresholds)
    );
}

#[test]
fn estimated_occupied_uses_conservative_upper_bound() {
    let estimate = estimate(Measurement::Estimated {
        value: 95,
        confidence: Confidence::Low,
    });
    let plan = plan_prompt_budget(PromptBudgetRequest {
        estimate: &estimate,
        capacity: capacity(100, None, 0),
        reserves: PromptReserves {
            reasoning_tokens: 0,
            output_tokens: 0,
            predicted_tool_result_tokens: 0,
        },
        thresholds: PromptBudgetThresholds::DEFAULT,
        observed_at: at(2),
    })
    .unwrap();
    assert_eq!(plan.fit, PromptFitLevel::Blocked);
    assert!(!plan.dispatch_allowed);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Oversized payloads (occupied + reserves over the hard-safe limit) never
    /// authorize dispatch.
    #[test]
    fn oversized_payloads_are_blocked_from_dispatch(
        window in 32u64..8_192u64,
        occupied in 0u64..16_384u64,
        reasoning in 0u64..2_048u64,
        output in 0u64..2_048u64,
        tools in 0u64..2_048u64,
        headroom in 0u64..64u64,
        compaction in proptest::option::of(16u64..8_192u64),
        hard_safe_bps in 1u16..=10_000u16,
    ) {
        let reserves = PromptReserves {
            reasoning_tokens: reasoning,
            output_tokens: output,
            predicted_tool_result_tokens: tools,
        };
        let reserved = reserves.total().unwrap();
        let projected = occupied.checked_add(reserved);
        prop_assume!(projected.is_some());
        let projected = projected.unwrap();

        let raw = match compaction {
            Some(threshold) => window.min(threshold),
            None => window,
        };
        let effective = raw.saturating_sub(headroom);
        let limit = effective
            .checked_mul(u64::from(hard_safe_bps))
            .map(|value| value / 10_000)
            .unwrap();
        prop_assume!(projected > limit);

        let warn = hard_safe_bps.min(7_000);
        let prepare = hard_safe_bps.min(8_000).max(warn);
        let thresholds = PromptBudgetThresholds {
            warn_basis_points: warn,
            prepare_basis_points: prepare,
            hard_safe_basis_points: hard_safe_bps,
        };

        let estimate = estimate(Measurement::Exact { value: occupied });
        let plan = plan_prompt_budget(PromptBudgetRequest {
            estimate: &estimate,
            capacity: capacity(window, compaction, headroom),
            reserves,
            thresholds,
            observed_at: at(2),
        })
        .expect("plan");

        prop_assert_eq!(plan.projected_tokens, projected);
        prop_assert_eq!(plan.conservative_limit_tokens, limit);
        prop_assert_eq!(plan.fit, PromptFitLevel::Blocked);
        prop_assert!(!plan.dispatch_allowed);
        prop_assert_eq!(
            authorize_prompt_dispatch(&plan),
            Err(PromptBudgetError::DispatchBlocked {
                projected,
                limit,
            })
        );
    }
}

#[test]
fn thresholds_cover_the_full_capacity_range() {
    let empty = estimate(Measurement::Exact { value: 0 });
    for (window, basis_points, expected_limit) in [
        (100, 9_000, 90),
        (11, 3_333, 3),
        (u64::MAX, 0, 0),
        (u64::MAX, 1, 1_844_674_407_370_955),
        (u64::MAX, 9_000, 16_602_069_666_338_596_453),
        (u64::MAX, 10_000, u64::MAX),
        (u64::MAX - 12_345, 9_999, 18_444_899_399_302_168_316),
    ] {
        let plan = plan_prompt_budget(PromptBudgetRequest {
            estimate: &empty,
            capacity: capacity(window, None, 0),
            thresholds: PromptBudgetThresholds {
                warn_basis_points: 0,
                prepare_basis_points: 0,
                hard_safe_basis_points: basis_points,
            },
            reserves: PromptReserves::default(),
            observed_at: at(2),
        })
        .unwrap();
        assert_eq!(plan.conservative_limit_tokens, expected_limit);
    }
}
