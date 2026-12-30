use std::num::NonZeroU64;

use arma_domain::{EvidenceSource, PriceQuote, PriceUnit, Provenance, SpendLimit, UtcTimestamp};
use arma_intelligence::{
    AccountEntitlement, Annotated, DispatchPurpose, EntitlementKind, FreeDenial, FreeInputs,
    Promotion, SpendAuthDenial, SpendChannel, authorize_dispatch_spend,
};
use proptest::prelude::*;

fn at(ms: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(ms)
}

fn provenance(source: EvidenceSource, method: &str, observed: i64) -> Provenance {
    Provenance {
        source,
        method: method.into(),
        observed_at: at(observed),
    }
}

fn quote(unit: PriceUnit, pico_usd: u64) -> PriceQuote {
    PriceQuote { unit, pico_usd }
}

fn zero_prices() -> Annotated<Vec<PriceQuote>> {
    Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 0),
            quote(PriceUnit::OutputToken, 0),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    }
}

fn included() -> FreeInputs {
    FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Included,
            provenance: provenance(EvidenceSource::ProviderReported, "account", 10),
        },
        promotion: Promotion::None,
        free_label: None,
    }
}

fn billed() -> FreeInputs {
    FreeInputs {
        entitlement: AccountEntitlement::Observed {
            kind: EntitlementKind::Billed,
            provenance: provenance(EvidenceSource::ProviderReported, "account", 10),
        },
        promotion: Promotion::None,
        free_label: None,
    }
}

fn purposes() -> [DispatchPurpose; 4] {
    [
        DispatchPurpose::Primary,
        DispatchPurpose::Fallback,
        DispatchPurpose::Probe,
        DispatchPurpose::Research,
    ]
}

fn capped(task: u64, day: u64, month: u64) -> SpendLimit {
    SpendLimit::Capped {
        task_pico_usd: NonZeroU64::new(task).unwrap(),
        utc_day_pico_usd: NonZeroU64::new(day).unwrap(),
        utc_month_per_account_pico_usd: NonZeroU64::new(month).unwrap(),
    }
}

fn payable_prices() -> Annotated<Vec<PriceQuote>> {
    Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 5),
            quote(PriceUnit::OutputToken, 7),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    }
}

#[test]
fn capped_spend_enforces_task_day_and_month_ceilings() {
    let prices = payable_prices();
    let inputs = billed();
    for (task, day, month, expected_remaining) in [
        (20, 1_000, 1_000, 20),
        (1_000, 30, 1_000, 30),
        (1_000, 1_000, 35, 35),
        (100, 100, 100, 25),
    ] {
        let remaining = if expected_remaining == 25 { 25 } else { 10_000 };
        let denial = authorize_dispatch_spend(
            capped(task, day, month),
            Some(&prices),
            Some(&inputs),
            Some(40),
            remaining,
            DispatchPurpose::Primary,
            at(100),
        )
        .unwrap_err();
        assert!(
            matches!(
                denial,
                SpendAuthDenial::CapExceeded {
                    required_pico_usd: 40,
                    remaining_pico_usd,
                    purpose: DispatchPurpose::Primary,
                } if remaining_pico_usd == expected_remaining
            ),
            "task={task} day={day} month={month} remaining={remaining}: {denial:?}"
        );
    }

    let exact = authorize_dispatch_spend(
        capped(40, 100, 100),
        Some(&prices),
        Some(&inputs),
        Some(40),
        1_000,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap();
    assert_eq!(
        exact.channel,
        SpendChannel::ApiSpend {
            upper_bound_pico_usd: 40
        }
    );
}

#[test]
fn zero_upper_bound_is_rejected_for_billed_and_payable_spend() {
    let zero = zero_prices();
    let denial = authorize_dispatch_spend(
        capped(1_000, 1_000, 1_000),
        Some(&zero),
        Some(&billed()),
        Some(0),
        1_000,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::Classification(FreeDenial::BilledUsage)
    );

    let payable = payable_prices();
    let denial = authorize_dispatch_spend(
        capped(1_000, 1_000, 1_000),
        Some(&payable),
        Some(&billed()),
        Some(0),
        1_000,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::Classification(FreeDenial::PayablePrice)
    );
}

#[test]
fn understated_bound_is_raised_to_verified_quote_floor_and_unmodeled_quotes_fail_closed() {
    let payable = payable_prices();
    let inputs = billed();
    // Input 5 + output 7 at the 1x1 token floor = 12.
    let denial = authorize_dispatch_spend(
        capped(100, 100, 100),
        Some(&payable),
        Some(&inputs),
        Some(1),
        11,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::CapExceeded {
            required_pico_usd: 12,
            remaining_pico_usd: 11,
            purpose: DispatchPurpose::Primary,
        }
    );
    let ok = authorize_dispatch_spend(
        capped(100, 100, 100),
        Some(&payable),
        Some(&inputs),
        Some(1),
        12,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap();
    assert_eq!(
        ok.channel,
        SpendChannel::ApiSpend {
            upper_bound_pico_usd: 12
        }
    );

    let with_request = Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 5),
            quote(PriceUnit::OutputToken, 7),
            quote(PriceUnit::Request, 5),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let denial = authorize_dispatch_spend(
        capped(100, 100, 100),
        Some(&with_request),
        Some(&inputs),
        Some(1),
        16,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::CapExceeded {
            required_pico_usd: 17,
            remaining_pico_usd: 16,
            purpose: DispatchPurpose::Primary,
        }
    );

    let unmodeled = Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 5),
            quote(PriceUnit::OutputToken, 7),
            quote(PriceUnit::CacheReadToken, 3),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let denial = authorize_dispatch_spend(
        capped(10_000, 10_000, 10_000),
        Some(&unmodeled),
        Some(&inputs),
        Some(40),
        1_000,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::Classification(FreeDenial::UnknownPrice)
    );

    let duplicate = Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 5),
            quote(PriceUnit::InputToken, 5),
            quote(PriceUnit::OutputToken, 7),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let denial = authorize_dispatch_spend(
        capped(10_000, 10_000, 10_000),
        Some(&duplicate),
        Some(&inputs),
        Some(40),
        1_000,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::Classification(FreeDenial::UnknownPrice)
    );
}

#[test]
fn stale_pricing_evidence_fails_closed_in_capped_mode() {
    let prices = payable_prices();
    let ttl = i64::try_from(arma_intelligence::PRICING_STALE_AFTER_MS).unwrap();
    let denial = authorize_dispatch_spend(
        capped(10_000, 10_000, 10_000),
        Some(&prices),
        Some(&billed()),
        Some(40),
        1_000,
        DispatchPurpose::Primary,
        at(11 + ttl),
    )
    .unwrap_err();
    assert_eq!(
        denial,
        SpendAuthDenial::Classification(FreeDenial::UnknownPrice)
    );
}

#[test]
fn zero_spend_admits_subscription_allowance_for_every_purpose() {
    let prices = zero_prices();
    let inputs = included();
    for purpose in purposes() {
        let auth = authorize_dispatch_spend(
            SpendLimit::FreeOnly,
            Some(&prices),
            Some(&inputs),
            None,
            0,
            purpose,
            at(100),
        )
        .unwrap();
        assert_eq!(auth.channel, SpendChannel::SubscriptionAllowance);
        assert_eq!(auth.purpose, purpose);
    }
}

#[test]
fn zero_spend_rejects_billed_api_entitlement_for_every_purpose() {
    let prices = zero_prices();
    let inputs = billed();
    for purpose in purposes() {
        assert!(matches!(
            authorize_dispatch_spend(
                SpendLimit::FreeOnly,
                Some(&prices),
                Some(&inputs),
                Some(0),
                0,
                purpose,
                at(100),
            ),
            Err(SpendAuthDenial::ApiSpendInZeroSpend {
                cause: FreeDenial::BilledUsage,
                purpose: denied,
            }) if denied == purpose
        ));
    }
}

#[test]
fn capped_mode_distinguishes_subscription_from_api_spend() {
    let prices = zero_prices();
    let included = included();
    let auth = authorize_dispatch_spend(
        SpendLimit::Capped {
            task_pico_usd: NonZeroU64::new(1).unwrap(),
            utc_day_pico_usd: NonZeroU64::new(1).unwrap(),
            utc_month_per_account_pico_usd: NonZeroU64::new(1).unwrap(),
        },
        Some(&prices),
        Some(&included),
        None,
        0,
        DispatchPurpose::Primary,
        at(100),
    )
    .unwrap();
    assert_eq!(auth.channel, SpendChannel::SubscriptionAllowance);

    let payable = Annotated {
        value: Some(vec![
            quote(PriceUnit::InputToken, 5),
            quote(PriceUnit::OutputToken, 7),
        ]),
        provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
    };
    let api = authorize_dispatch_spend(
        SpendLimit::Capped {
            task_pico_usd: NonZeroU64::new(100).unwrap(),
            utc_day_pico_usd: NonZeroU64::new(100).unwrap(),
            utc_month_per_account_pico_usd: NonZeroU64::new(100).unwrap(),
        },
        Some(&payable),
        Some(&billed()),
        Some(40),
        50,
        DispatchPurpose::Research,
        at(100),
    )
    .unwrap();
    assert_eq!(
        api.channel,
        SpendChannel::ApiSpend {
            upper_bound_pico_usd: 40
        }
    );
    assert!(matches!(
        authorize_dispatch_spend(
            SpendLimit::Capped {
                task_pico_usd: NonZeroU64::new(100).unwrap(),
                utc_day_pico_usd: NonZeroU64::new(100).unwrap(),
                utc_month_per_account_pico_usd: NonZeroU64::new(100).unwrap(),
            },
            Some(&payable),
            Some(&billed()),
            None,
            50,
            DispatchPurpose::Probe,
            at(100),
        ),
        Err(SpendAuthDenial::UnknownUpperBound {
            purpose: DispatchPurpose::Probe
        })
    ));
}

fn price_strategy() -> impl Strategy<Value = Option<Annotated<Vec<PriceQuote>>>> {
    let unit = prop_oneof![
        Just(PriceUnit::InputToken),
        Just(PriceUnit::OutputToken),
        Just(PriceUnit::CacheReadToken),
        Just(PriceUnit::CacheWriteToken),
    ];
    let quote_strategy =
        (unit, 0u64..50u64).prop_map(|(unit, pico_usd)| PriceQuote { unit, pico_usd });
    prop_oneof![
        Just(None),
        Just(Some(Annotated {
            value: None,
            provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
        })),
        Just(Some(Annotated {
            value: Some(vec![]),
            provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
        })),
        Just(Some(Annotated {
            value: Some(vec![
                quote(PriceUnit::InputToken, 0),
                quote(PriceUnit::OutputToken, 0),
            ]),
            provenance: provenance(EvidenceSource::LocallyDerived, "guess", 10),
        })),
        proptest::collection::vec(quote_strategy, 0..4).prop_map(|quotes| {
            Some(Annotated {
                value: Some(quotes),
                provenance: provenance(EvidenceSource::ProviderReported, "endpoints", 10),
            })
        }),
    ]
}

fn purpose_strategy() -> impl Strategy<Value = DispatchPurpose> {
    prop_oneof![
        Just(DispatchPurpose::Primary),
        Just(DispatchPurpose::Fallback),
        Just(DispatchPurpose::Probe),
        Just(DispatchPurpose::Research),
    ]
}

fn is_zero_spend_forbidden(pricing: Option<&Annotated<Vec<PriceQuote>>>) -> bool {
    match pricing {
        None => true,
        Some(price)
            if price.provenance.source != EvidenceSource::ProviderReported
                || price.value.as_ref().is_none_or(|quotes| {
                    quotes.is_empty()
                        || quotes.iter().any(|q| q.pico_usd != 0)
                        || !(quotes.iter().any(|q| q.unit == PriceUnit::InputToken)
                            && quotes.iter().any(|q| q.unit == PriceUnit::OutputToken))
                }) =>
        {
            true
        }
        _ => false,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Zero-spend mode forbids unknown and nonzero payable routes for every
    /// dispatch purpose, including fallbacks, probes, and research.
    #[test]
    fn zero_spend_forbids_unknown_or_payable_for_all_purposes(
        pricing in price_strategy(),
        purpose in purpose_strategy(),
        now in 10i64..10_000i64,
    ) {
        prop_assume!(is_zero_spend_forbidden(pricing.as_ref()));
        let result = authorize_dispatch_spend(
            SpendLimit::FreeOnly,
            pricing.as_ref(),
            Some(&included()),
            Some(0),
            0,
            purpose,
            at(now),
        );
        prop_assert!(result.is_err());
        match result.unwrap_err() {
            SpendAuthDenial::ApiSpendInZeroSpend { cause, purpose: denied } => {
                prop_assert_eq!(denied, purpose);
                prop_assert!(matches!(
                    cause,
                    FreeDenial::UnknownPrice | FreeDenial::PayablePrice
                ));
            }
            SpendAuthDenial::Classification(FreeDenial::UnknownPrice)
            | SpendAuthDenial::Classification(FreeDenial::PayablePrice) => {}
            other => prop_assert!(false, "unexpected denial {other:?}"),
        }
    }

    #[test]
    fn zero_spend_never_authorizes_api_channel(
        pricing in price_strategy(),
        purpose in purpose_strategy(),
        upper in proptest::option::of(0u64..100u64),
        now in 10i64..10_000i64,
        use_billed in any::<bool>(),
    ) {
        let inputs = if use_billed { billed() } else { included() };
        let result = authorize_dispatch_spend(
            SpendLimit::FreeOnly,
            pricing.as_ref(),
            Some(&inputs),
            upper,
            0,
            purpose,
            at(now),
        );
        if let Ok(auth) = result {
            prop_assert_eq!(auth.channel, SpendChannel::SubscriptionAllowance);
            prop_assert!(!use_billed);
            prop_assert!(!is_zero_spend_forbidden(pricing.as_ref()));
        } else {
            let denied = matches!(
                result.unwrap_err(),
                SpendAuthDenial::ApiSpendInZeroSpend { .. }
                    | SpendAuthDenial::Classification(_)
            );
            prop_assert!(denied);
        }
    }
}
