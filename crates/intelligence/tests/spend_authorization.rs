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
