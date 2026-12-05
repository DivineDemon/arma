use arma_domain::{
    BillingAccountId, BillingIdentity, Confidence, ConversionError, ConversionRule, EvidenceSource,
    EvidenceUnit, Measurement, PriceQuote, PriceUnit, Provenance, ProviderAccountId, ProviderId,
    Quantity, QuotaEvidence, ResetWindowEvidence, ResetWindowKind, UtcTimestamp, convert,
};
use serde_json::{from_value, json, to_value};

fn exact(amount: u64, unit: EvidenceUnit) -> Measurement<Quantity> {
    Measurement::Exact {
        value: Quantity { amount, unit },
    }
}

fn units() -> Vec<EvidenceUnit> {
    vec![
        EvidenceUnit::Requests,
        EvidenceUnit::InputTokens,
        EvidenceUnit::OutputTokens,
        EvidenceUnit::CacheReadTokens,
        EvidenceUnit::CacheWriteTokens,
        EvidenceUnit::ReasoningTokens,
        EvidenceUnit::FractionMillionths,
        EvidenceUnit::Credits,
        EvidenceUnit::PicoUsd,
        EvidenceUnit::Opaque {
            label: "credits".into(),
        },
        EvidenceUnit::Opaque {
            label: "points".into(),
        },
    ]
}

fn provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: "ledger test".into(),
        observed_at: UtcTimestamp::from_unix_millis(1_700_000_000_000),
    }
}

fn billing() -> BillingIdentity {
    BillingIdentity {
        provider_id: ProviderId("example".into()),
        account_id: "00000000-0000-4000-8000-000000000010"
            .parse::<BillingAccountId>()
            .unwrap(),
    }
}

#[test]
fn same_unit_identity_keeps_the_amount_and_other_units_fail() {
    let units = units();
    for (index, unit) in units.iter().enumerate() {
        let amount = exact(7, unit.clone());
        let rule = ConversionRule::Identity { unit: unit.clone() };
        assert_eq!(convert(Some(&amount), &rule).unwrap(), amount);
        for (other_index, other) in units.iter().enumerate() {
            if other_index == index {
                continue;
            }
            let rule = ConversionRule::Identity {
                unit: other.clone(),
            };
            assert_eq!(
                convert(Some(&amount), &rule),
                Err(ConversionError::Unsupported)
            );
        }
    }
}

#[test]
fn price_quote_converts_only_its_own_dimension_into_pico_usd() {
    let cases = [
        (PriceUnit::InputToken, EvidenceUnit::InputTokens),
        (PriceUnit::OutputToken, EvidenceUnit::OutputTokens),
        (PriceUnit::CacheReadToken, EvidenceUnit::CacheReadTokens),
        (PriceUnit::CacheWriteToken, EvidenceUnit::CacheWriteTokens),
        (PriceUnit::Request, EvidenceUnit::Requests),
    ];
    for (price_unit, evidence_unit) in cases {
        let amount = exact(3, evidence_unit.clone());
        let rule = ConversionRule::Price {
            quote: PriceQuote {
                unit: price_unit,
                pico_usd: 5,
            },
        };
        assert_eq!(
            convert(Some(&amount), &rule).unwrap(),
            exact(15, EvidenceUnit::PicoUsd)
        );
        for other in units() {
            if other == evidence_unit {
                continue;
            }
            assert_eq!(
                convert(Some(&exact(3, other)), &rule),
                Err(ConversionError::Unsupported)
            );
        }
    }
}

#[test]
fn image_quote_and_reasoning_tokens_have_no_money_formula() {
    let image = ConversionRule::Price {
        quote: PriceQuote {
            unit: PriceUnit::Image,
            pico_usd: 5,
        },
    };
    for unit in units() {
        assert_eq!(
            convert(Some(&exact(3, unit)), &image),
            Err(ConversionError::Unsupported)
        );
    }
    let input_price = ConversionRule::Price {
        quote: PriceQuote {
            unit: PriceUnit::InputToken,
            pico_usd: 5,
        },
    };
    assert_eq!(
        convert(Some(&exact(3, EvidenceUnit::ReasoningTokens)), &input_price),
        Err(ConversionError::Unsupported)
    );
}

#[test]
fn cache_read_and_cache_write_prices_stay_distinct() {
    let read = ConversionRule::Price {
        quote: PriceQuote {
            unit: PriceUnit::CacheReadToken,
            pico_usd: 4,
        },
    };
    let write = ConversionRule::Price {
        quote: PriceQuote {
            unit: PriceUnit::CacheWriteToken,
            pico_usd: 9,
        },
    };
    assert_eq!(
        convert(Some(&exact(2, EvidenceUnit::CacheReadTokens)), &read).unwrap(),
        exact(8, EvidenceUnit::PicoUsd)
    );
    assert_eq!(
        convert(Some(&exact(2, EvidenceUnit::CacheWriteTokens)), &read),
        Err(ConversionError::Unsupported)
    );
    assert_eq!(
        convert(Some(&exact(2, EvidenceUnit::CacheWriteTokens)), &write).unwrap(),
        exact(18, EvidenceUnit::PicoUsd)
    );
    assert_eq!(
        convert(Some(&exact(2, EvidenceUnit::CacheReadTokens)), &write),
        Err(ConversionError::Unsupported)
    );
}

#[test]
fn credit_rate_is_explicit_and_a_missing_rate_is_not_zero() {
    let credits = exact(4, EvidenceUnit::Credits);
    let opaque_credits = exact(
        4,
        EvidenceUnit::Opaque {
            label: "credits".into(),
        },
    );
    assert_eq!(
        convert(
            Some(&credits),
            &ConversionRule::Identity {
                unit: EvidenceUnit::PicoUsd,
            },
        ),
        Err(ConversionError::Unsupported)
    );
    assert_eq!(
        convert(
            Some(&credits),
            &ConversionRule::Price {
                quote: PriceQuote {
                    unit: PriceUnit::Request,
                    pico_usd: 1,
                },
            },
        ),
        Err(ConversionError::Unsupported)
    );
    assert_eq!(
        convert(
            Some(&opaque_credits),
            &ConversionRule::CreditRate {
                pico_usd_per_credit: 2_000_000_000_000,
            },
        ),
        Err(ConversionError::Unsupported)
    );
    assert!(from_value::<ConversionRule>(json!({"formula": "credit_rate"})).is_err());
    assert!(from_value::<ConversionRule>(json!({"formula": "dollars", "amount": 1})).is_err());

    let supplied = ConversionRule::CreditRate {
        pico_usd_per_credit: 2_000_000_000_000,
    };
    assert_eq!(
        convert(Some(&credits), &supplied).unwrap(),
        exact(8_000_000_000_000, EvidenceUnit::PicoUsd)
    );
    let explicit_zero = ConversionRule::CreditRate {
        pico_usd_per_credit: 0,
    };
    assert_eq!(
        convert(Some(&credits), &explicit_zero).unwrap(),
        exact(0, EvidenceUnit::PicoUsd)
    );
}

#[test]
fn percentage_uses_only_the_supplied_whole() {
    let half = exact(500_000, EvidenceUnit::FractionMillionths);
    assert_eq!(
        convert(
            Some(&half),
            &ConversionRule::Identity {
                unit: EvidenceUnit::Requests,
            },
        ),
        Err(ConversionError::Unsupported)
    );
    assert_eq!(
        convert(
            Some(&half),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 10,
                    unit: EvidenceUnit::Requests,
                },
            },
        )
        .unwrap(),
        exact(5, EvidenceUnit::Requests)
    );
    assert_eq!(
        convert(
            Some(&half),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 10,
                    unit: EvidenceUnit::Credits,
                },
            },
        )
        .unwrap(),
        exact(5, EvidenceUnit::Credits)
    );
    assert_eq!(
        convert(
            Some(&exact(1_000_000, EvidenceUnit::FractionMillionths)),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 100,
                    unit: EvidenceUnit::CacheWriteTokens,
                },
            },
        )
        .unwrap(),
        exact(100, EvidenceUnit::CacheWriteTokens)
    );
    assert_eq!(
        convert(
            Some(&half),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 10,
                    unit: EvidenceUnit::Opaque {
                        label: "seats".into(),
                    },
                },
            },
        )
        .unwrap(),
        exact(
            5,
            EvidenceUnit::Opaque {
                label: "seats".into(),
            }
        )
    );
    assert_eq!(
        convert(
            Some(&half),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 2_000,
                    unit: EvidenceUnit::PicoUsd,
                },
            },
        )
        .unwrap(),
        exact(1_000, EvidenceUnit::PicoUsd)
    );
}

#[test]
fn inexact_fraction_does_not_round() {
    let one_millionth = exact(1, EvidenceUnit::FractionMillionths);
    let half = exact(500_000, EvidenceUnit::FractionMillionths);
    let over = exact(1_000_001, EvidenceUnit::FractionMillionths);
    let requests = Quantity {
        amount: 1,
        unit: EvidenceUnit::Requests,
    };
    assert_eq!(
        convert(
            Some(&one_millionth),
            &ConversionRule::FractionOf {
                whole: requests.clone(),
            },
        ),
        Err(ConversionError::Inexact)
    );
    assert_eq!(
        convert(Some(&half), &ConversionRule::FractionOf { whole: requests }),
        Err(ConversionError::Inexact)
    );
    assert_eq!(
        convert(
            Some(&over),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 1_000_000,
                    unit: EvidenceUnit::Requests,
                },
            },
        ),
        Err(ConversionError::Inexact)
    );
    assert_eq!(
        convert(
            Some(&half),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 1,
                    unit: EvidenceUnit::FractionMillionths,
                },
            },
        ),
        Err(ConversionError::Unsupported)
    );
}

#[test]
fn zero_percent_is_exact_and_unknown_is_not_zero() {
    assert_eq!(
        convert(
            Some(&exact(0, EvidenceUnit::FractionMillionths)),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: 5,
                    unit: EvidenceUnit::Requests,
                },
            },
        )
        .unwrap(),
        exact(0, EvidenceUnit::Requests)
    );
    let rule = ConversionRule::FractionOf {
        whole: Quantity {
            amount: 5,
            unit: EvidenceUnit::Requests,
        },
    };
    assert_eq!(convert(None, &rule), Err(ConversionError::MissingAmount));
    assert_eq!(
        convert(Some(&Measurement::Unknown), &rule),
        Err(ConversionError::UnknownAmount)
    );
}

#[test]
fn estimates_stay_estimates_and_only_identity_returns_them() {
    let estimated = Measurement::Estimated {
        value: Quantity {
            amount: 3,
            unit: EvidenceUnit::InputTokens,
        },
        confidence: Confidence::High,
    };
    let price = ConversionRule::Price {
        quote: PriceQuote {
            unit: PriceUnit::InputToken,
            pico_usd: 10,
        },
    };
    assert_eq!(
        convert(Some(&estimated), &price),
        Err(ConversionError::EstimatedAmount)
    );
    assert_eq!(
        convert(
            Some(&estimated),
            &ConversionRule::Identity {
                unit: EvidenceUnit::OutputTokens,
            },
        ),
        Err(ConversionError::Unsupported)
    );
    let same = Measurement::Estimated {
        value: Quantity {
            amount: 3,
            unit: EvidenceUnit::Requests,
        },
        confidence: Confidence::Low,
    };
    assert_eq!(
        convert(
            Some(&same),
            &ConversionRule::Identity {
                unit: EvidenceUnit::Requests,
            },
        )
        .unwrap(),
        same
    );
}

#[test]
fn pico_usd_identity_does_not_round_to_dollars() {
    let money = exact(1_500_000_000_000, EvidenceUnit::PicoUsd);
    assert_eq!(
        convert(
            Some(&money),
            &ConversionRule::Identity {
                unit: EvidenceUnit::PicoUsd,
            },
        )
        .unwrap(),
        money
    );
    assert_eq!(
        convert(
            Some(&money),
            &ConversionRule::CreditRate {
                pico_usd_per_credit: 1,
            },
        ),
        Err(ConversionError::Unsupported)
    );
}

#[test]
fn arithmetic_overflow_fails() {
    assert_eq!(
        convert(
            Some(&exact(u64::MAX, EvidenceUnit::Requests)),
            &ConversionRule::Price {
                quote: PriceQuote {
                    unit: PriceUnit::Request,
                    pico_usd: 2,
                },
            },
        ),
        Err(ConversionError::Overflow)
    );
    assert_eq!(
        convert(
            Some(&exact(u64::MAX, EvidenceUnit::Credits)),
            &ConversionRule::CreditRate {
                pico_usd_per_credit: 2,
            },
        ),
        Err(ConversionError::Overflow)
    );
    assert_eq!(
        convert(
            Some(&exact(1_000_000, EvidenceUnit::FractionMillionths)),
            &ConversionRule::FractionOf {
                whole: Quantity {
                    amount: u64::MAX,
                    unit: EvidenceUnit::Requests,
                },
            },
        )
        .unwrap(),
        exact(u64::MAX, EvidenceUnit::Requests)
    );
}

#[test]
fn credits_are_a_distinct_wire_unit() {
    let credits: EvidenceUnit = from_value(json!({"kind": "credits"})).unwrap();
    let opaque: EvidenceUnit = from_value(json!({"kind": "opaque", "label": "credits"})).unwrap();
    assert_eq!(credits, EvidenceUnit::Credits);
    assert_ne!(credits, opaque);
    let credit_quantity = Quantity {
        amount: 2,
        unit: credits,
    };
    let opaque_quantity = Quantity {
        amount: 2,
        unit: opaque,
    };
    assert!(credit_quantity.checked_add(&opaque_quantity).is_err());
}

#[test]
fn billing_identity_and_reset_window_stay_separate() {
    let identity = billing();
    let identity_wire = to_value(&identity).unwrap();
    let fields = identity_wire.as_object().unwrap();
    assert_eq!(fields.len(), 2);
    assert!(fields.contains_key("provider_id"));
    assert!(fields.contains_key("account_id"));
    assert!(fields.get("resets_at").is_none());
    assert!(fields.get("kind").is_none());
    assert!(fields.get("window").is_none());

    for kind in [
        ResetWindowKind::Fixed,
        ResetWindowKind::Sliding,
        ResetWindowKind::Rolling,
        ResetWindowKind::Unknown,
    ] {
        let window = ResetWindowEvidence {
            kind,
            resets_at: None,
            provenance: provenance(),
        };
        let wire = to_value(&window).unwrap();
        assert!(wire["resets_at"].is_null());
        let back: ResetWindowEvidence = from_value(wire.clone()).unwrap();
        assert_eq!(back.kind, kind);
        assert_eq!(back.resets_at, None);
        assert!(from_value::<BillingIdentity>(wire).is_err());
    }

    let dated = ResetWindowEvidence {
        kind: ResetWindowKind::Unknown,
        resets_at: Some(UtcTimestamp::from_unix_millis(1_700_000_000_000)),
        provenance: provenance(),
    };
    let back: ResetWindowEvidence = from_value(to_value(&dated).unwrap()).unwrap();
    assert_eq!(back, dated);
    assert_eq!(back.kind, ResetWindowKind::Unknown);
    assert!(from_value::<ResetWindowEvidence>(identity_wire).is_err());

    let quota = QuotaEvidence {
        account_id: "00000000-0000-4000-8000-000000000011"
            .parse::<ProviderAccountId>()
            .unwrap(),
        bucket: "daily".into(),
        remaining: arma_domain::Observation {
            measurement: Measurement::Unknown,
            provenance: provenance(),
        },
        resets_at: None,
    };
    assert_eq!(quota.resets_at, None);
    assert_ne!(to_value(&identity).unwrap(), to_value(&quota).unwrap());
}
