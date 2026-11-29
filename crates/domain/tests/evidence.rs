use arma_domain::{ContextEvidence, EvidenceUnit, Measurement, Quantity, QuantityError};
use serde_json::{from_value, json, to_value};

#[test]
fn unknown_and_missing_amounts_never_become_zero() {
    let value: Measurement<u64> = from_value(json!({"status":"unknown"})).unwrap();
    assert_eq!(value.exact_value(), None);
    assert!(from_value::<Measurement<u64>>(json!({"status":"exact"})).is_err());
    assert!(from_value::<Measurement<u64>>(json!({"status":"exact","value":null})).is_err());
    assert!(from_value::<Quantity>(json!({"unit":{"kind":"requests"}})).is_err());
    assert_eq!(Measurement::Exact { value: 0 }.exact_value(), Some(&0));
}

#[test]
fn context_estimates_round_trip_without_becoming_exact() {
    let wire = json!({
        "route": {
            "provider_id": "example",
            "account_id": "00000000-0000-4000-8000-000000000001",
            "model_id": "example-model"
        },
        "session_id": "00000000-0000-4000-8000-000000000002",
        "occupied_tokens": {"status":"estimated","value":25,"confidence":"high"},
        "window_tokens": {"status":"unknown"},
        "provenance": {
            "source":"locally_derived",
            "method":"model tokenizer plus estimated overhead",
            "observed_at":1700000000000_u64
        }
    });
    let evidence: ContextEvidence = from_value(wire.clone()).unwrap();
    assert_eq!(evidence.occupied_tokens.exact_value(), None);
    assert_eq!(evidence.window_tokens, Measurement::Unknown);
    assert_eq!(to_value(evidence).unwrap(), wire);
    assert!(
        from_value::<Measurement<u64>>(json!({
            "status":"exact","value":25,"confidence":"high"
        }))
        .is_err()
    );
}

#[test]
fn sums_require_matching_units_and_detect_overflow() {
    let requests = Quantity {
        amount: 2,
        unit: EvidenceUnit::Requests,
    };
    let tokens = Quantity {
        amount: 2,
        unit: EvidenceUnit::InputTokens,
    };
    let opaque = |label: &str| Quantity {
        amount: 2,
        unit: EvidenceUnit::Opaque {
            label: label.into(),
        },
    };
    assert_eq!(
        requests.checked_add(&tokens),
        Err(QuantityError::UnitMismatch)
    );
    assert_eq!(
        opaque("credits").checked_add(&opaque("points")),
        Err(QuantityError::UnitMismatch)
    );
    assert_eq!(requests.checked_add(&requests).unwrap().amount, 4);
    let max = Quantity {
        amount: u64::MAX,
        ..requests.clone()
    };
    assert_eq!(max.checked_add(&requests), Err(QuantityError::Overflow));
}
