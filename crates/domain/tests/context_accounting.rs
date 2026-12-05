use arma_domain::{
    Confidence, ContextAccountingError, ContextEstimateRequest, CountDiscrepancy, EvidenceSource,
    KnownPayloadCount, Measurement, ModelId, ModelRoute, Observation, OverheadClaim, OverheadKind,
    PromptManifest, PromptWireKind, Provenance, ProviderAccountId, ProviderId, TokenCount,
    TokenizerRef, UtcTimestamp, artifact_for_bytes, digest_payload, estimate_context,
};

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

fn provenance(method: &str) -> Provenance {
    Provenance {
        source: EvidenceSource::LocallyDerived,
        method: method.into(),
        observed_at: at(10),
    }
}

fn known(tokens: u64, payload: &[u8]) -> KnownPayloadCount {
    KnownPayloadCount {
        count: TokenCount {
            tokens,
            tokenizer: TokenizerRef::Named {
                algorithm: "arma-fixture-v1".into(),
                revision: Some("1".into()),
            },
        },
        payload_digest: digest_payload(payload),
    }
}

#[test]
fn rejects_exact_labels_for_hidden_overhead_and_framing() {
    let payload = br#"{"messages":[]}"#;
    let known = known(12, payload);
    for kind in [
        OverheadKind::HiddenInjectedPrompt,
        OverheadKind::UndocumentedTokenizer,
        OverheadKind::HiddenProviderState,
        OverheadKind::CalibratedFraming,
    ] {
        let claim = OverheadClaim {
            kind,
            measurement: Measurement::Exact { value: 8 },
            provenance: provenance("bad exact overhead"),
        };
        assert_eq!(
            estimate_context(ContextEstimateRequest {
                route: route(),
                known: Some(&known),
                provider_reported: None,
                overhead: Some(&claim),
                manifest: None,
                observed_at: at(20),
            }),
            Err(ContextAccountingError::ExactHiddenOverhead)
        );
    }
}

#[test]
fn provider_discrepancy_is_recorded_without_backfilling_known_exact() {
    let payload = br#"{"messages":[{"role":"user","content":"hi"}]}"#;
    let known = known(4, payload);
    let provider = Observation {
        measurement: Measurement::Exact { value: 9 },
        provenance: Provenance {
            source: EvidenceSource::ProviderReported,
            method: "usage trailer".into(),
            observed_at: at(15),
        },
    };
    let overhead = OverheadClaim {
        kind: OverheadKind::CalibratedFraming,
        measurement: Measurement::Estimated {
            value: 2,
            confidence: Confidence::Medium,
        },
        provenance: provenance("calibrated framing"),
    };
    let estimate = estimate_context(ContextEstimateRequest {
        route: route(),
        known: Some(&known),
        provider_reported: Some(&provider),
        overhead: Some(&overhead),
        manifest: None,
        observed_at: at(20),
    })
    .unwrap();

    assert_eq!(
        estimate.dimensions.known_exact,
        Measurement::Exact { value: 4 }
    );
    assert_eq!(
        estimate.dimensions.provider_reported,
        Measurement::Exact { value: 9 }
    );
    assert_eq!(
        estimate.discrepancy,
        Some(CountDiscrepancy {
            known_exact: 4,
            provider_reported: 9,
            delta: 5,
        })
    );
    // A larger report raises the planning floor.
    assert_eq!(
        estimate.occupied,
        Measurement::Estimated {
            value: 9,
            confidence: Confidence::Medium,
        }
    );
    assert_ne!(estimate.dimensions.known_exact.exact_value(), Some(&9));
}

#[test]
fn known_payload_alone_stays_exact_and_manifest_digest_must_match() {
    let payload = br#"{"model":"fixture"}"#;
    let known = known(3, payload);
    let estimate = estimate_context(ContextEstimateRequest {
        route: route(),
        known: Some(&known),
        provider_reported: None,
        overhead: None,
        manifest: None,
        observed_at: at(20),
    })
    .unwrap();
    assert_eq!(
        estimate.dimensions.known_exact,
        Measurement::Exact { value: 3 }
    );
    assert_eq!(estimate.occupied, Measurement::Unknown);
    assert_eq!(estimate.dimensions.hidden_framing, Measurement::Unknown);
    assert_eq!(estimate.discrepancy, None);

    let manifest = PromptManifest::seal(
        route(),
        PromptWireKind::OpenrouterChatCompletions,
        None,
        TokenizerRef::Unknown,
        br#"other"#,
        vec![],
        provenance("manifest"),
    );
    assert_eq!(
        estimate_context(ContextEstimateRequest {
            route: route(),
            known: Some(&known),
            provider_reported: None,
            overhead: None,
            manifest: Some(&manifest),
            observed_at: at(20),
        }),
        Err(ContextAccountingError::PayloadDigestMismatch)
    );

    let matching = PromptManifest::seal(
        route(),
        PromptWireKind::OpenrouterChatCompletions,
        None,
        known.count.tokenizer.clone(),
        payload,
        vec![arma_domain::PromptComponent::Message {
            role: arma_domain::PromptMessageRole::User,
            content: artifact_for_bytes(b"hi", "text/plain", provenance("component")),
        }],
        provenance("manifest"),
    );
    assert_eq!(
        estimate_context(ContextEstimateRequest {
            route: route(),
            known: Some(&known),
            provider_reported: None,
            overhead: None,
            manifest: Some(&matching),
            observed_at: at(20),
        }),
        Err(ContextAccountingError::ManifestMismatch)
    );
    let sealed = estimate_context(ContextEstimateRequest {
        route: matching.route.clone(),
        known: Some(&known),
        provider_reported: None,
        overhead: None,
        manifest: Some(&matching),
        observed_at: at(20),
    })
    .unwrap();
    assert_eq!(sealed.payload_digest, Some(digest_payload(payload)));
}

#[test]
fn hidden_upper_bound_keeps_occupied_estimated_not_exact() {
    let payload = b"prompt";
    let known = known(2, payload);
    let hidden = OverheadClaim {
        kind: OverheadKind::HiddenInjectedPrompt,
        measurement: Measurement::Estimated {
            value: 10,
            confidence: Confidence::Low,
        },
        provenance: provenance("hidden prompt upper bound"),
    };
    let estimate = estimate_context(ContextEstimateRequest {
        route: route(),
        known: Some(&known),
        provider_reported: None,
        overhead: Some(&hidden),
        manifest: None,
        observed_at: at(20),
    })
    .unwrap();
    assert_eq!(
        estimate.dimensions.known_exact,
        Measurement::Exact { value: 2 }
    );
    assert_eq!(
        estimate.dimensions.hidden_framing,
        Measurement::Estimated {
            value: 10,
            confidence: Confidence::Low,
        }
    );
    assert_eq!(
        estimate.occupied,
        Measurement::Estimated {
            value: 12,
            confidence: Confidence::Low,
        }
    );
    assert!(estimate.occupied.exact_value().is_none());
}

#[test]
fn opaque_history_blocks_fit_and_model_switch_replans_with_injected_overhead() {
    use arma_domain::{
        PromptBudgetError, PromptBudgetRequest, PromptBudgetThresholds, PromptCapacityBounds,
        PromptFitLevel, PromptReserves, plan_prompt_budget,
    };
    let payload = b"candidate";
    let known = known(24, payload);
    let large = route();
    let mut small = large.clone();
    small.model_id = ModelId("fixture/small".into());
    let forecast = |route, claim, count| {
        estimate_context(ContextEstimateRequest {
            route,
            known: count,
            overhead: Some(claim),
            provider_reported: None,
            manifest: None,
            observed_at: at(20),
        })
        .unwrap()
    };
    let budget = |estimate: &arma_domain::ContextEstimate, window| {
        plan_prompt_budget(PromptBudgetRequest {
            estimate,
            capacity: PromptCapacityBounds {
                context_window_tokens: std::num::NonZeroU64::new(window).unwrap(),
                headroom_tokens: 0,
                auto_compaction_threshold_tokens: None,
            },
            reserves: PromptReserves {
                output_tokens: 16,
                ..Default::default()
            },
            thresholds: PromptBudgetThresholds::DEFAULT,
            observed_at: at(21),
        })
    };
    let opaque = OverheadClaim {
        kind: OverheadKind::HiddenProviderState,
        measurement: Measurement::Unknown,
        provenance: provenance("unreported native compaction"),
    };
    let injected = OverheadClaim {
        kind: OverheadKind::HiddenInjectedPrompt,
        measurement: Measurement::Estimated {
            value: 40,
            confidence: Confidence::Low,
        },
        provenance: provenance("fixture allowance"),
    };
    assert_eq!(
        budget(&forecast(large.clone(), &opaque, Some(&known)), 200),
        Err(PromptBudgetError::UnknownOccupied)
    );
    assert_eq!(
        budget(&forecast(large.clone(), &injected, None), 200),
        Err(PromptBudgetError::UnknownOccupied)
    );
    let wide = budget(&forecast(large, &injected, Some(&known)), 200).unwrap();
    let narrow = budget(&forecast(small, &injected, Some(&known)), 80).unwrap();
    assert_eq!(wide.fit, PromptFitLevel::Fits);
    assert_eq!(narrow.projected_tokens, 80);
    assert_eq!(narrow.conservative_limit_tokens, 72);
    assert_eq!(narrow.fit, PromptFitLevel::Blocked);
    assert!(!narrow.dispatch_allowed);
}
