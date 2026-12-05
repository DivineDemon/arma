use std::{fs, process::Command};

use arma_domain::{
    Confidence, ContextDimensions, ContextEstimate, EvidenceSource, Measurement, ModelId,
    ModelRoute, PromptBudgetPlan, PromptReserves, Provenance, ProviderAccountId, ProviderId,
    TokenizerRef, UtcTimestamp,
};
use serde_json::json;

fn provenance(source: EvidenceSource) -> Provenance {
    Provenance {
        source,
        method: "diagnostic fixture".into(),
        observed_at: UtcTimestamp::from_unix_millis(1_800_000_000_000),
    }
}

fn run(report: serde_json::Value) -> std::process::Output {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("context.json");
    fs::write(&path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
    Command::new(env!("CARGO_BIN_EXE_arma"))
        .args(["context", "inspect"])
        .arg(path)
        .output()
        .unwrap()
}

fn report() -> serde_json::Value {
    let route = ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture/model".into()),
    };
    let estimate = ContextEstimate {
        route: route.clone(),
        tokenizer: TokenizerRef::Named {
            algorithm: "FixtureV1".into(),
            revision: Some("fixture".into()),
        },
        native_prompt_digest: None,
        payload_digest: None,
        dimensions: ContextDimensions {
            known_exact: Measurement::Exact { value: 420 },
            provider_reported: Measurement::Unknown,
            estimated_overhead: Measurement::Estimated {
                value: 35,
                confidence: Confidence::Medium,
            },
            hidden_framing: Measurement::Unknown,
        },
        occupied: Measurement::Estimated {
            value: 455,
            confidence: Confidence::Medium,
        },
        discrepancy: None,
        provenance: provenance(EvidenceSource::LocallyDerived),
    };
    let plan = PromptBudgetPlan {
        route: route.clone(),
        effective_capacity_tokens: 1_000,
        conservative_limit_tokens: 900,
        reserves: PromptReserves {
            reasoning_tokens: 20,
            output_tokens: 30,
            predicted_tool_result_tokens: 10,
        },
        reserved_tokens: 60,
        occupied: estimate.occupied.clone(),
        projected_tokens: 515,
        fit: arma_domain::PromptFitLevel::Fits,
        dispatch_allowed: true,
        provenance: provenance(EvidenceSource::LocallyDerived),
    };
    json!({
        "schema_version": 1,
        "generated_at": UtcTimestamp::from_unix_millis(1_800_000_000_100),
        "model": route.model_id.0,
        "window_tokens": Measurement::Exact { value: 1_024 },
        "window_provenance": provenance(EvidenceSource::ProviderReported),
        "estimate": estimate,
        "reserves": plan.reserves,
        "current_window_usage": {
            "input_tokens": Measurement::<u64>::Unknown,
            "output_tokens": Measurement::<u64>::Unknown,
            "occupied_tokens": Measurement::<u64>::Unknown,
            "reported_at": UtcTimestamp::from_unix_millis(1_800_000_000_050)
        },
        "session_cumulative_usage": {
            "input_tokens": Measurement::Exact { value: 850 },
            "output_tokens": Measurement::Exact { value: 120 },
            "occupied_tokens": Measurement::<u64>::Unknown,
            "reported_at": UtcTimestamp::from_unix_millis(1_800_000_000_060)
        },
        "last_report": { "signal": "fits", "observed_at": UtcTimestamp::from_unix_millis(1_800_000_000_070), "plan": plan },
        "fit": { "signal": "fits", "observed_at": UtcTimestamp::from_unix_millis(1_800_000_000_080), "plan": plan }
    })
}

#[test]
fn context_diagnostics_label_units_sources_and_unknowns() {
    let output = run(report());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Model window: 1024 tokens (exact, source: ProviderReported)"));
    assert!(stdout.contains("Known payload: 420 tokens (exact, source: tokenizer or unknown)"));
    assert!(stdout.contains(
        "Estimated overhead: 35 tokens (estimated, Medium confidence, source: calibrated estimate)"
    ));
    assert!(stdout.contains(
        "Current occupancy: 455 tokens (estimated, Medium confidence, source: LocallyDerived)"
    ));
    assert!(stdout.contains("Current window usage"));
    assert!(stdout.contains("Session cumulative usage"));
    assert!(stdout.contains("Last report at"));
    assert!(stdout.contains("Fit decision at"));
    assert!(stdout.contains("unknown (source: provider observation)"));
    assert!(!stdout.contains("unknown (source: provider observation)0"));
}

#[test]
fn context_cli_rejects_mismatched_route_and_never_zero_fills_unknown_window() {
    let mut invalid = report();
    invalid["model"] = json!("other/model");
    let rejected = run(invalid);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("model must match"));

    let mut unknown = report();
    unknown["window_tokens"] = json!({"status":"unknown"});
    let output = run(unknown);
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("Model window: unknown (source: ProviderReported)")
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Model window: 0 tokens"));
}

#[test]
fn historical_plan_can_precede_a_model_switch_but_current_fit_must_be_consistent() {
    let mut snapshot = report();
    snapshot["last_report"]["plan"]["route"]["model_id"] = json!("earlier/model");
    assert!(run(snapshot.clone()).status.success());
    snapshot["fit"]["plan"]["projected_tokens"] = json!(1);
    assert!(!run(snapshot).status.success());
}
