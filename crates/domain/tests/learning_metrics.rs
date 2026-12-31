//! P19.13: learning metrics comparison report and CLI rendering.

use arma_domain::SchemaVersion;
use arma_domain::learning_metrics::*;
use std::num::NonZeroU32;

use serde_json::json;

fn unsupported_schema_version() -> SchemaVersion {
    SchemaVersion::new(NonZeroU32::new(2).expect("version 2 is nonzero"))
}

fn observation(id: &str, total: u32, success: u32, cost: u64) -> LearningMetricObservation {
    LearningMetricObservation {
        id: id.to_string(),
        total,
        success,
        cost,
    }
}

fn metric_set(
    id: &str,
    version: u32,
    observations: Vec<LearningMetricObservation>,
) -> LearningMetricsSet {
    let mut evidence: Vec<String> = observations.iter().map(|o| o.id.clone()).collect();
    evidence.sort();
    LearningMetricsSet {
        id: id.to_string(),
        version,
        observations,
        evidence,
    }
}

fn request(baseline: LearningMetricsSet, candidate: LearningMetricsSet) -> LearningMetricsRequest {
    LearningMetricsRequest {
        schema_version: SchemaVersion::V1,
        baseline,
        candidate,
    }
}

fn improved_fixture() -> LearningMetricsRequest {
    let baseline = metric_set(
        "base",
        1,
        vec![observation("t1", 2, 0, 5), observation("t2", 2, 2, 5)],
    );
    let candidate = metric_set(
        "cand",
        2,
        vec![observation("t1", 2, 2, 9), observation("t2", 2, 2, 5)],
    );
    request(baseline, candidate)
}

fn worse_fixture() -> LearningMetricsRequest {
    let baseline = metric_set(
        "base",
        1,
        vec![observation("t1", 2, 0, 5), observation("t2", 2, 2, 5)],
    );
    let candidate = metric_set(
        "cand",
        2,
        vec![observation("t1", 2, 0, 5), observation("t2", 2, 0, 5)],
    );
    request(baseline, candidate)
}

fn equal_fixture() -> LearningMetricsRequest {
    let baseline = metric_set(
        "base",
        1,
        vec![observation("t1", 2, 0, 5), observation("t2", 2, 2, 5)],
    );
    let candidate = metric_set(
        "cand",
        2,
        vec![observation("t1", 2, 0, 5), observation("t2", 2, 2, 5)],
    );
    request(baseline, candidate)
}

fn assert_error(input: &LearningMetricsRequest, expected: LearningMetricsError) {
    assert_eq!(
        compare_learning_metrics(input).unwrap_err(),
        expected,
        "expected error {expected:?}"
    );
}

#[test]
fn zero_samples_display_no_improvement() {
    let input = request(metric_set("base", 1, vec![]), metric_set("cand", 2, vec![]));
    let report = compare_learning_metrics(&input).expect("comparison succeeds");
    assert_eq!(report.comparison, ComparisonVerdict::InsufficientData);
    assert_eq!(report.baseline.sample_size, 0);
    assert_eq!(report.candidate.sample_size, 0);
    assert_eq!(report.accepted_changes, 0);
    assert_eq!(report.rejected_changes, 0);
    assert!(report.changes.is_empty());
    assert!(report.trend.is_empty());
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("comparison: insufficient_data (no improvement)"));
    assert!(!text.contains("improved"));
    assert!(!text.contains("worse"));
}

#[test]
fn sample_size_below_minimum_displays_no_improvement() {
    // Both sides look better on the single observed task, but the sample
    // size is below MIN_SAMPLE_SIZE, so no improvement may be displayed.
    let input = request(
        metric_set("base", 1, vec![observation("t1", 1, 0, 0)]),
        metric_set("cand", 2, vec![observation("t1", 1, 1, 0)]),
    );
    let report = compare_learning_metrics(&input).expect("comparison succeeds");
    assert_eq!(report.comparison, ComparisonVerdict::InsufficientData);
    assert_eq!(report.baseline.sample_size, 1);
    assert_eq!(report.candidate.sample_size, 1);
    assert!(report.changes.is_empty());
    assert!(report.trend.is_empty());
    assert_eq!(report.accepted_changes, 0);
    assert_eq!(report.rejected_changes, 0);
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("comparison: insufficient_data (no improvement)"));
    assert!(!text.contains("improved"));
    assert!(!text.contains("comparison: improved"));
}

#[test]
fn reproducible_comparison_is_byte_identical() {
    let first = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    let second = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    assert_eq!(first, second);
    let first_text = render_learning_metrics_report(&first);
    let second_text = render_learning_metrics_report(&second);
    assert_eq!(first_text, second_text);
    assert_eq!(
        first_text,
        render_learning_metrics_report(&compare_learning_metrics(&improved_fixture()).unwrap())
    );
}

#[test]
fn rollback_command_is_pinned_when_candidate_is_not_better() {
    for input in [worse_fixture(), equal_fixture()] {
        let report = compare_learning_metrics(&input).expect("comparison succeeds");
        assert_ne!(report.comparison, ComparisonVerdict::Improved);
        let rollback = report
            .rollback
            .as_deref()
            .expect("rollback command is present");
        assert!(rollback.starts_with("rollback --from candidate --to baseline"));
        assert!(rollback.contains("--baseline-id=base"));
        assert!(rollback.contains("--baseline-version=1"));
        assert!(rollback.contains("--candidate-id=cand"));
        assert!(rollback.contains("--candidate-version=2"));
        let text = render_learning_metrics_report(&report);
        assert!(text.contains(&format!("rollback: {rollback}")));
    }
}

#[test]
fn no_rollback_command_when_candidate_is_improved() {
    let report = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    assert_eq!(report.comparison, ComparisonVerdict::Improved);
    assert_eq!(report.rollback, None);
}

#[test]
fn baseline_vs_candidate_with_sufficient_samples_shows_improvement() {
    let report = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    assert_eq!(report.comparison, ComparisonVerdict::Improved);
    assert_eq!(report.baseline.sample_size, 4);
    assert_eq!(report.baseline.success, 2);
    assert_eq!(report.baseline.success_rate_bp, 5000);
    assert_eq!(report.candidate.sample_size, 4);
    assert_eq!(report.candidate.success, 4);
    assert_eq!(report.candidate.success_rate_bp, 10000);
    assert_eq!(report.accepted_changes, 1);
    assert_eq!(report.rejected_changes, 1);
    assert_eq!(report.changes.len(), 2);
    assert_eq!(report.changes[0].id, "t1");
    assert!(report.changes[0].accepted);
    assert_eq!(report.changes[0].direction, TrendDelta::Improved);
    assert!(!report.changes[1].accepted);
    assert_eq!(report.changes[1].direction, TrendDelta::Equal);
    assert_eq!(report.trend[0].delta, TrendDelta::Improved);
    assert_eq!(report.trend[1].delta, TrendDelta::Equal);
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("comparison: improved"));
}

#[test]
fn baseline_vs_candidate_with_sufficient_samples_shows_worse() {
    let report = compare_learning_metrics(&worse_fixture()).expect("comparison succeeds");
    assert_eq!(report.comparison, ComparisonVerdict::Worse);
    assert_eq!(report.candidate.success_rate_bp, 0);
    assert_eq!(report.accepted_changes, 0);
    assert_eq!(report.rejected_changes, 2);
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("comparison: worse"));
}

#[test]
fn equal_rates_with_sufficient_samples_show_no_improvement() {
    let report = compare_learning_metrics(&equal_fixture()).expect("comparison succeeds");
    assert_eq!(report.comparison, ComparisonVerdict::NoImprovement);
    assert_eq!(report.accepted_changes, 0);
    assert_eq!(report.rejected_changes, 2);
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("comparison: no improvement"));
}

#[test]
fn sample_size_uncertainty_and_rates_are_exact_integers() {
    let report = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    // n = 4, s = 2: rate = 5000 bp, margin = ceil(sqrt(2*2*19600^2 / 4^3)) = 4900 bp.
    assert_eq!(report.baseline.sample_size, 4);
    assert_eq!(report.baseline.success_rate_bp, 5000);
    assert_eq!(report.baseline.uncertainty_bp, 4900);
    assert_eq!(report.baseline.cost_per_sample, 10 / 4);
    assert_eq!(report.candidate.uncertainty_bp, 0);
    assert_eq!(report.candidate.success_rate_bp, 10000);
}

#[test]
fn cost_success_trend_has_baseline_and_candidate_points() {
    let report = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    let first = &report.trend[0];
    assert_eq!(first.id, "t1");
    assert_eq!(first.baseline.cost_per_sample, 5 / 2);
    assert_eq!(first.candidate.cost_per_sample, 9 / 2);
    assert_eq!(first.baseline.success_rate_bp, 0);
    assert_eq!(first.candidate.success_rate_bp, 10000);
    assert_eq!(first.delta, TrendDelta::Improved);
    let second = &report.trend[1];
    assert_eq!(second.id, "t2");
    assert_eq!(second.delta, TrendDelta::Equal);
    assert_eq!(second.baseline.success_rate_bp, 10000);
    assert_eq!(second.candidate.success_rate_bp, 10000);
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("trend t1: baseline success_rate_bp=0 cost_per_sample=2; candidate success_rate_bp=10000 cost_per_sample=4; delta: improved"));
}

#[test]
fn unsupported_schema_is_rejected() {
    let input = LearningMetricsRequest {
        schema_version: unsupported_schema_version(),
        baseline: metric_set("base", 1, vec![]),
        candidate: metric_set("cand", 2, vec![]),
    };
    assert_error(
        &input,
        LearningMetricsError::UnsupportedSchema(unsupported_schema_version()),
    );
}

#[test]
fn blank_set_id_is_rejected() {
    let input = request(metric_set(" ", 1, vec![]), metric_set("cand", 2, vec![]));
    assert_error(&input, LearningMetricsError::BlankId(" ".to_string()));
}

#[test]
fn blank_observation_id_is_rejected() {
    let input = request(
        metric_set("base", 1, vec![observation(" ", 1, 1, 0)]),
        metric_set("cand", 2, vec![]),
    );
    assert_error(&input, LearningMetricsError::BlankId(" ".to_string()));
}

#[test]
fn duplicate_observation_id_is_rejected() {
    let input = request(
        metric_set(
            "base",
            1,
            vec![observation("t1", 1, 1, 0), observation("t1", 1, 0, 0)],
        ),
        metric_set("cand", 2, vec![]),
    );
    assert_error(&input, LearningMetricsError::DuplicateId("t1".to_string()));
}

#[test]
fn same_task_id_on_both_sides_pairs_into_one_change() {
    // The same task id on both sides is the baseline vs candidate pair
    // for that task.
    let input = request(
        metric_set("base", 1, vec![observation("t1", 2, 0, 5)]),
        metric_set("cand", 2, vec![observation("t1", 2, 2, 9)]),
    );
    let report = compare_learning_metrics(&input).expect("comparison succeeds");
    assert_eq!(report.changes.len(), 1);
    assert_eq!(report.changes[0].id, "t1");
    assert!(report.changes[0].accepted);
    assert_eq!(report.changes[0].direction, TrendDelta::Improved);
}

#[test]
fn duplicate_set_id_is_rejected() {
    let input = request(metric_set("base", 1, vec![]), metric_set("base", 2, vec![]));
    assert_error(
        &input,
        LearningMetricsError::DuplicateId("base".to_string()),
    );
}

#[test]
fn zero_total_is_rejected() {
    let input = request(
        metric_set("base", 1, vec![observation("t1", 0, 0, 0)]),
        metric_set("cand", 2, vec![]),
    );
    assert_error(
        &input,
        LearningMetricsError::InvalidObservationTotal("t1".to_string()),
    );
}

#[test]
fn success_above_total_is_rejected() {
    let input = request(
        metric_set("base", 1, vec![observation("t1", 1, 2, 0)]),
        metric_set("cand", 2, vec![]),
    );
    assert_error(
        &input,
        LearningMetricsError::InconsistentTotal {
            id: "t1".to_string(),
            success: 2,
            total: 1,
        },
    );
}

#[test]
fn cost_above_max_is_rejected() {
    let input = request(
        metric_set("base", 1, vec![observation("t1", 1, 1, MAX_COST + 1)]),
        metric_set("cand", 2, vec![]),
    );
    assert_error(
        &input,
        LearningMetricsError::InvalidCost {
            id: "t1".to_string(),
            cost: MAX_COST + 1,
        },
    );
}

#[test]
fn zero_version_is_rejected() {
    let input = request(metric_set("base", 0, vec![]), metric_set("cand", 2, vec![]));
    assert_error(
        &input,
        LearningMetricsError::InvalidVersion {
            id: "base".to_string(),
            version: 0,
        },
    );
}

#[test]
fn missing_evidence_is_rejected() {
    let input = request(
        LearningMetricsSet {
            id: "base".to_string(),
            version: 1,
            observations: vec![observation("t1", 1, 1, 0)],
            evidence: vec![],
        },
        metric_set("cand", 2, vec![]),
    );
    assert_error(
        &input,
        LearningMetricsError::MissingEvidence("t1".to_string()),
    );
}

#[test]
fn unknown_evidence_is_rejected() {
    let input = request(
        LearningMetricsSet {
            id: "base".to_string(),
            version: 1,
            observations: vec![observation("t1", 1, 1, 0)],
            evidence: vec!["t1".to_string(), "t2".to_string()],
        },
        metric_set("cand", 2, vec![]),
    );
    assert_error(
        &input,
        LearningMetricsError::UnknownEvidence("t2".to_string()),
    );
}

#[test]
fn blank_evidence_is_rejected() {
    let input = request(
        LearningMetricsSet {
            id: "base".to_string(),
            version: 1,
            observations: vec![observation("t1", 1, 1, 0)],
            evidence: vec![" ".to_string()],
        },
        metric_set("cand", 2, vec![]),
    );
    assert_error(&input, LearningMetricsError::BlankEvidence(" ".to_string()));
}

#[test]
fn duplicate_evidence_is_rejected() {
    let input = request(
        LearningMetricsSet {
            id: "base".to_string(),
            version: 1,
            observations: vec![observation("t1", 1, 1, 0)],
            evidence: vec!["t1".to_string(), "t1".to_string()],
        },
        metric_set("cand", 2, vec![]),
    );
    assert_error(
        &input,
        LearningMetricsError::DuplicateEvidence("t1".to_string()),
    );
}

#[test]
fn serde_rejects_unknown_fields() {
    let input = improved_fixture();
    let mut wire = serde_json::to_value(&input).expect("request serializes");
    wire["unexpected"] = json!(true);
    assert!(serde_json::from_value::<LearningMetricsRequest>(wire).is_err());

    let mut wire = serde_json::to_value(&input).expect("request serializes");
    wire["baseline"]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<LearningMetricsRequest>(wire).is_err());

    let mut wire = serde_json::to_value(&input).expect("request serializes");
    wire["baseline"]["observations"][0]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<LearningMetricsRequest>(wire).is_err());

    let mut wire = serde_json::to_value(&input).expect("request serializes");
    wire["candidate"]["evidence"][0] = json!(5);
    assert!(serde_json::from_value::<LearningMetricsRequest>(wire).is_err());

    let value = json!({"id": "t1", "total": -1, "success": 0, "cost": 0});
    assert!(serde_json::from_value::<LearningMetricObservation>(value).is_err());
}

#[test]
fn report_wire_rejects_unknown_fields() {
    let report = compare_learning_metrics(&improved_fixture()).expect("comparison succeeds");
    let mut wire = serde_json::to_value(&report).expect("report serializes");
    wire["unexpected"] = json!(true);
    assert!(serde_json::from_value::<LearningMetricsReport>(wire).is_err());

    let mut wire = serde_json::to_value(&report).expect("report serializes");
    wire["changes"][0]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<LearningMetricsReport>(wire).is_err());

    let mut wire = serde_json::to_value(&report).expect("report serializes");
    wire["baseline"]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<LearningMetricsReport>(wire).is_err());

    let mut wire = serde_json::to_value(&report).expect("report serializes");
    wire["evidence"][0] = json!(5);
    assert!(serde_json::from_value::<LearningMetricsReport>(wire).is_err());
}

#[test]
fn output_order_is_deterministic_and_sorted() {
    let baseline = LearningMetricsSet {
        id: "base".to_string(),
        version: 1,
        observations: vec![observation("t2", 1, 1, 3), observation("t1", 1, 0, 4)],
        evidence: vec!["t2".to_string(), "t1".to_string()],
    };
    let candidate = LearningMetricsSet {
        id: "cand".to_string(),
        version: 2,
        observations: vec![observation("t2", 1, 1, 5), observation("t1", 1, 1, 1)],
        evidence: vec!["t1".to_string(), "t2".to_string()],
    };
    let input = request(baseline, candidate);
    let report = compare_learning_metrics(&input).expect("comparison succeeds");
    let ids: Vec<&str> = report.changes.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, vec!["t1", "t2"]);
    let trend_ids: Vec<&str> = report.trend.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(trend_ids, vec!["t1", "t2"]);
    assert_eq!(report.evidence, vec!["t1".to_string(), "t2".to_string()]);
    let text = render_learning_metrics_report(&report);
    assert!(text.contains("change t1: accepted"));
    assert!(text.contains("change t2: rejected"));
    let text2 = render_learning_metrics_report(&report);
    assert_eq!(text, text2);
}

#[test]
fn rollback_command_quotes_adversarial_ids() {
    let cases = [
        ("a;rm -rf x", "'a;rm -rf x'"),
        ("$(id)", "'$(id)'"),
        ("`id`", "'`id`'"),
        ("a'b", "'a'\\''b'"),
        ("a b c", "'a b c'"),
        ("--evil", "--evil"),
    ];
    for (id, expected) in cases {
        let input = request(
            metric_set(id, 1, vec![observation("t1", 1, 0, 0)]),
            metric_set("cand", 2, vec![observation("t1", 1, 0, 0)]),
        );
        let report = compare_learning_metrics(&input).expect("comparison succeeds");
        let rollback = report
            .rollback
            .as_deref()
            .expect("rollback command is present");
        assert!(
            rollback.contains(&format!("--baseline-id={expected}")),
            "id {id:?}: rollback {rollback}"
        );
        // The raw id must never be spliced into the command as a flag value.
        assert!(!rollback.contains(&format!("--baseline-id {id}")));
    }
}

#[test]
fn control_char_ids_are_rejected() {
    for id in ["a\nb", "a\rb", "a\u{0}b", "a\u{1}b"] {
        let input = request(
            metric_set(id, 1, vec![observation("t1", 1, 0, 0)]),
            metric_set("cand", 2, vec![observation("t1", 1, 0, 0)]),
        );
        assert!(
            matches!(
                compare_learning_metrics(&input),
                Err(LearningMetricsError::InvalidId(_))
            ),
            "id {id:?} must be rejected"
        );
    }
}

/// Test-only POSIX-word decoder mirroring the shell quoting contract.
fn decode_shell_word(word: &str) -> Option<String> {
    let chars: Vec<char> = word.chars().collect();
    let mut out = String::new();
    let mut quoted = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if quoted {
            if c == '\'' {
                quoted = false;
            } else {
                out.push(c);
            }
            i += 1;
        } else if c == '\'' {
            quoted = true;
            i += 1;
        } else if c == '\\' && chars.get(i + 1) == Some(&'\'') {
            out.push('\'');
            i += 2;
        } else if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':') {
            out.push(c);
            i += 1;
        } else {
            return None;
        }
    }
    (!quoted).then_some(out)
}

#[test]
fn rendered_rollback_id_word_round_trips_for_every_metacharacter() {
    let prefix = "rollback --from candidate --to baseline --baseline-id=";
    let suffix_marker = " --baseline-version=";
    let mut ids: Vec<String> = Vec::new();
    for c in [
        ';', '`', '$', '(', ')', '{', '}', '[', ']', '|', '&', '<', '>', '*', '?', '!', '#', '~',
        '"', '\'', '\\', ' ',
    ] {
        ids.push(format!("a{c}b"));
    }
    ids.extend(
        [
            "x; touch /tmp/pwned;",
            "x$(touch /tmp/pwned)",
            "x`touch /tmp/pwned`",
            "x && y || z",
            "x | y & z",
            "x > out >> out2 < in",
            "x'; break; echo '",
            "x\"; break; echo \"",
            "--evil=value",
            "-x",
            "a b  c   d",
        ]
        .into_iter()
        .map(str::to_string),
    );

    for id in ids {
        let input = request(
            metric_set(&id, 1, vec![observation("t1", 1, 0, 0)]),
            metric_set("cand", 2, vec![observation("t1", 1, 0, 0)]),
        );
        let report = compare_learning_metrics(&input).expect("printable ids validate");
        let command = report
            .rollback
            .as_deref()
            .expect("rollback command present");
        assert!(command.starts_with(prefix), "unexpected prefix: {command}");
        let word_start = prefix.len();
        let suffix_at = command
            .rfind(suffix_marker)
            .unwrap_or_else(|| panic!("suffix missing in {command}"));
        assert!(suffix_at > word_start);
        let word = &command[word_start..suffix_at];
        let decoded = decode_shell_word(word)
            .unwrap_or_else(|| panic!("rendered word is not a safe shell word: {word:?}"));
        assert_eq!(decoded, id, "word {word:?} in command {command}");
        // Flag/value attachment must use '=' so a leading dash cannot become
        // a second option.
        assert!(command.contains("--baseline-id="));
        assert!(!command.contains("--baseline-id "));
    }
}

#[test]
fn s08_error_margin_never_overflows_above_2_pow_43_and_clamps_success() {
    // Boundary sample sizes where u128 n^3 would overflow/wrap to 0 in release.
    let boundary_ns = [
        2u64,
        100,
        1_000_000,
        (1u64 << 42) - 1,
        1u64 << 42,
        1u64 << 43,
        (1u64 << 43) + 1,
        1u64 << 50,
        u64::MAX / 2,
        u64::MAX - 1,
        u64::MAX,
    ];
    for n in boundary_ns {
        let half = MetricSummary::from_totals(n, n / 2, 0);
        assert!(
            half.uncertainty_bp <= 9_800,
            "n={n}: {}",
            half.uncertainty_bp
        );
        assert!(half.success_rate_bp <= 10_000);
        if n == 2 {
            assert_eq!(half.uncertainty_bp, 6_930);
        }
        let zero = MetricSummary::from_totals(n, 0, 0);
        assert_eq!(zero.uncertainty_bp, 0);
        let full = MetricSummary::from_totals(n, n, 0);
        assert_eq!(full.uncertainty_bp, 0);
        // success > total is clamped cleanly without underflow.
        let clamped = MetricSummary::from_totals(n, n.saturating_add(500), 0);
        assert_eq!(clamped.success, n);
        assert_eq!(clamped.success_rate_bp, 10_000);
        assert_eq!(clamped.uncertainty_bp, 0);
    }

    // task_delta compares exact rates rather than raw counts.
    // Baseline: 2/2 = 100%, cost 10/2 = 5. Candidate: 3/4 = 75%, cost 10/4 = 2.5.
    let req = request(
        metric_set("base", 1, vec![observation("t1", 2, 2, 10)]),
        metric_set("cand", 2, vec![observation("t1", 4, 3, 10)]),
    );
    let rep = compare_learning_metrics(&req).unwrap();
    assert_eq!(rep.changes[0].direction, TrendDelta::Worse);
    assert!(!rep.changes[0].accepted);
}

proptest::proptest! {
    #[test]
    fn s08_error_margin_large_n_bounded_and_exact(
        n in (1u64 << 43)..=u64::MAX,
        frac in 1u64..100,
    ) {
        let s = (u128::from(n) * u128::from(frac) / 100) as u64;
        let summary = MetricSummary::from_totals(n, s, 0);
        proptest::prop_assert!(summary.uncertainty_bp <= 9_800);
        proptest::prop_assert!(summary.success_rate_bp <= 10_000);
    }
}
