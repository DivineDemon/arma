//! P19.02: outcome telemetry.

use std::num::NonZeroU32;

use arma_domain::*;
use serde_json::json;

const COHORT: &str = "cohort-p19-02";
const AS_OF: i64 = 1_700_000_000_000;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn version(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn digest(tag: &str) -> Sha256Digest {
    content_sha256(tag.as_bytes())
}

fn actual(value: u64) -> OutcomeMeasure {
    OutcomeMeasure::Actual { value }
}

fn estimated(value: u64) -> OutcomeMeasure {
    OutcomeMeasure::Estimated { value }
}

fn unknown() -> OutcomeMeasure {
    OutcomeMeasure::Unknown {}
}

fn route(provider: &str, model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId(provider.into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn model_pin(route: ModelRoute, effort: &str) -> ModelEffortPin {
    ModelEffortPin {
        route,
        model_version: "m-2026-12".into(),
        effort: ReasoningEffort(effort.into()),
    }
}

fn default_model() -> ModelEffortPin {
    model_pin(route("opencode", "deepseek-v4.1-flash-free"), "medium")
}

fn strategy_pin() -> StrategyVersionPin {
    StrategyVersionPin {
        kind: StrategyKind::DependencyGraph,
        version: version(2),
        digest: digest("strategy-v2"),
    }
}

fn skill_pin(name: &str) -> SkillVersionPin {
    SkillVersionPin {
        name: name.into(),
        version: "1.2.0".into(),
        digest: digest(name),
    }
}

fn profile_pin(tag: &str) -> ProfileVersionPin {
    ProfileVersionPin {
        version: version(3),
        digest: digest(tag),
    }
}

fn simple_row(id: &str, cost: OutcomeMeasure, latency: OutcomeMeasure) -> OutcomeRow {
    OutcomeRow {
        id: id.into(),
        component: TelemetryComponent::Instructions,
        role: Role::Executor,
        policy_version: version(1),
        cache: CacheStatus::Unknown,
        tool_expansion: false,
        cancelled: false,
        background: false,
        rework: false,
        input: OutcomeInputUsage::Inclusive {
            total: actual(10),
            cache_read: actual(0),
            cache_write: actual(0),
        },
        output: OutcomeOutputUsage::Inclusive {
            total: actual(5),
            reasoning: actual(0),
        },
        cost_pico_usd: cost,
        latency_ms: latency,
    }
}

fn attempt_with_rows(attempt_id: AttemptId, rows: Vec<OutcomeRow>) -> AttemptTelemetry {
    AttemptTelemetry {
        attempt_id,
        model: default_model(),
        strategy: strategy_pin(),
        skills: vec![skill_pin("rust-tests")],
        rework: ReworkTelemetry::default(),
        verification: None,
        reviewer_findings: Vec::new(),
        rows,
    }
}

fn passed(revision: &str) -> AttemptVerification {
    AttemptVerification {
        verification_id: VerificationId::generate(),
        verdict: VerificationVerdict::Passed,
        revision: revision.into(),
        criteria_passed: 2,
        criteria_failed: 0,
    }
}

fn failed(revision: &str) -> AttemptVerification {
    AttemptVerification {
        verification_id: VerificationId::generate(),
        verdict: VerificationVerdict::Failed,
        revision: revision.into(),
        criteria_passed: 1,
        criteria_failed: 1,
    }
}

fn root_record(
    root_task_id: RootTaskId,
    profile_tag: &str,
    final_revision: &str,
    cancelled: bool,
    attempts: Vec<AttemptTelemetry>,
) -> RootTelemetry {
    RootTelemetry {
        root_task_id,
        profile: profile_pin(profile_tag),
        final_revision: final_revision.into(),
        cancelled,
        attempts,
    }
}

fn request(roots: Vec<RootTelemetry>) -> OutcomeTelemetryRequest {
    OutcomeTelemetryRequest {
        schema_version: SchemaVersion::V1,
        cohort: COHORT.into(),
        as_of: at(AS_OF),
        roots,
    }
}

fn evaluate_rows(rows: Vec<OutcomeRow>) -> Result<OutcomeTelemetryReport, OutcomeTelemetryError> {
    let mut attempt = attempt_with_rows(AttemptId::generate(), rows);
    attempt.verification = Some(passed("rev"));
    evaluate_outcome_telemetry(&request(vec![root_record(
        RootTaskId::generate(),
        "profile",
        "rev",
        false,
        vec![attempt],
    )]))
}

fn base_request() -> OutcomeTelemetryRequest {
    let mut attempt = attempt_with_rows(
        AttemptId::generate(),
        vec![simple_row("row", actual(10), actual(5))],
    );
    attempt.verification = Some(passed("rev"));
    request(vec![root_record(
        RootTaskId::generate(),
        "profile",
        "rev",
        false,
        vec![attempt],
    )])
}

fn assert_attribution_reconciles(report: &OutcomeTelemetryReport) {
    let totals = &report.totals;
    let check = |label: &str, rows: u32, cost: u64, tokens: u64| {
        assert_eq!(rows, totals.rows, "{label} rows");
        assert_eq!(cost, totals.cost_pico_usd.actual, "{label} cost");
        assert_eq!(tokens, totals.usage.total_tokens.actual, "{label} tokens");
    };
    check(
        "component",
        report
            .attribution
            .by_component
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_component
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_component
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
    check(
        "role",
        report
            .attribution
            .by_role
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_role
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_role
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
    check(
        "policy",
        report
            .attribution
            .by_policy
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_policy
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_policy
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
    check(
        "cache",
        report
            .attribution
            .by_cache
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_cache
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_cache
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
    check(
        "tool_expansion",
        report
            .attribution
            .by_tool_expansion
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_tool_expansion
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_tool_expansion
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
    check(
        "cancellation",
        report
            .attribution
            .by_cancellation
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_cancellation
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_cancellation
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
    check(
        "background",
        report
            .attribution
            .by_background
            .iter()
            .map(|e| e.totals.rows)
            .sum(),
        report
            .attribution
            .by_background
            .iter()
            .map(|e| e.totals.cost_pico_usd.actual)
            .sum(),
        report
            .attribution
            .by_background
            .iter()
            .map(|e| e.totals.usage.total_tokens.actual)
            .sum(),
    );
}

#[test]
fn reconstructs_cost_per_verified_task_with_failures_and_abandoned_work() {
    let root_a = RootTaskId::generate();
    let root_b = RootTaskId::generate();
    let root_c = RootTaskId::generate();
    let root_d = RootTaskId::generate();
    let attempt_a1 = AttemptId::generate();
    let attempt_a2 = AttemptId::generate();
    let attempt_b1 = AttemptId::generate();
    let attempt_c1 = AttemptId::generate();
    let attempt_d1 = AttemptId::generate();
    let attempt_d2 = AttemptId::generate();

    let a1 = attempt_with_rows(attempt_a1, vec![simple_row("a1", actual(100), actual(100))]);
    let mut a2 = attempt_with_rows(attempt_a2, vec![simple_row("a2", actual(200), actual(200))]);
    a2.verification = Some(passed("rev-a"));

    let mut b1 = attempt_with_rows(attempt_b1, vec![simple_row("b1", actual(150), actual(150))]);
    b1.verification = Some(failed("rev-b"));

    let mut c1 = attempt_with_rows(attempt_c1, vec![simple_row("c1", actual(50), actual(50))]);
    c1.verification = Some(passed("rev-c"));

    let mut d1 = attempt_with_rows(attempt_d1, vec![simple_row("d1", actual(70), actual(70))]);
    d1.verification = Some(passed("old-rev"));
    let mut d2 = attempt_with_rows(attempt_d2, vec![simple_row("d2", actual(30), actual(30))]);
    d2.verification = Some(failed("rev-d"));

    let report = evaluate_outcome_telemetry(&request(vec![
        root_record(root_a, "profile-a", "rev-a", false, vec![a1, a2]),
        root_record(root_b, "profile-b", "rev-b", false, vec![b1]),
        root_record(root_c, "profile-c", "rev-c", true, vec![c1]),
        root_record(root_d, "profile-d", "rev-d", false, vec![d1, d2]),
    ]))
    .unwrap();

    assert_eq!(report.totals.roots, 4);
    assert_eq!(report.totals.verified_roots, 1);
    assert_eq!(report.totals.failed_roots, 2);
    assert_eq!(report.totals.abandoned_roots, 1);
    assert_eq!(report.totals.attempts, 6);
    assert_eq!(report.totals.verified_attempts, 1);
    assert_eq!(report.totals.failed_attempts, 5);
    assert_eq!(report.totals.rows, 6);

    assert_eq!(report.totals.cost_pico_usd.actual, 600);
    assert_eq!(report.totals.usage.total_tokens.actual, 90);
    assert_eq!(report.totals.latency_ms.actual, 600);
    assert_eq!(
        report.per_verified.actual_cost_pico_usd_per_verified_root,
        Some(600)
    );
    assert_eq!(
        report.per_verified.actual_tokens_per_verified_root,
        Some(90)
    );
    assert_eq!(
        report.per_verified.actual_latency_ms_per_verified_root,
        Some(600)
    );
    assert!(report.per_verified.complete_cost);
    assert!(report.per_verified.complete_usage);
    assert!(report.per_verified.complete_latency);

    let outcomes: Vec<(RootTaskId, RootOutcome, u64)> = report
        .roots
        .iter()
        .map(|root| (root.root_task_id, root.outcome, root.cost_pico_usd.actual))
        .collect();
    assert_eq!(
        outcomes,
        vec![
            (root_a, RootOutcome::Verified, 300),
            (root_b, RootOutcome::Failed, 150),
            (root_c, RootOutcome::Abandoned, 50),
            (root_d, RootOutcome::Failed, 100),
        ]
    );

    let account_a = report
        .roots
        .iter()
        .find(|root| root.root_task_id == root_a)
        .unwrap();
    assert_eq!(account_a.attempts.len(), 2);
    assert!(!account_a.attempts[0].verified);
    assert!(account_a.attempts[1].verified);
    let account_c = report
        .roots
        .iter()
        .find(|root| root.root_task_id == root_c)
        .unwrap();
    assert_eq!(account_c.outcome, RootOutcome::Abandoned);
    assert!(!account_c.attempts[0].verified);
    let account_d = report
        .roots
        .iter()
        .find(|root| root.root_task_id == root_d)
        .unwrap();
    assert!(!account_d.attempts[0].verified);
    assert!(!account_d.attempts[1].verified);

    for root in &report.roots {
        let reconstructed: u64 = report
            .rows
            .iter()
            .filter(|row| row.root_task_id == root.root_task_id)
            .map(|row| row.cost_pico_usd.actual)
            .sum();
        assert_eq!(reconstructed, root.cost_pico_usd.actual);
        let reconstructed_tokens: u64 = report
            .rows
            .iter()
            .filter(|row| row.root_task_id == root.root_task_id)
            .map(|row| row.usage.total_tokens.actual)
            .sum();
        assert_eq!(reconstructed_tokens, root.usage.total_tokens.actual);
    }

    let ids: Vec<&str> = report.rows.iter().map(|row| row.id.as_str()).collect();
    assert_eq!(ids, vec!["a1", "a2", "b1", "c1", "d1", "d2"]);
    let row_b = report.rows.iter().find(|row| row.id == "b1").unwrap();
    assert_eq!(row_b.root_task_id, root_b);
    assert_eq!(row_b.attempt_id, attempt_b1);
    let row_c = report.rows.iter().find(|row| row.id == "c1").unwrap();
    assert_eq!(row_c.root_task_id, root_c);
    assert_eq!(row_c.attempt_id, attempt_c1);
    let total_rows: u64 = report.rows.iter().map(|row| row.cost_pico_usd.actual).sum();
    assert_eq!(total_rows, report.totals.cost_pico_usd.actual);
}

#[test]
fn zero_verified_roots_makes_the_ratio_undefined() {
    let root = RootTaskId::generate();
    let abandoned = RootTaskId::generate();
    let mut attempt = attempt_with_rows(
        AttemptId::generate(),
        vec![simple_row("only", actual(40), actual(10))],
    );
    attempt.verification = Some(failed("rev-1"));

    let report = evaluate_outcome_telemetry(&request(vec![
        root_record(root, "profile", "rev-1", false, vec![attempt]),
        root_record(abandoned, "profile-2", "rev-2", true, Vec::new()),
    ]))
    .unwrap();

    assert_eq!(report.totals.roots, 2);
    assert_eq!(report.totals.verified_roots, 0);
    assert_eq!(report.totals.failed_roots, 1);
    assert_eq!(report.totals.abandoned_roots, 1);
    assert_eq!(report.totals.attempts, 1);
    assert_eq!(report.totals.cost_pico_usd.actual, 40);
    assert_eq!(
        report.per_verified.actual_cost_pico_usd_per_verified_root,
        None
    );
    assert_eq!(
        report
            .per_verified
            .estimated_cost_pico_usd_per_verified_root,
        None
    );
    assert_eq!(report.per_verified.actual_tokens_per_verified_root, None);
    assert_eq!(report.per_verified.estimated_tokens_per_verified_root, None);
    assert_eq!(
        report.per_verified.actual_latency_ms_per_verified_root,
        None
    );
    assert_eq!(
        report.per_verified.estimated_latency_ms_per_verified_root,
        None
    );
    assert!(
        report
            .roots
            .iter()
            .all(|root| root.outcome != RootOutcome::Verified)
    );
}

#[test]
fn inclusive_and_disjoint_layouts_reconcile_once() {
    let inclusive_row = OutcomeRow {
        input: OutcomeInputUsage::Inclusive {
            total: actual(100),
            cache_read: actual(40),
            cache_write: actual(10),
        },
        output: OutcomeOutputUsage::Inclusive {
            total: actual(30),
            reasoning: actual(12),
        },
        ..simple_row("row", actual(50), actual(20))
    };
    let disjoint_row = OutcomeRow {
        input: OutcomeInputUsage::Disjoint {
            uncached: actual(50),
            cache_read: actual(40),
            cache_write: actual(10),
        },
        output: OutcomeOutputUsage::Disjoint {
            visible: actual(18),
            reasoning: actual(12),
        },
        ..simple_row("row", actual(50), actual(20))
    };

    let inclusive = evaluate_rows(vec![inclusive_row.clone()]).unwrap();
    let disjoint = evaluate_rows(vec![disjoint_row.clone()]).unwrap();
    assert_eq!(inclusive.totals.usage, disjoint.totals.usage);
    assert_eq!(
        inclusive.totals.cost_pico_usd,
        disjoint.totals.cost_pico_usd
    );
    assert_eq!(inclusive.totals.latency_ms, disjoint.totals.latency_ms);

    let usage = inclusive.totals.usage;
    assert_eq!(usage.input_tokens.actual, 100);
    assert_eq!(usage.output_tokens.actual, 30);
    assert_eq!(usage.cache_read_tokens.actual, 40);
    assert_eq!(usage.cache_write_tokens.actual, 10);
    assert_eq!(usage.reasoning_tokens.actual, 12);
    assert_eq!(usage.total_tokens.actual, 130);
    assert_eq!(
        usage.total_tokens.actual,
        usage.input_tokens.actual + usage.output_tokens.actual
    );

    let mut mixed_inclusive = inclusive_row;
    mixed_inclusive.id = "inclusive".into();
    let mut mixed_disjoint = disjoint_row;
    mixed_disjoint.id = "disjoint".into();
    let mixed = evaluate_rows(vec![mixed_inclusive, mixed_disjoint]).unwrap();
    assert_eq!(mixed.totals.usage.input_tokens.actual, 200);
    assert_eq!(mixed.totals.usage.output_tokens.actual, 60);
    assert_eq!(mixed.totals.usage.cache_read_tokens.actual, 80);
    assert_eq!(mixed.totals.usage.cache_write_tokens.actual, 20);
    assert_eq!(mixed.totals.usage.reasoning_tokens.actual, 24);
    assert_eq!(mixed.totals.usage.total_tokens.actual, 260);
}

#[test]
fn inclusive_subsets_cannot_exceed_their_parent() {
    let mut sum_over_input = simple_row("bad-input", actual(1), actual(1));
    sum_over_input.input = OutcomeInputUsage::Inclusive {
        total: actual(10),
        cache_read: actual(8),
        cache_write: actual(5),
    };
    assert_eq!(
        evaluate_rows(vec![sum_over_input]).unwrap_err(),
        OutcomeTelemetryError::SubsetExceedsParent {
            row: "bad-input".into()
        }
    );

    let mut read_over_input = simple_row("bad-read", actual(1), actual(1));
    read_over_input.input = OutcomeInputUsage::Inclusive {
        total: actual(10),
        cache_read: actual(11),
        cache_write: actual(0),
    };
    assert_eq!(
        evaluate_rows(vec![read_over_input]).unwrap_err(),
        OutcomeTelemetryError::SubsetExceedsParent {
            row: "bad-read".into()
        }
    );

    let mut reasoning_over_output = simple_row("bad-output", actual(1), actual(1));
    reasoning_over_output.output = OutcomeOutputUsage::Inclusive {
        total: actual(5),
        reasoning: actual(6),
    };
    assert_eq!(
        evaluate_rows(vec![reasoning_over_output]).unwrap_err(),
        OutcomeTelemetryError::SubsetExceedsParent {
            row: "bad-output".into()
        }
    );

    let mut boundary = simple_row("ok", actual(1), actual(1));
    boundary.input = OutcomeInputUsage::Inclusive {
        total: actual(10),
        cache_read: actual(6),
        cache_write: actual(4),
    };
    boundary.output = OutcomeOutputUsage::Inclusive {
        total: actual(5),
        reasoning: actual(5),
    };
    let report = evaluate_rows(vec![boundary]).unwrap();
    assert_eq!(report.totals.usage.input_tokens.actual, 10);
    assert_eq!(report.totals.usage.output_tokens.actual, 5);
    assert_eq!(report.totals.usage.total_tokens.actual, 15);

    let mut estimated_parent = simple_row("bad-estimated", actual(1), actual(1));
    estimated_parent.input = OutcomeInputUsage::Inclusive {
        total: estimated(10),
        cache_read: estimated(8),
        cache_write: actual(3),
    };
    assert_eq!(
        evaluate_rows(vec![estimated_parent]).unwrap_err(),
        OutcomeTelemetryError::SubsetExceedsParent {
            row: "bad-estimated".into()
        }
    );

    let mut estimated_child = simple_row("bad-estimated-child", actual(1), actual(1));
    estimated_child.output = OutcomeOutputUsage::Inclusive {
        total: actual(5),
        reasoning: estimated(6),
    };
    assert_eq!(
        evaluate_rows(vec![estimated_child]).unwrap_err(),
        OutcomeTelemetryError::SubsetExceedsParent {
            row: "bad-estimated-child".into()
        }
    );

    let mut unknown_parent = simple_row("unknown-parent", actual(1), actual(1));
    unknown_parent.input = OutcomeInputUsage::Inclusive {
        total: unknown(),
        cache_read: actual(2),
        cache_write: actual(3),
    };
    assert!(evaluate_rows(vec![unknown_parent]).is_ok());
}

#[test]
fn actual_estimates_and_unknowns_remain_separate() {
    let mixed = OutcomeRow {
        id: "mixed".into(),
        input: OutcomeInputUsage::Inclusive {
            total: estimated(80),
            cache_read: unknown(),
            cache_write: actual(5),
        },
        output: OutcomeOutputUsage::Disjoint {
            visible: actual(20),
            reasoning: unknown(),
        },
        cost_pico_usd: estimated(40),
        latency_ms: estimated(250),
        ..simple_row("placeholder", actual(0), actual(0))
    };
    let actual_row = simple_row("actual-row", actual(100), actual(40));
    let unknown_row = simple_row("unknown-row", unknown(), unknown());

    let report = evaluate_rows(vec![mixed, actual_row, unknown_row]).unwrap();

    let mixed_account = report.rows.iter().find(|row| row.id == "mixed").unwrap();
    assert_eq!(
        mixed_account.usage.input_tokens,
        AmountSummary {
            actual: 0,
            estimated: 80,
            unknown_fields: 0
        }
    );
    assert_eq!(
        mixed_account.usage.cache_read_tokens,
        AmountSummary {
            actual: 0,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(mixed_account.usage.cache_write_tokens.actual, 5);
    assert_eq!(
        mixed_account.usage.output_tokens,
        AmountSummary {
            actual: 20,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(
        mixed_account.usage.reasoning_tokens,
        AmountSummary {
            actual: 0,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(
        mixed_account.usage.total_tokens,
        AmountSummary {
            actual: 20,
            estimated: 80,
            unknown_fields: 1
        }
    );
    assert_eq!(
        mixed_account.cost_pico_usd,
        AmountSummary {
            actual: 0,
            estimated: 40,
            unknown_fields: 0
        }
    );
    assert_eq!(
        mixed_account.latency_ms,
        AmountSummary {
            actual: 0,
            estimated: 250,
            unknown_fields: 0
        }
    );

    let unknown_account = report
        .rows
        .iter()
        .find(|row| row.id == "unknown-row")
        .unwrap();
    assert_eq!(
        unknown_account.cost_pico_usd,
        AmountSummary {
            actual: 0,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(
        unknown_account.latency_ms,
        AmountSummary {
            actual: 0,
            estimated: 0,
            unknown_fields: 1
        }
    );

    assert_eq!(
        report.totals.usage.input_tokens,
        AmountSummary {
            actual: 20,
            estimated: 80,
            unknown_fields: 0
        }
    );
    assert_eq!(
        report.totals.usage.output_tokens,
        AmountSummary {
            actual: 30,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(
        report.totals.usage.total_tokens,
        AmountSummary {
            actual: 50,
            estimated: 80,
            unknown_fields: 1
        }
    );
    assert_eq!(
        report.totals.usage.cache_read_tokens,
        AmountSummary {
            actual: 0,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(report.totals.usage.cache_write_tokens.actual, 5);
    assert_eq!(
        report.totals.usage.reasoning_tokens,
        AmountSummary {
            actual: 0,
            estimated: 0,
            unknown_fields: 1
        }
    );
    assert_eq!(
        report.totals.cost_pico_usd,
        AmountSummary {
            actual: 100,
            estimated: 40,
            unknown_fields: 1
        }
    );
    assert_eq!(
        report.totals.latency_ms,
        AmountSummary {
            actual: 40,
            estimated: 250,
            unknown_fields: 1
        }
    );

    assert_eq!(
        report.per_verified.actual_cost_pico_usd_per_verified_root,
        Some(100)
    );
    assert_eq!(
        report
            .per_verified
            .estimated_cost_pico_usd_per_verified_root,
        Some(40)
    );
    assert_eq!(
        report.per_verified.actual_tokens_per_verified_root,
        Some(50)
    );
    assert_eq!(
        report.per_verified.estimated_tokens_per_verified_root,
        Some(80)
    );
    assert_eq!(
        report.per_verified.actual_latency_ms_per_verified_root,
        Some(40)
    );
    assert_eq!(
        report.per_verified.estimated_latency_ms_per_verified_root,
        Some(250)
    );
    assert!(!report.per_verified.complete_usage);
    assert!(!report.per_verified.complete_cost);
    assert!(!report.per_verified.complete_latency);
}

#[test]
fn attribution_partitions_rows_and_keeps_distinct_roots_and_attempts() {
    let root_a = RootTaskId::generate();
    let root_b = RootTaskId::generate();
    let attempt_a1 = AttemptId::generate();
    let attempt_a2 = AttemptId::generate();
    let attempt_b1 = AttemptId::generate();

    let mut r1 = simple_row("r1", actual(100), actual(10));
    r1.component = TelemetryComponent::ToolResults;
    r1.role = Role::Executor;
    r1.policy_version = version(2);
    r1.cache = CacheStatus::Hit;
    r1.tool_expansion = true;

    let mut r2 = simple_row("r2", actual(10), actual(1));
    r2.component = TelemetryComponent::Instructions;
    r2.role = Role::Reviewer;
    r2.policy_version = version(1);
    r2.cache = CacheStatus::Miss;
    r2.background = true;

    let mut r3 = simple_row("r3", actual(20), actual(2));
    r3.component = TelemetryComponent::ToolResults;
    r3.role = Role::Executor;
    r3.policy_version = version(2);
    r3.cache = CacheStatus::Hit;
    r3.tool_expansion = true;
    r3.cancelled = true;

    let mut r4 = simple_row("r4", actual(30), actual(3));
    r4.component = TelemetryComponent::ToolResults;
    r4.role = Role::Executor;
    r4.policy_version = version(2);
    r4.cache = CacheStatus::Created;
    r4.tool_expansion = true;

    let mut a1 = attempt_with_rows(attempt_a1, vec![r1, r2]);
    a1.verification = Some(failed("rev-a"));
    let mut a2 = attempt_with_rows(attempt_a2, vec![r3]);
    a2.verification = Some(passed("rev-a"));
    let mut b1 = attempt_with_rows(attempt_b1, vec![r4]);
    b1.verification = Some(failed("rev-b"));

    let report = evaluate_outcome_telemetry(&request(vec![
        root_record(root_a, "profile-a", "rev-a", false, vec![a1, a2]),
        root_record(root_b, "profile-b", "rev-b", false, vec![b1]),
    ]))
    .unwrap();

    assert_eq!(report.totals.usage.total_tokens.actual, 60);
    assert_eq!(report.totals.cost_pico_usd.actual, 160);

    let component = |component: TelemetryComponent| {
        report
            .attribution
            .by_component
            .iter()
            .find(|entry| entry.component == component)
            .unwrap()
            .totals
            .clone()
    };
    let tools = component(TelemetryComponent::ToolResults);
    assert_eq!(tools.rows, 3);
    assert_eq!(tools.distinct_roots, 2);
    assert_eq!(tools.distinct_attempts, 3);
    assert_eq!(tools.cost_pico_usd.actual, 150);
    assert_eq!(tools.usage.total_tokens.actual, 45);
    let instructions = component(TelemetryComponent::Instructions);
    assert_eq!(instructions.rows, 1);
    assert_eq!(instructions.distinct_roots, 1);
    assert_eq!(instructions.distinct_attempts, 1);
    assert_eq!(instructions.cost_pico_usd.actual, 10);

    let role = |role: Role| {
        report
            .attribution
            .by_role
            .iter()
            .find(|entry| entry.role == role)
            .unwrap()
            .totals
            .clone()
    };
    let executor = role(Role::Executor);
    assert_eq!(executor.rows, 3);
    assert_eq!(executor.distinct_roots, 2);
    assert_eq!(executor.distinct_attempts, 3);
    assert_eq!(executor.cost_pico_usd.actual, 150);
    let reviewer = role(Role::Reviewer);
    assert_eq!(reviewer.rows, 1);
    assert_eq!(reviewer.distinct_roots, 1);
    assert_eq!(reviewer.distinct_attempts, 1);
    assert_eq!(reviewer.cost_pico_usd.actual, 10);

    let policy = |policy_version: NonZeroU32| {
        report
            .attribution
            .by_policy
            .iter()
            .find(|entry| entry.policy_version == policy_version)
            .unwrap()
            .totals
            .clone()
    };
    let policy_two = policy(version(2));
    assert_eq!(policy_two.rows, 3);
    assert_eq!(policy_two.distinct_roots, 2);
    assert_eq!(policy_two.distinct_attempts, 3);
    assert_eq!(policy_two.cost_pico_usd.actual, 150);
    let policy_one = policy(version(1));
    assert_eq!(policy_one.rows, 1);
    assert_eq!(policy_one.cost_pico_usd.actual, 10);

    let cache = |cache: CacheStatus| {
        report
            .attribution
            .by_cache
            .iter()
            .find(|entry| entry.cache == cache)
            .unwrap()
            .totals
            .clone()
    };
    let hit = cache(CacheStatus::Hit);
    assert_eq!(hit.rows, 2);
    assert_eq!(hit.distinct_roots, 1);
    assert_eq!(hit.distinct_attempts, 2);
    assert_eq!(hit.cost_pico_usd.actual, 120);
    let miss = cache(CacheStatus::Miss);
    assert_eq!(miss.rows, 1);
    assert_eq!(miss.distinct_roots, 1);
    assert_eq!(miss.distinct_attempts, 1);
    assert_eq!(miss.cost_pico_usd.actual, 10);
    let created = cache(CacheStatus::Created);
    assert_eq!(created.rows, 1);
    assert_eq!(created.distinct_roots, 1);
    assert_eq!(created.distinct_attempts, 1);
    assert_eq!(created.cost_pico_usd.actual, 30);

    let expanded = report
        .attribution
        .by_tool_expansion
        .iter()
        .find(|entry| entry.tool_expansion)
        .unwrap()
        .totals
        .clone();
    assert_eq!(expanded.rows, 3);
    assert_eq!(expanded.distinct_roots, 2);
    assert_eq!(expanded.distinct_attempts, 3);
    assert_eq!(expanded.cost_pico_usd.actual, 150);
    let unexpanded = report
        .attribution
        .by_tool_expansion
        .iter()
        .find(|entry| !entry.tool_expansion)
        .unwrap()
        .totals
        .clone();
    assert_eq!(unexpanded.rows, 1);
    assert_eq!(unexpanded.cost_pico_usd.actual, 10);

    let cancelled = report
        .attribution
        .by_cancellation
        .iter()
        .find(|entry| entry.cancelled)
        .unwrap()
        .totals
        .clone();
    assert_eq!(cancelled.rows, 1);
    assert_eq!(cancelled.distinct_roots, 1);
    assert_eq!(cancelled.distinct_attempts, 1);
    assert_eq!(cancelled.cost_pico_usd.actual, 20);
    let live = report
        .attribution
        .by_cancellation
        .iter()
        .find(|entry| !entry.cancelled)
        .unwrap()
        .totals
        .clone();
    assert_eq!(live.rows, 3);
    assert_eq!(live.distinct_roots, 2);
    assert_eq!(live.distinct_attempts, 2);
    assert_eq!(live.cost_pico_usd.actual, 140);

    let background = report
        .attribution
        .by_background
        .iter()
        .find(|entry| entry.background)
        .unwrap()
        .totals
        .clone();
    assert_eq!(background.rows, 1);
    assert_eq!(background.distinct_roots, 1);
    assert_eq!(background.distinct_attempts, 1);
    assert_eq!(background.cost_pico_usd.actual, 10);
    let foreground = report
        .attribution
        .by_background
        .iter()
        .find(|entry| !entry.background)
        .unwrap()
        .totals
        .clone();
    assert_eq!(foreground.rows, 3);
    assert_eq!(foreground.distinct_roots, 2);
    assert_eq!(foreground.distinct_attempts, 3);
    assert_eq!(foreground.cost_pico_usd.actual, 150);

    assert_attribution_reconciles(&report);

    let row_r3 = report.rows.iter().find(|row| row.id == "r3").unwrap();
    assert_eq!(row_r3.root_task_id, root_a);
    assert_eq!(row_r3.attempt_id, attempt_a2);
    assert!(row_r3.cancelled);
    assert!(row_r3.tool_expansion);
    let row_r4 = report.rows.iter().find(|row| row.id == "r4").unwrap();
    assert_eq!(row_r4.root_task_id, root_b);
    assert_eq!(row_r4.attempt_id, attempt_b1);
}

#[test]
fn links_versions_verification_rework_and_reviewer_findings() {
    let model = model_pin(route("opencode", "deepseek-v4.1-flash-free"), "high");
    let strategy = StrategyVersionPin {
        kind: StrategyKind::DependencyGraph,
        version: version(4),
        digest: digest("strategy-v4"),
    };
    let skills = vec![
        SkillVersionPin {
            name: "rust-tests".into(),
            version: "2.0.0".into(),
            digest: digest("skill-rust"),
        },
        SkillVersionPin {
            name: "review-checklist".into(),
            version: "1.4.0".into(),
            digest: digest("skill-review"),
        },
    ];
    let verification = AttemptVerification {
        verification_id: VerificationId::generate(),
        verdict: VerificationVerdict::Passed,
        revision: "rev-final".into(),
        criteria_passed: 3,
        criteria_failed: 0,
    };
    let findings = vec![
        ReviewerFinding {
            kind: FindingKind::MissingAssumption,
            severity: FindingSeverity::Minor,
            resolved: true,
        },
        ReviewerFinding {
            kind: FindingKind::Regression,
            severity: FindingSeverity::Critical,
            resolved: false,
        },
        ReviewerFinding {
            kind: FindingKind::Regression,
            severity: FindingSeverity::Major,
            resolved: false,
        },
        ReviewerFinding {
            kind: FindingKind::AvoidableComplexity,
            severity: FindingSeverity::Minor,
            resolved: true,
        },
    ];
    let attempt_id = AttemptId::generate();
    let mut rework_row = simple_row("rework", actual(75), actual(70));
    rework_row.rework = true;
    let other_row = simple_row("other", actual(25), actual(30));
    let mut attempt = attempt_with_rows(attempt_id, vec![rework_row, other_row]);
    attempt.model = model.clone();
    attempt.strategy = strategy.clone();
    attempt.skills = skills.clone();
    attempt.rework = ReworkTelemetry {
        retries: 1,
        repairs: 2,
        reruns: 3,
    };
    attempt.verification = Some(verification.clone());
    attempt.reviewer_findings = findings.clone();

    let root_profile = ProfileVersionPin {
        version: version(7),
        digest: digest("profile-v7"),
    };
    let root = RootTelemetry {
        root_task_id: RootTaskId::generate(),
        profile: root_profile.clone(),
        final_revision: "rev-final".into(),
        cancelled: false,
        attempts: vec![attempt],
    };
    let report = evaluate_outcome_telemetry(&request(vec![root])).unwrap();

    let root_account = &report.roots[0];
    assert_eq!(root_account.profile, root_profile);
    assert_eq!(root_account.outcome, RootOutcome::Verified);
    let attempt_account = &root_account.attempts[0];
    assert_eq!(attempt_account.attempt_id, attempt_id);
    assert_eq!(attempt_account.model, model);
    assert_eq!(attempt_account.strategy, strategy);
    assert_eq!(attempt_account.skills, skills);
    assert!(attempt_account.verified);
    assert_eq!(attempt_account.verification.as_ref(), Some(&verification));
    assert_eq!(attempt_account.usage.total_tokens.actual, 30);
    assert_eq!(attempt_account.cost_pico_usd.actual, 100);
    assert_eq!(attempt_account.latency_ms.actual, 100);

    assert_eq!(attempt_account.rework.retries, 1);
    assert_eq!(attempt_account.rework.repairs, 2);
    assert_eq!(attempt_account.rework.reruns, 3);
    assert_eq!(attempt_account.rework.flagged_rows, 1);
    assert_eq!(attempt_account.rework.usage.total_tokens.actual, 15);
    assert_eq!(attempt_account.rework.cost_pico_usd.actual, 75);
    assert_eq!(root_account.rework, attempt_account.rework);
    assert_eq!(report.totals.rework, root_account.rework);

    let summary = &attempt_account.reviewer_findings;
    assert_eq!(summary.total, 4);
    assert_eq!(summary.critical, 1);
    assert_eq!(summary.unresolved, 2);
    let count = |kind: FindingKind| {
        summary
            .by_kind
            .iter()
            .find(|entry| entry.kind == kind)
            .map(|entry| entry.count)
            .unwrap_or(0)
    };
    assert_eq!(count(FindingKind::MissingAssumption), 1);
    assert_eq!(count(FindingKind::Regression), 2);
    assert_eq!(count(FindingKind::AvoidableComplexity), 1);
    assert_eq!(count(FindingKind::SeededDefect), 0);
    assert_eq!(root_account.reviewer_findings, *summary);
    assert_eq!(report.totals.reviewer_findings, *summary);

    assert_eq!(report.totals.cost_pico_usd.actual, 100);
    assert_eq!(report.totals.usage.total_tokens.actual, 30);
    assert_eq!(
        report.per_verified.actual_cost_pico_usd_per_verified_root,
        Some(100)
    );
    assert_eq!(
        report.per_verified.actual_tokens_per_verified_root,
        Some(30)
    );

    let encoded = serde_json::to_value(&report).unwrap();
    let decoded: OutcomeTelemetryReport = serde_json::from_value(encoded).unwrap();
    assert_eq!(decoded, report);
}

#[test]
fn rejects_invalid_and_duplicate_links() {
    let mut wrong_schema = base_request();
    wrong_schema.schema_version = SchemaVersion::new(version(2));
    assert_eq!(
        evaluate_outcome_telemetry(&wrong_schema).unwrap_err(),
        OutcomeTelemetryError::UnsupportedSchema(SchemaVersion::new(version(2)))
    );

    let mut blank_cohort = base_request();
    blank_cohort.cohort = "   ".into();
    assert_eq!(
        evaluate_outcome_telemetry(&blank_cohort).unwrap_err(),
        OutcomeTelemetryError::BlankField { field: "cohort" }
    );

    assert_eq!(
        evaluate_outcome_telemetry(&request(Vec::new())).unwrap_err(),
        OutcomeTelemetryError::NoRoots
    );

    let mut duplicate_root = base_request();
    let root_id = duplicate_root.roots[0].root_task_id;
    let copy = duplicate_root.roots[0].clone();
    duplicate_root.roots.push(copy);
    assert_eq!(
        evaluate_outcome_telemetry(&duplicate_root).unwrap_err(),
        OutcomeTelemetryError::DuplicateRoot(root_id)
    );

    let mut duplicate_attempt = base_request();
    let attempt_id = duplicate_attempt.roots[0].attempts[0].attempt_id;
    let mut second_root = duplicate_attempt.roots[0].clone();
    second_root.root_task_id = RootTaskId::generate();
    second_root.attempts[0].rows[0].id = "other-row".into();
    second_root.attempts[0]
        .verification
        .as_mut()
        .unwrap()
        .verification_id = VerificationId::generate();
    duplicate_attempt.roots.push(second_root);
    assert_eq!(
        evaluate_outcome_telemetry(&duplicate_attempt).unwrap_err(),
        OutcomeTelemetryError::DuplicateAttempt(attempt_id)
    );

    let mut duplicate_row = base_request();
    let mut second_attempt = duplicate_row.roots[0].attempts[0].clone();
    second_attempt.attempt_id = AttemptId::generate();
    second_attempt
        .verification
        .as_mut()
        .unwrap()
        .verification_id = VerificationId::generate();
    duplicate_row.roots[0].attempts.push(second_attempt);
    assert_eq!(
        evaluate_outcome_telemetry(&duplicate_row).unwrap_err(),
        OutcomeTelemetryError::DuplicateRow("row".into())
    );

    let mut duplicate_skill = base_request();
    duplicate_skill.roots[0].attempts[0]
        .skills
        .push(skill_pin("rust-tests"));
    let skill_attempt = duplicate_skill.roots[0].attempts[0].attempt_id;
    assert_eq!(
        evaluate_outcome_telemetry(&duplicate_skill).unwrap_err(),
        OutcomeTelemetryError::DuplicateSkill {
            attempt_id: skill_attempt,
            name: "rust-tests".into()
        }
    );

    let mut zero_profile = base_request();
    zero_profile.roots[0].profile.digest = Sha256Digest([0; 32]);
    assert_eq!(
        evaluate_outcome_telemetry(&zero_profile).unwrap_err(),
        OutcomeTelemetryError::ZeroDigest {
            field: "profile.digest"
        }
    );

    let mut zero_strategy = base_request();
    zero_strategy.roots[0].attempts[0].strategy.digest = Sha256Digest([0; 32]);
    assert_eq!(
        evaluate_outcome_telemetry(&zero_strategy).unwrap_err(),
        OutcomeTelemetryError::ZeroDigest {
            field: "strategy.digest"
        }
    );

    let mut blank_effort = base_request();
    blank_effort.roots[0].attempts[0].model.effort = ReasoningEffort(" ".into());
    assert_eq!(
        evaluate_outcome_telemetry(&blank_effort).unwrap_err(),
        OutcomeTelemetryError::BlankField {
            field: "model.effort"
        }
    );

    let mut blank_row = base_request();
    blank_row.roots[0].attempts[0].rows[0].id = " ".into();
    assert_eq!(
        evaluate_outcome_telemetry(&blank_row).unwrap_err(),
        OutcomeTelemetryError::BlankField { field: "row.id" }
    );

    let mut pass_with_failure = base_request();
    let verification_id = {
        let verification = pass_with_failure.roots[0].attempts[0]
            .verification
            .as_mut()
            .unwrap();
        verification.criteria_failed = 1;
        verification.verification_id
    };
    assert_eq!(
        evaluate_outcome_telemetry(&pass_with_failure).unwrap_err(),
        OutcomeTelemetryError::PassedWithFailures { verification_id }
    );

    let mut pass_without_criteria = base_request();
    let verification_id = {
        let verification = pass_without_criteria.roots[0].attempts[0]
            .verification
            .as_mut()
            .unwrap();
        verification.criteria_passed = 0;
        verification.verification_id
    };
    assert_eq!(
        evaluate_outcome_telemetry(&pass_without_criteria).unwrap_err(),
        OutcomeTelemetryError::PassedWithoutCriteria { verification_id }
    );

    let mut duplicate_verification = base_request();
    let verification_id = duplicate_verification.roots[0].attempts[0]
        .verification
        .as_ref()
        .unwrap()
        .verification_id;
    let mut second_attempt = duplicate_verification.roots[0].attempts[0].clone();
    second_attempt.attempt_id = AttemptId::generate();
    second_attempt.rows[0].id = "row-2".into();
    duplicate_verification.roots[0]
        .attempts
        .push(second_attempt);
    assert_eq!(
        evaluate_outcome_telemetry(&duplicate_verification).unwrap_err(),
        OutcomeTelemetryError::DuplicateVerification(verification_id)
    );

    let mut overflow = base_request();
    let mut second_row = overflow.roots[0].attempts[0].rows[0].clone();
    second_row.id = "row-overflow".into();
    overflow.roots[0].attempts[0].rows[0].cost_pico_usd = actual(u64::MAX);
    second_row.cost_pico_usd = actual(1);
    overflow.roots[0].attempts[0].rows.push(second_row);
    assert_eq!(
        evaluate_outcome_telemetry(&overflow).unwrap_err(),
        OutcomeTelemetryError::Overflow
    );
}

#[test]
fn telemetry_schema_rejects_unknown_and_private_fields() {
    let base = base_request();
    let mut value = serde_json::to_value(&base).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("private_reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<OutcomeTelemetryRequest>(value).is_err());

    let mut row_value = serde_json::to_value(&base.roots[0].attempts[0].rows[0]).unwrap();
    row_value
        .as_object_mut()
        .unwrap()
        .insert("reasoning".into(), json!("hidden"));
    assert!(serde_json::from_value::<OutcomeRow>(row_value).is_err());
}
