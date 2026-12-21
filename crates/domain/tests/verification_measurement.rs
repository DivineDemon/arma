//! P18.09: paired performance, token, and cost measurement.

use std::num::NonZeroU32;

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

const TRACE: &str = "TRACE-MARKER-DO-NOT-COPY";
const REVISION: &str = "rev-18-09";

fn exact(value: u64) -> MeasuredCount {
    MeasuredCount::Exact { value }
}

fn estimated(value: u64) -> MeasuredCount {
    MeasuredCount::Estimated { value }
}

fn unavailable() -> MeasuredCount {
    MeasuredCount::Unavailable {}
}

fn inclusive(
    input: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
) -> (InputUsage, OutputUsage) {
    (
        InputUsage::Inclusive {
            input: exact(input),
            cache_read: exact(cache_read),
            cache_write: exact(cache_write),
        },
        OutputUsage::Inclusive {
            output: exact(output),
            reasoning: exact(0),
        },
    )
}

fn sample(sequence: u32, cumulative: bool, input: InputUsage, output: OutputUsage) -> UsageSample {
    UsageSample {
        sequence,
        cumulative,
        input,
        output,
    }
}

fn resources() -> ResourceSample {
    ResourceSample {
        wall_ms: 20,
        cpu_ms: 10,
        peak_rss_bytes: 1024,
        storage_growth_bytes: 0,
        cold_start_ms: 5,
        provider_wait_ms: 4,
        active_execution_ms: 16,
        tool_calls: 1,
        retries: 0,
        turn_starts: 1,
        depth: 1,
        pending_reservations: 0,
        active_leases: 1,
    }
}

fn request_with(id: &str, kind: RequestKind, samples: Vec<UsageSample>) -> ModelRequest {
    ModelRequest {
        id: id.into(),
        kind,
        observers: vec!["runner".into()],
        rule: None,
        samples,
        cache: CacheStatus::Miss,
        charge: UsageCharge::Settled { pico_usd: 0 },
        premium: Vec::new(),
        premium_known: true,
        local_output_bytes: 0,
        stored_evidence_bytes: 0,
        prompt_occupancy: exact(0),
        tool_response_bytes: 0,
    }
}

fn tokens_request(
    id: &str,
    kind: RequestKind,
    input: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
) -> ModelRequest {
    let (input, output) = inclusive(input, cache_read, cache_write, output);
    request_with(id, kind, vec![sample(1, true, input, output)])
}

fn outcome(revision: &str, verified: bool) -> MeasuredOutcome {
    MeasuredOutcome {
        verified,
        mandatory_met: true,
        critical_defects: 0,
        evidence_revision: revision.into(),
    }
}

fn attempt(
    revision: &str,
    repetition: u32,
    index: u32,
    verified: bool,
    requests: Vec<ModelRequest>,
) -> MeasuredAttempt {
    MeasuredAttempt {
        repetition,
        index,
        outcome: outcome(revision, verified),
        requests,
        trace: "trace".into(),
        resources: resources(),
    }
}

fn family(id: &str, attempts: Vec<MeasuredAttempt>) -> MeasuredFamily {
    MeasuredFamily {
        id: id.into(),
        input_sha256: content_sha256(id.as_bytes()),
        seeds: vec![1],
        cancelled: false,
        attempts,
    }
}

fn passed_family(
    revision: &str,
    id: &str,
    kind: RequestKind,
    tokens: u64,
    verified: bool,
) -> MeasuredFamily {
    family(
        id,
        vec![attempt(
            revision,
            1,
            1,
            verified,
            vec![tokens_request(&format!("{id}-m"), kind, tokens, 0, 0, 0)],
        )],
    )
}

fn cohort(revision: &str, count: u32, tokens: u64, verified_through: u32) -> Vec<MeasuredFamily> {
    (0..count)
        .map(|index| {
            let id = format!("f{index:03}");
            passed_family(
                revision,
                &id,
                RequestKind::Model,
                tokens,
                index < verified_through,
            )
        })
        .collect()
}

fn pin(revision: &str) -> ComparisonPin {
    ComparisonPin {
        harness_revision: revision.into(),
        permissions: "pinned".into(),
        model: "pinned-model".into(),
        effort: "pinned".into(),
        rubric: "pinned".into(),
        budget: "pinned".into(),
        initial_state: "pinned".into(),
        suite: "held-out".into(),
        seed_set: "seeds".into(),
        hardware: "apple-m2".into(),
        toolchain: "pinned".into(),
        providers: "pinned".into(),
        account_policy: "pinned".into(),
        tokenizer: "cl100k".into(),
        tokenizer_mode: TokenizerMode::Canonical,
        hidden_tokens: None,
    }
}

fn arm(revision: &str, order_seed: u64, families: Vec<MeasuredFamily>) -> MeasuredArm {
    MeasuredArm {
        pin: pin(revision),
        final_revision: revision.into(),
        order_seed,
        isolated: true,
        warmup: None,
        subscription_pico_usd: 0,
        shared_requests: Vec::new(),
        families,
    }
}

fn profile() -> ResourceProfile {
    ResourceProfile {
        p95_wall_ms: 1_000,
        p95_rss_bytes: 64 * 1024 * 1024,
        max_wall_ms: 5_000,
        max_cpu_ms: 5_000,
        max_rss_bytes: 64 * 1024 * 1024,
        max_storage_growth_bytes: 10_000_000,
        max_tool_calls: 100,
        max_retries: 10,
        max_turn_starts: 100,
        max_depth: 8,
        max_pending_reservations: 10,
        max_active_leases: 4,
        noise_ms: 5,
    }
}

fn measurement(
    baseline: MeasuredArm,
    candidate: MeasuredArm,
    alternative: Option<MeasuredArm>,
) -> MeasurementRequest {
    MeasurementRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: REVISION.into(),
        preregistration: Preregistration {
            workload: "held-out".into(),
            slice: "standard".into(),
            stopping_rule: "fixed-cohort".into(),
            endpoint: QualityEndpoint::FirstTry,
            attempt_budget: 1,
            margin_millionths: DEFAULT_DETECTION_MARGIN_MILLIONTHS,
            savings: SavingsMeasure::TokensPerVerifiedRoot,
            stratum: ThermalStratum::Cold,
            variable: PinVariable::HarnessRevision,
            mechanism: false,
            profile: profile(),
            resample_seed: 1,
        },
        baseline,
        candidate,
        alternative,
    }
}

fn pair(baseline_tokens: u64, candidate_tokens: u64) -> MeasurementRequest {
    measurement(
        arm(
            "baseline",
            11,
            vec![passed_family(
                "baseline",
                "task",
                RequestKind::Model,
                baseline_tokens,
                true,
            )],
        ),
        arm(
            "candidate",
            22,
            vec![passed_family(
                "candidate",
                "task",
                RequestKind::Model,
                candidate_tokens,
                true,
            )],
        ),
        None,
    )
}

fn zero_claim() -> MeasurementClaim {
    MeasurementClaim {
        promote: false,
        token_savings: false,
        cost_savings: false,
        speedup: false,
        speed_surface: SpeedSurface::EndToEnd,
        used_best_attempt: false,
        candidate_tokens: 0,
        candidate_verified: 0,
        first_try_successes: 0,
        within_budget_successes: 0,
        consistent_families: 0,
    }
}

fn pack(request: &MeasurementRequest, claim: MeasurementClaim) -> MeasurementSubmission {
    MeasurementSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        evidence_sha256: bind_measurement_evidence(request).unwrap(),
        claim,
    }
}

fn settled(request: &MeasurementRequest) -> MeasurementReport {
    let first = judge_measurement(request, &pack(request, zero_claim())).unwrap();
    let claim = MeasurementClaim {
        promote: first.decision.is_promoted(),
        token_savings: first.tokens.passed,
        cost_savings: first.cost.reduced,
        speedup: false,
        speed_surface: SpeedSurface::EndToEnd,
        used_best_attempt: false,
        candidate_tokens: first.candidate.tokens.exact_tokens,
        candidate_verified: u64::from(first.candidate.tokens.verified_roots),
        first_try_successes: first.candidate.rates.first_try_successes,
        within_budget_successes: first.candidate.rates.within_budget_successes,
        consistent_families: first.candidate.rates.consistent_families,
    };
    judge_measurement(request, &pack(request, claim)).unwrap()
}

fn has(report: &MeasurementReport, reason: RejectReason) -> bool {
    report.reasons.contains(&reason)
}

fn hides(report: &impl Serialize, secret: &str) {
    let wire = serde_json::to_string(report).unwrap();
    assert!(!wire.contains(secret), "{secret} leaked into {wire}");
}

#[test]
fn quality_bound_matches_the_zero_event_limit() {
    assert_eq!(paired_regression_upper_millionths(0), None);
    let small = paired_regression_upper_millionths(148).unwrap();
    let enough = paired_regression_upper_millionths(149).unwrap();
    assert!(small > DEFAULT_DETECTION_MARGIN_MILLIONTHS);
    assert!(enough <= DEFAULT_DETECTION_MARGIN_MILLIONTHS);
}

#[test]
fn synthetic_cohort_fails_both_gates() {
    let mut baseline = Vec::new();
    let mut candidate = Vec::new();
    for index in 0..10 {
        let id = format!("t{index}");
        baseline.push(passed_family(
            "baseline",
            &id,
            RequestKind::Model,
            10_000,
            true,
        ));
        let (tokens, kind, verified) = if index < 8 {
            (8_889, RequestKind::Model, true)
        } else if index == 8 {
            (8_888, RequestKind::Model, true)
        } else {
            (15_000, RequestKind::Retry, false)
        };
        candidate.push(passed_family("candidate", &id, kind, tokens, verified));
    }
    let request = measurement(
        arm("baseline", 11, baseline),
        arm("candidate", 22, candidate),
        None,
    );
    let report = settled(&request);

    assert_eq!(report.baseline.tokens.exact_tokens, 100_000);
    assert_eq!(report.baseline.tokens.verified_roots, 10);
    assert_eq!(report.candidate.tokens.exact_tokens, 95_000);
    assert_eq!(report.candidate.tokens.verified_roots, 9);
    assert_eq!(report.candidate.tokens.retry_tokens, 15_000);
    assert_eq!(report.tokens.point_micro, Some(-555_555_556));
    assert!(
        report
            .tokens
            .lower_bound_micro
            .is_some_and(|bound| bound < 0)
    );
    assert!(!report.tokens.passed);
    assert!(!report.quality.passed);
    assert!(report.quality.observed_regressions >= 1);
    assert!(has(&report, RejectReason::ObservedRegression));
    assert!(has(&report, RejectReason::LostVerifiedRoot));
    assert!(has(&report, RejectReason::TokenBoundNotPositive));
    assert!(!has(&report, RejectReason::InsufficientQualitySample));
    assert!(!report.decision.is_promoted());
    assert!(report.evidence_bound);
    assert!(report.claim_matched);
    assert!(matches!(
        report.completion,
        MeasurementCompletion::BaselineKept
    ));

    let tied = pair(100, 100);
    let tied = settled(&tied);
    assert_eq!(tied.tokens.point_micro, Some(0));
    assert_eq!(tied.tokens.lower_bound_micro, Some(0));
    assert!(!tied.tokens.passed);
    assert!(has(&tied, RejectReason::TokenBoundNotPositive));
    assert!(has(&tied, RejectReason::InsufficientQualitySample));
}

#[test]
fn observed_regression_blocks_a_token_win() {
    let baseline = vec![
        passed_family("baseline", "alpha", RequestKind::Model, 100, true),
        passed_family("baseline", "beta", RequestKind::Model, 100, false),
        passed_family("baseline", "gamma", RequestKind::Model, 100, false),
    ];
    let candidate = vec![
        passed_family("candidate", "alpha", RequestKind::Model, 100, false),
        passed_family("candidate", "beta", RequestKind::Model, 10, true),
        passed_family("candidate", "gamma", RequestKind::Model, 10, true),
    ];
    let aggregate = settled(&measurement(
        arm("baseline", 11, baseline),
        arm("candidate", 22, candidate),
        None,
    ));
    assert!(aggregate.candidate.tokens.verified_roots > aggregate.baseline.tokens.verified_roots);
    assert_eq!(aggregate.quality.observed_regressions, 1);
    assert_eq!(aggregate.regression_ids, vec!["alpha".to_string()]);
    assert!(has(&aggregate, RejectReason::ObservedRegression));
    assert!(!has(&aggregate, RejectReason::LostVerifiedRoot));
    assert!(!aggregate.decision.is_promoted());

    let wide = settled(&measurement(
        arm("baseline", 11, cohort("baseline", 149, 1_000, 149)),
        arm("candidate", 22, cohort("candidate", 149, 100, 148)),
        None,
    ));
    assert!(wide.tokens.passed, "{:?}", wide.tokens);
    assert_eq!(wide.quality.families, 149);
    assert_eq!(wide.quality.observed_regressions, 1);
    assert!(wide.quality.upper_bound_millionths.is_none());
    assert!(!wide.quality.passed);
    assert!(has(&wide, RejectReason::ObservedRegression));
    assert!(has(&wide, RejectReason::LostVerifiedRoot));
    assert!(!has(&wide, RejectReason::InsufficientQualitySample));
    assert!(!has(&wide, RejectReason::TokenBoundNotPositive));
    assert!(!wide.decision.is_promoted());
    assert!(matches!(
        wide.completion,
        MeasurementCompletion::BaselineKept
    ));
}

#[test]
fn shorter_output_is_offset_by_cache_retries_or_reads() {
    let cache = output_case(
        tokens_request("base", RequestKind::Model, 1_000, 900, 0, 400),
        disjoint_request("cand", RequestKind::Model, 1_000, 0, 1_000, 50),
    );
    assert!(cache.shorter_output_offset);
    assert!(cache.candidate.tokens.output_tokens < cache.baseline.tokens.output_tokens);
    assert!(cache.candidate.tokens.exact_tokens > cache.baseline.tokens.exact_tokens);
    assert!(cache.candidate.tokens.cache_read_tokens < cache.baseline.tokens.cache_read_tokens);
    assert!(cache.candidate.tokens.cache_write_tokens > cache.baseline.tokens.cache_write_tokens);
    assert!(!cache.tokens.passed);

    let retry_candidate = tokens_request("model", RequestKind::Model, 100, 0, 0, 50);
    let retry = tokens_request("retry", RequestKind::Retry, 1_000, 0, 0, 0);
    let retry_report = measurement(
        arm(
            "baseline",
            11,
            vec![family(
                "task",
                vec![attempt(
                    "baseline",
                    1,
                    1,
                    true,
                    vec![tokens_request("base", RequestKind::Model, 100, 0, 0, 400)],
                )],
            )],
        ),
        arm(
            "candidate",
            22,
            vec![family(
                "task",
                vec![attempt(
                    "candidate",
                    1,
                    1,
                    true,
                    vec![retry_candidate, retry],
                )],
            )],
        ),
        None,
    );
    let retry_report = settled(&retry_report);
    assert!(retry_report.shorter_output_offset);
    assert!(retry_report.candidate.tokens.retry_tokens > retry_report.baseline.tokens.retry_tokens);
    assert!(
        retry_report.candidate.tokens.output_tokens < retry_report.baseline.tokens.output_tokens
    );
    assert!(!retry_report.tokens.passed);

    let reads = measurement(
        arm(
            "baseline",
            11,
            vec![family(
                "task",
                vec![attempt(
                    "baseline",
                    1,
                    1,
                    true,
                    vec![tokens_request("base", RequestKind::Read, 100, 0, 0, 400)],
                )],
            )],
        ),
        arm(
            "candidate",
            22,
            vec![family(
                "task",
                vec![attempt(
                    "candidate",
                    1,
                    1,
                    true,
                    vec![
                        tokens_request("model", RequestKind::Model, 20, 0, 0, 50),
                        tokens_request("read-a", RequestKind::Read, 400, 0, 0, 0),
                        tokens_request("read-b", RequestKind::Read, 400, 0, 0, 0),
                    ],
                )],
            )],
        ),
        None,
    );
    let reads = settled(&reads);
    assert!(reads.shorter_output_offset);
    assert!(reads.candidate.tokens.read_tokens > reads.baseline.tokens.read_tokens);
    assert!(reads.candidate.tokens.exact_tokens > reads.baseline.tokens.exact_tokens);
    assert!(!reads.tokens.passed);
}

fn output_case(baseline: ModelRequest, candidate: ModelRequest) -> MeasurementReport {
    settled(&measurement(
        arm(
            "baseline",
            11,
            vec![family(
                "task",
                vec![attempt("baseline", 1, 1, true, vec![baseline])],
            )],
        ),
        arm(
            "candidate",
            22,
            vec![family(
                "task",
                vec![attempt("candidate", 1, 1, true, vec![candidate])],
            )],
        ),
        None,
    ))
}

fn disjoint_request(
    id: &str,
    kind: RequestKind,
    uncached: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
) -> ModelRequest {
    request_with(
        id,
        kind,
        vec![sample(
            1,
            true,
            InputUsage::Disjoint {
                uncached: exact(uncached),
                cache_read: exact(cache_read),
                cache_write: exact(cache_write),
            },
            OutputUsage::Inclusive {
                output: exact(output),
                reasoning: exact(0),
            },
        )],
    )
}

#[test]
fn incomplete_estimated_and_proxy_usage_cannot_win() {
    let mut missing = tokens_request("cand", RequestKind::Model, 0, 0, 0, 1);
    missing.samples[0].input = InputUsage::Inclusive {
        input: unavailable(),
        cache_read: unavailable(),
        cache_write: unavailable(),
    };
    let missing = output_case(
        tokens_request("base", RequestKind::Model, 1_000, 0, 0, 0),
        missing,
    );
    assert!(!missing.candidate.tokens.complete);
    assert!(missing.candidate.tokens.unavailable);
    assert_eq!(missing.candidate.tokens.exact_tokens, 0);
    assert!(missing.tokens.lower_bound_micro.is_none());
    assert!(!missing.tokens.passed);
    assert!(has(&missing, RejectReason::IncompleteUsage));

    let mut estimate = tokens_request("cand", RequestKind::Model, 1, 0, 0, 0);
    estimate.samples[0].input = InputUsage::Inclusive {
        input: estimated(1),
        cache_read: unavailable(),
        cache_write: unavailable(),
    };
    let estimate = output_case(
        tokens_request("base", RequestKind::Model, 1_000, 0, 0, 0),
        estimate,
    );
    assert!(estimate.candidate.tokens.estimated);
    assert_eq!(estimate.candidate.tokens.exact_tokens, 0);
    assert_eq!(estimate.candidate.tokens.estimated_tokens, 1);
    assert!(!estimate.tokens.passed);
    assert!(has(&estimate, RejectReason::EstimateNotExact));

    let mut request = pair(1_000, 10);
    request.candidate.pin.tokenizer_mode = TokenizerMode::Proxy;
    request.candidate.pin.hidden_tokens = Some(5);
    request.baseline.pin.tokenizer_mode = TokenizerMode::Proxy;
    request.baseline.pin.hidden_tokens = Some(5);
    let proxy = settled(&request);
    assert_eq!(proxy.candidate.tokens.exact_tokens, 10);
    assert_eq!(proxy.candidate.tokens.hidden_tokens, Some(5));
    assert!(!proxy.tokens.passed);
    assert!(has(&proxy, RejectReason::IncomparableUsage));

    let mut spend = pair(1_000, 10);
    spend.candidate.families[0].attempts[0].requests[0].charge =
        UsageCharge::Settled { pico_usd: 50 };
    let spend = settled(&spend);
    assert!(has(&spend, RejectReason::CostIncreased));
    assert!(!spend.decision.is_promoted());

    let mut open = pair(100, 100);
    open.candidate.families[0].attempts[0].requests[0].charge = UsageCharge::Missing {};
    let open = settled(&open);
    assert!(open.candidate.cost.provisional);
    assert_eq!(open.candidate.cost.settled_pico_usd, 0);
    assert!(has(&open, RejectReason::CostProvisional));
}

#[test]
fn unverified_roots_leave_the_ratio_undefined() {
    let mut cancelled = passed_family("candidate", "stop", RequestKind::Model, 250, true);
    cancelled.cancelled = true;
    let request = measurement(
        arm(
            "baseline",
            11,
            vec![
                passed_family("baseline", "fail", RequestKind::Model, 400, true),
                passed_family("baseline", "stop", RequestKind::Model, 250, true),
            ],
        ),
        arm(
            "candidate",
            22,
            vec![
                passed_family("candidate", "fail", RequestKind::Model, 400, false),
                cancelled,
            ],
        ),
        None,
    );
    let report = settled(&request);
    assert_eq!(report.candidate.tokens.exact_tokens, 650);
    assert_eq!(report.candidate.tokens.verified_roots, 0);
    assert_eq!(report.candidate.tokens.attempted_roots, 2);
    assert!(report.tokens.point_micro.is_none());
    assert!(has(&report, RejectReason::UndefinedRatio));
    assert!(!report.tokens.passed);

    let mut unstable_base = Vec::new();
    let mut unstable_cand = Vec::new();
    for index in 0..4 {
        let id = format!("u{index}");
        unstable_base.push(passed_family(
            "baseline",
            &id,
            RequestKind::Model,
            100,
            true,
        ));
        unstable_cand.push(passed_family(
            "candidate",
            &id,
            RequestKind::Model,
            100,
            index == 0,
        ));
    }
    let unstable = settled(&measurement(
        arm("baseline", 11, unstable_base),
        arm("candidate", 22, unstable_cand),
        None,
    ));
    assert!(unstable.tokens.unstable_draws > 0);
    assert!(unstable.tokens.lower_bound_micro.is_none());
    assert!(has(&unstable, RejectReason::UnstableDenominator));
    assert!(!has(&unstable, RejectReason::TokenBoundNotPositive));
}

#[test]
fn flaky_best_attempt_cannot_pass() {
    let mut request = measurement(
        arm(
            "baseline",
            11,
            vec![family(
                "task",
                vec![attempt(
                    "baseline",
                    1,
                    1,
                    true,
                    vec![tokens_request("base", RequestKind::Model, 500, 0, 0, 0)],
                )],
            )],
        ),
        arm(
            "candidate",
            22,
            vec![family(
                "task",
                vec![
                    attempt(
                        "candidate",
                        1,
                        1,
                        false,
                        vec![tokens_request("a", RequestKind::Model, 400, 0, 0, 0)],
                    ),
                    attempt(
                        "candidate",
                        1,
                        2,
                        false,
                        vec![tokens_request("b", RequestKind::Model, 400, 0, 0, 0)],
                    ),
                    attempt(
                        "candidate",
                        1,
                        3,
                        true,
                        vec![tokens_request("c", RequestKind::Model, 50, 0, 0, 0)],
                    ),
                ],
            )],
        ),
        None,
    );
    request.preregistration.endpoint = QualityEndpoint::WithinAttemptBudget;
    request.preregistration.attempt_budget = 3;
    let mut claim = zero_claim();
    claim.promote = true;
    claim.token_savings = true;
    claim.used_best_attempt = true;
    claim.candidate_tokens = 50;
    claim.candidate_verified = 1;
    let report = judge_measurement(&request, &pack(&request, claim)).unwrap();

    assert_eq!(report.candidate.rates.first_try_successes, 0);
    assert_eq!(report.candidate.rates.within_budget_successes, 1);
    assert_eq!(report.candidate.rates.consistent_families, 0);
    assert_eq!(report.candidate.rates.repeated_families, 1);
    assert_ne!(
        report.candidate.rates.first_try_successes,
        report.candidate.rates.within_budget_successes
    );
    assert_ne!(
        report.candidate.rates.within_budget_successes,
        report.candidate.rates.consistent_families
    );
    assert_eq!(report.candidate.tokens.exact_tokens, 850);
    assert_eq!(report.quality.families, 1);
    assert!(has(&report, RejectReason::BestAttempt));
    assert!(!report.decision.is_promoted());
    assert!(!report.claim_matched);
    assert!(matches!(report.completion, MeasurementCompletion::Blocked));
}

#[test]
fn unsupported_speedup_rejects_the_best_run() {
    let request = speed_request(&[100, 100, 100, 100, 10], &[80, 80, 80, 80, 80], 100, 100);
    let mut claim = zero_claim();
    claim.speedup = true;
    claim.promote = true;
    let report = judge_measurement(&request, &pack(&request, claim)).unwrap();
    assert_eq!(report.performance.median_delta_ms, Some(-20));
    assert_eq!(report.performance.best_delta_ms, Some(70));
    assert!(!report.performance.supported);
    assert!(has(&report, RejectReason::UnsupportedSpeedup));
    assert!(has(&report, RejectReason::BestAttempt));
    assert!(!report.decision.is_promoted());

    let active = speed_request(&[110, 110], &[150, 150], 100, 100);
    let mut claim = zero_claim();
    claim.speedup = true;
    claim.speed_surface = SpeedSurface::ActiveExecution;
    let active = judge_measurement(&active, &pack(&active, claim)).unwrap();
    assert_eq!(active.performance.surface, SpeedSurface::ActiveExecution);
    assert_eq!(active.performance.median_delta_ms, Some(0));
    assert!(has(&active, RejectReason::UnsupportedSpeedup));
    assert!(!has(&active, RejectReason::BestAttempt));

    let once = speed_request(&[10], &[80], 10, 80);
    let mut claim = zero_claim();
    claim.speedup = true;
    let once = judge_measurement(&once, &pack(&once, claim)).unwrap();
    assert!(!once.performance.repeated);
    assert!(has(&once, RejectReason::UnsupportedSpeedup));
}

fn speed_request(
    candidate_walls: &[u64],
    baseline_walls: &[u64],
    candidate_active: u64,
    baseline_active: u64,
) -> MeasurementRequest {
    measurement(
        arm(
            "baseline",
            11,
            vec![family(
                "task",
                speed_attempts("baseline", baseline_walls, baseline_active),
            )],
        ),
        arm(
            "candidate",
            22,
            vec![family(
                "task",
                speed_attempts("candidate", candidate_walls, candidate_active),
            )],
        ),
        None,
    )
}

fn speed_attempts(revision: &str, walls: &[u64], active: u64) -> Vec<MeasuredAttempt> {
    walls
        .iter()
        .enumerate()
        .map(|(index, wall)| {
            let mut attempt = attempt(
                revision,
                u32::try_from(index + 1).unwrap(),
                1,
                true,
                vec![tokens_request(
                    &format!("{revision}-{index}"),
                    RequestKind::Model,
                    10,
                    0,
                    0,
                    0,
                )],
            );
            attempt.resources.wall_ms = *wall;
            attempt.resources.active_execution_ms = active;
            attempt.resources.provider_wait_ms = wall.saturating_sub(active);
            attempt
        })
        .collect()
}

#[test]
fn recomputes_the_paired_decision_from_bound_evidence() {
    let request = measurement(
        arm(
            "baseline",
            11,
            vec![passed_family(
                "baseline",
                "task",
                RequestKind::Model,
                100,
                true,
            )],
        ),
        arm(
            "candidate",
            22,
            vec![passed_family(
                "candidate",
                "task",
                RequestKind::Model,
                100,
                false,
            )],
        ),
        None,
    );
    let honest = settled(&request);
    assert_eq!(honest.quality.observed_regressions, 1);
    assert_eq!(honest.candidate.tokens.exact_tokens, 100);
    assert!(matches!(
        honest.completion,
        MeasurementCompletion::BaselineKept
    ));

    let mut unbound = pack(&request, zero_claim());
    unbound.evidence_sha256.0[0] ^= 0xff;
    let unbound = judge_measurement(&request, &unbound).unwrap();
    assert!(!unbound.evidence_bound);
    assert_eq!(unbound.quality.observed_regressions, 1);
    assert_eq!(unbound.candidate.tokens.exact_tokens, 100);
    assert!(matches!(unbound.completion, MeasurementCompletion::Blocked));

    let mut claim = zero_claim();
    claim.promote = true;
    claim.token_savings = true;
    claim.candidate_tokens = 1;
    claim.candidate_verified = 1;
    let lied = judge_measurement(&request, &pack(&request, claim)).unwrap();
    assert_eq!(lied.candidate.tokens.exact_tokens, 100);
    assert_eq!(lied.quality.observed_regressions, 1);
    assert!(!lied.decision.is_promoted());
    assert!(!lied.claim_matched);
    assert!(matches!(lied.completion, MeasurementCompletion::Blocked));

    let mut marked = request.clone();
    marked.baseline.families[0].attempts[0].trace = TRACE.into();
    hides(&settled(&marked), TRACE);
    let before = bind_measurement_evidence(&marked).unwrap();
    marked.baseline.families[0].attempts[0].trace.push('\n');
    assert_ne!(before, bind_measurement_evidence(&marked).unwrap());
}

#[test]
fn pins_thermal_inputs_and_mechanism_controls() {
    let mut warm = pair(100, 80);
    let digest = content_sha256(b"warmup");
    warm.preregistration.stratum = ThermalStratum::Warm;
    for arm in [&mut warm.baseline, &mut warm.candidate] {
        arm.warmup = Some(digest);
        arm.families[0].attempts[0].resources.cold_start_ms = 0;
        arm.families[0].attempts[0].requests[0].cache = CacheStatus::Hit;
    }
    assert!(!has(&settled(&warm), RejectReason::ThermalAssumption));

    warm.candidate.warmup = Some(content_sha256(b"other-warmup"));
    assert!(has(&settled(&warm), RejectReason::ThermalAssumption));

    let mut hit = pair(100, 80);
    hit.candidate.families[0].attempts[0].requests[0].cache = CacheStatus::Hit;
    assert!(has(&settled(&hit), RejectReason::ThermalAssumption));

    let mut ordered = pair(100, 80);
    ordered.candidate.order_seed = ordered.baseline.order_seed;
    assert!(has(&settled(&ordered), RejectReason::OrderNotRandomized));

    let mut isolated = pair(100, 80);
    isolated.baseline.isolated = false;
    assert!(has(&settled(&isolated), RejectReason::IsolationMissing));

    let mut inputs = pair(100, 80);
    inputs.candidate.families[0].input_sha256 = content_sha256(b"other-input");
    let inputs = settled(&inputs);
    assert!(has(&inputs, RejectReason::UnmatchedInputs));
    assert_eq!(inputs.quality.families, 0);

    let mut mechanism = pair(100, 80);
    mechanism.preregistration.mechanism = true;
    assert!(has(&settled(&mechanism), RejectReason::MissingAlternative));

    let mut model = pair(100, 80);
    model.candidate.pin.model = "other-model".into();
    assert!(has(&settled(&model), RejectReason::PinMismatch));

    let mut heavy = pair(100, 80);
    heavy.candidate.families[0].attempts[0]
        .resources
        .peak_rss_bytes = profile().max_rss_bytes + 1;
    let heavy = settled(&heavy);
    assert!(heavy.candidate.resources.cap_violations >= 1);
    assert!(has(&heavy, RejectReason::ResourceViolation));
}

#[test]
fn promotes_when_paired_bounds_clear() {
    let count = 149;
    let mut request = measurement(
        arm("baseline", 11, cohort("baseline", count, 1_000, count)),
        arm("candidate", 22, cohort("candidate", count, 500, count)),
        Some(arm(
            "alternative",
            33,
            cohort("alternative", count, 900, count),
        )),
    );
    request.preregistration.mechanism = true;
    for arm in [
        &mut request.baseline,
        &mut request.candidate,
        request.alternative.as_mut().unwrap(),
    ] {
        arm.subscription_pico_usd = 7;
        arm.shared_requests.push(shared_premium());
    }
    let report = settled(&request);

    assert!(report.decision.is_promoted(), "{:?}", report.reasons);
    assert!(report.claim_matched);
    assert!(report.evidence_bound);
    assert!(matches!(report.completion, MeasurementCompletion::Promoted));
    assert!(report.quality.passed);
    assert!(report.quality.upper_bound_millionths.unwrap() <= DEFAULT_DETECTION_MARGIN_MILLIONTHS);
    assert_eq!(report.tokens.point_micro, Some(500_000_000));
    assert_eq!(report.tokens.lower_bound_micro, Some(500_000_000));
    assert!(report.tokens.passed);
    assert_eq!(report.tokens.draws, TOKEN_RESAMPLE_DRAWS);
    assert_eq!(report.candidate.tokens.exact_tokens, u64::from(count) * 500);
    assert_eq!(report.candidate.tokens.verified_roots, count);
    assert_eq!(report.candidate.rates.first_try_successes, count);
    assert_eq!(report.candidate.rates.within_budget_successes, count);
    assert_eq!(report.candidate.rates.consistent_families, 0);
    assert_eq!(report.candidate.rates.repeated_families, 0);
    assert_eq!(report.candidate.cost.subscription_pico_usd, 7);
    assert_eq!(report.candidate.cost.settled_pico_usd, 0);
    assert_eq!(
        report.candidate.cost.premium,
        vec![PremiumTotal {
            bucket: "fast".into(),
            units: 10
        }]
    );
    assert_eq!(
        report.alternative.unwrap().tokens.exact_tokens,
        u64::from(count) * 900
    );
    assert!(report.reasons.is_empty());
}

fn shared_premium() -> ModelRequest {
    let mut request = tokens_request("premium", RequestKind::Model, 0, 0, 0, 0);
    request.rule = Some("once".into());
    request.premium.push(PremiumCharge {
        bucket: "fast".into(),
        units: 10,
    });
    request
}

#[test]
fn counts_shared_work_once_and_keeps_diagnostics_separate() {
    let mut shared = tokens_request("shared", RequestKind::Setup, 0, 0, 0, 0);
    shared.rule = Some("once".into());
    shared.observers = vec!["helper".into(), "runner".into(), "reviewer".into()];
    let (early, _) = inclusive(200, 0, 0, 0);
    let (late, late_output) = inclusive(500, 0, 0, 0);
    shared.samples = vec![
        sample(1, true, early, late_output),
        sample(2, true, late, late_output),
    ];
    let mut repeated = tokens_request("read-1", RequestKind::Model, 100, 0, 0, 0);
    repeated.local_output_bytes = 99_999;
    repeated.prompt_occupancy = exact(999);
    repeated.tool_response_bytes = 888;
    let again = tokens_request("read-2", RequestKind::Model, 100, 0, 0, 0);
    let cached = tokens_request("cached", RequestKind::Model, 100, 80, 10, 0);
    let mut baseline = arm(
        "baseline",
        11,
        vec![
            family(
                "alpha",
                vec![attempt(
                    "baseline",
                    1,
                    1,
                    true,
                    vec![repeated.clone(), again.clone()],
                )],
            ),
            family(
                "beta",
                vec![attempt("baseline", 1, 1, true, vec![cached.clone()])],
            ),
        ],
    );
    baseline.shared_requests.push(shared.clone());
    let mut candidate = arm(
        "candidate",
        22,
        vec![
            family(
                "alpha",
                vec![attempt("candidate", 1, 1, true, vec![repeated, again])],
            ),
            family("beta", vec![attempt("candidate", 1, 1, true, vec![cached])]),
        ],
    );
    candidate.shared_requests.push(shared);
    let report = settled(&measurement(baseline, candidate, None));
    let tokens = &report.candidate.tokens;
    assert_eq!(tokens.shared_tokens, 500);
    assert_eq!(tokens.setup_tokens, 500);
    assert_eq!(tokens.family_tokens, 300);
    assert_eq!(tokens.exact_tokens, 800);
    assert_eq!(tokens.cache_read_tokens, 80);
    assert_eq!(tokens.cache_write_tokens, 10);
    assert_eq!(tokens.local_output_bytes, 99_999);
    assert_eq!(tokens.prompt_occupancy_tokens, 999);
    assert_eq!(tokens.tool_response_bytes, 888);
    assert_eq!(report.quality.families, 2);

    let deltas = output_case(
        tokens_request("base", RequestKind::Model, 100, 0, 0, 0),
        request_with(
            "cand",
            RequestKind::Model,
            vec![
                sample(1, false, inclusive(40, 0, 0, 0).0, inclusive(0, 0, 0, 0).1),
                sample(2, false, inclusive(60, 0, 0, 0).0, inclusive(0, 0, 0, 0).1),
            ],
        ),
    );
    assert_eq!(deltas.candidate.tokens.exact_tokens, 100);
}

#[test]
fn schema_rejects_private_keys_and_malformed_evidence() {
    let request = pair(10, 10);
    let mut wide = request.clone();
    wide.preregistration.margin_millionths = DEFAULT_DETECTION_MARGIN_MILLIONTHS + 1;
    assert!(matches!(
        judge_measurement(&wide, &pack(&request, zero_claim())).unwrap_err(),
        MeasurementError::MarginOutOfRange { .. }
    ));
    let mut budget = request.clone();
    budget.preregistration.attempt_budget = 0;
    assert_eq!(
        bind_measurement_evidence(&budget).unwrap_err(),
        MeasurementError::ZeroAttemptBudget
    );
    let mut hidden = request.clone();
    hidden.baseline.pin.hidden_tokens = Some(3);
    assert_eq!(
        bind_measurement_evidence(&hidden).unwrap_err(),
        MeasurementError::HiddenOnCanonical
    );
    let mut subset = request.clone();
    subset.candidate.families[0].attempts[0].requests[0].samples[0].input = InputUsage::Inclusive {
        input: exact(10),
        cache_read: exact(20),
        cache_write: exact(0),
    };
    assert!(matches!(
        bind_measurement_evidence(&subset).unwrap_err(),
        MeasurementError::SubsetExceedsParent { .. }
    ));
    let mut stream = request.clone();
    let (low, output) = inclusive(50, 0, 0, 0);
    let (lower, _) = inclusive(40, 0, 0, 0);
    stream.candidate.families[0].attempts[0].requests[0].samples =
        vec![sample(1, true, low, output), sample(2, true, lower, output)];
    assert!(matches!(
        bind_measurement_evidence(&stream).unwrap_err(),
        MeasurementError::InconsistentStream { .. }
    ));
    let mut duplicate = request.clone();
    duplicate.candidate.families[0].attempts[0]
        .requests
        .push(tokens_request("task-m", RequestKind::Model, 1, 0, 0, 0));
    assert!(matches!(
        bind_measurement_evidence(&duplicate).unwrap_err(),
        MeasurementError::DuplicateId { .. }
    ));

    let mut submission = pack(&request, zero_claim());
    submission.root_task_id = RootTaskId::generate();
    assert!(matches!(
        judge_measurement(&request, &submission).unwrap_err(),
        MeasurementError::RootMismatch { .. }
    ));
    submission = pack(&request, zero_claim());
    submission.revision = "other".into();
    assert!(matches!(
        judge_measurement(&request, &submission).unwrap_err(),
        MeasurementError::RevisionMismatch { .. }
    ));
    let mut version = request.clone();
    version.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        bind_measurement_evidence(&version).unwrap_err(),
        MeasurementError::UnsupportedSchema(_)
    ));

    let wire = serde_json::to_value(&request).unwrap();
    for key in [
        "private_reasoning",
        "chain_of_thought",
        "reasoning_transcript",
        "hidden_thoughts",
        "scratchpad",
        "reasoning",
        "verdict",
        "decision",
    ] {
        reject::<MeasurementRequest>(&wire, |value| {
            value
                .as_object_mut()
                .unwrap()
                .insert(key.into(), serde_json::json!("secret"));
        });
    }
    reject::<MeasuredCount>(&serde_json::json!({"kind": "exact", "value": 1}), |value| {
        value
            .as_object_mut()
            .unwrap()
            .insert("chain_of_thought".into(), serde_json::json!("secret"));
    });
    reject::<MeasurementClaim>(&serde_json::to_value(zero_claim()).unwrap(), |value| {
        value
            .as_object_mut()
            .unwrap()
            .insert("stored_verdict".into(), serde_json::json!("promoted"));
    });
}

fn reject<T: DeserializeOwned>(
    value: &serde_json::Value,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut edited = value.clone();
    edit(&mut edited);
    assert!(
        serde_json::from_value::<T>(edited).is_err(),
        "{}",
        std::any::type_name::<T>()
    );
}
