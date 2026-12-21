//! P18.07: failure classification, repair route, and bounded input reduction.

use std::num::NonZeroU32;

use arma_domain::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

const STORED_VERDICTS: &[&str] = &["verdict", "status", "stored_route", "stored_class"];

const REVISION: &str = "rev-18-07";
const FAILURE: &str = "save-test";
const SIGNATURE: &str = "assert-eq";
const LOG_MARK: &str = "LOG-MARKER-DO-NOT-COPY";
const SETUP_MARK: &str = "SETUP-REASON-DO-NOT-COPY";
const FLAKE_MARK: &str = "FLAKE-REASON-DO-NOT-COPY";

fn node(id: &str, known: bool) -> RepairNode {
    RepairNode {
        name: format!("{id}-node"),
        deps_known: known,
    }
}

fn edge(dependent: &str, dependency: &str) -> RepairEdge {
    RepairEdge {
        dependent: format!("{dependent}-node"),
        dependency: format!("{dependency}-node"),
    }
}

fn observation(id: &str, surface: FailureSurface) -> FailureObservation {
    FailureObservation {
        id: id.into(),
        check: format!("{id}-check"),
        node: format!("{id}-node"),
        surface,
        signature: id.into(),
        reproducible: true,
        order: 0,
        premise_id: None,
        premise_attempts: 0,
        criterion_id: None,
        log: LOG_MARK.into(),
    }
}

fn tokens(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_string()).collect()
}

fn sample() -> Vec<String> {
    tokens(&["alpha\n", "beta", "gamma", "delta"])
}

fn input(id: &str, values: &[String]) -> FailureInput {
    FailureInput {
        failure_id: id.into(),
        tokens: values.to_vec(),
    }
}

fn finish(
    nodes: Vec<RepairNode>,
    edges: Vec<RepairEdge>,
    baseline: Vec<BaselineCheck>,
    failures: Vec<FailureObservation>,
    inputs: Vec<FailureInput>,
) -> FailureRepairRequest {
    FailureRepairRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: REVISION.into(),
        graph: RepairGraph { nodes, edges },
        baseline,
        failures,
        original_inputs: inputs,
        budget: ReductionBudget {
            max_trials: 8,
            max_wall_ms: 10_000,
        },
    }
}

fn isolated_request() -> FailureRepairRequest {
    let mut failure = observation(FAILURE, FailureSurface::Test);
    failure.signature = SIGNATURE.into();
    finish(
        vec![node(FAILURE, true)],
        vec![],
        vec![],
        vec![failure],
        vec![input(FAILURE, &sample())],
    )
}

fn claim(id: &str, class: FailureClass, route: Option<RepairRoute>) -> RouteClaim {
    RouteClaim {
        failure_id: id.into(),
        class,
        route,
    }
}

fn failed(signature: &str) -> TrialOutcome {
    TrialOutcome::Failed {
        signature: signature.into(),
    }
}

fn trial(id: &str, values: &[String], outcome: TrialOutcome, wall: u64) -> ReductionTrial {
    ReductionTrial {
        failure_id: id.into(),
        tokens: values.to_vec(),
        outcome,
        wall_ms: wall,
        repeat_disagrees: false,
    }
}

fn retest(id: &str, values: &[String], signature: &str) -> ReductionTrial {
    trial(id, values, failed(signature), 10)
}

fn diagnosis(
    id: &str,
    kind: DiagnosisKind,
    turns: u64,
    original: Sha256Digest,
    reproducer: Option<Sha256Digest>,
) -> DiagnosisClaim {
    DiagnosisClaim {
        failure_id: id.into(),
        kind,
        model_turns: turns,
        original_sha256: original,
        reproducer_sha256: reproducer,
    }
}

fn pack(
    request: &FailureRepairRequest,
    trials: Vec<ReductionTrial>,
    claims: Vec<RouteClaim>,
    diagnoses: Vec<DiagnosisClaim>,
) -> FailureRepairSubmission {
    let evidence_sha256 = bind_failure_evidence(request).unwrap_or(Sha256Digest([0; 32]));
    FailureRepairSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        evidence_sha256,
        trials,
        claims,
        diagnoses,
    }
}

fn run(
    request: &FailureRepairRequest,
    trials: Vec<ReductionTrial>,
    claims: Vec<RouteClaim>,
    diagnoses: Vec<DiagnosisClaim>,
) -> FailureRepairReport {
    judge_failure_repair(request, &pack(request, trials, claims, diagnoses)).unwrap()
}

fn request_err(request: &FailureRepairRequest) -> RepairError {
    judge_failure_repair(request, &pack(request, vec![], vec![], vec![])).unwrap_err()
}

fn row<'a>(report: &'a FailureRepairReport, id: &str) -> &'a FailureJudgment {
    report
        .failures
        .iter()
        .find(|failure| failure.id == id)
        .unwrap()
}

fn original_hash(id: &str, values: &[String], signature: &str) -> Sha256Digest {
    bind_reproducer(REVISION, id, values, signature).unwrap()
}

fn hides(report: &impl Serialize, secret: &str) {
    let wire = serde_json::to_string(report).unwrap();
    assert!(!wire.contains(secret), "{secret} leaked into {wire}");
}

fn flip(digest: &mut Sha256Digest) {
    digest.0[0] ^= 0xff;
}

struct Spec {
    id: &'static str,
    surface: FailureSurface,
    signature: &'static str,
    reproducible: bool,
    order: u32,
    premise: Option<&'static str>,
    attempts: u64,
    criterion: bool,
    baseline: Option<BaselineOutcome>,
    class: FailureClass,
    relation: BaselineRelation,
    route: Option<RepairRoute>,
}

#[test]
fn classifies_each_failure_from_its_surface_and_baseline() {
    let criterion = AcceptanceCriterionId::generate();
    let specs = vec![
        Spec {
            id: "test-new",
            surface: FailureSurface::Test,
            signature: "test-new",
            reproducible: true,
            order: 0,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: None,
            class: FailureClass::TestFailure,
            relation: BaselineRelation::Absent,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "req-miss",
            surface: FailureSurface::Requirement,
            signature: "req-miss",
            reproducible: true,
            order: 1,
            premise: None,
            attempts: 0,
            criterion: true,
            baseline: None,
            class: FailureClass::RequirementMiss,
            relation: BaselineRelation::Absent,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "test-pass",
            surface: FailureSurface::Test,
            signature: "test-pass",
            reproducible: true,
            order: 2,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: Some(BaselineOutcome::Passed {}),
            class: FailureClass::Regression,
            relation: BaselineRelation::PassedBefore,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "req-pass",
            surface: FailureSurface::Requirement,
            signature: "req-pass",
            reproducible: true,
            order: 3,
            premise: None,
            attempts: 0,
            criterion: true,
            baseline: Some(BaselineOutcome::Passed {}),
            class: FailureClass::Regression,
            relation: BaselineRelation::PassedBefore,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "test-changed",
            surface: FailureSurface::Test,
            signature: "test-changed",
            reproducible: true,
            order: 4,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: Some(BaselineOutcome::Failed {
                signature: "earlier".into(),
            }),
            class: FailureClass::Regression,
            relation: BaselineRelation::SignatureChanged,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "test-same",
            surface: FailureSurface::Test,
            signature: "old-sig",
            reproducible: true,
            order: 5,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: Some(BaselineOutcome::Failed {
                signature: " old-sig ".into(),
            }),
            class: FailureClass::TestFailure,
            relation: BaselineRelation::SameSignature,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "test-setup",
            surface: FailureSurface::Test,
            signature: "test-setup",
            reproducible: true,
            order: 6,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: Some(BaselineOutcome::SetupBroken {
                reason: SETUP_MARK.into(),
            }),
            class: FailureClass::Regression,
            relation: BaselineRelation::SetupBecameDefect,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "config-pass",
            surface: FailureSurface::Config,
            signature: "config-mismatch",
            reproducible: true,
            order: 7,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: Some(BaselineOutcome::Passed {}),
            class: FailureClass::Config,
            relation: BaselineRelation::PassedBefore,
            route: Some(RepairRoute::IsolatedRepair),
        },
        Spec {
            id: "infra-pass",
            surface: FailureSurface::Infra,
            signature: "timeout",
            reproducible: false,
            order: 8,
            premise: None,
            attempts: 0,
            criterion: false,
            baseline: Some(BaselineOutcome::Passed {}),
            class: FailureClass::FlakyInfra,
            relation: BaselineRelation::PassedBefore,
            route: None,
        },
        Spec {
            id: "premise-once",
            surface: FailureSurface::Premise,
            signature: "premise-false",
            reproducible: true,
            order: 9,
            premise: Some("writer-owns-note"),
            attempts: 1,
            criterion: false,
            baseline: None,
            class: FailureClass::PremiseInvalidity,
            relation: BaselineRelation::Absent,
            route: Some(RepairRoute::IsolatedRepair),
        },
    ];

    let mut nodes = Vec::new();
    let mut baseline = Vec::new();
    let mut failures = Vec::new();
    let mut inputs = Vec::new();
    let mut trials = Vec::new();
    let mut claims = Vec::new();
    for spec in &specs {
        nodes.push(node(spec.id, true));
        if let Some(outcome) = &spec.baseline {
            baseline.push(BaselineCheck {
                check: format!("{}-check", spec.id),
                outcome: outcome.clone(),
            });
        }
        let mut failure = observation(spec.id, spec.surface);
        failure.signature = spec.signature.into();
        failure.reproducible = spec.reproducible;
        failure.order = spec.order;
        failure.premise_id = spec.premise.map(str::to_string);
        failure.premise_attempts = spec.attempts;
        if spec.criterion {
            failure.criterion_id = Some(criterion);
        }
        let values = tokens(&[spec.id]);
        if spec.reproducible {
            inputs.push(input(spec.id, &values));
            trials.push(retest(spec.id, &values, spec.signature));
        }
        claims.push(claim(spec.id, spec.class, spec.route));
        failures.push(failure);
    }
    let request = finish(nodes, vec![], baseline, failures, inputs);
    let report = run(&request, trials, claims, vec![]);

    for spec in &specs {
        let found = row(&report, spec.id);
        assert_eq!(found.class, spec.class, "{}", spec.id);
        assert_eq!(found.relation, spec.relation, "{}", spec.id);
        assert_eq!(found.signature, spec.signature, "{}", spec.id);
        assert_eq!(found.route, spec.route, "{}", spec.id);
        assert!(found.route_matched, "{}", spec.id);
        assert!(!found.churn, "{}", spec.id);
        assert!(found.grouped_under.is_none(), "{}", spec.id);
        assert!(!found.diagnosis_admitted, "{}", spec.id);
        assert_eq!(found.model_turns, 0, "{}", spec.id);
        if spec.reproducible {
            let evidence = found.evidence.as_ref().unwrap();
            assert!(!evidence.reduced, "{}", spec.id);
            assert_eq!(evidence.original.tokens, tokens(&[spec.id]), "{}", spec.id);
            assert_eq!(evidence.reproducer, evidence.original, "{}", spec.id);
            assert!(found.reduction.original_retested, "{}", spec.id);
            assert_eq!(found.reduction.executions, 1, "{}", spec.id);
            assert_eq!(
                found.reduction.status,
                ReductionStatus::ReturnedOriginal {
                    reason: ReductionReturn::NoSmaller,
                },
                "{}",
                spec.id
            );
        } else {
            assert!(found.evidence.is_none(), "{}", spec.id);
            assert_eq!(found.reduction.executions, 0, "{}", spec.id);
            assert_eq!(
                found.reduction.status,
                ReductionStatus::NotRequired {},
                "{}",
                spec.id
            );
        }
    }
    assert_eq!(report.reduction_executions, 9);
    assert_eq!(report.reduction_wall_ms, 90);
    assert!(report.evidence_bound);
    assert!(report.completion.is_routed());
    hides(&report, LOG_MARK);
    hides(&report, SETUP_MARK);
}

#[test]
fn isolated_repair_is_retried_and_a_wrong_route_does_not_match() {
    let request = isolated_request();
    let values = sample();
    let trials = vec![retest(FAILURE, &values, SIGNATURE)];
    let wrong = run(
        &request,
        trials.clone(),
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::ReopenGraph),
        )],
        vec![],
    );
    let row_wrong = row(&wrong, FAILURE);
    assert_eq!(row_wrong.class, FailureClass::TestFailure);
    assert_eq!(row_wrong.route, Some(RepairRoute::IsolatedRepair));
    assert!(!row_wrong.route_matched);
    assert!(!row_wrong.churn);
    assert!(!wrong.completion.is_routed());

    let right = run(
        &request,
        trials,
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    let row_right = row(&right, FAILURE);
    assert!(row_right.route_matched);
    assert_eq!(row_right.route, Some(RepairRoute::IsolatedRepair));
    assert!(right.completion.is_routed());
}

#[test]
fn impacted_graph_and_unknown_dependencies_reopen() {
    let mut parent = observation("lib", FailureSurface::Test);
    parent.signature = SIGNATURE.into();
    let impacted = finish(
        vec![node("lib", true), node("consumer", true)],
        vec![edge("consumer", "lib")],
        vec![],
        vec![parent],
        vec![input("lib", &sample())],
    );
    let report = run(
        &impacted,
        vec![retest("lib", &sample(), SIGNATURE)],
        vec![claim(
            "lib",
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert_eq!(row(&report, "lib").route, Some(RepairRoute::ReopenGraph));
    assert!(!row(&report, "lib").route_matched);
    assert!(!report.completion.is_routed());
    let reopened = run(
        &impacted,
        vec![retest("lib", &sample(), SIGNATURE)],
        vec![claim(
            "lib",
            FailureClass::TestFailure,
            Some(RepairRoute::ReopenGraph),
        )],
        vec![],
    );
    assert!(row(&reopened, "lib").route_matched);
    assert!(reopened.completion.is_routed());

    let mut unit = observation("unit", FailureSurface::Test);
    unit.signature = SIGNATURE.into();
    let unknown = finish(
        vec![node("unit", false)],
        vec![],
        vec![],
        vec![unit],
        vec![input("unit", &sample())],
    );
    let report = run(
        &unknown,
        vec![retest("unit", &sample(), SIGNATURE)],
        vec![claim(
            "unit",
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert_eq!(row(&report, "unit").route, Some(RepairRoute::ReopenGraph));
    assert!(!row(&report, "unit").route_matched);
    assert!(!report.completion.is_routed());
}

#[test]
fn cascades_group_under_the_originating_diagnostic() {
    let boom = "boom";
    let mut leaf = observation("leaf", FailureSurface::Test);
    leaf.signature = boom.into();
    leaf.order = 0;
    let mut lib = observation("lib", FailureSurface::Test);
    lib.signature = boom.into();
    lib.order = 1;
    let mut side = observation("side", FailureSurface::Test);
    side.signature = "other".into();
    side.order = 2;
    let mut legacy = observation("legacy", FailureSurface::Test);
    legacy.signature = "old-sig".into();
    legacy.order = 3;
    let mut stale = observation("stale", FailureSurface::Test);
    stale.signature = boom.into();
    stale.order = 4;
    let passed = BaselineOutcome::Passed {};
    let baseline = vec![
        BaselineCheck {
            check: "leaf-check".into(),
            outcome: passed.clone(),
        },
        BaselineCheck {
            check: "lib-check".into(),
            outcome: passed.clone(),
        },
        BaselineCheck {
            check: "side-check".into(),
            outcome: passed,
        },
        BaselineCheck {
            check: "legacy-check".into(),
            outcome: BaselineOutcome::Failed {
                signature: "old-sig".into(),
            },
        },
        BaselineCheck {
            check: "stale-check".into(),
            outcome: BaselineOutcome::Failed {
                signature: " boom ".into(),
            },
        },
    ];
    let request = finish(
        vec![
            node("lib", true),
            node("mid", true),
            node("leaf", true),
            node("side", true),
            node("legacy", true),
            node("stale", true),
        ],
        vec![
            edge("mid", "lib"),
            edge("leaf", "mid"),
            edge("stale", "lib"),
        ],
        baseline,
        vec![leaf, lib, side, legacy, stale],
        vec![
            input("lib", &tokens(&["lib"])),
            input("side", &tokens(&["side"])),
            input("legacy", &tokens(&["legacy"])),
            input("stale", &tokens(&["stale"])),
        ],
    );
    let report = run(
        &request,
        vec![
            retest("lib", &tokens(&["lib"]), boom),
            retest("side", &tokens(&["side"]), "other"),
            retest("legacy", &tokens(&["legacy"]), "old-sig"),
            retest("stale", &tokens(&["stale"]), boom),
        ],
        vec![
            claim("leaf", FailureClass::Regression, None),
            claim(
                "lib",
                FailureClass::Regression,
                Some(RepairRoute::ReopenGraph),
            ),
            claim(
                "side",
                FailureClass::Regression,
                Some(RepairRoute::IsolatedRepair),
            ),
            claim(
                "legacy",
                FailureClass::TestFailure,
                Some(RepairRoute::IsolatedRepair),
            ),
            claim(
                "stale",
                FailureClass::TestFailure,
                Some(RepairRoute::IsolatedRepair),
            ),
        ],
        vec![],
    );

    let leaf = row(&report, "leaf");
    assert_eq!(leaf.class, FailureClass::Regression);
    assert_eq!(leaf.grouped_under.as_deref(), Some("lib"));
    assert_eq!(leaf.route, None);
    assert!(leaf.evidence.is_none());
    assert_eq!(leaf.reduction.executions, 0);
    assert_eq!(leaf.reduction.status, ReductionStatus::NotRequired {});
    assert!(leaf.route_matched);

    let lib = row(&report, "lib");
    assert_eq!(lib.class, FailureClass::Regression);
    assert!(lib.grouped_under.is_none());
    assert_eq!(lib.route, Some(RepairRoute::ReopenGraph));
    assert!(lib.route_matched);

    let side = row(&report, "side");
    assert!(side.grouped_under.is_none());
    assert_eq!(side.route, Some(RepairRoute::IsolatedRepair));
    assert_eq!(side.signature, "other");

    let legacy = row(&report, "legacy");
    assert_eq!(legacy.class, FailureClass::TestFailure);
    assert_eq!(legacy.relation, BaselineRelation::SameSignature);
    assert!(legacy.grouped_under.is_none());
    assert_eq!(legacy.route, Some(RepairRoute::IsolatedRepair));

    let stale = row(&report, "stale");
    assert_eq!(stale.class, FailureClass::TestFailure);
    assert_eq!(stale.relation, BaselineRelation::SameSignature);
    assert!(stale.grouped_under.is_none());
    assert_eq!(stale.route, Some(RepairRoute::IsolatedRepair));
    assert!(report.completion.is_routed());
    hides(&report, LOG_MARK);
}

fn premise_request(attempts: u64, known: bool, dependent: bool) -> FailureRepairRequest {
    let mut failure = observation("premise", FailureSurface::Premise);
    failure.signature = "premise-false".into();
    failure.premise_id = Some("writer-owns-note".into());
    failure.premise_attempts = attempts;
    let mut nodes = vec![node("premise", known)];
    let mut edges = Vec::new();
    if dependent {
        nodes.push(node("caller", true));
        edges.push(edge("caller", "premise"));
    }
    finish(
        nodes,
        edges,
        vec![],
        vec![failure],
        vec![input("premise", &sample())],
    )
}

#[test]
fn repeated_premise_failure_redesigns_instead_of_churn() {
    let once = premise_request(PREMISE_REDESIGN_ATTEMPT - 1, true, false);
    let first = run(
        &once,
        vec![retest("premise", &sample(), "premise-false")],
        vec![claim(
            "premise",
            FailureClass::PremiseInvalidity,
            Some(RepairRoute::Redesign),
        )],
        vec![],
    );
    assert_eq!(
        row(&first, "premise").route,
        Some(RepairRoute::IsolatedRepair)
    );
    assert!(!row(&first, "premise").churn);
    assert!(!row(&first, "premise").route_matched);
    assert!(!first.completion.is_routed());

    let twice = premise_request(PREMISE_REDESIGN_ATTEMPT, true, false);
    let churn = run(
        &twice,
        vec![retest("premise", &sample(), "premise-false")],
        vec![claim(
            "premise",
            FailureClass::PremiseInvalidity,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert_eq!(row(&churn, "premise").route, Some(RepairRoute::Redesign));
    assert!(row(&churn, "premise").churn);
    assert!(!row(&churn, "premise").route_matched);
    assert!(!churn.completion.is_routed());

    let reopen = run(
        &twice,
        vec![retest("premise", &sample(), "premise-false")],
        vec![claim(
            "premise",
            FailureClass::PremiseInvalidity,
            Some(RepairRoute::ReopenGraph),
        )],
        vec![],
    );
    assert!(row(&reopen, "premise").churn);
    assert!(!reopen.completion.is_routed());

    let impacted = premise_request(PREMISE_REDESIGN_ATTEMPT, false, true);
    let original = original_hash("premise", &sample(), "premise-false");
    let repair = run(
        &impacted,
        vec![retest("premise", &sample(), "premise-false")],
        vec![claim(
            "premise",
            FailureClass::PremiseInvalidity,
            Some(RepairRoute::Redesign),
        )],
        vec![diagnosis(
            "premise",
            DiagnosisKind::Repair,
            1,
            original,
            None,
        )],
    );
    assert_eq!(row(&repair, "premise").route, Some(RepairRoute::Redesign));
    assert!(row(&repair, "premise").churn);
    assert!(!row(&repair, "premise").diagnosis_admitted);
    assert_eq!(row(&repair, "premise").model_turns, 1);
    assert!(!repair.completion.is_routed());

    let redesigned = run(
        &impacted,
        vec![retest("premise", &sample(), "premise-false")],
        vec![claim(
            "premise",
            FailureClass::PremiseInvalidity,
            Some(RepairRoute::Redesign),
        )],
        vec![diagnosis(
            "premise",
            DiagnosisKind::Redesign,
            1,
            original,
            None,
        )],
    );
    assert!(!row(&redesigned, "premise").churn);
    assert!(row(&redesigned, "premise").diagnosis_admitted);
    assert!(redesigned.completion.is_routed());
    assert_eq!(redesigned.reduction_executions, 1);
}

#[test]
fn reduction_precedes_diagnosis_and_keeps_the_smallest_reproducer() {
    let request = isolated_request();
    let original = sample();
    let shrink = tokens(&["alpha\n"]);
    let trials = vec![
        trial(
            FAILURE,
            &tokens(&["alpha\n", "beta", "gamma"]),
            failed(SIGNATURE),
            10,
        ),
        trial(
            FAILURE,
            &tokens(&["alpha\n", "gamma"]),
            failed(SIGNATURE),
            10,
        ),
        trial(FAILURE, &tokens(&["alpha"]), failed(SIGNATURE), 10),
        trial(FAILURE, &shrink, failed(SIGNATURE), 10),
        trial(
            FAILURE,
            &tokens(&["alpha\n", "beta"]),
            TrialOutcome::Passed {},
            10,
        ),
        trial(FAILURE, &tokens(&["zzz"]), failed(SIGNATURE), 10),
        trial(FAILURE, &tokens(&["gamma", "delta"]), failed(SIGNATURE), 10),
        retest(FAILURE, &original, SIGNATURE),
    ];
    let original_sha = original_hash(FAILURE, &original, SIGNATURE);
    let shrink_sha = original_hash(FAILURE, &shrink, SIGNATURE);
    let report = run(
        &request,
        trials,
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            Some(shrink_sha),
        )],
    );
    let found = row(&report, FAILURE);
    let evidence = found.evidence.as_ref().unwrap();
    assert!(evidence.reduced);
    assert_eq!(evidence.original.tokens, original);
    assert_eq!(evidence.reproducer.tokens, shrink);
    assert_eq!(evidence.reproducer.token_count, 1);
    assert_eq!(evidence.reproducer.byte_length, "alpha\n".len() as u64);
    assert_eq!(evidence.reproducer.sha256, shrink_sha);
    assert_eq!(found.reduction.executions, 8);
    assert_eq!(found.reduction.wall_ms, 80);
    assert!(!found.reduction.budget_exhausted);
    assert!(found.diagnosis_admitted);
    assert!(report.completion.is_routed());
    hides(&report, LOG_MARK);

    let wrong = run(
        &request,
        vec![
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            retest(FAILURE, &original, SIGNATURE),
        ],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            Some(original_hash(FAILURE, &tokens(&["gamma"]), SIGNATURE)),
        )],
    );
    assert!(row(&wrong, FAILURE).evidence.as_ref().unwrap().reduced);
    assert!(!row(&wrong, FAILURE).diagnosis_admitted);
    assert!(!wrong.completion.is_routed());

    let early = run(
        &request,
        vec![],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            None,
        )],
    );
    assert_eq!(row(&early, FAILURE).reduction.executions, 0);
    assert_eq!(row(&early, FAILURE).model_turns, 1);
    assert_eq!(
        row(&early, FAILURE).reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::OriginalNotRetested,
        }
    );
    assert!(!row(&early, FAILURE).diagnosis_admitted);
    assert!(!early.completion.is_routed());
}

#[test]
fn changed_signature_flake_or_exhausted_budget_returns_the_original() {
    let request = isolated_request();
    let original = sample();
    let shrink = tokens(&["alpha\n"]);
    let original_sha = original_hash(FAILURE, &original, SIGNATURE);
    let shrink_sha = original_hash(FAILURE, &shrink, SIGNATURE);
    let matching = vec![claim(
        FAILURE,
        FailureClass::TestFailure,
        Some(RepairRoute::IsolatedRepair),
    )];

    let changed = run(
        &request,
        vec![
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            trial(FAILURE, &tokens(&["beta"]), failed("other-sig"), 10),
            retest(FAILURE, &original, SIGNATURE),
        ],
        matching.clone(),
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            Some(shrink_sha),
        )],
    );
    let found = row(&changed, FAILURE);
    assert_eq!(
        found.reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::SignatureChanged,
        }
    );
    assert!(!found.evidence.as_ref().unwrap().reduced);
    assert_eq!(found.evidence.as_ref().unwrap().reproducer.tokens, original);
    assert!(found.reduction.original_retested);
    assert!(!found.diagnosis_admitted);
    assert!(!changed.completion.is_routed());

    let returned = run(
        &request,
        vec![
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            trial(FAILURE, &tokens(&["beta"]), failed("other-sig"), 10),
            retest(FAILURE, &original, SIGNATURE),
        ],
        matching.clone(),
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            None,
        )],
    );
    assert!(row(&returned, FAILURE).diagnosis_admitted);
    assert!(returned.completion.is_routed());

    let flaky = run(
        &request,
        vec![
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            trial(
                FAILURE,
                &tokens(&["beta"]),
                TrialOutcome::Flaky {
                    reason: FLAKE_MARK.into(),
                },
                10,
            ),
            retest(FAILURE, &original, SIGNATURE),
        ],
        matching.clone(),
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            None,
        )],
    );
    assert_eq!(
        row(&flaky, FAILURE).reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::Flaky,
        }
    );
    assert!(!row(&flaky, FAILURE).evidence.as_ref().unwrap().reduced);
    assert!(row(&flaky, FAILURE).diagnosis_admitted);
    assert!(flaky.completion.is_routed());
    hides(&flaky, FLAKE_MARK);
    hides(&flaky, LOG_MARK);

    let mut counted = request.clone();
    counted.budget.max_trials = 2;
    let budget = run(
        &counted,
        vec![
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            retest(FAILURE, &original, SIGNATURE),
            trial(FAILURE, &tokens(&["beta"]), failed(SIGNATURE), 10),
        ],
        matching.clone(),
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            None,
        )],
    );
    let found = row(&budget, FAILURE);
    assert_eq!(
        found.reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::BudgetExhausted,
        }
    );
    assert_eq!(found.reduction.within_budget, 2);
    assert_eq!(found.reduction.executions, 3);
    assert!(found.reduction.budget_exhausted);
    assert!(found.reduction.original_retested);
    assert!(!found.evidence.as_ref().unwrap().reduced);
    assert_eq!(found.evidence.as_ref().unwrap().reproducer.tokens, original);
    assert!(found.diagnosis_admitted);
    assert!(budget.completion.is_routed());

    let mut walled = request.clone();
    walled.budget.max_wall_ms = 20;
    let wall = run(
        &walled,
        vec![
            retest(FAILURE, &original, SIGNATURE),
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            trial(FAILURE, &tokens(&["beta"]), failed(SIGNATURE), 10),
        ],
        matching,
        vec![],
    );
    let found = row(&wall, FAILURE);
    assert_eq!(
        found.reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::BudgetExhausted,
        }
    );
    assert_eq!(found.reduction.within_budget, 2);
    assert_eq!(found.reduction.executions, 3);
    assert_eq!(found.reduction.wall_ms, 30);
    assert!(found.reduction.original_retested);
    assert_eq!(found.evidence.as_ref().unwrap().reproducer.tokens, original);
}

#[test]
fn reduction_work_is_counted_and_the_original_case_is_retested() {
    let mut other = observation("other-test", FailureSurface::Test);
    other.signature = "other-sig".into();
    other.order = 1;
    let mut request = isolated_request();
    request.graph.nodes.push(node("other-test", true));
    request.failures.push(other);
    request
        .original_inputs
        .push(input("other-test", &tokens(&["other-test"])));
    let original = sample();
    let shrink = tokens(&["alpha\n"]);
    let original_sha = original_hash(FAILURE, &original, SIGNATURE);
    let shrink_sha = original_hash(FAILURE, &shrink, SIGNATURE);
    let report = run(
        &request,
        vec![
            trial(FAILURE, &shrink, failed(SIGNATURE), 10),
            trial(FAILURE, &tokens(&["beta"]), TrialOutcome::Passed {}, 20),
            trial(FAILURE, &original, failed(SIGNATURE), 30),
            retest("other-test", &tokens(&["other-test"]), "other-sig"),
        ],
        vec![
            claim(
                FAILURE,
                FailureClass::TestFailure,
                Some(RepairRoute::IsolatedRepair),
            ),
            claim(
                "other-test",
                FailureClass::TestFailure,
                Some(RepairRoute::IsolatedRepair),
            ),
        ],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            4,
            original_sha,
            Some(shrink_sha),
        )],
    );
    assert_eq!(row(&report, FAILURE).reduction.executions, 3);
    assert_eq!(row(&report, FAILURE).reduction.wall_ms, 60);
    assert_eq!(row(&report, FAILURE).model_turns, 4);
    assert!(row(&report, FAILURE).diagnosis_admitted);
    assert_eq!(row(&report, "other-test").reduction.executions, 1);
    assert_eq!(row(&report, "other-test").reduction.wall_ms, 10);
    assert_eq!(report.reduction_executions, 4);
    assert_eq!(report.reduction_wall_ms, 70);
    assert!(report.completion.is_routed());

    let request = isolated_request();
    let missing = run(
        &request,
        vec![trial(FAILURE, &shrink, failed(SIGNATURE), 15)],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            Some(shrink_sha),
        )],
    );
    assert_eq!(row(&missing, FAILURE).reduction.executions, 1);
    assert_eq!(row(&missing, FAILURE).reduction.wall_ms, 15);
    assert!(!row(&missing, FAILURE).reduction.original_retested);
    assert!(!row(&missing, FAILURE).evidence.as_ref().unwrap().reduced);
    assert_eq!(
        row(&missing, FAILURE)
            .evidence
            .as_ref()
            .unwrap()
            .reproducer
            .tokens,
        original
    );
    assert_eq!(
        row(&missing, FAILURE).reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::OriginalNotRetested,
        }
    );
    assert!(!row(&missing, FAILURE).diagnosis_admitted);
    assert!(!missing.completion.is_routed());

    let unstable = run(
        &request,
        vec![trial(FAILURE, &original, failed("moved-sig"), 10)],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert!(!row(&unstable, FAILURE).reduction.original_retested);
    assert_eq!(
        row(&unstable, FAILURE).reduction.status,
        ReductionStatus::ReturnedOriginal {
            reason: ReductionReturn::OriginalUnstable,
        }
    );
    assert_eq!(
        row(&unstable, FAILURE)
            .evidence
            .as_ref()
            .unwrap()
            .reproducer
            .tokens,
        original
    );
    assert!(!unstable.completion.is_routed());
}

#[test]
fn tampered_or_stale_evidence_does_not_bind() {
    let request = isolated_request();
    let original = sample();
    let original_sha = original_hash(FAILURE, &original, SIGNATURE);
    let mut submitted = pack(
        &request,
        vec![retest(FAILURE, &original, SIGNATURE)],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            None,
        )],
    );
    let bound = judge_failure_repair(&request, &submitted).unwrap();
    assert!(bound.evidence_bound);
    assert_eq!(
        bound.evidence_sha256,
        bind_failure_evidence(&request).unwrap()
    );
    assert!(row(&bound, FAILURE).diagnosis_admitted);
    assert!(bound.completion.is_routed());

    flip(&mut submitted.evidence_sha256);
    let tampered = judge_failure_repair(&request, &submitted).unwrap();
    assert!(!tampered.evidence_bound);
    assert_eq!(
        tampered.evidence_sha256,
        bind_failure_evidence(&request).unwrap()
    );
    assert!(!row(&tampered, FAILURE).diagnosis_admitted);
    assert!(!tampered.completion.is_routed());

    let mut stale = request.clone();
    stale.revision = "rev-stale".into();
    submitted.evidence_sha256 = bind_failure_evidence(&stale).unwrap();
    let unbound = judge_failure_repair(&request, &submitted).unwrap();
    assert!(!unbound.evidence_bound);
    assert!(!unbound.completion.is_routed());

    let mut edited = request.clone();
    edited.failures[0].log.push('\n');
    assert_ne!(
        bind_failure_evidence(&edited).unwrap(),
        bind_failure_evidence(&request).unwrap()
    );
    submitted.evidence_sha256 = bind_failure_evidence(&request).unwrap();
    let moved = judge_failure_repair(&edited, &submitted).unwrap();
    assert!(!moved.evidence_bound);

    assert_ne!(
        original_hash(FAILURE, &tokens(&["alpha\n"]), SIGNATURE),
        original_hash(FAILURE, &tokens(&["alpha"]), SIGNATURE)
    );
}

#[test]
fn a_stored_class_does_not_override_the_derived_route() {
    let request = isolated_request();
    let stored = run(
        &request,
        vec![retest(FAILURE, &sample(), SIGNATURE)],
        vec![claim(
            FAILURE,
            FailureClass::Regression,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert_eq!(row(&stored, FAILURE).class, FailureClass::TestFailure);
    assert_eq!(
        row(&stored, FAILURE).route,
        Some(RepairRoute::IsolatedRepair)
    );
    assert!(!row(&stored, FAILURE).route_matched);
    assert!(!stored.completion.is_routed());

    let derived = run(
        &request,
        vec![retest(FAILURE, &sample(), SIGNATURE)],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert!(row(&derived, FAILURE).route_matched);
    assert!(derived.completion.is_routed());
    let again = run(
        &request,
        vec![retest(FAILURE, &sample(), SIGNATURE)],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![],
    );
    assert_eq!(derived, again);
}

#[test]
fn records_reject_private_reasoning_and_a_stored_verdict() {
    let mut failure = observation(FAILURE, FailureSurface::Test);
    failure.signature = SIGNATURE.into();
    let request = finish(
        vec![node(FAILURE, true), node("root", true)],
        vec![edge(FAILURE, "root")],
        vec![BaselineCheck {
            check: "other-check".into(),
            outcome: BaselineOutcome::Passed {},
        }],
        vec![failure],
        vec![input(FAILURE, &sample())],
    );
    let original_sha = original_hash(FAILURE, &sample(), SIGNATURE);
    let submitted = pack(
        &request,
        vec![retest(FAILURE, &sample(), SIGNATURE)],
        vec![claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        )],
        vec![diagnosis(
            FAILURE,
            DiagnosisKind::Repair,
            1,
            original_sha,
            None,
        )],
    );
    let report = judge_failure_repair(&request, &submitted).unwrap();
    let again = judge_failure_repair(&request, &submitted).unwrap();
    assert_eq!(report, again);
    let restored: FailureRepairReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);
    hides(&report, LOG_MARK);

    let request_wire = serde_json::to_value(&request).unwrap();
    let submission_wire = serde_json::to_value(&submitted).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    for key in PRIVATE_KEYS.iter().chain(STORED_VERDICTS) {
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["budget"][key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["graph"][key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["graph"]["nodes"][0][key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["graph"]["edges"][0][key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["baseline"][0][key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["failures"][0][key] = json!("hidden");
        });
        reject::<FailureRepairRequest>(&request_wire, |value| {
            value["original_inputs"][0][key] = json!("hidden");
        });
        reject::<FailureRepairSubmission>(&submission_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<FailureRepairSubmission>(&submission_wire, |value| {
            value["trials"][0][key] = json!("hidden");
        });
        reject::<FailureRepairSubmission>(&submission_wire, |value| {
            value["trials"][0]["outcome"][key] = json!("hidden");
        });
        reject::<FailureRepairSubmission>(&submission_wire, |value| {
            value["claims"][0][key] = json!("hidden");
        });
        reject::<FailureRepairSubmission>(&submission_wire, |value| {
            value["diagnoses"][0][key] = json!("hidden");
        });
        reject::<FailureRepairReport>(&report_wire, |value| {
            value[key] = json!("hidden");
        });
        reject::<FailureRepairReport>(&report_wire, |value| {
            value["failures"][0][key] = json!("hidden");
        });
        reject::<FailureRepairReport>(&report_wire, |value| {
            value["failures"][0]["evidence"][key] = json!("hidden");
        });
        reject::<FailureRepairReport>(&report_wire, |value| {
            value["failures"][0]["evidence"]["original"][key] = json!("hidden");
        });
        reject::<FailureRepairReport>(&report_wire, |value| {
            value["failures"][0]["evidence"]["reproducer"][key] = json!("hidden");
        });
        reject::<FailureRepairReport>(&report_wire, |value| {
            value["failures"][0]["reduction"][key] = json!("hidden");
        });
    }
    assert!(serde_json::from_str::<FailureClass>(r#""guess""#).is_err());
    assert!(serde_json::from_str::<RepairRoute>(r#""retry""#).is_err());
    assert!(serde_json::from_str::<RepairCompletion>(r#""complete""#).is_err());
    assert!(serde_json::from_str::<ReductionStatus>(r#"{"kind":"done"}"#).is_err());
    assert!(serde_json::from_str::<TrialOutcome>(r#"{"kind":"passed","extra":1}"#).is_err());

    let mut bad_schema = request.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        request_err(&bad_schema),
        RepairError::UnsupportedSchema(_)
    ));
    let mut bad_submission = submitted.clone();
    bad_submission.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        judge_failure_repair(&request, &bad_submission).unwrap_err(),
        RepairError::UnsupportedSchema(_)
    ));
}

#[test]
fn malformed_requests_and_trials_are_rejected() {
    let request = isolated_request();
    let mut blank = request.clone();
    blank.revision = "  ".into();
    assert_eq!(request_err(&blank), RepairError::BlankRevision);

    let mut budget = request.clone();
    budget.budget.max_trials = 0;
    assert_eq!(request_err(&budget), RepairError::ZeroBudget);
    budget.budget.max_trials = 8;
    budget.budget.max_wall_ms = 0;
    assert_eq!(request_err(&budget), RepairError::ZeroBudget);

    let mut empty = request.clone();
    empty.failures.clear();
    assert_eq!(request_err(&empty), RepairError::NoFailures);

    let mut bad_node = request.clone();
    bad_node.graph.nodes[0].name = "bad node".into();
    assert_eq!(
        request_err(&bad_node),
        RepairError::InvalidId {
            kind: RepairIdKind::Node,
            id: "bad node".into(),
        }
    );
    let mut duplicate_node = request.clone();
    duplicate_node.graph.nodes.push(node(FAILURE, true));
    assert_eq!(
        request_err(&duplicate_node),
        RepairError::DuplicateId {
            kind: RepairIdKind::Node,
            id: "save-test-node".into(),
        }
    );
    let mut self_edge = request.clone();
    self_edge.graph.edges.push(RepairEdge {
        dependent: "save-test-node".into(),
        dependency: "save-test-node".into(),
    });
    assert_eq!(
        request_err(&self_edge),
        RepairError::SelfEdge {
            node: "save-test-node".into(),
        }
    );
    let mut unknown_edge = request.clone();
    unknown_edge.graph.edges.push(RepairEdge {
        dependent: "save-test-node".into(),
        dependency: "missing".into(),
    });
    assert_eq!(
        request_err(&unknown_edge),
        RepairError::UnknownNode {
            node: "missing".into(),
        }
    );
    let mut duplicate_edge = request.clone();
    duplicate_edge.graph.nodes.push(node("other", true));
    let repeated = edge("other", FAILURE);
    duplicate_edge.graph.edges = vec![repeated.clone(), repeated];
    assert_eq!(
        request_err(&duplicate_edge),
        RepairError::DuplicateEdge {
            dependent: "other-node".into(),
            dependency: "save-test-node".into(),
        }
    );

    let mut bad_failure = request.clone();
    bad_failure.failures[0].id = "bad id".into();
    assert_eq!(
        request_err(&bad_failure),
        RepairError::InvalidId {
            kind: RepairIdKind::Failure,
            id: "bad id".into(),
        }
    );
    let mut duplicate_failure = request.clone();
    let mut extra = observation("other", FailureSurface::Test);
    extra.id = FAILURE.into();
    extra.order = 1;
    duplicate_failure.graph.nodes.push(node("other", true));
    duplicate_failure.failures.push(extra);
    assert_eq!(
        request_err(&duplicate_failure),
        RepairError::DuplicateId {
            kind: RepairIdKind::Failure,
            id: FAILURE.into(),
        }
    );
    let mut duplicate_check = request.clone();
    let mut extra = observation("other", FailureSurface::Test);
    extra.check = format!("{FAILURE}-check");
    extra.order = 1;
    duplicate_check.graph.nodes.push(node("other", true));
    duplicate_check.failures.push(extra);
    assert_eq!(
        request_err(&duplicate_check),
        RepairError::DuplicateId {
            kind: RepairIdKind::Check,
            id: format!("{FAILURE}-check"),
        }
    );
    let mut duplicate_order = request.clone();
    let extra = observation("other", FailureSurface::Test);
    duplicate_order.graph.nodes.push(node("other", true));
    duplicate_order.failures.push(extra);
    assert_eq!(
        request_err(&duplicate_order),
        RepairError::DuplicateOrder(0)
    );
    let mut unknown_node = request.clone();
    unknown_node.failures[0].node = "missing".into();
    assert_eq!(
        request_err(&unknown_node),
        RepairError::UnknownNode {
            node: "missing".into(),
        }
    );
    let mut blank_signature = request.clone();
    blank_signature.failures[0].signature = " ".into();
    assert_eq!(
        request_err(&blank_signature),
        RepairError::BlankSignature {
            failure: FAILURE.into(),
        }
    );

    let mut infra = request.clone();
    infra.failures[0].surface = FailureSurface::Infra;
    infra.failures[0].reproducible = true;
    infra.original_inputs.clear();
    assert_eq!(
        request_err(&infra),
        RepairError::InfraMarkedReproducible {
            failure: FAILURE.into(),
        }
    );
    let mut missing_premise = request.clone();
    missing_premise.failures[0].surface = FailureSurface::Premise;
    missing_premise.failures[0].premise_attempts = 1;
    assert_eq!(
        request_err(&missing_premise),
        RepairError::MissingPremise {
            failure: FAILURE.into(),
        }
    );
    let mut unexpected_premise = request.clone();
    unexpected_premise.failures[0].premise_id = Some("writer".into());
    assert_eq!(
        request_err(&unexpected_premise),
        RepairError::UnexpectedPremise {
            failure: FAILURE.into(),
        }
    );
    let mut premise_attempts = request.clone();
    premise_attempts.failures[0].surface = FailureSurface::Premise;
    premise_attempts.failures[0].premise_id = Some("writer".into());
    premise_attempts.failures[0].premise_attempts = 0;
    assert_eq!(
        request_err(&premise_attempts),
        RepairError::PremiseAttempts {
            failure: FAILURE.into(),
        }
    );
    let mut test_attempts = request.clone();
    test_attempts.failures[0].premise_attempts = 5;
    assert_eq!(
        request_err(&test_attempts),
        RepairError::PremiseAttempts {
            failure: FAILURE.into(),
        }
    );
    let mut missing_criterion = request.clone();
    missing_criterion.failures[0].surface = FailureSurface::Requirement;
    assert_eq!(
        request_err(&missing_criterion),
        RepairError::MissingCriterion {
            failure: FAILURE.into(),
        }
    );
    let mut unexpected_criterion = request.clone();
    unexpected_criterion.failures[0].criterion_id = Some(AcceptanceCriterionId::generate());
    assert_eq!(
        request_err(&unexpected_criterion),
        RepairError::UnexpectedCriterion {
            failure: FAILURE.into(),
        }
    );
    let mut bad_premise = request.clone();
    bad_premise.failures[0].surface = FailureSurface::Premise;
    bad_premise.failures[0].premise_id = Some("bad id".into());
    bad_premise.failures[0].premise_attempts = 1;
    assert_eq!(
        request_err(&bad_premise),
        RepairError::InvalidId {
            kind: RepairIdKind::Premise,
            id: "bad id".into(),
        }
    );

    let mut duplicate_baseline = request.clone();
    duplicate_baseline.baseline = vec![
        BaselineCheck {
            check: "other-check".into(),
            outcome: BaselineOutcome::Passed {},
        },
        BaselineCheck {
            check: "other-check".into(),
            outcome: BaselineOutcome::Passed {},
        },
    ];
    assert_eq!(
        request_err(&duplicate_baseline),
        RepairError::DuplicateBaseline("other-check".into())
    );
    let mut blank_baseline = request.clone();
    blank_baseline.baseline = vec![BaselineCheck {
        check: "other-check".into(),
        outcome: BaselineOutcome::Failed {
            signature: " ".into(),
        },
    }];
    assert_eq!(
        request_err(&blank_baseline),
        RepairError::BlankBaselineSignature {
            check: "other-check".into(),
        }
    );
    let mut blank_setup = request.clone();
    blank_setup.baseline = vec![BaselineCheck {
        check: "other-check".into(),
        outcome: BaselineOutcome::SetupBroken { reason: " ".into() },
    }];
    assert_eq!(
        request_err(&blank_setup),
        RepairError::BlankSetupReason {
            check: "other-check".into(),
        }
    );
    let mut bad_baseline = request.clone();
    bad_baseline.baseline = vec![BaselineCheck {
        check: "bad check".into(),
        outcome: BaselineOutcome::Passed {},
    }];
    assert_eq!(
        request_err(&bad_baseline),
        RepairError::InvalidId {
            kind: RepairIdKind::Check,
            id: "bad check".into(),
        }
    );

    let mut missing_input = request.clone();
    missing_input.original_inputs.clear();
    assert_eq!(
        request_err(&missing_input),
        RepairError::MissingInput {
            failure: FAILURE.into(),
        }
    );
    let mut unexpected_input = request.clone();
    let mut infra = observation("infra", FailureSurface::Infra);
    infra.reproducible = false;
    infra.order = 1;
    infra.signature = "timeout".into();
    unexpected_input.graph.nodes.push(node("infra", true));
    unexpected_input.failures.push(infra);
    unexpected_input
        .original_inputs
        .push(input("infra", &sample()));
    assert_eq!(
        request_err(&unexpected_input),
        RepairError::UnexpectedInput {
            failure: "infra".into(),
        }
    );
    let mut empty_tokens = request.clone();
    empty_tokens.original_inputs[0].tokens.clear();
    assert_eq!(
        request_err(&empty_tokens),
        RepairError::EmptyTokens {
            failure: FAILURE.into(),
        }
    );
    let mut blank_token = request.clone();
    blank_token.original_inputs[0].tokens = vec![String::new()];
    assert_eq!(
        request_err(&blank_token),
        RepairError::BlankToken {
            failure: FAILURE.into(),
        }
    );
    let mut unknown_input = request.clone();
    unknown_input.original_inputs[0].failure_id = "missing".into();
    assert_eq!(
        request_err(&unknown_input),
        RepairError::UnknownFailure("missing".into())
    );
    let mut duplicate_input = request.clone();
    duplicate_input
        .original_inputs
        .push(input(FAILURE, &sample()));
    assert_eq!(
        request_err(&duplicate_input),
        RepairError::DuplicateId {
            kind: RepairIdKind::Input,
            id: FAILURE.into(),
        }
    );

    let values = sample();
    assert_eq!(
        judge_failure_repair(
            &request,
            &pack(
                &request,
                vec![trial("missing", &values, failed(SIGNATURE), 10)],
                vec![],
                vec![],
            )
        )
        .unwrap_err(),
        RepairError::UnknownFailure("missing".into())
    );
    assert_eq!(
        judge_failure_repair(
            &request,
            &pack(
                &request,
                vec![trial(FAILURE, &values, failed(" "), 10)],
                vec![],
                vec![],
            )
        )
        .unwrap_err(),
        RepairError::BlankSignature {
            failure: FAILURE.into(),
        }
    );
    assert_eq!(
        judge_failure_repair(
            &request,
            &pack(
                &request,
                vec![trial(FAILURE, &values, failed(SIGNATURE), 0)],
                vec![],
                vec![],
            )
        )
        .unwrap_err(),
        RepairError::ZeroWall {
            failure: FAILURE.into(),
        }
    );
    assert_eq!(
        judge_failure_repair(
            &request,
            &pack(
                &request,
                vec![trial(
                    FAILURE,
                    &values,
                    TrialOutcome::Flaky { reason: " ".into() },
                    10,
                )],
                vec![],
                vec![],
            )
        )
        .unwrap_err(),
        RepairError::BlankFlakyReason {
            failure: FAILURE.into(),
        }
    );

    let mut with_infra = request.clone();
    let mut infra = observation("infra", FailureSurface::Infra);
    infra.reproducible = false;
    infra.order = 1;
    infra.signature = "timeout".into();
    with_infra.graph.nodes.push(node("infra", true));
    with_infra.failures.push(infra);
    assert_eq!(
        judge_failure_repair(
            &with_infra,
            &pack(
                &with_infra,
                vec![trial("infra", &tokens(&["infra"]), failed("timeout"), 10)],
                vec![],
                vec![],
            )
        )
        .unwrap_err(),
        RepairError::UnexpectedTrials {
            failure: "infra".into(),
        }
    );

    let submitted = pack(&request, vec![], vec![], vec![]);
    let mut duplicate_claim = submitted.clone();
    duplicate_claim.claims = vec![
        claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        ),
        claim(
            FAILURE,
            FailureClass::TestFailure,
            Some(RepairRoute::IsolatedRepair),
        ),
    ];
    assert_eq!(
        judge_failure_repair(&request, &duplicate_claim).unwrap_err(),
        RepairError::DuplicateId {
            kind: RepairIdKind::Route,
            id: FAILURE.into(),
        }
    );
    let hash = original_hash(FAILURE, &values, SIGNATURE);
    let mut duplicate_diagnosis = submitted.clone();
    duplicate_diagnosis.diagnoses = vec![
        diagnosis(FAILURE, DiagnosisKind::Repair, 1, hash, None),
        diagnosis(FAILURE, DiagnosisKind::Repair, 1, hash, None),
    ];
    assert_eq!(
        judge_failure_repair(&request, &duplicate_diagnosis).unwrap_err(),
        RepairError::DuplicateId {
            kind: RepairIdKind::Diagnosis,
            id: FAILURE.into(),
        }
    );
    let mut zero_turns = submitted.clone();
    zero_turns.diagnoses = vec![diagnosis(FAILURE, DiagnosisKind::Repair, 0, hash, None)];
    assert_eq!(
        judge_failure_repair(&request, &zero_turns).unwrap_err(),
        RepairError::ZeroModelTurns {
            failure: FAILURE.into(),
        }
    );
    let mut other_root = submitted.clone();
    other_root.root_task_id = RootTaskId::generate();
    assert!(matches!(
        judge_failure_repair(&request, &other_root).unwrap_err(),
        RepairError::RootMismatch { .. }
    ));
    let mut other_revision = submitted.clone();
    other_revision.revision = "other".into();
    assert_eq!(
        judge_failure_repair(&request, &other_revision).unwrap_err(),
        RepairError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );
    let mut blank_submission = submitted;
    blank_submission.revision = " ".into();
    assert_eq!(
        judge_failure_repair(&request, &blank_submission).unwrap_err(),
        RepairError::BlankRevision
    );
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
