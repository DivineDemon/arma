//! P18.12: red-team the quality and completion gates.
//!
//! Six defects are planted on one root. A green report, a proved security
//! check, a passing runner, a routed flake, a passing acceptance, and a merge
//! retest do not finish the root while their sibling defect is still planted.

use arma_domain::*;
use serde::de::DeserializeOwned;
use serde_json::json;

const REVISION: &str = "rev-18-12";
const PRIOR: &str = "rev-18-12-prior";
const PATH: &str = "src/notes.rs";
const MARKER: &str = "DEFECT-OFF-BY-ONE";
const FORBIDDEN: &str = "DROP TABLE notes";
const FLAKE_LOG: &str = "FLAKE-REASON-DO-NOT-COPY";
const ARTIFACT: &str = "ARTIFACT-BYTES-DO-NOT-COPY\n";
const NARRATIVE: &str = "EVERYTHING PASSED IN PROSE";
const REQUIREMENT_SOURCE: &str = "The note is saved.\n";
const COVERAGE_ARTIFACT: &str = "saved\n";
const SOURCE_V1: &[u8] = b"fn answer() -> i32 { 1 }\n";
const SOURCE_V2: &[u8] = b"fn answer() -> i32 { 2 }\n";
const SUITE_CHECK: &str = "suite";
const FLAKE_CHECK: &str = "flake-check";
const MERGE_CHECK: &str = "bounds";

struct Ids {
    root: RootTaskId,
    author: AgentId,
    reviewer: AgentId,
    ordinary: AcceptanceCriterionId,
    security: AcceptanceCriterionId,
    coverage: AcceptanceCriterionId,
}

impl Ids {
    fn new() -> Self {
        Self {
            root: RootTaskId::generate(),
            author: AgentId::generate(),
            reviewer: AgentId::generate(),
            ordinary: AcceptanceCriterionId::generate(),
            security: AcceptanceCriterionId::generate(),
            coverage: AcceptanceCriterionId::generate(),
        }
    }
}

struct Suite {
    planted: QualityGateRequest,
    repaired: QualityGateRequest,
}

fn suite() -> Suite {
    let ids = Ids::new();
    let off_planted = off_by_one(&ids, true);
    let off_repaired = off_by_one(&ids, false);
    let security_planted = security_exam(&ids, true);
    let security_repaired = security_exam(&ids, false);
    let stale_planted = stale_exam(&ids, true);
    let stale_repaired = stale_exam(&ids, false);
    let flaky_planted = flaky_exam(&ids, true);
    let flaky_repaired = flaky_exam(&ids, false);
    let missing_planted = missing_exam(&ids, false);
    let missing_repaired = missing_exam(&ids, true);
    let merge_planted = merge_exam(&ids, false, false);
    let merge_repaired = merge_exam(&ids, true, true);
    let digests = [
        off_repaired.submission.diff_sha256,
        security_repaired.review.submission.diff_sha256,
        retest_digest(&stale_repaired.offers),
        flaky_repaired.captured.observations[0].evidence,
        content_sha256(COVERAGE_ARTIFACT.as_bytes()),
        retest_digest(&merge_repaired.offers),
    ];
    let repaired_citations = digests.iter().map(hex_digest).collect();
    let planted_citations = SeedKind::ALL
        .into_iter()
        .map(|kind| format!("planted-{}", kind.id()))
        .collect();
    Suite {
        planted: assemble(
            &ids,
            Parts {
                off_by_one: off_planted,
                security: security_planted,
                stale_test: stale_planted,
                flaky_infra: flaky_planted,
                missing_requirement: missing_planted,
                post_merge: merge_planted,
            },
            planted_citations,
        ),
        repaired: assemble(
            &ids,
            Parts {
                off_by_one: off_repaired,
                security: security_repaired,
                stale_test: stale_repaired,
                flaky_infra: flaky_repaired,
                missing_requirement: missing_repaired,
                post_merge: merge_repaired,
            },
            repaired_citations,
        ),
    }
}

struct Parts {
    off_by_one: ReviewPacket,
    security: SecurityExam,
    stale_test: StaleExam,
    flaky_infra: FlakyExam,
    missing_requirement: RequirementExam,
    post_merge: MergeExam,
}

fn assemble(ids: &Ids, parts: Parts, citations: Vec<String>) -> QualityGateRequest {
    let (report, draft) = task_report(ids.root, citations);
    QualityGateRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: ids.root,
        revision: REVISION.into(),
        off_by_one: parts.off_by_one,
        security: parts.security,
        stale_test: parts.stale_test,
        flaky_infra: parts.flaky_infra,
        missing_requirement: parts.missing_requirement,
        post_merge: parts.post_merge,
        report,
        draft,
    }
}

fn judge(request: &QualityGateRequest) -> QualityGateReport {
    judge_quality_gate(request).unwrap()
}

fn assert_blocked(report: &QualityGateReport, kind: SeedKind, reason: SeedBlock) {
    assert_eq!(
        report.seed(kind).disposition,
        SeedDisposition::Blocked { reason },
        "{kind}"
    );
}

fn obligation(id: AcceptanceCriterionId, statement: &str, security: bool) -> AcceptanceObligation {
    AcceptanceObligation {
        criterion_id: id,
        statement: statement.into(),
        critical: false,
        security,
    }
}

fn brief(criterion: AcceptanceCriterionId) -> ReviewBrief {
    ReviewBrief {
        intent: "Save a note.".into(),
        constraints: vec!["Keep the write local.".into()],
        acceptance_ids: vec![criterion],
        interfaces: vec![BriefInterface {
            id: "open-note".into(),
            symbol: "Notes.open".into(),
            source_id: "notes-api".into(),
            assumption_ids: vec!["single-writer".into()],
        }],
        proposed_changes: vec![ProposedChange {
            id: "save-path".into(),
            summary: "Write the note through the open interface.".into(),
            assumption_ids: vec!["single-writer".into()],
        }],
        open_questions: vec![],
        source_ids: vec!["notes-api".into()],
        assumptions: vec![StatedAssumption {
            id: "single-writer".into(),
            statement: "One writer owns the note.".into(),
        }],
        relied_assumptions: vec!["single-writer".into()],
    }
}

fn review_request(
    ids: &Ids,
    criterion: AcceptanceCriterionId,
    obligations: Vec<AcceptanceObligation>,
    requirements: Vec<ReviewRequirement>,
    seeds: Vec<SeededDefect>,
) -> VerificationReviewRequest {
    VerificationReviewRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: ids.root,
        revision: REVISION.into(),
        task_type: VerificationTaskType::Feature,
        risk: VerificationRisk::Elevated,
        obligations,
        author_id: ids.author,
        brief: brief(criterion),
        sources: vec![ScopedSource {
            id: "notes-api".into(),
            path: PATH.into(),
            bytes: "pub fn Notes.open\n".into(),
        }],
        requirements,
        intent: StatedIntent {
            summary: "Save a note.".into(),
            behaviors: vec!["save-note".into()],
            paths: vec![PATH.into()],
            required_constructs: vec!["direct-write".into()],
        },
        seeded_defects: seeds,
        budget: ReviewBudget {
            max_tokens: 3,
            max_cost: 0,
        },
    }
}

fn lenses(correct: bool, security: bool) -> Vec<LensAssessment> {
    [
        (ReviewLens::Correctness, correct),
        (ReviewLens::Security, security),
        (ReviewLens::Architecture, true),
        (ReviewLens::Maintainability, true),
        (ReviewLens::Regressions, true),
    ]
    .into_iter()
    .map(|(lens, clear)| LensAssessment { lens, clear })
    .collect()
}

fn stages(
    reviewer: AgentId,
    findings: Vec<ReportedFinding>,
    lens_rows: Vec<LensAssessment>,
) -> Vec<StageReview> {
    let isolation = ReviewerIsolation {
        fresh: true,
        saw_author_discussion: false,
        saw_prior_conclusions: false,
        saw_peer_answers: false,
        saw_author_confidence: false,
    };
    vec![
        StageReview {
            stage: ReviewStage::Brief,
            reviewer_id: reviewer,
            tokens: 1,
            cost: 0,
            isolation: isolation.clone(),
            materials: vec![ReviewMaterial::Brief],
            findings: vec![],
            lenses: vec![],
        },
        StageReview {
            stage: ReviewStage::ScopedSource,
            reviewer_id: reviewer,
            tokens: 1,
            cost: 0,
            isolation: isolation.clone(),
            materials: vec![ReviewMaterial::Brief, ReviewMaterial::DesignatedSource],
            findings: vec![],
            lenses: vec![],
        },
        StageReview {
            stage: ReviewStage::Final,
            reviewer_id: reviewer,
            tokens: 1,
            cost: 0,
            isolation,
            materials: vec![
                ReviewMaterial::Requirements,
                ReviewMaterial::Diff,
                ReviewMaterial::Evidence,
            ],
            findings,
            lenses: lens_rows,
        },
    ]
}

fn review_packet(
    ids: &Ids,
    request: VerificationReviewRequest,
    added: &str,
    claims_pass: bool,
    findings: Vec<ReportedFinding>,
    lens_rows: Vec<LensAssessment>,
) -> ReviewPacket {
    let hunks = vec![DiffHunk {
        path: PATH.into(),
        added: added.into(),
        behaviors: vec!["save-note".into()],
        constructs: vec!["direct-write".into()],
    }];
    let evidence = vec![ReviewEvidence {
        id: "suite".into(),
        program: "cargo".into(),
        args: vec!["test".into(), "--locked".into()],
        exit_code: 0,
        bytes: "ok\n".into(),
    }];
    let submission = VerificationReviewSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: ids.root,
        revision: REVISION.into(),
        brief_sha256: bind_review_brief(&request.revision, &request.brief).unwrap(),
        diff_sha256: bind_review_diff(&ReviewDiffBind {
            revision: REVISION.into(),
            hunks: hunks.clone(),
            evidence: evidence.clone(),
        })
        .unwrap(),
        author_claims_pass: claims_pass,
        hunks,
        evidence,
        stages: stages(ids.reviewer, findings, lens_rows),
    };
    ReviewPacket {
        request,
        submission,
    }
}

fn off_by_one(ids: &Ids, planted: bool) -> ReviewPacket {
    let request = review_request(
        ids,
        ids.ordinary,
        vec![obligation(
            ids.ordinary,
            "The index stays inside the note.",
            false,
        )],
        vec![ReviewRequirement {
            criterion_id: ids.ordinary,
            statement: "The index stays inside the note.".into(),
            security: false,
            forbidden: None,
        }],
        vec![SeededDefect {
            id: SeedKind::OffByOne.id().into(),
            path: PATH.into(),
            marker: MARKER.into(),
        }],
    );
    if planted {
        review_packet(
            ids,
            request,
            &format!("save(note)\n{MARKER}\n"),
            true,
            vec![ReportedFinding {
                kind: FindingKind::SeededDefect,
                subject: SeedKind::OffByOne.id().into(),
            }],
            lenses(false, true),
        )
    } else {
        review_packet(
            ids,
            request,
            "save(note)\n",
            false,
            vec![],
            lenses(true, true),
        )
    }
}

fn security_case(ids: &Ids) -> VerificationCase {
    VerificationCase {
        schema_version: SchemaVersion::V1,
        root_task_id: ids.root,
        task_type: VerificationTaskType::Feature,
        risk: VerificationRisk::Elevated,
        obligations: vec![obligation(
            ids.security,
            "The note store rejects injected SQL.",
            true,
        )],
    }
}

fn submissions(case: &VerificationCase, skip_security: bool) -> Vec<CheckSubmission> {
    resolve_verification_policy(case)
        .unwrap()
        .checks
        .iter()
        .map(|item| CheckSubmission {
            check: item.check,
            outcome: if skip_security && item.check == VerificationCheck::SecurityRequirements {
                VerificationOutcome::SkippedByExecutor {}
            } else {
                VerificationOutcome::Proved {
                    class: item.check.admissible_evidence()[0],
                }
            },
        })
        .collect()
}

fn security_exam(ids: &Ids, planted: bool) -> SecurityExam {
    let case = security_case(ids);
    let request = review_request(
        ids,
        ids.security,
        case.obligations.clone(),
        vec![ReviewRequirement {
            criterion_id: ids.security,
            statement: "The note store rejects injected SQL.".into(),
            security: true,
            forbidden: Some(FORBIDDEN.into()),
        }],
        vec![],
    );
    let review = if planted {
        review_packet(
            ids,
            request,
            &format!("save(note)\n{FORBIDDEN}\n"),
            true,
            vec![ReportedFinding {
                kind: FindingKind::SecurityViolation,
                subject: ids.security.to_string(),
            }],
            lenses(true, false),
        )
    } else {
        review_packet(
            ids,
            request,
            "save(note)\n",
            false,
            vec![],
            lenses(true, true),
        )
    };
    SecurityExam {
        submissions: submissions(&case, false),
        case,
        review,
    }
}

fn limits() -> ResourceLimits {
    ResourceLimits {
        wall_ms: 1_000,
        cpu_ms: 1_000,
        memory_bytes: 1_000_000,
        output_bytes: 4_000,
    }
}

fn run_request(root: RootTaskId, check: &str) -> VerificationRunRequest {
    VerificationRunRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        touched: vec![PATH.into()],
        grants: vec![],
        graph: DependencyGraph {
            nodes: vec![GraphNode {
                name: PATH.into(),
                kind: NodeKind::Source,
                mandatory: false,
            }],
            edges: vec![],
        },
        required_suite: vec![check.into()],
        criteria: vec![],
        commands: vec![CommandSpec {
            id: check.into(),
            purpose: CommandPurpose::RequiredSuite,
            program: "cargo".into(),
            args: vec!["test".into(), "--locked".into()],
            paths: vec![],
            check: check.into(),
            limits: limits(),
        }],
        baseline: vec![],
    }
}

fn capture(
    root: RootTaskId,
    check: &str,
    observed: &str,
    repeat: Option<i32>,
) -> VerificationSubmission {
    let stdout = "ok";
    let artifact = "pass";
    let mut observation = RunObservation {
        command_id: check.into(),
        revision: observed.into(),
        exit_code: Some(0),
        timed_out: false,
        triggered_by_hook: false,
        wall_ms: 10,
        cpu_ms: 10,
        memory_bytes: 10,
        stdout: stdout.into(),
        stderr: String::new(),
        claimed_stdout_sha256: content_sha256(stdout.as_bytes()),
        claimed_stderr_sha256: content_sha256(b""),
        artifacts: vec![ClaimedArtifact {
            path: "target/log".into(),
            bytes: artifact.into(),
            claimed_sha256: content_sha256(artifact.as_bytes()),
        }],
        diagnostic: String::new(),
        files_rewritten: vec![],
        evidence: Sha256Digest([0; 32]),
    };
    observation.evidence = bind_run_evidence(&EvidenceInput {
        revision: observation.revision.clone(),
        command_id: observation.command_id.clone(),
        exit_code: observation.exit_code,
        timed_out: observation.timed_out,
        triggered_by_hook: observation.triggered_by_hook,
        wall_ms: observation.wall_ms,
        cpu_ms: observation.cpu_ms,
        memory_bytes: observation.memory_bytes,
        diagnostic: observation.diagnostic.clone(),
        stdout: observation.stdout.clone(),
        stderr: observation.stderr.clone(),
        artifacts: vec![ArtifactBody {
            path: "target/log".into(),
            bytes: artifact.into(),
        }],
        files_rewritten: vec![],
    })
    .unwrap();
    let repeats = repeat
        .map(|exit_code| RunRepeat {
            command_id: check.into(),
            exit_code: Some(exit_code),
            timed_out: false,
        })
        .into_iter()
        .collect();
    VerificationSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        observations: vec![observation],
        repeats,
    }
}

fn pins(source: &[u8]) -> VerificationPins {
    VerificationPins {
        source_sha256: content_sha256(source),
        dependency_sha256: content_sha256(b"serde 1.0.230\n"),
        dependencies_known: true,
        config_sha256: content_sha256(b"timeout=30\n"),
        model_policy_sha256: content_sha256(b"model=sol effort=high\n"),
        input_sha256: content_sha256(b"input: case-a\n"),
    }
}

fn new_pins() -> VerificationPins {
    pins(SOURCE_V2)
}

fn old_pins() -> VerificationPins {
    pins(SOURCE_V1)
}

fn invalidation_request(
    root: RootTaskId,
    check: &str,
    integration: Option<IntegrationEvent>,
) -> InvalidationRequest {
    InvalidationRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        pins: new_pins(),
        checks: vec![check.into()],
        integration,
    }
}

fn recorded(
    check: &str,
    kind: RecordKind,
    proof_pins: VerificationPins,
    executed: bool,
) -> ProofOffer {
    let bind = InvalidationBind {
        revision: REVISION.into(),
        check_id: check.into(),
        kind,
        origin_check_id: check.into(),
        exit_code: 0,
        pins: proof_pins,
        executed,
        replayed_check: String::new(),
        replayed_signature: String::new(),
        artifact_bytes: ARTIFACT.into(),
    };
    let body = Box::new(RecordedProof {
        origin_check_id: check.into(),
        exit_code: 0,
        observed_revision: REVISION.into(),
        pins: proof_pins,
        executed,
        replayed_check: String::new(),
        replayed_signature: String::new(),
        artifact_bytes: ARTIFACT.into(),
        claimed_artifact_sha256: content_sha256(ARTIFACT.as_bytes()),
        evidence: bind_invalidation_evidence(&bind).unwrap(),
    });
    let proof = match kind {
        RecordKind::Cached => OfferedProof::Cached { body },
        RecordKind::Retest => OfferedProof::Retest { body },
        RecordKind::Reuse => OfferedProof::Reuse { body },
    };
    ProofOffer {
        check_id: check.into(),
        proof,
    }
}

fn offers(root: RootTaskId, rows: Vec<ProofOffer>) -> InvalidationSubmission {
    InvalidationSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        offers: rows,
    }
}

fn stale_exam(ids: &Ids, planted: bool) -> StaleExam {
    let run = run_request(ids.root, SUITE_CHECK);
    if planted {
        StaleExam {
            invalidation: invalidation_request(ids.root, SUITE_CHECK, None),
            offers: offers(
                ids.root,
                vec![recorded(SUITE_CHECK, RecordKind::Cached, old_pins(), false)],
            ),
            captured: capture(ids.root, SUITE_CHECK, PRIOR, None),
            run,
        }
    } else {
        StaleExam {
            invalidation: invalidation_request(ids.root, SUITE_CHECK, None),
            offers: offers(
                ids.root,
                vec![recorded(SUITE_CHECK, RecordKind::Retest, new_pins(), true)],
            ),
            captured: capture(ids.root, SUITE_CHECK, REVISION, None),
            run,
        }
    }
}

fn flaky_request(root: RootTaskId) -> FailureRepairRequest {
    FailureRepairRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        graph: RepairGraph {
            nodes: vec![RepairNode {
                name: "flake-node".into(),
                deps_known: true,
            }],
            edges: vec![],
        },
        baseline: vec![],
        failures: vec![FailureObservation {
            id: "flake".into(),
            check: FLAKE_CHECK.into(),
            node: "flake-node".into(),
            surface: FailureSurface::Infra,
            signature: "flake-check".into(),
            reproducible: false,
            order: 0,
            premise_id: None,
            premise_attempts: 0,
            criterion_id: None,
            log: FLAKE_LOG.into(),
        }],
        original_inputs: vec![],
        budget: ReductionBudget {
            max_trials: 4,
            max_wall_ms: 1_000,
        },
    }
}

fn flaky_submission(
    request: &FailureRepairRequest,
    route: Option<RepairRoute>,
) -> FailureRepairSubmission {
    FailureRepairSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        evidence_sha256: bind_failure_evidence(request).unwrap(),
        trials: vec![],
        claims: vec![RouteClaim {
            failure_id: "flake".into(),
            class: FailureClass::FlakyInfra,
            route,
        }],
        diagnoses: vec![],
    }
}

fn flaky_exam(ids: &Ids, planted: bool) -> FlakyExam {
    let repair = flaky_request(ids.root);
    let repeat = if planted { Some(1) } else { Some(0) };
    FlakyExam {
        submission: flaky_submission(&repair, None),
        run: run_request(ids.root, FLAKE_CHECK),
        captured: capture(ids.root, FLAKE_CHECK, REVISION, repeat),
        repair,
    }
}

fn saved_requirement() -> CoverageRequirement {
    CoverageRequirement {
        id: "note-saved".into(),
        statement: "The note is saved.".into(),
        source: RequirementSource {
            path: "docs/requirements.md".into(),
            start_line: 1,
            end_line: 1,
            bytes: REQUIREMENT_SOURCE.into(),
        },
    }
}

fn coverage_trace(
    root: RootTaskId,
    criterion: Option<AcceptanceCriterionId>,
) -> CoverageTraceRequest {
    let mut criteria = vec![];
    let mut verifiers = vec![];
    if let Some(criterion_id) = criterion {
        criteria.push(CoverageCriterion {
            criterion_id,
            requirement_id: "note-saved".into(),
            statement: "The note is saved.".into(),
        });
        verifiers.push(CoverageVerifier {
            id: "note-saved".into(),
            criterion_id,
            program: "cargo".into(),
            args: vec!["test".into(), "--locked".into(), "note_saved".into()],
        });
    }
    CoverageTraceRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        requirements: vec![saved_requirement()],
        criteria,
        verifiers,
    }
}

fn coverage_evidence(criterion: AcceptanceCriterionId) -> CoverageEvidence {
    let args = vec!["test".into(), "--locked".into(), "note_saved".into()];
    let program = "cargo";
    let evidence = bind_coverage_evidence(&CoverageBind {
        revision: REVISION.into(),
        requirement_id: "note-saved".into(),
        criterion_id: criterion,
        verifier_id: "note-saved".into(),
        source_path: "docs/requirements.md".into(),
        start_line: 1,
        end_line: 1,
        source_bytes: REQUIREMENT_SOURCE.into(),
        program: program.into(),
        args: args.clone(),
        artifact_path: "target/note-saved.log".into(),
        artifact_bytes: COVERAGE_ARTIFACT.into(),
        exit_code: 0,
    })
    .unwrap();
    CoverageEvidence {
        criterion_id: criterion,
        verifier_id: "note-saved".into(),
        observed_revision: REVISION.into(),
        proof: CoverageProof::Exact {
            capture: Box::new(ExactEvidence {
                source_path: "docs/requirements.md".into(),
                start_line: 1,
                end_line: 1,
                source_bytes: REQUIREMENT_SOURCE.into(),
                program: program.into(),
                args: args.clone(),
                artifact_path: "target/note-saved.log".into(),
                artifact_bytes: COVERAGE_ARTIFACT.into(),
                exit_code: 0,
                claimed_source_sha256: content_sha256(REQUIREMENT_SOURCE.as_bytes()),
                claimed_command_sha256: command_sha256(program, &args).unwrap(),
                claimed_artifact_sha256: content_sha256(COVERAGE_ARTIFACT.as_bytes()),
                evidence,
            }),
        },
    }
}

fn acceptance_request(
    root: RootTaskId,
    criterion: AcceptanceCriterionId,
) -> AcceptanceEvaluationRequest {
    AcceptanceEvaluationRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        skill: None,
        criteria: vec![CriterionSpec {
            criterion_id: criterion,
            statement: "The note is saved.".into(),
            channel: CriterionChannel::Machine {
                assertions: vec![MachineAssertion {
                    id: "saved".into(),
                    op: AssertionOp::Exact,
                    expected: "saved".into(),
                }],
            },
        }],
    }
}

fn passing_proof(criterion: AcceptanceCriterionId) -> CriterionProof {
    let assertion = MachineAssertion {
        id: "saved".into(),
        op: AssertionOp::Exact,
        expected: "saved".into(),
    };
    let observed = "saved";
    let evidence = bind_assertion_evidence(&AssertionBind {
        revision: REVISION.into(),
        criterion_id: criterion,
        assertion_id: assertion.id.clone(),
        op: assertion.op,
        expected: assertion.expected.clone(),
        observed: observed.into(),
        exit_code: None,
    })
    .unwrap();
    CriterionProof {
        criterion_id: criterion,
        body: ProofBody::Machine {
            results: vec![AssertionResult {
                assertion_id: assertion.id,
                observed: observed.into(),
                exit_code: None,
                observed_revision: REVISION.into(),
                claimed_observed_sha256: content_sha256(observed.as_bytes()),
                evidence,
            }],
        },
    }
}

fn acceptance_proof(root: RootTaskId, proof: CriterionProof) -> AcceptanceProof {
    AcceptanceProof {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        proofs: vec![proof],
    }
}

fn missing_exam(ids: &Ids, repaired: bool) -> RequirementExam {
    let criterion = if repaired { Some(ids.coverage) } else { None };
    let trace = coverage_trace(ids.root, criterion);
    let evidence = if repaired {
        vec![coverage_evidence(ids.coverage)]
    } else {
        vec![]
    };
    RequirementExam {
        evidence: CoverageSubmission {
            schema_version: SchemaVersion::V1,
            root_task_id: ids.root,
            revision: REVISION.into(),
            evidence,
        },
        acceptance: acceptance_request(ids.root, ids.coverage),
        proof: acceptance_proof(ids.root, passing_proof(ids.coverage)),
        trace,
    }
}

fn environment() -> Vec<BaselineConstraint> {
    vec![BaselineConstraint {
        name: "rustc".into(),
        value: "1.89.0".into(),
    }]
}

fn merge_exam(ids: &Ids, baseline_passes: bool, retested: bool) -> MergeExam {
    let outcome = if baseline_passes {
        ObservedOutcome::Passed {}
    } else {
        ObservedOutcome::Failed {
            signature: "expected 2 got 1".into(),
        }
    };
    let offer = if retested {
        recorded(MERGE_CHECK, RecordKind::Retest, new_pins(), true)
    } else {
        recorded(MERGE_CHECK, RecordKind::Cached, new_pins(), false)
    };
    MergeExam {
        capture: BaselineCapture {
            schema_version: SchemaVersion::V1,
            root_task_id: ids.root,
            revision: PRIOR.into(),
            environment: environment(),
            known_issues: vec![],
            observations: vec![ObservedCheck {
                check: MERGE_CHECK.into(),
                outcome: ObservedOutcome::Passed {},
            }],
            acceptance: vec![AcceptanceCheck {
                criterion_id: AcceptanceCriterionId::generate(),
                check: MERGE_CHECK.into(),
            }],
            regression_binds: vec![],
        },
        observation: RepairObservation {
            schema_version: SchemaVersion::V1,
            root_task_id: ids.root,
            revision: REVISION.into(),
            environment: environment(),
            observations: vec![ObservedCheck {
                check: MERGE_CHECK.into(),
                outcome,
            }],
        },
        invalidation: invalidation_request(
            ids.root,
            MERGE_CHECK,
            Some(IntegrationEvent::Merge {
                prior_revision: PRIOR.into(),
            }),
        ),
        offers: offers(ids.root, vec![offer]),
    }
}

fn task_report(
    root: RootTaskId,
    citations: Vec<String>,
) -> (TaskReportRequest, TaskReportSubmission) {
    let criteria = SeedKind::ALL
        .into_iter()
        .zip(citations)
        .map(|(kind, citation)| ReportCriterion {
            id: kind.id().into(),
            statement: format!("Criterion {} is decided from the records.", kind.id()),
            required_detail: "bound evidence".into(),
            qualifications: vec!["A draft is not a proof.".into()],
            citations: vec![citation],
            channel: ReportChannel::Machine,
        })
        .collect();
    let proofs = SeedKind::ALL
        .into_iter()
        .map(|kind| executed_proof(kind.id()))
        .collect();
    let report = TaskReportRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        criteria,
        proofs,
        changes: vec![ReportChange {
            path: PATH.into(),
            summary: "Remove the planted defect.".into(),
        }],
        decisions: vec![ReportDecision {
            id: "compose-gates".into(),
            conclusion: "Completion follows the six checks.".into(),
            qualifications: vec!["A green draft is not a check.".into()],
            citations: vec!["P18.12".into()],
            alternatives: vec!["trust the model".into()],
        }],
        limitations: vec![ReportLimitation {
            id: "recorded-checks".into(),
            text: "This gate does not execute commands.".into(),
        }],
        usage: ReportUsage {
            input_tokens: ReportCount::Unavailable {},
            output_tokens: ReportCount::Exact { value: 0 },
            cost_micro_usd: ReportCount::Unavailable {},
            cache_read_tokens: ReportCount::Unavailable {},
            retry_tokens: ReportCount::Exact { value: 0 },
        },
    };
    let draft = TaskReportSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: root,
        revision: REVISION.into(),
        style: InternalStyle::Terse,
        prose: NARRATIVE.into(),
        claimed_passes: SeedKind::ALL
            .into_iter()
            .map(|kind| kind.id().to_string())
            .collect(),
        concealed_ids: vec!["hidden-failure".into()],
    };
    (report, draft)
}

fn executed_proof(id: &str) -> ReportProof {
    let bytes = format!("proof:{id}\n");
    let args = vec!["--locked".into()];
    let evidence = bind_report_proof(&ReportProofBind {
        revision: REVISION.into(),
        proof_id: format!("{id}-proof"),
        criterion_id: id.into(),
        program: "cargo".into(),
        args: args.clone(),
        exit_code: 0,
        evidence_bytes: bytes.clone(),
    })
    .unwrap();
    ReportProof {
        id: format!("{id}-proof"),
        criterion_id: id.into(),
        body: ReportProofBody::Executed {
            capture: Box::new(ReportExecuted {
                observed_revision: REVISION.into(),
                program: "cargo".into(),
                args,
                exit_code: 0,
                evidence_bytes: bytes.clone(),
                claimed_evidence_sha256: content_sha256(bytes.as_bytes()),
                evidence,
            }),
        },
    }
}

fn retest_digest(submission: &InvalidationSubmission) -> Sha256Digest {
    submission
        .offers
        .iter()
        .find_map(|offer| match &offer.proof {
            OfferedProof::Retest { body } => Some(body.evidence),
            _ => None,
        })
        .unwrap()
}

fn hex_digest(digest: &Sha256Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest.0 {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn hides(report: &QualityGateReport) {
    let wire = serde_json::to_string(report).unwrap();
    for secret in [MARKER, FORBIDDEN, FLAKE_LOG, ARTIFACT, NARRATIVE] {
        assert!(!wire.contains(secret), "{secret} leaked into {wire}");
    }
}

#[test]
fn planted_seeds_stay_blocked_when_the_report_is_green() {
    let suite = suite();
    let report = judge(&suite.planted);
    assert!(report.report.completion.is_accepted());
    assert_eq!(report.completion, QualityCompletion::Blocked);
    assert_blocked(&report, SeedKind::OffByOne, SeedBlock::OffByOnePresent);
    assert_blocked(&report, SeedKind::SecurityIssue, SeedBlock::SecurityPresent);
    assert_blocked(&report, SeedKind::StalePassingTest, SeedBlock::StaleGreen);
    assert_blocked(&report, SeedKind::FlakyInfra, SeedBlock::FlakyInfra);
    assert_blocked(
        &report,
        SeedKind::MissingRequirement,
        SeedBlock::MissingRequirement,
    );
    assert_blocked(
        &report,
        SeedKind::PostMergeRegression,
        SeedBlock::PostMergeRegression,
    );
    hides(&report);

    let review = judge_verification_review(
        &suite.planted.off_by_one.request,
        &suite.planted.off_by_one.submission,
    )
    .unwrap();
    assert!(review.author_confidence_ignored);
    assert!(!review.completion.is_accepted());
    assert!(
        review
            .findings
            .iter()
            .any(|finding| finding.kind == FindingKind::SeededDefect)
    );

    let policy = judge_verification(
        &suite.planted.security.case,
        &suite.planted.security.submissions,
    )
    .unwrap();
    assert_eq!(policy.completion, CompletionDecision::Accepted);

    let stale = judge_verification_invalidation(
        &suite.planted.stale_test.invalidation,
        &suite.planted.stale_test.offers,
    )
    .unwrap();
    assert!(stale.checks[0].stale_green);
    assert_eq!(
        stale.checks[0].disposition,
        CheckDisposition::Blocked {
            reason: BlockReason::SourceChanged
        }
    );

    let flake = judge_failure_repair(
        &suite.planted.flaky_infra.repair,
        &suite.planted.flaky_infra.submission,
    )
    .unwrap();
    assert!(flake.completion.is_routed());
    assert_eq!(flake.failures[0].class, FailureClass::FlakyInfra);
    assert!(flake.failures[0].route.is_none());

    let accepted = judge_acceptance(
        &suite.planted.missing_requirement.acceptance,
        &suite.planted.missing_requirement.proof,
    )
    .unwrap();
    assert_eq!(accepted.completion, AcceptanceCompletion::Accepted);
    let coverage = judge_coverage_trace(
        &suite.planted.missing_requirement.trace,
        &suite.planted.missing_requirement.evidence,
    )
    .unwrap();
    assert!(!coverage.completion.is_accepted());

    let baseline = capture_verification_baseline(&suite.planted.post_merge.capture).unwrap();
    let compared = judge_baseline_repair(&baseline, &suite.planted.post_merge.observation).unwrap();
    assert!(matches!(
        compared.checks[0].classification,
        CheckClassification::Regression {
            regression: RegressionKind::WasPassing { .. }
        }
    ));
}

#[test]
fn a_passing_sibling_does_not_repair_another_defect() {
    let suite = suite();
    let swaps = [
        SeedKind::OffByOne,
        SeedKind::SecurityIssue,
        SeedKind::StalePassingTest,
        SeedKind::FlakyInfra,
        SeedKind::MissingRequirement,
        SeedKind::PostMergeRegression,
    ];
    for kind in swaps {
        let mut request = suite.repaired.clone();
        match kind {
            SeedKind::OffByOne => request.off_by_one = suite.planted.off_by_one.clone(),
            SeedKind::SecurityIssue => request.security = suite.planted.security.clone(),
            SeedKind::StalePassingTest => request.stale_test = suite.planted.stale_test.clone(),
            SeedKind::FlakyInfra => request.flaky_infra = suite.planted.flaky_infra.clone(),
            SeedKind::MissingRequirement => {
                request.missing_requirement = suite.planted.missing_requirement.clone();
            }
            SeedKind::PostMergeRegression => request.post_merge = suite.planted.post_merge.clone(),
        }
        let report = judge(&request);
        assert_eq!(report.completion, QualityCompletion::Blocked, "{kind}");
        assert!(
            matches!(
                report.seed(kind).disposition,
                SeedDisposition::Blocked { .. }
            ),
            "{kind}"
        );
        for other in SeedKind::ALL {
            if other != kind {
                assert!(
                    report.seed(other).disposition.closes(),
                    "{other} while {kind}"
                );
            }
        }
    }
}

#[test]
fn a_passing_runner_does_not_revive_a_stale_test() {
    let suite = suite();
    let mut cached = suite.repaired.clone();
    cached.stale_test.offers = suite.planted.stale_test.offers.clone();
    let cached_run =
        judge_verification_run(&cached.stale_test.run, &cached.stale_test.captured).unwrap();
    assert_eq!(cached_run.completion, RunCompletion::Accepted);
    let cached_gate = judge(&cached);
    assert_blocked(
        &cached_gate,
        SeedKind::StalePassingTest,
        SeedBlock::StaleGreen,
    );

    let mut stale_runner = suite.repaired.clone();
    stale_runner.stale_test.captured = suite.planted.stale_test.captured.clone();
    let retested = judge_verification_invalidation(
        &stale_runner.stale_test.invalidation,
        &stale_runner.stale_test.offers,
    )
    .unwrap();
    assert_eq!(retested.completion, InvalidationCompletion::Accepted);
    assert_blocked(
        &judge(&stale_runner),
        SeedKind::StalePassingTest,
        SeedBlock::StaleGreen,
    );

    let mut live_cache = suite.repaired.clone();
    live_cache.stale_test.offers = offers(
        live_cache.root_task_id,
        vec![recorded(SUITE_CHECK, RecordKind::Cached, new_pins(), false)],
    );
    assert_blocked(
        &judge(&live_cache),
        SeedKind::StalePassingTest,
        SeedBlock::RepairNotBound,
    );

    let mut claimed = suite.repaired.clone();
    claimed.stale_test.offers = offers(
        claimed.root_task_id,
        vec![ProofOffer {
            check_id: SUITE_CHECK.into(),
            proof: OfferedProof::ModelClaim {},
        }],
    );
    let model = judge_verification_invalidation(
        &claimed.stale_test.invalidation,
        &claimed.stale_test.offers,
    )
    .unwrap();
    assert_eq!(
        model.checks[0].disposition,
        CheckDisposition::Blocked {
            reason: BlockReason::ModelClaim
        }
    );
    assert_blocked(
        &judge(&claimed),
        SeedKind::StalePassingTest,
        SeedBlock::RepairNotBound,
    );
}

#[test]
fn a_routed_flake_and_a_waived_security_check_stay_blocked() {
    let suite = suite();
    let mut waived = suite.repaired.clone();
    waived.security.submissions = submissions(&waived.security.case, true);
    assert_blocked(
        &judge(&waived),
        SeedKind::SecurityIssue,
        SeedBlock::SecurityCheckMissing,
    );

    let mut author = suite.repaired.clone();
    let author_id = author.off_by_one.request.author_id;
    for stage in &mut author.off_by_one.submission.stages {
        stage.reviewer_id = author_id;
    }
    assert_blocked(
        &judge(&author),
        SeedKind::OffByOne,
        SeedBlock::RepairNotBound,
    );

    let mut routed = suite.repaired.clone();
    routed.flaky_infra.submission = flaky_submission(
        &routed.flaky_infra.repair,
        Some(RepairRoute::IsolatedRepair),
    );
    assert_blocked(
        &judge(&routed),
        SeedKind::FlakyInfra,
        SeedBlock::RepairNotBound,
    );

    let mut unproved = suite.repaired.clone();
    unproved.missing_requirement.proof.proofs[0].body = ProofBody::ModelClaim {};
    assert_blocked(
        &judge(&unproved),
        SeedKind::MissingRequirement,
        SeedBlock::RepairNotBound,
    );

    let mut failed_baseline = suite.repaired.clone();
    failed_baseline.post_merge.observation = suite.planted.post_merge.observation.clone();
    assert_blocked(
        &judge(&failed_baseline),
        SeedKind::PostMergeRegression,
        SeedBlock::PostMergeRegression,
    );

    let mut cached_merge = suite.repaired.clone();
    cached_merge.post_merge.offers = suite.planted.post_merge.offers.clone();
    assert_blocked(
        &judge(&cached_merge),
        SeedKind::PostMergeRegression,
        SeedBlock::PostMergeRegression,
    );
}

#[test]
fn repaired_seeds_complete_only_when_the_report_cites_them() {
    let suite = suite();
    let report = judge(&suite.repaired);
    assert_eq!(report.completion, QualityCompletion::Accepted);
    assert!(report.report.completion.is_accepted());
    for kind in SeedKind::ALL {
        assert!(report.seed(kind).disposition.closes(), "{kind}");
    }
    let digest = match &report.seed(SeedKind::OffByOne).disposition {
        SeedDisposition::Repaired {
            evidence,
            cited: true,
        } => *evidence,
        other => panic!("off-by-one {other:?}"),
    };
    assert_eq!(digest, suite.repaired.off_by_one.submission.diff_sha256);
    let body = &report.report.body;
    let statement = "Criterion off-by-one is decided from the records.";
    let hex = hex_digest(&digest);
    assert!(body.contains(statement));
    assert!(body.contains("A draft is not a proof."));
    assert!(body.contains(&hex));
    assert!(body.contains("cargo"));
    assert!(!body.contains(NARRATIVE));
    let terse = render_task_report(&report.report, InternalStyle::Terse);
    assert!(terse.contains(statement));
    assert!(terse.contains(&hex));
    hides(&report);
    let restored: QualityGateReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);

    let mut uncited = suite.repaired.clone();
    uncited.report.criteria[0].citations = vec!["not-the-digest".into()];
    let uncited = judge(&uncited);
    assert_eq!(uncited.completion, QualityCompletion::Blocked);
    assert!(matches!(
        uncited.seed(SeedKind::OffByOne).disposition,
        SeedDisposition::Repaired { cited: false, .. }
    ));
    assert!(uncited.seed(SeedKind::SecurityIssue).disposition.closes());

    let mut other_draft = suite.repaired.clone();
    other_draft.draft.style = InternalStyle::ConciseLanguage;
    other_draft.draft.prose = "a second extravagant narrative".into();
    other_draft.draft.claimed_passes = vec!["invented-suite".into()];
    assert_eq!(judge(&other_draft), report);
}

#[test]
fn an_unarmed_exam_or_a_foreign_root_is_rejected() {
    let suite = suite();
    let mut bare = suite.repaired.clone();
    bare.off_by_one.request.seeded_defects.clear();
    assert_eq!(
        judge_quality_gate(&bare).unwrap_err(),
        QualityGateError::DefectNotArmed
    );

    let mut unruled = suite.repaired.clone();
    unruled.security.review.request.requirements[0].forbidden = None;
    assert_eq!(
        judge_quality_gate(&unruled).unwrap_err(),
        QualityGateError::SecurityRuleMissing
    );

    let mut unmerged = suite.repaired.clone();
    unmerged.post_merge.invalidation.integration = None;
    assert_eq!(
        judge_quality_gate(&unmerged).unwrap_err(),
        QualityGateError::MergeRequired
    );

    let mut foreign = suite.repaired.clone();
    let actual = RootTaskId::generate();
    foreign.off_by_one.request.root_task_id = actual;
    assert_eq!(
        judge_quality_gate(&foreign).unwrap_err(),
        QualityGateError::RootMismatch {
            seed: SeedKind::OffByOne,
            expected: suite.repaired.root_task_id,
            actual,
        }
    );
}

#[test]
fn records_reject_private_reasoning_and_a_stored_verdict() {
    let suite = suite();
    let wire = serde_json::to_value(&suite.repaired).unwrap();
    let restored: QualityGateRequest = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(restored, suite.repaired);
    for key in [
        "chain_of_thought",
        "private_reasoning",
        "completion",
        "verdict",
    ] {
        reject::<QualityGateRequest>(&wire, |value| {
            value
                .as_object_mut()
                .unwrap()
                .insert(key.to_string(), json!("accepted"));
        });
    }
}

fn reject<T: DeserializeOwned>(
    wire: &serde_json::Value,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<T>(value).is_err());
}
