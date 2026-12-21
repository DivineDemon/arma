//! P18.03: verification runner, captured commands, and completion.

use std::num::NonZeroU32;

use arma_domain::*;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn limits() -> ResourceLimits {
    ResourceLimits {
        wall_ms: 1_000,
        cpu_ms: 1_000,
        memory_bytes: 1_000_000,
        output_bytes: 4_000,
    }
}

fn command(id: &str, purpose: CommandPurpose, check: &str, paths: &[&str]) -> CommandSpec {
    let program = match purpose {
        CommandPurpose::Format => "rustfmt",
        CommandPurpose::Compile => "rustc",
        CommandPurpose::Lint => "cargo",
        CommandPurpose::AffectedTest | CommandPurpose::RequiredSuite => "cargo",
    };
    CommandSpec {
        id: id.into(),
        purpose,
        program: program.into(),
        args: vec!["--locked".into()],
        paths: paths.iter().map(|path| (*path).to_string()).collect(),
        check: check.into(),
        limits: limits(),
    }
}

fn path_grant(kind: GrantKind, path: &str) -> PathGrant {
    PathGrant {
        kind,
        paths: vec![path.into()],
    }
}

fn request(revision: &str) -> VerificationRunRequest {
    VerificationRunRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: revision.into(),
        touched: vec!["src/a.rs".into()],
        grants: vec![
            path_grant(GrantKind::Format, "src/a.rs"),
            path_grant(GrantKind::Compile, "src/a.rs"),
            path_grant(GrantKind::Lint, "src/a.rs"),
        ],
        graph: DependencyGraph {
            nodes: vec![
                GraphNode {
                    name: "src/a.rs".into(),
                    kind: NodeKind::Source,
                    mandatory: false,
                },
                GraphNode {
                    name: "pkg::case".into(),
                    kind: NodeKind::Test,
                    mandatory: false,
                },
            ],
            edges: vec![GraphEdge {
                dependent: "pkg::case".into(),
                dependency: "src/a.rs".into(),
            }],
        },
        required_suite: vec!["workspace".into()],
        criteria: vec![CriterionCheck {
            criterion_id: AcceptanceCriterionId::generate(),
            check: "pkg::case".into(),
        }],
        commands: vec![
            command(
                "compile",
                CommandPurpose::Compile,
                "compile src/a.rs",
                &["src/a.rs"],
            ),
            command("lint", CommandPurpose::Lint, "lint src/a.rs", &["src/a.rs"]),
            command("case", CommandPurpose::AffectedTest, "pkg::case", &[]),
            command("suite", CommandPurpose::RequiredSuite, "workspace", &[]),
            command("fmt", CommandPurpose::Format, "fmt src/a.rs", &["src/a.rs"]),
        ],
        baseline: Vec::new(),
    }
}

fn artifact(bytes: &str) -> ClaimedArtifact {
    ClaimedArtifact {
        path: "target/log".into(),
        bytes: bytes.into(),
        claimed_sha256: content_sha256(bytes.as_bytes()),
    }
}

fn evidence_for(observation: &RunObservation) -> EvidenceInput {
    EvidenceInput {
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
        artifacts: observation
            .artifacts
            .iter()
            .map(|item| ArtifactBody {
                path: item.path.clone(),
                bytes: item.bytes.clone(),
            })
            .collect(),
        files_rewritten: observation.files_rewritten.clone(),
    }
}

fn rebind(observation: &mut RunObservation) {
    observation.evidence = bind_run_evidence(&evidence_for(observation)).unwrap();
}

fn observe(command_id: &str, revision: &str, exit: i32, diagnostic: &str) -> RunObservation {
    let stdout = "ok";
    let mut observation = RunObservation {
        command_id: command_id.into(),
        revision: revision.into(),
        exit_code: Some(exit),
        timed_out: false,
        triggered_by_hook: false,
        wall_ms: 10,
        cpu_ms: 10,
        memory_bytes: 10,
        stdout: stdout.into(),
        stderr: String::new(),
        claimed_stdout_sha256: content_sha256(stdout.as_bytes()),
        claimed_stderr_sha256: content_sha256(b""),
        artifacts: vec![artifact("recorded")],
        diagnostic: diagnostic.into(),
        files_rewritten: Vec::new(),
        evidence: Sha256Digest([0; 32]),
    };
    rebind(&mut observation);
    observation
}

fn submission(
    request: &VerificationRunRequest,
    observations: Vec<RunObservation>,
) -> VerificationSubmission {
    VerificationSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        observations,
        repeats: Vec::new(),
    }
}

fn pass_all(request: &VerificationRunRequest) -> VerificationSubmission {
    let revision = request.revision.trim();
    submission(
        request,
        vec![
            observe("compile", revision, 0, ""),
            observe("lint", revision, 0, ""),
            observe("case", revision, 0, ""),
            observe("suite", revision, 0, ""),
            observe("fmt", revision, 0, ""),
        ],
    )
}

fn judge(
    request: &VerificationRunRequest,
    submission: &VerificationSubmission,
) -> VerificationRunReport {
    judge_verification_run(request, submission).unwrap()
}

fn step<'a>(report: &'a VerificationRunReport, check: &str) -> &'a StepJudgment {
    report
        .steps
        .iter()
        .find(|item| item.check == check)
        .unwrap_or_else(|| panic!("missing step {check}"))
}

fn diagnostic<'a>(report: &'a VerificationRunReport, check: &str) -> &'a DiagnosticJudgment {
    report
        .diagnostics
        .iter()
        .find(|item| item.check == check)
        .unwrap_or_else(|| panic!("missing diagnostic {check}"))
}

fn covered(report: &VerificationRunReport, check: &str) -> bool {
    report
        .criteria
        .iter()
        .find(|item| item.check == check)
        .unwrap_or_else(|| panic!("missing criterion {check}"))
        .covered
}

#[test]
fn fast_checks_and_affected_tests_run_before_the_suite() {
    let plan = plan_verification_run(&request("rev")).unwrap();
    let order: Vec<_> = plan
        .commands
        .iter()
        .map(|command| (command.id.as_str(), command.phase))
        .collect();
    assert_eq!(
        order,
        vec![
            ("compile", RunPhase::FastCheck),
            ("lint", RunPhase::FastCheck),
            ("case", RunPhase::Affected),
            ("suite", RunPhase::FinalSuite),
            ("fmt", RunPhase::PostEditFormat),
        ]
    );
    assert_eq!(plan.preserved_suite, vec!["workspace".to_string()]);
    assert!(plan.retained_without_edge.is_empty());
}

#[test]
fn a_missing_edge_cannot_drop_a_mandatory_test() {
    let mut sample = request("rev");
    sample.graph.nodes.push(GraphNode {
        name: "pkg::keep".into(),
        kind: NodeKind::Test,
        mandatory: true,
    });
    let plan = plan_verification_run(&sample).unwrap();
    assert_eq!(plan.retained_without_edge, vec!["pkg::keep".to_string()]);
    assert!(
        plan.commands
            .iter()
            .all(|command| command.check != "pkg::keep")
    );

    let report = judge(&sample, &pass_all(&sample));
    assert_eq!(step(&report, "pkg::keep").status, StepStatus::Missing {});
    assert_eq!(
        step(&report, "pkg::keep").phase,
        RunPhase::RetainedMandatory
    );
    assert_eq!(step(&report, "pkg::keep").command_id, None);
    assert_eq!(report.completion, RunCompletion::Blocked);

    sample.commands.insert(
        3,
        command("keep", CommandPurpose::AffectedTest, "pkg::keep", &[]),
    );
    let mut ran = pass_all(&sample);
    ran.observations.insert(3, observe("keep", "rev", 0, ""));
    let report = judge(&sample, &ran);
    assert_eq!(
        report.plan.retained_without_edge,
        vec!["pkg::keep".to_string()]
    );
    assert_eq!(
        report
            .plan
            .commands
            .iter()
            .map(|command| command.id.as_str())
            .collect::<Vec<_>>(),
        vec!["compile", "lint", "case", "keep", "suite", "fmt"]
    );
    assert_eq!(
        step(&report, "pkg::keep").phase,
        RunPhase::RetainedMandatory
    );
    assert_eq!(step(&report, "pkg::keep").status, StepStatus::Passed {});
    assert_eq!(report.completion, RunCompletion::Accepted);
}

#[test]
fn a_green_subset_cannot_complete_the_root() {
    let sample = request("rev");
    let mut ran = pass_all(&sample);
    ran.observations.retain(|item| item.command_id != "suite");
    let report = judge(&sample, &ran);
    assert!(report.green_subset);
    assert!(covered(&report, "pkg::case"));
    assert_eq!(step(&report, "workspace").status, StepStatus::Missing {});
    assert_eq!(report.completion, RunCompletion::Blocked);

    let mut dropped = sample.clone();
    dropped.commands.retain(|command| command.id != "suite");
    let mut ran = pass_all(&dropped);
    ran.observations.retain(|item| item.command_id != "suite");
    let report = judge(&dropped, &ran);
    assert_eq!(report.plan.preserved_suite, vec!["workspace".to_string()]);
    assert!(
        report
            .plan
            .commands
            .iter()
            .all(|command| command.check != "workspace")
    );
    assert_eq!(step(&report, "workspace").status, StepStatus::Missing {});
    assert!(report.green_subset);
    assert_eq!(report.completion, RunCompletion::Blocked);
}

#[test]
fn a_passing_exit_does_not_cover_an_unbound_criterion() {
    let mut sample = request("rev");
    sample.criteria.push(CriterionCheck {
        criterion_id: AcceptanceCriterionId::generate(),
        check: "pkg::needed".into(),
    });
    let report = judge(&sample, &pass_all(&sample));
    assert!(covered(&report, "pkg::case"));
    assert!(!covered(&report, "pkg::needed"));
    assert_eq!(
        step(&report, "compile src/a.rs").status,
        StepStatus::Passed {}
    );
    assert_eq!(report.completion, RunCompletion::Blocked);
}

#[test]
fn timeout_flaky_exit_stale_revision_and_tampering_are_detected() {
    let sample = request("rev");
    let mut timed = pass_all(&sample);
    let suite = timed
        .observations
        .iter_mut()
        .find(|item| item.command_id == "suite")
        .unwrap();
    suite.timed_out = true;
    suite.exit_code = Some(0);
    rebind(suite);
    let report = judge(&sample, &timed);
    assert_eq!(step(&report, "workspace").status, StepStatus::TimedOut {});
    assert_eq!(report.completion, RunCompletion::Blocked);

    let mut over_wall = pass_all(&sample);
    let suite = over_wall
        .observations
        .iter_mut()
        .find(|item| item.command_id == "suite")
        .unwrap();
    suite.wall_ms = 5_000;
    rebind(suite);
    assert_eq!(
        step(&judge(&sample, &over_wall), "workspace").status,
        StepStatus::TimedOut {}
    );

    let mut flaky = pass_all(&sample);
    flaky.repeats.push(RunRepeat {
        command_id: "case".into(),
        exit_code: Some(1),
        timed_out: false,
    });
    assert_eq!(
        step(&judge(&sample, &flaky), "pkg::case").status,
        StepStatus::Flaky {}
    );

    let mut stale = pass_all(&sample);
    let case = stale
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.revision = "rev-old".into();
    rebind(case);
    assert_eq!(
        step(&judge(&sample, &stale), "pkg::case").status,
        StepStatus::StaleRevision {
            observed: "rev-old".into(),
        }
    );

    let mut tampered_log = pass_all(&sample);
    let case = tampered_log
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.claimed_stdout_sha256 = content_sha256(b"other");
    assert_eq!(
        step(&judge(&sample, &tampered_log), "pkg::case").status,
        StepStatus::Tampered {}
    );

    let mut tampered_artifact = pass_all(&sample);
    let case = tampered_artifact
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.artifacts[0].bytes = "edited".into();
    assert_eq!(
        step(&judge(&sample, &tampered_artifact), "pkg::case").status,
        StepStatus::Tampered {}
    );
}

#[test]
fn evidence_is_rebound_after_an_edit() {
    let original = request("rev-a");
    let captured = pass_all(&original);
    assert_eq!(
        judge(&original, &captured).completion,
        RunCompletion::Accepted
    );

    let mut edited = original.clone();
    edited.revision = "rev-b".into();
    let mut claimed = captured.clone();
    claimed.revision = "rev-b".into();
    let report = judge(&edited, &claimed);
    assert!(report.steps.iter().all(|item| {
        item.status
            == StepStatus::StaleRevision {
                observed: "rev-a".into(),
            }
    }));
    assert_eq!(report.completion, RunCompletion::Blocked);

    let mut moved = claimed.clone();
    for observation in &mut moved.observations {
        observation.revision = "rev-b".into();
    }
    let report = judge(&edited, &moved);
    assert!(
        report
            .steps
            .iter()
            .all(|item| item.status == StepStatus::UnboundEvidence {})
    );
    assert_eq!(report.completion, RunCompletion::Blocked);

    for observation in &mut moved.observations {
        rebind(observation);
    }
    let report = judge(&edited, &moved);
    assert_eq!(report.completion, RunCompletion::Accepted);
    assert!(!report.green_subset);
    assert!(report.steps.iter().all(|item| item.status.is_pass()));
}

#[test]
fn unrelated_rewrites_and_recursive_hooks_are_rejected() {
    let sample = request("rev");
    let mut rewritten = pass_all(&sample);
    let fmt = rewritten
        .observations
        .iter_mut()
        .find(|item| item.command_id == "fmt")
        .unwrap();
    fmt.files_rewritten = vec!["README.md".into(), "src/a.rs".into()];
    rebind(fmt);
    assert_eq!(
        step(&judge(&sample, &rewritten), "fmt src/a.rs").status,
        StepStatus::UnrelatedRewrite {
            paths: vec!["README.md".into()],
        }
    );

    let mut hooked = pass_all(&sample);
    let fmt = hooked
        .observations
        .iter_mut()
        .find(|item| item.command_id == "fmt")
        .unwrap();
    fmt.triggered_by_hook = true;
    rebind(fmt);
    assert_eq!(
        step(&judge(&sample, &hooked), "fmt src/a.rs").status,
        StepStatus::RecursiveHook {}
    );
    assert_eq!(judge(&sample, &hooked).completion, RunCompletion::Blocked);

    let mut repeated = sample.clone();
    repeated.commands.push(command(
        "fmt-again",
        CommandPurpose::Format,
        "fmt src/a.rs again",
        &["src/a.rs"],
    ));
    assert_eq!(
        plan_verification_run(&repeated).unwrap_err(),
        RunnerError::RecursiveHook {
            command: "fmt-again".into(),
        }
    );
}

#[test]
fn diagnostics_are_compared_with_the_baseline() {
    let mut sample = request("rev");
    sample.baseline.push(ObservedCheck {
        check: "pkg::case".into(),
        outcome: ObservedOutcome::Failed {
            signature: "old".into(),
        },
    });
    let mut failed = pass_all(&sample);
    {
        let case = failed
            .observations
            .iter_mut()
            .find(|item| item.command_id == "case")
            .unwrap();
        case.exit_code = Some(1);
        case.diagnostic = "old".into();
        rebind(case);
    }
    let report = judge(&sample, &failed);
    assert_eq!(
        diagnostic(&report, "pkg::case").relation,
        DiagnosticRelation::SameSignature {
            signature: "old".into(),
        }
    );
    assert_eq!(
        step(&report, "pkg::case").status,
        StepStatus::Failed {
            signature: "old".into(),
        }
    );
    assert_eq!(report.completion, RunCompletion::Blocked);

    {
        let case = failed
            .observations
            .iter_mut()
            .find(|item| item.command_id == "case")
            .unwrap();
        case.diagnostic = "new".into();
        rebind(case);
    }
    let report = judge(&sample, &failed);
    assert_eq!(
        diagnostic(&report, "pkg::case").relation,
        DiagnosticRelation::ChangedSignature {
            before: "old".into(),
            after: "new".into(),
        }
    );

    {
        let case = failed
            .observations
            .iter_mut()
            .find(|item| item.command_id == "case")
            .unwrap();
        case.exit_code = Some(0);
        case.diagnostic.clear();
        rebind(case);
    }
    let report = judge(&sample, &failed);
    assert_eq!(
        diagnostic(&report, "pkg::case").relation,
        DiagnosticRelation::Cleared {
            before: "old".into(),
        }
    );
    assert_eq!(report.completion, RunCompletion::Accepted);

    let fresh = request("rev");
    let mut introduced = pass_all(&fresh);
    let case = introduced
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.exit_code = Some(1);
    case.diagnostic = "boom".into();
    rebind(case);
    assert_eq!(
        diagnostic(&judge(&fresh, &introduced), "pkg::case").relation,
        DiagnosticRelation::NewFailure {
            signature: "boom".into(),
        }
    );
}

#[test]
fn an_accepted_run_binds_the_revision_hashes_and_suite() {
    let mut sample = request("  rev  ");
    let mut ran = pass_all(&sample);
    let fmt = ran
        .observations
        .iter_mut()
        .find(|item| item.command_id == "fmt")
        .unwrap();
    fmt.files_rewritten = vec!["src/a.rs".into()];
    rebind(fmt);
    let report = judge(&sample, &ran);
    assert_eq!(report.revision, "rev");
    assert_eq!(report.completion, RunCompletion::Accepted);
    assert!(!report.green_subset);
    assert!(report.criteria.iter().all(|item| item.covered));
    assert!(report.steps.iter().all(|item| item.status.is_pass()));
    assert_eq!(step(&report, "fmt src/a.rs").status, StepStatus::Passed {});

    sample.revision = "rev".into();
    let mut other = ran.clone();
    other.root_task_id = RootTaskId::generate();
    assert!(matches!(
        judge_verification_run(&sample, &other).unwrap_err(),
        RunnerError::RootMismatch { .. }
    ));
    other.root_task_id = sample.root_task_id;
    other.revision = "other".into();
    assert_eq!(
        judge_verification_run(&sample, &other).unwrap_err(),
        RunnerError::RevisionMismatch {
            request: "rev".into(),
            submission: "other".into(),
        }
    );
}

#[test]
fn grants_cover_only_touched_files_and_typed_commands() {
    let mut untouched = request("rev");
    untouched.commands[4].paths = vec!["README.md".into()];
    assert_eq!(
        plan_verification_run(&untouched).unwrap_err(),
        RunnerError::UntouchedPath {
            command: "fmt".into(),
            path: "README.md".into(),
        }
    );

    let mut ungranted = request("rev");
    ungranted
        .grants
        .retain(|grant| grant.kind != GrantKind::Compile);
    assert_eq!(
        plan_verification_run(&ungranted).unwrap_err(),
        RunnerError::MissingGrant {
            command: "compile".into(),
            kind: GrantKind::Compile,
            path: "src/a.rs".into(),
        }
    );

    let mut shell = request("rev");
    shell.commands[0].program = "bash".into();
    shell.commands[0].args = vec!["-c".into(), "cargo test".into()];
    assert_eq!(
        plan_verification_run(&shell).unwrap_err(),
        RunnerError::ShellInvocation("compile".into())
    );

    let mut unlimited = request("rev");
    unlimited.commands[0].limits.wall_ms = 0;
    assert_eq!(
        plan_verification_run(&unlimited).unwrap_err(),
        RunnerError::NonPositiveLimit {
            command: "compile".into(),
        }
    );

    let mut extra = request("rev");
    extra.graph.nodes.push(GraphNode {
        name: "pkg::other".into(),
        kind: NodeKind::Test,
        mandatory: false,
    });
    extra.commands.push(command(
        "other",
        CommandPurpose::AffectedTest,
        "pkg::other",
        &[],
    ));
    assert_eq!(
        plan_verification_run(&extra).unwrap_err(),
        RunnerError::NotSelected {
            command: "other".into(),
            check: "pkg::other".into(),
        }
    );
}

#[test]
fn resource_limits_block_a_passing_exit() {
    let sample = request("rev");
    let mut cpu = pass_all(&sample);
    let case = cpu
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.cpu_ms = 5_000;
    rebind(case);
    assert_eq!(
        step(&judge(&sample, &cpu), "pkg::case").status,
        StepStatus::LimitExceeded {
            limit: LimitKind::Cpu,
        }
    );

    let mut memory = pass_all(&sample);
    let case = memory
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.memory_bytes = 5_000_000;
    rebind(case);
    assert_eq!(
        step(&judge(&sample, &memory), "pkg::case").status,
        StepStatus::LimitExceeded {
            limit: LimitKind::Memory,
        }
    );

    let mut output = pass_all(&sample);
    let case = output
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    let stdout = "x".repeat(5_000);
    case.stdout = stdout.clone();
    case.claimed_stdout_sha256 = content_sha256(stdout.as_bytes());
    rebind(case);
    assert_eq!(
        step(&judge(&sample, &output), "pkg::case").status,
        StepStatus::LimitExceeded {
            limit: LimitKind::Output,
        }
    );
}

#[test]
fn a_missing_exit_or_a_pass_with_a_signature_is_rejected() {
    let sample = request("rev");
    let mut missing = pass_all(&sample);
    let case = missing
        .observations
        .iter_mut()
        .find(|item| item.command_id == "case")
        .unwrap();
    case.exit_code = None;
    rebind(case);
    assert_eq!(
        judge_verification_run(&sample, &missing).unwrap_err(),
        RunnerError::MissingExit("case".into())
    );

    let mut signed = pass_all(&sample);
    {
        let case = signed
            .observations
            .iter_mut()
            .find(|item| item.command_id == "case")
            .unwrap();
        case.diagnostic = "still green".into();
        rebind(case);
    }
    assert_eq!(
        judge_verification_run(&sample, &signed).unwrap_err(),
        RunnerError::InconsistentDiagnostic {
            command: "case".into(),
        }
    );

    {
        let case = signed
            .observations
            .iter_mut()
            .find(|item| item.command_id == "case")
            .unwrap();
        case.exit_code = Some(1);
        case.diagnostic.clear();
        rebind(case);
    }
    assert_eq!(
        judge_verification_run(&sample, &signed).unwrap_err(),
        RunnerError::BlankDiagnostic("case".into())
    );
}

#[test]
fn records_reject_private_reasoning_and_round_trip() {
    let sample = request("rev");
    let ran = pass_all(&sample);
    let report = judge(&sample, &ran);
    let restored: VerificationRunReport =
        serde_json::from_value(serde_json::to_value(&report).unwrap()).unwrap();
    assert_eq!(restored, report);
    let plan: VerificationPlan =
        serde_json::from_value(serde_json::to_value(&report.plan).unwrap()).unwrap();
    assert_eq!(plan, report.plan);

    let request_wire = serde_json::to_value(&sample).unwrap();
    let submission_wire = serde_json::to_value(&ran).unwrap();
    let report_wire = serde_json::to_value(&report).unwrap();
    for key in PRIVATE_KEYS {
        reject::<VerificationRunRequest>(&request_wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
        reject::<VerificationRunRequest>(&request_wire, |value| {
            value["commands"][0][key] = serde_json::json!("hidden");
        });
        reject::<VerificationRunRequest>(&request_wire, |value| {
            value["commands"][0]["limits"][key] = serde_json::json!("hidden");
        });
        reject::<VerificationSubmission>(&submission_wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
        reject::<VerificationSubmission>(&submission_wire, |value| {
            value["observations"][0][key] = serde_json::json!("hidden");
        });
        reject::<VerificationRunReport>(&report_wire, |value| {
            value[key] = serde_json::json!("hidden");
        });
        reject::<VerificationRunReport>(&report_wire, |value| {
            value["steps"][0][key] = serde_json::json!("hidden");
        });
    }
    assert!(serde_json::from_str::<StepStatus>(r#"{"kind":"model_claim"}"#).is_err());
    assert!(serde_json::from_str::<DiagnosticRelation>(r#"{"kind":"guess"}"#).is_err());
    assert!(serde_json::from_str::<CommandPurpose>(r#""shell""#).is_err());

    let mut bad_schema = sample.clone();
    bad_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert!(matches!(
        plan_verification_run(&bad_schema).unwrap_err(),
        RunnerError::UnsupportedSchema(_)
    ));
}

fn reject<T: serde::de::DeserializeOwned>(
    wire: &serde_json::Value,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut value = wire.clone();
    edit(&mut value);
    assert!(serde_json::from_value::<T>(value).is_err());
}
