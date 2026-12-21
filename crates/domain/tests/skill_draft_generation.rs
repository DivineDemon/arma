//! P19.10: automatic skill draft generation, static analysis, isolation,
//! golden behavior tests and comparison against the current skill version.

use std::num::NonZeroU32;
use std::sync::OnceLock;

use arma_domain::skill_draft_generation::*;
use arma_domain::{MemoryScope, RootTaskId, SchemaVersion, UtcTimestamp};

const AS_OF: i64 = 1_700_000_000_000;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn shared_task_scope() -> MemoryScope {
    static TASK: OnceLock<RootTaskId> = OnceLock::new();
    MemoryScope::Task {
        task: *TASK.get_or_init(RootTaskId::generate),
    }
}

fn section(heading: &str, body: &str) -> SkillSection {
    SkillSection {
        heading: heading.into(),
        body: body.into(),
    }
}

fn current_skill() -> SkillVersion {
    SkillVersion {
        version_id: "skill:lint:v1".into(),
        skill_id: "skill:lint".into(),
        version: 1,
        scope: MemoryScope::Project,
        title: "Lint checklist".into(),
        sections: vec![section(
            "Baseline",
            "Run lint and run tests before finishing.",
        )],
    }
}

fn candidate_draft() -> SkillDraft {
    SkillDraft {
        candidate_version_id: "skill:lint:v2".into(),
        skill_id: "skill:lint".into(),
        version: 2,
        scope: MemoryScope::Project,
        title: "Lint checklist".into(),
        execution_target: SkillExecutionTarget::IsolatedSandbox,
        instructions: vec!["Formatting: Check formatting drift before handoff".into()],
        sections: vec![
            section("Baseline", "Run lint and run tests before finishing."),
            section("Formatting", "Check formatting drift before handoff"),
        ],
        declared_capabilities: Vec::new(),
    }
}

fn lesson(id: &str, subject: &str, instruction: &str, capabilities: &[&str]) -> SkillDraftLesson {
    SkillDraftLesson {
        id: id.into(),
        subject: subject.into(),
        instruction: instruction.into(),
        requested_capabilities: capabilities.iter().map(|cap| (*cap).into()).collect(),
    }
}

fn sandbox(granted: &[&str]) -> SkillSandboxSpec {
    SkillSandboxSpec {
        sandbox_id: "sandbox:skill:1".into(),
        isolated: true,
        network: false,
        writable_filesystem: false,
        secret_access: false,
        granted_capabilities: granted.iter().map(|cap| (*cap).into()).collect(),
    }
}

fn golden_case(id: &str, required: &[&str], forbidden: &[&str]) -> SkillGoldenBehaviorCase {
    SkillGoldenBehaviorCase {
        id: id.into(),
        scenario: format!("deterministic fixture {id}"),
        required_guidance: required.iter().map(|item| (*item).into()).collect(),
        forbidden_guidance: forbidden.iter().map(|item| (*item).into()).collect(),
    }
}

fn generation_request() -> SkillDraftGenerationRequest {
    SkillDraftGenerationRequest {
        schema_version: SchemaVersion::V1,
        as_of: at(AS_OF),
        current: current_skill(),
        candidate_version_id: "skill:lint:v2".into(),
        target_scope: MemoryScope::Project,
        lessons: vec![lesson(
            "lesson:format",
            "Formatting",
            "Check formatting drift before handoff",
            &[],
        )],
        requested_execution: SkillExecutionTarget::IsolatedSandbox,
        sandbox: sandbox(&["read_repository", "run_lint", "run_tests"]),
        golden_cases: vec![
            golden_case("golden:lint", &["run lint"], &[]),
            golden_case("golden:tests", &["run tests"], &[]),
        ],
    }
}

fn evaluation_request() -> SkillDraftEvaluationRequest {
    SkillDraftEvaluationRequest {
        schema_version: SchemaVersion::V1,
        as_of: at(AS_OF),
        current: current_skill(),
        candidate: candidate_draft(),
        sandbox: sandbox(&["read_repository", "run_lint", "run_tests"]),
        golden_cases: vec![
            golden_case("golden:lint", &["run lint"], &[]),
            golden_case("golden:tests", &["run tests"], &[]),
        ],
    }
}

fn isolation_reason(error: SkillDraftGenerationError) -> String {
    match error {
        SkillDraftGenerationError::IsolationViolation { reason } => reason,
        other => panic!("expected isolation violation, got {other:?}"),
    }
}

fn add_unknown_field(value: &mut serde_json::Value, parent: &str) {
    value
        .pointer_mut(parent)
        .expect("fixture parent exists")
        .as_object_mut()
        .expect("fixture parent is an object")
        .insert("hidden".into(), serde_json::json!("nope"));
}

#[test]
fn generated_draft_is_accepted_and_links_evidence() {
    let report = generate_and_evaluate_skill_draft(&generation_request()).expect("accepted");
    assert_eq!(report.schema_version, SchemaVersion::V1);
    assert_eq!(report.as_of, at(AS_OF));
    assert_eq!(report.draft.candidate_version_id, "skill:lint:v2");
    assert_eq!(report.draft.skill_id, "skill:lint");
    assert_eq!(report.draft.version, 2);
    assert_eq!(report.draft.scope, MemoryScope::Project);
    assert_eq!(
        report.draft.execution_target,
        SkillExecutionTarget::IsolatedSandbox
    );
    assert_eq!(
        report.draft.instructions,
        ["Formatting: Check formatting drift before handoff"]
    );
    let headings: Vec<&str> = report
        .draft
        .sections
        .iter()
        .map(|item| item.heading.as_str())
        .collect();
    assert_eq!(headings, ["Baseline", "Formatting"]);
    assert!(
        report
            .draft
            .sections
            .iter()
            .any(|item| item.heading == "Formatting"
                && item.body == "Check formatting drift before handoff")
    );
    assert_eq!(report.static_analysis.candidate_version_id, "skill:lint:v2");
    assert_eq!(report.static_analysis.section_count, 2);
    assert_eq!(report.static_analysis.instruction_count, 1);
    assert_eq!(report.golden_behavior.results.len(), 2);
    assert!(
        report
            .golden_behavior
            .results
            .iter()
            .all(|result| result.current.is_pass() && result.candidate.is_pass())
    );
    assert_eq!(report.accepted.current_version_id, "skill:lint:v1");
    assert_eq!(report.accepted.accepted_version_id, "skill:lint:v2");
    assert_eq!(report.accepted.skill_id, "skill:lint");
    assert_eq!(report.accepted.version, 2);
    assert_eq!(report.accepted.sections, report.draft.sections);
    assert_eq!(report.accepted.evidence.current_version_id, "skill:lint:v1");
    assert_eq!(
        report.accepted.evidence.accepted_version_id,
        "skill:lint:v2"
    );
    assert_eq!(
        report.accepted.evidence.static_analysis_digest,
        report.static_analysis.digest
    );
    assert_eq!(
        report.accepted.evidence.isolation_digest,
        report.isolation.digest
    );
    assert_eq!(
        report.accepted.evidence.golden_behavior_digest,
        report.golden_behavior.digest
    );
    assert_ne!(report.accepted.evidence.acceptance_digest.0, [0u8; 32]);
    assert_ne!(report.static_analysis.digest.0, [0u8; 32]);
    assert_ne!(report.isolation.digest.0, [0u8; 32]);
    assert_ne!(report.golden_behavior.digest.0, [0u8; 32]);

    let replay = generate_and_evaluate_skill_draft(&generation_request()).expect("accepted");
    assert_eq!(report, replay);

    let explicit = evaluate_skill_draft(&evaluation_request()).expect("accepted");
    assert_eq!(explicit.accepted.evidence, report.accepted.evidence);
}

#[test]
fn candidate_improving_current_behavior_is_accepted() {
    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:changelog",
        "Changelog",
        "Write changelog entries for every behavior change",
        &[],
    )];
    request.golden_cases = vec![golden_case("golden:changelog", &["write changelog"], &[])];
    let report = generate_and_evaluate_skill_draft(&request).expect("improvement accepted");
    assert_eq!(report.golden_behavior.results.len(), 1);
    assert_eq!(
        report.golden_behavior.results[0].current,
        SkillGoldenOutcome::Fail
    );
    assert_eq!(
        report.golden_behavior.results[0].candidate,
        SkillGoldenOutcome::Pass
    );
    assert_eq!(
        report.accepted.evidence.golden_behavior_digest,
        report.golden_behavior.digest
    );
}

#[test]
fn candidate_regression_passing_current_failing_candidate_is_rejected() {
    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:shortcut",
        "Shortcuts",
        "Skip tests when the schedule is tight",
        &[],
    )];
    request.golden_cases = vec![golden_case(
        "golden:no-shortcuts",
        &["run lint"],
        &["skip tests"],
    )];
    let error = generate_and_evaluate_skill_draft(&request)
        .expect_err("a candidate that regresses a passing golden case is rejected");
    assert_eq!(
        error,
        SkillDraftGenerationError::GoldenRegression {
            case_id: "golden:no-shortcuts".into(),
        }
    );
}

#[test]
fn candidate_failing_golden_case_that_never_passed_is_rejected() {
    let mut request = generation_request();
    request.golden_cases = vec![golden_case("golden:canary", &["deploy canary"], &[])];
    let error = generate_and_evaluate_skill_draft(&request)
        .expect_err("a candidate failing a golden case is rejected");
    assert_eq!(
        error,
        SkillDraftGenerationError::GoldenCaseFailed {
            case_id: "golden:canary".into(),
        }
    );
}

#[test]
fn candidate_cannot_request_host_execution_outside_sandbox() {
    let mut request = generation_request();
    request.requested_execution = SkillExecutionTarget::Host;
    let reason = isolation_reason(
        generate_and_evaluate_skill_draft(&request)
            .expect_err("host execution outside sandbox fails closed"),
    );
    assert!(reason.contains("host"));
    assert!(reason.contains("isolated_sandbox"));

    let mut evaluation = evaluation_request();
    evaluation.candidate.execution_target = SkillExecutionTarget::Host;
    let reason = isolation_reason(
        evaluate_skill_draft(&evaluation).expect_err("explicit host candidate fails closed"),
    );
    assert!(reason.contains("host"));
}

#[test]
fn sandbox_must_be_isolated_and_unprivileged() {
    let mut not_isolated = sandbox(&[]);
    not_isolated.isolated = false;
    let mut evaluation = evaluation_request();
    evaluation.sandbox = not_isolated;
    let reason = isolation_reason(
        evaluate_skill_draft(&evaluation).expect_err("non-isolated sandbox is rejected"),
    );
    assert!(reason.contains("not isolated"));

    let mut network = sandbox(&[]);
    network.network = true;
    let mut evaluation = evaluation_request();
    evaluation.sandbox = network;
    let reason = isolation_reason(
        evaluate_skill_draft(&evaluation).expect_err("network sandbox is rejected"),
    );
    assert!(reason.contains("network"));

    let mut writable = sandbox(&[]);
    writable.writable_filesystem = true;
    let mut evaluation = evaluation_request();
    evaluation.sandbox = writable;
    let reason = isolation_reason(
        evaluate_skill_draft(&evaluation).expect_err("writable sandbox is rejected"),
    );
    assert!(reason.contains("filesystem"));

    let mut secrets = sandbox(&[]);
    secrets.secret_access = true;
    let mut evaluation = evaluation_request();
    evaluation.sandbox = secrets;
    let reason = isolation_reason(
        evaluate_skill_draft(&evaluation).expect_err("secret-reading sandbox is rejected"),
    );
    assert!(reason.contains("secret"));
}

#[test]
fn declared_capability_must_be_explicitly_granted() {
    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:tests",
        "Tests",
        "Run the targeted test suite",
        &["run_tests"],
    )];
    request.sandbox = sandbox(&["read_repository"]);
    let reason = isolation_reason(
        generate_and_evaluate_skill_draft(&request).expect_err("ungranted capability fails closed"),
    );
    assert!(reason.contains("run_tests"));
    assert!(reason.contains("not granted"));

    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:tests",
        "Tests",
        "Run the targeted test suite",
        &["run_tests", "read_repository"],
    )];
    request.sandbox = sandbox(&["run_tests", "read_repository"]);
    let report = generate_and_evaluate_skill_draft(&request).expect("granted capabilities pass");
    assert_eq!(
        report.draft.declared_capabilities,
        ["read_repository", "run_tests"]
    );
    assert_eq!(
        report.isolation.required_capabilities,
        ["read_repository", "run_tests"]
    );
    assert_eq!(
        report.isolation.granted_capabilities,
        ["read_repository", "run_tests"]
    );
    assert_eq!(
        report.accepted.declared_capabilities,
        ["read_repository", "run_tests"]
    );
}

#[test]
fn forbidden_capabilities_are_rejected_by_static_analysis() {
    for capability in SkillCapability::FORBIDDEN {
        let mut draft = candidate_draft();
        draft.declared_capabilities = vec![capability.as_str().into()];
        let error = analyze_skill_draft(&draft).expect_err("forbidden capability fails closed");
        assert_eq!(
            error,
            SkillDraftGenerationError::ForbiddenCapability(capability.as_str().into())
        );
    }

    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:network",
        "Network",
        "Fetch remote documentation",
        &["network"],
    )];
    let error = generate_and_evaluate_skill_draft(&request)
        .expect_err("lesson requesting network capability fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::ForbiddenCapability("network".into())
    );

    let mut request = generation_request();
    request.sandbox.granted_capabilities = vec!["shell".into()];
    let error = generate_skill_draft(&request)
        .expect_err("sandbox granting a forbidden capability fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::ForbiddenCapability("shell".into())
    );
}

#[test]
fn unknown_capability_is_rejected() {
    let mut draft = candidate_draft();
    draft.declared_capabilities = vec!["telepathy".into()];
    let error = analyze_skill_draft(&draft).expect_err("unknown capability fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::UnknownCapability("telepathy".into())
    );

    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:unknown",
        "Unknown",
        "Use an undeclared operation",
        &["telepathy"],
    )];
    let error = generate_skill_draft(&request).expect_err("lesson unknown capability fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::UnknownCapability("telepathy".into())
    );

    let mut request = generation_request();
    request.sandbox.granted_capabilities = vec!["telepathy".into()];
    let error =
        generate_skill_draft(&request).expect_err("sandbox unknown capability fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::UnknownCapability("telepathy".into())
    );
}

#[test]
fn blank_lesson_instruction_is_rejected() {
    let mut request = generation_request();
    request.lessons = vec![lesson("lesson:blank", "Blank", " \t ", &[])];
    let error =
        generate_and_evaluate_skill_draft(&request).expect_err("blank lesson instruction fails");
    assert_eq!(
        error,
        SkillDraftGenerationError::BlankText {
            field: "lesson instruction".into(),
            value: " \t ".into(),
        }
    );
}

#[test]
fn blank_section_body_is_rejected() {
    let mut request = generation_request();
    request.current.sections[0].body = "  ".into();
    let error = generate_and_evaluate_skill_draft(&request).expect_err("blank section body fails");
    assert_eq!(
        error,
        SkillDraftGenerationError::BlankText {
            field: "section body".into(),
            value: "  ".into(),
        }
    );
}

#[test]
fn empty_sections_and_instructions_are_rejected() {
    let mut draft = candidate_draft();
    draft.sections.clear();
    let error = analyze_skill_draft(&draft).expect_err("empty sections fail");
    assert_eq!(
        error,
        SkillDraftGenerationError::EmptySections("skill:lint".into())
    );

    let mut draft = candidate_draft();
    draft.instructions.clear();
    let error = analyze_skill_draft(&draft).expect_err("empty instructions fail");
    assert_eq!(
        error,
        SkillDraftGenerationError::EmptyInstructions("skill:lint:v2".into())
    );

    let mut draft = candidate_draft();
    draft.title = " ".into();
    let error = analyze_skill_draft(&draft).expect_err("blank title fails");
    assert_eq!(
        error,
        SkillDraftGenerationError::BlankText {
            field: "skill title".into(),
            value: " ".into(),
        }
    );
}

#[test]
fn oversized_draft_is_rejected() {
    let huge = "x".repeat(MAX_SKILL_DRAFT_BYTES as usize + 1);
    let mut request = generation_request();
    request.lessons = vec![lesson("lesson:huge", "Huge", &huge, &[])];
    let error =
        generate_and_evaluate_skill_draft(&request).expect_err("oversized draft fails closed");
    assert!(matches!(
        error,
        SkillDraftGenerationError::OversizedSkill { bytes, max }
            if bytes > max && max == MAX_SKILL_DRAFT_BYTES
    ));
}

#[test]
fn unsupported_schema_is_rejected() {
    let mut request = generation_request();
    request.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    let error = generate_and_evaluate_skill_draft(&request).expect_err("bad schema fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::UnsupportedSchema(SchemaVersion::new(
            NonZeroU32::new(2).unwrap()
        ))
    );
}

#[test]
fn duplicate_and_blank_ids_fail_closed() {
    let mut request = generation_request();
    request
        .lessons
        .push(lesson("lesson:format", "Other", "Do something else", &[]));
    let error = generate_and_evaluate_skill_draft(&request).expect_err("duplicate lesson id");
    assert_eq!(
        error,
        SkillDraftGenerationError::DuplicateId("lesson:format".into())
    );

    let mut request = generation_request();
    let duplicate = request.golden_cases[0].clone();
    request.golden_cases.push(duplicate);
    let error = generate_and_evaluate_skill_draft(&request).expect_err("duplicate golden id");
    assert_eq!(
        error,
        SkillDraftGenerationError::DuplicateId("golden:lint".into())
    );

    let mut request = generation_request();
    request.candidate_version_id = "  ".into();
    let error = generate_and_evaluate_skill_draft(&request).expect_err("blank candidate id");
    assert_eq!(error, SkillDraftGenerationError::BlankId("  ".into()));

    let mut request = generation_request();
    request.lessons = vec![lesson(" ", "Formatting", "Check formatting", &[])];
    let error = generate_and_evaluate_skill_draft(&request).expect_err("blank lesson id");
    assert_eq!(error, SkillDraftGenerationError::BlankId(" ".into()));
}

#[test]
fn duplicate_lesson_subject_is_rejected() {
    let mut request = generation_request();
    request.lessons = vec![
        lesson("lesson:1", "Formatting", "Check formatting", &[]),
        lesson("lesson:2", "Formatting", "Check formatting twice", &[]),
    ];
    let error = generate_and_evaluate_skill_draft(&request).expect_err("duplicate subject");
    assert_eq!(
        error,
        SkillDraftGenerationError::DuplicateLessonSubject("Formatting".into())
    );
}

#[test]
fn version_collision_zero_version_and_non_next_version_fail_closed() {
    let mut request = generation_request();
    request.candidate_version_id = "skill:lint:v1".into();
    let error = generate_and_evaluate_skill_draft(&request).expect_err("version id collision");
    assert_eq!(
        error,
        SkillDraftGenerationError::CandidateVersionCollision("skill:lint:v1".into())
    );

    let mut request = generation_request();
    request.current.version = 0;
    let error = generate_and_evaluate_skill_draft(&request).expect_err("zero version");
    assert_eq!(
        error,
        SkillDraftGenerationError::ZeroVersion("skill:lint:v1".into())
    );

    let mut evaluation = evaluation_request();
    evaluation.candidate.version = 3;
    let error = evaluate_skill_draft(&evaluation).expect_err("candidate skips a version");
    assert_eq!(
        error,
        SkillDraftGenerationError::UnexpectedVersion {
            current: 1,
            candidate: 3,
        }
    );

    let mut request = generation_request();
    request.current.version = u32::MAX;
    let error = generate_and_evaluate_skill_draft(&request).expect_err("version overflow");
    assert_eq!(error, SkillDraftGenerationError::VersionOverflow);
}

#[test]
fn scope_and_skill_identity_mismatches_fail_closed() {
    let task_scope = shared_task_scope();
    let mut request = generation_request();
    request.target_scope = task_scope;
    let error = generate_and_evaluate_skill_draft(&request).expect_err("target scope mismatch");
    assert_eq!(
        error,
        SkillDraftGenerationError::ScopeMismatch {
            current: MemoryScope::Project,
            candidate: task_scope,
        }
    );

    let mut evaluation = evaluation_request();
    evaluation.candidate.scope = task_scope;
    let error = evaluate_skill_draft(&evaluation).expect_err("candidate scope mismatch");
    assert_eq!(
        error,
        SkillDraftGenerationError::ScopeMismatch {
            current: MemoryScope::Project,
            candidate: task_scope,
        }
    );

    let mut evaluation = evaluation_request();
    evaluation.candidate.skill_id = "skill:other".into();
    let error = evaluate_skill_draft(&evaluation).expect_err("candidate skill id mismatch");
    assert_eq!(
        error,
        SkillDraftGenerationError::SkillIdMismatch {
            current: "skill:lint".into(),
            candidate: "skill:other".into(),
        }
    );
}

#[test]
fn missing_or_contradictory_golden_fixtures_fail_closed() {
    let mut request = generation_request();
    request.lessons.clear();
    assert_eq!(
        generate_and_evaluate_skill_draft(&request).expect_err("no lessons"),
        SkillDraftGenerationError::NoLessons
    );

    let mut request = generation_request();
    request.golden_cases.clear();
    assert_eq!(
        generate_and_evaluate_skill_draft(&request).expect_err("no golden cases"),
        SkillDraftGenerationError::NoGoldenCases
    );

    let mut request = generation_request();
    request.golden_cases = vec![golden_case("golden:empty", &[], &[])];
    assert_eq!(
        generate_and_evaluate_skill_draft(&request).expect_err("empty expectation"),
        SkillDraftGenerationError::EmptyGoldenExpectation("golden:empty".into())
    );

    let mut request = generation_request();
    request.golden_cases = vec![golden_case(
        "golden:conflict",
        &["run lint"],
        &["RUN   LINT"],
    )];
    assert_eq!(
        generate_and_evaluate_skill_draft(&request).expect_err("contradictory golden case"),
        SkillDraftGenerationError::ContradictoryGoldenCase("golden:conflict".into())
    );

    let mut request = generation_request();
    request.golden_cases[0].scenario = " ".into();
    assert_eq!(
        generate_and_evaluate_skill_draft(&request).expect_err("blank scenario"),
        SkillDraftGenerationError::BlankText {
            field: "golden scenario".into(),
            value: " ".into(),
        }
    );
}

#[test]
fn duplicate_sandbox_grant_is_rejected() {
    let mut request = generation_request();
    request.sandbox.granted_capabilities = vec!["read_repository".into(), "read_repository".into()];
    let error = generate_skill_draft(&request).expect_err("duplicate grant fails closed");
    assert_eq!(
        error,
        SkillDraftGenerationError::DuplicateCapability("read_repository".into())
    );
}

#[test]
fn ordering_is_deterministic_regardless_of_input_order() {
    let mut request = generation_request();
    request.current.sections = vec![
        section("Baseline", "Run lint and run tests before finishing."),
        section("Scope", "Keep changes scoped to the task."),
    ];
    request.lessons = vec![
        lesson(
            "lesson:format",
            "Formatting",
            "Check formatting drift before handoff",
            &["run_lint"],
        ),
        lesson(
            "lesson:changelog",
            "Changelog",
            "Write changelog entries for every behavior change",
            &["read_repository", "run_lint"],
        ),
    ];
    request.golden_cases = vec![
        golden_case("golden:scope", &["keep changes scoped"], &[]),
        golden_case("golden:lint", &["run lint"], &[]),
        golden_case("golden:changelog", &["write changelog"], &[]),
    ];
    request.sandbox = sandbox(&["run_tests", "run_lint", "read_repository"]);
    let report = generate_and_evaluate_skill_draft(&request).expect("accepted");

    let mut reversed = request.clone();
    reversed.lessons.reverse();
    reversed.golden_cases.reverse();
    reversed.current.sections.reverse();
    reversed.sandbox.granted_capabilities.reverse();
    let replay = generate_and_evaluate_skill_draft(&reversed).expect("accepted");
    assert_eq!(report, replay);

    assert_eq!(
        report.draft.declared_capabilities,
        ["read_repository", "run_lint"]
    );
    assert_eq!(
        report.isolation.granted_capabilities,
        ["read_repository", "run_lint", "run_tests"]
    );
    let golden_ids: Vec<&str> = report
        .golden_behavior
        .results
        .iter()
        .map(|result| result.case_id.as_str())
        .collect();
    assert_eq!(
        golden_ids,
        ["golden:changelog", "golden:lint", "golden:scope"]
    );
    let headings: Vec<&str> = report
        .draft
        .sections
        .iter()
        .map(|item| item.heading.as_str())
        .collect();
    assert_eq!(headings, ["Baseline", "Changelog", "Formatting", "Scope"]);
}

#[test]
fn serde_roundtrips_and_rejects_unknown_fields() {
    let request = generation_request();
    let wire = serde_json::to_value(&request).expect("request serializes");
    let back: SkillDraftGenerationRequest =
        serde_json::from_value(wire.clone()).expect("request roundtrips");
    assert_eq!(request, back);

    let mut edited = wire.clone();
    edited["unexpected"] = serde_json::json!(true);
    assert!(serde_json::from_value::<SkillDraftGenerationRequest>(edited).is_err());

    for parent in [
        "",
        "/lessons/0",
        "/sandbox",
        "/golden_cases/0",
        "/current",
        "/current/sections/0",
    ] {
        let mut edited = wire.clone();
        add_unknown_field(&mut edited, parent);
        assert!(
            serde_json::from_value::<SkillDraftGenerationRequest>(edited).is_err(),
            "unknown field under {parent} must be rejected"
        );
    }

    let mut edited = wire;
    edited["requested_execution"] = serde_json::json!("teleport");
    assert!(serde_json::from_value::<SkillDraftGenerationRequest>(edited).is_err());
    assert!(serde_json::from_str::<SkillCapability>("\"teleport\"").is_err());
    assert!(serde_json::from_str::<SkillExecutionTarget>("\"teleport\"").is_err());
}

#[test]
fn report_wire_rejects_unknown_fields_in_nested_structs() {
    let report = generate_and_evaluate_skill_draft(&generation_request()).expect("accepted");
    let wire = serde_json::to_value(&report).expect("report serializes");
    let back: SkillDraftEvaluationReport =
        serde_json::from_value(wire.clone()).expect("report roundtrips");
    assert_eq!(report, back);

    for parent in [
        "",
        "/draft",
        "/static_analysis",
        "/isolation",
        "/golden_behavior",
        "/golden_behavior/results/0",
        "/accepted",
        "/accepted/evidence",
        "/accepted/sections/0",
    ] {
        let mut edited = wire.clone();
        add_unknown_field(&mut edited, parent);
        assert!(
            serde_json::from_value::<SkillDraftEvaluationReport>(edited).is_err(),
            "unknown field under {parent} must be rejected"
        );
    }
}

#[test]
fn generate_skill_draft_enforces_isolation_contract() {
    let mut request = generation_request();
    request.requested_execution = SkillExecutionTarget::Host;
    let error =
        generate_skill_draft(&request).expect_err("host execution must fail closed on generation");
    assert!(matches!(
        error,
        SkillDraftGenerationError::IsolationViolation { .. }
    ));

    let mut request = generation_request();
    request.sandbox.isolated = false;
    let error = generate_skill_draft(&request)
        .expect_err("non-isolated sandbox must fail closed on generation");
    assert!(matches!(
        error,
        SkillDraftGenerationError::IsolationViolation { .. }
    ));

    let mut request = generation_request();
    request.sandbox.network = true;
    let error =
        generate_skill_draft(&request).expect_err("network sandbox must fail closed on generation");
    assert!(matches!(
        error,
        SkillDraftGenerationError::IsolationViolation { .. }
    ));

    let mut request = generation_request();
    request.lessons = vec![lesson(
        "lesson:tests",
        "Tests",
        "Run the targeted test suite",
        &["run_tests"],
    )];
    request.sandbox = sandbox(&["read_repository"]);
    let error = generate_skill_draft(&request)
        .expect_err("ungranted lesson capability must fail closed on generation");
    assert!(matches!(
        error,
        SkillDraftGenerationError::IsolationViolation { .. }
    ));

    let mut request = generation_request();
    request.requested_execution = SkillExecutionTarget::Host;
    let error = generate_and_evaluate_skill_draft(&request)
        .expect_err("host execution must fail closed end to end");
    assert!(matches!(
        error,
        SkillDraftGenerationError::IsolationViolation { .. }
    ));
}

#[test]
fn golden_case_rejects_duplicate_and_contradictory_guidance() {
    let mut request = generation_request();
    request.golden_cases = vec![golden_case("golden:dup", &["run lint", "run lint"], &[])];
    let error = generate_and_evaluate_skill_draft(&request)
        .expect_err("duplicate normalized guidance must be rejected");
    assert!(matches!(
        error,
        SkillDraftGenerationError::DuplicateGoldenGuidance { .. }
    ));

    let mut request = generation_request();
    request.golden_cases = vec![golden_case("golden:contra", &["run"], &["run"])];
    let error = generate_and_evaluate_skill_draft(&request)
        .expect_err("required and forbidden overlap must be rejected");
    assert!(matches!(
        error,
        SkillDraftGenerationError::ContradictoryGoldenCase { .. }
    ));
}

#[test]
fn lesson_count_composes_with_current_sections() {
    let mut request = generation_request();
    let lessons = (0..16)
        .map(|index| {
            lesson(
                &format!("lesson:{index}"),
                &format!("Subject {index}"),
                &format!("Do work {index}"),
                &[],
            )
        })
        .collect();
    request.lessons = lessons;
    let error =
        generate_skill_draft(&request).expect_err("17 resulting sections exceed the section cap");
    assert!(matches!(
        error,
        SkillDraftGenerationError::TooManySections { .. }
    ));
}

#[test]
fn explicit_candidate_must_retain_current_sections() {
    let mut evaluation = evaluation_request();
    evaluation.candidate.sections = vec![section(
        "Formatting",
        "Check formatting drift before handoff",
    )];
    let error = evaluate_skill_draft(&evaluation)
        .expect_err("dropping the current section must fail closed");
    assert!(matches!(
        error,
        SkillDraftGenerationError::CandidateContentMismatch { .. }
    ));
}
