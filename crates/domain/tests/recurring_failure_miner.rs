//! P19.09: recurring failure miner and skill-generation trigger.

use std::num::NonZeroU32;
use std::sync::OnceLock;

use arma_domain::*;

const AS_OF: i64 = 1_700_000_000_000;

fn shared_project() -> ProjectId {
    static PROJECT: OnceLock<ProjectId> = OnceLock::new();
    *PROJECT.get_or_init(ProjectId::generate)
}

fn failure(id: &str, subject: &str, message: &str) -> RecordedFailure {
    RecordedFailure {
        id: id.into(),
        project: shared_project(),
        scope: MemoryScope::Project,
        subject: subject.into(),
        message: message.into(),
        recorded_at: at(AS_OF),
    }
}

fn repeated(id: &str, subject: &str, message: &str) -> (RecordedFailure, RecordedFailure) {
    (
        failure(&format!("{id}-1"), subject, message),
        failure(&format!("{id}-2"), subject, message),
    )
}

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn variant(id: &str, subject: &str, outcome: VariantOutcome) -> FailureVariant {
    FailureVariant {
        id: id.into(),
        subject: subject.into(),
        outcome,
    }
}

fn declared_rule(id: &str, subject: &str, surface: RuleSurface) -> DeclaredRule {
    DeclaredRule {
        id: id.into(),
        subject: subject.into(),
        surface,
    }
}

fn skill(id: &str, scope: MemoryScope) -> SkillEntry {
    SkillEntry {
        id: id.into(),
        scope,
    }
}

fn request(
    failures: Vec<RecordedFailure>,
    variants: Vec<FailureVariant>,
    rules: Vec<DeclaredRule>,
    skills: Vec<SkillEntry>,
) -> RecurringFailureMinerRequest {
    RecurringFailureMinerRequest {
        schema_version: SchemaVersion::V1,
        as_of: at(AS_OF),
        failures,
        variants,
        rules,
        skills,
    }
}

#[test]
fn repeated_seeded_defect_becomes_validated_regression_fixture() {
    let (f1, f2) = repeated("f", "lint:unused", "unused import x");
    let rules = vec![declared_rule(
        "rule:unused",
        "lint:unused",
        RuleSurface::Lint,
    )];
    let variants = vec![variant("v1", "lint:unused", VariantOutcome::Reproduces)];
    let report = mine_recurring_failures(&request(vec![f1, f2], variants, rules, Vec::new()))
        .expect("mining succeeds");
    assert_eq!(report.mined.len(), 1);
    assert_eq!(report.skipped.len(), 0);
    assert_eq!(report.variants.len(), 1);
    let mined = &report.mined[0];
    assert_eq!(mined.id, "f-1");
    assert_eq!(mined.count, 2);
    assert_eq!(
        mined.rule,
        GeneratedRule::RegressionFixture {
            rule: "rule:unused".into(),
            surface: RuleSurface::Lint,
            subject: "lint:unused".into(),
            scope: MemoryScope::Project,
        }
    );
}

#[test]
fn single_speculative_failure_creates_no_rule() {
    let failures = vec![failure("f1", "test:flaky", "flaky assertion")];
    let report = mine_recurring_failures(&request(failures, Vec::new(), Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert!(report.mined.is_empty());
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].id, "f1");
    assert_eq!(
        report.skipped[0].reason,
        SkipReason::BelowRecurrenceThreshold
    );
}

#[test]
fn repeated_defect_without_unseen_reproduction_is_not_validated() {
    let (f1, f2) = repeated("f", "test:flaky", "flaky assertion");
    let failures = vec![f1, f2];
    // The unseen variant passes, so the repeat is not validated.
    let variants = vec![variant("v1", "test:flaky", VariantOutcome::Passes)];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert!(report.mined.is_empty());
    assert_eq!(report.skipped.len(), 2);
    for skipped in &report.skipped {
        assert_eq!(skipped.reason, SkipReason::NotValidated);
    }
}

#[test]
fn skill_subject_routes_to_scoped_skill_caveat() {
    let (f1, f2) = repeated("f", "skill:fmt", "skill fmt tripped");
    let failures = vec![f1, f2];
    let skills = vec![skill("skill:fmt", MemoryScope::Project)];
    let variants = vec![variant("v1", "skill:fmt", VariantOutcome::Reproduces)];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), skills))
        .expect("mining succeeds");
    assert_eq!(report.mined.len(), 1);
    assert_eq!(
        report.mined[0].rule,
        GeneratedRule::SkillCaveat {
            skill: "skill:fmt".into(),
            scope: MemoryScope::Project,
            subject: "skill:fmt".into(),
            caveat: "skill caveat: subject skill:fmt repeated as \"skill fmt tripped\" within scope project".into(),
        }
    );
}

#[test]
fn skill_scope_mismatch_fails_closed() {
    let task = RootTaskId::generate();
    let scope = MemoryScope::Task { task };
    let f1 = RecordedFailure {
        id: "f1".into(),
        project: shared_project(),
        scope,
        subject: "skill:fmt".into(),
        message: "skill fmt tripped".into(),
        recorded_at: at(AS_OF),
    };
    let f2 = RecordedFailure {
        id: "f2".into(),
        project: shared_project(),
        scope,
        subject: "skill:fmt".into(),
        message: "skill fmt tripped".into(),
        recorded_at: at(AS_OF),
    };
    let skills = vec![skill("skill:fmt", MemoryScope::Project)];
    let variants = vec![variant("v1", "skill:fmt", VariantOutcome::Reproduces)];
    let error = mine_recurring_failures(&request(vec![f1, f2], variants, Vec::new(), skills))
        .expect_err("skill scope mismatch fails closed");
    assert_eq!(
        error,
        RecurringFailureMinerError::SkillScopeMismatch {
            skill: "skill:fmt".into(),
            scope: MemoryScope::Project,
        }
    );
}

#[test]
fn unknown_subject_routes_to_actionable_diagnostic() {
    let (f1, f2) = repeated("f", "tool:unknown", "tool crashed");
    let failures = vec![f1, f2];
    let variants = vec![variant("v1", "tool:unknown", VariantOutcome::Reproduces)];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert_eq!(
        report.mined[0].rule,
        GeneratedRule::ActionableDiagnostic {
            subject: "tool:unknown".into(),
            diagnostic: "subject tool:unknown failed as \"tool crashed\"".into(),
        }
    );
}

#[test]
fn deterministic_rule_is_preferred_over_skill() {
    let (f1, f2) = repeated("f", "x", "x failed");
    let failures = vec![f1, f2];
    let rules = vec![declared_rule("rule:x", "x", RuleSurface::Test)];
    let skills = vec![skill("x", MemoryScope::Project)];
    let variants = vec![variant("v1", "x", VariantOutcome::Reproduces)];
    let report = mine_recurring_failures(&request(failures, variants, rules, skills))
        .expect("mining succeeds");
    assert_eq!(
        report.mined[0].rule,
        GeneratedRule::RegressionFixture {
            rule: "rule:x".into(),
            surface: RuleSurface::Test,
            subject: "x".into(),
            scope: MemoryScope::Project,
        }
    );
}

#[test]
fn unseen_variants_that_pass_reduce_repeat_failures() {
    let (a1, a2) = repeated("a", "lint:a", "a failed");
    let (b1, b2) = repeated("b", "lint:b", "b failed");
    let failures = vec![a1, a2, b1, b2];
    let variants = vec![
        variant("v1", "lint:a", VariantOutcome::Reproduces),
        variant("v2", "lint:b", VariantOutcome::Passes),
    ];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert_eq!(report.mined.len(), 1);
    assert_eq!(report.mined[0].subject, "lint:a");
    assert_eq!(report.mined[0].count, 2);
    assert_eq!(report.skipped.len(), 2);
    assert!(
        report
            .skipped
            .iter()
            .all(|skipped| skipped.reason == SkipReason::NotValidated)
    );
    assert_eq!(report.variants[0].id, "v1");
    assert_eq!(report.variants[1].id, "v2");
}

#[test]
fn ordering_is_deterministic_regardless_of_input_order() {
    let (b1, b2) = repeated("b", "lint:b", "b failed");
    let (a1, a2) = repeated("a", "lint:a", "a failed");
    let failures = vec![b1, b2, a1, a2];
    let variants = vec![
        variant("v1", "lint:a", VariantOutcome::Reproduces),
        variant("v2", "lint:b", VariantOutcome::Reproduces),
    ];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), Vec::new()))
        .expect("mining succeeds");
    let subjects: Vec<&str> = report
        .mined
        .iter()
        .map(|mined| mined.subject.as_str())
        .collect();
    assert_eq!(subjects, ["lint:a", "lint:b"]);
}

#[test]
fn duplicate_failure_id_is_rejected() {
    let (f1, f2) = repeated("f", "lint:a", "a failed");
    let mut f2 = f2;
    f2.id = "f-1".into();
    let error = mine_recurring_failures(&request(vec![f1, f2], Vec::new(), Vec::new(), Vec::new()))
        .expect_err("duplicate id fails closed");
    assert_eq!(error, RecurringFailureMinerError::DuplicateId("f-1".into()));
}

#[test]
fn blank_subject_is_rejected() {
    let mut failure = failure("f1", "lint:a", "a failed");
    failure.subject = " ".into();
    let error =
        mine_recurring_failures(&request(vec![failure], Vec::new(), Vec::new(), Vec::new()))
            .expect_err("blank subject fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankSubject(" ".into()));
}

#[test]
fn unsupported_schema_is_rejected() {
    let failure = failure("f1", "lint:a", "a failed");
    let mut request = request(vec![failure], Vec::new(), Vec::new(), Vec::new());
    request.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    let error = mine_recurring_failures(&request).expect_err("bad schema fails closed");
    assert_eq!(
        error,
        RecurringFailureMinerError::UnsupportedSchema(SchemaVersion::new(
            NonZeroU32::new(2).unwrap()
        ))
    );
}

#[test]
fn duplicate_rule_subject_is_rejected() {
    let (f1, f2) = repeated("f", "lint:a", "a failed");
    let rules = vec![
        declared_rule("r1", "lint:a", RuleSurface::Lint),
        declared_rule("r2", "lint:a", RuleSurface::Test),
    ];
    let variants = vec![variant("v1", "lint:a", VariantOutcome::Reproduces)];
    let error = mine_recurring_failures(&request(vec![f1, f2], variants, rules, Vec::new()))
        .expect_err("duplicate rule subject fails closed");
    assert_eq!(
        error,
        RecurringFailureMinerError::DuplicateRuleSubject("lint:a".into())
    );
}

#[test]
fn duplicate_skill_id_is_rejected() {
    let skills = vec![
        skill("s1", MemoryScope::Project),
        skill("s1", MemoryScope::Project),
    ];
    let error = mine_recurring_failures(&request(Vec::new(), Vec::new(), Vec::new(), skills))
        .expect_err("duplicate skill id fails closed");
    assert_eq!(
        error,
        RecurringFailureMinerError::DuplicateSkillId("s1".into())
    );
}

#[test]
fn serde_rejects_unknown_fields() {
    let value = serde_json::json!({
        "schema_version": 1,
        "as_of": 1700000000000i64,
        "failures": [],
        "variants": [],
        "rules": [],
        "skills": [],
        "unexpected": true,
    });
    let error = serde_json::from_value::<RecurringFailureMinerRequest>(value)
        .expect_err("unknown field is rejected");
    assert!(error.to_string().contains("unexpected"));
}

#[test]
fn skill_scope_mismatch_fails_closed_even_below_recurrence() {
    let task = RootTaskId::generate();
    let scope = MemoryScope::Task { task };
    let f1 = RecordedFailure {
        id: "f1".into(),
        project: shared_project(),
        scope,
        subject: "skill:fmt".into(),
        message: "skill fmt tripped".into(),
        recorded_at: at(AS_OF),
    };
    let skills = vec![skill("skill:fmt", MemoryScope::Project)];
    let error = mine_recurring_failures(&request(vec![f1], Vec::new(), Vec::new(), skills))
        .expect_err("skill scope mismatch fails closed");
    assert_eq!(
        error,
        RecurringFailureMinerError::SkillScopeMismatch {
            skill: "skill:fmt".into(),
            scope: MemoryScope::Project,
        }
    );
}

#[test]
fn blank_variant_id_is_rejected() {
    let variant = FailureVariant {
        id: " ".into(),
        subject: "lint:a".into(),
        outcome: VariantOutcome::Reproduces,
    };
    let error =
        mine_recurring_failures(&request(Vec::new(), vec![variant], Vec::new(), Vec::new()))
            .expect_err("blank variant id fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankId(" ".into()));
}

#[test]
fn duplicate_variant_id_is_rejected() {
    let variants = vec![
        variant("v1", "lint:a", VariantOutcome::Reproduces),
        variant("v1", "lint:a", VariantOutcome::Passes),
    ];
    let error = mine_recurring_failures(&request(Vec::new(), variants, Vec::new(), Vec::new()))
        .expect_err("duplicate variant id fails closed");
    assert_eq!(error, RecurringFailureMinerError::DuplicateId("v1".into()));
}

#[test]
fn blank_rule_id_is_rejected() {
    let rule = DeclaredRule {
        id: " ".into(),
        subject: "lint:a".into(),
        surface: RuleSurface::Lint,
    };
    let error = mine_recurring_failures(&request(Vec::new(), Vec::new(), vec![rule], Vec::new()))
        .expect_err("blank rule id fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankId(" ".into()));
}

#[test]
fn duplicate_rule_id_is_rejected() {
    let rules = vec![
        declared_rule("r1", "lint:a", RuleSurface::Lint),
        declared_rule("r1", "lint:b", RuleSurface::Test),
    ];
    let error = mine_recurring_failures(&request(Vec::new(), Vec::new(), rules, Vec::new()))
        .expect_err("duplicate rule id fails closed");
    assert_eq!(
        error,
        RecurringFailureMinerError::DuplicateRuleId("r1".into())
    );
}

#[test]
fn blank_skill_id_is_rejected() {
    let skill = SkillEntry {
        id: " ".into(),
        scope: MemoryScope::Project,
    };
    let error = mine_recurring_failures(&request(Vec::new(), Vec::new(), Vec::new(), vec![skill]))
        .expect_err("blank skill id fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankId(" ".into()));
}

#[test]
fn blank_failure_message_is_rejected() {
    let mut failure = failure("f1", "lint:a", "a failed");
    failure.message = " ".into();
    let error =
        mine_recurring_failures(&request(vec![failure], Vec::new(), Vec::new(), Vec::new()))
            .expect_err("blank failure message fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankMessage(" ".into()));
}

#[test]
fn unseen_variant_that_passes_suppresses_rule_for_subject() {
    let (f1, f2) = repeated("f", "lint:a", "a failed");
    let failures = vec![f1, f2];
    // One unseen variant reproduces, but another passing variant for the
    // same subject suppresses the rule.
    let variants = vec![
        variant("v1", "lint:a", VariantOutcome::Reproduces),
        variant("v2", "lint:a", VariantOutcome::Passes),
    ];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert!(report.mined.is_empty());
    assert_eq!(report.skipped.len(), 2);
    for skipped in &report.skipped {
        assert_eq!(skipped.reason, SkipReason::NotValidated);
    }
}

#[test]
fn blank_failure_id_is_rejected() {
    let mut failure = failure("f1", "lint:a", "a failed");
    failure.id = " ".into();
    let request = request(vec![failure], Vec::new(), Vec::new(), Vec::new());
    let error = mine_recurring_failures(&request).expect_err("blank failure id fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankId(" ".into()));
}

#[test]
fn blank_rule_subject_is_rejected() {
    let rule = DeclaredRule {
        id: "r1".into(),
        subject: " ".into(),
        surface: RuleSurface::Lint,
    };
    let error = mine_recurring_failures(&request(Vec::new(), Vec::new(), vec![rule], Vec::new()))
        .expect_err("blank rule subject fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankSubject(" ".into()));
}

#[test]
fn blank_variant_subject_is_rejected() {
    let variant = FailureVariant {
        id: "v1".into(),
        subject: " ".into(),
        outcome: VariantOutcome::Reproduces,
    };
    let error =
        mine_recurring_failures(&request(Vec::new(), vec![variant], Vec::new(), Vec::new()))
            .expect_err("blank variant subject fails closed");
    assert_eq!(error, RecurringFailureMinerError::BlankSubject(" ".into()));
}

#[test]
fn recurring_group_without_unseen_variants_is_not_validated() {
    let (f1, f2) = repeated("f", "lint:a", "a failed");
    let failures = vec![f1, f2];
    let report = mine_recurring_failures(&request(failures, Vec::new(), Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert!(report.mined.is_empty());
    assert_eq!(report.skipped.len(), 2);
    for skipped in &report.skipped {
        assert_eq!(skipped.reason, SkipReason::NotValidated);
    }
}

#[test]
fn report_wire_rejects_unknown_fields_in_nested_structs() {
    let (a1, a2) = repeated("a", "lint:a", "a failed");
    let b1 = failure("b1", "lint:b", "b failed");
    let failures = vec![a1, a2, b1];
    let variants = vec![variant("v1", "lint:a", VariantOutcome::Reproduces)];
    let report = mine_recurring_failures(&request(failures, variants, Vec::new(), Vec::new()))
        .expect("mining succeeds");
    assert_eq!(report.mined.len(), 1);
    assert_eq!(report.skipped.len(), 1);
    let wire = serde_json::to_value(&report).unwrap();
    let mut edited = wire.clone();
    edited["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<RecurringFailureMinerReport>(edited).is_err());
    let mut edited = wire.clone();
    edited["mined"][0]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<RecurringFailureMinerReport>(edited).is_err());
    let mut edited = wire.clone();
    edited["skipped"][0]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<RecurringFailureMinerReport>(edited).is_err());
    let mut edited = wire.clone();
    edited["mined"][0]["rule"]["ActionableDiagnostic"]["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<RecurringFailureMinerReport>(edited).is_err());
}
