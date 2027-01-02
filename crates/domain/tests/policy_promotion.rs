//! P19.12: staged policy promotion, rollback, audit, scheduler boundaries,
//! version pinning, and per-transform / global bypass.

use std::num::NonZeroU32;
use std::sync::OnceLock;

use arma_domain::policy_promotion::*;
use arma_domain::{
    ModelId, ModelRoute, ProviderAccountId, ProviderId, SchemaVersion, UtcTimestamp,
};

const AS_OF: i64 = 1_700_000_000_000;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn route() -> ModelRoute {
    static ACCOUNT: OnceLock<ProviderAccountId> = OnceLock::new();
    ModelRoute {
        provider_id: ProviderId("provider-a".into()),
        account_id: *ACCOUNT.get_or_init(ProviderAccountId::generate),
        model_id: ModelId("model-a".into()),
    }
}

fn scope() -> MeasuredScope {
    MeasuredScope {
        workload: "repo-maintenance".into(),
        task_class: "code_edit".into(),
        route: route(),
    }
}

fn gates() -> PromotionGates {
    PromotionGates {
        min_evidence_attempts: 4,
        min_success_rate_millionths: 900_000,
        max_recall_triggers: 1,
        min_quality_delta_millionths: -100_000,
    }
}

fn version(id: &str, sequence: u64) -> PolicyVersion {
    PolicyVersion {
        id: id.into(),
        policy_id: "routing".into(),
        sequence,
        scope: scope(),
        transforms: vec!["rank".into(), "trim".into()],
    }
}

fn event(id: &str, version: &str, to: PolicyStage, sequence: u64) -> PromotionEvent {
    PromotionEvent {
        id: id.into(),
        version: version.into(),
        to,
        sequence,
        reason: format!("{id} requested"),
    }
}

fn observation(
    id: &str,
    version: &str,
    kind: ObservationKind,
    sequence: u64,
) -> PromotionObservation {
    PromotionObservation {
        id: id.into(),
        version: version.into(),
        kind,
        sequence,
        attempts: 10,
        successes: 10,
        recall_triggers: 0,
        acceptance_fact_present: true,
        quality_delta_millionths: 0,
    }
}

fn attempt(id: &str, sequence: u64) -> PolicyAttempt {
    PolicyAttempt {
        id: id.into(),
        policy_id: "routing".into(),
        sequence,
        scope: scope(),
    }
}

fn bypass(id: &str, version: &str, transform: Option<&str>, sequence: u64) -> PolicyBypass {
    PolicyBypass {
        id: id.into(),
        version: version.into(),
        sequence,
        transform: transform.map(Into::into),
        reason: format!("{id} bypass"),
    }
}

fn edit(id: &str, version: &str, field: PolicyField) -> LearnerEdit {
    LearnerEdit {
        id: id.into(),
        version: version.into(),
        field,
        proposed_value: "new-value".into(),
    }
}

fn request(
    versions: Vec<PolicyVersion>,
    events: Vec<PromotionEvent>,
    observations: Vec<PromotionObservation>,
    attempts: Vec<PolicyAttempt>,
    bypasses: Vec<PolicyBypass>,
    edits: Vec<LearnerEdit>,
) -> PolicyPromotionRequest {
    PolicyPromotionRequest {
        schema_version: SchemaVersion::V1,
        as_of: at(AS_OF),
        gates: gates(),
        versions,
        events,
        observations,
        attempts,
        bypasses,
        edits,
    }
}

/// Passing evidence and events that promote `version` to Active, starting
/// at `base`: validation at `base`, transitions at `base + 1..=base + 2`,
/// canary evidence at `base + 3`, activation at `base + 4`.
fn promote_to_active(
    version: &str,
    prefix: &str,
    base: u64,
    events: &mut Vec<PromotionEvent>,
    observations: &mut Vec<PromotionObservation>,
) {
    observations.push(observation(
        &format!("{prefix}-validation"),
        version,
        ObservationKind::Validation,
        base,
    ));
    events.push(event(
        &format!("{prefix}-validated"),
        version,
        PolicyStage::Validated,
        base + 1,
    ));
    events.push(event(
        &format!("{prefix}-canary"),
        version,
        PolicyStage::Canary,
        base + 2,
    ));
    observations.push(observation(
        &format!("{prefix}-canary-ok"),
        version,
        ObservationKind::Canary,
        base + 3,
    ));
    events.push(event(
        &format!("{prefix}-active"),
        version,
        PolicyStage::Active,
        base + 4,
    ));
}

/// Two versions of the same policy and scope: v1 is active from sequence 5,
/// v2 is active from sequence 14.
fn two_active_versions() -> (
    Vec<PolicyVersion>,
    Vec<PromotionEvent>,
    Vec<PromotionObservation>,
) {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    promote_to_active("v2", "v2", 10, &mut events, &mut observations);
    (
        vec![version("v1", 1), version("v2", 2)],
        events,
        observations,
    )
}

fn version_report<'a>(report: &'a PolicyPromotionReport, id: &str) -> &'a VersionReport {
    report
        .versions
        .iter()
        .find(|version| version.id == id)
        .expect("version report exists")
}

fn attempt_resolution<'a>(report: &'a PolicyPromotionReport, id: &str) -> &'a AttemptResolution {
    report
        .attempts
        .iter()
        .find(|attempt| attempt.id == id)
        .expect("attempt resolution exists")
}

#[test]
fn stage_progression_reaches_active_with_ordered_audit() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect("promotion succeeds");

    assert_eq!(report.versions[0].final_stage, PolicyStage::Active);
    assert_eq!(report.versions[0].activated_at, Some(5));
    assert_eq!(report.versions[0].rollback_reason, None);
    assert!(!report.fail_closed);
    let transitions: Vec<&AuditEntry> = report
        .audit
        .iter()
        .filter(|entry| entry.action == AuditAction::Transition)
        .collect();
    assert_eq!(transitions.len(), 3);
    let stages: Vec<(Option<PolicyStage>, Option<PolicyStage>)> = transitions
        .iter()
        .map(|entry| (entry.from, entry.to))
        .collect();
    assert_eq!(
        stages,
        [
            (Some(PolicyStage::Candidate), Some(PolicyStage::Validated)),
            (Some(PolicyStage::Validated), Some(PolicyStage::Canary)),
            (Some(PolicyStage::Canary), Some(PolicyStage::Active)),
        ]
    );
    let sequences: Vec<u64> = report.audit.iter().map(|entry| entry.sequence).collect();
    assert_eq!(sequences, [2, 3, 5]);
    assert!(
        report
            .audit
            .iter()
            .all(|entry| entry.version.as_deref() == Some("v1"))
    );
    assert_eq!(report.audit[0].reason, "v1-validated requested");
}

#[test]
fn skipping_a_stage_is_rejected() {
    let events = vec![event("e1", "v1", PolicyStage::Canary, 1)];
    let error = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("skipping validated fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::IllegalTransition {
            version: "v1".into(),
            from: PolicyStage::Candidate,
            to: PolicyStage::Canary,
        }
    );
}

#[test]
fn promotion_without_evidence_is_rejected() {
    let events = vec![event("e1", "v1", PolicyStage::Validated, 2)];
    let error = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("missing validation evidence fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::MissingEvidence {
            version: "v1".into(),
            stage: PolicyStage::Validated,
        }
    );
}

#[test]
fn bad_candidate_failing_validation_rolls_back_automatically() {
    let mut failing = observation("validation", "v1", ObservationKind::Validation, 1);
    failing.successes = 5;
    let events = vec![event("e1", "v1", PolicyStage::Validated, 2)];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        vec![failing],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect("bad candidate is reported, not an error");

    let version = version_report(&report, "v1");
    assert_eq!(version.final_stage, PolicyStage::RolledBack);
    assert_eq!(version.activated_at, None);
    assert!(
        version
            .rollback_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("success_below_floor"))
    );
    assert!(report.fail_closed);
    assert_eq!(
        report.observations[0].verdict,
        ObservationVerdict::SuccessBelowFloor
    );
    let actions: Vec<(u64, AuditAction)> = report
        .audit
        .iter()
        .map(|entry| (entry.sequence, entry.action))
        .collect();
    assert_eq!(
        actions,
        [
            (1, AuditAction::Rollback),
            (2, AuditAction::PromotionDenied),
        ]
    );
    assert_eq!(report.audit[0].from, Some(PolicyStage::Candidate));
    assert_eq!(report.audit[0].to, Some(PolicyStage::RolledBack));
    assert_eq!(report.audit[1].version.as_deref(), Some("v1"));
}

#[test]
fn insufficient_canary_evidence_denies_activation_and_rolls_back() {
    let validation = observation("validation", "v1", ObservationKind::Validation, 1);
    let mut canary = observation("canary", "v1", ObservationKind::Canary, 4);
    canary.attempts = 2;
    canary.successes = 2;
    let events = vec![
        event("e1", "v1", PolicyStage::Validated, 2),
        event("e2", "v1", PolicyStage::Canary, 3),
        event("e3", "v1", PolicyStage::Active, 5),
    ];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        vec![validation, canary],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect("insufficient evidence denies activation");

    assert_eq!(
        version_report(&report, "v1").final_stage,
        PolicyStage::RolledBack
    );
    assert_eq!(
        report.observations[1].verdict,
        ObservationVerdict::InsufficientEvidence
    );
    let tail: Vec<AuditAction> = report.audit[report.audit.len() - 2..]
        .iter()
        .map(|entry| entry.action)
        .collect();
    assert_eq!(tail, [AuditAction::PromotionDenied, AuditAction::Rollback]);
    assert!(report.fail_closed);
}

#[test]
fn canary_failure_rolls_back_and_restores_prior_active_version() {
    let (versions, events, mut observations) = two_active_versions();
    let mut drift = observation("monitor-drift", "v2", ObservationKind::Monitoring, 20);
    drift.quality_delta_millionths = -500_000;
    observations.push(drift);
    let attempts = vec![attempt("running", 19), attempt("after", 21)];
    let report = promote_policies(&request(
        versions,
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("rollback succeeds");

    assert_eq!(
        version_report(&report, "v2").final_stage,
        PolicyStage::RolledBack
    );
    assert_eq!(
        version_report(&report, "v1").final_stage,
        PolicyStage::Active
    );
    assert!(!report.fail_closed);

    let running = attempt_resolution(&report, "running");
    assert_eq!(running.pinned_version.as_deref(), Some("v2"));
    assert_eq!(running.source, AttemptPolicySource::Active);
    assert!(running.retained_after_rollback);

    let after = attempt_resolution(&report, "after");
    assert_eq!(after.pinned_version.as_deref(), Some("v1"));
    assert_eq!(after.source, AttemptPolicySource::Active);
    assert!(!after.retained_after_rollback);

    let rollback = report
        .audit
        .iter()
        .find(|entry| entry.action == AuditAction::Rollback)
        .expect("rollback is audited");
    assert_eq!(rollback.sequence, 20);
    assert_eq!(rollback.version.as_deref(), Some("v2"));
    assert_eq!(rollback.from, Some(PolicyStage::Active));
    assert_eq!(rollback.to, Some(PolicyStage::RolledBack));
    assert!(rollback.reason.contains("quality_drift"));
}

#[test]
fn running_attempts_retain_pinned_version_across_later_promotion() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    promote_to_active("v2", "v2", 10, &mut events, &mut observations);
    let versions = vec![version("v1", 1), version("v2", 2)];
    let attempts = vec![attempt("mid-run", 6), attempt("next-run", 15)];
    let report = promote_policies(&request(
        versions,
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("promotion succeeds");

    let mid = attempt_resolution(&report, "mid-run");
    assert_eq!(mid.pinned_version.as_deref(), Some("v1"));
    assert_eq!(mid.source, AttemptPolicySource::Active);
    assert!(!mid.retained_after_rollback);

    let next = attempt_resolution(&report, "next-run");
    assert_eq!(next.pinned_version.as_deref(), Some("v2"));
    assert_eq!(next.source, AttemptPolicySource::Active);
}

#[test]
fn attempt_before_any_activation_uses_verified_default() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 5, &mut events, &mut observations);
    let attempts = vec![attempt("too-early", 4), attempt("at-boundary", 9)];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("promotion succeeds");

    let early = attempt_resolution(&report, "too-early");
    assert_eq!(early.pinned_version, None);
    assert_eq!(early.source, AttemptPolicySource::VerifiedDefault);

    let boundary = attempt_resolution(&report, "at-boundary");
    assert_eq!(boundary.pinned_version.as_deref(), Some("v1"));
    assert_eq!(boundary.source, AttemptPolicySource::Active);
}

#[test]
fn scope_eligibility_requires_matching_workload_task_class_and_route() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);

    let mut other_workload = attempt("other-workload", 7);
    other_workload.scope.workload = "release-notes".into();
    let mut other_task_class = attempt("other-task", 8);
    other_task_class.scope.task_class = "doc_edit".into();
    let mut other_route = attempt("other-route", 9);
    other_route.scope.route = ModelRoute {
        provider_id: ProviderId("provider-a".into()),
        account_id: route().account_id,
        model_id: ModelId("model-b".into()),
    };
    let attempts = vec![
        attempt("matching", 6),
        other_workload,
        other_task_class,
        other_route,
    ];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("promotion succeeds");

    let matching = attempt_resolution(&report, "matching");
    assert_eq!(matching.pinned_version.as_deref(), Some("v1"));
    for id in ["other-workload", "other-task", "other-route"] {
        let resolution = attempt_resolution(&report, id);
        assert_eq!(resolution.pinned_version, None, "{id} is out of scope");
        assert_eq!(resolution.source, AttemptPolicySource::VerifiedDefault);
    }
}

#[test]
fn protected_policy_field_cannot_be_edited_by_learner() {
    for field in PolicyField::PROTECTED {
        assert!(field.protected());
        let error = promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![edit("edit-1", "v1", field)],
        ))
        .expect_err("protected edit fails closed");
        assert_eq!(
            error,
            PolicyPromotionError::ProtectedFieldEdit {
                edit: "edit-1".into(),
                field,
            }
        );
    }
    assert!(
        !PolicyField::RetrievalHint.protected()
            && !PolicyField::LessonStatement.protected()
            && !PolicyField::TransformWeight.protected()
    );
    assert_eq!(
        std::any::TypeId::of::<arma_domain::PolicyField>(),
        std::any::TypeId::of::<arma_domain::policy_promotion::PolicyField>()
    );
}

#[test]
fn learnable_field_edits_are_accepted_and_recorded() {
    let edits = vec![
        edit("edit-b", "v1", PolicyField::RetrievalHint),
        edit("edit-a", "v1", PolicyField::LessonStatement),
    ];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        edits,
    ))
    .expect("learnable edits are accepted");
    assert_eq!(report.accepted_edits, ["edit-a", "edit-b"]);
}

#[test]
fn per_transform_bypass_disables_one_transform_for_later_attempts() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    let bypasses = vec![bypass("b1", "v1", Some("trim"), 6)];
    let attempts = vec![attempt("before", 5), attempt("after", 7)];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        attempts,
        bypasses,
        Vec::new(),
    ))
    .expect("bypass succeeds");

    let before = attempt_resolution(&report, "before");
    assert_eq!(before.pinned_version.as_deref(), Some("v1"));
    assert_eq!(before.bypass, None);

    let after = attempt_resolution(&report, "after");
    assert_eq!(after.pinned_version.as_deref(), Some("v1"));
    let applied = after.bypass.as_ref().expect("bypass applied");
    assert_eq!(applied.bypasses, ["b1"]);
    assert!(!applied.all_transforms);
    assert_eq!(applied.disabled_transforms, ["trim"]);

    let audit = report
        .audit
        .iter()
        .find(|entry| entry.action == AuditAction::Bypass)
        .expect("bypass is audited");
    assert_eq!(audit.sequence, 6);
    assert_eq!(audit.version.as_deref(), Some("v1"));
    assert!(audit.reason.contains("trim"));
}

#[test]
fn global_bypass_disables_all_transforms_for_later_attempts() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    let bypasses = vec![bypass("b-all", "v1", None, 6)];
    let attempts = vec![attempt("before", 5), attempt("after", 7)];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        attempts,
        bypasses,
        Vec::new(),
    ))
    .expect("global bypass succeeds");

    assert_eq!(attempt_resolution(&report, "before").bypass, None);
    let applied = attempt_resolution(&report, "after")
        .bypass
        .clone()
        .expect("bypass applied");
    assert_eq!(applied.bypasses, ["b-all"]);
    assert!(applied.all_transforms);
    assert!(applied.disabled_transforms.is_empty());
    assert!(
        report
            .audit
            .iter()
            .any(|entry| entry.action == AuditAction::Bypass && entry.reason.contains("all"))
    );
}

#[test]
fn per_transform_bypasses_accumulate_in_sequence_order() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    let bypasses = vec![
        bypass("b2", "v1", Some("rank"), 8),
        bypass("b1", "v1", Some("trim"), 6),
    ];
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        vec![attempt("after", 9)],
        bypasses,
        Vec::new(),
    ))
    .expect("bypasses succeed");

    let applied = attempt_resolution(&report, "after")
        .bypass
        .clone()
        .expect("bypasses applied");
    assert_eq!(applied.bypasses, ["b1", "b2"]);
    assert!(!applied.all_transforms);
    assert_eq!(applied.disabled_transforms, ["rank", "trim"]);
}

#[test]
fn bypass_of_undeclared_transform_and_unknown_references_are_rejected() {
    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![bypass("b1", "v1", Some("missing"), 1)],
        Vec::new(),
    ))
    .expect_err("undeclared transform fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::UnknownTransform {
            version: "v1".into(),
            transform: "missing".into(),
        }
    );

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        vec![event("e1", "ghost", PolicyStage::Validated, 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("event for unknown version fails closed");
    assert_eq!(error, PolicyPromotionError::UnknownVersion("ghost".into()));

    let mut unknown_policy = attempt("a1", 2);
    unknown_policy.policy_id = "ghost-policy".into();
    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        vec![unknown_policy],
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("attempt for unknown policy fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::UnknownPolicy("ghost-policy".into())
    );

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        vec![observation("o1", "ghost", ObservationKind::Canary, 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("observation for unknown version fails closed");
    assert_eq!(error, PolicyPromotionError::UnknownVersion("ghost".into()));

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![bypass("b1", "ghost", None, 1)],
        Vec::new(),
    ))
    .expect_err("bypass for unknown version fails closed");
    assert_eq!(error, PolicyPromotionError::UnknownVersion("ghost".into()));

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![edit("e1", "ghost", PolicyField::OutputStyle)],
    ))
    .expect_err("edit for unknown version fails closed");
    assert_eq!(error, PolicyPromotionError::UnknownVersion("ghost".into()));
}

#[test]
fn simulated_model_drift_rolls_back_at_safe_boundary_and_restores_prior() {
    let (versions, events, mut observations) = two_active_versions();
    let degraded = simulate_degradation(DegradationKind::ModelDrift, "drift", "v2", 20, &gates());
    let verdict = observation_verdict(&gates(), &degraded);
    assert_eq!(verdict, ObservationVerdict::QualityDrift);
    assert_eq!(verdict.as_str(), "quality_drift");
    observations.push(degraded);
    let attempts = vec![attempt("running", 19), attempt("next", 21)];
    let report = promote_policies(&request(
        versions,
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("drift rollback succeeds");

    assert_eq!(
        version_report(&report, "v2").final_stage,
        PolicyStage::RolledBack
    );
    let running = attempt_resolution(&report, "running");
    assert_eq!(running.pinned_version.as_deref(), Some("v2"));
    assert!(running.retained_after_rollback);
    let next = attempt_resolution(&report, "next");
    assert_eq!(next.pinned_version.as_deref(), Some("v1"));
    assert_eq!(next.source, AttemptPolicySource::Active);
}

#[test]
fn simulated_lost_acceptance_fact_rolls_back_at_safe_boundary() {
    let (versions, events, mut observations) = two_active_versions();
    let degraded = simulate_degradation(
        DegradationKind::LostAcceptanceFact,
        "lost-fact",
        "v2",
        20,
        &gates(),
    );
    let verdict = observation_verdict(&gates(), &degraded);
    assert_eq!(verdict, ObservationVerdict::LostAcceptanceFact);
    observations.push(degraded);
    let attempts = vec![attempt("running", 19), attempt("next", 21)];
    let report = promote_policies(&request(
        versions,
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("lost fact rollback succeeds");

    assert_eq!(
        version_report(&report, "v2").final_stage,
        PolicyStage::RolledBack
    );
    assert_eq!(
        version_report(&report, "v1").final_stage,
        PolicyStage::Active
    );
    let running = attempt_resolution(&report, "running");
    assert_eq!(running.pinned_version.as_deref(), Some("v2"));
    assert!(running.retained_after_rollback);
    assert_eq!(
        attempt_resolution(&report, "next")
            .pinned_version
            .as_deref(),
        Some("v1")
    );
    assert!(!report.fail_closed);
}

#[test]
fn simulated_recall_surge_stops_policy_and_restores_verified_context() {
    let (versions, events, mut observations) = two_active_versions();
    let degraded = simulate_degradation(DegradationKind::RecallSurge, "surge", "v2", 20, &gates());
    let verdict = observation_verdict(&gates(), &degraded);
    assert_eq!(verdict, ObservationVerdict::RecallSurge);
    observations.push(degraded);
    let attempts = vec![
        attempt("running", 19),
        attempt("next", 21),
        attempt("later", 22),
    ];
    let report = promote_policies(&request(
        versions,
        events,
        observations,
        attempts,
        Vec::new(),
        Vec::new(),
    ))
    .expect("recall surge rollback succeeds");

    assert_eq!(
        version_report(&report, "v2").final_stage,
        PolicyStage::RolledBack
    );
    let rollback = report
        .audit
        .iter()
        .find(|entry| entry.action == AuditAction::Rollback)
        .expect("rollback is audited");
    assert!(rollback.reason.contains("recall_surge"));
    assert_eq!(rollback.sequence, 20);
    let running = attempt_resolution(&report, "running");
    assert_eq!(running.pinned_version.as_deref(), Some("v2"));
    assert!(running.retained_after_rollback);
    for id in ["next", "later"] {
        let resolution = attempt_resolution(&report, id);
        assert_eq!(resolution.pinned_version.as_deref(), Some("v1"));
        assert_eq!(resolution.source, AttemptPolicySource::Active);
    }
}

#[test]
fn audit_trail_is_append_only_and_ordered_across_actors() {
    let (versions, mut events, mut observations) = two_active_versions();
    let mut drift = observation("monitor-drift", "v2", ObservationKind::Monitoring, 20);
    drift.acceptance_fact_present = false;
    observations.push(drift);
    events.push(event("noop-extra", "v1", PolicyStage::Validated, 21));
    // v1 is already active at 21, so this event is an illegal skip back.
    let error = promote_policies(&request(
        versions.clone(),
        events.clone(),
        observations.clone(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("active version cannot move back to validated");
    assert_eq!(
        error,
        PolicyPromotionError::IllegalTransition {
            version: "v1".into(),
            from: PolicyStage::Active,
            to: PolicyStage::Validated,
        }
    );

    events.pop();
    let bypasses = vec![bypass("b1", "v1", Some("rank"), 7)];
    let report = promote_policies(&request(
        versions,
        events,
        observations,
        Vec::new(),
        bypasses,
        Vec::new(),
    ))
    .expect("mixed audit succeeds");

    let actions: Vec<(u64, AuditAction)> = report
        .audit
        .iter()
        .map(|entry| (entry.sequence, entry.action))
        .collect();
    assert_eq!(
        actions,
        [
            (2, AuditAction::Transition),
            (3, AuditAction::Transition),
            (5, AuditAction::Transition),
            (7, AuditAction::Bypass),
            (11, AuditAction::Transition),
            (12, AuditAction::Transition),
            (14, AuditAction::Transition),
            (20, AuditAction::Rollback),
        ]
    );
    let sequences: Vec<u64> = report.audit.iter().map(|entry| entry.sequence).collect();
    assert!(sequences.windows(2).all(|pair| pair[0] <= pair[1]));
    assert_eq!(
        report.observations[4].verdict,
        ObservationVerdict::LostAcceptanceFact
    );
}

#[test]
fn explicit_rollback_retires_version_and_blocks_repromotion() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    events.push(event("rollback", "v1", PolicyStage::RolledBack, 6));
    events.push(event("reactivate", "v1", PolicyStage::Active, 7));
    events.push(event("retire", "v1", PolicyStage::Retired, 8));
    let report = promote_policies(&request(
        vec![version("v1", 1)],
        events,
        observations,
        vec![attempt("after-rollback", 7)],
        Vec::new(),
        Vec::new(),
    ))
    .expect("explicit rollback and retirement succeed");

    let version = version_report(&report, "v1");
    assert_eq!(version.final_stage, PolicyStage::Retired);
    assert_eq!(
        version.rollback_reason.as_deref(),
        Some("rollback requested")
    );
    assert!(report.fail_closed);
    let actions: Vec<(u64, AuditAction)> = report
        .audit
        .iter()
        .map(|entry| (entry.sequence, entry.action))
        .collect();
    assert_eq!(
        actions,
        [
            (2, AuditAction::Transition),
            (3, AuditAction::Transition),
            (5, AuditAction::Transition),
            (6, AuditAction::ExplicitRollback),
            (7, AuditAction::PromotionDenied),
            (8, AuditAction::Retired),
        ]
    );
    assert_eq!(
        attempt_resolution(&report, "after-rollback").source,
        AttemptPolicySource::VerifiedDefault
    );
}

#[test]
fn unsupported_schema_and_empty_versions_are_rejected() {
    let mut request = request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    request.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        promote_policies(&request).expect_err("schema v2 fails closed"),
        PolicyPromotionError::UnsupportedSchema(SchemaVersion::new(NonZeroU32::new(2).unwrap()))
    );

    let empty = bare_request(Vec::new());
    assert_eq!(
        promote_policies(&empty).expect_err("no versions fails closed"),
        PolicyPromotionError::NoVersions
    );
}

fn bare_request(versions: Vec<PolicyVersion>) -> PolicyPromotionRequest {
    request(
        versions,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

#[test]
fn blank_fields_are_rejected() {
    let mut blank_id = version("v1", 1);
    blank_id.id = " ".into();
    assert_eq!(
        promote_policies(&request(
            vec![blank_id],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("blank version id fails closed"),
        PolicyPromotionError::BlankField {
            field: "version.id"
        }
    );

    let mut blank_policy = version("v1", 1);
    blank_policy.policy_id = "  ".into();
    assert_eq!(
        promote_policies(&request(
            vec![blank_policy],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("blank policy id fails closed"),
        PolicyPromotionError::BlankField {
            field: "version.policy_id"
        }
    );

    let mut blank_workload = version("v1", 1);
    blank_workload.scope.workload = " ".into();
    assert_eq!(
        promote_policies(&request(
            vec![blank_workload],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("blank workload fails closed"),
        PolicyPromotionError::BlankField {
            field: "version.scope"
        }
    );

    let mut blank_route = version("v1", 1);
    blank_route.scope.route.model_id = ModelId(" ".into());
    assert_eq!(
        promote_policies(&request(
            vec![blank_route],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("blank route fails closed"),
        PolicyPromotionError::BlankField {
            field: "version.scope"
        }
    );

    let mut blank_reason = event("e1", "v1", PolicyStage::Validated, 1);
    blank_reason.reason = " ".into();
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            vec![blank_reason],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("blank event reason fails closed"),
        PolicyPromotionError::BlankField {
            field: "event.reason"
        }
    );

    let mut blank_transform = bypass("b1", "v1", Some("rank"), 1);
    blank_transform.transform = Some(" ".into());
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![blank_transform],
            Vec::new()
        ))
        .expect_err("blank bypass transform fails closed"),
        PolicyPromotionError::BlankField {
            field: "bypass.transform"
        }
    );

    let mut blank_value = edit("e1", "v1", PolicyField::OutputStyle);
    blank_value.proposed_value = " ".into();
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![blank_value]
        ))
        .expect_err("blank edit value fails closed"),
        PolicyPromotionError::BlankField {
            field: "edit.proposed_value"
        }
    );
}

#[test]
fn duplicate_identifiers_and_bypass_conflicts_are_rejected() {
    let duplicate_version = promote_policies(&request(
        vec![version("v1", 1), version("v1", 2)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("duplicate version fails closed");
    assert_eq!(
        duplicate_version,
        PolicyPromotionError::DuplicateVersion("v1".into())
    );

    let duplicate_sequence = promote_policies(&request(
        vec![version("v1", 1), version("v2", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("duplicate version sequence fails closed");
    assert_eq!(
        duplicate_sequence,
        PolicyPromotionError::DuplicateVersionSequence {
            policy: "routing".into(),
            sequence: 1,
        }
    );

    let mut duplicate_transform = version("v1", 1);
    duplicate_transform.transforms = vec!["rank".into(), "rank".into()];
    let error = promote_policies(&request(
        vec![duplicate_transform],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("duplicate transform fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::DuplicateTransform {
            version: "v1".into(),
            transform: "rank".into(),
        }
    );

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        vec![
            event("e1", "v1", PolicyStage::Validated, 2),
            event("e1", "v1", PolicyStage::Canary, 3),
        ],
        vec![observation("val", "v1", ObservationKind::Validation, 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("duplicate event fails closed");
    assert_eq!(error, PolicyPromotionError::DuplicateEvent("e1".into()));

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        vec![
            observation("o1", "v1", ObservationKind::Validation, 1),
            observation("o1", "v1", ObservationKind::Canary, 2),
        ],
        Vec::new(),
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("duplicate observation fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::DuplicateObservation("o1".into())
    );

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        vec![attempt("a1", 1), attempt("a1", 2)],
        Vec::new(),
        Vec::new(),
    ))
    .expect_err("duplicate attempt fails closed");
    assert_eq!(error, PolicyPromotionError::DuplicateAttempt("a1".into()));

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![
            bypass("b1", "v1", Some("rank"), 1),
            bypass("b1", "v1", Some("trim"), 2),
        ],
        Vec::new(),
    ))
    .expect_err("duplicate bypass id fails closed");
    assert_eq!(error, PolicyPromotionError::DuplicateBypass("b1".into()));

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![
            bypass("b1", "v1", Some("rank"), 1),
            bypass("b2", "v1", Some("rank"), 2),
        ],
        Vec::new(),
    ))
    .expect_err("conflicting bypass fails closed");
    assert_eq!(
        error,
        PolicyPromotionError::ConflictingBypass {
            version: "v1".into(),
            transform: Some("rank".into()),
        }
    );

    let error = promote_policies(&request(
        vec![version("v1", 1)],
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        vec![
            edit("e1", "v1", PolicyField::OutputStyle),
            edit("e1", "v1", PolicyField::RoutingHint),
        ],
    ))
    .expect_err("duplicate edit fails closed");
    assert_eq!(error, PolicyPromotionError::DuplicateEdit("e1".into()));
}

#[test]
fn zero_sequences_invalid_observations_and_gates_are_rejected() {
    let mut zero_version = version("v1", 1);
    zero_version.sequence = 0;
    assert_eq!(
        promote_policies(&request(
            vec![zero_version],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("zero version sequence fails closed"),
        PolicyPromotionError::ZeroSequence {
            field: "version.sequence",
        }
    );

    let mut zero_event = event("e1", "v1", PolicyStage::Validated, 1);
    zero_event.sequence = 0;
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            vec![zero_event],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("zero event sequence fails closed"),
        PolicyPromotionError::ZeroSequence {
            field: "event.sequence",
        }
    );

    let mut zero_observation = observation("o1", "v1", ObservationKind::Validation, 1);
    zero_observation.sequence = 0;
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            vec![zero_observation],
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("zero observation sequence fails closed"),
        PolicyPromotionError::ZeroSequence {
            field: "observation.sequence",
        }
    );

    let mut zero_attempt = attempt("a1", 1);
    zero_attempt.sequence = 0;
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            Vec::new(),
            vec![zero_attempt],
            Vec::new(),
            Vec::new()
        ))
        .expect_err("zero attempt sequence fails closed"),
        PolicyPromotionError::ZeroSequence {
            field: "attempt.sequence",
        }
    );

    let mut zero_bypass = bypass("b1", "v1", None, 1);
    zero_bypass.sequence = 0;
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![zero_bypass],
            Vec::new()
        ))
        .expect_err("zero bypass sequence fails closed"),
        PolicyPromotionError::ZeroSequence {
            field: "bypass.sequence",
        }
    );

    let mut empty = observation("o1", "v1", ObservationKind::Validation, 1);
    empty.attempts = 0;
    empty.successes = 0;
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            vec![empty],
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("zero-attempt observation fails closed"),
        PolicyPromotionError::InvalidObservation {
            id: "o1".into(),
            reason: "attempts is zero",
        }
    );

    let mut impossible = observation("o1", "v1", ObservationKind::Validation, 1);
    impossible.successes = 11;
    assert_eq!(
        promote_policies(&request(
            vec![version("v1", 1)],
            Vec::new(),
            vec![impossible],
            Vec::new(),
            Vec::new(),
            Vec::new()
        ))
        .expect_err("impossible successes fail closed"),
        PolicyPromotionError::InvalidObservation {
            id: "o1".into(),
            reason: "successes exceed attempts",
        }
    );

    let mut zero_attempts_gate = bare_request(vec![version("v1", 1)]);
    zero_attempts_gate.gates.min_evidence_attempts = 0;
    assert_eq!(
        promote_policies(&zero_attempts_gate).expect_err("zero attempts gate fails closed"),
        PolicyPromotionError::InvalidGate {
            field: "gates.min_evidence_attempts",
        }
    );

    let mut zero_rate_gate = bare_request(vec![version("v1", 1)]);
    zero_rate_gate.gates.min_success_rate_millionths = 0;
    assert_eq!(
        promote_policies(&zero_rate_gate).expect_err("zero rate gate fails closed"),
        PolicyPromotionError::InvalidGate {
            field: "gates.min_success_rate_millionths",
        }
    );

    let mut wild_delta_gate = bare_request(vec![version("v1", 1)]);
    wild_delta_gate.gates.min_quality_delta_millionths = 2_000_000;
    assert_eq!(
        promote_policies(&wild_delta_gate).expect_err("out-of-range delta gate fails closed"),
        PolicyPromotionError::InvalidGate {
            field: "gates.min_quality_delta_millionths",
        }
    );
}

#[test]
fn observation_verdict_prefers_hard_failures_and_checks_the_floor() {
    let mut lost_fact =
        simulate_degradation(DegradationKind::LostAcceptanceFact, "o", "v1", 1, &gates());
    lost_fact.recall_triggers = 99;
    assert_eq!(
        observation_verdict(&gates(), &lost_fact),
        ObservationVerdict::LostAcceptanceFact
    );

    let mut at_floor = observation("o1", "v1", ObservationKind::Validation, 1);
    at_floor.successes = 9;
    assert_eq!(
        observation_verdict(&gates(), &at_floor),
        ObservationVerdict::Pass
    );
    assert!(ObservationVerdict::Pass.promotable());
    assert!(!ObservationVerdict::QualityDrift.promotable());
    assert!(ObservationVerdict::QualityDrift.failed());
    assert!(!ObservationVerdict::InsufficientEvidence.failed());
}

#[test]
fn serde_rejects_unknown_fields_and_uses_snake_case_wire_names() {
    let input = request(
        vec![version("v1", 1)],
        vec![event("e1", "v1", PolicyStage::Validated, 2)],
        vec![observation("val", "v1", ObservationKind::Validation, 1)],
        vec![attempt("a1", 3)],
        Vec::new(),
        Vec::new(),
    );
    let report = promote_policies(&input).expect("promotion succeeds");

    let mut request_wire = serde_json::to_value(&input).unwrap();
    request_wire["unexpected"] = serde_json::json!(true);
    assert!(
        serde_json::from_value::<PolicyPromotionRequest>(request_wire).is_err(),
        "request rejects unknown fields"
    );

    let wire = serde_json::to_value(&report).unwrap();
    assert_eq!(wire["versions"][0]["final_stage"], "validated");
    assert_eq!(wire["audit"][0]["action"], "transition");
    assert_eq!(wire["attempts"][0]["source"], "verified_default");
    assert_eq!(wire["observations"][0]["verdict"], "pass");
    let round_trip: PolicyPromotionReport = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(round_trip, report);

    for mutate in [
        |value: &mut serde_json::Value| value["hidden"] = serde_json::json!(1),
        |value: &mut serde_json::Value| value["versions"][0]["hidden"] = serde_json::json!(1),
        |value: &mut serde_json::Value| value["audit"][0]["hidden"] = serde_json::json!(1),
        |value: &mut serde_json::Value| value["attempts"][0]["hidden"] = serde_json::json!(1),
        |value: &mut serde_json::Value| value["observations"][0]["hidden"] = serde_json::json!(1),
    ] {
        let mut edited = wire.clone();
        mutate(&mut edited);
        assert!(
            serde_json::from_value::<PolicyPromotionReport>(edited).is_err(),
            "report rejects unknown fields"
        );
    }

    let mut bad_stage = wire;
    bad_stage["versions"][0]["final_stage"] = serde_json::json!("graduated");
    assert!(serde_json::from_value::<PolicyPromotionReport>(bad_stage).is_err());
}

#[test]
fn ordering_is_deterministic_regardless_of_input_order() {
    let mut events = Vec::new();
    let mut observations = Vec::new();
    promote_to_active("v1", "v1", 1, &mut events, &mut observations);
    promote_to_active("v2", "v2", 10, &mut events, &mut observations);
    let mut degraded =
        simulate_degradation(DegradationKind::ModelDrift, "drift", "v2", 20, &gates());
    degraded.kind = ObservationKind::Monitoring;
    observations.push(degraded);
    let versions = vec![version("v1", 1), version("v2", 2)];
    let attempts = vec![
        attempt("a-second", 15),
        attempt("a-first", 19),
        attempt("a-last", 21),
    ];
    let bypasses = vec![
        bypass("b2", "v2", Some("trim"), 13),
        bypass("b1", "v2", Some("rank"), 12),
    ];

    let forward = promote_policies(&request(
        versions.clone(),
        events.clone(),
        observations.clone(),
        attempts.clone(),
        bypasses.clone(),
        Vec::new(),
    ))
    .expect("forward request succeeds");

    let mut reversed_versions = versions;
    reversed_versions.reverse();
    let mut reversed_events = events;
    reversed_events.reverse();
    let mut reversed_observations = observations;
    reversed_observations.reverse();
    let mut reversed_attempts = attempts;
    reversed_attempts.reverse();
    let mut reversed_bypasses = bypasses;
    reversed_bypasses.reverse();
    let reversed = promote_policies(&request(
        reversed_versions,
        reversed_events,
        reversed_observations,
        reversed_attempts,
        reversed_bypasses,
        Vec::new(),
    ))
    .expect("reversed request succeeds");

    assert_eq!(forward, reversed);
    let attempt_ids: Vec<&str> = forward
        .attempts
        .iter()
        .map(|attempt| attempt.id.as_str())
        .collect();
    assert_eq!(attempt_ids, ["a-second", "a-first", "a-last"]);
    let bypassed = attempt_resolution(&forward, "a-second")
        .bypass
        .clone()
        .expect("a-second bypassed");
    assert_eq!(bypassed.bypasses, ["b1", "b2"]);
    assert_eq!(bypassed.disabled_transforms, ["rank", "trim"]);
}
