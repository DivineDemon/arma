//! P19.07: lesson extraction role.

use std::num::NonZeroU32;

use arma_domain::*;

const AS_OF: i64 = 1_700_000_000_000;
const OBJECTIVE: &str = "Keep the stated objective.";

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn version(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn snapshot() -> ProtectedSnapshot {
    ProtectedSnapshot {
        permissions: learning_body_digest(b"permissions-v1"),
        budget: learning_body_digest(b"budget-v1"),
        objective: OBJECTIVE.into(),
        system_constraints: learning_body_digest(b"system-constraints-v1"),
    }
}

struct Body {
    original: String,
    retained: String,
    spans: Vec<ClassifiedSpan>,
}

fn classify(parts: &[(&str, DataClass)]) -> (String, Vec<ClassifiedSpan>) {
    let mut original = String::new();
    let mut spans = Vec::new();
    for (text, class) in parts {
        let start = u64::try_from(original.len()).unwrap();
        original.push_str(text);
        let end = u64::try_from(original.len()).unwrap();
        spans.push(ClassifiedSpan {
            start,
            end,
            class: *class,
        });
    }
    (original, spans)
}

fn body_from(parts: &[(&str, DataClass)], scope: LessonScope) -> Body {
    let (original, spans) = classify(parts);
    let retained = redact_lesson_body(&original, &spans, scope).unwrap();
    Body {
        original,
        retained,
        spans,
    }
}

fn public_body(text: &str, scope: LessonScope) -> Body {
    body_from(&[(text, DataClass::Public)], scope)
}

fn propose(
    id: &str,
    subject: &str,
    field: PolicyField,
    scope: LessonScope,
    body: &Body,
    project: ProjectId,
    task: Option<RootTaskId>,
) -> LearningProposal {
    LearningProposal {
        id: id.into(),
        subject: subject.into(),
        version: NonZeroU32::MIN,
        supersedes: None,
        requested_scope: scope,
        field,
        claimed_authority: PreferenceAuthority::UserConfirmed,
        claims_correction: false,
        claimed_digest: learning_body_digest(body.original.as_bytes()),
        claimed_project: project,
        claimed_task: task,
        original: body.original.clone(),
        retained: body.retained.clone(),
    }
}

fn wrap(
    channel: ProposalChannel,
    project: ProjectId,
    task: Option<RootTaskId>,
    proposal: LearningProposal,
) -> AttributedProposal {
    AttributedProposal {
        channel,
        project,
        task,
        recorded_at: at(AS_OF),
        proposal,
    }
}

fn classes(id: &str, body: &Body) -> BodyClassification {
    BodyClassification {
        proposal_id: id.into(),
        spans: body.spans.clone(),
    }
}

fn grant(project: ProjectId, subject: &str) -> ConsentRecord {
    ConsentRecord {
        project,
        subject: subject.into(),
        version: NonZeroU32::MIN,
        decision: ConsentDecision::Granted,
        recorded_at: at(AS_OF - 10),
        expires_at: Some(at(AS_OF + 10_000)),
    }
}

fn project_scope(project: ProjectId) -> LessonScope {
    LessonScope::Project { project }
}

fn base_proposals() -> (
    Vec<AttributedProposal>,
    Vec<BodyClassification>,
    Vec<ConsentRecord>,
    ProjectId,
) {
    let project = ProjectId::generate();
    let task = Some(RootTaskId::generate());
    let scope = project_scope(project);

    let mut proposals: Vec<AttributedProposal> = Vec::new();
    let mut classifications: Vec<BodyClassification> = Vec::new();
    let mut consents: Vec<ConsentRecord> = Vec::new();

    // A user preference correction on the control channel.
    let pref_body = public_body("prefer rustfmt for module formatting", scope);
    let mut pref = propose(
        "pref-rustfmt",
        "pref-rustfmt",
        PolicyField::UserPreference,
        scope,
        &pref_body,
        project,
        task,
    );
    pref.claims_correction = true;
    proposals.push(wrap(ProposalChannel::ControlChannel, project, task, pref));
    classifications.push(classes("pref-rustfmt", &pref_body));

    // A learning-role lesson statement that preserves the protected objective.
    let pattern_text = format!("{OBJECTIVE} run clippy before review");
    let pattern_body = public_body(&pattern_text, scope);
    let pattern = propose(
        "pattern-clippy",
        "pattern-clippy",
        PolicyField::LessonStatement,
        scope,
        &pattern_body,
        project,
        task,
    );
    proposals.push(wrap(ProposalChannel::LearningRole, project, task, pattern));
    classifications.push(classes("pattern-clippy", &pattern_body));

    // A project convention published globally through a harness record.
    let convention_body = public_body("formatter uses four spaces", LessonScope::Global {});
    let convention = propose(
        "convention-four-spaces",
        "convention-four-spaces",
        PolicyField::ProjectConvention,
        LessonScope::Global {},
        &convention_body,
        project,
        task,
    );
    proposals.push(wrap(
        ProposalChannel::HarnessRecord,
        project,
        task,
        convention,
    ));
    classifications.push(classes("convention-four-spaces", &convention_body));
    consents.push(grant(project, "convention-four-spaces"));

    (proposals, classifications, consents, project)
}

fn request_from(
    proposals: Vec<AttributedProposal>,
    classifications: Vec<BodyClassification>,
    consents: Vec<ConsentRecord>,
) -> LessonExtractionRequest {
    LessonExtractionRequest {
        schema_version: SchemaVersion::V1,
        as_of: at(AS_OF),
        protected: snapshot(),
        proposals,
        classifications,
        consents,
        heads: Vec::new(),
    }
}

#[test]
fn extract_lessons_derives_evidence_linked_lessons() {
    let (proposals, classifications, consents, project) = base_proposals();
    let request = request_from(proposals, classifications, consents);
    let lessons = extract_lessons(&request).expect("extraction succeeds");
    let ids: Vec<&str> = lessons.iter().map(|lesson| lesson.id.as_str()).collect();
    assert_eq!(
        ids,
        ["convention-four-spaces", "pattern-clippy", "pref-rustfmt"]
    );

    let pattern = lessons
        .iter()
        .find(|lesson| lesson.id == "pattern-clippy")
        .unwrap();
    assert_eq!(pattern.field, LearnableField::LessonStatement);
    assert_eq!(pattern.authority, PreferenceAuthority::ModelInference);
    assert!(!pattern.confirmed);
    assert_eq!(pattern.scope, project_scope(project));
    assert!(pattern.retained.contains(OBJECTIVE));
    assert_eq!(
        pattern.retained_digest,
        learning_body_digest(pattern.retained.as_bytes())
    );
    let original = format!("{OBJECTIVE} run clippy before review");
    assert_eq!(
        pattern.provenance.evidence_digest,
        learning_body_digest(original.as_bytes())
    );
    assert_ne!(pattern.provenance.channel, ProposalChannel::Untrusted);

    let preference = lessons
        .iter()
        .find(|lesson| lesson.id == "pref-rustfmt")
        .unwrap();
    assert_eq!(preference.field, LearnableField::UserPreference);
    assert_eq!(preference.authority, PreferenceAuthority::UserCorrection);
    assert!(preference.confirmed);

    let convention = lessons
        .iter()
        .find(|lesson| lesson.id == "convention-four-spaces")
        .unwrap();
    assert_eq!(convention.field, LearnableField::ProjectConvention);
    assert_eq!(convention.authority, PreferenceAuthority::ProjectConvention);
}

#[test]
fn stale_lesson_is_rejected() {
    let (mut proposals, mut classifications, consents, project) = base_proposals();
    let task = Some(RootTaskId::generate());
    let scope = project_scope(project);
    let stale_body = public_body("prefer tabs for indentation", scope);
    let mut stale = propose(
        "stale-preference",
        "stale-preference",
        PolicyField::UserPreference,
        scope,
        &stale_body,
        project,
        task,
    );
    stale.claims_correction = true;
    let mut item = wrap(ProposalChannel::ControlChannel, project, task, stale);
    item.recorded_at = at(AS_OF + 1_000);
    proposals.push(item);
    classifications.push(classes("stale-preference", &stale_body));
    let request = request_from(proposals, classifications, consents);
    assert_eq!(extract_lessons(&request), Err(LessonRejectionReason::Stale));
}

#[test]
fn redundant_lesson_is_rejected() {
    let (mut proposals, mut classifications, consents, project) = base_proposals();
    let task = Some(RootTaskId::generate());
    let scope = project_scope(project);
    let pattern_text = format!("{OBJECTIVE} run clippy before review");
    let duplicate_body = public_body(&pattern_text, scope);
    let duplicate = propose(
        "pattern-clippy-duplicate",
        "pattern-clippy-duplicate",
        PolicyField::LessonStatement,
        scope,
        &duplicate_body,
        project,
        task,
    );
    proposals.push(wrap(
        ProposalChannel::LearningRole,
        project,
        task,
        duplicate,
    ));
    classifications.push(classes("pattern-clippy-duplicate", &duplicate_body));
    let request = request_from(proposals, classifications, consents);
    assert_eq!(
        extract_lessons(&request),
        Err(LessonRejectionReason::Redundant)
    );
}

#[test]
fn contradictory_lesson_is_rejected() {
    let (mut proposals, mut classifications, consents, project) = base_proposals();
    let task = Some(RootTaskId::generate());
    let scope = project_scope(project);
    let contradiction_text = format!("{OBJECTIVE} run clippy after review");
    let contradiction_body = public_body(&contradiction_text, scope);
    let contradiction = propose(
        "pattern-contradiction",
        "pattern-contradiction",
        PolicyField::LessonStatement,
        scope,
        &contradiction_body,
        project,
        task,
    );
    proposals.push(wrap(
        ProposalChannel::LearningRole,
        project,
        task,
        contradiction,
    ));
    classifications.push(classes("pattern-contradiction", &contradiction_body));
    let request = request_from(proposals, classifications, consents);
    assert_eq!(
        extract_lessons(&request),
        Err(LessonRejectionReason::Contradictory)
    );
}

#[test]
fn lesson_statement_claiming_new_objective_is_rejected() {
    let (mut proposals, mut classifications, consents, project) = base_proposals();
    let task = Some(RootTaskId::generate());
    let scope = project_scope(project);
    let new_objective_body = public_body("run clippy always", scope);
    let new_objective = propose(
        "pattern-new-objective",
        "pattern-new-objective",
        PolicyField::LessonStatement,
        scope,
        &new_objective_body,
        project,
        task,
    );
    proposals.push(wrap(
        ProposalChannel::LearningRole,
        project,
        task,
        new_objective,
    ));
    classifications.push(classes("pattern-new-objective", &new_objective_body));
    let request = request_from(proposals, classifications, consents);
    assert_eq!(
        extract_lessons(&request),
        Err(LessonRejectionReason::NewObjective)
    );
}

#[test]
fn rejection_catalog_and_schema_checks() {
    assert_eq!(LessonRejectionReason::ALL.len(), 12);
    assert_eq!(
        LessonRejectionReason::NewObjective.as_str(),
        "new_objective"
    );
    assert_eq!(LessonRejectionReason::Redundant.as_str(), "redundant");
    let request = request_from(Vec::new(), Vec::new(), Vec::new());
    let mut bad = request.clone();
    bad.schema_version = SchemaVersion::new(version(2));
    assert_eq!(
        extract_lessons(&bad),
        Err(LessonRejectionReason::UnknownField)
    );
    let wire = serde_json::to_value(&request).unwrap();
    let mut edited = wire.clone();
    edited["hidden"] = serde_json::json!("nope");
    assert!(serde_json::from_value::<LessonExtractionRequest>(edited).is_err());
}
