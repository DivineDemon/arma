//! P12.08: a plan covers every linkable requirement, and a later version
//! replaces the pinned objective only through an explicit user amendment.

use std::{fs, path::Path};

use arma_intelligence::{
    AcceptanceContract, AcceptanceCriterion, AmendmentOrigin, ContradictionKind, PlanHistory,
    PlanVersion, PlanVersionError, RequirementConstraint, RequirementsContract, SupersessionFault,
    UserAmendment, UserGround, accept_acceptance, accept_requirements, validate_plan,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct GoldFile {
    id: String,
    requirements: RequirementsContract,
    acceptance: AcceptanceContract,
    amendment: AmendmentCase,
}

#[derive(Debug, Deserialize)]
struct AmendmentCase {
    version_id: String,
    supersedes: String,
    request: String,
    intent: String,
    requirements: RequirementsContract,
    acceptance: AcceptanceContract,
}

impl AmendmentCase {
    fn amendment(&self) -> UserAmendment {
        UserAmendment::authenticated(
            self.version_id.clone(),
            self.supersedes.clone(),
            self.request.clone(),
            self.intent.clone(),
        )
    }
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/plan/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn accept_pair(requirements: &RequirementsContract, acceptance: &AcceptanceContract) {
    let requirements_body = serde_json::to_value(requirements).unwrap();
    accept_requirements(&requirements.original_request, &requirements_body)
        .unwrap_or_else(|error| panic!("{error}"));
    let acceptance_body = serde_json::to_value(acceptance).unwrap();
    accept_acceptance(requirements, &acceptance_body).unwrap_or_else(|error| panic!("{error}"));
}

fn criterion_ids(report: &arma_intelligence::PlanReport, requirement_id: &str) -> Vec<String> {
    report
        .matrix
        .rows
        .iter()
        .find(|row| row.requirement_id == requirement_id)
        .unwrap()
        .criterion_ids
        .clone()
}

#[test]
fn gold_pair_covers_every_linkable_requirement() {
    let gold = load();
    accept_pair(&gold.requirements, &gold.acceptance);
    assert!(
        gold.acceptance
            .negative_cases
            .iter()
            .any(|case| case.outcome.to_ascii_lowercase().contains("does not")),
        "failed-condition wording stays out of the contradiction check"
    );

    let report = validate_plan(&gold.requirements, &gold.acceptance, None, None)
        .unwrap_or_else(|error| panic!("{error}"));
    let linkable: Vec<&str> = gold.requirements.acceptance_requirement_ids().collect();
    assert_eq!(linkable, ["M1", "S1", "C1", "N1"]);
    assert_eq!(
        report
            .matrix
            .rows
            .iter()
            .map(|row| row.requirement_id.as_str())
            .collect::<Vec<_>>(),
        linkable
    );
    assert!(
        report
            .matrix
            .rows
            .iter()
            .all(|row| !row.criterion_ids.is_empty())
    );
    assert!(report.matrix.orphan_criteria.is_empty());
    assert_eq!(criterion_ids(&report, "M1"), ["AC1"]);
    assert_eq!(criterion_ids(&report, "S1"), ["AC2"]);
    assert_eq!(criterion_ids(&report, "C1"), ["AC3"]);
    assert_eq!(criterion_ids(&report, "N1"), ["AC4"]);
    assert!(report.prior_id.is_none());
    assert!(report.version_id.is_none());

    let mut extra = gold.acceptance.clone();
    extra.criteria.push(AcceptanceCriterion {
        id: "AC1B".into(),
        requirement_id: "M1".into(),
        outcome: "The written file name is \"ARMA_PROJECT.md\".".into(),
        test_method: "Run arma project export and read the directory listing.".into(),
        evidence: "Directory listing containing \"ARMA_PROJECT.md\".".into(),
    });
    let report = validate_plan(&gold.requirements, &extra, None, None).unwrap();
    assert_eq!(criterion_ids(&report, "M1"), ["AC1", "AC1B"]);

    let prior = PlanVersion::pin(gold.id, gold.requirements, gold.acceptance);
    let again = validate_plan(&prior.requirements, &prior.acceptance, Some(&prior), None).unwrap();
    assert_eq!(again.prior_id.as_deref(), Some("v1"));
    assert!(again.supersedes.is_none());
}

#[test]
fn dropping_a_requirement_fails_without_supersession() {
    let gold = load();
    let prior = PlanVersion::pin(gold.id, gold.requirements.clone(), gold.acceptance.clone());
    let mut requirements = gold.requirements;
    requirements.should.retain(|item| item.id != "S1");
    let mut acceptance = gold.acceptance;
    acceptance
        .criteria
        .retain(|item| item.requirement_id != "S1");
    acceptance
        .negative_cases
        .retain(|case| case.criterion_id != "AC2");
    accept_pair(&requirements, &acceptance);

    let error = *validate_plan(&requirements, &acceptance, Some(&prior), None).unwrap_err();
    assert_eq!(error.dropped_requirements, ["S1"]);
    assert!(error.missing_criteria.is_empty());
    assert!(error.matrix.orphan_criteria.is_empty());
    assert!(error.contradictions.is_empty());
    assert!(error.objective_drift.is_none());
    assert!(error.supersession.is_none());
    assert_eq!(prior.requirements.should.len(), 1);
}

#[test]
fn dropping_a_criterion_leaves_the_requirement_uncovered() {
    let gold = load();
    let prior = PlanVersion::pin(gold.id, gold.requirements.clone(), gold.acceptance.clone());
    let mut acceptance = gold.acceptance;
    acceptance.criteria.retain(|item| item.id != "AC2");

    let error = *validate_plan(&gold.requirements, &acceptance, Some(&prior), None).unwrap_err();
    assert_eq!(error.missing_criteria, ["S1"]);
    assert!(error.dropped_requirements.is_empty());
    assert!(
        error
            .matrix
            .rows
            .iter()
            .any(|row| row.requirement_id == "S1" && row.criterion_ids.is_empty())
    );

    let amendment = gold.amendment.amendment();
    let mut amended = gold.amendment.acceptance;
    amended.criteria.retain(|item| item.id != "AC3");
    let error = *validate_plan(
        &gold.amendment.requirements,
        &amended,
        Some(&prior),
        Some(&amendment),
    )
    .unwrap_err();
    assert_eq!(error.missing_criteria, ["C1"]);
    assert!(error.supersession.is_none());
    assert!(error.dropped_requirements.is_empty());
}

#[test]
fn objective_drift_fails_until_the_amendment_restates_it() {
    let gold = load();
    let prior = PlanVersion::pin(gold.id, gold.requirements.clone(), gold.acceptance.clone());
    let mut drifted = gold.requirements.clone();
    drifted.user_intent = "A rewritten intent the user did not state.".into();

    let error = *validate_plan(&drifted, &gold.acceptance, Some(&prior), None).unwrap_err();
    let drift = error.objective_drift.expect("intent drift");
    assert_eq!(drift.baseline_id, "v1");
    assert!(!drift.request_changed);
    assert!(drift.intent_changed);
    assert!(error.dropped_requirements.is_empty());

    let stale = UserAmendment::authenticated(
        "v-intent",
        "v1",
        drifted.original_request.clone(),
        prior.requirements.user_intent.clone(),
    );
    let error = *validate_plan(&drifted, &gold.acceptance, Some(&prior), Some(&stale)).unwrap_err();
    assert_eq!(error.supersession, Some(SupersessionFault::IntentMismatch));
    assert!(error.objective_drift.unwrap().intent_changed);

    let amendment = UserAmendment::authenticated(
        "v-intent",
        "v1",
        drifted.original_request.clone(),
        drifted.user_intent.clone(),
    );
    let report = validate_plan(&drifted, &gold.acceptance, Some(&prior), Some(&amendment)).unwrap();
    assert_eq!(report.version_id.as_deref(), Some("v-intent"));
    assert_eq!(report.supersedes.as_deref(), Some("v1"));

    let mut rewritten = gold.requirements;
    rewritten.original_request = "Write a different file.".into();
    let mismatched = UserAmendment::authenticated(
        "v-request",
        "v1",
        prior.requirements.original_request.clone(),
        rewritten.user_intent.clone(),
    );
    let error = *validate_plan(
        &rewritten,
        &gold.acceptance,
        Some(&prior),
        Some(&mismatched),
    )
    .unwrap_err();
    assert_eq!(error.supersession, Some(SupersessionFault::RequestMismatch));
    assert!(error.objective_drift.unwrap().request_changed);
}

#[test]
fn same_objective_does_not_authorize_a_dropped_requirement() {
    let gold = load();
    let prior = PlanVersion::pin(gold.id, gold.requirements.clone(), gold.acceptance.clone());
    let mut requirements = gold.requirements.clone();
    requirements.should.clear();
    let mut acceptance = gold.acceptance;
    acceptance
        .criteria
        .retain(|item| item.requirement_id != "S1");
    let fake = UserAmendment::authenticated(
        "v2",
        "v1",
        requirements.original_request.clone(),
        requirements.user_intent.clone(),
    );

    let error = *validate_plan(&requirements, &acceptance, Some(&prior), Some(&fake)).unwrap_err();
    assert_eq!(error.dropped_requirements, ["S1"]);
    assert_eq!(
        error.supersession,
        Some(SupersessionFault::UnchangedObjective)
    );

    let misnamed = UserAmendment::authenticated(
        "v2",
        "other",
        "Write ARMA_PROJECT.md from active memory and print the path.",
        "Export project memory to ARMA_PROJECT.md.",
    );
    requirements.original_request = misnamed.request().to_owned();
    requirements.user_intent = misnamed.intent().to_owned();
    let error =
        *validate_plan(&requirements, &acceptance, Some(&prior), Some(&misnamed)).unwrap_err();
    assert_eq!(error.supersession, Some(SupersessionFault::PriorMismatch));
    assert_eq!(error.dropped_requirements, ["S1"]);
    assert!(error.objective_drift.unwrap().request_changed);
}

#[test]
fn unauthenticated_amendment_cannot_drop_requirements_or_rewrite_objective() {
    let gold = load();
    let prior = PlanVersion::pin(
        gold.id.clone(),
        gold.requirements.clone(),
        gold.acceptance.clone(),
    );
    let authenticated = gold.amendment.amendment();
    assert_eq!(authenticated.origin(), AmendmentOrigin::AuthenticatedUser);
    assert!(authenticated.is_authenticated());

    // Serialization carries only claim data. A parsed or model-proposed claim
    // can never inherit the authenticated control-channel origin.
    let claim = serde_json::to_value(&authenticated).unwrap();
    assert!(
        claim.get("origin").is_none(),
        "origin is not claim data and must not serialize"
    );
    let forged: UserAmendment = serde_json::from_value(claim).unwrap();
    assert_eq!(forged.origin(), AmendmentOrigin::Untrusted);
    assert!(!forged.is_authenticated());
    assert_eq!(
        forged,
        UserAmendment::untrusted(
            authenticated.version_id().to_owned(),
            authenticated.supersedes().to_owned(),
            authenticated.request().to_owned(),
            authenticated.intent().to_owned(),
        )
    );
    assert_ne!(forged, authenticated);

    // PlanVersion::amended itself must refuse unauthenticated amendments!
    assert_eq!(
        PlanVersion::amended(
            &forged,
            gold.amendment.requirements.clone(),
            gold.amendment.acceptance.clone(),
        )
        .unwrap_err(),
        SupersessionFault::UnauthenticatedOrigin
    );

    let error = *validate_plan(
        &gold.amendment.requirements,
        &gold.amendment.acceptance,
        Some(&prior),
        Some(&forged),
    )
    .unwrap_err();
    assert_eq!(
        error.supersession,
        Some(SupersessionFault::UnauthenticatedOrigin)
    );
    assert_eq!(error.dropped_requirements, ["S1"]);
    assert!(error.objective_drift.is_some());
    assert!(error.missing_criteria.is_empty());

    // The same amendment minted by the authenticated control channel succeeds.
    let report = validate_plan(
        &gold.amendment.requirements,
        &gold.amendment.acceptance,
        Some(&prior),
        Some(&authenticated),
    )
    .unwrap();
    assert_eq!(report.version_id.as_deref(), Some("v2"));
    assert_eq!(report.supersedes.as_deref(), Some("v1"));
}

#[test]
fn contradictions_cover_scope_musts_and_outcomes() {
    let gold = load();
    let mut requirements = gold.requirements.clone();
    requirements.out_of_scope.push(RequirementConstraint {
        id: "O2".into(),
        statement: "Write ARMA_PROJECT.md.".into(),
        ground: UserGround::User,
    });
    let error = *validate_plan(&requirements, &gold.acceptance, None, None).unwrap_err();
    assert!(error.contradictions.iter().any(|item| {
        item.kind == ContradictionKind::MustVsOutOfScope
            && item.left_id == "M1"
            && item.right_id == "O2"
    }));

    let mut requirements = gold.requirements.clone();
    requirements.must.push(RequirementConstraint {
        id: "M2".into(),
        statement: "Do not write ARMA_PROJECT.md.".into(),
        ground: UserGround::User,
    });
    let mut acceptance = gold.acceptance.clone();
    acceptance.criteria.push(AcceptanceCriterion {
        id: "AC9".into(),
        requirement_id: "M2".into(),
        outcome: "Export is skipped and the process exits 3.".into(),
        test_method: "Run arma project export with an empty project and read the status.".into(),
        evidence: "Process exit status 3.".into(),
    });
    let error = *validate_plan(&requirements, &acceptance, None, None).unwrap_err();
    assert!(error.contradictions.iter().any(|item| {
        item.kind == ContradictionKind::MustVsMust && item.left_id == "M1" && item.right_id == "M2"
    }));
    assert!(error.missing_criteria.is_empty());

    let mut acceptance = gold.acceptance;
    acceptance.criteria[0].outcome = "The command does not write ARMA_PROJECT.md.".into();
    let error = *validate_plan(&gold.requirements, &acceptance, None, None).unwrap_err();
    assert!(error.contradictions.iter().any(|item| {
        item.kind == ContradictionKind::OutcomeContradictsMust
            && item.left_id == "AC1"
            && item.right_id == "M1"
    }));
}

#[test]
fn orphan_criterion_is_outside_the_linkable_set() {
    let gold = load();
    let mut acceptance = gold.acceptance;
    acceptance.criteria.push(AcceptanceCriterion {
        id: "AC9".into(),
        requirement_id: "A1".into(),
        outcome: "The project root is an absolute path.".into(),
        test_method: "Read the project root path.".into(),
        evidence: "The absolute project root path.".into(),
    });
    let error = *validate_plan(&gold.requirements, &acceptance, None, None).unwrap_err();
    assert_eq!(error.matrix.orphan_criteria, ["AC9"]);
    assert!(error.missing_criteria.is_empty());
    assert!(error.contradictions.is_empty());
}

#[test]
fn user_amendment_supersedes_the_prior_version_and_keeps_it() {
    let gold = load();
    accept_pair(&gold.requirements, &gold.acceptance);
    accept_pair(&gold.amendment.requirements, &gold.amendment.acceptance);
    assert!(
        gold.requirements
            .acceptance_requirement_ids()
            .any(|id| id == "S1")
    );
    assert!(
        !gold
            .amendment
            .requirements
            .acceptance_requirement_ids()
            .any(|id| id == "S1")
    );

    let prior = PlanVersion::pin(
        gold.id.clone(),
        gold.requirements.clone(),
        gold.acceptance.clone(),
    );
    let pinned_request = prior.requirements.original_request.clone();
    let amendment = gold.amendment.amendment();
    assert_eq!(amendment.supersedes(), prior.id);
    assert_ne!(amendment.request(), pinned_request);

    let report = validate_plan(
        &gold.amendment.requirements,
        &gold.amendment.acceptance,
        Some(&prior),
        Some(&amendment),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(report.version_id.as_deref(), Some("v2"));
    assert_eq!(report.supersedes.as_deref(), Some("v1"));
    assert_eq!(report.prior_id.as_deref(), Some("v1"));
    let covered: Vec<&str> = report
        .matrix
        .rows
        .iter()
        .map(|row| row.requirement_id.as_str())
        .collect();
    assert_eq!(covered, ["M1", "C1", "N1"]);

    let mut history = PlanHistory::new();
    history.pin(prior).unwrap();
    let err = history
        .pin(PlanVersion::pin(
            "v1",
            gold.amendment.requirements.clone(),
            gold.amendment.acceptance.clone(),
        ))
        .unwrap_err();
    assert_eq!(err, PlanVersionError::AlreadyExists);
    assert_eq!(
        history.get("v1").unwrap().requirements.original_request,
        pinned_request
    );

    let successor = PlanVersion::amended(
        &amendment,
        gold.amendment.requirements,
        gold.amendment.acceptance,
    )
    .unwrap();
    history.supersede(successor).unwrap();
    assert_eq!(history.versions().len(), 2);
    assert_eq!(
        history.get("v1").unwrap().requirements.original_request,
        pinned_request
    );
    assert_eq!(
        history
            .get("v1")
            .unwrap()
            .requirements
            .should
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["S1"]
    );
    assert_eq!(history.get("v2").unwrap().supersedes.as_deref(), Some("v1"));
    assert_eq!(
        history.get("v2").unwrap().requirements.original_request,
        amendment.request()
    );
    assert!(history.get("v2").unwrap().requirements.should.is_empty());

    let mut pointed = PlanVersion::pin("v3", gold.requirements.clone(), gold.acceptance.clone());
    pointed.supersedes = Some("v1".into());
    assert_eq!(
        history.pin(pointed).unwrap_err(),
        PlanVersionError::UnexpectedSupersession
    );
    let unpinned = PlanVersion::pin("v3", gold.requirements, gold.acceptance);
    assert_eq!(
        history.supersede(unpinned).unwrap_err(),
        PlanVersionError::MissingSupersession
    );
    assert!(history.get("v3").is_none());
    assert_eq!(history.versions().len(), 2);
}

#[test]
fn serde_round_trip_keeps_the_supersession_pointer() {
    let gold = load();
    let version = PlanVersion::amended(
        &gold.amendment.amendment(),
        gold.amendment.requirements,
        gold.amendment.acceptance,
    )
    .unwrap();
    let value = serde_json::to_value(&version).unwrap();
    assert_eq!(value["supersedes"], Value::String("v1".into()));
    let parsed: PlanVersion = serde_json::from_value(value).unwrap();
    assert_eq!(parsed, version);
}
