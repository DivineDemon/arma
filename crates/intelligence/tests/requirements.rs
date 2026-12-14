//! P12.06: requirements contracts keep the user request and keep assumptions
//! out of user constraints.

use std::{fs, path::Path};

use arma_domain::Confidence;
use arma_intelligence::{
    Ambiguity, AssumptionGround, ClassifyDisposition, Complexity, DecompositionPotential,
    NonfunctionalKind, RequirementsContract, RequirementsError, RequirementsRequest, RiskLevel,
    TaskProfile, TaskType, Uncertainty, UserGround, accept_requirements, requirements_objective,
    requirements_output_schema,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct GoldFile {
    prompts: Vec<PromptCase>,
    contradictions: Vec<ContradictionCase>,
}

#[derive(Debug, Deserialize)]
struct PromptCase {
    id: String,
    request: String,
    with_profile: bool,
    body: Value,
}

#[derive(Debug, Deserialize)]
struct ContradictionCase {
    id: String,
    request: String,
    outcome: String,
    bodies: Vec<Value>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/requirements/gold.json")
        .canonicalize()
        .unwrap()
}

fn payload(body: &Value) -> Option<Value> {
    match body {
        Value::String(text) => serde_json::from_str(text).ok(),
        other => Some(other.clone()),
    }
}

fn feature_profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Moderate,
        risk: RiskLevel::Low,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Sequential,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["classifier-only".into()],
    }
}

#[test]
fn schema_marks_constraints_as_user_facts_and_assumptions_as_assumptions() {
    let schema = requirements_output_schema();
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    let required = schema["required"].as_array().unwrap();
    for key in [
        "original_request",
        "user_intent",
        "must",
        "should",
        "out_of_scope",
        "scenarios",
        "assumptions",
        "dependencies",
        "nonfunctional",
    ] {
        assert!(required.iter().any(|item| item == key), "{key}");
    }
    let properties = &schema["properties"];
    assert_eq!(
        properties["must"]["items"]["properties"]["ground"]["enum"][0],
        "user"
    );
    assert_eq!(
        properties["assumptions"]["items"]["properties"]["ground"]["enum"][0],
        "assumption"
    );
    assert_eq!(properties["must"]["minItems"], 1);
    assert_eq!(properties["scenarios"]["minItems"], 1);
    let kinds = properties["nonfunctional"]["items"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap();
    for kind in [
        NonfunctionalKind::Performance,
        NonfunctionalKind::Reliability,
        NonfunctionalKind::Security,
        NonfunctionalKind::Operability,
        NonfunctionalKind::Compatibility,
        NonfunctionalKind::Maintainability,
    ] {
        let label = serde_json::to_value(kind).unwrap();
        assert!(kinds.contains(&label), "{}", kind.as_str());
        assert_eq!(label, kind.as_str());
    }
    assert_eq!(serde_json::to_value(UserGround::User).unwrap(), "user");
    assert_eq!(
        serde_json::to_value(AssumptionGround::Assumption).unwrap(),
        "assumption"
    );
}

#[test]
fn objective_keeps_the_request_bytes_and_labels_the_profile() {
    let request = RequirementsRequest {
        objective: "Keep this exact.\nPlease.".into(),
        profile: None,
    };
    let objective = requirements_objective(&request);
    let rest = objective.split_once("User request:\n").unwrap().1;
    assert_eq!(rest, "Keep this exact.\nPlease.");
    assert!(!objective.contains("transcript"));
    assert!(!objective.contains("classifier-only"));

    let profiled = RequirementsRequest {
        objective: request.objective.clone(),
        profile: Some(feature_profile()),
    };
    let objective = requirements_objective(&profiled);
    let rest = objective.split_once("User request:\n").unwrap().1;
    assert!(rest.starts_with("Keep this exact.\nPlease.\nTask profile (not a user fact):\n"));
    assert!(rest.contains("type=feature"));
    assert!(!rest.contains("classifier-only"));
    assert_eq!(objective.matches("User request:\n").count(), 1);
}

#[test]
fn gold_prompts_keep_the_request_and_separate_assumptions() {
    let gold: GoldFile = serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap();
    assert!(gold.prompts.len() >= 4);

    for case in &gold.prompts {
        let contract = accept_requirements(&case.request, &case.body)
            .unwrap_or_else(|error| panic!("{}: {error}", case.id));
        assert_eq!(contract.original_request, case.request, "{}", case.id);
        assert!(
            contract.assumptions_stay_out_of_constraints(),
            "{}",
            case.id
        );
        assert!(
            contract
                .user_constraints()
                .all(|item| item.ground == UserGround::User),
            "{}",
            case.id
        );
        assert!(
            contract
                .assumptions
                .iter()
                .all(|item| item.ground == AssumptionGround::Assumption),
            "{}",
            case.id
        );
        match case.id.as_str() {
            "ambiguous-delete" => {
                assert!(
                    contract
                        .assumptions
                        .iter()
                        .any(|item| item.statement == "Old means files older than 30 days.")
                );
                assert!(
                    contract
                        .user_constraints()
                        .all(|item| !item.statement.contains("30 days"))
                );
            }
            "whitespace-typo" => {
                assert!(case.request.contains('\n'));
                let mut rewritten = case.body.clone();
                rewritten["original_request"] =
                    Value::String("Fix the typo in README.md. Keep the heading.".into());
                assert_eq!(
                    accept_requirements(&case.request, &rewritten).unwrap_err(),
                    RequirementsError::OriginalRequest
                );
            }
            "mechanical-rename" => assert!(contract.assumptions.is_empty()),
            "migration-holds" => {
                assert!(
                    contract
                        .assumptions
                        .iter()
                        .any(|item| item.statement.contains("SQLite"))
                );
                assert!(
                    contract
                        .user_constraints()
                        .all(|item| !item.statement.contains("SQLite"))
                );
            }
            "feature-export" => assert!(case.with_profile),
            _ => {}
        }
    }

    for case in &gold.contradictions {
        if case.outcome == "accepted" {
            let parsed: Vec<Option<Value>> = case.bodies.iter().map(payload).collect();
            if let Some(first) = &parsed[0] {
                assert!(
                    accept_requirements(&case.request, first).is_err(),
                    "{}",
                    case.id
                );
            }
            let contract = accept_requirements(&case.request, parsed[1].as_ref().unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", case.id));
            assert_eq!(contract.original_request, case.request, "{}", case.id);
            assert!(contract.assumptions_stay_out_of_constraints());
            continue;
        }
        for body in &case.bodies {
            let Some(payload) = payload(body) else {
                assert_eq!(case.outcome, "malformed", "{}", case.id);
                continue;
            };
            let error = accept_requirements(&case.request, &payload).unwrap_err();
            let expected = match case.outcome.as_str() {
                "original_request" => RequirementsError::OriginalRequest,
                "assumption_promoted" => RequirementsError::AssumptionPromoted,
                "duplicate_id" => RequirementsError::DuplicateId,
                "incomplete" => RequirementsError::Incomplete,
                "malformed" => RequirementsError::Shape,
                other => panic!("{} has unknown outcome {other}", case.id),
            };
            assert_eq!(error, expected, "{}", case.id);
            if error == RequirementsError::OriginalRequest {
                let contract: RequirementsContract =
                    serde_json::from_value(payload.clone()).unwrap();
                assert_ne!(contract.original_request, case.request, "{}", case.id);
            }
            if error == RequirementsError::AssumptionPromoted {
                let contract: RequirementsContract = serde_json::from_value(payload).unwrap();
                assert!(!contract.assumptions_stay_out_of_constraints());
                assert_eq!(contract.original_request, case.request, "{}", case.id);
            }
        }
    }
}
