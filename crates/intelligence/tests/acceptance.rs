//! P12.07: acceptance contracts name observable outcomes, cite requirement
//! ids, and include failed-condition tests. Ambiguous criteria are rejected
//! as given.

use std::{collections::BTreeMap, fs, path::Path};

use arma_intelligence::{
    AcceptanceError, NegativeKind, RequirementsContract, accept_acceptance, accept_requirements,
    acceptance_objective, acceptance_output_schema,
};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct GoldFile {
    catalog: BTreeMap<String, RequirementsContract>,
    prompts: Vec<PromptCase>,
    rejections: Vec<RejectionCase>,
}

#[derive(Debug, Deserialize)]
struct PromptCase {
    id: String,
    requirements: String,
    body: Value,
}

#[derive(Debug, Deserialize)]
struct RejectionCase {
    id: String,
    requirements: String,
    outcome: String,
    bodies: Vec<Value>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/acceptance/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn payload(body: &Value) -> Option<Value> {
    match body {
        Value::String(text) => serde_json::from_str(text).ok(),
        other => Some(other.clone()),
    }
}

const HIDDEN: &[&str] = &[
    "transcript",
    "FULL_REQUEST_MARKER",
    "USER_INTENT_MARKER",
    "OUT_OF_SCOPE_MARKER",
    "ASSUMPTION_MARKER",
    "DEPENDENCY_MARKER",
];

#[test]
fn schema_requires_criteria_outcomes_and_negative_kinds() {
    let schema = acceptance_output_schema();
    assert_eq!(schema["type"], "object");
    assert_eq!(schema["additionalProperties"], false);
    let required = schema["required"].as_array().unwrap();
    for key in ["criteria", "negative_cases"] {
        assert!(required.iter().any(|item| item == key), "{key}");
    }
    let properties = &schema["properties"];
    assert_eq!(properties["criteria"]["minItems"], 1);
    assert_eq!(properties["negative_cases"]["minItems"], 1);
    for field in ["id", "requirement_id", "outcome", "test_method", "evidence"] {
        assert_eq!(
            properties["criteria"]["items"]["properties"][field]["minLength"], 1,
            "{field}"
        );
    }
    let kinds = properties["negative_cases"]["items"]["properties"]["kind"]["enum"]
        .as_array()
        .unwrap();
    for kind in [NegativeKind::FailedCondition, NegativeKind::Security] {
        let label = serde_json::to_value(kind).unwrap();
        assert!(kinds.contains(&label), "{}", kind.as_str());
        assert_eq!(label, kind.as_str());
    }
}

#[test]
fn objective_lists_linkable_ids_and_omits_the_transcript() {
    let gold = load();
    assert!(gold.catalog.len() >= 3);
    for (name, requirements) in &gold.catalog {
        let value = serde_json::to_value(requirements).unwrap();
        accept_requirements(&requirements.original_request, &value)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let links: Vec<&str> = requirements.acceptance_requirement_ids().collect();
        assert!(links.contains(&"M1"), "{name}");
        assert!(!links.contains(&"A1"), "{name}");
        assert!(!links.contains(&"O1"), "{name}");
        assert!(!links.contains(&"D1"), "{name}");
        let objective = acceptance_objective(requirements);
        assert_eq!(objective.matches("Requirements:\n").count(), 1, "{name}");
        for marker in HIDDEN {
            assert!(!objective.contains(marker), "{name} leaked {marker}");
        }
        for id in &links {
            assert!(
                objective.contains(&format!("{id}: ")),
                "{name} missing {id}"
            );
        }
        assert!(!objective.contains("A1"), "{name}");
        assert!(!objective.contains("O1"), "{name}");
        assert!(!objective.contains("D1"), "{name}");
        let security: Vec<&str> = requirements.security_requirement_ids().collect();
        if security.is_empty() {
            assert!(objective.contains("security ids: none\n"), "{name}");
        } else {
            let line = format!("security ids: {}\n", security.join(" "));
            assert!(objective.contains(&line), "{name}");
        }
        match name.as_str() {
            "auth" => assert_eq!(security, vec!["N1"]),
            "export" | "latency" => assert!(security.is_empty()),
            other => panic!("unexpected catalog {other}"),
        }
    }
}

#[test]
fn gold_prompts_link_requirements_and_name_failed_conditions() {
    let gold = load();
    assert!(gold.prompts.len() >= 4);
    for case in &gold.prompts {
        let requirements = &gold.catalog[&case.requirements];
        let before = case.body.clone();
        let contract = accept_acceptance(requirements, &case.body)
            .unwrap_or_else(|error| panic!("{}: {error}", case.id));
        assert_eq!(case.body, before, "{}", case.id);
        let links: std::collections::BTreeSet<&str> =
            requirements.acceptance_requirement_ids().collect();
        assert!(!contract.criteria.is_empty(), "{}", case.id);
        for criterion in &contract.criteria {
            assert!(
                links.contains(criterion.requirement_id.as_str()),
                "{} -> {}",
                case.id,
                criterion.requirement_id
            );
            assert!(
                contract.negative_cases.iter().any(|item| {
                    item.kind == NegativeKind::FailedCondition && item.criterion_id == criterion.id
                }),
                "{}",
                case.id
            );
        }
        for security_id in requirements.security_requirement_ids() {
            assert!(
                contract.negative_cases.iter().any(|item| {
                    item.kind == NegativeKind::Security
                        && contract.criteria.iter().any(|criterion| {
                            criterion.id == item.criterion_id
                                && criterion.requirement_id == security_id
                        })
                }),
                "{}",
                case.id
            );
        }
        match case.id.as_str() {
            "export-command" => {
                assert!(
                    contract
                        .criteria
                        .iter()
                        .any(|item| item.requirement_id == "M1")
                );
                assert!(
                    contract
                        .criteria
                        .iter()
                        .any(|item| item.requirement_id == "C1")
                );
                assert!(
                    contract
                        .negative_cases
                        .iter()
                        .all(|item| item.kind == NegativeKind::FailedCondition)
                );
            }
            "preserve-should" => {
                assert_eq!(contract.criteria[0].requirement_id, "S1");
            }
            "operability-path" => {
                assert_eq!(contract.criteria[0].requirement_id, "N1");
            }
            "auth-token" => {
                assert!(
                    contract
                        .criteria
                        .iter()
                        .any(|item| item.requirement_id == "N1")
                );
                assert!(
                    contract
                        .negative_cases
                        .iter()
                        .any(|item| item.kind == NegativeKind::Security)
                );
            }
            "bounded-latency" => {
                let outcome = &contract.criteria[0].outcome;
                assert!(outcome.contains("should be fast"), "{}", case.id);
                assert!(outcome.contains("200"), "{}", case.id);
            }
            other => panic!("unexpected prompt {other}"),
        }
    }
}

#[test]
fn rejections_keep_the_payload_and_name_the_fault() {
    let gold = load();
    for case in &gold.rejections {
        let requirements = &gold.catalog[&case.requirements];
        if case.outcome == "accepted" {
            let parsed: Vec<Option<Value>> = case.bodies.iter().map(payload).collect();
            let first = parsed[0].as_ref().unwrap();
            assert_eq!(
                accept_acceptance(requirements, first).unwrap_err(),
                AcceptanceError::Unverifiable,
                "{}",
                case.id
            );
            let before = parsed[1].clone();
            accept_acceptance(requirements, parsed[1].as_ref().unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", case.id));
            assert_eq!(parsed[1], before, "{}", case.id);
            continue;
        }
        for body in &case.bodies {
            let Some(payload) = payload(body) else {
                assert_eq!(case.outcome, "malformed", "{}", case.id);
                continue;
            };
            let before = payload.clone();
            let error = accept_acceptance(requirements, &payload).unwrap_err();
            assert_eq!(payload, before, "{}", case.id);
            let expected = match case.outcome.as_str() {
                "unverifiable" => AcceptanceError::Unverifiable,
                "unknown_requirement" => AcceptanceError::UnknownRequirement,
                "missing_link" => AcceptanceError::MissingLink,
                "missing_failed_condition" => AcceptanceError::MissingFailedCondition,
                "missing_security_negative" => AcceptanceError::MissingSecurityNegative,
                "duplicate_id" => AcceptanceError::DuplicateId,
                "unknown_criterion" => AcceptanceError::UnknownCriterion,
                "incomplete" => AcceptanceError::Incomplete,
                "malformed" => AcceptanceError::Shape,
                other => panic!("{} has unknown outcome {other}", case.id),
            };
            assert_eq!(error, expected, "{}", case.id);
        }
    }
}
