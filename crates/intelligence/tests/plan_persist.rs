//! P12.11: persisted plans keep the original objective and unfinished criterion
//! ids with evidence links across restart and replan.

use std::{fs, path::Path};

use arma_domain::{Confidence, Role};
use arma_intelligence::{
    Ambiguity, ClassifyDisposition, Complexity, CriterionStatus, DecompositionPotential,
    PlanHistory, RequirementsContract, RiskLevel, RoleIoRecord, TaskPlanRecord, TaskProfile,
    TaskType, Uncertainty, UserAmendment, decode_task_plan, encode_task_plan,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct GoldFile {
    id: String,
    requirements: RequirementsContract,
    acceptance: arma_intelligence::AcceptanceContract,
    amendment: AmendmentCase,
}

#[derive(Debug, Deserialize)]
struct AmendmentCase {
    version_id: String,
    supersedes: String,
    request: String,
    intent: String,
    requirements: RequirementsContract,
    acceptance: arma_intelligence::AcceptanceContract,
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

fn profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Trivial,
        risk: RiskLevel::Low,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Mechanical,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Atomic,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    }
}

#[test]
fn restart_keeps_original_objective_and_unfinished_criteria() {
    let gold = load();
    let mut record = TaskPlanRecord::pin_initial(
        Some(profile()),
        vec![RoleIoRecord {
            role: Role::RequirementsPlanner,
            input: "requirements objective".into(),
            output: json!({"ok": true}),
        }],
        gold.id.clone(),
        gold.requirements.clone(),
        gold.acceptance.clone(),
    )
    .unwrap();
    record
        .attach_evidence("AC1", "sha256:fixture-evidence")
        .unwrap();
    record
        .set_criterion_status("AC2", CriterionStatus::Failed)
        .unwrap();

    let payload = encode_task_plan(&record).unwrap();
    let restored = decode_task_plan(&payload).unwrap();

    assert_eq!(
        restored.original_objective,
        gold.requirements.original_request
    );
    assert_eq!(
        restored.current().unwrap().requirements.original_request,
        gold.requirements.original_request
    );
    let unfinished: Vec<_> = restored.unfinished_criteria().collect();
    assert!(unfinished.iter().any(|item| item.criterion_id == "AC1"));
    assert!(unfinished.iter().any(|item| item.criterion_id == "AC2"));
    let ac1 = restored
        .criteria
        .iter()
        .find(|item| item.criterion_id == "AC1")
        .unwrap();
    assert_eq!(ac1.requirement_id, "M1");
    assert_eq!(
        ac1.evidence_links,
        vec!["sha256:fixture-evidence".to_string()]
    );
    assert_eq!(
        restored
            .criteria
            .iter()
            .find(|item| item.criterion_id == "AC2")
            .unwrap()
            .status,
        CriterionStatus::Failed
    );
}

#[test]
fn replan_without_amendment_cannot_rewrite_original_objective() {
    let gold = load();
    let record = TaskPlanRecord::pin_initial(
        None,
        Vec::new(),
        gold.id.clone(),
        gold.requirements.clone(),
        gold.acceptance.clone(),
    )
    .unwrap();
    let frozen = record.original_objective.clone();
    assert!(record.refuse_objective_rewrite(&frozen).is_ok());
    assert!(
        record
            .refuse_objective_rewrite("totally different objective")
            .is_err()
    );

    let payload = encode_task_plan(&record).unwrap();
    let restored = decode_task_plan(&payload).unwrap();
    assert_eq!(restored.original_objective, frozen);
    assert!(
        restored
            .refuse_objective_rewrite("totally different objective")
            .is_err()
    );
}

#[test]
fn amendment_keeps_prior_version_and_retained_criterion_evidence() {
    let gold = load();
    let mut record = TaskPlanRecord::pin_initial(
        Some(profile()),
        Vec::new(),
        gold.id.clone(),
        gold.requirements.clone(),
        gold.acceptance.clone(),
    )
    .unwrap();
    record
        .attach_evidence("AC1", "sha256:kept-across-amendment")
        .unwrap();
    record
        .set_criterion_status("AC1", CriterionStatus::Pending)
        .unwrap();

    let amendment = UserAmendment {
        version_id: gold.amendment.version_id.clone(),
        supersedes: gold.amendment.supersedes.clone(),
        request: gold.amendment.request.clone(),
        intent: gold.amendment.intent.clone(),
    };
    record
        .supersede_with_amendment(
            &amendment,
            None,
            vec![RoleIoRecord {
                role: Role::AcceptancePlanner,
                input: "acceptance".into(),
                output: json!({"amended": true}),
            }],
            gold.amendment.requirements.clone(),
            gold.amendment.acceptance.clone(),
        )
        .unwrap();

    assert_eq!(
        record.original_objective, gold.requirements.original_request,
        "frozen objective must survive amendment"
    );
    assert_eq!(
        record
            .history
            .get("v1")
            .unwrap()
            .requirements
            .original_request,
        gold.requirements.original_request
    );
    let ac1 = record
        .criteria
        .iter()
        .find(|item| item.criterion_id == "AC1")
        .expect("AC1 retained");
    assert_eq!(
        ac1.evidence_links,
        vec!["sha256:kept-across-amendment".to_string()]
    );
    assert!(
        record
            .criteria
            .iter()
            .all(|item| item.criterion_id != "AC2")
    );

    let readable = record.render_user_plan();
    assert!(readable.contains(&gold.requirements.original_request));
    assert!(readable.contains("AC1"));
    assert!(readable.contains("sha256:kept-across-amendment"));
    assert!(readable.contains(&gold.amendment.version_id));
}

#[test]
fn history_round_trips_through_serde() {
    let gold = load();
    let mut history = PlanHistory::new();
    history
        .pin(arma_intelligence::PlanVersion::pin(
            "v1",
            gold.requirements.clone(),
            gold.acceptance.clone(),
        ))
        .unwrap();
    let encoded = serde_json::to_string(&history).unwrap();
    let decoded: PlanHistory = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, history);
}
