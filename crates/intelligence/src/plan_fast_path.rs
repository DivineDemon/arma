//! Deterministic planning fast path for trivial, low-risk work.
//!
//! When preflight already chose [`PreflightRoute::FastPath`], this module
//! builds a compact [`RequirementsContract`] and [`AcceptanceContract`] with
//! no model calls. Callers that would otherwise invoke a classifier role,
//! requirements planner, and acceptance planner can skip those three LLM
//! round-trips for mechanical fixtures.

use serde::{Deserialize, Serialize};

use crate::{
    AcceptanceContract, AcceptanceCriterion, AssumptionGround, NegativeCase, NegativeKind,
    NonfunctionalKind, NonfunctionalRequirement, PreflightReport, PreflightRoute,
    RequirementAssumption, RequirementConstraint, RequirementDependency, RequirementScenario,
    RequirementsContract, TaskCategory, UserGround, accept_acceptance, accept_requirements,
    validate_plan,
};

const PRESERVE_ASSUMPTION: &str =
    "Preserve surrounding formatting, headings, and unrelated content.";

/// Compact requirements and acceptance produced without role invocations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactPlan {
    pub requirements: RequirementsContract,
    pub acceptance: AcceptanceContract,
}

/// Why a compact plan was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompactPlanDenial {
    /// Preflight did not take the cheap fast path.
    NotFastPath,
    /// Fast path only covers mechanical, docs, and test categories.
    UnsupportedCategory,
    /// Empty objective cannot become a contract.
    EmptyObjective,
}

/// Build a compact plan when `report` is a known-category fast path.
///
/// Returns [`None`] wrapped as [`Err`] when the task needs role planning.
/// A successful plan always passes [`accept_requirements`],
/// [`accept_acceptance`], and [`validate_plan`].
pub fn try_compact_plan(
    objective: &str,
    report: &PreflightReport,
) -> Result<CompactPlan, CompactPlanDenial> {
    if objective.trim().is_empty() {
        return Err(CompactPlanDenial::EmptyObjective);
    }
    if !matches!(report.route, PreflightRoute::FastPath) {
        return Err(CompactPlanDenial::NotFastPath);
    }
    if !matches!(
        report.task_category,
        TaskCategory::Mechanical | TaskCategory::Docs | TaskCategory::Test
    ) {
        return Err(CompactPlanDenial::UnsupportedCategory);
    }
    let plan = build_compact(objective, report);
    let requirements_body =
        serde_json::to_value(&plan.requirements).expect("compact requirements serialize");
    accept_requirements(objective, &requirements_body).expect("compact requirements accept");
    let acceptance_body =
        serde_json::to_value(&plan.acceptance).expect("compact acceptance serialize");
    accept_acceptance(&plan.requirements, &acceptance_body).expect("compact acceptance accept");
    validate_plan(&plan.requirements, &plan.acceptance, None, None)
        .expect("compact plan validates");
    Ok(plan)
}

fn build_compact(objective: &str, report: &PreflightReport) -> CompactPlan {
    let intent = objective
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(objective)
        .to_string();
    let subject = subject_label(objective, report);
    let requirements = RequirementsContract {
        original_request: objective.to_string(),
        user_intent: intent.clone(),
        must: vec![RequirementConstraint {
            id: "M1".into(),
            statement: intent.clone(),
            ground: UserGround::User,
        }],
        should: vec![],
        out_of_scope: vec![],
        scenarios: vec![RequirementScenario {
            id: "C1".into(),
            title: "Requested change applies".into(),
            given: format!("The workspace includes {subject}."),
            when: "The request is carried out.".into(),
            then: format!(
                "\"{intent}\" is satisfied and unrelated content outside the request stays unchanged."
            ),
        }],
        assumptions: vec![RequirementAssumption {
            id: "A1".into(),
            statement: PRESERVE_ASSUMPTION.into(),
            ground: AssumptionGround::Assumption,
        }],
        dependencies: dependencies(report),
        nonfunctional: vec![NonfunctionalRequirement {
            id: "N1".into(),
            kind: NonfunctionalKind::Maintainability,
            statement: "Unrelated content and structure stay as they were.".into(),
        }],
    };
    let acceptance = AcceptanceContract {
        criteria: vec![
            AcceptanceCriterion {
                id: "AC1".into(),
                requirement_id: "M1".into(),
                outcome: format!("The change requested by \"{intent}\" is present."),
                test_method: "Inspect the touched file diff against the request.".into(),
                evidence: "Unified diff of touched files.".into(),
            },
            AcceptanceCriterion {
                id: "AC2".into(),
                requirement_id: "C1".into(),
                outcome: format!(
                    "Unrelated content outside \"{intent}\" remains unchanged in the touched files."
                ),
                test_method: "Compare untouched regions in the same files.".into(),
                evidence: "Diff hunks limited to the requested change.".into(),
            },
            AcceptanceCriterion {
                id: "AC3".into(),
                requirement_id: "N1".into(),
                outcome: "Unrelated structure stays as it was before the change.".into(),
                test_method: "Review the diff for unrelated structural edits.".into(),
                evidence: "Review note listing zero unrelated structural edits.".into(),
            },
        ],
        negative_cases: vec![
            NegativeCase {
                id: "NC1".into(),
                criterion_id: "AC1".into(),
                kind: NegativeKind::FailedCondition,
                outcome: format!("The change requested by \"{intent}\" is absent."),
                test_method: "Inspect the touched file diff against the request.".into(),
                evidence: "Unified diff missing the requested change.".into(),
            },
            NegativeCase {
                id: "NC2".into(),
                criterion_id: "AC2".into(),
                kind: NegativeKind::FailedCondition,
                outcome: format!(
                    "Unrelated content outside \"{intent}\" was edited in the touched files."
                ),
                test_method: "Compare untouched regions in the same files.".into(),
                evidence: "Diff hunks that edit unrelated content.".into(),
            },
            NegativeCase {
                id: "NC3".into(),
                criterion_id: "AC3".into(),
                kind: NegativeKind::FailedCondition,
                outcome: "Unrelated structure was rewritten.".into(),
                test_method: "Review the diff for unrelated structural edits.".into(),
                evidence: "Review note listing unrelated structural edits.".into(),
            },
        ],
    };
    CompactPlan {
        requirements,
        acceptance,
    }
}

fn subject_label(objective: &str, report: &PreflightReport) -> String {
    report
        .affected_areas
        .iter()
        .find(|area| *area != "unspecified")
        .cloned()
        .or_else(|| path_token(objective))
        .unwrap_or_else(|| "the named subject".into())
}

fn path_token(objective: &str) -> Option<String> {
    objective.split_whitespace().find_map(|token| {
        let token = token
            .trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ':' | '(' | ')' | '"' | '\''));
        if token.contains('/') || token.contains('.') {
            Some(token.to_string())
        } else {
            None
        }
    })
}

fn dependencies(report: &PreflightReport) -> Vec<RequirementDependency> {
    report
        .affected_areas
        .iter()
        .filter(|area| *area != "unspecified")
        .enumerate()
        .map(|(index, area)| RequirementDependency {
            id: format!("D{}", index + 1),
            name: area.clone(),
            detail: format!("Touched area inferred from the objective: {area}."),
        })
        .collect()
}
