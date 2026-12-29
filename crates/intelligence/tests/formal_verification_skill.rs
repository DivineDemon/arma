//! P11.11: formal-verification skill detect/generate/evaluate/promote.

use std::fs;
use std::path::{Path, PathBuf};

use arma_intelligence::{
    DiscreteModel, FormalEvalStatus, FormalEvaluationReport, FormalTool,
    FormalVerificationInterview, HostToolStatus, InvariantKind, ModelTransition, SkillRoots,
    ToolAvailability, check_discrete_model, discover_formal_verification_skills, discover_skills,
    evaluate_formal_verification_skill, formal_skill_complete,
    generate_evaluate_and_maybe_promote_formal, generate_formal_verification_skill,
    probe_formal_tools, promote_formal_verification_skill, select_formal_tool,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/pstack/formal")
        .canonicalize()
        .unwrap()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

fn mutex_model() -> DiscreteModel {
    serde_json::from_str(&read(&fixtures().join("models/mutex.json"))).unwrap()
}

fn interview_state_machine() -> FormalVerificationInterview {
    FormalVerificationInterview {
        skill_slug: "mutex".into(),
        area: "lease mutex".into(),
        description: "Formally verify the lease mutex never reaches double-held.".into(),
        kind: InvariantKind::StateMachineSafety,
        model: mutex_model(),
        prefer: None,
        host_tools: HostToolStatus::default(),
    }
}

fn prepare_project(temp: &Path) -> PathBuf {
    let project = temp.join("project");
    fs::create_dir_all(&project).unwrap();
    copy_tree(&fixtures().join("project-seed"), &project);
    project
}

fn copy_tree(src: &Path, dest: &Path) {
    fs::create_dir_all(dest).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dest.join(entry.file_name());
        if from.is_dir() {
            copy_tree(&from, &to);
        } else {
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::copy(&from, &to).unwrap();
        }
    }
}

#[test]
fn discovers_formal_skills_and_flags_incomplete_sections() {
    let root = fixtures().join("project-seed");
    let discovery = discover_skills(&SkillRoots::from_parts(Some(root), None, None)).unwrap();
    let found = discover_formal_verification_skills(&discovery);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "formal-verify-incomplete");
    assert!(!found[0].missing_sections.is_empty());
    assert!(!formal_skill_complete(&found[0]));
}

#[test]
fn selects_harness_checker_when_tla_unavailable() {
    let probes = probe_formal_tools(&HostToolStatus::default());
    assert!(probes.iter().any(|probe| probe.tool == FormalTool::TlaPlus
        && probe.availability == ToolAvailability::Missing));
    let selection = select_formal_tool(InvariantKind::StateMachineSafety, None, &probes);
    assert_eq!(selection.preferred, FormalTool::TlaPlus);
    assert_eq!(selection.chosen, FormalTool::HarnessModelChecker);
    assert!(selection.used_alternative);
    assert!(!selection.unresolved);
}

#[test]
fn selects_unresolved_when_unbounded_proof_has_no_lean() {
    let probes = probe_formal_tools(&HostToolStatus::default());
    let selection = select_formal_tool(InvariantKind::UnboundedProof, None, &probes);
    assert_eq!(selection.preferred, FormalTool::Lean4);
    assert!(selection.unresolved);
}

#[test]
fn mutex_model_passes_and_broken_variant_fails() {
    let model = mutex_model();
    let ok = check_discrete_model(&model).unwrap();
    assert!(ok.ok);
    assert!(ok.states_explored >= 4);

    let mut broken = model;
    broken.transitions.push(ModelTransition {
        name: "bad-reenter".into(),
        from: "held".into(),
        to: "double-held".into(),
        guard: None,
    });
    let bad = check_discrete_model(&broken).unwrap();
    assert!(!bad.ok);
    assert!(bad.counterexample.is_some());
    let steps = &bad.counterexample.as_ref().unwrap().steps;
    assert!(steps.iter().any(|step| step.contains("bad-reenter")));
}

#[test]
fn generates_and_promotes_after_passing_state_machine_check() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let isolation = temp.path().join("iso-pass");

    let (generated, report, promotion) = generate_evaluate_and_maybe_promote_formal(
        &project,
        &interview_state_machine(),
        &isolation,
    )
    .unwrap();

    assert_eq!(generated.name, "formal-verify-mutex");
    assert_eq!(generated.selection.chosen, FormalTool::HarnessModelChecker);
    assert!(generated.selection.used_alternative);

    let body = read(&generated.skill_file);
    for section in [
        "## Property",
        "## Tool",
        "## Coverage",
        "## Run",
        "## Bounds and assumptions",
        "## Interpreting results",
        "## Sync",
    ] {
        assert!(body.contains(section), "missing {section}");
    }
    assert!(body.contains("/statechart"));
    assert!(generated.skill_dir.join("model/model.json").is_file());
    assert!(generated.skill_dir.join("scripts/check").is_file());

    assert_eq!(report.status, FormalEvalStatus::Passed);
    assert!(report.broken_variant_caught);
    assert!(report.alternative_proof.is_some());
    assert!(report.evidence_path.as_ref().unwrap().is_file());
    assert!(promotion.promoted);
    assert!(
        project
            .join(".cursor/skills/formal-verify-mutex/SKILL.md")
            .is_file()
    );

    let discovery =
        discover_skills(&SkillRoots::from_parts(Some(project.clone()), None, None)).unwrap();
    let found = discover_formal_verification_skills(&discovery);
    assert!(
        found
            .iter()
            .any(|skill| skill.name == "formal-verify-mutex" && formal_skill_complete(skill))
    );
}

#[test]
fn unavailable_tool_yields_unresolved_evidence_not_promotion() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let isolation = temp.path().join("iso-unresolved");

    let mut interview = interview_state_machine();
    interview.skill_slug = "unbounded-lease".into();
    interview.kind = InvariantKind::UnboundedProof;
    interview.prefer = Some(FormalTool::Lean4);
    interview.description = "Proof that must hold at every size.".into();

    let generated = generate_formal_verification_skill(&project, &interview).unwrap();
    assert!(generated.selection.unresolved);

    let report = arma_intelligence::evaluate_formal_verification_skill(
        &project,
        &generated.skill_dir,
        &generated.selection,
        &interview.model,
        &isolation,
    )
    .unwrap();
    let promotion =
        promote_formal_verification_skill(&project, &generated.skill_dir, &report).unwrap();

    assert_eq!(report.status, FormalEvalStatus::Unresolved);
    assert!(report.unresolved_requirement.is_some());
    assert!(report.evidence_path.as_ref().unwrap().is_file());
    assert!(report.retained_draft.as_ref().unwrap().is_dir());
    assert!(!promotion.promoted);
    assert!(
        !project
            .join(".cursor/skills/formal-verify-unbounded-lease")
            .exists()
    );
    let evidence = read(report.evidence_path.as_ref().unwrap());
    assert!(evidence.contains("unresolved"));
    assert!(evidence.contains("lean4"));
}

fn front_matter_block(md: &str) -> String {
    let rest = md
        .strip_prefix("---\n")
        .expect("SKILL.md must start with a front matter delimiter");
    let (block, _) = rest
        .split_once("\n---\n")
        .expect("SKILL.md must close the front matter");
    block.to_owned()
}

#[test]
fn interview_with_newline_in_area_or_description_does_not_inject_yaml_key() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let mut interview = interview_state_machine();
    interview.area = "lease mutex\ninjected: true".into();
    interview.description = "Formally verify the lease mutex.\ninjected: true".into();

    let generated = generate_formal_verification_skill(&project, &interview).unwrap();
    let md = read(&generated.skill_file);
    let block = front_matter_block(&md);

    for line in block.lines() {
        let key = line.split(':').next().unwrap_or_default();
        assert!(
            matches!(
                key,
                "name" | "description" | "verification" | "roles" | "triggers"
            ),
            "front matter must not contain an injected top-level YAML key: {line:?}"
        );
    }
    assert_eq!(
        block.lines().count(),
        5,
        "expected exactly the five front matter keys"
    );
    assert!(
        block.lines().any(
            |line| line == "description: \"Formally verify the lease mutex.\\ninjected: true\""
        )
    );
    assert!(block.lines().any(
        |line| line.starts_with("triggers: ") && line.contains("lease mutex\\ninjected: true")
    ));
}

#[test]
fn promote_rejects_unsafe_skill_name() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let skill_dir = project.join(".cursor/skills/formal-verify-mutex");
    fs::create_dir_all(&skill_dir).unwrap();
    let report = FormalEvaluationReport {
        skill_name: "../evil".into(),
        status: FormalEvalStatus::Passed,
        tool: FormalTool::HarnessModelChecker,
        property: "Mutex is never double-held.".into(),
        states_explored: 3,
        counterexample: None,
        broken_variant_caught: true,
        unresolved_requirement: None,
        alternative_proof: None,
        evidence_path: None,
        retained_draft: None,
        promoted: false,
    };
    let result = promote_formal_verification_skill(&project, &skill_dir, &report);
    assert!(result.is_err());
}

#[test]
fn generate_rejects_unsafe_skill_slug() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let mut interview = interview_state_machine();
    interview.skill_slug = "../evil".into();
    let result = generate_formal_verification_skill(&project, &interview);
    assert!(result.is_err());
}

#[test]
fn evaluate_rejects_skill_dir_without_file_name() {
    let temp = tempfile::tempdir().unwrap();
    let project = prepare_project(temp.path());
    let model = mutex_model();
    let probes = probe_formal_tools(&HostToolStatus::default());
    let selection = select_formal_tool(InvariantKind::StateMachineSafety, None, &probes);
    let isolation = temp.path().join("iso");
    let result = evaluate_formal_verification_skill(
        &project,
        Path::new(".."),
        &selection,
        &model,
        &isolation,
    );
    assert!(result.is_err());
}
