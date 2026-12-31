//! P11.14: offline PStack and skills interoperability gate.
//!
//! One temp workspace exercises auto-setup, playbook routing against the pinned
//! upstream, delegate inheritance, selective body loads, project verification,
//! hostile-skill quarantine, and update rollback.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use arma_domain::{
    ModelId, ModelRoute, ProviderAccountId, ProviderId, ReasoningEffort, Role, RolePolicy,
    RootTaskId, StrategyKind,
};
use arma_intelligence::{
    BudgetTier, CandidateQuery, DelegateContext, EvaluationStatus, FakeWorkflowAdapter,
    FilesystemBodyLoader, PlanPrimitive, PlaybookId, PrincipleSelectionRequest, ResolveBudget,
    RoleBudgetEntry, SetupAction, SetupRequest, SkillMetadataIndex, SkillPin, SkillRoots,
    SkillTrustPolicy, SkillTrustState, TrustDenial, WorkflowPlan, compile_workflow_plan,
    default_pstack_skill_names, discover_skills, evaluate_skill_trust, evaluate_verification_skill,
    execute_workflow_plan_recorded, generate_evaluate_and_maybe_promote,
    generate_verification_skill, inherit_principles_for_delegate, install_or_update_skill,
    load_skill_pins, promote_verification_skill, quarantined_names, resolve_skills, rollback_skill,
    select_principles, setup_pstack_project, trusted_names,
};
use arma_intelligence::{
    VerificationFeature, VerificationHelper, VerificationInterview, VerificationSurface,
};
use serde::Deserialize;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn fixture(relative: &str) -> PathBuf {
    repo_root().join(relative)
}

fn harness_policies() -> Vec<RolePolicy> {
    let route = ModelRoute {
        provider_id: ProviderId("test".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("demo-model".into()),
    };
    vec![
        RolePolicy {
            role: Role::Lead,
            preferred_route: Some(route.clone()),
            reasoning_effort: Some(ReasoningEffort("high".into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        },
        RolePolicy {
            role: Role::Executor,
            preferred_route: Some(route.clone()),
            reasoning_effort: Some(ReasoningEffort("medium".into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        },
        RolePolicy {
            role: Role::Reviewer,
            preferred_route: Some(route.clone()),
            reasoning_effort: Some(ReasoningEffort("medium".into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        },
        RolePolicy {
            role: Role::Researcher,
            preferred_route: Some(route.clone()),
            reasoning_effort: Some(ReasoningEffort("high".into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        },
        RolePolicy {
            role: Role::CouncilChair,
            preferred_route: Some(route),
            reasoning_effort: Some(ReasoningEffort("medium".into())),
            fallback_routes: Vec::new(),
            budget: Default::default(),
        },
    ]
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

fn copy_missing_skills(src: &Path, dest_root: &Path) {
    fs::create_dir_all(dest_root).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        if !entry.path().is_dir() {
            continue;
        }
        let to = dest_root.join(entry.file_name());
        if to.exists() {
            continue;
        }
        copy_tree(&entry.path(), &to);
    }
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[derive(Debug, Deserialize)]
struct RoleBudgetsFile {
    pin: String,
    budgets: Vec<RoleBudgetEntry>,
}

#[test]
fn pstack_interop_gate_covers_onboarded_project() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("repo");
    fs::create_dir_all(&project).unwrap();

    prove_auto_setup(&project);
    prove_playbook_routing_matches_pin();
    copy_missing_skills(
        &fixture("tests/fixtures/skills/principles/project/.cursor/skills"),
        &project.join(".cursor/skills"),
    );
    copy_missing_skills(
        &fixture("tests/fixtures/skills/index/project/.cursor/skills"),
        &project.join(".cursor/skills"),
    );
    prove_delegate_inheritance(&project);
    prove_selective_loading(&project);
    prove_project_verification(&project, temp.path());
    prove_hostile_skill_quarantine(&project);
    prove_upstream_update_rollback(&project);
}

fn prove_auto_setup(project: &Path) {
    let policies = harness_policies();
    let managed = fixture("tests/fixtures/pstack/setup/managed");
    let request = SetupRequest {
        project_root: project,
        harness_policies: &policies,
        pstack_pin: "0.15.51",
        managed_skills_source: Some(&managed),
        pstack_skill_names: default_pstack_skill_names(),
    };

    let first = setup_pstack_project(&request).unwrap();
    assert!(!first.idempotent_noop);
    assert!(first.actions.iter().any(|action| matches!(
        action,
        SetupAction::InstalledManagedSkill { name } if name == "setup-pstack"
    )));
    assert!(
        first
            .role_budgets
            .iter()
            .any(|entry| entry.pstack_label == "bug-fix" && entry.harness_role == Role::Executor)
    );
    assert_eq!(
        first
            .role_budgets
            .iter()
            .find(|entry| entry.pstack_label == "feature, refactoring")
            .map(|entry| entry.budget_tier),
        Some(BudgetTier::Large)
    );

    let budgets_path = project.join(".arma/pstack/role-budgets.json");
    let pin_path = project.join(".arma/pstack/pin.json");
    assert!(
        budgets_path.starts_with(project.join(".arma/pstack")),
        "role budgets must live under .arma/pstack"
    );
    let budgets: RoleBudgetsFile = serde_json::from_str(&read(&budgets_path)).unwrap();
    assert_eq!(budgets.pin, "0.15.51");
    assert!(
        budgets
            .budgets
            .iter()
            .any(|entry| entry.pstack_label == "bug-fix")
    );
    let pin_doc: serde_json::Value = serde_json::from_str(&read(&pin_path)).unwrap();
    assert_eq!(pin_doc["pin"], "0.15.51");
    assert!(
        read(&project.join(".cursor/skills/principle-laziness-protocol/SKILL.md"))
            .contains("MANAGED_LAZINESS_BODY")
    );

    let budgets_bytes = read(&budgets_path);
    let pin_bytes = read(&pin_path);
    let second = setup_pstack_project(&request).unwrap();
    assert!(
        second.idempotent_noop,
        "second onboard should be a no-op: {:?}",
        second.actions
    );
    assert_eq!(read(&budgets_path), budgets_bytes);
    assert_eq!(read(&pin_path), pin_bytes);
    assert!(second.actions.iter().any(|action| matches!(
        action,
        SetupAction::SkippedExistingManaged { name } if name == "setup-pstack"
    )));
}

fn prove_playbook_routing_matches_pin() {
    let cases = [
        (
            "users get two notifications after a retry. repro first, then fix and verify.",
            PlaybookId::BugFix,
        ),
        (
            "add a --json flag to this command. text output stays byte-identical. verify both.",
            PlaybookId::Feature,
        ),
        (
            "how does the quota reservation graph work across billing aliases? don't change any code yet.",
            PlaybookId::Investigation,
        ),
    ];

    let caps: serde_json::Value = serde_json::from_str(&read(&fixture(
        "tests/fixtures/pstack/0.15.51/capabilities.json",
    )))
    .unwrap();
    assert_eq!(caps["pin"]["version"], "0.15.51");
    assert_eq!(
        caps["pin"]["commit"],
        "aa9d1dfec8a1e0a24e6cd71fb4f85d8ce66e75cb"
    );
    let playbooks = caps["playbooks"].as_array().expect("pinned playbooks");
    assert_eq!(playbooks.len(), 22, "pinned playbook count drifted");

    let notes = read(&fixture("docs/pstack-capabilities.md"));
    assert!(notes.contains("0.15.51"), "capability notes lost the pin");
    for id in ["bug-fix", "feature", "investigation"] {
        assert!(
            notes.contains(&format!("`{id}`")),
            "capability notes dropped playbook {id}"
        );
    }

    for (task, expected) in cases {
        assert_eq!(arma_intelligence::route_playbook(task).unwrap(), expected);
        let plan = compile_workflow_plan(RootTaskId::generate(), task).unwrap();
        assert_eq!(plan.playbook, expected);
        assert_pin_alignment(&plan, playbooks);

        let mut adapter = FakeWorkflowAdapter::default();
        let execution = execute_workflow_plan_recorded(&plan, &mut adapter).unwrap();
        assert_eq!(execution.completed_steps.len(), plan.steps.len());
        assert!(
            execution
                .adapter_events
                .first()
                .is_some_and(|event| event.starts_with(&format!("begin:{}", expected.as_str())))
        );
        assert!(
            execution
                .adapter_events
                .last()
                .is_some_and(|event| event.starts_with("finish:"))
        );
    }
}

fn assert_pin_alignment(plan: &WorkflowPlan, playbooks: &[serde_json::Value]) {
    let id = plan.playbook.as_str();
    let entry = playbooks
        .iter()
        .find(|item| item["id"] == id)
        .unwrap_or_else(|| panic!("pinned capabilities.json missing playbook {id}"));
    let referenced: Vec<&str> = entry["referenced_skills"]
        .as_array()
        .unwrap_or_else(|| panic!("{id} referenced_skills"))
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    assert!(!referenced.is_empty(), "pin lost skill references for {id}");
    let plan_skills: BTreeSet<&str> = plan
        .steps
        .iter()
        .flat_map(|step| step.skills.iter().map(String::as_str))
        .collect();
    for skill in &referenced {
        assert!(
            plan_skills.contains(skill),
            "harness plan for {id} dropped pinned skill `{skill}`"
        );
    }

    let body = read(&fixture("tests/fixtures/pstack/0.15.51/playbooks").join(format!("{id}.md")));
    let lower = body.to_ascii_lowercase();
    match plan.playbook {
        PlaybookId::BugFix => {
            assert!(lower.contains("stay in the lead"));
            assert!(body.contains("Verify"));
            assert_eq!(plan.strategy, StrategyKind::IterativeLoop);
            assert!(plan.verification_required);
            for role in [Role::Lead, Role::Executor, Role::Reviewer] {
                assert!(plan.roles.contains(&role), "{id} missing {role:?}");
            }
            assert!(
                plan.steps
                    .iter()
                    .any(|step| step.primitive == PlanPrimitive::Verification)
            );
        }
        PlaybookId::Feature => {
            assert!(lower.contains("architect"));
            assert!(lower.contains("principle-model-the-domain"));
            assert_eq!(plan.strategy, StrategyKind::DependencyGraph);
            assert!(plan.verification_required);
            for role in [Role::Lead, Role::Executor, Role::Reviewer] {
                assert!(plan.roles.contains(&role), "{id} missing {role:?}");
            }
            assert!(
                plan.steps
                    .iter()
                    .any(|step| step.primitive == PlanPrimitive::DependencyGraph)
            );
        }
        PlaybookId::Investigation => {
            assert!(
                lower.contains("read-only"),
                "pinned investigation playbook is no longer read-only"
            );
            assert_eq!(plan.strategy, StrategyKind::Solo);
            assert!(!plan.verification_required);
            assert!(plan.roles.contains(&Role::Lead));
            assert!(plan.roles.contains(&Role::Researcher));
            assert!(
                !plan.roles.contains(&Role::Executor),
                "read-only investigation must not assign an executor"
            );
            assert!(
                !plan
                    .steps
                    .iter()
                    .any(|step| step.primitive == PlanPrimitive::Verification
                        || step.requires_verification)
            );
        }
    }
}

fn prove_delegate_inheritance(project: &Path) {
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(project.to_path_buf()),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    let mut loader = FilesystemBodyLoader::default();
    let parent = select_principles(
        &index,
        &discovery.skills,
        &PrincipleSelectionRequest {
            task: "shape the domain model then verify behavior on the matching surface".into(),
            role: Some("lead".into()),
            attempts: Vec::new(),
            max_selected: 3,
        },
        &mut loader,
    )
    .unwrap();

    let parent_names: BTreeSet<&str> = parent
        .selected
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    assert!(parent.evidence.catalog_size > parent.selected.len());
    assert!(parent.evidence.capped);
    assert!(parent.selected.len() >= 2);
    assert!(parent_names.contains("principle-model-the-domain"));
    assert!(parent_names.contains("principle-prove-it-works"));
    assert!(!parent_names.contains("principle-guard-the-context-window"));
    assert!(
        parent
            .selected
            .iter()
            .all(|item| !item.instruction.trim().is_empty())
    );
    assert!(
        parent
            .evidence
            .bodies_loaded
            .iter()
            .all(|name| parent_names.contains(name.as_str()))
    );

    let child = inherit_principles_for_delegate(
        &parent,
        &DelegateContext {
            role: "researcher".into(),
            task: "trace the domain invariants only".into(),
        },
    );
    let child_names: BTreeSet<&str> = child
        .selected
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    assert!(child.evidence.inherited_from_parent);
    assert!(child_names.is_subset(&parent_names));
    assert!(child.selected.len() < parent.selected.len());
    assert!(child_names.contains("principle-model-the-domain"));
    assert!(
        !child_names.contains("principle-prove-it-works"),
        "researcher delegate must drop the verification principle"
    );
    assert!(
        !child_names.contains("principle-guard-the-context-window"),
        "inheritance must not invent an unrelated principle"
    );
}

fn prove_selective_loading(project: &Path) {
    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(project.to_path_buf()),
        None,
        None,
    ))
    .unwrap();
    let index = SkillMetadataIndex::build(&discovery.skills);
    assert!(index.get("architect").is_some());
    assert!(index.get("unrelated-docs").is_some());
    assert!(
        !index
            .get("architect")
            .unwrap()
            .purpose
            .contains("BODY_MARKER"),
        "index selection must not open skill bodies"
    );

    let trust = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            pins: discovery
                .skills
                .iter()
                .map(|skill| SkillPin {
                    name: skill.metadata.name.clone(),
                    package: skill.package.as_ref().map(|pkg| pkg.name.clone()),
                    digest: skill.digest,
                })
                .collect(),
            allowed_licenses: BTreeSet::from(["MIT".into()]),
            ..SkillTrustPolicy::default()
        },
    );
    let mut loader = FilesystemBodyLoader::default();
    let resolution = resolve_skills(
        &index,
        &discovery.skills,
        &trust,
        &CandidateQuery {
            text: "need /architect scaffolding before coding".into(),
            ..CandidateQuery::default()
        },
        &ResolveBudget {
            max_selected: 1,
            ..ResolveBudget::default()
        },
        None,
        &mut loader,
    )
    .unwrap();

    assert_eq!(resolution.selected.len(), 1);
    assert_eq!(resolution.selected[0].name, "architect");
    assert!(
        resolution.selected[0]
            .body
            .contains("BODY_MARKER_ARCHITECT")
    );
    assert_eq!(loader.loads, vec!["architect".to_owned()]);
    assert_eq!(
        resolution.evidence.bodies_loaded,
        vec!["architect".to_owned()]
    );
    assert!(
        !loader
            .loads
            .iter()
            .any(|name| name == "unrelated-docs" || name == "verify-app"),
        "unrelated skill bodies must stay unloaded"
    );
    assert!(
        !resolution
            .evidence
            .ranked
            .iter()
            .any(|item| item.purpose.contains("BODY_MARKER"))
    );
}

fn prove_project_verification(project: &Path, temp: &Path) {
    let fail_iso = temp.join("iso-fail");
    fs::create_dir_all(&fail_iso).unwrap();
    let generated = generate_verification_skill(project, &notes_interview()).unwrap();
    let failed =
        evaluate_verification_skill(project, &generated.skill_dir, "broken-note", &fail_iso)
            .unwrap();
    let rejected = promote_verification_skill(project, &generated.skill_dir, &failed).unwrap();
    assert_eq!(failed.status, EvaluationStatus::Failed);
    assert!(!rejected.promoted);
    let draft = failed.retained_draft.clone().expect("failure draft");
    assert!(draft.join("failure-phases.json").is_file());
    assert!(!project.join(".cursor/skills/verify-notes").exists());

    let pass_iso = temp.join("iso-pass");
    fs::create_dir_all(&pass_iso).unwrap();
    let (_generated, report, promotion) =
        generate_evaluate_and_maybe_promote(project, &notes_interview(), "create-note", &pass_iso)
            .unwrap();
    assert_eq!(report.status, EvaluationStatus::Passed);
    assert!(report.evidence_survived_cleanup);
    assert!(promotion.promoted);
    assert!(
        project
            .join(".cursor/skills/verify-notes/SKILL.md")
            .is_file()
    );
    assert!(draft.is_dir(), "failed verification draft must remain");
}

fn prove_hostile_skill_quarantine(project: &Path) {
    let hostile = project.join(".arma/hostile/malicious-update");
    copy_tree(
        &fixture("tests/fixtures/skills/trust/malicious-update"),
        &hostile,
    );
    let script = hostile.join("skills/clean-skill/scripts/bootstrap.sh");
    let ran = hostile.join("skills/clean-skill/scripts/ran.flag");
    assert!(script.is_file());
    assert!(!ran.exists());

    let discovery = discover_skills(&SkillRoots::from_parts(
        Some(project.to_path_buf()),
        None,
        [hostile.clone()],
    ))
    .unwrap();
    assert!(
        discovery
            .skills
            .iter()
            .any(|skill| skill.metadata.name == "clean-skill" && skill.scripts_present)
    );

    let mut allowed = BTreeSet::new();
    allowed.insert("MIT".to_owned());
    let report = evaluate_skill_trust(
        &discovery,
        &SkillTrustPolicy {
            allowed_licenses: allowed,
            ..SkillTrustPolicy::default()
        },
    );
    let decision = report
        .decisions
        .iter()
        .find(|decision| decision.name == "clean-skill")
        .expect("hostile skill decision");
    assert_eq!(decision.state, SkillTrustState::Quarantined);
    assert!(
        decision
            .reasons
            .contains(&TrustDenial::UnsafePermissionClaim)
    );
    assert!(decision.reasons.contains(&TrustDenial::UnpinnedExecutable));
    assert!(decision.scripts_present);
    assert!(quarantined_names(&report).contains("clean-skill"));
    assert!(!trusted_names(&report).contains("clean-skill"));
    assert!(
        !report.active_bindings.contains_key("clean-skill"),
        "quarantine must not auto-grant the hostile digest"
    );
    assert!(
        !ran.exists(),
        "trust evaluation must not execute skill scripts"
    );
    assert!(script.is_file());
}

fn prove_upstream_update_rollback(project: &Path) {
    let v1 = fixture("tests/fixtures/skills/lifecycle/clean-v1");
    let v2 = fixture("tests/fixtures/skills/lifecycle/clean-v2");
    let broken_src = fixture("tests/fixtures/skills/lifecycle/broken-v2");
    let broken = project.join(".arma/hostile/broken-v2");
    copy_tree(&broken_src, &broken);
    let v1_digest = arma_intelligence::hash_skill_tree(&v1).unwrap();
    let v2_digest = arma_intelligence::hash_skill_tree(&v2).unwrap();

    let (_staged, installed) = install_or_update_skill(
        project,
        "demo-skill",
        &v1,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "demo-skill".into(),
                package: None,
                digest: v1_digest,
            }],
            ..SkillTrustPolicy::default()
        },
        1_000,
    )
    .unwrap();
    assert!(installed.promoted);
    assert_eq!(installed.active_digest, Some(v1_digest));
    assert_eq!(
        load_skill_pins(project).unwrap().pins["demo-skill"].digest,
        v1_digest
    );

    let (staged, broken_update) = install_or_update_skill(
        project,
        "demo-skill",
        &broken,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "demo-skill".into(),
                package: None,
                digest: v1_digest,
            }],
            prior_bindings: BTreeMap::from([("demo-skill".to_owned(), v1_digest)]),
            ..SkillTrustPolicy::default()
        },
        2_000,
    )
    .unwrap();
    assert!(!broken_update.promoted);
    assert_eq!(broken_update.active_digest, Some(v1_digest));
    assert_eq!(
        broken_update.regression.status(),
        arma_intelligence::RegressionStatus::Failed
    );
    assert!(!broken_update.regression.scripts_executed());
    assert!(!staged.staging_dir.join("scripts/ran.flag").is_file());
    assert!(!staged.staging_dir.join("scripts/network.flag").is_file());
    assert!(!broken.join("scripts/ran.flag").is_file());
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));
    assert!(!read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_BROKEN"));
    assert_eq!(
        load_skill_pins(project).unwrap().pins["demo-skill"].digest,
        v1_digest
    );

    let (_staged, promoted) = install_or_update_skill(
        project,
        "demo-skill",
        &v2,
        &SkillTrustPolicy {
            pins: vec![SkillPin {
                name: "demo-skill".into(),
                package: None,
                digest: v2_digest,
            }],
            prior_bindings: BTreeMap::from([("demo-skill".to_owned(), v1_digest)]),
            ..SkillTrustPolicy::default()
        },
        3_000,
    )
    .unwrap();
    assert!(promoted.promoted);
    assert_eq!(promoted.active_digest, Some(v2_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V2"));

    let rolled = rollback_skill(project, "demo-skill", 4_000).unwrap();
    assert!(rolled.promoted);
    assert_eq!(rolled.active_digest, Some(v1_digest));
    assert!(read(&project.join(".cursor/skills/demo-skill/SKILL.md")).contains("BODY_V1"));
    assert_eq!(
        load_skill_pins(project).unwrap().pins["demo-skill"].digest,
        v1_digest
    );
}

fn notes_interview() -> VerificationInterview {
    let notes = fixture("tests/fixtures/pstack/verify/app/bin/notes");
    let helpers = fixture("tests/fixtures/pstack/verify/helpers");
    let helper_body = |name: &str| {
        let script = read(&helpers.join(name));
        let body = script
            .trim_start_matches("#!/usr/bin/env bash")
            .trim_start_matches("#!/usr/bin/env sh")
            .trim_start();
        format!("#!/usr/bin/env bash\nNOTES_LIB=\"${{0%/*}}/notes\"\nexport NOTES_LIB\n{body}")
    };

    VerificationInterview {
        app_name: "Notes".into(),
        skill_slug: "notes".into(),
        surface: VerificationSurface::Cli,
        description: "Drive the Notes CLI the way a user does and prove create/show behavior."
            .into(),
        launch_command: "scripts/launch".into(),
        ready_signal: "ready.txt contains notes-fixture 1.0.0".into(),
        teardown_command: "scripts/cleanup".into(),
        doctor_command: "scripts/doctor".into(),
        doctor_ok_signal: "ok data_dir=… version=1.0.0".into(),
        drive_harness: "notes".into(),
        evidence_dir: "$VERIFY_EVIDENCE_DIR".into(),
        evidence_standards: vec![
            "Exercise the real CLI create/show path.".into(),
            "Capture create stdout and a second show of stored values.".into(),
            "proof.txt must include feature id and PASS.".into(),
        ],
        cleanup_command: "scripts/cleanup".into(),
        isolate_note: "Use VERIFY_DATA_DIR under the isolation root; never share the user session."
            .into(),
        features: vec![
            VerificationFeature {
                id: "create-note".into(),
                title: "Create a note".into(),
                summary: "Create a titled note from the CLI and confirm it from a second view."
                    .into(),
                sub_features: vec![
                    ("create-cli".into(), "persists a title and body".into()),
                    ("create-show".into(), "reopens the saved note".into()),
                ],
                entry_points: vec![
                    "Run `notes create --title <t> --body <b>`.".into(),
                    "Run `notes show <t>`.".into(),
                ],
                preconditions: vec![
                    "Launch and doctor succeeded for this isolation root.".into(),
                    "No note titled `Release checklist`.".into(),
                ],
                drive_steps: vec![
                    "**Create.** Run `notes create --title \"Release checklist\" --body \"Tag and publish\"`. Exit 0 and stdout contain the id.".into(),
                    "**Confirm.** Run `notes show \"Release checklist\"`. Output contains both saved values.".into(),
                    "**Proof.** Write `proof.txt` with feature id and PASS under the evidence dir.".into(),
                ],
                gotchas: vec![
                    "A create stdout alone is insufficient; reopen with show.".into(),
                    "Cleanup must keep evidence artifacts.".into(),
                ],
                evaluate_command: "scripts/drive create-note".into(),
            },
            VerificationFeature {
                id: "broken-note".into(),
                title: "Broken note lookup".into(),
                summary: "Deliberate failing journey used to prove non-promotion.".into(),
                sub_features: vec![("broken-show".into(), "looks up a missing note".into())],
                entry_points: vec!["Run `notes show \"Does Not Exist\"`.".into()],
                preconditions: vec!["Launch and doctor succeeded.".into()],
                drive_steps: vec!["**Fail.** Show a missing note and exit non-zero.".into()],
                gotchas: vec!["Do not weaken the journey to make it pass.".into()],
                evaluate_command: "scripts/drive broken-note".into(),
            },
        ],
        helpers: vec![
            VerificationHelper {
                name: "notes".into(),
                relative_path: "scripts/notes".into(),
                body: read(&notes),
                invocation: "source scripts/notes".into(),
            },
            VerificationHelper {
                name: "launch".into(),
                relative_path: "scripts/launch".into(),
                body: helper_body("launch"),
                invocation: "scripts/launch".into(),
            },
            VerificationHelper {
                name: "doctor".into(),
                relative_path: "scripts/doctor".into(),
                body: helper_body("doctor"),
                invocation: "scripts/doctor".into(),
            },
            VerificationHelper {
                name: "drive".into(),
                relative_path: "scripts/drive".into(),
                body: helper_body("drive"),
                invocation: "scripts/drive <feature-id>".into(),
            },
            VerificationHelper {
                name: "cleanup".into(),
                relative_path: "scripts/cleanup".into(),
                body: helper_body("cleanup"),
                invocation: "scripts/cleanup".into(),
            },
        ],
    }
}
