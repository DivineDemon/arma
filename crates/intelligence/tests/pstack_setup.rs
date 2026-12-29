//! P11.09: idempotent PStack project setup with preserved overrides.

use std::fs;
use std::path::{Path, PathBuf};

use arma_domain::{
    ModelId, ModelRoute, ProviderAccountId, ProviderId, ReasoningEffort, Role, RolePolicy,
};
use arma_intelligence::{
    BudgetTier, SetupAction, SetupError, SetupRequest, SkillOrigin, default_pstack_skill_names,
    setup_pstack_project,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/pstack/setup")
        .canonicalize()
        .unwrap()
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

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn fresh_repo_onboards_twice_idempotently() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("fresh");
    fs::create_dir_all(&project).unwrap();
    let managed = fixtures().join("managed");
    let policies = harness_policies();
    let request = SetupRequest {
        project_root: &project,
        harness_policies: &policies,
        pstack_pin: "0.15.51",
        managed_skills_source: Some(&managed),
        pstack_skill_names: default_pstack_skill_names(),
    };

    let first = setup_pstack_project(&request).unwrap();
    assert!(!first.idempotent_noop);
    assert!(
        first
            .actions
            .iter()
            .any(|action| matches!(action, SetupAction::InstalledManagedSkill { name } if name == "setup-pstack"))
    );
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
    let first_budgets = read(&budgets_path);
    let first_pin = read(&pin_path);
    let laziness = read(&project.join(".cursor/skills/principle-laziness-protocol/SKILL.md"));
    assert!(laziness.contains("MANAGED_LAZINESS_BODY"));

    let second = setup_pstack_project(&request).unwrap();
    assert!(
        second.idempotent_noop,
        "second onboard should be a no-op: {:?}",
        second.actions
    );
    assert_eq!(read(&budgets_path), first_budgets);
    assert_eq!(read(&pin_path), first_pin);
    assert_eq!(
        read(&project.join(".cursor/skills/principle-laziness-protocol/SKILL.md")),
        laziness
    );
    assert!(second.actions.iter().any(|action| matches!(
        action,
        SetupAction::SkippedExistingManaged { name } if name == "setup-pstack"
    )));
}

#[test]
fn managed_skill_dir_with_slash_in_name_fails() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("proj");
    fs::create_dir_all(&project).unwrap();
    let managed = temp.path().join("managed");
    // A skill dir nested at `<managed>/evil/name` gets the managed name
    // `evil/name`, which is not a safe path segment.
    fs::create_dir_all(managed.join("evil").join("name")).unwrap();
    fs::write(
        managed.join("evil").join("name").join("SKILL.md"),
        "---\nname: evil/name\n---\n",
    )
    .unwrap();

    let policies = harness_policies();
    let request = SetupRequest {
        project_root: &project,
        harness_policies: &policies,
        pstack_pin: "0.15.51",
        managed_skills_source: Some(&managed),
        pstack_skill_names: default_pstack_skill_names(),
    };

    match setup_pstack_project(&request) {
        Err(SetupError::InvalidManagedSkillName(name)) => assert_eq!(name, "evil/name"),
        other => panic!("expected invalid managed skill name, got {other:?}"),
    }
    assert!(
        !project.join(".cursor/skills/evil").exists(),
        "managed skill traversal must not create directories under the skills dir"
    );
}

#[test]
fn mature_repo_preserves_user_skills_and_original_pstack() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("mature");
    copy_tree(&fixtures().join("mature-seed"), &project);
    let managed = fixtures().join("managed");
    let policies = harness_policies();
    let request = SetupRequest {
        project_root: &project,
        harness_policies: &policies,
        pstack_pin: "0.15.51",
        managed_skills_source: Some(&managed),
        pstack_skill_names: default_pstack_skill_names(),
    };

    let user_before = read(&project.join(".cursor/skills/my-workflow/SKILL.md"));
    let pstack_before = read(&project.join(".cursor/skills/principle-laziness-protocol/SKILL.md"));
    assert!(user_before.contains("USER_WORKFLOW_BODY"));
    assert!(pstack_before.contains("ORIGINAL_PSTACK_LAZINESS_BODY"));

    let first = setup_pstack_project(&request).unwrap();
    assert!(first.actions.iter().any(|action| matches!(
        action,
        SetupAction::PreservedUserSkill { name } if name == "my-workflow"
    )));
    assert!(first.actions.iter().any(|action| matches!(
        action,
        SetupAction::PreservedPstackContent { name } if name == "principle-laziness-protocol"
    )));
    assert!(first.actions.iter().any(|action| matches!(
        action,
        SetupAction::AppliedOverride { label } if label == "bug-fix"
    )));
    let bug = first
        .role_budgets
        .iter()
        .find(|entry| entry.pstack_label == "bug-fix")
        .unwrap();
    assert_eq!(bug.budget_tier, BudgetTier::Large);
    assert_eq!(
        bug.reasoning_effort
            .as_ref()
            .map(|effort| effort.0.as_str()),
        Some("xhigh")
    );
    assert!(bug.from_override);

    // Missing managed skills still install; existing PStack leaf stays original.
    assert!(first.actions.iter().any(|action| matches!(
        action,
        SetupAction::InstalledManagedSkill { name } if name == "setup-pstack"
    )));
    assert_eq!(
        read(&project.join(".cursor/skills/my-workflow/SKILL.md")),
        user_before
    );
    assert_eq!(
        read(&project.join(".cursor/skills/principle-laziness-protocol/SKILL.md")),
        pstack_before
    );
    assert!(
        first
            .compatible_skills
            .iter()
            .any(|skill| skill.name == "my-workflow" && skill.origin == SkillOrigin::User)
    );

    let budgets_after_first = read(&project.join(".arma/pstack/role-budgets.json"));
    let second = setup_pstack_project(&request).unwrap();
    assert!(second.idempotent_noop);
    assert_eq!(
        read(&project.join(".arma/pstack/role-budgets.json")),
        budgets_after_first
    );
    assert_eq!(
        read(&project.join(".cursor/skills/my-workflow/SKILL.md")),
        user_before
    );
    assert_eq!(
        read(&project.join(".cursor/skills/principle-laziness-protocol/SKILL.md")),
        pstack_before
    );
    // Override file itself is never rewritten by setup.
    assert!(
        project
            .join(".arma/pstack/role-budgets.override.json")
            .is_file()
    );
}
