use std::collections::BTreeSet;
use std::num::NonZeroU32;

use arma_domain::*;

fn budget(units: u64) -> TeamBudget {
    TeamBudget {
        tokens: units,
        spend_pico_usd: units,
        attempts: units,
        time_ms: 100,
    }
}

// Lead -> sublead -> engineer, and a reviewer reporting directly to the lead.
fn fixture() -> (TeamMandate, TeamPlan) {
    let criterion = AcceptanceCriterionId::generate();
    let extra = AcceptanceCriterionId::generate();
    let lead = AgentId::generate();
    let sublead = AgentId::generate();
    let member = |agent_id, manager, role, scope: &str, units, nested| TeamMember {
        agent_id,
        manager,
        role,
        contract: TeamContract {
            edit_scope: BTreeSet::from([scope.to_owned()]),
            acceptance: if nested {
                BTreeSet::from([criterion, extra])
            } else {
                BTreeSet::from([criterion])
            },
            budget: budget(units),
        },
        work_units: vec![],
    };
    let members = vec![
        member(lead, None, Role::Lead, "src", 100, false),
        member(sublead, Some(lead), Role::Lead, "src/api", 60, true),
        TeamMember {
            work_units: vec![WorkUnitId::generate(), WorkUnitId::generate()],
            ..member(
                AgentId::generate(),
                Some(sublead),
                Role::Executor,
                "src/api/lib.rs",
                40,
                true,
            )
        },
        member(
            AgentId::generate(),
            Some(lead),
            Role::Reviewer,
            "src",
            40,
            false,
        ),
    ];
    let mandate = TeamMandate {
        root_task_id: RootTaskId::generate(),
        node_id: StrategyNodeId::generate(),
        lead,
        max_depth: 2,
        max_members: members.len() as u64,
        contract: members[0].contract.clone(),
    };
    let plan = TeamPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: mandate.root_task_id,
        node_id: mandate.node_id,
        members,
    };
    (mandate, plan)
}

#[test]
fn nested_contract_round_trips_and_resolves_ownership_budgets_and_escalation() {
    let (mandate, mut plan) = fixture();
    let [lead, sublead, engineer, reviewer] = [0, 1, 2, 3].map(|i| plan.members[i].agent_id);
    let units = plan.members[2].work_units.clone();
    plan.members.reverse();
    let decoded: TeamPlan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
    assert_eq!(plan, decoded);
    let hierarchy = decoded.validate(&mandate).unwrap();
    for unit in units {
        assert_eq!(hierarchy.owner(unit), Some(engineer));
        assert!(hierarchy.can_assign(sublead, unit, engineer));
        assert!(!hierarchy.can_assign(lead, unit, engineer));
        assert!(!hierarchy.can_assign(lead, unit, reviewer));
        assert!(!hierarchy.can_assign(engineer, unit, engineer));
    }
    assert_eq!(hierarchy.owner(WorkUnitId::generate()), None);
    assert_eq!(hierarchy.member(reviewer).unwrap().role, Role::Reviewer);
    assert_eq!(hierarchy.retained_budget(lead), Some(budget(0)));
    assert_eq!(hierarchy.retained_budget(sublead), Some(budget(20)));
    assert_eq!(hierarchy.retained_budget(engineer), Some(budget(40)));
    assert_eq!(
        hierarchy.escalation_target(engineer),
        Some(TeamEscalation::Manager(sublead))
    );
    assert_eq!(
        hierarchy.escalation_target(sublead),
        Some(TeamEscalation::Manager(lead))
    );
    assert_eq!(
        hierarchy.escalation_target(lead),
        Some(TeamEscalation::TaskAuthority(mandate.root_task_id))
    );
}

#[test]
fn delegation_requires_one_appointed_lead_and_a_known_supervisor_with_authority() {
    let (mandate, mut plan) = fixture();
    plan.members[1].manager = None;
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::InvalidRoot
    );
    plan.members[1].manager = Some(mandate.lead);
    plan.members[0].role = Role::Executor;
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::InvalidRoot
    );
    plan.members[0].role = Role::Lead;
    plan.members[1].role = Role::Executor;
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::CannotDelegate(plan.members[1].agent_id)
    );
    plan.members[1].role = Role::Lead;
    let unknown = AgentId::generate();
    plan.members[2].manager = Some(unknown);
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::UnknownManager(unknown)
    );
}

#[test]
fn rejects_self_cycles_and_disconnected_multi_agent_cycles() {
    let (mandate, mut plan) = fixture();
    plan.members[1].manager = Some(plan.members[1].agent_id);
    assert_eq!(plan.validate(&mandate).unwrap_err(), TeamPlanError::Cycle);
    plan.members[2].role = Role::Lead;
    plan.members[1].manager = Some(plan.members[2].agent_id);
    assert_eq!(plan.validate(&mandate).unwrap_err(), TeamPlanError::Cycle);
}

#[test]
fn mandate_bounds_depth_size_identity_and_wire_version() {
    let (mut mandate, mut plan) = fixture();
    mandate.max_depth = 1;
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::DepthExceeded(plan.members[2].agent_id)
    );
    mandate.max_members = 3;
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::MemberCount
    );
    mandate.node_id = StrategyNodeId::generate();
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::MandateMismatch
    );
    plan.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::UnsupportedSchema(plan.schema_version)
    );
    let mut wire = serde_json::to_value(&plan).unwrap();
    wire["members"][2]["contract"]["may_delegate"] = true.into();
    assert!(serde_json::from_value::<TeamPlan>(wire).is_err());
}

#[test]
fn work_and_members_have_unique_identities() {
    let (mandate, mut plan) = fixture();
    let unit = plan.members[2].work_units[0];
    plan.members[3].work_units.push(unit);
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::DuplicateWork(unit)
    );
    plan.members[3] = plan.members[2].clone();
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::DuplicateMember(plan.members[2].agent_id)
    );
}

#[test]
fn scope_uses_whole_path_components_and_cannot_escape_the_immediate_parent() {
    let (mandate, mut plan) = fixture();
    for path in ["src", "src/api2/mod.rs", "tests/api"] {
        plan.members[2].contract.edit_scope = BTreeSet::from([path.into()]);
        assert_eq!(
            plan.validate(&mandate).unwrap_err(),
            TeamPlanError::ScopeExpansion {
                agent: plan.members[2].agent_id,
                path: path.into(),
            }
        );
    }
    for path in [
        "src/api/../other",
        "/src/api",
        "src/api//nested",
        "src/api/./other",
        "src/api/\\other",
    ] {
        plan.members[2].contract.edit_scope = BTreeSet::from([path.into()]);
        assert_eq!(
            plan.validate(&mandate).unwrap_err(),
            TeamPlanError::InvalidPath(path.into())
        );
    }
    plan.members[2].contract.edit_scope.clear();
    plan.validate(&mandate).unwrap();
    plan.members[0].contract.edit_scope.insert("docs".into());
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::ScopeExpansion {
            agent: mandate.lead,
            path: "docs".into()
        }
    );
}

#[test]
fn descendants_keep_obligations_added_by_intermediate_leads() {
    let (mandate, mut plan) = fixture();
    let inherited = *plan.members[1]
        .contract
        .acceptance
        .difference(&mandate.contract.acceptance)
        .next()
        .unwrap();
    plan.members[2].contract.acceptance.remove(&inherited);
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::DroppedCriterion {
            agent: plan.members[2].agent_id,
            criterion: inherited,
        }
    );
}

#[test]
fn budgets_cannot_expand_through_a_child_a_sibling_or_the_appointed_lead() {
    let (mut mandate, plan) = fixture();
    for dimension in [
        BudgetDimension::Tokens,
        BudgetDimension::SpendPicoUsd,
        BudgetDimension::Attempts,
        BudgetDimension::TimeMs,
    ] {
        let mut changed = plan.clone();
        let budget = &mut changed.members[2].contract.budget;
        match dimension {
            BudgetDimension::Tokens => budget.tokens = 61,
            BudgetDimension::SpendPicoUsd => budget.spend_pico_usd = 61,
            BudgetDimension::Attempts => budget.attempts = 61,
            BudgetDimension::TimeMs => budget.time_ms = 101,
        }
        assert_eq!(
            changed.validate(&mandate).unwrap_err(),
            TeamPlanError::OverBudget {
                agent: changed.members[2].agent_id,
                dimension,
            }
        );
    }
    let mut changed = plan.clone();
    mandate.contract.budget.tokens = u64::MAX;
    changed.members[0].contract.budget.tokens = u64::MAX;
    changed.members[1].contract.budget.tokens = u64::MAX;
    assert_eq!(
        changed.validate(&mandate).unwrap_err(),
        TeamPlanError::OverBudget {
            agent: changed.members[3].agent_id,
            dimension: BudgetDimension::Tokens,
        }
    );
    mandate.contract.budget.spend_pico_usd = 0;
    assert_eq!(
        plan.validate(&mandate).unwrap_err(),
        TeamPlanError::OverBudget {
            agent: mandate.lead,
            dimension: BudgetDimension::SpendPicoUsd,
        }
    );
}
