//! P17.02: council configuration and membership validation.

use arma_domain::*;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

fn stake(kind: StakeKind, reversibility: StakeReversibility) -> Stake {
    Stake {
        id: StakeId::generate(),
        kind,
        reversibility,
        summary: "fixture".into(),
    }
}

fn mandate(max_members: u32) -> CouncilMandate {
    CouncilMandate {
        decision_id: DecisionId::generate(),
        root_task_id: RootTaskId::generate(),
        config: CouncilConfig::standard(max_members),
    }
}

fn grounds<'a>(stakes: &'a [Stake], risk: CouncilRisk) -> CouncilGrounds<'a> {
    CouncilGrounds {
        stakes,
        criteria: &[],
        risk,
    }
}

fn high_stakes() -> Vec<Stake> {
    vec![
        stake(StakeKind::Security, StakeReversibility::Irreversible),
        stake(StakeKind::Architecture, StakeReversibility::Irreversible),
    ]
}

fn member(seat: CouncilSeat, family: &str) -> CouncilMember {
    CouncilMember {
        agent_id: AgentId::generate(),
        seat,
        role: seat.role(),
        route: ModelRoute {
            provider_id: ProviderId(family.into()),
            account_id: ProviderAccountId::generate(),
            model_id: ModelId(family.into()),
        },
        family: family.into(),
    }
}

fn roster(
    mandate: &CouncilMandate,
    disposition: CouncilDisposition,
    members: Vec<CouncilMember>,
    diversity: DiversityOutcome,
    reason: &str,
) -> CouncilRoster {
    CouncilRoster {
        schema_version: SchemaVersion::V1,
        decision_id: mandate.decision_id,
        root_task_id: mandate.root_task_id,
        disposition,
        members,
        diversity,
        reason: reason.into(),
    }
}

#[test]
fn high_risk_panel_selects_chair_architect_critic_and_security() {
    let stakes = high_stakes();
    let plan = plan_council(
        grounds(&stakes, CouncilRisk::Critical),
        &CouncilConfig::standard(7),
    )
    .unwrap();
    let CouncilPlan::Convened { seats, reason } = plan else {
        panic!("high-risk irreversible stakes should convene");
    };
    assert_eq!(
        seats,
        vec![
            CouncilSeat::Chair,
            CouncilSeat::Architect,
            CouncilSeat::Critic,
            CouncilSeat::SecuritySpecialist,
        ]
    );
    assert!(reason.contains("security"));
    assert!(reason.contains("architecture"));
    assert!(!seats.contains(&CouncilSeat::PerformanceSpecialist));
    assert!(!seats.contains(&CouncilSeat::DomainSpecialist));
    assert_eq!(CouncilSeat::Chair.role(), Role::CouncilChair);
    assert_eq!(CouncilSeat::Architect.role(), Role::Researcher);
    assert_eq!(CouncilSeat::Critic.role(), Role::Reviewer);
    assert_eq!(CouncilSeat::SecuritySpecialist.role(), Role::Reviewer);
}

#[test]
fn low_risk_reversible_work_declines_the_panel() {
    let stakes = vec![stake(
        StakeKind::Correctness,
        StakeReversibility::Reversible,
    )];
    let plan = plan_council(
        grounds(&stakes, CouncilRisk::Trivial),
        &CouncilConfig::standard(7),
    )
    .unwrap();
    let CouncilPlan::Declined { reason } = plan else {
        panic!("trivial reversible work should not convene a council");
    };
    assert_eq!(reason, "trivial reversible work does not warrant a council");
}

#[test]
fn irreversible_security_convenes_even_at_low_risk() {
    let stakes = vec![stake(StakeKind::Security, StakeReversibility::Irreversible)];
    let plan = plan_council(
        grounds(&stakes, CouncilRisk::Low),
        &CouncilConfig::standard(7),
    )
    .unwrap();
    let CouncilPlan::Convened { seats, .. } = plan else {
        panic!("irreversible security should convene");
    };
    assert_eq!(
        seats,
        vec![
            CouncilSeat::Chair,
            CouncilSeat::Researcher,
            CouncilSeat::Critic,
            CouncilSeat::SecuritySpecialist,
        ]
    );
}

#[test]
fn operability_adds_a_performance_specialist_only() {
    let stakes = vec![stake(
        StakeKind::Operability,
        StakeReversibility::Irreversible,
    )];
    let plan = plan_council(
        grounds(&stakes, CouncilRisk::High),
        &CouncilConfig::standard(7),
    )
    .unwrap();
    let CouncilPlan::Convened { seats, .. } = plan else {
        panic!("expected a panel");
    };
    assert!(seats.contains(&CouncilSeat::PerformanceSpecialist));
    assert!(!seats.contains(&CouncilSeat::SecuritySpecialist));
    assert!(!seats.contains(&CouncilSeat::DomainSpecialist));
}

#[test]
fn missing_chair_is_rejected() {
    let stakes = high_stakes();
    let mandate = mandate(7);
    let proposed = roster(
        &mandate,
        CouncilDisposition::Convened,
        vec![
            member(CouncilSeat::Architect, "anthropic"),
            member(CouncilSeat::Critic, "openai"),
            member(CouncilSeat::SecuritySpecialist, "google"),
        ],
        DiversityOutcome::Diverse,
        "convened",
    );
    let error = proposed
        .validate(&mandate, grounds(&stakes, CouncilRisk::Critical))
        .unwrap_err();
    assert_eq!(error, CouncilRosterError::MissingChair);
}

#[test]
fn duplicate_seat_is_rejected() {
    let stakes = high_stakes();
    let mandate = mandate(7);
    let proposed = roster(
        &mandate,
        CouncilDisposition::Convened,
        vec![
            member(CouncilSeat::Chair, "anthropic"),
            member(CouncilSeat::Chair, "openai"),
        ],
        DiversityOutcome::Diverse,
        "convened",
    );
    let error = proposed
        .validate(&mandate, grounds(&stakes, CouncilRisk::Critical))
        .unwrap_err();
    assert_eq!(error, CouncilRosterError::DuplicateSeat(CouncilSeat::Chair));
}

#[test]
fn roster_over_max_members_is_rejected() {
    let stakes = high_stakes();
    let mandate = mandate(2);
    let proposed = roster(
        &mandate,
        CouncilDisposition::Convened,
        vec![
            member(CouncilSeat::Chair, "anthropic"),
            member(CouncilSeat::Architect, "openai"),
            member(CouncilSeat::Critic, "google"),
        ],
        DiversityOutcome::Diverse,
        "convened",
    );
    let error = proposed
        .validate(&mandate, grounds(&stakes, CouncilRisk::Critical))
        .unwrap_err();
    assert_eq!(
        error,
        CouncilRosterError::TooManyMembers { members: 3, max: 2 }
    );
}

#[test]
fn convened_roster_on_low_risk_grounds_is_rejected() {
    let stakes = vec![stake(
        StakeKind::Correctness,
        StakeReversibility::Reversible,
    )];
    let mandate = mandate(7);
    let proposed = roster(
        &mandate,
        CouncilDisposition::Convened,
        vec![
            member(CouncilSeat::Chair, "anthropic"),
            member(CouncilSeat::Researcher, "openai"),
            member(CouncilSeat::Critic, "google"),
        ],
        DiversityOutcome::Diverse,
        "convened",
    );
    let error = proposed
        .validate(&mandate, grounds(&stakes, CouncilRisk::Trivial))
        .unwrap_err();
    assert_eq!(error, CouncilRosterError::DispositionMismatch);
}

#[test]
fn config_and_roster_reject_unknown_and_private_fields() {
    let stakes = high_stakes();
    let mandate = mandate(7);
    let plan = plan_council(grounds(&stakes, CouncilRisk::Critical), &mandate.config).unwrap();
    let CouncilPlan::Convened { seats, reason } = plan else {
        panic!("expected a panel");
    };
    let proposed = roster(
        &mandate,
        CouncilDisposition::Convened,
        seats
            .iter()
            .map(|seat| member(*seat, "anthropic"))
            .collect(),
        DiversityOutcome::Unavailable,
        &reason,
    );
    let validated = proposed
        .validate(&mandate, grounds(&stakes, CouncilRisk::Critical))
        .unwrap();
    assert!(validated.convened());

    let config_wire = serde_json::to_value(&mandate.config).unwrap();
    assert_eq!(config_wire["schema_version"], 1);
    assert_no_private_keys(&config_wire);
    reject_unknown::<CouncilConfig>(&config_wire);

    let roster_wire = serde_json::to_value(&proposed).unwrap();
    assert_no_private_keys(&roster_wire);
    reject_unknown::<CouncilRoster>(&roster_wire);
    assert!(roster_wire.get("private_reasoning").is_none());
}

fn assert_no_private_keys(value: &serde_json::Value) {
    match value {
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_private_keys(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                assert!(!PRIVATE_KEYS.contains(&key.as_str()), "{key}");
                assert_no_private_keys(child);
            }
        }
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {}
    }
}

fn reject_unknown<T: serde::de::DeserializeOwned>(wire: &serde_json::Value) {
    let mut edited = wire.clone();
    let object = edited.as_object_mut().expect("object");
    object.insert(
        "chain_of_thought".into(),
        serde_json::Value::String("hidden".into()),
    );
    assert!(serde_json::from_value::<T>(edited).is_err());
}
