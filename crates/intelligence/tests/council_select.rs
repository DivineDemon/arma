//! P17.02: automatic council membership. Offline fixtures only; no model calls.

use std::collections::BTreeSet;

use arma_domain::{
    AgentId, CouncilConfig, CouncilDisposition, CouncilMandate, CouncilRisk, CouncilSeat,
    DecisionId, DiversityOutcome, DiversityPreference, ModelId, ModelRoute, ProviderAccountId,
    ProviderId, RootTaskId, SchemaVersion, SpecialistPolicy, Stake, StakeId, StakeKind,
    StakeReversibility,
};
use arma_intelligence::{
    Complexity, CouncilCandidate, CouncilSelectionRequest, RiskLevel, council_risk_from_profile,
    select_council,
};

fn stake(kind: StakeKind, reversibility: StakeReversibility) -> Stake {
    Stake {
        id: StakeId::generate(),
        kind,
        reversibility,
        summary: "fixture".into(),
    }
}

fn mandate(diversity: DiversityPreference) -> CouncilMandate {
    CouncilMandate {
        decision_id: DecisionId::generate(),
        root_task_id: RootTaskId::generate(),
        config: CouncilConfig {
            schema_version: SchemaVersion::V1,
            max_members: 7,
            required_seats: BTreeSet::from([CouncilSeat::Chair]),
            specialist_policy: SpecialistPolicy::WhenWarranted,
            diversity,
        },
    }
}

fn route(provider: &str, model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId(provider.into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn candidate(family: &str, seats: &[CouncilSeat]) -> CouncilCandidate {
    CouncilCandidate {
        agent_id: AgentId::generate(),
        route: route(family, family),
        family: family.into(),
        seats: seats.iter().copied().collect(),
    }
}

fn all_seats() -> Vec<CouncilSeat> {
    vec![
        CouncilSeat::Chair,
        CouncilSeat::Architect,
        CouncilSeat::Researcher,
        CouncilSeat::Critic,
        CouncilSeat::DomainSpecialist,
        CouncilSeat::SecuritySpecialist,
        CouncilSeat::PerformanceSpecialist,
    ]
}

#[test]
fn high_risk_uses_distinct_families_for_the_warranted_seats() {
    let stakes = vec![
        stake(StakeKind::Security, StakeReversibility::Irreversible),
        stake(StakeKind::Architecture, StakeReversibility::Irreversible),
    ];
    let families = ["anthropic", "google", "openai", "xai"];
    let seats = all_seats();
    let candidates: Vec<_> = families
        .iter()
        .map(|family| candidate(family, &seats))
        .collect();
    let mandate = mandate(DiversityPreference::PreferDistinctFamilies);
    let risk = council_risk_from_profile(RiskLevel::Critical, Complexity::High);
    assert_eq!(risk, CouncilRisk::Critical);
    let roster = select_council(CouncilSelectionRequest {
        mandate: &mandate,
        stakes: &stakes,
        criteria: &[],
        risk,
        candidates: &candidates,
    })
    .unwrap();
    let validated = roster
        .validate(
            &mandate,
            arma_domain::CouncilGrounds {
                stakes: &stakes,
                criteria: &[],
                risk,
            },
        )
        .unwrap();
    assert!(validated.convened());
    assert_eq!(
        roster
            .members
            .iter()
            .map(|member| member.seat)
            .collect::<Vec<_>>(),
        vec![
            CouncilSeat::Chair,
            CouncilSeat::Architect,
            CouncilSeat::Critic,
            CouncilSeat::SecuritySpecialist,
        ]
    );
    let assigned: BTreeSet<_> = roster
        .members
        .iter()
        .map(|member| member.family.as_str())
        .collect();
    assert_eq!(assigned.len(), roster.members.len());
    assert_eq!(roster.diversity, DiversityOutcome::Diverse);
    assert!(
        roster
            .members
            .iter()
            .all(|member| member.role == member.seat.role())
    );
}

#[test]
fn low_risk_trivial_task_does_not_seat_a_panel() {
    let stakes = vec![stake(
        StakeKind::Correctness,
        StakeReversibility::Reversible,
    )];
    let seats = all_seats();
    let candidates = vec![candidate("anthropic", &seats), candidate("openai", &seats)];
    let mandate = mandate(DiversityPreference::PreferDistinctFamilies);
    let risk = council_risk_from_profile(RiskLevel::Low, Complexity::Trivial);
    let roster = select_council(CouncilSelectionRequest {
        mandate: &mandate,
        stakes: &stakes,
        criteria: &[],
        risk,
        candidates: &candidates,
    })
    .unwrap();
    assert_eq!(roster.disposition, CouncilDisposition::Declined);
    assert!(roster.members.is_empty());
    assert_eq!(roster.diversity, DiversityOutcome::NotRequested);
    assert_eq!(
        roster.reason,
        "trivial reversible work does not warrant a council"
    );
    roster
        .validate(
            &mandate,
            arma_domain::CouncilGrounds {
                stakes: &stakes,
                criteria: &[],
                risk,
            },
        )
        .unwrap();
}

#[test]
fn one_family_still_fills_seats_and_records_unavailable_diversity() {
    let stakes = vec![
        stake(StakeKind::Security, StakeReversibility::Irreversible),
        stake(StakeKind::Architecture, StakeReversibility::Irreversible),
    ];
    let seats = all_seats();
    let candidates = vec![
        candidate("anthropic", &seats),
        CouncilCandidate {
            agent_id: AgentId::generate(),
            route: route("anthropic", "claude-other"),
            family: "anthropic".into(),
            seats: seats.iter().copied().collect(),
        },
        CouncilCandidate {
            agent_id: AgentId::generate(),
            route: route("anthropic", "claude-third"),
            family: "anthropic".into(),
            seats: seats.iter().copied().collect(),
        },
        CouncilCandidate {
            agent_id: AgentId::generate(),
            route: route("anthropic", "claude-fourth"),
            family: "anthropic".into(),
            seats: seats.iter().copied().collect(),
        },
    ];
    let mandate = mandate(DiversityPreference::PreferDistinctFamilies);
    let roster = select_council(CouncilSelectionRequest {
        mandate: &mandate,
        stakes: &stakes,
        criteria: &[],
        risk: CouncilRisk::High,
        candidates: &candidates,
    })
    .unwrap();
    assert_eq!(roster.members.len(), 4);
    assert!(
        roster
            .members
            .iter()
            .all(|member| member.family == "anthropic")
    );
    assert_eq!(roster.diversity, DiversityOutcome::Unavailable);
    roster
        .validate(
            &mandate,
            arma_domain::CouncilGrounds {
                stakes: &stakes,
                criteria: &[],
                risk: CouncilRisk::High,
            },
        )
        .unwrap();
}

#[test]
fn empty_family_uses_the_provider_when_that_is_the_only_distinction() {
    let stakes = vec![stake(
        StakeKind::Architecture,
        StakeReversibility::Irreversible,
    )];
    let seats = all_seats();
    let mut first = candidate("", &seats);
    first.route = route("anthropic", "claude");
    first.family.clear();
    let mut second = candidate("", &seats);
    second.route = route("openai", "gpt");
    second.family.clear();
    let mut third = candidate("", &seats);
    third.route = route("google", "gemini");
    third.family.clear();
    let mandate = mandate(DiversityPreference::PreferDistinctFamilies);
    let roster = select_council(CouncilSelectionRequest {
        mandate: &mandate,
        stakes: &stakes,
        criteria: &[],
        risk: CouncilRisk::Critical,
        candidates: &[first, second, third],
    })
    .unwrap();
    let assigned: BTreeSet<_> = roster
        .members
        .iter()
        .map(|member| member.family.as_str())
        .collect();
    assert_eq!(
        roster
            .members
            .iter()
            .map(|member| member.seat)
            .collect::<Vec<_>>(),
        vec![
            CouncilSeat::Chair,
            CouncilSeat::Architect,
            CouncilSeat::Critic,
        ]
    );
    assert_eq!(assigned.len(), 3);
    assert_eq!(roster.diversity, DiversityOutcome::Diverse);
}
