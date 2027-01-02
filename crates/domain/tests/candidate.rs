//! P15.07: competitive candidates start from one snapshot and contract, keep
//! private contexts, and spend only their own comparison budget.

use std::num::NonZeroU32;

use arma_domain::{
    AgentBudget, AgentBus, AgentBusError, AgentCapability, AgentId, AttemptId, BaselineSnapshot,
    CandidateError, CandidatePatch, CapabilityLease, ComparisonBudget, ComparisonCharge,
    ComparisonDimension, ComparisonSlice, CompetitiveRace, EvaluationRequest, ModelId, ModelRoute,
    NodeRole, ProviderAccountId, ProviderId, RaceContract, ReasoningEffort, Role, RoleBudget,
    RolePolicy, SchemaVersion, Sha256Digest, SnapshotFile, SpawnedAgent, SwarmConflictPolicy,
    SwarmCoordinator, SwarmGlobalCaps, SwarmOpen, SwarmPlan, SwarmPlanKind, SwarmReservationLedger,
    SwarmSeat, SwarmSelectionCriteria, SwarmStateClass, SwarmStopCondition, UtcTimestamp,
    coordinator_capabilities,
};
use serde::Deserialize;

const FIXTURE: &str = include_str!("../../../tests/fixtures/competitive/race.json");

const PROJECT: &str = "00000000-0000-4000-8000-000000000701";
const TASK: &str = "00000000-0000-4000-8000-000000000711";
const NODE: &str = "00000000-0000-4000-8000-000000000721";

const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 60_000;

#[derive(Debug, Deserialize)]
struct Fixture {
    baseline: Vec<FixtureFile>,
    contract: String,
    budget: FixtureBudget,
    patches: Vec<FixturePatch>,
    escape_path: String,
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    path: String,
    text: String,
}

#[derive(Debug, Deserialize)]
struct FixtureBudget {
    tokens: u64,
    spend_pico_usd: u64,
    evaluations: u32,
}

#[derive(Debug, Deserialize)]
struct FixturePatch {
    path: String,
    base: String,
    text: String,
}

struct Field {
    bus: AgentBus,
    plan: SwarmPlan,
    coordinator: CapabilityLease,
    agents: Vec<SpawnedAgent>,
}

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn budget(tokens: u64, spend: u64) -> AgentBudget {
    AgentBudget {
        tokens,
        spend_pico_usd: spend,
    }
}

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn race_plan() -> SwarmPlan {
    SwarmPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: TASK.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        kind: SwarmPlanKind::CompetitiveCandidateRace,
        agent_count: NonZeroU32::new(2).unwrap(),
        shared_state: vec![SwarmStateClass::EvaluationHarness],
        private_state: vec![
            SwarmStateClass::Workspace,
            SwarmStateClass::CandidateArtifacts,
            SwarmStateClass::Transcript,
        ],
        selection: SwarmSelectionCriteria::IndependentComparison,
        conflict_policy: SwarmConflictPolicy::RejectContamination,
        stop_conditions: vec![SwarmStopCondition::Success],
    }
}

fn research_plan() -> SwarmPlan {
    SwarmPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: TASK.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        kind: SwarmPlanKind::CollaborativeResearch,
        agent_count: NonZeroU32::new(2).unwrap(),
        shared_state: vec![SwarmStateClass::Blackboard],
        private_state: vec![SwarmStateClass::Transcript],
        selection: SwarmSelectionCriteria::CorroboratedEvidence,
        conflict_policy: SwarmConflictPolicy::ContestedUntilAdjudicated,
        stop_conditions: vec![
            SwarmStopCondition::Success,
            SwarmStopCondition::SufficientEvidence,
        ],
    }
}

fn spawn_pair(slot_tokens: u64, slot_spend: u64) -> Field {
    let mut bus = AgentBus::new();
    let coordinator_id = AgentId::generate();
    let coordinator_attempt = AttemptId::generate();
    bus.register(arma_domain::AgentIdentity {
        id: coordinator_id,
        project_id: PROJECT.parse().unwrap(),
        root_task_id: TASK.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        attempt_id: coordinator_attempt,
    })
    .unwrap();
    let coordinator = bus
        .grant_lease(
            coordinator_id,
            coordinator_capabilities(),
            at(NOW),
            at(EXPIRES),
        )
        .unwrap();
    let seat_tokens = slot_tokens * 2;
    let seat_spend = slot_spend * 2;
    let plan = race_plan();
    let mut ledger = SwarmReservationLedger::new(SwarmGlobalCaps {
        tokens: seat_tokens + 100,
        spend_pico_usd: seat_spend + 100,
        live_attempts: 2,
    });
    let mut coordinator_seat = SwarmCoordinator::open(
        &bus,
        &mut ledger,
        &coordinator,
        SwarmOpen {
            plan: plan.clone(),
            seats: vec![SwarmSeat {
                assignment: NodeRole {
                    policy: RolePolicy {
                        role: Role::Executor,
                        preferred_route: Some(route("candidate")),
                        reasoning_effort: Some(ReasoningEffort("high".into())),
                        fallback_routes: Vec::new(),
                        budget: RoleBudget::Inherit {},
                    },
                    agents: NonZeroU32::new(2).unwrap(),
                },
                tokens: seat_tokens,
                spend_pico_usd: seat_spend,
                slot_budgets: vec![
                    budget(slot_tokens, slot_spend),
                    budget(slot_tokens, slot_spend),
                ],
            }],
            envelope: budget(seat_tokens, seat_spend),
        },
        at(NOW),
    )
    .unwrap();
    let mut agents = Vec::new();
    for slot in 0..2 {
        agents.push(
            coordinator_seat
                .spawn(
                    &mut bus,
                    &mut ledger,
                    &coordinator,
                    arma_domain::SpawnRequest {
                        slot,
                        agent_id: AgentId::generate(),
                        attempt_id: AttemptId::generate(),
                        now: at(NOW),
                        expires_at: at(EXPIRES),
                    },
                )
                .unwrap(),
        );
    }
    Field {
        bus,
        plan,
        coordinator,
        agents,
    }
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).unwrap()
}

fn snapshot(fixture: &Fixture) -> BaselineSnapshot {
    BaselineSnapshot {
        files: fixture
            .baseline
            .iter()
            .map(|file| SnapshotFile {
                path: file.path.clone(),
                bytes: file.text.as_bytes().to_vec(),
            })
            .collect(),
    }
}

fn patch_of(patch: &FixturePatch) -> CandidatePatch {
    CandidatePatch {
        path: patch.path.clone(),
        base: patch.base.as_bytes().to_vec(),
        bytes: patch.text.as_bytes().to_vec(),
    }
}

fn charge(slot: u32, tokens: u64, spend: u64, workspace: Sha256Digest) -> EvaluationRequest {
    EvaluationRequest {
        slot,
        charge: ComparisonCharge {
            tokens,
            spend_pico_usd: spend,
        },
        claimed_workspace: workspace,
    }
}

#[test]
fn fixture_produces_competing_patches_without_contamination() {
    let fixture = fixture();
    assert_ne!(fixture.patches[0].text, fixture.patches[1].text);
    assert_ne!(fixture.patches[0].text, fixture.baseline[0].text);
    assert_eq!(fixture.patches[0].base, fixture.baseline[0].text);
    assert_eq!(fixture.patches[1].base, fixture.baseline[0].text);

    let field = spawn_pair(100, 40);
    let mut race = CompetitiveRace::open(
        &field.plan,
        &field.agents,
        snapshot(&fixture),
        RaceContract {
            acceptance: fixture.contract.clone(),
        },
        ComparisonBudget {
            tokens: fixture.budget.tokens,
            spend_pico_usd: fixture.budget.spend_pico_usd,
            evaluations: fixture.budget.evaluations,
        },
    )
    .unwrap();

    let before = [
        race.context(&field.bus, &field.agents[0].lease, at(NOW))
            .unwrap(),
        race.context(&field.bus, &field.agents[1].lease, at(NOW))
            .unwrap(),
    ];
    assert_eq!(before[0].baseline_digest, before[1].baseline_digest);
    assert_eq!(before[0].workspace_digest, race.baseline_digest());
    assert_eq!(before[1].workspace_digest, race.baseline_digest());
    assert_eq!(before[0].contract_digest, before[1].contract_digest);
    assert_eq!(before[0].contract_digest, race.contract_digest());
    assert_eq!(before[0].acceptance, fixture.contract);
    assert_eq!(before[1].acceptance, fixture.contract);
    assert!(before[0].transcript.is_empty() && before[1].transcript.is_empty());
    assert!(before[0].artifacts.is_empty() && before[1].artifacts.is_empty());
    assert_eq!(
        before[0].comparison_remaining,
        ComparisonSlice {
            tokens: 100,
            spend_pico_usd: 40,
            evaluations: 1,
        }
    );
    assert_eq!(
        before[0].comparison_remaining,
        before[1].comparison_remaining
    );
    assert_ne!(before[0].workspace_key, before[1].workspace_key);
    assert!(before[0].workspace_key.starts_with("workspaces/"));
    assert_eq!(
        before[0].workspace_key,
        field.agents[0].workspace.as_ref().unwrap().key
    );

    assert!(matches!(
        race.context(&field.bus, &field.coordinator, at(NOW)),
        Err(CandidateError::UnknownAttempt(_))
    ));

    let first = race
        .submit_patch(
            &field.bus,
            &field.agents[0].lease,
            at(NOW),
            patch_of(&fixture.patches[0]),
        )
        .unwrap();
    let replay = race
        .submit_patch(
            &field.bus,
            &field.agents[0].lease,
            at(NOW),
            patch_of(&fixture.patches[0]),
        )
        .unwrap();
    assert_eq!(first, replay);
    let untouched = race
        .read_file(
            &field.bus,
            &field.agents[1].lease,
            at(NOW),
            &fixture.baseline[0].path,
        )
        .unwrap();
    assert_eq!(untouched, fixture.baseline[0].text.as_bytes());

    let second = race
        .submit_patch(
            &field.bus,
            &field.agents[1].lease,
            at(NOW),
            patch_of(&fixture.patches[1]),
        )
        .unwrap();
    assert_ne!(first.digest, second.digest);
    assert_eq!(
        race.read_file(
            &field.bus,
            &field.agents[0].lease,
            at(NOW),
            &fixture.patches[0].path
        )
        .unwrap(),
        fixture.patches[0].text.as_bytes()
    );
    assert_eq!(
        race.read_file(
            &field.bus,
            &field.agents[1].lease,
            at(NOW),
            &fixture.patches[1].path
        )
        .unwrap(),
        fixture.patches[1].text.as_bytes()
    );

    let stale = race.submit_patch(
        &field.bus,
        &field.agents[0].lease,
        at(NOW),
        CandidatePatch {
            path: fixture.patches[1].path.clone(),
            base: fixture.baseline[0].text.as_bytes().to_vec(),
            bytes: fixture.patches[1].text.as_bytes().to_vec(),
        },
    );
    assert!(matches!(
        stale,
        Err(CandidateError::StaleBase { slot: 0, .. })
    ));
    assert_eq!(
        race.read_file(
            &field.bus,
            &field.agents[0].lease,
            at(NOW),
            &fixture.patches[0].path
        )
        .unwrap(),
        fixture.patches[0].text.as_bytes()
    );

    race.append_transcript(&field.bus, &field.agents[0].lease, at(NOW), "approach-0")
        .unwrap();
    race.append_transcript(&field.bus, &field.agents[1].lease, at(NOW), "approach-1")
        .unwrap();
    let left = race
        .context(&field.bus, &field.agents[0].lease, at(NOW))
        .unwrap();
    let right = race
        .context(&field.bus, &field.agents[1].lease, at(NOW))
        .unwrap();
    assert_eq!(left.transcript, vec!["approach-0".to_string()]);
    assert_eq!(right.transcript, vec!["approach-1".to_string()]);
    assert_ne!(left.workspace_digest, right.workspace_digest);
    assert_ne!(left.workspace_digest, race.baseline_digest());
    assert_eq!(left.artifacts, vec![first.clone()]);
    assert_eq!(right.artifacts, vec![second.clone()]);
    assert_eq!(left.contract_digest, right.contract_digest);

    let escape = race.submit_patch(
        &field.bus,
        &field.agents[0].lease,
        at(NOW),
        CandidatePatch {
            path: fixture.escape_path.clone(),
            base: Vec::new(),
            bytes: b"contaminated".to_vec(),
        },
    );
    assert_eq!(escape, Err(CandidateError::PathEscape));
    let planted = format!("{}/src/planted.rs", right.workspace_key);
    let foreign_path = race.submit_patch(
        &field.bus,
        &field.agents[0].lease,
        at(NOW),
        CandidatePatch {
            path: planted,
            base: Vec::new(),
            bytes: fixture.patches[0].text.as_bytes().to_vec(),
        },
    );
    assert_eq!(
        foreign_path,
        Err(CandidateError::ForeignMaterial { slot: 0 })
    );
    let foreign_note = race.append_transcript(
        &field.bus,
        &field.agents[0].lease,
        at(NOW),
        &format!("see {}", right.workspace_key),
    );
    assert_eq!(
        foreign_note,
        Err(CandidateError::ForeignMaterial { slot: 0 })
    );
    let foreign_agent = race.append_transcript(
        &field.bus,
        &field.agents[0].lease,
        at(NOW),
        &field.agents[1].identity.id.to_string(),
    );
    assert_eq!(
        foreign_agent,
        Err(CandidateError::ForeignMaterial { slot: 0 })
    );
    assert_eq!(
        race.read_file(
            &field.bus,
            &field.agents[1].lease,
            at(NOW),
            &fixture.patches[1].path
        )
        .unwrap(),
        fixture.patches[1].text.as_bytes()
    );
    assert_eq!(
        race.context(&field.bus, &field.agents[0].lease, at(NOW))
            .unwrap()
            .transcript,
        vec!["approach-0".to_string()]
    );

    let slice = left.comparison_remaining;
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 0, 1, left.workspace_digest)
        ),
        Err(CandidateError::EmptyCharge)
    );
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 101, 1, left.workspace_digest)
        ),
        Err(CandidateError::BudgetExhausted {
            slot: 0,
            dimension: ComparisonDimension::Tokens,
        })
    );
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 1, 1, right.workspace_digest)
        ),
        Err(CandidateError::ForeignWorkspace { slot: 0 })
    );
    assert_eq!(
        race.context(&field.bus, &field.agents[0].lease, at(NOW))
            .unwrap()
            .comparison_remaining,
        slice
    );
    assert!(
        race.evaluations(&field.bus, &field.coordinator, at(NOW), 0)
            .unwrap()
            .is_empty()
    );

    let sealed_left = race
        .charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 100, 40, left.workspace_digest),
        )
        .unwrap();
    let after_left = race
        .context(&field.bus, &field.agents[1].lease, at(NOW))
        .unwrap();
    assert_eq!(after_left.comparison_remaining, slice);
    assert_eq!(after_left.workspace_digest, right.workspace_digest);
    let sealed_right = race
        .charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(1, 100, 40, right.workspace_digest),
        )
        .unwrap();
    assert_eq!(sealed_left.contract_digest, sealed_right.contract_digest);
    assert_ne!(sealed_left.workspace_digest, sealed_right.workspace_digest);
    assert_eq!(sealed_left.artifacts, vec![first]);
    assert_eq!(sealed_right.artifacts, vec![second]);
    assert!(!format!("{sealed_left:?}").contains("approach-1"));
    assert!(!format!("{sealed_right:?}").contains("approach-0"));
    assert_eq!(
        race.evaluations(&field.bus, &field.coordinator, at(NOW), 0)
            .unwrap(),
        vec![sealed_left]
    );
    assert_eq!(
        race.evaluations(&field.bus, &field.coordinator, at(NOW), 1)
            .unwrap(),
        vec![sealed_right]
    );
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 1, 1, left.workspace_digest)
        ),
        Err(CandidateError::BudgetExhausted {
            slot: 0,
            dimension: ComparisonDimension::Evaluations,
        })
    );
    assert!(matches!(
        race.submit_patch(
            &field.bus,
            &field.coordinator,
            at(NOW),
            patch_of(&fixture.patches[0])
        ),
        Err(CandidateError::Bus(AgentBusError::MissingCapability(
            AgentCapability::Send
        )))
    ));
    // Worker leases carry Act now, but a worker is still not the
    // coordinator identity: coordinator-only race operations reject it.
    assert!(matches!(
        race.charge_evaluation(
            &field.bus,
            &field.agents[0].lease,
            at(NOW),
            charge(0, 1, 1, left.workspace_digest)
        ),
        Err(CandidateError::CandidateCannotCompare)
    ));
    assert!(matches!(
        race.evaluations(&field.bus, &field.agents[1].lease, at(NOW), 0),
        Err(CandidateError::CandidateCannotCompare)
    ));
}

#[test]
fn comparison_budget_splits_across_candidates_and_stops() {
    let field = spawn_pair(10, 10);
    let mut race = CompetitiveRace::open(
        &field.plan,
        &field.agents,
        BaselineSnapshot { files: Vec::new() },
        RaceContract {
            acceptance: "shared harness".into(),
        },
        ComparisonBudget {
            tokens: 5,
            spend_pico_usd: 5,
            evaluations: 3,
        },
    )
    .unwrap();
    let left = race
        .context(&field.bus, &field.agents[0].lease, at(NOW))
        .unwrap();
    let right = race
        .context(&field.bus, &field.agents[1].lease, at(NOW))
        .unwrap();
    assert_eq!(
        left.comparison_remaining,
        ComparisonSlice {
            tokens: 3,
            spend_pico_usd: 3,
            evaluations: 2,
        }
    );
    assert_eq!(
        right.comparison_remaining,
        ComparisonSlice {
            tokens: 2,
            spend_pico_usd: 2,
            evaluations: 1,
        }
    );
    assert_eq!(left.workspace_digest, right.workspace_digest);

    let wrong = Sha256Digest([0; 32]);
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 1, 1, wrong)
        ),
        Err(CandidateError::ForeignWorkspace { slot: 0 })
    );
    assert_eq!(
        race.context(&field.bus, &field.agents[0].lease, at(NOW))
            .unwrap()
            .comparison_remaining,
        left.comparison_remaining
    );

    race.charge_evaluation(
        &field.bus,
        &field.coordinator,
        at(NOW),
        charge(0, 1, 1, left.workspace_digest),
    )
    .unwrap();
    assert_eq!(
        race.context(&field.bus, &field.agents[1].lease, at(NOW))
            .unwrap()
            .comparison_remaining,
        right.comparison_remaining
    );
    race.charge_evaluation(
        &field.bus,
        &field.coordinator,
        at(NOW),
        charge(0, 2, 2, left.workspace_digest),
    )
    .unwrap();
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 1, 1, left.workspace_digest)
        ),
        Err(CandidateError::BudgetExhausted {
            slot: 0,
            dimension: ComparisonDimension::Evaluations,
        })
    );
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(1, 3, 1, right.workspace_digest)
        ),
        Err(CandidateError::BudgetExhausted {
            slot: 1,
            dimension: ComparisonDimension::Tokens,
        })
    );
    assert_eq!(
        race.context(&field.bus, &field.agents[1].lease, at(NOW))
            .unwrap()
            .comparison_remaining
            .evaluations,
        1
    );
    assert_eq!(
        race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW - 1),
            charge(1, 1, 1, right.workspace_digest)
        ),
        Err(CandidateError::BackwardClock)
    );
}

#[test]
fn open_rejects_non_race_incomplete_field_and_unbounded_budget() {
    let field = spawn_pair(10, 10);
    let baseline = BaselineSnapshot { files: Vec::new() };
    let contract = RaceContract {
        acceptance: "shared harness".into(),
    };
    let budget = ComparisonBudget {
        tokens: 4,
        spend_pico_usd: 4,
        evaluations: 2,
    };
    assert!(matches!(
        CompetitiveRace::open(
            &research_plan(),
            &field.agents,
            baseline.clone(),
            contract.clone(),
            budget
        ),
        Err(CandidateError::NotCompetitive {
            kind: SwarmPlanKind::CollaborativeResearch
        })
    ));
    assert!(matches!(
        CompetitiveRace::open(
            &field.plan,
            &field.agents[..1],
            baseline.clone(),
            contract.clone(),
            budget
        ),
        Err(CandidateError::FieldMismatch {
            expected: 2,
            actual: 1
        })
    ));
    // FreeOnly race: zero spend budget allows zero-spend evaluation charges while
    // rejecting positive spend charges.
    let mut free_race = CompetitiveRace::open(
        &field.plan,
        &field.agents,
        baseline.clone(),
        contract.clone(),
        ComparisonBudget {
            tokens: 20,
            spend_pico_usd: 0,
            evaluations: 4,
        },
    )
    .unwrap();
    let free_digest = free_race
        .context(&field.bus, &field.agents[0].lease, at(NOW))
        .unwrap()
        .workspace_digest;
    let zero_charge = free_race
        .charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            EvaluationRequest {
                slot: 0,
                charge: ComparisonCharge {
                    tokens: 1,
                    spend_pico_usd: 0,
                },
                claimed_workspace: free_digest,
            },
        )
        .unwrap();
    assert_eq!(zero_charge.spend_pico_usd, 0);
    assert!(matches!(
        free_race.charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            EvaluationRequest {
                slot: 0,
                charge: ComparisonCharge {
                    tokens: 1,
                    spend_pico_usd: 1,
                },
                claimed_workspace: free_digest,
            },
        ),
        Err(CandidateError::BudgetExhausted {
            slot: 0,
            dimension: ComparisonDimension::SpendPicoUsd,
        })
    ));

    assert!(matches!(
        CompetitiveRace::open(
            &field.plan,
            &field.agents,
            baseline.clone(),
            contract.clone(),
            ComparisonBudget {
                tokens: 1,
                spend_pico_usd: 4,
                evaluations: 2,
            }
        ),
        Err(CandidateError::ComparisonBudgetTooSmall {
            dimension: ComparisonDimension::Tokens
        })
    ));
    assert!(matches!(
        CompetitiveRace::open(
            &field.plan,
            &field.agents,
            baseline.clone(),
            RaceContract {
                acceptance: String::new(),
            },
            budget
        ),
        Err(CandidateError::EmptyContract)
    ));
    assert!(matches!(
        CompetitiveRace::open(
            &field.plan,
            &field.agents,
            baseline.clone(),
            contract.clone(),
            ComparisonBudget {
                tokens: 100,
                spend_pico_usd: 4,
                evaluations: 2,
            }
        ),
        Err(CandidateError::ComparisonExceedsSeat {
            slot: 0,
            dimension: ComparisonDimension::Tokens
        })
    ));
    let mut tampered = field.agents.clone();
    tampered[0].workspace.as_mut().unwrap().key = "workspaces/not-the-coordinator-key".into();
    assert!(matches!(
        CompetitiveRace::open(&field.plan, &tampered, baseline, contract, budget),
        Err(CandidateError::WorkspaceKeyMismatch { slot: 0 })
    ));
}

#[test]
fn worker_lease_with_act_is_still_denied_every_coordinator_race_operation() {
    let field = spawn_pair(100, 40);
    let mut race = CompetitiveRace::open(
        &field.plan,
        &field.agents,
        BaselineSnapshot { files: Vec::new() },
        RaceContract {
            acceptance: "shared contract".into(),
        },
        ComparisonBudget {
            tokens: 10,
            spend_pico_usd: 10,
            evaluations: 4,
        },
    )
    .unwrap();

    let worker0 = &field.agents[0].lease;
    let worker1 = &field.agents[1].lease;
    // The capability that used to be missing is now present...
    assert!(worker0.capabilities.contains(&AgentCapability::Act));
    assert!(worker1.capabilities.contains(&AgentCapability::Act));
    // ...and the lease is genuinely the live slot owner: its worker view works.
    let ctx0 = race
        .context(&field.bus, worker0, at(NOW))
        .expect("worker may read its own context");
    assert_eq!(ctx0.slot, 0);

    // Every coordinator-only race operation rejects the Act-bearing worker
    // with the identity/lease separation error, not a capability error.
    let charge_req = charge(0, 1, 1, ctx0.workspace_digest);
    assert!(matches!(
        race.charge_evaluation(&field.bus, worker0, at(NOW), charge_req),
        Err(CandidateError::CandidateCannotCompare)
    ));
    assert!(matches!(
        race.charge_evaluation(&field.bus, worker1, at(NOW), charge_req),
        Err(CandidateError::CandidateCannotCompare)
    ));
    assert!(matches!(
        race.evaluations(&field.bus, worker0, at(NOW), 0),
        Err(CandidateError::CandidateCannotCompare)
    ));
    assert!(matches!(
        race.evaluations(&field.bus, worker1, at(NOW), 0),
        Err(CandidateError::CandidateCannotCompare)
    ));
    // A worker cannot read its own slot through the coordinator path, nor a
    // peer's slot.
    for (lease, slot) in [(worker0, 0u32), (worker0, 1), (worker1, 0), (worker1, 1)] {
        assert!(
            matches!(
                race.read_slot(&field.bus, lease, at(NOW), slot),
                Err(CandidateError::CandidateCannotCompare)
            ),
            "worker must not read slot {slot} via coordinator path"
        );
    }

    // Positive controls: the coordinator lease performs the same operations,
    // proving the rejection is identity-based and the race is correctly built.
    assert!(
        race.evaluations(&field.bus, &field.coordinator, at(NOW), 0)
            .unwrap()
            .is_empty()
    );
    let slot = race
        .read_slot(&field.bus, &field.coordinator, at(NOW), 0)
        .unwrap();
    assert_eq!(slot.slot, 0);
    let sealed = race
        .charge_evaluation(
            &field.bus,
            &field.coordinator,
            at(NOW),
            charge(0, 1, 1, ctx0.workspace_digest),
        )
        .expect("coordinator lease may charge the slot");
    assert_eq!(sealed.slot, 0);
}
