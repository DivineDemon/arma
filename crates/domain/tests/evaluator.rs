//! P15.08: one acceptance harness scores sealed candidates. The cheapest
//! harness pass loses when it misses the quality floor. A synthesis cites
//! sealed evidence and does not merge workspaces.

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use arma_domain::{
    AcceptanceHarness, AgentBudget, AgentBus, AgentBusError, AgentCapability, AgentId, AttemptId,
    BaselineSnapshot, CandidateError, CandidatePatch, CapabilityLease, ComparisonBudget,
    ComparisonCharge, CompetitiveRace, EvaluationInput, EvaluationRequest, EvaluatorError,
    HarnessProbe, IndependentEvaluator, ProbeExpect, QualityDimension, QualityFloor, RaceContract,
    SCORE_SCALE, Selection, Sha256Digest, SnapshotFile, SpawnedAgent, SwarmConflictPolicy,
    SwarmCoordinator, SwarmGlobalCaps, SwarmOpen, SwarmPlan, SwarmPlanKind, SwarmReservationLedger,
    SwarmSeat, SwarmSelectionCriteria, SwarmStateClass, SwarmStopCondition, UtcTimestamp,
    candidate_workspace_digest, coordinator_capabilities, digest_payload,
};
use serde::Deserialize;

const FIXTURE: &str = include_str!("../../../tests/fixtures/competitive/evaluate.json");

const PROJECT: &str = "00000000-0000-4000-8000-000000000801";
const TASK: &str = "00000000-0000-4000-8000-000000000811";
const NODE: &str = "00000000-0000-4000-8000-000000000821";

const NOW: i64 = 1_700_000_000_000;
const EXPIRES: i64 = NOW + 60_000;

#[derive(Debug, Deserialize)]
struct Fixture {
    contract: String,
    floor: FixtureFloor,
    baseline: Vec<FixtureFile>,
    probes: Vec<FixtureProbe>,
    budget: FixtureBudget,
    slot_tokens: u64,
    slot_spend: u64,
    floor_race: Vec<FixtureCandidate>,
    synthesis_race: Vec<FixtureCandidate>,
}

#[derive(Debug, Deserialize)]
struct FixtureFloor {
    correctness: u64,
    tests: u64,
    maintainability: u64,
    performance: u64,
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
struct FixtureProbe {
    id: String,
    dimension: String,
    kind: String,
    path: String,
    #[serde(default)]
    needle: String,
    #[serde(default)]
    limit: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct FixtureCandidate {
    slot: u32,
    tokens: u64,
    spend_pico_usd: u64,
    patches: Vec<FixturePatch>,
}

#[derive(Debug, Clone, Deserialize)]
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
    ledger: SwarmReservationLedger,
}

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn fixture() -> Fixture {
    serde_json::from_str(FIXTURE).unwrap()
}

fn floor_of(fixture: &Fixture) -> QualityFloor {
    QualityFloor {
        correctness: fixture.floor.correctness,
        tests: fixture.floor.tests,
        maintainability: fixture.floor.maintainability,
        performance: fixture.floor.performance,
    }
}

fn dimension(name: &str) -> QualityDimension {
    match name {
        "correctness" => QualityDimension::Correctness,
        "tests" => QualityDimension::Tests,
        "maintainability" => QualityDimension::Maintainability,
        "performance" => QualityDimension::Performance,
        other => panic!("unknown dimension {other}"),
    }
}

fn probe_of(probe: &FixtureProbe) -> HarnessProbe {
    let expect = match probe.kind.as_str() {
        "contains" => ProbeExpect::Contains {
            path: probe.path.clone(),
            needle: probe.needle.clone(),
        },
        "forbids" => ProbeExpect::Forbids {
            path: probe.path.clone(),
            needle: probe.needle.clone(),
        },
        "max_bytes" => ProbeExpect::MaxBytes {
            path: probe.path.clone(),
            limit: probe.limit,
        },
        other => panic!("unknown probe kind {other}"),
    };
    HarnessProbe {
        id: probe.id.clone(),
        dimension: dimension(&probe.dimension),
        expect,
    }
}

fn harness(fixture: &Fixture, contract: Sha256Digest) -> AcceptanceHarness {
    AcceptanceHarness {
        contract_digest: contract,
        probes: fixture.probes.iter().map(probe_of).collect(),
    }
}

fn race_plan() -> SwarmPlan {
    SwarmPlan {
        schema_version: arma_domain::SchemaVersion::V1,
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
                assignment: arma_domain::NodeRole {
                    policy: arma_domain::RolePolicy {
                        role: arma_domain::Role::Executor,
                        preferred_route: Some(arma_domain::ModelRoute {
                            provider_id: arma_domain::ProviderId("fixture".into()),
                            account_id: arma_domain::ProviderAccountId::generate(),
                            model_id: arma_domain::ModelId("candidate".into()),
                        }),
                        reasoning_effort: Some(arma_domain::ReasoningEffort("high".into())),
                        fallback_routes: Vec::new(),
                        budget: arma_domain::RoleBudget::Inherit {},
                    },
                    agents: NonZeroU32::new(2).unwrap(),
                },
                tokens: seat_tokens,
                spend_pico_usd: seat_spend,
                slot_budgets: vec![
                    AgentBudget {
                        tokens: slot_tokens,
                        spend_pico_usd: slot_spend,
                    },
                    AgentBudget {
                        tokens: slot_tokens,
                        spend_pico_usd: slot_spend,
                    },
                ],
            }],
            envelope: AgentBudget {
                tokens: seat_tokens,
                spend_pico_usd: seat_spend,
            },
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
        ledger,
    }
}

fn open_race(fixture: &Fixture, field: &Field) -> CompetitiveRace {
    CompetitiveRace::open(
        &field.plan,
        &field.agents,
        BaselineSnapshot {
            files: fixture
                .baseline
                .iter()
                .map(|file| SnapshotFile {
                    path: file.path.clone(),
                    bytes: file.text.as_bytes().to_vec(),
                })
                .collect(),
        },
        RaceContract {
            acceptance: fixture.contract.clone(),
        },
        ComparisonBudget {
            tokens: fixture.budget.tokens,
            spend_pico_usd: fixture.budget.spend_pico_usd,
            evaluations: fixture.budget.evaluations,
        },
    )
    .unwrap()
}

fn lease(field: &Field, slot: u32) -> &CapabilityLease {
    &field
        .agents
        .iter()
        .find(|agent| agent.slot == slot)
        .unwrap()
        .lease
}

fn apply(race: &mut CompetitiveRace, field: &Field, candidate: &FixtureCandidate) {
    for patch in &candidate.patches {
        race.submit_patch(
            &field.bus,
            lease(field, candidate.slot),
            at(NOW),
            CandidatePatch {
                path: patch.path.clone(),
                base: patch.base.as_bytes().to_vec(),
                bytes: patch.text.as_bytes().to_vec(),
            },
        )
        .unwrap();
    }
}

fn charge(race: &mut CompetitiveRace, field: &Field, candidate: &FixtureCandidate) {
    let digest = race
        .context(&field.bus, lease(field, candidate.slot), at(NOW))
        .unwrap()
        .workspace_digest;
    race.charge_evaluation(
        &field.bus,
        &field.coordinator,
        at(NOW),
        EvaluationRequest {
            slot: candidate.slot,
            charge: ComparisonCharge {
                tokens: candidate.tokens,
                spend_pico_usd: candidate.spend_pico_usd,
            },
            claimed_workspace: digest,
        },
    )
    .unwrap();
}

fn evaluator(fixture: &Fixture, contract: Sha256Digest) -> IndependentEvaluator {
    IndependentEvaluator::new(harness(fixture, contract), floor_of(fixture)).unwrap()
}

#[test]
fn same_harness_rejects_cheapest_pass_below_the_quality_floor() {
    let fixture = fixture();
    let field = spawn_pair(fixture.slot_tokens, fixture.slot_spend);
    let mut race = open_race(&fixture, &field);
    let ledger_before = field.ledger.global_remaining();
    let live_before = field.ledger.live_count();
    for candidate in &fixture.floor_race {
        apply(&mut race, &field, candidate);
    }
    for candidate in &fixture.floor_race {
        charge(&mut race, &field, candidate);
    }
    let before = [
        race.context(&field.bus, lease(&field, 0), at(NOW)).unwrap(),
        race.context(&field.bus, lease(&field, 1), at(NOW)).unwrap(),
    ];
    assert_eq!(before[0].contract_digest, before[1].contract_digest);
    assert_ne!(before[0].workspace_digest, before[1].workspace_digest);
    assert!(
        before[0].comparison_remaining.spend_pico_usd
            > before[1].comparison_remaining.spend_pico_usd
    );

    let evaluator = evaluator(&fixture, race.contract_digest());
    let mut shifted = harness(&fixture, race.contract_digest());
    match &mut shifted.probes[0].expect {
        ProbeExpect::Contains { needle, .. } => *needle = "43".into(),
        other => panic!("expected contains probe, got {other:?}"),
    }
    let shifted = IndependentEvaluator::new(shifted, floor_of(&fixture)).unwrap();
    assert_ne!(evaluator.harness_digest(), shifted.harness_digest());

    let decision = evaluator
        .select_from_race(&race, &field.bus, &field.coordinator, at(NOW))
        .unwrap();
    let after = [
        race.context(&field.bus, lease(&field, 0), at(NOW)).unwrap(),
        race.context(&field.bus, lease(&field, 1), at(NOW)).unwrap(),
    ];
    assert_eq!(before, after);
    assert_eq!(field.ledger.global_remaining(), ledger_before);
    assert_eq!(field.ledger.live_count(), live_before);

    assert_eq!(decision.contract_digest, race.contract_digest());
    assert_eq!(decision.harness_digest, evaluator.harness_digest());
    assert_eq!(decision.reports.len(), 2);
    let cheap = &decision.reports[0];
    let priced = &decision.reports[1];
    assert_eq!(cheap.slot, 0);
    assert_eq!(priced.slot, 1);
    assert_eq!(cheap.harness_digest, priced.harness_digest);
    assert_eq!(cheap.contract_digest, priced.contract_digest);
    assert_eq!(
        cheap
            .probes
            .iter()
            .map(|probe| probe.id.as_str())
            .collect::<Vec<_>>(),
        priced
            .probes
            .iter()
            .map(|probe| probe.id.as_str())
            .collect::<Vec<_>>()
    );
    assert_eq!(cheap.tokens, 10);
    assert_eq!(cheap.spend_pico_usd, 5);
    assert_eq!(priced.tokens, 40);
    assert_eq!(priced.spend_pico_usd, 30);
    assert!(cheap.passes_correctness);
    assert!(!cheap.meets_floor);
    assert_eq!(cheap.correctness, SCORE_SCALE);
    assert_eq!(cheap.tests, 0);
    assert_eq!(cheap.maintainability, SCORE_SCALE / 2);
    assert_eq!(cheap.performance, SCORE_SCALE);
    assert!(priced.meets_floor);
    assert_eq!(priced.correctness, SCORE_SCALE);
    assert_eq!(priced.tests, SCORE_SCALE);
    assert_eq!(priced.maintainability, SCORE_SCALE);
    assert_eq!(priced.performance, SCORE_SCALE);
    assert!(
        cheap
            .probes
            .iter()
            .any(|probe| probe.id == "correct-result" && probe.passed)
    );
    assert!(
        cheap
            .probes
            .iter()
            .any(|probe| probe.id == "tested-result" && !probe.passed)
    );
    assert!(
        cheap
            .probes
            .iter()
            .any(|probe| probe.id == "maintainable-source" && !probe.passed)
    );
    assert!(
        cheap
            .probes
            .iter()
            .any(|probe| probe.id == "bounded-source" && probe.passed)
    );
    assert!(priced.probes.iter().all(|probe| probe.passed));

    let cheapest_pass = decision
        .reports
        .iter()
        .filter(|report| report.passes_correctness)
        .min_by_key(|report| (report.spend_pico_usd, report.tokens, report.slot))
        .unwrap();
    assert!(!cheapest_pass.meets_floor);
    match decision.selection {
        Selection::Candidate {
            slot,
            spend_pico_usd,
            tokens,
            workspace_digest,
            ..
        } => {
            assert_eq!(slot, 1);
            assert_eq!(spend_pico_usd, priced.spend_pico_usd);
            assert_eq!(tokens, priced.tokens);
            assert_eq!(workspace_digest, priced.workspace_digest);
            assert!(spend_pico_usd > cheapest_pass.spend_pico_usd);
        }
        Selection::Synthesis { .. } => panic!("a feasible candidate meets the floor"),
    }
    let rendered = format!("{decision:?}");
    assert!(!rendered.contains("value.unwrap"));
    assert!(!rendered.contains("assert_eq!(answer(), 42)"));
}

#[test]
fn cheapest_candidate_wins_when_both_meet_the_floor() {
    let fixture = fixture();
    let field = spawn_pair(fixture.slot_tokens, fixture.slot_spend);
    let mut race = open_race(&fixture, &field);
    let good = &fixture.floor_race[1];
    for slot in 0..2 {
        apply(
            &mut race,
            &field,
            &FixtureCandidate {
                slot,
                tokens: good.tokens,
                spend_pico_usd: good.spend_pico_usd,
                patches: good.patches.clone(),
            },
        );
    }
    charge(
        &mut race,
        &field,
        &FixtureCandidate {
            slot: 0,
            tokens: 10,
            spend_pico_usd: 5,
            patches: Vec::new(),
        },
    );
    charge(&mut race, &field, good);
    let decision = evaluator(&fixture, race.contract_digest())
        .select_from_race(&race, &field.bus, &field.coordinator, at(NOW))
        .unwrap();
    assert!(decision.reports.iter().all(|report| report.meets_floor));
    assert_eq!(
        decision.reports[0].harness_digest,
        decision.reports[1].harness_digest
    );
    match decision.selection {
        Selection::Candidate {
            slot,
            spend_pico_usd,
            ..
        } => {
            assert_eq!(slot, 0);
            assert_eq!(spend_pico_usd, 5);
        }
        Selection::Synthesis { .. } => panic!("both candidates meet the floor"),
    }
}

#[test]
fn synthesis_cites_sealed_evidence_without_merging_workspaces() {
    let fixture = fixture();
    let field = spawn_pair(fixture.slot_tokens, fixture.slot_spend);
    let mut race = open_race(&fixture, &field);
    for candidate in &fixture.synthesis_race {
        apply(&mut race, &field, candidate);
        charge(&mut race, &field, candidate);
    }
    let before = [
        race.context(&field.bus, lease(&field, 0), at(NOW)).unwrap(),
        race.context(&field.bus, lease(&field, 1), at(NOW)).unwrap(),
    ];
    let decision = evaluator(&fixture, race.contract_digest())
        .select_from_race(&race, &field.bus, &field.coordinator, at(NOW))
        .unwrap();
    let after = [
        race.context(&field.bus, lease(&field, 0), at(NOW)).unwrap(),
        race.context(&field.bus, lease(&field, 1), at(NOW)).unwrap(),
    ];
    assert_eq!(before, after);
    assert!(
        decision
            .reports
            .iter()
            .all(|report| report.passes_correctness)
    );
    assert!(decision.reports.iter().all(|report| !report.meets_floor));
    assert_eq!(
        decision.reports[0].harness_digest,
        decision.reports[1].harness_digest
    );
    let Selection::Synthesis { ref witnesses } = decision.selection else {
        panic!("neither candidate meets the floor");
    };
    assert_eq!(witnesses.len(), 4);
    assert!(witnesses.iter().all(|witness| {
        witness.contract_digest == race.contract_digest() && !witness.probe_ids.is_empty()
    }));
    assert_eq!(witnesses[0].dimension, QualityDimension::Correctness);
    assert_eq!(witnesses[0].slot, 0);
    assert_eq!(witnesses[1].dimension, QualityDimension::Tests);
    assert_eq!(witnesses[1].slot, 1);
    assert_eq!(witnesses[1].probe_ids, vec!["tested-result".to_string()]);
    assert_eq!(witnesses[2].dimension, QualityDimension::Maintainability);
    assert_eq!(witnesses[2].slot, 0);
    assert_eq!(witnesses[3].dimension, QualityDimension::Performance);
    assert_eq!(witnesses[3].slot, 0);
    assert_eq!(witnesses[3].probe_ids, vec!["bounded-latency".to_string()]);
    assert_eq!(
        race.read_file(&field.bus, lease(&field, 0), at(NOW), "tests/answer.rs"),
        Err(CandidateError::MissingPath {
            path: "tests/answer.rs".into(),
        })
    );
    let slept = race
        .read_file(&field.bus, lease(&field, 1), at(NOW), "src/answer.rs")
        .unwrap();
    assert!(
        slept
            .windows(b"thread::sleep".len())
            .any(|window| window == b"thread::sleep")
    );
    let clean = race
        .read_file(&field.bus, lease(&field, 0), at(NOW), "src/answer.rs")
        .unwrap();
    assert!(
        !clean
            .windows(b"thread::sleep".len())
            .any(|window| window == b"thread::sleep")
    );
    let rendered = format!("{decision:?}");
    assert!(!rendered.contains("thread::sleep"));
    assert!(!rendered.contains("assert_eq!(answer(), 42)"));
}

#[test]
fn evaluator_read_stays_inside_the_requested_slot() {
    let fixture = fixture();
    let field = spawn_pair(fixture.slot_tokens, fixture.slot_spend);
    let mut race = open_race(&fixture, &field);
    for candidate in &fixture.floor_race {
        apply(&mut race, &field, candidate);
    }
    race.append_transcript(&field.bus, lease(&field, 0), at(NOW), "note-0")
        .unwrap();
    race.append_transcript(&field.bus, lease(&field, 1), at(NOW), "note-1")
        .unwrap();
    let before = [
        race.context(&field.bus, lease(&field, 0), at(NOW)).unwrap(),
        race.context(&field.bus, lease(&field, 1), at(NOW)).unwrap(),
    ];
    let snapshot = race
        .read_slot(&field.bus, &field.coordinator, at(NOW), 0)
        .unwrap();
    let after = [
        race.context(&field.bus, lease(&field, 0), at(NOW)).unwrap(),
        race.context(&field.bus, lease(&field, 1), at(NOW)).unwrap(),
    ];
    assert_eq!(before, after);
    assert_eq!(snapshot.slot, 0);
    assert_eq!(snapshot.workspace_digest, before[0].workspace_digest);
    assert_eq!(snapshot.contract_digest, race.contract_digest());
    let own = race
        .read_file(&field.bus, lease(&field, 0), at(NOW), "src/answer.rs")
        .unwrap();
    assert_eq!(snapshot.files.get("src/answer.rs"), Some(&own));
    assert!(!snapshot.files.contains_key("tests/answer.rs"));
    assert!(!format!("{snapshot:?}").contains("note-1"));
    assert!(!format!("{snapshot:?}").contains(&before[1].workspace_key));
    assert!(matches!(
        race.read_slot(&field.bus, lease(&field, 0), at(NOW), 0),
        Err(CandidateError::Bus(AgentBusError::MissingCapability(
            AgentCapability::Act
        )))
    ));
    assert!(matches!(
        race.read_slot(&field.bus, lease(&field, 1), at(NOW), 0),
        Err(CandidateError::Bus(AgentBusError::MissingCapability(
            AgentCapability::Act
        )))
    ));
}

#[test]
fn uncharged_workspace_is_not_scored() {
    let fixture = fixture();
    let field = spawn_pair(fixture.slot_tokens, fixture.slot_spend);
    let mut race = open_race(&fixture, &field);
    let good = &fixture.floor_race[1];
    for slot in 0..2 {
        apply(
            &mut race,
            &field,
            &FixtureCandidate {
                slot,
                tokens: good.tokens,
                spend_pico_usd: good.spend_pico_usd,
                patches: good.patches.clone(),
            },
        );
    }
    charge(
        &mut race,
        &field,
        &FixtureCandidate {
            slot: 1,
            tokens: 40,
            spend_pico_usd: 30,
            patches: Vec::new(),
        },
    );
    let decision = evaluator(&fixture, race.contract_digest())
        .select_from_race(&race, &field.bus, &field.coordinator, at(NOW))
        .unwrap();
    assert_eq!(decision.reports.len(), 1);
    assert_eq!(decision.reports[0].slot, 1);
    match decision.selection {
        Selection::Candidate { slot, .. } => assert_eq!(slot, 1),
        Selection::Synthesis { .. } => panic!("the charged candidate meets the floor"),
    }
    assert!(matches!(
        evaluator(&fixture, race.contract_digest()).select_from_race(
            &race,
            &field.bus,
            lease(&field, 0),
            at(NOW),
        ),
        Err(EvaluatorError::Candidate(CandidateError::Bus(
            AgentBusError::MissingCapability(AgentCapability::Act)
        )))
    ));
}

#[test]
fn sealed_inputs_and_harness_fail_closed() {
    let fixture = fixture();
    let full = floor_of(&fixture);
    let contract = digest_payload(fixture.contract.as_bytes());
    assert!(matches!(
        IndependentEvaluator::new(
            AcceptanceHarness {
                contract_digest: contract,
                probes: Vec::new(),
            },
            full,
        ),
        Err(EvaluatorError::IncompleteHarness {
            dimension: QualityDimension::Correctness,
        })
    ));
    assert!(matches!(
        IndependentEvaluator::new(
            harness(&fixture, contract),
            QualityFloor {
                correctness: SCORE_SCALE + 1,
                ..full
            },
        ),
        Err(EvaluatorError::FloorAboveScale)
    ));
    let mut escaped = harness(&fixture, contract);
    match &mut escaped.probes[0].expect {
        ProbeExpect::Contains { path, .. } => *path = "../secret".into(),
        other => panic!("expected contains probe, got {other:?}"),
    }
    assert!(matches!(
        IndependentEvaluator::new(escaped, full),
        Err(EvaluatorError::PathEscape { .. })
    ));

    let files = files_of("pub fn answer() -> i32 {\n    42\n}\n");
    let digest = candidate_workspace_digest(&files);
    let attempt = AttemptId::generate();
    let input = EvaluationInput {
        slot: 0,
        attempt_id: attempt,
        workspace_digest: digest,
        contract_digest: contract,
        artifacts: Vec::new(),
        tokens: 10,
        spend_pico_usd: 5,
    };
    let scorer = evaluator(&fixture, contract);
    assert_eq!(scorer.select(&[]), Err(EvaluatorError::EmptyField));
    let mut wrong_files = files.clone();
    wrong_files.get_mut("src/answer.rs").unwrap().push(b'x');
    assert_eq!(
        scorer.select(&[arma_domain::SealedCandidate {
            input: input.clone(),
            files: wrong_files,
        }]),
        Err(EvaluatorError::DigestMismatch { slot: 0 })
    );
    let foreign_contract = EvaluationInput {
        contract_digest: Sha256Digest([9; 32]),
        ..input.clone()
    };
    assert_eq!(
        scorer.select(&[arma_domain::SealedCandidate {
            input: foreign_contract,
            files: files.clone(),
        }]),
        Err(EvaluatorError::ContractMismatch { slot: 0 })
    );
    assert_eq!(
        scorer.select(&[
            arma_domain::SealedCandidate {
                input: input.clone(),
                files: files.clone(),
            },
            arma_domain::SealedCandidate {
                input: input.clone(),
                files: files.clone(),
            },
        ]),
        Err(EvaluatorError::DuplicateSlot(0))
    );
    let mut artifact = input.clone();
    artifact.artifacts.push(arma_domain::CandidateArtifact {
        slot: 0,
        attempt_id: attempt,
        path: "src/answer.rs".into(),
        digest: Sha256Digest([1; 32]),
        byte_length: 1,
    });
    assert!(matches!(
        scorer.select(&[arma_domain::SealedCandidate {
            input: artifact,
            files: files.clone(),
        }]),
        Err(EvaluatorError::ArtifactMismatch { slot: 0, .. })
    ));
    let mut named = files.clone();
    let other_attempt = AttemptId::generate();
    named
        .get_mut("src/answer.rs")
        .unwrap()
        .extend(other_attempt.to_string().into_bytes());
    let named_input = EvaluationInput {
        workspace_digest: candidate_workspace_digest(&named),
        ..input.clone()
    };
    let other_input = EvaluationInput {
        slot: 1,
        attempt_id: other_attempt,
        workspace_digest: digest,
        ..input.clone()
    };
    assert_eq!(
        scorer.select(&[
            arma_domain::SealedCandidate {
                input: named_input,
                files: named,
            },
            arma_domain::SealedCandidate {
                input: other_input,
                files,
            },
        ]),
        Err(EvaluatorError::ForeignMaterial { slot: 0 })
    );

    let field = spawn_pair(fixture.slot_tokens, fixture.slot_spend);
    let race = open_race(&fixture, &field);
    assert_eq!(
        evaluator(&fixture, Sha256Digest([3; 32])).select_from_race(
            &race,
            &field.bus,
            &field.coordinator,
            at(NOW),
        ),
        Err(EvaluatorError::HarnessContract)
    );
    assert_eq!(
        scorer.select_from_race(&race, &field.bus, &field.coordinator, at(NOW)),
        Err(EvaluatorError::EmptyField)
    );
}

fn files_of(text: &str) -> BTreeMap<String, Vec<u8>> {
    BTreeMap::from([("src/answer.rs".into(), text.as_bytes().to_vec())])
}
