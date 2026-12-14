//! P15.11. Follow one task from corroborated requirements to the verified files.
use super::*;
use arma_domain::{
    AcceptanceHarness, BaselineSnapshot, CandidatePatch, ClaimDraft, CollaborativePatch,
    ComparisonBudget, ComparisonCharge, CompetitiveRace, EvaluationRequest, FindingsAggregate,
    HarnessProbe, IndependentEvaluator, MergeError, PartitionDraft, PartitionError,
    PartitionUnitDraft, PartitionUnitId, ProbeExpect, QualityDimension, QualityFloor, RaceContract,
    SCORE_SCALE, Selection, Sha256Digest, SlotSnapshot, SpawnedAgent, SwarmObservation,
    SwarmOutcome,
};

const SOURCE: &str = "src/answer.rs";
const TEST: &str = "tests/answer.rs";
const TEST_BYTES: &[u8] = br#"include!("../src/answer.rs");
#[test] fn expected() { assert_eq!(answer(), 42); }
"#;

struct Pair {
    coordinator: SwarmCoordinator,
    lease: CapabilityLease,
    workers: [SpawnedAgent; 2],
}

impl Pair {
    fn open(
        bus: &mut AgentBus,
        ledger: &mut SwarmReservationLedger,
        plan: &SwarmPlan,
        role: Role,
    ) -> Self {
        let (_, lease) = enroll(bus, &plan.node_id.to_string(), coordinator_capabilities());
        let mut coordinator = open_with(
            bus,
            ledger,
            &lease,
            plan.clone(),
            vec![seat(role, "fixture", "medium", 2, 20, 10, vec![])],
            budget(20, 10),
        )
        .unwrap();
        let workers = [0, 1].map(|slot| {
            spawn_slot(
                &mut coordinator,
                bus,
                ledger,
                &lease,
                slot,
                AttemptId::generate(),
            )
            .unwrap()
        });
        assert_eq!(ledger.live_count(), 2);
        Self {
            coordinator,
            lease,
            workers,
        }
    }

    fn finish(
        &mut self,
        bus: &mut AgentBus,
        ledger: &mut SwarmReservationLedger,
        outcome: SwarmOutcome,
        expected: SwarmStopCondition,
    ) {
        let stop = self
            .coordinator
            .converge(
                bus,
                ledger,
                &self.lease,
                at(NOW),
                SwarmObservation {
                    outcome,
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(stop.reason, expected);
        assert_eq!(stop.cancelled_attempts.len(), 2);
        assert_eq!(ledger.live_count(), 0);
    }
}

fn research_contract(bus: &mut AgentBus, ledger: &mut SwarmReservationLedger) -> RaceContract {
    let mut pair = Pair::open(bus, ledger, &research(2), Role::Researcher);
    assert!(matches!(
        spawn_slot(
            &mut pair.coordinator,
            bus,
            ledger,
            &pair.workers[0].lease,
            1,
            AttemptId::generate()
        ),
        Err(CoordinatorError::CoordinatorLeaseRequired)
    ));
    for worker in &pair.workers {
        for (subject, statement) in [
            ("behavior", "answer returns 42"),
            ("verification", "a test must assert the answer"),
        ] {
            let draft = AgentMessageDraft {
                recipient: pair.lease.agent_id,
                kind: AgentMessageKind::Finding,
                body: statement.into(),
            };
            let evidence = bus.publish(&worker.lease, at(NOW), draft.clone()).unwrap();
            assert_eq!(
                bus.publish(&worker.lease, at(NOW), draft).unwrap().id,
                evidence.id
            );
            pair.coordinator
                .blackboard_mut()
                .unwrap()
                .post(
                    bus,
                    &worker.lease,
                    at(NOW),
                    ClaimDraft {
                        subject: subject.into(),
                        statement: statement.into(),
                        evidence: vec![evidence.id],
                    },
                )
                .unwrap();
        }
    }
    let facts = FindingsAggregate::collect(
        bus,
        pair.coordinator.blackboard().unwrap(),
        &pair.lease,
        at(NOW),
    )
    .unwrap();
    assert_eq!(facts.statements.len(), 2);
    assert!(facts.statements.iter().all(|s| s.is_fact()));
    pair.finish(
        bus,
        ledger,
        SwarmOutcome::InProgress,
        SwarmStopCondition::SufficientEvidence,
    );
    RaceContract {
        acceptance: facts
            .statements
            .into_iter()
            .map(|s| s.statement)
            .collect::<Vec<_>>()
            .join(". "),
    }
}

fn evaluator(contract_digest: Sha256Digest) -> IndependentEvaluator {
    use QualityDimension::*;
    let probes = [
        (
            "answer",
            Correctness,
            ProbeExpect::Contains {
                path: SOURCE.into(),
                needle: "-> u32 { 42 }".into(),
            },
        ),
        (
            "assertion",
            Tests,
            ProbeExpect::Contains {
                path: TEST.into(),
                needle: "assert_eq!(answer(), 42)".into(),
            },
        ),
        (
            "no-unwrap",
            Maintainability,
            ProbeExpect::Forbids {
                path: SOURCE.into(),
                needle: ".unwrap()".into(),
            },
        ),
        (
            "no-sleep",
            Performance,
            ProbeExpect::Forbids {
                path: SOURCE.into(),
                needle: "thread::sleep".into(),
            },
        ),
    ]
    .map(|(id, dimension, expect)| HarnessProbe {
        id: id.into(),
        dimension,
        expect,
    })
    .to_vec();
    IndependentEvaluator::new(
        AcceptanceHarness {
            contract_digest,
            probes,
        },
        QualityFloor {
            correctness: SCORE_SCALE,
            tests: SCORE_SCALE,
            maintainability: SCORE_SCALE,
            performance: SCORE_SCALE,
        },
    )
    .unwrap()
}

fn compare(
    bus: &mut AgentBus,
    ledger: &mut SwarmReservationLedger,
    contract: RaceContract,
) -> (SlotSnapshot, IndependentEvaluator) {
    let mut plan = race(2);
    plan.node_id = OTHER_NODE.parse().unwrap();
    let mut pair = Pair::open(bus, ledger, &plan, Role::Executor);
    let mut race = CompetitiveRace::open(
        &plan,
        &pair.workers,
        BaselineSnapshot { files: vec![] },
        contract,
        ComparisonBudget {
            tokens: 20,
            spend_pico_usd: 10,
            evaluations: 2,
        },
    )
    .unwrap();
    let harness = evaluator(race.contract_digest());
    let (_, peer) = enroll(bus, OTHER_NODE, worker_capabilities());
    for (sender, recipient) in [
        (&pair.workers[0].lease, pair.workers[1].identity.id),
        (&pair.workers[0].lease, peer.agent_id),
        (&peer, pair.workers[1].identity.id),
    ] {
        assert_eq!(
            bus.publish(
                sender,
                at(NOW),
                AgentMessageDraft {
                    recipient,
                    kind: AgentMessageKind::Result,
                    body: "my solution".into(),
                }
            ),
            Err(AgentBusError::IsolatedCandidate)
        );
    }
    for worker in &pair.workers {
        let context = race.context(bus, &worker.lease, at(NOW)).unwrap();
        assert_eq!(context.workspace_digest, race.baseline_digest());
        assert!(context.artifacts.is_empty());
        let listing: &[(&str, &[u8])] = if worker.slot == 0 {
            &[(SOURCE, b"pub fn answer() -> u32 { 42 }")]
        } else {
            &[
                (SOURCE, b"pub const fn answer() -> u32 { 42 }"),
                (TEST, TEST_BYTES),
            ]
        };
        for &(path, bytes) in listing {
            race.submit_patch(
                bus,
                &worker.lease,
                at(NOW),
                CandidatePatch {
                    path: path.into(),
                    base: vec![],
                    bytes: bytes.into(),
                },
            )
            .unwrap();
        }
        let cost = 1 + u64::from(worker.slot);
        let input = race
            .charge_evaluation(
                bus,
                &pair.lease,
                at(NOW),
                EvaluationRequest {
                    slot: worker.slot,
                    charge: ComparisonCharge {
                        tokens: cost,
                        spend_pico_usd: cost,
                    },
                    claimed_workspace: race
                        .context(bus, &worker.lease, at(NOW))
                        .unwrap()
                        .workspace_digest,
                },
            )
            .unwrap();
        pair.coordinator
            .record_agent_usage(
                bus,
                ledger,
                &pair.lease,
                input.attempt_id,
                budget(input.tokens, input.spend_pico_usd),
                at(NOW),
            )
            .unwrap();
    }
    let decision = harness
        .select_from_race(&race, bus, &pair.lease, at(NOW))
        .unwrap();
    assert_eq!(decision.reports.len(), 2);
    let Selection::Candidate {
        slot,
        workspace_digest,
        ..
    } = decision.selection
    else {
        panic!("expected a passing candidate")
    };
    assert_eq!(slot, 1);
    let winner = race.read_slot(bus, &pair.lease, at(NOW), slot).unwrap();
    assert_eq!(winner.workspace_digest, workspace_digest);
    pair.finish(
        bus,
        ledger,
        SwarmOutcome::Verified,
        SwarmStopCondition::Success,
    );
    (winner, harness)
}

#[test]
fn one_root_researches_compares_and_integrates_under_one_budget() {
    let mut bus = AgentBus::new();
    let mut ledger = SwarmReservationLedger::new(caps(40, 20, 2));
    let contract = research_contract(&mut bus, &mut ledger);
    assert_eq!(bus.message_count(), 4);
    let (winner, harness) = compare(&mut bus, &mut ledger, contract);
    let mut plan = plan(
        SwarmPlanKind::CooperativeImplementation,
        2,
        &[SwarmStateClass::InterfaceContracts],
        &[SwarmStateClass::Workspace],
    );
    plan.node_id = "00000000-0000-4000-8000-000000000323".parse().unwrap();
    let mut pair = Pair::open(&mut bus, &mut ledger, &plan, Role::Executor);
    let units = [("implement", SOURCE, 0), ("test", TEST, 1)];
    let draft = PartitionDraft::from_assignments(
        plan,
        pair.coordinator.assignments(),
        units
            .map(|(name, path, slot)| PartitionUnitDraft {
                id: name.into(),
                surfaces: vec![path.into()],
                depends_on: vec![],
                preferred_slot: Some(slot),
            })
            .to_vec(),
    );
    let harness_digest = harness.harness_digest();
    let mut merge = pair
        .coordinator
        .open_merge(
            &bus,
            &pair.lease,
            &draft,
            &BaselineSnapshot { files: vec![] },
            harness,
            at(NOW),
        )
        .unwrap();
    let patch = |path: &str| CollaborativePatch {
        path: path.into(),
        base: None,
        replacement: Some(winner.files[path].clone()),
    };
    assert_eq!(merge.ready_units().len(), 2);
    assert!(matches!(
        merge.submit(
            &pair.coordinator,
            &bus,
            &pair.workers[0].lease,
            at(NOW),
            &PartitionUnitId::new("implement").unwrap(),
            &[patch(SOURCE), patch(TEST)]
        ),
        Err(MergeError::Partition(PartitionError::NotOwner { .. }))
    ));
    assert!(merge.staged_files().is_empty());
    for (name, path, slot) in units {
        merge
            .submit(
                &pair.coordinator,
                &bus,
                &pair.workers[slot as usize].lease,
                at(NOW),
                &PartitionUnitId::new(name).unwrap(),
                &[patch(path)],
            )
            .unwrap();
    }
    let proof = merge
        .finalize(&mut pair.coordinator, &bus, &pair.lease, at(NOW))
        .unwrap();
    assert_eq!(proof.workspace_digest, winner.workspace_digest);
    assert_eq!(proof.contract_digest, winner.contract_digest);
    assert_eq!(proof.harness_digest, harness_digest);
    assert!(proof.probes.iter().all(|p| p.passed));
    pair.finish(
        &mut bus,
        &mut ledger,
        SwarmOutcome::Verified,
        SwarmStopCondition::Success,
    );
    assert_eq!(bus.message_count(), 4);
    assert_eq!(ledger.global_remaining(), budget(37, 17));
}
