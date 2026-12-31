use super::*;
use arma_domain::{
    AcceptanceHarness, BaselineSnapshot, CollaborativeMerge, CollaborativePatch, HarnessProbe,
    IndependentEvaluator, MergeError, PartitionDraft, PartitionError, PartitionRole,
    PartitionUnitDraft, PartitionUnitId, ProbeExpect, QualityDimension, QualityFloor, SCORE_SCALE,
    Sha256Digest, SnapshotFile, SpawnedAgent, SwarmObservation, SwarmOutcome,
    candidate_workspace_digest,
};

struct Fixture {
    bus: AgentBus,
    ledger: SwarmReservationLedger,
    lease: CapabilityLease,
    coordinator: SwarmCoordinator,
    workers: [SpawnedAgent; 2],
    merge: CollaborativeMerge,
}

fn id(name: &str) -> PartitionUnitId {
    PartitionUnitId::new(name).unwrap()
}

fn patch(path: &str, base: Option<&str>, replacement: &str) -> CollaborativePatch {
    CollaborativePatch {
        path: path.into(),
        base: base.map(|bytes| bytes.as_bytes().to_vec()),
        replacement: Some(replacement.as_bytes().to_vec()),
    }
}

impl Fixture {
    fn open() -> Self {
        let plan = super::plan(
            SwarmPlanKind::CooperativeImplementation,
            2,
            &[SwarmStateClass::InterfaceContracts],
            &[SwarmStateClass::Workspace],
        );
        let mut bus = AgentBus::new();
        let (_, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
        let mut ledger = SwarmReservationLedger::new(caps(120, 30, 2));
        let mut coordinator = open_with(
            &bus,
            &mut ledger,
            &lease,
            plan.clone(),
            vec![seat(Role::Executor, "fixture", "medium", 2, 80, 20, vec![])],
            budget(80, 20),
        )
        .unwrap();
        let workers = [0, 1].map(|slot| {
            spawn_slot(
                &mut coordinator,
                &mut bus,
                &mut ledger,
                &lease,
                slot,
                AttemptId::generate(),
            )
            .unwrap()
        });
        let draft = PartitionDraft::from_assignments(
            plan,
            coordinator.assignments(),
            ["alpha", "beta"]
                .into_iter()
                .map(|name| PartitionUnitDraft {
                    id: name.into(),
                    surfaces: vec![format!("src/{name}"), "src/shared".into()],
                    depends_on: vec![],
                    preferred_slot: None,
                })
                .collect(),
        );
        let baseline = BaselineSnapshot {
            files: vec![SnapshotFile {
                path: "src/shared".into(),
                bytes: b"base".to_vec(),
            }],
        };
        let evaluator = IndependentEvaluator::new(
            AcceptanceHarness {
                contract_digest: Sha256Digest([5; 32]),
                probes: [
                    ("alpha", QualityDimension::Correctness, "src/alpha", "one"),
                    ("beta", QualityDimension::Tests, "src/beta", "two"),
                    (
                        "join",
                        QualityDimension::Correctness,
                        "src/shared",
                        "one+two",
                    ),
                    (
                        "maintainable",
                        QualityDimension::Maintainability,
                        "src/shared",
                        "one+two",
                    ),
                    (
                        "bounded",
                        QualityDimension::Performance,
                        "src/shared",
                        "one+two",
                    ),
                ]
                .map(|(id, dimension, path, needle)| HarnessProbe {
                    id: id.into(),
                    dimension,
                    expect: ProbeExpect::Contains {
                        path: path.into(),
                        needle: needle.into(),
                    },
                })
                .to_vec(),
            },
            QualityFloor {
                correctness: SCORE_SCALE,
                tests: SCORE_SCALE,
                maintainability: SCORE_SCALE,
                performance: SCORE_SCALE,
            },
        )
        .unwrap();
        let merge = coordinator
            .open_merge(&bus, &lease, &draft, &baseline, evaluator, at(NOW))
            .unwrap();
        Self {
            bus,
            ledger,
            lease,
            coordinator,
            workers,
            merge,
        }
    }

    fn submit(
        &mut self,
        slot: usize,
        unit: &PartitionUnitId,
        patches: &[CollaborativePatch],
    ) -> Result<(), MergeError> {
        self.merge.submit(
            &self.coordinator,
            &self.bus,
            &self.workers[slot].lease,
            at(NOW),
            unit,
            patches,
        )
    }

    fn merge_unit(&self) -> PartitionUnitId {
        self.merge
            .graph()
            .owners
            .iter()
            .find(|owner| owner.role == PartitionRole::Merge)
            .unwrap()
            .id
            .clone()
    }

    fn report_success(&mut self) -> Option<arma_domain::SwarmStop> {
        self.coordinator
            .converge(
                &mut self.bus,
                &mut self.ledger,
                &self.lease,
                at(NOW),
                SwarmObservation {
                    outcome: SwarmOutcome::Verified,
                    ..Default::default()
                },
            )
            .unwrap()
    }
}

#[test]
fn contested_patch_is_rejected_then_resolved_by_the_dedicated_unit() {
    let mut f = Fixture::open();
    let merge = f.merge_unit();
    let contested = patch("src/shared", Some("base"), "one+two");
    assert!(matches!(
        f.submit(0, &merge, std::slice::from_ref(&contested)),
        Err(MergeError::Partition(
            PartitionError::PredecessorPending { .. }
        ))
    ));
    assert!(matches!(
        f.submit(
            0,
            &id("alpha"),
            &[patch("src/alpha", None, "one"), contested.clone()]
        ),
        Err(MergeError::Partition(PartitionError::NotOwner { .. }))
    ));
    assert!(!f.merge.staged_files().contains_key("src/alpha"));
    assert!(matches!(
        f.submit(0, &id("alpha"), &[patch("src/alpha ", None, "one")]),
        Err(MergeError::Partition(PartitionError::InvalidSurface))
    ));
    assert!(matches!(
        f.submit(1, &id("alpha"), &[patch("src/alpha", None, "one")]),
        Err(MergeError::WrongWorker { .. })
    ));
    f.submit(1, &id("beta"), &[patch("src/beta", None, "two")])
        .unwrap();
    f.submit(0, &id("alpha"), &[patch("src/alpha", None, "one")])
        .unwrap();
    assert_eq!(f.merge.ready_units(), vec![merge.clone()]);
    assert!(matches!(
        f.merge
            .finalize(&mut f.coordinator, &f.bus, &f.lease, at(NOW)),
        Err(MergeError::Unfinished)
    ));
    assert!(matches!(
        f.submit(0, &merge, &[patch("src/shared", Some("stale"), "one+two")]),
        Err(MergeError::StaleBase(_))
    ));
    assert_eq!(f.merge.staged_files()["src/shared"], b"base");
    f.submit(0, &merge, &[contested]).unwrap();
    assert!(f.report_success().is_none());
    assert!(matches!(
        f.merge
            .finalize(&mut f.coordinator, &f.bus, &f.workers[0].lease, at(NOW)),
        Err(MergeError::Coordinator(
            CoordinatorError::CoordinatorLeaseRequired
        ))
    ));
    let proof = f
        .merge
        .finalize(&mut f.coordinator, &f.bus, &f.lease, at(NOW))
        .unwrap();
    assert_eq!(
        proof.workspace_digest,
        candidate_workspace_digest(&proof.files)
    );
    assert_eq!(proof.contract_digest, Sha256Digest([5; 32]));
    assert_eq!(proof.files["src/shared"], b"one+two");
    assert!(proof.probes.iter().all(|probe| probe.passed));
    assert_eq!(
        f.report_success().unwrap().reason,
        SwarmStopCondition::Success
    );
}

#[test]
fn completed_units_cannot_substitute_for_final_aggregate_verification() {
    let mut f = Fixture::open();
    f.submit(0, &id("alpha"), &[patch("src/alpha", None, "one")])
        .unwrap();
    f.submit(1, &id("beta"), &[patch("src/beta", None, "two")])
        .unwrap();
    f.submit(
        0,
        &f.merge_unit(),
        &[patch("src/shared", Some("base"), "one")],
    )
    .unwrap();
    let result = f
        .merge
        .finalize(&mut f.coordinator, &f.bus, &f.lease, at(NOW));
    assert!(
        matches!(result, Err(MergeError::VerificationFailed { probes }) if probes.iter().any(|probe| probe.id == "join" && !probe.passed))
    );
    assert!(f.report_success().is_none());
}

#[test]
fn submit_requires_act_and_slot_ownership() {
    let mut f = Fixture::open();
    let alpha = id("alpha");
    // The owner slot with an Act lease submits successfully.
    f.submit(0, &alpha, &[patch("src/alpha", None, "one")])
        .unwrap();
    // An Act lease for a non-owner slot is rejected.
    assert!(matches!(
        f.submit(1, &alpha, &[patch("src/alpha", None, "one")]),
        Err(MergeError::WrongWorker { .. })
    ));
    // A Read-only lease is rejected by submit.
    let mut read_caps = worker_capabilities();
    read_caps.remove(&AgentCapability::Act);
    let (_agent, read_lease) = enroll(&mut f.bus, NODE, read_caps);
    assert!(matches!(
        f.merge.submit(
            &f.coordinator,
            &f.bus,
            &read_lease,
            at(NOW),
            &alpha,
            &[patch("src/alpha", None, "one")]
        ),
        Err(MergeError::Bus(AgentBusError::MissingCapability(
            AgentCapability::Act
        )))
    ));
}

#[test]
fn act_worker_lease_submits_its_patch_but_cannot_run_coordinator_ops() {
    let mut f = Fixture::open();
    let alpha = id("alpha");

    // The exact Act-bearing worker lease for slot 0.
    let worker_lease = f.workers[0].lease.clone();
    assert!(worker_lease.capabilities.contains(&AgentCapability::Act));
    let worker_attempt = f.workers[0].identity.attempt_id;

    // Positive: the same lease submits the patch owned by its slot.
    f.merge
        .submit(
            &f.coordinator,
            &f.bus,
            &worker_lease,
            at(NOW),
            &alpha,
            &[patch("src/alpha", None, "one")],
        )
        .expect("slot owner with Act submits its merge patch");

    // Negative: every coordinator-only action rejects the worker identity
    // even though the lease now carries Act.
    let finalize = f
        .merge
        .finalize(&mut f.coordinator, &f.bus, &worker_lease, at(NOW));
    assert!(
        matches!(
            finalize,
            Err(MergeError::Coordinator(
                CoordinatorError::CoordinatorLeaseRequired
            ))
        ),
        "worker must not finalize the merge: {finalize:?}"
    );

    let spawn = f.coordinator.spawn(
        &mut f.bus,
        &mut f.ledger,
        &worker_lease,
        arma_domain::SpawnRequest {
            slot: 99,
            agent_id: AgentId::generate(),
            attempt_id: AttemptId::generate(),
            now: at(NOW),
            expires_at: at(NOW + 60_000),
        },
    );
    assert!(
        matches!(spawn, Err(CoordinatorError::CoordinatorLeaseRequired)),
        "worker must not spawn: {spawn:?}"
    );

    let release = f
        .coordinator
        .release_agent(&mut f.bus, &mut f.ledger, &worker_lease, 0, at(NOW));
    assert!(
        matches!(release, Err(CoordinatorError::CoordinatorLeaseRequired)),
        "worker must not release agents: {release:?}"
    );

    let usage = f.coordinator.record_agent_usage(
        &f.bus,
        &mut f.ledger,
        &worker_lease,
        worker_attempt,
        budget(1, 1),
        at(NOW),
    );
    assert!(
        matches!(usage, Err(CoordinatorError::CoordinatorLeaseRequired)),
        "worker must not record coordinator usage: {usage:?}"
    );

    let converge = f.coordinator.converge(
        &mut f.bus,
        &mut f.ledger,
        &worker_lease,
        at(NOW),
        SwarmObservation::default(),
    );
    assert!(
        matches!(converge, Err(CoordinatorError::CoordinatorLeaseRequired)),
        "worker must not converge/stop the swarm: {converge:?}"
    );

    // The rejected coordinator calls must not have mutated live state: both
    // workers remain live and the alpha patch stays staged exactly once.
    assert_eq!(f.coordinator.assignments().len(), 2);
    assert!(f.merge.staged_files().contains_key("src/alpha"));
}

#[test]
fn s08_collaborative_merge_rejects_colon_control_and_segment_whitespace() {
    let mut f = Fixture::open();
    for bad in [
        "src/a:b",
        "src/a\nb",
        "src/a\tb",
        "src/ alpha",
        "src/alpha ",
    ] {
        let res = f.submit(0, &id("alpha"), &[patch(bad, None, "x")]);
        assert!(res.is_err(), "expected rejection for {bad:?}, got {res:?}");
    }
}
