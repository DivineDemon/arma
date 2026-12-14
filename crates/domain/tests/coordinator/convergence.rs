use super::*;
use arma_domain::{
    AdjudicationDraft, ClaimDraft, ClaimPost, SpawnRequest, SpawnedAgent, SwarmConvergencePolicy,
    SwarmObservation, SwarmOutcome, SwarmStop,
};

struct Fixture {
    bus: AgentBus,
    ledger: SwarmReservationLedger,
    lease: CapabilityLease,
    swarm: SwarmCoordinator,
}

impl Fixture {
    fn open(plan: SwarmPlan, global: SwarmGlobalCaps, policy: SwarmConvergencePolicy) -> Self {
        let mut bus = AgentBus::new();
        let (_, lease) = enroll(&mut bus, NODE, coordinator_capabilities());
        let mut ledger = SwarmReservationLedger::new(global);
        let agents = plan.agent_count.get();
        let swarm = SwarmCoordinator::open_with_convergence(
            &bus,
            &mut ledger,
            &lease,
            SwarmOpen {
                plan,
                seats: vec![seat(
                    Role::Researcher,
                    "test",
                    "low",
                    agents,
                    60,
                    12,
                    vec![],
                )],
                envelope: budget(60, 12),
            },
            policy,
            at(NOW),
        )
        .unwrap();
        Self {
            bus,
            ledger,
            lease,
            swarm,
        }
    }

    fn spawn(&mut self, slot: u32, elapsed: i64) -> Result<SpawnedAgent, CoordinatorError> {
        self.swarm.spawn(
            &mut self.bus,
            &mut self.ledger,
            &self.lease,
            SpawnRequest {
                slot,
                agent_id: AgentId::generate(),
                attempt_id: AttemptId::generate(),
                now: at(NOW + elapsed),
                expires_at: at(EXPIRES),
            },
        )
    }

    fn tick(
        &mut self,
        elapsed: i64,
        observation: SwarmObservation,
    ) -> Result<Option<SwarmStop>, CoordinatorError> {
        self.swarm.converge(
            &mut self.bus,
            &mut self.ledger,
            &self.lease,
            at(NOW + elapsed),
            observation,
        )
    }

    fn usage(&mut self, worker: &SpawnedAgent, usage: AgentBudget) -> Result<(), CoordinatorError> {
        self.swarm.record_agent_usage(
            &self.bus,
            &mut self.ledger,
            &self.lease,
            worker.identity.attempt_id,
            usage,
            at(NOW),
        )
    }

    fn release(&mut self, slot: u32, elapsed: i64) {
        self.swarm
            .release_agent(
                &mut self.bus,
                &mut self.ledger,
                &self.lease,
                slot,
                at(NOW + elapsed),
            )
            .unwrap();
    }

    fn finding(&mut self, worker: &SpawnedAgent, body: &str) -> arma_domain::AgentMessageId {
        self.bus
            .publish(
                &worker.lease,
                at(NOW),
                AgentMessageDraft {
                    recipient: self.lease.agent_id,
                    kind: AgentMessageKind::Finding,
                    body: body.into(),
                },
            )
            .unwrap()
            .id
    }

    fn claim(
        &mut self,
        worker: &SpawnedAgent,
        subject: &str,
        body: &str,
        evidence: arma_domain::AgentMessageId,
    ) -> ClaimPost {
        self.swarm
            .blackboard_mut()
            .unwrap()
            .post(
                &self.bus,
                &worker.lease,
                at(NOW),
                ClaimDraft {
                    subject: subject.into(),
                    statement: body.into(),
                    evidence: vec![evidence],
                },
            )
            .unwrap()
    }
}

fn bounded() -> SwarmConvergencePolicy {
    SwarmConvergencePolicy {
        max_attempts: NonZeroU64::new(4).unwrap(),
        max_elapsed_ms: NonZeroU64::new(100).unwrap(),
        min_evidence_facts: NonZeroU64::MIN,
        stagnation_ms: NonZeroU64::new(40).unwrap(),
        diminishing_window_ms: NonZeroU64::new(20).unwrap(),
        min_window_gain: NonZeroU64::new(2).unwrap(),
    }
}

#[test]
fn research_requires_cited_corroboration_and_resolution_before_cancelling() {
    let mut f = Fixture::open(research(3), caps(100, 30, 4), bounded());
    let unrelated = f.ledger.reserve(None, budget(5, 2), true).unwrap();
    let first = f.spawn(0, 0).unwrap();
    let second = f.spawn(1, 0).unwrap();
    let third = f.spawn(2, 0).unwrap();
    let left = f.finding(&first, "the cache is bounded");
    let right = f.finding(&second, "the cache is bounded");
    f.finding(&third, "the cache is bounded");
    f.claim(&first, "cache", "the cache is bounded", left);
    assert_eq!(
        f.tick(
            0,
            SwarmObservation {
                verified_progress: 100,
                outcome: SwarmOutcome::Verified,
                ..Default::default()
            }
        )
        .unwrap(),
        None
    );

    let fast = f.finding(&first, "the source is local");
    let slow = f.finding(&third, "the source is remote");
    let winner = f
        .claim(&first, "source", "the source is local", fast)
        .version
        .id;
    let contest = f
        .claim(&third, "source", "the source is remote", slow)
        .conflict
        .unwrap();
    f.claim(&second, "cache", "the cache is bounded", right);
    assert_eq!(f.tick(0, SwarmObservation::default()).unwrap(), None);
    f.swarm
        .blackboard_mut()
        .unwrap()
        .adjudicate(
            &f.bus,
            &f.lease,
            at(NOW),
            AdjudicationDraft {
                conflict_id: contest.id,
                winner,
                rationale: "source inspected".into(),
            },
        )
        .unwrap();

    f.usage(&first, budget(7, 2)).unwrap();
    f.usage(&first, budget(7, 2)).unwrap();
    assert!(matches!(
        f.usage(&first, budget(6, 2)),
        Err(CoordinatorError::UsageMovedBackward(_))
    ));
    assert!(matches!(
        f.usage(&first, budget(8, 5)),
        Err(CoordinatorError::NestedReservation { .. })
    ));
    f.usage(&first, budget(8, 3)).unwrap();
    f.usage(&third, budget(3, 1)).unwrap();
    f.release(2, 0);
    let renewed = f
        .bus
        .renew_lease(&second.lease, at(NOW + 1), at(EXPIRES + 10))
        .unwrap();
    let stopped = f.tick(1, SwarmObservation::default()).unwrap().unwrap();
    assert_eq!(stopped.reason, SwarmStopCondition::SufficientEvidence);
    assert_eq!(
        stopped.cancelled_attempts,
        vec![first.identity.attempt_id, second.identity.attempt_id]
    );
    assert!(matches!(
        f.bus.deliver(&renewed, at(NOW + 1)),
        Err(AgentBusError::NoLiveLease(_))
    ));
    assert!(matches!(
        f.bus.grant_lease(
            second.identity.id,
            worker_capabilities(),
            at(NOW + 1),
            at(EXPIRES)
        ),
        Err(AgentBusError::RetiredAttempt(_))
    ));
    assert_eq!(f.ledger.live_count(), 1);
    assert_eq!(f.ledger.global_remaining(), budget(84, 24));
    assert_eq!(
        f.tick(2, SwarmObservation::default()).unwrap(),
        Some(stopped)
    );
    assert!(matches!(
        f.spawn(2, 2),
        Err(CoordinatorError::Stopped(
            SwarmStopCondition::SufficientEvidence
        ))
    ));
    f.ledger.release(unrelated).unwrap();
    assert_eq!(f.ledger.global_remaining(), budget(89, 26));
}

#[test]
fn elapsed_progress_windows_distinguish_diminishing_returns_and_stagnation() {
    let mut plan = partitioned(2);
    plan.stop_conditions.extend([
        SwarmStopCondition::DiminishingReturns,
        SwarmStopCondition::Stagnation,
    ]);
    let progress = |units| SwarmObservation {
        verified_progress: units,
        ..Default::default()
    };
    let mut f = Fixture::open(plan.clone(), caps(60, 12, 2), bounded());
    f.spawn(0, 0).unwrap();
    assert_eq!(f.tick(20, progress(2)).unwrap(), None);
    assert_eq!(f.tick(20, progress(2)).unwrap(), None);
    assert_eq!(f.tick(39, progress(3)).unwrap(), None);
    assert!(matches!(
        f.tick(38, progress(9)),
        Err(CoordinatorError::ClockMovedBackward)
    ));
    assert_eq!(
        f.tick(40, progress(3)).unwrap().unwrap().reason,
        SwarmStopCondition::DiminishingReturns
    );

    let mut f = Fixture::open(plan, caps(60, 12, 2), bounded());
    f.spawn(0, 0).unwrap();
    assert_eq!(f.tick(20, progress(0)).unwrap(), None);
    assert_eq!(
        f.tick(40, progress(0)).unwrap().unwrap().reason,
        SwarmStopCondition::Stagnation
    );
    assert_eq!(f.ledger.global_remaining(), budget(60, 12));
}

#[test]
fn deadline_and_attempt_limit_bound_fanout_even_without_soft_stops() {
    let mut f = Fixture::open(partitioned(2), caps(60, 12, 2), bounded());
    let worker = f.spawn(0, 0).unwrap();
    assert_eq!(f.tick(99, SwarmObservation::default()).unwrap(), None);
    assert!(matches!(
        f.spawn(1, 100),
        Err(CoordinatorError::Stopped(SwarmStopCondition::Deadline))
    ));
    let stopped = f.tick(100, SwarmObservation::default()).unwrap().unwrap();
    assert_eq!(stopped.reason, SwarmStopCondition::Deadline);
    assert_eq!(stopped.cancelled_attempts, vec![worker.identity.attempt_id]);

    let mut f = Fixture::open(
        partitioned(2),
        caps(60, 12, 2),
        SwarmConvergencePolicy {
            max_attempts: NonZeroU64::new(2).unwrap(),
            ..bounded()
        },
    );
    f.spawn(0, 0).unwrap();
    f.release(0, 1);
    assert_eq!(f.swarm.schedule(&f.ledger).unwrap().admitted, vec![0]);
    f.spawn(0, 1).unwrap();
    assert_eq!(f.tick(2, SwarmObservation::default()).unwrap(), None);
    assert!(matches!(
        f.spawn(1, 2),
        Err(CoordinatorError::Stopped(SwarmStopCondition::AttemptLimit))
    ));
    f.release(0, 2);
    assert_eq!(
        f.tick(2, SwarmObservation::default())
            .unwrap()
            .unwrap()
            .reason,
        SwarmStopCondition::AttemptLimit
    );
    assert_eq!(f.ledger.live_count(), 0);
}

#[test]
fn quota_distinguishes_available_holds_temporary_contention_and_actual_exhaustion() {
    let mut f = Fixture::open(partitioned(2), caps(60, 12, 1), bounded());
    let other = f.ledger.reserve(None, budget(0, 0), true).unwrap();
    assert_eq!(f.ledger.global_remaining(), budget(0, 0));
    assert_eq!(f.tick(0, SwarmObservation::default()).unwrap(), None);
    assert!(f.swarm.schedule(&f.ledger).unwrap().admitted.is_empty());
    f.ledger.release(other).unwrap();
    for slot in 0..2 {
        let worker = f.spawn(slot, 0).unwrap();
        f.usage(&worker, budget(30, 6)).unwrap();
        f.release(slot, 0);
    }
    assert_eq!(
        f.tick(0, SwarmObservation::default())
            .unwrap()
            .unwrap()
            .reason,
        SwarmStopCondition::BudgetExhausted
    );
    assert_eq!(f.ledger.global_remaining(), budget(0, 0));

    let mut f = Fixture::open(race(2), caps(100, 30, 2), bounded());
    let worker = f.spawn(0, 0).unwrap();
    let stopped = f
        .tick(
            1,
            SwarmObservation {
                global_quota_exhausted: true,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(stopped.reason, SwarmStopCondition::BudgetExhausted);
    assert_eq!(stopped.cancelled_attempts, vec![worker.identity.attempt_id]);
    assert_eq!(f.ledger.global_remaining(), budget(100, 30));
}

#[test]
fn failed_swarm_revokes_workers_and_retries_cleanup_without_readmitting_work() {
    let mut f = Fixture::open(partitioned(2), caps(100, 30, 2), bounded());
    let worker = f.spawn(0, 0).unwrap();
    let second = f.spawn(1, 0).unwrap();
    let nested = f
        .ledger
        .reserve(Some(worker.reservation_id), budget(5, 1), false)
        .unwrap();
    let failed = SwarmObservation {
        outcome: SwarmOutcome::Failed,
        ..Default::default()
    };
    assert_eq!(
        f.tick(1, failed),
        Err(CoordinatorError::ReservationInUse(worker.reservation_id))
    );
    assert!(matches!(
        f.swarm.schedule(&f.ledger),
        Err(CoordinatorError::Stopped(SwarmStopCondition::Failure))
    ));
    assert!(matches!(
        f.bus.deliver(&second.lease, at(NOW + 1)),
        Err(AgentBusError::NoLiveLease(_))
    ));
    let decision = f.swarm.stop_decision().unwrap().clone();
    assert_eq!(
        decision.cancelled_attempts,
        vec![worker.identity.attempt_id, second.identity.attempt_id]
    );
    f.ledger.release(nested).unwrap();
    assert_eq!(
        f.tick(2, SwarmObservation::default()).unwrap(),
        Some(decision)
    );
    assert_eq!(f.ledger.live_count(), 0);
    assert_eq!(f.ledger.global_remaining(), budget(100, 30));
}

#[test]
fn verified_selection_and_explicit_cancellation_each_stop_the_swarm() {
    for (outcome, reason) in [
        (SwarmOutcome::Verified, SwarmStopCondition::Success),
        (SwarmOutcome::Cancelled, SwarmStopCondition::Cancel),
    ] {
        let mut f = Fixture::open(race(2), caps(60, 12, 2), bounded());
        let worker = f.spawn(0, 0).unwrap();
        let stopped = f
            .tick(
                1,
                SwarmObservation {
                    outcome,
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(stopped.reason, reason);
        assert_eq!(stopped.cancelled_attempts, vec![worker.identity.attempt_id]);
        assert_eq!(f.ledger.global_remaining(), budget(60, 12));
    }
}
