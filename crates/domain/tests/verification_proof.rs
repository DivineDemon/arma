//! P18.08: executable proofs for transitions, quotas, and leases.

use std::num::NonZeroU32;

use arma_domain::*;
use proptest::prelude::*;
use serde::de::DeserializeOwned;
use serde_json::json;

const PRIVATE_KEYS: &[&str] = &[
    "private_reasoning",
    "chain_of_thought",
    "reasoning_transcript",
    "hidden_thoughts",
    "scratchpad",
    "reasoning",
];

const REVISION: &str = "rev-18-08";

fn bounds() -> ProofBounds {
    ProofBounds {
        property_cases: MIN_PROPERTY_CASES,
        property_steps: MIN_PROPERTY_STEPS,
        seed: 18,
    }
}

fn witness(open: u32, failed: u32, claimed: bool) -> CompletionWitness {
    CompletionWitness {
        open_children: open,
        failed_criteria: failed,
        claimed_admitted: claimed,
    }
}

fn task_step(action: ObservedTaskAction, claimed: StepClaim) -> TransitionStep {
    TransitionStep { action, claimed }
}

fn attempt_step(op: AttemptOp, claimed: StepClaim) -> AttemptStep {
    AttemptStep { op, claimed }
}

fn quota_step(op: QuotaOp, claimed: ModelEffect) -> QuotaStep {
    QuotaStep { op, claimed }
}

fn lease_step(op: LeaseOp, claimed: LeaseEffect) -> LeaseStep {
    LeaseStep { op, claimed }
}

fn reserve(id: &str, attempt: &str, amount: u64) -> QuotaOp {
    QuotaOp::Reserve {
        id: id.into(),
        attempt: attempt.into(),
        round: 0,
        amount,
        ordinary: true,
        paid: false,
        approved: false,
    }
}

fn legal_request() -> InvariantProofRequest {
    InvariantProofRequest {
        schema_version: SchemaVersion::V1,
        root_task_id: RootTaskId::generate(),
        revision: REVISION.into(),
        bounds: bounds(),
        witness: witness(0, 0, true),
        task_start: TaskState::Active(TaskPhase::Received),
        task_steps: vec![
            task_step(ObservedTaskAction::Plan {}, StepClaim::Accepted),
            task_step(ObservedTaskAction::MarkReady {}, StepClaim::Accepted),
            task_step(ObservedTaskAction::Start {}, StepClaim::Accepted),
            task_step(ObservedTaskAction::Verify {}, StepClaim::Accepted),
            task_step(
                ObservedTaskAction::Complete {
                    required_work_complete: true,
                    mandatory_criteria_passed: true,
                },
                StepClaim::Accepted,
            ),
        ],
        attempt_start: AttemptState::Pending,
        attempt_steps: vec![
            attempt_step(
                AttemptOp::Apply {
                    action: ObservedAttemptAction::Start {},
                },
                StepClaim::Accepted,
            ),
            attempt_step(
                AttemptOp::Apply {
                    action: ObservedAttemptAction::Finish {
                        outcome: AttemptOutcome::Succeeded,
                    },
                },
                StepClaim::Accepted,
            ),
            attempt_step(
                AttemptOp::Retry {
                    same_id: false,
                    same_work_unit: true,
                },
                StepClaim::Rejected,
            ),
        ],
        quota_steps: vec![
            quota_step(QuotaOp::SetCapacity { amount: 10 }, ModelEffect::Applied),
            quota_step(
                QuotaOp::SetFloor {
                    units: 4,
                    allow_ordinary: false,
                },
                ModelEffect::Applied,
            ),
            quota_step(reserve("hold-a", "attempt-a", 3), ModelEffect::Applied),
            quota_step(
                QuotaOp::Settle {
                    id: "hold-a".into(),
                    used: 1,
                },
                ModelEffect::Applied,
            ),
        ],
        lease_steps: vec![
            lease_step(
                LeaseOp::Acquire {
                    worker: "alpha".into(),
                    now: 0,
                    expires_at: 10,
                },
                LeaseEffect::Acquired { id: 1 },
            ),
            lease_step(
                LeaseOp::Heartbeat {
                    id: 1,
                    now: 1,
                    expires_at: 12,
                },
                LeaseEffect::Renewed {},
            ),
            lease_step(LeaseOp::Release { id: 1, now: 2 }, LeaseEffect::Released {}),
        ],
    }
}

fn submission(
    request: &InvariantProofRequest,
    claims: Vec<ProofClaim>,
) -> InvariantProofSubmission {
    InvariantProofSubmission {
        schema_version: SchemaVersion::V1,
        root_task_id: request.root_task_id,
        revision: request.revision.clone(),
        evidence_sha256: bind_invariant_evidence(request).unwrap(),
        claims,
    }
}

fn judge(request: &InvariantProofRequest) -> InvariantProofReport {
    judge_invariant_proof(request, &submission(request, Vec::new())).unwrap()
}

#[test]
fn proved_request_executes_the_critical_checks() {
    let request = legal_request();
    let report = judge(&request);
    let again = judge(&request);
    assert_eq!(report, again);
    assert!(report.completion.is_proved());
    assert!(report.evidence_bound);
    assert_eq!(report.claim_conflicts, 0);
    assert_eq!(report.revision, REVISION);
    assert_eq!(report.transitions.states, 7 * (3 + 5) + 3);
    assert_eq!(report.transitions.actions, 14 + 4 + 5);
    assert_eq!(
        report.transitions.pairs,
        report.transitions.states * report.transitions.actions
    );
    assert_eq!(report.transitions.attempt_states, 7);
    assert_eq!(report.transitions.attempt_actions, 4 + 4 * 2);
    assert_eq!(
        report.transitions.attempt_pairs,
        report.transitions.attempt_states * report.transitions.attempt_actions
    );
    assert_eq!(report.transitions.retry_cases, 7 * 4);
    assert_eq!(report.transitions.gate_cases, 9);
    assert_eq!(report.transitions.property_cases, MIN_PROPERTY_CASES);
    assert_eq!(report.transitions.fuzz_cases, FUZZ_CASES_PER_SURFACE);
    assert_eq!(report.transitions.adversarial_cases, 4);
    assert_eq!(report.transitions.rejection_failures, 0);
    assert_eq!(report.transitions.completion_failures, 0);
    assert_eq!(report.transitions.terminal_failures, 0);
    assert_eq!(report.transitions.skip_failures, 0);
    assert_eq!(report.transitions.attempt_closed_failures, 0);
    assert_eq!(report.transitions.retry_failures, 0);
    assert_eq!(report.transitions.gate_failures, 0);
    assert_eq!(report.transitions.property_failures, 0);
    assert_eq!(report.transitions.fuzz_failures, 0);
    assert_eq!(report.transitions.observed_failures, 0);
    assert_eq!(
        report.quota.sequences,
        sequence_count(QUOTA_ALPHABET, QUOTA_SEQUENCE_LENGTH)
    );
    assert_eq!(report.quota.sequences, 585);
    assert_eq!(report.quota.sequence_length, QUOTA_SEQUENCE_LENGTH);
    assert_eq!(report.quota.sequence_failures, 0);
    assert_eq!(report.quota.property_cases, MIN_PROPERTY_CASES);
    assert_eq!(report.quota.property_failures, 0);
    assert_eq!(report.quota.fuzz_cases, FUZZ_CASES_PER_SURFACE);
    assert_eq!(report.quota.fuzz_failures, 0);
    assert_eq!(report.quota.adversarial_cases, 6);
    assert_eq!(report.quota.oversubscribe_failures, 0);
    assert_eq!(report.quota.conservation_failures, 0);
    assert_eq!(report.quota.floor_failures, 0);
    assert_eq!(report.quota.hidden_paid_failures, 0);
    assert_eq!(report.quota.idempotence_failures, 0);
    assert_eq!(report.quota.settlement_failures, 0);
    assert_eq!(report.quota.observed_failures, 0);
    assert_eq!(
        report.leases.sequences,
        sequence_count(LEASE_ALPHABET, LEASE_SEQUENCE_LENGTH)
    );
    assert_eq!(report.leases.sequences, 259);
    assert_eq!(report.leases.sequence_failures, 0);
    assert_eq!(report.leases.property_failures, 0);
    assert_eq!(report.leases.fuzz_failures, 0);
    assert_eq!(report.leases.adversarial_cases, 5);
    assert_eq!(report.leases.one_live_failures, 0);
    assert_eq!(report.leases.expired_failures, 0);
    assert_eq!(report.leases.stale_failures, 0);
    assert_eq!(report.leases.deadline_failures, 0);
    assert_eq!(report.leases.observed_failures, 0);
    assert_eq!(
        report.exclusions,
        vec![
            ProofExclusion::NotJournalOrCallerStatus,
            ProofExclusion::NotQuotaWriter,
            ProofExclusion::NotLeaseWriter,
            ProofExclusion::NotUniversalSample,
            ProofExclusion::NotOutsideGrammar,
            ProofExclusion::NotEveryInterleaving,
        ]
    );
    let padded = {
        let mut request = request.clone();
        request.revision = format!("  {REVISION}  ");
        request.quota_steps[2].op = QuotaOp::Reserve {
            id: "  hold-a  ".into(),
            attempt: " attempt-a ".into(),
            round: 0,
            amount: 3,
            ordinary: true,
            paid: false,
            approved: false,
        };
        request
    };
    assert_eq!(
        bind_invariant_evidence(&padded).unwrap(),
        bind_invariant_evidence(&request).unwrap()
    );
}

#[test]
fn forged_completion_and_open_child_block() {
    let mut request = legal_request();
    request.witness = witness(1, 0, true);
    request.task_steps.last_mut().unwrap().claimed = StepClaim::Rejected;
    let report = judge(&request);
    assert_eq!(report.completion, ProofCompletion::Blocked);
    assert!(report.transitions.observed_failures >= 1);
    assert_eq!(report.transitions.gate_failures, 0);
    assert_eq!(report.transitions.completion_failures, 0);

    let mut claimed = legal_request();
    claimed.witness = witness(1, 0, true);
    let blocked = judge(&claimed);
    assert_eq!(blocked.completion, ProofCompletion::Blocked);
    assert!(blocked.transitions.observed_failures >= 2);

    let mut honest = legal_request();
    honest.witness = witness(1, 0, false);
    honest.task_steps.last_mut().unwrap().claimed = StepClaim::Rejected;
    assert!(judge(&honest).completion.is_proved());
    assert!(!completion_admitted(1, 0));
    assert!(completion_admitted(0, 0));
}

#[test]
fn quota_attacks_are_refused_and_a_false_grant_blocks() {
    let race = replay_quota(&[
        QuotaOp::SetCapacity { amount: 1 },
        QuotaOp::SetFloor {
            units: 0,
            allow_ordinary: false,
        },
        reserve("a", "a", 1),
        reserve("b", "b", 1),
    ])
    .unwrap();
    assert_eq!(
        race.effects,
        [
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Applied,
            ModelEffect::Denied,
        ]
    );
    assert_eq!(race.remaining, 0);
    assert_eq!(race.held, 1);
    assert!(race.sound);
    assert!(
        quota_invariants_hold(&[
            QuotaOp::SetCapacity { amount: 1 },
            reserve("a", "a", 1),
            reserve("b", "b", 1),
        ])
        .unwrap()
    );

    let floor = replay_quota(&[
        QuotaOp::SetCapacity { amount: 5 },
        QuotaOp::SetFloor {
            units: 3,
            allow_ordinary: false,
        },
        reserve("a", "a", 3),
    ])
    .unwrap();
    assert_eq!(floor.effects.last(), Some(&ModelEffect::Denied));
    assert_eq!(floor.remaining, 5);

    let mut privileged = reserve("a", "a", 3);
    if let QuotaOp::Reserve { ordinary, .. } = &mut privileged {
        *ordinary = false;
    }
    let drawn = replay_quota(&[
        QuotaOp::SetCapacity { amount: 5 },
        QuotaOp::SetFloor {
            units: 3,
            allow_ordinary: false,
        },
        privileged,
    ])
    .unwrap();
    assert_eq!(drawn.effects.last(), Some(&ModelEffect::Applied));
    assert_eq!(drawn.remaining, 2);

    let mut hidden = reserve("paid", "paid", 1);
    if let QuotaOp::Reserve { paid, approved, .. } = &mut hidden {
        *paid = true;
        *approved = false;
    }
    let paid = replay_quota(&[QuotaOp::SetCapacity { amount: 5 }, hidden]).unwrap();
    assert_eq!(paid.effects.last(), Some(&ModelEffect::Denied));
    assert_eq!(paid.remaining, 5);

    let replayed = replay_quota(&[
        QuotaOp::SetCapacity { amount: 10 },
        reserve("a", "a", 2),
        reserve("a", "a", 2),
    ])
    .unwrap();
    assert_eq!(replayed.remaining, 8);
    assert_eq!(replayed.held, 2);

    let settled = replay_quota(&[
        QuotaOp::SetCapacity { amount: 10 },
        reserve("a", "a", 4),
        QuotaOp::Settle {
            id: "a".into(),
            used: 1,
        },
        QuotaOp::Settle {
            id: "a".into(),
            used: 2,
        },
    ])
    .unwrap();
    assert_eq!(settled.effects.last(), Some(&ModelEffect::Denied));
    assert_eq!(settled.consumed, 1);
    assert_eq!(settled.remaining, 9);

    let replenish = replay_quota(&[
        QuotaOp::SetCapacity { amount: 10 },
        reserve("a", "a", 4),
        QuotaOp::SetCapacity { amount: 10 },
        QuotaOp::SetCapacity { amount: 11 },
    ])
    .unwrap();
    assert_eq!(replenish.remaining, 6);
    assert_eq!(replenish.capacity, Some(10));
    assert_eq!(replenish.effects.last(), Some(&ModelEffect::Denied));

    let mut request = legal_request();
    request.quota_steps.push(quota_step(
        reserve("hold-b", "attempt-b", 8),
        ModelEffect::Applied,
    ));
    let report = judge(&request);
    assert_eq!(report.completion, ProofCompletion::Blocked);
    assert!(report.quota.observed_failures >= 1);
    assert_eq!(report.quota.oversubscribe_failures, 0);
}

#[test]
fn lease_attacks_keep_one_live_row() {
    let second = replay_lease(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 5,
        },
        LeaseOp::Acquire {
            worker: "two".into(),
            now: 0,
            expires_at: 5,
        },
    ])
    .unwrap();
    assert_eq!(
        second.effects,
        [LeaseEffect::Acquired { id: 1 }, LeaseEffect::Denied {}]
    );
    assert_eq!(second.row_id, Some(1));
    assert!(second.sound);

    let stolen = replay_lease(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 5,
        },
        LeaseOp::Acquire {
            worker: "two".into(),
            now: 5,
            expires_at: 9,
        },
        LeaseOp::Heartbeat {
            id: 1,
            now: 6,
            expires_at: 12,
        },
    ])
    .unwrap();
    assert_eq!(stolen.effects[1], LeaseEffect::Acquired { id: 2 });
    assert_eq!(stolen.effects[2], LeaseEffect::Denied {});
    assert_eq!(stolen.row_id, Some(2));
    assert_eq!(stolen.expires_at, Some(9));

    let shrink = replay_lease(&[
        LeaseOp::Acquire {
            worker: "one".into(),
            now: 0,
            expires_at: 10,
        },
        LeaseOp::Heartbeat {
            id: 1,
            now: 1,
            expires_at: 9,
        },
    ])
    .unwrap();
    assert_eq!(shrink.effects[1], LeaseEffect::Denied {});
    assert_eq!(shrink.expires_at, Some(10));
    assert!(
        lease_invariants_hold(&[
            LeaseOp::Acquire {
                worker: "one".into(),
                now: 0,
                expires_at: 10,
            },
            LeaseOp::Release { id: 2, now: 1 },
        ])
        .unwrap()
    );

    let mut request = legal_request();
    request.lease_steps.insert(
        1,
        lease_step(
            LeaseOp::Acquire {
                worker: "beta".into(),
                now: 1,
                expires_at: 8,
            },
            LeaseEffect::Acquired { id: 2 },
        ),
    );
    let report = judge(&request);
    assert_eq!(report.completion, ProofCompletion::Blocked);
    assert!(report.leases.observed_failures >= 1);
    assert_eq!(report.leases.one_live_failures, 0);
}

#[test]
fn a_stored_pass_does_not_replace_execution() {
    let mut request = legal_request();
    request.witness = witness(1, 0, true);
    let claims = InvariantId::variants()
        .into_iter()
        .map(|id| ProofClaim { id, passed: true })
        .collect();
    let report = judge_invariant_proof(&request, &submission(&request, claims)).unwrap();
    assert_eq!(report.completion, ProofCompletion::Blocked);
    assert!(report.claim_conflicts >= 1);
    assert!(report.transitions.observed_failures >= 1);
    assert_eq!(report.transitions.gate_failures, 0);

    let request = legal_request();
    let report = judge_invariant_proof(
        &request,
        &submission(
            &request,
            vec![ProofClaim {
                id: InvariantId::QuotaConservation,
                passed: false,
            }],
        ),
    )
    .unwrap();
    assert_eq!(report.completion, ProofCompletion::Blocked);
    assert_eq!(report.claim_conflicts, 1);
    assert_eq!(report.quota.conservation_failures, 0);
    assert_eq!(report.quota.sequence_failures, 0);
}

#[test]
fn a_tampered_digest_blocks_a_green_execution() {
    let request = legal_request();
    let mut submitted = submission(&request, Vec::new());
    submitted.evidence_sha256.0[0] ^= 0xff;
    let report = judge_invariant_proof(&request, &submitted).unwrap();
    assert!(!report.evidence_bound);
    assert_eq!(report.completion, ProofCompletion::Blocked);
    assert_eq!(report.transitions.pairs, 59 * 23);
    assert_eq!(report.quota.sequence_failures, 0);
    assert_eq!(report.leases.sequence_failures, 0);
    assert_ne!(report.evidence_sha256, submitted.evidence_sha256);
}

#[test]
fn malformed_requests_are_rejected() {
    let request = legal_request();
    let mut blank = request.clone();
    blank.revision = " ".into();
    assert_eq!(
        judge_invariant_proof(&blank, &submission(&request, Vec::new())).unwrap_err(),
        ProofError::BlankRevision
    );

    let mut cases = request.clone();
    cases.bounds.property_cases = MIN_PROPERTY_CASES - 1;
    assert_eq!(
        bind_invariant_evidence(&cases).unwrap_err(),
        ProofError::PropertyCases(MIN_PROPERTY_CASES - 1)
    );
    cases.bounds.property_cases = MAX_PROPERTY_CASES + 1;
    assert_eq!(
        bind_invariant_evidence(&cases).unwrap_err(),
        ProofError::PropertyCases(MAX_PROPERTY_CASES + 1)
    );
    let mut steps = request.clone();
    steps.bounds.property_steps = MIN_PROPERTY_STEPS - 1;
    assert_eq!(
        bind_invariant_evidence(&steps).unwrap_err(),
        ProofError::PropertySteps(MIN_PROPERTY_STEPS - 1)
    );
    steps.bounds.property_steps = MAX_PROPERTY_STEPS + 1;
    assert_eq!(
        bind_invariant_evidence(&steps).unwrap_err(),
        ProofError::PropertySteps(MAX_PROPERTY_STEPS + 1)
    );

    let mut empty_task = request.clone();
    empty_task.task_steps.clear();
    assert_eq!(
        bind_invariant_evidence(&empty_task).unwrap_err(),
        ProofError::EmptyTrace(ProofSurface::StateTransition)
    );
    let mut empty_attempt = request.clone();
    empty_attempt.attempt_steps.clear();
    assert_eq!(
        bind_invariant_evidence(&empty_attempt).unwrap_err(),
        ProofError::EmptyAttemptTrace
    );
    let mut empty_quota = request.clone();
    empty_quota.quota_steps.clear();
    assert_eq!(
        bind_invariant_evidence(&empty_quota).unwrap_err(),
        ProofError::EmptyTrace(ProofSurface::ConcurrentQuota)
    );
    let mut empty_lease = request.clone();
    empty_lease.lease_steps.clear();
    assert_eq!(
        bind_invariant_evidence(&empty_lease).unwrap_err(),
        ProofError::EmptyTrace(ProofSurface::SchedulerLease)
    );

    let mut bad_id = request.clone();
    bad_id.quota_steps[2].op = QuotaOp::Reserve {
        id: "hold a".into(),
        attempt: "attempt-a".into(),
        round: 0,
        amount: 3,
        ordinary: true,
        paid: false,
        approved: false,
    };
    assert_eq!(
        bind_invariant_evidence(&bad_id).unwrap_err(),
        ProofError::InvalidId {
            kind: ProofIdKind::Reservation,
            id: "hold a".into(),
        }
    );
    let mut blank_worker = request.clone();
    blank_worker.lease_steps[0].op = LeaseOp::Acquire {
        worker: " ".into(),
        now: 0,
        expires_at: 10,
    };
    assert_eq!(
        bind_invariant_evidence(&blank_worker).unwrap_err(),
        ProofError::BlankWorker
    );

    let mut other_schema = request.clone();
    other_schema.schema_version = SchemaVersion::new(NonZeroU32::new(2).unwrap());
    assert_eq!(
        bind_invariant_evidence(&other_schema).unwrap_err(),
        ProofError::UnsupportedSchema(other_schema.schema_version)
    );

    let submitted = submission(&request, Vec::new());
    let mut duplicate = submitted.clone();
    duplicate.claims = vec![
        ProofClaim {
            id: InvariantId::CompletionGate,
            passed: true,
        },
        ProofClaim {
            id: InvariantId::CompletionGate,
            passed: true,
        },
    ];
    assert_eq!(
        judge_invariant_proof(&request, &duplicate).unwrap_err(),
        ProofError::DuplicateClaim(InvariantId::CompletionGate)
    );
    let mut other_root = submitted.clone();
    other_root.root_task_id = RootTaskId::generate();
    assert!(matches!(
        judge_invariant_proof(&request, &other_root).unwrap_err(),
        ProofError::RootMismatch { .. }
    ));
    let mut other_revision = submitted;
    other_revision.revision = "other".into();
    assert_eq!(
        judge_invariant_proof(&request, &other_revision).unwrap_err(),
        ProofError::RevisionMismatch {
            request: REVISION.into(),
            submission: "other".into(),
        }
    );
}

#[test]
fn schema_rejects_private_reasoning_and_unknown_keys() {
    let request = legal_request();
    let submitted = submission(&request, Vec::new());
    let report = judge(&request);
    for key in PRIVATE_KEYS {
        reject::<InvariantProofRequest>(&request, |value| insert_key(value, key));
        reject::<InvariantProofSubmission>(&submitted, |value| insert_key(value, key));
        reject::<InvariantProofReport>(&report, |value| insert_key(value, key));
        reject::<ProofBounds>(&request.bounds, |value| insert_key(value, key));
        reject::<CompletionWitness>(&request.witness, |value| insert_key(value, key));
        reject::<TransitionStep>(&request.task_steps[0], |value| insert_key(value, key));
        reject::<QuotaStep>(&request.quota_steps[0], |value| insert_key(value, key));
        reject::<LeaseStep>(&request.lease_steps[0], |value| insert_key(value, key));
    }
    reject::<QuotaOp>(&request.quota_steps[2].op, |value| {
        value
            .as_object_mut()
            .unwrap()
            .insert("chain_of_thought".into(), json!("hidden"));
    });
    reject::<LeaseEffect>(&LeaseEffect::Acquired { id: 1 }, |value| {
        value
            .as_object_mut()
            .unwrap()
            .insert("chain_of_thought".into(), json!("hidden"));
    });
    reject::<ObservedTaskAction>(
        &ObservedTaskAction::Complete {
            required_work_complete: true,
            mandatory_criteria_passed: true,
        },
        |value| {
            value
                .as_object_mut()
                .unwrap()
                .insert("verdict".into(), json!("passed"));
        },
    );
}

fn insert_key(value: &mut serde_json::Value, key: &str) {
    value
        .as_object_mut()
        .unwrap()
        .insert(key.to_string(), json!("hidden"));
}

fn reject<T: DeserializeOwned>(
    value: &impl serde::Serialize,
    edit: impl FnOnce(&mut serde_json::Value),
) {
    let mut edited = serde_json::to_value(value).unwrap();
    edit(&mut edited);
    assert!(
        serde_json::from_value::<T>(edited).is_err(),
        "{}",
        std::any::type_name::<T>()
    );
}

trait VariantList {
    fn variants() -> Vec<Self>
    where
        Self: Sized;
}

impl VariantList for InvariantId {
    fn variants() -> Vec<Self> {
        vec![
            Self::RejectionPreserves,
            Self::CompletionClosed,
            Self::TerminalReopenOnly,
            Self::NoSkip,
            Self::CompletionGate,
            Self::AttemptClosed,
            Self::RetryClosed,
            Self::QuotaNoOversubscribe,
            Self::QuotaConservation,
            Self::QuotaOrdinaryFloor,
            Self::QuotaNoHiddenPaid,
            Self::QuotaReserveIdempotent,
            Self::QuotaSettlementOnce,
            Self::LeaseOneLive,
            Self::LeaseExpiredDoesNotAuthorize,
            Self::LeaseStaleHolderCannotRenew,
            Self::LeaseDeadlineMonotonic,
            Self::FuzzRejected,
            Self::ObservedAgrees,
        ]
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn random_quota_traces_conserve(
        capacity in 1u64..24,
        steps in prop::collection::vec(0u8..4, 0..12),
    ) {
        let mut ops = vec![QuotaOp::SetCapacity { amount: capacity }];
        for (index, kind) in steps.into_iter().enumerate() {
            let id = ["a", "b", "c"][index % 3];
            ops.push(match kind {
                0 => QuotaOp::SetFloor {
                    units: capacity / 2,
                    allow_ordinary: index % 2 == 0,
                },
                1 => QuotaOp::Reserve {
                    id: id.into(),
                    attempt: id.into(),
                    round: 0,
                    amount: capacity / 2,
                    ordinary: true,
                    paid: false,
                    approved: false,
                },
                2 => QuotaOp::Settle { id: id.into(), used: 0 },
                _ => QuotaOp::Reserve {
                    id: id.into(),
                    attempt: id.into(),
                    round: 1,
                    amount: 0,
                    ordinary: true,
                    paid: true,
                    approved: false,
                },
            });
        }
        let replay = replay_quota(&ops).unwrap();
        prop_assert!(replay.sound);
        prop_assert!(quota_invariants_hold(&ops).unwrap());
        if let Some(capacity) = replay.capacity {
            prop_assert_eq!(replay.remaining + replay.held + replay.consumed, capacity);
        }
    }

    #[test]
    fn random_lease_traces_keep_one_row(
        steps in prop::collection::vec((0u8..3, 0u64..12, 0u64..6), 0..12),
    ) {
        let ops = steps
            .into_iter()
            .map(|(kind, now, span)| match kind {
                0 => LeaseOp::Acquire {
                    worker: "one".into(),
                    now,
                    expires_at: now.saturating_add(span),
                },
                1 => LeaseOp::Heartbeat {
                    id: 1,
                    now,
                    expires_at: now.saturating_add(span),
                },
                _ => LeaseOp::Release { id: 1, now },
            })
            .collect::<Vec<_>>();
        let replay = replay_lease(&ops).unwrap();
        prop_assert!(replay.sound);
        prop_assert!(lease_invariants_hold(&ops).unwrap());
        prop_assert_eq!(replay.row_id.is_some(), replay.expires_at.is_some());
        prop_assert!(replay.row_id.is_none_or(|id| id >= 1));
    }

    #[test]
    fn completion_gate_matches_unresolved_counts(open in any::<u32>(), failed in any::<u32>()) {
        prop_assert_eq!(completion_admitted(open, failed), open == 0 && failed == 0);
    }
}
