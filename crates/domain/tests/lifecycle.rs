use arma_domain::{
    Attempt, AttemptAction, AttemptId, AttemptLifecycle, AttemptLifecycleError, AttemptOutcome,
    AttemptState, CompletionStatus, TaskAction, TaskBlockReason, TaskLifecycleError, TaskPhase,
    TaskState, UtcTimestamp, WorkUnitId,
};
use proptest::prelude::*;

const ACCEPTED: CompletionStatus = CompletionStatus {
    required_work_complete: true,
    mandatory_criteria_passed: true,
};

fn verify_task() -> TaskState {
    let mut state = TaskState::default();
    for action in [
        TaskAction::Plan,
        TaskAction::MarkReady,
        TaskAction::Start,
        TaskAction::Verify,
    ] {
        state.apply(action).unwrap();
    }
    state
}

fn attempt(work_unit_id: WorkUnitId) -> Attempt {
    Attempt {
        id: AttemptId::generate(),
        work_unit_id,
        session_id: None,
        created_at: UtcTimestamp::from_unix_millis(0),
    }
}

fn outcome() -> impl Strategy<Value = AttemptOutcome> {
    prop_oneof![
        Just(AttemptOutcome::Succeeded),
        any::<bool>().prop_map(|retryable| AttemptOutcome::Failed { retryable }),
        Just(AttemptOutcome::Cancelled),
    ]
}

fn attempt_action() -> impl Strategy<Value = AttemptAction> {
    prop_oneof![
        Just(AttemptAction::Start),
        Just(AttemptAction::LoseContact),
        Just(AttemptAction::Reattach),
        Just(AttemptAction::CancelPending),
        outcome().prop_map(AttemptAction::Finish),
        outcome().prop_map(AttemptAction::Reconcile),
    ]
}

proptest! {
    #[test]
    fn completion_requires_verification_and_both_acceptance_checks(
        phase in prop::sample::select(vec![
            TaskPhase::Received,
            TaskPhase::Planning,
            TaskPhase::Ready,
            TaskPhase::WaitingForCapacity,
            TaskPhase::Running,
            TaskPhase::Verifying,
            TaskPhase::Reopened,
        ]),
        required_work_complete in any::<bool>(),
        mandatory_criteria_passed in any::<bool>(),
    ) {
        let original = TaskState::Active(phase);
        let mut state = original;
        let action = TaskAction::Complete(CompletionStatus {
            required_work_complete,
            mandatory_criteria_passed,
        });
        let result = state.apply(action);
        if phase == TaskPhase::Verifying && required_work_complete && mandatory_criteria_passed {
            prop_assert_eq!(result, Ok(()));
            prop_assert_eq!(state, TaskState::Completed);
            prop_assert!(state.apply(action).is_err());
            prop_assert_eq!(state, TaskState::Completed);
        } else {
            prop_assert!(result.is_err());
            prop_assert_eq!(state, original);
        }
    }

    #[test]
    fn finished_attempt_rejects_every_action(
        final_outcome in outcome(),
        action in attempt_action(),
    ) {
        let mut lifecycle = AttemptLifecycle::new(&attempt(WorkUnitId::generate()));
        lifecycle.apply(AttemptAction::Start).unwrap();
        lifecycle.apply(AttemptAction::Finish(final_outcome)).unwrap();
        let state = AttemptState::Finished(final_outcome);
        prop_assert_eq!(
            lifecycle.apply(action),
            Err(AttemptLifecycleError::InvalidTransition { state, action })
        );
        prop_assert_eq!(lifecycle.state(), state);
    }

    #[test]
    fn only_a_definitive_retryable_failure_can_start_a_new_attempt(
        final_outcome in outcome(),
        interrupted in any::<bool>(),
    ) {
        let work_unit_id = WorkUnitId::generate();
        let original = attempt(work_unit_id);
        let replacement = attempt(work_unit_id);
        let mut lifecycle = AttemptLifecycle::new(&original);
        lifecycle.apply(AttemptAction::Start).unwrap();
        if interrupted {
            lifecycle.apply(AttemptAction::LoseContact).unwrap();
            prop_assert_eq!(
                lifecycle.retry(&replacement),
                Err(AttemptLifecycleError::RetryDenied(AttemptState::Reconciling))
            );
            prop_assert!(lifecycle.apply(AttemptAction::Finish(final_outcome)).is_err());
            lifecycle.apply(AttemptAction::Reconcile(final_outcome)).unwrap();
        } else {
            lifecycle.apply(AttemptAction::Finish(final_outcome)).unwrap();
        }

        let finished = AttemptState::Finished(final_outcome);
        let retry = lifecycle.retry(&replacement);
        if final_outcome == (AttemptOutcome::Failed { retryable: true }) {
            let next = retry.unwrap();
            prop_assert_eq!(next.state(), AttemptState::Pending);
            prop_assert_eq!(next.id(), replacement.id);
            prop_assert_ne!(next.id(), lifecycle.id());
            prop_assert_eq!(lifecycle.retry(&original), Err(AttemptLifecycleError::RetryReusedId));
        } else {
            prop_assert_eq!(retry, Err(AttemptLifecycleError::RetryDenied(finished)));
        }
        prop_assert_eq!(lifecycle.state(), finished);
    }
}

#[test]
fn resume_restores_the_saved_phase_only_after_reconciliation() {
    let mut task = TaskState::default();
    assert!(task.apply(TaskAction::Start).is_err());
    task.apply(TaskAction::Plan).unwrap();
    task.apply(TaskAction::MarkReady).unwrap();
    task.apply(TaskAction::WaitForCapacity).unwrap();
    task.apply(TaskAction::Pause).unwrap();
    assert!(task.apply(TaskAction::Start).is_err());
    task.apply(TaskAction::Resume).unwrap();
    assert!(task.apply(TaskAction::CapacityAvailable).is_err());
    task.apply(TaskAction::Block(TaskBlockReason::UncertainOutcome))
        .unwrap();
    task.apply(TaskAction::Resume).unwrap();
    task.apply(TaskAction::RestoreCheckpoint).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::WaitingForCapacity));
    task.apply(TaskAction::CapacityAvailable).unwrap();
    task.apply(TaskAction::Start).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::Running));
}

#[test]
fn reopened_task_requires_fresh_planning_and_verification() {
    let mut task = verify_task();
    task.apply(TaskAction::Complete(ACCEPTED)).unwrap();
    task.apply(TaskAction::Reopen).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::Reopened));
    assert!(task.apply(TaskAction::Complete(ACCEPTED)).is_err());
    task.apply(TaskAction::Plan).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::Planning));
}

#[test]
fn an_unsettled_attempt_cannot_be_retried_or_restarted() {
    let original = attempt(WorkUnitId::generate());
    let next = attempt(original.work_unit_id);
    let mut lifecycle = AttemptLifecycle::new(&original);
    assert!(
        lifecycle
            .apply(AttemptAction::Finish(AttemptOutcome::Succeeded))
            .is_err()
    );
    lifecycle.apply(AttemptAction::Start).unwrap();
    lifecycle.apply(AttemptAction::LoseContact).unwrap();
    assert!(lifecycle.apply(AttemptAction::Start).is_err());
    assert!(lifecycle.retry(&next).is_err());
    lifecycle.apply(AttemptAction::Reattach).unwrap();
    assert_eq!(lifecycle.state(), AttemptState::Running);
    lifecycle
        .apply(AttemptAction::Finish(AttemptOutcome::Failed {
            retryable: true,
        }))
        .unwrap();
    assert_eq!(
        lifecycle.retry(&attempt(WorkUnitId::generate())),
        Err(AttemptLifecycleError::RetryWorkUnitMismatch),
    );
}

#[test]
fn verification_failure_preserves_the_task_for_follow_up() {
    let mut task = verify_task();
    let rejected = CompletionStatus {
        mandatory_criteria_passed: false,
        ..ACCEPTED
    };
    assert_eq!(
        task.apply(TaskAction::Complete(rejected)),
        Err(TaskLifecycleError::AcceptanceNotPassed),
    );
    assert_eq!(task, TaskState::Active(TaskPhase::Verifying));
    task.apply(TaskAction::NeedsChanges).unwrap();
    assert_eq!(task, TaskState::Active(TaskPhase::Planning));
}
