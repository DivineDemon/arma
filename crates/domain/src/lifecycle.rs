use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{Attempt, AttemptId, WorkUnitId};

/// The normal task phases also serve as checkpoints when execution is suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskPhase {
    Received,
    Planning,
    Ready,
    WaitingForCapacity,
    Running,
    Verifying,
    Reopened,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskBlockReason {
    MissingAuthorization,
    MissingPrerequisite,
    NeedsInput,
    UncertainOutcome,
    /// Shared capacity or budget is exhausted and no safe alternative remains.
    CapacityExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Active(TaskPhase),
    Paused {
        checkpoint: TaskPhase,
    },
    Blocked {
        checkpoint: TaskPhase,
        reason: TaskBlockReason,
    },
    Recovering {
        checkpoint: TaskPhase,
    },
    Completed,
    Failed,
    Cancelled,
}

impl Default for TaskState {
    fn default() -> Self {
        Self::Active(TaskPhase::Received)
    }
}

/// Verdict computed from the current task revision by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionStatus {
    pub required_work_complete: bool,
    pub mandatory_criteria_passed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskAction {
    Plan,
    MarkReady,
    WaitForCapacity,
    CapacityAvailable,
    Start,
    Verify,
    Complete(CompletionStatus),
    NeedsChanges,
    Pause,
    Block(TaskBlockReason),
    Resume,
    Recover,
    /// Confirm the saved checkpoint is safe to restore after reconciliation.
    RestoreCheckpoint,
    Fail,
    Cancel,
    Reopen,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TaskLifecycleError {
    #[error("cannot apply {action:?} to task in {state:?}")]
    InvalidTransition {
        state: TaskState,
        action: TaskAction,
    },
    #[error("required work units are incomplete")]
    IncompleteRequiredWork,
    #[error("mandatory acceptance criteria have not passed")]
    AcceptanceNotPassed,
}

impl TaskState {
    /// Apply the same lifecycle to roots and work units. Rejected actions leave the state intact.
    pub fn apply(&mut self, action: TaskAction) -> Result<(), TaskLifecycleError> {
        use TaskAction::*;
        use TaskPhase::{
            Planning, Ready, Received, Reopened, Running, Verifying, WaitingForCapacity,
        };
        use TaskState::*;

        *self = match (*self, action) {
            (Active(Received | Reopened), Plan) | (Active(Verifying), NeedsChanges) => {
                Active(Planning)
            }
            (Active(Planning), MarkReady) | (Active(WaitingForCapacity), CapacityAvailable) => {
                Active(Ready)
            }
            (Active(Ready), WaitForCapacity) => Active(WaitingForCapacity),
            (Active(Ready), Start) => Active(Running),
            (Active(Running), Verify) => Active(Verifying),
            (Active(Verifying), Complete(status)) => {
                if !status.required_work_complete {
                    return Err(TaskLifecycleError::IncompleteRequiredWork);
                }
                if !status.mandatory_criteria_passed {
                    return Err(TaskLifecycleError::AcceptanceNotPassed);
                }
                Completed
            }
            (Active(checkpoint), Pause) => Paused { checkpoint },
            (Active(checkpoint) | Recovering { checkpoint }, Block(reason)) => {
                Blocked { checkpoint, reason }
            }
            (Paused { checkpoint } | Blocked { checkpoint, .. }, Resume)
            | (Active(checkpoint), Recover) => Recovering { checkpoint },
            (Recovering { checkpoint }, RestoreCheckpoint) => Active(checkpoint),
            (Active(_), Fail) => Failed,
            (Active(_) | Paused { .. } | Blocked { .. }, Cancel) => Cancelled,
            (Completed | Failed | Cancelled, Reopen) => Active(Reopened),
            (state, action) => return Err(TaskLifecycleError::InvalidTransition { state, action }),
        };
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Succeeded,
    Failed { retryable: bool },
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Pending,
    Running,
    Reconciling,
    Finished(AttemptOutcome),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptAction {
    Start,
    /// Record a definitive outcome while the attempt is running.
    Finish(AttemptOutcome),
    LoseContact,
    /// Restore a running attempt after confirming it is still active.
    Reattach,
    /// Record a definitive outcome after an ambiguous interruption.
    Reconcile(AttemptOutcome),
    CancelPending,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum AttemptLifecycleError {
    #[error("cannot apply {action:?} to attempt in {state:?}")]
    InvalidTransition {
        state: AttemptState,
        action: AttemptAction,
    },
    #[error("attempt in {0:?} is ineligible for retry")]
    RetryDenied(AttemptState),
    #[error("retry must use a new attempt ID")]
    RetryReusedId,
    #[error("retry must belong to the original work unit")]
    RetryWorkUnitMismatch,
}

/// The mutable projection for an attempt record. Persist transitions and retry
/// insertion atomically with the journal when a store is in use.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptLifecycle {
    id: AttemptId,
    work_unit_id: WorkUnitId,
    state: AttemptState,
}

impl AttemptLifecycle {
    pub fn new(attempt: &Attempt) -> Self {
        Self {
            id: attempt.id,
            work_unit_id: attempt.work_unit_id,
            state: AttemptState::Pending,
        }
    }

    /// Resume a lifecycle at the state already stored for this attempt.
    pub fn at(id: AttemptId, work_unit_id: WorkUnitId, state: AttemptState) -> Self {
        Self {
            id,
            work_unit_id,
            state,
        }
    }

    pub fn id(&self) -> AttemptId {
        self.id
    }

    pub fn state(&self) -> AttemptState {
        self.state
    }

    pub fn apply(&mut self, action: AttemptAction) -> Result<(), AttemptLifecycleError> {
        use AttemptAction::*;
        use AttemptState::*;

        self.state = match (self.state, action) {
            (Pending, Start) | (Reconciling, Reattach) => Running,
            (Pending, CancelPending) => Finished(AttemptOutcome::Cancelled),
            (Running, LoseContact) => Reconciling,
            (Running, Finish(outcome)) | (Reconciling, Reconcile(outcome)) => Finished(outcome),
            (state, action) => {
                return Err(AttemptLifecycleError::InvalidTransition { state, action });
            }
        };
        Ok(())
    }

    /// Create a pending attempt after a definitive retryable failure. The record
    /// set must also check the new ID against the rest of the attempt history.
    pub fn retry(&self, next: &Attempt) -> Result<Self, AttemptLifecycleError> {
        if self.state != AttemptState::Finished(AttemptOutcome::Failed { retryable: true }) {
            return Err(AttemptLifecycleError::RetryDenied(self.state));
        }
        if next.id == self.id {
            return Err(AttemptLifecycleError::RetryReusedId);
        }
        if next.work_unit_id != self.work_unit_id {
            return Err(AttemptLifecycleError::RetryWorkUnitMismatch);
        }
        Ok(Self::new(next))
    }
}
