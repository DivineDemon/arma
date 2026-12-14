//! Stop policy for a single swarm coordinator.

use std::num::NonZeroU64;

use crate::{AttemptId, SwarmPlan, SwarmStopCondition, UtcTimestamp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwarmConvergencePolicy {
    /// Total attempt starts, including replacements for released slots.
    pub max_attempts: NonZeroU64,
    pub max_elapsed_ms: NonZeroU64,
    /// Distinct corroborated subjects needed by a research swarm.
    pub min_evidence_facts: NonZeroU64,
    pub stagnation_ms: NonZeroU64,
    pub diminishing_window_ms: NonZeroU64,
    /// A positive gain below this threshold over a window is diminishing return.
    pub min_window_gain: NonZeroU64,
}

impl SwarmConvergencePolicy {
    /// Allow one replacement per slot in aggregate and up to thirty minutes.
    /// Research needs two facts. When the plan enables the respective stops,
    /// five minutes without improvement is stagnation and a two-minute window
    /// with only one new unit of progress is diminishing return.
    pub fn for_plan(plan: &SwarmPlan) -> Self {
        Self {
            max_attempts: NonZeroU64::new(u64::from(plan.agent_count.get()) * 2).unwrap(),
            max_elapsed_ms: NonZeroU64::new(30 * 60_000).unwrap(),
            min_evidence_facts: NonZeroU64::new(2).unwrap(),
            stagnation_ms: NonZeroU64::new(5 * 60_000).unwrap(),
            diminishing_window_ms: NonZeroU64::new(2 * 60_000).unwrap(),
            min_window_gain: NonZeroU64::new(2).unwrap(),
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SwarmOutcome {
    #[default]
    InProgress,
    /// The coordinator has verified the plan's selection criterion.
    Verified,
    /// The coordinator has determined that the swarm cannot recover.
    Failed,
    Cancelled,
}

/// Input from the coordinator's execution loop. Research measures progress
/// from its own corroborated findings. Other plans report cumulative units
/// of verified progress, such as completed partitions or evaluated candidates.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SwarmObservation {
    pub verified_progress: u64,
    pub outcome: SwarmOutcome,
    /// Hard quota exhaustion reported by the runtime or provider.
    pub global_quota_exhausted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmStop {
    pub reason: SwarmStopCondition,
    pub stopped_at: UtcTimestamp,
    /// Attempts live at the stop, in slot order, for the caller to cancel.
    pub cancelled_attempts: Vec<AttemptId>,
}

#[derive(Debug)]
pub(crate) struct Convergence {
    pub policy: SwarmConvergencePolicy,
    opened_at: UtcTimestamp,
    pub last_at: UtcTimestamp,
    progress: u64,
    last_gain_at: UtcTimestamp,
    window_start: UtcTimestamp,
    window_progress: u64,
}

impl Convergence {
    pub fn new(policy: SwarmConvergencePolicy, now: UtcTimestamp) -> Self {
        Self {
            policy,
            opened_at: now,
            last_at: now,
            progress: 0,
            last_gain_at: now,
            window_start: now,
            window_progress: 0,
        }
    }

    pub fn deadline_reached(&self, now: UtcTimestamp) -> bool {
        elapsed(self.opened_at, now) >= self.policy.max_elapsed_ms.get()
    }

    pub fn observe_progress(
        &mut self,
        plan: &SwarmPlan,
        now: UtcTimestamp,
        progress: u64,
    ) -> Option<SwarmStopCondition> {
        if progress > self.progress {
            self.progress = progress;
            self.last_gain_at = now;
        }
        if plan
            .stop_conditions
            .contains(&SwarmStopCondition::Stagnation)
            && elapsed(self.last_gain_at, now) >= self.policy.stagnation_ms.get()
        {
            return Some(SwarmStopCondition::Stagnation);
        }
        if elapsed(self.window_start, now) >= self.policy.diminishing_window_ms.get() {
            let gain = self.progress - self.window_progress;
            self.window_start = now;
            self.window_progress = self.progress;
            if plan
                .stop_conditions
                .contains(&SwarmStopCondition::DiminishingReturns)
                && gain > 0
                && gain < self.policy.min_window_gain.get()
            {
                return Some(SwarmStopCondition::DiminishingReturns);
            }
        }
        None
    }
}

fn elapsed(start: UtcTimestamp, now: UtcTimestamp) -> u64 {
    now.unix_millis().abs_diff(start.unix_millis())
}
