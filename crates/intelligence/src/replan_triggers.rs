//! Live replanning triggers with safe-checkpoint gating and anti-oscillation.
//!
//! Faults are recorded as they arrive. Recompute runs only at a
//! [`WorkBoundary::SafeCheckpoint`]. While work is in flight, triggers are
//! deferred. A minimum interval after the last recompute suppresses churn so
//! a virtual-clock fault storm cannot oscillate route selection.

use serde::{Deserialize, Serialize};

/// Default cooldown between recomputes (virtual milliseconds).
pub const DEFAULT_MIN_REPLAN_INTERVAL_MS: u64 = 5_000;
/// Default wall time with insufficient progress before stagnation fires.
pub const DEFAULT_STAGNATION_ELAPSED_MS: u64 = 30_000;
/// Progress below this (millionths) after the stagnation window is stagnant.
pub const DEFAULT_STAGNATION_MAX_PROGRESS_MILLIONTHS: u32 = 100_000;

/// Why a replan may be warranted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplanCause {
    QuotaExhaustion,
    PriceChange,
    CatalogChange,
    Failure,
    ContextPressure,
    ToolMismatch,
    UncertaintyEscalation,
    DeadlinePressure,
    ProgressStagnation,
}

impl ReplanCause {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuotaExhaustion => "quota_exhaustion",
            Self::PriceChange => "price_change",
            Self::CatalogChange => "catalog_change",
            Self::Failure => "failure",
            Self::ContextPressure => "context_pressure",
            Self::ToolMismatch => "tool_mismatch",
            Self::UncertaintyEscalation => "uncertainty_escalation",
            Self::DeadlinePressure => "deadline_pressure",
            Self::ProgressStagnation => "progress_stagnation",
        }
    }
}

/// Whether the coordinator is at a settled work boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkBoundary {
    /// Settled turn / native checkpoint — recompute is allowed.
    SafeCheckpoint,
    /// In-flight dispatch or unsettled effects — only defer.
    InFlight,
}

impl WorkBoundary {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SafeCheckpoint => "safe_checkpoint",
            Self::InFlight => "in_flight",
        }
    }
}

/// Tunables for trigger evaluation. Times are virtual-clock milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplanPolicy {
    pub min_interval_ms: u64,
    pub stagnation_elapsed_ms: u64,
    pub stagnation_max_progress_millionths: u32,
}

impl Default for ReplanPolicy {
    fn default() -> Self {
        Self {
            min_interval_ms: DEFAULT_MIN_REPLAN_INTERVAL_MS,
            stagnation_elapsed_ms: DEFAULT_STAGNATION_ELAPSED_MS,
            stagnation_max_progress_millionths: DEFAULT_STAGNATION_MAX_PROGRESS_MILLIONTHS,
        }
    }
}

/// One deferred fault waiting for a safe checkpoint (and cooldown clearance).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingTrigger {
    pub cause: ReplanCause,
    pub observed_at_ms: u64,
    pub detail: String,
}

/// Progress observation used to detect stagnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgressSample {
    /// Completed work in millionths (0..=1_000_000).
    pub completed_millionths: u32,
    pub observed_at_ms: u64,
}

/// Outcome of evaluating one observation against policy and boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplanVerdict {
    Recompute {
        cause: ReplanCause,
        at_ms: u64,
        reasons: Vec<String>,
    },
    Deferred {
        cause: ReplanCause,
        reasons: Vec<String>,
    },
    Suppressed {
        cause: ReplanCause,
        next_eligible_at_ms: u64,
        reasons: Vec<String>,
    },
    NoAction {
        reasons: Vec<String>,
    },
}

impl ReplanVerdict {
    pub fn is_recompute(&self) -> bool {
        matches!(self, Self::Recompute { .. })
    }

    pub fn cause(&self) -> Option<ReplanCause> {
        match self {
            Self::Recompute { cause, .. }
            | Self::Deferred { cause, .. }
            | Self::Suppressed { cause, .. } => Some(*cause),
            Self::NoAction { .. } => None,
        }
    }
}

/// Stateful trigger engine. Caller supplies virtual time; this module never sleeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplanEngine {
    pub policy: ReplanPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_replan_at_ms: Option<u64>,
    #[serde(default)]
    pub pending: Vec<PendingTrigger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress_anchor: Option<ProgressSample>,
    #[serde(default)]
    pub replan_count: u32,
}

impl ReplanEngine {
    pub fn new(policy: ReplanPolicy) -> Self {
        Self {
            policy,
            last_replan_at_ms: None,
            pending: Vec::new(),
            progress_anchor: None,
            replan_count: 0,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(ReplanPolicy::default())
    }

    /// Record a fault and decide whether to recompute, defer, or suppress.
    ///
    /// In-flight faults are always queued and deferred. At a safe checkpoint,
    /// a fault either recomputes immediately or is suppressed by the cooldown
    /// (and not queued), so a fault storm cannot oscillate selection.
    pub fn observe_fault(
        &mut self,
        now_ms: u64,
        boundary: WorkBoundary,
        cause: ReplanCause,
        detail: impl Into<String>,
    ) -> ReplanVerdict {
        let detail = detail.into();
        match boundary {
            WorkBoundary::InFlight => {
                self.enqueue(cause, now_ms, detail);
                ReplanVerdict::Deferred {
                    cause,
                    reasons: vec![format!(
                        "deferred {}: boundary is in_flight; waiting for safe checkpoint",
                        cause.as_str()
                    )],
                }
            }
            WorkBoundary::SafeCheckpoint => {
                if let Some(next_eligible) = self.cooldown_until(now_ms) {
                    return ReplanVerdict::Suppressed {
                        cause,
                        next_eligible_at_ms: next_eligible,
                        reasons: vec![format!(
                            "suppressed {}: within min interval; next eligible at {next_eligible}ms",
                            cause.as_str()
                        )],
                    };
                }
                self.enqueue(cause, now_ms, detail);
                self.drain_pending(now_ms)
            }
        }
    }

    /// Update progress; may synthesize [`ReplanCause::ProgressStagnation`].
    pub fn observe_progress(
        &mut self,
        now_ms: u64,
        boundary: WorkBoundary,
        sample: ProgressSample,
    ) -> ReplanVerdict {
        let mut reasons = Vec::new();
        if sample.completed_millionths > self.policy.stagnation_max_progress_millionths {
            self.progress_anchor = Some(sample);
            reasons.push(format!(
                "progress {} millionths clears stagnation floor",
                sample.completed_millionths
            ));
            let verdict = self.tick(now_ms, boundary);
            if matches!(verdict, ReplanVerdict::NoAction { .. }) {
                return ReplanVerdict::NoAction { reasons };
            }
            return verdict;
        }

        let anchor = self.progress_anchor.get_or_insert(sample);
        if sample.completed_millionths > anchor.completed_millionths {
            *anchor = sample;
            reasons.push("progress advanced; stagnation timer reset".into());
            let verdict = self.tick(now_ms, boundary);
            if matches!(verdict, ReplanVerdict::NoAction { .. }) {
                return ReplanVerdict::NoAction { reasons };
            }
            return verdict;
        }

        let elapsed = now_ms.saturating_sub(anchor.observed_at_ms);
        if elapsed >= self.policy.stagnation_elapsed_ms {
            let detail = format!(
                "progress stagnant at {} millionths for {elapsed}ms",
                sample.completed_millionths
            );
            return self.observe_fault(now_ms, boundary, ReplanCause::ProgressStagnation, detail);
        }

        reasons.push(format!(
            "progress low but stagnation window incomplete ({elapsed}ms < {})",
            self.policy.stagnation_elapsed_ms
        ));
        let verdict = self.tick(now_ms, boundary);
        if matches!(verdict, ReplanVerdict::NoAction { .. }) {
            ReplanVerdict::NoAction { reasons }
        } else {
            verdict
        }
    }

    /// Re-evaluate pending triggers at the current boundary without a new fault.
    pub fn tick(&mut self, now_ms: u64, boundary: WorkBoundary) -> ReplanVerdict {
        let Some(next) = self.pending.first().cloned() else {
            return ReplanVerdict::NoAction {
                reasons: vec!["no pending replan triggers".into()],
            };
        };
        if boundary == WorkBoundary::InFlight {
            return ReplanVerdict::Deferred {
                cause: next.cause,
                reasons: vec![format!(
                    "deferred {}: boundary is in_flight; waiting for safe checkpoint",
                    next.cause.as_str()
                )],
            };
        }
        if let Some(next_eligible) = self.cooldown_until(now_ms) {
            return ReplanVerdict::Suppressed {
                cause: next.cause,
                next_eligible_at_ms: next_eligible,
                reasons: vec![format!(
                    "suppressed {}: within min interval; next eligible at {next_eligible}ms",
                    next.cause.as_str()
                )],
            };
        }
        self.drain_pending(now_ms)
    }

    fn enqueue(&mut self, cause: ReplanCause, observed_at_ms: u64, detail: String) {
        // Keep one pending entry per cause; refresh detail/time on repeat.
        if let Some(existing) = self
            .pending
            .iter_mut()
            .find(|pending| pending.cause == cause)
        {
            existing.observed_at_ms = observed_at_ms;
            existing.detail = detail;
            return;
        }
        self.pending.push(PendingTrigger {
            cause,
            observed_at_ms,
            detail,
        });
    }

    fn cooldown_until(&self, now_ms: u64) -> Option<u64> {
        let last = self.last_replan_at_ms?;
        let next_eligible = last.saturating_add(self.policy.min_interval_ms);
        if now_ms < next_eligible {
            Some(next_eligible)
        } else {
            None
        }
    }

    fn drain_pending(&mut self, now_ms: u64) -> ReplanVerdict {
        let Some(next) = self.pending.first().cloned() else {
            return ReplanVerdict::NoAction {
                reasons: vec!["no pending replan triggers".into()],
            };
        };
        self.pending.remove(0);
        self.last_replan_at_ms = Some(now_ms);
        self.replan_count = self.replan_count.saturating_add(1);
        ReplanVerdict::Recompute {
            cause: next.cause,
            at_ms: now_ms,
            reasons: vec![format!(
                "recompute at safe checkpoint for {} (observed at {}ms): {}",
                next.cause.as_str(),
                next.observed_at_ms,
                next.detail
            )],
        }
    }
}

/// Drive a scripted virtual-clock fault sequence. Pure; no sleeps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplanEvent {
    /// Advance the virtual clock to an absolute millisecond.
    SetClock {
        now_ms: u64,
    },
    SetBoundary {
        boundary: WorkBoundary,
    },
    Fault {
        cause: ReplanCause,
        detail: String,
    },
    Progress {
        completed_millionths: u32,
    },
    Tick,
}

/// One step recorded while driving a sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplanStep {
    pub now_ms: u64,
    pub boundary: WorkBoundary,
    pub verdict: ReplanVerdict,
}

/// Apply a scripted sequence and collect verdicts that are not pure NoAction
/// no-ops from empty ticks (all verdicts are still returned).
pub fn drive_replan_sequence(engine: &mut ReplanEngine, events: &[ReplanEvent]) -> Vec<ReplanStep> {
    let mut now_ms = 0;
    let mut boundary = WorkBoundary::SafeCheckpoint;
    let mut steps = Vec::new();
    for event in events {
        let verdict = match event {
            ReplanEvent::SetClock { now_ms: next } => {
                now_ms = *next;
                continue;
            }
            ReplanEvent::SetBoundary { boundary: next } => {
                boundary = *next;
                continue;
            }
            ReplanEvent::Fault { cause, detail } => {
                engine.observe_fault(now_ms, boundary, *cause, detail.clone())
            }
            ReplanEvent::Progress {
                completed_millionths,
            } => engine.observe_progress(
                now_ms,
                boundary,
                ProgressSample {
                    completed_millionths: *completed_millionths,
                    observed_at_ms: now_ms,
                },
            ),
            ReplanEvent::Tick => engine.tick(now_ms, boundary),
        };
        steps.push(ReplanStep {
            now_ms,
            boundary,
            verdict,
        });
    }
    steps
}
