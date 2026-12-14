//! Effort, model, and provider escalation with hysteresis and stage floors.
//!
//! The caller supplies a ladder ordered from weakest/cheapest to strongest.
//! Within each candidate, effort levels must increase. Poor output and
//! verification misses climb only after a consecutive streak, so one fluke
//! does not flap the route. A failed stage gate is not a fluke: it cannot
//! select or keep a binding below that stage's verified [`QualityFloor`] and
//! minimum [`LogicalEffort`]. Easy follow-ups may step one rung cheaper after
//! a success window and a cooldown, and only when the cheaper rung still meets
//! the active stage. The climb stops at [`EscalatePolicy::max_escalation_steps`]
//! and asks for a human instead of looping. This module does not replan and
//! does not call a model.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{LogicalEffort, QualityFloor, RiskLevel};

/// Consecutive poor or verification outcomes required before a climb.
pub const DEFAULT_POOR_STREAK_TO_ESCALATE: u32 = 2;
/// Consecutive failed stage gates required before a climb. One is enough.
pub const DEFAULT_GATE_FAILURES_TO_ESCALATE: u32 = 1;
/// Consecutive easy follow-ups required before a cheaper rung is eligible.
pub const DEFAULT_EASY_SUCCESSES_TO_DOWNGRADE: u32 = 2;
/// Virtual-clock wait after a route change before a downgrade may apply.
pub const DEFAULT_DOWNGRADE_COOLDOWN_MS: u64 = 5_000;
/// Escalation moves allowed before the policy stops and asks for a human.
pub const DEFAULT_MAX_ESCALATION_STEPS: u32 = 3;

/// Work stage whose quality requirement is verified before a route change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStage {
    Draft,
    Verify,
    Acceptance,
    Critical,
}

impl TaskStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Verify => "verify",
            Self::Acceptance => "acceptance",
            Self::Critical => "critical",
        }
    }
}

/// Verified quality contract for one stage. Missing stages fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StageRequirement {
    pub stage: TaskStage,
    pub floor: QualityFloor,
    /// Effort below this misses the stage even when risk capability is enough.
    pub min_effort: LogicalEffort,
}

/// Thresholds and the verified per-stage contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalatePolicy {
    /// Consecutive [`OutcomeKind::PoorOutput`] or [`OutcomeKind::VerificationFailed`]
    /// results required to climb. Must be at least 1.
    pub poor_streak_to_escalate: u32,
    /// Consecutive [`OutcomeKind::GateFailed`] results required to climb.
    /// Must be at least 1. The default treats a failed gate as immediate.
    pub gate_failures_to_escalate: u32,
    /// Consecutive [`OutcomeKind::EasySuccess`] results required to step down.
    pub easy_successes_to_downgrade: u32,
    /// Virtual milliseconds after the last route change before a downgrade.
    pub downgrade_cooldown_ms: u64,
    /// Climb moves already committed before further climbs become exhaustion.
    /// Zero refuses every climb and still will not dispatch an inadequate binding.
    pub max_escalation_steps: u32,
    /// Explicit floors. A stage that is absent is unverified and fails closed.
    pub stages: Vec<StageRequirement>,
}

impl EscalatePolicy {
    /// Draft through critical floors. Quality is never implied by price.
    pub fn verified_defaults() -> Self {
        Self {
            poor_streak_to_escalate: DEFAULT_POOR_STREAK_TO_ESCALATE,
            gate_failures_to_escalate: DEFAULT_GATE_FAILURES_TO_ESCALATE,
            easy_successes_to_downgrade: DEFAULT_EASY_SUCCESSES_TO_DOWNGRADE,
            downgrade_cooldown_ms: DEFAULT_DOWNGRADE_COOLDOWN_MS,
            max_escalation_steps: DEFAULT_MAX_ESCALATION_STEPS,
            stages: vec![
                StageRequirement {
                    stage: TaskStage::Draft,
                    floor: QualityFloor {
                        min_risk: RiskLevel::Low,
                    },
                    min_effort: LogicalEffort::Low,
                },
                StageRequirement {
                    stage: TaskStage::Verify,
                    floor: QualityFloor {
                        min_risk: RiskLevel::Elevated,
                    },
                    min_effort: LogicalEffort::Medium,
                },
                StageRequirement {
                    stage: TaskStage::Acceptance,
                    floor: QualityFloor {
                        min_risk: RiskLevel::High,
                    },
                    min_effort: LogicalEffort::High,
                },
                StageRequirement {
                    stage: TaskStage::Critical,
                    floor: QualityFloor {
                        min_risk: RiskLevel::Critical,
                    },
                    min_effort: LogicalEffort::XHigh,
                },
            ],
        }
    }

    /// Look up the verified contract for `stage`.
    pub fn requirement(&self, stage: TaskStage) -> Result<StageRequirement, EscalateError> {
        let mut found = None;
        for item in &self.stages {
            if item.stage != stage {
                continue;
            }
            if found.is_some() {
                return Err(EscalateError::DuplicateStage { stage });
            }
            found = Some(*item);
        }
        found.ok_or(EscalateError::UnverifiedStage { stage })
    }
}

impl Default for EscalatePolicy {
    fn default() -> Self {
        Self::verified_defaults()
    }
}

/// One provider/model on the escalation ladder, with the efforts it offers.
///
/// Ladder order is the slice order: index 0 is the weakest/cheapest rung the
/// policy may descend to, and the last candidate is the strongest. This module
/// does not reorder by price.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalateCandidate {
    pub candidate_id: String,
    pub provider_id: String,
    pub model_id: String,
    /// Strictly increasing logical efforts. The ladder walks these low to high.
    pub efforts: Vec<LogicalEffort>,
    pub risk_capability: RiskLevel,
    pub free: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_pico_usd: Option<u64>,
}

/// Snapshot of the binding a decision moved from or to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteBinding {
    pub candidate_id: String,
    pub provider_id: String,
    pub model_id: String,
    pub effort: LogicalEffort,
    pub risk_capability: RiskLevel,
    pub free: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_pico_usd: Option<u64>,
}

impl RouteBinding {
    /// `candidate provider/model@effort`, stable in decision reasons.
    pub fn label(&self) -> String {
        format!(
            "{} {}/{}@{}",
            self.candidate_id,
            self.provider_id,
            self.model_id,
            self.effort.as_str()
        )
    }
}

/// What the latest turn did. Only [`OutcomeKind::EasySuccess`] fills the
/// downgrade window. Plain success clears it so a hard success does not
/// collapse onto a cheaper route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    PoorOutput,
    VerificationFailed,
    /// Stage gate failed. Never a reason to pick a binding under the floor.
    GateFailed,
    /// Bounded easy follow-up after the work is already in good standing.
    EasySuccess,
    Success,
}

impl OutcomeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PoorOutput => "poor_output",
            Self::VerificationFailed => "verification_failed",
            Self::GateFailed => "gate_failed",
            Self::EasySuccess => "easy_success",
            Self::Success => "success",
        }
    }
}

/// Dominant axis of a from→to change. Provider wins over model, model over effort,
/// so a floor-skip that changes all three is recorded as a provider change.
/// The binding labels still show the effort and model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalateAxis {
    Effort,
    Model,
    Provider,
}

impl EscalateAxis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Effort => "effort",
            Self::Model => "model",
            Self::Provider => "provider",
        }
    }
}

/// Policy outcome. [`EscalateDecision::selected_binding`] is the only dispatchable
/// route. Exhaustion and an unmet floor record the current binding for audit and
/// must not be dispatched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EscalateDecision {
    Hold {
        binding: RouteBinding,
        reasons: Vec<String>,
        poor_streak: u32,
        gate_fail_streak: u32,
        easy_success_streak: u32,
        /// Climb moves committed so far. This is the retry count.
        escalation_steps: u32,
        gate_blocked: bool,
    },
    Escalate {
        from: RouteBinding,
        to: RouteBinding,
        axis: EscalateAxis,
        reasons: Vec<String>,
        poor_streak: u32,
        gate_fail_streak: u32,
        escalation_steps: u32,
        gate_blocked: bool,
    },
    Downgrade {
        from: RouteBinding,
        to: RouteBinding,
        axis: EscalateAxis,
        reasons: Vec<String>,
        easy_success_streak: u32,
        escalation_steps: u32,
        gate_blocked: bool,
    },
    /// Retry cap or the top of the ladder. Do not climb again.
    Exhausted {
        binding: RouteBinding,
        reasons: Vec<String>,
        poor_streak: u32,
        gate_fail_streak: u32,
        escalation_steps: u32,
        escalate_to_human: bool,
        gate_blocked: bool,
    },
    /// No dispatchable binding meets the verified stage contract.
    FloorUnmet {
        /// Inadequate binding kept for the audit trail. Not a selection.
        binding: RouteBinding,
        requirement: StageRequirement,
        reasons: Vec<String>,
        poor_streak: u32,
        gate_fail_streak: u32,
        escalation_steps: u32,
        gate_blocked: bool,
    },
}

impl EscalateDecision {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Hold { .. } => "hold",
            Self::Escalate { .. } => "escalate",
            Self::Downgrade { .. } => "downgrade",
            Self::Exhausted { .. } => "exhausted",
            Self::FloorUnmet { .. } => "floor_unmet",
        }
    }

    pub fn reasons(&self) -> &[String] {
        match self {
            Self::Hold { reasons, .. }
            | Self::Escalate { reasons, .. }
            | Self::Downgrade { reasons, .. }
            | Self::Exhausted { reasons, .. }
            | Self::FloorUnmet { reasons, .. } => reasons,
        }
    }

    pub fn gate_blocked(&self) -> bool {
        match self {
            Self::Hold { gate_blocked, .. }
            | Self::Escalate { gate_blocked, .. }
            | Self::Downgrade { gate_blocked, .. }
            | Self::Exhausted { gate_blocked, .. }
            | Self::FloorUnmet { gate_blocked, .. } => *gate_blocked,
        }
    }

    /// Retry count after this decision. Climbs increment it; other outcomes do not.
    pub fn escalation_steps(&self) -> u32 {
        match self {
            Self::Hold {
                escalation_steps, ..
            }
            | Self::Escalate {
                escalation_steps, ..
            }
            | Self::Downgrade {
                escalation_steps, ..
            }
            | Self::Exhausted {
                escalation_steps, ..
            }
            | Self::FloorUnmet {
                escalation_steps, ..
            } => *escalation_steps,
        }
    }

    /// Binding the caller may dispatch. Absent for exhaustion and an unmet floor.
    pub fn selected_binding(&self) -> Option<&RouteBinding> {
        match self {
            Self::Hold { binding, .. } => Some(binding),
            Self::Escalate { to, .. } | Self::Downgrade { to, .. } => Some(to),
            Self::Exhausted { .. } | Self::FloorUnmet { .. } => None,
        }
    }
}

/// Why the policy refused to evaluate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EscalateError {
    InvalidPolicy {
        detail: String,
    },
    UnverifiedStage {
        stage: TaskStage,
    },
    DuplicateStage {
        stage: TaskStage,
    },
    EmptyLadder,
    DuplicateCandidate {
        candidate_id: String,
    },
    EmptyEfforts {
        candidate_id: String,
    },
    NonMonotonicEfforts {
        candidate_id: String,
    },
    UnknownCandidate {
        candidate_id: String,
    },
    EffortNotOffered {
        candidate_id: String,
        effort: LogicalEffort,
    },
}

impl std::fmt::Display for EscalateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPolicy { detail } => {
                write!(formatter, "invalid escalation policy: {detail}")
            }
            Self::UnverifiedStage { stage } => write!(
                formatter,
                "stage {} has no verified quality requirement",
                stage.as_str()
            ),
            Self::DuplicateStage { stage } => write!(
                formatter,
                "duplicate verified requirement for stage {}",
                stage.as_str()
            ),
            Self::EmptyLadder => write!(formatter, "escalation ladder has no candidates"),
            Self::DuplicateCandidate { candidate_id } => {
                write!(formatter, "duplicate escalation candidate {candidate_id}")
            }
            Self::EmptyEfforts { candidate_id } => {
                write!(
                    formatter,
                    "candidate {candidate_id} offers no effort levels"
                )
            }
            Self::NonMonotonicEfforts { candidate_id } => write!(
                formatter,
                "candidate {candidate_id} efforts are not strictly increasing"
            ),
            Self::UnknownCandidate { candidate_id } => write!(
                formatter,
                "candidate {candidate_id} is not on the escalation ladder"
            ),
            Self::EffortNotOffered {
                candidate_id,
                effort,
            } => write!(
                formatter,
                "candidate {candidate_id} does not offer effort {}",
                effort.as_str()
            ),
        }
    }
}

impl std::error::Error for EscalateError {}

/// Mutable escalation memory. The caller supplies virtual time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalateState {
    pub policy: EscalatePolicy,
    pub stage: TaskStage,
    pub candidate_id: String,
    pub effort: LogicalEffort,
    #[serde(default)]
    pub poor_streak: u32,
    #[serde(default)]
    pub gate_fail_streak: u32,
    #[serde(default)]
    pub easy_success_streak: u32,
    /// Climb moves committed. This is the retry count against the cap.
    #[serde(default)]
    pub escalation_steps: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_change_at_ms: Option<u64>,
}

impl EscalateState {
    /// Bind `candidate_id` at `effort` on `candidates`. The binding may start
    /// below the stage floor; the next observation then climbs or fails closed
    /// instead of dispatching it.
    pub fn try_start(
        policy: EscalatePolicy,
        stage: TaskStage,
        candidate_id: &str,
        effort: LogicalEffort,
        candidates: &[EscalateCandidate],
        last_change_at_ms: Option<u64>,
    ) -> Result<Self, EscalateError> {
        validate_policy(&policy)?;
        let requirement = policy.requirement(stage)?;
        let ladder = build_ladder(candidates, requirement)?;
        let index = find_rung(&ladder, candidate_id, effort)?;
        Ok(Self {
            policy,
            stage,
            candidate_id: ladder[index].candidate.candidate_id.clone(),
            effort: ladder[index].effort,
            poor_streak: 0,
            gate_fail_streak: 0,
            easy_success_streak: 0,
            escalation_steps: 0,
            last_change_at_ms,
        })
    }

    /// Switch the verified stage. Does not itself change the route.
    pub fn set_stage(&mut self, stage: TaskStage) -> Result<(), EscalateError> {
        let _requirement = self.policy.requirement(stage)?;
        self.stage = stage;
        Ok(())
    }
}

/// Scripted virtual-clock input for [`drive_escalate_sequence`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum EscalateEvent {
    SetClock { now_ms: u64 },
    SetStage { stage: TaskStage },
    Outcome { outcome: OutcomeKind },
}

/// One observation recorded while driving a sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalateStep {
    pub now_ms: u64,
    pub stage: TaskStage,
    pub outcome: OutcomeKind,
    pub decision: EscalateDecision,
}

/// Whether `risk_capability` and `effort` meet the verified stage contract.
pub fn meets_stage_requirement(
    risk_capability: RiskLevel,
    effort: LogicalEffort,
    requirement: &StageRequirement,
) -> bool {
    risk_capability.satisfies_floor(requirement.floor.min_risk)
        && effort.rank() >= requirement.min_effort.rank()
}

/// Record `outcome` and decide whether to climb, step down, hold, or stop.
///
/// Updates `state` to match the decision. A returned [`EscalateDecision::Hold`],
/// [`EscalateDecision::Escalate`], or [`EscalateDecision::Downgrade`] is
/// dispatchable via [`EscalateDecision::selected_binding`]. Exhaustion and
/// [`EscalateDecision::FloorUnmet`] are not.
pub fn observe_outcome(
    state: &mut EscalateState,
    now_ms: u64,
    outcome: OutcomeKind,
    candidates: &[EscalateCandidate],
) -> Result<EscalateDecision, EscalateError> {
    validate_policy(&state.policy)?;
    let requirement = state.policy.requirement(state.stage)?;
    let ladder = build_ladder(candidates, requirement)?;
    let index = find_rung(&ladder, &state.candidate_id, state.effort)?;
    record_outcome(state, outcome);
    let planned = decide(state, now_ms, outcome, &ladder, index, requirement);
    Ok(apply(state, now_ms, &ladder, index, requirement, planned))
}

/// Apply a scripted sequence. Clock and stage events are not steps.
pub fn drive_escalate_sequence(
    state: &mut EscalateState,
    candidates: &[EscalateCandidate],
    events: &[EscalateEvent],
) -> Result<Vec<EscalateStep>, EscalateError> {
    let mut now_ms = 0;
    let mut steps = Vec::new();
    for event in events {
        match event {
            EscalateEvent::SetClock { now_ms: next } => now_ms = *next,
            EscalateEvent::SetStage { stage } => state.set_stage(*stage)?,
            EscalateEvent::Outcome { outcome } => {
                let stage = state.stage;
                let decision = observe_outcome(state, now_ms, *outcome, candidates)?;
                steps.push(EscalateStep {
                    now_ms,
                    stage,
                    outcome: *outcome,
                    decision,
                });
            }
        }
    }
    Ok(steps)
}

struct Rung<'a> {
    candidate: &'a EscalateCandidate,
    effort: LogicalEffort,
    meets: bool,
}

struct Planned {
    kind: PlannedKind,
    reasons: Vec<String>,
    gate_blocked: bool,
}

enum PlannedKind {
    Hold,
    Move { to: usize, escalate: bool },
    Exhausted,
    FloorUnmet,
}

fn validate_policy(policy: &EscalatePolicy) -> Result<(), EscalateError> {
    if policy.poor_streak_to_escalate == 0 {
        return Err(EscalateError::InvalidPolicy {
            detail: "poor_streak_to_escalate must be at least 1".to_owned(),
        });
    }
    if policy.gate_failures_to_escalate == 0 {
        return Err(EscalateError::InvalidPolicy {
            detail: "gate_failures_to_escalate must be at least 1".to_owned(),
        });
    }
    if policy.easy_successes_to_downgrade == 0 {
        return Err(EscalateError::InvalidPolicy {
            detail: "easy_successes_to_downgrade must be at least 1".to_owned(),
        });
    }
    if policy.stages.is_empty() {
        return Err(EscalateError::InvalidPolicy {
            detail: "stages must include verified quality requirements".to_owned(),
        });
    }
    let mut seen = BTreeSet::new();
    for stage in &policy.stages {
        if !seen.insert(stage.stage) {
            return Err(EscalateError::DuplicateStage { stage: stage.stage });
        }
    }
    Ok(())
}

fn validate_candidates(candidates: &[EscalateCandidate]) -> Result<(), EscalateError> {
    if candidates.is_empty() {
        return Err(EscalateError::EmptyLadder);
    }
    let mut seen = BTreeSet::new();
    for candidate in candidates {
        if !seen.insert(candidate.candidate_id.as_str()) {
            return Err(EscalateError::DuplicateCandidate {
                candidate_id: candidate.candidate_id.clone(),
            });
        }
        if candidate.efforts.is_empty() {
            return Err(EscalateError::EmptyEfforts {
                candidate_id: candidate.candidate_id.clone(),
            });
        }
        let mut previous: Option<u8> = None;
        for effort in &candidate.efforts {
            let rank = effort.rank();
            if previous.is_some_and(|prior| rank <= prior) {
                return Err(EscalateError::NonMonotonicEfforts {
                    candidate_id: candidate.candidate_id.clone(),
                });
            }
            previous = Some(rank);
        }
    }
    Ok(())
}

fn build_ladder<'a>(
    candidates: &'a [EscalateCandidate],
    requirement: StageRequirement,
) -> Result<Vec<Rung<'a>>, EscalateError> {
    validate_candidates(candidates)?;
    let mut ladder = Vec::new();
    for candidate in candidates {
        for effort in &candidate.efforts {
            ladder.push(Rung {
                candidate,
                effort: *effort,
                meets: meets_stage_requirement(candidate.risk_capability, *effort, &requirement),
            });
        }
    }
    Ok(ladder)
}

fn find_rung(
    ladder: &[Rung<'_>],
    candidate_id: &str,
    effort: LogicalEffort,
) -> Result<usize, EscalateError> {
    let mut saw_candidate = false;
    for (index, rung) in ladder.iter().enumerate() {
        if rung.candidate.candidate_id != candidate_id {
            continue;
        }
        saw_candidate = true;
        if rung.effort == effort {
            return Ok(index);
        }
    }
    if saw_candidate {
        Err(EscalateError::EffortNotOffered {
            candidate_id: candidate_id.to_owned(),
            effort,
        })
    } else {
        Err(EscalateError::UnknownCandidate {
            candidate_id: candidate_id.to_owned(),
        })
    }
}

fn binding_of(rung: &Rung<'_>) -> RouteBinding {
    RouteBinding {
        candidate_id: rung.candidate.candidate_id.clone(),
        provider_id: rung.candidate.provider_id.clone(),
        model_id: rung.candidate.model_id.clone(),
        effort: rung.effort,
        risk_capability: rung.candidate.risk_capability,
        free: rung.candidate.free,
        known_pico_usd: rung.candidate.known_pico_usd,
    }
}

fn record_outcome(state: &mut EscalateState, outcome: OutcomeKind) {
    match outcome {
        OutcomeKind::PoorOutput | OutcomeKind::VerificationFailed => {
            state.poor_streak = state.poor_streak.saturating_add(1);
            state.easy_success_streak = 0;
        }
        OutcomeKind::GateFailed => {
            state.gate_fail_streak = state.gate_fail_streak.saturating_add(1);
            state.easy_success_streak = 0;
        }
        OutcomeKind::EasySuccess => {
            state.poor_streak = 0;
            state.gate_fail_streak = 0;
            state.easy_success_streak = state.easy_success_streak.saturating_add(1);
        }
        OutcomeKind::Success => {
            state.poor_streak = 0;
            state.gate_fail_streak = 0;
            state.easy_success_streak = 0;
        }
    }
}

fn decide(
    state: &EscalateState,
    now_ms: u64,
    outcome: OutcomeKind,
    ladder: &[Rung<'_>],
    index: usize,
    requirement: StageRequirement,
) -> Planned {
    let climb = !ladder[index].meets
        || state.poor_streak >= state.policy.poor_streak_to_escalate
        || state.gate_fail_streak >= state.policy.gate_failures_to_escalate;
    if climb {
        return plan_climb(state, outcome, ladder, index, requirement);
    }
    if state.easy_success_streak >= state.policy.easy_successes_to_downgrade {
        return plan_downgrade(state, now_ms, outcome, ladder, index, requirement);
    }
    plan_hold(state, outcome, ladder, index, requirement)
}

fn plan_climb(
    state: &EscalateState,
    outcome: OutcomeKind,
    ladder: &[Rung<'_>],
    index: usize,
    requirement: StageRequirement,
) -> Planned {
    let mut reasons = Vec::new();
    push_triggers(&mut reasons, state, outcome, ladder, index, requirement);
    match next_meeting_above(ladder, index) {
        Some(to) if state.escalation_steps < state.policy.max_escalation_steps => {
            plan_move_up(reasons, ladder, index, to, outcome, requirement)
        }
        Some(to) if !ladder[index].meets => {
            plan_cap_blocks_unmet(reasons, state, ladder, to, outcome, requirement)
        }
        Some(_) => plan_cap_exhausted(reasons, state, outcome),
        None if !ladder[index].meets => {
            plan_no_stronger_unmet(reasons, ladder, outcome, requirement)
        }
        None => plan_ceiling(reasons, state, outcome),
    }
}

fn plan_move_up(
    mut reasons: Vec<String>,
    ladder: &[Rung<'_>],
    index: usize,
    to: usize,
    outcome: OutcomeKind,
    requirement: StageRequirement,
) -> Planned {
    let rejected = push_rejections(&mut reasons, ladder, to, requirement);
    let blocked = waiver_blocked(outcome, rejected || !ladder[index].meets);
    push_waiver(&mut reasons, outcome, blocked);
    let axis = axis_between(ladder[index].candidate, ladder[to].candidate);
    reasons.push(format!(
        "escalated {} from {} to {}",
        axis.as_str(),
        binding_of(&ladder[index]).label(),
        binding_of(&ladder[to]).label()
    ));
    Planned {
        kind: PlannedKind::Move { to, escalate: true },
        reasons,
        gate_blocked: blocked,
    }
}

fn plan_cap_blocks_unmet(
    mut reasons: Vec<String>,
    state: &EscalateState,
    ladder: &[Rung<'_>],
    to: usize,
    outcome: OutcomeKind,
    requirement: StageRequirement,
) -> Planned {
    let _rejected = push_rejections(&mut reasons, ladder, to, requirement);
    reasons.push(format!(
        "retry cap {}/{} reached before escalating to {}; refusing to waive",
        state.escalation_steps,
        state.policy.max_escalation_steps,
        binding_of(&ladder[to]).label()
    ));
    push_waiver(&mut reasons, outcome, true);
    Planned {
        kind: PlannedKind::FloorUnmet,
        reasons,
        gate_blocked: true,
    }
}

fn plan_cap_exhausted(
    mut reasons: Vec<String>,
    state: &EscalateState,
    outcome: OutcomeKind,
) -> Planned {
    reasons.push(format!(
        "retry cap {}/{} reached; escalate to human",
        state.escalation_steps, state.policy.max_escalation_steps
    ));
    let blocked = outcome == OutcomeKind::GateFailed;
    push_waiver(&mut reasons, outcome, blocked);
    Planned {
        kind: PlannedKind::Exhausted,
        reasons,
        gate_blocked: blocked,
    }
}

fn plan_no_stronger_unmet(
    mut reasons: Vec<String>,
    ladder: &[Rung<'_>],
    outcome: OutcomeKind,
    requirement: StageRequirement,
) -> Planned {
    let _rejected = push_rejections(&mut reasons, ladder, ladder.len(), requirement);
    if ladder.iter().any(|rung| rung.meets) {
        reasons.push(format!(
            "no stronger route meets verified stage {} floor {} at effort >= {}; refusing to waive by downgrading or holding",
            requirement.stage.as_str(),
            requirement.floor.min_risk.as_str(),
            requirement.min_effort.as_str()
        ));
    } else {
        reasons.push(format!(
            "no candidate meets verified stage {} floor {} at effort >= {}; refusing to waive",
            requirement.stage.as_str(),
            requirement.floor.min_risk.as_str(),
            requirement.min_effort.as_str()
        ));
    }
    push_waiver(&mut reasons, outcome, true);
    Planned {
        kind: PlannedKind::FloorUnmet,
        reasons,
        gate_blocked: true,
    }
}

fn plan_ceiling(mut reasons: Vec<String>, state: &EscalateState, outcome: OutcomeKind) -> Planned {
    reasons.push(format!(
        "no stronger route remains at escalation step {}/{}; escalate to human",
        state.escalation_steps, state.policy.max_escalation_steps
    ));
    let blocked = outcome == OutcomeKind::GateFailed;
    push_waiver(&mut reasons, outcome, blocked);
    Planned {
        kind: PlannedKind::Exhausted,
        reasons,
        gate_blocked: blocked,
    }
}

fn plan_downgrade(
    state: &EscalateState,
    now_ms: u64,
    outcome: OutcomeKind,
    ladder: &[Rung<'_>],
    index: usize,
    requirement: StageRequirement,
) -> Planned {
    debug_assert!(ladder[index].meets);
    let need = state.policy.easy_successes_to_downgrade;
    if let Some(until) = cooldown_until(state)
        && now_ms < until
    {
        return Planned {
            kind: PlannedKind::Hold,
            gate_blocked: false,
            reasons: vec![format!(
                "easy success streak {}/{need} but downgrade cooldown until {until}ms",
                state.easy_success_streak
            )],
        };
    }
    if index == 0 {
        return Planned {
            kind: PlannedKind::Hold,
            gate_blocked: false,
            reasons: vec![format!(
                "already at cheapest route meeting stage {} floor {}",
                requirement.stage.as_str(),
                requirement.floor.min_risk.as_str()
            )],
        };
    }
    let lower = index - 1;
    if !ladder[lower].meets {
        let mut reasons = vec![miss_line(&ladder[lower], requirement)];
        push_waiver(&mut reasons, outcome, true);
        return Planned {
            kind: PlannedKind::Hold,
            gate_blocked: true,
            reasons,
        };
    }
    let axis = axis_between(ladder[index].candidate, ladder[lower].candidate);
    let window = if state.last_change_at_ms.is_some() {
        format!(
            "easy success streak {}/{need} cleared downgrade cooldown {}ms",
            state.easy_success_streak, state.policy.downgrade_cooldown_ms
        )
    } else {
        format!(
            "easy success streak {}/{need} with no prior route change",
            state.easy_success_streak
        )
    };
    Planned {
        kind: PlannedKind::Move {
            to: lower,
            escalate: false,
        },
        gate_blocked: false,
        reasons: vec![
            window,
            format!(
                "downgraded {} from {} to {}; cheaper route still meets stage {} floor {}",
                axis.as_str(),
                binding_of(&ladder[index]).label(),
                binding_of(&ladder[lower]).label(),
                requirement.stage.as_str(),
                requirement.floor.min_risk.as_str()
            ),
        ],
    }
}

fn plan_hold(
    state: &EscalateState,
    outcome: OutcomeKind,
    ladder: &[Rung<'_>],
    index: usize,
    requirement: StageRequirement,
) -> Planned {
    debug_assert!(ladder[index].meets);
    let mut reasons = Vec::new();
    let mut gate_blocked = false;
    match outcome {
        OutcomeKind::PoorOutput => reasons.push(format!(
            "poor output streak {}/{}; holding for hysteresis",
            state.poor_streak, state.policy.poor_streak_to_escalate
        )),
        OutcomeKind::VerificationFailed => reasons.push(format!(
            "verification failure streak {}/{}; holding for hysteresis",
            state.poor_streak, state.policy.poor_streak_to_escalate
        )),
        OutcomeKind::GateFailed => {
            reasons.push(format!(
                "gate failure streak {}/{}; holding for hysteresis",
                state.gate_fail_streak, state.policy.gate_failures_to_escalate
            ));
            push_waiver(&mut reasons, outcome, true);
            gate_blocked = true;
        }
        OutcomeKind::EasySuccess => reasons.push(format!(
            "easy success streak {}/{}; holding for hysteresis",
            state.easy_success_streak, state.policy.easy_successes_to_downgrade
        )),
        OutcomeKind::Success => reasons.push(format!(
            "success on stage {}; retaining {}",
            requirement.stage.as_str(),
            binding_of(&ladder[index]).label()
        )),
    }
    Planned {
        kind: PlannedKind::Hold,
        reasons,
        gate_blocked,
    }
}

fn apply(
    state: &mut EscalateState,
    now_ms: u64,
    ladder: &[Rung<'_>],
    index: usize,
    requirement: StageRequirement,
    planned: Planned,
) -> EscalateDecision {
    let from = binding_of(&ladder[index]);
    let poor_streak = state.poor_streak;
    let gate_fail_streak = state.gate_fail_streak;
    let easy_success_streak = state.easy_success_streak;
    let escalation_steps = state.escalation_steps;
    match planned.kind {
        PlannedKind::Hold => EscalateDecision::Hold {
            binding: from,
            reasons: planned.reasons,
            poor_streak,
            gate_fail_streak,
            easy_success_streak,
            escalation_steps,
            gate_blocked: planned.gate_blocked,
        },
        PlannedKind::Exhausted => EscalateDecision::Exhausted {
            binding: from,
            reasons: planned.reasons,
            poor_streak,
            gate_fail_streak,
            escalation_steps,
            escalate_to_human: true,
            gate_blocked: planned.gate_blocked,
        },
        PlannedKind::FloorUnmet => EscalateDecision::FloorUnmet {
            binding: from,
            requirement,
            reasons: planned.reasons,
            poor_streak,
            gate_fail_streak,
            escalation_steps,
            gate_blocked: true,
        },
        PlannedKind::Move { to, escalate } => {
            let dest = binding_of(&ladder[to]);
            let axis = axis_between(ladder[index].candidate, ladder[to].candidate);
            commit_move(state, &dest, now_ms, escalate);
            if escalate {
                EscalateDecision::Escalate {
                    from,
                    to: dest,
                    axis,
                    reasons: planned.reasons,
                    poor_streak,
                    gate_fail_streak,
                    escalation_steps: state.escalation_steps,
                    gate_blocked: planned.gate_blocked,
                }
            } else {
                EscalateDecision::Downgrade {
                    from,
                    to: dest,
                    axis,
                    reasons: planned.reasons,
                    easy_success_streak,
                    escalation_steps,
                    gate_blocked: planned.gate_blocked,
                }
            }
        }
    }
}

fn commit_move(state: &mut EscalateState, to: &RouteBinding, now_ms: u64, escalate: bool) {
    state.candidate_id.clone_from(&to.candidate_id);
    state.effort = to.effort;
    state.poor_streak = 0;
    state.gate_fail_streak = 0;
    state.easy_success_streak = 0;
    if escalate {
        state.escalation_steps = state.escalation_steps.saturating_add(1);
    }
    state.last_change_at_ms = Some(now_ms);
}

fn next_meeting_above(ladder: &[Rung<'_>], index: usize) -> Option<usize> {
    (index + 1..ladder.len()).find(|&slot| ladder[slot].meets)
}

fn cooldown_until(state: &EscalateState) -> Option<u64> {
    let last = state.last_change_at_ms?;
    Some(last.saturating_add(state.policy.downgrade_cooldown_ms))
}

fn push_triggers(
    reasons: &mut Vec<String>,
    state: &EscalateState,
    outcome: OutcomeKind,
    ladder: &[Rung<'_>],
    index: usize,
    requirement: StageRequirement,
) {
    if !ladder[index].meets {
        reasons.push(format!(
            "current binding misses verified stage {} floor {} min effort {}",
            requirement.stage.as_str(),
            requirement.floor.min_risk.as_str(),
            requirement.min_effort.as_str()
        ));
    }
    if state.gate_fail_streak >= state.policy.gate_failures_to_escalate {
        reasons.push(format!(
            "gate failure streak {}/{}",
            state.gate_fail_streak, state.policy.gate_failures_to_escalate
        ));
    }
    if state.poor_streak >= state.policy.poor_streak_to_escalate {
        let label = match outcome {
            OutcomeKind::VerificationFailed => "verification failure",
            OutcomeKind::PoorOutput => "poor output",
            OutcomeKind::GateFailed | OutcomeKind::EasySuccess | OutcomeKind::Success => {
                "poor outcome"
            }
        };
        reasons.push(format!(
            "{label} streak {}/{}",
            state.poor_streak, state.policy.poor_streak_to_escalate
        ));
    }
}

fn push_rejections(
    reasons: &mut Vec<String>,
    ladder: &[Rung<'_>],
    before: usize,
    requirement: StageRequirement,
) -> bool {
    let mut rejected = false;
    for rung in ladder.iter().take(before) {
        if rung.meets {
            continue;
        }
        rejected = true;
        reasons.push(miss_line(rung, requirement));
    }
    rejected
}

fn miss_line(rung: &Rung<'_>, requirement: StageRequirement) -> String {
    let risk_ok = rung
        .candidate
        .risk_capability
        .satisfies_floor(requirement.floor.min_risk);
    let effort_ok = rung.effort.rank() >= requirement.min_effort.rank();
    let gap = match (risk_ok, effort_ok) {
        (false, false) => format!(
            "risk {} below {} and effort {} below {}",
            rung.candidate.risk_capability.as_str(),
            requirement.floor.min_risk.as_str(),
            rung.effort.as_str(),
            requirement.min_effort.as_str()
        ),
        (false, true) => format!(
            "risk {} below {}",
            rung.candidate.risk_capability.as_str(),
            requirement.floor.min_risk.as_str()
        ),
        (true, false) => format!(
            "effort {} below {}",
            rung.effort.as_str(),
            requirement.min_effort.as_str()
        ),
        (true, true) => "meets the verified stage floor".to_owned(),
    };
    let cost = match (rung.candidate.free, rung.candidate.known_pico_usd) {
        (true, _) => "free route preferred for cost".to_owned(),
        (false, Some(pico)) => format!("cost {pico} pico-usd"),
        (false, None) => "weaker route".to_owned(),
    };
    format!("rejected {} ({cost}): {gap}", binding_of(rung).label())
}

fn push_waiver(reasons: &mut Vec<String>, outcome: OutcomeKind, blocked: bool) {
    if !blocked {
        return;
    }
    if outcome == OutcomeKind::GateFailed {
        reasons.push("failed gate cannot be waived".to_owned());
    } else {
        reasons.push("stage floor cannot be waived".to_owned());
    }
}

fn waiver_blocked(outcome: OutcomeKind, rejected_or_unmet: bool) -> bool {
    outcome == OutcomeKind::GateFailed || rejected_or_unmet
}

fn axis_between(from: &EscalateCandidate, to: &EscalateCandidate) -> EscalateAxis {
    if from.provider_id != to.provider_id {
        EscalateAxis::Provider
    } else if from.model_id != to.model_id || from.candidate_id != to.candidate_id {
        EscalateAxis::Model
    } else {
        EscalateAxis::Effort
    }
}
