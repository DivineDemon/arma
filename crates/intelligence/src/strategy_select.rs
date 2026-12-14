//! Strategy selector. Chooses one [`StrategyKind`] and does not execute it.
//!
//! The ladder is solo, then iterative loop, then dependency graph, then team,
//! swarm, and council. The selector stops at the simplest kind that covers the
//! task. A trivial profile is one bounded direct agent, including when risk is
//! critical or a planner view names a split. A recorded multi-unit split, or a
//! moderate or high sequential or parallel profile with no planner view, is a
//! dependency graph. The graph's nodes stay direct solo units; this selection
//! names the plan, not a new node style.
//!
//! Overhead can reject a graph when known coordination cost exceeds known unit
//! work. It never promotes a heavier kind. Historical quality is a reading the
//! caller supplies. An empty history, a zero sample count, or a missing
//! acceptance ratio stays unknown and does not move the ladder. A known-poor
//! solo reading on a non-trivial single unit steps to one loop. A known-poor
//! graph steps to a swarm only for a large independent parallel split whose
//! replacement is known-adequate. Any other known-poor reading is recorded and
//! left for replanning.
//!
//! Team, swarm, and council are selected only on the warrants below. When a
//! dependency graph already covers the units, a matching team or council
//! warrant is deferred rather than selected. A failed graph edge is not an
//! input here. [`crate::compose_at_checkpoint`] consumes the deferred list,
//! the recorded quality, and a failed graph edge at a safe checkpoint.

use std::num::NonZeroU32;

use arma_domain::{ExecutionStyle, StrategyKind, SwarmMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Ambiguity, Complexity, DecompositionPotential, DecompositionReason, GraphPlan, PlanShape,
    RiskLevel, TaskProfile, TaskType, Uncertainty,
};

/// Acceptance below this, in millionths, is known-poor. 1_000_000 is every check passed.
pub const POOR_QUALITY_BELOW_MILLIONTHS: u64 = 500_000;
/// Acceptance at or above this, in millionths, is known-adequate.
pub const ADEQUATE_QUALITY_MILLIONTHS: u64 = 800_000;
/// Maximum acceptance ratio. A larger value is not a score.
pub const QUALITY_SCALE_MILLIONTHS: u64 = 1_000_000;

const LADDER: [StrategyKind; 7] = [
    StrategyKind::Solo,
    StrategyKind::IterativeLoop,
    StrategyKind::DependencyGraph,
    StrategyKind::HierarchicalTeam,
    StrategyKind::CollaborativeSwarm,
    StrategyKind::CompetitiveExecution,
    StrategyKind::DecisionCouncil,
];

/// Parallel units required before a swarm may replace a graph.
const MIN_SWARM_UNITS: u32 = 3;
const MULTI_AGENT_FLOOR: u32 = 2;

/// Planner shape the selector weighs. Absent means no plan has been recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecompositionView {
    pub shape: PlanShape,
    pub reason: DecompositionReason,
    pub units: u32,
    /// Prerequisite edges. Zero means the units do not name one another.
    pub dependency_edges: u32,
}

impl DecompositionView {
    /// Read the shape [`plan_graph`](crate::plan_graph) already recorded.
    pub fn from_plan(plan: &GraphPlan) -> Self {
        let edges: usize = plan
            .units
            .iter()
            .map(|unit| unit.prerequisite_keys.len())
            .sum();
        Self {
            shape: plan.decision.shape,
            reason: plan.decision.reason,
            units: u32::try_from(plan.units.len()).unwrap_or(u32::MAX),
            dependency_edges: u32::try_from(edges).unwrap_or(u32::MAX),
        }
    }

    fn check(self) -> Result<(), StrategySelectError> {
        match self.shape {
            PlanShape::Coarse => {
                if self.units != 1 {
                    return Err(StrategySelectError::InconsistentDecomposition(format!(
                        "coarse plan has {} units",
                        self.units
                    )));
                }
                if self.dependency_edges != 0 {
                    return Err(StrategySelectError::InconsistentDecomposition(format!(
                        "coarse plan has {} dependency edges",
                        self.dependency_edges
                    )));
                }
            }
            PlanShape::Graph => {
                if self.units < 2 {
                    return Err(StrategySelectError::InconsistentDecomposition(format!(
                        "graph plan has {} units",
                        self.units
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Estimated cost in caller-chosen units. Absent fields are unknown, not zero.
///
/// [`Self::from_plan_work`] copies one unit's token ceiling and leaves
/// coordination, loop extras, and multi-agent cost unknown. Those are not
/// priced by the planner, so a plan estimate alone cannot veto a graph.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverheadEstimate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub solo_attempt: Option<u64>,
    /// Extra attempts a loop would spend past the first. Zero means the loop
    /// has no budget and cannot be selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loop_extra_attempts: Option<u64>,
    /// Coordination cost of a multi-node graph, excluding unit work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graph_coordination: Option<u64>,
    /// Cost of a team, swarm, or council beyond the graph's unit work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_agent: Option<u64>,
}

impl OverheadEstimate {
    pub fn unknown() -> Self {
        Self::default()
    }

    /// Unit work from a graph plan. Coordination stays unknown.
    pub fn from_plan_work(plan: &GraphPlan) -> Self {
        Self {
            solo_attempt: plan.units.first().map(|unit| unit.estimate.token_ceiling),
            loop_extra_attempts: None,
            graph_coordination: None,
            multi_agent: None,
        }
    }

    fn is_unknown(self) -> bool {
        self.solo_attempt.is_none()
            && self.loop_extra_attempts.is_none()
            && self.graph_coordination.is_none()
            && self.multi_agent.is_none()
    }
}

/// One measured strategy outcome. Zero samples, or a missing ratio, are not a score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyQualityObservation {
    pub kind: StrategyKind,
    pub samples: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acceptance_millionths: Option<u64>,
}

/// Historical quality for the kinds the caller has actually measured.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalQuality {
    #[serde(default)]
    pub observations: Vec<StrategyQualityObservation>,
}

impl HistoricalQuality {
    pub fn unknown() -> Self {
        Self {
            observations: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.observations.is_empty()
    }
}

/// What a quality observation contributes. Unknown is not a low score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QualityReading {
    Unknown,
    /// Samples exist and acceptance was not measured.
    Unscored {
        samples: u64,
    },
    Known {
        samples: u64,
        acceptance_millionths: u64,
    },
}

impl QualityReading {
    pub fn is_poor(self) -> bool {
        match self {
            Self::Known {
                acceptance_millionths,
                ..
            } => acceptance_millionths < POOR_QUALITY_BELOW_MILLIONTHS,
            Self::Unknown | Self::Unscored { .. } => false,
        }
    }

    pub fn is_adequate(self) -> bool {
        match self {
            Self::Known {
                acceptance_millionths,
                ..
            } => acceptance_millionths >= ADEQUATE_QUALITY_MILLIONTHS,
            Self::Unknown | Self::Unscored { .. } => false,
        }
    }

    fn acceptance(self) -> Option<u64> {
        match self {
            Self::Known {
                acceptance_millionths,
                ..
            } => Some(acceptance_millionths),
            Self::Unknown | Self::Unscored { .. } => None,
        }
    }
}

/// Inputs for one selection. The selector does not plan or run the strategy.
#[derive(Debug, Clone)]
pub struct StrategySelectRequest<'a> {
    pub profile: &'a TaskProfile,
    pub decomposition: Option<DecompositionView>,
    pub overhead: OverheadEstimate,
    pub history: HistoricalQuality,
}

/// Why a heavier kind was not selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedStrategy {
    pub kind: StrategyKind,
    pub reason: String,
}

/// A heavier kind a later composition pass may add. Not executed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeferredStrategy {
    pub kind: StrategyKind,
    pub reason: String,
}

/// One weighed input, in the order decomposition, complexity, uncertainty,
/// risk, overhead, historical quality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectionFactor {
    pub factor: SelectionFactorKind,
    pub reading: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionFactorKind {
    Decomposition,
    Complexity,
    Uncertainty,
    Risk,
    Overhead,
    HistoricalQuality,
}

impl SelectionFactorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decomposition => "decomposition",
            Self::Complexity => "complexity",
            Self::Uncertainty => "uncertainty",
            Self::Risk => "risk",
            Self::Overhead => "overhead",
            Self::HistoricalQuality => "historical_quality",
        }
    }
}

const FACTORS: [SelectionFactorKind; 6] = [
    SelectionFactorKind::Decomposition,
    SelectionFactorKind::Complexity,
    SelectionFactorKind::Uncertainty,
    SelectionFactorKind::Risk,
    SelectionFactorKind::Overhead,
    SelectionFactorKind::HistoricalQuality,
];

/// The chosen strategy and the readings that produced it.
///
/// [`Self::style`] is the strategy style. A [`StrategyKind::DependencyGraph`]
/// selection still executes as direct solo nodes under the graph plan. The
/// agent ceiling is one for solo and loop, the unit count for a graph whose
/// plan was supplied, and two for team, swarm, and council. A graph chosen
/// from the profile alone leaves the ceiling unknown rather than inventing a
/// unit count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategySelection {
    pub kind: StrategyKind,
    pub style: ExecutionStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_mode: Option<SwarmMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_ceiling: Option<NonZeroU32>,
    pub reasons: Vec<String>,
    pub factors: Vec<SelectionFactor>,
    pub rejected: Vec<RejectedStrategy>,
    pub deferred: Vec<DeferredStrategy>,
    pub quality: QualityReading,
}

/// Why the inputs cannot be selected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrategySelectError {
    #[error(
        "acceptance millionths {acceptance_millionths} for {kind:?} exceed {QUALITY_SCALE_MILLIONTHS}"
    )]
    AcceptanceOutOfRange {
        kind: StrategyKind,
        acceptance_millionths: u64,
    },
    #[error("historical quality repeats {kind:?}")]
    DuplicateHistory { kind: StrategyKind },
    #[error("decomposition view is inconsistent: {0}")]
    InconsistentDecomposition(String),
}

#[derive(Clone, Copy)]
struct ResolvedQuality {
    kind: StrategyKind,
    reading: QualityReading,
}

struct HistoryIndex {
    resolved: Vec<ResolvedQuality>,
}

impl HistoryIndex {
    fn reading(&self, kind: StrategyKind) -> QualityReading {
        self.resolved
            .iter()
            .find(|item| item.kind == kind)
            .map(|item| item.reading)
            .unwrap_or(QualityReading::Unknown)
    }
}

struct Decision {
    kind: StrategyKind,
    trivial: bool,
    graph_vetoed: bool,
    reasons: Vec<String>,
    deferred: Vec<DeferredStrategy>,
}

/// Select the simplest sufficient strategy and record why.
pub fn select_strategy(
    request: &StrategySelectRequest<'_>,
) -> Result<StrategySelection, StrategySelectError> {
    if let Some(view) = request.decomposition {
        view.check()?;
    }
    let history = index_history(&request.history)?;
    let decision = decide(request, &history);
    let (style, swarm_mode) = style_of(decision.kind);
    debug_assert_eq!(style.strategy_kind(swarm_mode), Some(decision.kind));
    let quality = history.reading(decision.kind);
    Ok(StrategySelection {
        kind: decision.kind,
        style,
        swarm_mode,
        agent_ceiling: agent_ceiling(decision.kind, request.decomposition),
        reasons: decision.reasons,
        factors: factors(request, &history),
        rejected: rejections(
            decision.kind,
            decision.trivial,
            decision.graph_vetoed,
            &decision.deferred,
        ),
        deferred: decision.deferred,
        quality,
    })
}

fn index_history(history: &HistoricalQuality) -> Result<HistoryIndex, StrategySelectError> {
    let mut resolved: Vec<ResolvedQuality> = Vec::with_capacity(history.observations.len());
    for observation in &history.observations {
        if resolved.iter().any(|item| item.kind == observation.kind) {
            return Err(StrategySelectError::DuplicateHistory {
                kind: observation.kind,
            });
        }
        if let Some(acceptance_millionths) = observation.acceptance_millionths
            && acceptance_millionths > QUALITY_SCALE_MILLIONTHS
        {
            return Err(StrategySelectError::AcceptanceOutOfRange {
                kind: observation.kind,
                acceptance_millionths,
            });
        }
        let reading = if observation.samples == 0 {
            QualityReading::Unknown
        } else if let Some(acceptance_millionths) = observation.acceptance_millionths {
            QualityReading::Known {
                samples: observation.samples,
                acceptance_millionths,
            }
        } else {
            QualityReading::Unscored {
                samples: observation.samples,
            }
        };
        resolved.push(ResolvedQuality {
            kind: observation.kind,
            reading,
        });
    }
    resolved.sort_by_key(|item| ladder_index(item.kind));
    Ok(HistoryIndex { resolved })
}

fn decide(request: &StrategySelectRequest<'_>, history: &HistoryIndex) -> Decision {
    if request.profile.complexity == Complexity::Trivial {
        return trivial_decision(request, history);
    }

    let mut reasons = Vec::new();
    let mut deferred = Vec::new();
    let needed = graph_needed(request, &mut reasons);
    let graph_vetoed = needed && overhead_vetoes_graph(request, &mut reasons);
    if needed && !graph_vetoed {
        if let Some(kind) = swarm_replacement(request, history, &mut reasons) {
            finish_quality(&mut reasons, kind, history, request.history.is_empty());
            return Decision {
                kind,
                trivial: false,
                graph_vetoed: false,
                reasons,
                deferred,
            };
        }
        let source = graph_source(request);
        reasons.push(format!(
            "dependency graph is the simplest strategy that orders the units ({source})"
        ));
        if request.decomposition.is_none() {
            reasons.push("unit count is unknown; each graph node stays one direct agent".into());
        }
        defer_role_warrants(request.profile, &mut deferred, &mut reasons);
        finish_quality(
            &mut reasons,
            StrategyKind::DependencyGraph,
            history,
            request.history.is_empty(),
        );
        return Decision {
            kind: StrategyKind::DependencyGraph,
            trivial: false,
            graph_vetoed: false,
            reasons,
            deferred,
        };
    }

    if council_warranted(request.profile) {
        reasons.push("critical conflicting architecture warrants a decision council".into());
        finish_quality(
            &mut reasons,
            StrategyKind::DecisionCouncil,
            history,
            request.history.is_empty(),
        );
        return Decision {
            kind: StrategyKind::DecisionCouncil,
            trivial: false,
            graph_vetoed,
            reasons,
            deferred,
        };
    }
    if team_warranted(request.profile) {
        reasons.push(
            "critical architecture without a dependency split warrants a lead and a member".into(),
        );
        finish_quality(
            &mut reasons,
            StrategyKind::HierarchicalTeam,
            history,
            request.history.is_empty(),
        );
        return Decision {
            kind: StrategyKind::HierarchicalTeam,
            trivial: false,
            graph_vetoed,
            reasons,
            deferred,
        };
    }
    if revise_warranted(request, history, &mut reasons) {
        reasons.push("one bounded agent repeats until the revision stops".into());
        finish_quality(
            &mut reasons,
            StrategyKind::IterativeLoop,
            history,
            request.history.is_empty(),
        );
        return Decision {
            kind: StrategyKind::IterativeLoop,
            trivial: false,
            graph_vetoed,
            reasons,
            deferred,
        };
    }

    if matches!(
        request.profile.complexity,
        Complexity::Moderate | Complexity::High
    ) {
        reasons.push(format!(
            "complexity {} stays one bounded agent without a dependency split or a revision signal",
            request.profile.complexity.as_str()
        ));
    } else {
        reasons.push("one bounded agent is sufficient".into());
    }
    if matches!(request.profile.risk, RiskLevel::High | RiskLevel::Critical) {
        reasons.push(format!(
            "risk {} does not by itself warrant team, swarm, or council",
            request.profile.risk.as_str()
        ));
    }
    finish_quality(
        &mut reasons,
        StrategyKind::Solo,
        history,
        request.history.is_empty(),
    );
    Decision {
        kind: StrategyKind::Solo,
        trivial: false,
        graph_vetoed,
        reasons,
        deferred,
    }
}

fn trivial_decision(request: &StrategySelectRequest<'_>, history: &HistoryIndex) -> Decision {
    let mut reasons = Vec::new();
    reasons.push("trivial complexity is one bounded agent".into());
    if request
        .decomposition
        .is_some_and(|view| view.shape == PlanShape::Graph)
    {
        reasons.push("a recorded split is unnecessary for trivial complexity".into());
    }
    if history.reading(StrategyKind::Solo).is_poor() {
        reasons.push("known-poor solo quality does not add agents on a trivial task".into());
    }
    reasons.push("council is not warranted".into());
    reasons.push("swarm is not warranted".into());
    finish_quality(
        &mut reasons,
        StrategyKind::Solo,
        history,
        request.history.is_empty(),
    );
    Decision {
        kind: StrategyKind::Solo,
        trivial: true,
        graph_vetoed: false,
        reasons,
        deferred: Vec::new(),
    }
}

fn graph_needed(request: &StrategySelectRequest<'_>, reasons: &mut Vec<String>) -> bool {
    if let Some(view) = request.decomposition {
        match view.shape {
            PlanShape::Coarse => {
                reasons.push(format!(
                    "planner kept one coarse unit ({}); a graph is not warranted",
                    view.reason.as_str()
                ));
                false
            }
            PlanShape::Graph => {
                reasons.push(format!(
                    "planner split the task ({}, {} units, {} dependency edges)",
                    view.reason.as_str(),
                    view.units,
                    view.dependency_edges
                ));
                if request.profile.complexity == Complexity::Unassessed {
                    reasons.push(
                        "unassessed complexity does not collapse a recorded dependency graph"
                            .into(),
                    );
                }
                true
            }
        }
    } else if request.profile.complexity == Complexity::Unassessed {
        reasons.push("unassessed complexity does not warrant a dependency graph".into());
        false
    } else {
        match request.profile.decomposition {
            DecompositionPotential::Sequential | DecompositionPotential::Parallel
                if matches!(
                    request.profile.complexity,
                    Complexity::Moderate | Complexity::High
                ) =>
            {
                reasons.push(format!(
                    "profile decomposition is {} and complexity is {}",
                    request.profile.decomposition.as_str(),
                    request.profile.complexity.as_str()
                ));
                true
            }
            other => {
                reasons.push(format!(
                    "decomposition {} has no recorded unit split",
                    other.as_str()
                ));
                false
            }
        }
    }
}

fn graph_source(request: &StrategySelectRequest<'_>) -> String {
    match request.decomposition {
        Some(view) => view.reason.as_str().to_owned(),
        None => format!("profile {}", request.profile.decomposition.as_str()),
    }
}

fn overhead_vetoes_graph(request: &StrategySelectRequest<'_>, reasons: &mut Vec<String>) -> bool {
    let Some(view) = request.decomposition else {
        if request.overhead.graph_coordination.is_some() {
            reasons.push(
                "graph coordination is known but the unit count is unknown, so it does not veto"
                    .into(),
            );
        } else {
            reasons.push("graph coordination overhead is unknown".into());
        }
        return false;
    };
    let (Some(coordination), Some(solo)) = (
        request.overhead.graph_coordination,
        request.overhead.solo_attempt,
    ) else {
        reasons.push("graph coordination overhead is unknown".into());
        return false;
    };
    let work = solo.saturating_mul(u64::from(view.units));
    if coordination > work {
        reasons.push(format!(
            "graph coordination {coordination} exceeds unit work {work}; the split is not worth its overhead"
        ));
        true
    } else {
        reasons.push(format!(
            "graph coordination {coordination} does not exceed unit work {work}"
        ));
        false
    }
}

fn swarm_replacement(
    request: &StrategySelectRequest<'_>,
    history: &HistoryIndex,
    reasons: &mut Vec<String>,
) -> Option<StrategyKind> {
    let view = request.decomposition?;
    if view.dependency_edges != 0 || view.units < MIN_SWARM_UNITS {
        return None;
    }
    if !matches!(
        view.reason,
        DecompositionReason::ParallelProfile | DecompositionReason::IndependentRequirements
    ) {
        return None;
    }
    if request.profile.complexity != Complexity::High
        || !matches!(request.profile.risk, RiskLevel::Low | RiskLevel::Elevated)
    {
        return None;
    }
    let graph = history.reading(StrategyKind::DependencyGraph);
    let collaborative = history.reading(StrategyKind::CollaborativeSwarm);
    let competitive = history.reading(StrategyKind::CompetitiveExecution);
    if !graph.is_poor() {
        return None;
    }
    if multi_agent_dominates(request, view.units) {
        reasons.push(
            "multi-agent overhead exceeds graph unit work, so a swarm does not replace the graph"
                .into(),
        );
        return None;
    }
    if collaborative.is_adequate() {
        reasons.push(
            "parallel units have known-poor graph quality and known-adequate collaborative swarm quality"
                .into(),
        );
        return Some(StrategyKind::CollaborativeSwarm);
    }
    if collaborative.is_poor() && competitive.is_adequate() {
        reasons.push(
            "parallel units have known-poor graph and collaborative quality and known-adequate competitive quality"
                .into(),
        );
        return Some(StrategyKind::CompetitiveExecution);
    }
    None
}

fn multi_agent_dominates(request: &StrategySelectRequest<'_>, units: u32) -> bool {
    let (Some(multi), Some(solo), Some(coordination)) = (
        request.overhead.multi_agent,
        request.overhead.solo_attempt,
        request.overhead.graph_coordination,
    ) else {
        return false;
    };
    let work = solo
        .saturating_mul(u64::from(units))
        .saturating_add(coordination);
    multi > work
}

fn council_warranted(profile: &TaskProfile) -> bool {
    profile.complexity == Complexity::High
        && profile.risk == RiskLevel::Critical
        && matches!(
            profile.task_type,
            TaskType::Architecture | TaskType::Migration
        )
        && (profile.uncertainty == Uncertainty::Conflicting
            || profile.ambiguity == Ambiguity::Conflicting)
}

fn team_warranted(profile: &TaskProfile) -> bool {
    profile.complexity == Complexity::High
        && profile.risk == RiskLevel::Critical
        && matches!(
            profile.task_type,
            TaskType::Architecture | TaskType::Migration
        )
        && matches!(
            profile.uncertainty,
            Uncertainty::Low | Uncertainty::Moderate
        )
        && profile.ambiguity != Ambiguity::Conflicting
}

fn defer_role_warrants(
    profile: &TaskProfile,
    deferred: &mut Vec<DeferredStrategy>,
    reasons: &mut Vec<String>,
) {
    let (kind, reason) = if council_warranted(profile) {
        (
            StrategyKind::DecisionCouncil,
            "dependency graph covers the units; council composition is left for replanning",
        )
    } else if team_warranted(profile) {
        (
            StrategyKind::HierarchicalTeam,
            "dependency graph covers the units; team composition is left for replanning",
        )
    } else {
        return;
    };
    reasons.push(reason.into());
    deferred.push(DeferredStrategy {
        kind,
        reason: reason.into(),
    });
}

fn revise_warranted(
    request: &StrategySelectRequest<'_>,
    history: &HistoryIndex,
    reasons: &mut Vec<String>,
) -> bool {
    let uncertain = matches!(
        request.profile.uncertainty,
        Uncertainty::Moderate | Uncertainty::High | Uncertainty::Conflicting
    );
    let conflicting = request.profile.ambiguity == Ambiguity::Conflicting;
    let poor_solo = history.reading(StrategyKind::Solo).is_poor();
    if request.overhead.loop_extra_attempts == Some(0) {
        if uncertain || conflicting || poor_solo {
            reasons
                .push("loop has no extra attempt, so the next step stays one direct agent".into());
        }
        if poor_solo {
            reasons.push(
                "known-poor solo quality does not add agents when the loop has no extra attempt"
                    .into(),
            );
        }
        return false;
    }
    if uncertain {
        reasons.push(format!(
            "uncertainty {} is not covered by one attempt",
            request.profile.uncertainty.as_str()
        ));
    } else if conflicting {
        reasons.push("conflicting ambiguity is not covered by one attempt".into());
    }
    if poor_solo && let Some(millionths) = history.reading(StrategyKind::Solo).acceptance() {
        reasons.push(format!(
            "solo historical quality is known-poor ({millionths} millionths); one bounded loop is the next sufficient strategy"
        ));
    }
    uncertain || conflicting || poor_solo
}

fn finish_quality(
    reasons: &mut Vec<String>,
    kind: StrategyKind,
    history: &HistoryIndex,
    history_empty: bool,
) {
    let reading = history.reading(kind);
    match reading {
        QualityReading::Unknown if history_empty => {
            reasons.push("historical quality is unknown".into());
        }
        QualityReading::Unknown => reasons.push(format!(
            "historical quality for {} is unknown",
            kind_name(kind)
        )),
        QualityReading::Unscored { samples } => reasons.push(format!(
            "historical quality for {} has {samples} samples and no acceptance score",
            kind_name(kind)
        )),
        QualityReading::Known {
            samples,
            acceptance_millionths,
        } if acceptance_millionths < POOR_QUALITY_BELOW_MILLIONTHS => reasons.push(format!(
            "historical quality for {} is known-poor ({acceptance_millionths} millionths over {samples} samples)",
            kind_name(kind)
        )),
        QualityReading::Known {
            samples,
            acceptance_millionths,
        } => reasons.push(format!(
            "historical quality for {} is {acceptance_millionths} millionths over {samples} samples",
            kind_name(kind)
        )),
    }
    if reading.is_poor() && kind != StrategyKind::Solo {
        reasons.push(format!(
            "known-poor {} quality does not switch this selection",
            kind_name(kind)
        ));
    }
}

fn factors(request: &StrategySelectRequest<'_>, history: &HistoryIndex) -> Vec<SelectionFactor> {
    let readings = [
        decomposition_reading(request),
        request.profile.complexity.as_str().to_owned(),
        format!(
            "uncertainty={},ambiguity={}",
            request.profile.uncertainty.as_str(),
            request.profile.ambiguity.as_str()
        ),
        request.profile.risk.as_str().to_owned(),
        overhead_reading(request.overhead),
        history_reading(history),
    ];
    FACTORS
        .into_iter()
        .zip(readings)
        .map(|(factor, reading)| SelectionFactor { factor, reading })
        .collect()
}

fn decomposition_reading(request: &StrategySelectRequest<'_>) -> String {
    match request.decomposition {
        None => format!("profile:{}", request.profile.decomposition.as_str()),
        Some(view) => format!(
            "{}:{}:units={}:edges={}",
            view.shape.as_str(),
            view.reason.as_str(),
            view.units,
            view.dependency_edges
        ),
    }
}

fn overhead_reading(overhead: OverheadEstimate) -> String {
    if overhead.is_unknown() {
        return "unknown".into();
    }
    format!(
        "solo_attempt={},loop_extra_attempts={},graph_coordination={},multi_agent={}",
        show_optional(overhead.solo_attempt),
        show_optional(overhead.loop_extra_attempts),
        show_optional(overhead.graph_coordination),
        show_optional(overhead.multi_agent),
    )
}

fn show_optional(value: Option<u64>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "unknown".into(),
    }
}

fn history_reading(history: &HistoryIndex) -> String {
    if history.resolved.is_empty() {
        return "unknown".into();
    }
    history
        .resolved
        .iter()
        .map(|item| match item.reading {
            QualityReading::Unknown => format!("{}:unknown", kind_name(item.kind)),
            QualityReading::Unscored { samples } => {
                format!("{}:unscored:{samples}", kind_name(item.kind))
            }
            QualityReading::Known {
                samples,
                acceptance_millionths,
            } => format!(
                "{}:known:{samples}:{acceptance_millionths}",
                kind_name(item.kind)
            ),
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn rejections(
    selected: StrategyKind,
    trivial: bool,
    graph_vetoed: bool,
    deferred: &[DeferredStrategy],
) -> Vec<RejectedStrategy> {
    LADDER
        .into_iter()
        .filter(|kind| *kind != selected)
        .map(|kind| RejectedStrategy {
            kind,
            reason: rejection_reason(kind, selected, trivial, graph_vetoed, deferred),
        })
        .collect()
}

fn rejection_reason(
    kind: StrategyKind,
    selected: StrategyKind,
    trivial: bool,
    graph_vetoed: bool,
    deferred: &[DeferredStrategy],
) -> String {
    if let Some(item) = deferred.iter().find(|item| item.kind == kind) {
        return item.reason.clone();
    }
    if trivial {
        return match kind {
            StrategyKind::IterativeLoop => "a loop is heavier than one direct attempt".into(),
            StrategyKind::DependencyGraph => "a dependency graph is not warranted".into(),
            StrategyKind::HierarchicalTeam => "a lead and member are not warranted".into(),
            StrategyKind::CollaborativeSwarm => "swarm is not warranted".into(),
            StrategyKind::CompetitiveExecution => "competitive execution is not warranted".into(),
            StrategyKind::DecisionCouncil => "council is not warranted".into(),
            StrategyKind::Solo => "one direct attempt does not cover the task".into(),
        };
    }
    match kind {
        StrategyKind::Solo => "one direct attempt does not cover the task".into(),
        StrategyKind::IterativeLoop => {
            if selected == StrategyKind::Solo {
                "a loop is heavier than one direct attempt".into()
            } else {
                "a loop does not order the dependency units".into()
            }
        }
        StrategyKind::DependencyGraph => {
            if graph_vetoed {
                "graph coordination exceeds unit work".into()
            } else if matches!(
                selected,
                StrategyKind::CollaborativeSwarm | StrategyKind::CompetitiveExecution
            ) {
                "graph quality is known-poor and a swarm is known-adequate".into()
            } else {
                "a dependency graph is not warranted".into()
            }
        }
        StrategyKind::HierarchicalTeam => "a lead and member are not warranted".into(),
        StrategyKind::CollaborativeSwarm => {
            if selected == StrategyKind::CompetitiveExecution {
                "collaborative swarm quality is known-poor".into()
            } else {
                "swarm is not warranted".into()
            }
        }
        StrategyKind::CompetitiveExecution => "competitive execution is not warranted".into(),
        StrategyKind::DecisionCouncil => "council is not warranted".into(),
    }
}

fn style_of(kind: StrategyKind) -> (ExecutionStyle, Option<SwarmMode>) {
    match kind {
        StrategyKind::Solo => (ExecutionStyle::Direct, None),
        StrategyKind::IterativeLoop => (ExecutionStyle::Loop, None),
        StrategyKind::DependencyGraph => (ExecutionStyle::Graph, None),
        StrategyKind::HierarchicalTeam => (ExecutionStyle::Team, None),
        StrategyKind::DecisionCouncil => (ExecutionStyle::Council, None),
        StrategyKind::CollaborativeSwarm => (ExecutionStyle::Swarm, Some(SwarmMode::Collaborative)),
        StrategyKind::CompetitiveExecution => (ExecutionStyle::Swarm, Some(SwarmMode::Competitive)),
    }
}

fn agent_ceiling(kind: StrategyKind, view: Option<DecompositionView>) -> Option<NonZeroU32> {
    match kind {
        StrategyKind::Solo | StrategyKind::IterativeLoop => Some(NonZeroU32::MIN),
        StrategyKind::DependencyGraph => view.and_then(|item| NonZeroU32::new(item.units)),
        StrategyKind::HierarchicalTeam
        | StrategyKind::CollaborativeSwarm
        | StrategyKind::CompetitiveExecution
        | StrategyKind::DecisionCouncil => NonZeroU32::new(MULTI_AGENT_FLOOR),
    }
}

fn ladder_index(kind: StrategyKind) -> usize {
    LADDER
        .iter()
        .position(|item| *item == kind)
        .unwrap_or(LADDER.len())
}

fn kind_name(kind: StrategyKind) -> &'static str {
    match kind {
        StrategyKind::Solo => "solo",
        StrategyKind::IterativeLoop => "iterative_loop",
        StrategyKind::DependencyGraph => "dependency_graph",
        StrategyKind::CollaborativeSwarm => "collaborative_swarm",
        StrategyKind::HierarchicalTeam => "hierarchical_team",
        StrategyKind::CompetitiveExecution => "competitive_execution",
        StrategyKind::DecisionCouncil => "decision_council",
    }
}
