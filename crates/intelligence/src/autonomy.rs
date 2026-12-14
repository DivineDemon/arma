//! Autonomy policy for hard execution boundaries.
//!
//! [`decide_autonomy`] reads a unit graph and boundary reports. A report
//! escalates that unit and asks for human input on that boundary alone.
//! A unit that depends on an escalated unit, directly or through other held
//! units, stays held on the escalated ancestor. Every remaining unit stays
//! eligible so the engine can keep running it.
//!
//! A bypass report is the same escalation with [`HumanEscalation::bypass_refused`]
//! set. The unit does not become eligible. This policy does not choose a
//! replacement tool, credential, pool, assumption, authorization, or budget.
//! It does not call a model.

use std::collections::{HashMap, HashSet};

use arma_domain::StrategyNodeId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// One hard stop. The subject is the exact unresolved boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutonomyBoundary {
    DeniedTool { tool: String },
    LostAuth { credential: String },
    CapacityPause { pool: String },
    UnresolvedAmbiguity { topic: String },
    IrreversibleAction { action: String },
    BudgetExhaustion { dimension: String },
}

impl AutonomyBoundary {
    /// Stable wire name for the boundary kind.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::DeniedTool { .. } => "denied_tool",
            Self::LostAuth { .. } => "lost_auth",
            Self::CapacityPause { .. } => "capacity_pause",
            Self::UnresolvedAmbiguity { .. } => "unresolved_ambiguity",
            Self::IrreversibleAction { .. } => "irreversible_action",
            Self::BudgetExhaustion { .. } => "budget_exhaustion",
        }
    }

    /// The exact subject a human must resolve. Tool, credential, pool, topic,
    /// action, or budget dimension.
    pub fn subject(&self) -> &str {
        match self {
            Self::DeniedTool { tool } => tool,
            Self::LostAuth { credential } => credential,
            Self::CapacityPause { pool } => pool,
            Self::UnresolvedAmbiguity { topic } => topic,
            Self::IrreversibleAction { action } => action,
            Self::BudgetExhaustion { dimension } => dimension,
        }
    }

    /// Reject a blank subject. Callers keep the original text when it has substance.
    pub fn validate(&self) -> Result<(), AutonomyError> {
        if self.subject().trim().is_empty() {
            return Err(AutonomyError::EmptySubject { kind: self.kind() });
        }
        Ok(())
    }
}

/// How the caller presented a boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "report", rename_all = "snake_case", deny_unknown_fields)]
pub enum BoundaryReport {
    /// The unit stopped on this boundary.
    Hit(AutonomyBoundary),
    /// The caller asked to ignore this boundary and continue the unit.
    Bypass(AutonomyBoundary),
}

impl BoundaryReport {
    pub fn boundary(&self) -> &AutonomyBoundary {
        match self {
            Self::Hit(boundary) | Self::Bypass(boundary) => boundary,
        }
    }

    /// A bypass request never authorizes the unit.
    pub fn bypass_refused(&self) -> bool {
        matches!(self, Self::Bypass(_))
    }
}

/// One unit in the autonomy graph. Prerequisite order is author order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutonomyUnit {
    pub node: StrategyNodeId,
    #[serde(default)]
    pub prerequisites: Vec<StrategyNodeId>,
}

/// A boundary already observed for one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutonomyObservation {
    pub node: StrategyNodeId,
    pub report: BoundaryReport,
}

/// Graph plus the boundaries observed so far.
#[derive(Debug, Clone, Copy)]
pub struct AutonomyRequest<'a> {
    pub units: &'a [AutonomyUnit],
    pub reports: &'a [AutonomyObservation],
}

/// What the engine may do with one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "disposition", rename_all = "snake_case", deny_unknown_fields)]
pub enum UnitAutonomy {
    /// Eligible. The engine may run it when its prerequisites have succeeded.
    Continue,
    /// Waiting on an escalated ancestor. No human request is added for this unit.
    Held { blocked_by: StrategyNodeId },
    /// Stopped on its own boundary. Human input is required for that boundary.
    Escalate,
}

/// Per-unit decision in input order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitAutonomyDecision {
    pub node: StrategyNodeId,
    pub disposition: UnitAutonomy,
}

/// Human input for one unresolved boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanEscalation {
    pub node: StrategyNodeId,
    pub boundary: AutonomyBoundary,
    /// The caller asked to continue the unit past the boundary.
    pub bypass_refused: bool,
    /// Names the kind, the subject, and the node.
    pub question: String,
}

/// Eligible units, held units, and the human requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutonomyDecision {
    pub units: Vec<UnitAutonomyDecision>,
    /// Escalate decisions, in report order.
    pub escalations: Vec<HumanEscalation>,
    /// Continue decisions, in unit order.
    pub continued: Vec<StrategyNodeId>,
}

/// Why a graph or a report cannot be decided.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AutonomyError {
    #[error("units repeat {0}")]
    DuplicateUnit(StrategyNodeId),
    #[error("unit {unit} lists prerequisite {prerequisite} twice")]
    DuplicatePrerequisite {
        unit: StrategyNodeId,
        prerequisite: StrategyNodeId,
    },
    #[error("unit {unit} depends on unknown {prerequisite}")]
    UnknownPrerequisite {
        unit: StrategyNodeId,
        prerequisite: StrategyNodeId,
    },
    #[error("units contain a cycle through {0}")]
    Cycle(StrategyNodeId),
    #[error("reports repeat {0}")]
    DuplicateReport(StrategyNodeId),
    #[error("report names unknown unit {0}")]
    UnknownUnit(StrategyNodeId),
    #[error("{kind} subject is empty")]
    EmptySubject { kind: &'static str },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Color {
    White,
    Gray,
    Black,
}

/// Decide which units continue and which boundary asks for a human.
///
/// Report order is the escalation order. Prerequisite author order picks the
/// ancestor when several paths are blocked. The function does not run units.
pub fn decide_autonomy(request: &AutonomyRequest<'_>) -> Result<AutonomyDecision, AutonomyError> {
    let index = index_units(request.units)?;
    validate_prerequisites(request.units, &index)?;
    validate_acyclic(request.units, &index)?;
    let reports = index_reports(request.reports, &index)?;
    let escalated: HashSet<StrategyNodeId> = reports.keys().copied().collect();
    let mut memo: HashMap<StrategyNodeId, Option<StrategyNodeId>> =
        HashMap::with_capacity(request.units.len());

    let mut units = Vec::with_capacity(request.units.len());
    let mut continued = Vec::new();
    for unit in request.units {
        let disposition = if reports.contains_key(&unit.node) {
            UnitAutonomy::Escalate
        } else if let Some(blocked_by) =
            blocking_ancestor(unit.node, request.units, &index, &escalated, &mut memo)
        {
            UnitAutonomy::Held { blocked_by }
        } else {
            UnitAutonomy::Continue
        };
        if matches!(disposition, UnitAutonomy::Continue) {
            continued.push(unit.node);
        }
        units.push(UnitAutonomyDecision {
            node: unit.node,
            disposition,
        });
    }

    let escalations = request
        .reports
        .iter()
        .map(|observation| {
            let boundary = observation.report.boundary();
            HumanEscalation {
                node: observation.node,
                question: human_question(observation.node, boundary),
                bypass_refused: observation.report.bypass_refused(),
                boundary: boundary.clone(),
            }
        })
        .collect();

    Ok(AutonomyDecision {
        units,
        escalations,
        continued,
    })
}

fn human_question(node: StrategyNodeId, boundary: &AutonomyBoundary) -> String {
    format!(
        "human input required for {} '{}' on node {node}",
        boundary.kind(),
        boundary.subject()
    )
}

fn index_units(units: &[AutonomyUnit]) -> Result<HashMap<StrategyNodeId, usize>, AutonomyError> {
    let mut index = HashMap::with_capacity(units.len());
    for (position, unit) in units.iter().enumerate() {
        if index.insert(unit.node, position).is_some() {
            return Err(AutonomyError::DuplicateUnit(unit.node));
        }
    }
    Ok(index)
}

fn validate_prerequisites(
    units: &[AutonomyUnit],
    index: &HashMap<StrategyNodeId, usize>,
) -> Result<(), AutonomyError> {
    for unit in units {
        let mut seen = HashSet::with_capacity(unit.prerequisites.len());
        for prerequisite in &unit.prerequisites {
            if !seen.insert(*prerequisite) {
                return Err(AutonomyError::DuplicatePrerequisite {
                    unit: unit.node,
                    prerequisite: *prerequisite,
                });
            }
            if !index.contains_key(prerequisite) {
                return Err(AutonomyError::UnknownPrerequisite {
                    unit: unit.node,
                    prerequisite: *prerequisite,
                });
            }
        }
    }
    Ok(())
}

fn validate_acyclic(
    units: &[AutonomyUnit],
    index: &HashMap<StrategyNodeId, usize>,
) -> Result<(), AutonomyError> {
    let mut color = vec![Color::White; units.len()];
    for start in 0..units.len() {
        if color[start] == Color::White {
            visit(start, units, index, &mut color)?;
        }
    }
    Ok(())
}

fn visit(
    position: usize,
    units: &[AutonomyUnit],
    index: &HashMap<StrategyNodeId, usize>,
    color: &mut [Color],
) -> Result<(), AutonomyError> {
    color[position] = Color::Gray;
    for prerequisite in &units[position].prerequisites {
        let next = index[prerequisite];
        match color[next] {
            Color::Gray => return Err(AutonomyError::Cycle(*prerequisite)),
            Color::White => visit(next, units, index, color)?,
            Color::Black => {}
        }
    }
    color[position] = Color::Black;
    Ok(())
}

fn index_reports<'a>(
    reports: &'a [AutonomyObservation],
    index: &HashMap<StrategyNodeId, usize>,
) -> Result<HashMap<StrategyNodeId, &'a AutonomyObservation>, AutonomyError> {
    let mut by_node = HashMap::with_capacity(reports.len());
    for observation in reports {
        observation.report.boundary().validate()?;
        if !index.contains_key(&observation.node) {
            return Err(AutonomyError::UnknownUnit(observation.node));
        }
        if by_node.insert(observation.node, observation).is_some() {
            return Err(AutonomyError::DuplicateReport(observation.node));
        }
    }
    Ok(by_node)
}

fn blocking_ancestor(
    node: StrategyNodeId,
    units: &[AutonomyUnit],
    index: &HashMap<StrategyNodeId, usize>,
    escalated: &HashSet<StrategyNodeId>,
    memo: &mut HashMap<StrategyNodeId, Option<StrategyNodeId>>,
) -> Option<StrategyNodeId> {
    if let Some(cached) = memo.get(&node) {
        return *cached;
    }
    let found = if escalated.contains(&node) {
        Some(node)
    } else {
        units[index[&node]]
            .prerequisites
            .iter()
            .find_map(|prerequisite| {
                blocking_ancestor(*prerequisite, units, index, escalated, memo)
            })
    };
    memo.insert(node, found);
    found
}
