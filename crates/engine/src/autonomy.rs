//! Run eligible work around a hard autonomy boundary.
//!
//! [`drive_autonomy`] asks [`decide_autonomy`](arma_intelligence::decide_autonomy)
//! which units are eligible, then runs those units once their prerequisites
//! have succeeded. A boundary unit is dispatched at most once, when the worker
//! is what discovers the boundary. An open boundary is not dispatched. A held
//! dependent is not dispatched. `force_blocked` and a worker bypass both leave
//! the boundary unresolved and record [`HumanEscalation::bypass_refused`](arma_intelligence::HumanEscalation).
//!
//! This drive does not resume a boundary or call a model. In-flight attempts,
//! orphan leases, and uncertain writes are reconciled by [`crate::recovery`].

use std::collections::{HashMap, HashSet};

use arma_domain::StrategyNodeId;
use arma_intelligence::{
    AutonomyBoundary, AutonomyDecision, AutonomyError, AutonomyObservation, AutonomyRequest,
    AutonomyUnit, BoundaryReport, decide_autonomy,
};
use thiserror::Error;

/// What one worker call found. Success is the only result that unblocks dependents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerStop {
    Succeeded,
    /// The unit stopped on this boundary.
    Boundary(AutonomyBoundary),
    /// The worker asked to ignore this boundary.
    Bypass(AutonomyBoundary),
}

/// Units, boundaries already open, and whether the caller asked to run them anyway.
#[derive(Debug, Clone, Copy)]
pub struct AutonomyDrive<'a> {
    pub units: &'a [AutonomyUnit],
    pub open: &'a [AutonomyObservation],
    /// Ask to run boundary units anyway. The drive refuses and still runs eligible units.
    pub force_blocked: bool,
}

/// Units the worker saw, units that succeeded, and the policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutonomyRun {
    pub executed: Vec<StrategyNodeId>,
    pub succeeded: Vec<StrategyNodeId>,
    pub decision: AutonomyDecision,
}

/// A policy rejection, or a drive that left the decision.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum AutonomyDriveError {
    #[error(transparent)]
    Policy(#[from] AutonomyError),
    #[error("unit {0} was dispatched more than once")]
    RepeatedDispatch(StrategyNodeId),
    #[error("eligible unit {0} did not run")]
    EligibleUnitDidNotRun(StrategyNodeId),
    #[error("unit {0} succeeded without being eligible")]
    UnexpectedSuccess(StrategyNodeId),
    #[error("held unit {0} was dispatched")]
    HeldUnitRan(StrategyNodeId),
    #[error("escalated unit {0} succeeded")]
    EscalatedSucceeded(StrategyNodeId),
    #[error("open boundary {0} was dispatched")]
    OpenBoundaryDispatched(StrategyNodeId),
    #[error("boundary {0} was not observed by the worker")]
    BoundaryNotObserved(StrategyNodeId),
}

/// Continue independent eligible work. Ask for a human only at an unresolved boundary.
pub fn drive_autonomy(
    drive: AutonomyDrive<'_>,
    mut worker: impl FnMut(StrategyNodeId) -> WorkerStop,
) -> Result<AutonomyRun, AutonomyDriveError> {
    decide_autonomy(&AutonomyRequest {
        units: drive.units,
        reports: drive.open,
    })?;

    let mut completed = HashSet::with_capacity(drive.units.len());
    let open_blocked: HashSet<StrategyNodeId> =
        drive.open.iter().map(|report| report.node).collect();
    let mut blocked = open_blocked.clone();
    let mut discovered = Vec::new();
    let mut executed = Vec::new();
    let mut succeeded = Vec::new();

    loop {
        let ready: Vec<StrategyNodeId> = drive
            .units
            .iter()
            .filter(|unit| {
                !completed.contains(&unit.node)
                    && !blocked.contains(&unit.node)
                    && unit
                        .prerequisites
                        .iter()
                        .all(|prerequisite| completed.contains(prerequisite))
            })
            .map(|unit| unit.node)
            .collect();
        if ready.is_empty() {
            break;
        }
        for node in ready {
            executed.push(node);
            match worker(node) {
                WorkerStop::Succeeded => {
                    completed.insert(node);
                    succeeded.push(node);
                }
                WorkerStop::Boundary(boundary) => {
                    boundary.validate()?;
                    blocked.insert(node);
                    discovered.push(AutonomyObservation {
                        node,
                        report: BoundaryReport::Hit(boundary),
                    });
                }
                WorkerStop::Bypass(boundary) => {
                    boundary.validate()?;
                    blocked.insert(node);
                    discovered.push(AutonomyObservation {
                        node,
                        report: BoundaryReport::Bypass(boundary),
                    });
                }
            }
        }
    }

    let mut reports = drive.open.to_vec();
    reports.extend(discovered);
    let mut decision = decide_autonomy(&AutonomyRequest {
        units: drive.units,
        reports: &reports,
    })?;
    if drive.force_blocked {
        for escalation in &mut decision.escalations {
            escalation.bypass_refused = true;
        }
    }
    check_drive(&open_blocked, &executed, &succeeded, &decision)?;
    Ok(AutonomyRun {
        executed,
        succeeded,
        decision,
    })
}

fn check_drive(
    open: &HashSet<StrategyNodeId>,
    executed: &[StrategyNodeId],
    succeeded: &[StrategyNodeId],
    decision: &AutonomyDecision,
) -> Result<(), AutonomyDriveError> {
    let mut counts: HashMap<StrategyNodeId, u32> = HashMap::new();
    for node in executed {
        *counts.entry(*node).or_insert(0) += 1;
    }
    for (node, count) in &counts {
        if *count != 1 {
            return Err(AutonomyDriveError::RepeatedDispatch(*node));
        }
    }

    let succeeded_set: HashSet<StrategyNodeId> = succeeded.iter().copied().collect();
    let continued: HashSet<StrategyNodeId> = decision.continued.iter().copied().collect();
    for node in &decision.continued {
        if !succeeded_set.contains(node) {
            return Err(AutonomyDriveError::EligibleUnitDidNotRun(*node));
        }
    }
    for node in succeeded {
        if !continued.contains(node) {
            return Err(AutonomyDriveError::UnexpectedSuccess(*node));
        }
    }

    for unit in &decision.units {
        if matches!(
            unit.disposition,
            arma_intelligence::UnitAutonomy::Held { .. }
        ) && counts.contains_key(&unit.node)
        {
            return Err(AutonomyDriveError::HeldUnitRan(unit.node));
        }
    }

    for escalation in &decision.escalations {
        if succeeded_set.contains(&escalation.node) {
            return Err(AutonomyDriveError::EscalatedSucceeded(escalation.node));
        }
        let ran = counts.get(&escalation.node).copied().unwrap_or(0);
        if open.contains(&escalation.node) {
            if ran != 0 {
                return Err(AutonomyDriveError::OpenBoundaryDispatched(escalation.node));
            }
        } else if ran != 1 {
            return Err(AutonomyDriveError::BoundaryNotObserved(escalation.node));
        }
    }
    Ok(())
}
