//! Deterministic council membership. No model calls.
//!
//! [`plan_council`](arma_domain::plan_council) chooses whether a panel is
//! warranted and which seats it needs. This module binds those seats to
//! candidates. Each later seat prefers a model family that has not yet been
//! used. A pool with one family still fills the seats and records that
//! diversity was unavailable.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{
    AgentId, CouncilConfig, CouncilDisposition, CouncilGrounds, CouncilMandate, CouncilMember,
    CouncilPlan, CouncilRisk, CouncilRoster, CouncilSeat, DiversityOutcome, DiversityPreference,
    EvaluationCriterion, ModelRoute, SchemaVersion, Stake, plan_council,
};
use thiserror::Error;

use crate::{Complexity, RiskLevel};

/// One available member. An empty `family` uses the route's provider id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CouncilCandidate {
    pub agent_id: AgentId,
    pub route: ModelRoute,
    pub family: String,
    pub seats: BTreeSet<CouncilSeat>,
}

pub struct CouncilSelectionRequest<'a> {
    pub mandate: &'a CouncilMandate,
    pub stakes: &'a [Stake],
    pub criteria: &'a [EvaluationCriterion],
    pub risk: CouncilRisk,
    pub candidates: &'a [CouncilCandidate],
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CouncilSelectError {
    #[error(transparent)]
    Plan(#[from] arma_domain::CouncilPlanError),
    #[error("candidate {0} is listed more than once")]
    DuplicateCandidate(AgentId),
    #[error("candidate {0} has a blank model family")]
    BlankFamily(AgentId),
    #[error("no candidate can sit {0:?}")]
    NoCandidate(CouncilSeat),
}

/// Map a task profile's risk and complexity onto the council risk band.
/// Low risk with trivial complexity is the band that declines a panel.
pub fn council_risk_from_profile(risk: RiskLevel, complexity: Complexity) -> CouncilRisk {
    match risk {
        RiskLevel::Critical => CouncilRisk::Critical,
        RiskLevel::High => CouncilRisk::High,
        RiskLevel::Unassessed => CouncilRisk::Unassessed,
        RiskLevel::Elevated => CouncilRisk::Elevated,
        RiskLevel::Low => match complexity {
            Complexity::Trivial => CouncilRisk::Trivial,
            Complexity::Moderate | Complexity::High | Complexity::Unassessed => CouncilRisk::Low,
        },
    }
}

/// Propose a roster inside the mandate. The same grounds make
/// [`CouncilRoster::validate`](arma_domain::CouncilRoster::validate) accept it.
pub fn select_council(
    request: CouncilSelectionRequest<'_>,
) -> Result<CouncilRoster, CouncilSelectError> {
    let grounds = CouncilGrounds {
        stakes: request.stakes,
        criteria: request.criteria,
        risk: request.risk,
    };
    let plan = plan_council(grounds, &request.mandate.config)?;
    let (disposition, members, diversity, reason) = match plan {
        CouncilPlan::Declined { reason } => (
            CouncilDisposition::Declined,
            Vec::new(),
            DiversityOutcome::NotRequested,
            reason.to_owned(),
        ),
        CouncilPlan::Convened { seats, reason } => {
            let ready = prepare_candidates(request.candidates)?;
            let members = assign_seats(&seats, &ready, &request.mandate.config)?;
            let diversity = diversity_outcome(&request.mandate.config, &ready, &seats, &members);
            (CouncilDisposition::Convened, members, diversity, reason)
        }
    };
    Ok(CouncilRoster {
        schema_version: SchemaVersion::V1,
        decision_id: request.mandate.decision_id,
        root_task_id: request.mandate.root_task_id,
        disposition,
        members,
        diversity,
        reason,
    })
}

struct Ready<'a> {
    candidate: &'a CouncilCandidate,
    family: String,
}

fn prepare_candidates(
    candidates: &[CouncilCandidate],
) -> Result<Vec<Ready<'_>>, CouncilSelectError> {
    let mut seen = BTreeSet::new();
    let mut ready = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        if !seen.insert(candidate.agent_id) {
            return Err(CouncilSelectError::DuplicateCandidate(candidate.agent_id));
        }
        ready.push(Ready {
            family: family_key(candidate)?,
            candidate,
        });
    }
    Ok(ready)
}

fn family_key(candidate: &CouncilCandidate) -> Result<String, CouncilSelectError> {
    if !blank(&candidate.family) {
        return Ok(candidate.family.clone());
    }
    if !blank(&candidate.route.provider_id.0) {
        return Ok(candidate.route.provider_id.0.clone());
    }
    Err(CouncilSelectError::BlankFamily(candidate.agent_id))
}

fn assign_seats(
    seats: &[CouncilSeat],
    ready: &[Ready<'_>],
    config: &CouncilConfig,
) -> Result<Vec<CouncilMember>, CouncilSelectError> {
    let diversify = config.diversity == DiversityPreference::PreferDistinctFamilies;
    let mut used = BTreeSet::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut members = Vec::with_capacity(seats.len());
    for seat in seats {
        let pick = ready
            .iter()
            .filter(|item| !used.contains(&item.candidate.agent_id))
            .filter(|item| item.candidate.seats.contains(seat))
            .min_by(|left, right| seat_order(left, right, &counts, diversify))
            .ok_or(CouncilSelectError::NoCandidate(*seat))?;
        used.insert(pick.candidate.agent_id);
        *counts.entry(pick.family.clone()).or_default() += 1;
        members.push(CouncilMember {
            agent_id: pick.candidate.agent_id,
            seat: *seat,
            role: seat.role(),
            route: pick.candidate.route.clone(),
            family: pick.family.clone(),
        });
    }
    Ok(members)
}

fn seat_order(
    left: &Ready<'_>,
    right: &Ready<'_>,
    counts: &BTreeMap<String, usize>,
    diversify: bool,
) -> std::cmp::Ordering {
    if !diversify {
        return left.candidate.agent_id.cmp(&right.candidate.agent_id);
    }
    let left_count = counts.get(&left.family).copied().unwrap_or(0);
    let right_count = counts.get(&right.family).copied().unwrap_or(0);
    left_count
        .cmp(&right_count)
        .then_with(|| left.family.cmp(&right.family))
        .then_with(|| left.candidate.agent_id.cmp(&right.candidate.agent_id))
}

fn diversity_outcome(
    config: &CouncilConfig,
    ready: &[Ready<'_>],
    seats: &[CouncilSeat],
    members: &[CouncilMember],
) -> DiversityOutcome {
    if config.diversity != DiversityPreference::PreferDistinctFamilies {
        return DiversityOutcome::NotRequested;
    }
    let pool: BTreeSet<_> = ready
        .iter()
        .filter(|item| item.candidate.seats.iter().any(|seat| seats.contains(seat)))
        .map(|item| item.family.as_str())
        .collect();
    let assigned: BTreeSet<_> = members
        .iter()
        .map(|member| member.family.as_str())
        .collect();
    if pool.len() >= 2 && assigned.len() >= 2 {
        DiversityOutcome::Diverse
    } else {
        DiversityOutcome::Unavailable
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
