//! Council configuration and membership.
//!
//! The caller supplies a [`CouncilMandate`]. [`plan_council`] decides whether
//! the stakes and risk warrant a panel and which seats that panel needs. A
//! roster is valid only against that mandate and those grounds. Research
//! rounds and scoring are separate records. Material ADR persistence is
//! [`crate::ArchitectureDecision`].
//!
//! Seats are the council vocabulary. [`CouncilSeat::role`] is the strategy
//! role that seat occupies. Several seats share [`Role::Researcher`] or
//! [`Role::Reviewer`]. A convened roster always has a chair. Strategy nodes
//! still require [`Role::CouncilChair`] and at least one other role. This
//! roster is not a strategy node.
//!
//! The record has no field for private reasoning.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AgentId, CriterionDimension, DecisionId, EvaluationCriterion, ModelRoute, Role, RootTaskId,
    SchemaVersion, Stake, StakeKind, StakeReversibility,
};

/// Seat on a decision council.
///
/// The independent architect or researcher is one seat: architecture stakes
/// select the architect, and every other convened panel selects the researcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilSeat {
    Chair,
    Architect,
    Researcher,
    Critic,
    DomainSpecialist,
    SecuritySpecialist,
    PerformanceSpecialist,
}

impl CouncilSeat {
    /// Strategy role this seat occupies. Not unique across seats.
    pub const fn role(self) -> Role {
        match self {
            Self::Chair => Role::CouncilChair,
            Self::Architect | Self::Researcher => Role::Researcher,
            Self::Critic
            | Self::DomainSpecialist
            | Self::SecuritySpecialist
            | Self::PerformanceSpecialist => Role::Reviewer,
        }
    }

    const fn is_specialist(self) -> bool {
        matches!(
            self,
            Self::DomainSpecialist | Self::SecuritySpecialist | Self::PerformanceSpecialist
        )
    }
}

/// How optional specialists are added once a panel is convened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpecialistPolicy {
    /// Add a specialist only when a stake or criterion names that concern.
    WhenWarranted,
    /// Keep specialists out unless `required_seats` lists them.
    RequiredOnly,
}

/// Whether independent seats should use different model families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiversityPreference {
    /// Prefer a family that has not yet been used for each later seat.
    PreferDistinctFamilies,
    /// Seat choice ignores model family.
    Unconstrained,
}

/// What the assigned families achieved. Unavailable means the pool had one family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiversityOutcome {
    /// At least two families were assigned under a diversity preference.
    Diverse,
    /// Diversity was requested and the assigned seats share one family.
    Unavailable,
    /// The mandate did not ask for family diversity, or no panel was seated.
    NotRequested,
}

/// Risk band for membership. High, critical, and unassessed convene a panel.
/// Trivial is the low-risk band used for work that should stay a solo decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilRisk {
    Trivial,
    Low,
    Elevated,
    High,
    Critical,
    Unassessed,
}

/// Caller limits for one decision. The planner proposes a roster. Validation
/// accepts it only inside these limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilConfig {
    pub schema_version: SchemaVersion,
    /// Convened panels that cannot fit after dropping optional specialists fail.
    /// Zero is rejected.
    pub max_members: u32,
    /// Seats that stay even when specialist policy would omit them.
    /// A convened panel still includes the chair, one independent seat, and the critic.
    pub required_seats: BTreeSet<CouncilSeat>,
    pub specialist_policy: SpecialistPolicy,
    pub diversity: DiversityPreference,
}

impl CouncilConfig {
    pub fn standard(max_members: u32) -> Self {
        Self {
            schema_version: SchemaVersion::V1,
            max_members,
            required_seats: BTreeSet::from([CouncilSeat::Chair]),
            specialist_policy: SpecialistPolicy::WhenWarranted,
            diversity: DiversityPreference::PreferDistinctFamilies,
        }
    }
}

/// Trusted caller mandate. Identity is matched against the proposed roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilMandate {
    pub decision_id: DecisionId,
    pub root_task_id: RootTaskId,
    pub config: CouncilConfig,
}

/// Stakes, criteria, and risk used to size the panel.
#[derive(Debug, Clone, Copy)]
pub struct CouncilGrounds<'a> {
    pub stakes: &'a [Stake],
    pub criteria: &'a [EvaluationCriterion],
    pub risk: CouncilRisk,
}

/// Whether a panel is seated, and the public reason. Not a reasoning transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CouncilPlan {
    Declined {
        reason: &'static str,
    },
    Convened {
        seats: Vec<CouncilSeat>,
        reason: String,
    },
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CouncilPlanError {
    #[error("unsupported council schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("council max_members is zero")]
    InvalidMaxMembers,
    #[error("convened council needs {needed} seats but max_members is {max}")]
    PanelExceedsMax { needed: usize, max: u32 },
}

/// One seated member. `family` is the model family, or the provider id when
/// the catalog has no finer family. `role` must equal [`CouncilSeat::role`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilMember {
    pub agent_id: AgentId,
    pub seat: CouncilSeat,
    pub role: Role,
    pub route: ModelRoute,
    pub family: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CouncilDisposition {
    /// The stakes and risk do not warrant a panel.
    Declined,
    Convened,
}

/// Proposed membership for one decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CouncilRoster {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub root_task_id: RootTaskId,
    pub disposition: CouncilDisposition,
    pub members: Vec<CouncilMember>,
    pub diversity: DiversityOutcome,
    /// Public reason for the disposition. Not a reasoning transcript.
    pub reason: String,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CouncilRosterError {
    #[error("unsupported council schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error(transparent)]
    Plan(#[from] CouncilPlanError),
    #[error("council roster belongs to a different decision or root task")]
    MandateMismatch,
    #[error("council reason is blank")]
    BlankReason,
    #[error("candidate {0} has a blank model family")]
    BlankFamily(AgentId),
    #[error("convened council is missing its chair")]
    MissingChair,
    #[error("council seat {0:?} is listed more than once")]
    DuplicateSeat(CouncilSeat),
    #[error("agent {0} is listed more than once")]
    DuplicateMember(AgentId),
    #[error("council seats {members} members but max_members is {max}")]
    TooManyMembers { members: usize, max: u32 },
    #[error("seat {seat:?} is recorded as {role:?}")]
    RoleMismatch { seat: CouncilSeat, role: Role },
    #[error("council disposition does not match the stakes and risk")]
    DispositionMismatch,
    #[error("a declined council cannot seat members")]
    UnexpectedPanel,
    #[error("convened council is missing {0:?}")]
    MissingSeat(CouncilSeat),
    #[error("seat {0:?} is not warranted for these stakes")]
    UnwarrantedSeat(CouncilSeat),
    #[error("recorded family diversity does not match the roster")]
    DiversityMismatch,
}

/// A roster accepted for this mandate and these grounds.
#[derive(Debug)]
pub struct ValidatedCouncil<'a> {
    roster: &'a CouncilRoster,
}

impl<'a> ValidatedCouncil<'a> {
    pub fn roster(&self) -> &'a CouncilRoster {
        self.roster
    }

    pub fn convened(&self) -> bool {
        self.roster.disposition == CouncilDisposition::Convened
    }
}

impl CouncilRoster {
    pub fn validate<'a>(
        &'a self,
        mandate: &CouncilMandate,
        grounds: CouncilGrounds<'_>,
    ) -> Result<ValidatedCouncil<'a>, CouncilRosterError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(CouncilRosterError::UnsupportedSchema(self.schema_version));
        }
        if self.decision_id != mandate.decision_id || self.root_task_id != mandate.root_task_id {
            return Err(CouncilRosterError::MandateMismatch);
        }
        if blank(&self.reason) {
            return Err(CouncilRosterError::BlankReason);
        }
        if self.members.len() > mandate.config.max_members as usize {
            return Err(CouncilRosterError::TooManyMembers {
                members: self.members.len(),
                max: mandate.config.max_members,
            });
        }
        let mut seats = BTreeSet::new();
        let mut agents = BTreeSet::new();
        for member in &self.members {
            if !seats.insert(member.seat) {
                return Err(CouncilRosterError::DuplicateSeat(member.seat));
            }
            if !agents.insert(member.agent_id) {
                return Err(CouncilRosterError::DuplicateMember(member.agent_id));
            }
            if member.role != member.seat.role() {
                return Err(CouncilRosterError::RoleMismatch {
                    seat: member.seat,
                    role: member.role,
                });
            }
            if blank(&member.family) {
                return Err(CouncilRosterError::BlankFamily(member.agent_id));
            }
        }
        let plan = plan_council(grounds, &mandate.config)?;
        match (&plan, self.disposition) {
            (CouncilPlan::Declined { .. }, CouncilDisposition::Declined) => {
                if !self.members.is_empty() {
                    return Err(CouncilRosterError::UnexpectedPanel);
                }
                if self.diversity != DiversityOutcome::NotRequested {
                    return Err(CouncilRosterError::DiversityMismatch);
                }
            }
            (CouncilPlan::Convened { seats: planned, .. }, CouncilDisposition::Convened) => {
                if !seats.contains(&CouncilSeat::Chair) {
                    return Err(CouncilRosterError::MissingChair);
                }
                let expected: BTreeSet<_> = planned.iter().copied().collect();
                if seats != expected {
                    if let Some(seat) = expected.difference(&seats).copied().next() {
                        return Err(CouncilRosterError::MissingSeat(seat));
                    }
                    let extra = seats
                        .difference(&expected)
                        .copied()
                        .next()
                        .expect("seat sets differ");
                    return Err(CouncilRosterError::UnwarrantedSeat(extra));
                }
                check_diversity(self, &mandate.config)?;
            }
            _ => return Err(CouncilRosterError::DispositionMismatch),
        }
        Ok(ValidatedCouncil { roster: self })
    }
}

/// Decide whether to convene a council and which seats it needs.
///
/// High, critical, and unassessed risk convene a panel. So does any
/// irreversible stake. A trivial or low reversible case declines. Specialists
/// are added only for the concern that warrants them, and only while they fit
/// `max_members`.
pub fn plan_council(
    grounds: CouncilGrounds<'_>,
    config: &CouncilConfig,
) -> Result<CouncilPlan, CouncilPlanError> {
    if config.schema_version != SchemaVersion::V1 {
        return Err(CouncilPlanError::UnsupportedSchema(config.schema_version));
    }
    if config.max_members == 0 {
        return Err(CouncilPlanError::InvalidMaxMembers);
    }
    if !panel_warranted(grounds) {
        return Ok(CouncilPlan::Declined {
            reason: decline_reason(grounds.risk),
        });
    }
    let seats = fit_max(convened_seats(grounds, config), config)?;
    Ok(CouncilPlan::Convened {
        seats,
        reason: convened_reason(grounds),
    })
}

fn panel_warranted(grounds: CouncilGrounds<'_>) -> bool {
    matches!(
        grounds.risk,
        CouncilRisk::High | CouncilRisk::Critical | CouncilRisk::Unassessed
    ) || grounds
        .stakes
        .iter()
        .any(|stake| stake.reversibility == StakeReversibility::Irreversible)
}

fn convened_seats(grounds: CouncilGrounds<'_>, config: &CouncilConfig) -> Vec<CouncilSeat> {
    let mut seats = vec![CouncilSeat::Chair];
    let architect = has_kind(grounds, StakeKind::Architecture)
        || config.required_seats.contains(&CouncilSeat::Architect);
    if architect {
        seats.push(CouncilSeat::Architect);
    }
    if !architect || config.required_seats.contains(&CouncilSeat::Researcher) {
        seats.push(CouncilSeat::Researcher);
    }
    seats.push(CouncilSeat::Critic);
    if config.specialist_policy == SpecialistPolicy::WhenWarranted {
        if security_warranted(grounds) {
            seats.push(CouncilSeat::SecuritySpecialist);
        }
        if has_kind(grounds, StakeKind::Operability) {
            seats.push(CouncilSeat::PerformanceSpecialist);
        }
        if domain_warranted(grounds) {
            seats.push(CouncilSeat::DomainSpecialist);
        }
    }
    for seat in &config.required_seats {
        if !seats.contains(seat) {
            seats.push(*seat);
        }
    }
    seats
}

fn security_warranted(grounds: CouncilGrounds<'_>) -> bool {
    has_kind(grounds, StakeKind::Security) || has_dimension(grounds, CriterionDimension::Security)
}

fn domain_warranted(grounds: CouncilGrounds<'_>) -> bool {
    has_kind(grounds, StakeKind::Correctness) || has_kind(grounds, StakeKind::Spend)
}

fn has_kind(grounds: CouncilGrounds<'_>, kind: StakeKind) -> bool {
    grounds.stakes.iter().any(|stake| stake.kind == kind)
}

fn has_dimension(grounds: CouncilGrounds<'_>, dimension: CriterionDimension) -> bool {
    grounds
        .criteria
        .iter()
        .any(|criterion| criterion.dimension == dimension)
}

fn fit_max(
    mut seats: Vec<CouncilSeat>,
    config: &CouncilConfig,
) -> Result<Vec<CouncilSeat>, CouncilPlanError> {
    let max = config.max_members as usize;
    while seats.len() > max {
        let Some(index) = seats
            .iter()
            .rposition(|seat| seat.is_specialist() && !config.required_seats.contains(seat))
        else {
            return Err(CouncilPlanError::PanelExceedsMax {
                needed: seats.len(),
                max: config.max_members,
            });
        };
        seats.remove(index);
    }
    Ok(seats)
}

fn decline_reason(risk: CouncilRisk) -> &'static str {
    match risk {
        CouncilRisk::Trivial => "trivial reversible work does not warrant a council",
        CouncilRisk::Low => "low-risk reversible work does not warrant a council",
        CouncilRisk::Elevated => "reversible work below high risk does not warrant a council",
        CouncilRisk::High | CouncilRisk::Critical | CouncilRisk::Unassessed => {
            "the stakes and risk do not warrant a council"
        }
    }
}

fn convened_reason(grounds: CouncilGrounds<'_>) -> String {
    let labels = stake_labels(grounds);
    if labels.is_empty() {
        format!("convened a council at {} risk", risk_label(grounds.risk))
    } else {
        format!(
            "convened a council at {} risk for {}",
            risk_label(grounds.risk),
            labels.join(", ")
        )
    }
}

fn stake_labels(grounds: CouncilGrounds<'_>) -> Vec<&'static str> {
    const ORDER: [StakeKind; 5] = [
        StakeKind::Security,
        StakeKind::Spend,
        StakeKind::Architecture,
        StakeKind::Correctness,
        StakeKind::Operability,
    ];
    ORDER
        .into_iter()
        .filter(|kind| has_kind(grounds, *kind))
        .map(stake_label)
        .collect()
}

fn stake_label(kind: StakeKind) -> &'static str {
    match kind {
        StakeKind::Security => "security",
        StakeKind::Spend => "spend",
        StakeKind::Architecture => "architecture",
        StakeKind::Correctness => "correctness",
        StakeKind::Operability => "operability",
    }
}

fn risk_label(risk: CouncilRisk) -> &'static str {
    match risk {
        CouncilRisk::Trivial => "trivial",
        CouncilRisk::Low => "low",
        CouncilRisk::Elevated => "elevated",
        CouncilRisk::High => "high",
        CouncilRisk::Critical => "critical",
        CouncilRisk::Unassessed => "unassessed",
    }
}

fn check_diversity(
    roster: &CouncilRoster,
    config: &CouncilConfig,
) -> Result<(), CouncilRosterError> {
    let families: BTreeSet<_> = roster.members.iter().map(|member| &member.family).collect();
    let matches = match (config.diversity, roster.diversity) {
        (DiversityPreference::Unconstrained, DiversityOutcome::NotRequested) => true,
        (DiversityPreference::PreferDistinctFamilies, DiversityOutcome::Diverse) => {
            families.len() >= 2
        }
        (DiversityPreference::PreferDistinctFamilies, DiversityOutcome::Unavailable) => {
            families.len() <= 1
        }
        _ => false,
    };
    if matches {
        Ok(())
    } else {
        Err(CouncilRosterError::DiversityMismatch)
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
