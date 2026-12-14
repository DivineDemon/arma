//! Route trivial work through a deterministic planning fast path.
//!
//! Mechanical, docs, and test objectives that preflight marks
//! [`PreflightRoute::FastPath`](arma_intelligence::PreflightRoute::FastPath)
//! receive compact requirements and acceptance with zero role invocations.
//! Everything else invokes the configured requirements and acceptance planners
//! and records which roles ran.

use arma_domain::{ModelDescriptor, ModelRoute, QuotaReservation, Role, RolePolicy, UtcTimestamp};
use arma_intelligence::{
    AcceptanceContract, ClassifyInput, CompactPlanDenial, PreflightInput, PreflightReport,
    RequirementsContract, RequirementsRequest, TaskProfile, classify_task, preflight,
    try_compact_plan,
};
use arma_store::QuotaLedger;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    acceptance::{self, FormulateAcceptance},
    requirements::{self, FormulateRequirements},
    role_invoke::RoleAdapter,
};

/// How planning produced the contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanningPath {
    /// Compact deterministic contracts. No role LLM calls.
    FastPath,
    /// Configured requirements and acceptance roles were invoked.
    RolePlanning,
}

impl PlanningPath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FastPath => "fast_path",
            Self::RolePlanning => "role_planning",
        }
    }
}

/// Evidence recorded for one planning decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanningEvidence {
    pub path: PlanningPath,
    /// Role LLM round-trips used to build the contracts.
    pub role_invocations: u32,
    pub roles_invoked: Vec<Role>,
    /// Stable rationale for the chosen path.
    pub rationale: String,
}

/// Contracts and routing evidence for one objective.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanResult {
    pub requirements: RequirementsContract,
    pub acceptance: AcceptanceContract,
    pub preflight: PreflightReport,
    pub profile: TaskProfile,
    pub evidence: PlanningEvidence,
}

/// Role material required when the fast path does not apply.
pub struct RolePlanningContext<'a> {
    pub requirements_policy: &'a RolePolicy,
    pub acceptance_policy: &'a RolePolicy,
    pub requirements_route: &'a ModelRoute,
    pub acceptance_route: &'a ModelRoute,
    pub requirements_descriptor: &'a ModelDescriptor,
    pub acceptance_descriptor: &'a ModelDescriptor,
    pub requirements_reservation: QuotaReservation,
    pub acceptance_reservation: QuotaReservation,
    pub now: UtcTimestamp,
}

/// One planning pass over a preflight input.
pub struct PlanTask<'a> {
    pub input: &'a PreflightInput,
    /// Present when role planning may be required. Fast-path-only callers may
    /// omit it; non-fast-path work then fails with [`PlanError::RolesRequired`].
    pub roles: Option<RolePlanningContext<'a>>,
}

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("objective is empty")]
    EmptyObjective,
    #[error("task requires configured planning roles")]
    RolesRequired { denial: CompactPlanDenial },
    #[error(transparent)]
    Requirements(requirements::FormulateError),
    #[error(transparent)]
    Acceptance(acceptance::FormulateError),
}

/// Plan an objective: compact fast path when eligible, otherwise role planners.
///
/// Fast path never calls a role adapter. Role planning invokes
/// [`Role::RequirementsPlanner`] then [`Role::AcceptancePlanner`] and records
/// both in [`PlanningEvidence`].
pub fn plan_task(
    adapter: &mut impl RoleAdapter,
    ledger: &mut QuotaLedger,
    call: PlanTask<'_>,
) -> Result<PlanResult, PlanError> {
    if call.input.objective.trim().is_empty() {
        return Err(PlanError::EmptyObjective);
    }
    let report = preflight(call.input);
    let profile = classify_task(&ClassifyInput {
        objective: call.input.objective.clone(),
        preflight: Some(report.clone()),
    });

    match try_compact_plan(&call.input.objective, &report) {
        Ok(compact) => Ok(PlanResult {
            requirements: compact.requirements,
            acceptance: compact.acceptance,
            preflight: report,
            profile,
            evidence: PlanningEvidence {
                path: PlanningPath::FastPath,
                role_invocations: 0,
                roles_invoked: Vec::new(),
                rationale: "preflight fast path; compact deterministic requirements and criteria"
                    .into(),
            },
        }),
        Err(denial) => {
            let roles = call.roles.ok_or(PlanError::RolesRequired { denial })?;
            let requirements = requirements::formulate_requirements(
                adapter,
                ledger,
                FormulateRequirements {
                    policy: roles.requirements_policy,
                    route: roles.requirements_route,
                    descriptor: roles.requirements_descriptor,
                    request: &RequirementsRequest {
                        objective: call.input.objective.clone(),
                        profile: Some(profile.clone()),
                    },
                    reservation: roles.requirements_reservation,
                    now: roles.now,
                },
            )
            .map_err(PlanError::Requirements)?;
            let acceptance = acceptance::formulate_acceptance(
                adapter,
                ledger,
                FormulateAcceptance {
                    policy: roles.acceptance_policy,
                    route: roles.acceptance_route,
                    descriptor: roles.acceptance_descriptor,
                    requirements: &requirements,
                    reservation: roles.acceptance_reservation,
                    now: roles.now,
                },
            )
            .map_err(PlanError::Acceptance)?;
            Ok(PlanResult {
                requirements,
                acceptance,
                preflight: report,
                profile,
                evidence: PlanningEvidence {
                    path: PlanningPath::RolePlanning,
                    role_invocations: 2,
                    roles_invoked: vec![Role::RequirementsPlanner, Role::AcceptancePlanner],
                    rationale: format!(
                        "preflight denied compact plan ({denial:?}); invoked configured planning roles"
                    ),
                },
            })
        }
    }
}
