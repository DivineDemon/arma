//! Invoke the configured lead role and validate its team work plan.

use arma_domain::{ModelDescriptor, ModelRoute, QuotaReservation, Role, RolePolicy, UtcTimestamp};
use arma_intelligence::{
    LeadPlanError, LeadPlanRequest, LeadPlanner, TeamWorkPlan, lead_output_schema,
};
use arma_store::QuotaLedger;
use thiserror::Error;

use crate::role_invoke::{RoleAdapter, RoleContext, RoleInvocation, RoleInvokeError, invoke_role};

pub struct PlanTeam<'a> {
    pub request: LeadPlanRequest<'a>,
    pub policy: &'a RolePolicy,
    pub route: &'a ModelRoute,
    pub descriptor: &'a ModelDescriptor,
    pub reservation: QuotaReservation,
    pub now: UtcTimestamp,
}

#[derive(Debug, Error)]
pub enum PlanTeamError {
    #[error("team planning requires the configured lead role")]
    Role,
    #[error("lead reservation belongs to a different project")]
    ReservationProject,
    #[error(transparent)]
    Invoke(#[from] RoleInvokeError),
    #[error(transparent)]
    Plan(#[from] LeadPlanError),
}

pub fn plan_team(
    adapter: &mut impl RoleAdapter,
    ledger: &mut QuotaLedger,
    call: PlanTeam<'_>,
) -> Result<TeamWorkPlan, PlanTeamError> {
    if call.policy.role != Role::Lead {
        return Err(PlanTeamError::Role);
    }
    if call.reservation.project != call.request.root.project_id {
        return Err(PlanTeamError::ReservationProject);
    }
    let planner = LeadPlanner::new(call.request)?;
    let output = invoke_role(
        adapter,
        ledger,
        RoleInvocation {
            policy: call.policy,
            route: call.route,
            descriptor: call.descriptor,
            context: RoleContext {
                objective: planner.objective(),
                schema: lead_output_schema(),
            },
            reservation: call.reservation,
            now: call.now,
        },
    )?;
    Ok(planner.accept(output.payload, call.now)?)
}
