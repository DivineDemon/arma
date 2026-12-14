//! Formulate an [`AcceptanceContract`] through [`invoke_role`](crate::role_invoke::invoke_role).
//!
//! The adapter sees a summary of linkable requirement ids and the acceptance
//! schema. It does not see the transcript. Schema failures and rejected
//! contracts are retried once, then escalated. A rejected body is not repaired.

use arma_domain::{
    AdapterKind, ModelDescriptor, ModelRoute, QuotaReservation, Role, RolePolicy, UtcTimestamp,
};
use arma_intelligence::{
    AcceptanceContract, AcceptanceError, RequirementsContract, accept_acceptance,
    acceptance_objective, acceptance_output_schema,
};
use arma_store::QuotaLedger;
use serde_json::Value;
use thiserror::Error;

use crate::role_invoke::{
    RoleAdapter, RoleAdapterFailure, RoleAdapterRequest, RoleAdapterResponse, RoleContext,
    RoleInvocation, RoleInvokeError, invoke_role,
};

/// One acceptance-planner call on an already chosen route.
pub struct FormulateAcceptance<'a> {
    pub policy: &'a RolePolicy,
    pub route: &'a ModelRoute,
    pub descriptor: &'a ModelDescriptor,
    pub requirements: &'a RequirementsContract,
    pub reservation: QuotaReservation,
    pub now: UtcTimestamp,
}

#[derive(Debug, Error)]
pub enum FormulateError {
    #[error("acceptance formulation requires the acceptance planner")]
    Role,
    #[error("requirements contract has no linkable ids")]
    EmptyRequirements,
    #[error(transparent)]
    Invoke(RoleInvokeError),
    /// Schema-shaped output broke the acceptance contract. One retry was used.
    #[error("acceptance output was rejected after {attempts} attempts")]
    Escalated {
        attempts: u32,
        reason: AcceptanceError,
    },
    #[error(transparent)]
    Contract(AcceptanceError),
}

/// Invoke [`Role::AcceptancePlanner`] and accept only a testable contract.
pub fn formulate_acceptance(
    adapter: &mut impl RoleAdapter,
    ledger: &mut QuotaLedger,
    call: FormulateAcceptance<'_>,
) -> Result<AcceptanceContract, FormulateError> {
    if call.policy.role != Role::AcceptancePlanner {
        return Err(FormulateError::Role);
    }
    if call
        .requirements
        .acceptance_requirement_ids()
        .next()
        .is_none()
    {
        return Err(FormulateError::EmptyRequirements);
    }
    let mut checker = CheckingAdapter {
        inner: adapter,
        requirements: call.requirements,
        rejection: None,
    };
    let output = invoke_role(
        &mut checker,
        ledger,
        RoleInvocation {
            policy: call.policy,
            route: call.route,
            descriptor: call.descriptor,
            context: RoleContext {
                objective: acceptance_objective(call.requirements),
                schema: acceptance_output_schema(),
            },
            reservation: call.reservation,
            now: call.now,
        },
    );
    match output {
        Ok(output) => {
            accept_acceptance(call.requirements, &output.payload).map_err(FormulateError::Contract)
        }
        Err(RoleInvokeError::Escalated { attempts }) => match checker.rejection {
            Some(reason) => Err(FormulateError::Escalated { attempts, reason }),
            None => Err(FormulateError::Invoke(RoleInvokeError::Escalated {
                attempts,
            })),
        },
        Err(error) => Err(FormulateError::Invoke(error)),
    }
}

/// Turns a schema-shaped rejection into an empty object so [`invoke_role`]
/// applies its one retry, then escalates. Invalid JSON is left untouched.
struct CheckingAdapter<'a, A> {
    inner: &'a mut A,
    requirements: &'a RequirementsContract,
    rejection: Option<AcceptanceError>,
}

impl<A: RoleAdapter> RoleAdapter for CheckingAdapter<'_, A> {
    fn kind(&self) -> AdapterKind {
        self.inner.kind()
    }

    fn complete(
        &mut self,
        request: &RoleAdapterRequest,
    ) -> Result<RoleAdapterResponse, RoleAdapterFailure> {
        let response = self.inner.complete(request)?;
        let Ok(payload) = serde_json::from_str::<Value>(&response.body) else {
            return Ok(response);
        };
        match accept_acceptance(self.requirements, &payload) {
            Ok(_) => Ok(response),
            Err(AcceptanceError::Shape) => Ok(response),
            Err(reason) => {
                self.rejection = Some(reason);
                Ok(RoleAdapterResponse {
                    body: "{}".to_owned(),
                })
            }
        }
    }
}
