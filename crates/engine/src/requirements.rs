//! Formulate a [`RequirementsContract`] through [`invoke_role`](crate::role_invoke::invoke_role).
//!
//! The adapter sees the user request, an optional one-line task profile, and
//! the requirements schema. Schema failures and contradictory contracts are
//! retried once, then escalated. A contradictory body is not repaired.

use arma_domain::{
    AdapterKind, ModelDescriptor, ModelRoute, QuotaReservation, Role, RolePolicy, UtcTimestamp,
};
use arma_intelligence::{
    RequirementsContract, RequirementsError, RequirementsRequest, accept_requirements,
    requirements_objective, requirements_output_schema,
};
use arma_store::QuotaLedger;
use serde_json::Value;
use thiserror::Error;

use crate::role_invoke::{
    RoleAdapter, RoleAdapterFailure, RoleAdapterRequest, RoleAdapterResponse, RoleContext,
    RoleInvocation, RoleInvokeError, invoke_role,
};

/// One requirements-planner call on an already chosen route.
pub struct FormulateRequirements<'a> {
    pub policy: &'a RolePolicy,
    pub route: &'a ModelRoute,
    pub descriptor: &'a ModelDescriptor,
    pub request: &'a RequirementsRequest,
    pub reservation: QuotaReservation,
    pub now: UtcTimestamp,
}

#[derive(Debug, Error)]
pub enum FormulateError {
    #[error("requirements formulation requires the requirements planner")]
    Role,
    #[error("user request is empty")]
    EmptyRequest,
    #[error(transparent)]
    Invoke(RoleInvokeError),
    /// Schema-shaped output broke the request contract. One retry was used.
    #[error("requirements output was rejected after {attempts} attempts")]
    Escalated {
        attempts: u32,
        reason: RequirementsError,
    },
    #[error(transparent)]
    Contract(RequirementsError),
}

/// Invoke [`Role::RequirementsPlanner`] and accept only a faithful contract.
pub fn formulate_requirements(
    adapter: &mut impl RoleAdapter,
    ledger: &mut QuotaLedger,
    call: FormulateRequirements<'_>,
) -> Result<RequirementsContract, FormulateError> {
    if call.policy.role != Role::RequirementsPlanner {
        return Err(FormulateError::Role);
    }
    if call.request.objective.is_empty() {
        return Err(FormulateError::EmptyRequest);
    }
    let mut checker = CheckingAdapter {
        inner: adapter,
        original_request: &call.request.objective,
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
                objective: requirements_objective(call.request),
                schema: requirements_output_schema(),
            },
            reservation: call.reservation,
            now: call.now,
        },
    );
    match output {
        Ok(output) => accept_requirements(&call.request.objective, &output.payload)
            .map_err(FormulateError::Contract),
        Err(RoleInvokeError::Escalated { attempts }) => match checker.rejection {
            Some(reason) => Err(FormulateError::Escalated { attempts, reason }),
            None => Err(FormulateError::Invoke(RoleInvokeError::Escalated {
                attempts,
            })),
        },
        Err(error) => Err(FormulateError::Invoke(error)),
    }
}

/// Turns a schema-shaped contradiction into an empty object so [`invoke_role`]
/// applies its one retry, then escalates. Invalid JSON is left untouched.
struct CheckingAdapter<'a, A> {
    inner: &'a mut A,
    original_request: &'a str,
    rejection: Option<RequirementsError>,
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
        match accept_requirements(self.original_request, &payload) {
            Ok(_) => Ok(response),
            Err(RequirementsError::Shape) => Ok(response),
            Err(reason) => {
                self.rejection = Some(reason);
                Ok(RoleAdapterResponse {
                    body: "{}".to_owned(),
                })
            }
        }
    }
}
