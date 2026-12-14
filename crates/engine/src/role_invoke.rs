//! Invoke one configured role through a native or direct adapter.
//!
//! The caller names an explicit route from the role policy. This module does
//! not rank routes. The adapter sees only the task objective and the role
//! output schema. Both adapter kinds return [`RoleInvocationOutput`].

use std::{collections::VecDeque, io, num::NonZeroU32};

use arma_domain::{
    AdapterKind, Capability, EvidenceUnit, ModelDescriptor, ModelRequirements, ModelRoute,
    QuotaCharge, QuotaReservation, QuotaSettlement, ReasoningEffort, ReservationId, Role,
    RolePolicy, UtcTimestamp,
};
use arma_store::{QuotaLedger, QuotaRoundBounds, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Malformed structured output is attempted once more, then escalated.
pub const MALFORMED_OUTPUT_RETRIES: u32 = 1;

/// Model input for a role call. There is no transcript field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleContext {
    pub objective: String,
    pub schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleAdapterRequest {
    pub route: ModelRoute,
    pub adapter: AdapterKind,
    pub role: Role,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub context: RoleContext,
    /// One-based. The second call is the single malformed-output retry.
    pub attempt: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleAdapterResponse {
    /// Model text. It must be one JSON value matching the request schema.
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RoleAdapterFailure {
    #[error("role adapter failed")]
    Failed,
}

pub trait RoleAdapter {
    fn kind(&self) -> AdapterKind;
    fn complete(
        &mut self,
        request: &RoleAdapterRequest,
    ) -> Result<RoleAdapterResponse, RoleAdapterFailure>;
}

/// Scripted native or direct adapter. Each call consumes one scripted response.
#[derive(Debug)]
pub struct FakeRoleAdapter {
    kind: AdapterKind,
    script: VecDeque<Result<String, RoleAdapterFailure>>,
    pub calls: Vec<RoleAdapterRequest>,
}

impl FakeRoleAdapter {
    pub fn new(kind: AdapterKind, script: Vec<Result<String, RoleAdapterFailure>>) -> Self {
        Self {
            kind,
            script: script.into(),
            calls: Vec::new(),
        }
    }
}

impl RoleAdapter for FakeRoleAdapter {
    fn kind(&self) -> AdapterKind {
        self.kind
    }

    fn complete(
        &mut self,
        request: &RoleAdapterRequest,
    ) -> Result<RoleAdapterResponse, RoleAdapterFailure> {
        self.calls.push(request.clone());
        let scripted = self
            .script
            .pop_front()
            .unwrap_or(Err(RoleAdapterFailure::Failed));
        scripted.map(|body| RoleAdapterResponse { body })
    }
}

/// Same envelope for [`AdapterKind::NativeAgent`] and [`AdapterKind::DirectModel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleInvocationOutput {
    pub role: Role,
    pub route: ModelRoute,
    pub adapter: AdapterKind,
    pub payload: Value,
    pub attempts: u32,
}

#[derive(Debug, Error)]
pub enum RoleInvokeError {
    #[error("role route is not an explicit configured route")]
    RouteNotConfigured,
    #[error("role route is not eligible for structured output")]
    IneligibleRoute,
    #[error("reservation route does not match the selected role route")]
    ReservationRoute,
    #[error("reservation role does not match the role policy")]
    ReservationRole,
    #[error("role output schema is not a closed object schema")]
    Schema,
    #[error(transparent)]
    Quota(StoreError),
    #[error(transparent)]
    Adapter(RoleAdapterFailure),
    #[error("structured output stayed malformed after {attempts} attempts")]
    Escalated { attempts: u32 },
}

pub struct RoleInvocation<'a> {
    pub policy: &'a RolePolicy,
    /// Preferred route or an explicitly selected configured fallback.
    pub route: &'a ModelRoute,
    pub descriptor: &'a ModelDescriptor,
    pub context: RoleContext,
    /// Hold for the first attempt. A retry receives a new id and the next round.
    pub reservation: QuotaReservation,
    pub now: UtcTimestamp,
}

/// Reserve the selected route, call the adapter, and settle the hold.
///
/// A malformed body is reserved and settled again for one retry. The second
/// malformed body escalates. An adapter failure releases its hold and does not
/// retry. Reported settlement keeps the reserved bounds.
pub fn invoke_role(
    adapter: &mut impl RoleAdapter,
    ledger: &mut QuotaLedger,
    invocation: RoleInvocation<'_>,
) -> Result<RoleInvocationOutput, RoleInvokeError> {
    ensure_configured(invocation.policy, invocation.route)?;
    ensure_eligible(invocation.descriptor, invocation.route)?;
    if invocation.reservation.route != *invocation.route {
        return Err(RoleInvokeError::ReservationRoute);
    }
    if invocation
        .reservation
        .attribution
        .role
        .is_some_and(|role| role != invocation.policy.role)
    {
        return Err(RoleInvokeError::ReservationRole);
    }
    let schema = strict_schema(&invocation.context.schema)?;
    let validator = jsonschema::options()
        .with_retriever(Offline)
        .build(&schema)
        .map_err(|_| RoleInvokeError::Schema)?;
    let reasoning = invocation
        .policy
        .reasoning_effort
        .clone()
        .filter(|_| invocation.policy.preferred_route.as_ref() == Some(invocation.route));
    let max_attempts = MALFORMED_OUTPUT_RETRIES + 1;
    let mut attempt = 1;
    loop {
        let hold = hold_for_attempt(&invocation.reservation, invocation.policy.role, attempt);
        ledger
            .reserve(hold.clone(), invocation.now)
            .map_err(RoleInvokeError::Quota)?;
        let request = RoleAdapterRequest {
            route: invocation.route.clone(),
            adapter: adapter.kind(),
            role: invocation.policy.role,
            reasoning_effort: reasoning.clone(),
            context: invocation.context.clone(),
            attempt,
        };
        let response = match adapter.complete(&request) {
            Ok(response) => response,
            Err(error) => {
                ledger
                    .settle(hold.id, QuotaSettlement::NotExecuted)
                    .map_err(RoleInvokeError::Quota)?;
                return Err(RoleInvokeError::Adapter(error));
            }
        };
        if let Err(error) = authorize(ledger, &hold, invocation.policy.role) {
            ledger
                .settle(hold.id, QuotaSettlement::NotExecuted)
                .map_err(RoleInvokeError::Quota)?;
            return Err(RoleInvokeError::Quota(error));
        }
        let parsed = parse_output(&response.body, &validator);
        ledger
            .settle(hold.id, QuotaSettlement::Reported(Vec::new()))
            .map_err(RoleInvokeError::Quota)?;
        if let Ok(payload) = parsed {
            return Ok(RoleInvocationOutput {
                role: invocation.policy.role,
                route: invocation.route.clone(),
                adapter: adapter.kind(),
                payload,
                attempts: attempt,
            });
        }
        if attempt == max_attempts {
            return Err(RoleInvokeError::Escalated { attempts: attempt });
        }
        attempt += 1;
    }
}

fn ensure_configured(policy: &RolePolicy, route: &ModelRoute) -> Result<(), RoleInvokeError> {
    if policy.preferred_route.as_ref() == Some(route) || policy.fallback_routes.contains(route) {
        Ok(())
    } else {
        Err(RoleInvokeError::RouteNotConfigured)
    }
}

fn ensure_eligible(
    descriptor: &ModelDescriptor,
    route: &ModelRoute,
) -> Result<(), RoleInvokeError> {
    if descriptor.route != *route {
        return Err(RoleInvokeError::IneligibleRoute);
    }
    let requirements = ModelRequirements {
        capabilities: vec![Capability::StructuredOutput],
        ..ModelRequirements::default()
    };
    descriptor
        .validate_task(&requirements)
        .map_err(|_| RoleInvokeError::IneligibleRoute)
}

fn hold_for_attempt(template: &QuotaReservation, role: Role, attempt: u32) -> QuotaReservation {
    let mut hold = template.clone();
    hold.attribution.role = Some(role);
    hold.round = attempt;
    if attempt > 1 {
        hold.id = ReservationId::generate();
    }
    hold
}

fn authorize(
    ledger: &mut QuotaLedger,
    hold: &QuotaReservation,
    role: Role,
) -> Result<(), StoreError> {
    ledger.authorize_role_round(
        hold.id,
        hold.project,
        hold.attempt,
        &hold.route,
        NonZeroU32::new(hold.round).ok_or(StoreError::InvalidTurnScope)?,
        round_bounds(&hold.charges),
        Some(role),
    )
}

fn round_bounds(charges: &[QuotaCharge]) -> QuotaRoundBounds {
    let mut bounds = QuotaRoundBounds {
        output_tokens: 0,
        pico_usd: 0,
    };
    for charge in charges {
        match charge.quantity.unit {
            EvidenceUnit::OutputTokens => bounds.output_tokens = charge.quantity.amount,
            EvidenceUnit::PicoUsd => bounds.pico_usd = charge.quantity.amount,
            _ => {}
        }
    }
    bounds
}

fn strict_schema(schema: &Value) -> Result<Value, RoleInvokeError> {
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(RoleInvokeError::Schema);
    }
    let mut closed = schema.clone();
    close_objects(&mut closed);
    Ok(closed)
}

fn close_objects(schema: &mut Value) {
    let Value::Object(map) = schema else {
        return;
    };
    if map.get("type").and_then(Value::as_str) == Some("object")
        && !map.contains_key("additionalProperties")
    {
        map.insert("additionalProperties".to_owned(), Value::Bool(false));
    }
    for key in ["properties", "$defs", "definitions", "patternProperties"] {
        if let Some(Value::Object(children)) = map.get_mut(key) {
            for child in children.values_mut() {
                close_objects(child);
            }
        }
    }
    for key in [
        "items",
        "additionalProperties",
        "not",
        "if",
        "then",
        "else",
        "contains",
    ] {
        if let Some(child) = map.get_mut(key) {
            close_objects(child);
        }
    }
    for key in ["anyOf", "oneOf", "allOf", "prefixItems"] {
        if let Some(Value::Array(children)) = map.get_mut(key) {
            for child in children {
                close_objects(child);
            }
        }
    }
}

fn parse_output(body: &str, validator: &jsonschema::Validator) -> Result<Value, ()> {
    let payload: Value = serde_json::from_str(body).map_err(|_| ())?;
    validator.validate(&payload).map_err(|_| ())?;
    Ok(payload)
}

struct Offline;

impl jsonschema::Retrieve for Offline {
    fn retrieve(
        &self,
        _: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(io::Error::other("role schemas cannot reference external documents").into())
    }
}
