use std::collections::BTreeSet;

use arma_domain::{
    AdapterKind, AttemptId, BillingAccountId, BillingIdentity, Capability, EvidenceUnit,
    ModelDescriptor, ModelId, ModelRoute, ProjectId, ProviderAccountId, ProviderId, Quantity,
    QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetId, QuotaCharge, QuotaReservation,
    QuotaScope, ReasoningEffort, ReservationId, Role, RoleBudget, RolePolicy, ScopedQuotaBucketKey,
    UsageAttribution, UtcTimestamp,
};
use arma_engine::role_invoke::{
    FakeRoleAdapter, RoleAdapterFailure, RoleContext, RoleInvocation, RoleInvokeError, invoke_role,
};
use arma_store::{QuotaLedger, StateDirs, StoreError};
use serde_json::{Value, json};

const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(3);
const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);

struct LedgerFixture {
    _temp: tempfile::TempDir,
    billing: BillingIdentity,
    charges: Vec<QuotaCharge>,
    budget: QuotaBudgetId,
    ledger: QuotaLedger,
}

impl LedgerFixture {
    fn new(capacity: u64) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let billing = BillingIdentity {
            account_id: BillingAccountId::generate(),
            provider_id: ProviderId("upstream".into()),
        };
        let mut registry = dirs.open_user().unwrap();
        let mut ledger = dirs.open_quota_ledger().unwrap();
        let mut charges = Vec::new();
        for (name, unit) in [
            ("requests", EvidenceUnit::Requests),
            ("input", EvidenceUnit::InputTokens),
            ("output", EvidenceUnit::OutputTokens),
            ("money", EvidenceUnit::PicoUsd),
        ] {
            let bucket = ScopedQuotaBucketKey {
                scope: QuotaScope::SharedPool {
                    billing: billing.clone(),
                },
                bucket: name.into(),
            };
            registry
                .register_quota_bucket(&QuotaBucket {
                    key: bucket.clone(),
                    unit: unit.clone(),
                    reset: None,
                })
                .unwrap();
            ledger
                .set_capacity(
                    &bucket,
                    &Quantity {
                        amount: capacity,
                        unit: unit.clone(),
                    },
                    EXPIRY,
                )
                .unwrap();
            charges.push(QuotaCharge {
                bucket,
                quantity: Quantity { amount: 1, unit },
            });
        }
        let budget = QuotaBudgetId::generate();
        ledger
            .register_budget(QuotaBudget {
                id: budget,
                parent: None,
                scope: None,
                limits: Vec::new(),
            })
            .unwrap();
        Self {
            _temp: temp,
            billing,
            charges,
            budget,
            ledger,
        }
    }

    fn reservation(&self, route: ModelRoute, role: Option<Role>) -> QuotaReservation {
        QuotaReservation {
            id: ReservationId::generate(),
            project: ProjectId::generate(),
            attempt: AttemptId::generate(),
            round: 1,
            route,
            billing: self.billing.clone(),
            budget: self.budget,
            charges: self.charges.clone(),
            admission: QuotaAdmissionClass::Ordinary,
            attribution: UsageAttribution {
                role,
                ..UsageAttribution::default()
            },
        }
    }
}

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("configured".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
}

fn descriptor(route: ModelRoute, structured: bool) -> ModelDescriptor {
    ModelDescriptor {
        route,
        display_name: None,
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: structured.then(|| vec![Capability::StructuredOutput]),
        reasoning: None,
        prices: None,
        availability: Some(arma_domain::ModelAvailability::Listed),
        provenance: None,
    }
}

fn policy(role: Role, preferred: ModelRoute, fallback: Option<ModelRoute>) -> RolePolicy {
    RolePolicy {
        role,
        preferred_route: Some(preferred),
        reasoning_effort: Some(ReasoningEffort("low".into())),
        fallback_routes: fallback.into_iter().collect(),
        budget: RoleBudget::Inherit {},
    }
}

fn schema() -> Value {
    json!({
        "type": "object",
        "required": ["label"],
        "properties": {
            "label": { "type": "string" }
        }
    })
}

fn context() -> RoleContext {
    RoleContext {
        objective: "State the task objective only.".into(),
        schema: schema(),
    }
}

fn shape(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut fields = serde_json::Map::new();
            for (key, child) in map {
                fields.insert(key.clone(), shape(child));
            }
            Value::Object(fields)
        }
        Value::Array(items) => Value::Array(items.iter().map(shape).collect()),
        Value::String(_) => json!("string"),
        Value::Number(_) => json!("number"),
        Value::Bool(_) => json!("bool"),
        Value::Null => json!("null"),
    }
}

fn hold_conflicts(ledger: &mut QuotaLedger, reservation: &QuotaReservation) -> bool {
    let mut rival = reservation.clone();
    rival.attribution.role = Some(Role::Learner);
    matches!(ledger.reserve(rival, NOW), Err(StoreError::QuotaConflict))
}

#[test]
fn native_and_direct_fakes_return_the_same_output_shape() {
    let preferred = route("classifier");
    let other = route("reviewer");
    let body = r#"{"label":"ready"}"#;
    let mut cases = [
        (
            Role::Classifier,
            AdapterKind::NativeAgent,
            preferred.clone(),
        ),
        (Role::Reviewer, AdapterKind::DirectModel, other.clone()),
    ];
    let mut outputs = Vec::new();
    for (role, kind, selected) in &mut cases {
        let fixture = LedgerFixture::new(2);
        let mut adapter = FakeRoleAdapter::new(*kind, vec![Ok(body.into())]);
        let mut ledger_fixture = fixture;
        let policy = policy(*role, selected.clone(), None);
        let model = descriptor(selected.clone(), true);
        let reservation = ledger_fixture.reservation(selected.clone(), Some(*role));
        let output = invoke_role(
            &mut adapter,
            &mut ledger_fixture.ledger,
            RoleInvocation {
                policy: &policy,
                route: selected,
                descriptor: &model,
                context: context(),
                reservation,
                now: NOW,
            },
        )
        .unwrap();
        assert_eq!(adapter.calls.len(), 1);
        assert_eq!(adapter.calls[0].route, *selected);
        assert_eq!(adapter.calls[0].adapter, *kind);
        assert_eq!(adapter.calls[0].context.objective, context().objective);
        assert_eq!(adapter.calls[0].context.schema, schema());
        assert_eq!(adapter.calls[0].reasoning_effort.as_ref().unwrap().0, "low");
        assert_eq!(output.role, *role);
        assert_eq!(output.adapter, *kind);
        assert_eq!(output.route, *selected);
        assert_eq!(output.attempts, 1);
        outputs.push(output);
    }
    let encoded: Vec<Value> = outputs
        .iter()
        .map(|output| serde_json::to_value(output).unwrap())
        .collect();
    assert_eq!(shape(&encoded[0]), shape(&encoded[1]));
    let keys: Vec<BTreeSet<_>> = encoded
        .iter()
        .map(|value| value.as_object().unwrap().keys().cloned().collect())
        .collect();
    assert_eq!(keys[0], keys[1]);
    assert_eq!(outputs[0].payload, outputs[1].payload);
    assert_ne!(outputs[0].role, outputs[1].role);
    assert_ne!(outputs[0].adapter, outputs[1].adapter);
}

#[test]
fn invocation_uses_the_explicit_configured_route_only() {
    let preferred = route("preferred");
    let fallback = route("fallback");
    let outsider = route("ranked-elsewhere");
    let mut fixture = LedgerFixture::new(4);
    let policy = policy(Role::Executor, preferred.clone(), Some(fallback.clone()));
    let model = descriptor(fallback.clone(), true);
    let reservation = fixture.reservation(fallback.clone(), None);
    let mut adapter = FakeRoleAdapter::new(
        AdapterKind::DirectModel,
        vec![Ok(r#"{"label":"fallback"}"#.into())],
    );
    let output = invoke_role(
        &mut adapter,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &fallback,
            descriptor: &model,
            context: context(),
            reservation: reservation.clone(),
            now: NOW,
        },
    )
    .unwrap();
    assert_eq!(output.route, fallback);
    assert_eq!(adapter.calls[0].route, fallback);
    assert!(adapter.calls[0].reasoning_effort.is_none());
    assert_ne!(adapter.calls[0].route, preferred);
    assert!(hold_conflicts(&mut fixture.ledger, &reservation));

    let mut rejected = FakeRoleAdapter::new(AdapterKind::NativeAgent, vec![Ok("{}".into())]);
    let outside_model = descriptor(outsider.clone(), true);
    let outside_hold = fixture.reservation(outsider.clone(), None);
    let error = invoke_role(
        &mut rejected,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &outsider,
            descriptor: &outside_model,
            context: context(),
            reservation: outside_hold.clone(),
            now: NOW,
        },
    )
    .unwrap_err();
    assert!(matches!(error, RoleInvokeError::RouteNotConfigured));
    assert!(rejected.calls.is_empty());
    assert!(!hold_conflicts(&mut fixture.ledger, &outside_hold));

    let mut ineligible = FakeRoleAdapter::new(AdapterKind::NativeAgent, vec![Ok("{}".into())]);
    let bare = descriptor(preferred.clone(), false);
    let bare_hold = fixture.reservation(preferred.clone(), None);
    let error = invoke_role(
        &mut ineligible,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &preferred,
            descriptor: &bare,
            context: context(),
            reservation: bare_hold.clone(),
            now: NOW,
        },
    )
    .unwrap_err();
    assert!(matches!(error, RoleInvokeError::IneligibleRoute));
    assert!(ineligible.calls.is_empty());
    assert!(!hold_conflicts(&mut fixture.ledger, &bare_hold));
}

#[test]
fn quota_is_reserved_before_the_call_and_settled_after() {
    let selected = route("executor");
    let mut fixture = LedgerFixture::new(1);
    let policy = policy(Role::Executor, selected.clone(), None);
    let model = descriptor(selected.clone(), true);
    let reservation = fixture.reservation(selected.clone(), Some(Role::Executor));
    let mut adapter = FakeRoleAdapter::new(
        AdapterKind::NativeAgent,
        vec![Ok(r#"{"label":"spent"}"#.into())],
    );
    invoke_role(
        &mut adapter,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            context: context(),
            reservation: reservation.clone(),
            now: NOW,
        },
    )
    .unwrap();
    assert!(hold_conflicts(&mut fixture.ledger, &reservation));
    let mut another = reservation.clone();
    another.id = ReservationId::generate();
    another.attempt = AttemptId::generate();
    assert!(matches!(
        fixture.ledger.reserve(another, NOW),
        Err(StoreError::QuotaUnavailable)
    ));

    let mut released = LedgerFixture::new(1);
    let reservation = released.reservation(selected.clone(), None);
    let mut adapter = FakeRoleAdapter::new(
        AdapterKind::DirectModel,
        vec![Err(RoleAdapterFailure::Failed)],
    );
    let error = invoke_role(
        &mut adapter,
        &mut released.ledger,
        RoleInvocation {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            context: context(),
            reservation: reservation.clone(),
            now: NOW,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        RoleInvokeError::Adapter(RoleAdapterFailure::Failed)
    ));
    assert_eq!(adapter.calls.len(), 1);
    let mut again = reservation;
    again.id = ReservationId::generate();
    again.attempt = AttemptId::generate();
    released.ledger.reserve(again, NOW).unwrap();
}

#[test]
fn malformed_output_retries_once_then_escalates() {
    let selected = route("classifier");
    let mut fixture = LedgerFixture::new(2);
    let policy = policy(Role::Classifier, selected.clone(), None);
    let model = descriptor(selected.clone(), true);
    let reservation = fixture.reservation(selected.clone(), Some(Role::Classifier));
    let mut adapter = FakeRoleAdapter::new(
        AdapterKind::DirectModel,
        vec![
            Ok("not-json".into()),
            Ok(r#"{"label":"ready","extra":true}"#.into()),
        ],
    );
    let error = invoke_role(
        &mut adapter,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            context: context(),
            reservation: reservation.clone(),
            now: NOW,
        },
    )
    .unwrap_err();
    assert!(matches!(error, RoleInvokeError::Escalated { attempts: 2 }));
    assert_eq!(adapter.calls.len(), 2);
    assert_eq!(adapter.calls[0].attempt, 1);
    assert_eq!(adapter.calls[1].attempt, 2);
    assert_eq!(adapter.calls[0].context, adapter.calls[1].context);
    assert!(hold_conflicts(&mut fixture.ledger, &reservation));
    let mut third = reservation.clone();
    third.id = ReservationId::generate();
    third.attempt = AttemptId::generate();
    third.round = 3;
    assert!(matches!(
        fixture.ledger.reserve(third, NOW),
        Err(StoreError::QuotaUnavailable)
    ));

    let mut recovered = LedgerFixture::new(2);
    let reservation = recovered.reservation(selected.clone(), None);
    let mut adapter = FakeRoleAdapter::new(
        AdapterKind::NativeAgent,
        vec![Ok("[]".into()), Ok(r#"{"label":"recovered"}"#.into())],
    );
    let output = invoke_role(
        &mut adapter,
        &mut recovered.ledger,
        RoleInvocation {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            context: context(),
            reservation,
            now: NOW,
        },
    )
    .unwrap();
    assert_eq!(output.attempts, 2);
    assert_eq!(output.payload, json!({"label": "recovered"}));
    assert_eq!(adapter.calls.len(), 2);
}

#[test]
fn reservation_must_match_the_selected_route_and_role() {
    let selected = route("lead");
    let other = route("other");
    let mut fixture = LedgerFixture::new(2);
    let policy = policy(Role::Lead, selected.clone(), None);
    let model = descriptor(selected.clone(), true);
    let mut adapter = FakeRoleAdapter::new(AdapterKind::NativeAgent, vec![Ok("{}".into())]);
    let mismatched = fixture.reservation(other, Some(Role::Lead));
    let error = invoke_role(
        &mut adapter,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            context: context(),
            reservation: mismatched,
            now: NOW,
        },
    )
    .unwrap_err();
    assert!(matches!(error, RoleInvokeError::ReservationRoute));
    assert!(adapter.calls.is_empty());

    let mut adapter = FakeRoleAdapter::new(AdapterKind::DirectModel, vec![Ok("{}".into())]);
    let wrong_role = fixture.reservation(selected.clone(), Some(Role::Reviewer));
    let error = invoke_role(
        &mut adapter,
        &mut fixture.ledger,
        RoleInvocation {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            context: context(),
            reservation: wrong_role,
            now: NOW,
        },
    )
    .unwrap_err();
    assert!(matches!(error, RoleInvokeError::ReservationRole));
    assert!(adapter.calls.is_empty());
}
