//! P12.06: the requirements planner runs through role invocation.
//! Gold prompts keep the user request. Contradictions are retried once, then
//! escalated, and are not rewritten into a clean contract.

use std::{fs, path::Path};

use arma_domain::{
    AdapterKind, AttemptId, BillingAccountId, BillingIdentity, Capability, Confidence,
    EvidenceUnit, ModelDescriptor, ModelId, ModelRoute, ProjectId, ProviderAccountId, ProviderId,
    Quantity, QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetId, QuotaCharge,
    QuotaReservation, QuotaScope, ReasoningEffort, ReservationId, Role, RoleBudget, RolePolicy,
    ScopedQuotaBucketKey, UsageAttribution, UtcTimestamp,
};
use arma_engine::{
    requirements::{FormulateError, FormulateRequirements, formulate_requirements},
    role_invoke::{FakeRoleAdapter, RoleAdapterFailure, RoleAdapterRequest, RoleInvokeError},
};
use arma_intelligence::{
    Ambiguity, ClassifyDisposition, Complexity, DecompositionPotential, RequirementsContract,
    RequirementsError, RequirementsRequest, RiskLevel, TaskProfile, TaskType, Uncertainty,
    requirements_objective, requirements_output_schema,
};
use arma_store::{QuotaLedger, StateDirs};
use serde::Deserialize;
use serde_json::Value;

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

    fn reservation(&self, route: ModelRoute) -> QuotaReservation {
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
                role: Some(Role::RequirementsPlanner),
                ..UsageAttribution::default()
            },
        }
    }
}

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("configured".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("requirements".into()),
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

fn policy(role: Role, preferred: ModelRoute) -> RolePolicy {
    RolePolicy {
        role,
        preferred_route: Some(preferred),
        reasoning_effort: Some(ReasoningEffort("low".into())),
        fallback_routes: Vec::new(),
        budget: RoleBudget::Inherit {},
    }
}

fn feature_profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Moderate,
        risk: RiskLevel::Low,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Sequential,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["classifier-only".into()],
    }
}

fn request_for(text: &str, with_profile: bool) -> RequirementsRequest {
    RequirementsRequest {
        objective: text.to_owned(),
        profile: with_profile.then(feature_profile),
    }
}

struct Ran {
    result: Result<RequirementsContract, FormulateError>,
    calls: Vec<RoleAdapterRequest>,
}

fn run(
    kind: AdapterKind,
    role: Role,
    script: Vec<Result<String, RoleAdapterFailure>>,
    request: &RequirementsRequest,
    structured: bool,
) -> Ran {
    let selected = route();
    let mut fixture = LedgerFixture::new(4);
    let mut adapter = FakeRoleAdapter::new(kind, script);
    let policy = policy(role, selected.clone());
    let model = descriptor(selected.clone(), structured);
    let reservation = fixture.reservation(selected.clone());
    let result = formulate_requirements(
        &mut adapter,
        &mut fixture.ledger,
        FormulateRequirements {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            request,
            reservation,
            now: NOW,
        },
    );
    Ran {
        result,
        calls: adapter.calls,
    }
}

fn script_body(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => serde_json::to_string(other).unwrap(),
    }
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/requirements/gold.json")
        .canonicalize()
        .unwrap()
}

#[derive(Debug, Deserialize)]
struct GoldFile {
    prompts: Vec<PromptCase>,
    contradictions: Vec<ContradictionCase>,
}

#[derive(Debug, Deserialize)]
struct PromptCase {
    id: String,
    request: String,
    with_profile: bool,
    body: Value,
}

#[derive(Debug, Deserialize)]
struct ContradictionCase {
    id: String,
    request: String,
    with_profile: bool,
    outcome: String,
    bodies: Vec<Value>,
}

fn assert_minimal_context(calls: &[RoleAdapterRequest], request: &RequirementsRequest) {
    assert!(!calls.is_empty());
    let objective = &calls[0].context.objective;
    assert_eq!(objective, &requirements_objective(request));
    assert_eq!(calls[0].context.schema, requirements_output_schema());
    assert_eq!(calls[0].role, Role::RequirementsPlanner);
    assert_eq!(
        calls[0]
            .reasoning_effort
            .as_ref()
            .map(|effort| effort.0.as_str()),
        Some("low")
    );
    assert!(!objective.contains("transcript"));
    let rest = objective.split_once("User request:\n").unwrap().1;
    assert!(rest.starts_with(&request.objective));
    if request.profile.is_some() {
        assert!(rest.contains("\nTask profile (not a user fact):\n"));
        assert!(rest.contains("type=feature"));
        assert!(!rest.contains("classifier-only"));
    } else {
        assert_eq!(rest, request.objective);
    }
    assert!(
        calls
            .iter()
            .all(|call| call.context.objective == *objective)
    );
}

fn assert_contract(contract: &RequirementsContract, request: &str) {
    assert_eq!(contract.original_request, request);
    assert!(contract.assumptions_stay_out_of_constraints());
    assert!(!contract.user_intent.trim().is_empty());
    assert!(!contract.must.is_empty());
    assert!(!contract.scenarios.is_empty());
}

#[test]
fn gold_prompts_and_contradictions_go_through_the_requirements_role() {
    let gold: GoldFile = serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap();
    let schema = requirements_output_schema();
    let validator = jsonschema::options().build(&schema).unwrap();
    let kinds = [AdapterKind::NativeAgent, AdapterKind::DirectModel];

    for case in &gold.prompts {
        assert!(
            validator.validate(&case.body).is_ok(),
            "{} failed the requirements schema",
            case.id
        );
        let request = request_for(&case.request, case.with_profile);
        let mut seen = None;
        for kind in kinds {
            let ran = run(
                kind,
                Role::RequirementsPlanner,
                vec![Ok(script_body(&case.body))],
                &request,
                true,
            );
            assert_minimal_context(&ran.calls, &request);
            assert_eq!(ran.calls.len(), 1, "{}", case.id);
            let contract = ran
                .result
                .unwrap_or_else(|error| panic!("{}: {error}", case.id));
            assert_contract(&contract, &case.request);
            if case.with_profile {
                assert!(!contract.original_request.contains("Task profile"));
                assert!(!contract.original_request.contains("type=feature"));
            }
            match case.id.as_str() {
                "ambiguous-delete" => assert!(
                    contract
                        .assumptions
                        .iter()
                        .any(|item| item.statement == "Old means files older than 30 days.")
                        && contract
                            .user_constraints()
                            .all(|item| !item.statement.contains("30 days"))
                ),
                "whitespace-typo" => assert!(contract.original_request.contains('\n')),
                "mechanical-rename" => assert!(contract.assumptions.is_empty()),
                "migration-holds" => assert!(
                    contract
                        .assumptions
                        .iter()
                        .any(|item| item.statement.contains("SQLite"))
                        && contract
                            .user_constraints()
                            .all(|item| !item.statement.contains("SQLite"))
                ),
                _ => {}
            }
            if let Some(previous) = &seen {
                assert_eq!(previous, &contract, "{}", case.id);
            } else {
                seen = Some(contract);
            }
        }
    }

    for case in &gold.contradictions {
        let request = request_for(&case.request, case.with_profile);
        match case.outcome.as_str() {
            "original_request" | "assumption_promoted" | "duplicate_id" => {
                for body in &case.bodies {
                    let value: Value = serde_json::from_str(&script_body(body)).unwrap();
                    assert!(
                        validator.validate(&value).is_ok(),
                        "{} is a schema-valid contradiction",
                        case.id
                    );
                }
            }
            "incomplete" | "malformed" => {
                for body in &case.bodies {
                    match serde_json::from_str::<Value>(&script_body(body)) {
                        Ok(value) => assert!(
                            validator.validate(&value).is_err(),
                            "{} should fail the schema",
                            case.id
                        ),
                        Err(_) => assert_eq!(case.outcome, "malformed"),
                    }
                }
            }
            "accepted" => {
                let last: Value =
                    serde_json::from_str(&script_body(case.bodies.last().unwrap())).unwrap();
                assert!(validator.validate(&last).is_ok(), "{}", case.id);
            }
            other => panic!("{} has unknown outcome {other}", case.id),
        }
        for kind in kinds {
            let script = case
                .bodies
                .iter()
                .map(|body| Ok(script_body(body)))
                .collect();
            let ran = run(kind, Role::RequirementsPlanner, script, &request, true);
            assert_minimal_context(&ran.calls, &request);
            match case.outcome.as_str() {
                "accepted" => {
                    assert_eq!(ran.calls.len(), 2, "{}", case.id);
                    let contract = ran
                        .result
                        .unwrap_or_else(|error| panic!("{}: {error}", case.id));
                    assert_contract(&contract, &case.request);
                    if case.with_profile {
                        assert!(!contract.original_request.contains("Task profile"));
                    }
                }
                "original_request" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: RequirementsError::OriginalRequest,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "assumption_promoted" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: RequirementsError::AssumptionPromoted,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "duplicate_id" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: RequirementsError::DuplicateId,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "incomplete" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: RequirementsError::Incomplete,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "malformed" => match ran.result {
                    Err(FormulateError::Invoke(RoleInvokeError::Escalated { attempts: 2 })) => {
                        assert_eq!(ran.calls.len(), 2);
                    }
                    other => panic!("{}: {other:?}", case.id),
                },
                other => panic!("{other}"),
            }
        }
    }
}

#[test]
fn wrong_role_empty_request_and_ineligible_route_do_not_invent_a_contract() {
    let request = request_for(
        "Rename the local variable count to total in src/lib.rs.",
        false,
    );
    let ran = run(
        AdapterKind::DirectModel,
        Role::Executor,
        vec![Ok("{}".into())],
        &request,
        true,
    );
    assert!(ran.calls.is_empty());
    assert!(matches!(ran.result, Err(FormulateError::Role)));

    let empty = request_for("", false);
    let ran = run(
        AdapterKind::DirectModel,
        Role::RequirementsPlanner,
        vec![Ok("{}".into())],
        &empty,
        true,
    );
    assert!(ran.calls.is_empty());
    assert!(matches!(ran.result, Err(FormulateError::EmptyRequest)));

    let ran = run(
        AdapterKind::NativeAgent,
        Role::RequirementsPlanner,
        vec![Ok("{}".into())],
        &request,
        false,
    );
    assert!(ran.calls.is_empty());
    assert!(matches!(
        ran.result,
        Err(FormulateError::Invoke(RoleInvokeError::IneligibleRoute))
    ));
}
