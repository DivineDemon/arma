//! P12.07: the acceptance planner runs through role invocation.
//! Gold contracts stay linked to requirement ids. Rejected criteria are
//! retried once, then escalated, and are not rewritten into a clean contract.

use std::{collections::BTreeMap, fs, path::Path};

use arma_domain::{
    AdapterKind, AttemptId, BillingAccountId, BillingIdentity, Capability, EvidenceUnit,
    ModelDescriptor, ModelId, ModelRoute, ProjectId, ProviderAccountId, ProviderId, Quantity,
    QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetId, QuotaCharge, QuotaReservation,
    QuotaScope, ReasoningEffort, ReservationId, Role, RoleBudget, RolePolicy, ScopedQuotaBucketKey,
    UsageAttribution, UtcTimestamp,
};
use arma_engine::{
    acceptance::{FormulateAcceptance, FormulateError, formulate_acceptance},
    role_invoke::{FakeRoleAdapter, RoleAdapterFailure, RoleAdapterRequest, RoleInvokeError},
};
use arma_intelligence::{
    AcceptanceContract, AcceptanceError, NegativeKind, RequirementsContract, acceptance_objective,
    acceptance_output_schema,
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
                role: Some(Role::AcceptancePlanner),
                ..UsageAttribution::default()
            },
        }
    }
}

fn route() -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("configured".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("acceptance".into()),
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

struct Ran {
    result: Result<AcceptanceContract, FormulateError>,
    calls: Vec<RoleAdapterRequest>,
}

fn run(
    kind: AdapterKind,
    role: Role,
    script: Vec<Result<String, RoleAdapterFailure>>,
    requirements: &RequirementsContract,
    structured: bool,
) -> Ran {
    let selected = route();
    let mut fixture = LedgerFixture::new(4);
    let mut adapter = FakeRoleAdapter::new(kind, script);
    let policy = policy(role, selected.clone());
    let model = descriptor(selected.clone(), structured);
    let reservation = fixture.reservation(selected.clone());
    let result = formulate_acceptance(
        &mut adapter,
        &mut fixture.ledger,
        FormulateAcceptance {
            policy: &policy,
            route: &selected,
            descriptor: &model,
            requirements,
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
        .join("../../tests/fixtures/acceptance/gold.json")
        .canonicalize()
        .unwrap()
}

#[derive(Debug, Deserialize)]
struct GoldFile {
    catalog: BTreeMap<String, RequirementsContract>,
    prompts: Vec<PromptCase>,
    rejections: Vec<RejectionCase>,
}

#[derive(Debug, Deserialize)]
struct PromptCase {
    id: String,
    requirements: String,
    body: Value,
}

#[derive(Debug, Deserialize)]
struct RejectionCase {
    id: String,
    requirements: String,
    outcome: String,
    bodies: Vec<Value>,
}

fn assert_minimal_context(calls: &[RoleAdapterRequest], requirements: &RequirementsContract) {
    assert!(!calls.is_empty());
    let objective = &calls[0].context.objective;
    assert_eq!(objective, &acceptance_objective(requirements));
    assert_eq!(calls[0].context.schema, acceptance_output_schema());
    assert_eq!(calls[0].role, Role::AcceptancePlanner);
    assert_eq!(
        calls[0]
            .reasoning_effort
            .as_ref()
            .map(|effort| effort.0.as_str()),
        Some("low")
    );
    for marker in [
        "transcript",
        "FULL_REQUEST_MARKER",
        "USER_INTENT_MARKER",
        "OUT_OF_SCOPE_MARKER",
        "ASSUMPTION_MARKER",
        "DEPENDENCY_MARKER",
    ] {
        assert!(!objective.contains(marker), "{marker}");
    }
    assert!(
        calls
            .iter()
            .all(|call| call.context.objective == *objective)
    );
}

fn assert_contract(contract: &AcceptanceContract, requirements: &RequirementsContract) {
    let links: std::collections::BTreeSet<&str> =
        requirements.acceptance_requirement_ids().collect();
    assert!(!contract.criteria.is_empty());
    for criterion in &contract.criteria {
        assert!(links.contains(criterion.requirement_id.as_str()));
        assert!(contract.negative_cases.iter().any(|item| {
            item.kind == NegativeKind::FailedCondition && item.criterion_id == criterion.id
        }));
    }
    for security_id in requirements.security_requirement_ids() {
        assert!(contract.negative_cases.iter().any(|item| {
            item.kind == NegativeKind::Security
                && contract.criteria.iter().any(|criterion| {
                    criterion.id == item.criterion_id && criterion.requirement_id == security_id
                })
        }));
    }
}

#[test]
fn gold_prompts_and_rejections_go_through_the_acceptance_role() {
    let gold: GoldFile = serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap();
    let schema = acceptance_output_schema();
    let validator = jsonschema::options().build(&schema).unwrap();
    let kinds = [AdapterKind::NativeAgent, AdapterKind::DirectModel];

    for case in &gold.prompts {
        assert!(
            validator.validate(&case.body).is_ok(),
            "{} failed the acceptance schema",
            case.id
        );
        let requirements = &gold.catalog[&case.requirements];
        let mut seen = None;
        for kind in kinds {
            let ran = run(
                kind,
                Role::AcceptancePlanner,
                vec![Ok(script_body(&case.body))],
                requirements,
                true,
            );
            assert_minimal_context(&ran.calls, requirements);
            assert_eq!(ran.calls.len(), 1, "{}", case.id);
            let contract = ran
                .result
                .unwrap_or_else(|error| panic!("{}: {error}", case.id));
            assert_contract(&contract, requirements);
            match case.id.as_str() {
                "export-command" => assert!(
                    contract
                        .negative_cases
                        .iter()
                        .all(|item| item.kind == NegativeKind::FailedCondition)
                ),
                "bounded-latency" => {
                    assert!(contract.criteria[0].outcome.contains("should be fast"));
                    assert!(contract.criteria[0].outcome.contains("200"));
                }
                "auth-token" => assert!(
                    contract
                        .negative_cases
                        .iter()
                        .any(|item| item.kind == NegativeKind::Security)
                ),
                "preserve-should" | "operability-path" => {}
                other => panic!("unexpected prompt {other}"),
            }
            if let Some(previous) = &seen {
                assert_eq!(previous, &contract, "{}", case.id);
            } else {
                seen = Some(contract);
            }
        }
    }

    for case in &gold.rejections {
        let requirements = &gold.catalog[&case.requirements];
        match case.outcome.as_str() {
            "unverifiable"
            | "unknown_requirement"
            | "missing_link"
            | "missing_failed_condition"
            | "missing_security_negative"
            | "duplicate_id"
            | "unknown_criterion"
            | "accepted" => {
                for body in &case.bodies {
                    let value: Value = serde_json::from_str(&script_body(body)).unwrap();
                    assert!(
                        validator.validate(&value).is_ok(),
                        "{} is a schema-valid rejection",
                        case.id
                    );
                }
            }
            "incomplete" => {
                for body in &case.bodies {
                    let value: Value = serde_json::from_str(&script_body(body)).unwrap();
                    assert!(
                        validator.validate(&value).is_err(),
                        "{} should fail the schema",
                        case.id
                    );
                }
            }
            "malformed" => {
                for body in &case.bodies {
                    if let Ok(value) = serde_json::from_str::<Value>(&script_body(body)) {
                        assert!(
                            validator.validate(&value).is_err(),
                            "{} should fail the schema",
                            case.id
                        );
                    }
                }
            }
            other => panic!("{} has unknown outcome {other}", case.id),
        }
        for kind in kinds {
            let script = case
                .bodies
                .iter()
                .map(|body| Ok(script_body(body)))
                .collect();
            let ran = run(kind, Role::AcceptancePlanner, script, requirements, true);
            assert_minimal_context(&ran.calls, requirements);
            match case.outcome.as_str() {
                "accepted" => {
                    assert_eq!(ran.calls.len(), 2, "{}", case.id);
                    let contract = ran
                        .result
                        .unwrap_or_else(|error| panic!("{}: {error}", case.id));
                    assert_contract(&contract, requirements);
                    assert!(
                        contract
                            .criteria
                            .iter()
                            .all(|item| !item.outcome.contains("works well"))
                    );
                }
                "unverifiable" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::Unverifiable,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "unknown_requirement" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::UnknownRequirement,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "missing_link" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::MissingLink,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "missing_failed_condition" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::MissingFailedCondition,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "missing_security_negative" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::MissingSecurityNegative,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "duplicate_id" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::DuplicateId,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "unknown_criterion" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::UnknownCriterion,
                    }) => assert_eq!(ran.calls.len(), 2),
                    other => panic!("{}: {other:?}", case.id),
                },
                "incomplete" => match ran.result {
                    Err(FormulateError::Escalated {
                        attempts: 2,
                        reason: AcceptanceError::Incomplete,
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
fn wrong_role_empty_requirements_and_ineligible_route_do_not_invent_a_contract() {
    let gold: GoldFile = serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap();
    let requirements = gold.catalog.get("export").unwrap();
    let ran = run(
        AdapterKind::DirectModel,
        Role::Executor,
        vec![Ok("{}".into())],
        requirements,
        true,
    );
    assert!(ran.calls.is_empty());
    assert!(matches!(ran.result, Err(FormulateError::Role)));

    let mut empty = requirements.clone();
    empty.must.clear();
    empty.should.clear();
    empty.scenarios.clear();
    empty.nonfunctional.clear();
    let ran = run(
        AdapterKind::DirectModel,
        Role::AcceptancePlanner,
        vec![Ok("{}".into())],
        &empty,
        true,
    );
    assert!(ran.calls.is_empty());
    assert!(matches!(ran.result, Err(FormulateError::EmptyRequirements)));

    let ran = run(
        AdapterKind::NativeAgent,
        Role::AcceptancePlanner,
        vec![Ok("{}".into())],
        requirements,
        false,
    );
    assert!(ran.calls.is_empty());
    assert!(matches!(
        ran.result,
        Err(FormulateError::Invoke(RoleInvokeError::IneligibleRoute))
    ));
}
