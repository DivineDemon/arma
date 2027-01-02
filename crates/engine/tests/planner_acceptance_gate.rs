//! P12.12: GATE P12 planner/acceptance audit.
//!
//! One offline suite runs representative prompts (trivial fix, feature,
//! migration, architecture, ambiguous irreversible), proves independently
//! configured planning roles, and bounds role-invocation overhead. Fake
//! adapters only; no network or live inference.

use std::{fs, num::NonZeroU64, path::Path};

use arma_domain::{
    AdapterKind, AttemptId, BillingAccountId, BillingIdentity, Capability, Config, ConfigLayer,
    EvidenceUnit, ModelDescriptor, ModelRoute, ProjectId, ProviderId, Quantity,
    QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetId, QuotaCharge, QuotaReservation,
    QuotaScope, ReasoningEffort, ReservationId, Role, RoleBudget, RolePolicy, ScopedQuotaBucketKey,
    UsageAttribution, UtcTimestamp,
};
use arma_engine::{
    plan::{PlanTask, PlanningPath, RolePlanningContext, plan_task},
    role_invoke::FakeRoleAdapter,
};
use arma_intelligence::{
    AMBIGUOUS_DELETION_REASON, AcceptanceContract, IRREVERSIBLE_GATE_REASON, PreflightInput,
    RepoSnapshotSummary, RequirementsContract, TaskType, UncertaintyDisposition, UncertaintyInput,
    accept_acceptance, accept_requirements, resolve_uncertainty, validate_plan,
};
use arma_store::{QuotaLedger, StateDirs};
use serde::Deserialize;
use serde_json::{Value, json};

const NOW: UtcTimestamp = UtcTimestamp::from_unix_millis(3);
const EXPIRY: UtcTimestamp = UtcTimestamp::from_unix_millis(i64::MAX);
const REQ_ACCOUNT: &str = "00000000-0000-4000-8000-000000000011";
const ACC_ACCOUNT: &str = "00000000-0000-4000-8000-000000000022";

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

    fn reservation(&self, route: ModelRoute, role: Role) -> QuotaReservation {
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
                role: Some(role),
                ..UsageAttribution::default()
            },
        }
    }
}

#[derive(Debug, Deserialize)]
struct GoldFile {
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    kind: String,
    objective: String,
    repo: GoldRepo,
    #[serde(default)]
    requirements: Option<RequirementsContract>,
    #[serde(default)]
    acceptance: Option<AcceptanceContract>,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
struct GoldRepo {
    file_count: u64,
    total_bytes: u64,
    dirty_file_count: u64,
    paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Expect {
    path: String,
    role_invocations: u32,
    task_type: TaskType,
    uncertainty: String,
    #[serde(default)]
    block_reason: Option<String>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/plan_gate/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn input(objective: &str, repo: &GoldRepo) -> PreflightInput {
    PreflightInput {
        objective: objective.into(),
        repo: RepoSnapshotSummary {
            file_count: repo.file_count,
            total_bytes: repo.total_bytes,
            dirty_file_count: repo.dirty_file_count,
            paths: repo.paths.clone(),
        },
        available_skills: vec![],
        available_tools: vec![],
    }
}

fn layer(value: Value) -> ConfigLayer {
    serde_json::from_value(value).unwrap()
}

fn route_value(provider: &str, account: &str, model: &str) -> Value {
    json!({
        "provider_id": provider,
        "account_id": account,
        "model_id": model,
    })
}

fn catalog_model(route: &Value, offered: &[&str]) -> ModelDescriptor {
    serde_json::from_value(json!({
        "route": route,
        "capabilities": ["structured_output"],
        "reasoning": {"offered": offered},
    }))
    .unwrap()
}

fn descriptor(selected: ModelRoute) -> ModelDescriptor {
    ModelDescriptor {
        route: selected,
        display_name: None,
        context_window_tokens: None,
        max_output_tokens: None,
        input_modalities: None,
        output_modalities: None,
        capabilities: Some(vec![Capability::StructuredOutput]),
        reasoning: None,
        prices: None,
        availability: Some(arma_domain::ModelAvailability::Listed),
        provenance: None,
    }
}

fn body(value: &Value) -> String {
    serde_json::to_string(value).unwrap()
}

fn independent_planning_config() -> (Config, ModelRoute, ModelRoute) {
    let req = route_value("alpha", REQ_ACCOUNT, "alpha/planner");
    let acc = route_value("beta", ACC_ACCOUNT, "beta/acceptance");
    let catalog = [
        catalog_model(&req, &["low", "medium"]),
        catalog_model(&acc, &["high"]),
    ];
    let config = Config::resolve(
        [layer(json!({
            "spend": {
                "mode": "capped",
                "task_pico_usd": 100,
                "utc_day_pico_usd": 1_000,
                "utc_month_per_account_pico_usd": 1_000
            },
            "roles": [
                {
                    "role": "requirements_planner",
                    "preferred_route": req,
                    "reasoning_effort": "medium",
                    "budget": {"mode": "capped", "pico_usd": 40},
                    "fallback_routes": [acc.clone()]
                },
                {
                    "role": "acceptance_planner",
                    "preferred_route": acc,
                    "reasoning_effort": "high",
                    "budget": {"mode": "capped", "pico_usd": 25},
                    "fallback_routes": []
                }
            ]
        }))],
        &catalog,
    )
    .unwrap();
    let requirements = config
        .roles
        .iter()
        .find(|policy| policy.role == Role::RequirementsPlanner)
        .expect("requirements role")
        .clone();
    let acceptance = config
        .roles
        .iter()
        .find(|policy| policy.role == Role::AcceptancePlanner)
        .expect("acceptance role")
        .clone();
    let req_route = requirements.preferred_route.clone().unwrap();
    let acc_route = acceptance.preferred_route.clone().unwrap();
    assert_ne!(req_route, acc_route);
    assert_eq!(req_route.provider_id.0, "alpha");
    assert_eq!(acc_route.provider_id.0, "beta");
    assert_eq!(requirements.reasoning_effort.as_ref().unwrap().0, "medium");
    assert_eq!(acceptance.reasoning_effort.as_ref().unwrap().0, "high");
    assert_eq!(
        requirements.budget,
        RoleBudget::Capped {
            pico_usd: NonZeroU64::new(40).unwrap()
        }
    );
    assert_eq!(
        acceptance.budget,
        RoleBudget::Capped {
            pico_usd: NonZeroU64::new(25).unwrap()
        }
    );
    assert_eq!(requirements.effective_pico_usd(config.spend).unwrap(), 40);
    assert_eq!(acceptance.effective_pico_usd(config.spend).unwrap(), 25);
    (config, req_route, acc_route)
}

fn policy_for(config: &Config, role: Role) -> RolePolicy {
    config
        .roles
        .iter()
        .find(|policy| policy.role == role)
        .cloned()
        .unwrap_or_else(|| panic!("missing role {role:?}"))
}

#[test]
fn planner_acceptance_gate_covers_representative_prompts() {
    let gold = load();
    assert_eq!(
        gold.cases.len(),
        5,
        "gate needs all five representative prompts"
    );
    let kinds: Vec<&str> = gold.cases.iter().map(|case| case.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "trivial_fix",
            "feature",
            "migration",
            "architecture",
            "ambiguous_irreversible"
        ]
    );

    let (config, req_route, acc_route) = independent_planning_config();
    let req_policy = policy_for(&config, Role::RequirementsPlanner);
    let acc_policy = policy_for(&config, Role::AcceptancePlanner);
    let req_model = descriptor(req_route.clone());
    let acc_model = descriptor(acc_route.clone());

    let mut total_role_invocations = 0u32;
    let mut max_role_invocations = 0u32;

    for case in &gold.cases {
        let preflight_input = input(&case.objective, &case.repo);
        let mut fixture = LedgerFixture::new(16);
        let script = match case.expect.path.as_str() {
            "fast_path" => Vec::new(),
            "role_planning" => {
                let requirements = case
                    .requirements
                    .as_ref()
                    .unwrap_or_else(|| panic!("{} missing requirements", case.id));
                let acceptance = case
                    .acceptance
                    .as_ref()
                    .unwrap_or_else(|| panic!("{} missing acceptance", case.id));
                vec![
                    Ok(body(&serde_json::to_value(requirements).unwrap())),
                    Ok(body(&serde_json::to_value(acceptance).unwrap())),
                ]
            }
            other => panic!("{} unknown path {other}", case.id),
        };
        let mut adapter = FakeRoleAdapter::new(AdapterKind::NativeAgent, script);
        let roles = if case.expect.path == "role_planning" {
            Some(RolePlanningContext {
                requirements_policy: &req_policy,
                acceptance_policy: &acc_policy,
                requirements_route: &req_route,
                acceptance_route: &acc_route,
                requirements_descriptor: &req_model,
                acceptance_descriptor: &acc_model,
                requirements_reservation: fixture
                    .reservation(req_route.clone(), Role::RequirementsPlanner),
                acceptance_reservation: fixture
                    .reservation(acc_route.clone(), Role::AcceptancePlanner),
                now: NOW,
            })
        } else {
            None
        };
        let result = plan_task(
            &mut adapter,
            &mut fixture.ledger,
            PlanTask {
                input: &preflight_input,
                roles,
            },
        )
        .unwrap_or_else(|error| panic!("{}: {error}", case.id));

        let expected_path = match case.expect.path.as_str() {
            "fast_path" => PlanningPath::FastPath,
            "role_planning" => PlanningPath::RolePlanning,
            _ => unreachable!(),
        };
        assert_eq!(result.evidence.path, expected_path, "{}", case.id);
        assert_eq!(
            result.evidence.role_invocations, case.expect.role_invocations,
            "{} role invocations",
            case.id
        );
        assert_eq!(
            result.profile.task_type, case.expect.task_type,
            "{} task type",
            case.id
        );
        assert_eq!(
            result.requirements.original_request, case.objective,
            "{} frozen objective",
            case.id
        );

        let requirements_body = serde_json::to_value(&result.requirements).unwrap();
        accept_requirements(&case.objective, &requirements_body)
            .unwrap_or_else(|error| panic!("{} requirements: {error}", case.id));
        let acceptance_body = serde_json::to_value(&result.acceptance).unwrap();
        accept_acceptance(&result.requirements, &acceptance_body)
            .unwrap_or_else(|error| panic!("{} acceptance: {error}", case.id));
        validate_plan(&result.requirements, &result.acceptance, None, None)
            .unwrap_or_else(|error| panic!("{} validate: {error:?}", case.id));

        match case.expect.path.as_str() {
            "fast_path" => {
                assert!(adapter.calls.is_empty(), "{} must not call roles", case.id);
                assert!(result.evidence.roles_invoked.is_empty(), "{}", case.id);
            }
            "role_planning" => {
                assert_eq!(adapter.calls.len(), 2, "{}", case.id);
                assert_eq!(adapter.calls[0].role, Role::RequirementsPlanner);
                assert_eq!(adapter.calls[1].role, Role::AcceptancePlanner);
                assert_eq!(adapter.calls[0].route, req_route);
                assert_eq!(adapter.calls[1].route, acc_route);
                assert_eq!(
                    adapter.calls[0].reasoning_effort,
                    Some(ReasoningEffort("medium".into()))
                );
                assert_eq!(
                    adapter.calls[1].reasoning_effort,
                    Some(ReasoningEffort("high".into()))
                );
                assert_eq!(
                    result.evidence.roles_invoked,
                    vec![Role::RequirementsPlanner, Role::AcceptancePlanner]
                );
                assert_eq!(
                    result.requirements,
                    *case.requirements.as_ref().unwrap(),
                    "{}",
                    case.id
                );
                assert_eq!(
                    result.acceptance,
                    *case.acceptance.as_ref().unwrap(),
                    "{}",
                    case.id
                );
            }
            _ => unreachable!(),
        }

        let uncertainty = resolve_uncertainty(&UncertaintyInput::new(
            case.objective.clone(),
            Some(result.requirements.clone()),
            Vec::new(),
        ));
        match case.expect.uncertainty.as_str() {
            "proceed" => {
                assert_eq!(
                    uncertainty.disposition,
                    UncertaintyDisposition::Proceed,
                    "{} uncertainty",
                    case.id
                );
                assert!(uncertainty.reason.is_none(), "{}", case.id);
            }
            "blocked" => {
                assert_eq!(
                    uncertainty.disposition,
                    UncertaintyDisposition::Blocked,
                    "{} uncertainty",
                    case.id
                );
                assert_eq!(
                    uncertainty.reason.as_deref(),
                    case.expect.block_reason.as_deref(),
                    "{} block reason",
                    case.id
                );
                let reason = case
                    .expect
                    .block_reason
                    .as_deref()
                    .expect("blocked case needs block_reason");
                assert!(
                    reason == AMBIGUOUS_DELETION_REASON || reason == IRREVERSIBLE_GATE_REASON,
                    "{} unexpected block reason {reason}",
                    case.id
                );
            }
            other => panic!("{} unknown uncertainty {other}", case.id),
        }

        total_role_invocations += result.evidence.role_invocations;
        max_role_invocations = max_role_invocations.max(result.evidence.role_invocations);
    }

    // Bounded overhead: trivial contributes 0; warranted work is exactly two
    // role rounds (requirements then acceptance), never a third mandatory LLM.
    assert_eq!(max_role_invocations, 2);
    assert_eq!(
        total_role_invocations, 8,
        "four role-planned prompts × 2 invocations"
    );
}
