//! P12.10: mechanical fixtures take the planning fast path with zero role
//! invocations; warranted work invokes configured planners and records evidence.

use std::{fs, path::Path};

use arma_domain::{
    AdapterKind, AttemptId, BillingAccountId, BillingIdentity, Capability, EvidenceUnit,
    ModelDescriptor, ModelId, ModelRoute, ProjectId, ProviderAccountId, ProviderId, Quantity,
    QuotaAdmissionClass, QuotaBucket, QuotaBudget, QuotaBudgetId, QuotaCharge, QuotaReservation,
    QuotaScope, ReasoningEffort, ReservationId, Role, RoleBudget, RolePolicy, ScopedQuotaBucketKey,
    UsageAttribution, UtcTimestamp,
};
use arma_engine::{
    plan::{PlanTask, PlanningPath, RolePlanningContext, plan_task},
    role_invoke::FakeRoleAdapter,
};
use arma_intelligence::{
    AcceptanceContract, PreflightInput, RepoSnapshotSummary, RequirementsContract,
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
    mechanical: Vec<MechanicalCase>,
    role_warranted: RoleCase,
}

#[derive(Debug, Deserialize)]
struct MechanicalCase {
    id: String,
    objective: String,
    repo: GoldRepo,
}

#[derive(Debug, Deserialize)]
struct RoleCase {
    objective: String,
    repo: GoldRepo,
    requirements: RequirementsContract,
    acceptance: AcceptanceContract,
}

#[derive(Debug, Deserialize)]
struct GoldRepo {
    file_count: u64,
    total_bytes: u64,
    dirty_file_count: u64,
    paths: Vec<String>,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/plan_fast_path/gold.json")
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

fn route(model: &str) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId("configured".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId(model.into()),
    }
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

fn policy(role: Role, preferred: ModelRoute) -> RolePolicy {
    RolePolicy {
        role,
        preferred_route: Some(preferred),
        reasoning_effort: Some(ReasoningEffort("low".into())),
        fallback_routes: Vec::new(),
        budget: RoleBudget::Inherit {},
    }
}

fn body(value: &Value) -> String {
    serde_json::to_string(value).unwrap()
}

#[test]
fn mechanical_fixtures_have_zero_role_overhead() {
    let gold = load();
    let mut total_role_calls = 0u32;
    for case in &gold.mechanical {
        let mut fixture = LedgerFixture::new(4);
        let mut adapter = FakeRoleAdapter::new(AdapterKind::NativeAgent, vec![]);
        let preflight_input = input(&case.objective, &case.repo);
        let result = plan_task(
            &mut adapter,
            &mut fixture.ledger,
            PlanTask {
                input: &preflight_input,
                roles: None,
            },
        )
        .unwrap_or_else(|error| panic!("{}: {error}", case.id));
        assert_eq!(result.evidence.path, PlanningPath::FastPath, "{}", case.id);
        assert_eq!(result.evidence.role_invocations, 0, "{}", case.id);
        assert!(result.evidence.roles_invoked.is_empty(), "{}", case.id);
        assert!(adapter.calls.is_empty(), "{} must not call roles", case.id);
        assert_eq!(result.requirements.original_request, case.objective);
        total_role_calls += result.evidence.role_invocations;
    }
    assert_eq!(
        total_role_calls, 0,
        "mechanical fixtures must not spend role invocations"
    );
}

#[test]
fn warranted_work_invokes_configured_roles_and_records_evidence() {
    let gold = load();
    let case = &gold.role_warranted;
    let mut fixture = LedgerFixture::new(8);
    let req_route = route("requirements");
    let acc_route = route("acceptance");
    let req_policy = policy(Role::RequirementsPlanner, req_route.clone());
    let acc_policy = policy(Role::AcceptancePlanner, acc_route.clone());
    let req_model = descriptor(req_route.clone());
    let acc_model = descriptor(acc_route.clone());
    let mut adapter = FakeRoleAdapter::new(
        AdapterKind::NativeAgent,
        vec![
            Ok(body(&serde_json::to_value(&case.requirements).unwrap())),
            Ok(body(&serde_json::to_value(&case.acceptance).unwrap())),
        ],
    );
    let preflight_input = input(&case.objective, &case.repo);
    let requirements_reservation =
        fixture.reservation(req_route.clone(), Role::RequirementsPlanner);
    let acceptance_reservation = fixture.reservation(acc_route.clone(), Role::AcceptancePlanner);
    let result = plan_task(
        &mut adapter,
        &mut fixture.ledger,
        PlanTask {
            input: &preflight_input,
            roles: Some(RolePlanningContext {
                requirements_policy: &req_policy,
                acceptance_policy: &acc_policy,
                requirements_route: &req_route,
                acceptance_route: &acc_route,
                requirements_descriptor: &req_model,
                acceptance_descriptor: &acc_model,
                requirements_reservation,
                acceptance_reservation,
                now: NOW,
            }),
        },
    )
    .unwrap();

    assert_eq!(result.evidence.path, PlanningPath::RolePlanning);
    assert_eq!(result.evidence.role_invocations, 2);
    assert_eq!(
        result.evidence.roles_invoked,
        vec![Role::RequirementsPlanner, Role::AcceptancePlanner]
    );
    assert_eq!(adapter.calls.len(), 2);
    assert_eq!(adapter.calls[0].role, Role::RequirementsPlanner);
    assert_eq!(adapter.calls[1].role, Role::AcceptancePlanner);
    assert_eq!(result.requirements, case.requirements);
    assert_eq!(result.acceptance, case.acceptance);
    assert!(result.evidence.rationale.contains("invoked"));
}

#[test]
fn fast_path_overhead_is_below_role_path() {
    let gold = load();
    let mechanical = &gold.mechanical[0];
    let mut fast_fixture = LedgerFixture::new(4);
    let mut fast_adapter = FakeRoleAdapter::new(AdapterKind::NativeAgent, vec![]);
    let fast_input = input(&mechanical.objective, &mechanical.repo);
    let fast = plan_task(
        &mut fast_adapter,
        &mut fast_fixture.ledger,
        PlanTask {
            input: &fast_input,
            roles: None,
        },
    )
    .unwrap();

    let case = &gold.role_warranted;
    let mut role_fixture = LedgerFixture::new(8);
    let req_route = route("requirements");
    let acc_route = route("acceptance");
    let req_policy = policy(Role::RequirementsPlanner, req_route.clone());
    let acc_policy = policy(Role::AcceptancePlanner, acc_route.clone());
    let req_model = descriptor(req_route.clone());
    let acc_model = descriptor(acc_route.clone());
    let mut role_adapter = FakeRoleAdapter::new(
        AdapterKind::NativeAgent,
        vec![
            Ok(body(&serde_json::to_value(&case.requirements).unwrap())),
            Ok(body(&serde_json::to_value(&case.acceptance).unwrap())),
        ],
    );
    let role_input = input(&case.objective, &case.repo);
    let requirements_reservation =
        role_fixture.reservation(req_route.clone(), Role::RequirementsPlanner);
    let acceptance_reservation =
        role_fixture.reservation(acc_route.clone(), Role::AcceptancePlanner);
    let role = plan_task(
        &mut role_adapter,
        &mut role_fixture.ledger,
        PlanTask {
            input: &role_input,
            roles: Some(RolePlanningContext {
                requirements_policy: &req_policy,
                acceptance_policy: &acc_policy,
                requirements_route: &req_route,
                acceptance_route: &acc_route,
                requirements_descriptor: &req_model,
                acceptance_descriptor: &acc_model,
                requirements_reservation,
                acceptance_reservation,
                now: NOW,
            }),
        },
    )
    .unwrap();

    assert!(
        fast.evidence.role_invocations < role.evidence.role_invocations,
        "fast {} vs role {}",
        fast.evidence.role_invocations,
        role.evidence.role_invocations
    );
    assert_eq!(fast.evidence.role_invocations, 0);
    assert_eq!(role.evidence.role_invocations, 2);
}
