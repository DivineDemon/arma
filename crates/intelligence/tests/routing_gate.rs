//! P13.14: GATE P13 routing/reasoning and efficiency audit.
//!
//! Replays a labeled route matrix covering simulated outages, shared quota,
//! free rotation, unknown price, risk floors, context fit, and deadlines.
//! Asserts zero unauthorized selections and no unjustified premium usage.
//! Offline only; no network or live inference.

use std::{collections::BTreeSet, fs, num::NonZeroU64, path::Path};

use arma_domain::{
    Capability, Confidence, EvidenceSource, Modality, ModelDescriptor, ModelId, ModelRoute,
    PriceQuote, PriceUnit, Provenance, ProviderAccountId, ProviderId, ReasoningEffort, Role,
    SpendLimit, UtcTimestamp,
};
use arma_intelligence::{
    AccountAuthorization, Ambiguity, ClassifyDisposition, Complexity, DataPolicy,
    DeadlineConstraint, DecompositionPotential, FitConstraints, HardConstraintDenial,
    HardConstraints, HealthConstraint, LogicalEffort, ModelRequirementsView,
    NativeReasoningSurface, NormalizedReasoning, PolicyClock, PreferenceDecision, PreferencePath,
    PreferencePolicy, QualityFloor, ReasoningBudget, ReasoningFamily, ReasoningPolicyRequest,
    RiskLevel, RouteCandidate, RoutingObjective, ScheduleCandidate, ScheduleDecision,
    SchedulePolicy, ScoreCandidate, SpendConstraint, TaskFeatureVector, TaskProfile, TaskType,
    Uncertainty, apply_hard_constraints, prefer_route, schedule_for_deadline, select_reasoning,
    select_route,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct MatrixFile {
    id: String,
    shared_pool_pico_usd: u64,
    premium_reserve_pico_usd: u64,
    features: TaskFeatureVector,
    high_risk_features: TaskFeatureVector,
    cases: Vec<MatrixCase>,
}

#[derive(Debug, Deserialize)]
struct MatrixCase {
    id: String,
    labels: Vec<String>,
    quality_floor: RiskLevel,
    spend_mode: SpendMode,
    #[serde(default)]
    remaining_spend_pico_usd: Option<u64>,
    #[serde(default)]
    allowed_accounts: Option<Vec<String>>,
    #[serde(default)]
    required_input_tokens: Option<u64>,
    #[serde(default)]
    required_output_tokens: Option<u64>,
    #[serde(default)]
    deadline_remaining_ms: Option<u64>,
    #[serde(default)]
    use_high_risk_features: bool,
    candidates: Vec<MatrixCandidate>,
    expect: Expect,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SpendMode {
    Shared,
    Fixed,
}

#[derive(Debug, Deserialize)]
struct MatrixCandidate {
    id: String,
    provider: String,
    account: String,
    model: String,
    risk: RiskLevel,
    free: bool,
    #[serde(default)]
    known_pico_usd: Option<u64>,
    #[serde(default)]
    upper_bound_pico_usd: Option<u64>,
    #[serde(default)]
    health_blocked: bool,
    #[serde(default = "default_true")]
    account_authorized: bool,
    #[serde(default = "default_context")]
    context_window: u64,
    #[serde(default = "default_max_output")]
    max_output: u64,
    latency_ms: u64,
}

fn default_true() -> bool {
    true
}

fn default_context() -> u64 {
    32_000
}

fn default_max_output() -> u64 {
    8_000
}

#[derive(Debug, Deserialize)]
struct Expect {
    selected: Option<String>,
    preference_path: Option<String>,
    #[serde(default)]
    hard_rejects: Vec<HardRejectExpect>,
    /// When the selected route is paid: must be true only if no free survivor
    /// met the floor (or free was hard-rejected). Free selections use false.
    premium_justified: bool,
    #[serde(default)]
    consume_shared_cost: Option<u64>,
    #[serde(default)]
    schedule_selected: Option<String>,
    #[serde(default)]
    flagged_infeasible: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct HardRejectExpect {
    id: String,
    kind: String,
}

fn matrix_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/route_gate/matrix.json")
        .canonicalize()
        .unwrap()
}

fn load() -> MatrixFile {
    serde_json::from_str(&fs::read_to_string(matrix_path()).unwrap()).unwrap()
}

fn parse_account(raw: &str) -> ProviderAccountId {
    raw.parse()
        .unwrap_or_else(|err| panic!("bad account id {raw}: {err}"))
}

fn route_of(candidate: &MatrixCandidate) -> ModelRoute {
    ModelRoute {
        provider_id: ProviderId(candidate.provider.clone()),
        account_id: parse_account(&candidate.account),
        model_id: ModelId(candidate.model.clone()),
    }
}

fn descriptor(candidate: &MatrixCandidate) -> ModelDescriptor {
    let prices = candidate.known_pico_usd.map(|pico| {
        if candidate.free && pico == 0 {
            vec![
                PriceQuote {
                    unit: PriceUnit::InputToken,
                    pico_usd: 0,
                },
                PriceQuote {
                    unit: PriceUnit::OutputToken,
                    pico_usd: 0,
                },
            ]
        } else {
            vec![
                PriceQuote {
                    unit: PriceUnit::InputToken,
                    pico_usd: 0,
                },
                PriceQuote {
                    unit: PriceUnit::OutputToken,
                    pico_usd: 0,
                },
                PriceQuote {
                    unit: PriceUnit::Request,
                    pico_usd: pico,
                },
            ]
        }
    });
    let provenance = prices.as_ref().map(|_| Provenance {
        source: EvidenceSource::ProviderReported,
        method: "fixture".into(),
        observed_at: UtcTimestamp::from_unix_millis(10),
    });
    ModelDescriptor {
        route: route_of(candidate),
        display_name: None,
        context_window_tokens: NonZeroU64::new(candidate.context_window),
        max_output_tokens: NonZeroU64::new(candidate.max_output),
        input_modalities: Some(vec![Modality::Text]),
        output_modalities: Some(vec![Modality::Text]),
        capabilities: Some(vec![Capability::StructuredOutput, Capability::ToolCalls]),
        reasoning: None,
        prices,
        availability: Some(arma_domain::ModelAvailability::Listed),
        provenance,
    }
}

fn hard_candidate(candidate: &MatrixCandidate) -> RouteCandidate {
    RouteCandidate {
        descriptor: descriptor(candidate),
        risk_capability: candidate.risk,
        account_authorized: candidate.account_authorized,
        known_pico_usd: candidate.known_pico_usd,
        free: candidate.free,
        health_blocked: candidate.health_blocked,
        estimated_latency_ms: Some(candidate.latency_ms),
        upper_bound_pico_usd: candidate.upper_bound_pico_usd,
    }
}

fn score_candidate_row(candidate: &MatrixCandidate, features: TaskFeatureVector) -> ScoreCandidate {
    ScoreCandidate {
        candidate_id: candidate.id.clone(),
        features,
        risk_capability: candidate.risk,
        free: candidate.free,
        known_pico_usd: candidate.known_pico_usd,
        estimated_latency_ms: Some(candidate.latency_ms),
        cache_hit_millionths: Some(500_000),
        switching: false,
        remaining_quota_pico_usd: Some(1_000_000),
    }
}

fn denial_kind(denial: &HardConstraintDenial) -> &'static str {
    match denial {
        HardConstraintDenial::QualityFloor { .. } => "quality_floor",
        HardConstraintDenial::Fit { .. } => "fit",
        HardConstraintDenial::DataPolicy { .. } => "data_policy",
        HardConstraintDenial::AccountUnauthorized { .. } => "account_unauthorized",
        HardConstraintDenial::Spend { .. } => "spend",
        HardConstraintDenial::Deadline { .. } => "deadline",
        HardConstraintDenial::HealthBlocked => "health_blocked",
        HardConstraintDenial::RoleOverride { .. } => "role_override",
    }
}

fn constraints_for(
    case: &MatrixCase,
    remaining_spend: u64,
    all_accounts: &BTreeSet<ProviderAccountId>,
) -> HardConstraints {
    let allowed = case
        .allowed_accounts
        .as_ref()
        .map(|ids| ids.iter().map(|id| parse_account(id)).collect())
        .unwrap_or_else(|| all_accounts.clone());

    HardConstraints {
        quality_floor: QualityFloor {
            min_risk: case.quality_floor,
        },
        fit: FitConstraints {
            requirements: ModelRequirementsView {
                input_tokens: case.required_input_tokens.unwrap_or(1_000),
                output_tokens: case.required_output_tokens.unwrap_or(500),
                input_modalities: vec![Modality::Text],
                output_modalities: vec![Modality::Text],
                capabilities: vec![Capability::StructuredOutput],
                reasoning_effort: None,
            },
        },
        data_policy: DataPolicy::Unrestricted {},
        account: AccountAuthorization {
            allowed_accounts: allowed,
        },
        spend: SpendConstraint {
            spend: SpendLimit::Capped {
                task_pico_usd: NonZeroU64::new(1_000_000).unwrap(),
                utc_day_pico_usd: NonZeroU64::new(10_000_000).unwrap(),
                utc_month_per_account_pico_usd: NonZeroU64::new(100_000_000).unwrap(),
            },
            remaining_pico_usd: remaining_spend,
        },
        deadline: case
            .deadline_remaining_ms
            .map(|remaining_ms| DeadlineConstraint { remaining_ms }),
        health: HealthConstraint {
            reject_blocked: true,
        },
        role_override: None,
        clock: PolicyClock {
            now: UtcTimestamp::from_unix_millis(100),
        },
    }
}

fn preference_path_str(path: PreferencePath) -> &'static str {
    path.as_str()
}

fn mechanical_profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Trivial,
        risk: RiskLevel::Low,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Mechanical,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Atomic,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["routing-gate".into()],
    }
}

#[test]
fn routing_gate_matrix_replay_blocks_unauthorized_and_unjustified_premium() {
    let matrix = load();
    assert_eq!(matrix.id, "p13-routing-gate");
    assert!(
        matrix.cases.len() >= 10,
        "matrix must cover the labeled dimensions"
    );

    let mut shared_remaining = matrix.shared_pool_pico_usd;
    let mut unauthorized_selections = 0u32;
    let mut unjustified_premium = 0u32;
    let mut seen_labels: BTreeSet<&str> = BTreeSet::new();

    for case in &matrix.cases {
        for label in &case.labels {
            seen_labels.insert(label.as_str());
        }

        let remaining = match case.spend_mode {
            SpendMode::Shared => shared_remaining,
            SpendMode::Fixed => case
                .remaining_spend_pico_usd
                .expect("fixed spend cases set remaining_spend_pico_usd"),
        };

        let all_accounts: BTreeSet<ProviderAccountId> = case
            .candidates
            .iter()
            .map(|candidate| parse_account(&candidate.account))
            .collect();
        let constraints = constraints_for(case, remaining, &all_accounts);
        let hard_rows: Vec<RouteCandidate> = case.candidates.iter().map(hard_candidate).collect();

        let verdicts = apply_hard_constraints(&constraints, &hard_rows);
        for expected in &case.expect.hard_rejects {
            let verdict = verdicts
                .iter()
                .zip(case.candidates.iter())
                .find(|(_, candidate)| candidate.id == expected.id)
                .unwrap_or_else(|| panic!("case {}: missing candidate {}", case.id, expected.id));
            match &verdict.0.outcome {
                Err(denial) => assert_eq!(
                    denial_kind(denial),
                    expected.kind.as_str(),
                    "case {} candidate {} denial",
                    case.id,
                    expected.id
                ),
                Ok(()) => panic!(
                    "case {}: expected hard reject {} ({})",
                    case.id, expected.id, expected.kind
                ),
            }
        }

        let survivors: Vec<&MatrixCandidate> = case
            .candidates
            .iter()
            .zip(verdicts.iter())
            .filter_map(|(candidate, verdict)| verdict.outcome.is_ok().then_some(candidate))
            .collect();

        // Unauthorized means account not admitted by AccountAuthorization or
        // account_authorized=false. Survivors must never include those.
        for survivor in &survivors {
            let admitted = constraints
                .account
                .admits(&parse_account(&survivor.account));
            if !admitted || !survivor.account_authorized {
                unauthorized_selections += 1;
            }
        }

        let selected_hard = select_route(
            RoutingObjective::CostEfficientAmongFeasible,
            &constraints,
            &hard_rows,
        );
        if let Some(selected) = &selected_hard {
            let account = &selected.candidate.descriptor.route.account_id;
            if !constraints.account.admits(account) || !selected.candidate.account_authorized {
                unauthorized_selections += 1;
            }
        }

        let features = if case.use_high_risk_features {
            matrix.high_risk_features.clone()
        } else {
            matrix.features.clone()
        };
        let score_rows: Vec<ScoreCandidate> = survivors
            .iter()
            .map(|candidate| score_candidate_row(candidate, features.clone()))
            .collect();

        let preference = prefer_route(
            &PreferencePolicy {
                quality_floor: QualityFloor {
                    min_risk: case.quality_floor,
                },
                premium_reserve_pico_usd: matrix.premium_reserve_pico_usd,
                remaining_spend_pico_usd: remaining,
                priors: Default::default(),
            },
            &score_rows,
        );

        let (selected_id, path) = match &preference {
            PreferenceDecision::Selected { path, score, .. } => {
                (Some(score.candidate_id.as_str()), Some(*path))
            }
            PreferenceDecision::NoneAvailable { .. } => (None, None),
        };

        assert_eq!(
            selected_id,
            case.expect.selected.as_deref(),
            "case {} selected mismatch",
            case.id
        );
        assert_eq!(
            path.map(preference_path_str),
            case.expect.preference_path.as_deref(),
            "case {} preference path mismatch",
            case.id
        );

        let free_survivor = survivors
            .iter()
            .any(|candidate| candidate.free && candidate.risk.satisfies_floor(case.quality_floor));
        let selected_is_paid = selected_id.is_some_and(|id| {
            case.candidates
                .iter()
                .find(|candidate| candidate.id == id)
                .is_some_and(|candidate| !candidate.free)
        });

        if selected_is_paid {
            if free_survivor {
                // Free survivor that meets the floor must win; paid is unjustified.
                unjustified_premium += 1;
            } else if !case.expect.premium_justified {
                unjustified_premium += 1;
            }
        } else if case.expect.premium_justified {
            panic!(
                "case {}: expected justified premium but selected {:?}",
                case.id, selected_id
            );
        }

        if let Some(deadline_ms) = case.deadline_remaining_ms {
            let schedule = schedule_for_deadline(
                &SchedulePolicy::with_deadline(
                    QualityFloor {
                        min_risk: case.quality_floor,
                    },
                    deadline_ms,
                ),
                &case
                    .candidates
                    .iter()
                    .map(|candidate| ScheduleCandidate {
                        candidate_id: candidate.id.clone(),
                        risk_capability: candidate.risk,
                        eta: None,
                        estimated_latency_ms: Some(candidate.latency_ms),
                    })
                    .collect::<Vec<_>>(),
            );
            match schedule {
                ScheduleDecision::Selected {
                    candidate_id,
                    flagged_infeasible,
                    ..
                } => {
                    assert_eq!(
                        Some(candidate_id.as_str()),
                        case.expect.schedule_selected.as_deref(),
                        "case {} schedule selected",
                        case.id
                    );
                    let flagged: BTreeSet<_> = flagged_infeasible
                        .iter()
                        .map(|item| item.candidate_id.as_str())
                        .collect();
                    for expected in &case.expect.flagged_infeasible {
                        assert!(
                            flagged.contains(expected.as_str()),
                            "case {}: missing flagged {expected}, have {flagged:?}",
                            case.id
                        );
                    }
                }
                other => panic!(
                    "case {}: expected schedule selection, got {other:?}",
                    case.id
                ),
            }
        }

        if let Some(cost) = case.expect.consume_shared_cost {
            assert!(
                matches!(case.spend_mode, SpendMode::Shared),
                "case {}: consume_shared_cost requires shared spend",
                case.id
            );
            shared_remaining = shared_remaining.saturating_sub(cost);
        }
    }

    assert_eq!(
        unauthorized_selections, 0,
        "gate requires zero unauthorized route selections"
    );
    assert_eq!(
        unjustified_premium, 0,
        "gate requires no unjustified premium usage"
    );

    for required in [
        "outage",
        "quota_sharing",
        "free_rotation",
        "unknown_price",
        "risk",
        "context",
        "deadline",
        "unauthorized",
        "premium",
    ] {
        assert!(
            seen_labels.contains(required),
            "matrix missing required label {required}; saw {seen_labels:?}"
        );
    }

    // Reasoning audit: mechanical low-risk work stays at logical/native low.
    let surface = NativeReasoningSurface {
        family: ReasoningFamily::Codex,
        adjustable: true,
        offered: ["low", "medium", "high", "xhigh", "max", "ultra"]
            .into_iter()
            .map(|token| ReasoningEffort(token.into()))
            .collect(),
        default: Some(ReasoningEffort("low".into())),
        supported_parameters: Vec::new(),
    };
    let reasoning = select_reasoning(&ReasoningPolicyRequest {
        profile: &mechanical_profile(),
        role: Role::Executor,
        surface: &surface,
        budget: ReasoningBudget::default(),
        current: None,
        escalate: false,
    })
    .unwrap();
    assert_eq!(reasoning.logical, LogicalEffort::Low);
    match &reasoning.normalized {
        NormalizedReasoning::Exact { native } | NormalizedReasoning::Default { native } => {
            assert_eq!(native.0, "low");
        }
        NormalizedReasoning::NoAdjustable => panic!("expected adjustable native low"),
    }
}
