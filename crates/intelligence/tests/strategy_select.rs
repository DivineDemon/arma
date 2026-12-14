//! P14.09: strategy selection. Offline fixtures only; no model calls.

use std::{fs, num::NonZeroU32, path::Path};

use arma_domain::{
    Confidence, ExecutionStyle, RootTaskId, StrategyKind, StrategyParentCaps, SwarmMode,
};
use arma_intelligence::{
    AcceptanceContract, AcceptanceCriterion, Ambiguity, ClassifyDisposition, Complexity,
    DecompositionPotential, DecompositionReason, DecompositionView, HistoricalQuality,
    OverheadEstimate, PlanShape, ProfileGap, QualityReading, RequirementConstraint,
    RequirementsContract, RiskLevel, SelectionFactorKind, StrategyQualityObservation,
    StrategySelectError, StrategySelectRequest, StrategySelection, TaskProfile, TaskType,
    Uncertainty, UserGround, plan_graph, select_strategy,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct GoldFile {
    cases: Vec<GoldCase>,
}

#[derive(Debug, Deserialize)]
struct GoldCase {
    id: String,
    profile: GoldProfile,
    #[serde(default)]
    decomposition: Option<DecompositionView>,
    #[serde(default)]
    overhead: OverheadEstimate,
    #[serde(default)]
    history: HistoricalQuality,
    expect_kind: StrategyKind,
    expect_style: ExecutionStyle,
    expect_agents: Option<u32>,
    #[serde(default)]
    expect_swarm: Option<SwarmMode>,
    reason_contains: Vec<String>,
    rejected: Vec<GoldRejection>,
}

#[derive(Debug, Deserialize)]
struct GoldRejection {
    kind: StrategyKind,
    reason_contains: String,
}

#[derive(Debug, Deserialize)]
struct GoldProfile {
    task_type: TaskType,
    complexity: Complexity,
    risk: RiskLevel,
    confidence: Confidence,
    uncertainty: Uncertainty,
    ambiguity: Ambiguity,
    decomposition: DecompositionPotential,
    disposition: String,
}

fn gold_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/strategy_select/gold.json")
        .canonicalize()
        .unwrap()
}

fn load() -> GoldFile {
    serde_json::from_str(&fs::read_to_string(gold_path()).unwrap()).unwrap()
}

fn disposition(name: &str) -> ClassifyDisposition {
    match name {
        "assessed" => ClassifyDisposition::Assessed,
        other => panic!("unsupported disposition {other}"),
    }
}

fn profile_from(gold: &GoldProfile) -> TaskProfile {
    TaskProfile {
        complexity: gold.complexity,
        risk: gold.risk,
        ambiguity: gold.ambiguity,
        task_type: gold.task_type,
        dependencies: Vec::new(),
        decomposition: gold.decomposition,
        confidence: gold.confidence,
        uncertainty: gold.uncertainty,
        disposition: disposition(&gold.disposition),
        reasons: vec!["fixture".into()],
    }
}

fn choose(
    profile: &TaskProfile,
    decomposition: Option<DecompositionView>,
    overhead: OverheadEstimate,
    history: HistoricalQuality,
) -> StrategySelection {
    select_strategy(&StrategySelectRequest {
        profile,
        decomposition,
        overhead,
        history,
    })
    .unwrap_or_else(|error| panic!("{error}"))
}

fn factor(selection: &StrategySelection, kind: SelectionFactorKind) -> &str {
    selection
        .factors
        .iter()
        .find(|factor| factor.factor == kind)
        .unwrap_or_else(|| panic!("missing {}", kind.as_str()))
        .reading
        .as_str()
}

fn rejected(selection: &StrategySelection, kind: StrategyKind) -> &str {
    selection
        .rejected
        .iter()
        .find(|item| item.kind == kind)
        .unwrap_or_else(|| panic!("missing rejected {kind:?}"))
        .reason
        .as_str()
}

fn reasons(selection: &StrategySelection) -> String {
    selection.reasons.join("\n")
}

fn assert_style_roundtrip(selection: &StrategySelection) {
    assert_eq!(
        selection.style.strategy_kind(selection.swarm_mode),
        Some(selection.kind)
    );
}

fn assert_weighed(selection: &StrategySelection) {
    let kinds: Vec<_> = selection
        .factors
        .iter()
        .map(|factor| factor.factor)
        .collect();
    assert_eq!(
        kinds,
        [
            SelectionFactorKind::Decomposition,
            SelectionFactorKind::Complexity,
            SelectionFactorKind::Uncertainty,
            SelectionFactorKind::Risk,
            SelectionFactorKind::Overhead,
            SelectionFactorKind::HistoricalQuality,
        ]
    );
}

fn observed(kind: StrategyKind, samples: u64, acceptance: u64) -> StrategyQualityObservation {
    StrategyQualityObservation {
        kind,
        samples,
        acceptance_millionths: Some(acceptance),
    }
}

fn base_profile() -> TaskProfile {
    TaskProfile {
        complexity: Complexity::Moderate,
        risk: RiskLevel::Elevated,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Atomic,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    }
}

fn graph_view(reason: DecompositionReason, units: u32, edges: u32) -> DecompositionView {
    DecompositionView {
        shape: PlanShape::Graph,
        reason,
        units,
        dependency_edges: edges,
    }
}

#[test]
fn gold_fixtures_select_trivial_solo_and_complex_dependency_graph() {
    let gold = load();
    assert!(
        gold.cases
            .iter()
            .any(|case| case.id == "trivial-bounded-agent")
    );
    assert!(
        gold.cases
            .iter()
            .any(|case| case.id == "complex-explicit-dependencies")
    );

    for case in &gold.cases {
        let profile = profile_from(&case.profile);
        let selection = choose(
            &profile,
            case.decomposition,
            case.overhead,
            case.history.clone(),
        );
        assert_eq!(selection.kind, case.expect_kind, "{}", case.id);
        assert_eq!(selection.style, case.expect_style, "{}", case.id);
        assert_eq!(selection.swarm_mode, case.expect_swarm, "{}", case.id);
        assert_eq!(
            selection.agent_ceiling.map(NonZeroU32::get),
            case.expect_agents,
            "{}",
            case.id
        );
        assert_eq!(selection.quality, QualityReading::Unknown, "{}", case.id);
        assert!(selection.deferred.is_empty(), "{}", case.id);
        assert_style_roundtrip(&selection);
        assert_weighed(&selection);
        assert_eq!(
            factor(&selection, SelectionFactorKind::Overhead),
            "unknown",
            "{}",
            case.id
        );
        assert_eq!(
            factor(&selection, SelectionFactorKind::HistoricalQuality),
            "unknown",
            "{}",
            case.id
        );
        let text = reasons(&selection);
        for needle in &case.reason_contains {
            assert!(
                text.contains(needle),
                "{} missing {needle} in {text}",
                case.id
            );
        }
        for item in &case.rejected {
            let reason = rejected(&selection, item.kind);
            assert!(
                reason.contains(&item.reason_contains),
                "{} {:?} reason {reason}",
                case.id,
                item.kind
            );
        }
    }
}

#[test]
fn trivial_task_stays_one_agent_when_risk_conflict_and_a_split_are_present() {
    let mut profile = base_profile();
    profile.complexity = Complexity::Trivial;
    profile.risk = RiskLevel::Critical;
    profile.uncertainty = Uncertainty::Conflicting;
    profile.ambiguity = Ambiguity::Conflicting;
    profile.task_type = TaskType::Architecture;
    profile.decomposition = DecompositionPotential::Sequential;
    let selection = choose(
        &profile,
        Some(graph_view(DecompositionReason::ExplicitDependencies, 3, 2)),
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert_eq!(selection.style, ExecutionStyle::Direct);
    assert_eq!(selection.agent_ceiling, NonZeroU32::new(1));
    assert!(selection.swarm_mode.is_none());
    let text = reasons(&selection);
    assert!(text.contains("trivial complexity is one bounded agent"));
    assert!(text.contains("a recorded split is unnecessary for trivial complexity"));
    assert!(text.contains("council is not warranted"));
    assert!(text.contains("swarm is not warranted"));
    assert!(rejected(&selection, StrategyKind::DecisionCouncil).contains("council"));
    assert!(rejected(&selection, StrategyKind::CollaborativeSwarm).contains("swarm"));
    assert!(rejected(&selection, StrategyKind::CompetitiveExecution).contains("competitive"));
    assert!(rejected(&selection, StrategyKind::HierarchicalTeam).contains("not warranted"));
}

#[test]
fn plan_graph_trivial_complexity_selects_one_bounded_agent() {
    let objective = "Add the parser, then the writer.";
    let profile = TaskProfile {
        complexity: Complexity::Trivial,
        risk: RiskLevel::Low,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Sequential,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    };
    let plan = plan_graph(arma_intelligence::GraphPlanRequest {
        root_task_id: root(),
        objective,
        requirements: &must(
            objective,
            &[("M1", "Add the parser."), ("M2", "Add the writer.")],
        ),
        acceptance: &checks(&[
            ("AC1", "M1", "The parser exits 0."),
            ("AC2", "M2", "The writer exits 0."),
        ]),
        profile: Some(&profile),
        parent: &StrategyParentCaps::default(),
    })
    .unwrap();
    assert_eq!(plan.decision.shape, PlanShape::Coarse);
    assert_eq!(plan.decision.reason, DecompositionReason::TrivialComplexity);
    assert_eq!(
        plan.node_kinds(),
        Some(vec![StrategyKind::Solo; plan.units.len()])
    );

    let selection = choose(
        &profile,
        Some(DecompositionView::from_plan(&plan)),
        OverheadEstimate::from_plan_work(&plan),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert_eq!(selection.style, ExecutionStyle::Direct);
    assert_eq!(selection.agent_ceiling, NonZeroU32::new(1));
    assert!(selection.swarm_mode.is_none());
    assert!(reasons(&selection).contains("trivial complexity is one bounded agent"));
    assert!(rejected(&selection, StrategyKind::DecisionCouncil).contains("not warranted"));
    assert!(rejected(&selection, StrategyKind::CollaborativeSwarm).contains("not warranted"));
}

#[test]
fn plan_graph_explicit_dependencies_select_graph_and_keep_direct_nodes() {
    let objective = "Ship the three libraries.";
    let profile = TaskProfile {
        complexity: Complexity::High,
        risk: RiskLevel::Elevated,
        ambiguity: Ambiguity::Clear,
        task_type: TaskType::Feature,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Parallel,
        confidence: Confidence::High,
        uncertainty: Uncertainty::Low,
        disposition: ClassifyDisposition::Assessed,
        reasons: vec!["fixture".into()],
    };
    let plan = plan_graph(arma_intelligence::GraphPlanRequest {
        root_task_id: root(),
        objective,
        requirements: &must(
            objective,
            &[
                ("M1", "Add the parser."),
                ("M2", "Add the writer that depends on M1 and exits 0."),
                ("M3", "Add the checker."),
            ],
        ),
        acceptance: &checks(&[
            ("AC1", "M1", "The parser exits 0."),
            ("AC2", "M2", "The writer exits 0."),
            ("AC3", "M3", "The checker exits 0."),
        ]),
        profile: Some(&profile),
        parent: &StrategyParentCaps::default(),
    })
    .unwrap();
    assert_eq!(plan.decision.shape, PlanShape::Graph);
    assert_eq!(
        plan.decision.reason,
        DecompositionReason::ExplicitDependencies
    );
    assert_eq!(
        plan.node_kinds(),
        Some(vec![StrategyKind::Solo; plan.units.len()])
    );
    let view = DecompositionView::from_plan(&plan);
    assert_eq!(view.units, 3);
    assert_eq!(view.dependency_edges, 1);

    let selection = choose(
        &profile,
        Some(view),
        OverheadEstimate::from_plan_work(&plan),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::DependencyGraph);
    assert_eq!(selection.style, ExecutionStyle::Graph);
    assert_eq!(selection.agent_ceiling.map(NonZeroU32::get), Some(3));
    assert!(selection.swarm_mode.is_none());
    assert_eq!(selection.quality, QualityReading::Unknown);
    let text = reasons(&selection);
    assert!(text.contains("explicit_dependencies"));
    assert!(text.contains("dependency graph is the simplest strategy that orders the units"));
    assert!(text.contains("historical quality is unknown"));
    assert!(
        rejected(&selection, StrategyKind::DecisionCouncil).contains("council is not warranted")
    );
    assert!(
        rejected(&selection, StrategyKind::CollaborativeSwarm).contains("swarm is not warranted")
    );
}

#[test]
fn coarse_planner_view_beats_a_sequential_profile() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.decomposition = DecompositionPotential::Sequential;
    let selection = choose(
        &profile,
        Some(DecompositionView {
            shape: PlanShape::Coarse,
            reason: DecompositionReason::SingleRequirement,
            units: 1,
            dependency_edges: 0,
        }),
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert!(
        reasons(&selection).contains(
            "planner kept one coarse unit (single_requirement); a graph is not warranted"
        )
    );
}

#[test]
fn sequential_profile_without_a_plan_selects_graph_and_leaves_the_unit_count_unknown() {
    let mut profile = base_profile();
    profile.decomposition = DecompositionPotential::Sequential;
    let selection = choose(
        &profile,
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::DependencyGraph);
    assert!(selection.agent_ceiling.is_none());
    let text = reasons(&selection);
    assert!(text.contains("profile sequential"));
    assert!(text.contains("unit count is unknown; each graph node stays one direct agent"));
}

#[test]
fn known_poor_solo_steps_to_one_loop_and_does_not_open_a_council() {
    let history = HistoricalQuality {
        observations: vec![observed(StrategyKind::Solo, 4, 499_999)],
    };
    let selection = choose(&base_profile(), None, OverheadEstimate::unknown(), history);
    assert_eq!(selection.kind, StrategyKind::IterativeLoop);
    assert_eq!(selection.style, ExecutionStyle::Loop);
    assert_eq!(selection.agent_ceiling, NonZeroU32::new(1));
    assert!(selection.swarm_mode.is_none());
    let text = reasons(&selection);
    assert!(text.contains(
        "solo historical quality is known-poor (499999 millionths); one bounded loop is the next sufficient strategy"
    ));
    assert!(rejected(&selection, StrategyKind::DecisionCouncil).contains("not warranted"));
    assert!(rejected(&selection, StrategyKind::CollaborativeSwarm).contains("not warranted"));
}

#[test]
fn trivial_task_ignores_known_poor_solo_quality() {
    let mut profile = base_profile();
    profile.complexity = Complexity::Trivial;
    profile.risk = RiskLevel::Low;
    profile.task_type = TaskType::Mechanical;
    let selection = choose(
        &profile,
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![observed(StrategyKind::Solo, 2, 1)],
        },
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert!(reasons(&selection).contains("does not add agents on a trivial task"));
}

#[test]
fn adequate_boundary_and_unscored_history_do_not_invent_a_heavier_strategy() {
    let held = choose(
        &base_profile(),
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![observed(StrategyKind::Solo, 3, 500_000)],
        },
    );
    assert_eq!(held.kind, StrategyKind::Solo);

    let unscored = choose(
        &base_profile(),
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![StrategyQualityObservation {
                kind: StrategyKind::Solo,
                samples: 4,
                acceptance_millionths: None,
            }],
        },
    );
    assert_eq!(unscored.kind, StrategyKind::Solo);
    assert_eq!(unscored.quality, QualityReading::Unscored { samples: 4 });
    assert_eq!(
        factor(&unscored, SelectionFactorKind::HistoricalQuality),
        "solo:unscored:4"
    );

    let zero_samples = choose(
        &base_profile(),
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![observed(StrategyKind::Solo, 0, 0)],
        },
    );
    assert_eq!(zero_samples.kind, StrategyKind::Solo);
    assert_eq!(zero_samples.quality, QualityReading::Unknown);
    assert_eq!(
        factor(&zero_samples, SelectionFactorKind::HistoricalQuality),
        "solo:unknown"
    );
}

#[test]
fn graph_coordination_above_unit_work_keeps_one_agent() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    let selection = choose(
        &profile,
        Some(graph_view(DecompositionReason::ExplicitDependencies, 2, 1)),
        OverheadEstimate {
            solo_attempt: Some(100),
            graph_coordination: Some(1_000),
            ..OverheadEstimate::unknown()
        },
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert_eq!(selection.agent_ceiling, NonZeroU32::new(1));
    assert!(reasons(&selection).contains(
        "graph coordination 1000 exceeds unit work 200; the split is not worth its overhead"
    ));
    assert!(
        rejected(&selection, StrategyKind::DependencyGraph)
            .contains("graph coordination exceeds unit work")
    );
}

#[test]
fn a_loop_with_no_extra_attempt_stays_direct() {
    let mut profile = base_profile();
    profile.uncertainty = Uncertainty::High;
    let selection = choose(
        &profile,
        None,
        OverheadEstimate {
            loop_extra_attempts: Some(0),
            ..OverheadEstimate::unknown()
        },
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert!(
        reasons(&selection)
            .contains("loop has no extra attempt, so the next step stays one direct agent")
    );
}

#[test]
fn critical_feature_risk_does_not_open_team_swarm_or_council() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.risk = RiskLevel::Critical;
    let selection = choose(
        &profile,
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::Solo);
    assert!(
        reasons(&selection)
            .contains("risk critical does not by itself warrant team, swarm, or council")
    );
    assert!(rejected(&selection, StrategyKind::HierarchicalTeam).contains("not warranted"));
    assert!(rejected(&selection, StrategyKind::DecisionCouncil).contains("not warranted"));
    assert!(rejected(&selection, StrategyKind::CollaborativeSwarm).contains("not warranted"));
}

#[test]
fn critical_conflicting_architecture_selects_a_council() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.risk = RiskLevel::Critical;
    profile.task_type = TaskType::Architecture;
    profile.uncertainty = Uncertainty::Conflicting;
    profile.ambiguity = Ambiguity::Conflicting;
    let selection = choose(
        &profile,
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::DecisionCouncil);
    assert_eq!(selection.style, ExecutionStyle::Council);
    assert_eq!(selection.agent_ceiling.map(NonZeroU32::get), Some(2));
    assert!(selection.swarm_mode.is_none());
    assert!(
        reasons(&selection)
            .contains("critical conflicting architecture warrants a decision council")
    );
    assert!(
        rejected(&selection, StrategyKind::CollaborativeSwarm).contains("swarm is not warranted")
    );
}

#[test]
fn dependency_graph_defers_a_council_warrant_instead_of_replacing_the_graph() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.risk = RiskLevel::Critical;
    profile.task_type = TaskType::Migration;
    profile.uncertainty = Uncertainty::Conflicting;
    let selection = choose(
        &profile,
        Some(graph_view(DecompositionReason::SequentialProfile, 2, 1)),
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::DependencyGraph);
    assert_eq!(selection.deferred.len(), 1);
    assert_eq!(selection.deferred[0].kind, StrategyKind::DecisionCouncil);
    assert!(
        selection.deferred[0]
            .reason
            .contains("council composition is left for replanning")
    );
    assert_eq!(
        rejected(&selection, StrategyKind::DecisionCouncil),
        selection.deferred[0].reason.as_str()
    );
}

#[test]
fn critical_architecture_without_a_split_selects_a_team() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.risk = RiskLevel::Critical;
    profile.task_type = TaskType::Architecture;
    let selection = choose(
        &profile,
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::HierarchicalTeam);
    assert_eq!(selection.style, ExecutionStyle::Team);
    assert_eq!(selection.agent_ceiling.map(NonZeroU32::get), Some(2));
    assert!(
        reasons(&selection).contains(
            "critical architecture without a dependency split warrants a lead and a member"
        )
    );
}

#[test]
fn unassessed_conflict_stays_one_revising_agent() {
    let profile = TaskProfile {
        complexity: Complexity::Unassessed,
        risk: RiskLevel::Critical,
        ambiguity: Ambiguity::Conflicting,
        task_type: TaskType::Architecture,
        dependencies: Vec::new(),
        decomposition: DecompositionPotential::Unclear,
        confidence: Confidence::Low,
        uncertainty: Uncertainty::Conflicting,
        disposition: ClassifyDisposition::Escalate {
            reason: ProfileGap::ConflictingSignals,
        },
        reasons: vec!["fixture".into()],
    };
    let selection = choose(
        &profile,
        None,
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(selection.kind, StrategyKind::IterativeLoop);
    assert_eq!(selection.agent_ceiling, NonZeroU32::new(1));
    assert!(
        reasons(&selection).contains("unassessed complexity does not warrant a dependency graph")
    );
    assert!(rejected(&selection, StrategyKind::DecisionCouncil).contains("not warranted"));
}

#[test]
fn parallel_graph_stays_a_graph_until_swarm_quality_is_known() {
    let view = graph_view(DecompositionReason::ParallelProfile, 3, 0);
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.risk = RiskLevel::Elevated;
    profile.decomposition = DecompositionPotential::Parallel;
    let unknown = choose(
        &profile,
        Some(view),
        OverheadEstimate::unknown(),
        HistoricalQuality::unknown(),
    );
    assert_eq!(unknown.kind, StrategyKind::DependencyGraph);

    let replaced = choose(
        &profile,
        Some(view),
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![
                observed(StrategyKind::DependencyGraph, 5, 100_000),
                observed(StrategyKind::CollaborativeSwarm, 5, 900_000),
            ],
        },
    );
    assert_eq!(replaced.kind, StrategyKind::CollaborativeSwarm);
    assert_eq!(replaced.swarm_mode, Some(SwarmMode::Collaborative));
    assert_eq!(replaced.agent_ceiling.map(NonZeroU32::get), Some(2));
    assert!(
        rejected(&replaced, StrategyKind::DependencyGraph)
            .contains("graph quality is known-poor and a swarm is known-adequate")
    );

    let blocked = choose(
        &profile,
        Some(view),
        OverheadEstimate {
            solo_attempt: Some(10),
            graph_coordination: Some(10),
            multi_agent: Some(1_000),
            loop_extra_attempts: None,
        },
        HistoricalQuality {
            observations: vec![
                observed(StrategyKind::DependencyGraph, 5, 100_000),
                observed(StrategyKind::CollaborativeSwarm, 5, 900_000),
            ],
        },
    );
    assert_eq!(blocked.kind, StrategyKind::DependencyGraph);
    assert!(reasons(&blocked).contains(
        "multi-agent overhead exceeds graph unit work, so a swarm does not replace the graph"
    ));
}

#[test]
fn competitive_execution_requires_known_poor_collaboration() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    profile.risk = RiskLevel::Low;
    profile.decomposition = DecompositionPotential::Parallel;
    let selection = choose(
        &profile,
        Some(graph_view(
            DecompositionReason::IndependentRequirements,
            4,
            0,
        )),
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![
                observed(StrategyKind::DependencyGraph, 6, 10_000),
                observed(StrategyKind::CollaborativeSwarm, 6, 20_000),
                observed(StrategyKind::CompetitiveExecution, 6, 850_000),
            ],
        },
    );
    assert_eq!(selection.kind, StrategyKind::CompetitiveExecution);
    assert_eq!(selection.style, ExecutionStyle::Swarm);
    assert_eq!(selection.swarm_mode, Some(SwarmMode::Competitive));
    assert_style_roundtrip(&selection);
    assert!(
        rejected(&selection, StrategyKind::CollaborativeSwarm)
            .contains("collaborative swarm quality is known-poor")
    );
}

#[test]
fn known_poor_graph_with_edges_stays_a_graph_for_replanning() {
    let mut profile = base_profile();
    profile.complexity = Complexity::High;
    let selection = choose(
        &profile,
        Some(graph_view(DecompositionReason::ExplicitDependencies, 3, 1)),
        OverheadEstimate::unknown(),
        HistoricalQuality {
            observations: vec![observed(StrategyKind::DependencyGraph, 4, 100_000)],
        },
    );
    assert_eq!(selection.kind, StrategyKind::DependencyGraph);
    assert!(selection.quality.is_poor());
    assert!(
        reasons(&selection)
            .contains("known-poor dependency_graph quality does not switch this selection")
    );
    assert!(rejected(&selection, StrategyKind::CollaborativeSwarm).contains("not warranted"));
}

#[test]
fn invalid_history_and_decomposition_fail_closed() {
    let profile = base_profile();
    let duplicate = select_strategy(&StrategySelectRequest {
        profile: &profile,
        decomposition: None,
        overhead: OverheadEstimate::unknown(),
        history: HistoricalQuality {
            observations: vec![
                observed(StrategyKind::Solo, 1, 100_000),
                observed(StrategyKind::Solo, 2, 900_000),
            ],
        },
    });
    assert_eq!(
        duplicate,
        Err(StrategySelectError::DuplicateHistory {
            kind: StrategyKind::Solo
        })
    );

    let range = select_strategy(&StrategySelectRequest {
        profile: &profile,
        decomposition: None,
        overhead: OverheadEstimate::unknown(),
        history: HistoricalQuality {
            observations: vec![observed(StrategyKind::Solo, 1, 1_000_001)],
        },
    });
    assert_eq!(
        range,
        Err(StrategySelectError::AcceptanceOutOfRange {
            kind: StrategyKind::Solo,
            acceptance_millionths: 1_000_001
        })
    );

    let coarse = select_strategy(&StrategySelectRequest {
        profile: &profile,
        decomposition: Some(DecompositionView {
            shape: PlanShape::Coarse,
            reason: DecompositionReason::SingleCriterion,
            units: 2,
            dependency_edges: 0,
        }),
        overhead: OverheadEstimate::unknown(),
        history: HistoricalQuality::unknown(),
    });
    assert!(matches!(
        coarse,
        Err(StrategySelectError::InconsistentDecomposition(_))
    ));
}

fn root() -> RootTaskId {
    "00000000-0000-4000-8000-000000000149".parse().unwrap()
}

fn must(objective: &str, items: &[(&str, &str)]) -> RequirementsContract {
    RequirementsContract {
        original_request: objective.to_string(),
        user_intent: objective.to_string(),
        must: items
            .iter()
            .map(|(id, statement)| RequirementConstraint {
                id: (*id).to_string(),
                statement: (*statement).to_string(),
                ground: UserGround::User,
            })
            .collect(),
        should: vec![],
        out_of_scope: vec![],
        scenarios: vec![],
        assumptions: vec![],
        dependencies: vec![],
        nonfunctional: vec![],
    }
}

fn checks(items: &[(&str, &str, &str)]) -> AcceptanceContract {
    AcceptanceContract {
        criteria: items
            .iter()
            .map(|(id, requirement, outcome)| AcceptanceCriterion {
                id: (*id).to_string(),
                requirement_id: (*requirement).to_string(),
                outcome: (*outcome).to_string(),
                test_method: "Run the unit command and require exit status 0.".into(),
                evidence: "process exit status 0".into(),
            })
            .collect(),
        negative_cases: vec![],
    }
}
