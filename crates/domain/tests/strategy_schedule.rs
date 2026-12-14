use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;

use arma_domain::{
    AcceptanceCriterionId, EvidenceRequirement, ExecutionStyle, LockMode, NodeDependency,
    NodeObservation, NodeRole, NodeScheduleState, PrerequisiteOutcome, ResourceId,
    ResourceRequirement, Role, RoleBudget, RolePolicy, RootTaskId, ScheduleSnapshot, SchemaVersion,
    StopCondition, StrategyBudget, StrategyNode, StrategyNodeId, StrategyParentCaps, StrategyPlan,
    StrategyPlanError, StrategyScheduleError, resource_claims_conflict,
};
use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use serde_json::json;

fn nid(value: u128) -> StrategyNodeId {
    format!("00000000-0000-4000-8000-{value:012x}")
        .parse()
        .unwrap()
}

fn root_task() -> RootTaskId {
    "00000000-0000-4000-8000-000000000010".parse().unwrap()
}

fn cid(value: u128) -> AcceptanceCriterionId {
    format!("00000000-0000-4000-8000-{:012x}", value + 0x100)
        .parse()
        .unwrap()
}

fn edge(prerequisite: StrategyNodeId, required_outcome: PrerequisiteOutcome) -> NodeDependency {
    NodeDependency {
        prerequisite,
        required_outcome,
    }
}

fn workspace(mode: LockMode) -> ResourceRequirement {
    ResourceRequirement::Workspace { mode }
}

fn named(key: &str, mode: LockMode) -> ResourceRequirement {
    ResourceRequirement::Named {
        key: key.to_owned(),
        mode,
    }
}

fn node(
    id: StrategyNodeId,
    style: ExecutionStyle,
    dependencies: Vec<NodeDependency>,
    resources: Vec<ResourceRequirement>,
) -> StrategyNode {
    let criterion = cid(1);
    StrategyNode {
        id,
        style,
        swarm_mode: None,
        roles: vec![NodeRole {
            policy: RolePolicy {
                role: Role::Executor,
                preferred_route: None,
                reasoning_effort: None,
                fallback_routes: Vec::new(),
                budget: RoleBudget::Inherit {},
            },
            agents: NonZeroU32::MIN,
        }],
        dependencies,
        acceptance: vec![criterion],
        budget: StrategyBudget {
            token_ceiling: None,
            attempt_ceiling: None,
            time_ms_ceiling: None,
            spend: RoleBudget::Inherit {},
        },
        evidence: vec![EvidenceRequirement {
            key: "proof".into(),
            description: "criterion discharged".into(),
            criterion_id: criterion,
        }],
        stop_conditions: vec![StopCondition::Success],
        resources,
    }
}

fn plan(nodes: Vec<StrategyNode>) -> StrategyPlan {
    let entry_nodes = nodes
        .iter()
        .filter(|node| node.dependencies.is_empty())
        .map(|node| node.id)
        .collect();
    StrategyPlan {
        schema_version: SchemaVersion::V1,
        root_task_id: root_task(),
        entry_nodes,
        nodes,
        budget: StrategyBudget {
            token_ceiling: None,
            attempt_ceiling: None,
            time_ms_ceiling: None,
            spend: RoleBudget::Inherit {},
        },
        stop_conditions: vec![StopCondition::Success],
    }
}

fn parent() -> StrategyParentCaps {
    StrategyParentCaps::default()
}

fn observe(records: &[(StrategyNodeId, NodeScheduleState)]) -> ScheduleSnapshot {
    ScheduleSnapshot {
        nodes: records
            .iter()
            .map(|(id, state)| NodeObservation {
                id: *id,
                state: *state,
            })
            .collect(),
    }
}

fn ready(plan: &StrategyPlan, snapshot: &ScheduleSnapshot) -> Vec<StrategyNodeId> {
    plan.ready_set(&parent(), snapshot).unwrap()
}

#[test]
fn omitted_resources_stay_absent_and_present_claims_round_trip() {
    let bare = plan(vec![node(nid(1), ExecutionStyle::Direct, vec![], vec![])]);
    let value = serde_json::to_value(&bare).unwrap();
    assert!(value["nodes"][0].get("resources").is_none());
    assert_eq!(serde_json::from_value::<StrategyPlan>(value).unwrap(), bare);

    let claimed = plan(vec![node(
        nid(1),
        ExecutionStyle::Direct,
        vec![],
        vec![
            workspace(LockMode::Exclusive),
            named("gpu", LockMode::Shared),
        ],
    )]);
    let value = serde_json::to_value(&claimed).unwrap();
    assert_eq!(
        value["nodes"][0]["resources"],
        json!([
            {"kind": "workspace", "mode": "exclusive"},
            {"kind": "named", "key": "gpu", "mode": "shared"}
        ])
    );
    assert_eq!(
        serde_json::from_value::<StrategyPlan>(value).unwrap(),
        claimed
    );
}

#[test]
fn resource_requirements_fail_closed() {
    assert!(
        serde_json::from_value::<ResourceRequirement>(
            json!({"kind": "volume", "mode": "exclusive"})
        )
        .is_err()
    );
    assert!(
        serde_json::from_value::<ResourceRequirement>(
            json!({"kind": "workspace", "mode": "exclusive", "key": "x"})
        )
        .is_err()
    );
    assert!(serde_json::from_value::<ResourceRequirement>(json!({"kind": "workspace"})).is_err());
    assert!(serde_json::from_value::<LockMode>(json!("advisory")).is_err());
    assert!(serde_json::from_value::<NodeScheduleState>(json!("pending")).is_err());
    assert!(
        serde_json::from_value::<ScheduleSnapshot>(json!({"nodes": [], "extra": true})).is_err()
    );

    let mut claimed = plan(vec![node(
        nid(1),
        ExecutionStyle::Direct,
        vec![],
        vec![named("", LockMode::Exclusive)],
    )]);
    assert_eq!(
        claimed.validate(&parent()),
        Err(StrategyPlanError::EmptyResourceKey(nid(1)))
    );

    claimed.nodes[0].resources = vec![workspace(LockMode::Shared), workspace(LockMode::Exclusive)];
    assert_eq!(
        claimed.validate(&parent()),
        Err(StrategyPlanError::DuplicateResource {
            node: nid(1),
            resource: ResourceId::Workspace,
        })
    );

    claimed.nodes[0].resources = vec![
        named("gpu", LockMode::Shared),
        named("gpu", LockMode::Exclusive),
    ];
    assert_eq!(
        claimed.validate(&parent()),
        Err(StrategyPlanError::DuplicateResource {
            node: nid(1),
            resource: ResourceId::Named("gpu".into()),
        })
    );
    assert_eq!(
        claimed.ready_set(&parent(), &ScheduleSnapshot::empty()),
        Err(StrategyScheduleError::Plan(
            StrategyPlanError::DuplicateResource {
                node: nid(1),
                resource: ResourceId::Named("gpu".into()),
            }
        ))
    );
}

#[test]
fn outcome_satisfaction_truth_table() {
    for state in [
        NodeScheduleState::Running,
        NodeScheduleState::Succeeded,
        NodeScheduleState::Failed,
        NodeScheduleState::Cancelled,
    ] {
        assert_eq!(
            PrerequisiteOutcome::Succeeded.is_satisfied_by(state),
            state == NodeScheduleState::Succeeded
        );
        assert_eq!(
            PrerequisiteOutcome::Failed.is_satisfied_by(state),
            state == NodeScheduleState::Failed
        );
        assert_eq!(
            PrerequisiteOutcome::Terminal.is_satisfied_by(state),
            matches!(
                state,
                NodeScheduleState::Succeeded | NodeScheduleState::Failed
            )
        );
    }
}

#[test]
fn ready_set_follows_required_outcomes_and_author_order() {
    let first = nid(2);
    let second = nid(1);
    let join = nid(3);
    let retry = nid(4);
    let graph = plan(vec![
        node(first, ExecutionStyle::Direct, vec![], vec![]),
        node(second, ExecutionStyle::Graph, vec![], vec![]),
        node(
            join,
            ExecutionStyle::Graph,
            vec![
                edge(first, PrerequisiteOutcome::Succeeded),
                edge(second, PrerequisiteOutcome::Succeeded),
            ],
            vec![],
        ),
        node(
            retry,
            ExecutionStyle::Direct,
            vec![edge(first, PrerequisiteOutcome::Failed)],
            vec![],
        ),
    ]);
    graph.validate(&parent()).unwrap();
    assert_eq!(
        graph.topological_order().unwrap(),
        vec![first, second, join, retry]
    );
    assert_eq!(
        ready(&graph, &ScheduleSnapshot::empty()),
        vec![first, second]
    );

    let first_ok = observe(&[(first, NodeScheduleState::Succeeded)]);
    assert_eq!(ready(&graph, &first_ok), vec![second]);
    let both_ok = observe(&[
        (second, NodeScheduleState::Succeeded),
        (first, NodeScheduleState::Succeeded),
    ]);
    assert_eq!(ready(&graph, &both_ok), vec![join]);
    let swapped = observe(&[
        (first, NodeScheduleState::Succeeded),
        (second, NodeScheduleState::Succeeded),
    ]);
    assert_eq!(ready(&graph, &swapped), ready(&graph, &both_ok));

    let first_failed = observe(&[(first, NodeScheduleState::Failed)]);
    assert_eq!(ready(&graph, &first_failed), vec![second, retry]);
    let mixed = observe(&[
        (first, NodeScheduleState::Succeeded),
        (second, NodeScheduleState::Failed),
    ]);
    assert!(ready(&graph, &mixed).is_empty());
    let cancelled = observe(&[(first, NodeScheduleState::Cancelled)]);
    assert_eq!(ready(&graph, &cancelled), vec![second]);
}

#[test]
fn terminal_outcome_accepts_success_or_failure_not_cancel() {
    let source = nid(1);
    let next = nid(2);
    let graph = plan(vec![
        node(source, ExecutionStyle::Direct, vec![], vec![]),
        node(
            next,
            ExecutionStyle::Graph,
            vec![edge(source, PrerequisiteOutcome::Terminal)],
            vec![],
        ),
    ]);
    assert!(ready(&graph, &observe(&[(source, NodeScheduleState::Cancelled)])).is_empty());
    assert_eq!(
        ready(&graph, &observe(&[(source, NodeScheduleState::Succeeded)])),
        vec![next]
    );
    assert_eq!(
        ready(&graph, &observe(&[(source, NodeScheduleState::Failed)])),
        vec![next]
    );
    assert!(ready(&graph, &observe(&[(source, NodeScheduleState::Running)])).is_empty());
}

#[test]
fn started_finished_and_done_nodes_are_not_ready() {
    let only = nid(1);
    let graph = plan(vec![node(only, ExecutionStyle::Direct, vec![], vec![])]);
    for state in [
        NodeScheduleState::Running,
        NodeScheduleState::Succeeded,
        NodeScheduleState::Failed,
        NodeScheduleState::Cancelled,
    ] {
        assert!(ready(&graph, &observe(&[(only, state)])).is_empty());
    }

    let source = nid(1);
    let blocked = nid(2);
    let waiting = plan(vec![
        node(source, ExecutionStyle::Direct, vec![], vec![]),
        node(
            blocked,
            ExecutionStyle::Direct,
            vec![edge(source, PrerequisiteOutcome::Succeeded)],
            vec![],
        ),
    ]);
    assert!(ready(&waiting, &observe(&[(source, NodeScheduleState::Running)])).is_empty());
    let done = observe(&[
        (source, NodeScheduleState::Succeeded),
        (blocked, NodeScheduleState::Succeeded),
    ]);
    assert!(ready(&waiting, &done).is_empty());
}

#[test]
fn held_locks_block_conflicting_nodes_and_release_on_terminal() {
    let earlier = nid(2);
    let later = nid(1);
    let exclusive = plan(vec![
        node(
            earlier,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Exclusive)],
        ),
        node(
            later,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Exclusive)],
        ),
    ]);
    assert_eq!(
        ready(&exclusive, &ScheduleSnapshot::empty()),
        vec![earlier, later]
    );
    assert!(
        ready(
            &exclusive,
            &observe(&[(earlier, NodeScheduleState::Running)])
        )
        .is_empty()
    );
    assert_eq!(
        ready(
            &exclusive,
            &observe(&[(earlier, NodeScheduleState::Succeeded)])
        ),
        vec![later]
    );

    let shared = plan(vec![
        node(
            earlier,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Shared)],
        ),
        node(
            later,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Shared)],
        ),
    ]);
    assert_eq!(
        ready(&shared, &observe(&[(earlier, NodeScheduleState::Running)])),
        vec![later]
    );

    let mixed = plan(vec![
        node(
            earlier,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Shared)],
        ),
        node(
            later,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Exclusive)],
        ),
    ]);
    assert!(ready(&mixed, &observe(&[(earlier, NodeScheduleState::Running)])).is_empty());

    let gpu = plan(vec![
        node(
            earlier,
            ExecutionStyle::Direct,
            vec![],
            vec![named("gpu", LockMode::Exclusive)],
        ),
        node(
            later,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Exclusive)],
        ),
    ]);
    assert_eq!(
        ready(&gpu, &observe(&[(earlier, NodeScheduleState::Running)])),
        vec![later]
    );
    let mut case_key = plan(vec![
        node(
            earlier,
            ExecutionStyle::Direct,
            vec![],
            vec![named("gpu", LockMode::Exclusive)],
        ),
        node(
            later,
            ExecutionStyle::Direct,
            vec![],
            vec![named("GPU", LockMode::Shared)],
        ),
    ]);
    assert_eq!(
        ready(
            &case_key,
            &observe(&[(earlier, NodeScheduleState::Running)])
        ),
        vec![later]
    );
    case_key.nodes[1].resources = vec![named("gpu", LockMode::Shared)];
    assert!(
        ready(
            &case_key,
            &observe(&[(earlier, NodeScheduleState::Running)])
        )
        .is_empty()
    );
}

#[test]
fn inconsistent_snapshots_are_rejected() {
    let source = nid(1);
    let child = nid(2);
    let sibling = nid(3);
    let graph = plan(vec![
        node(source, ExecutionStyle::Direct, vec![], vec![]),
        node(sibling, ExecutionStyle::Direct, vec![], vec![]),
        node(
            child,
            ExecutionStyle::Graph,
            vec![
                edge(source, PrerequisiteOutcome::Succeeded),
                edge(sibling, PrerequisiteOutcome::Failed),
            ],
            vec![],
        ),
    ]);
    assert_eq!(
        graph.ready_set(&parent(), &observe(&[(child, NodeScheduleState::Running)])),
        Err(StrategyScheduleError::StartedBeforePrerequisite {
            node: child,
            state: NodeScheduleState::Running,
            prerequisite: source,
            required: PrerequisiteOutcome::Succeeded,
        })
    );
    assert_eq!(
        graph.ready_set(
            &parent(),
            &observe(&[
                (source, NodeScheduleState::Succeeded),
                (child, NodeScheduleState::Succeeded),
            ])
        ),
        Err(StrategyScheduleError::StartedBeforePrerequisite {
            node: child,
            state: NodeScheduleState::Succeeded,
            prerequisite: sibling,
            required: PrerequisiteOutcome::Failed,
        })
    );

    assert_eq!(
        graph.ready_set(
            &parent(),
            &observe(&[(nid(9), NodeScheduleState::Succeeded)])
        ),
        Err(StrategyScheduleError::UnknownNode(nid(9)))
    );
    assert_eq!(
        graph.ready_set(
            &parent(),
            &observe(&[
                (source, NodeScheduleState::Succeeded),
                (source, NodeScheduleState::Failed),
            ])
        ),
        Err(StrategyScheduleError::DuplicateObservation(source))
    );

    let locked = plan(vec![
        node(
            source,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Exclusive)],
        ),
        node(
            child,
            ExecutionStyle::Direct,
            vec![],
            vec![workspace(LockMode::Shared)],
        ),
    ]);
    assert_eq!(
        locked.ready_set(
            &parent(),
            &observe(&[
                (child, NodeScheduleState::Running),
                (source, NodeScheduleState::Running),
            ])
        ),
        Err(StrategyScheduleError::RunningResourceConflict {
            earlier: source,
            later: child,
        })
    );
}

#[test]
fn cycles_have_no_topological_order_or_ready_set() {
    let source = nid(1);
    let looped = nid(2);
    let graph = plan(vec![
        node(source, ExecutionStyle::Direct, vec![], vec![]),
        node(
            looped,
            ExecutionStyle::Graph,
            vec![
                edge(source, PrerequisiteOutcome::Succeeded),
                edge(looped, PrerequisiteOutcome::Terminal),
            ],
            vec![workspace(LockMode::Exclusive)],
        ),
    ]);
    assert_eq!(
        graph.validate(&parent()),
        Err(StrategyPlanError::DependencyCycle)
    );
    assert_eq!(
        graph.topological_order(),
        Err(StrategyPlanError::DependencyCycle)
    );
    assert_eq!(
        graph.ready_set(&parent(), &ScheduleSnapshot::empty()),
        Err(StrategyScheduleError::Plan(
            StrategyPlanError::DependencyCycle
        ))
    );
}

fn lock_mode(exclusive: bool) -> LockMode {
    if exclusive {
        LockMode::Exclusive
    } else {
        LockMode::Shared
    }
}

fn requirement(kind: u8, exclusive: bool) -> ResourceRequirement {
    match kind % 4 {
        0 => workspace(lock_mode(exclusive)),
        1 => named("a", lock_mode(exclusive)),
        2 => named("b", lock_mode(exclusive)),
        _ => named("gpu", lock_mode(exclusive)),
    }
}

fn dedup_resources(requirements: Vec<ResourceRequirement>) -> Vec<ResourceRequirement> {
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for requirement in requirements {
        if seen.insert(requirement.resource_id()) {
            unique.push(requirement);
        }
    }
    unique
}

fn direct_plan(
    author_ranks: &[usize],
    edges: &[Vec<(usize, PrerequisiteOutcome)>],
    resources: &[Vec<ResourceRequirement>],
) -> StrategyPlan {
    let ids: Vec<_> = (0..author_ranks.len())
        .map(|rank| nid(rank as u128 + 1))
        .collect();
    let mut nodes = Vec::with_capacity(author_ranks.len());
    for &rank in author_ranks {
        let dependencies = edges[rank]
            .iter()
            .map(|(prerequisite, outcome)| edge(ids[*prerequisite], *outcome))
            .collect();
        nodes.push(node(
            ids[rank],
            ExecutionStyle::Direct,
            dependencies,
            resources[rank].clone(),
        ));
    }
    plan(nodes)
}

fn arb_outcome() -> impl Strategy<Value = PrerequisiteOutcome> {
    prop_oneof![
        Just(PrerequisiteOutcome::Succeeded),
        Just(PrerequisiteOutcome::Failed),
        Just(PrerequisiteOutcome::Terminal),
    ]
}

fn arb_resources() -> impl Strategy<Value = Vec<ResourceRequirement>> {
    prop::collection::vec((any::<u8>(), any::<bool>()), 0..=3).prop_map(|items| {
        dedup_resources(
            items
                .into_iter()
                .map(|(kind, exclusive)| requirement(kind, exclusive))
                .collect(),
        )
    })
}

fn arb_dag() -> impl Strategy<Value = StrategyPlan> {
    (1usize..=6).prop_flat_map(|count| {
        (
            prop::collection::vec(any::<u64>(), count),
            prop::collection::vec(any::<u64>(), count),
            prop::collection::vec(arb_outcome(), count.saturating_mul(3).max(1)),
            prop::collection::vec(arb_resources(), count),
        )
            .prop_map(move |(keys, masks, outcomes, resources)| {
                let mut author_ranks: Vec<usize> = (0..count).collect();
                author_ranks.sort_by_key(|&rank| (keys[rank], rank));
                let mut edges = Vec::with_capacity(count);
                for rank in 0..count {
                    let mut deps = Vec::new();
                    for prerequisite in 0..rank {
                        if masks[rank] & (1u64 << prerequisite) != 0 {
                            let outcome = outcomes[rank * 3 + (prerequisite % 3)];
                            deps.push((prerequisite, outcome));
                        }
                    }
                    edges.push(deps);
                }
                direct_plan(&author_ranks, &edges, &resources)
            })
    })
}

fn arb_cycle() -> impl Strategy<Value = StrategyPlan> {
    (2usize..=6).prop_flat_map(|count| {
        (any::<usize>(), any::<bool>()).prop_map(move |(salt, two_cycle)| {
            let mut edges = vec![Vec::new(); count];
            for deps in edges.iter_mut().skip(1) {
                deps.push((0, PrerequisiteOutcome::Succeeded));
            }
            let left = 1 + (salt % (count - 1));
            if two_cycle && count >= 3 {
                let right = 1 + ((salt / 7) % (count - 1));
                if left != right {
                    edges[left].push((right, PrerequisiteOutcome::Succeeded));
                    edges[right].push((left, PrerequisiteOutcome::Failed));
                } else {
                    edges[left].push((left, PrerequisiteOutcome::Terminal));
                }
            } else {
                edges[left].push((left, PrerequisiteOutcome::Terminal));
            }
            let author: Vec<usize> = (0..count).collect();
            let resources = vec![vec![workspace(LockMode::Exclusive)]; count];
            direct_plan(&author, &edges, &resources)
        })
    })
}

fn assert_topological_order(
    plan: &StrategyPlan,
    order: &[StrategyNodeId],
) -> Result<(), TestCaseError> {
    let author: HashMap<_, _> = plan
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id, index))
        .collect();
    let mut placed = HashSet::new();
    prop_assert_eq!(order.len(), plan.nodes.len());
    for id in order {
        prop_assert!(author.contains_key(id));
        let mut best: Option<StrategyNodeId> = None;
        let mut best_index = usize::MAX;
        for node in &plan.nodes {
            if placed.contains(&node.id) {
                continue;
            }
            let unblocked = node
                .dependencies
                .iter()
                .all(|edge| placed.contains(&edge.prerequisite));
            if unblocked && author[&node.id] < best_index {
                best_index = author[&node.id];
                best = Some(node.id);
            }
        }
        prop_assert_eq!(best, Some(*id));
        placed.insert(*id);
    }
    Ok(())
}

fn observation_map(snapshot: &ScheduleSnapshot) -> HashMap<StrategyNodeId, NodeScheduleState> {
    snapshot
        .nodes
        .iter()
        .map(|observation| (observation.id, observation.state))
        .collect()
}

fn assert_ready_set(
    plan: &StrategyPlan,
    snapshot: &ScheduleSnapshot,
    ready: &[StrategyNodeId],
) -> Result<(), TestCaseError> {
    let observed = observation_map(snapshot);
    let author: HashMap<_, _> = plan
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id, index))
        .collect();
    let ready_ids: HashSet<_> = ready.iter().copied().collect();
    prop_assert_eq!(ready_ids.len(), ready.len());
    let mut previous = None;
    for id in ready {
        prop_assert!(author.contains_key(id));
        let index = author[id];
        if let Some(prior) = previous {
            prop_assert!(prior < index);
        }
        previous = Some(index);
        prop_assert!(!observed.contains_key(id));
    }

    let running: Vec<&StrategyNode> = plan
        .nodes
        .iter()
        .filter(|node| observed.get(&node.id) == Some(&NodeScheduleState::Running))
        .collect();
    for node in &plan.nodes {
        let pending = !observed.contains_key(&node.id);
        let deps_met = node.dependencies.iter().all(|edge| {
            observed
                .get(&edge.prerequisite)
                .is_some_and(|state| edge.required_outcome.is_satisfied_by(*state))
        });
        let locks_free = running
            .iter()
            .all(|holder| !resource_claims_conflict(&node.resources, &holder.resources));
        prop_assert_eq!(
            ready_ids.contains(&node.id),
            pending && deps_met && locks_free
        );
    }
    Ok(())
}

fn state_from_code(code: u8) -> NodeScheduleState {
    match code % 4 {
        0 => NodeScheduleState::Running,
        1 => NodeScheduleState::Succeeded,
        2 => NodeScheduleState::Failed,
        _ => NodeScheduleState::Cancelled,
    }
}

fn state_or_pending(code: u8) -> Option<NodeScheduleState> {
    match code % 5 {
        0 => None,
        other => Some(state_from_code(other)),
    }
}

fn finish_one_running(snapshot: &mut ScheduleSnapshot, code: u8) -> bool {
    let Some(observation) = snapshot
        .nodes
        .iter_mut()
        .find(|observation| observation.state == NodeScheduleState::Running)
    else {
        return false;
    };
    observation.state = match code % 3 {
        0 => NodeScheduleState::Succeeded,
        1 => NodeScheduleState::Failed,
        _ => NodeScheduleState::Cancelled,
    };
    true
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn accepted_graphs_have_a_stable_topological_order(plan in arb_dag()) {
        let caps = parent();
        prop_assert!(plan.validate(&caps).is_ok());
        let order = plan.topological_order().unwrap();
        prop_assert_eq!(order.clone(), plan.topological_order().unwrap());
        assert_topological_order(&plan, &order)?;
    }

    #[test]
    fn generated_cycles_are_rejected(plan in arb_cycle()) {
        prop_assert_eq!(
            plan.validate(&parent()),
            Err(StrategyPlanError::DependencyCycle)
        );
        prop_assert_eq!(
            plan.topological_order(),
            Err(StrategyPlanError::DependencyCycle)
        );
    }

    #[test]
    fn ready_set_never_starts_a_dependent_early(
        plan in arb_dag(),
        steps in prop::collection::vec((any::<usize>(), any::<u8>()), 0..16),
    ) {
        let caps = parent();
        let mut snapshot = ScheduleSnapshot::empty();
        for (pick, code) in steps {
            let ready = plan.ready_set(&caps, &snapshot).unwrap();
            let mut reversed = snapshot.clone();
            reversed.nodes.reverse();
            prop_assert_eq!(&ready, &plan.ready_set(&caps, &snapshot).unwrap());
            prop_assert_eq!(&ready, &plan.ready_set(&caps, &reversed).unwrap());
            assert_ready_set(&plan, &snapshot, &ready)?;
            if ready.is_empty() {
                if !finish_one_running(&mut snapshot, code) {
                    break;
                }
                continue;
            }
            if code % 5 == 0 && finish_one_running(&mut snapshot, code) {
                continue;
            }
            snapshot.nodes.push(NodeObservation {
                id: ready[pick % ready.len()],
                state: state_from_code(code),
            });
        }
        let ready = plan.ready_set(&caps, &snapshot).unwrap();
        assert_ready_set(&plan, &snapshot, &ready)?;
    }

    #[test]
    fn arbitrary_observations_keep_the_ready_invariant(
        plan in arb_dag(),
        codes in prop::collection::vec(any::<u8>(), 0..8),
    ) {
        let snapshot = ScheduleSnapshot {
            nodes: plan
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(index, node)| {
                    state_or_pending(codes.get(index).copied().unwrap_or(0))
                        .map(|state| NodeObservation { id: node.id, state })
                })
                .collect(),
        };
        match plan.ready_set(&parent(), &snapshot) {
            Ok(ready) => {
                prop_assert_eq!(&ready, &plan.ready_set(&parent(), &snapshot).unwrap());
                assert_ready_set(&plan, &snapshot, &ready)?;
            }
            Err(StrategyScheduleError::StartedBeforePrerequisite {
                node,
                state,
                prerequisite,
                required,
            }) => {
                let observed = observation_map(&snapshot);
                prop_assert_eq!(observed.get(&node).copied(), Some(state));
                let prerequisite_met = observed
                    .get(&prerequisite)
                    .is_some_and(|state| required.is_satisfied_by(*state));
                prop_assert!(!prerequisite_met);
                let has_edge = plan.nodes.iter().any(|candidate| {
                    candidate.id == node
                        && candidate.dependencies.iter().any(|edge| {
                            edge.prerequisite == prerequisite && edge.required_outcome == required
                        })
                });
                prop_assert!(has_edge);
            }
            Err(StrategyScheduleError::RunningResourceConflict { earlier, later }) => {
                let observed = observation_map(&snapshot);
                prop_assert_eq!(
                    observed.get(&earlier).copied(),
                    Some(NodeScheduleState::Running)
                );
                prop_assert_eq!(
                    observed.get(&later).copied(),
                    Some(NodeScheduleState::Running)
                );
                let earlier_at = plan
                    .nodes
                    .iter()
                    .position(|candidate| candidate.id == earlier);
                let later_at = plan.nodes.iter().position(|candidate| candidate.id == later);
                let author_ordered =
                    earlier_at.is_some_and(|earlier| later_at.is_some_and(|later| earlier < later));
                prop_assert!(author_ordered);
                let claims_conflict = match (
                    plan.nodes.iter().find(|candidate| candidate.id == earlier),
                    plan.nodes.iter().find(|candidate| candidate.id == later),
                ) {
                    (Some(left), Some(right)) => {
                        resource_claims_conflict(&left.resources, &right.resources)
                    }
                    _ => false,
                };
                prop_assert!(claims_conflict);
            }
            Err(other) => {
                let message = format!("unexpected schedule error {other:?}");
                prop_assert!(false, "{}", message);
            }
        }
    }
}
