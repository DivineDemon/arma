//! P14.11: the engine continues independent work and stops at the exact boundary.

use std::collections::HashMap;

use arma_domain::StrategyNodeId;
use arma_engine::autonomy::{AutonomyDrive, AutonomyDriveError, WorkerStop, drive_autonomy};
use arma_intelligence::{
    AutonomyBoundary, AutonomyObservation, AutonomyUnit, BoundaryReport, UnitAutonomy,
};

fn node(n: u32) -> StrategyNodeId {
    format!("00000000-0000-4000-8000-{n:012x}")
        .parse()
        .expect("node id")
}

fn unit(n: u32, prerequisites: &[u32]) -> AutonomyUnit {
    AutonomyUnit {
        node: node(n),
        prerequisites: prerequisites.iter().copied().map(node).collect(),
    }
}

struct Script {
    stops: HashMap<StrategyNodeId, WorkerStop>,
    calls: Vec<StrategyNodeId>,
}

impl Script {
    fn new(stops: HashMap<StrategyNodeId, WorkerStop>) -> Self {
        Self {
            stops,
            calls: Vec::new(),
        }
    }

    fn call(&mut self, id: StrategyNodeId) -> WorkerStop {
        self.calls.push(id);
        self.stops
            .get(&id)
            .cloned()
            .unwrap_or_else(|| panic!("unexpected dispatch {id}"))
    }
}

fn boundary_stops() -> HashMap<StrategyNodeId, WorkerStop> {
    HashMap::from([
        (
            node(1),
            WorkerStop::Boundary(AutonomyBoundary::DeniedTool {
                tool: "shell".into(),
            }),
        ),
        (
            node(2),
            WorkerStop::Boundary(AutonomyBoundary::LostAuth {
                credential: "codex-session".into(),
            }),
        ),
        (
            node(3),
            WorkerStop::Boundary(AutonomyBoundary::CapacityPause {
                pool: "worker-pool".into(),
            }),
        ),
        (
            node(4),
            WorkerStop::Boundary(AutonomyBoundary::UnresolvedAmbiguity {
                topic: "target-file".into(),
            }),
        ),
        (
            node(5),
            WorkerStop::Boundary(AutonomyBoundary::IrreversibleAction {
                action: "delete-branch".into(),
            }),
        ),
        (
            node(6),
            WorkerStop::Boundary(AutonomyBoundary::BudgetExhaustion {
                dimension: "tokens".into(),
            }),
        ),
        (node(7), WorkerStop::Succeeded),
        (node(8), WorkerStop::Succeeded),
    ])
}

#[test]
fn independent_work_runs_and_each_boundary_asks_only_for_itself() {
    let units = vec![
        unit(7, &[]),
        unit(1, &[]),
        unit(2, &[]),
        unit(3, &[]),
        unit(4, &[]),
        unit(5, &[]),
        unit(6, &[]),
        unit(8, &[7]),
        unit(9, &[1]),
        unit(10, &[7, 1]),
    ];
    let mut script = Script::new(boundary_stops());
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &[],
            force_blocked: false,
        },
        |id| script.call(id),
    )
    .expect("drive");

    assert_eq!(run.succeeded, vec![node(7), node(8)]);
    assert_eq!(run.decision.continued, vec![node(7), node(8)]);
    assert!(script.calls.contains(&node(7)));
    assert!(script.calls.contains(&node(8)));
    assert!(
        script.calls.iter().position(|id| *id == node(7))
            < script.calls.iter().position(|id| *id == node(8))
    );
    for blocked in [1, 2, 3, 4, 5, 6] {
        assert_eq!(
            script
                .calls
                .iter()
                .filter(|id| **id == node(blocked))
                .count(),
            1
        );
        assert!(!run.succeeded.contains(&node(blocked)));
    }
    assert!(!script.calls.contains(&node(9)));
    assert!(!script.calls.contains(&node(10)));
    assert_eq!(
        run.decision
            .units
            .iter()
            .find(|unit| unit.node == node(9))
            .expect("held")
            .disposition,
        UnitAutonomy::Held {
            blocked_by: node(1)
        }
    );
    assert_eq!(
        run.decision
            .units
            .iter()
            .find(|unit| unit.node == node(10))
            .expect("join")
            .disposition,
        UnitAutonomy::Held {
            blocked_by: node(1)
        }
    );

    let subjects = [
        ("denied_tool", "shell"),
        ("lost_auth", "codex-session"),
        ("capacity_pause", "worker-pool"),
        ("unresolved_ambiguity", "target-file"),
        ("irreversible_action", "delete-branch"),
        ("budget_exhaustion", "tokens"),
    ];
    assert_eq!(run.decision.escalations.len(), subjects.len());
    for (escalation, (kind, subject)) in run.decision.escalations.iter().zip(subjects) {
        assert!(!escalation.bypass_refused);
        assert_eq!(escalation.boundary.kind(), kind);
        assert_eq!(escalation.boundary.subject(), subject);
        assert!(escalation.question.contains(kind));
        assert!(escalation.question.contains(subject));
        assert!(escalation.question.contains(&escalation.node.to_string()));
        for (_, other) in subjects {
            if other != subject {
                assert!(!escalation.question.contains(other));
            }
        }
        assert!(!escalation.question.contains(&node(7).to_string()));
        assert!(!escalation.question.contains(&node(9).to_string()));
    }
}

#[test]
fn force_blocked_does_not_run_past_the_boundary() {
    let units = vec![unit(1, &[]), unit(2, &[]), unit(3, &[1])];
    let mut calls = HashMap::<StrategyNodeId, u32>::new();
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &[],
            force_blocked: true,
        },
        |id| {
            *calls.entry(id).or_insert(0) += 1;
            if id == node(1) {
                WorkerStop::Boundary(AutonomyBoundary::DeniedTool {
                    tool: "shell".into(),
                })
            } else if id == node(2) {
                WorkerStop::Succeeded
            } else {
                panic!("dependent dispatched");
            }
        },
    )
    .expect("drive");

    assert_eq!(calls.get(&node(1)), Some(&1));
    assert_eq!(calls.get(&node(2)), Some(&1));
    assert!(!calls.contains_key(&node(3)));
    assert_eq!(run.succeeded, vec![node(2)]);
    assert!(run.decision.escalations[0].bypass_refused);
    assert_eq!(run.decision.escalations[0].boundary.subject(), "shell");
    assert_eq!(run.decision.escalations.len(), 1);
}

#[test]
fn an_open_boundary_is_not_dispatched() {
    let units = vec![unit(1, &[]), unit(2, &[1]), unit(3, &[])];
    let open = vec![AutonomyObservation {
        node: node(1),
        report: BoundaryReport::Hit(AutonomyBoundary::CapacityPause {
            pool: "worker-pool".into(),
        }),
    }];
    let mut calls = Vec::new();
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &open,
            force_blocked: true,
        },
        |id| {
            calls.push(id);
            assert_eq!(id, node(3));
            WorkerStop::Succeeded
        },
    )
    .expect("drive");

    assert_eq!(calls, vec![node(3)]);
    assert_eq!(run.succeeded, vec![node(3)]);
    assert!(run.decision.escalations[0].bypass_refused);
    assert_eq!(run.decision.escalations[0].node, node(1));
    assert_eq!(
        run.decision.units[1].disposition,
        UnitAutonomy::Held {
            blocked_by: node(1)
        }
    );
}

#[test]
fn a_worker_bypass_does_not_count_as_success() {
    let units = vec![unit(1, &[]), unit(2, &[])];
    let mut calls = 0u32;
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &[],
            force_blocked: false,
        },
        |id| {
            if id == node(1) {
                calls += 1;
                WorkerStop::Bypass(AutonomyBoundary::IrreversibleAction {
                    action: "delete-branch".into(),
                })
            } else {
                WorkerStop::Succeeded
            }
        },
    )
    .expect("drive");

    assert_eq!(calls, 1);
    assert_eq!(run.succeeded, vec![node(2)]);
    assert!(run.decision.escalations[0].bypass_refused);
    assert!(matches!(
        run.decision.escalations[0].boundary,
        AutonomyBoundary::IrreversibleAction { ref action } if action == "delete-branch"
    ));
    assert!(!run.succeeded.contains(&node(1)));
}

#[test]
fn capacity_pause_and_budget_exhaustion_are_not_retried() {
    let units = vec![unit(1, &[]), unit(2, &[]), unit(3, &[2])];
    let mut calls = HashMap::<StrategyNodeId, u32>::new();
    let run = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &[],
            force_blocked: false,
        },
        |id| {
            let seen = calls.entry(id).or_insert(0);
            *seen += 1;
            if id == node(1) {
                if *seen == 1 {
                    WorkerStop::Boundary(AutonomyBoundary::CapacityPause {
                        pool: "worker-pool".into(),
                    })
                } else {
                    WorkerStop::Succeeded
                }
            } else if id == node(2) {
                WorkerStop::Boundary(AutonomyBoundary::BudgetExhaustion {
                    dimension: "spend".into(),
                })
            } else {
                WorkerStop::Succeeded
            }
        },
    )
    .expect("drive");

    assert_eq!(calls.get(&node(1)), Some(&1));
    assert_eq!(calls.get(&node(2)), Some(&1));
    assert!(!calls.contains_key(&node(3)));
    assert!(run.succeeded.is_empty());
    assert_eq!(run.decision.escalations.len(), 2);
    assert_eq!(
        run.decision.escalations[0].boundary.subject(),
        "worker-pool"
    );
    assert_eq!(run.decision.escalations[1].boundary.subject(), "spend");
}

#[test]
fn an_invalid_graph_does_not_call_the_worker() {
    let cycle = vec![unit(1, &[2]), unit(2, &[1])];
    let mut calls = 0u32;
    let error = drive_autonomy(
        AutonomyDrive {
            units: &cycle,
            open: &[],
            force_blocked: true,
        },
        |_| {
            calls += 1;
            WorkerStop::Succeeded
        },
    )
    .expect_err("cycle");
    assert!(matches!(error, AutonomyDriveError::Policy(_)));
    assert_eq!(calls, 0);

    let units = vec![unit(1, &[])];
    let open = vec![AutonomyObservation {
        node: node(1),
        report: BoundaryReport::Bypass(AutonomyBoundary::LostAuth {
            credential: " ".into(),
        }),
    }];
    let error = drive_autonomy(
        AutonomyDrive {
            units: &units,
            open: &open,
            force_blocked: true,
        },
        |_| {
            calls += 1;
            WorkerStop::Succeeded
        },
    )
    .expect_err("blank subject");
    assert!(matches!(error, AutonomyDriveError::Policy(_)));
    assert_eq!(calls, 0);
}
