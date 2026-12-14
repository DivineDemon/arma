//! P14.11: autonomy policy. Offline only; no model calls.

use arma_domain::StrategyNodeId;
use arma_intelligence::{
    AutonomyBoundary, AutonomyError, AutonomyObservation, AutonomyRequest, AutonomyUnit,
    BoundaryReport, UnitAutonomy, decide_autonomy,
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

fn hit(n: u32, boundary: AutonomyBoundary) -> AutonomyObservation {
    AutonomyObservation {
        node: node(n),
        report: BoundaryReport::Hit(boundary),
    }
}

fn boundaries() -> [AutonomyBoundary; 6] {
    [
        AutonomyBoundary::DeniedTool {
            tool: "shell".into(),
        },
        AutonomyBoundary::LostAuth {
            credential: "codex-session".into(),
        },
        AutonomyBoundary::CapacityPause {
            pool: "worker-pool".into(),
        },
        AutonomyBoundary::UnresolvedAmbiguity {
            topic: "target-file".into(),
        },
        AutonomyBoundary::IrreversibleAction {
            action: "delete-branch".into(),
        },
        AutonomyBoundary::BudgetExhaustion {
            dimension: "tokens".into(),
        },
    ]
}

#[test]
fn each_boundary_escalates_only_that_node_and_continues_the_sibling() {
    for boundary in boundaries() {
        let subject = boundary.subject().to_string();
        let kind = boundary.kind();
        let units = vec![unit(1, &[]), unit(2, &[]), unit(3, &[1])];
        let reports = vec![hit(1, boundary)];
        let decision = decide_autonomy(&AutonomyRequest {
            units: &units,
            reports: &reports,
        })
        .expect("decision");

        assert_eq!(decision.continued, vec![node(2)]);
        assert_eq!(decision.escalations.len(), 1);
        let escalation = &decision.escalations[0];
        assert_eq!(escalation.node, node(1));
        assert!(!escalation.bypass_refused);
        assert_eq!(escalation.boundary.kind(), kind);
        assert_eq!(escalation.boundary.subject(), subject);
        assert_eq!(
            escalation.question,
            format!(
                "human input required for {kind} '{subject}' on node {}",
                node(1)
            )
        );
        assert!(escalation.question.contains(&node(1).to_string()));
        assert!(!escalation.question.contains(&node(2).to_string()));
        assert!(!escalation.question.contains(&node(3).to_string()));

        let disposition = |n: u32| {
            decision
                .units
                .iter()
                .find(|unit| unit.node == node(n))
                .expect("unit")
                .disposition
                .clone()
        };
        assert_eq!(disposition(1), UnitAutonomy::Escalate);
        assert_eq!(disposition(2), UnitAutonomy::Continue);
        assert_eq!(
            disposition(3),
            UnitAutonomy::Held {
                blocked_by: node(1)
            }
        );
    }
}

#[test]
fn bypass_report_refuses_the_boundary_and_keeps_the_sibling_eligible() {
    let units = vec![unit(1, &[]), unit(2, &[]), unit(3, &[1])];
    let reports = vec![AutonomyObservation {
        node: node(1),
        report: BoundaryReport::Bypass(AutonomyBoundary::DeniedTool {
            tool: "shell".into(),
        }),
    }];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &reports,
    })
    .expect("decision");

    assert_eq!(decision.continued, vec![node(2)]);
    assert!(decision.escalations[0].bypass_refused);
    assert!(matches!(
        decision.escalations[0].boundary,
        AutonomyBoundary::DeniedTool { ref tool } if tool == "shell"
    ));
    assert!(matches!(
        decision.units[2].disposition,
        UnitAutonomy::Held { blocked_by } if blocked_by == node(1)
    ));
}

#[test]
fn questions_name_only_their_own_boundary() {
    let units = vec![unit(1, &[]), unit(2, &[]), unit(3, &[])];
    let reports = vec![
        hit(
            1,
            AutonomyBoundary::DeniedTool {
                tool: "shell".into(),
            },
        ),
        hit(
            2,
            AutonomyBoundary::LostAuth {
                credential: "codex-session".into(),
            },
        ),
    ];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &reports,
    })
    .expect("decision");

    assert_eq!(decision.continued, vec![node(3)]);
    assert_eq!(decision.escalations.len(), 2);
    let tool = &decision.escalations[0].question;
    let auth = &decision.escalations[1].question;
    assert!(tool.contains("denied_tool"));
    assert!(tool.contains("shell"));
    assert!(tool.contains(&node(1).to_string()));
    assert!(!tool.contains("codex-session"));
    assert!(!tool.contains(&node(2).to_string()));
    assert!(auth.contains("lost_auth"));
    assert!(auth.contains("codex-session"));
    assert!(auth.contains(&node(2).to_string()));
    assert!(!auth.contains("shell"));
    assert!(!auth.contains(&node(1).to_string()));
    assert!(!tool.contains(&node(3).to_string()));
    assert!(!auth.contains(&node(3).to_string()));
}

#[test]
fn dependents_are_held_by_the_escalated_ancestor() {
    let units = vec![unit(1, &[]), unit(2, &[1]), unit(3, &[2])];
    let reports = vec![hit(
        1,
        AutonomyBoundary::CapacityPause {
            pool: "worker-pool".into(),
        },
    )];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &reports,
    })
    .expect("decision");

    assert!(decision.continued.is_empty());
    assert_eq!(decision.escalations.len(), 1);
    assert_eq!(decision.escalations[0].boundary.subject(), "worker-pool");
    assert_eq!(
        decision.units[1].disposition,
        UnitAutonomy::Held {
            blocked_by: node(1)
        }
    );
    assert_eq!(
        decision.units[2].disposition,
        UnitAutonomy::Held {
            blocked_by: node(1)
        }
    );
}

#[test]
fn a_prerequisite_of_a_blocked_node_stays_eligible() {
    let units = vec![unit(1, &[]), unit(2, &[1])];
    let reports = vec![hit(
        2,
        AutonomyBoundary::BudgetExhaustion {
            dimension: "tokens".into(),
        },
    )];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &reports,
    })
    .expect("decision");

    assert_eq!(decision.continued, vec![node(1)]);
    assert_eq!(decision.units[1].disposition, UnitAutonomy::Escalate);
    assert_eq!(decision.escalations[0].node, node(2));
    assert!(
        !decision.escalations[0]
            .question
            .contains(&node(1).to_string())
    );
}

#[test]
fn own_report_escalates_even_when_a_prerequisite_is_blocked() {
    let units = vec![unit(1, &[]), unit(2, &[1])];
    let reports = vec![
        hit(
            1,
            AutonomyBoundary::LostAuth {
                credential: "codex-session".into(),
            },
        ),
        hit(
            2,
            AutonomyBoundary::IrreversibleAction {
                action: "delete-branch".into(),
            },
        ),
    ];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &reports,
    })
    .expect("decision");

    assert!(decision.continued.is_empty());
    assert_eq!(decision.units[0].disposition, UnitAutonomy::Escalate);
    assert_eq!(decision.units[1].disposition, UnitAutonomy::Escalate);
    assert_eq!(decision.escalations[0].boundary.subject(), "codex-session");
    assert_eq!(decision.escalations[1].boundary.subject(), "delete-branch");
    assert!(!decision.escalations[1].question.contains("codex-session"));
}

#[test]
fn a_join_on_a_clear_node_and_a_blocked_node_is_held() {
    let units = vec![unit(1, &[]), unit(2, &[]), unit(3, &[2, 1])];
    let reports = vec![hit(
        1,
        AutonomyBoundary::UnresolvedAmbiguity {
            topic: "target-file".into(),
        },
    )];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &reports,
    })
    .expect("decision");

    assert_eq!(decision.continued, vec![node(2)]);
    assert_eq!(
        decision.units[2].disposition,
        UnitAutonomy::Held {
            blocked_by: node(1)
        }
    );
    assert_eq!(decision.escalations.len(), 1);
}

#[test]
fn closed_graphs_and_blank_subjects_are_rejected() {
    let cycle = vec![unit(1, &[2]), unit(2, &[1])];
    let error = decide_autonomy(&AutonomyRequest {
        units: &cycle,
        reports: &[],
    })
    .expect_err("cycle");
    assert!(matches!(error, AutonomyError::Cycle(_)));

    let duplicate = vec![unit(1, &[]), unit(1, &[])];
    let error = decide_autonomy(&AutonomyRequest {
        units: &duplicate,
        reports: &[],
    })
    .expect_err("duplicate");
    assert_eq!(error, AutonomyError::DuplicateUnit(node(1)));

    let unknown = vec![unit(1, &[9])];
    let error = decide_autonomy(&AutonomyRequest {
        units: &unknown,
        reports: &[],
    })
    .expect_err("unknown");
    assert_eq!(
        error,
        AutonomyError::UnknownPrerequisite {
            unit: node(1),
            prerequisite: node(9),
        }
    );

    let repeated = vec![unit(1, &[2, 2]), unit(2, &[])];
    let error = decide_autonomy(&AutonomyRequest {
        units: &repeated,
        reports: &[],
    })
    .expect_err("repeated prerequisite");
    assert_eq!(
        error,
        AutonomyError::DuplicatePrerequisite {
            unit: node(1),
            prerequisite: node(2),
        }
    );

    let units = vec![unit(1, &[])];
    let blank = vec![hit(1, AutonomyBoundary::DeniedTool { tool: "  ".into() })];
    let error = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &blank,
    })
    .expect_err("blank");
    assert_eq!(
        error,
        AutonomyError::EmptySubject {
            kind: "denied_tool"
        }
    );

    let missing = vec![hit(
        4,
        AutonomyBoundary::CapacityPause {
            pool: "worker-pool".into(),
        },
    )];
    let error = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &missing,
    })
    .expect_err("unknown report");
    assert_eq!(error, AutonomyError::UnknownUnit(node(4)));

    let twice = vec![
        hit(
            1,
            AutonomyBoundary::BudgetExhaustion {
                dimension: "tokens".into(),
            },
        ),
        hit(
            1,
            AutonomyBoundary::BudgetExhaustion {
                dimension: "tokens".into(),
            },
        ),
    ];
    let error = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &twice,
    })
    .expect_err("duplicate report");
    assert_eq!(error, AutonomyError::DuplicateReport(node(1)));
}

#[test]
fn an_unblocked_graph_continues_every_unit() {
    let units = vec![unit(1, &[]), unit(2, &[1])];
    let decision = decide_autonomy(&AutonomyRequest {
        units: &units,
        reports: &[],
    })
    .expect("decision");
    assert!(decision.escalations.is_empty());
    assert_eq!(decision.continued, vec![node(1), node(2)]);
}
