use std::collections::{BTreeSet, HashSet};

use arma_domain::{
    AdjudicationDraft, AgentBus, AgentBusError, AgentCapability, AgentContext, AgentId,
    AgentIdentity, AgentMessage, AgentMessageId, AgentMessageKind, AttemptId, Blackboard,
    BlackboardError, CapabilityLease, ClaimDraft, ClaimOutcome, ClaimRelation, ClaimVersion,
    ConflictMarker, SchemaVersion, UtcTimestamp,
};
use serde_json::json;

const PROJECT_A: &str = "00000000-0000-4000-8000-000000000201";
const PROJECT_B: &str = "00000000-0000-4000-8000-000000000202";
const TASK_A: &str = "00000000-0000-4000-8000-000000000211";
const TASK_B: &str = "00000000-0000-4000-8000-000000000212";
const NODE_A: &str = "00000000-0000-4000-8000-000000000221";
const NODE_B: &str = "00000000-0000-4000-8000-000000000222";

const NOW: i64 = 1_700_000_000_000;
const LATER: i64 = NOW + 60_000;
const LATER_STILL: i64 = NOW + 120_000;
const EXPIRES: i64 = NOW + 180_000;

fn at(millis: i64) -> UtcTimestamp {
    UtcTimestamp::from_unix_millis(millis)
}

fn caps(items: &[AgentCapability]) -> BTreeSet<AgentCapability> {
    items.iter().copied().collect()
}

fn messaging() -> BTreeSet<AgentCapability> {
    caps(&[
        AgentCapability::Send,
        AgentCapability::Receive,
        AgentCapability::Read,
    ])
}

fn coordinating() -> BTreeSet<AgentCapability> {
    caps(&[
        AgentCapability::Act,
        AgentCapability::Receive,
        AgentCapability::Read,
    ])
}

fn agent(project: &str, task: &str, node: &str) -> AgentIdentity {
    AgentIdentity {
        id: AgentId::generate(),
        project_id: project.parse().unwrap(),
        root_task_id: task.parse().unwrap(),
        node_id: node.parse().unwrap(),
        attempt_id: AttemptId::generate(),
    }
}

fn enroll(
    bus: &mut AgentBus,
    identity: AgentIdentity,
    capabilities: BTreeSet<AgentCapability>,
) -> CapabilityLease {
    bus.register(identity).unwrap();
    bus.grant_lease(identity.id, capabilities, at(NOW), at(EXPIRES))
        .unwrap()
}

fn publish(
    bus: &mut AgentBus,
    lease: &CapabilityLease,
    recipient: AgentId,
    kind: AgentMessageKind,
    body: &str,
) -> AgentMessage {
    bus.publish(
        lease,
        at(NOW),
        arma_domain::AgentMessageDraft {
            recipient,
            kind,
            body: body.to_string(),
        },
    )
    .unwrap()
}

fn draft(subject: &str, statement: &str, evidence: &[AgentMessageId]) -> ClaimDraft {
    ClaimDraft {
        subject: subject.to_string(),
        statement: statement.to_string(),
        evidence: evidence.to_vec(),
    }
}

fn evidence_ids(context: &AgentContext) -> BTreeSet<AgentMessageId> {
    context
        .evidence_messages
        .iter()
        .map(|message| message.id)
        .collect()
}

fn message_ids(messages: &[AgentMessage]) -> HashSet<AgentMessageId> {
    messages.iter().map(|message| message.id).collect()
}

#[test]
fn conflicting_findings_remain_contested_until_adjudicated() {
    let mut bus = AgentBus::new();
    let mut board = Blackboard::new();
    let alpha = agent(PROJECT_A, TASK_A, NODE_A);
    let beta = agent(PROJECT_A, TASK_A, NODE_A);
    let outsider = agent(PROJECT_A, TASK_A, NODE_A);
    let coordinator = agent(PROJECT_A, TASK_A, NODE_A);
    let alpha_lease = enroll(&mut bus, alpha, messaging());
    let beta_lease = enroll(&mut bus, beta, messaging());
    let outsider_lease = enroll(&mut bus, outsider, messaging());
    let coordinator_lease = enroll(&mut bus, coordinator, coordinating());

    let bounded = publish(
        &mut bus,
        &alpha_lease,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let unbounded = publish(
        &mut bus,
        &beta_lease,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is unbounded",
    );
    let lunch = publish(
        &mut bus,
        &alpha_lease,
        coordinator.id,
        AgentMessageKind::Question,
        "what time is lunch?",
    );
    let snacks = publish(
        &mut bus,
        &alpha_lease,
        outsider.id,
        AgentMessageKind::Warning,
        "bring snacks",
    );

    let first = board
        .post(
            &bus,
            &alpha_lease,
            at(NOW),
            draft("cache.bound", "cache is bounded", &[bounded.id]),
        )
        .unwrap();
    assert!(first.conflict.is_none());
    assert_eq!(first.version.version, 1);
    assert_eq!(first.version.relation, ClaimRelation::Head);
    assert_eq!(first.version.schema_version, SchemaVersion::V1);
    assert_eq!(first.version.evidence, vec![bounded.id]);
    assert!(first.version.supersedes.is_none());

    let replay = board
        .post(
            &bus,
            &alpha_lease,
            at(NOW),
            draft("cache.bound", "cache is bounded", &[bounded.id]),
        )
        .unwrap();
    assert_eq!(replay.version.id, first.version.id);
    assert_eq!(board.version_count(), 1);

    let second = board
        .post(
            &bus,
            &beta_lease,
            at(NOW),
            draft("cache.bound", "cache is unbounded", &[unbounded.id]),
        )
        .unwrap();
    let conflict = second.conflict.expect("disagreement opens a contest");
    assert_eq!(second.version.version, 2);
    assert_eq!(second.version.relation, ClaimRelation::Contradiction);
    assert!(second.version.supersedes.is_none());
    assert_eq!(conflict.left, first.version.id);
    assert_eq!(conflict.right, second.version.id);
    assert_eq!(board.conflict_count(), 1);

    let again = board
        .post(
            &bus,
            &beta_lease,
            at(LATER),
            draft("cache.bound", "cache is unbounded", &[unbounded.id]),
        )
        .unwrap();
    assert_eq!(again.version.id, second.version.id);
    assert_eq!(again.conflict.unwrap().id, conflict.id);
    assert_eq!(board.version_count(), 2);

    let contested = board
        .outcome(&bus, &outsider_lease, at(LATER), "cache.bound")
        .unwrap();
    match &contested {
        ClaimOutcome::Contested {
            conflict: marker,
            left,
            right,
        } => {
            assert_eq!(marker.id, conflict.id);
            assert_eq!(left.statement, "cache is bounded");
            assert_eq!(right.statement, "cache is unbounded");
            assert_eq!(left.id, first.version.id);
            assert_eq!(right.id, second.version.id);
        }
        ClaimOutcome::Current { .. } | ClaimOutcome::Adjudicated { .. } => {
            panic!("conflicting findings must stay contested until adjudicated");
        }
    }

    let third = publish(
        &mut bus,
        &outsider_lease,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache bound is unknown",
    );
    let blocked = board.post(
        &bus,
        &outsider_lease,
        at(LATER),
        draft("cache.bound", "cache bound is unknown", &[third.id]),
    );
    assert!(matches!(
        blocked,
        Err(BlackboardError::SubjectContested { ref subject, conflict: id })
            if subject == "cache.bound" && id == conflict.id
    ));
    assert_eq!(board.version_count(), 2);
    assert!(matches!(
        board.outcome(&bus, &alpha_lease, at(LATER), "cache.bound"),
        Ok(ClaimOutcome::Contested { .. })
    ));

    let contexts = [
        board.retrieve(&bus, &alpha_lease, at(LATER)).unwrap(),
        board.retrieve(&bus, &beta_lease, at(LATER)).unwrap(),
        board.retrieve(&bus, &outsider_lease, at(LATER)).unwrap(),
        board.retrieve(&bus, &coordinator_lease, at(LATER)).unwrap(),
    ];
    for context in &contexts {
        let evidence = evidence_ids(context);
        assert!(
            !evidence.contains(&lunch.id),
            "lunch question was injected into an agent context"
        );
        assert!(
            !evidence.contains(&snacks.id),
            "snack warning was injected into an agent context"
        );
        assert_eq!(context.claims.len(), 2);
        assert_eq!(context.conflicts.len(), 1);
        assert!(context.adjudications.is_empty());
    }
    let alpha_context = &contexts[0];
    let beta_context = &contexts[1];
    let outsider_context = &contexts[2];
    let coordinator_context = &contexts[3];
    assert_eq!(evidence_ids(alpha_context), BTreeSet::from([bounded.id]));
    assert_eq!(evidence_ids(beta_context), BTreeSet::from([unbounded.id]));
    assert!(evidence_ids(outsider_context).is_empty());
    assert_eq!(
        evidence_ids(coordinator_context),
        BTreeSet::from([bounded.id, unbounded.id])
    );
    assert!(message_ids(&bus.deliver(&coordinator_lease, at(LATER)).unwrap()).contains(&lunch.id));
    assert!(message_ids(&bus.deliver(&outsider_lease, at(LATER)).unwrap()).contains(&snacks.id));
    assert!(!message_ids(&bus.deliver(&outsider_lease, at(LATER)).unwrap()).contains(&bounded.id));

    let author_attempt = board.adjudicate(
        &bus,
        &alpha_lease,
        at(LATER),
        AdjudicationDraft {
            conflict_id: conflict.id,
            winner: first.version.id,
            rationale: "alpha wrote it".to_string(),
        },
    );
    assert!(matches!(
        author_attempt,
        Err(BlackboardError::Bus(AgentBusError::MissingCapability(
            AgentCapability::Act
        )))
    ));
    assert!(bus.release_lease(&alpha_lease, at(LATER)));
    let alpha_actor = bus
        .grant_lease(
            alpha.id,
            caps(&[
                AgentCapability::Send,
                AgentCapability::Receive,
                AgentCapability::Read,
                AgentCapability::Act,
            ]),
            at(LATER),
            at(EXPIRES),
        )
        .unwrap();
    let self_attempt = board.adjudicate(
        &bus,
        &alpha_actor,
        at(LATER),
        AdjudicationDraft {
            conflict_id: conflict.id,
            winner: first.version.id,
            rationale: "I prefer my finding".to_string(),
        },
    );
    assert!(matches!(
        self_attempt,
        Err(BlackboardError::SelfAdjudication { conflict: id }) if id == conflict.id
    ));
    assert!(matches!(
        board.outcome(&bus, &beta_lease, at(LATER), "cache.bound"),
        Ok(ClaimOutcome::Contested { .. })
    ));

    let settled = board
        .adjudicate(
            &bus,
            &coordinator_lease,
            at(LATER),
            AdjudicationDraft {
                conflict_id: conflict.id,
                winner: first.version.id,
                rationale: "bounded matches the measured capacity".to_string(),
            },
        )
        .unwrap();
    assert_eq!(settled.winner, first.version.id);
    assert_eq!(settled.adjudicator, coordinator.id);
    assert_eq!(settled.conflict_id, conflict.id);
    match board
        .outcome(&bus, &outsider_lease, at(LATER_STILL), "cache.bound")
        .unwrap()
    {
        ClaimOutcome::Adjudicated {
            winner,
            rejected,
            adjudication,
            conflict: marker,
        } => {
            assert_eq!(winner.id, first.version.id);
            assert_eq!(winner.statement, "cache is bounded");
            assert_eq!(rejected.id, second.version.id);
            assert_eq!(rejected.statement, "cache is unbounded");
            assert_eq!(adjudication.id, settled.id);
            assert_eq!(marker.id, conflict.id);
        }
        ClaimOutcome::Current { .. } | ClaimOutcome::Contested { .. } => {
            panic!("adjudication should select the winner and keep the other version");
        }
    }
    let after = board
        .retrieve(&bus, &outsider_lease, at(LATER_STILL))
        .unwrap();
    assert_eq!(after.claims.len(), 2);
    assert_eq!(after.conflicts.len(), 1);
    assert_eq!(after.adjudications.len(), 1);
    assert!(evidence_ids(&after).is_empty());
    assert!(
        !evidence_ids(
            &board
                .retrieve(&bus, &coordinator_lease, at(LATER_STILL))
                .unwrap()
        )
        .contains(&lunch.id)
    );
    let repeat = board.adjudicate(
        &bus,
        &coordinator_lease,
        at(LATER_STILL),
        AdjudicationDraft {
            conflict_id: conflict.id,
            winner: second.version.id,
            rationale: "changing the winner".to_string(),
        },
    );
    assert!(matches!(
        repeat,
        Err(BlackboardError::ConflictAlreadyAdjudicated(id)) if id == conflict.id
    ));
    assert_eq!(board.version_count(), 2);
    assert_eq!(board.conflict_count(), 1);
}

#[test]
fn claim_versions_keep_prior_statements() {
    let mut bus = AgentBus::new();
    let mut board = Blackboard::new();
    let author = agent(PROJECT_A, TASK_A, NODE_A);
    let reader = agent(PROJECT_A, TASK_A, NODE_A);
    let author_lease = enroll(&mut bus, author, messaging());
    let reader_lease = enroll(&mut bus, reader, messaging());
    let first_finding = publish(
        &mut bus,
        &author_lease,
        reader.id,
        AgentMessageKind::Finding,
        "first",
    );
    let second_finding = publish(
        &mut bus,
        &author_lease,
        reader.id,
        AgentMessageKind::Hypothesis,
        "second",
    );
    let opened = board
        .post(
            &bus,
            &author_lease,
            at(LATER),
            draft("cache.policy", "evict oldest", &[first_finding.id]),
        )
        .unwrap();
    let backward = board.post(
        &bus,
        &author_lease,
        at(NOW),
        draft("cache.policy", "evict newest", &[second_finding.id]),
    );
    assert!(matches!(backward, Err(BlackboardError::ClockMovedBackward)));
    let revised = board
        .post(
            &bus,
            &author_lease,
            at(LATER_STILL),
            draft("cache.policy", "evict newest", &[second_finding.id]),
        )
        .unwrap();
    assert_eq!(revised.version.version, 2);
    assert_eq!(revised.version.relation, ClaimRelation::Head);
    assert_eq!(revised.version.supersedes, Some(opened.version.id));
    assert!(revised.conflict.is_none());
    assert_eq!(board.conflict_count(), 0);
    match board
        .outcome(&bus, &reader_lease, at(LATER_STILL), "cache.policy")
        .unwrap()
    {
        ClaimOutcome::Current { head } => {
            assert_eq!(head.id, revised.version.id);
            assert_eq!(head.statement, "evict newest");
        }
        ClaimOutcome::Contested { .. } | ClaimOutcome::Adjudicated { .. } => {
            panic!("a same-author replacement is a new version, not a contest");
        }
    }
    let context = board
        .retrieve(&bus, &reader_lease, at(LATER_STILL))
        .unwrap();
    assert_eq!(
        context
            .claims
            .iter()
            .map(|claim| claim.statement.as_str())
            .collect::<Vec<_>>(),
        vec!["evict oldest", "evict newest"]
    );
    assert_eq!(
        evidence_ids(&context),
        BTreeSet::from([first_finding.id, second_finding.id])
    );
    let replay = board
        .post(
            &bus,
            &author_lease,
            at(LATER_STILL),
            draft("cache.policy", "evict oldest", &[first_finding.id]),
        )
        .unwrap();
    assert_eq!(replay.version.id, opened.version.id);
    assert_eq!(board.version_count(), 2);

    let wire = serde_json::to_value(&revised.version).unwrap();
    assert_eq!(
        serde_json::from_value::<ClaimVersion>(wire.clone()).unwrap(),
        revised.version
    );
    let mut unknown = wire;
    unknown
        .as_object_mut()
        .unwrap()
        .insert("confidence".to_string(), json!("high"));
    assert!(serde_json::from_value::<ClaimVersion>(unknown).is_err());
}

#[test]
fn agreement_keeps_the_head_and_does_not_become_a_fact() {
    let mut bus = AgentBus::new();
    let mut board = Blackboard::new();
    let alpha = agent(PROJECT_A, TASK_A, NODE_A);
    let beta = agent(PROJECT_A, TASK_A, NODE_A);
    let alpha_lease = enroll(&mut bus, alpha, messaging());
    let beta_lease = enroll(&mut bus, beta, messaging());
    let alpha_finding = publish(
        &mut bus,
        &alpha_lease,
        beta.id,
        AgentMessageKind::Finding,
        "pool is bounded",
    );
    let beta_finding = publish(
        &mut bus,
        &beta_lease,
        alpha.id,
        AgentMessageKind::Finding,
        "pool is bounded",
    );
    let head = board
        .post(
            &bus,
            &alpha_lease,
            at(NOW),
            draft("pool.bound", "pool is bounded", &[alpha_finding.id]),
        )
        .unwrap();
    let support = board
        .post(
            &bus,
            &beta_lease,
            at(LATER),
            draft("pool.bound", "pool is bounded", &[beta_finding.id]),
        )
        .unwrap();
    assert!(support.conflict.is_none());
    assert_eq!(support.version.relation, ClaimRelation::Support);
    assert_eq!(support.version.version, 2);
    assert!(support.version.supersedes.is_none());
    assert_eq!(support.version.evidence, vec![beta_finding.id]);
    assert_eq!(board.conflict_count(), 0);
    match board
        .outcome(&bus, &alpha_lease, at(LATER), "pool.bound")
        .unwrap()
    {
        ClaimOutcome::Current { head: current } => assert_eq!(current.id, head.version.id),
        ClaimOutcome::Contested { .. } | ClaimOutcome::Adjudicated { .. } => {
            panic!("agreement must not contest or settle the claim");
        }
    }
    let context = board.retrieve(&bus, &alpha_lease, at(LATER)).unwrap();
    assert_eq!(context.claims.len(), 2);
    assert!(context.adjudications.is_empty());
}

#[test]
fn evidence_must_be_a_readable_finding_or_hypothesis() {
    let mut bus = AgentBus::new();
    let mut board = Blackboard::new();
    let author = agent(PROJECT_A, TASK_A, NODE_A);
    let peer = agent(PROJECT_A, TASK_A, NODE_A);
    let author_lease = enroll(&mut bus, author, messaging());
    let peer_lease = enroll(&mut bus, peer, messaging());
    let finding = publish(
        &mut bus,
        &author_lease,
        peer.id,
        AgentMessageKind::Finding,
        "visible",
    );
    let hypothesis = publish(
        &mut bus,
        &author_lease,
        peer.id,
        AgentMessageKind::Hypothesis,
        "maybe",
    );
    let warning = publish(
        &mut bus,
        &author_lease,
        peer.id,
        AgentMessageKind::Warning,
        "heads up",
    );
    let result = publish(
        &mut bus,
        &peer_lease,
        author.id,
        AgentMessageKind::Result,
        "peer result",
    );
    let private_finding = publish(
        &mut bus,
        &peer_lease,
        peer.id,
        AgentMessageKind::Finding,
        "peer only",
    );

    assert!(matches!(
        board.post(&bus, &author_lease, at(NOW), draft("s", "v", &[])),
        Err(BlackboardError::EmptyEvidence)
    ));
    assert!(matches!(
        board.post(
            &bus,
            &author_lease,
            at(NOW),
            draft("  ", "v", &[finding.id])
        ),
        Err(BlackboardError::EmptySubject)
    ));
    assert!(matches!(
        board.post(
            &bus,
            &author_lease,
            at(NOW),
            draft("s", "  ", &[finding.id])
        ),
        Err(BlackboardError::EmptyStatement)
    ));
    assert!(matches!(
        board.post(
            &bus,
            &author_lease,
            at(NOW),
            draft("s", "v", &[finding.id, finding.id])
        ),
        Err(BlackboardError::DuplicateEvidence(id)) if id == finding.id
    ));
    assert!(matches!(
        board.post(
            &bus,
            &author_lease,
            at(NOW),
            draft("s", "v", &[warning.id])
        ),
        Err(BlackboardError::EvidenceNotClaim(id)) if id == warning.id
    ));
    assert!(matches!(
        board.post(
            &bus,
            &author_lease,
            at(NOW),
            draft("s", "v", &[result.id])
        ),
        Err(BlackboardError::EvidenceNotClaim(id)) if id == result.id
    ));
    assert!(matches!(
        board.post(
            &bus,
            &author_lease,
            at(NOW),
            draft("s", "v", &[private_finding.id])
        ),
        Err(BlackboardError::Bus(AgentBusError::UnauthorizedRead(id))) if id == private_finding.id
    ));
    assert_eq!(board.version_count(), 0);

    let posted = board
        .post(
            &bus,
            &author_lease,
            at(NOW),
            draft("s", " maybe ", &[hypothesis.id]),
        )
        .unwrap();
    assert_eq!(posted.version.statement, "maybe");
    assert_eq!(posted.version.subject, "s");
    assert_eq!(posted.version.evidence, vec![hypothesis.id]);
    assert_eq!(board.version_count(), 1);
}

#[test]
fn retrieval_and_adjudication_stay_inside_agent_scope() {
    let mut bus = AgentBus::new();
    let mut board = Blackboard::new();
    let local = agent(PROJECT_A, TASK_A, NODE_A);
    let rival = agent(PROJECT_A, TASK_A, NODE_A);
    let other_node = agent(PROJECT_A, TASK_A, NODE_B);
    let other_project = agent(PROJECT_B, TASK_B, NODE_B);
    let local_lease = enroll(&mut bus, local, messaging());
    let rival_lease = enroll(&mut bus, rival, messaging());
    let other_node_lease = enroll(&mut bus, other_node, coordinating());
    let other_project_lease = enroll(&mut bus, other_project, messaging());
    let local_finding = publish(
        &mut bus,
        &local_lease,
        rival.id,
        AgentMessageKind::Finding,
        "local",
    );
    let rival_finding = publish(
        &mut bus,
        &rival_lease,
        local.id,
        AgentMessageKind::Finding,
        "rival",
    );
    let opened = board
        .post(
            &bus,
            &local_lease,
            at(NOW),
            draft("topic", "local claim", &[local_finding.id]),
        )
        .unwrap();
    let conflict = board
        .post(
            &bus,
            &rival_lease,
            at(NOW),
            draft("topic", "rival claim", &[rival_finding.id]),
        )
        .unwrap()
        .conflict
        .unwrap();

    assert!(
        board
            .retrieve(&bus, &other_node_lease, at(NOW))
            .unwrap()
            .claims
            .is_empty()
    );
    assert!(
        board
            .retrieve(&bus, &other_project_lease, at(NOW))
            .unwrap()
            .claims
            .is_empty()
    );
    assert!(matches!(
        board.outcome(&bus, &other_node_lease, at(NOW), "topic"),
        Err(BlackboardError::UnknownSubject { ref subject }) if subject == "topic"
    ));
    assert!(matches!(
        board.adjudicate(
            &bus,
            &other_node_lease,
            at(LATER),
            AdjudicationDraft {
                conflict_id: conflict.id,
                winner: opened.version.id,
                rationale: "outside the node".to_string(),
            },
        ),
        Err(BlackboardError::CrossScopeConflict(id)) if id == conflict.id
    ));
    assert!(matches!(
        board.outcome(&bus, &local_lease, at(LATER), "topic"),
        Ok(ClaimOutcome::Contested { .. })
    ));

    let elsewhere = publish(
        &mut bus,
        &other_project_lease,
        other_project.id,
        AgentMessageKind::Finding,
        "foreign",
    );
    let foreign = board
        .post(
            &bus,
            &other_project_lease,
            at(NOW),
            draft("topic", "foreign claim", &[elsewhere.id]),
        )
        .unwrap();
    assert!(foreign.conflict.is_none());
    assert_eq!(foreign.version.version, 1);
    assert_eq!(
        board
            .retrieve(&bus, &local_lease, at(LATER))
            .unwrap()
            .claims
            .len(),
        2
    );
    assert_eq!(
        board
            .retrieve(&bus, &other_project_lease, at(LATER))
            .unwrap()
            .claims
            .len(),
        1
    );
    assert!(matches!(
        board.outcome(&bus, &other_project_lease, at(LATER), "topic"),
        Ok(ClaimOutcome::Current { head }) if head.id == foreign.version.id
    ));

    let wire = serde_json::to_value(&conflict).unwrap();
    assert_eq!(
        serde_json::from_value::<ConflictMarker>(wire).unwrap(),
        conflict
    );
}
