use std::collections::BTreeSet;

use arma_domain::{
    AgentBus, AgentBusError, AgentCapability, AgentId, AgentIdentity, AgentMessageDraft,
    AgentMessageKind, AttemptId, ProjectId, SchemaVersion, UtcTimestamp,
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

fn agent(project: &str, task: &str, node: &str) -> AgentIdentity {
    AgentIdentity {
        id: AgentId::generate(),
        project_id: project.parse().unwrap(),
        root_task_id: task.parse().unwrap(),
        node_id: node.parse().unwrap(),
        attempt_id: AttemptId::generate(),
    }
}

fn enroll(bus: &mut AgentBus, identity: AgentIdentity) -> arma_domain::CapabilityLease {
    bus.register(identity).unwrap();
    bus.grant_lease(identity.id, messaging(), at(NOW), at(LATER))
        .unwrap()
}

fn draft(recipient: AgentId, kind: AgentMessageKind, body: &str) -> AgentMessageDraft {
    AgentMessageDraft {
        recipient,
        kind,
        body: body.to_string(),
    }
}

#[test]
fn cross_project_recipient_and_read_are_rejected() {
    let mut bus = AgentBus::new();
    let sender = agent(PROJECT_A, TASK_A, NODE_A);
    let peer = agent(PROJECT_A, TASK_A, NODE_A);
    let outsider = agent(PROJECT_A, TASK_A, NODE_A);
    let foreign = agent(PROJECT_B, TASK_B, NODE_B);
    let sender_lease = enroll(&mut bus, sender);
    let peer_lease = enroll(&mut bus, peer);
    let outsider_lease = enroll(&mut bus, outsider);
    let foreign_lease = enroll(&mut bus, foreign);

    let rejected = bus.publish(
        &sender_lease,
        at(NOW),
        draft(foreign.id, AgentMessageKind::Finding, "leak"),
    );
    assert!(matches!(
        rejected,
        Err(AgentBusError::CrossProjectRecipient { recipient, project })
            if recipient == foreign.id && project == sender.project_id
    ));
    assert_eq!(bus.message_count(), 0);
    assert!(bus.deliver(&foreign_lease, at(NOW)).unwrap().is_empty());

    let message = bus
        .publish(
            &sender_lease,
            at(NOW),
            draft(
                peer.id,
                AgentMessageKind::Finding,
                "kept inside the project",
            ),
        )
        .unwrap();
    let foreign_read = bus.read(&foreign_lease, at(NOW), message.id);
    assert!(matches!(
        foreign_read,
        Err(AgentBusError::CrossProjectRead { message: id, project })
            if id == message.id && project == foreign.project_id
    ));
    assert!(matches!(
        bus.read(&outsider_lease, at(NOW), message.id),
        Err(AgentBusError::UnauthorizedRead(id)) if id == message.id
    ));

    let seen_by_sender = bus.read(&sender_lease, at(NOW), message.id).unwrap();
    let seen_by_peer = bus.read(&peer_lease, at(NOW), message.id).unwrap();
    assert_eq!(seen_by_sender, message);
    assert_eq!(seen_by_peer, message);
    assert_eq!(bus.deliver(&peer_lease, at(NOW)).unwrap(), vec![message]);
    assert!(bus.deliver(&outsider_lease, at(NOW)).unwrap().is_empty());
}

#[test]
fn foreign_and_expired_leases_fail_closed() {
    let mut bus = AgentBus::new();
    let identity = agent(PROJECT_A, TASK_A, NODE_A);
    let lease = enroll(&mut bus, identity);
    let peer = agent(PROJECT_A, TASK_A, NODE_A);
    let peer_lease = enroll(&mut bus, peer);

    let mut foreign = lease.clone();
    foreign.project_id = PROJECT_B.parse::<ProjectId>().unwrap();
    assert!(matches!(
        bus.publish(
            &foreign,
            at(NOW),
            draft(peer.id, AgentMessageKind::Warning, "forged project"),
        ),
        Err(AgentBusError::ForeignProjectLease)
    ));
    assert!(matches!(
        bus.read(&foreign, at(NOW), arma_domain::AgentMessageId::generate()),
        Err(AgentBusError::ForeignProjectLease)
    ));
    assert!(!bus.release_lease(&foreign, at(NOW)));
    assert_eq!(bus.message_count(), 0);

    assert!(matches!(
        bus.publish(
            &lease,
            at(LATER),
            draft(peer.id, AgentMessageKind::Warning, "too late"),
        ),
        Err(AgentBusError::ExpiredLease)
    ));
    assert!(matches!(
        bus.deliver(&peer_lease, at(LATER)),
        Err(AgentBusError::ExpiredLease)
    ));

    let replacement = bus
        .grant_lease(identity.id, messaging(), at(LATER), at(LATER + 60_000))
        .unwrap();
    assert_ne!(replacement.id, lease.id);
    assert!(matches!(
        bus.publish(
            &lease,
            at(LATER),
            draft(peer.id, AgentMessageKind::Warning, "stale holder"),
        ),
        Err(AgentBusError::LeaseMismatch)
    ));
    bus.publish(
        &replacement,
        at(LATER),
        draft(peer.id, AgentMessageKind::Warning, "replacement holder"),
    )
    .unwrap();
}

#[test]
fn one_live_lease_per_attempt() {
    let mut bus = AgentBus::new();
    let identity = agent(PROJECT_A, TASK_A, NODE_A);
    bus.register(identity).unwrap();

    assert!(matches!(
        bus.grant_lease(identity.id, BTreeSet::new(), at(NOW), at(LATER)),
        Err(AgentBusError::EmptyCapabilities)
    ));
    assert!(matches!(
        bus.grant_lease(identity.id, messaging(), at(LATER), at(NOW)),
        Err(AgentBusError::InvalidLeaseInterval)
    ));
    assert!(matches!(
        bus.grant_lease(AgentId::generate(), messaging(), at(NOW), at(LATER)),
        Err(AgentBusError::UnknownAgent(_))
    ));

    let lease = bus
        .grant_lease(identity.id, messaging(), at(NOW), at(LATER))
        .unwrap();
    assert_eq!(lease.project_id, identity.project_id);
    assert_eq!(lease.attempt_id, identity.attempt_id);
    assert!(matches!(
        bus.grant_lease(identity.id, caps(&[AgentCapability::Act]), at(NOW), at(LATER)),
        Err(AgentBusError::LiveLease(attempt)) if attempt == identity.attempt_id
    ));

    let renewed = bus
        .renew_lease(&lease, at(NOW + 1_000), at(LATER + 60_000))
        .unwrap();
    assert_eq!(renewed.id, lease.id);
    assert!(matches!(
        bus.renew_lease(&lease, at(NOW + 1_000), at(LATER + 60_000)),
        Err(AgentBusError::LeaseMismatch)
    ));
    assert!(matches!(
        bus.renew_lease(&renewed, at(NOW + 500), at(LATER + 120_000)),
        Err(AgentBusError::LeaseNotRenewed)
    ));
    assert!(matches!(
        bus.renew_lease(&renewed, at(NOW + 2_000), at(LATER + 30_000)),
        Err(AgentBusError::LeaseNotRenewed)
    ));

    assert!(bus.release_lease(&renewed, at(NOW + 2_000)));
    assert!(!bus.release_lease(&renewed, at(NOW + 2_000)));
    let replacement = bus
        .grant_lease(identity.id, messaging(), at(NOW + 2_000), at(LATER))
        .unwrap();
    assert_ne!(replacement.id, lease.id);
    assert!(!bus.release_lease(&lease, at(NOW + 2_000)));
    assert!(bus.release_lease(&replacement, at(NOW + 2_000)));

    let rebound = identity;
    let moved = AgentIdentity {
        project_id: PROJECT_B.parse().unwrap(),
        ..rebound
    };
    assert!(matches!(
        bus.register(moved),
        Err(AgentBusError::DuplicateAgent(id)) if id == identity.id
    ));
    let other_attempt = AgentIdentity {
        id: AgentId::generate(),
        attempt_id: identity.attempt_id,
        ..identity
    };
    assert!(matches!(
        bus.register(other_attempt),
        Err(AgentBusError::AttemptAlreadyBound(attempt)) if attempt == identity.attempt_id
    ));
}

#[test]
fn identical_messages_are_deduped() {
    let mut bus = AgentBus::new();
    let sender = agent(PROJECT_A, TASK_A, NODE_A);
    let peer = agent(PROJECT_A, TASK_A, NODE_A);
    let other = agent(PROJECT_A, TASK_A, NODE_A);
    let sender_lease = enroll(&mut bus, sender);
    let peer_lease = enroll(&mut bus, peer);
    let other_lease = enroll(&mut bus, other);

    let first = bus
        .publish(
            &sender_lease,
            at(NOW),
            draft(peer.id, AgentMessageKind::Hypothesis, "shared text"),
        )
        .unwrap();
    let replay = bus
        .publish(
            &sender_lease,
            at(NOW),
            draft(peer.id, AgentMessageKind::Hypothesis, "shared text"),
        )
        .unwrap();
    assert_eq!(replay, first);
    assert_eq!(bus.message_count(), 1);
    assert_eq!(
        bus.deliver(&peer_lease, at(NOW)).unwrap(),
        vec![first.clone()]
    );

    let other_kind = bus
        .publish(
            &sender_lease,
            at(NOW),
            draft(peer.id, AgentMessageKind::Question, "shared text"),
        )
        .unwrap();
    let other_sender = bus
        .publish(
            &other_lease,
            at(NOW),
            draft(peer.id, AgentMessageKind::Hypothesis, "shared text"),
        )
        .unwrap();
    assert_ne!(other_kind.id, first.id);
    assert_ne!(other_sender.id, first.id);
    assert_eq!(bus.message_count(), 3);
    assert_eq!(
        bus.deliver(&peer_lease, at(NOW))
            .unwrap()
            .into_iter()
            .map(|message| message.id)
            .collect::<Vec<_>>(),
        vec![first.id, other_kind.id, other_sender.id]
    );
}

#[test]
fn delivery_is_ordered_per_recipient() {
    let mut bus = AgentBus::new();
    let sender = agent(PROJECT_A, TASK_A, NODE_A);
    let first_recipient = agent(PROJECT_A, TASK_A, NODE_A);
    let second_recipient = agent(PROJECT_A, TASK_A, NODE_A);
    let sender_lease = enroll(&mut bus, sender);
    let first_lease = enroll(&mut bus, first_recipient);
    let second_lease = enroll(&mut bus, second_recipient);

    let mut accepted = Vec::new();
    for (recipient, body) in [
        (first_recipient.id, "one"),
        (first_recipient.id, "two"),
        (second_recipient.id, "other"),
        (first_recipient.id, "two"),
        (first_recipient.id, "three"),
    ] {
        accepted.push(
            bus.publish(
                &sender_lease,
                at(NOW),
                draft(recipient, AgentMessageKind::Result, body),
            )
            .unwrap(),
        );
    }

    assert_eq!(accepted[1], accepted[3]);
    assert_eq!(bus.message_count(), 4);
    let inbox = bus.deliver(&first_lease, at(NOW)).unwrap();
    assert_eq!(
        inbox
            .iter()
            .map(|message| message.body.as_str())
            .collect::<Vec<_>>(),
        vec!["one", "two", "three"]
    );
    let sequences: Vec<_> = inbox.iter().map(|message| message.sequence).collect();
    assert!(sequences.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(sequences, vec![1, 2, 4]);

    let other = bus.deliver(&second_lease, at(NOW)).unwrap();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].body, "other");
    assert_eq!(other[0].sequence, 3);

    let mut mutated = inbox[0].clone();
    mutated.body.push_str(" edited");
    assert_eq!(bus.deliver(&first_lease, at(NOW)).unwrap()[0].body, "one");
}

#[test]
fn typed_messages_round_trip_and_capabilities_fail_closed() {
    let mut bus = AgentBus::new();
    let sender = agent(PROJECT_A, TASK_A, NODE_A);
    let peer = agent(PROJECT_A, TASK_A, NODE_A);
    let other_node = agent(PROJECT_A, TASK_A, NODE_B);
    bus.register(sender).unwrap();
    let send_only = bus
        .grant_lease(
            sender.id,
            caps(&[AgentCapability::Send]),
            at(NOW),
            at(LATER),
        )
        .unwrap();
    bus.register(peer).unwrap();
    let receive_only = bus
        .grant_lease(
            peer.id,
            caps(&[AgentCapability::Receive]),
            at(NOW),
            at(LATER),
        )
        .unwrap();
    bus.register(other_node).unwrap();

    assert!(matches!(
        bus.publish(
            &receive_only,
            at(NOW),
            draft(sender.id, AgentMessageKind::Finding, "no send"),
        ),
        Err(AgentBusError::MissingCapability(AgentCapability::Send))
    ));
    assert!(matches!(
        bus.authorize_act(&send_only, at(NOW)),
        Err(AgentBusError::MissingCapability(AgentCapability::Act))
    ));
    assert!(matches!(
        bus.publish(
            &send_only,
            at(NOW),
            draft(peer.id, AgentMessageKind::Finding, "   "),
        ),
        Err(AgentBusError::EmptyBody)
    ));
    assert!(matches!(
        bus.publish(
            &send_only,
            at(NOW),
            draft(
                AgentId::generate(),
                AgentMessageKind::Finding,
                "missing peer",
            ),
        ),
        Err(AgentBusError::UnknownRecipient(_))
    ));
    assert!(matches!(
        bus.publish(
            &send_only,
            at(NOW),
            draft(other_node.id, AgentMessageKind::Finding, "other node"),
        ),
        Err(AgentBusError::CrossScopeRecipient { recipient }) if recipient == other_node.id
    ));

    let kinds = [
        AgentMessageKind::Finding,
        AgentMessageKind::Hypothesis,
        AgentMessageKind::Question,
        AgentMessageKind::Result,
        AgentMessageKind::Warning,
    ];
    for kind in kinds {
        bus.publish(&send_only, at(NOW), draft(peer.id, kind, &kind.to_string()))
            .unwrap();
    }
    let inbox = bus.deliver(&receive_only, at(NOW)).unwrap();
    assert_eq!(
        inbox.iter().map(|message| message.kind).collect::<Vec<_>>(),
        kinds
    );
    assert!(matches!(
        bus.read(&receive_only, at(NOW), inbox[0].id),
        Err(AgentBusError::MissingCapability(AgentCapability::Read))
    ));

    let message = &inbox[0];
    assert_eq!(message.schema_version, SchemaVersion::V1);
    assert_eq!(message.sender, sender.id);
    assert_eq!(message.project_id, sender.project_id);
    let encoded = serde_json::to_value(message).unwrap();
    assert_eq!(encoded["kind"], json!("finding"));
    assert_eq!(encoded["sequence"], json!(1));
    assert_eq!(
        serde_json::from_value::<arma_domain::AgentMessage>(encoded.clone()).unwrap(),
        *message
    );
    let mut unknown = encoded;
    unknown["extra"] = json!(true);
    assert!(serde_json::from_value::<arma_domain::AgentMessage>(unknown).is_err());

    let actor = agent(PROJECT_A, TASK_A, NODE_A);
    bus.register(actor).unwrap();
    let act_lease = bus
        .grant_lease(actor.id, caps(&[AgentCapability::Act]), at(NOW), at(LATER))
        .unwrap();
    assert_eq!(bus.authorize_act(&act_lease, at(NOW)).unwrap().id, actor.id);
}

#[test]
fn message_budget_is_shared_by_attempts_and_replays_survive_exhaustion() {
    let mut bus = AgentBus::new();
    let sender = enroll(&mut bus, agent(PROJECT_A, TASK_A, NODE_A));
    let peer = enroll(&mut bus, agent(PROJECT_A, TASK_A, NODE_A));
    let kind = AgentMessageKind::Finding;
    let body = "é".repeat(AgentBus::MAX_BODY_BYTES / 2);
    let first = draft(peer.agent_id, kind, &body);
    assert_eq!(
        bus.publish(&sender, at(NOW), draft(peer.agent_id, kind, &(body + "!"))),
        Err(AgentBusError::BodyTooLarge)
    );
    let accepted = bus.publish(&sender, at(NOW), first.clone()).unwrap();
    for i in 1..AgentBus::MAX_MESSAGES_PER_NODE {
        bus.publish(&peer, at(NOW), draft(sender.agent_id, kind, &i.to_string()))
            .unwrap();
    }
    let replacement = enroll(&mut bus, agent(PROJECT_A, TASK_A, NODE_A));
    assert_eq!(
        bus.publish(
            &replacement,
            at(NOW),
            draft(peer.agent_id, kind, "overflow")
        ),
        Err(AgentBusError::MessageBudgetExhausted)
    );
    assert_eq!(bus.publish(&sender, at(NOW), first).unwrap(), accepted);
    assert_eq!(bus.message_count(), AgentBus::MAX_MESSAGES_PER_NODE);
    for (project, task, node) in [
        (PROJECT_B, TASK_A, NODE_A),
        (PROJECT_A, TASK_B, NODE_A),
        (PROJECT_A, TASK_A, NODE_B),
    ] {
        let other = enroll(&mut bus, agent(project, task, node));
        let recipient = enroll(&mut bus, agent(project, task, node));
        let next = bus
            .publish(&other, at(NOW), draft(recipient.agent_id, kind, "first"))
            .unwrap();
        assert_eq!(next.sequence, bus.message_count() as u64);
    }
}
