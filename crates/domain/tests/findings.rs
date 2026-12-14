//! P15.06: aggregate findings without collapsing the bus, surface contradictions,
//! and keep consensus from turning an unsupported claim into a fact.

use std::collections::BTreeSet;

use arma_domain::{
    AdjudicationDraft, AgentBus, AgentCapability, AgentId, AgentMessage, AgentMessageId,
    AgentMessageKind, AggregateStanding, AttemptId, CapabilityLease, ClaimDraft, ContestState,
    DuplicateCluster, FindingConfidence, FindingsAggregate, StatementAggregate, UtcTimestamp,
};

const PROJECT: &str = "00000000-0000-4000-8000-000000000601";
const TASK: &str = "00000000-0000-4000-8000-000000000611";
const NODE: &str = "00000000-0000-4000-8000-000000000621";

const NOW: i64 = 1_700_000_000_000;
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

struct Agent {
    id: AgentId,
    lease: CapabilityLease,
}

fn enroll(bus: &mut AgentBus, capabilities: BTreeSet<AgentCapability>) -> Agent {
    let identity = arma_domain::AgentIdentity {
        id: AgentId::generate(),
        project_id: PROJECT.parse().unwrap(),
        root_task_id: TASK.parse().unwrap(),
        node_id: NODE.parse().unwrap(),
        attempt_id: AttemptId::generate(),
    };
    bus.register(identity).unwrap();
    let lease = bus
        .grant_lease(identity.id, capabilities, at(NOW), at(EXPIRES))
        .unwrap();
    Agent {
        id: identity.id,
        lease,
    }
}

fn publish(
    bus: &mut AgentBus,
    sender: &Agent,
    recipient: AgentId,
    kind: AgentMessageKind,
    body: &str,
) -> AgentMessage {
    bus.publish(
        &sender.lease,
        at(NOW),
        arma_domain::AgentMessageDraft {
            recipient,
            kind,
            body: body.to_string(),
        },
    )
    .unwrap()
}

fn post(
    board: &mut arma_domain::Blackboard,
    bus: &AgentBus,
    author: &Agent,
    now: i64,
    subject: &str,
    statement: &str,
    evidence: &[AgentMessageId],
) {
    board
        .post(
            bus,
            &author.lease,
            at(now),
            ClaimDraft {
                subject: subject.to_string(),
                statement: statement.to_string(),
                evidence: evidence.to_vec(),
            },
        )
        .unwrap();
}

fn statement<'a>(aggregate: &'a FindingsAggregate, text: &str) -> &'a StatementAggregate {
    let matches: Vec<_> = aggregate
        .statements
        .iter()
        .filter(|statement| statement.statement == text)
        .collect();
    assert_eq!(matches.len(), 1, "{text}");
    matches[0]
}

fn cluster<'a>(aggregate: &'a FindingsAggregate, body: &str) -> &'a DuplicateCluster {
    aggregate
        .duplicates
        .iter()
        .find(|cluster| cluster.body == body)
        .unwrap_or_else(|| panic!("missing duplicate cluster {body}"))
}

fn ids(sources: &[arma_domain::SourceProvenance]) -> BTreeSet<AgentMessageId> {
    sources.iter().map(|source| source.message_id).collect()
}

#[test]
fn contradictory_reports_are_surfaced_and_stay_non_facts() {
    let mut bus = AgentBus::new();
    let mut board = arma_domain::Blackboard::new();
    let alpha = enroll(&mut bus, messaging());
    let beta = enroll(&mut bus, messaging());
    let gamma = enroll(&mut bus, messaging());
    let delta = enroll(&mut bus, messaging());
    let epsilon = enroll(&mut bus, messaging());
    let coordinator = enroll(&mut bus, coordinating());

    let bounded = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let bounded_again = publish(
        &mut bus,
        &beta,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let bounded_echo = publish(
        &mut bus,
        &delta,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let unbounded = publish(
        &mut bus,
        &gamma,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is unbounded",
    );
    let unbounded_echo = publish(
        &mut bus,
        &epsilon,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is unbounded",
    );
    post(
        &mut board,
        &bus,
        &alpha,
        NOW,
        "cache",
        "cache is bounded",
        &[bounded.id],
    );
    post(
        &mut board,
        &bus,
        &beta,
        NOW + 1_000,
        "cache",
        "cache is bounded",
        &[bounded_again.id],
    );
    post(
        &mut board,
        &bus,
        &gamma,
        NOW + 2_000,
        "cache",
        "cache is unbounded",
        &[unbounded.id],
    );

    let messages_before = bus.message_count();
    let versions_before = board.version_count();
    let open =
        FindingsAggregate::collect(&bus, &board, &coordinator.lease, at(NOW + 2_500)).unwrap();
    assert_eq!(bus.message_count(), messages_before);
    assert_eq!(board.version_count(), versions_before);
    assert_eq!(open.contradictions.len(), 1);
    let contest = &open.contradictions[0];
    assert_eq!(contest.state, ContestState::Open);
    assert_eq!(contest.left_statement, "cache is bounded");
    assert_eq!(contest.right_statement, "cache is unbounded");
    assert_eq!(contest.left_author, alpha.id);
    assert_eq!(contest.right_author, gamma.id);

    let agreed = statement(&open, "cache is bounded");
    assert_eq!(agreed.standing, AggregateStanding::Contested);
    assert_eq!(agreed.confidence, FindingConfidence::Corroborated);
    assert_eq!(
        agreed.agreeing_authors,
        vec![alpha.id, beta.id, delta.id]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(
        agreed.corroborating_authors,
        vec![alpha.id, beta.id]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert!(!agreed.is_fact());
    let disputed = statement(&open, "cache is unbounded");
    assert_eq!(disputed.standing, AggregateStanding::Contested);
    assert_eq!(disputed.confidence, FindingConfidence::SingleSource);
    assert!(disputed.agreeing_authors.contains(&epsilon.id));
    assert!(!disputed.is_fact());
    assert!(ids(&cluster(&open, "cache is unbounded").sources).contains(&unbounded_echo.id));
    assert!(ids(&cluster(&open, "cache is bounded").sources).contains(&bounded_echo.id));

    let conflict_id = contest.conflict_id;
    let winner = disputed.primary_version.unwrap();
    board
        .adjudicate(
            &bus,
            &coordinator.lease,
            at(NOW + 3_000),
            AdjudicationDraft {
                conflict_id,
                winner,
                rationale: "the single-source report is the selected side".to_string(),
            },
        )
        .unwrap();
    let closed =
        FindingsAggregate::collect(&bus, &board, &coordinator.lease, at(NOW + 3_500)).unwrap();
    assert_eq!(closed.contradictions.len(), 1);
    assert_eq!(
        closed.contradictions[0].state,
        ContestState::Adjudicated { winner }
    );
    assert_eq!(closed.contradictions[0].left_statement, "cache is bounded");
    assert_eq!(
        closed.contradictions[0].right_statement,
        "cache is unbounded"
    );
    let selected = statement(&closed, "cache is unbounded");
    assert_eq!(selected.standing, AggregateStanding::Adjudicated);
    assert_eq!(selected.confidence, FindingConfidence::SingleSource);
    assert!(!selected.is_fact());
    let rejected = statement(&closed, "cache is bounded");
    assert_eq!(rejected.standing, AggregateStanding::Adjudicated);
    assert_eq!(rejected.confidence, FindingConfidence::Corroborated);
    assert!(rejected.agreeing_authors.len() > rejected.corroborating_authors.len());
    assert!(!rejected.is_fact());
    assert!(
        closed
            .statements
            .iter()
            .all(|statement| !statement.is_fact())
    );
}

#[test]
fn consensus_cannot_convert_an_unsupported_claim_into_a_fact() {
    let mut bus = AgentBus::new();
    let mut board = arma_domain::Blackboard::new();
    let alpha = enroll(&mut bus, messaging());
    let beta = enroll(&mut bus, messaging());
    let gamma = enroll(&mut bus, messaging());
    let coordinator = enroll(&mut bus, coordinating());

    let hypothesis = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Hypothesis,
        "cache is bounded",
    );
    let alpha_finding = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let beta_finding = publish(
        &mut bus,
        &beta,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let gamma_finding = publish(
        &mut bus,
        &gamma,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    post(
        &mut board,
        &bus,
        &alpha,
        NOW,
        "cache",
        "cache is bounded",
        &[hypothesis.id],
    );

    let pooled = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Finding,
        "pool is capped",
    );
    let echoed = publish(
        &mut bus,
        &alpha,
        beta.id,
        AgentMessageKind::Finding,
        "pool is capped",
    );
    let beta_pool = publish(
        &mut bus,
        &beta,
        coordinator.id,
        AgentMessageKind::Finding,
        "pool is capped",
    );
    let beta_to_alpha = publish(
        &mut bus,
        &beta,
        alpha.id,
        AgentMessageKind::Finding,
        "pool is capped",
    );
    let gamma_pool = publish(
        &mut bus,
        &gamma,
        coordinator.id,
        AgentMessageKind::Finding,
        "pool is capped",
    );
    post(
        &mut board,
        &bus,
        &alpha,
        NOW + 1_000,
        "pool",
        "pool is capped",
        &[pooled.id],
    );
    post(
        &mut board,
        &bus,
        &beta,
        NOW + 2_000,
        "pool",
        "pool is capped",
        &[echoed.id],
    );

    let view =
        FindingsAggregate::collect(&bus, &board, &coordinator.lease, at(NOW + 2_500)).unwrap();
    let unsupported = statement(&view, "cache is bounded");
    assert_eq!(unsupported.standing, AggregateStanding::Claim);
    assert_eq!(unsupported.confidence, FindingConfidence::Unsupported);
    assert_eq!(unsupported.corroborating_authors, Vec::<AgentId>::new());
    assert_eq!(unsupported.agreeing_authors.len(), 3);
    assert!(unsupported.agreeing_authors.contains(&alpha.id));
    assert!(unsupported.agreeing_authors.contains(&beta.id));
    assert!(unsupported.agreeing_authors.contains(&gamma.id));
    assert!(!unsupported.is_fact());
    let cache_sources = &cluster(&view, "cache is bounded").sources;
    assert_eq!(cache_sources.len(), 4);
    assert!(ids(cache_sources).is_superset(&BTreeSet::from([
        hypothesis.id,
        alpha_finding.id,
        beta_finding.id,
        gamma_finding.id,
    ])));
    assert!(cache_sources.iter().all(|source| !source.corroborates));

    let single = statement(&view, "pool is capped");
    assert_eq!(single.standing, AggregateStanding::Claim);
    assert_eq!(single.confidence, FindingConfidence::SingleSource);
    assert_eq!(single.corroborating_authors, vec![alpha.id]);
    assert_eq!(single.agreeing_authors.len(), 3);
    assert!(single.agreeing_authors.contains(&gamma.id));
    assert!(!single.is_fact());
    let pool_sources = ids(&cluster(&view, "pool is capped").sources);
    assert!(pool_sources.contains(&pooled.id));
    assert!(pool_sources.contains(&beta_pool.id));
    assert!(pool_sources.contains(&gamma_pool.id));
    assert!(!pool_sources.contains(&echoed.id));
    let alpha_citation = single
        .provenance
        .iter()
        .find(|source| source.message_id == pooled.id)
        .unwrap();
    assert!(alpha_citation.corroborates);
    assert!(
        single
            .provenance
            .iter()
            .filter(|source| source.message_id != pooled.id)
            .all(|source| !source.corroborates)
    );

    let author_view =
        FindingsAggregate::collect(&bus, &board, &alpha.lease, at(NOW + 2_500)).unwrap();
    let echoed_support = statement(&author_view, "pool is capped");
    assert_eq!(echoed_support.corroborating_authors, vec![alpha.id]);
    assert!(echoed_support.agreeing_authors.contains(&beta.id));
    assert!(echoed_support.agreeing_authors.len() >= 2);
    let echo = echoed_support
        .provenance
        .iter()
        .find(|source| source.message_id == echoed.id)
        .unwrap();
    assert!(echo.cited_by.is_some());
    assert_eq!(echo.sender, alpha.id);
    assert!(!echo.corroborates);
    assert!(ids(&echoed_support.provenance).contains(&beta_to_alpha.id));
    assert!(!echoed_support.is_fact());
    assert!(author_view.statements.iter().all(|item| !item.is_fact()));
    assert!(view.statements.iter().all(|item| !item.is_fact()));
}

#[test]
fn independent_cited_findings_can_be_a_fact() {
    let mut bus = AgentBus::new();
    let mut board = arma_domain::Blackboard::new();
    let alpha = enroll(&mut bus, messaging());
    let beta = enroll(&mut bus, messaging());
    let coordinator = enroll(&mut bus, coordinating());
    let first = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Finding,
        "index is durable",
    );
    let second = publish(
        &mut bus,
        &beta,
        coordinator.id,
        AgentMessageKind::Finding,
        "index is durable",
    );
    post(
        &mut board,
        &bus,
        &alpha,
        NOW,
        "index",
        "index is durable",
        &[first.id],
    );
    post(
        &mut board,
        &bus,
        &beta,
        NOW + 1_000,
        "index",
        "index is durable",
        &[second.id],
    );

    let messages = bus.message_count();
    let versions = board.version_count();
    let aggregate =
        FindingsAggregate::collect(&bus, &board, &coordinator.lease, at(NOW + 1_500)).unwrap();
    let again =
        FindingsAggregate::collect(&bus, &board, &coordinator.lease, at(NOW + 1_500)).unwrap();
    assert_eq!(aggregate, again);
    assert_eq!(bus.message_count(), messages);
    assert_eq!(board.version_count(), versions);
    assert!(aggregate.contradictions.is_empty());

    let durable = statement(&aggregate, "index is durable");
    assert_eq!(durable.standing, AggregateStanding::Fact);
    assert_eq!(durable.confidence, FindingConfidence::Corroborated);
    assert_eq!(
        durable.corroborating_authors,
        vec![alpha.id, beta.id]
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    assert_eq!(durable.agreeing_authors, durable.corroborating_authors);
    assert!(durable.is_fact());
    assert_eq!(
        durable
            .provenance
            .iter()
            .filter(|source| source.corroborates)
            .count(),
        2
    );
    let copies = cluster(&aggregate, "index is durable");
    assert_eq!(copies.sources.len(), 2);
    assert_eq!(bus.message_count(), 2);
}

#[test]
fn duplicate_detection_groups_normalized_bodies() {
    let mut bus = AgentBus::new();
    let board = arma_domain::Blackboard::new();
    let alpha = enroll(&mut bus, messaging());
    let beta = enroll(&mut bus, messaging());
    let gamma = enroll(&mut bus, messaging());
    let coordinator = enroll(&mut bus, coordinating());

    let spaced = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache   is\tbounded",
    );
    let compact = publish(
        &mut bus,
        &beta,
        coordinator.id,
        AgentMessageKind::Finding,
        "cache is bounded",
    );
    let hypothesis = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Hypothesis,
        "cache is bounded",
    );
    let question = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Question,
        "cache is bounded",
    );
    let left = publish(
        &mut bus,
        &alpha,
        coordinator.id,
        AgentMessageKind::Finding,
        "src/lib.rs",
    );
    let right = publish(
        &mut bus,
        &beta,
        coordinator.id,
        AgentMessageKind::Finding,
        "src/lib.rs",
    );
    let other = publish(
        &mut bus,
        &gamma,
        coordinator.id,
        AgentMessageKind::Finding,
        "src/main.rs",
    );

    let aggregate = FindingsAggregate::collect(&bus, &board, &coordinator.lease, at(NOW)).unwrap();
    assert_eq!(bus.message_count(), 7);
    let cache = cluster(&aggregate, "cache is bounded");
    assert_eq!(
        ids(&cache.sources),
        BTreeSet::from([spaced.id, compact.id, hypothesis.id])
    );
    assert!(!ids(&cache.sources).contains(&question.id));
    let kinds: BTreeSet<_> = cache.sources.iter().map(|source| source.kind).collect();
    assert!(kinds.contains(&AgentMessageKind::Finding));
    assert!(kinds.contains(&AgentMessageKind::Hypothesis));
    assert_eq!(cache.sources.len(), 3);
    assert_ne!(spaced.id, compact.id);

    let paths = cluster(&aggregate, "src/lib.rs");
    assert_eq!(ids(&paths.sources), BTreeSet::from([left.id, right.id]));
    assert!(
        aggregate
            .duplicates
            .iter()
            .all(|cluster| cluster.body != "src/main.rs")
    );
    let lone = statement(&aggregate, "src/main.rs");
    assert_eq!(lone.standing, AggregateStanding::Unverified);
    assert_eq!(lone.confidence, FindingConfidence::Unsupported);
    assert_eq!(lone.agreeing_authors, vec![gamma.id]);
    assert!(!lone.is_fact());
    assert_eq!(lone.primary_version, None);
    let agreed_path = statement(&aggregate, "src/lib.rs");
    assert_eq!(agreed_path.standing, AggregateStanding::Unverified);
    assert_eq!(agreed_path.agreeing_authors.len(), 2);
    assert_eq!(agreed_path.confidence, FindingConfidence::Unsupported);
    assert!(!agreed_path.is_fact());
    let _ = other;
}
