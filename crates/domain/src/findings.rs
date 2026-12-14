//! Collaborative findings aggregation.
//!
//! [`FindingsAggregate`] is a read-only view over an [`crate::AgentBus`] and a
//! [`crate::Blackboard`]. It does not append messages, post claims, adjudicate,
//! or change a swarm plan, coordinator seat, or partition graph.
//!
//! Duplicate detection groups finding and hypothesis bodies inside the caller's
//! project, task, and swarm node. The comparison key trims the body and
//! collapses internal whitespace. The same text from two agents stays two bus
//! messages and one cluster here. Question, result, and warning bodies are
//! not grouped. File paths and partition surfaces are not compared.
//!
//! A statement is a fact only when every rule below holds:
//!
//! - The blackboard outcome is the current head or an adjudicated winner.
//! - At least two authors each cite a [`crate::AgentMessageKind::Finding`]
//!   they sent.
//! - The caller can read each of those findings, and each normalized body
//!   equals the statement.
//!
//! A hypothesis does not count. Citing another agent's message does not count.
//! Repeating the text without citing it does not count. [`FindingConfidence`]
//! and the agreement count do not promote a statement by themselves. An open
//! contest is reported with both statements, and neither statement is a fact
//! while that contest is open. A side that already has corroborated findings
//! stays a non-fact after it loses adjudication.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::{
    AgentBus, AgentBusError, AgentId, AgentMessage, AgentMessageId, AgentMessageKind, Blackboard,
    BlackboardError, CapabilityLease, ClaimId, ClaimOutcome, ClaimRelation, ClaimVersion,
    ClaimVersionId, ConflictId, UtcTimestamp,
};

/// Why the readable sources do or do not back a statement.
///
/// The count of agents who repeated the text is not an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingConfidence {
    /// No author cited a matching finding they sent.
    Unsupported,
    /// One author cited a matching finding they sent.
    SingleSource,
    /// Two or more authors each cited a distinct matching finding they sent.
    Corroborated,
}

/// What the aggregate is willing to call the statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AggregateStanding {
    /// The body is on the bus and no live claim states it.
    Unverified,
    /// A live claim states it, and the fact rule is not met.
    Claim,
    /// An open contest includes this statement. Not a fact.
    Contested,
    /// Adjudication selected or rejected this statement, and it is not a fact.
    Adjudicated,
    /// Independently corroborated finding with readable provenance, and no open contest.
    Fact,
}

/// Open contest, or the version a non-author selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContestState {
    Open,
    Adjudicated { winner: ClaimVersionId },
}

/// One readable finding or hypothesis, and how a claim uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceProvenance {
    pub message_id: AgentMessageId,
    pub sender: AgentId,
    pub recipient: AgentId,
    pub kind: AgentMessageKind,
    pub sequence: u64,
    /// Claim version that cited this message, when any live version for the statement did.
    pub cited_by: Option<ClaimVersionId>,
    /// Matching finding sent by the author of `cited_by`.
    pub corroborates: bool,
}

/// One normalized finding or hypothesis body seen more than once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuplicateCluster {
    /// Trimmed body with internal whitespace collapsed.
    pub body: String,
    /// Member messages in bus order. `corroborates` stays false in a cluster;
    /// statement provenance is what decides a citation.
    pub sources: Vec<SourceProvenance>,
}

/// One live statement, or a bus body that no live claim states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementAggregate {
    pub subject: Option<String>,
    pub claim_id: Option<ClaimId>,
    /// Stored claim wording, or the normalized bus body when no claim states it.
    pub statement: String,
    pub primary_version: Option<ClaimVersionId>,
    /// Live versions whose wording matches `statement`, in acceptance order.
    pub versions: Vec<ClaimVersionId>,
    pub conflict_id: Option<ConflictId>,
    pub standing: AggregateStanding,
    pub confidence: FindingConfidence,
    /// Distinct senders of a readable finding or hypothesis with this body.
    pub agreeing_authors: Vec<AgentId>,
    /// Authors whose own cited finding backs this statement.
    pub corroborating_authors: Vec<AgentId>,
    /// Cited evidence the caller can read, then uncited reports with this body.
    pub provenance: Vec<SourceProvenance>,
}

impl StatementAggregate {
    /// Fact gate. Confidence and agreement count cannot satisfy it alone.
    pub fn is_fact(&self) -> bool {
        if self.standing != AggregateStanding::Fact
            || self.confidence != FindingConfidence::Corroborated
            || self.corroborating_authors.len() < 2
        {
            return false;
        }
        let cited = self
            .provenance
            .iter()
            .filter(|source| source.corroborates)
            .map(|source| source.message_id)
            .collect::<BTreeSet<_>>();
        cited.len() >= 2
    }
}

/// Both sides of a blackboard contest. The marker stays after adjudication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContradictionReport {
    pub subject: String,
    pub conflict_id: ConflictId,
    pub left_version: ClaimVersionId,
    pub right_version: ClaimVersionId,
    pub left_statement: String,
    pub right_statement: String,
    pub left_author: AgentId,
    pub right_author: AgentId,
    pub state: ContestState,
}

/// Readable duplicate groups, live statements, and contests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsAggregate {
    pub duplicates: Vec<DuplicateCluster>,
    pub statements: Vec<StatementAggregate>,
    pub contradictions: Vec<ContradictionReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FindingsError {
    #[error(transparent)]
    Blackboard(#[from] BlackboardError),
    #[error(transparent)]
    Bus(#[from] AgentBusError),
}

#[derive(Clone, Copy)]
enum Disposition {
    Current,
    Contested,
    Winner,
    Rejected,
}

struct ReportIndex {
    by_id: BTreeMap<AgentMessageId, AgentMessage>,
    by_body: BTreeMap<String, Vec<AgentMessage>>,
}

impl FindingsAggregate {
    /// Group what `lease` can already read. The bus and blackboard are not modified.
    ///
    /// Requires receive, for the inbox, and read, for claims and cited evidence.
    /// A message is visible when this agent sent or received it. Evidence
    /// addressed only to someone else stays off the provenance list.
    pub fn collect(
        bus: &AgentBus,
        board: &Blackboard,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<Self, FindingsError> {
        let context = board.retrieve(bus, lease, now)?;
        let inbox = bus.deliver(lease, now)?;
        let reports = index_reports(context.evidence_messages.iter().chain(inbox.iter()));

        let mut statements = Vec::new();
        let mut contradictions = Vec::new();
        let mut seen_subjects = BTreeSet::new();
        for claim in &context.claims {
            if !seen_subjects.insert(claim.subject.clone()) {
                continue;
            }
            let outcome = board.outcome(bus, lease, now, &claim.subject)?;
            let versions: Vec<ClaimVersion> = context
                .claims
                .iter()
                .filter(|version| version.claim_id == claim.claim_id)
                .cloned()
                .collect();
            match outcome {
                ClaimOutcome::Current { head } => {
                    statements.push(evaluate_statement(
                        &claim.subject,
                        &head,
                        &versions,
                        Disposition::Current,
                        None,
                        &reports,
                    ));
                }
                ClaimOutcome::Contested {
                    conflict,
                    left,
                    right,
                } => {
                    let left_statement = evaluate_statement(
                        &claim.subject,
                        &left,
                        &versions,
                        Disposition::Contested,
                        Some(conflict.id),
                        &reports,
                    );
                    let right_statement = evaluate_statement(
                        &claim.subject,
                        &right,
                        &versions,
                        Disposition::Contested,
                        Some(conflict.id),
                        &reports,
                    );
                    contradictions.push(ContradictionReport {
                        subject: conflict.subject,
                        conflict_id: conflict.id,
                        left_version: left.id,
                        right_version: right.id,
                        left_statement: left.statement.clone(),
                        right_statement: right.statement.clone(),
                        left_author: left.author,
                        right_author: right.author,
                        state: ContestState::Open,
                    });
                    statements.push(left_statement);
                    statements.push(right_statement);
                }
                ClaimOutcome::Adjudicated {
                    conflict,
                    adjudication,
                    winner,
                    rejected,
                } => {
                    let winner_statement = evaluate_statement(
                        &claim.subject,
                        &winner,
                        &versions,
                        Disposition::Winner,
                        Some(conflict.id),
                        &reports,
                    );
                    let rejected_statement = evaluate_statement(
                        &claim.subject,
                        &rejected,
                        &versions,
                        Disposition::Rejected,
                        Some(conflict.id),
                        &reports,
                    );
                    contradictions.push(ContradictionReport {
                        subject: conflict.subject,
                        conflict_id: conflict.id,
                        left_version: conflict.left,
                        right_version: conflict.right,
                        left_statement: reports_side_statement(&versions, conflict.left),
                        right_statement: reports_side_statement(&versions, conflict.right),
                        left_author: version_author(&versions, conflict.left),
                        right_author: version_author(&versions, conflict.right),
                        state: ContestState::Adjudicated {
                            winner: adjudication.winner,
                        },
                    });
                    statements.push(winner_statement);
                    statements.push(rejected_statement);
                }
            }
        }

        let claimed: BTreeSet<String> = statements
            .iter()
            .map(|statement| normalize(&statement.statement))
            .collect();
        let mut bus_bodies: Vec<&String> = reports.by_body.keys().collect();
        bus_bodies.sort_by_key(|body| reports.by_body[*body][0].sequence);
        for body in bus_bodies {
            if claimed.contains(body) {
                continue;
            }
            statements.push(bus_statement(body, &reports));
        }

        let mut duplicates = Vec::new();
        for (body, messages) in &reports.by_body {
            if messages.len() < 2 {
                continue;
            }
            duplicates.push(DuplicateCluster {
                body: body.clone(),
                sources: messages
                    .iter()
                    .map(|message| source_from(message, None, false))
                    .collect(),
            });
        }
        duplicates.sort_by(|left, right| {
            left.sources[0]
                .sequence
                .cmp(&right.sources[0].sequence)
                .then_with(|| left.body.cmp(&right.body))
        });

        Ok(Self {
            duplicates,
            statements,
            contradictions,
        })
    }
}

fn index_reports<'a>(messages: impl Iterator<Item = &'a AgentMessage>) -> ReportIndex {
    let mut by_id = BTreeMap::new();
    for message in messages {
        if !is_report(message.kind) {
            continue;
        }
        by_id.entry(message.id).or_insert_with(|| message.clone());
    }
    let mut ordered: Vec<AgentMessage> = by_id.values().cloned().collect();
    ordered.sort_by_key(|message| message.sequence);
    let mut by_body: BTreeMap<String, Vec<AgentMessage>> = BTreeMap::new();
    for message in ordered {
        let body = normalize(&message.body);
        if body.is_empty() {
            continue;
        }
        by_body.entry(body).or_default().push(message);
    }
    ReportIndex { by_id, by_body }
}

fn evaluate_statement(
    subject: &str,
    primary: &ClaimVersion,
    versions: &[ClaimVersion],
    disposition: Disposition,
    conflict_id: Option<ConflictId>,
    reports: &ReportIndex,
) -> StatementAggregate {
    let normalized = normalize(&primary.statement);
    let live: Vec<&ClaimVersion> = versions
        .iter()
        .filter(|version| {
            normalize(&version.statement) == normalized
                && (version.id == primary.id || version.relation == ClaimRelation::Support)
        })
        .collect();
    let mut provenance: Vec<SourceProvenance> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut corroborating = BTreeSet::new();
    for version in &live {
        for id in &version.evidence {
            let Some(message) = reports.by_id.get(id) else {
                continue;
            };
            let corroborates = message.kind == AgentMessageKind::Finding
                && message.sender == version.author
                && normalize(&message.body) == normalized;
            if !seen.insert(*id) {
                if corroborates {
                    if let Some(existing) = provenance
                        .iter_mut()
                        .find(|source| source.message_id == *id)
                    {
                        existing.corroborates = true;
                    }
                    corroborating.insert(message.sender);
                }
                continue;
            }
            if corroborates {
                corroborating.insert(message.sender);
            }
            provenance.push(source_from(message, Some(version.id), corroborates));
        }
    }
    if let Some(messages) = reports.by_body.get(&normalized) {
        for message in messages {
            if seen.insert(message.id) {
                provenance.push(source_from(message, None, false));
            }
        }
    }
    let agreeing = distinct_senders(reports.by_body.get(&normalized).map(Vec::as_slice));
    let confidence = confidence_for(corroborating.len());
    let standing = standing_for(disposition, corroborating.len());
    StatementAggregate {
        subject: Some(subject.to_string()),
        claim_id: Some(primary.claim_id),
        statement: primary.statement.clone(),
        primary_version: Some(primary.id),
        versions: live.iter().map(|version| version.id).collect(),
        conflict_id,
        standing,
        confidence,
        agreeing_authors: agreeing,
        corroborating_authors: corroborating.into_iter().collect(),
        provenance,
    }
}

fn bus_statement(body: &str, reports: &ReportIndex) -> StatementAggregate {
    let messages = &reports.by_body[body];
    StatementAggregate {
        subject: None,
        claim_id: None,
        statement: body.to_string(),
        primary_version: None,
        versions: Vec::new(),
        conflict_id: None,
        standing: AggregateStanding::Unverified,
        confidence: FindingConfidence::Unsupported,
        agreeing_authors: distinct_senders(Some(messages.as_slice())),
        corroborating_authors: Vec::new(),
        provenance: messages
            .iter()
            .map(|message| source_from(message, None, false))
            .collect(),
    }
}

fn standing_for(disposition: Disposition, corroborating_authors: usize) -> AggregateStanding {
    match disposition {
        Disposition::Contested => AggregateStanding::Contested,
        Disposition::Rejected => AggregateStanding::Adjudicated,
        Disposition::Current | Disposition::Winner if corroborating_authors >= 2 => {
            AggregateStanding::Fact
        }
        Disposition::Winner => AggregateStanding::Adjudicated,
        Disposition::Current => AggregateStanding::Claim,
    }
}

fn confidence_for(corroborating_authors: usize) -> FindingConfidence {
    match corroborating_authors {
        0 => FindingConfidence::Unsupported,
        1 => FindingConfidence::SingleSource,
        _ => FindingConfidence::Corroborated,
    }
}

fn distinct_senders(messages: Option<&[AgentMessage]>) -> Vec<AgentId> {
    let Some(messages) = messages else {
        return Vec::new();
    };
    messages
        .iter()
        .map(|message| message.sender)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn source_from(
    message: &AgentMessage,
    cited_by: Option<ClaimVersionId>,
    corroborates: bool,
) -> SourceProvenance {
    SourceProvenance {
        message_id: message.id,
        sender: message.sender,
        recipient: message.recipient,
        kind: message.kind,
        sequence: message.sequence,
        cited_by,
        corroborates,
    }
}

fn reports_side_statement(versions: &[ClaimVersion], id: ClaimVersionId) -> String {
    versions
        .iter()
        .find(|version| version.id == id)
        .expect("conflict side is a stored version")
        .statement
        .clone()
}

fn version_author(versions: &[ClaimVersion], id: ClaimVersionId) -> AgentId {
    versions
        .iter()
        .find(|version| version.id == id)
        .expect("conflict side is a stored version")
        .author
}

fn is_report(kind: AgentMessageKind) -> bool {
    matches!(
        kind,
        AgentMessageKind::Finding | AgentMessageKind::Hypothesis
    )
}

fn normalize(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}
