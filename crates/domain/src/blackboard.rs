//! Shared swarm blackboard: evidence-linked claims, versions, and contests.
//!
//! A [`Blackboard`] is the shared [`crate::SwarmStateClass::Blackboard`] for one
//! coordinator. It sits beside an [`crate::AgentBus`] and does not replace it.
//! The bus remains an immutable delivery log. This type stores claims.
//!
//! A claim is a subject inside one project, root task, and swarm node. Each
//! posting is an immutable [`ClaimVersion`] that cites finding or hypothesis
//! messages the author can already read. `version` is that subject's
//! acceptance order, starting at 1. A same-author replacement sets
//! [`ClaimVersion::supersedes`] and moves the head. Older versions stay.
//!
//! A different author posting a different statement opens a
//! [`ConflictMarker`]. Both versions stay stored, and [`Blackboard::outcome`]
//! stays [`ClaimOutcome::Contested`] until [`Blackboard::adjudicate`].
//! Agreement from another author is a [`ClaimRelation::Support`] version: it
//! keeps its evidence and does not move the head, open a contest, or become
//! a fact. Stored versions have no fact status. [`crate::FindingsAggregate`]
//! is the read-only step that scores corroboration and confidence. It does
//! not write that result back onto a version.
//!
//! [`Blackboard::retrieve`] is the per-agent context. It returns in-scope
//! claim versions plus evidence message bodies that agent can already read.
//! Other bus messages are not copied in, including messages delivered to that
//! agent that no returned claim cites.
//!
//! The coordinator owns the value; it is not a lock. Nothing here is written
//! to a table. Adjudication requires [`crate::AgentCapability::Act`] and an
//! agent who authored neither side. Mounting this on a swarm plan is the
//! coordinator's job.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AdjudicationId, AgentBus, AgentBusError, AgentCapability, AgentId, AgentIdentity, AgentMessage,
    AgentMessageId, AgentMessageKind, CapabilityLease, ClaimId, ClaimVersionId, ConflictId,
    ProjectId, RootTaskId, SchemaVersion, StrategyNodeId, UtcTimestamp,
};

/// Why this version was posted. The reason does not change later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimRelation {
    /// First statement, a same-author replacement, or the adjudicated head.
    Head,
    /// Same statement from another author. Does not move the head.
    Support,
    /// Different statement from another author. Does not move the head.
    Contradiction,
}

/// Immutable evidence-linked statement. The blackboard never edits a stored version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimVersion {
    pub schema_version: SchemaVersion,
    pub id: ClaimVersionId,
    pub claim_id: ClaimId,
    pub version: u64,
    pub project_id: ProjectId,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub author: AgentId,
    pub subject: String,
    pub statement: String,
    pub evidence: Vec<AgentMessageId>,
    pub relation: ClaimRelation,
    /// Prior head this version replaces. Supports and contradictions omit it.
    pub supersedes: Option<ClaimVersionId>,
    pub recorded_at: UtcTimestamp,
}

/// Pair of versions that disagree. The marker stays after adjudication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictMarker {
    pub schema_version: SchemaVersion,
    pub id: ConflictId,
    pub claim_id: ClaimId,
    pub project_id: ProjectId,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub subject: String,
    pub left: ClaimVersionId,
    pub right: ClaimVersionId,
    pub recorded_at: UtcTimestamp,
}

/// Closes one contest by selecting an existing version. It does not delete the other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adjudication {
    pub schema_version: SchemaVersion,
    pub id: AdjudicationId,
    pub conflict_id: ConflictId,
    pub winner: ClaimVersionId,
    pub adjudicator: AgentId,
    pub rationale: String,
    pub recorded_at: UtcTimestamp,
}

/// Statement an agent posts onto a subject. The author is the lease holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimDraft {
    pub subject: String,
    pub statement: String,
    pub evidence: Vec<AgentMessageId>,
}

/// Winner selection for one open contest. The adjudicator is the lease holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdjudicationDraft {
    pub conflict_id: ConflictId,
    pub winner: ClaimVersionId,
    pub rationale: String,
}

/// Result of [`Blackboard::post`]. A replay returns the original version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPost {
    pub version: ClaimVersion,
    /// Present when this post opened a contest, including an identical replay.
    pub conflict: Option<ConflictMarker>,
}

/// What a subject currently resolves to. Contested has no selected statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOutcome {
    Current {
        head: ClaimVersion,
    },
    Contested {
        conflict: ConflictMarker,
        left: ClaimVersion,
        right: ClaimVersion,
    },
    Adjudicated {
        conflict: ConflictMarker,
        adjudication: Adjudication,
        winner: ClaimVersion,
        rejected: ClaimVersion,
    },
}

/// One agent's blackboard context. Evidence bodies are not the bus log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentContext {
    pub agent_id: AgentId,
    /// In-scope versions, in acceptance order.
    pub claims: Vec<ClaimVersion>,
    /// In-scope contests, including ones already adjudicated.
    pub conflicts: Vec<ConflictMarker>,
    pub adjudications: Vec<Adjudication>,
    /// Evidence for `claims` that this agent sent or received, in bus order.
    ///
    /// Message ids the agent cannot read stay on the claim and are absent here.
    /// Bus messages that no returned claim cites are absent too.
    pub evidence_messages: Vec<AgentMessage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BlackboardError {
    #[error(transparent)]
    Bus(#[from] AgentBusError),
    #[error("claim subject is empty")]
    EmptySubject,
    #[error("claim statement is empty")]
    EmptyStatement,
    #[error("claim cites no evidence")]
    EmptyEvidence,
    #[error("evidence message {0} is repeated")]
    DuplicateEvidence(AgentMessageId),
    #[error("message {0} is not a finding or hypothesis")]
    EvidenceNotClaim(AgentMessageId),
    #[error("unknown subject {subject}")]
    UnknownSubject { subject: String },
    #[error("unknown conflict {0}")]
    UnknownConflict(ConflictId),
    #[error("subject {subject} is contested until {conflict} is adjudicated")]
    SubjectContested {
        subject: String,
        conflict: ConflictId,
    },
    #[error("conflict {0} is already adjudicated")]
    ConflictAlreadyAdjudicated(ConflictId),
    #[error("version {version} is not a side of conflict {conflict}")]
    WinnerNotInConflict {
        conflict: ConflictId,
        version: ClaimVersionId,
    },
    #[error("an author of conflict {conflict} cannot adjudicate it")]
    SelfAdjudication { conflict: ConflictId },
    #[error("conflict {0} is outside the adjudicator scope")]
    CrossScopeConflict(ConflictId),
    #[error("adjudication rationale is empty")]
    EmptyRationale,
    #[error("claim clock moved backward")]
    ClockMovedBackward,
    #[error("claim version space is exhausted")]
    VersionExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SubjectKey {
    project_id: ProjectId,
    root_task_id: RootTaskId,
    node_id: StrategyNodeId,
    subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DedupeKey {
    author: AgentId,
    project_id: ProjectId,
    root_task_id: RootTaskId,
    node_id: StrategyNodeId,
    subject: String,
    statement: String,
    evidence: BTreeSet<AgentMessageId>,
}

#[derive(Debug)]
struct PendingVersion {
    author: AgentId,
    statement: String,
    evidence: Vec<AgentMessageId>,
    relation: ClaimRelation,
    supersedes: Option<ClaimVersionId>,
    dedupe: DedupeKey,
}

#[derive(Debug, PartialEq, Eq)]
struct ClaimRecord {
    subject: String,
    project_id: ProjectId,
    root_task_id: RootTaskId,
    node_id: StrategyNodeId,
    head: ClaimVersionId,
    next_version: u64,
    latest_at: UtcTimestamp,
    open_conflict: Option<ConflictId>,
    latest_adjudication: Option<AdjudicationId>,
}

/// In-memory shared claims for swarm nodes. One coordinator owns it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blackboard {
    claims: BTreeMap<ClaimId, ClaimRecord>,
    by_subject: BTreeMap<SubjectKey, ClaimId>,
    versions: BTreeMap<ClaimVersionId, ClaimVersion>,
    order: Vec<ClaimVersionId>,
    conflicts: BTreeMap<ConflictId, ConflictMarker>,
    conflict_order: Vec<ConflictId>,
    adjudications: BTreeMap<AdjudicationId, Adjudication>,
    adjudication_order: Vec<AdjudicationId>,
    dedupe: BTreeMap<DedupeKey, ClaimVersionId>,
    next_claim_seq: u64,
    next_version_seq: u64,
    next_conflict_seq: u64,
    next_adjudication_seq: u64,
}

impl Blackboard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stored versions, after identical replays have been dropped.
    pub fn version_count(&self) -> usize {
        self.versions.len()
    }

    /// Contests that were opened, including those already adjudicated.
    pub fn conflict_count(&self) -> usize {
        self.conflicts.len()
    }

    /// Post a statement, or return the original version when this author
    /// already posted the same statement and evidence.
    ///
    /// Requires send and read. A different author and a different statement
    /// open a contest and do not replace the head. The same statement from
    /// another author records support evidence and leaves the head in place.
    pub fn post(
        &mut self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        draft: ClaimDraft,
    ) -> Result<ClaimPost, BlackboardError> {
        let author = posting_agent(bus, lease, now)?;
        let subject = required_text(draft.subject, BlackboardError::EmptySubject)?;
        let statement = required_text(draft.statement, BlackboardError::EmptyStatement)?;
        let evidence = cited_evidence(bus, lease, now, &draft.evidence)?;
        let dedupe = DedupeKey {
            author: author.id,
            project_id: author.project_id,
            root_task_id: author.root_task_id,
            node_id: author.node_id,
            subject: subject.clone(),
            statement: statement.clone(),
            evidence: evidence.iter().copied().collect(),
        };
        if let Some(id) = self.dedupe.get(&dedupe).copied() {
            return Ok(self.replay(id));
        }
        let key = SubjectKey {
            project_id: author.project_id,
            root_task_id: author.root_task_id,
            node_id: author.node_id,
            subject,
        };
        if let Some(claim_id) = self.by_subject.get(&key).copied() {
            self.post_existing(author, claim_id, statement, evidence, now, dedupe)
        } else {
            self.post_new(author, key, statement, evidence, now, dedupe)
        }
    }

    /// Select one side of an open contest. Both versions remain stored.
    ///
    /// Requires act. An author of either side cannot adjudicate. Until this
    /// succeeds, [`Blackboard::outcome`] reports the subject as contested.
    pub fn adjudicate(
        &mut self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        draft: AdjudicationDraft,
    ) -> Result<Adjudication, BlackboardError> {
        let judge = bus.authorize_capability(lease, now, AgentCapability::Act)?;
        let rationale = required_text(draft.rationale, BlackboardError::EmptyRationale)?;
        let marker = self
            .conflicts
            .get(&draft.conflict_id)
            .cloned()
            .ok_or(BlackboardError::UnknownConflict(draft.conflict_id))?;
        if marker.project_id != judge.project_id
            || marker.root_task_id != judge.root_task_id
            || marker.node_id != judge.node_id
        {
            return Err(BlackboardError::CrossScopeConflict(marker.id));
        }
        if self
            .adjudications
            .values()
            .any(|item| item.conflict_id == marker.id)
        {
            return Err(BlackboardError::ConflictAlreadyAdjudicated(marker.id));
        }
        let (open_conflict, latest_at) = {
            let record = self
                .claims
                .get(&marker.claim_id)
                .expect("conflict cites a stored claim");
            (record.open_conflict, record.latest_at)
        };
        if open_conflict != Some(marker.id) {
            return Err(BlackboardError::ConflictAlreadyAdjudicated(marker.id));
        }
        if now < latest_at {
            return Err(BlackboardError::ClockMovedBackward);
        }
        if draft.winner != marker.left && draft.winner != marker.right {
            return Err(BlackboardError::WinnerNotInConflict {
                conflict: marker.id,
                version: draft.winner,
            });
        }
        let left_author = self.version(marker.left).author;
        let right_author = self.version(marker.right).author;
        if judge.id == left_author || judge.id == right_author {
            return Err(BlackboardError::SelfAdjudication {
                conflict: marker.id,
            });
        }
        self.next_adjudication_seq = self.next_adjudication_seq.wrapping_add(1);
        let adjudication = Adjudication {
            schema_version: SchemaVersion::V1,
            id: AdjudicationId::from_digest_prefix(bb_id_prefix(
                b"blackboard:adjudication:",
                self.next_adjudication_seq,
                marker.id.to_string().as_bytes(),
            )),
            conflict_id: marker.id,
            winner: draft.winner,
            adjudicator: judge.id,
            rationale,
            recorded_at: now,
        };
        let claim_id = marker.claim_id;
        self.adjudication_order.push(adjudication.id);
        self.adjudications
            .insert(adjudication.id, adjudication.clone());
        let record = self
            .claims
            .get_mut(&claim_id)
            .expect("conflict cites a stored claim");
        record.head = draft.winner;
        record.open_conflict = None;
        record.latest_adjudication = Some(adjudication.id);
        record.latest_at = now;
        Ok(adjudication)
    }

    /// Current resolution of one in-scope subject.
    ///
    /// A contested subject has no selected statement. Adjudication is the only
    /// transition out of that state.
    pub fn outcome(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        subject: &str,
    ) -> Result<ClaimOutcome, BlackboardError> {
        let reader = bus.authorize_capability(lease, now, AgentCapability::Read)?;
        let subject = required_text(subject.to_string(), BlackboardError::EmptySubject)?;
        let claim_id = self
            .by_subject
            .get(&subject_key(&reader, subject.clone()))
            .copied()
            .ok_or(BlackboardError::UnknownSubject { subject })?;
        Ok(self.outcome_of(claim_id))
    }

    /// Shared in-scope claims and the evidence messages this agent may see.
    ///
    /// Claims from another project, task, or swarm node are omitted. Evidence
    /// the agent did not send or receive is omitted. Messages that are not
    /// cited by the returned claims are omitted, even when the bus has
    /// delivered them to this agent.
    pub fn retrieve(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<AgentContext, BlackboardError> {
        let reader = bus.authorize_capability(lease, now, AgentCapability::Read)?;
        let mut claims = Vec::new();
        let mut claim_ids = BTreeSet::new();
        for id in &self.order {
            let version = self.version(*id);
            if version.project_id == reader.project_id
                && version.root_task_id == reader.root_task_id
                && version.node_id == reader.node_id
            {
                claim_ids.insert(version.claim_id);
                claims.push(version);
            }
        }
        let conflicts: Vec<_> = self
            .conflict_order
            .iter()
            .filter_map(|id| {
                let marker = &self.conflicts[id];
                claim_ids.contains(&marker.claim_id).then(|| marker.clone())
            })
            .collect();
        let conflict_ids: BTreeSet<_> = conflicts.iter().map(|marker| marker.id).collect();
        let adjudications: Vec<_> = self
            .adjudication_order
            .iter()
            .filter_map(|id| {
                let adjudication = &self.adjudications[id];
                conflict_ids
                    .contains(&adjudication.conflict_id)
                    .then(|| adjudication.clone())
            })
            .collect();
        let evidence_messages = visible_evidence(bus, lease, now, &claims)?;
        Ok(AgentContext {
            agent_id: reader.id,
            claims,
            conflicts,
            adjudications,
            evidence_messages,
        })
    }

    fn post_new(
        &mut self,
        author: AgentIdentity,
        key: SubjectKey,
        statement: String,
        evidence: Vec<AgentMessageId>,
        now: UtcTimestamp,
        dedupe: DedupeKey,
    ) -> Result<ClaimPost, BlackboardError> {
        self.next_claim_seq = self.next_claim_seq.wrapping_add(1);
        let claim_id = ClaimId::from_digest_prefix(bb_id_prefix(
            b"blackboard:claim:",
            self.next_claim_seq,
            key.subject.as_bytes(),
        ));
        self.next_version_seq = self.next_version_seq.wrapping_add(1);
        let version = ClaimVersion {
            schema_version: SchemaVersion::V1,
            id: ClaimVersionId::from_digest_prefix(bb_id_prefix(
                b"blackboard:version:",
                self.next_version_seq,
                claim_id.to_string().as_bytes(),
            )),
            claim_id,
            version: 1,
            project_id: author.project_id,
            root_task_id: author.root_task_id,
            node_id: author.node_id,
            author: author.id,
            subject: key.subject.clone(),
            statement,
            evidence,
            relation: ClaimRelation::Head,
            supersedes: None,
            recorded_at: now,
        };
        self.remember(dedupe, &version);
        self.by_subject.insert(key, claim_id);
        self.claims.insert(
            claim_id,
            ClaimRecord {
                subject: version.subject.clone(),
                project_id: author.project_id,
                root_task_id: author.root_task_id,
                node_id: author.node_id,
                head: version.id,
                next_version: 1,
                latest_at: now,
                open_conflict: None,
                latest_adjudication: None,
            },
        );
        Ok(ClaimPost {
            version,
            conflict: None,
        })
    }

    fn post_existing(
        &mut self,
        author: AgentIdentity,
        claim_id: ClaimId,
        statement: String,
        evidence: Vec<AgentMessageId>,
        now: UtcTimestamp,
        dedupe: DedupeKey,
    ) -> Result<ClaimPost, BlackboardError> {
        let (open_conflict, latest_at, head_id) = {
            let record = self
                .claims
                .get(&claim_id)
                .expect("subject index cites a stored claim");
            (record.open_conflict, record.latest_at, record.head)
        };
        if let Some(conflict) = open_conflict {
            let subject = self
                .claims
                .get(&claim_id)
                .expect("subject index cites a stored claim")
                .subject
                .clone();
            return Err(BlackboardError::SubjectContested { subject, conflict });
        }
        if now < latest_at {
            return Err(BlackboardError::ClockMovedBackward);
        }
        let head = self.version(head_id);
        let same_statement = statement == head.statement;
        let same_author = author.id == head.author;
        if same_statement && !same_author {
            let version = self.append_version(
                claim_id,
                now,
                PendingVersion {
                    author: author.id,
                    statement,
                    evidence,
                    relation: ClaimRelation::Support,
                    supersedes: None,
                    dedupe,
                },
            )?;
            return Ok(ClaimPost {
                version,
                conflict: None,
            });
        }
        if same_author {
            let version = self.append_version(
                claim_id,
                now,
                PendingVersion {
                    author: author.id,
                    statement,
                    evidence,
                    relation: ClaimRelation::Head,
                    supersedes: Some(head_id),
                    dedupe,
                },
            )?;
            self.claims
                .get_mut(&claim_id)
                .expect("subject index cites a stored claim")
                .head = version.id;
            return Ok(ClaimPost {
                version,
                conflict: None,
            });
        }
        let version = self.append_version(
            claim_id,
            now,
            PendingVersion {
                author: author.id,
                statement,
                evidence,
                relation: ClaimRelation::Contradiction,
                supersedes: None,
                dedupe,
            },
        )?;
        let (project_id, root_task_id, node_id, subject) = {
            let record = self
                .claims
                .get(&claim_id)
                .expect("subject index cites a stored claim");
            (
                record.project_id,
                record.root_task_id,
                record.node_id,
                record.subject.clone(),
            )
        };
        self.next_conflict_seq = self.next_conflict_seq.wrapping_add(1);
        let marker = ConflictMarker {
            schema_version: SchemaVersion::V1,
            id: ConflictId::from_digest_prefix(bb_id_prefix(
                b"blackboard:conflict:",
                self.next_conflict_seq,
                claim_id.to_string().as_bytes(),
            )),
            claim_id,
            project_id,
            root_task_id,
            node_id,
            subject,
            left: head_id,
            right: version.id,
            recorded_at: now,
        };
        self.conflict_order.push(marker.id);
        self.conflicts.insert(marker.id, marker.clone());
        self.claims
            .get_mut(&claim_id)
            .expect("subject index cites a stored claim")
            .open_conflict = Some(marker.id);
        Ok(ClaimPost {
            version,
            conflict: Some(marker),
        })
    }

    fn append_version(
        &mut self,
        claim_id: ClaimId,
        now: UtcTimestamp,
        pending: PendingVersion,
    ) -> Result<ClaimVersion, BlackboardError> {
        let (latest_at, next_version, project_id, root_task_id, node_id, subject) = {
            let record = self
                .claims
                .get(&claim_id)
                .expect("subject index cites a stored claim");
            (
                record.latest_at,
                record.next_version,
                record.project_id,
                record.root_task_id,
                record.node_id,
                record.subject.clone(),
            )
        };
        if now < latest_at {
            return Err(BlackboardError::ClockMovedBackward);
        }
        let version_number = next_version
            .checked_add(1)
            .ok_or(BlackboardError::VersionExhausted)?;
        self.next_version_seq = self.next_version_seq.wrapping_add(1);
        let version = ClaimVersion {
            schema_version: SchemaVersion::V1,
            id: ClaimVersionId::from_digest_prefix(bb_id_prefix(
                b"blackboard:version:",
                self.next_version_seq,
                claim_id.to_string().as_bytes(),
            )),
            claim_id,
            version: version_number,
            project_id,
            root_task_id,
            node_id,
            author: pending.author,
            subject,
            statement: pending.statement,
            evidence: pending.evidence,
            relation: pending.relation,
            supersedes: pending.supersedes,
            recorded_at: now,
        };
        self.remember(pending.dedupe, &version);
        let record = self
            .claims
            .get_mut(&claim_id)
            .expect("subject index cites a stored claim");
        record.next_version = version_number;
        record.latest_at = now;
        Ok(version)
    }

    fn remember(&mut self, dedupe: DedupeKey, version: &ClaimVersion) {
        self.dedupe.insert(dedupe, version.id);
        self.order.push(version.id);
        self.versions.insert(version.id, version.clone());
    }

    fn replay(&self, id: ClaimVersionId) -> ClaimPost {
        let version = self.version(id);
        let conflict = self.conflict_order.iter().find_map(|conflict_id| {
            let marker = &self.conflicts[conflict_id];
            (marker.right == id).then(|| marker.clone())
        });
        ClaimPost { version, conflict }
    }

    fn outcome_of(&self, claim_id: ClaimId) -> ClaimOutcome {
        let (open_conflict, latest_adjudication, head) = {
            let record = self
                .claims
                .get(&claim_id)
                .expect("subject index cites a stored claim");
            (
                record.open_conflict,
                record.latest_adjudication,
                record.head,
            )
        };
        if let Some(conflict_id) = open_conflict {
            let conflict = self.conflicts[&conflict_id].clone();
            return ClaimOutcome::Contested {
                left: self.version(conflict.left),
                right: self.version(conflict.right),
                conflict,
            };
        }
        if let Some(adjudication_id) = latest_adjudication {
            let adjudication = self.adjudications[&adjudication_id].clone();
            if adjudication.winner == head {
                let conflict = self.conflicts[&adjudication.conflict_id].clone();
                let rejected_id = if conflict.left == adjudication.winner {
                    conflict.right
                } else {
                    conflict.left
                };
                return ClaimOutcome::Adjudicated {
                    winner: self.version(adjudication.winner),
                    rejected: self.version(rejected_id),
                    conflict,
                    adjudication,
                };
            }
        }
        ClaimOutcome::Current {
            head: self.version(head),
        }
    }

    fn version(&self, id: ClaimVersionId) -> ClaimVersion {
        self.versions
            .get(&id)
            .expect("version id cites a stored version")
            .clone()
    }
}

fn posting_agent(
    bus: &AgentBus,
    lease: &CapabilityLease,
    now: UtcTimestamp,
) -> Result<AgentIdentity, BlackboardError> {
    let agent = bus.authorize_capability(lease, now, AgentCapability::Send)?;
    bus.authorize_capability(lease, now, AgentCapability::Read)?;
    Ok(agent)
}

fn bb_id_prefix(domain: &[u8], seq: u64, context: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(domain.len() + 8 + context.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(context);
    let digest = crate::canon::sha256_bytes(&buf);
    let mut prefix = [0u8; 16];
    prefix.copy_from_slice(&digest.0[..16]);
    prefix
}

fn required_text(value: String, empty: BlackboardError) -> Result<String, BlackboardError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(empty)
    } else {
        Ok(trimmed.to_string())
    }
}

fn cited_evidence(
    bus: &AgentBus,
    lease: &CapabilityLease,
    now: UtcTimestamp,
    evidence: &[AgentMessageId],
) -> Result<Vec<AgentMessageId>, BlackboardError> {
    if evidence.is_empty() {
        return Err(BlackboardError::EmptyEvidence);
    }
    let mut seen = BTreeSet::new();
    for id in evidence {
        if !seen.insert(*id) {
            return Err(BlackboardError::DuplicateEvidence(*id));
        }
        let message = bus.read(lease, now, *id)?;
        if !matches!(
            message.kind,
            AgentMessageKind::Finding | AgentMessageKind::Hypothesis
        ) {
            return Err(BlackboardError::EvidenceNotClaim(*id));
        }
    }
    Ok(evidence.to_vec())
}

fn subject_key(agent: &AgentIdentity, subject: String) -> SubjectKey {
    SubjectKey {
        project_id: agent.project_id,
        root_task_id: agent.root_task_id,
        node_id: agent.node_id,
        subject,
    }
}

fn visible_evidence(
    bus: &AgentBus,
    lease: &CapabilityLease,
    now: UtcTimestamp,
    claims: &[ClaimVersion],
) -> Result<Vec<AgentMessage>, BlackboardError> {
    let mut ids = BTreeSet::new();
    for claim in claims {
        ids.extend(claim.evidence.iter().copied());
    }
    let mut messages = Vec::new();
    for id in ids {
        match bus.read(lease, now, id) {
            Ok(message) => messages.push(message),
            Err(AgentBusError::UnauthorizedRead(_)) => {}
            Err(error) => return Err(error.into()),
        }
    }
    messages.sort_by_key(|message| message.sequence);
    Ok(messages)
}
