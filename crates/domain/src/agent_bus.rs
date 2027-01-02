//! Scoped swarm agents, capability leases, and an in-memory message bus.
//!
//! An [`AgentIdentity`] is bound to one project, root task, swarm
//! [`crate::StrategyNodeId`], and attempt. Registering that id again fails, so
//! the same identity cannot be moved to another project.
//!
//! A [`CapabilityLease`] is the live grant for what that attempt may send,
//! receive, read, or do. It is not the store's attempt worker lease. The
//! cardinality matches that lease: one live capability lease per attempt.
//! A second grant fails while the current lease is unexpired. Expiry or
//! release allows a replacement with a new [`crate::LeaseId`]. An expired
//! lease, or a lease whose project does not match the registered agent,
//! fails closed.
//!
//! The bus stores immutable [`AgentMessage`] values. Kinds are finding,
//! hypothesis, question, result, and warning. Publish, deliver, and read
//! each require the matching capability. A recipient or message outside the
//! sender's project is rejected. Delivery for one recipient follows acceptance
//! order. An identical publish (same sender, recipient, kind, and body)
//! returns the original message and does not append. The same body from
//! another sender stays a second message. [`crate::FindingsAggregate`] groups
//! those bodies and does not rewrite this log.
//!
//! This bus is the delivery log beside [`crate::Blackboard`]. It is not shared
//! claim storage. A message is readable only by its sender and recipient.
//! Blackboard retrieval may quote an evidence message for an agent who can
//! already read it, and it does not copy the rest of this log into other
//! agents' context. Competitive candidates cannot send or receive bus messages.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AgentId, AgentMessageId, AttemptId, LeaseId, ProjectId, RootTaskId, SchemaVersion,
    StrategyNodeId, UtcTimestamp,
};

/// What a live capability lease allows. Absent capabilities fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentCapability {
    /// Publish a typed message.
    Send,
    /// Take ordered delivery of messages addressed to this agent.
    Receive,
    /// Read a message this agent sent or received.
    Read,
    /// Perform a non-messaging swarm action, such as a later spawn.
    Act,
}

impl fmt::Display for AgentCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Send => "send",
            Self::Receive => "receive",
            Self::Read => "read",
            Self::Act => "act",
        })
    }
}

/// Agent bound to one project, task, swarm node, and attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIdentity {
    pub id: AgentId,
    pub project_id: ProjectId,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub attempt_id: AttemptId,
}

/// Live grant for one attempt. The project, task, and node are copied from
/// the agent at grant time and are not a caller-chosen scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityLease {
    pub id: LeaseId,
    pub agent_id: AgentId,
    pub attempt_id: AttemptId,
    pub project_id: ProjectId,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub capabilities: BTreeSet<AgentCapability>,
    pub acquired_at: UtcTimestamp,
    pub heartbeat_at: UtcTimestamp,
    pub expires_at: UtcTimestamp,
}

/// Immutable typed payload. The bus assigns the id and sequence and never
/// updates a stored message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMessage {
    pub schema_version: SchemaVersion,
    pub id: AgentMessageId,
    pub sequence: u64,
    pub project_id: ProjectId,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub sender: AgentId,
    pub recipient: AgentId,
    pub kind: AgentMessageKind,
    pub body: String,
}

/// Message body accepted by [`AgentBus::publish`]. The sender is the lease
/// holder, not a field the caller can set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentMessageDraft {
    pub recipient: AgentId,
    pub kind: AgentMessageKind,
    pub body: String,
}

/// Wire kinds for swarm messages. Names stay stable for the blackboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMessageKind {
    Finding,
    Hypothesis,
    Question,
    Result,
    Warning,
}

impl fmt::Display for AgentMessageKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Finding => "finding",
            Self::Hypothesis => "hypothesis",
            Self::Question => "question",
            Self::Result => "result",
            Self::Warning => "warning",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AgentBusError {
    #[error("agent {0} is already registered")]
    DuplicateAgent(AgentId),
    #[error("attempt {0} is already bound to an agent")]
    AttemptAlreadyBound(AttemptId),
    #[error("unknown agent {0}")]
    UnknownAgent(AgentId),
    #[error("capability lease expiration must be later than the current time")]
    InvalidLeaseInterval,
    #[error("capability lease grants no capabilities")]
    EmptyCapabilities,
    #[error("attempt {0} already has a live capability lease")]
    LiveLease(AttemptId),
    #[error("attempt {0} has been retired")]
    RetiredAttempt(AttemptId),
    #[error("capability lease is expired")]
    ExpiredLease,
    #[error("capability lease does not match the live lease for its attempt")]
    LeaseMismatch,
    #[error("capability lease is for a different project than its agent")]
    ForeignProjectLease,
    #[error("attempt {0} has no live capability lease")]
    NoLiveLease(AttemptId),
    #[error("capability lease does not grant {0}")]
    MissingCapability(AgentCapability),
    #[error("capability lease deadline cannot move backward")]
    LeaseNotRenewed,
    #[error("message body is empty")]
    EmptyBody,
    #[error("message exceeds the swarm bus body limit")]
    BodyTooLarge,
    #[error("the swarm node has exhausted its message budget")]
    MessageBudgetExhausted,
    #[error("competitive candidates cannot exchange bus messages")]
    IsolatedCandidate,
    #[error("unknown recipient {0}")]
    UnknownRecipient(AgentId),
    #[error("recipient {recipient} is outside project {project}")]
    CrossProjectRecipient {
        recipient: AgentId,
        project: ProjectId,
    },
    #[error("recipient {recipient} is outside the sender task or swarm node")]
    CrossScopeRecipient { recipient: AgentId },
    #[error("message {message} is outside project {project}")]
    CrossProjectRead {
        message: AgentMessageId,
        project: ProjectId,
    },
    #[error("message {message} is outside the reader task or swarm node")]
    CrossScopeRead { message: AgentMessageId },
    #[error("unknown message {0}")]
    UnknownMessage(AgentMessageId),
    #[error("agent is not a party to message {0}")]
    UnauthorizedRead(AgentMessageId),
    #[error("agent bus sequence space is exhausted")]
    SequenceExhausted,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DedupeKey {
    sender: AgentId,
    recipient: AgentId,
    kind: AgentMessageKind,
    body: String,
}

/// In-memory delivery log. One coordinator owns it; the type is not a lock.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AgentBus {
    agents: BTreeMap<AgentId, AgentIdentity>,
    attempts: BTreeMap<AttemptId, AgentId>,
    retired: BTreeSet<AttemptId>,
    isolated_candidates: BTreeSet<AgentId>,
    scope_counts: BTreeMap<(ProjectId, RootTaskId, StrategyNodeId), usize>,
    leases: BTreeMap<AttemptId, CapabilityLease>,
    messages: Vec<AgentMessage>,
    index: BTreeMap<AgentMessageId, usize>,
    dedupe: BTreeMap<DedupeKey, usize>,
    next_sequence: u64,
    next_lease_seq: u64,
}

impl AgentBus {
    /// Lifetime allowance per project, root task and swarm node, across attempts.
    pub const MAX_MESSAGES_PER_NODE: usize = 128;
    /// UTF-8 bytes in a single finding, question, or other typed message.
    pub const MAX_BODY_BYTES: usize = 4096;

    pub fn new() -> Self {
        Self::default()
    }

    /// Accepted messages, after identical replays have been dropped.
    pub fn message_count(&self) -> usize {
        self.messages.len()
    }

    /// Bind an agent to its project, task, swarm node, and attempt.
    pub fn register(&mut self, identity: AgentIdentity) -> Result<(), AgentBusError> {
        if self.agents.contains_key(&identity.id) {
            return Err(AgentBusError::DuplicateAgent(identity.id));
        }
        if self.attempts.contains_key(&identity.attempt_id) {
            return Err(AgentBusError::AttemptAlreadyBound(identity.attempt_id));
        }
        self.attempts.insert(identity.attempt_id, identity.id);
        self.agents.insert(identity.id, identity);
        Ok(())
    }

    pub(crate) fn register_candidate(
        &mut self,
        identity: AgentIdentity,
    ) -> Result<(), AgentBusError> {
        self.register(identity)?;
        self.isolated_candidates.insert(identity.id);
        Ok(())
    }

    pub(crate) fn unregister(&mut self, identity: AgentIdentity) {
        self.agents.remove(&identity.id);
        self.attempts.remove(&identity.attempt_id);
        self.isolated_candidates.remove(&identity.id);
    }

    /// Grant the single live capability lease for the agent's attempt.
    ///
    /// An unexpired lease blocks a second grant. An expired lease is replaced
    /// and receives a new id, which invalidates the previous holder.
    pub fn grant_lease(
        &mut self,
        agent_id: AgentId,
        capabilities: BTreeSet<AgentCapability>,
        now: UtcTimestamp,
        expires_at: UtcTimestamp,
    ) -> Result<CapabilityLease, AgentBusError> {
        if expires_at <= now {
            return Err(AgentBusError::InvalidLeaseInterval);
        }
        if capabilities.is_empty() {
            return Err(AgentBusError::EmptyCapabilities);
        }
        let agent = self
            .agents
            .get(&agent_id)
            .copied()
            .ok_or(AgentBusError::UnknownAgent(agent_id))?;
        if self.retired.contains(&agent.attempt_id) {
            return Err(AgentBusError::RetiredAttempt(agent.attempt_id));
        }
        if let Some(existing) = self.leases.get(&agent.attempt_id)
            && existing.expires_at > now
        {
            return Err(AgentBusError::LiveLease(agent.attempt_id));
        }
        let lease_seq = self
            .next_lease_seq
            .checked_add(1)
            .ok_or(AgentBusError::SequenceExhausted)?;
        self.next_lease_seq = lease_seq;
        let mut lease_id_input = Vec::with_capacity(96);
        lease_id_input.extend_from_slice(b"agent_bus:lease:");
        lease_id_input.extend_from_slice(agent.project_id.to_string().as_bytes());
        lease_id_input.extend_from_slice(agent.root_task_id.to_string().as_bytes());
        lease_id_input.extend_from_slice(agent.node_id.to_string().as_bytes());
        lease_id_input.extend_from_slice(agent.attempt_id.to_string().as_bytes());
        lease_id_input.extend_from_slice(&lease_seq.to_be_bytes());
        let lease_digest = crate::canon::sha256_bytes(&lease_id_input);
        let mut lease_prefix = [0u8; 16];
        lease_prefix.copy_from_slice(&lease_digest.0[..16]);
        let lease = CapabilityLease {
            id: LeaseId::from_digest_prefix(lease_prefix),
            agent_id: agent.id,
            attempt_id: agent.attempt_id,
            project_id: agent.project_id,
            root_task_id: agent.root_task_id,
            node_id: agent.node_id,
            capabilities,
            acquired_at: now,
            heartbeat_at: now,
            expires_at,
        };
        self.leases.insert(agent.attempt_id, lease.clone());
        Ok(lease)
    }

    /// Move the live lease's heartbeat and deadline forward. The lease id
    /// stays. A replaced, expired, or foreign holder cannot renew.
    pub fn renew_lease(
        &mut self,
        presented: &CapabilityLease,
        now: UtcTimestamp,
        expires_at: UtcTimestamp,
    ) -> Result<CapabilityLease, AgentBusError> {
        if expires_at <= now {
            return Err(AgentBusError::InvalidLeaseInterval);
        }
        let attempt_id = {
            let stored = self.matching_lease(presented, now)?;
            if now < stored.heartbeat_at || expires_at < stored.expires_at {
                return Err(AgentBusError::LeaseNotRenewed);
            }
            stored.attempt_id
        };
        let Some(stored) = self.leases.get_mut(&attempt_id) else {
            return Err(AgentBusError::NoLiveLease(attempt_id));
        };
        stored.heartbeat_at = now;
        stored.expires_at = expires_at;
        Ok(stored.clone())
    }

    /// Drop a live matching lease. An expired, replaced, or foreign holder
    /// has no effect and leaves any current lease in place.
    pub fn release_lease(&mut self, presented: &CapabilityLease, now: UtcTimestamp) -> bool {
        let Some(agent) = self.agents.get(&presented.agent_id).copied() else {
            return false;
        };
        if presented.project_id != agent.project_id {
            return false;
        }
        let Some(stored) = self.leases.get(&agent.attempt_id) else {
            return false;
        };
        if stored != presented || stored.expires_at <= now || now < stored.heartbeat_at {
            return false;
        }
        self.leases.remove(&agent.attempt_id);
        true
    }

    /// Permanently end a coordinator-owned attempt, including a renewed lease.
    pub(crate) fn retire_attempt(&mut self, attempt_id: AttemptId) {
        self.leases.remove(&attempt_id);
        self.retired.insert(attempt_id);
    }

    /// Append a message, or return the original when this publication was
    /// already accepted. The stored message is not edited.
    pub fn publish(
        &mut self,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        draft: AgentMessageDraft,
    ) -> Result<AgentMessage, AgentBusError> {
        let sender = self.authorize(lease, now, AgentCapability::Send)?;
        if draft.body.len() > Self::MAX_BODY_BYTES {
            return Err(AgentBusError::BodyTooLarge);
        }
        if draft.body.trim().is_empty() {
            return Err(AgentBusError::EmptyBody);
        }
        self.recipient_in_scope(&sender, draft.recipient)?;
        if self.isolated_candidates.contains(&sender.id)
            || self.isolated_candidates.contains(&draft.recipient)
        {
            return Err(AgentBusError::IsolatedCandidate);
        }
        let key = DedupeKey {
            sender: sender.id,
            recipient: draft.recipient,
            kind: draft.kind,
            body: draft.body.clone(),
        };
        if let Some(&index) = self.dedupe.get(&key) {
            return Ok(self.messages[index].clone());
        }
        let count = self
            .scope_counts
            .entry((sender.project_id, sender.root_task_id, sender.node_id))
            .or_default();
        if *count >= Self::MAX_MESSAGES_PER_NODE {
            return Err(AgentBusError::MessageBudgetExhausted);
        }
        let sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(AgentBusError::SequenceExhausted)?;
        let mut msg_id_input = Vec::with_capacity(96);
        msg_id_input.extend_from_slice(b"agent_bus:message:");
        msg_id_input.extend_from_slice(sender.project_id.to_string().as_bytes());
        msg_id_input.extend_from_slice(sender.root_task_id.to_string().as_bytes());
        msg_id_input.extend_from_slice(sender.node_id.to_string().as_bytes());
        msg_id_input.extend_from_slice(&sequence.to_be_bytes());
        let msg_digest = crate::canon::sha256_bytes(&msg_id_input);
        let mut msg_prefix = [0u8; 16];
        msg_prefix.copy_from_slice(&msg_digest.0[..16]);
        let message = AgentMessage {
            schema_version: SchemaVersion::V1,
            id: AgentMessageId::from_digest_prefix(msg_prefix),
            sequence,
            project_id: sender.project_id,
            root_task_id: sender.root_task_id,
            node_id: sender.node_id,
            sender: sender.id,
            recipient: draft.recipient,
            kind: draft.kind,
            body: draft.body,
        };
        let index = self.messages.len();
        self.next_sequence = sequence;
        *count += 1;
        self.dedupe.insert(key, index);
        self.index.insert(message.id, index);
        self.messages.push(message.clone());
        Ok(message)
    }

    /// Messages addressed to the lease holder, in acceptance order.
    pub fn deliver(
        &self,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<Vec<AgentMessage>, AgentBusError> {
        let agent = self.authorize(lease, now, AgentCapability::Receive)?;
        let mut inbox: Vec<_> = self
            .messages
            .iter()
            .filter(|message| {
                message.recipient == agent.id
                    && message.project_id == agent.project_id
                    && message.root_task_id == agent.root_task_id
                    && message.node_id == agent.node_id
            })
            .cloned()
            .collect();
        inbox.sort_by_key(|message| message.sequence);
        Ok(inbox)
    }

    /// Read one message the holder sent or received inside their project.
    pub fn read(
        &self,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        message_id: AgentMessageId,
    ) -> Result<AgentMessage, AgentBusError> {
        let agent = self.authorize(lease, now, AgentCapability::Read)?;
        let index = self
            .index
            .get(&message_id)
            .copied()
            .ok_or(AgentBusError::UnknownMessage(message_id))?;
        let message = &self.messages[index];
        if message.project_id != agent.project_id {
            return Err(AgentBusError::CrossProjectRead {
                message: message_id,
                project: agent.project_id,
            });
        }
        if message.root_task_id != agent.root_task_id || message.node_id != agent.node_id {
            return Err(AgentBusError::CrossScopeRead {
                message: message_id,
            });
        }
        if message.sender != agent.id && message.recipient != agent.id {
            return Err(AgentBusError::UnauthorizedRead(message_id));
        }
        Ok(message.clone())
    }

    /// Confirm the presented lease is the live grant and includes `capability`.
    ///
    /// This does not publish, deliver, or read. Callers such as the blackboard
    /// use it to fail closed before they write shared state.
    pub fn authorize_capability(
        &self,
        presented: &CapabilityLease,
        now: UtcTimestamp,
        capability: AgentCapability,
    ) -> Result<AgentIdentity, AgentBusError> {
        self.authorize(presented, now, capability)
    }

    /// Require [`AgentCapability::Act`] on the live lease.
    pub fn authorize_act(
        &self,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<AgentIdentity, AgentBusError> {
        self.authorize_capability(lease, now, AgentCapability::Act)
    }

    fn authorize(
        &self,
        presented: &CapabilityLease,
        now: UtcTimestamp,
        capability: AgentCapability,
    ) -> Result<AgentIdentity, AgentBusError> {
        let stored = self.matching_lease(presented, now)?;
        if !stored.capabilities.contains(&capability) {
            return Err(AgentBusError::MissingCapability(capability));
        }
        self.agents
            .get(&stored.agent_id)
            .copied()
            .ok_or(AgentBusError::UnknownAgent(stored.agent_id))
    }

    fn matching_lease(
        &self,
        presented: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<&CapabilityLease, AgentBusError> {
        let agent = self
            .agents
            .get(&presented.agent_id)
            .copied()
            .ok_or(AgentBusError::UnknownAgent(presented.agent_id))?;
        if presented.project_id != agent.project_id {
            return Err(AgentBusError::ForeignProjectLease);
        }
        if presented.attempt_id != agent.attempt_id
            || presented.root_task_id != agent.root_task_id
            || presented.node_id != agent.node_id
        {
            return Err(AgentBusError::LeaseMismatch);
        }
        let stored = self
            .leases
            .get(&agent.attempt_id)
            .ok_or(AgentBusError::NoLiveLease(agent.attempt_id))?;
        if stored.project_id != agent.project_id {
            return Err(AgentBusError::ForeignProjectLease);
        }
        if stored.id != presented.id {
            return Err(AgentBusError::LeaseMismatch);
        }
        if stored.attempt_id != agent.attempt_id
            || stored.root_task_id != agent.root_task_id
            || stored.node_id != agent.node_id
            || stored.agent_id != agent.id
        {
            return Err(AgentBusError::LeaseMismatch);
        }
        if stored.expires_at <= now || presented.expires_at <= now {
            return Err(AgentBusError::ExpiredLease);
        }
        if stored != presented {
            return Err(AgentBusError::LeaseMismatch);
        }
        Ok(stored)
    }

    fn recipient_in_scope(
        &self,
        sender: &AgentIdentity,
        recipient_id: AgentId,
    ) -> Result<(), AgentBusError> {
        let recipient = self
            .agents
            .get(&recipient_id)
            .copied()
            .ok_or(AgentBusError::UnknownRecipient(recipient_id))?;
        if recipient.project_id != sender.project_id {
            return Err(AgentBusError::CrossProjectRecipient {
                recipient: recipient_id,
                project: sender.project_id,
            });
        }
        if recipient.root_task_id != sender.root_task_id || recipient.node_id != sender.node_id {
            return Err(AgentBusError::CrossScopeRecipient {
                recipient: recipient_id,
            });
        }
        Ok(())
    }
}
