//! Persist a material architecture decision and read it back unchanged.
//!
//! Admission pins the policy version that is active for the root task's
//! project and the digest of that version's artifact. The journal payload is
//! the choice. The projection points at that event. Supersession inserts a
//! new decision that names the earlier id. The earlier payload is not updated.
//! A later policy activation changes the active version only.
//!
//! Audit reads the stored payload and the artifact for the pinned version. It
//! does not read the active policy and it does not re-run admission checks.

use std::collections::BTreeSet;

use arma_domain::{
    ArchitectureDecision, DecisionId, EventId, EventPayload, EventStreamId, IdempotencyKey,
    RootTaskId, RunEvent, UtcTimestamp,
};
use rusqlite::{OptionalExtension, Transaction, params};

use crate::{
    Store, StoreError,
    journal::{append_next_with_key, event_by_id, event_with_key},
    locking::begin_write,
};

/// How far a chain walk will follow a corrupt cycle before it stops.
const CHAIN_LIMIT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchitectureDecisionReceipt {
    Recorded(RunEvent),
    Replayed(RunEvent),
}

/// The stored choice and the policy artifact pinned when it was admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchitectureDecisionAudit {
    pub event_id: EventId,
    pub occurred_at: UtcTimestamp,
    pub decision: ArchitectureDecision,
    pub policy_artifact: arma_domain::ArtifactRef,
    pub superseded_by: Option<DecisionId>,
}

struct AuditRow {
    event_id: String,
    record_json: String,
    supersedes: Option<String>,
    occurred_at_ms: i64,
    artifact_json: String,
    successor: Option<String>,
}

impl Store {
    /// Persist one material choice. The same body returns the original event
    /// and does not append another. The first admission pins the active policy.
    pub fn record_architecture_decision(
        &mut self,
        decision: &ArchitectureDecision,
        key: IdempotencyKey,
        now: UtcTimestamp,
    ) -> Result<ArchitectureDecisionReceipt, StoreError> {
        let project = self.project.ok_or(StoreError::DecisionConflict)?;
        let tx = begin_write(&mut self.connection)?;
        let stream = EventStreamId::RootTask(decision.root_task_id);
        if let Some(event) = event_with_key(&tx, stream, key)? {
            if payload_matches(&event, decision) {
                ensure_projection(&tx, &event, decision)?;
                tx.commit()?;
                return Ok(ArchitectureDecisionReceipt::Replayed(event));
            }
            return Err(StoreError::DecisionConflict);
        }
        if let Some((event, stored)) = stored_event(&tx, decision.id)? {
            if &stored == decision {
                tx.commit()?;
                return Ok(ArchitectureDecisionReceipt::Replayed(event));
            }
            return Err(StoreError::DecisionConflict);
        }
        decision.validate()?;
        let task_project = task_project(&tx, decision.root_task_id)?;
        if task_project != project.to_string() {
            return Err(StoreError::DecisionConflict);
        }
        let event = append_next_with_key(
            &tx,
            stream,
            arma_domain::CorrelationId::generate(),
            key,
            now,
            EventPayload::ArchitectureDecisionRecorded(Box::new(decision.clone())),
        )?;
        tx.commit()?;
        Ok(ArchitectureDecisionReceipt::Recorded(event))
    }

    /// Read one stored choice and the policy artifact named by its pin.
    pub fn audit_architecture_decision(
        &self,
        id: DecisionId,
    ) -> Result<ArchitectureDecisionAudit, StoreError> {
        let row = self
            .connection()
            .query_row(
                "SELECT d.event_id, d.record_json, d.supersedes, e.occurred_at_ms,
                        p.artifact_json, s.decision_id
                 FROM architecture_decisions d
                 JOIN journal_events e ON e.event_id = d.event_id
                 JOIN policy_versions p
                   ON p.project_id = d.project_id AND p.version = d.policy_version
                 LEFT JOIN architecture_decisions s ON s.supersedes = d.decision_id
                 WHERE d.decision_id = ?1",
                [id.to_string()],
                |row| {
                    Ok(AuditRow {
                        event_id: row.get(0)?,
                        record_json: row.get(1)?,
                        supersedes: row.get(2)?,
                        occurred_at_ms: row.get(3)?,
                        artifact_json: row.get(4)?,
                        successor: row.get(5)?,
                    })
                },
            )
            .optional()?;
        let Some(AuditRow {
            event_id,
            record_json,
            supersedes,
            occurred_at_ms,
            artifact_json,
            successor,
        }) = row
        else {
            return Err(StoreError::DecisionConflict);
        };
        let decision: ArchitectureDecision = serde_json::from_str(&record_json)?;
        let event_id = event_id
            .parse()
            .map_err(|_| StoreError::InvalidEventField("event_id"))?;
        let successor = match successor {
            Some(value) => Some(
                value
                    .parse()
                    .map_err(|_| StoreError::InvalidEventField("decision_id"))?,
            ),
            None => None,
        };
        if decision.id != id {
            return Err(StoreError::DecisionConflict);
        }
        if decision.supersedes.map(|value| value.to_string()) != supersedes {
            return Err(StoreError::DecisionConflict);
        }
        let policy_artifact: arma_domain::ArtifactRef = serde_json::from_str(&artifact_json)?;
        if decision.policy_digest != policy_artifact.digest {
            return Err(StoreError::DecisionConflict);
        }
        Ok(ArchitectureDecisionAudit {
            event_id,
            occurred_at: UtcTimestamp::from_unix_millis(occurred_at_ms),
            decision,
            policy_artifact,
            superseded_by: successor,
        })
    }

    /// Oldest decision first, including predecessors and successors of `id`.
    pub fn audit_decision_chain(
        &self,
        id: DecisionId,
    ) -> Result<Vec<ArchitectureDecisionAudit>, StoreError> {
        let mut seen = BTreeSet::new();
        let mut older = Vec::new();
        let mut cursor = Some(id);
        while let Some(current) = cursor {
            if !seen.insert(current) || older.len() == CHAIN_LIMIT {
                return Err(StoreError::DecisionConflict);
            }
            let audit = self.audit_architecture_decision(current)?;
            cursor = audit.decision.supersedes;
            older.push(audit);
        }
        older.reverse();
        let mut chain = older;
        while let Some(next) = chain.last().and_then(|audit| audit.superseded_by) {
            if !seen.insert(next) || chain.len() == CHAIN_LIMIT {
                return Err(StoreError::DecisionConflict);
            }
            chain.push(self.audit_architecture_decision(next)?);
        }
        Ok(chain)
    }
}

pub(crate) fn project_decision(
    tx: &Transaction<'_>,
    event: &RunEvent,
    decision: &ArchitectureDecision,
) -> Result<(), StoreError> {
    decision.validate()?;
    let project_id = task_project(tx, decision.root_task_id)?;
    let artifact = policy_artifact(tx, &project_id, decision.policy_version.get())?;
    if artifact.digest != decision.policy_digest {
        return Err(StoreError::DecisionConflict);
    }
    let active: Option<u32> = tx
        .query_row(
            "SELECT version FROM active_policies WHERE project_id = ?1",
            [&project_id],
            |row| row.get(0),
        )
        .optional()?;
    if active != Some(decision.policy_version.get()) {
        return Err(StoreError::DecisionConflict);
    }
    if let Some(previous) = decision.supersedes {
        let predecessor: Option<String> = tx
            .query_row(
                "SELECT project_id FROM architecture_decisions WHERE decision_id = ?1",
                [previous.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if predecessor.as_deref() != Some(project_id.as_str()) {
            return Err(StoreError::DecisionConflict);
        }
        let taken: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM architecture_decisions WHERE supersedes = ?1)",
            [previous.to_string()],
            |row| row.get(0),
        )?;
        if taken {
            return Err(StoreError::DecisionConflict);
        }
    }
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM architecture_decisions WHERE decision_id = ?1)",
        [decision.id.to_string()],
        |row| row.get(0),
    )?;
    if exists {
        return Err(StoreError::DecisionConflict);
    }
    insert_row(tx, event, decision, &project_id)
}

fn ensure_projection(
    tx: &Transaction<'_>,
    event: &RunEvent,
    decision: &ArchitectureDecision,
) -> Result<(), StoreError> {
    match stored_event(tx, decision.id)? {
        Some((_, stored)) if &stored == decision => Ok(()),
        Some(_) => Err(StoreError::DecisionConflict),
        None => {
            let project_id = task_project(tx, decision.root_task_id)?;
            insert_row(tx, event, decision, &project_id)
        }
    }
}

fn insert_row(
    tx: &Transaction<'_>,
    event: &RunEvent,
    decision: &ArchitectureDecision,
    project_id: &str,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO architecture_decisions (
            decision_id, event_id, root_task_id, project_id, policy_version, supersedes, record_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            decision.id.to_string(),
            event.id.to_string(),
            decision.root_task_id.to_string(),
            project_id,
            decision.policy_version.get(),
            decision.supersedes.map(|id| id.to_string()),
            serde_json::to_string(decision)?,
        ],
    )?;
    Ok(())
}

pub(crate) fn stored_event(
    tx: &Transaction<'_>,
    id: DecisionId,
) -> Result<Option<(RunEvent, ArchitectureDecision)>, StoreError> {
    let row: Option<(String, String)> = tx
        .query_row(
            "SELECT event_id, record_json FROM architecture_decisions WHERE decision_id = ?1",
            [id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((event_id, json)) = row else {
        return Ok(None);
    };
    let event_id = event_id
        .parse()
        .map_err(|_| StoreError::InvalidEventField("event_id"))?;
    let event = event_by_id(tx, event_id)?.ok_or(StoreError::DecisionConflict)?;
    let decision = serde_json::from_str(&json)?;
    Ok(Some((event, decision)))
}

fn task_project(tx: &Transaction<'_>, root: RootTaskId) -> Result<String, StoreError> {
    let project: Option<String> = tx
        .query_row(
            "SELECT project_id FROM root_tasks WHERE id = ?1",
            [root.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    project.ok_or(StoreError::DecisionConflict)
}

fn policy_artifact(
    tx: &Transaction<'_>,
    project_id: &str,
    version: u32,
) -> Result<arma_domain::ArtifactRef, StoreError> {
    let json: Option<String> = tx
        .query_row(
            "SELECT artifact_json FROM policy_versions WHERE project_id = ?1 AND version = ?2",
            params![project_id, version],
            |row| row.get(0),
        )
        .optional()?;
    let Some(json) = json else {
        return Err(StoreError::DecisionConflict);
    };
    Ok(serde_json::from_str(&json)?)
}

fn payload_matches(event: &RunEvent, decision: &ArchitectureDecision) -> bool {
    matches!(
        &event.payload,
        EventPayload::ArchitectureDecisionRecorded(stored) if stored.as_ref() == decision
    )
}
