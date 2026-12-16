//! Persist a convene-later audit without editing the decision it reviews.
//!
//! The store loads the journaled architecture decision, runs
//! [`arma_domain::assess_convene_later`], and appends two events: the proposed
//! successor, then the audit. The subject's `record_json` is not updated. A
//! later read returns the audit only while that stored choice still matches
//! the report.

use arma_domain::{
    ArchitectureDecision, ConveneLaterDisposition, ConveneLaterId, ConveneLaterReport,
    ConveneLaterRound, DecisionId, EventId, EventPayload, EventStreamId, IdempotencyKey,
    RootTaskId, RunEvent, UtcTimestamp, WorkUnitId, hash_retrieved_evidence, retrieved_evidence,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

use crate::{
    Store, StoreError,
    journal::{append_next_with_key, event_with_key},
    locking::begin_write,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConveneLaterReceipt {
    Recorded { audit: RunEvent, proposal: RunEvent },
    Replayed { audit: RunEvent, proposal: RunEvent },
}

/// The stored audit and the events that hold it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConveneLaterAudit {
    pub event_id: EventId,
    pub occurred_at: UtcTimestamp,
    pub proposal_event_id: EventId,
    pub report: ConveneLaterReport,
}

impl Store {
    /// Overturn `subject` with an independent review. The same keys and body
    /// return the original events. The subject payload is left in place.
    pub fn record_convene_later(
        &mut self,
        subject: DecisionId,
        round: &ConveneLaterRound,
        audit_key: IdempotencyKey,
        proposal_key: IdempotencyKey,
        now: UtcTimestamp,
    ) -> Result<ConveneLaterReceipt, StoreError> {
        if audit_key == proposal_key {
            return Err(StoreError::DecisionConflict);
        }
        let project = self.project.ok_or(StoreError::DecisionConflict)?;
        let project_id = project.to_string();
        let tx = begin_write(&mut self.connection)?;
        let original = intact_decision(&tx, subject)?;
        if !root_in_project(&tx, original.root_task_id, &project_id)? {
            return Err(StoreError::DecisionConflict);
        }
        let stream = EventStreamId::RootTask(original.root_task_id);
        let existing_audit = event_with_key(&tx, stream, audit_key)?;
        let existing_proposal = event_with_key(&tx, stream, proposal_key)?;
        if existing_audit.is_some() || existing_proposal.is_some() {
            let (Some(audit), Some(proposal)) = (existing_audit, existing_proposal) else {
                return Err(StoreError::DecisionConflict);
            };
            let fresh = arma_domain::assess_convene_later(&original, round);
            let same = fresh.is_ok_and(|report| {
                audit_matches(&audit, &report) && proposal_matches(&proposal, &report)
            });
            if !same {
                return Err(StoreError::DecisionConflict);
            }
            tx.commit()?;
            return Ok(ConveneLaterReceipt::Replayed { audit, proposal });
        }
        if !candidates_exist(&tx, &project_id, &round.tasks)? {
            return Err(StoreError::DecisionConflict);
        }
        let report = arma_domain::assess_convene_later(&original, round)?;
        let correlation = arma_domain::CorrelationId::generate();
        let proposal = append_next_with_key(
            &tx,
            stream,
            correlation,
            proposal_key,
            now,
            EventPayload::ArchitectureDecisionRecorded(Box::new(report.proposal.clone())),
        )?;
        let audit = append_next_with_key(
            &tx,
            stream,
            correlation,
            audit_key,
            now,
            EventPayload::ConveneLaterRecorded(Box::new(report)),
        )?;
        tx.commit()?;
        Ok(ConveneLaterReceipt::Recorded { audit, proposal })
    }

    /// Read one audit. Fails when the subject or proposal row no longer matches
    /// the journaled choice.
    pub fn audit_convene_later(&self, id: ConveneLaterId) -> Result<ConveneLaterAudit, StoreError> {
        let row = self
            .connection()
            .query_row(
                "SELECT a.event_id, a.subject_id, a.proposal_id, a.proposal_event_id,
                        a.record_json, e.occurred_at_ms, e.payload_json
                 FROM convene_later_audits a
                 JOIN journal_events e ON e.event_id = a.event_id
                 WHERE a.audit_id = ?1",
                [id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            event_id,
            subject_id,
            proposal_id,
            proposal_event_id,
            record_json,
            occurred_at_ms,
            payload_json,
        )) = row
        else {
            return Err(StoreError::DecisionConflict);
        };
        let record: ConveneLaterReport = serde_json::from_str(&record_json)?;
        let payload: EventPayload = serde_json::from_str(&payload_json)?;
        let EventPayload::ConveneLaterRecorded(journaled) = payload else {
            return Err(StoreError::DecisionConflict);
        };
        if journaled.as_ref() != &record || record.id != id {
            return Err(StoreError::DecisionConflict);
        }
        let subject: DecisionId = subject_id
            .parse()
            .map_err(|_| StoreError::InvalidEventField("decision_id"))?;
        let proposal: DecisionId = proposal_id
            .parse()
            .map_err(|_| StoreError::InvalidEventField("decision_id"))?;
        let proposal_event_id = proposal_event_id
            .parse()
            .map_err(|_| StoreError::InvalidEventField("event_id"))?;
        if record.subject != subject || record.proposal.id != proposal {
            return Err(StoreError::DecisionConflict);
        }
        let event_id = event_id
            .parse()
            .map_err(|_| StoreError::InvalidEventField("event_id"))?;
        let linked = bound_report(self.connection(), &record)?;
        if linked != proposal_event_id {
            return Err(StoreError::DecisionConflict);
        }
        Ok(ConveneLaterAudit {
            event_id,
            occurred_at: UtcTimestamp::from_unix_millis(occurred_at_ms),
            proposal_event_id,
            report: record,
        })
    }
}

pub(crate) fn project_audit(
    tx: &Transaction<'_>,
    event: &RunEvent,
    report: &ConveneLaterReport,
) -> Result<(), StoreError> {
    let proposal_event_id = bound_report(tx, report)?;
    let existing: Option<String> = tx
        .query_row(
            "SELECT record_json FROM convene_later_audits WHERE audit_id = ?1",
            [report.id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(json) = existing {
        let stored: ConveneLaterReport = serde_json::from_str(&json)?;
        if stored == *report {
            return Ok(());
        }
        return Err(StoreError::DecisionConflict);
    }
    tx.execute(
        "INSERT INTO convene_later_audits (
            audit_id, event_id, subject_id, proposal_id, proposal_event_id, record_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            report.id.to_string(),
            event.id.to_string(),
            report.subject.to_string(),
            report.proposal.id.to_string(),
            proposal_event_id.to_string(),
            serde_json::to_string(report)?,
        ],
    )?;
    Ok(())
}

fn audit_matches(event: &RunEvent, report: &ConveneLaterReport) -> bool {
    matches!(
        &event.payload,
        EventPayload::ConveneLaterRecorded(stored) if stored.as_ref() == report
    )
}

fn proposal_matches(event: &RunEvent, report: &ConveneLaterReport) -> bool {
    matches!(
        &event.payload,
        EventPayload::ArchitectureDecisionRecorded(stored) if stored.as_ref() == &report.proposal
    )
}

/// Returns the proposal's journal event when the report still matches both
/// stored decisions and names the decision's root among the affected tasks.
fn bound_report(
    connection: &Connection,
    report: &ConveneLaterReport,
) -> Result<EventId, StoreError> {
    if report.subject != report.original.id
        || report.retrieved != report.original.sources
        || report.proposal.id == report.subject
        || report.proposal.supersedes != Some(report.subject)
        || report.proposal.root_task_id != report.original.root_task_id
        || !report.independent
        || report.disposition != ConveneLaterDisposition::Overturned
        || report.evidence_version != hash_retrieved_evidence(&retrieved_evidence(&report.original))
    {
        return Err(StoreError::DecisionConflict);
    }
    let subject = intact_decision(connection, report.subject)?;
    if subject != report.original {
        return Err(StoreError::DecisionConflict);
    }
    let proposal = intact_decision(connection, report.proposal.id)?;
    if proposal != report.proposal {
        return Err(StoreError::DecisionConflict);
    }
    if !affected_exist(connection, report)? {
        return Err(StoreError::DecisionConflict);
    }
    proposal_event(connection, report.proposal.id)
}

fn intact_decision(
    connection: &Connection,
    id: DecisionId,
) -> Result<ArchitectureDecision, StoreError> {
    let row: Option<(String, String)> = connection
        .query_row(
            "SELECT d.record_json, e.payload_json
             FROM architecture_decisions d
             JOIN journal_events e ON e.event_id = d.event_id
             WHERE d.decision_id = ?1",
            [id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((record_json, payload_json)) = row else {
        return Err(StoreError::DecisionConflict);
    };
    let record: ArchitectureDecision = serde_json::from_str(&record_json)?;
    let payload: EventPayload = serde_json::from_str(&payload_json)?;
    match payload {
        EventPayload::ArchitectureDecisionRecorded(decision) if decision.as_ref() == &record => {
            Ok(record)
        }
        _ => Err(StoreError::DecisionConflict),
    }
}

fn proposal_event(connection: &Connection, id: DecisionId) -> Result<EventId, StoreError> {
    let event_id: Option<String> = connection
        .query_row(
            "SELECT event_id FROM architecture_decisions WHERE decision_id = ?1",
            [id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(event_id) = event_id else {
        return Err(StoreError::DecisionConflict);
    };
    event_id
        .parse()
        .map_err(|_| StoreError::InvalidEventField("event_id"))
}

fn affected_exist(
    connection: &Connection,
    report: &ConveneLaterReport,
) -> Result<bool, StoreError> {
    let mut saw_root = false;
    for task in &report.affected {
        if !root_exists(connection, task.root_task_id)? {
            return Ok(false);
        }
        if let Some(unit) = task.work_unit_id
            && !work_unit_exists(connection, task.root_task_id, unit)?
        {
            return Ok(false);
        }
        if task.work_unit_id.is_none() && task.root_task_id == report.original.root_task_id {
            saw_root = true;
        }
    }
    Ok(saw_root)
}

fn candidates_exist(
    connection: &Connection,
    project_id: &str,
    tasks: &[arma_domain::TaskCandidate],
) -> Result<bool, StoreError> {
    for task in tasks {
        if !root_in_project(connection, task.root_task_id, project_id)? {
            return Ok(false);
        }
        if let Some(unit) = task.work_unit_id
            && !work_unit_exists(connection, task.root_task_id, unit)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn root_in_project(
    connection: &Connection,
    root: RootTaskId,
    project_id: &str,
) -> Result<bool, StoreError> {
    let found: Option<String> = connection
        .query_row(
            "SELECT project_id FROM root_tasks WHERE id = ?1",
            [root.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.as_deref() == Some(project_id))
}

fn root_exists(connection: &Connection, root: RootTaskId) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1)",
            [root.to_string()],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
}

fn work_unit_exists(
    connection: &Connection,
    root: RootTaskId,
    unit: WorkUnitId,
) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM work_units WHERE id = ?1 AND root_task_id = ?2)",
            params![unit.to_string(), root.to_string()],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
}
