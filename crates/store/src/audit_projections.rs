use arma_domain::{EventAdmissionError, EventPayload, EventStreamId, RunEvent};
use rusqlite::{Transaction, params};

use crate::{Store, StoreError, projections::replay};

impl Store {
    /// Restore audit records and policy selection from the journal atomically.
    pub fn rebuild_audit_projections(&mut self) -> Result<(), StoreError> {
        let tx = crate::locking::begin_write(&mut self.connection)?;
        tx.execute_batch(
            "DELETE FROM convene_later_audits; DELETE FROM architecture_decisions; DELETE FROM active_policies; DELETE FROM policy_versions; DELETE FROM project_memory;
             DELETE FROM memory_revisions; DELETE FROM skills; DELETE FROM task_outcomes; DELETE FROM verification_results;
             DELETE FROM acceptance_criteria; DELETE FROM decisions;",
        )?;
        replay(&tx, apply)?;
        tx.commit()?;
        Ok(())
    }
}

pub(crate) fn apply(tx: &Transaction<'_>, event: &RunEvent) -> Result<(), StoreError> {
    match &event.payload {
        EventPayload::ArchitectureDecisionRecorded(decision) => {
            return crate::decisions::project_decision(tx, event, decision);
        }
        EventPayload::ConveneLaterRecorded(report) => {
            return crate::convene_later::project_audit(tx, event, report);
        }
        EventPayload::DecisionRecorded(record) => tx.execute(
            "INSERT INTO decisions VALUES (?1, ?2, ?3, ?4)",
            params![event.id.to_string(), record.id.to_string(), record.root_task_id.to_string(),
                serde_json::to_string(record)?],
        )?,
        EventPayload::CriterionRecorded(criterion) => tx.execute(
            "INSERT INTO acceptance_criteria VALUES (?1, ?2, ?3)",
            params![criterion.root_task_id.to_string(), criterion.id.to_string(), criterion.description],
        )?,
        EventPayload::VerificationRecorded(record) => tx.execute(
            "INSERT INTO verification_results VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![event.id.to_string(), record.id.to_string(), record.root_task_id.to_string(),
                record.criterion_id.to_string(), record.verifier_attempt_id.to_string(),
                serde_json::to_string(record)?],
        )?,
        EventPayload::OutcomeRecorded(record) => tx.execute(
            "INSERT INTO task_outcomes VALUES (?1, ?2, ?3)",
            params![event.id.to_string(), record.root_task_id.to_string(), serde_json::to_string(record)?],
        )?,
        EventPayload::SkillRecorded { name, artifact } => tx.execute(
            "INSERT INTO skills VALUES (?1, ?2, ?3)
             ON CONFLICT(project_id, name) DO UPDATE SET artifact_json = excluded.artifact_json",
            params![project_id(event)?, name, serde_json::to_string(artifact)?],
        )?,
        EventPayload::StructuredMemoryRecorded(record) => {
            return crate::memory::apply(tx, record, event.occurred_at);
        }
        EventPayload::MemoryRecorded { key, artifact } => tx.execute(
            "INSERT INTO project_memory VALUES (?1, ?2, ?3)
             ON CONFLICT(project_id, memory_key) DO UPDATE SET artifact_json = excluded.artifact_json",
            params![project_id(event)?, key, serde_json::to_string(artifact)?],
        )?,
        EventPayload::PolicyVersionRecorded { version, artifact } => tx.execute(
            "INSERT INTO policy_versions VALUES (?1, ?2, ?3)",
            params![project_id(event)?, version.get(), serde_json::to_string(artifact)?],
        )?,
        EventPayload::PolicyVersionActivated { version } => tx.execute(
            "INSERT INTO active_policies VALUES (?1, ?2)
             ON CONFLICT(project_id) DO UPDATE SET version = excluded.version",
            params![project_id(event)?, version.get()],
        )?,
        _ => return Ok(()),
    };
    Ok(())
}

fn project_id(event: &RunEvent) -> Result<String, StoreError> {
    match event.stream_id {
        EventStreamId::Project(id) => Ok(id.to_string()),
        stream => Err(EventAdmissionError::StreamMismatch(stream).into()),
    }
}
