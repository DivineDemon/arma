use std::{collections::BTreeMap, io};

use arma_domain::{
    ArtifactRef, EventPayload, HANDOFF_MEDIA_TYPE, Handoff, HandoffChanges, HandoffError,
    HandoffLease, HandoffLeaseRecord, HandoffNotes, HandoffTarget, HandoffTask, HandoffWork,
    HandoffWorkspace, Provenance, SchemaVersion, TaskState, UtcTimestamp,
};
use rusqlite::params;

use crate::{Store, StoreError, artifacts::read_scoped_artifact, journal::read_event};

impl Store {
    /// Capture the journal and lease in one read snapshot. The caller supplies a
    /// trusted workspace observation and notes while coordinating worktree changes.
    pub fn save_handoff(
        &mut self,
        target: HandoffTarget,
        workspace: HandoffWorkspace,
        notes: HandoffNotes,
        provenance: Provenance,
    ) -> Result<ArtifactRef, StoreError> {
        let snapshot = self.connection.unchecked_transaction()?;
        let handoff = self.capture_handoff(target, workspace, notes, provenance.observed_at)?;
        let sealed = handoff.encode()?;
        snapshot.commit()?;
        self.put_artifact(sealed.bytes.as_slice(), HANDOFF_MEDIA_TYPE, provenance)
    }

    pub(crate) fn capture_handoff(
        &self,
        target: HandoffTarget,
        workspace: HandoffWorkspace,
        notes: HandoffNotes,
        now: UtcTimestamp,
    ) -> Result<Handoff, StoreError> {
        let (journal_position, task, lease) = self.handoff_state(target, now)?;
        let journal_position =
            u64::try_from(journal_position).map_err(|_| HandoffError::Incomplete("task"))?;
        let handoff = Handoff {
            schema_version: SchemaVersion::V1,
            target,
            journal_position,
            task,
            notes,
            workspace,
            lease,
        };
        self.verify_handoff_artifacts(&handoff)?;
        Ok(handoff)
    }

    /// Validate completeness and freshness against a trusted current worktree
    /// observation and one current journal/lease snapshot. The coordinator still
    /// owns the continuation transition and must hold authority to act afterward.
    pub fn restore_handoff(
        &self,
        reference: &ArtifactRef,
        target: HandoffTarget,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
    ) -> Result<Handoff, StoreError> {
        let snapshot = self.connection.unchecked_transaction()?;
        let handoff = self.validate_handoff(reference, target, workspace, now)?;
        snapshot.commit()?;
        Ok(handoff)
    }

    pub(crate) fn validate_handoff(
        &self,
        reference: &ArtifactRef,
        target: HandoffTarget,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
    ) -> Result<Handoff, StoreError> {
        let handoff = self.read_handoff(reference, target, workspace)?;
        let (position, task, lease) = self.handoff_state(target, now)?;
        let position = u64::try_from(position).map_err(|_| HandoffError::TaskChanged)?;
        if handoff.journal_position != position || handoff.task != task {
            return Err(HandoffError::TaskChanged.into());
        }
        if handoff.lease != lease {
            return Err(HandoffError::LeaseChanged.into());
        }
        Ok(handoff)
    }

    pub(crate) fn read_handoff(
        &self,
        reference: &ArtifactRef,
        target: HandoffTarget,
        workspace: &HandoffWorkspace,
    ) -> Result<Handoff, StoreError> {
        if self.project != Some(target.project) {
            return Err(HandoffError::Target.into());
        }
        if reference.media_type != HANDOFF_MEDIA_TYPE {
            return Err(HandoffError::Incomplete("artifact media type").into());
        }
        let handoff = Handoff::decode(&self.read_artifact(reference)?, reference.digest)?;
        if handoff.target != target {
            return Err(HandoffError::Target.into());
        }
        if !handoff.workspace.matches_observation(workspace) {
            return Err(HandoffError::WorkspaceChanged.into());
        }
        self.verify_handoff_artifacts(&handoff)?;
        Ok(handoff)
    }

    // Both callers open a read transaction before observing task and lease state.
    pub(crate) fn handoff_state(
        &self,
        target: HandoffTarget,
        now: UtcTimestamp,
    ) -> Result<(i64, HandoffTask, HandoffLease), StoreError> {
        if self.project != Some(target.project) {
            return Err(HandoffError::Target.into());
        }
        let root = target.root_task.to_string();
        let identity = params![
            root,
            target.project.to_string(),
            target.work_unit.to_string(),
            target.attempt.to_string()
        ];
        let owner: bool = self.connection.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM attempts AS a JOIN root_tasks AS r ON r.id = a.root_task_id
                 WHERE r.id = ?1 AND r.project_id = ?2 AND a.work_unit_id = ?3 AND a.id = ?4
             )",
            identity,
            |row| row.get(0),
        )?;
        if !owner {
            return Err(HandoffError::Target.into());
        }
        let position = self.connection.query_row(
            "SELECT max(journal_position) FROM journal_events
             WHERE stream_kind = 'root_task' AND stream_id = ?1",
            [&root],
            |row| row.get(0),
        )?;

        let mut scan = self.connection.prepare(
            "SELECT * FROM journal_events WHERE stream_kind = 'root_task' AND stream_id = ?1
             AND json_extract(payload_json, '$.kind') IN
                ('root_task_recorded', 'root_task_state', 'work_unit_recorded', 'work_unit_state',
                 'criterion_recorded', 'decision_recorded')
             ORDER BY journal_position",
        )?;
        let mut events = scan.query([&root])?;
        let mut objective = String::new();
        let mut root_state = TaskState::default();
        let mut units = BTreeMap::new();
        let mut acceptance_criteria = Vec::new();
        let mut decisions = Vec::new();
        while let Some(row) = events.next()? {
            match read_event(row)?.payload {
                EventPayload::RootTaskRecorded(task) => objective = task.objective,
                EventPayload::RootTaskState { state } => root_state = state,
                EventPayload::WorkUnitRecorded(unit) => {
                    units.insert(
                        unit.id,
                        HandoffWork {
                            unit,
                            state: TaskState::default(),
                        },
                    );
                }
                EventPayload::WorkUnitState { id, state } => {
                    units
                        .get_mut(&id)
                        .ok_or(HandoffError::Incomplete("work units"))?
                        .state = state;
                }
                EventPayload::CriterionRecorded(criterion) => acceptance_criteria.push(criterion),
                EventPayload::DecisionRecorded(decision) => decisions.push(decision),
                _ => return Err(HandoffError::Incomplete("journal events").into()),
            }
        }
        if matches!(
            root_state,
            TaskState::Completed | TaskState::Failed | TaskState::Cancelled
        ) {
            return Err(HandoffError::TaskChanged.into());
        }
        let mut completed = Vec::new();
        let mut pending = Vec::new();
        for work in units.into_values() {
            if work.state == TaskState::Completed {
                completed.push(work.unit);
            } else {
                pending.push(work);
            }
        }
        let lease = match self.attempt_lease(target.attempt)? {
            None => HandoffLease::Unleased,
            Some(lease) if now < lease.heartbeat_at => {
                return Err(HandoffError::LeaseChanged.into());
            }
            Some(lease) => {
                let recorded = HandoffLeaseRecord {
                    id: lease.id,
                    worker: lease.worker,
                    acquired_at: lease.acquired_at,
                    heartbeat_at: lease.heartbeat_at,
                    expires_at: lease.expires_at,
                };
                if now < recorded.expires_at {
                    HandoffLease::Held(recorded)
                } else {
                    HandoffLease::Expired(recorded)
                }
            }
        };
        Ok((
            position,
            HandoffTask {
                objective,
                acceptance_criteria,
                completed,
                pending,
                decisions,
            },
            lease,
        ))
    }

    fn verify_handoff_artifacts(&self, handoff: &Handoff) -> Result<(), StoreError> {
        let diff = match &handoff.workspace.changes {
            HandoffChanges::Clean => None,
            HandoffChanges::Diff { artifact } => Some(artifact),
        };
        for reference in handoff
            .notes
            .evidence
            .iter()
            .chain(
                handoff
                    .task
                    .decisions
                    .iter()
                    .flat_map(|decision| &decision.evidence),
            )
            .chain(diff)
        {
            crate::retention::ensure_retained(&self.connection, reference.digest)?;
            read_scoped_artifact(&self.directory, reference, &mut io::sink())?;
        }
        Ok(())
    }
}
