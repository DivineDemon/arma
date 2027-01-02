use std::collections::HashSet;

use arma_domain::{
    ArtifactRef, EventPayload, FailureKind, FinishReason, HANDOFF_MEDIA_TYPE, Handoff,
    HandoffError, HandoffLease, HandoffNotes, HandoffTarget, HandoffWorkspace, LeaseId,
    NativeSessionRef, Provenance, RootTask, TranscriptEntryKind, TranscriptRecord, TurnCheckpoint,
    TurnOutcome, TurnState, UtcTimestamp,
};
use rusqlite::{OptionalExtension, params};

use crate::{Store, StoreError};

pub struct NativeCheckpoint {
    pub handoff: Handoff,
    pub root_task: RootTask,
    pub turn: TurnCheckpoint,
    pub native: NativeSessionRef,
    pub transcript: Vec<TranscriptRecord>,
}

impl Store {
    /// Load the current native turn even when its effects still need
    /// reconciliation. No continuation boundary is granted by this read.
    pub fn native_recovery_turn(
        &self,
        target: HandoffTarget,
    ) -> Result<TurnCheckpoint, StoreError> {
        Ok(self.native_source(target, true)?.0)
    }

    /// Capture a native continuation point while the coordinator holds exclusive
    /// worktree and dispatch authority. The handoff artifact is the durable handle.
    pub fn save_native_checkpoint(
        &mut self,
        target: HandoffTarget,
        workspace: HandoffWorkspace,
        notes: HandoffNotes,
        provenance: Provenance,
        lease: Option<LeaseId>,
    ) -> Result<ArtifactRef, StoreError> {
        let snapshot = self.connection.unchecked_transaction()?;
        let handoff = self.capture_handoff(target, workspace, notes, provenance.observed_at)?;
        let checkpoint = self.validate_native_boundary(handoff, lease)?;
        let sealed = checkpoint.handoff.encode()?;
        snapshot.commit()?;
        self.put_artifact(sealed.bytes.as_slice(), HANDOFF_MEDIA_TYPE, provenance)
    }

    /// Restore the handoff, source binding and transcript from one database
    /// snapshot. The coordinator must retain exclusive authority through session
    /// attachment and through committing any successor session.
    pub fn restore_native_checkpoint(
        &self,
        reference: &ArtifactRef,
        target: HandoffTarget,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
        lease: Option<LeaseId>,
    ) -> Result<NativeCheckpoint, StoreError> {
        let snapshot = self.connection.unchecked_transaction()?;
        let handoff = self.validate_handoff(reference, target, workspace, now)?;
        let checkpoint = self.validate_native_boundary(handoff, lease)?;
        snapshot.commit()?;
        Ok(checkpoint)
    }

    pub(crate) fn validate_native_boundary(
        &self,
        handoff: Handoff,
        lease: Option<LeaseId>,
    ) -> Result<NativeCheckpoint, StoreError> {
        check_lease(&handoff, lease)?;
        self.native_checkpoint_at(handoff, true)
    }

    pub(crate) fn native_checkpoint_at(
        &self,
        handoff: Handoff,
        latest_only: bool,
    ) -> Result<NativeCheckpoint, StoreError> {
        let target = handoff.target;
        let (turn, native) = self.native_boundary(target, latest_only)?;
        let mut root_task = None;
        let mut transcript = Vec::new();
        let mut pending_tools = HashSet::new();
        let handoff_position = i64::try_from(handoff.journal_position)
            .map_err(|_| StoreError::InvalidEventField("handoff journal position"))?;
        for event in self.read_events(
            "WHERE stream_kind = 'root_task' AND stream_id = ?1 AND journal_position <= ?2
             ORDER BY stream_sequence",
            params![target.root_task.to_string(), handoff_position],
        )? {
            match event.payload {
                EventPayload::RootTaskRecorded(task) => root_task = Some(task),
                EventPayload::TranscriptEntryRecorded(entry)
                    if entry.session_id == turn.turn.session =>
                {
                    match &entry.kind {
                        TranscriptEntryKind::ToolCall { id, .. } => {
                            pending_tools.insert(*id);
                        }
                        TranscriptEntryKind::ToolResult { id, .. } => {
                            pending_tools.remove(id);
                        }
                        _ => {}
                    }
                    transcript.push(TranscriptRecord::Entry(entry));
                }
                EventPayload::TranscriptCompacted(compaction)
                    if compaction.session_id == turn.turn.session =>
                {
                    transcript.push(TranscriptRecord::Compacted(compaction));
                }
                _ => {}
            }
        }
        if !pending_tools.is_empty()
            && !matches!(
                turn.state,
                TurnState::Settled {
                    reconciled_with: Some(_),
                    ..
                }
            )
        {
            return Err(StoreError::UnsafeNativeBoundary);
        }
        let root_task = root_task.ok_or(HandoffError::Incomplete("root task"))?;
        Ok(NativeCheckpoint {
            handoff,
            root_task,
            turn,
            native,
            transcript,
        })
    }

    fn native_boundary(
        &self,
        target: HandoffTarget,
        latest_only: bool,
    ) -> Result<(TurnCheckpoint, NativeSessionRef), StoreError> {
        let (turn, native) = self.native_source(target, latest_only)?;
        match &turn.state {
            TurnState::Settled {
                outcome,
                reconciled_with,
            } => {
                if let Some(evidence) = reconciled_with {
                    crate::retention::ensure_retained(&self.connection, evidence.digest)?;
                    crate::artifacts::read_scoped_artifact(
                        &self.directory,
                        evidence,
                        &mut std::io::sink(),
                    )?;
                } else if !matches!(
                    outcome,
                    TurnOutcome::NotExecuted
                        | TurnOutcome::Finished {
                            reason: FinishReason::Stop | FinishReason::OutputLimit
                        }
                ) && !matches!(
                    outcome,
                    TurnOutcome::Failed { failure: Some(failure) }
                        if failure.kind == FailureKind::ContextLimit
                ) {
                    return Err(StoreError::UnsafeNativeBoundary);
                }
            }
            _ => return Err(StoreError::UnsafeNativeBoundary),
        }
        Ok((turn, native))
    }

    fn native_source(
        &self,
        target: HandoffTarget,
        latest_only: bool,
    ) -> Result<(TurnCheckpoint, NativeSessionRef), StoreError> {
        if self.project != Some(target.project) {
            return Err(HandoffError::Target.into());
        }
        // Turn rows are inserted at dispatch and never deleted. The latest row
        // must still be the source even if a later attempt was pre-registered.
        let (turn, native, session): (String, String, String) = self
            .connection
            .query_row(
                "SELECT t.checkpoint_json, s.native_ref_json, s.id
                 FROM provider_turns AS t
                 JOIN attempts AS a ON a.id = t.attempt_id
                 JOIN sessions AS s ON s.id = a.session_id
                 WHERE t.attempt_id = ?1 AND t.work_unit_id = ?2 AND s.root_task_id = ?3
                   AND s.native_ref_json IS NOT NULL
                   AND (NOT ?4 OR (NOT EXISTS (
                       SELECT 1 FROM provider_turns AS later
                       WHERE later.work_unit_id = t.work_unit_id AND later.rowid > t.rowid
                   )
                   AND NOT EXISTS (SELECT 1 FROM sessions WHERE predecessor_id = s.id)))",
                params![
                    target.attempt.to_string(),
                    target.work_unit.to_string(),
                    target.root_task.to_string(),
                    latest_only,
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .ok_or(StoreError::UnsafeNativeBoundary)?;
        let turn: TurnCheckpoint = serde_json::from_str(&turn)?;
        let native: NativeSessionRef = serde_json::from_str(&native)?;
        if turn.turn.attempt != target.attempt
            || turn.turn.session.to_string() != session
            || turn.turn.route.account_id != native.account_id
            || turn.turn.route.provider_id != native.provider_id
            || native.native_id.trim().is_empty()
            || turn.progress.native_session.as_ref() != Some(&native.native_id)
        {
            return Err(StoreError::UnsafeNativeBoundary);
        }
        Ok((turn, native))
    }
}

fn check_lease(handoff: &Handoff, lease: Option<LeaseId>) -> Result<(), StoreError> {
    match (&handoff.lease, lease) {
        (HandoffLease::Unleased, None) => Ok(()),
        (HandoffLease::Held(record), Some(id)) if record.id == id => Ok(()),
        _ => Err(HandoffError::LeaseChanged.into()),
    }
}
