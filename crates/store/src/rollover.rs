use std::{collections::HashSet, num::NonZeroU64};

use arma_domain::{
    CorrelationId, EventPayload, EventStreamId, HandoffError, HandoffTarget, HandoffWorkspace,
    InstructionLayer, LeaseId, NativeRollover, NativeSessionRef, TranscriptEntryId,
    TranscriptEntryKind, TranscriptRecord, TranscriptSequence, TurnCheckpoint, TurnIdentity,
    UtcTimestamp,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::{NativeCheckpoint, Store, StoreError, journal::append_next};

pub enum NativeRolloverCheckpoint {
    BeforeFirstTurn(Box<NativeCheckpoint>),
    Turn(Box<TurnCheckpoint>),
}

impl Store {
    pub fn native_rollover(
        &self,
        target: HandoffTarget,
    ) -> Result<Option<NativeRollover>, StoreError> {
        if self.project != Some(target.project) {
            return Err(HandoffError::Target.into());
        }
        let record = find_rollover(
            &self.connection,
            &target.root_task.to_string(),
            "$.data.source.attempt",
            &target.attempt.to_string(),
        )?;
        if record
            .as_ref()
            .is_some_and(|record| record.source != target)
        {
            return Err(HandoffError::Target.into());
        }
        Ok(record)
    }

    /// Commit the verified successor, handoff link and inherited instructions as
    /// one journal transition. The coordinator owns the worktree through commit.
    /// No turn can be dispatched on an uncommitted successor.
    pub fn commit_native_rollover(
        &mut self,
        record: &NativeRollover,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
        lease: Option<LeaseId>,
    ) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        if let Some(existing) = self.native_rollover(record.source)? {
            return if existing == *record {
                Ok(())
            } else {
                Err(StoreError::RolloverConflict)
            };
        }
        let handoff = self.validate_handoff(&record.handoff, record.source, workspace, now)?;
        let source = self.validate_native_boundary(handoff, lease)?;
        let previous = source.turn.turn.session;
        if record.successor.predecessor_id != Some(previous)
            || record.successor.id == previous
            || record.successor.work_unit_id != record.source.work_unit
            || record.native.account_id != record.route.account_id
            || record.native.provider_id != record.route.provider_id
            || record.native.native_id.trim().is_empty()
            || record.native == source.native
        {
            return Err(StoreError::RolloverConflict);
        }

        let stream = EventStreamId::RootTask(record.source.root_task);
        let link = CorrelationId::generate();
        append_next(
            &tx,
            stream,
            link,
            now,
            EventPayload::NativeRolloverRecorded(Box::new(record.clone())),
        )?;
        // Preserve all pins and the latest scope, plan and user task. Artifact
        // bodies stay in the archive and the source transcript remains intact.
        let mut inherited = Vec::new();
        let mut layers = HashSet::new();
        let mut user = false;
        for item in source.transcript.into_iter().rev() {
            let TranscriptRecord::Entry(entry) = item else {
                continue;
            };
            let keep = match &entry.kind {
                TranscriptEntryKind::InstructionPinned { layer, .. } => match layer {
                    InstructionLayer::SystemPolicy | InstructionLayer::TaskConstraint => true,
                    _ => layers.insert(*layer),
                },
                TranscriptEntryKind::UserTurn { .. } => !std::mem::replace(&mut user, true),
                _ => false,
            };
            if keep {
                inherited.push(entry);
            }
        }
        for (index, mut entry) in (1_u64..).zip(inherited.into_iter().rev()) {
            entry.id = TranscriptEntryId::generate();
            entry.session_id = record.successor.id;
            entry.sequence =
                TranscriptSequence::new(NonZeroU64::new(index).expect("positive position"));
            entry.attempt_id = None;
            append_next(
                &tx,
                stream,
                link,
                now,
                EventPayload::TranscriptEntryRecorded(entry),
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Recover the immutable inputs for the first successor turn or the latest
    /// dispatch checkpoint when the successor already has a turn.
    pub fn restore_native_rollover(
        &self,
        record: &NativeRollover,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
    ) -> Result<NativeRolloverCheckpoint, StoreError> {
        let snapshot = self.connection.unchecked_transaction()?;
        let checkpoint = self.load_rollover_checkpoint(record, workspace, now)?;
        snapshot.commit()?;
        Ok(checkpoint)
    }

    /// Replace a lost provider binding without changing the task, harness
    /// session or prompt. An immediate transaction fences any possible turn.
    pub fn rebind_native_rollover(
        &mut self,
        record: &NativeRollover,
        native: NativeSessionRef,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        let tx = Transaction::new_unchecked(&self.connection, TransactionBehavior::Immediate)?;
        let mut replacement = record.clone();
        replacement.native = native;
        if replacement != *record
            && self.native_rollover(record.source)?.as_ref() == Some(&replacement)
        {
            return Ok(());
        }
        let NativeRolloverCheckpoint::BeforeFirstTurn(source) =
            self.load_rollover_checkpoint(record, workspace, now)?
        else {
            return Err(StoreError::RolloverConflict);
        };
        if replacement.native.account_id != record.route.account_id
            || replacement.native.provider_id != record.route.provider_id
            || replacement.native.native_id.trim().is_empty()
            || replacement.native == record.native
            || replacement.native == source.native
        {
            return Err(StoreError::RolloverConflict);
        }
        append_next(
            &tx,
            EventStreamId::RootTask(record.source.root_task),
            CorrelationId::generate(),
            now,
            EventPayload::NativeRolloverRebound(Box::new(replacement)),
        )?;
        tx.commit()?;
        Ok(())
    }

    fn load_rollover_checkpoint(
        &self,
        record: &NativeRollover,
        workspace: &HandoffWorkspace,
        now: UtcTimestamp,
    ) -> Result<NativeRolloverCheckpoint, StoreError> {
        if self.native_rollover(record.source)?.as_ref() != Some(record)
            || has_successor(&self.connection, &record.successor.id.to_string())?
        {
            return Err(StoreError::RolloverConflict);
        }
        if let Some(turn) =
            latest_effectful_turn(&self.connection, &record.successor.id.to_string())?
        {
            return Ok(NativeRolloverCheckpoint::Turn(Box::new(turn)));
        }
        let handoff = self.read_handoff(&record.handoff, record.source, workspace)?;
        let (_, task, _) = self.handoff_state(record.source, now)?;
        if handoff.task != task {
            return Err(HandoffError::TaskChanged.into());
        }
        let source = self.native_checkpoint_at(handoff, false)?;
        Ok(NativeRolloverCheckpoint::BeforeFirstTurn(Box::new(source)))
    }
}

pub(crate) fn validate_rollover_dispatch(
    db: &Connection,
    turn: &TurnIdentity,
) -> Result<(), StoreError> {
    let session = turn.session.to_string();
    if has_successor(db, &session)? {
        return Err(StoreError::SessionSuperseded);
    }
    let root: Option<String> = db
        .query_row(
            "SELECT root_task_id FROM sessions WHERE id = ?1 AND predecessor_id IS NOT NULL",
            [&session],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(root) = root
        && let Some(record) = find_rollover(db, &root, "$.data.successor.id", &session)?
        && latest_effectful_turn(db, &session)?.is_none()
        && (turn.prompt_digest != record.prompt_digest || turn.route != record.route)
    {
        return Err(StoreError::RolloverConflict);
    }
    Ok(())
}

fn has_successor(db: &Connection, id: &str) -> Result<bool, StoreError> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE predecessor_id = ?1)",
        [id],
        |row| row.get(0),
    )?)
}

fn latest_effectful_turn(
    db: &Connection,
    session: &str,
) -> Result<Option<TurnCheckpoint>, StoreError> {
    let json: Option<String> = db.query_row(
        "SELECT t.checkpoint_json FROM provider_turns AS t JOIN attempts AS a ON a.id = t.attempt_id
         WHERE a.session_id = ?1 AND (t.settled = 0 OR
             json_extract(t.checkpoint_json, '$.state.outcome.kind') IS NOT 'not_executed')
         ORDER BY t.rowid DESC LIMIT 1",
        [session], |row| row.get(0),
    ).optional()?;
    json.map(|item| serde_json::from_str(&item).map_err(StoreError::from))
        .transpose()
}

fn find_rollover(
    db: &Connection,
    root: &str,
    path: &str,
    value: &str,
) -> Result<Option<NativeRollover>, StoreError> {
    let payload = db.query_row(
        "SELECT payload_json FROM journal_events WHERE stream_kind = 'root_task' AND stream_id = ?1
         AND json_extract(payload_json, '$.kind') IN ('native_rollover_recorded', 'native_rollover_rebound')
         AND json_extract(payload_json, ?2) = ?3
         ORDER BY stream_sequence DESC LIMIT 1",
        params![root, path, value],
        |row| row.get::<_, String>(0),
    ).optional()?;
    payload
        .map(|json| match serde_json::from_str::<EventPayload>(&json)? {
            EventPayload::NativeRolloverRecorded(record)
            | EventPayload::NativeRolloverRebound(record) => Ok(*record),
            _ => Err(StoreError::RolloverConflict),
        })
        .transpose()
}
