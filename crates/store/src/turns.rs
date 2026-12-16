//! Durable dispatch claims and immutable settlement records.

use std::io;

use arma_domain::{
    ArtifactRef, EvidenceSource, FailureKind, FinishReason, IdempotencyKey, NativeSessionRef,
    ProjectId, QuotaSettlement, TurnCheckpoint, TurnIdentity, TurnInterruption, TurnOutcome,
    TurnProgress, TurnState, UsageScope,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{Store, StoreError, artifacts::read_scoped_artifact, locking::begin_write};

#[derive(Debug)]
pub enum TurnClaim {
    Claimed(TurnCheckpoint),
    Existing(TurnCheckpoint),
    Blocked(IdempotencyKey),
}

pub enum TurnUpdate {
    Progress(TurnProgress),
    Interrupt(TurnInterruption),
    Finish {
        progress: TurnProgress,
        outcome: TurnOutcome,
    },
    /// The trusted coordinator must establish that the previous dispatcher
    /// cannot send further work and that provider effects have been reconciled.
    Reconcile {
        progress: TurnProgress,
        outcome: TurnOutcome,
        evidence: ArtifactRef,
    },
}

impl Store {
    pub fn turn_checkpoint(
        &self,
        key: IdempotencyKey,
    ) -> Result<Option<TurnCheckpoint>, StoreError> {
        load(&self.connection, key)
    }

    /// True when this work unit has a dispatched turn that is not settled.
    pub fn has_unsettled_turn(
        &self,
        work_unit: arma_domain::WorkUnitId,
    ) -> Result<bool, StoreError> {
        Ok(self.connection.query_row(
            "SELECT EXISTS(SELECT 1 FROM provider_turns WHERE work_unit_id = ?1 AND settled = 0)",
            [work_unit.to_string()],
            |row| row.get(0),
        )?)
    }

    pub fn claim_turn(&mut self, turn: TurnIdentity) -> Result<TurnClaim, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        if let Some(existing) = load(&tx, turn.key)? {
            return if existing.turn == turn {
                tx.commit()?;
                self.replay_quota_settlement(&existing)?;
                Ok(TurnClaim::Existing(existing))
            } else {
                Err(StoreError::TurnConflict)
            };
        }
        crate::team_messages::check_turn(&tx, &turn)?;
        let (work_unit, native_session, project) = validate_scope(&tx, &turn)?;
        if native_session.is_some() {
            crate::rollover::validate_rollover_dispatch(&tx, &turn)?;
        }
        let active: Option<String> = tx.query_row(
            "SELECT idempotency_key FROM provider_turns WHERE work_unit_id = ?1 AND settled = 0",
            [&work_unit],
            |row| row.get(0),
        ).optional()?;
        if let Some(active) = active {
            return Ok(TurnClaim::Blocked(
                active.parse().map_err(|_| StoreError::InvalidTurnUpdate)?,
            ));
        }
        let used: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM provider_turns WHERE attempt_id = ?1 OR reservation_id = ?2)",
            params![turn.attempt.to_string(), turn.reservation.to_string()],
            |row| row.get(0),
        )?;
        if used {
            return Err(StoreError::TurnConflict);
        }
        let checkpoint = TurnCheckpoint {
            turn,
            progress: TurnProgress {
                native_session,
                ..TurnProgress::default()
            },
            state: TurnState::Dispatched,
        };
        tx.execute(
            "INSERT INTO provider_turns VALUES (?1, ?2, ?3, ?4, 0, ?5)",
            params![
                checkpoint.turn.key.to_string(),
                checkpoint.turn.attempt.to_string(),
                checkpoint.turn.reservation.to_string(),
                work_unit,
                serde_json::to_string(&checkpoint)?,
            ],
        )?;
        // Commit the shared dispatch right first. A failure before the project
        // commit leaves the hold spent for admission and requires reconciliation.
        crate::QuotaLedger::authorize_dispatch(&self.directory, project, &checkpoint.turn)?;
        tx.commit()?;
        Ok(TurnClaim::Claimed(checkpoint))
    }

    /// Commit progress or finalize the single settlement slot for this turn.
    /// Identical finalization is idempotent, including after restart.
    pub fn update_turn(
        &mut self,
        key: IdempotencyKey,
        update: TurnUpdate,
    ) -> Result<TurnCheckpoint, StoreError> {
        let tx = begin_write(&mut self.connection)?;
        let mut current = load(&tx, key)?.ok_or(StoreError::UnknownTurn)?;
        let (next, state) = match update {
            TurnUpdate::Progress(next) if current.state == TurnState::Dispatched => {
                (next, TurnState::Dispatched)
            }
            TurnUpdate::Interrupt(cause) if current.state == TurnState::Dispatched => {
                (current.progress.clone(), TurnState::Uncertain { cause })
            }
            TurnUpdate::Finish { progress, outcome } => {
                if matches!(current.state, TurnState::Uncertain { .. }) {
                    return Err(StoreError::InvalidTurnUpdate);
                }
                (
                    progress,
                    TurnState::Settled {
                        outcome,
                        reconciled_with: None,
                    },
                )
            }
            TurnUpdate::Reconcile {
                progress,
                outcome,
                evidence,
            } => (
                progress,
                TurnState::Settled {
                    outcome,
                    reconciled_with: Some(evidence),
                },
            ),
            _ => return Err(StoreError::InvalidTurnUpdate),
        };
        if matches!(current.state, TurnState::Settled { .. }) {
            return if current.state == state && current.progress == next {
                tx.commit()?;
                self.replay_quota_settlement(&current)?;
                Ok(current)
            } else {
                Err(StoreError::InvalidTurnUpdate)
            };
        }
        if let TurnState::Settled {
            outcome,
            reconciled_with,
        } = &state
        {
            if let Some(evidence) = reconciled_with {
                crate::retention::ensure_retained(&tx, evidence.digest)?;
                read_scoped_artifact(&self.directory, evidence, &mut io::sink())?;
            }
            match outcome {
                TurnOutcome::Failed {
                    failure: Some(failure),
                } if failure.kind == FailureKind::UncertainOutcome => {
                    return Err(StoreError::InvalidTurnUpdate);
                }
                TurnOutcome::NotExecuted if !next.usage.is_empty() => {
                    return Err(StoreError::InvalidTurnUpdate);
                }
                _ => {}
            }
        }
        validate_progress(&current, &next)?;
        current.progress = next;
        current.state = state;
        tx.execute(
            "UPDATE provider_turns SET settled = ?2, checkpoint_json = ?3 WHERE idempotency_key = ?1",
            params![
                key.to_string(),
                matches!(current.state, TurnState::Settled { .. }),
                serde_json::to_string(&current)?,
            ],
        )?;
        // The checkpoint makes settlement replayable after a crash. Keep the
        // full debit until this project commit is durable.
        tx.commit()?;
        self.replay_quota_settlement(&current)?;
        Ok(current)
    }
    fn replay_quota_settlement(&self, checkpoint: &TurnCheckpoint) -> Result<(), StoreError> {
        let TurnState::Settled {
            outcome,
            reconciled_with,
        } = &checkpoint.state
        else {
            return Ok(());
        };
        let project = self
            .directory
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|id| id.parse().ok())
            .ok_or(StoreError::InvalidTurnScope)?;
        let mut ledger = crate::QuotaLedger::for_project(&self.directory, project)?;
        if matches!(
            outcome,
            TurnOutcome::Finished {
                reason: FinishReason::Stop | FinishReason::OutputLimit | FinishReason::ToolCalls
            }
        ) {
            ledger.record_quota_success(
                checkpoint.turn.reservation,
                project,
                checkpoint.turn.attempt,
                0,
            )?;
        }
        let settlement = match outcome {
            TurnOutcome::NotExecuted => QuotaSettlement::NotExecuted,
            TurnOutcome::Finished {
                reason: FinishReason::Cancelled,
            } if reconciled_with.is_none() => return Ok(()),
            _ => {
                let reported: Vec<_> = checkpoint.progress.usage.iter()
                    .filter(|item| matches!(item.scope, UsageScope::Attempt { id } if id == checkpoint.turn.attempt))
                    .filter(|item| item.usage.provenance.source == EvidenceSource::ProviderReported)
                    .filter_map(|item| item.usage.measurement.exact_value())
                    .collect();
                let mut actuals = Vec::new();
                for actual in &reported {
                    // Repeated identical totals are one observation. Conflicting
                    // totals leave the dimension unresolved.
                    if !actuals.contains(actual)
                        && !reported
                            .iter()
                            .any(|other| other.unit == actual.unit && other.amount != actual.amount)
                    {
                        actuals.push(*actual);
                    }
                }
                if actuals.is_empty() {
                    return Ok(());
                }
                QuotaSettlement::Reported(actuals.into_iter().cloned().collect())
            }
        };
        ledger.apply_settlement(
            checkpoint.turn.reservation,
            settlement,
            Some((project, &checkpoint.turn)),
        )?;
        Ok(())
    }
}

fn load(db: &Connection, key: IdempotencyKey) -> Result<Option<TurnCheckpoint>, StoreError> {
    db.query_row(
        "SELECT checkpoint_json FROM provider_turns WHERE idempotency_key = ?1",
        [key.to_string()],
        |row| row.get::<_, String>(0),
    )
    .optional()?
    .map(|json| serde_json::from_str(&json).map_err(StoreError::from))
    .transpose()
}

fn validate_scope(
    db: &Connection,
    turn: &TurnIdentity,
) -> Result<(String, Option<String>, ProjectId), StoreError> {
    let (work_unit, native, project): (String, Option<String>, String) = db
        .query_row(
            "SELECT attempts.work_unit_id, sessions.native_ref_json, root_tasks.project_id
         FROM attempts JOIN sessions ON attempts.session_id = sessions.id
         JOIN root_tasks ON root_tasks.id = attempts.root_task_id
         JOIN provider_accounts ON provider_accounts.account_id = ?3
         WHERE attempts.id = ?1 AND sessions.id = ?2 AND provider_accounts.provider_id = ?4",
            params![
                turn.attempt.to_string(),
                turn.session.to_string(),
                turn.route.account_id.to_string(),
                turn.route.provider_id.0
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or(StoreError::InvalidTurnScope)?;
    let native = native
        .as_deref()
        .map(serde_json::from_str::<NativeSessionRef>)
        .transpose()?;
    if let Some(native) = &native
        && (native.provider_id != turn.route.provider_id
            || native.account_id != turn.route.account_id)
    {
        return Err(StoreError::InvalidTurnScope);
    }
    let project = project.parse().map_err(|_| StoreError::InvalidTurnScope)?;
    Ok((
        work_unit,
        native.map(|reference| reference.native_id),
        project,
    ))
}

fn validate_progress(current: &TurnCheckpoint, next: &TurnProgress) -> Result<(), StoreError> {
    let previous = &current.progress;
    if next.sequence < previous.sequence
        || next.native_context_issue < previous.native_context_issue
        || previous
            .native_session
            .as_ref()
            .is_some_and(|id| next.native_session.as_ref() != Some(id))
        || previous
            .native_turn
            .as_ref()
            .is_some_and(|id| next.native_turn.as_ref() != Some(id))
        || !next.usage.starts_with(&previous.usage)
        || !next.evidence.starts_with(&previous.evidence)
        || next.usage[previous.usage.len()..].iter().any(|usage| {
            usage.route != current.turn.route
                || match usage.scope {
                    UsageScope::Attempt { id } => id != current.turn.attempt,
                    UsageScope::SessionCumulative { id } => id != current.turn.session,
                }
        })
    {
        return Err(StoreError::InvalidTurnUpdate);
    }
    Ok(())
}
