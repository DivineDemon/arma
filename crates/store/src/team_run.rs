//! Record a validated team and rebuild it from the journal after restart.
//!
//! The organization event and the `team_runs` row are written together. Recovery
//! replays that event and the assignment stream, then checks the current attempt
//! row. Finished work and started work on a live lease stay put. A lost lease or
//! a failure before start can be reassigned under the existing rules.

use arma_domain::{
    AgentId, AttemptId, CorrelationId, EventPayload, EventStreamId, IdempotencyKey,
    ReasoningEffort, Role, RootTaskId, RouteQuote, RunEvent, StrategyNodeId, TeamAssignment,
    TeamAttemptPhase, TeamMessageKind, TeamPlanError, TeamReassignmentReason, TeamResult,
    TeamRunRecord, TeamWorkerUpdate, UtcTimestamp, WorkUnitId,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    Store, StoreError,
    journal::{append_next_with_key, event_with_key, read_event},
    locking::begin_write,
    team_messages::{current, lease_window, next_phase},
};

#[derive(Debug, PartialEq, Eq)]
pub enum TeamRunReceipt {
    Recorded(RunEvent),
    Replayed(RunEvent),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamRunView {
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub lead: AgentId,
    pub members: Vec<TeamMemberView>,
    pub tasks: Vec<TeamTaskView>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamMemberView {
    pub agent: AgentId,
    pub manager: Option<AgentId>,
    pub role: Role,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamTaskView {
    pub parent: Option<AgentId>,
    pub employee: AgentId,
    pub role: Role,
    pub task: WorkUnitId,
    pub objective: String,
    pub model: Option<arma_domain::ModelRoute>,
    pub effort: Option<ReasoningEffort>,
    pub status: TeamTaskStatus,
    pub evidence: Vec<TeamEvidenceView>,
    pub resume: TeamResumeAction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamTaskStatus {
    Unassigned,
    Assigned,
    Acknowledged,
    Started,
    FailedBeforeStart,
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamEvidenceView {
    pub attempt: AttemptId,
    pub late: bool,
    pub kind: TeamEvidenceKind,
    pub artifacts: Vec<arma_domain::ArtifactRef>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamEvidenceKind {
    Progress,
    Result,
    Escalation,
}

/// Hold means recovery must not issue the work again. Reassign is only the
/// lost-lease and failed-before-start cases that dispatch already allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeamResumeAction {
    Hold,
    Reassign(TeamReassignmentReason),
}

struct FoldedAttempt {
    assignment: TeamAssignment,
    phase: TeamAttemptPhase,
}

impl Store {
    /// Persist one organization. The same record replays. A different record
    /// for the same node conflicts.
    pub fn record_team_run(
        &mut self,
        record: &TeamRunRecord,
        key: IdempotencyKey,
        now: UtcTimestamp,
    ) -> Result<TeamRunReceipt, StoreError> {
        record.validate().map_err(invalid_plan)?;
        let project = self.project.ok_or(StoreError::TeamConflict)?;
        let tx = begin_write(&mut self.connection)?;
        let root = record.plan.root_task_id;
        let node = record.plan.node_id;
        let stream = EventStreamId::RootTask(root);
        if let Some(event) = event_with_key(&tx, stream, key)? {
            let same = recorded(&event, record);
            if same {
                ensure_row(&tx, record)?;
            }
            return replay(event, same);
        }
        match run_events(&tx, root, node)?.as_slice() {
            [] => {}
            [event] if recorded(event, record) => {
                ensure_row(&tx, record)?;
                tx.commit()?;
                return Ok(TeamRunReceipt::Replayed(event.clone()));
            }
            _ => return Err(StoreError::TeamConflict),
        }
        let scoped: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM root_tasks WHERE id = ?1 AND project_id = ?2)",
            params![root.to_string(), project.to_string()],
            |row| row.get(0),
        )?;
        if !scoped {
            return Err(StoreError::TeamConflict);
        }
        let event = append_next_with_key(
            &tx,
            stream,
            CorrelationId::generate(),
            key,
            now,
            EventPayload::TeamRunRecorded(Box::new(record.clone())),
        )?;
        tx.execute(
            "INSERT INTO team_runs (root_task_id, node_id, record_json) VALUES (?1, ?2, ?3)",
            params![
                root.to_string(),
                node.to_string(),
                serde_json::to_string(record)?
            ],
        )?;
        tx.commit()?;
        Ok(TeamRunReceipt::Recorded(event))
    }

    /// Rebuild the organization and assignment view. A second call on the same
    /// store returns the same view.
    pub fn recover_team_run(
        &self,
        root: RootTaskId,
        node: StrategyNodeId,
        now: UtcTimestamp,
    ) -> Result<TeamRunView, StoreError> {
        let journal = match run_events(&self.connection, root, node)?.as_slice() {
            [] => return Err(StoreError::TeamRunMissing(node)),
            [event] => event_record(event)?,
            _ => return Err(StoreError::TeamConflict),
        };
        let stored = load_row(&self.connection, root, node)?.ok_or(StoreError::TeamConflict)?;
        if stored != journal {
            return Err(StoreError::TeamConflict);
        }
        journal.validate().map_err(invalid_plan)?;
        let lead = journal
            .plan
            .members
            .iter()
            .find(|member| member.manager.is_none())
            .map(|member| member.agent_id)
            .ok_or(StoreError::TeamConflict)?;
        let mut folded: Vec<(WorkUnitId, Option<FoldedAttempt>, Vec<TeamEvidenceView>)> = journal
            .units
            .iter()
            .map(|unit| (unit.id, None, Vec::new()))
            .collect();
        for event in self.replay_stream(EventStreamId::RootTask(root))? {
            let EventPayload::TeamTaskMessage(message) = event.payload else {
                continue;
            };
            if message.assignment.node_id != node || message.assignment.root_task_id != root {
                continue;
            }
            let unit = folded
                .iter_mut()
                .find(|(id, _, _)| *id == message.assignment.work_unit_id)
                .ok_or(StoreError::TeamConflict)?;
            match &message.message {
                TeamMessageKind::Assigned { .. } => {
                    if unit.1.is_some() {
                        return Err(StoreError::TeamConflict);
                    }
                    unit.1 = Some(FoldedAttempt {
                        assignment: message.assignment.clone(),
                        phase: TeamAttemptPhase::Assigned,
                    });
                }
                TeamMessageKind::Reassigned { .. } => {
                    unit.1 = Some(FoldedAttempt {
                        assignment: message.assignment.clone(),
                        phase: TeamAttemptPhase::Assigned,
                    });
                }
                TeamMessageKind::Worker { update, late } => {
                    if let Some(kind) = evidence_kind(update) {
                        unit.2.push(TeamEvidenceView {
                            attempt: message.assignment.worker.attempt,
                            late: *late,
                            kind,
                            artifacts: update.evidence().to_vec(),
                        });
                    }
                    if *late {
                        continue;
                    }
                    let fold = unit.1.as_mut().ok_or(StoreError::TeamConflict)?;
                    if fold.assignment != message.assignment {
                        return Err(StoreError::TeamConflict);
                    }
                    fold.phase = next_phase(fold.phase, update)?;
                }
            }
        }
        let mut tasks = Vec::with_capacity(journal.units.len());
        for unit in &journal.units {
            let (_, fold, evidence) = folded
                .iter()
                .find(|(id, _, _)| *id == unit.id)
                .ok_or(StoreError::TeamConflict)?;
            let member = journal
                .plan
                .members
                .iter()
                .find(|member| member.agent_id == unit.owner)
                .ok_or(StoreError::TeamConflict)?;
            let db = current(&self.connection, unit.id)?;
            let (model, effort, status, resume) = match (fold, db) {
                (None, None) => (
                    None,
                    None,
                    TeamTaskStatus::Unassigned,
                    TeamResumeAction::Hold,
                ),
                (Some(fold), Some(status))
                    if status.assignment == fold.assignment && status.phase == fold.phase =>
                {
                    (
                        Some(fold.assignment.route.clone()),
                        resolve_effort(&fold.assignment, &journal.quotes)?,
                        task_status(fold.phase),
                        resume_action(&self.connection, fold.phase, &fold.assignment, now)?,
                    )
                }
                _ => return Err(StoreError::TeamConflict),
            };
            tasks.push(TeamTaskView {
                parent: member.manager,
                employee: unit.owner,
                role: member.role,
                task: unit.id,
                objective: unit.objective.clone(),
                model,
                effort,
                status,
                evidence: evidence.clone(),
                resume,
            });
        }
        tasks.sort_by(|left, right| {
            left.employee
                .cmp(&right.employee)
                .then(left.task.cmp(&right.task))
        });
        let mut members: Vec<_> = journal
            .plan
            .members
            .iter()
            .map(|member| TeamMemberView {
                agent: member.agent_id,
                manager: member.manager,
                role: member.role,
            })
            .collect();
        members.sort_by(|left, right| left.agent.cmp(&right.agent));
        Ok(TeamRunView {
            root_task_id: root,
            node_id: node,
            lead,
            members,
            tasks,
        })
    }
}

fn invalid_plan(_error: TeamPlanError) -> StoreError {
    StoreError::TeamConflict
}

fn recorded(event: &RunEvent, record: &TeamRunRecord) -> bool {
    matches!(&event.payload, EventPayload::TeamRunRecorded(found) if found.as_ref() == record)
}

fn event_record(event: &RunEvent) -> Result<TeamRunRecord, StoreError> {
    match &event.payload {
        EventPayload::TeamRunRecorded(record) => Ok(record.as_ref().clone()),
        _ => Err(StoreError::TeamConflict),
    }
}

fn replay(event: RunEvent, same: bool) -> Result<TeamRunReceipt, StoreError> {
    if same {
        Ok(TeamRunReceipt::Replayed(event))
    } else {
        Err(StoreError::TeamConflict)
    }
}

fn ensure_row(connection: &Connection, record: &TeamRunRecord) -> Result<(), StoreError> {
    let stored = load_row(connection, record.plan.root_task_id, record.plan.node_id)?
        .ok_or(StoreError::TeamConflict)?;
    if stored == *record {
        Ok(())
    } else {
        Err(StoreError::TeamConflict)
    }
}

fn load_row(
    connection: &Connection,
    root: RootTaskId,
    node: StrategyNodeId,
) -> Result<Option<TeamRunRecord>, StoreError> {
    let json: Option<String> = connection
        .query_row(
            "SELECT record_json FROM team_runs WHERE root_task_id = ?1 AND node_id = ?2",
            params![root.to_string(), node.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    json.map(|json| Ok(serde_json::from_str(&json)?))
        .transpose()
}

fn run_events(
    connection: &Connection,
    root: RootTaskId,
    node: StrategyNodeId,
) -> Result<Vec<RunEvent>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT event_id, stream_kind, stream_id, stream_sequence, idempotency_key,
                correlation_id, schema_version, occurred_at_ms, payload_json
         FROM journal_events
         WHERE stream_kind = 'root_task' AND stream_id = ?1
           AND json_extract(payload_json, '$.kind') = 'team_run_recorded'
           AND json_extract(payload_json, '$.data.plan.node_id') = ?2
         ORDER BY stream_sequence",
    )?;
    let mut rows = statement.query(params![root.to_string(), node.to_string()])?;
    let mut events = Vec::new();
    while let Some(row) = rows.next()? {
        events.push(read_event(row)?);
    }
    Ok(events)
}

fn evidence_kind(update: &TeamWorkerUpdate) -> Option<TeamEvidenceKind> {
    match update {
        TeamWorkerUpdate::Progress { .. } => Some(TeamEvidenceKind::Progress),
        TeamWorkerUpdate::Result { .. } => Some(TeamEvidenceKind::Result),
        TeamWorkerUpdate::Escalation { .. } => Some(TeamEvidenceKind::Escalation),
        TeamWorkerUpdate::Acknowledged | TeamWorkerUpdate::Started => None,
    }
}

fn task_status(phase: TeamAttemptPhase) -> TeamTaskStatus {
    match phase {
        TeamAttemptPhase::Assigned => TeamTaskStatus::Assigned,
        TeamAttemptPhase::Acknowledged => TeamTaskStatus::Acknowledged,
        TeamAttemptPhase::Started => TeamTaskStatus::Started,
        TeamAttemptPhase::FailedBeforeStart => TeamTaskStatus::FailedBeforeStart,
        TeamAttemptPhase::Finished(TeamResult::Succeeded) => TeamTaskStatus::Succeeded,
        TeamAttemptPhase::Finished(TeamResult::Failed) => TeamTaskStatus::Failed,
    }
}

fn resolve_effort(
    assignment: &TeamAssignment,
    quotes: &[RouteQuote],
) -> Result<Option<ReasoningEffort>, StoreError> {
    let mut quoted = None;
    for quote in quotes
        .iter()
        .filter(|quote| quote.route == assignment.route)
    {
        match &quoted {
            None => quoted = Some(quote.effort.clone()),
            Some(existing) if existing == &quote.effort => {}
            Some(_) => return Err(StoreError::TeamConflict),
        }
    }
    match (&assignment.effort, quoted) {
        (Some(saved), Some(Some(admitted))) if saved != &admitted => Err(StoreError::TeamConflict),
        (Some(saved), _) => Ok(Some(saved.clone())),
        (None, Some(admitted)) => Ok(admitted),
        (None, None) => Ok(None),
    }
}

fn resume_action(
    connection: &Connection,
    phase: TeamAttemptPhase,
    assignment: &TeamAssignment,
    now: UtcTimestamp,
) -> Result<TeamResumeAction, StoreError> {
    let reassign = match phase {
        TeamAttemptPhase::Finished(_) | TeamAttemptPhase::Started => None,
        TeamAttemptPhase::FailedBeforeStart => Some(TeamReassignmentReason::FailedBeforeStart),
        TeamAttemptPhase::Assigned | TeamAttemptPhase::Acknowledged => {
            let lost = lease_window(connection, assignment.worker)?
                .is_none_or(|(_, expires)| now.unix_millis() >= expires);
            lost.then_some(TeamReassignmentReason::LeaseLost)
        }
    };
    let Some(reason) = reassign else {
        return Ok(TeamResumeAction::Hold);
    };
    if recorded_effect(connection, assignment.worker.attempt)? {
        return Ok(TeamResumeAction::Hold);
    }
    Ok(TeamResumeAction::Reassign(reason))
}

fn recorded_effect(connection: &Connection, attempt: AttemptId) -> Result<bool, StoreError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM provider_turns WHERE attempt_id = ?1)
             OR EXISTS(SELECT 1 FROM schedule_flights WHERE attempt_id = ?1)",
            [attempt.to_string()],
            |row| row.get(0),
        )
        .map_err(StoreError::from)
}
