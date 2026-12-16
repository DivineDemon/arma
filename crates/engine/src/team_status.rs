//! Project the durable team journal into a budgeted message for the appointed lead.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{
    AgentId, ArtifactRef, AttemptId, EventId, EventPayload, EventSequence, ProjectId, RootTaskId,
    StrategyNodeId, TeamMandate, TeamMessageKind, TeamPlanError, TeamResult, TeamWorkerUpdate,
    WorkUnitId,
};
use arma_intelligence::TeamWorkPlan;
use arma_store::{Store, StoreError};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Coordinator inputs for the current plan. Verification and resolutions come from
/// trusted workflow state. Never populate them from worker claims or model output.
pub struct TeamStatusRequest<'a> {
    pub project: ProjectId,
    pub lead: AgentId,
    pub mandate: &'a TeamMandate,
    pub plan: &'a TeamWorkPlan,
    pub verified: &'a BTreeSet<WorkUnitId>,
    /// Explicit closure of a particular finding, backed by a retained artifact.
    /// The caller must persist these decisions and supply them again after restart.
    pub resolutions: &'a BTreeMap<EventId, ArtifactRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct StatusScope {
    project: ProjectId,
    root: RootTaskId,
    node: StrategyNodeId,
    lead: AgentId,
    plan_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamStatusSnapshot {
    scope: StatusScope,
    cursor: Option<EventSequence>,
    units: BTreeMap<WorkUnitId, UnitStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct UnitStatus {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    retired: bool,
    owner: AgentId,
    attempt: Option<AttemptId>,
    phase: Phase,
    verified: bool,
    /// Exact journal event containing the latest status and its evidence references.
    status_event: Option<EventId>,
    waiting_for: Vec<WorkUnitId>,
    findings: Vec<Finding>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Pending,
    Assigned,
    Acknowledged,
    Started,
    ReportedSuccess,
    ReportedFailure,
}

/// A journal finding. `agent` is who reported it, and stays set after a
/// reassignment replaces `UnitStatus::owner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Finding {
    Escalation {
        event: EventId,
        attempt: AttemptId,
        agent: AgentId,
        reason: String,
    },
    Failure {
        event: EventId,
        attempt: AttemptId,
        agent: AgentId,
    },
    LateResult {
        event: EventId,
        attempt: AttemptId,
        agent: AgentId,
        outcome: TeamResult,
    },
}

impl Finding {
    fn event(&self) -> EventId {
        match *self {
            Self::Escalation { event, .. }
            | Self::Failure { event, .. }
            | Self::LateResult { event, .. } => event,
        }
    }
}

/// Identity includes scope, plan revision, journal position and all projected state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeamStatusId(String);

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TeamStatusUpdate {
    Snapshot {
        id: TeamStatusId,
        snapshot: TeamStatusSnapshot,
    },
    Delta {
        delta: TeamStatusDelta,
    },
}

#[derive(Debug, Serialize)]
pub struct TeamStatusDelta {
    base: TeamStatusId,
    target: TeamStatusId,
    cursor: Option<EventSequence>,
    changed: BTreeMap<WorkUnitId, UnitStatus>,
}

#[derive(Debug, Error)]
pub enum TeamStatusError {
    #[error("team status request does not match the project or appointed lead")]
    Scope,
    #[error("resolution {0} does not match a finding in this team")]
    UnknownResolution(EventId),
    #[error("team status delta requires its exact base snapshot")]
    WrongBase,
    #[error("team status delta does not match its target identity")]
    WrongTarget,
    #[error("team status requires {required} tokens but only {available} are available")]
    OverBudget { required: u64, available: u64 },
    #[error(transparent)]
    Plan(#[from] TeamPlanError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
    #[error(transparent)]
    Tokenizer(#[from] arma_domain::TokenizerError),
}

impl TeamStatusSnapshot {
    pub fn replay(store: &Store, request: TeamStatusRequest<'_>) -> Result<Self, TeamStatusError> {
        if store.project_id() != Some(request.project) || request.lead != request.mandate.lead {
            return Err(TeamStatusError::Scope);
        }
        request.plan.team().validate(request.mandate)?;
        let scope = StatusScope {
            project: request.project,
            root: request.mandate.root_task_id,
            node: request.mandate.node_id,
            lead: request.lead,
            plan_digest: digest(request.plan)?,
        };
        let events = store.replay_team_status(scope.root, scope.node)?;
        if !events.iter().any(|event| {
            matches!(&event.payload,
            EventPayload::RootTaskRecorded(root) if root.project_id == scope.project)
        }) {
            return Err(TeamStatusError::Scope);
        }
        let mut snapshot = Self {
            scope,
            cursor: None,
            units: request
                .plan
                .units()
                .iter()
                .map(|unit| {
                    (
                        unit.work.id,
                        UnitStatus {
                            retired: false,
                            owner: unit.owner,
                            attempt: None,
                            phase: Phase::Pending,
                            verified: request.verified.contains(&unit.work.id),
                            status_event: None,
                            waiting_for: unit
                                .dependencies
                                .iter()
                                .map(|edge| edge.task.prerequisite_id)
                                .filter(|id| !request.verified.contains(id))
                                .collect(),
                            findings: Vec::new(),
                        },
                    )
                })
                .collect(),
        };
        for event in events {
            let EventPayload::TeamTaskMessage(message) = event.payload else {
                continue;
            };
            let assignment = message.assignment;
            if assignment.node_id != snapshot.scope.node
                || assignment.project_id != snapshot.scope.project
            {
                continue;
            }
            snapshot.cursor = Some(event.sequence);
            // Removed work can still carry unresolved findings from earlier revisions.
            let unit = snapshot
                .units
                .entry(assignment.work_unit_id)
                .or_insert_with(|| UnitStatus {
                    retired: true,
                    owner: assignment.worker.agent,
                    attempt: None,
                    phase: Phase::Pending,
                    verified: false,
                    status_event: None,
                    waiting_for: Vec::new(),
                    findings: Vec::new(),
                });
            match message.message {
                TeamMessageKind::Assigned { .. } | TeamMessageKind::Reassigned { .. } => {
                    unit.owner = assignment.worker.agent;
                    unit.attempt = Some(assignment.worker.attempt);
                    unit.phase = Phase::Assigned;
                    unit.status_event = Some(event.id);
                }
                TeamMessageKind::Worker { update, late } => {
                    unit.observe(
                        event.id,
                        assignment.worker.attempt,
                        assignment.worker.agent,
                        update,
                        late,
                    );
                }
            }
        }
        let mut resolved = BTreeSet::new();
        for unit in snapshot.units.values_mut() {
            unit.findings.retain(|finding| {
                let event = finding.event();
                if request.resolutions.contains_key(&event) {
                    resolved.insert(event);
                    false
                } else {
                    true
                }
            });
        }
        for (event, evidence) in request.resolutions {
            if !resolved.contains(event) {
                return Err(TeamStatusError::UnknownResolution(*event));
            }
            store.read_artifact(evidence)?;
        }
        Ok(snapshot)
    }

    pub fn id(&self) -> Result<TeamStatusId, TeamStatusError> {
        Ok(TeamStatusId(digest(self)?))
    }

    /// Supply a base only when the recipient has confirmed it still has that
    /// snapshot. Count the actual serialized message with the caller's framing.
    /// An absent or incompatible base requires a full snapshot.
    pub fn bounded_update(
        &self,
        base: Option<&Self>,
        available: u64,
        mut count: impl FnMut(&str) -> Result<u64, arma_domain::TokenizerError>,
    ) -> Result<(TeamStatusUpdate, String), TeamStatusError> {
        let id = self.id()?;
        let mut delta_tokens = None;
        if let Some(base) =
            base.filter(|base| base.scope == self.scope && base.cursor <= self.cursor)
        {
            let update = TeamStatusUpdate::Delta {
                delta: TeamStatusDelta {
                    base: base.id()?,
                    target: id.clone(),
                    cursor: self.cursor,
                    changed: self
                        .units
                        .iter()
                        .filter(|(key, unit)| base.units.get(key) != Some(unit))
                        .map(|(key, unit)| (*key, unit.clone()))
                        .collect(),
                },
            };
            let wire = serde_json::to_string(&update)?;
            let required = count(&wire)?;
            if required <= available {
                return Ok((update, wire));
            }
            delta_tokens = Some(required);
        }
        let update = TeamStatusUpdate::Snapshot {
            id,
            snapshot: self.clone(),
        };
        let wire = serde_json::to_string(&update)?;
        let required = count(&wire)?;
        if required > available {
            return Err(TeamStatusError::OverBudget {
                required: delta_tokens.map_or(required, |delta| delta.min(required)),
                available,
            });
        }
        Ok((update, wire))
    }
}

impl TeamStatusDelta {
    pub fn apply(&self, base: &TeamStatusSnapshot) -> Result<TeamStatusSnapshot, TeamStatusError> {
        if base.id()? != self.base {
            return Err(TeamStatusError::WrongBase);
        }
        let mut next = base.clone();
        next.cursor = self.cursor;
        next.units.extend(self.changed.clone());
        if next.id()? != self.target {
            return Err(TeamStatusError::WrongTarget);
        }
        Ok(next)
    }
}

impl UnitStatus {
    fn observe(
        &mut self,
        event: EventId,
        attempt: AttemptId,
        agent: AgentId,
        update: TeamWorkerUpdate,
        late: bool,
    ) {
        match update {
            TeamWorkerUpdate::Result { outcome, .. } if late || self.attempt != Some(attempt) => {
                self.findings.push(Finding::LateResult {
                    event,
                    attempt,
                    agent,
                    outcome,
                });
                return;
            }
            TeamWorkerUpdate::Escalation { reason, .. } => {
                self.findings.push(Finding::Escalation {
                    event,
                    attempt,
                    agent,
                    reason,
                });
                return;
            }
            _ if self.attempt != Some(attempt) || late => return,
            TeamWorkerUpdate::Acknowledged => self.phase = Phase::Acknowledged,
            TeamWorkerUpdate::Started => self.phase = Phase::Started,
            TeamWorkerUpdate::Progress { evidence, .. } => {
                if evidence.is_empty() {
                    return;
                }
            }
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Succeeded,
                ..
            } => {
                self.phase = Phase::ReportedSuccess;
            }
            TeamWorkerUpdate::Result {
                outcome: TeamResult::Failed,
                ..
            } => {
                self.phase = Phase::ReportedFailure;
                self.findings.push(Finding::Failure {
                    event,
                    attempt,
                    agent,
                });
            }
        }
        self.status_event = Some(event);
    }
}

fn digest(value: &impl Serialize) -> Result<String, serde_json::Error> {
    use std::fmt::Write;
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(serde_json::to_vec(value)?) {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(hex)
}
