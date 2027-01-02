use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AttemptId, ProjectId, RootTaskId, SchemaVersion, SessionId, UtcTimestamp, WorkUnitId};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: ProjectId,
    pub name: String,
    pub created_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootTask {
    pub id: RootTaskId,
    pub project_id: ProjectId,
    pub objective: String,
    pub created_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkUnit {
    pub id: WorkUnitId,
    pub root_task_id: RootTaskId,
    /// Top-level work units have no parent.
    pub parent_id: Option<WorkUnitId>,
    pub objective: String,
    pub created_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    pub id: AttemptId,
    pub work_unit_id: WorkUnitId,
    /// An attempt can be recorded before a session has been assigned.
    pub session_id: Option<SessionId>,
    pub created_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: SessionId,
    pub work_unit_id: WorkUnitId,
    /// The previous harness session when work rolls over or changes provider.
    pub predecessor_id: Option<SessionId>,
    pub created_at: UtcTimestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskDependency {
    pub work_unit_id: WorkUnitId,
    pub prerequisite_id: WorkUnitId,
}

/// A versioned collection of records for one root task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRecords {
    pub schema_version: SchemaVersion,
    pub project: Project,
    pub root_task: RootTask,
    pub work_units: Vec<WorkUnit>,
    pub attempts: Vec<Attempt>,
    pub sessions: Vec<Session>,
    pub dependencies: Vec<TaskDependency>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TaskReferenceError {
    #[error("root task references project {0}, which is outside these records")]
    UnknownProject(ProjectId),
    #[error("work unit references root task {0}, which is outside these records")]
    UnknownRootTask(RootTaskId),
    #[error("duplicate work unit {0}")]
    DuplicateWorkUnit(WorkUnitId),
    #[error("duplicate attempt {0}")]
    DuplicateAttempt(AttemptId),
    #[error("duplicate session {0}")]
    DuplicateSession(SessionId),
    #[error("unknown work unit {0}")]
    UnknownWorkUnit(WorkUnitId),
    #[error("unknown session {0}")]
    UnknownSession(SessionId),
    #[error("session {0} belongs to a different work unit")]
    SessionWorkUnitMismatch(SessionId),
    #[error("work unit {0} repeats prerequisite {1}")]
    DuplicateDependency(WorkUnitId, WorkUnitId),
    #[error("work unit parents contain a cycle")]
    ParentCycle,
    #[error("session predecessors contain a cycle")]
    SessionCycle,
    #[error("task dependencies contain a cycle")]
    DependencyCycle,
}

impl TaskRecords {
    /// Check the references in a complete root task record set after decoding
    /// or assembling it. Individual records may be decoded before their targets exist.
    pub fn validate_references(&self) -> Result<(), TaskReferenceError> {
        use TaskReferenceError::*;

        if self.root_task.project_id != self.project.id {
            return Err(UnknownProject(self.root_task.project_id));
        }

        let mut work_units = BTreeSet::new();
        for work_unit in &self.work_units {
            if work_unit.root_task_id != self.root_task.id {
                return Err(UnknownRootTask(work_unit.root_task_id));
            }
            if !work_units.insert(work_unit.id) {
                return Err(DuplicateWorkUnit(work_unit.id));
            }
        }
        let require_work_unit = |id| {
            work_units
                .contains(&id)
                .then_some(())
                .ok_or(UnknownWorkUnit(id))
        };

        let mut parents = Vec::new();
        for unit in &self.work_units {
            if let Some(parent) = unit.parent_id {
                require_work_unit(parent)?;
                parents.push((unit.id, parent));
            }
        }
        check_acyclic(parents, ParentCycle)?;

        let mut sessions = BTreeMap::new();
        for session in &self.sessions {
            require_work_unit(session.work_unit_id)?;
            if sessions.insert(session.id, session.work_unit_id).is_some() {
                return Err(DuplicateSession(session.id));
            }
        }
        let require_session = |id, work_unit_id| match sessions.get(&id) {
            None => Err(UnknownSession(id)),
            Some(owner) if *owner != work_unit_id => Err(SessionWorkUnitMismatch(id)),
            Some(_) => Ok(()),
        };

        let mut predecessors = Vec::new();
        for session in &self.sessions {
            if let Some(previous) = session.predecessor_id {
                require_session(previous, session.work_unit_id)?;
                predecessors.push((session.id, previous));
            }
        }
        check_acyclic(predecessors, SessionCycle)?;

        let mut attempts = BTreeSet::new();
        for attempt in &self.attempts {
            require_work_unit(attempt.work_unit_id)?;
            if !attempts.insert(attempt.id) {
                return Err(DuplicateAttempt(attempt.id));
            }
            if let Some(session_id) = attempt.session_id {
                require_session(session_id, attempt.work_unit_id)?;
            }
        }

        let mut dependencies = BTreeSet::new();
        for edge in &self.dependencies {
            require_work_unit(edge.work_unit_id)?;
            require_work_unit(edge.prerequisite_id)?;
            if !dependencies.insert((edge.work_unit_id, edge.prerequisite_id)) {
                return Err(DuplicateDependency(edge.work_unit_id, edge.prerequisite_id));
            }
        }
        check_acyclic(dependencies, DependencyCycle)
    }
}

fn check_acyclic<Id: Copy + Eq + Ord>(
    edges: impl IntoIterator<Item = (Id, Id)>,
    cycle: TaskReferenceError,
) -> Result<(), TaskReferenceError> {
    let mut pending = BTreeMap::<Id, usize>::new();
    let mut dependents = BTreeMap::<Id, Vec<Id>>::new();
    for (id, prerequisite) in edges {
        *pending.entry(id).or_default() += 1;
        pending.entry(prerequisite).or_default();
        dependents.entry(prerequisite).or_default().push(id);
    }

    let mut ready: VecDeque<_> = pending
        .iter()
        .filter_map(|(&id, &count)| (count == 0).then_some(id))
        .collect();
    let mut visited = 0;
    while let Some(id) = ready.pop_front() {
        visited += 1;
        if let Some(children) = dependents.remove(&id) {
            for child in children {
                let remaining = pending.entry(child).or_default();
                *remaining -= 1;
                if *remaining == 0 {
                    ready.push_back(child);
                }
            }
        }
    }
    (visited == pending.len()).then_some(()).ok_or(cycle)
}
