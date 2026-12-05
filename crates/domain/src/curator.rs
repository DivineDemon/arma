//! Extractive checkpoints grounded in a sealed context pack.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ContextPack, ContextPackEvidenceRef, ContextPackTranscriptRef, ProjectId, RootTaskId,
    SchemaVersion, SessionId, Sha256Digest,
};

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckpointSource {
    SystemPolicy {
        reference: ContextPackTranscriptRef,
    },
    ProjectScope {
        reference: ContextPackTranscriptRef,
    },
    PinnedConstraint {
        reference: ContextPackTranscriptRef,
    },
    LatestUserTask {
        reference: ContextPackTranscriptRef,
    },
    ActivePlan {
        reference: ContextPackTranscriptRef,
    },
    RootObjective {
        digest: Sha256Digest,
    },
    Observation {
        reference: ContextPackEvidenceRef,
        #[serde(skip_serializing_if = "Option::is_none")]
        tool_failed: Option<bool>,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CheckpointFact {
    pub citation: usize,
    pub quote: String,
    pub required: bool,
    pub source: CheckpointSource,
}

/// A validated selection of immutable source quotations for one task/session.
/// The checkpoint cannot redefine a task, advance its state or replace raw records.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct CuratedCheckpoint {
    schema_version: SchemaVersion,
    source_pack: Sha256Digest,
    project: ProjectId,
    root_task: RootTaskId,
    session: SessionId,
    facts: Vec<CheckpointFact>,
}

impl CuratedCheckpoint {
    pub fn facts(&self) -> &[CheckpointFact] {
        &self.facts
    }

    pub fn source_pack(&self) -> Sha256Digest {
        self.source_pack
    }
}

/// Immutable facts and coordinator-declared conflicts for a single request.
/// Citations are ordered, zero-based identifiers in this pack.
#[derive(Serialize)]
pub struct CuratorInput {
    schema_version: SchemaVersion,
    source_pack: Sha256Digest,
    project: ProjectId,
    root_task: RootTaskId,
    session: SessionId,
    facts: Vec<CheckpointFact>,
    conflicts: Vec<[usize; 2]>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum CuratorError {
    #[error("checkpoint source pack has an invalid structure")]
    InvalidPack,
    #[error("conflict must refer to two distinct selected observations")]
    InvalidConflict,
    #[error("required observations conflict at citations {0} and {1}")]
    RequiredConflict(usize, usize),
    #[error("curator output does not match the checkpoint schema")]
    InvalidSchema,
    #[error("curator output has an unsupported schema version")]
    UnsupportedVersion,
    #[error("curator output cites a different source pack")]
    StalePack,
    #[error("curator output cites an unknown source {0}")]
    UnknownCitation(usize),
    #[error("curator output repeats citation {0}")]
    DuplicateCitation(usize),
    #[error("curator quote disagrees with source at citation {0}")]
    QuoteMismatch(usize),
    #[error("curator output omits required citation {0}")]
    MissingRequired(usize),
    #[error("curator output selects conflicting observations {0} and {1}")]
    Conflict(usize, usize),
}

#[derive(Deserialize)]
struct PackBody {
    task: PackTask,
    system_policy: Vec<String>,
    untrusted_evidence: Vec<PackObservation>,
}

#[derive(Deserialize)]
struct PackTask {
    project_id: ProjectId,
    root_task_id: RootTaskId,
    root_objective: String,
    project_scope: String,
    pinned_user_constraints: Vec<String>,
    latest_user_task: String,
    active_plan: String,
}

#[derive(Deserialize)]
struct PackObservation {
    text: String,
    failed: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    schema_version: SchemaVersion,
    source_pack: Sha256Digest,
    facts: Vec<Claim>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    citation: usize,
    quote: String,
}

impl CuratorInput {
    /// Use only sources in the sealed pack. Each conflict pair identifies two
    /// mutually exclusive observations by their indices in the pack manifest.
    /// The coordinator identifies semantic conflicts from authoritative state.
    pub fn from_pack(pack: &ContextPack, conflicts: &[[usize; 2]]) -> Result<Self, CuratorError> {
        let body: PackBody =
            serde_json::from_str(pack.payload()).map_err(|_| CuratorError::InvalidPack)?;
        let task = body.task;
        let manifest = pack.manifest();
        if body.system_policy.len() != manifest.system_policy.len()
            || task.pinned_user_constraints.len() != manifest.pinned_user_constraints.len()
            || body.untrusted_evidence.len() != manifest.evidence.len()
        {
            return Err(CuratorError::InvalidPack);
        }

        let mut facts = Vec::new();
        let mut record = |quote, required, source| {
            facts.push(CheckpointFact {
                citation: facts.len(),
                quote,
                required,
                source,
            });
        };
        for (quote, &reference) in body.system_policy.into_iter().zip(&manifest.system_policy) {
            record(quote, true, CheckpointSource::SystemPolicy { reference });
        }
        record(
            task.root_objective,
            true,
            CheckpointSource::RootObjective {
                digest: manifest.root_objective_digest,
            },
        );
        record(
            task.project_scope,
            true,
            CheckpointSource::ProjectScope {
                reference: manifest.project_scope,
            },
        );
        for (quote, &reference) in task
            .pinned_user_constraints
            .into_iter()
            .zip(&manifest.pinned_user_constraints)
        {
            record(
                quote,
                true,
                CheckpointSource::PinnedConstraint { reference },
            );
        }
        record(
            task.latest_user_task,
            true,
            CheckpointSource::LatestUserTask {
                reference: manifest.latest_user_task,
            },
        );
        record(
            task.active_plan,
            true,
            CheckpointSource::ActivePlan {
                reference: manifest.active_plan,
            },
        );

        let first_observation = facts.len();
        for (index, (observation, reference)) in body
            .untrusted_evidence
            .into_iter()
            .zip(&manifest.evidence)
            .enumerate()
        {
            facts.push(CheckpointFact {
                citation: first_observation + index,
                quote: observation.text,
                required: index < pack.required_evidence(),
                source: CheckpointSource::Observation {
                    reference: reference.clone(),
                    tool_failed: observation.failed,
                },
            });
        }
        let conflicts = conflicts
            .iter()
            .map(|&[left, right]| {
                if left == right || left.max(right) >= manifest.evidence.len() {
                    return Err(CuratorError::InvalidConflict);
                }
                let left = first_observation + left;
                let right = first_observation + right;
                if facts[left].required && facts[right].required {
                    return Err(CuratorError::RequiredConflict(left, right));
                }
                Ok([left, right])
            })
            .collect::<Result<_, _>>()?;

        Ok(Self {
            schema_version: SchemaVersion::V1,
            source_pack: pack.digest(),
            project: task.project_id,
            root_task: task.root_task_id,
            session: manifest.session,
            facts,
            conflicts,
        })
    }

    pub fn project(&self) -> ProjectId {
        self.project
    }

    pub fn root_task(&self) -> RootTaskId {
        self.root_task
    }

    /// Validate one JSON response and materialize facts from the source inventory.
    /// Model text is used only to check the citation and exact quotation.
    pub fn validate_candidate(&self, json: &str) -> Result<CuratedCheckpoint, CuratorError> {
        let candidate: Candidate =
            serde_json::from_str(json).map_err(|_| CuratorError::InvalidSchema)?;
        if candidate.schema_version != SchemaVersion::V1 {
            return Err(CuratorError::UnsupportedVersion);
        }
        if candidate.source_pack != self.source_pack {
            return Err(CuratorError::StalePack);
        }
        let mut retained = vec![false; self.facts.len()];
        for claim in candidate.facts {
            let fact = self
                .facts
                .get(claim.citation)
                .ok_or(CuratorError::UnknownCitation(claim.citation))?;
            if std::mem::replace(&mut retained[claim.citation], true) {
                return Err(CuratorError::DuplicateCitation(claim.citation));
            }
            if claim.quote != fact.quote {
                return Err(CuratorError::QuoteMismatch(claim.citation));
            }
        }
        for (fact, selected) in self.facts.iter().zip(&retained) {
            if fact.required && !selected {
                return Err(CuratorError::MissingRequired(fact.citation));
            }
        }
        for &[left, right] in &self.conflicts {
            if retained[left] && retained[right] {
                return Err(CuratorError::Conflict(left, right));
            }
        }

        Ok(CuratedCheckpoint {
            schema_version: SchemaVersion::V1,
            source_pack: self.source_pack,
            project: self.project,
            root_task: self.root_task,
            session: self.session,
            facts: self
                .facts
                .iter()
                .zip(retained)
                .filter(|(_, selected)| *selected)
                .map(|(fact, _)| fact.clone())
                .collect(),
        })
    }
}
