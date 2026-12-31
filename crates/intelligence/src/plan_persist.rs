//! Durable task-plan records: profile, role I/O, contracts, and criterion progress.
//!
//! The first pinned `original_request` is frozen as [`TaskPlanRecord::original_objective`].
//! A restart round-trip must keep that text and every unfinished criterion id with its
//! evidence links. Replacing the objective requires an explicit [`UserAmendment`].

use arma_domain::Role;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{
    AcceptanceContract, PlanHistory, PlanVersion, PlanVersionError, RequirementsContract,
    TaskProfile, UserAmendment, validate_plan,
};

/// Progress of one acceptance criterion across restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CriterionStatus {
    Pending,
    Satisfied,
    Failed,
}

impl CriterionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Satisfied => "satisfied",
            Self::Failed => "failed",
        }
    }

    pub fn unfinished(self) -> bool {
        matches!(self, Self::Pending | Self::Failed)
    }
}

/// One criterion id, its requirement link, status, and evidence references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CriterionProgress {
    pub criterion_id: String,
    pub requirement_id: String,
    pub status: CriterionStatus,
    /// Opaque evidence refs (artifact digests, paths, or notes). Retained on reload.
    pub evidence_links: Vec<String>,
}

/// One recorded role invocation input/output pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleIoRecord {
    pub role: Role,
    pub input: String,
    pub output: Value,
}

/// Persisted planning state for one root task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskPlanRecord {
    /// Frozen first-pin objective. Never rewritten by restart or replan.
    pub original_objective: String,
    pub profile: Option<TaskProfile>,
    pub role_records: Vec<RoleIoRecord>,
    pub history: PlanHistory,
    pub current_version_id: String,
    pub criteria: Vec<CriterionProgress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlanPersistError {
    #[error("objective is empty")]
    EmptyObjective,
    #[error("plan version error: {0}")]
    Version(#[from] PlanVersionError),
    #[error("plan validation failed")]
    Validation,
    #[error("replan would rewrite the frozen original objective")]
    ObjectiveRewrite,
    #[error("unknown plan version")]
    UnknownVersion,
    #[error("criterion id is unknown")]
    UnknownCriterion,
    #[error("plan payload could not be encoded or decoded")]
    Codec,
}

impl TaskPlanRecord {
    /// Pin the first plan. Freezes `requirements.original_request` as the objective.
    pub fn pin_initial(
        profile: Option<TaskProfile>,
        role_records: Vec<RoleIoRecord>,
        version_id: impl Into<String>,
        requirements: RequirementsContract,
        acceptance: AcceptanceContract,
    ) -> Result<Self, PlanPersistError> {
        if requirements.original_request.trim().is_empty() {
            return Err(PlanPersistError::EmptyObjective);
        }
        validate_plan(&requirements, &acceptance, None, None)
            .map_err(|_| PlanPersistError::Validation)?;
        let version_id = version_id.into();
        let criteria = criteria_from_acceptance(&acceptance);
        let mut history = PlanHistory::new();
        history.pin(PlanVersion::pin(
            version_id.clone(),
            requirements.clone(),
            acceptance,
        ))?;
        Ok(Self {
            original_objective: requirements.original_request,
            profile,
            role_records,
            history,
            current_version_id: version_id,
            criteria,
        })
    }

    /// Append a user amendment. Prior versions stay readable; unfinished criteria
    /// that still exist keep their ids and evidence links.
    pub fn supersede_with_amendment(
        &mut self,
        amendment: &UserAmendment,
        profile: Option<TaskProfile>,
        role_records: Vec<RoleIoRecord>,
        requirements: RequirementsContract,
        acceptance: AcceptanceContract,
    ) -> Result<(), PlanPersistError> {
        let prior = self
            .history
            .get(amendment.supersedes())
            .ok_or(PlanPersistError::UnknownVersion)?;
        validate_plan(&requirements, &acceptance, Some(prior), Some(amendment))
            .map_err(|_| PlanPersistError::Validation)?;
        // The frozen first objective stays. Later versions may change request text
        // only through the amendment, which does not rewrite this field.
        self.profile = profile.or_else(|| self.profile.clone());
        self.role_records.extend(role_records);
        self.criteria = merge_criteria(&self.criteria, &acceptance);
        let next = PlanVersion::amended(amendment, requirements, acceptance)
            .map_err(|_| PlanPersistError::Validation)?;
        self.history.supersede(next)?;
        self.current_version_id = amendment.version_id().to_owned();
        Ok(())
    }

    /// Reject a candidate that would rewrite the frozen original objective without
    /// going through [`Self::supersede_with_amendment`].
    pub fn refuse_objective_rewrite(
        &self,
        candidate_request: &str,
    ) -> Result<(), PlanPersistError> {
        if candidate_request == self.original_objective {
            Ok(())
        } else {
            Err(PlanPersistError::ObjectiveRewrite)
        }
    }

    pub fn current(&self) -> Option<&PlanVersion> {
        self.history.get(&self.current_version_id)
    }

    pub fn unfinished_criteria(&self) -> impl Iterator<Item = &CriterionProgress> {
        self.criteria.iter().filter(|item| item.status.unfinished())
    }

    /// Attach evidence to an existing criterion without changing its id or link.
    pub fn attach_evidence(
        &mut self,
        criterion_id: &str,
        link: impl Into<String>,
    ) -> Result<(), PlanPersistError> {
        let criterion = self
            .criteria
            .iter_mut()
            .find(|item| item.criterion_id == criterion_id)
            .ok_or(PlanPersistError::UnknownCriterion)?;
        let link = link.into();
        if !criterion
            .evidence_links
            .iter()
            .any(|existing| existing == &link)
        {
            criterion.evidence_links.push(link);
        }
        Ok(())
    }

    pub fn set_criterion_status(
        &mut self,
        criterion_id: &str,
        status: CriterionStatus,
    ) -> Result<(), PlanPersistError> {
        let criterion = self
            .criteria
            .iter_mut()
            .find(|item| item.criterion_id == criterion_id)
            .ok_or(PlanPersistError::UnknownCriterion)?;
        criterion.status = status;
        Ok(())
    }

    /// User-readable plan for the current version.
    pub fn render_user_plan(&self) -> String {
        let mut text = String::new();
        text.push_str("# Task plan\n\n");
        text.push_str("## Original objective\n\n");
        text.push_str(&self.original_objective);
        text.push_str("\n\n");
        text.push_str("## Current version\n\n");
        text.push_str(&self.current_version_id);
        text.push('\n');
        if let Some(profile) = &self.profile {
            text.push_str("\n## Task profile\n\n");
            text.push_str(&format!(
                "- type: {}\n- complexity: {}\n- risk: {}\n- uncertainty: {}\n",
                profile.task_type.as_str(),
                profile.complexity.as_str(),
                profile.risk.as_str(),
                profile.uncertainty.as_str(),
            ));
        }
        if let Some(version) = self.current() {
            text.push_str("\n## Intent\n\n");
            text.push_str(&version.requirements.user_intent);
            text.push_str("\n\n## Must\n\n");
            for item in &version.requirements.must {
                text.push_str(&format!("- {}: {}\n", item.id, item.statement));
            }
            text.push_str("\n## Acceptance criteria\n\n");
            for criterion in &version.acceptance.criteria {
                let progress = self
                    .criteria
                    .iter()
                    .find(|item| item.criterion_id == criterion.id);
                let status = progress
                    .map(|item| item.status.as_str())
                    .unwrap_or("pending");
                text.push_str(&format!(
                    "- {} ({status}) → {}: {}\n",
                    criterion.id, criterion.requirement_id, criterion.outcome
                ));
                if let Some(progress) = progress {
                    for link in &progress.evidence_links {
                        text.push_str(&format!("  - evidence: {link}\n"));
                    }
                }
            }
        }
        if !self.role_records.is_empty() {
            text.push_str("\n## Role records\n\n");
            for record in &self.role_records {
                text.push_str(&format!(
                    "- {:?}: {} chars input\n",
                    record.role,
                    record.input.len()
                ));
            }
        }
        if self.history.versions().len() > 1 {
            text.push_str("\n## Versions\n\n");
            for version in self.history.versions() {
                let marker = if version.id == self.current_version_id {
                    " (current)"
                } else {
                    ""
                };
                text.push_str(&format!("- {}{marker}\n", version.id));
            }
        }
        text
    }
}

/// Encode a plan record as JSON text for durable storage.
pub fn encode_task_plan(record: &TaskPlanRecord) -> Result<String, PlanPersistError> {
    serde_json::to_string(record).map_err(|_| PlanPersistError::Codec)
}

/// Decode a plan record from JSON text after a restart.
pub fn decode_task_plan(payload: &str) -> Result<TaskPlanRecord, PlanPersistError> {
    serde_json::from_str(payload).map_err(|_| PlanPersistError::Codec)
}

fn criteria_from_acceptance(acceptance: &AcceptanceContract) -> Vec<CriterionProgress> {
    acceptance
        .criteria
        .iter()
        .map(|criterion| CriterionProgress {
            criterion_id: criterion.id.clone(),
            requirement_id: criterion.requirement_id.clone(),
            status: CriterionStatus::Pending,
            evidence_links: Vec::new(),
        })
        .collect()
}

fn merge_criteria(
    prior: &[CriterionProgress],
    acceptance: &AcceptanceContract,
) -> Vec<CriterionProgress> {
    acceptance
        .criteria
        .iter()
        .map(|criterion| {
            if let Some(existing) = prior.iter().find(|item| item.criterion_id == criterion.id) {
                CriterionProgress {
                    criterion_id: criterion.id.clone(),
                    requirement_id: criterion.requirement_id.clone(),
                    status: existing.status,
                    evidence_links: existing.evidence_links.clone(),
                }
            } else {
                CriterionProgress {
                    criterion_id: criterion.id.clone(),
                    requirement_id: criterion.requirement_id.clone(),
                    status: CriterionStatus::Pending,
                    evidence_links: Vec::new(),
                }
            }
        })
        .collect()
}
