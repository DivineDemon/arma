//! Convene-later audit of one stored architecture decision.
//!
//! [`assess_convene_later`] retrieves the public record, binds an independent
//! fresh review to that record, reproduces each cited check, and accepts a
//! challenge only when a cited check fails. A successful audit proposes a new
//! [`crate::ArchitectureDecision`] that supersedes the original and names the
//! tasks the overturn affects. The original value is copied into the report
//! and is not edited.
//!
//! This does not run a model and it does not write the journal. The store
//! loads the stored decision, so a caller cannot substitute a different
//! original. Isolation uses the proposal-round vocabulary: author context is
//! withheld, the host seals the prompt, and an author or peer injection is
//! not an independent review.
//!
//! # Canonical evidence version
//!
//! [`hash_retrieved_evidence`] is SHA-256 of compact JSON for
//! [`RetrievedEvidenceCanon`]. Object keys follow struct field order, which
//! is alphabetical. The document is the choice, alternatives, reason,
//! rejections, residual risk, and sources. The fresh review's
//! `evidence_version` must equal that hash. Submission text is not in the
//! document.
//!
//! The record has no field for private reasoning.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    AgentId, Alternative, AlternativeId, AmbientInjection, AmbientInjectionKind,
    ArchitectureDecision, ArchitectureDecisionError, AuthorContextPolicy, DecisionEvidence,
    DecisionEvidenceId, DecisionId, IsolationAttestation, RejectedOption, RootTaskId,
    SchemaVersion, Sha256Digest, WorkUnitId,
};

/// One convene-later audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConveneLaterId(Uuid);

impl ConveneLaterId {
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }
}

impl fmt::Display for ConveneLaterId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl FromStr for ConveneLaterId {
    type Err = uuid::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value.parse().map(Self)
    }
}

/// Public record a fresh reviewer is allowed to see.
///
/// Field order is the v1 hash contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetrievedEvidenceCanon {
    pub alternatives: Vec<Alternative>,
    pub chosen: String,
    pub decision_id: String,
    pub reason: String,
    pub rejected: Vec<RejectedOption>,
    pub residual_risk: String,
    pub sources: Vec<DecisionEvidence>,
}

/// Copy the public architecture decision into the evidence document.
pub fn retrieved_evidence(decision: &ArchitectureDecision) -> RetrievedEvidenceCanon {
    RetrievedEvidenceCanon {
        alternatives: decision.alternatives.clone(),
        chosen: decision.chosen.to_string(),
        decision_id: decision.id.to_string(),
        reason: decision.reason.clone(),
        rejected: decision.rejected.clone(),
        residual_risk: decision.residual_risk.statement.clone(),
        sources: decision.sources.clone(),
    }
}

/// SHA-256 of the compact canonical JSON for `canon`.
pub fn hash_retrieved_evidence(canon: &RetrievedEvidenceCanon) -> Sha256Digest {
    let bytes = serde_json::to_vec(canon).expect("retrieved evidence canon serializes");
    Sha256Digest(Sha256::digest(bytes).into())
}

/// Independent review bound to one retrieved evidence version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreshReview {
    pub reviewer: AgentId,
    /// SHA-256 of [`RetrievedEvidenceCanon`] for the decision under audit.
    pub evidence_version: Sha256Digest,
    pub author_context: AuthorContextPolicy,
    pub attestation: IsolationAttestation,
    pub ambient: Vec<AmbientInjection>,
}

/// What a reproduced check observed.
///
/// Empty struct-like variants keep unknown keys closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum CheckOutcome {
    /// The trimmed observation matches the stored claim.
    Reproduced { observed: String },
    /// The source was readable and the trimmed observation differs.
    Diverged { observed: String },
    /// The check could not read the source.
    Inaccessible { reason: String },
}

/// One check of a source on the original decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproducedCheck {
    pub source_id: DecisionEvidenceId,
    pub outcome: CheckOutcome,
}

/// Public challenge of the original choice. It cites source ids, not a score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionChallenge {
    pub statement: String,
    pub cited_sources: Vec<DecisionEvidenceId>,
}

/// A task the audit may mark as affected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCandidate {
    pub root_task_id: RootTaskId,
    pub work_unit_id: Option<WorkUnitId>,
    /// Decisions this task's plan relies on.
    pub cites: Vec<DecisionId>,
    /// Alternative this task implemented, when it recorded one.
    pub implemented: Option<AlternativeId>,
    /// Work units this task waits on. A root-level task has none.
    pub depends_on: Vec<WorkUnitId>,
}

/// Caller inputs. The original decision is retrieved separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConveneLaterRound {
    pub schema_version: SchemaVersion,
    pub id: ConveneLaterId,
    pub review: FreshReview,
    pub checks: Vec<ReproducedCheck>,
    pub challenge: DecisionChallenge,
    pub proposal: ArchitectureDecision,
    pub tasks: Vec<TaskCandidate>,
}

/// Why a task is reopened when the choice is overturned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AffectedReason {
    /// The task cites the audited decision.
    CitesDecision,
    /// The task implemented the choice that was overturned.
    ImplementedChoice,
    /// The decision is bound to this root task.
    DecisionRoot,
    /// The task depends on an affected work unit.
    DependsOnAffected,
}

/// One task the overturn reaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedTask {
    pub root_task_id: RootTaskId,
    pub work_unit_id: Option<WorkUnitId>,
    pub reason: AffectedReason,
}

/// A recorded audit overturns the choice. A review that does not is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConveneLaterDisposition {
    Overturned,
}

/// The retrieved decision, the fresh review, the successor, and affected tasks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConveneLaterReport {
    pub schema_version: SchemaVersion,
    pub id: ConveneLaterId,
    pub subject: DecisionId,
    pub evidence_version: Sha256Digest,
    pub original: ArchitectureDecision,
    pub retrieved: Vec<DecisionEvidence>,
    pub review: FreshReview,
    pub checks: Vec<ReproducedCheck>,
    pub challenge: DecisionChallenge,
    pub proposal: ArchitectureDecision,
    pub tasks: Vec<TaskCandidate>,
    pub affected: Vec<AffectedTask>,
    pub independent: bool,
    pub disposition: ConveneLaterDisposition,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ConveneLaterError {
    #[error("convene-later schema {0:?} is unsupported")]
    UnsupportedSchema(SchemaVersion),
    #[error("stored architecture decision is invalid: {0}")]
    Original(ArchitectureDecisionError),
    #[error("proposed architecture decision is invalid: {0}")]
    Proposal(ArchitectureDecisionError),
    #[error("convene-later evidence version does not match the stored decision")]
    EvidenceVersionMismatch,
    #[error("convene-later review is not independent")]
    ReviewNotIndependent,
    #[error("unverifiable isolation limit is blank")]
    BlankIsolationLimit,
    #[error("ambient injection {0} has a blank label")]
    BlankAmbientLabel(usize),
    #[error("source {0} was not checked")]
    MissingCheck(DecisionEvidenceId),
    #[error("source {0} is checked more than once")]
    DuplicateCheck(DecisionEvidenceId),
    #[error("check cites unknown source {0}")]
    UnknownCheck(DecisionEvidenceId),
    #[error("check for source {0} does not match its outcome")]
    InconsistentCheck(DecisionEvidenceId),
    #[error("check for source {0} has a blank observation")]
    BlankCheck(DecisionEvidenceId),
    #[error("challenge statement is blank")]
    BlankChallenge,
    #[error("challenge cites source {0} more than once")]
    DuplicateCitedSource(DecisionEvidenceId),
    #[error("challenge cites unknown source {0}")]
    UnknownCitedSource(DecisionEvidenceId),
    #[error("challenge cites source {0}, which reproduced")]
    CitedSourceHeld(DecisionEvidenceId),
    #[error("challenge cites no reproduced flaw")]
    NoReproducedFlaw,
    #[error("proposal reuses the audited decision id")]
    ProposalReusesId,
    #[error("proposal does not supersede the audited decision")]
    ProposalDoesNotSupersede,
    #[error("proposal belongs to a different root task")]
    ProposalScopeMismatch,
    #[error("proposal keeps the audited choice")]
    ProposalKeepsChoice,
    #[error("proposal omits the reproduced observation for source {0}")]
    ProposalOmitsObservation(DecisionEvidenceId),
    #[error("root task {0} is listed more than once")]
    DuplicateRoot(RootTaskId),
    #[error("work unit {0} is listed more than once")]
    DuplicateWorkUnit(WorkUnitId),
    #[error("task cites decision {0} more than once")]
    DuplicateCitation(DecisionId),
    #[error("root task {0} cannot depend on a work unit")]
    RootDependsOnUnit(RootTaskId),
    #[error("work unit {0} depends on itself")]
    SelfDependency(WorkUnitId),
    #[error("task depends on unknown work unit {0}")]
    UnknownDependency(WorkUnitId),
}

/// Retrieve `original`, review it independently, and propose a successor.
///
/// `original` is cloned into the report. This function does not modify it.
pub fn assess_convene_later(
    original: &ArchitectureDecision,
    round: &ConveneLaterRound,
) -> Result<ConveneLaterReport, ConveneLaterError> {
    if round.schema_version != SchemaVersion::V1 {
        return Err(ConveneLaterError::UnsupportedSchema(round.schema_version));
    }
    original.validate().map_err(ConveneLaterError::Original)?;
    let evidence = retrieved_evidence(original);
    let evidence_version = hash_retrieved_evidence(&evidence);
    if round.review.evidence_version != evidence_version {
        return Err(ConveneLaterError::EvidenceVersionMismatch);
    }
    require_independent(&round.review)?;
    let failed = index_checks(&original.sources, &round.checks)?;
    let cited = cited_flaws(&round.challenge, &original.sources, &failed)?;
    require_proposal(original, &round.proposal, &cited)?;
    let affected = affected_tasks(original, &round.tasks)?;
    Ok(ConveneLaterReport {
        schema_version: round.schema_version,
        id: round.id,
        subject: original.id,
        evidence_version,
        original: original.clone(),
        retrieved: original.sources.clone(),
        review: round.review.clone(),
        checks: round.checks.clone(),
        challenge: round.challenge.clone(),
        proposal: round.proposal.clone(),
        tasks: round.tasks.clone(),
        affected,
        independent: true,
        disposition: ConveneLaterDisposition::Overturned,
    })
}

fn require_independent(review: &FreshReview) -> Result<(), ConveneLaterError> {
    if review.author_context != AuthorContextPolicy::Withhold {
        return Err(ConveneLaterError::ReviewNotIndependent);
    }
    match &review.attestation {
        IsolationAttestation::Sealed {} => {}
        IsolationAttestation::Unverifiable { limit } if limit.trim().is_empty() => {
            return Err(ConveneLaterError::BlankIsolationLimit);
        }
        IsolationAttestation::Unverifiable { .. } => {
            return Err(ConveneLaterError::ReviewNotIndependent);
        }
    }
    for (index, injection) in review.ambient.iter().enumerate() {
        if injection.label.trim().is_empty() {
            return Err(ConveneLaterError::BlankAmbientLabel(index));
        }
        match injection.kind {
            AmbientInjectionKind::Governing => {}
            AmbientInjectionKind::AuthorContext
            | AmbientInjectionKind::PeerAnswer
            | AmbientInjectionKind::Unclassified => {
                return Err(ConveneLaterError::ReviewNotIndependent);
            }
        }
    }
    Ok(())
}

/// Failed source id to the trimmed observation the successor must cite.
fn index_checks(
    sources: &[DecisionEvidence],
    checks: &[ReproducedCheck],
) -> Result<BTreeMap<DecisionEvidenceId, String>, ConveneLaterError> {
    let mut claims = BTreeMap::new();
    for source in sources {
        if claims.insert(source.id, source.claim.trim()).is_some() {
            return Err(ConveneLaterError::DuplicateCheck(source.id));
        }
    }
    let mut seen = BTreeSet::new();
    let mut failed = BTreeMap::new();
    for check in checks {
        let Some(claim) = claims.get(&check.source_id).copied() else {
            return Err(ConveneLaterError::UnknownCheck(check.source_id));
        };
        if !seen.insert(check.source_id) {
            return Err(ConveneLaterError::DuplicateCheck(check.source_id));
        }
        let detail = match &check.outcome {
            CheckOutcome::Reproduced { observed } | CheckOutcome::Diverged { observed } => observed,
            CheckOutcome::Inaccessible { reason } => reason,
        };
        if detail.trim().is_empty() {
            return Err(ConveneLaterError::BlankCheck(check.source_id));
        }
        match &check.outcome {
            CheckOutcome::Reproduced { observed } => {
                if observed.trim() != claim {
                    return Err(ConveneLaterError::InconsistentCheck(check.source_id));
                }
            }
            CheckOutcome::Diverged { observed } => {
                if observed.trim() == claim {
                    return Err(ConveneLaterError::InconsistentCheck(check.source_id));
                }
                failed.insert(check.source_id, observed.trim().to_string());
            }
            CheckOutcome::Inaccessible { reason } => {
                failed.insert(check.source_id, reason.trim().to_string());
            }
        }
    }
    for source in sources {
        if !seen.contains(&source.id) {
            return Err(ConveneLaterError::MissingCheck(source.id));
        }
    }
    Ok(failed)
}

fn cited_flaws(
    challenge: &DecisionChallenge,
    sources: &[DecisionEvidence],
    failed: &BTreeMap<DecisionEvidenceId, String>,
) -> Result<BTreeMap<DecisionEvidenceId, String>, ConveneLaterError> {
    if challenge.statement.trim().is_empty() {
        return Err(ConveneLaterError::BlankChallenge);
    }
    let known: BTreeSet<_> = sources.iter().map(|source| source.id).collect();
    let mut seen = BTreeSet::new();
    let mut cited = BTreeMap::new();
    for id in &challenge.cited_sources {
        if !seen.insert(*id) {
            return Err(ConveneLaterError::DuplicateCitedSource(*id));
        }
        if !known.contains(id) {
            return Err(ConveneLaterError::UnknownCitedSource(*id));
        }
        let Some(observation) = failed.get(id) else {
            return Err(ConveneLaterError::CitedSourceHeld(*id));
        };
        cited.insert(*id, observation.clone());
    }
    if cited.is_empty() {
        return Err(ConveneLaterError::NoReproducedFlaw);
    }
    Ok(cited)
}

fn require_proposal(
    original: &ArchitectureDecision,
    proposal: &ArchitectureDecision,
    cited: &BTreeMap<DecisionEvidenceId, String>,
) -> Result<(), ConveneLaterError> {
    if proposal.id == original.id {
        return Err(ConveneLaterError::ProposalReusesId);
    }
    proposal.validate().map_err(ConveneLaterError::Proposal)?;
    if proposal.supersedes != Some(original.id) {
        return Err(ConveneLaterError::ProposalDoesNotSupersede);
    }
    if proposal.root_task_id != original.root_task_id {
        return Err(ConveneLaterError::ProposalScopeMismatch);
    }
    if proposal.chosen == original.chosen {
        return Err(ConveneLaterError::ProposalKeepsChoice);
    }
    for (id, observation) in cited {
        let recorded = proposal
            .sources
            .iter()
            .any(|source| source.claim.trim() == observation);
        if !recorded {
            return Err(ConveneLaterError::ProposalOmitsObservation(*id));
        }
    }
    Ok(())
}

fn affected_tasks(
    original: &ArchitectureDecision,
    tasks: &[TaskCandidate],
) -> Result<Vec<AffectedTask>, ConveneLaterError> {
    let mut roots = BTreeSet::new();
    let mut units = BTreeSet::new();
    for task in tasks {
        match task.work_unit_id {
            None => {
                if !roots.insert(task.root_task_id) {
                    return Err(ConveneLaterError::DuplicateRoot(task.root_task_id));
                }
            }
            Some(unit) => {
                if !units.insert(unit) {
                    return Err(ConveneLaterError::DuplicateWorkUnit(unit));
                }
            }
        }
        let mut cited = BTreeSet::new();
        for decision in &task.cites {
            if !cited.insert(*decision) {
                return Err(ConveneLaterError::DuplicateCitation(*decision));
            }
        }
        if task.work_unit_id.is_none() && !task.depends_on.is_empty() {
            return Err(ConveneLaterError::RootDependsOnUnit(task.root_task_id));
        }
        for dependency in &task.depends_on {
            if Some(*dependency) == task.work_unit_id {
                return Err(ConveneLaterError::SelfDependency(*dependency));
            }
        }
    }
    for task in tasks {
        for dependency in &task.depends_on {
            if !units.contains(dependency) {
                return Err(ConveneLaterError::UnknownDependency(*dependency));
            }
        }
    }

    let mut direct: Vec<Option<AffectedReason>> = tasks
        .iter()
        .map(|task| {
            if task.cites.contains(&original.id) {
                Some(AffectedReason::CitesDecision)
            } else if task.implemented == Some(original.chosen) {
                Some(AffectedReason::ImplementedChoice)
            } else if task.work_unit_id.is_none() && task.root_task_id == original.root_task_id {
                Some(AffectedReason::DecisionRoot)
            } else {
                None
            }
        })
        .collect();
    let positions: BTreeMap<WorkUnitId, usize> = tasks
        .iter()
        .enumerate()
        .filter_map(|(position, task)| task.work_unit_id.map(|id| (id, position)))
        .collect();
    for _ in 0..tasks.len() {
        let mut changed = false;
        for (position, task) in tasks.iter().enumerate() {
            if direct[position].is_some() {
                continue;
            }
            let depends = task.depends_on.iter().any(|id| {
                positions
                    .get(id)
                    .is_some_and(|dependency| direct[*dependency].is_some())
            });
            if depends {
                direct[position] = Some(AffectedReason::DependsOnAffected);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut affected = Vec::new();
    for (task, reason) in tasks.iter().zip(direct) {
        if let Some(reason) = reason {
            affected.push(AffectedTask {
                root_task_id: task.root_task_id,
                work_unit_id: task.work_unit_id,
                reason,
            });
        }
    }
    let root_listed = affected
        .iter()
        .any(|task| task.work_unit_id.is_none() && task.root_task_id == original.root_task_id);
    if !root_listed {
        affected.push(AffectedTask {
            root_task_id: original.root_task_id,
            work_unit_id: None,
            reason: AffectedReason::DecisionRoot,
        });
    }
    affected.sort_by(|left, right| {
        (left.root_task_id, left.work_unit_id).cmp(&(right.root_task_id, right.work_unit_id))
    });
    Ok(affected)
}
