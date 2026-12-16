//! Lead-controlled integration order, conflict-resolution units, and an isolated reviewer.
//!
//! The schedule is a deterministic order over the team dependency graph. Overlapping
//! edit scopes and disagreeing interface contracts become owned resolution units
//! instead of a silent merge. A unit is integrated only after its prerequisites are
//! verified and, for engineer work, [`TeamWorkPlan::check_integration`] accepts the
//! current agreements.
//!
//! The reviewer receives one sealed [`IntegrationBrief`] plus the scoped sources it
//! names. The brief carries the objective, acceptance text, interface contracts,
//! order, and source artifacts. It does not carry worker chat, peer answers, or
//! prior review conclusions. Completion ignores the lead's success flag: every
//! engineer criterion needs locally measured evidence, and the root checks must
//! have been invoked on the integrated revision.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{
    AcceptanceCriterionId, AgentId, ArtifactRef, EvidenceSource, Provenance, Role, RootTaskId,
    SchemaVersion, Sha256Digest, UtcTimestamp, VerificationVerdict, WorkUnit, WorkUnitId,
    digest_payload,
};
use arma_intelligence::{InterfaceAgreement, TeamIntegrationError, TeamWorkPlan, TeamWorkUnit};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Why two units cannot be merged in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    EditScope,
    Interface,
}

/// Paths or interface surfaces the lead refused to merge silently, and the units involved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConflictEvidence {
    pub kind: ConflictKind,
    pub surfaces: Vec<String>,
    pub contributors: Vec<WorkUnitId>,
    pub contributor_keys: Vec<String>,
}

/// Engineer work follows the plan. A conflict-resolution unit was inserted by the lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepKind {
    Engineer,
    ConflictResolution,
}

/// Measurable check attached to one scheduled unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepCriterion {
    pub id: String,
    pub acceptance_id: Option<AcceptanceCriterionId>,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

/// One step in the lead's integration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledStep {
    pub work: WorkUnit,
    pub work_id: WorkUnitId,
    pub key: String,
    pub kind: StepKind,
    pub owner: AgentId,
    pub objective: String,
    pub prerequisites: Vec<WorkUnitId>,
    pub criteria: Vec<StepCriterion>,
    pub conflict: Option<ConflictEvidence>,
}

/// Locally measured acceptance for one criterion. A provider report is not evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasuredAcceptance {
    pub unit: WorkUnitId,
    pub criterion_id: String,
    pub verdict: VerificationVerdict,
    pub evidence: ArtifactRef,
}

/// The lead's own success flag. It is recorded and is not a completion verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeadClaim {
    pub lead: AgentId,
    pub agent_succeeded: bool,
}

/// Root acceptance check the final integrated run must invoke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredCheck {
    pub unit: WorkUnitId,
    pub criterion_id: String,
    pub test_method: String,
}

/// One invocation of a root check against the integrated revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegratedInvocation {
    pub unit: WorkUnitId,
    pub criterion_id: String,
    pub test_method: String,
    pub revision: Sha256Digest,
    pub passed: bool,
}

/// Proof that the root checks ran on one integrated revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegratedTestRecord {
    pub revision: Sha256Digest,
    pub invocations: Vec<IntegratedInvocation>,
    pub passed: bool,
    pub evidence: ArtifactRef,
}

/// Stand-in or real runner. The engine records each call against the revision.
pub trait IntegratedTestRunner {
    fn run_check(&mut self, revision: Sha256Digest, check: &RequiredCheck) -> bool;
}

/// Closed integration. `agent_succeeded` echoes the lead flag and did not decide the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrationRecord {
    pub root_task_id: RootTaskId,
    pub revision: Sha256Digest,
    pub order: Vec<WorkUnitId>,
    pub tests: IntegratedTestRecord,
    pub agent_succeeded: bool,
}

/// Worker chat, peer answers, and earlier review conclusions. Never copied into a brief.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateWorkerHistory {
    pub chats: Vec<String>,
    pub peer_answers: Vec<String>,
    pub prior_conclusions: Vec<String>,
}

/// Scoped source the reviewer may open. Assumptions must appear in `excerpt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedSource {
    pub schema_version: SchemaVersion,
    pub id: String,
    pub path: String,
    pub assumptions: Vec<String>,
    pub excerpt: String,
}

/// Inputs for [`IntegrationRun::compose_brief`]. `private_history` is withheld.
pub struct BriefRequest<'a> {
    pub reviewer: AgentId,
    pub role: Role,
    pub sources: &'a [ScopedSource],
    pub open_questions: &'a [&'a str],
    pub private_history: &'a PrivateWorkerHistory,
    pub base: Option<&'a SealedIntegrationBrief>,
}

/// Content address of one sealed brief.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefVersion {
    pub version: u64,
    pub digest: Sha256Digest,
}

/// Acceptance text carried so the reviewer does not need the workers' notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefCriterion {
    pub work_key: String,
    pub id: String,
    pub acceptance_id: Option<AcceptanceCriterionId>,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

/// Interface terms the isolated reviewer can check without the producing session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefInterface {
    pub surface: String,
    pub contract: String,
    pub verification: String,
    pub producer: AgentId,
    pub consumer: AgentId,
    pub prerequisite: WorkUnitId,
    pub dependent: WorkUnitId,
}

/// One ordered step, including a conflict the lead inserted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BriefStep {
    pub work_id: WorkUnitId,
    pub key: String,
    pub kind: StepKind,
    pub owner: AgentId,
    pub objective: String,
    pub prerequisites: Vec<String>,
    pub conflict: Option<ConflictEvidence>,
}

/// Artifact binding for one scoped source. The body stays outside the brief.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub id: String,
    pub path: String,
    pub artifact: ArtifactRef,
}

/// Self-contained integration view for one reviewer. Private worker history has no field here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationBrief {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub version: u64,
    pub base: Option<BriefVersion>,
    pub reviewer: AgentId,
    pub objective: String,
    pub acceptance: Vec<BriefCriterion>,
    pub interfaces: Vec<BriefInterface>,
    pub order: Vec<BriefStep>,
    pub sources: Vec<SourceRef>,
    pub open_questions: Vec<String>,
}

/// Digest-sealed brief. [`SealedIntegrationBrief::open`] accepts only these bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedIntegrationBrief {
    brief: IntegrationBrief,
    bytes: Vec<u8>,
    id: BriefVersion,
}

/// An interface assumption present in a scoped source and absent from every interface contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnstatedAssumption {
    pub statement: String,
    pub source_id: String,
    pub source_path: String,
}

/// What the isolated reviewer can support from the brief and its scoped sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewFindings {
    pub reviewer: AgentId,
    pub brief: BriefVersion,
    pub unstated_assumptions: Vec<UnstatedAssumption>,
}

#[derive(Debug, Error)]
pub enum IntegrationError {
    #[error("integration objective is blank")]
    BlankObjective,
    #[error("team integration requires exactly one lead")]
    Lead,
    #[error("integration dependency cycle")]
    Cycle,
    #[error("integration key {0} is duplicated")]
    DuplicateKey(String),
    #[error("work unit {0} is not the next integration step")]
    OutOfOrder(WorkUnitId),
    #[error("work unit {0} is outside this integration")]
    UnknownStep(WorkUnitId),
    #[error("work unit {0} has not passed verification")]
    Unverified(WorkUnitId),
    #[error("prerequisite {0} is not yet integrated")]
    PrerequisitePending(WorkUnitId),
    #[error(transparent)]
    Plan(#[from] TeamIntegrationError),
    #[error(
        "lead cannot mark engineer acceptance {criterion} on {unit} done without locally measured verification"
    )]
    IncompleteEngineerAcceptance { unit: WorkUnitId, criterion: String },
    #[error("conflict resolution {unit} has no locally measured verification for {criterion}")]
    UnverifiedResolution { unit: WorkUnitId, criterion: String },
    #[error("only the lead can mark integration done")]
    NotLead,
    #[error("integration order is incomplete")]
    OrderIncomplete,
    #[error("integration order is already complete")]
    OrderComplete,
    #[error("final integrated tests have not run")]
    TestsNotRun,
    #[error("final integrated tests did not pass on the integrated revision")]
    TestsFailed,
    #[error("integrated test record does not cover the root acceptance checks")]
    TestsIncomplete,
    #[error("integration reviewer must hold the reviewer role")]
    ReviewerRole,
    #[error("integration field {0} is incomplete")]
    Incomplete(&'static str),
    #[error("integration brief has an unsupported schema version")]
    Version,
    #[error("integration brief does not match its recorded digest")]
    DigestMismatch,
    #[error("integration brief JSON does not match the supported format")]
    Json(#[from] serde_json::Error),
    #[error("scoped source {0} is not linked from the integration brief")]
    UnscopedSource(String),
    #[error("brief source {0} was not supplied to the reviewer")]
    MissingSource(String),
    #[error("scoped source {0} does not match the brief digest")]
    SourceDigest(String),
    #[error("duplicate scoped source {0}")]
    DuplicateSource(String),
    #[error("integration belongs to a different root task or plan")]
    Scope,
}

/// Lead-owned integration session for one team work plan.
#[derive(Debug)]
pub struct IntegrationRun {
    root_task_id: RootTaskId,
    lead: AgentId,
    objective: String,
    now: UtcTimestamp,
    steps: Vec<ScheduledStep>,
    completed: usize,
    tests: Option<IntegratedTestRecord>,
}

impl IntegrationRun {
    /// Order engineer units and any conflict-resolution units the lead must insert.
    pub fn begin(
        plan: &TeamWorkPlan,
        objective: &str,
        now: UtcTimestamp,
    ) -> Result<Self, IntegrationError> {
        if blank(objective) {
            return Err(IntegrationError::BlankObjective);
        }
        let lead = lead_of(plan)?;
        let steps = schedule(plan, lead, now)?;
        Ok(Self {
            root_task_id: plan.team().root_task_id,
            lead,
            objective: objective.to_owned(),
            now,
            steps,
            completed: 0,
            tests: None,
        })
    }

    pub fn lead(&self) -> AgentId {
        self.lead
    }

    pub fn steps(&self) -> &[ScheduledStep] {
        &self.steps
    }

    /// Integrate the next unit. Engineer units also need current interface agreements.
    pub fn advance(
        &mut self,
        plan: &TeamWorkPlan,
        unit: WorkUnitId,
        verified: &BTreeSet<WorkUnitId>,
        agreements: &[InterfaceAgreement<'_>],
    ) -> Result<(), IntegrationError> {
        self.same_plan(plan)?;
        let Some(step) = self.steps.get(self.completed) else {
            return Err(IntegrationError::OrderComplete);
        };
        if step.work_id != unit {
            return Err(IntegrationError::OutOfOrder(unit));
        }
        let completed: BTreeSet<WorkUnitId> = self
            .steps
            .iter()
            .take(self.completed)
            .map(|done| done.work_id)
            .collect();
        for prerequisite in &step.prerequisites {
            if !completed.contains(prerequisite) {
                return Err(IntegrationError::PrerequisitePending(*prerequisite));
            }
            if !verified.contains(prerequisite) {
                return Err(IntegrationError::Unverified(*prerequisite));
            }
        }
        if !verified.contains(&unit) {
            return Err(IntegrationError::Unverified(unit));
        }
        if step.kind == StepKind::Engineer {
            plan.check_integration(unit, verified, agreements)?;
        }
        self.completed += 1;
        Ok(())
    }

    /// Invoke every engineer acceptance check against `revision` after the order is integrated.
    pub fn run_integrated_tests(
        &mut self,
        revision: Sha256Digest,
        runner: &mut impl IntegratedTestRunner,
    ) -> Result<IntegratedTestRecord, IntegrationError> {
        if self.completed != self.steps.len() {
            return Err(IntegrationError::OrderIncomplete);
        }
        let mut invocations = Vec::new();
        for step in &self.steps {
            if step.kind != StepKind::Engineer {
                continue;
            }
            for criterion in &step.criteria {
                let check = RequiredCheck {
                    unit: step.work_id,
                    criterion_id: criterion.id.clone(),
                    test_method: criterion.test_method.clone(),
                };
                let passed = runner.run_check(revision, &check);
                invocations.push(IntegratedInvocation {
                    unit: check.unit,
                    criterion_id: check.criterion_id,
                    test_method: check.test_method,
                    revision,
                    passed,
                });
            }
        }
        let passed = invocations.iter().all(|invocation| invocation.passed);
        let payload = serde_json::to_vec(&invocations)?;
        let record = IntegratedTestRecord {
            revision,
            passed,
            evidence: ArtifactRef {
                digest: digest_payload(&payload),
                byte_length: payload.len() as u64,
                media_type: "application/vnd.arma.integrated-tests+json".into(),
                provenance: Provenance {
                    source: EvidenceSource::LocallyMeasured,
                    method: "integrated acceptance".into(),
                    observed_at: self.now,
                },
            },
            invocations,
        };
        self.tests = Some(record.clone());
        Ok(record)
    }

    /// Close the integration. The lead flag cannot supply missing engineer evidence or skip tests.
    pub fn mark_done(
        &self,
        plan: &TeamWorkPlan,
        verified: &BTreeSet<WorkUnitId>,
        agreements: &[InterfaceAgreement<'_>],
        evidence: &[MeasuredAcceptance],
        claim: LeadClaim,
    ) -> Result<IntegrationRecord, IntegrationError> {
        self.same_plan(plan)?;
        if claim.lead != self.lead {
            return Err(IntegrationError::NotLead);
        }
        for step in &self.steps {
            for criterion in &step.criteria {
                if measured(evidence, step.work_id, &criterion.id) {
                    continue;
                }
                return Err(match step.kind {
                    StepKind::Engineer => IntegrationError::IncompleteEngineerAcceptance {
                        unit: step.work_id,
                        criterion: criterion.id.clone(),
                    },
                    StepKind::ConflictResolution => IntegrationError::UnverifiedResolution {
                        unit: step.work_id,
                        criterion: criterion.id.clone(),
                    },
                });
            }
        }
        if self.completed != self.steps.len() {
            return Err(IntegrationError::OrderIncomplete);
        }
        for step in &self.steps {
            if !verified.contains(&step.work_id) {
                return Err(IntegrationError::Unverified(step.work_id));
            }
            if step.kind == StepKind::Engineer {
                plan.check_integration(step.work_id, verified, agreements)?;
            }
        }
        let Some(tests) = &self.tests else {
            return Err(IntegrationError::TestsNotRun);
        };
        check_integrated_tests(tests, &self.steps)?;
        Ok(IntegrationRecord {
            root_task_id: self.root_task_id,
            revision: tests.revision,
            order: self.steps.iter().map(|step| step.work_id).collect(),
            tests: tests.clone(),
            agent_succeeded: claim.agent_succeeded,
        })
    }

    /// Seal a reviewer brief. `request.private_history` is not serialized.
    pub fn compose_brief(
        &self,
        plan: &TeamWorkPlan,
        request: BriefRequest<'_>,
    ) -> Result<SealedIntegrationBrief, IntegrationError> {
        self.same_plan(plan)?;
        accept_reviewer(plan, request.reviewer, request.role)?;
        withhold_private_history(request.private_history);
        let (version, base) = next_version(request.base)?;
        if let Some(prior) = request.base
            && (prior.brief.root_task_id != self.root_task_id
                || prior.brief.reviewer != request.reviewer)
        {
            return Err(IntegrationError::Scope);
        }
        let mut sources = Vec::with_capacity(request.sources.len());
        let mut seen = BTreeSet::new();
        for source in request.sources {
            validate_source(source)?;
            if !seen.insert(source.id.as_str()) {
                return Err(IntegrationError::DuplicateSource(source.id.clone()));
            }
            let bytes = serde_json::to_vec(source)?;
            sources.push(SourceRef {
                id: source.id.clone(),
                path: source.path.clone(),
                artifact: ArtifactRef {
                    digest: digest_payload(&bytes),
                    byte_length: bytes.len() as u64,
                    media_type: "application/vnd.arma.scoped-source+json".into(),
                    provenance: Provenance {
                        source: EvidenceSource::LocallyDerived,
                        method: "scoped integration source".into(),
                        observed_at: self.now,
                    },
                },
            });
        }
        let open_questions = request
            .open_questions
            .iter()
            .map(|question| {
                if blank(question) {
                    Err(IntegrationError::Incomplete("open question"))
                } else {
                    Ok((*question).to_owned())
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let brief = IntegrationBrief {
            schema_version: SchemaVersion::V1,
            root_task_id: self.root_task_id,
            version,
            base,
            reviewer: request.reviewer,
            objective: self.objective.clone(),
            acceptance: brief_acceptance(&self.steps),
            interfaces: brief_interfaces(plan),
            order: brief_order(&self.steps),
            sources,
            open_questions,
        };
        brief.seal()
    }

    fn same_plan(&self, plan: &TeamWorkPlan) -> Result<(), IntegrationError> {
        if plan.team().root_task_id != self.root_task_id {
            return Err(IntegrationError::Scope);
        }
        let scheduled: BTreeSet<WorkUnitId> = self
            .steps
            .iter()
            .filter(|step| step.kind == StepKind::Engineer)
            .map(|step| step.work_id)
            .collect();
        let actual: BTreeSet<WorkUnitId> = plan.units().iter().map(|unit| unit.work.id).collect();
        if scheduled != actual {
            Err(IntegrationError::Scope)
        } else {
            Ok(())
        }
    }
}

impl IntegrationBrief {
    pub fn seal(self) -> Result<SealedIntegrationBrief, IntegrationError> {
        self.validate()?;
        let bytes = serde_json::to_vec(&self)?;
        Ok(SealedIntegrationBrief {
            id: BriefVersion {
                version: self.version,
                digest: digest_payload(&bytes),
            },
            bytes,
            brief: self,
        })
    }

    fn validate(&self) -> Result<(), IntegrationError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(IntegrationError::Version);
        }
        match self.base {
            None if self.version == 1 => {}
            Some(base) if base.version.checked_add(1) == Some(self.version) => {}
            _ => return Err(IntegrationError::Version),
        }
        if blank(&self.objective) || self.acceptance.is_empty() || self.order.is_empty() {
            return Err(IntegrationError::Incomplete("brief"));
        }
        for criterion in &self.acceptance {
            if blank(&criterion.id) || blank(&criterion.outcome) || blank(&criterion.test_method) {
                return Err(IntegrationError::Incomplete("acceptance"));
            }
        }
        for interface in &self.interfaces {
            if blank(&interface.surface)
                || blank(&interface.contract)
                || blank(&interface.verification)
            {
                return Err(IntegrationError::Incomplete("interface"));
            }
        }
        for step in &self.order {
            if blank(&step.key) || blank(&step.objective) {
                return Err(IntegrationError::Incomplete("order"));
            }
        }
        for source in &self.sources {
            if blank(&source.id)
                || blank(&source.path)
                || source.artifact.byte_length == 0
                || blank(&source.artifact.media_type)
            {
                return Err(IntegrationError::Incomplete("source"));
            }
        }
        for question in &self.open_questions {
            if blank(question) {
                return Err(IntegrationError::Incomplete("open question"));
            }
        }
        Ok(())
    }
}

impl SealedIntegrationBrief {
    pub fn brief(&self) -> &IntegrationBrief {
        &self.brief
    }

    pub fn id(&self) -> BriefVersion {
        self.id
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Accept only the canonical bytes recorded for this digest.
    pub fn open(bytes: &[u8], digest: Sha256Digest) -> Result<Self, IntegrationError> {
        if digest_payload(bytes) != digest {
            return Err(IntegrationError::DigestMismatch);
        }
        let brief: IntegrationBrief = serde_json::from_slice(bytes)?;
        let sealed = brief.seal()?;
        if sealed.id.digest != digest || sealed.bytes != bytes {
            return Err(IntegrationError::DigestMismatch);
        }
        Ok(sealed)
    }
}

/// Read assumptions that the interface contracts never state.
///
/// Only sources named by the brief are in scope. A statement counts as stated when
/// it appears in an interface surface, contract, or verification string. Worker
/// history is not an input to this function.
pub fn review_brief(
    sealed: &SealedIntegrationBrief,
    sources: &[ScopedSource],
) -> Result<ReviewFindings, IntegrationError> {
    let mut by_id = BTreeMap::new();
    for source in sources {
        validate_source(source)?;
        if by_id.insert(source.id.as_str(), source).is_some() {
            return Err(IntegrationError::DuplicateSource(source.id.clone()));
        }
    }
    let linked: BTreeSet<&str> = sealed
        .brief
        .sources
        .iter()
        .map(|source| source.id.as_str())
        .collect();
    for id in by_id.keys() {
        if !linked.contains(id) {
            return Err(IntegrationError::UnscopedSource((*id).to_owned()));
        }
    }
    let mut unstated = Vec::new();
    for source_ref in &sealed.brief.sources {
        let Some(source) = by_id.get(source_ref.id.as_str()) else {
            return Err(IntegrationError::MissingSource(source_ref.id.clone()));
        };
        let bytes = serde_json::to_vec(*source)?;
        if digest_payload(&bytes) != source_ref.artifact.digest
            || bytes.len() as u64 != source_ref.artifact.byte_length
        {
            return Err(IntegrationError::SourceDigest(source_ref.id.clone()));
        }
        for assumption in &source.assumptions {
            if interface_states(&sealed.brief, assumption) {
                continue;
            }
            unstated.push(UnstatedAssumption {
                statement: assumption.clone(),
                source_id: source.id.clone(),
                source_path: source.path.clone(),
            });
        }
    }
    unstated.sort_by(|left, right| {
        left.source_id
            .cmp(&right.source_id)
            .then(left.statement.cmp(&right.statement))
    });
    Ok(ReviewFindings {
        reviewer: sealed.brief.reviewer,
        brief: sealed.id,
        unstated_assumptions: unstated,
    })
}

fn schedule(
    plan: &TeamWorkPlan,
    lead: AgentId,
    now: UtcTimestamp,
) -> Result<Vec<ScheduledStep>, IntegrationError> {
    let units = plan.units();
    let mut keys = BTreeMap::new();
    let mut edges: BTreeMap<WorkUnitId, BTreeSet<WorkUnitId>> = BTreeMap::new();
    let mut drafts = Vec::with_capacity(units.len());
    for unit in units {
        if keys.insert(unit.work.id, unit.key.clone()).is_some() {
            return Err(IntegrationError::DuplicateKey(unit.key.clone()));
        }
        let prerequisites: BTreeSet<WorkUnitId> = unit
            .dependencies
            .iter()
            .map(|dependency| dependency.task.prerequisite_id)
            .collect();
        edges.insert(unit.work.id, prerequisites.clone());
        drafts.push(draft_engineer(unit, prerequisites));
    }
    for conflict in conflicts(units, &keys)? {
        let key = conflict_key(&conflict);
        if drafts.iter().any(|step| step.key == key) {
            return Err(IntegrationError::DuplicateKey(key));
        }
        let work_id = stable_work_id(plan.team().root_task_id, &key);
        if keys.insert(work_id, key.clone()).is_some() {
            return Err(IntegrationError::DuplicateKey(key));
        }
        let contributors = conflict.contributors.clone();
        drafts.push(draft_resolution(
            plan.team().root_task_id,
            work_id,
            key,
            lead,
            now,
            conflict,
        ));
        for step in &mut drafts {
            if step.kind != StepKind::Engineer || contributors.contains(&step.work_id) {
                continue;
            }
            let depends = contributors
                .iter()
                .any(|contributor| reaches(step.work_id, *contributor, &edges));
            let upstream = contributors
                .iter()
                .any(|contributor| reaches(*contributor, step.work_id, &edges));
            if depends && !upstream {
                step.prerequisites.insert(work_id);
            }
        }
    }
    order_steps(drafts, keys)
}

fn draft_engineer(unit: &TeamWorkUnit, prerequisites: BTreeSet<WorkUnitId>) -> DraftStep {
    DraftStep {
        work: unit.work.clone(),
        work_id: unit.work.id,
        key: unit.key.clone(),
        kind: StepKind::Engineer,
        owner: unit.owner,
        objective: unit.work.objective.clone(),
        prerequisites,
        criteria: unit
            .criteria
            .iter()
            .map(|criterion| StepCriterion {
                id: criterion.id.clone(),
                acceptance_id: Some(criterion.criterion_id),
                outcome: criterion.outcome.clone(),
                test_method: criterion.test_method.clone(),
                evidence: criterion.evidence.clone(),
            })
            .collect(),
        conflict: None,
    }
}

fn draft_resolution(
    root_task_id: RootTaskId,
    work_id: WorkUnitId,
    key: String,
    lead: AgentId,
    now: UtcTimestamp,
    conflict: ConflictEvidence,
) -> DraftStep {
    let surfaces = conflict.surfaces.join(", ");
    let kind = match conflict.kind {
        ConflictKind::EditScope => "edit-scope",
        ConflictKind::Interface => "interface",
    };
    let objective = format!("Resolve the {kind} conflict on {surfaces} without a silent merge");
    let criterion = StepCriterion {
        id: format!("resolve:{key}"),
        acceptance_id: None,
        outcome: objective.clone(),
        test_method: format!("verify {key}"),
        evidence: "Locally measured pass of the conflict-resolution check".into(),
    };
    DraftStep {
        work: WorkUnit {
            id: work_id,
            root_task_id,
            parent_id: None,
            objective: objective.clone(),
            created_at: now,
        },
        work_id,
        key,
        kind: StepKind::ConflictResolution,
        owner: lead,
        objective,
        prerequisites: conflict.contributors.iter().copied().collect(),
        criteria: vec![criterion],
        conflict: Some(conflict),
    }
}

struct DraftStep {
    work: WorkUnit,
    work_id: WorkUnitId,
    key: String,
    kind: StepKind,
    owner: AgentId,
    objective: String,
    prerequisites: BTreeSet<WorkUnitId>,
    criteria: Vec<StepCriterion>,
    conflict: Option<ConflictEvidence>,
}

fn order_steps(
    drafts: Vec<DraftStep>,
    keys: BTreeMap<WorkUnitId, String>,
) -> Result<Vec<ScheduledStep>, IntegrationError> {
    let mut remaining = BTreeMap::new();
    let mut dependents: BTreeMap<WorkUnitId, Vec<WorkUnitId>> = BTreeMap::new();
    let mut stored = BTreeMap::new();
    for draft in drafts {
        for prerequisite in &draft.prerequisites {
            if !keys.contains_key(prerequisite) {
                return Err(IntegrationError::UnknownStep(*prerequisite));
            }
            dependents
                .entry(*prerequisite)
                .or_default()
                .push(draft.work_id);
        }
        remaining.insert(draft.work_id, draft.prerequisites.len());
        stored.insert(draft.work_id, draft);
    }
    let mut ready = BTreeSet::new();
    for (id, count) in &remaining {
        if *count == 0 {
            ready.insert((stored[id].key.clone(), *id));
        }
    }
    let mut ordered_ids = Vec::with_capacity(stored.len());
    while let Some((_, id)) = ready.pop_first() {
        ordered_ids.push(id);
        for dependent in dependents.get(&id).into_iter().flatten() {
            let count = remaining
                .get_mut(dependent)
                .expect("dependent is a scheduled unit");
            *count = count.saturating_sub(1);
            if *count == 0 {
                ready.insert((stored[dependent].key.clone(), *dependent));
            }
        }
    }
    if ordered_ids.len() != stored.len() {
        return Err(IntegrationError::Cycle);
    }
    let mut ordered = Vec::with_capacity(ordered_ids.len());
    for id in ordered_ids {
        let draft = stored.remove(&id).expect("id was scheduled");
        let mut prerequisites: Vec<WorkUnitId> = draft.prerequisites.into_iter().collect();
        prerequisites.sort_by(|left, right| keys[left].cmp(&keys[right]).then(left.cmp(right)));
        ordered.push(ScheduledStep {
            work: draft.work,
            work_id: draft.work_id,
            key: draft.key,
            kind: draft.kind,
            owner: draft.owner,
            objective: draft.objective,
            prerequisites,
            criteria: draft.criteria,
            conflict: draft.conflict,
        });
    }
    Ok(ordered)
}

fn conflicts(
    units: &[TeamWorkUnit],
    keys: &BTreeMap<WorkUnitId, String>,
) -> Result<Vec<ConflictEvidence>, IntegrationError> {
    let mut found = Vec::new();
    found.extend(edit_conflicts(units));
    found.extend(interface_conflicts(units, keys)?);
    found.sort_by_key(conflict_key);
    Ok(found)
}

fn edit_conflicts(units: &[TeamWorkUnit]) -> Vec<ConflictEvidence> {
    let mut found = Vec::new();
    for left in 0..units.len() {
        for right in (left + 1)..units.len() {
            if units[left].owner == units[right].owner {
                continue;
            }
            let mut surfaces = BTreeSet::new();
            for left_path in &units[left].edit_scope {
                for right_path in &units[right].edit_scope {
                    if paths_overlap(left_path, right_path) {
                        surfaces.insert(left_path.clone());
                        surfaces.insert(right_path.clone());
                    }
                }
            }
            if surfaces.is_empty() {
                continue;
            }
            let mut parties = [
                (units[left].key.clone(), units[left].work.id),
                (units[right].key.clone(), units[right].work.id),
            ];
            parties.sort();
            found.push(ConflictEvidence {
                kind: ConflictKind::EditScope,
                surfaces: surfaces.into_iter().collect(),
                contributor_keys: parties.iter().map(|(key, _)| key.clone()).collect(),
                contributors: parties.iter().map(|(_, id)| *id).collect(),
            });
        }
    }
    found
}

fn interface_conflicts(
    units: &[TeamWorkUnit],
    keys: &BTreeMap<WorkUnitId, String>,
) -> Result<Vec<ConflictEvidence>, IntegrationError> {
    struct Sighting {
        producer: WorkUnitId,
        consumer: WorkUnitId,
        contract: String,
        verification: String,
    }
    let mut by_surface: BTreeMap<String, Vec<Sighting>> = BTreeMap::new();
    for unit in units {
        for dependency in &unit.dependencies {
            let Some(interface) = &dependency.interface else {
                continue;
            };
            by_surface
                .entry(interface.spec.surface.clone())
                .or_default()
                .push(Sighting {
                    producer: dependency.task.prerequisite_id,
                    consumer: unit.work.id,
                    contract: interface.spec.contract.clone(),
                    verification: interface.spec.verification.clone(),
                });
        }
    }
    let mut found = Vec::new();
    for (surface, sightings) in by_surface {
        let terms: BTreeSet<(&str, &str)> = sightings
            .iter()
            .map(|sighting| (sighting.contract.as_str(), sighting.verification.as_str()))
            .collect();
        if terms.len() < 2 {
            continue;
        }
        let mut parties = BTreeSet::new();
        for sighting in &sightings {
            parties.insert(sighting.producer);
            parties.insert(sighting.consumer);
        }
        let mut keyed: Vec<(String, WorkUnitId)> = parties
            .into_iter()
            .map(|id| {
                keys.get(&id)
                    .cloned()
                    .map(|key| (key, id))
                    .ok_or(IntegrationError::UnknownStep(id))
            })
            .collect::<Result<_, _>>()?;
        keyed.sort();
        found.push(ConflictEvidence {
            kind: ConflictKind::Interface,
            surfaces: vec![surface],
            contributor_keys: keyed.iter().map(|(key, _)| key.clone()).collect(),
            contributors: keyed.iter().map(|(_, id)| *id).collect(),
        });
    }
    Ok(found)
}

fn conflict_key(conflict: &ConflictEvidence) -> String {
    match conflict.kind {
        ConflictKind::EditScope => {
            format!("conflict:edit:{}", conflict.contributor_keys.join("--"))
        }
        ConflictKind::Interface => format!("conflict:interface:{}", conflict.surfaces.join(",")),
    }
}

fn paths_overlap(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with('/'))
        || right
            .strip_prefix(left)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn reaches(
    from: WorkUnitId,
    target: WorkUnitId,
    edges: &BTreeMap<WorkUnitId, BTreeSet<WorkUnitId>>,
) -> bool {
    let mut stack = vec![from];
    let mut seen = BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        for next in edges.get(&id).into_iter().flatten() {
            if *next == target {
                return true;
            }
            stack.push(*next);
        }
    }
    false
}

fn lead_of(plan: &TeamWorkPlan) -> Result<AgentId, IntegrationError> {
    let leads: Vec<AgentId> = plan
        .team()
        .members
        .iter()
        .filter(|member| member.role == Role::Lead)
        .map(|member| member.agent_id)
        .collect();
    match leads.as_slice() {
        [lead] => Ok(*lead),
        _ => Err(IntegrationError::Lead),
    }
}

fn accept_reviewer(
    plan: &TeamWorkPlan,
    reviewer: AgentId,
    role: Role,
) -> Result<(), IntegrationError> {
    if role != Role::Reviewer {
        return Err(IntegrationError::ReviewerRole);
    }
    if let Some(member) = plan
        .team()
        .members
        .iter()
        .find(|member| member.agent_id == reviewer)
        && member.role != Role::Reviewer
    {
        return Err(IntegrationError::ReviewerRole);
    }
    Ok(())
}

fn withhold_private_history(history: &PrivateWorkerHistory) {
    let PrivateWorkerHistory {
        chats,
        peer_answers,
        prior_conclusions,
    } = history;
    let _withheld = (chats, peer_answers, prior_conclusions);
}

fn next_version(
    base: Option<&SealedIntegrationBrief>,
) -> Result<(u64, Option<BriefVersion>), IntegrationError> {
    match base {
        None => Ok((1, None)),
        Some(prior) => {
            let version = prior
                .id
                .version
                .checked_add(1)
                .ok_or(IntegrationError::Version)?;
            Ok((version, Some(prior.id)))
        }
    }
}

fn validate_source(source: &ScopedSource) -> Result<(), IntegrationError> {
    if source.schema_version != SchemaVersion::V1 {
        return Err(IntegrationError::Version);
    }
    if blank(&source.id) || blank(&source.path) || blank(&source.excerpt) {
        return Err(IntegrationError::Incomplete("source"));
    }
    if source.assumptions.iter().any(blank) {
        return Err(IntegrationError::Incomplete("assumption"));
    }
    for assumption in &source.assumptions {
        if !source.excerpt.contains(assumption.as_str()) {
            return Err(IntegrationError::Incomplete("assumption"));
        }
    }
    Ok(())
}

fn measured(evidence: &[MeasuredAcceptance], unit: WorkUnitId, criterion: &str) -> bool {
    evidence.iter().any(|item| {
        item.unit == unit
            && item.criterion_id == criterion
            && item.verdict == VerificationVerdict::Passed
            && item.evidence.provenance.source == EvidenceSource::LocallyMeasured
            && item.evidence.byte_length > 0
            && !blank(&item.evidence.media_type)
    })
}

fn check_integrated_tests(
    tests: &IntegratedTestRecord,
    steps: &[ScheduledStep],
) -> Result<(), IntegrationError> {
    let required: Vec<&StepCriterion> = steps
        .iter()
        .filter(|step| step.kind == StepKind::Engineer)
        .flat_map(|step| step.criteria.iter())
        .collect();
    if tests.invocations.len() != required.len() {
        return Err(IntegrationError::TestsIncomplete);
    }
    for (invocation, (step, criterion)) in tests.invocations.iter().zip(engineer_criteria(steps)) {
        if invocation.unit != step.work_id
            || invocation.criterion_id != criterion.id
            || invocation.test_method != criterion.test_method
            || invocation.revision != tests.revision
        {
            return Err(IntegrationError::TestsIncomplete);
        }
    }
    let payload = serde_json::to_vec(&tests.invocations)?;
    let bound = tests.evidence.provenance.source == EvidenceSource::LocallyMeasured
        && tests.evidence.digest == digest_payload(&payload)
        && tests.evidence.byte_length == payload.len() as u64
        && !blank(&tests.evidence.media_type);
    if !tests.passed
        || !bound
        || tests
            .invocations
            .iter()
            .any(|invocation| !invocation.passed)
    {
        return Err(IntegrationError::TestsFailed);
    }
    Ok(())
}

fn engineer_criteria(
    steps: &[ScheduledStep],
) -> impl Iterator<Item = (&ScheduledStep, &StepCriterion)> {
    steps
        .iter()
        .filter(|step| step.kind == StepKind::Engineer)
        .flat_map(|step| step.criteria.iter().map(move |criterion| (step, criterion)))
}

fn brief_acceptance(steps: &[ScheduledStep]) -> Vec<BriefCriterion> {
    steps
        .iter()
        .flat_map(|step| {
            step.criteria.iter().map(|criterion| BriefCriterion {
                work_key: step.key.clone(),
                id: criterion.id.clone(),
                acceptance_id: criterion.acceptance_id,
                outcome: criterion.outcome.clone(),
                test_method: criterion.test_method.clone(),
                evidence: criterion.evidence.clone(),
            })
        })
        .collect()
}

fn brief_interfaces(plan: &TeamWorkPlan) -> Vec<BriefInterface> {
    let mut interfaces = Vec::new();
    for unit in plan.units() {
        for dependency in &unit.dependencies {
            let Some(interface) = &dependency.interface else {
                continue;
            };
            interfaces.push(BriefInterface {
                surface: interface.spec.surface.clone(),
                contract: interface.spec.contract.clone(),
                verification: interface.spec.verification.clone(),
                producer: interface.producer,
                consumer: interface.consumer,
                prerequisite: dependency.task.prerequisite_id,
                dependent: unit.work.id,
            });
        }
    }
    interfaces.sort_by(|left, right| {
        left.surface
            .cmp(&right.surface)
            .then(left.contract.cmp(&right.contract))
            .then(left.producer.cmp(&right.producer))
            .then(left.consumer.cmp(&right.consumer))
            .then(left.prerequisite.cmp(&right.prerequisite))
    });
    interfaces
}

fn brief_order(steps: &[ScheduledStep]) -> Vec<BriefStep> {
    let keys: BTreeMap<WorkUnitId, String> = steps
        .iter()
        .map(|step| (step.work_id, step.key.clone()))
        .collect();
    steps
        .iter()
        .map(|step| BriefStep {
            work_id: step.work_id,
            key: step.key.clone(),
            kind: step.kind,
            owner: step.owner,
            objective: step.objective.clone(),
            prerequisites: step
                .prerequisites
                .iter()
                .map(|id| keys[id].clone())
                .collect(),
            conflict: step.conflict.clone(),
        })
        .collect()
}

fn interface_states(brief: &IntegrationBrief, assumption: &str) -> bool {
    brief.interfaces.iter().any(|interface| {
        interface.surface.contains(assumption)
            || interface.contract.contains(assumption)
            || interface.verification.contains(assumption)
    })
}

fn blank(value: impl AsRef<str>) -> bool {
    value.as_ref().trim().is_empty()
}

fn stable_work_id(root: RootTaskId, key: &str) -> WorkUnitId {
    let mut hasher = Sha256::new();
    hasher.update(b"team-integration/work");
    hasher.update([0]);
    hasher.update(root.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format_uuid(&bytes).parse().expect("stable work unit id")
}

fn format_uuid(bytes: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
