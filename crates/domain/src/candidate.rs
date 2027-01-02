//! Competitive candidate mode.
//!
//! [`CompetitiveRace`] opens on a validated
//! [`SwarmPlanKind::CompetitiveCandidateRace`] and the agents a
//! [`crate::SwarmCoordinator`] has already spawned. It does not edit the plan,
//! the bus log, the blackboard, the coordinator, the partition graph, or a
//! findings aggregate.
//!
//! Every candidate receives a byte-identical copy of one baseline snapshot and
//! one shared contract. The copies live under the coordinator workspace key
//! `workspaces/{node}/{slot}/{attempt}`. Transcripts, artifacts, and workspace
//! bytes stay private to that attempt. The only shared surface is the
//! evaluation-harness contract.
//!
//! A comparison budget is split across candidates the same way seat budgets
//! are: earlier slots receive the remainder. One candidate cannot spend
//! another's slice. Charging an evaluation records that candidate's workspace
//! digest, artifact manifest, and the shared contract digest. It does not
//! record another candidate's bytes, and it does not select a winner.
//! [`crate::IndependentEvaluator`] scores those sealed inputs. It does not
//! write a selection back into a workspace.
//!
//! Collaborative findings are not an input. A patch, transcript note, or
//! path that names another candidate's workspace, attempt, agent, or artifact
//! is rejected and is not stored.

use std::collections::{BTreeMap, HashSet};

use thiserror::Error;

use crate::{
    AgentBus, AgentBusError, AgentCapability, AgentId, AttemptId, CapabilityLease, ProjectId,
    RootTaskId, Sha256Digest, SpawnedAgent, StrategyNodeId, SwarmPlan, SwarmPlanError,
    SwarmPlanKind, UtcTimestamp, digest_payload,
};

/// One file in the baseline every candidate starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Equivalent snapshot copied into each candidate workspace at open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineSnapshot {
    pub files: Vec<SnapshotFile>,
}

/// Shared acceptance contract. Candidates can read it and cannot revise it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaceContract {
    pub acceptance: String,
}

/// Race-level ceiling for comparison charges, split across candidates.
///
/// This bound is local to the race. It is not a nested reservation on the
/// coordinator ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComparisonBudget {
    pub tokens: u64,
    pub spend_pico_usd: u64,
    /// Evaluation charges the race may record.
    pub evaluations: u32,
}

/// One candidate's remaining comparison allowance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComparisonSlice {
    pub tokens: u64,
    pub spend_pico_usd: u64,
    pub evaluations: u32,
}

/// Spend requested for one sealed evaluation.
///
/// Both quantities must be positive, so a charge cannot bypass either ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComparisonCharge {
    pub tokens: u64,
    pub spend_pico_usd: u64,
}

impl From<ComparisonCharge> for crate::TokenSpend {
    fn from(value: ComparisonCharge) -> Self {
        Self {
            tokens: value.tokens,
            spend_pico_usd: crate::PicoUsd::new(value.spend_pico_usd),
        }
    }
}

impl From<crate::TokenSpend> for ComparisonCharge {
    fn from(value: crate::TokenSpend) -> Self {
        Self {
            tokens: value.tokens,
            spend_pico_usd: value.spend_pico_usd.get(),
        }
    }
}

/// Which comparison ceiling a charge or an open failed against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComparisonDimension {
    Tokens,
    SpendPicoUsd,
    Evaluations,
}

impl std::fmt::Display for ComparisonDimension {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Tokens => "token",
            Self::SpendPicoUsd => "spend",
            Self::Evaluations => "evaluation",
        })
    }
}

/// Full-file replacement against the candidate's own workspace bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePatch {
    pub path: String,
    /// Bytes currently stored at `path`. Empty when the path is new.
    pub base: Vec<u8>,
    pub bytes: Vec<u8>,
}

/// Private artifact produced by one accepted patch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateArtifact {
    pub slot: u32,
    pub attempt_id: AttemptId,
    pub path: String,
    pub digest: Sha256Digest,
    pub byte_length: u64,
}

/// What one candidate can see. Another candidate's transcript, artifacts, and
/// workspace bytes are absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateContext {
    pub slot: u32,
    pub attempt_id: AttemptId,
    pub workspace_key: String,
    /// Digest of the snapshot every candidate started from.
    pub baseline_digest: Sha256Digest,
    /// Digest of this candidate's workspace after private patches.
    pub workspace_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub acceptance: String,
    pub transcript: Vec<String>,
    pub artifacts: Vec<CandidateArtifact>,
    pub comparison_remaining: ComparisonSlice,
}

/// Coordinator request to seal one candidate's comparison input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationRequest {
    pub slot: u32,
    pub charge: ComparisonCharge,
    pub claimed_workspace: Sha256Digest,
}

/// Sealed comparison input. Scoring and selection are left to the evaluator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationInput {
    pub slot: u32,
    pub attempt_id: AttemptId,
    pub workspace_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub artifacts: Vec<CandidateArtifact>,
    pub tokens: u64,
    pub spend_pico_usd: u64,
}

/// Detached file map for one slot.
///
/// [`CompetitiveRace::read_slot`] returns this copy to the evaluator. The
/// read does not append a transcript note, record an artifact, or insert
/// these bytes into any candidate workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotSnapshot {
    pub slot: u32,
    pub attempt_id: AttemptId,
    pub workspace_digest: Sha256Digest,
    pub contract_digest: Sha256Digest,
    pub files: BTreeMap<String, Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CandidateError {
    #[error(transparent)]
    Bus(#[from] AgentBusError),
    #[error(transparent)]
    Plan(#[from] SwarmPlanError),
    #[error("swarm plan kind {kind} is not a competitive candidate race")]
    NotCompetitive { kind: SwarmPlanKind },
    #[error("competitive race expects {expected} agents and received {actual}")]
    FieldMismatch { expected: u32, actual: usize },
    #[error("competitive race field count overflowed")]
    FieldOverflow,
    #[error("agent slot {0} is assigned more than once")]
    DuplicateSlot(u32),
    #[error("attempt {0} is assigned more than once")]
    DuplicateAttempt(AttemptId),
    #[error("agent {0} is assigned more than once")]
    DuplicateAgent(AgentId),
    #[error("agent slot {slot} has no isolated workspace")]
    MissingWorkspace { slot: u32 },
    #[error("spawned agent slot {slot} does not match its workspace or lease")]
    SeatMismatch { slot: u32 },
    #[error("agent slot {slot} workspace key does not match the coordinator key")]
    WorkspaceKeyMismatch { slot: u32 },
    #[error("workspace key for slot {slot} overlaps slot {other}")]
    WorkspacePrefix { slot: u32, other: u32 },
    #[error("agent slot {slot} is outside the race field")]
    SlotOutOfRange { slot: u32 },
    #[error("candidate is outside this race")]
    ScopeMismatch,
    #[error("baseline snapshot repeats path {path}")]
    DuplicatePath { path: String },
    #[error("path escapes the candidate workspace")]
    PathEscape,
    #[error("race contract is empty")]
    EmptyContract,
    #[error("baseline snapshot names candidate slot {slot}")]
    ContaminatedBaseline { slot: u32 },
    #[error("race contract names candidate slot {slot}")]
    ContaminatedContract { slot: u32 },
    #[error("comparison budget is below one {dimension} per candidate")]
    ComparisonBudgetTooSmall { dimension: ComparisonDimension },
    #[error("comparison {dimension} slice for slot {slot} exceeds that agent's assignment")]
    ComparisonExceedsSeat {
        slot: u32,
        dimension: ComparisonDimension,
    },
    #[error("attempt {0} is not a candidate in this race")]
    UnknownAttempt(AttemptId),
    #[error("unknown candidate slot {0}")]
    UnknownSlot(u32),
    #[error("a candidate cannot charge a comparison")]
    CandidateCannotCompare,
    #[error("candidate {slot} material names another candidate")]
    ForeignMaterial { slot: u32 },
    #[error("evaluation for slot {slot} does not match that candidate's workspace")]
    ForeignWorkspace { slot: u32 },
    #[error("patch for slot {slot} does not apply to {path}")]
    StaleBase { slot: u32, path: String },
    #[error("workspace path {path} is absent")]
    MissingPath { path: String },
    #[error("transcript note is empty")]
    EmptyTranscript,
    #[error("comparison charge must spend tokens and pico-usd")]
    EmptyCharge,
    #[error("comparison for slot {slot} exceeds the {dimension} budget")]
    BudgetExhausted {
        slot: u32,
        dimension: ComparisonDimension,
    },
    #[error("race clock moved backward")]
    BackwardClock,
}

#[derive(Debug)]
struct Seat {
    slot: u32,
    attempt_id: AttemptId,
    agent_id: AgentId,
    workspace_key: String,
    assignment_tokens: u64,
    assignment_spend: u64,
    project_id: ProjectId,
}

#[derive(Debug)]
struct Candidate {
    slot: u32,
    attempt_id: AttemptId,
    agent_id: AgentId,
    workspace_key: String,
    files: BTreeMap<String, Vec<u8>>,
    transcript: Vec<String>,
    artifacts: Vec<CandidateArtifact>,
    evaluations: Vec<EvaluationInput>,
    comparison: ComparisonSlice,
}

/// Isolated candidate race over one shared contract and private snapshots.
#[derive(Debug)]
pub struct CompetitiveRace {
    project_id: ProjectId,
    root_task_id: RootTaskId,
    node_id: StrategyNodeId,
    baseline_digest: Sha256Digest,
    acceptance: String,
    contract_digest: Sha256Digest,
    candidates: BTreeMap<u32, Candidate>,
    last_now: Option<UtcTimestamp>,
}

impl CompetitiveRace {
    /// Copy one snapshot and one contract into each spawned candidate.
    ///
    /// `spawned` must be the full field: one live agent for every slot the
    /// plan declared, each with the coordinator workspace key. Lower slot
    /// numbers receive the comparison-budget remainder.
    pub fn open(
        plan: &SwarmPlan,
        spawned: &[SpawnedAgent],
        baseline: BaselineSnapshot,
        contract: RaceContract,
        budget: ComparisonBudget,
    ) -> Result<Self, CandidateError> {
        plan.validate()?;
        if plan.kind != SwarmPlanKind::CompetitiveCandidateRace {
            return Err(CandidateError::NotCompetitive { kind: plan.kind });
        }
        let seats = prepare_seats(plan, spawned)?;
        let files = normalize_files(&baseline.files)?;
        reject_named_material(&files, &seats)?;
        let contract_digest = accept_contract(&contract, &seats)?;
        let slices = assign_slices(&budget, &seats)?;
        let baseline_digest = workspace_digest(&files);
        let Some(first) = seats.first() else {
            return Err(CandidateError::FieldMismatch {
                expected: plan.agent_count.get(),
                actual: 0,
            });
        };
        let mut candidates = BTreeMap::new();
        for (seat, comparison) in seats.iter().zip(slices) {
            candidates.insert(
                seat.slot,
                Candidate {
                    slot: seat.slot,
                    attempt_id: seat.attempt_id,
                    agent_id: seat.agent_id,
                    workspace_key: seat.workspace_key.clone(),
                    files: files.clone(),
                    transcript: Vec::new(),
                    artifacts: Vec::new(),
                    evaluations: Vec::new(),
                    comparison,
                },
            );
        }
        Ok(Self {
            project_id: first.project_id,
            root_task_id: plan.root_task_id,
            node_id: plan.node_id,
            baseline_digest,
            acceptance: contract.acceptance,
            contract_digest,
            candidates,
            last_now: None,
        })
    }

    pub fn baseline_digest(&self) -> Sha256Digest {
        self.baseline_digest
    }

    pub fn contract_digest(&self) -> Sha256Digest {
        self.contract_digest
    }

    pub fn acceptance(&self) -> &str {
        &self.acceptance
    }

    /// Private context for the worker lease. The coordinator lease is not a
    /// candidate and cannot read this view.
    pub fn context(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<CandidateContext, CandidateError> {
        let slot = self.worker_slot(bus, lease, now, AgentCapability::Read)?;
        Ok(self.view(slot))
    }

    /// Bytes at one relative path in the worker's own workspace.
    pub fn read_file(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        path: &str,
    ) -> Result<Vec<u8>, CandidateError> {
        let slot = self.worker_slot(bus, lease, now, AgentCapability::Read)?;
        let path = normalize_path(path)?;
        if self.names_other(slot, path.as_bytes()) {
            return Err(CandidateError::ForeignMaterial { slot });
        }
        let candidate = self
            .candidates
            .get(&slot)
            .ok_or(CandidateError::UnknownSlot(slot))?;
        candidate
            .files
            .get(&path)
            .cloned()
            .ok_or(CandidateError::MissingPath { path })
    }

    /// Apply a patch to the worker's snapshot. Identical path and bytes replay
    /// the original artifact. The base must match this workspace, not another
    /// candidate's file.
    pub fn submit_patch(
        &mut self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        patch: CandidatePatch,
    ) -> Result<CandidateArtifact, CandidateError> {
        let slot = self.worker_slot(bus, lease, now, AgentCapability::Send)?;
        let path = normalize_path(&patch.path)?;
        if self.names_other(slot, path.as_bytes())
            || self.names_other(slot, &patch.base)
            || self.names_other(slot, &patch.bytes)
        {
            return Err(CandidateError::ForeignMaterial { slot });
        }
        self.ensure_clock(now)?;
        let digest = digest_payload(&patch.bytes);
        let replay = {
            let candidate = self
                .candidates
                .get(&slot)
                .ok_or(CandidateError::UnknownSlot(slot))?;
            replay_artifact(candidate, &path, digest, &patch.bytes)
        };
        if let Some(existing) = replay {
            self.last_now = Some(now);
            return Ok(existing);
        }
        let artifact = {
            let candidate = self
                .candidates
                .get_mut(&slot)
                .ok_or(CandidateError::UnknownSlot(slot))?;
            let current = candidate.files.get(&path).map(Vec::as_slice).unwrap_or(b"");
            if current != patch.base.as_slice() {
                return Err(CandidateError::StaleBase { slot, path });
            }
            let byte_length = patch.bytes.len() as u64;
            candidate.files.insert(path.clone(), patch.bytes);
            let artifact = CandidateArtifact {
                slot,
                attempt_id: candidate.attempt_id,
                path,
                digest,
                byte_length,
            };
            candidate.artifacts.push(artifact.clone());
            artifact
        };
        self.last_now = Some(now);
        Ok(artifact)
    }

    /// Append a private note. The same note as the latest entry replays.
    pub fn append_transcript(
        &mut self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        note: &str,
    ) -> Result<(), CandidateError> {
        let slot = self.worker_slot(bus, lease, now, AgentCapability::Send)?;
        if note.is_empty() {
            return Err(CandidateError::EmptyTranscript);
        }
        if self.names_other(slot, note.as_bytes()) {
            return Err(CandidateError::ForeignMaterial { slot });
        }
        self.ensure_clock(now)?;
        let replay = self
            .candidates
            .get(&slot)
            .ok_or(CandidateError::UnknownSlot(slot))?
            .transcript
            .last()
            .is_some_and(|existing| existing == note);
        if !replay {
            self.candidates
                .get_mut(&slot)
                .ok_or(CandidateError::UnknownSlot(slot))?
                .transcript
                .push(note.to_string());
        }
        self.last_now = Some(now);
        Ok(())
    }

    /// Seal one candidate's workspace against the shared contract.
    ///
    /// Requires the coordinator lease. The claimed digest must be this slot's
    /// current workspace digest. A foreign digest is rejected and does not
    /// spend the slice. The recorded input is not a selection.
    pub fn charge_evaluation(
        &mut self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        request: EvaluationRequest,
    ) -> Result<EvaluationInput, CandidateError> {
        self.authorize_coordinator(bus, lease, now)?;
        let slot = request.slot;
        let (workspace_digest, attempt_id, contract_digest) = {
            let candidate = self
                .candidates
                .get(&slot)
                .ok_or(CandidateError::UnknownSlot(slot))?;
            (
                workspace_digest(&candidate.files),
                candidate.attempt_id,
                self.contract_digest,
            )
        };
        if workspace_digest != request.claimed_workspace {
            return Err(CandidateError::ForeignWorkspace { slot });
        }
        if request.charge.tokens == 0 {
            return Err(CandidateError::EmptyCharge);
        }
        self.ensure_clock(now)?;
        let input = {
            let candidate = self
                .candidates
                .get_mut(&slot)
                .ok_or(CandidateError::UnknownSlot(slot))?;
            if candidate.comparison.evaluations == 0 {
                return Err(CandidateError::BudgetExhausted {
                    slot,
                    dimension: ComparisonDimension::Evaluations,
                });
            }
            if request.charge.tokens > candidate.comparison.tokens {
                return Err(CandidateError::BudgetExhausted {
                    slot,
                    dimension: ComparisonDimension::Tokens,
                });
            }
            if request.charge.spend_pico_usd > candidate.comparison.spend_pico_usd {
                return Err(CandidateError::BudgetExhausted {
                    slot,
                    dimension: ComparisonDimension::SpendPicoUsd,
                });
            }
            candidate.comparison.tokens -= request.charge.tokens;
            candidate.comparison.spend_pico_usd -= request.charge.spend_pico_usd;
            candidate.comparison.evaluations -= 1;
            let input = EvaluationInput {
                slot,
                attempt_id,
                workspace_digest,
                contract_digest,
                artifacts: candidate.artifacts.clone(),
                tokens: request.charge.tokens,
                spend_pico_usd: request.charge.spend_pico_usd,
            };
            candidate.evaluations.push(input.clone());
            input
        };
        self.last_now = Some(now);
        Ok(input)
    }

    /// Sealed inputs for one slot. Requires the coordinator lease.
    pub fn evaluations(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        slot: u32,
    ) -> Result<Vec<EvaluationInput>, CandidateError> {
        self.authorize_coordinator(bus, lease, now)?;
        let candidate = self
            .candidates
            .get(&slot)
            .ok_or(CandidateError::UnknownSlot(slot))?;
        Ok(candidate.evaluations.clone())
    }

    /// Slot indexes in ascending order. This list has no workspace bytes.
    pub fn slots(&self) -> Vec<u32> {
        self.candidates.keys().copied().collect()
    }

    /// Copy one slot's files for the evaluator.
    ///
    /// Requires the coordinator lease. A worker lease cannot read a slot
    /// through this path, including its own. The returned map is not written
    /// into this slot or any other slot.
    pub fn read_slot(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        slot: u32,
    ) -> Result<SlotSnapshot, CandidateError> {
        self.authorize_coordinator(bus, lease, now)?;
        let candidate = self
            .candidates
            .get(&slot)
            .ok_or(CandidateError::UnknownSlot(slot))?;
        Ok(SlotSnapshot {
            slot,
            attempt_id: candidate.attempt_id,
            workspace_digest: workspace_digest(&candidate.files),
            contract_digest: self.contract_digest,
            files: candidate.files.clone(),
        })
    }

    fn worker_slot(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
        capability: AgentCapability,
    ) -> Result<u32, CandidateError> {
        let identity = bus.authorize_capability(lease, now, capability)?;
        self.ensure_scope(&identity)?;
        self.slot_of(identity.attempt_id)
    }

    fn authorize_coordinator(
        &self,
        bus: &AgentBus,
        lease: &CapabilityLease,
        now: UtcTimestamp,
    ) -> Result<(), CandidateError> {
        let identity = bus.authorize_capability(lease, now, AgentCapability::Act)?;
        self.ensure_scope(&identity)?;
        if self.candidates.values().any(|candidate| {
            candidate.attempt_id == identity.attempt_id || candidate.agent_id == identity.id
        }) {
            return Err(CandidateError::CandidateCannotCompare);
        }
        Ok(())
    }

    fn ensure_scope(&self, identity: &crate::AgentIdentity) -> Result<(), CandidateError> {
        if identity.project_id != self.project_id
            || identity.root_task_id != self.root_task_id
            || identity.node_id != self.node_id
        {
            return Err(CandidateError::ScopeMismatch);
        }
        Ok(())
    }

    fn slot_of(&self, attempt: AttemptId) -> Result<u32, CandidateError> {
        self.candidates
            .values()
            .find(|candidate| candidate.attempt_id == attempt)
            .map(|candidate| candidate.slot)
            .ok_or(CandidateError::UnknownAttempt(attempt))
    }

    fn ensure_clock(&self, now: UtcTimestamp) -> Result<(), CandidateError> {
        if self.last_now.is_some_and(|previous| now < previous) {
            return Err(CandidateError::BackwardClock);
        }
        Ok(())
    }

    fn names_other(&self, slot: u32, bytes: &[u8]) -> bool {
        self.candidates
            .values()
            .any(|candidate| candidate.slot != slot && candidate_named(candidate, bytes))
    }

    fn view(&self, slot: u32) -> CandidateContext {
        let candidate = self
            .candidates
            .get(&slot)
            .expect("worker slot is a candidate");
        CandidateContext {
            slot,
            attempt_id: candidate.attempt_id,
            workspace_key: candidate.workspace_key.clone(),
            baseline_digest: self.baseline_digest,
            workspace_digest: workspace_digest(&candidate.files),
            contract_digest: self.contract_digest,
            acceptance: self.acceptance.clone(),
            transcript: candidate.transcript.clone(),
            artifacts: candidate.artifacts.clone(),
            comparison_remaining: candidate.comparison,
        }
    }
}

fn replay_artifact(
    candidate: &Candidate,
    path: &str,
    digest: Sha256Digest,
    bytes: &[u8],
) -> Option<CandidateArtifact> {
    let current = candidate.files.get(path).map(Vec::as_slice).unwrap_or(b"");
    if current != bytes {
        return None;
    }
    candidate
        .artifacts
        .iter()
        .find(|artifact| artifact.path == path && artifact.digest == digest)
        .cloned()
}

fn candidate_named(candidate: &Candidate, bytes: &[u8]) -> bool {
    if contains(bytes, candidate.workspace_key.as_bytes())
        || contains(bytes, candidate.attempt_id.to_string().as_bytes())
        || contains(bytes, candidate.agent_id.to_string().as_bytes())
    {
        return true;
    }
    candidate.artifacts.iter().any(|artifact| {
        contains(bytes, &artifact.digest.0)
            || contains(bytes, hex_digest(artifact.digest).as_bytes())
    })
}

fn prepare_seats(plan: &SwarmPlan, spawned: &[SpawnedAgent]) -> Result<Vec<Seat>, CandidateError> {
    let expected = plan.agent_count.get();
    let count = usize::try_from(expected).map_err(|_| CandidateError::FieldOverflow)?;
    if spawned.len() != count {
        return Err(CandidateError::FieldMismatch {
            expected,
            actual: spawned.len(),
        });
    }
    let mut seats = Vec::with_capacity(spawned.len());
    let mut slots = HashSet::new();
    let mut attempts = HashSet::new();
    let mut agents = HashSet::new();
    let mut project_id = None;
    for agent in spawned {
        seats.push(seat_from_spawned(
            plan,
            agent,
            expected,
            &mut slots,
            &mut attempts,
            &mut agents,
            &mut project_id,
        )?);
    }
    seats.sort_by_key(|seat| seat.slot);
    for (index, seat) in seats.iter().enumerate() {
        for other in seats.iter().skip(index + 1) {
            if key_overlaps(&seat.workspace_key, &other.workspace_key) {
                return Err(CandidateError::WorkspacePrefix {
                    slot: seat.slot,
                    other: other.slot,
                });
            }
        }
    }
    Ok(seats)
}

fn seat_from_spawned(
    plan: &SwarmPlan,
    agent: &SpawnedAgent,
    expected: u32,
    slots: &mut HashSet<u32>,
    attempts: &mut HashSet<AttemptId>,
    agents: &mut HashSet<AgentId>,
    project_id: &mut Option<ProjectId>,
) -> Result<Seat, CandidateError> {
    if agent.identity.root_task_id != plan.root_task_id || agent.identity.node_id != plan.node_id {
        return Err(CandidateError::ScopeMismatch);
    }
    if let Some(project) = *project_id
        && agent.identity.project_id != project
    {
        return Err(CandidateError::ScopeMismatch);
    }
    *project_id = Some(agent.identity.project_id);
    if agent.slot >= expected {
        return Err(CandidateError::SlotOutOfRange { slot: agent.slot });
    }
    if !slots.insert(agent.slot) {
        return Err(CandidateError::DuplicateSlot(agent.slot));
    }
    if !attempts.insert(agent.identity.attempt_id) {
        return Err(CandidateError::DuplicateAttempt(agent.identity.attempt_id));
    }
    if !agents.insert(agent.identity.id) {
        return Err(CandidateError::DuplicateAgent(agent.identity.id));
    }
    let Some(workspace) = &agent.workspace else {
        return Err(CandidateError::MissingWorkspace { slot: agent.slot });
    };
    if workspace.slot != agent.slot
        || workspace.attempt_id != agent.identity.attempt_id
        || agent.lease.attempt_id != agent.identity.attempt_id
        || agent.lease.agent_id != agent.identity.id
        || agent.lease.root_task_id != plan.root_task_id
        || agent.lease.node_id != plan.node_id
    {
        return Err(CandidateError::SeatMismatch { slot: agent.slot });
    }
    let key = workspace_key(plan.node_id, agent.slot, agent.identity.attempt_id);
    if workspace.key != key {
        return Err(CandidateError::WorkspaceKeyMismatch { slot: agent.slot });
    }
    Ok(Seat {
        slot: agent.slot,
        attempt_id: agent.identity.attempt_id,
        agent_id: agent.identity.id,
        workspace_key: key,
        assignment_tokens: agent.assignment.budget.tokens,
        assignment_spend: agent.assignment.budget.spend_pico_usd,
        project_id: agent.identity.project_id,
    })
}

pub(crate) fn normalize_files(
    files: &[SnapshotFile],
) -> Result<BTreeMap<String, Vec<u8>>, CandidateError> {
    let mut normalized = BTreeMap::new();
    for file in files {
        let path = normalize_path(&file.path)?;
        if normalized
            .insert(path.clone(), file.bytes.clone())
            .is_some()
        {
            return Err(CandidateError::DuplicatePath { path });
        }
    }
    Ok(normalized)
}

fn reject_named_material(
    files: &BTreeMap<String, Vec<u8>>,
    seats: &[Seat],
) -> Result<(), CandidateError> {
    for (path, bytes) in files {
        if let Some(slot) = seat_named(seats, path.as_bytes()) {
            return Err(CandidateError::ContaminatedBaseline { slot });
        }
        if let Some(slot) = seat_named(seats, bytes) {
            return Err(CandidateError::ContaminatedBaseline { slot });
        }
    }
    Ok(())
}

fn accept_contract(
    contract: &RaceContract,
    seats: &[Seat],
) -> Result<Sha256Digest, CandidateError> {
    if contract.acceptance.is_empty() {
        return Err(CandidateError::EmptyContract);
    }
    if let Some(slot) = seat_named(seats, contract.acceptance.as_bytes()) {
        return Err(CandidateError::ContaminatedContract { slot });
    }
    Ok(digest_payload(contract.acceptance.as_bytes()))
}

fn assign_slices(
    budget: &ComparisonBudget,
    seats: &[Seat],
) -> Result<Vec<ComparisonSlice>, CandidateError> {
    let count = u32::try_from(seats.len()).map_err(|_| CandidateError::FieldOverflow)?;
    let count_u64 = u64::from(count);
    if budget.tokens < count_u64 {
        return Err(CandidateError::ComparisonBudgetTooSmall {
            dimension: ComparisonDimension::Tokens,
        });
    }
    if budget.spend_pico_usd > 0 && budget.spend_pico_usd < count_u64 {
        return Err(CandidateError::ComparisonBudgetTooSmall {
            dimension: ComparisonDimension::SpendPicoUsd,
        });
    }
    if budget.evaluations < count {
        return Err(CandidateError::ComparisonBudgetTooSmall {
            dimension: ComparisonDimension::Evaluations,
        });
    }
    let tokens = split_even(budget.tokens, count);
    let spend = split_even(budget.spend_pico_usd, count);
    let evaluations = split_even_u32(budget.evaluations, count);
    let mut slices = Vec::with_capacity(seats.len());
    for (index, seat) in seats.iter().enumerate() {
        if tokens[index] > seat.assignment_tokens {
            return Err(CandidateError::ComparisonExceedsSeat {
                slot: seat.slot,
                dimension: ComparisonDimension::Tokens,
            });
        }
        if spend[index] > seat.assignment_spend {
            return Err(CandidateError::ComparisonExceedsSeat {
                slot: seat.slot,
                dimension: ComparisonDimension::SpendPicoUsd,
            });
        }
        slices.push(ComparisonSlice {
            tokens: tokens[index],
            spend_pico_usd: spend[index],
            evaluations: evaluations[index],
        });
    }
    Ok(slices)
}

fn seat_named(seats: &[Seat], bytes: &[u8]) -> Option<u32> {
    seats.iter().find_map(|seat| {
        let named = contains(bytes, seat.workspace_key.as_bytes())
            || contains(bytes, seat.attempt_id.to_string().as_bytes())
            || contains(bytes, seat.agent_id.to_string().as_bytes());
        named.then_some(seat.slot)
    })
}

fn workspace_key(node: StrategyNodeId, slot: u32, attempt: AttemptId) -> String {
    format!("workspaces/{node}/{slot}/{attempt}")
}

fn key_overlaps(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    let (shorter, longer) = if left.len() <= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    longer.starts_with(shorter) && longer.as_bytes().get(shorter.len()) == Some(&b'/')
}

pub(crate) fn normalize_path(path: &str) -> Result<String, CandidateError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(char::is_control)
        || path.trim() != path
    {
        return Err(CandidateError::PathEscape);
    }
    let mut parts = Vec::new();
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.trim() != segment {
            return Err(CandidateError::PathEscape);
        }
        parts.push(segment);
    }
    Ok(parts.join("/"))
}

/// Digest of one candidate workspace. Paths are visited in sorted order.
pub fn candidate_workspace_digest(files: &BTreeMap<String, Vec<u8>>) -> Sha256Digest {
    workspace_digest(files)
}

pub(crate) fn normalize_candidate_path(path: &str) -> Result<String, CandidateError> {
    normalize_path(path)
}

fn workspace_digest(files: &BTreeMap<String, Vec<u8>>) -> Sha256Digest {
    let mut encoded = Vec::new();
    for (path, bytes) in files {
        encoded.extend_from_slice(&(path.len() as u64).to_be_bytes());
        encoded.extend_from_slice(path.as_bytes());
        encoded.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        encoded.extend_from_slice(bytes);
    }
    digest_payload(&encoded)
}

fn split_even(total: u64, count: u32) -> Vec<u64> {
    let width = u64::from(count);
    let base = total / width;
    let extra = total % width;
    (0..count)
        .map(|index| base + u64::from(u64::from(index) < extra))
        .collect()
}

fn split_even_u32(total: u32, count: u32) -> Vec<u32> {
    let base = total / count;
    let extra = total % count;
    (0..count)
        .map(|index| base + u32::from(index < extra))
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn hex_digest(digest: Sha256Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in digest.0 {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}
