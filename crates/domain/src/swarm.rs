//! Versioned swarm plan payloads for collaborative and competitive execution.
//!
//! A [`SwarmPlan`] refines an [`crate::ExecutionStyle::Swarm`] strategy node. It
//! is a separate schema-v1 document, not a field on [`crate::StrategyPlan`], so
//! the strategy graph stays free of swarm payload details.
//!
//! Four kinds cover the P15 swarm vocabulary:
//! collaborative research, partitioned investigation, cooperative
//! implementation, and competitive independent candidate race. Every kind
//! declares shared versus private state, selection criteria, conflict policy,
//! agent count, and stop conditions. [`SwarmPlan::validate`] rejects plans that
//! omit a required declaration or mix kind-incompatible policies.
//!
//! Collaborative kinds map to [`crate::SwarmMode::Collaborative`]. The race kind
//! maps to [`crate::SwarmMode::Competitive`]. The agent bus, shared blackboard,
//! and swarm coordinator honor these contracts. This module only names them.
//! The coordinator assigns agents on top of a validated plan and does not
//! change these declarations.

use std::collections::BTreeSet;
use std::fmt;
use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{RootTaskId, SchemaVersion, StrategyNodeId, SwarmMode};

/// How a swarm is organized. Wire names are stable for later coordinators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmPlanKind {
    /// Shared research blackboard; agents publish findings and hypotheses.
    CollaborativeResearch,
    /// Concurrent investigations with ownership and a dependency graph.
    PartitionedInvestigation,
    /// Cooperative code changes under interface contracts and ownership.
    CooperativeImplementation,
    /// Isolated candidate race with an independent comparison.
    CompetitiveCandidateRace,
}

impl SwarmPlanKind {
    /// Collaborative versus competitive swarm mode on the strategy node.
    pub const fn swarm_mode(self) -> SwarmMode {
        match self {
            Self::CollaborativeResearch
            | Self::PartitionedInvestigation
            | Self::CooperativeImplementation => SwarmMode::Collaborative,
            Self::CompetitiveCandidateRace => SwarmMode::Competitive,
        }
    }
}

impl fmt::Display for SwarmPlanKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::CollaborativeResearch => "collaborative_research",
            Self::PartitionedInvestigation => "partitioned_investigation",
            Self::CooperativeImplementation => "cooperative_implementation",
            Self::CompetitiveCandidateRace => "competitive_candidate_race",
        })
    }
}

/// State a swarm may share or keep private per agent.
///
/// Classes are exclusive within one plan: a class cannot be both shared and
/// private. Later phases store the actual payloads behind these names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmStateClass {
    /// Evidence-linked claims and conflict markers.
    Blackboard,
    /// Partition ownership and dependency edges.
    PartitionGraph,
    /// Interface and ownership contracts for cooperative edits.
    InterfaceContracts,
    /// Workspace files and edit isolation.
    Workspace,
    /// Per-agent conversation and working notes.
    Transcript,
    /// Candidate patches or artifacts under evaluation.
    CandidateArtifacts,
    /// Shared acceptance harness and comparison inputs, not candidate bodies.
    EvaluationHarness,
}

impl fmt::Display for SwarmStateClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Blackboard => "blackboard",
            Self::PartitionGraph => "partition_graph",
            Self::InterfaceContracts => "interface_contracts",
            Self::Workspace => "workspace",
            Self::Transcript => "transcript",
            Self::CandidateArtifacts => "candidate_artifacts",
            Self::EvaluationHarness => "evaluation_harness",
        })
    }
}

/// How the swarm chooses a result once agents have produced evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmSelectionCriteria {
    /// Prefer corroborated, provenance-backed findings over raw agreement.
    CorroboratedEvidence,
    /// Require partition coverage before closing the investigation.
    PartitionCoverage,
    /// Accept only after a merged cooperative result passes verification.
    MergedVerification,
    /// Compare isolated candidates with an independent evaluator.
    IndependentComparison,
}

impl fmt::Display for SwarmSelectionCriteria {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::CorroboratedEvidence => "corroborated_evidence",
            Self::PartitionCoverage => "partition_coverage",
            Self::MergedVerification => "merged_verification",
            Self::IndependentComparison => "independent_comparison",
        })
    }
}

/// What happens when agents disagree or claim overlapping work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmConflictPolicy {
    /// Keep conflicting findings contested until adjudication.
    ContestedUntilAdjudicated,
    /// Detect overlap before edits; repartition or serialize.
    DetectOverlapThenRepartitionOrSerialize,
    /// Resolve conflicting patches in a dedicated merge work unit.
    DedicatedMergeUnit,
    /// Drop or reject a candidate that contaminates another workspace.
    RejectContamination,
}

impl fmt::Display for SwarmConflictPolicy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ContestedUntilAdjudicated => "contested_until_adjudicated",
            Self::DetectOverlapThenRepartitionOrSerialize => {
                "detect_overlap_then_repartition_or_serialize"
            }
            Self::DedicatedMergeUnit => "dedicated_merge_unit",
            Self::RejectContamination => "reject_contamination",
        })
    }
}

/// Why a swarm stops. The coordinator also enforces deadline, quota, and
/// attempt limits on plans that omit those declarations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmStopCondition {
    Success,
    SufficientEvidence,
    DiminishingReturns,
    Stagnation,
    Failure,
    BudgetExhausted,
    Deadline,
    AttemptLimit,
    Cancel,
}

impl fmt::Display for SwarmStopCondition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Success => "success",
            Self::SufficientEvidence => "sufficient_evidence",
            Self::DiminishingReturns => "diminishing_returns",
            Self::Stagnation => "stagnation",
            Self::Failure => "failure",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Deadline => "deadline",
            Self::AttemptLimit => "attempt_limit",
            Self::Cancel => "cancel",
        })
    }
}

/// Declarations every swarm kind must make. Used by proof tests and callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmPlanDeclarations<'a> {
    pub kind: SwarmPlanKind,
    pub shared_state: &'a [SwarmStateClass],
    pub private_state: &'a [SwarmStateClass],
    pub selection: SwarmSelectionCriteria,
    pub conflict_policy: SwarmConflictPolicy,
    pub agent_count: NonZeroU32,
    pub stop_conditions: &'a [SwarmStopCondition],
}

/// Versioned swarm payload refining one strategy swarm node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmPlan {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    /// Strategy node this payload refines. Must be a swarm node at bind time.
    pub node_id: StrategyNodeId,
    pub kind: SwarmPlanKind,
    /// Agents participating in the swarm. At least two for every kind.
    pub agent_count: NonZeroU32,
    /// State classes visible to every agent.
    pub shared_state: Vec<SwarmStateClass>,
    /// State classes private to each agent.
    pub private_state: Vec<SwarmStateClass>,
    pub selection: SwarmSelectionCriteria,
    pub conflict_policy: SwarmConflictPolicy,
    pub stop_conditions: Vec<SwarmStopCondition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SwarmPlanError {
    #[error("unsupported swarm schema version {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("swarm plan lists no shared state classes")]
    EmptySharedState,
    #[error("swarm plan lists no private state classes")]
    EmptyPrivateState,
    #[error("swarm plan repeats shared state {0}")]
    DuplicateSharedState(SwarmStateClass),
    #[error("swarm plan repeats private state {0}")]
    DuplicatePrivateState(SwarmStateClass),
    #[error("swarm state {0} is both shared and private")]
    StateOverlap(SwarmStateClass),
    #[error("swarm plan lists no stop conditions")]
    EmptyStops,
    #[error("swarm plan lists stop {0} more than once")]
    DuplicateStop(SwarmStopCondition),
    #[error("swarm plan stop conditions omit success")]
    MissingSuccess,
    #[error("swarm kind {kind} requires at least {minimum} agents; got {agents}")]
    AgentCountTooSmall {
        kind: SwarmPlanKind,
        agents: u32,
        minimum: u32,
    },
    #[error("swarm kind {kind} requires shared state {required}")]
    MissingSharedState {
        kind: SwarmPlanKind,
        required: SwarmStateClass,
    },
    #[error("swarm kind {kind} requires private state {required}")]
    MissingPrivateState {
        kind: SwarmPlanKind,
        required: SwarmStateClass,
    },
    #[error("swarm kind {kind} forbids shared state {forbidden}")]
    ForbiddenSharedState {
        kind: SwarmPlanKind,
        forbidden: SwarmStateClass,
    },
    #[error("swarm kind {kind} expects selection {expected}, got {actual}")]
    SelectionMismatch {
        kind: SwarmPlanKind,
        expected: SwarmSelectionCriteria,
        actual: SwarmSelectionCriteria,
    },
    #[error("swarm kind {kind} expects conflict policy {expected}, got {actual}")]
    ConflictMismatch {
        kind: SwarmPlanKind,
        expected: SwarmConflictPolicy,
        actual: SwarmConflictPolicy,
    },
    #[error("swarm kind {kind} requires stop {required}")]
    MissingRequiredStop {
        kind: SwarmPlanKind,
        required: SwarmStopCondition,
    },
}

impl SwarmPlan {
    /// Five declarations the roadmap proof requires for every kind.
    pub fn declarations(&self) -> SwarmPlanDeclarations<'_> {
        SwarmPlanDeclarations {
            kind: self.kind,
            shared_state: &self.shared_state,
            private_state: &self.private_state,
            selection: self.selection,
            conflict_policy: self.conflict_policy,
            agent_count: self.agent_count,
            stop_conditions: &self.stop_conditions,
        }
    }

    /// Strategy swarm mode this kind must bind to.
    pub const fn swarm_mode(&self) -> SwarmMode {
        self.kind.swarm_mode()
    }

    /// Reject a plan that omits a required kind declaration or mixes policies.
    pub fn validate(&self) -> Result<(), SwarmPlanError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(SwarmPlanError::UnsupportedSchema(self.schema_version));
        }
        if self.agent_count.get() < 2 {
            return Err(SwarmPlanError::AgentCountTooSmall {
                kind: self.kind,
                agents: self.agent_count.get(),
                minimum: 2,
            });
        }

        let shared = unique_states(&self.shared_state, true)?;
        let private = unique_states(&self.private_state, false)?;
        if shared.is_empty() {
            return Err(SwarmPlanError::EmptySharedState);
        }
        if private.is_empty() {
            return Err(SwarmPlanError::EmptyPrivateState);
        }
        for class in &shared {
            if private.contains(class) {
                return Err(SwarmPlanError::StateOverlap(*class));
            }
        }

        let stops = validate_stops(&self.stop_conditions)?;
        validate_kind(self, &shared, &private, &stops)
    }
}

fn unique_states(
    classes: &[SwarmStateClass],
    shared: bool,
) -> Result<BTreeSet<SwarmStateClass>, SwarmPlanError> {
    let mut seen = BTreeSet::new();
    for class in classes {
        if !seen.insert(*class) {
            return Err(if shared {
                SwarmPlanError::DuplicateSharedState(*class)
            } else {
                SwarmPlanError::DuplicatePrivateState(*class)
            });
        }
    }
    Ok(seen)
}

fn validate_stops(
    stops: &[SwarmStopCondition],
) -> Result<BTreeSet<SwarmStopCondition>, SwarmPlanError> {
    if stops.is_empty() {
        return Err(SwarmPlanError::EmptyStops);
    }
    let mut seen = BTreeSet::new();
    for stop in stops {
        if !seen.insert(*stop) {
            return Err(SwarmPlanError::DuplicateStop(*stop));
        }
    }
    if !seen.contains(&SwarmStopCondition::Success) {
        return Err(SwarmPlanError::MissingSuccess);
    }
    Ok(seen)
}

struct KindContract {
    selection: SwarmSelectionCriteria,
    conflict: SwarmConflictPolicy,
    required_shared: &'static [SwarmStateClass],
    required_private: &'static [SwarmStateClass],
    /// Shared classes that would break isolation or ownership for this kind.
    forbidden_shared: &'static [SwarmStateClass],
    required_stops: &'static [SwarmStopCondition],
}

fn kind_contract(kind: SwarmPlanKind) -> KindContract {
    match kind {
        SwarmPlanKind::CollaborativeResearch => KindContract {
            selection: SwarmSelectionCriteria::CorroboratedEvidence,
            conflict: SwarmConflictPolicy::ContestedUntilAdjudicated,
            required_shared: &[SwarmStateClass::Blackboard],
            required_private: &[SwarmStateClass::Transcript],
            forbidden_shared: &[
                SwarmStateClass::Workspace,
                SwarmStateClass::CandidateArtifacts,
            ],
            required_stops: &[
                SwarmStopCondition::Success,
                SwarmStopCondition::SufficientEvidence,
            ],
        },
        SwarmPlanKind::PartitionedInvestigation => KindContract {
            selection: SwarmSelectionCriteria::PartitionCoverage,
            conflict: SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize,
            required_shared: &[SwarmStateClass::PartitionGraph],
            required_private: &[SwarmStateClass::Workspace, SwarmStateClass::Transcript],
            forbidden_shared: &[SwarmStateClass::CandidateArtifacts],
            required_stops: &[SwarmStopCondition::Success],
        },
        SwarmPlanKind::CooperativeImplementation => KindContract {
            selection: SwarmSelectionCriteria::MergedVerification,
            conflict: SwarmConflictPolicy::DedicatedMergeUnit,
            required_shared: &[SwarmStateClass::InterfaceContracts],
            required_private: &[SwarmStateClass::Workspace],
            forbidden_shared: &[SwarmStateClass::CandidateArtifacts],
            required_stops: &[SwarmStopCondition::Success],
        },
        SwarmPlanKind::CompetitiveCandidateRace => KindContract {
            selection: SwarmSelectionCriteria::IndependentComparison,
            conflict: SwarmConflictPolicy::RejectContamination,
            required_shared: &[SwarmStateClass::EvaluationHarness],
            required_private: &[
                SwarmStateClass::Workspace,
                SwarmStateClass::CandidateArtifacts,
                SwarmStateClass::Transcript,
            ],
            // Collaborative surfaces stay out of the shared set so candidates
            // cannot exchange findings mid-race. Required private classes are
            // already blocked by the shared/private overlap check.
            forbidden_shared: &[
                SwarmStateClass::Blackboard,
                SwarmStateClass::PartitionGraph,
                SwarmStateClass::InterfaceContracts,
            ],
            required_stops: &[SwarmStopCondition::Success],
        },
    }
}

fn validate_kind(
    plan: &SwarmPlan,
    shared: &BTreeSet<SwarmStateClass>,
    private: &BTreeSet<SwarmStateClass>,
    stops: &BTreeSet<SwarmStopCondition>,
) -> Result<(), SwarmPlanError> {
    let contract = kind_contract(plan.kind);
    if plan.selection != contract.selection {
        return Err(SwarmPlanError::SelectionMismatch {
            kind: plan.kind,
            expected: contract.selection,
            actual: plan.selection,
        });
    }
    if plan.conflict_policy != contract.conflict {
        return Err(SwarmPlanError::ConflictMismatch {
            kind: plan.kind,
            expected: contract.conflict,
            actual: plan.conflict_policy,
        });
    }
    for required in contract.required_shared {
        if !shared.contains(required) {
            return Err(SwarmPlanError::MissingSharedState {
                kind: plan.kind,
                required: *required,
            });
        }
    }
    for required in contract.required_private {
        if !private.contains(required) {
            return Err(SwarmPlanError::MissingPrivateState {
                kind: plan.kind,
                required: *required,
            });
        }
    }
    for forbidden in contract.forbidden_shared {
        if shared.contains(forbidden) {
            return Err(SwarmPlanError::ForbiddenSharedState {
                kind: plan.kind,
                forbidden: *forbidden,
            });
        }
    }
    for required in contract.required_stops {
        if !stops.contains(required) {
            return Err(SwarmPlanError::MissingRequiredStop {
                kind: plan.kind,
                required: *required,
            });
        }
    }
    Ok(())
}
