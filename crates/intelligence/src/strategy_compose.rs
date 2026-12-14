//! Checkpoint composition and replanning. Does not execute a strategy.
//!
//! [`compose_at_checkpoint`] reads the kind already selected, the deferred
//! warrants from that selection, a verification outcome, and the units that
//! already ran. At a [`WorkBoundary::SafeCheckpoint`] a failed verification
//! promotes one step: direct, then loop, then graph. A later kind runs only
//! when its adapter is registered. Otherwise the checkpoint keeps the current
//! kind and records an adapter hook.
//!
//! A successful unit is reused only when its inputs, schema, and state digests
//! match the digests the checkpoint would use now. Inputs that differ, with
//! the same schema and state, rerun that unit. A schema or state difference
//! replans it. A unit named by a graph [`CompositionReplan`] is replanned even
//! when the three digests agree. That replan is an input, not a replacement
//! plan.
//!
//! In-flight work records the same decision and does not apply it. The next
//! safe checkpoint can. Composition never demotes. It does not call a model,
//! does not decompose the task again, and does not spend a budget.

use std::collections::{HashMap, HashSet};

use arma_domain::{ExecutionStyle, Sha256Digest, StrategyKind, StrategyNodeId, SwarmMode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::replan_triggers::WorkBoundary;
use crate::strategy_select::{
    DeferredStrategy, POOR_QUALITY_BELOW_MILLIONTHS, QualityReading, StrategySelection,
};

/// Hash one fingerprint field. Callers supply the canonical bytes.
pub fn digest_bytes(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest: [u8; 32] = hasher.finalize().into();
    Sha256Digest(digest)
}

/// Inputs, schema, and state for one unit, each hashed separately.
pub fn unit_fingerprint(inputs: &[u8], schema: &[u8], state: &[u8]) -> UnitFingerprint {
    UnitFingerprint {
        inputs: digest_bytes(inputs),
        schema: digest_bytes(schema),
        state: digest_bytes(state),
    }
}

/// Digests that decide reuse. Equality is byte-wise on all three fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitFingerprint {
    pub inputs: Sha256Digest,
    pub schema: Sha256Digest,
    pub state: Sha256Digest,
}

impl UnitFingerprint {
    /// Inputs, schema, and state are the same digests.
    pub fn agrees(&self, other: &Self) -> bool {
        self == other
    }

    /// Schema and state match. Differing inputs are a rerun of the same unit.
    pub fn same_contract(&self, other: &Self) -> bool {
        self.schema == other.schema && self.state == other.state
    }
}

/// A unit that already finished, with the digests it ran under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletedUnit {
    pub node: StrategyNodeId,
    pub succeeded: bool,
    pub fingerprint: UnitFingerprint,
}

/// Digests the checkpoint would use if the unit ran again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitObservation {
    pub node: StrategyNodeId,
    pub fingerprint: UnitFingerprint,
}

/// Why a graph executor left a dependent unstarted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompositionReplanReason {
    /// A prerequisite failed, was cancelled, or was itself replanned.
    FailedPrerequisite,
    /// Merged results no longer satisfy an incoming edge.
    EdgeReverifyFailed,
}

impl CompositionReplanReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FailedPrerequisite => "failed_prerequisite",
            Self::EdgeReverifyFailed => "edge_reverify_failed",
        }
    }
}

/// One blocked edge from graph execution. Not a replacement plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompositionReplan {
    pub reason: CompositionReplanReason,
    pub failed_node: StrategyNodeId,
    pub dependent: StrategyNodeId,
    /// Auditable context, usually the executor's revised objective.
    pub detail: String,
}

/// Verification at this checkpoint. A failure names the evidence key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReport {
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_evidence_key: Option<String>,
}

/// One settled or in-flight observation fed to composition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointObservation {
    pub boundary: WorkBoundary,
    pub verification: VerificationReport,
    #[serde(default)]
    pub completed: Vec<CompletedUnit>,
    #[serde(default)]
    pub current: Vec<UnitObservation>,
    #[serde(default)]
    pub replans: Vec<CompositionReplan>,
}

/// A strategy kind a later phase may execute.
///
/// Direct, loop, and graph are built in. Team, swarm, and council default to
/// recorded hooks. `available` means this process registered an executor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FutureAdapter {
    pub kind: StrategyKind,
    pub available: bool,
}

/// Which promotions this process can run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyAdapters {
    pub loop_available: bool,
    pub graph_available: bool,
    #[serde(default)]
    pub future: Vec<FutureAdapter>,
}

impl Default for StrategyAdapters {
    fn default() -> Self {
        Self {
            loop_available: true,
            graph_available: true,
            future: vec![
                FutureAdapter {
                    kind: StrategyKind::HierarchicalTeam,
                    available: false,
                },
                FutureAdapter {
                    kind: StrategyKind::CollaborativeSwarm,
                    available: false,
                },
                FutureAdapter {
                    kind: StrategyKind::CompetitiveExecution,
                    available: false,
                },
                FutureAdapter {
                    kind: StrategyKind::DecisionCouncil,
                    available: false,
                },
            ],
        }
    }
}

/// What to do with one unit. Applied only when [`CompositionAction::is_applied`]
/// is true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitReuse {
    /// Successful result stands. Inputs, schema, and state agree.
    Reuse,
    /// Same schema and state. Run the unit again.
    Rerun,
    /// Schema, state, or a graph replan changed the unit.
    Replan,
}

/// Auditable unit decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitDecision {
    pub node: StrategyNodeId,
    pub reuse: UnitReuse,
    pub reason: String,
}

/// Hook for a strategy this checkpoint did not execute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterHook {
    pub kind: StrategyKind,
    pub available: bool,
    pub reason: String,
}

/// Decision recorded at one checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CompositionAction {
    /// Verification passed at a safe checkpoint. The kind stays.
    Stay,
    /// Verification failed at a safe checkpoint. Run `to`.
    Switch {
        from: StrategyKind,
        to: StrategyKind,
    },
    /// Verification failed and the next kind has no executor.
    HoldForAdapter {
        from: StrategyKind,
        proposed: StrategyKind,
    },
    /// Verification passed while work is in flight.
    DeferStay { planned: StrategyKind },
    /// Verification failed while work is in flight.
    DeferSwitch {
        from: StrategyKind,
        to: StrategyKind,
    },
    /// The next kind has no executor and work is in flight.
    DeferHold {
        from: StrategyKind,
        proposed: StrategyKind,
    },
}

impl CompositionAction {
    /// Safe-checkpoint decisions are applied. In-flight decisions wait.
    pub fn is_applied(&self) -> bool {
        matches!(
            self,
            Self::Stay | Self::Switch { .. } | Self::HoldForAdapter { .. }
        )
    }

    /// Kind that runs after this checkpoint. In-flight actions keep `from`.
    pub fn executing(&self, current: StrategyKind) -> StrategyKind {
        match self {
            Self::Switch { to, .. } => *to,
            Self::DeferStay { planned } => *planned,
            Self::Stay => current,
            Self::DeferSwitch { from, .. }
            | Self::HoldForAdapter { from, .. }
            | Self::DeferHold { from, .. } => *from,
        }
    }
}

/// Strategy and unit decisions for one checkpoint.
///
/// [`Self::style`] is the strategy style. A dependency graph still runs direct
/// solo units, so [`Self::unit_style`] stays [`ExecutionStyle::Direct`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyComposition {
    pub action: CompositionAction,
    pub kind: StrategyKind,
    pub style: ExecutionStyle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swarm_mode: Option<SwarmMode>,
    pub unit_style: ExecutionStyle,
    pub units: Vec<UnitDecision>,
    pub hooks: Vec<AdapterHook>,
    pub reasons: Vec<String>,
}

/// Ordered checkpoint decisions. Each step starts from the previous executing kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyReplay {
    pub steps: Vec<StrategyComposition>,
}

/// Inputs for one checkpoint. `kind` is the strategy already in force.
#[derive(Debug, Clone, Copy)]
pub struct StrategyComposeRequest<'a> {
    pub kind: StrategyKind,
    pub deferred: &'a [DeferredStrategy],
    pub quality: QualityReading,
    pub adapters: &'a StrategyAdapters,
    pub observation: &'a CheckpointObservation,
}

/// Why the checkpoint cannot be composed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompositionError {
    #[error("selection style does not match {kind:?}")]
    StyleMismatch { kind: StrategyKind },
    #[error("completed units repeat {0}")]
    DuplicateCompleted(StrategyNodeId),
    #[error("current observations repeat {0}")]
    DuplicateObservation(StrategyNodeId),
    #[error("replans repeat dependent {0}")]
    DuplicateReplan(StrategyNodeId),
    #[error("replan names {0} as both prerequisite and dependent")]
    ReplanLoop(StrategyNodeId),
    #[error("replan detail is empty")]
    EmptyReplanDetail,
    #[error("verification passed and also names failed evidence")]
    VerificationConflict,
    #[error("verification failed without an evidence key")]
    MissingEvidenceKey,
    #[error("future adapters repeat {kind:?}")]
    DuplicateAdapter { kind: StrategyKind },
    #[error("future adapters include built-in {kind:?}")]
    BuiltinAdapter { kind: StrategyKind },
    #[error("deferred strategy {kind:?} has an empty reason")]
    EmptyDeferredReason { kind: StrategyKind },
    #[error("deferred strategies repeat {kind:?}")]
    DuplicateDeferred { kind: StrategyKind },
}

/// Replay each observation in order.
///
/// The first kind is the selection. A switch changes the kind for the next
/// observation. A deferred action leaves it unchanged.
pub fn replay_checkpoints(
    selection: &StrategySelection,
    adapters: &StrategyAdapters,
    observations: &[CheckpointObservation],
) -> Result<StrategyReplay, CompositionError> {
    if selection.style.strategy_kind(selection.swarm_mode) != Some(selection.kind) {
        return Err(CompositionError::StyleMismatch {
            kind: selection.kind,
        });
    }
    let mut kind = selection.kind;
    let mut steps = Vec::with_capacity(observations.len());
    for observation in observations {
        let step = compose_at_checkpoint(&StrategyComposeRequest {
            kind,
            deferred: &selection.deferred,
            quality: selection.quality,
            adapters,
            observation,
        })?;
        kind = step.kind;
        steps.push(step);
    }
    Ok(StrategyReplay { steps })
}

/// Compose one checkpoint. Does not execute the resulting kind.
pub fn compose_at_checkpoint(
    request: &StrategyComposeRequest<'_>,
) -> Result<StrategyComposition, CompositionError> {
    validate_adapters(request.adapters)?;
    validate_deferred(request.deferred)?;
    let evidence_key = failed_evidence_key(&request.observation.verification)?;
    let citations = index_replans(&request.observation.replans)?;
    let units = decide_units(request.observation, &citations)?;
    let current = request.kind;
    let (action, promotion) = if evidence_key.is_some() {
        let promotion = promote(current, request.adapters, request.deferred);
        let action = action_for(current, request.observation.boundary, &promotion);
        (action, Some(promotion))
    } else if request.observation.boundary == WorkBoundary::SafeCheckpoint {
        (CompositionAction::Stay, None)
    } else {
        (CompositionAction::DeferStay { planned: current }, None)
    };
    let kind = action.executing(current);
    let (style, swarm_mode) = style_of(kind);
    let hooks = adapter_hooks(
        request.adapters,
        request.deferred,
        promotion.as_ref(),
        &action,
    );
    let reasons = explain(&Explain {
        current,
        executing: kind,
        action: &action,
        quality: request.quality,
        evidence_key: evidence_key.as_deref(),
        promotion: promotion.as_ref(),
        deferred: request.deferred,
        units: &units,
        replans: &request.observation.replans,
    });
    Ok(StrategyComposition {
        action,
        kind,
        style,
        swarm_mode,
        unit_style: unit_style(kind),
        units,
        hooks,
        reasons,
    })
}

fn validate_adapters(adapters: &StrategyAdapters) -> Result<(), CompositionError> {
    let mut seen = Vec::with_capacity(adapters.future.len());
    for adapter in &adapters.future {
        if is_builtin(adapter.kind) {
            return Err(CompositionError::BuiltinAdapter { kind: adapter.kind });
        }
        if seen.contains(&adapter.kind) {
            return Err(CompositionError::DuplicateAdapter { kind: adapter.kind });
        }
        seen.push(adapter.kind);
    }
    Ok(())
}

fn validate_deferred(deferred: &[DeferredStrategy]) -> Result<(), CompositionError> {
    let mut seen = Vec::with_capacity(deferred.len());
    for item in deferred {
        if item.reason.trim().is_empty() {
            return Err(CompositionError::EmptyDeferredReason { kind: item.kind });
        }
        if seen.contains(&item.kind) {
            return Err(CompositionError::DuplicateDeferred { kind: item.kind });
        }
        seen.push(item.kind);
    }
    Ok(())
}

fn failed_evidence_key(report: &VerificationReport) -> Result<Option<String>, CompositionError> {
    match (report.passed, report.failed_evidence_key.as_deref()) {
        (true, None) => Ok(None),
        (true, Some(_)) => Err(CompositionError::VerificationConflict),
        (false, Some(key)) => {
            let key = key.trim();
            if key.is_empty() {
                Err(CompositionError::MissingEvidenceKey)
            } else {
                Ok(Some(key.to_owned()))
            }
        }
        (false, None) => Err(CompositionError::MissingEvidenceKey),
    }
}

#[derive(Default)]
struct Citation {
    lines: Vec<String>,
}

fn index_replans(
    replans: &[CompositionReplan],
) -> Result<HashMap<StrategyNodeId, Citation>, CompositionError> {
    let mut dependents = HashSet::with_capacity(replans.len());
    let mut citations: HashMap<StrategyNodeId, Citation> = HashMap::new();
    for replan in replans {
        let detail = replan.detail.trim();
        if detail.is_empty() {
            return Err(CompositionError::EmptyReplanDetail);
        }
        if replan.failed_node == replan.dependent {
            return Err(CompositionError::ReplanLoop(replan.failed_node));
        }
        if !dependents.insert(replan.dependent) {
            return Err(CompositionError::DuplicateReplan(replan.dependent));
        }
        let reason = replan.reason.as_str();
        citations
            .entry(replan.failed_node)
            .or_default()
            .lines
            .push(format!(
                "graph executor named this failed prerequisite ({reason}: {detail})"
            ));
        citations
            .entry(replan.dependent)
            .or_default()
            .lines
            .push(format!(
                "graph executor replanned this dependent ({reason}: {detail})"
            ));
    }
    Ok(citations)
}

fn index_by_node<T>(
    items: &[T],
    node: impl Fn(&T) -> StrategyNodeId,
    duplicate: fn(StrategyNodeId) -> CompositionError,
) -> Result<HashMap<StrategyNodeId, &T>, CompositionError> {
    let mut index = HashMap::with_capacity(items.len());
    for item in items {
        let id = node(item);
        if index.insert(id, item).is_some() {
            return Err(duplicate(id));
        }
    }
    Ok(index)
}

fn decide_units(
    observation: &CheckpointObservation,
    citations: &HashMap<StrategyNodeId, Citation>,
) -> Result<Vec<UnitDecision>, CompositionError> {
    let completed = index_by_node(
        &observation.completed,
        |unit| unit.node,
        CompositionError::DuplicateCompleted,
    )?;
    let current = index_by_node(
        &observation.current,
        |unit| unit.node,
        CompositionError::DuplicateObservation,
    )?;
    let mut seen = HashSet::with_capacity(completed.len() + current.len());
    let mut decisions = Vec::new();
    for unit in &observation.current {
        if seen.insert(unit.node) {
            decisions.push(decide_node(
                unit.node,
                completed.get(&unit.node).copied(),
                Some(&unit.fingerprint),
                citations.get(&unit.node),
            ));
        }
    }
    for unit in &observation.completed {
        if seen.insert(unit.node) {
            decisions.push(decide_node(
                unit.node,
                Some(unit),
                None,
                citations.get(&unit.node),
            ));
        }
    }
    for replan in &observation.replans {
        for node in [replan.failed_node, replan.dependent] {
            if seen.insert(node) {
                decisions.push(decide_node(
                    node,
                    completed.get(&node).copied(),
                    current.get(&node).map(|unit| &unit.fingerprint),
                    citations.get(&node),
                ));
            }
        }
    }
    Ok(decisions)
}

fn decide_node(
    node: StrategyNodeId,
    recorded: Option<&CompletedUnit>,
    current: Option<&UnitFingerprint>,
    citation: Option<&Citation>,
) -> UnitDecision {
    if let Some(citation) = citation {
        let agrees = match (recorded, current) {
            (Some(unit), Some(fingerprint)) => {
                unit.succeeded && unit.fingerprint.agrees(fingerprint)
            }
            _ => false,
        };
        let body = citation.lines.join("; ");
        let reason = if agrees {
            format!("inputs, schema, and state agree, but do not reuse: {body}")
        } else {
            body
        };
        return decision(node, UnitReuse::Replan, reason);
    }
    match (recorded, current) {
        (Some(unit), Some(fingerprint)) if unit.succeeded => {
            match classify(&unit.fingerprint, fingerprint) {
                FingerprintMatch::Same => decision(
                    node,
                    UnitReuse::Reuse,
                    "inputs, schema, and state agree with the successful result",
                ),
                FingerprintMatch::Inputs => decision(
                    node,
                    UnitReuse::Rerun,
                    "inputs differ and schema and state agree; rerun the same unit",
                ),
                FingerprintMatch::Contract {
                    schema_differs,
                    state_differs,
                } => decision(
                    node,
                    UnitReuse::Replan,
                    format!(
                        "{}; replan instead of reusing the successful result",
                        contract_phrase(schema_differs, state_differs)
                    ),
                ),
            }
        }
        (Some(unit), Some(fingerprint)) => match classify(&unit.fingerprint, fingerprint) {
            FingerprintMatch::Same => decision(
                node,
                UnitReuse::Rerun,
                "unit did not succeed; rerun it and do not reuse it",
            ),
            FingerprintMatch::Inputs => decision(
                node,
                UnitReuse::Rerun,
                "unit did not succeed; inputs differ and schema and state agree, so rerun it",
            ),
            FingerprintMatch::Contract {
                schema_differs,
                state_differs,
            } => decision(
                node,
                UnitReuse::Replan,
                format!(
                    "unit did not succeed and {}; replan it",
                    contract_phrase(schema_differs, state_differs)
                ),
            ),
        },
        (Some(unit), None) if unit.succeeded => decision(
            node,
            UnitReuse::Replan,
            "current inputs, schema, and state were not supplied; replan instead of reusing the successful result",
        ),
        (Some(_), None) => decision(
            node,
            UnitReuse::Replan,
            "unit did not succeed and current inputs, schema, and state were not supplied; replan it",
        ),
        (None, Some(_)) => decision(
            node,
            UnitReuse::Rerun,
            "no successful result to reuse; rerun the unit",
        ),
        (None, None) => decision(
            node,
            UnitReuse::Replan,
            "no successful result and no current inputs, schema, or state; replan the unit",
        ),
    }
}

fn decision(node: StrategyNodeId, reuse: UnitReuse, reason: impl Into<String>) -> UnitDecision {
    UnitDecision {
        node,
        reuse,
        reason: reason.into(),
    }
}

enum FingerprintMatch {
    Same,
    Inputs,
    Contract {
        schema_differs: bool,
        state_differs: bool,
    },
}

fn classify(recorded: &UnitFingerprint, current: &UnitFingerprint) -> FingerprintMatch {
    if recorded.agrees(current) {
        FingerprintMatch::Same
    } else if recorded.same_contract(current) {
        FingerprintMatch::Inputs
    } else {
        FingerprintMatch::Contract {
            schema_differs: recorded.schema != current.schema,
            state_differs: recorded.state != current.state,
        }
    }
}

fn contract_phrase(schema_differs: bool, state_differs: bool) -> &'static str {
    match (schema_differs, state_differs) {
        (true, true) => "schema and state differ",
        (true, false) => "schema differs",
        (false, true) => "state differs",
        (false, false) => "schema or state differs",
    }
}

struct Promotion {
    proposed: StrategyKind,
    hold: bool,
    skipped_loop: bool,
    skipped_graph: bool,
}

impl Promotion {
    fn switch(proposed: StrategyKind) -> Self {
        Self {
            proposed,
            hold: false,
            skipped_loop: false,
            skipped_graph: false,
        }
    }
}

fn promote(
    current: StrategyKind,
    adapters: &StrategyAdapters,
    deferred: &[DeferredStrategy],
) -> Promotion {
    match current {
        StrategyKind::Solo if adapters.loop_available => {
            Promotion::switch(StrategyKind::IterativeLoop)
        }
        StrategyKind::Solo if adapters.graph_available => Promotion {
            proposed: StrategyKind::DependencyGraph,
            hold: false,
            skipped_loop: true,
            skipped_graph: false,
        },
        StrategyKind::Solo => hold_future(current, adapters, deferred, true, true),
        StrategyKind::IterativeLoop if adapters.graph_available => {
            Promotion::switch(StrategyKind::DependencyGraph)
        }
        StrategyKind::IterativeLoop => hold_future(current, adapters, deferred, false, true),
        current => hold_future(current, adapters, deferred, false, false),
    }
}

fn hold_future(
    current: StrategyKind,
    adapters: &StrategyAdapters,
    deferred: &[DeferredStrategy],
    skipped_loop: bool,
    skipped_graph: bool,
) -> Promotion {
    let anchor = if skipped_loop && skipped_graph {
        StrategyKind::DependencyGraph
    } else {
        current
    };
    let proposed = preferred_future(anchor, deferred);
    let hold = proposed == current || !executable(adapters, proposed);
    Promotion {
        proposed,
        hold,
        skipped_loop,
        skipped_graph,
    }
}

fn preferred_future(current: StrategyKind, deferred: &[DeferredStrategy]) -> StrategyKind {
    let current_index = ladder_index(current);
    if let Some(item) = deferred
        .iter()
        .find(|item| ladder_index(item.kind) > current_index)
    {
        item.kind
    } else {
        next_ladder(current)
    }
}

fn next_ladder(kind: StrategyKind) -> StrategyKind {
    match kind {
        StrategyKind::Solo => StrategyKind::IterativeLoop,
        StrategyKind::IterativeLoop => StrategyKind::DependencyGraph,
        StrategyKind::DependencyGraph => StrategyKind::HierarchicalTeam,
        StrategyKind::HierarchicalTeam => StrategyKind::CollaborativeSwarm,
        StrategyKind::CollaborativeSwarm => StrategyKind::CompetitiveExecution,
        StrategyKind::CompetitiveExecution | StrategyKind::DecisionCouncil => {
            StrategyKind::DecisionCouncil
        }
    }
}

fn ladder_index(kind: StrategyKind) -> usize {
    match kind {
        StrategyKind::Solo => 0,
        StrategyKind::IterativeLoop => 1,
        StrategyKind::DependencyGraph => 2,
        StrategyKind::HierarchicalTeam => 3,
        StrategyKind::CollaborativeSwarm => 4,
        StrategyKind::CompetitiveExecution => 5,
        StrategyKind::DecisionCouncil => 6,
    }
}

fn executable(adapters: &StrategyAdapters, kind: StrategyKind) -> bool {
    match kind {
        StrategyKind::Solo => true,
        StrategyKind::IterativeLoop => adapters.loop_available,
        StrategyKind::DependencyGraph => adapters.graph_available,
        other => adapters
            .future
            .iter()
            .any(|adapter| adapter.kind == other && adapter.available),
    }
}

fn is_builtin(kind: StrategyKind) -> bool {
    matches!(
        kind,
        StrategyKind::Solo | StrategyKind::IterativeLoop | StrategyKind::DependencyGraph
    )
}

fn action_for(
    current: StrategyKind,
    boundary: WorkBoundary,
    promotion: &Promotion,
) -> CompositionAction {
    match (boundary, promotion.hold) {
        (WorkBoundary::SafeCheckpoint, false) => CompositionAction::Switch {
            from: current,
            to: promotion.proposed,
        },
        (WorkBoundary::SafeCheckpoint, true) => CompositionAction::HoldForAdapter {
            from: current,
            proposed: promotion.proposed,
        },
        (WorkBoundary::InFlight, false) => CompositionAction::DeferSwitch {
            from: current,
            to: promotion.proposed,
        },
        (WorkBoundary::InFlight, true) => CompositionAction::DeferHold {
            from: current,
            proposed: promotion.proposed,
        },
    }
}

fn adapter_hooks(
    adapters: &StrategyAdapters,
    deferred: &[DeferredStrategy],
    promotion: Option<&Promotion>,
    action: &CompositionAction,
) -> Vec<AdapterHook> {
    let mut hooks = Vec::new();
    if let Some(promotion) = promotion {
        if promotion.skipped_loop {
            hooks.push(AdapterHook {
                kind: StrategyKind::IterativeLoop,
                available: false,
                reason: "iterative_loop adapter is unavailable, so composition skips it".into(),
            });
        }
        if promotion.skipped_graph {
            hooks.push(AdapterHook {
                kind: StrategyKind::DependencyGraph,
                available: false,
                reason: "dependency_graph adapter is unavailable, so composition skips it".into(),
            });
        }
    }
    let switched_to = match action {
        CompositionAction::Switch { to, .. } => Some(*to),
        _ => None,
    };
    let held = match action {
        CompositionAction::HoldForAdapter { proposed, .. }
        | CompositionAction::DeferHold { proposed, .. } => Some(*proposed),
        _ => None,
    };
    for adapter in &adapters.future {
        hooks.push(AdapterHook {
            kind: adapter.kind,
            available: adapter.available,
            reason: future_hook_reason(adapter, deferred, switched_to, held),
        });
    }
    if let Some(proposed) = switched_to.or(held)
        && !is_builtin(proposed)
        && !hooks.iter().any(|hook| hook.kind == proposed)
    {
        let available = executable(adapters, proposed);
        let name = label(proposed);
        let reason = if available {
            format!("{name} adapter is registered and selected after verification failed")
        } else {
            format!("{name} has no executor; composition records the hook and does not run it")
        };
        hooks.push(AdapterHook {
            kind: proposed,
            available,
            reason,
        });
    }
    for item in deferred {
        if hooks.iter().any(|hook| hook.kind == item.kind) || switched_to == Some(item.kind) {
            continue;
        }
        hooks.push(AdapterHook {
            kind: item.kind,
            available: executable(adapters, item.kind),
            reason: format!(
                "{} stays deferred: {}",
                label(item.kind),
                item.reason.trim()
            ),
        });
    }
    hooks
}

fn future_hook_reason(
    adapter: &FutureAdapter,
    deferred: &[DeferredStrategy],
    switched_to: Option<StrategyKind>,
    held: Option<StrategyKind>,
) -> String {
    let name = label(adapter.kind);
    let deferred_reason = deferred
        .iter()
        .find(|item| item.kind == adapter.kind)
        .map(|item| item.reason.trim());
    if switched_to == Some(adapter.kind) {
        return format!("{name} adapter is registered and selected after verification failed");
    }
    if held == Some(adapter.kind) && !adapter.available {
        if let Some(reason) = deferred_reason {
            return format!(
                "{name} has no executor; composition records the hook and does not run it ({reason})"
            );
        }
        return format!("{name} has no executor; composition records the hook and does not run it");
    }
    if let Some(reason) = deferred_reason {
        return format!("{name} stays deferred: {reason}");
    }
    if adapter.available {
        format!("{name} adapter is registered and was not required at this checkpoint")
    } else {
        format!("{name} adapter is recorded for a later strategy and is not run at this checkpoint")
    }
}

struct Explain<'a> {
    current: StrategyKind,
    executing: StrategyKind,
    action: &'a CompositionAction,
    quality: QualityReading,
    evidence_key: Option<&'a str>,
    promotion: Option<&'a Promotion>,
    deferred: &'a [DeferredStrategy],
    units: &'a [UnitDecision],
    replans: &'a [CompositionReplan],
}

fn explain(input: &Explain<'_>) -> Vec<String> {
    let mut reasons = Vec::new();
    reasons.push(action_reason(
        input.current,
        input.action,
        input.evidence_key,
        input.promotion,
    ));
    reasons.push(quality_reason(input.quality, input.evidence_key.is_some()));
    if !input.deferred.is_empty() {
        let names = input
            .deferred
            .iter()
            .map(|item| label(item.kind))
            .collect::<Vec<_>>()
            .join(", ");
        reasons.push(format!("deferred warrants remain recorded: {names}"));
    }
    reasons.push(tally(input.units));
    if !input.action.is_applied() {
        reasons.push(
            "unit dispositions are recorded and are not applied until a safe checkpoint".into(),
        );
    }
    if input.executing == StrategyKind::DependencyGraph {
        reasons.push(
            "dependency graph runs direct solo units; a reused result is not restyled".into(),
        );
    }
    for replan in input.replans {
        let detail = replan.detail.trim();
        reasons.push(format!(
            "replan {} -> {}: {} ({detail})",
            replan.failed_node,
            replan.dependent,
            replan.reason.as_str()
        ));
    }
    reasons
}

fn action_reason(
    current: StrategyKind,
    action: &CompositionAction,
    evidence_key: Option<&str>,
    promotion: Option<&Promotion>,
) -> String {
    let current_name = label(current);
    let key = evidence_key.unwrap_or("unspecified");
    match action {
        CompositionAction::Stay => {
            format!("verification passed at a safe checkpoint; strategy stays {current_name}")
        }
        CompositionAction::DeferStay { .. } => format!(
            "boundary is in_flight; verification passed and strategy stays {current_name} until a safe checkpoint"
        ),
        CompositionAction::Switch { to, .. } => {
            let to_name = label(*to);
            match promotion.and_then(skip_clause) {
                Some(because) => format!(
                    "verification failed ({key}) at a safe checkpoint; {current_name} promotes to {to_name} because {because}"
                ),
                None => format!(
                    "verification failed ({key}) at a safe checkpoint; {current_name} promotes to {to_name}"
                ),
            }
        }
        CompositionAction::DeferSwitch { to, .. } => {
            let to_name = label(*to);
            format!(
                "verification failed ({key}) while in flight; promotion from {current_name} to {to_name} waits for a safe checkpoint"
            )
        }
        CompositionAction::HoldForAdapter { proposed, .. } => {
            hold_reason(current_name, *proposed, key, promotion, true)
        }
        CompositionAction::DeferHold { proposed, .. } => {
            hold_reason(current_name, *proposed, key, promotion, false)
        }
    }
}

fn hold_reason(
    current_name: &str,
    proposed: StrategyKind,
    key: &str,
    promotion: Option<&Promotion>,
    safe: bool,
) -> String {
    let proposed_name = label(proposed);
    let place = if safe {
        "at a safe checkpoint"
    } else {
        "while in flight"
    };
    let tail = if safe {
        "and the adapter hook is recorded"
    } else {
        "until a safe checkpoint"
    };
    if proposed_name == current_name {
        return format!(
            "verification failed ({key}) {place}; the ladder has no further strategy, so {current_name} continues"
        );
    }
    let base = format!(
        "verification failed ({key}) {place}; {proposed_name} has no executor, so {current_name} continues {tail}"
    );
    match promotion.and_then(skip_clause) {
        Some(because) => format!("{base}; {because}"),
        None => base,
    }
}

fn skip_clause(promotion: &Promotion) -> Option<String> {
    match (promotion.skipped_loop, promotion.skipped_graph) {
        (true, true) => {
            Some("the iterative_loop and dependency_graph adapters are unavailable".into())
        }
        (true, false) => Some("the iterative_loop adapter is unavailable".into()),
        (false, true) => Some("the dependency_graph adapter is unavailable".into()),
        (false, false) => None,
    }
}

fn quality_reason(quality: QualityReading, failed: bool) -> String {
    match quality {
        QualityReading::Unknown => {
            "recorded quality is unknown and does not switch the strategy".into()
        }
        QualityReading::Unscored { samples } => format!(
            "recorded quality has {samples} samples and no acceptance score; it does not switch the strategy"
        ),
        QualityReading::Known {
            samples,
            acceptance_millionths,
        } if acceptance_millionths < POOR_QUALITY_BELOW_MILLIONTHS => {
            if failed {
                format!(
                    "recorded quality is known-poor ({acceptance_millionths} millionths over {samples} samples); the switch signal is the failed verification"
                )
            } else {
                format!(
                    "recorded quality is known-poor ({acceptance_millionths} millionths over {samples} samples); passed verification does not switch the strategy"
                )
            }
        }
        QualityReading::Known {
            samples,
            acceptance_millionths,
        } => format!(
            "recorded quality is {acceptance_millionths} millionths over {samples} samples and does not switch the strategy"
        ),
    }
}

fn tally(units: &[UnitDecision]) -> String {
    let reused = units
        .iter()
        .filter(|unit| unit.reuse == UnitReuse::Reuse)
        .count();
    let rerun = units
        .iter()
        .filter(|unit| unit.reuse == UnitReuse::Rerun)
        .count();
    let replan = units
        .iter()
        .filter(|unit| unit.reuse == UnitReuse::Replan)
        .count();
    format!("units: reused {reused}, rerun {rerun}, replan {replan}")
}

fn style_of(kind: StrategyKind) -> (ExecutionStyle, Option<SwarmMode>) {
    let mapped = match kind {
        StrategyKind::Solo => (ExecutionStyle::Direct, None),
        StrategyKind::IterativeLoop => (ExecutionStyle::Loop, None),
        StrategyKind::DependencyGraph => (ExecutionStyle::Graph, None),
        StrategyKind::HierarchicalTeam => (ExecutionStyle::Team, None),
        StrategyKind::DecisionCouncil => (ExecutionStyle::Council, None),
        StrategyKind::CollaborativeSwarm => (ExecutionStyle::Swarm, Some(SwarmMode::Collaborative)),
        StrategyKind::CompetitiveExecution => (ExecutionStyle::Swarm, Some(SwarmMode::Competitive)),
    };
    debug_assert_eq!(mapped.0.strategy_kind(mapped.1), Some(kind));
    mapped
}

fn unit_style(kind: StrategyKind) -> ExecutionStyle {
    if kind == StrategyKind::DependencyGraph {
        ExecutionStyle::Direct
    } else {
        style_of(kind).0
    }
}

fn label(kind: StrategyKind) -> &'static str {
    match kind {
        StrategyKind::Solo => "solo",
        StrategyKind::IterativeLoop => "iterative_loop",
        StrategyKind::DependencyGraph => "dependency_graph",
        StrategyKind::CollaborativeSwarm => "collaborative_swarm",
        StrategyKind::HierarchicalTeam => "hierarchical_team",
        StrategyKind::CompetitiveExecution => "competitive_execution",
        StrategyKind::DecisionCouncil => "decision_council",
    }
}
