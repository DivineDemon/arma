//! Partition planner for concurrent investigations and cooperative edits.
//!
//! A [`PartitionGraph`] is the shared [`crate::SwarmStateClass::PartitionGraph`]
//! for one swarm node. It assigns each work unit to a coordinator slot and
//! records the dependency edges those units must honor. [`PartitionGraph::plan`]
//! reads a validated [`crate::SwarmPlan`] and the slot numbers from
//! [`crate::SwarmCoordinator::assignments`]. It does not edit the plan, spawn
//! agents, or touch the bus or blackboard.
//!
//! Overlap is decided before any edit is authorized. Two surfaces overlap when
//! their keys are equal or one is a `/`-delimited prefix of the other.
//! [`PartitionEditGate::authorize_edit`] refuses a second live owner of that
//! surface.
//!
//! Partitioned investigation uses
//! [`crate::SwarmConflictPolicy::DetectOverlapThenRepartitionOrSerialize`].
//! A unit that still has a non-overlapping surface gives up the contested key.
//! A unit whose only surface is the conflict waits on the other owner.
//!
//! Cooperative implementation uses
//! [`crate::SwarmConflictPolicy::DedicatedMergeUnit`]. Overlapping edit keys
//! move to one merge unit. Contributors keep only their exclusive keys, and
//! the merge unit waits until those contributors are complete. An interface
//! path is shared and read-only: an edit that covers it is owned by a merge
//! unit as well.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::{
    AgentAssignment, RootTaskId, SchemaVersion, StrategyNodeId, SwarmPlan, SwarmPlanError,
    SwarmPlanKind,
};

const MAX_UNIT_ID_LEN: usize = 128;
const MERGE_PREFIX: &str = "merge:";

/// Author key for one partition work unit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct PartitionUnitId(String);

impl<'de> Deserialize<'de> for PartitionUnitId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if !valid_unit_id(&value) || value.chars().any(char::is_control) {
            return Err(serde::de::Error::custom(PartitionError::InvalidUnitId));
        }
        if let Some(rest) = value.strip_prefix(MERGE_PREFIX)
            && (rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(serde::de::Error::custom(PartitionError::ReservedUnitId(
                value,
            )));
        }
        Ok(Self(value))
    }
}

impl PartitionUnitId {
    /// Accept a non-empty id that does not use the merge-unit prefix.
    pub fn new(value: impl Into<String>) -> Result<Self, PartitionError> {
        let value = value.into();
        if !valid_unit_id(&value) {
            return Err(PartitionError::InvalidUnitId);
        }
        if value.starts_with(MERGE_PREFIX) {
            return Err(PartitionError::ReservedUnitId(value));
        }
        Ok(Self(value))
    }

    fn merge(index: usize) -> Self {
        Self(format!("{MERGE_PREFIX}{index}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PartitionUnitId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

fn valid_unit_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_UNIT_ID_LEN
        && !value.chars().any(|character| character.is_whitespace())
}

/// One unit the planner should place on the ownership graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionUnitDraft {
    pub id: String,
    /// Paths or subject keys this unit intends to investigate or edit.
    pub surfaces: Vec<String>,
    /// Units that must finish before this one may edit.
    pub depends_on: Vec<String>,
    /// Coordinator slot. Absent units take the next given slot, cycling.
    pub preferred_slot: Option<u32>,
}

/// Validated plan, coordinator slots, and the work to partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionDraft {
    pub plan: SwarmPlan,
    /// Slot numbers from [`crate::SwarmCoordinator::assignments`], in that order.
    pub slots: Vec<u32>,
    pub units: Vec<PartitionUnitDraft>,
    /// Shared read-only contract paths. Cooperative plans only.
    pub interfaces: Vec<String>,
}

impl PartitionDraft {
    /// Slot list copied from coordinator assignments. Interfaces start empty.
    pub fn from_assignments(
        plan: SwarmPlan,
        assignments: &[AgentAssignment],
        units: Vec<PartitionUnitDraft>,
    ) -> Self {
        Self {
            plan,
            slots: assignments
                .iter()
                .map(|assignment| assignment.slot)
                .collect(),
            units,
            interfaces: Vec::new(),
        }
    }
}

/// Whether an owner was requested by the draft or created to merge a conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PartitionRole {
    Assigned,
    Merge,
}

/// Exclusive edit surfaces for one slot after overlap resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionOwner {
    pub id: PartitionUnitId,
    pub slot: u32,
    pub surfaces: Vec<String>,
    pub role: PartitionRole,
    /// Draft order. Merge units sort after every assigned unit.
    pub order: u64,
}

/// Why a successor cannot edit until the predecessor is complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyReason {
    /// Declared on the draft.
    Author,
    /// Identical or unsplittable overlap ordered so the edits cannot run together.
    SerializedOverlap,
    /// Contributor finished its exclusive work before the merge unit edits.
    MergeGate,
}

/// Directed edge. The successor waits until the predecessor is complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionEdge {
    pub predecessor: PartitionUnitId,
    pub successor: PartitionUnitId,
    pub reason: DependencyReason,
}

/// The other side of an overlap found before any edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "peer", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverlapPeer {
    Unit { id: PartitionUnitId },
    Interface,
}

/// Overlap recorded from the draft, before ownership is rewritten.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionOverlap {
    pub unit: PartitionUnitId,
    pub peer: OverlapPeer,
    /// Narrower contested key, or the interface path when the peer is an interface.
    pub surface: String,
}

/// How one detected conflict was removed from the concurrent set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum PartitionResolution {
    /// `removed_from` gave up `surface`. `retained_by` still covers the conflict.
    Repartition {
        surface: String,
        removed_from: PartitionUnitId,
        retained_by: PartitionUnitId,
    },
    /// Both still claim `surface`, and the successor waits.
    Serialize {
        surface: String,
        predecessor: PartitionUnitId,
        successor: PartitionUnitId,
    },
    /// Only the merge unit may edit the contested surfaces.
    DedicatedMerge {
        merge_unit: PartitionUnitId,
        slot: u32,
        surfaces: Vec<String>,
        contributors: Vec<PartitionUnitId>,
    },
}

/// Ownership and dependency graph for one partitioned swarm node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionGraph {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub node_id: StrategyNodeId,
    pub kind: SwarmPlanKind,
    pub owners: Vec<PartitionOwner>,
    pub edges: Vec<PartitionEdge>,
    /// Conflicts found on the draft before any surface was removed or ordered.
    pub overlaps: Vec<PartitionOverlap>,
    pub resolutions: Vec<PartitionResolution>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PartitionError {
    #[error(transparent)]
    Plan(#[from] SwarmPlanError),
    #[error("swarm kind {kind} cannot be partitioned")]
    KindNotPartitionable { kind: SwarmPlanKind },
    #[error("interface paths are only valid for cooperative implementation")]
    InterfacesOnlyForCooperative,
    #[error("swarm plan assigns {declared} agents; partition slots assign {slots}")]
    SlotCount { declared: u32, slots: usize },
    #[error("partition slot {0} is listed more than once")]
    DuplicateSlot(u32),
    #[error("partition draft has no work units")]
    EmptyUnits,
    #[error("invalid partition unit id")]
    InvalidUnitId,
    #[error("partition unit id {0} is reserved")]
    ReservedUnitId(String),
    #[error("partition unit {0} is listed more than once")]
    DuplicateUnit(PartitionUnitId),
    #[error("invalid partition surface")]
    InvalidSurface,
    #[error("partition unit {unit} lists surface {surface} more than once")]
    DuplicateSurface {
        unit: PartitionUnitId,
        surface: String,
    },
    #[error("partition unit {unit} surfaces {left} and {right} overlap")]
    SelfOverlap {
        unit: PartitionUnitId,
        left: String,
        right: String,
    },
    #[error("partition unit {unit} lists no surfaces")]
    EmptySurfaces { unit: PartitionUnitId },
    #[error("partition unit {unit} depends on unknown unit {missing}")]
    UnknownDependency {
        unit: PartitionUnitId,
        missing: PartitionUnitId,
    },
    #[error("partition unit {unit} lists dependency {dependency} more than once")]
    DuplicateDependency {
        unit: PartitionUnitId,
        dependency: PartitionUnitId,
    },
    #[error("partition dependencies contain a cycle")]
    DependencyCycle,
    #[error("partition unit {unit} prefers unknown slot {slot}")]
    UnknownSlot { unit: PartitionUnitId, slot: u32 },
    #[error("partition interface {0} is listed more than once")]
    DuplicateInterface(String),
    #[error("overlapping units {left} and {right} on {surface} stayed unordered")]
    UnresolvedOverlap {
        left: PartitionUnitId,
        right: PartitionUnitId,
        surface: String,
    },
    #[error("unknown partition unit {0}")]
    UnknownUnit(PartitionUnitId),
    #[error("partition unit {unit} does not own {surface}")]
    NotOwner {
        unit: PartitionUnitId,
        surface: String,
    },
    #[error("partition unit {unit} waits on {predecessor}")]
    PredecessorPending {
        unit: PartitionUnitId,
        predecessor: PartitionUnitId,
    },
    #[error("partition unit {unit} overlaps {other} on {surface}")]
    ActiveOverlap {
        unit: PartitionUnitId,
        other: PartitionUnitId,
        surface: String,
    },
    #[error("partition unit {0} is already complete")]
    AlreadyComplete(PartitionUnitId),
}

#[derive(Debug, Clone)]
struct Working {
    id: PartitionUnitId,
    slot: u32,
    surfaces: Vec<String>,
    role: PartitionRole,
    order: u64,
}

impl PartitionGraph {
    /// Build ownership and dependencies. Overlaps are recorded before resolution.
    pub fn plan(draft: &PartitionDraft) -> Result<Self, PartitionError> {
        draft.plan.validate()?;
        match draft.plan.kind {
            SwarmPlanKind::PartitionedInvestigation | SwarmPlanKind::CooperativeImplementation => {}
            kind => return Err(PartitionError::KindNotPartitionable { kind }),
        }
        let interfaces = normalize_interfaces(draft)?;
        if draft.plan.kind == SwarmPlanKind::PartitionedInvestigation && !interfaces.is_empty() {
            return Err(PartitionError::InterfacesOnlyForCooperative);
        }
        let slots = normalize_slots(&draft.plan, &draft.slots)?;
        let (mut units, mut edges) = normalize_units(&draft.units, &slots)?;
        let overlaps = detect_overlaps(&units, &interfaces);
        let mut resolutions = Vec::new();
        if draft.plan.kind == SwarmPlanKind::PartitionedInvestigation {
            resolve_investigation(&mut units, &mut edges, &mut resolutions)?;
        } else {
            resolve_cooperative(&mut units, &mut edges, &mut resolutions, &interfaces)?;
        }
        Ok(Self {
            schema_version: draft.plan.schema_version,
            root_task_id: draft.plan.root_task_id,
            node_id: draft.plan.node_id,
            kind: draft.plan.kind,
            owners: units
                .into_iter()
                .map(|unit| PartitionOwner {
                    id: unit.id,
                    slot: unit.slot,
                    surfaces: unit.surfaces,
                    role: unit.role,
                    order: unit.order,
                })
                .collect(),
            edges,
            overlaps,
            resolutions,
        })
    }

    /// Edit authorization against this graph. Nothing is written.
    pub fn edit_gate(&self) -> PartitionEditGate<'_> {
        PartitionEditGate {
            graph: std::borrow::Cow::Borrowed(self),
            done: BTreeSet::new(),
        }
    }

    pub(crate) fn into_edit_gate(self) -> PartitionEditGate<'static> {
        PartitionEditGate {
            graph: std::borrow::Cow::Owned(self),
            done: BTreeSet::new(),
        }
    }

    pub(crate) fn owner(&self, id: &PartitionUnitId) -> Option<&PartitionOwner> {
        self.owners.iter().find(|owner| &owner.id == id)
    }
}

/// Allows an edit only when the unit owns the surface, its predecessors are
/// complete, and no unordered live unit covers the same surface.
#[derive(Debug, PartialEq, Eq)]
pub struct PartitionEditGate<'a> {
    graph: std::borrow::Cow<'a, PartitionGraph>,
    done: BTreeSet<PartitionUnitId>,
}

impl<'a> PartitionEditGate<'a> {
    pub(crate) fn graph(&self) -> &PartitionGraph {
        &self.graph
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.done.len() == self.graph.owners.len()
    }

    /// Units whose predecessors are already complete.
    pub fn ready(&self) -> Vec<PartitionUnitId> {
        let mut ready: Vec<&PartitionOwner> = self
            .graph
            .owners
            .iter()
            .filter(|owner| !self.done.contains(&owner.id))
            .filter(|owner| self.predecessors_complete(&owner.id))
            .collect();
        ready.sort_by_key(|owner| (owner.order, &owner.id));
        ready.into_iter().map(|owner| owner.id.clone()).collect()
    }

    /// Refuse the edit when ownership or ordering does not allow it yet.
    pub fn authorize_edit(
        &self,
        unit: &PartitionUnitId,
        surface: &str,
    ) -> Result<(), PartitionError> {
        let owner = self
            .graph
            .owner(unit)
            .ok_or_else(|| PartitionError::UnknownUnit(unit.clone()))?;
        let surface = normalize_surface(surface)?;
        if self.done.contains(unit) {
            return Err(PartitionError::AlreadyComplete(unit.clone()));
        }
        if !covers(&owner.surfaces, &surface) {
            return Err(PartitionError::NotOwner {
                unit: unit.clone(),
                surface,
            });
        }
        if let Some(predecessor) = self.pending_predecessor(unit) {
            return Err(PartitionError::PredecessorPending {
                unit: unit.clone(),
                predecessor,
            });
        }
        if let Some(other) = self.concurrent_owner(unit, &surface) {
            return Err(PartitionError::ActiveOverlap {
                unit: unit.clone(),
                other,
                surface,
            });
        }
        Ok(())
    }

    /// Mark the unit finished so its successors can edit.
    pub fn complete(&mut self, unit: &PartitionUnitId) -> Result<(), PartitionError> {
        if self.graph.owner(unit).is_none() {
            return Err(PartitionError::UnknownUnit(unit.clone()));
        }
        if self.done.contains(unit) {
            return Err(PartitionError::AlreadyComplete(unit.clone()));
        }
        if let Some(predecessor) = self.pending_predecessor(unit) {
            return Err(PartitionError::PredecessorPending {
                unit: unit.clone(),
                predecessor,
            });
        }
        self.done.insert(unit.clone());
        Ok(())
    }

    fn predecessors_complete(&self, unit: &PartitionUnitId) -> bool {
        self.pending_predecessor(unit).is_none()
    }

    fn pending_predecessor(&self, unit: &PartitionUnitId) -> Option<PartitionUnitId> {
        self.graph
            .edges
            .iter()
            .find(|edge| &edge.successor == unit && !self.done.contains(&edge.predecessor))
            .map(|edge| edge.predecessor.clone())
    }

    fn concurrent_owner(&self, unit: &PartitionUnitId, surface: &str) -> Option<PartitionUnitId> {
        self.graph.owners.iter().find_map(|other| {
            if &other.id == unit || self.done.contains(&other.id) {
                return None;
            }
            if reaches(&self.graph.edges, unit, &other.id) {
                return None;
            }
            other
                .surfaces
                .iter()
                .any(|owned| path_overlaps(owned, surface))
                .then(|| other.id.clone())
        })
    }
}

fn normalize_interfaces(draft: &PartitionDraft) -> Result<Vec<String>, PartitionError> {
    let mut interfaces = Vec::with_capacity(draft.interfaces.len());
    let mut seen = BTreeSet::new();
    for interface in &draft.interfaces {
        let interface = normalize_surface(interface)?;
        if !seen.insert(interface.clone()) {
            return Err(PartitionError::DuplicateInterface(interface));
        }
        interfaces.push(interface);
    }
    Ok(interfaces)
}

fn normalize_slots(plan: &SwarmPlan, slots: &[u32]) -> Result<Vec<u32>, PartitionError> {
    let declared = plan.agent_count.get();
    let Ok(expected) = usize::try_from(declared) else {
        return Err(PartitionError::SlotCount {
            declared,
            slots: slots.len(),
        });
    };
    if slots.len() != expected {
        return Err(PartitionError::SlotCount {
            declared,
            slots: slots.len(),
        });
    }
    let mut seen = BTreeSet::new();
    for slot in slots {
        if !seen.insert(*slot) {
            return Err(PartitionError::DuplicateSlot(*slot));
        }
    }
    Ok(slots.to_vec())
}

fn normalize_units(
    drafts: &[PartitionUnitDraft],
    slots: &[u32],
) -> Result<(Vec<Working>, Vec<PartitionEdge>), PartitionError> {
    if drafts.is_empty() {
        return Err(PartitionError::EmptyUnits);
    }
    let slot_set: BTreeSet<u32> = slots.iter().copied().collect();
    let mut units = Vec::with_capacity(drafts.len());
    let mut ids = BTreeMap::new();
    let mut cursor = 0usize;
    for (order, draft) in drafts.iter().enumerate() {
        let id = PartitionUnitId::new(draft.id.clone())?;
        if ids.insert(id.clone(), order).is_some() {
            return Err(PartitionError::DuplicateUnit(id));
        }
        let surfaces = normalize_owned_surfaces(&id, &draft.surfaces)?;
        let slot = match draft.preferred_slot {
            Some(slot) => {
                if !slot_set.contains(&slot) {
                    return Err(PartitionError::UnknownSlot { unit: id, slot });
                }
                slot
            }
            None => {
                let slot = slots[cursor % slots.len()];
                cursor += 1;
                slot
            }
        };
        units.push(Working {
            id,
            slot,
            surfaces,
            role: PartitionRole::Assigned,
            order: order as u64,
        });
    }

    let mut edges = Vec::new();
    let mut seen_edges = BTreeSet::new();
    for draft in drafts {
        let successor = PartitionUnitId::new(draft.id.clone())?;
        for dependency in &draft.depends_on {
            let predecessor = PartitionUnitId::new(dependency.clone())?;
            if !ids.contains_key(&predecessor) {
                return Err(PartitionError::UnknownDependency {
                    unit: successor,
                    missing: predecessor,
                });
            }
            if !seen_edges.insert((predecessor.clone(), successor.clone())) {
                return Err(PartitionError::DuplicateDependency {
                    unit: successor,
                    dependency: predecessor,
                });
            }
            edges.push(PartitionEdge {
                predecessor,
                successor: successor.clone(),
                reason: DependencyReason::Author,
            });
        }
    }
    ensure_dag(&units, &edges)?;
    Ok((units, edges))
}

fn normalize_owned_surfaces(
    unit: &PartitionUnitId,
    surfaces: &[String],
) -> Result<Vec<String>, PartitionError> {
    if surfaces.is_empty() {
        return Err(PartitionError::EmptySurfaces { unit: unit.clone() });
    }
    let mut owned = Vec::with_capacity(surfaces.len());
    let mut seen = BTreeSet::new();
    for surface in surfaces {
        let surface = normalize_surface(surface)?;
        if !seen.insert(surface.clone()) {
            return Err(PartitionError::DuplicateSurface {
                unit: unit.clone(),
                surface,
            });
        }
        owned.push(surface);
    }
    for left in 0..owned.len() {
        for right in (left + 1)..owned.len() {
            if path_overlaps(&owned[left], &owned[right]) {
                return Err(PartitionError::SelfOverlap {
                    unit: unit.clone(),
                    left: owned[left].clone(),
                    right: owned[right].clone(),
                });
            }
        }
    }
    owned.sort();
    Ok(owned)
}

fn normalize_surface(raw: &str) -> Result<String, PartitionError> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.starts_with('/')
        || raw.contains('\\')
        || raw.chars().any(|character| character.is_whitespace())
    {
        return Err(PartitionError::InvalidSurface);
    }
    let mut parts = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(PartitionError::InvalidSurface);
        }
        parts.push(part);
    }
    Ok(parts.join("/"))
}

fn detect_overlaps(units: &[Working], interfaces: &[String]) -> Vec<PartitionOverlap> {
    let mut overlaps = Vec::new();
    for left in 0..units.len() {
        for right in (left + 1)..units.len() {
            let mut keys = contested_keys(&units[left].surfaces, &units[right].surfaces);
            keys.sort();
            for surface in keys {
                overlaps.push(PartitionOverlap {
                    unit: units[left].id.clone(),
                    peer: OverlapPeer::Unit {
                        id: units[right].id.clone(),
                    },
                    surface,
                });
            }
        }
    }
    for unit in units {
        for interface in interfaces {
            if unit
                .surfaces
                .iter()
                .any(|surface| path_overlaps(surface, interface))
            {
                overlaps.push(PartitionOverlap {
                    unit: unit.id.clone(),
                    peer: OverlapPeer::Interface,
                    surface: interface.clone(),
                });
            }
        }
    }
    overlaps
}

fn resolve_investigation(
    units: &mut [Working],
    edges: &mut Vec<PartitionEdge>,
    resolutions: &mut Vec<PartitionResolution>,
) -> Result<(), PartitionError> {
    let surface_count: usize = units.iter().map(|unit| unit.surfaces.len()).sum();
    let bound = units
        .len()
        .saturating_mul(units.len())
        .saturating_add(surface_count);
    for _ in 0..bound {
        let Some((left, right, key)) = first_unordered_conflict(units, edges) else {
            return record_serialized(units, edges, resolutions);
        };
        let left_can = can_carve(&units[left], &key);
        let right_can = can_carve(&units[right], &key);
        let loser = preferred_loser(units, left, right, left_can, right_can);
        if let Some(loser) = loser {
            let winner = if loser == left { right } else { left };
            let removed_from = units[loser].id.clone();
            let retained_by = units[winner].id.clone();
            let Some(surface) = take_conflicting_surface(&mut units[loser], &key) else {
                return Err(PartitionError::UnresolvedOverlap {
                    left: removed_from,
                    right: retained_by,
                    surface: key,
                });
            };
            resolutions.push(PartitionResolution::Repartition {
                surface,
                removed_from,
                retained_by,
            });
        } else {
            let predecessor = lower_rank(units, left, right);
            let successor = if predecessor == left { right } else { left };
            edges.push(PartitionEdge {
                predecessor: units[predecessor].id.clone(),
                successor: units[successor].id.clone(),
                reason: DependencyReason::SerializedOverlap,
            });
        }
    }
    match first_unordered_conflict(units, edges) {
        Some((left, right, key)) => Err(unresolved(units, left, right, key)),
        None => Err(PartitionError::DependencyCycle),
    }
}

fn resolve_cooperative(
    units: &mut Vec<Working>,
    edges: &mut Vec<PartitionEdge>,
    resolutions: &mut Vec<PartitionResolution>,
    interfaces: &[String],
) -> Result<(), PartitionError> {
    let count = units.len();
    let mut parent: Vec<usize> = (0..count).collect();
    for left in 0..count {
        for right in (left + 1)..count {
            if !contested_keys(&units[left].surfaces, &units[right].surfaces).is_empty() {
                union(&mut parent, left, right);
            }
        }
    }
    for interface in interfaces {
        let touchers: Vec<usize> = (0..count)
            .filter(|index| {
                units[*index]
                    .surfaces
                    .iter()
                    .any(|surface| path_overlaps(surface, interface))
            })
            .collect();
        for pair in touchers.windows(2) {
            union(&mut parent, pair[0], pair[1]);
        }
    }

    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for index in 0..count {
        components
            .entry(find(&mut parent, index))
            .or_default()
            .push(index);
    }
    let mut ordered: Vec<Vec<usize>> = components.into_values().collect();
    for members in &mut ordered {
        members.sort_by_key(|index| units[*index].order);
    }
    ordered.sort_by_key(|members| units[members[0]].order);

    let mut merge_index = 1usize;
    for members in ordered {
        let needs_merge = members.len() >= 2
            || members.iter().any(|index| {
                units[*index].surfaces.iter().any(|surface| {
                    interfaces
                        .iter()
                        .any(|interface| path_overlaps(surface, interface))
                })
            });
        if !needs_merge {
            continue;
        }
        let mut keys = Vec::new();
        for index in &members {
            for surface in &units[*index].surfaces {
                let peer = members.iter().any(|other| {
                    other != index
                        && units[*other]
                            .surfaces
                            .iter()
                            .any(|candidate| path_overlaps(surface, candidate))
                });
                let interface = interfaces
                    .iter()
                    .any(|interface| path_overlaps(surface, interface));
                if peer || interface {
                    keys.push(surface.clone());
                }
            }
        }
        let keys = minimize_keys(keys);
        if keys.is_empty() {
            continue;
        }
        let contributors: Vec<PartitionUnitId> = members
            .iter()
            .map(|index| units[*index].id.clone())
            .collect();
        let slot = members
            .iter()
            .map(|index| units[*index].slot)
            .min()
            .unwrap_or(units[members[0]].slot);
        for index in &members {
            units[*index]
                .surfaces
                .retain(|surface| !keys.iter().any(|key| path_overlaps(surface, key)));
        }
        let merge_id = PartitionUnitId::merge(merge_index);
        merge_index += 1;
        let order = count + resolutions.len();
        for contributor in &contributors {
            edges.push(PartitionEdge {
                predecessor: contributor.clone(),
                successor: merge_id.clone(),
                reason: DependencyReason::MergeGate,
            });
        }
        resolutions.push(PartitionResolution::DedicatedMerge {
            merge_unit: merge_id.clone(),
            slot,
            surfaces: keys.clone(),
            contributors,
        });
        units.push(Working {
            id: merge_id,
            slot,
            surfaces: keys,
            role: PartitionRole::Merge,
            order: order as u64,
        });
    }
    ensure_disjoint(units)
}

fn record_serialized(
    units: &[Working],
    edges: &[PartitionEdge],
    resolutions: &mut Vec<PartitionResolution>,
) -> Result<(), PartitionError> {
    for left in 0..units.len() {
        for right in (left + 1)..units.len() {
            let keys = contested_keys(&units[left].surfaces, &units[right].surfaces);
            if keys.is_empty() {
                continue;
            }
            let left_reaches = reaches(edges, &units[left].id, &units[right].id);
            let right_reaches = reaches(edges, &units[right].id, &units[left].id);
            let (predecessor, successor) = match (left_reaches, right_reaches) {
                (true, false) => (left, right),
                (false, true) => (right, left),
                (true, true) => return Err(PartitionError::DependencyCycle),
                (false, false) => {
                    return Err(unresolved(units, left, right, keys[0].clone()));
                }
            };
            for surface in keys {
                resolutions.push(PartitionResolution::Serialize {
                    surface,
                    predecessor: units[predecessor].id.clone(),
                    successor: units[successor].id.clone(),
                });
            }
        }
    }
    Ok(())
}

fn first_unordered_conflict(
    units: &[Working],
    edges: &[PartitionEdge],
) -> Option<(usize, usize, String)> {
    for left in 0..units.len() {
        if units[left].role != PartitionRole::Assigned {
            continue;
        }
        for right in (left + 1)..units.len() {
            if units[right].role != PartitionRole::Assigned {
                continue;
            }
            if reaches(edges, &units[left].id, &units[right].id)
                || reaches(edges, &units[right].id, &units[left].id)
            {
                continue;
            }
            let mut keys = contested_keys(&units[left].surfaces, &units[right].surfaces);
            keys.sort();
            if let Some(key) = keys.into_iter().next() {
                return Some((left, right, key));
            }
        }
    }
    None
}

fn preferred_loser(
    units: &[Working],
    left: usize,
    right: usize,
    left_can: bool,
    right_can: bool,
) -> Option<usize> {
    let higher = higher_rank(units, left, right);
    let lower = if higher == left { right } else { left };
    let higher_can = if higher == left { left_can } else { right_can };
    let lower_can = if higher == left { right_can } else { left_can };
    if higher_can {
        Some(higher)
    } else if lower_can {
        Some(lower)
    } else {
        None
    }
}

fn can_carve(unit: &Working, contested: &str) -> bool {
    unit.surfaces.len() > 1 && conflicting_index(unit, contested).is_some()
}

fn take_conflicting_surface(unit: &mut Working, contested: &str) -> Option<String> {
    let index = conflicting_index(unit, contested)?;
    Some(unit.surfaces.remove(index))
}

fn conflicting_index(unit: &Working, contested: &str) -> Option<usize> {
    unit.surfaces
        .iter()
        .position(|surface| path_overlaps(surface, contested))
}

fn lower_rank(units: &[Working], left: usize, right: usize) -> usize {
    if rank(&units[left]) <= rank(&units[right]) {
        left
    } else {
        right
    }
}

fn higher_rank(units: &[Working], left: usize, right: usize) -> usize {
    if rank(&units[left]) >= rank(&units[right]) {
        left
    } else {
        right
    }
}

fn rank(unit: &Working) -> (u32, u64) {
    (unit.slot, unit.order)
}

fn unresolved(units: &[Working], left: usize, right: usize, surface: String) -> PartitionError {
    PartitionError::UnresolvedOverlap {
        left: units[left].id.clone(),
        right: units[right].id.clone(),
        surface,
    }
}

fn ensure_disjoint(units: &[Working]) -> Result<(), PartitionError> {
    for left in 0..units.len() {
        for right in (left + 1)..units.len() {
            if let Some(surface) = contested_keys(&units[left].surfaces, &units[right].surfaces)
                .into_iter()
                .next()
            {
                return Err(unresolved(units, left, right, surface));
            }
        }
    }
    Ok(())
}

fn ensure_dag(units: &[Working], edges: &[PartitionEdge]) -> Result<(), PartitionError> {
    let mut index = BTreeMap::new();
    for (position, unit) in units.iter().enumerate() {
        index.insert(unit.id.clone(), position);
    }
    let mut indegree = vec![0usize; units.len()];
    let mut outgoing = vec![Vec::new(); units.len()];
    for edge in edges {
        let Some(&from) = index.get(&edge.predecessor) else {
            continue;
        };
        let Some(&to) = index.get(&edge.successor) else {
            continue;
        };
        outgoing[from].push(to);
        indegree[to] += 1;
    }
    let mut queue: Vec<usize> = indegree
        .iter()
        .enumerate()
        .filter_map(|(node, degree)| (*degree == 0).then_some(node))
        .collect();
    let mut seen = 0usize;
    while let Some(node) = queue.pop() {
        seen += 1;
        for next in &outgoing[node] {
            indegree[*next] -= 1;
            if indegree[*next] == 0 {
                queue.push(*next);
            }
        }
    }
    if seen == units.len() {
        Ok(())
    } else {
        Err(PartitionError::DependencyCycle)
    }
}

fn reaches(edges: &[PartitionEdge], from: &PartitionUnitId, to: &PartitionUnitId) -> bool {
    let mut stack = vec![from.clone()];
    let mut seen = BTreeSet::new();
    while let Some(node) = stack.pop() {
        if &node == to {
            return true;
        }
        if !seen.insert(node.clone()) {
            continue;
        }
        for edge in edges {
            if edge.predecessor == node {
                stack.push(edge.successor.clone());
            }
        }
    }
    false
}

fn contested_keys(left: &[String], right: &[String]) -> Vec<String> {
    let mut keys = Vec::new();
    for left_key in left {
        for right_key in right {
            if path_overlaps(left_key, right_key) {
                keys.push(narrower(left_key, right_key).to_string());
            }
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

fn minimize_keys(mut keys: Vec<String>) -> Vec<String> {
    keys.sort_by(|left, right| left.len().cmp(&right.len()).then(left.cmp(right)));
    keys.dedup();
    let mut kept = Vec::new();
    for key in keys {
        if kept
            .iter()
            .any(|shorter: &String| path_is_prefix(shorter, &key))
        {
            continue;
        }
        kept.push(key);
    }
    kept.sort();
    kept
}

fn find(parent: &mut [usize], node: usize) -> usize {
    let mut root = node;
    while parent[root] != root {
        root = parent[root];
    }
    let mut cursor = node;
    while parent[cursor] != root {
        let next = parent[cursor];
        parent[cursor] = root;
        cursor = next;
    }
    root
}

fn union(parent: &mut [usize], left: usize, right: usize) {
    let left = find(parent, left);
    let right = find(parent, right);
    if left != right {
        parent[right] = left;
    }
}

fn covers(surfaces: &[String], request: &str) -> bool {
    surfaces.iter().any(|surface| path_covers(surface, request))
}

fn path_covers(owner: &str, request: &str) -> bool {
    request == owner || path_is_prefix(owner, request)
}

fn path_overlaps(left: &str, right: &str) -> bool {
    left == right || path_is_prefix(left, right) || path_is_prefix(right, left)
}

fn path_is_prefix(prefix: &str, path: &str) -> bool {
    path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/')
}

fn narrower<'a>(left: &'a str, right: &'a str) -> &'a str {
    if path_is_prefix(left, right) {
        right
    } else {
        left
    }
}
