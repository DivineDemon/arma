//! Versioned interface handoff from a producer to the authorized dependent.
//!
//! A publication binds the agreed surface, contract, verification, owners,
//! acceptance criteria, and linked evidence. The consumer who holds the previous
//! digest receives only the evidence that changed. Any other base receives the
//! full current publication. Spec or version drift is not installed; the
//! dependent and every downstream unit are replanned. Deliveries are scoped to
//! the root task and are not copied to other workers.

use std::collections::BTreeSet;

use arma_domain::{
    AgentId, ArtifactRef, RootTaskId, SchemaVersion, Sha256Digest, TaskDependency, WorkUnitId,
    digest_payload,
};
use arma_intelligence::{InterfaceSpec, TeamInterface, TeamWorkPlan};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Measurable check bound to one interface. One criterion must use the spec's
/// verification method so the acceptance contract cannot drift from the check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceCriterion {
    pub id: String,
    pub outcome: String,
    pub test_method: String,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceAcceptance {
    pub criteria: Vec<InterfaceCriterion>,
}

/// Owners, dependency, spec, and acceptance sealed into every version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceTerms {
    pub dependency: TaskDependency,
    pub producer: AgentId,
    pub consumer: AgentId,
    pub spec: InterfaceSpec,
    pub acceptance: InterfaceAcceptance,
}

/// Content address of one sealed publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceVersion {
    pub version: u64,
    pub digest: Sha256Digest,
}

/// One published revision. Version 1 has no base. Later versions name the
/// previous sealed digest. The digest covers these exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfacePublication {
    pub schema_version: SchemaVersion,
    pub root_task_id: RootTaskId,
    pub version: u64,
    pub base: Option<InterfaceVersion>,
    pub terms: InterfaceTerms,
    pub evidence: Vec<ArtifactRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPublication {
    publication: InterfacePublication,
    bytes: Vec<u8>,
    id: InterfaceVersion,
}

/// Contiguous publications of one dependency edge. Linkage is checked here.
/// Agreement with the plan is checked when delivering or receiving.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceLog {
    entries: Vec<SealedPublication>,
}

/// What an engineer currently holds. An unknown base is not a delta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterfaceCursor {
    pub agent: AgentId,
    pub held: Option<InterfaceVersion>,
}

/// A change packet or a full view for one authorized recipient.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum InterfaceDelivery {
    Delta {
        root_task_id: RootTaskId,
        recipient: AgentId,
        base: InterfaceVersion,
        target: InterfaceVersion,
        added: Vec<ArtifactRef>,
        removed: Vec<ArtifactRef>,
        terms_digest: Sha256Digest,
    },
    Refresh {
        root_task_id: RootTaskId,
        recipient: AgentId,
        publication: InterfacePublication,
        digest: Sha256Digest,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceDispatch {
    Deliver(Vec<InterfaceDelivery>),
    Replan {
        drift: InterfaceDrift,
        impacted: Vec<WorkUnitId>,
    },
}

/// Why a handoff cannot be applied to the current agreement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceDrift {
    /// Surface, contract, verification, owners, or acceptance differ.
    Spec,
    /// The claimed digest is not the sealed publication of that version.
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceReceipt {
    Accepted {
        version: InterfaceVersion,
    },
    Replan {
        drift: InterfaceDrift,
        impacted: Vec<WorkUnitId>,
    },
    RefreshRequired {
        current: InterfaceVersion,
    },
}

#[derive(Debug, Error)]
pub enum InterfaceHandoffError {
    #[error("interface handoff has an unsupported schema version")]
    Version,
    #[error("interface handoff field {0} is incomplete")]
    Incomplete(&'static str),
    #[error("interface handoff versions are not a contiguous chain")]
    Chain,
    #[error("interface handoff does not match its recorded digest")]
    DigestMismatch,
    #[error("interface handoff JSON does not match the supported format")]
    Json(#[from] serde_json::Error),
    #[error("interface handoff belongs to a different root task")]
    Scope,
    #[error("no interface agreement for this dependency")]
    UnknownEdge,
    #[error("worker is not an authorized dependent of this interface")]
    Unauthorized,
}

impl InterfacePublication {
    pub fn seal(self) -> Result<SealedPublication, InterfaceHandoffError> {
        self.validate()?;
        let bytes = serde_json::to_vec(&self)?;
        Ok(SealedPublication {
            id: InterfaceVersion {
                version: self.version,
                digest: digest_payload(&bytes),
            },
            bytes,
            publication: self,
        })
    }

    fn validate(&self) -> Result<(), InterfaceHandoffError> {
        if self.schema_version != SchemaVersion::V1 {
            return Err(InterfaceHandoffError::Version);
        }
        if self.version == 0 {
            return Err(InterfaceHandoffError::Incomplete("version"));
        }
        match self.base {
            None if self.version == 1 => {}
            Some(base) if base.version.checked_add(1) == Some(self.version) => {}
            _ => return Err(InterfaceHandoffError::Chain),
        }
        let spec = &self.terms.spec;
        if blank(&spec.surface) || blank(&spec.contract) || blank(&spec.verification) {
            return Err(InterfaceHandoffError::Incomplete("spec"));
        }
        validate_acceptance(&self.terms.acceptance, &spec.verification)?;
        validate_evidence(&self.evidence)
    }
}

impl SealedPublication {
    pub fn publication(&self) -> &InterfacePublication {
        &self.publication
    }

    pub fn id(&self) -> InterfaceVersion {
        self.id
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Accept only the canonical bytes recorded for this digest.
    pub fn open(bytes: &[u8], digest: Sha256Digest) -> Result<Self, InterfaceHandoffError> {
        if digest_payload(bytes) != digest {
            return Err(InterfaceHandoffError::DigestMismatch);
        }
        let publication: InterfacePublication = serde_json::from_slice(bytes)?;
        let sealed = publication.seal()?;
        if sealed.id.digest != digest || sealed.bytes != bytes {
            return Err(InterfaceHandoffError::DigestMismatch);
        }
        Ok(sealed)
    }
}

impl InterfaceLog {
    pub fn chain(entries: Vec<SealedPublication>) -> Result<Self, InterfaceHandoffError> {
        let mut incoming = entries.into_iter();
        let Some(first) = incoming.next() else {
            return Err(InterfaceHandoffError::Incomplete("publications"));
        };
        if first.publication.version != 1 || first.publication.base.is_some() {
            return Err(InterfaceHandoffError::Chain);
        }
        let root = first.publication.root_task_id;
        let dependency = first.publication.terms.dependency;
        let mut previous = first.id();
        let mut sealed = vec![first];
        for entry in incoming {
            let publication = &entry.publication;
            let Some(base) = publication.base else {
                return Err(InterfaceHandoffError::Chain);
            };
            let Some(next) = previous.version.checked_add(1) else {
                return Err(InterfaceHandoffError::Chain);
            };
            if publication.root_task_id != root
                || publication.terms.dependency != dependency
                || publication.version != next
                || base != previous
            {
                return Err(InterfaceHandoffError::Chain);
            }
            previous = entry.id();
            sealed.push(entry);
        }
        Ok(Self { entries: sealed })
    }

    pub fn head(&self) -> &SealedPublication {
        self.entries.last().expect("an interface log is non-empty")
    }

    pub fn get(&self, version: u64) -> Option<&SealedPublication> {
        let index = version.checked_sub(1)?;
        self.entries
            .get(usize::try_from(index).ok()?)
            .filter(|entry| entry.id().version == version)
    }

    pub fn root_task_id(&self) -> RootTaskId {
        self.head().publication.root_task_id
    }

    pub fn dependency(&self) -> TaskDependency {
        self.entries[0].publication.terms.dependency
    }

    /// Digest of the plan interface bound to this log's acceptance contract.
    pub fn agreement_digest(
        &self,
        interface: &TeamInterface,
    ) -> Result<Sha256Digest, InterfaceHandoffError> {
        digest_terms(&agreed_terms(interface, self.agreed_acceptance()))
    }

    fn agreed_acceptance(&self) -> &InterfaceAcceptance {
        &self.entries[0].publication.terms.acceptance
    }

    fn previous(&self, version: u64) -> Option<&SealedPublication> {
        version.checked_sub(1).and_then(|prior| self.get(prior))
    }
}

impl InterfaceDelivery {
    pub fn recipient(&self) -> AgentId {
        match self {
            Self::Delta { recipient, .. } | Self::Refresh { recipient, .. } => *recipient,
        }
    }

    pub fn root_task_id(&self) -> RootTaskId {
        match self {
            Self::Delta { root_task_id, .. } | Self::Refresh { root_task_id, .. } => *root_task_id,
        }
    }
}

/// Send the current interface to authorized dependents.
///
/// The consumer who confirmed the previous digest gets the evidence diff.
/// A missing, stale, or mismatched base gets the full publication. A worker
/// who already holds the head is skipped. Everyone else is omitted. Terms that
/// disagree with the plan produce a replan and no delivery.
pub fn deliver(
    plan: &TeamWorkPlan,
    log: &InterfaceLog,
    cursors: &[InterfaceCursor],
) -> Result<InterfaceDispatch, InterfaceHandoffError> {
    let interface = scoped_interface(plan, log)?;
    if log_drifted(interface, log) {
        return Ok(replan_dispatch(plan, interface, InterfaceDrift::Spec));
    }
    let mut deliveries = Vec::new();
    let mut addressed = BTreeSet::new();
    for cursor in cursors {
        if cursor.agent != interface.consumer || !addressed.insert(cursor.agent) {
            continue;
        }
        if let Some(delivery) = delivery_for(plan, log, interface, cursor)? {
            deliveries.push(delivery);
        }
    }
    if !addressed.contains(&interface.consumer) {
        deliveries.push(refresh_delivery(plan, interface.consumer, log.head()));
    }
    Ok(InterfaceDispatch::Deliver(deliveries))
}

/// Validate one delivery for the named recipient.
///
/// A matching base and the next sealed version are accepted. Spec drift and a
/// digest that is not the sealed version replan impacted work. A gap, wrong
/// base, or skipped version leaves the held version unchanged and requires the
/// full current publication.
pub fn receive(
    plan: &TeamWorkPlan,
    log: &InterfaceLog,
    recipient: AgentId,
    held: Option<&SealedPublication>,
    delivery: &InterfaceDelivery,
) -> Result<InterfaceReceipt, InterfaceHandoffError> {
    let interface = scoped_interface(plan, log)?;
    if log_drifted(interface, log) {
        return Ok(replan_receipt(plan, interface, InterfaceDrift::Spec));
    }
    if delivery.root_task_id() != plan.team().root_task_id {
        return Err(InterfaceHandoffError::Scope);
    }
    if recipient != interface.consumer || delivery.recipient() != recipient {
        return Err(InterfaceHandoffError::Unauthorized);
    }
    let agreed = agreed_terms(interface, log.agreed_acceptance());
    match delivery {
        InterfaceDelivery::Delta {
            base,
            target,
            added,
            removed,
            terms_digest,
            ..
        } => receive_delta(
            plan,
            log,
            interface,
            &agreed,
            held,
            PresentedDelta {
                base: *base,
                target: *target,
                added,
                removed,
                terms_digest: *terms_digest,
            },
        ),
        InterfaceDelivery::Refresh {
            publication,
            digest,
            ..
        } => receive_refresh(plan, log, interface, &agreed, publication, *digest),
    }
}

struct PresentedDelta<'a> {
    base: InterfaceVersion,
    target: InterfaceVersion,
    added: &'a [ArtifactRef],
    removed: &'a [ArtifactRef],
    terms_digest: Sha256Digest,
}

fn receive_delta(
    plan: &TeamWorkPlan,
    log: &InterfaceLog,
    interface: &TeamInterface,
    agreed: &InterfaceTerms,
    held: Option<&SealedPublication>,
    delta: PresentedDelta<'_>,
) -> Result<InterfaceReceipt, InterfaceHandoffError> {
    if delta.terms_digest != digest_terms(agreed)? {
        return Ok(replan_receipt(plan, interface, InterfaceDrift::Spec));
    }
    let Some(held) = held else {
        return Ok(refresh_required(log));
    };
    let Some(previous) = log.get(delta.base.version) else {
        return Ok(refresh_required(log));
    };
    if previous.id() != delta.base || held.id() != delta.base {
        return Ok(refresh_required(log));
    }
    let Some(next) = delta.base.version.checked_add(1) else {
        return Ok(refresh_required(log));
    };
    if delta.target.version != next {
        return Ok(refresh_required(log));
    }
    let Some(expected) = log.get(delta.target.version) else {
        return Ok(replan_receipt(plan, interface, InterfaceDrift::Version));
    };
    if expected.id() != delta.target {
        return Ok(replan_receipt(plan, interface, InterfaceDrift::Version));
    }
    let (expect_added, expect_removed) = evidence_diff(
        &previous.publication.evidence,
        &expected.publication.evidence,
    );
    if expect_added != delta.added || expect_removed != delta.removed {
        return Ok(refresh_required(log));
    }
    Ok(InterfaceReceipt::Accepted {
        version: expected.id(),
    })
}

fn receive_refresh(
    plan: &TeamWorkPlan,
    log: &InterfaceLog,
    interface: &TeamInterface,
    agreed: &InterfaceTerms,
    publication: &InterfacePublication,
    digest: Sha256Digest,
) -> Result<InterfaceReceipt, InterfaceHandoffError> {
    if &publication.terms != agreed {
        return Ok(replan_receipt(plan, interface, InterfaceDrift::Spec));
    }
    let head = log.head();
    if publication == head.publication() && digest == head.id().digest {
        return Ok(InterfaceReceipt::Accepted { version: head.id() });
    }
    if log
        .entries
        .iter()
        .any(|entry| entry.id().digest == digest && entry.publication() == publication)
    {
        return Ok(refresh_required(log));
    }
    Ok(replan_receipt(plan, interface, InterfaceDrift::Version))
}

fn delivery_for(
    plan: &TeamWorkPlan,
    log: &InterfaceLog,
    interface: &TeamInterface,
    cursor: &InterfaceCursor,
) -> Result<Option<InterfaceDelivery>, InterfaceHandoffError> {
    let head = log.head();
    let Some(held) = cursor.held else {
        return Ok(Some(refresh_delivery(plan, cursor.agent, head)));
    };
    if held == head.id() {
        return Ok(None);
    }
    if let Some(previous) = log
        .previous(head.id().version)
        .filter(|entry| entry.id() == held)
    {
        return Ok(Some(delta_delivery(plan, interface, log, previous, head)?));
    }
    Ok(Some(refresh_delivery(plan, cursor.agent, head)))
}

fn delta_delivery(
    plan: &TeamWorkPlan,
    interface: &TeamInterface,
    log: &InterfaceLog,
    previous: &SealedPublication,
    head: &SealedPublication,
) -> Result<InterfaceDelivery, InterfaceHandoffError> {
    let (added, removed) =
        evidence_diff(&previous.publication.evidence, &head.publication.evidence);
    Ok(InterfaceDelivery::Delta {
        root_task_id: plan.team().root_task_id,
        recipient: interface.consumer,
        base: previous.id(),
        target: head.id(),
        added,
        removed,
        terms_digest: log.agreement_digest(interface)?,
    })
}

fn refresh_delivery(
    plan: &TeamWorkPlan,
    recipient: AgentId,
    head: &SealedPublication,
) -> InterfaceDelivery {
    InterfaceDelivery::Refresh {
        root_task_id: plan.team().root_task_id,
        recipient,
        publication: head.publication.clone(),
        digest: head.id().digest,
    }
}

fn scoped_interface<'a>(
    plan: &'a TeamWorkPlan,
    log: &InterfaceLog,
) -> Result<&'a TeamInterface, InterfaceHandoffError> {
    if plan.team().root_task_id != log.root_task_id() {
        return Err(InterfaceHandoffError::Scope);
    }
    plan.units()
        .iter()
        .find_map(|unit| {
            unit.dependencies.iter().find_map(|edge| {
                edge.interface
                    .as_ref()
                    .filter(|interface| interface.dependency == log.dependency())
            })
        })
        .ok_or(InterfaceHandoffError::UnknownEdge)
}

fn log_drifted(interface: &TeamInterface, log: &InterfaceLog) -> bool {
    let agreed = agreed_terms(interface, log.agreed_acceptance());
    log.entries
        .iter()
        .any(|entry| entry.publication.terms != agreed)
}

fn agreed_terms(interface: &TeamInterface, acceptance: &InterfaceAcceptance) -> InterfaceTerms {
    InterfaceTerms {
        dependency: interface.dependency,
        producer: interface.producer,
        consumer: interface.consumer,
        spec: interface.spec.clone(),
        acceptance: acceptance.clone(),
    }
}

fn replan_dispatch(
    plan: &TeamWorkPlan,
    interface: &TeamInterface,
    drift: InterfaceDrift,
) -> InterfaceDispatch {
    InterfaceDispatch::Replan {
        drift,
        impacted: impacted_nodes(plan, interface.dependency.work_unit_id),
    }
}

fn replan_receipt(
    plan: &TeamWorkPlan,
    interface: &TeamInterface,
    drift: InterfaceDrift,
) -> InterfaceReceipt {
    InterfaceReceipt::Replan {
        drift,
        impacted: impacted_nodes(plan, interface.dependency.work_unit_id),
    }
}

fn refresh_required(log: &InterfaceLog) -> InterfaceReceipt {
    InterfaceReceipt::RefreshRequired {
        current: log.head().id(),
    }
}

/// The dependent and every unit that waits on it, in plan order.
fn impacted_nodes(plan: &TeamWorkPlan, dependent: WorkUnitId) -> Vec<WorkUnitId> {
    let mut impacted = BTreeSet::from([dependent]);
    loop {
        let mut grew = false;
        for unit in plan.units() {
            if impacted.contains(&unit.work.id) {
                continue;
            }
            let waits = unit
                .dependencies
                .iter()
                .any(|edge| impacted.contains(&edge.task.prerequisite_id));
            if waits {
                impacted.insert(unit.work.id);
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    plan.units()
        .iter()
        .map(|unit| unit.work.id)
        .filter(|id| impacted.contains(id))
        .collect()
}

fn evidence_diff(from: &[ArtifactRef], to: &[ArtifactRef]) -> (Vec<ArtifactRef>, Vec<ArtifactRef>) {
    (
        to.iter()
            .filter(|item| !from.contains(item))
            .cloned()
            .collect(),
        from.iter()
            .filter(|item| !to.contains(item))
            .cloned()
            .collect(),
    )
}

fn digest_terms(terms: &InterfaceTerms) -> Result<Sha256Digest, InterfaceHandoffError> {
    Ok(digest_payload(&serde_json::to_vec(terms)?))
}

fn validate_acceptance(
    acceptance: &InterfaceAcceptance,
    verification: &str,
) -> Result<(), InterfaceHandoffError> {
    if acceptance.criteria.is_empty() {
        return Err(InterfaceHandoffError::Incomplete("acceptance"));
    }
    let mut ids = BTreeSet::new();
    let mut bound = false;
    for criterion in &acceptance.criteria {
        if blank(&criterion.id)
            || blank(&criterion.outcome)
            || blank(&criterion.test_method)
            || blank(&criterion.evidence)
            || !ids.insert(criterion.id.clone())
        {
            return Err(InterfaceHandoffError::Incomplete("acceptance"));
        }
        bound |= criterion.test_method == verification;
    }
    if !bound {
        return Err(InterfaceHandoffError::Incomplete("verification"));
    }
    Ok(())
}

fn validate_evidence(evidence: &[ArtifactRef]) -> Result<(), InterfaceHandoffError> {
    if evidence.is_empty() {
        return Err(InterfaceHandoffError::Incomplete("evidence"));
    }
    let mut seen = BTreeSet::new();
    for artifact in evidence {
        if artifact.byte_length == 0 || blank(&artifact.media_type) {
            return Err(InterfaceHandoffError::Incomplete("evidence"));
        }
        if !seen.insert((artifact.digest.0, artifact.byte_length)) {
            return Err(InterfaceHandoffError::Incomplete("evidence"));
        }
    }
    Ok(())
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}
