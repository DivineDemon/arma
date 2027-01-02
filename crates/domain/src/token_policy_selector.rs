//! Versioned token policy selector and comparison record (P19.14).
//!
//! [`select_token_policy`] selects approved, supported, evidence-backed
//! transforms from a versioned [`TokenPolicy`] and applies them to a known
//! [`KnownPayload`] before the payload is sealed. Every transform is either
//! applied or recorded with a [`TransformSkipReason`] in the returned
//! [`TokenPolicySelectionReport`]; no transform ever invokes a model or adds
//! inference. A no-op policy (or a policy with no eligible transforms)
//! returns the exact baseline serialized bytes and digest.
//!
//! Order of operations:
//!
//! 1. Validate the request fail-closed: schema version (`SchemaVersion::V1`
//!    only), non-blank policy/version/transform/capability/component ids,
//!    unique ids, unique transform targets, approval-reference consistency,
//!    non-blank payload fields, non-zero evidence digests, retained-original
//!    digest/byte-length integrity and valid quota/headroom bounds.
//! 2. Serialize the baseline manifest deterministically and record its byte
//!    count and digest.
//! 3. Evaluate transforms in deterministic id order. A transform is skipped
//!    when it is pending (`Unapproved`), rejected (`Rejected`), or revoked
//!    (`Revoked`), its capability is unknown or declared unsupported, its
//!    evidence is insufficient, its target is absent, or its original bytes
//!    are not retained. Unknown capability, insufficient evidence and
//!    unavailable originals disable only the affected transform. A skipped or
//!    revoked transform never authorizes its target to change.
//! 4. Apply eligible transforms in place. Each applied transform embeds a
//!    recovery-handle token in the targeted component and records the
//!    affected span, original digest and retained-original reference.
//! 5. Serialize the transformed manifest again and recheck final
//!    serialization including tool framing and recovery handles. Identity,
//!    permission, data-classification, quota and headroom checks remain
//!    authoritative and are re-validated against the final payload.
//!    Protected manifest fields (identity, permissions, classification, tool
//!    framing and component identities/names) must match the baseline, and
//!    only targets of applied transforms may change content. Each applied
//!    transform must equal the exact deterministic output of
//!    [`apply_transform_content`] for the original span and its bound
//!    recovery-handle token. Any drift, handle mismatch or check failure
//!    rejects the request.
//!
//! All input, output and error types use `serde` with
//! `deny_unknown_fields`; ordering is deterministic and arithmetic is
//! checked.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{SchemaVersion, Sha256Digest};

/// Sensitivity class of a known payload. Ordered from least to most
/// restricted so a maximum-classification check is a simple comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum DataClassification {
    Public,
    Internal,
    Confidential,
    Restricted,
}

impl DataClassification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }
}

/// Deterministic operation applied to one targeted payload span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransformKind {
    /// Replace the targeted span with a recovery-handle token.
    RecoveryReference,
    /// Collapse runs of ASCII whitespace in the targeted span and attach a
    /// recovery-handle token.
    CollapseWhitespace,
    /// Keep the first occurrence of each line in the targeted span and
    /// attach a recovery-handle token.
    DeduplicateLines,
}

impl TransformKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RecoveryReference => "recovery_reference",
            Self::CollapseWhitespace => "collapse_whitespace",
            Self::DeduplicateLines => "deduplicate_lines",
        }
    }
}

/// Approval state of a policy transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalStatus {
    Approved,
    Pending,
    Rejected,
    Revoked,
}

impl ApprovalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Pending => "pending",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }
}

/// Strength of the evidence backing a transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidenceStrength {
    Insufficient,
    Sufficient,
}

impl EvidenceStrength {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Insufficient => "insufficient",
            Self::Sufficient => "sufficient",
        }
    }
}

/// Why a transform was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TransformSkipReason {
    Unapproved,
    Rejected,
    Revoked,
    UnknownCapability,
    UnsupportedCapability,
    InsufficientEvidence,
    UnavailableOriginal,
    TargetNotFound,
}

impl TransformSkipReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unapproved => "unapproved",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
            Self::UnknownCapability => "unknown_capability",
            Self::UnsupportedCapability => "unsupported_capability",
            Self::InsufficientEvidence => "insufficient_evidence",
            Self::UnavailableOriginal => "unavailable_original",
            Self::TargetNotFound => "target_not_found",
        }
    }
}

/// The payload component a transform targets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransformTarget {
    Instruction { id: String },
    Tool { id: String },
    Tail { id: String },
}

impl TransformTarget {
    pub fn id(&self) -> &str {
        match self {
            Self::Instruction { id } | Self::Tool { id } | Self::Tail { id } => id,
        }
    }

    fn kind_name(&self) -> &'static str {
        match self {
            Self::Instruction { .. } => "instruction",
            Self::Tool { .. } => "tool",
            Self::Tail { .. } => "tail",
        }
    }

    fn sort_key(&self) -> (u8, &str) {
        let kind = match self {
            Self::Instruction { .. } => 0,
            Self::Tool { .. } => 1,
            Self::Tail { .. } => 2,
        };
        (kind, self.id())
    }
}

/// Declared support for one transform capability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDeclaration {
    pub id: String,
    pub supported: bool,
}

/// Evidence attached to a transform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransformEvidence {
    pub digest: Sha256Digest,
    pub strength: EvidenceStrength,
}

/// One versioned transform in a [`TokenPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPolicyTransform {
    pub id: String,
    pub kind: TransformKind,
    pub target: TransformTarget,
    pub capability: String,
    pub approval: ApprovalStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_reference: Option<String>,
    pub evidence: TransformEvidence,
    /// Whether the original bytes are retained for exact expansion.
    pub original_retained: bool,
}

/// A versioned token policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPolicy {
    pub schema_version: SchemaVersion,
    pub policy_id: String,
    pub policy_version: String,
    pub supported_capabilities: Vec<CapabilityDeclaration>,
    pub transforms: Vec<TokenPolicyTransform>,
}

/// One static instruction segment of a known payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadSegment {
    pub id: String,
    pub content: String,
}

/// One tool definition of a known payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorToolDefinition {
    pub id: String,
    pub name: String,
    pub schema: String,
}

/// Framing bytes that wrap tool definitions in the serialized payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolFraming {
    pub opening: String,
    pub closing: String,
}

/// Typed manifest of the known payload that is serialized for dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadManifest {
    pub actor: String,
    pub permissions: Vec<String>,
    pub data_classification: DataClassification,
    pub static_instructions: Vec<PayloadSegment>,
    pub tools: Vec<SelectorToolDefinition>,
    pub tail: PayloadSegment,
    pub tool_framing: ToolFraming,
}

/// Authoritative identity check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCheck {
    pub required_actor: String,
}

/// Authoritative permission check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionCheck {
    pub required_permissions: Vec<String>,
}

/// Authoritative data-classification ceiling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataClassificationCheck {
    pub maximum: DataClassification,
}

/// Authoritative quota check on final serialized bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaCheck {
    pub max_payload_bytes: u64,
}

/// Authoritative headroom check on final serialized bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeadroomCheck {
    pub capacity_bytes: u64,
    pub minimum_headroom_bytes: u64,
}

/// Authoritative checks that transforms cannot weaken or bypass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthoritativeChecks {
    pub identity: IdentityCheck,
    pub permission: PermissionCheck,
    pub data_classification: DataClassificationCheck,
    pub quota: QuotaCheck,
    pub headroom: HeadroomCheck,
}

/// Known payload to seal, together with its authoritative checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownPayload {
    pub schema_version: SchemaVersion,
    pub manifest: PayloadManifest,
    pub checks: AuthoritativeChecks,
}

/// Exact original bytes retained for recovery by a transform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedOriginal {
    pub id: String,
    pub digest: Sha256Digest,
    pub byte_length: u64,
    pub bytes: Vec<u8>,
}

/// Request to select and apply a token policy to a known payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPolicySelectionRequest {
    pub schema_version: SchemaVersion,
    pub policy: TokenPolicy,
    pub payload: KnownPayload,
    pub retained_originals: Vec<RetainedOriginal>,
    pub baseline_inference_calls: u64,
}

/// Byte count and digest of a serialized payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadSummary {
    pub byte_length: u64,
    pub digest: Sha256Digest,
}

/// Span-level before/after attribution for one applied transform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedSpan {
    pub target: TransformTarget,
    pub before_byte_length: u64,
    pub after_byte_length: u64,
    pub before_digest: Sha256Digest,
    pub after_digest: Sha256Digest,
}

/// Recovery handle embedded in the final payload that points to a retained
/// original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryHandle {
    pub id: String,
    pub transform_id: String,
    pub kind: TransformKind,
    pub target: TransformTarget,
    pub original_id: String,
    pub original_digest: Sha256Digest,
    pub original_byte_length: u64,
    pub token: String,
}

/// Record of one applied transform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppliedTransform {
    pub transform_id: String,
    pub kind: TransformKind,
    pub target: TransformTarget,
    pub evidence_digest: Sha256Digest,
    pub span: AffectedSpan,
    pub recovery_handle_id: String,
}

/// Record of one skipped transform and why it was not applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkippedTransform {
    pub transform_id: String,
    pub kind: TransformKind,
    pub target: TransformTarget,
    pub capability: String,
    pub evidence_digest: Sha256Digest,
    pub reason: TransformSkipReason,
}

/// Evidence digest recorded for one transform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceDigestRecord {
    pub transform_id: String,
    pub digest: Sha256Digest,
    pub strength: EvidenceStrength,
}

/// Inference attribution. The selector is deterministic and never adds a
/// model call, so `selected_calls == baseline_calls` and `added_calls == 0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InferenceAttribution {
    pub baseline_calls: u64,
    pub selected_calls: u64,
    pub added_calls: u64,
}

/// Final sealed payload and its serialization digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedPayload {
    pub manifest: PayloadManifest,
    pub serialized_bytes: Vec<u8>,
    pub byte_length: u64,
    pub digest: Sha256Digest,
    pub tool_framing_digest: Sha256Digest,
}

/// Versioned comparison record for one token policy selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenPolicySelectionReport {
    pub schema_version: SchemaVersion,
    pub policy_id: String,
    pub policy_version: String,
    pub before: PayloadSummary,
    pub after: PayloadSummary,
    pub applied: Vec<AppliedTransform>,
    pub skipped: Vec<SkippedTransform>,
    pub recovery_handles: Vec<RecoveryHandle>,
    pub evidence_digests: Vec<EvidenceDigestRecord>,
    pub checks_digest: Sha256Digest,
    pub inference: InferenceAttribution,
    pub sealed_payload: SealedPayload,
}

/// Result of rechecking final serialization and authoritative checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalSerializationCheck {
    pub payload_digest: Sha256Digest,
    pub byte_length: u64,
    pub tool_framing_digest: Sha256Digest,
    pub checks_digest: Sha256Digest,
    pub recovery_handles_verified: u32,
    pub applied_count: u32,
    pub skipped_count: u32,
}

/// Fail-closed token policy selector errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum TokenPolicySelectorError {
    #[error("unsupported token policy selector schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("policy id is blank")]
    BlankPolicyId,
    #[error("policy version is blank")]
    BlankPolicyVersion,
    #[error("transform id {0} is blank")]
    BlankTransformId(String),
    #[error("transform id {0} is duplicated")]
    DuplicateTransformId(String),
    #[error("transform {0} declares a blank capability")]
    BlankTransformCapability(String),
    #[error("transform {0} declares a blank target id")]
    BlankTransformTargetId(String),
    #[error("transform target {0} is duplicated")]
    DuplicateTransformTarget(String),
    #[error("capability id {0} is blank")]
    BlankCapabilityId(String),
    #[error("capability id {0} is duplicated")]
    DuplicateCapabilityId(String),
    #[error("transform {0} has an inconsistent approval reference")]
    InconsistentApprovalReference(String),
    #[error("transform {0} has an invalid evidence digest")]
    InvalidEvidenceDigest(String),
    #[error("payload field {0} is blank")]
    BlankPayloadField(String),
    #[error("payload component id {0} is duplicated")]
    DuplicatePayloadComponentId(String),
    #[error("permission {0} is blank")]
    BlankPermission(String),
    #[error("permission {0} is duplicated")]
    DuplicatePermission(String),
    #[error("authoritative check is invalid: {0}")]
    InvalidChecks(String),
    #[error("retained original id is blank")]
    BlankRetainedOriginalId,
    #[error("retained original id {0} is duplicated")]
    DuplicateRetainedOriginalId(String),
    #[error("retained original {0} has an invalid digest")]
    InvalidRetainedOriginalDigest(String),
    #[error("retained original {0} has an invalid byte length")]
    InvalidRetainedOriginalLength(String),
    #[error("identity check failed: expected {expected}, got {actual}")]
    IdentityViolation { expected: String, actual: String },
    #[error("permission check failed: missing {0}")]
    PermissionViolation(String),
    #[error("data classification {classification:?} exceeds maximum {maximum:?}")]
    DataClassificationViolation {
        classification: DataClassification,
        maximum: DataClassification,
    },
    #[error("sealed payload {bytes} bytes exceeds quota {limit} bytes")]
    QuotaExceeded { bytes: u64, limit: u64 },
    #[error(
        "sealed payload {bytes} bytes leaves less than {minimum_headroom} bytes of headroom in {capacity} bytes"
    )]
    HeadroomInsufficient {
        bytes: u64,
        capacity: u64,
        minimum_headroom: u64,
    },
    #[error("count overflows u64")]
    CountOverflow,
    #[error("payload serialization failed: {0}")]
    Serialization(String),
    #[error("serialized payload drift: expected digest {expected:?}, got {actual:?}")]
    SerializationDrift {
        expected: Sha256Digest,
        actual: Sha256Digest,
    },
    #[error("serialized payload byte length drift: expected {expected}, got {actual}")]
    ByteLengthDrift { expected: u64, actual: u64 },
    #[error("protected field {0} changed")]
    ProtectedFieldChanged(String),
    #[error("recovery handle {0} is missing")]
    RecoveryHandleMissing(String),
    #[error("recovery handle {0} does not match its original or target")]
    RecoveryHandleMismatch(String),
    #[error("recovery handle token for {0} is missing from the final payload")]
    RecoveryHandleTokenMissing(String),
    #[error("recovery handle {0} points to an unavailable original")]
    RecoveryHandleOriginalUnavailable(String),
    #[error("report mismatch: {0}")]
    ReportMismatch(String),
}

/// SHA-256 digest of exact bytes.
pub fn digest_bytes(bytes: &[u8]) -> Sha256Digest {
    crate::canon::sha256_bytes(bytes)
}

/// Deterministic canonical serialization of a payload manifest.
pub fn serialize_payload_manifest(
    manifest: &PayloadManifest,
) -> Result<Vec<u8>, TokenPolicySelectorError> {
    serde_json::to_vec(manifest)
        .map_err(|error| TokenPolicySelectorError::Serialization(error.to_string()))
}

/// Digest of the serialized authoritative checks.
pub fn digest_checks(
    checks: &AuthoritativeChecks,
) -> Result<Sha256Digest, TokenPolicySelectorError> {
    serde_json::to_vec(checks)
        .map(|bytes| digest_bytes(&bytes))
        .map_err(|error| TokenPolicySelectorError::Serialization(error.to_string()))
}

/// Digest of the serialized tool framing.
pub fn digest_tool_framing(
    framing: &ToolFraming,
) -> Result<Sha256Digest, TokenPolicySelectorError> {
    serde_json::to_vec(framing)
        .map(|bytes| digest_bytes(&bytes))
        .map_err(|error| TokenPolicySelectorError::Serialization(error.to_string()))
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

fn zero_digest() -> Sha256Digest {
    Sha256Digest([0u8; 32])
}

fn to_u64(length: usize) -> Result<u64, TokenPolicySelectorError> {
    u64::try_from(length).map_err(|_| TokenPolicySelectorError::CountOverflow)
}

fn to_u32(length: usize) -> Result<u32, TokenPolicySelectorError> {
    u32::try_from(length).map_err(|_| TokenPolicySelectorError::CountOverflow)
}

fn validate_checks(checks: &AuthoritativeChecks) -> Result<(), TokenPolicySelectorError> {
    if blank(&checks.identity.required_actor) {
        return Err(TokenPolicySelectorError::InvalidChecks(
            "identity.required_actor is blank".into(),
        ));
    }
    let mut required = BTreeSet::new();
    for permission in &checks.permission.required_permissions {
        if blank(permission) {
            return Err(TokenPolicySelectorError::InvalidChecks(
                "permission.required_permissions contains a blank entry".into(),
            ));
        }
        if !required.insert(permission.clone()) {
            return Err(TokenPolicySelectorError::InvalidChecks(format!(
                "permission.required_permissions contains duplicate {permission}"
            )));
        }
    }
    if checks.quota.max_payload_bytes == 0 {
        return Err(TokenPolicySelectorError::InvalidChecks(
            "quota.max_payload_bytes must be positive".into(),
        ));
    }
    if checks.headroom.capacity_bytes == 0 {
        return Err(TokenPolicySelectorError::InvalidChecks(
            "headroom.capacity_bytes must be positive".into(),
        ));
    }
    if checks
        .headroom
        .capacity_bytes
        .checked_sub(checks.headroom.minimum_headroom_bytes)
        .is_none()
    {
        return Err(TokenPolicySelectorError::InvalidChecks(
            "headroom.minimum_headroom_bytes exceeds capacity_bytes".into(),
        ));
    }
    Ok(())
}

fn validate_manifest(manifest: &PayloadManifest) -> Result<(), TokenPolicySelectorError> {
    if blank(&manifest.actor) {
        return Err(TokenPolicySelectorError::BlankPayloadField("actor".into()));
    }
    let mut permissions = BTreeSet::new();
    for permission in &manifest.permissions {
        if blank(permission) {
            return Err(TokenPolicySelectorError::BlankPermission(
                permission.clone(),
            ));
        }
        if !permissions.insert(permission.clone()) {
            return Err(TokenPolicySelectorError::DuplicatePermission(
                permission.clone(),
            ));
        }
    }
    let mut component_ids = BTreeSet::new();
    for segment in &manifest.static_instructions {
        if blank(&segment.id) {
            return Err(TokenPolicySelectorError::BlankPayloadField(
                "instruction.id".into(),
            ));
        }
        if !component_ids.insert(segment.id.clone()) {
            return Err(TokenPolicySelectorError::DuplicatePayloadComponentId(
                segment.id.clone(),
            ));
        }
        if blank(&segment.content) {
            return Err(TokenPolicySelectorError::BlankPayloadField(
                "instruction.content".into(),
            ));
        }
    }
    for tool in &manifest.tools {
        if blank(&tool.id) {
            return Err(TokenPolicySelectorError::BlankPayloadField(
                "tool.id".into(),
            ));
        }
        if !component_ids.insert(tool.id.clone()) {
            return Err(TokenPolicySelectorError::DuplicatePayloadComponentId(
                tool.id.clone(),
            ));
        }
        if blank(&tool.name) {
            return Err(TokenPolicySelectorError::BlankPayloadField(
                "tool.name".into(),
            ));
        }
        if blank(&tool.schema) {
            return Err(TokenPolicySelectorError::BlankPayloadField(
                "tool.schema".into(),
            ));
        }
    }
    if blank(&manifest.tail.id) {
        return Err(TokenPolicySelectorError::BlankPayloadField(
            "tail.id".into(),
        ));
    }
    if !component_ids.insert(manifest.tail.id.clone()) {
        return Err(TokenPolicySelectorError::DuplicatePayloadComponentId(
            manifest.tail.id.clone(),
        ));
    }
    if blank(&manifest.tail.content) {
        return Err(TokenPolicySelectorError::BlankPayloadField(
            "tail.content".into(),
        ));
    }
    if blank(&manifest.tool_framing.opening) {
        return Err(TokenPolicySelectorError::BlankPayloadField(
            "tool_framing.opening".into(),
        ));
    }
    if blank(&manifest.tool_framing.closing) {
        return Err(TokenPolicySelectorError::BlankPayloadField(
            "tool_framing.closing".into(),
        ));
    }
    Ok(())
}

fn validate_policy(policy: &TokenPolicy) -> Result<(), TokenPolicySelectorError> {
    if blank(&policy.policy_id) {
        return Err(TokenPolicySelectorError::BlankPolicyId);
    }
    if blank(&policy.policy_version) {
        return Err(TokenPolicySelectorError::BlankPolicyVersion);
    }
    let mut capabilities = BTreeSet::new();
    for declaration in &policy.supported_capabilities {
        if blank(&declaration.id) {
            return Err(TokenPolicySelectorError::BlankCapabilityId(
                declaration.id.clone(),
            ));
        }
        if !capabilities.insert(declaration.id.clone()) {
            return Err(TokenPolicySelectorError::DuplicateCapabilityId(
                declaration.id.clone(),
            ));
        }
    }
    let mut transform_ids = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for transform in &policy.transforms {
        if blank(&transform.id) {
            return Err(TokenPolicySelectorError::BlankTransformId(
                transform.id.clone(),
            ));
        }
        if !transform_ids.insert(transform.id.clone()) {
            return Err(TokenPolicySelectorError::DuplicateTransformId(
                transform.id.clone(),
            ));
        }
        if blank(&transform.capability) {
            return Err(TokenPolicySelectorError::BlankTransformCapability(
                transform.id.clone(),
            ));
        }
        if blank(transform.target.id()) {
            return Err(TokenPolicySelectorError::BlankTransformTargetId(
                transform.id.clone(),
            ));
        }
        if !targets.insert(transform.target.sort_key()) {
            return Err(TokenPolicySelectorError::DuplicateTransformTarget(format!(
                "{}:{}",
                transform.target.kind_name(),
                transform.target.id()
            )));
        }
        match transform.approval {
            ApprovalStatus::Approved => {
                if transform.approval_reference.as_deref().is_none_or(blank) {
                    return Err(TokenPolicySelectorError::InconsistentApprovalReference(
                        transform.id.clone(),
                    ));
                }
            }
            ApprovalStatus::Pending | ApprovalStatus::Rejected => {
                if transform.approval_reference.is_some() {
                    return Err(TokenPolicySelectorError::InconsistentApprovalReference(
                        transform.id.clone(),
                    ));
                }
            }
            ApprovalStatus::Revoked => {
                if transform.approval_reference.as_deref().is_some_and(blank) {
                    return Err(TokenPolicySelectorError::InconsistentApprovalReference(
                        transform.id.clone(),
                    ));
                }
            }
        }
        if transform.evidence.digest == zero_digest() {
            return Err(TokenPolicySelectorError::InvalidEvidenceDigest(
                transform.id.clone(),
            ));
        }
    }
    Ok(())
}

fn validate_retained_originals(
    originals: &[RetainedOriginal],
) -> Result<(), TokenPolicySelectorError> {
    let mut ids = BTreeSet::new();
    for original in originals {
        if blank(&original.id) {
            return Err(TokenPolicySelectorError::BlankRetainedOriginalId);
        }
        if !ids.insert(original.id.clone()) {
            return Err(TokenPolicySelectorError::DuplicateRetainedOriginalId(
                original.id.clone(),
            ));
        }
        let expected_length = to_u64(original.bytes.len())?;
        if original.byte_length != expected_length {
            return Err(TokenPolicySelectorError::InvalidRetainedOriginalLength(
                original.id.clone(),
            ));
        }
        let expected_digest = digest_bytes(&original.bytes);
        if original.digest == zero_digest() || original.digest != expected_digest {
            return Err(TokenPolicySelectorError::InvalidRetainedOriginalDigest(
                original.id.clone(),
            ));
        }
    }
    Ok(())
}

fn validate_request(request: &TokenPolicySelectionRequest) -> Result<(), TokenPolicySelectorError> {
    for version in [
        request.schema_version,
        request.policy.schema_version,
        request.payload.schema_version,
    ] {
        if version != SchemaVersion::V1 {
            return Err(TokenPolicySelectorError::UnsupportedSchema(version));
        }
    }
    validate_policy(&request.policy)?;
    validate_manifest(&request.payload.manifest)?;
    validate_checks(&request.payload.checks)?;
    validate_retained_originals(&request.retained_originals)?;
    Ok(())
}

fn target_content<'a>(manifest: &'a PayloadManifest, target: &TransformTarget) -> Option<&'a str> {
    match target {
        TransformTarget::Instruction { id } => manifest
            .static_instructions
            .iter()
            .find(|segment| segment.id == *id)
            .map(|segment| segment.content.as_str()),
        TransformTarget::Tool { id } => manifest
            .tools
            .iter()
            .find(|tool| tool.id == *id)
            .map(|tool| tool.schema.as_str()),
        TransformTarget::Tail { id } => {
            (manifest.tail.id == *id).then_some(manifest.tail.content.as_str())
        }
    }
}

fn set_target_content(
    manifest: &mut PayloadManifest,
    target: &TransformTarget,
    content: String,
) -> Result<(), TokenPolicySelectorError> {
    match target {
        TransformTarget::Instruction { id } => {
            let Some(segment) = manifest
                .static_instructions
                .iter_mut()
                .find(|segment| segment.id == *id)
            else {
                return Err(TokenPolicySelectorError::ReportMismatch(
                    "transform target disappeared".into(),
                ));
            };
            segment.content = content;
        }
        TransformTarget::Tool { id } => {
            let Some(tool) = manifest.tools.iter_mut().find(|tool| tool.id == *id) else {
                return Err(TokenPolicySelectorError::ReportMismatch(
                    "transform target disappeared".into(),
                ));
            };
            tool.schema = content;
        }
        TransformTarget::Tail { id } => {
            if manifest.tail.id != *id {
                return Err(TokenPolicySelectorError::ReportMismatch(
                    "transform target disappeared".into(),
                ));
            }
            manifest.tail.content = content;
        }
    }
    Ok(())
}

fn find_retained_original<'a>(
    request: &'a TokenPolicySelectionRequest,
    content: &str,
) -> Option<&'a RetainedOriginal> {
    request
        .retained_originals
        .iter()
        .filter(|original| original.bytes.as_slice() == content.as_bytes())
        .min_by(|left, right| left.id.cmp(&right.id))
}

fn skip_reason(
    request: &TokenPolicySelectionRequest,
    transform: &TokenPolicyTransform,
    manifest: &PayloadManifest,
) -> Option<TransformSkipReason> {
    match transform.approval {
        ApprovalStatus::Approved => {}
        ApprovalStatus::Pending => return Some(TransformSkipReason::Unapproved),
        ApprovalStatus::Rejected => return Some(TransformSkipReason::Rejected),
        ApprovalStatus::Revoked => return Some(TransformSkipReason::Revoked),
    }
    match request
        .policy
        .supported_capabilities
        .iter()
        .find(|declaration| declaration.id == transform.capability)
    {
        None => return Some(TransformSkipReason::UnknownCapability),
        Some(declaration) if !declaration.supported => {
            return Some(TransformSkipReason::UnsupportedCapability);
        }
        Some(_) => {}
    }
    if transform.evidence.strength != EvidenceStrength::Sufficient {
        return Some(TransformSkipReason::InsufficientEvidence);
    }
    let Some(original) = target_content(manifest, &transform.target) else {
        return Some(TransformSkipReason::TargetNotFound);
    };
    if !transform.original_retained {
        return Some(TransformSkipReason::UnavailableOriginal);
    }
    if find_retained_original(request, original).is_none() {
        return Some(TransformSkipReason::UnavailableOriginal);
    }
    None
}

fn apply_transform_content(kind: TransformKind, original: &str, token: &str) -> String {
    match kind {
        TransformKind::RecoveryReference => token.to_string(),
        TransformKind::CollapseWhitespace => {
            let mut collapsed = String::new();
            let mut pending_space = false;
            for character in original.chars() {
                if character.is_ascii_whitespace() {
                    pending_space = true;
                } else {
                    if pending_space && !collapsed.is_empty() {
                        collapsed.push(' ');
                    }
                    pending_space = false;
                    collapsed.push(character);
                }
            }
            if collapsed.is_empty() {
                token.to_string()
            } else {
                format!("{collapsed} {token}")
            }
        }
        TransformKind::DeduplicateLines => {
            let mut seen = BTreeSet::new();
            let mut kept: Vec<&str> = Vec::new();
            for line in original.lines() {
                if seen.insert(line) {
                    kept.push(line);
                }
            }
            let joined = kept.join("\n");
            if joined.is_empty() {
                token.to_string()
            } else {
                format!("{joined} {token}")
            }
        }
    }
}

fn validate_invariant_checks(
    manifest: &PayloadManifest,
    checks: &AuthoritativeChecks,
) -> Result<(), TokenPolicySelectorError> {
    if manifest.actor != checks.identity.required_actor {
        return Err(TokenPolicySelectorError::IdentityViolation {
            expected: checks.identity.required_actor.clone(),
            actual: manifest.actor.clone(),
        });
    }
    for required in &checks.permission.required_permissions {
        if !manifest
            .permissions
            .iter()
            .any(|granted| granted == required)
        {
            return Err(TokenPolicySelectorError::PermissionViolation(
                required.clone(),
            ));
        }
    }
    if manifest.data_classification > checks.data_classification.maximum {
        return Err(TokenPolicySelectorError::DataClassificationViolation {
            classification: manifest.data_classification,
            maximum: checks.data_classification.maximum,
        });
    }
    Ok(())
}

fn validate_all_checks(
    manifest: &PayloadManifest,
    checks: &AuthoritativeChecks,
    serialized_len: u64,
) -> Result<(), TokenPolicySelectorError> {
    validate_invariant_checks(manifest, checks)?;
    if serialized_len > checks.quota.max_payload_bytes {
        return Err(TokenPolicySelectorError::QuotaExceeded {
            bytes: serialized_len,
            limit: checks.quota.max_payload_bytes,
        });
    }
    let available = checks
        .headroom
        .capacity_bytes
        .checked_sub(checks.headroom.minimum_headroom_bytes)
        .ok_or_else(|| {
            TokenPolicySelectorError::InvalidChecks(
                "headroom.minimum_headroom_bytes exceeds capacity_bytes".into(),
            )
        })?;
    if serialized_len > available {
        return Err(TokenPolicySelectorError::HeadroomInsufficient {
            bytes: serialized_len,
            capacity: checks.headroom.capacity_bytes,
            minimum_headroom: checks.headroom.minimum_headroom_bytes,
        });
    }
    Ok(())
}

fn validate_protected_fields(
    original: &PayloadManifest,
    final_manifest: &PayloadManifest,
    applied: &[AppliedTransform],
) -> Result<(), TokenPolicySelectorError> {
    // Only components targeted by an applied transform may change content.
    // Skipped, rejected, or revoked transforms never legitimately mutate a
    // component.
    let mut targeted = std::collections::BTreeSet::new();
    for transform in applied {
        targeted.insert(transform.target.id().to_string());
    }
    if original.actor != final_manifest.actor {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "actor".into(),
        ));
    }
    if original.permissions != final_manifest.permissions {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "permissions".into(),
        ));
    }
    if original.data_classification != final_manifest.data_classification {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "data_classification".into(),
        ));
    }
    if original.tool_framing != final_manifest.tool_framing {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "tool_framing".into(),
        ));
    }
    if original.static_instructions.len() != final_manifest.static_instructions.len() {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "static_instructions".into(),
        ));
    }
    for (before, after) in original
        .static_instructions
        .iter()
        .zip(&final_manifest.static_instructions)
    {
        if before.id != after.id {
            return Err(TokenPolicySelectorError::ProtectedFieldChanged(
                "instruction_id".into(),
            ));
        }
        if !targeted.contains(&before.id) && before.content != after.content {
            return Err(TokenPolicySelectorError::ProtectedFieldChanged(
                "instruction_content".into(),
            ));
        }
    }
    if original.tools.len() != final_manifest.tools.len() {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "tools".into(),
        ));
    }
    for (before, after) in original.tools.iter().zip(&final_manifest.tools) {
        if before.id != after.id {
            return Err(TokenPolicySelectorError::ProtectedFieldChanged(
                "tool_id".into(),
            ));
        }
        if before.name != after.name {
            return Err(TokenPolicySelectorError::ProtectedFieldChanged(
                "tool_name".into(),
            ));
        }
        if !targeted.contains(&before.id) && before.schema != after.schema {
            return Err(TokenPolicySelectorError::ProtectedFieldChanged(
                "tool_schema".into(),
            ));
        }
    }
    if original.tail.id != final_manifest.tail.id {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "tail_id".into(),
        ));
    }
    if !targeted.contains(&original.tail.id) && original.tail.content != final_manifest.tail.content
    {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "tail_content".into(),
        ));
    }
    Ok(())
}

fn is_strictly_sorted<'a>(items: impl Iterator<Item = &'a str>) -> bool {
    let mut previous: Option<&str> = None;
    for item in items {
        if previous.is_some_and(|last| last >= item) {
            return false;
        }
        previous = Some(item);
    }
    true
}

fn verify_report_records(
    request: &TokenPolicySelectionRequest,
    report: &TokenPolicySelectionReport,
) -> Result<(), TokenPolicySelectorError> {
    let policy_transforms: BTreeMap<&str, &TokenPolicyTransform> = request
        .policy
        .transforms
        .iter()
        .map(|transform| (transform.id.as_str(), transform))
        .collect();

    let mut expected_evidence: Vec<EvidenceDigestRecord> = request
        .policy
        .transforms
        .iter()
        .map(|transform| EvidenceDigestRecord {
            transform_id: transform.id.clone(),
            digest: transform.evidence.digest,
            strength: transform.evidence.strength,
        })
        .collect();
    expected_evidence.sort_by(|left, right| left.transform_id.cmp(&right.transform_id));
    if report.evidence_digests != expected_evidence {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "evidence digests".into(),
        ));
    }

    if !is_strictly_sorted(
        report
            .applied
            .iter()
            .map(|applied| applied.transform_id.as_str()),
    ) {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "applied ordering".into(),
        ));
    }
    if !is_strictly_sorted(
        report
            .skipped
            .iter()
            .map(|skipped| skipped.transform_id.as_str()),
    ) {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "skipped ordering".into(),
        ));
    }
    let mut recorded_ids: Vec<&str> = report
        .applied
        .iter()
        .map(|applied| applied.transform_id.as_str())
        .chain(
            report
                .skipped
                .iter()
                .map(|skipped| skipped.transform_id.as_str()),
        )
        .collect();
    recorded_ids.sort_unstable();
    let mut policy_ids: Vec<&str> = request
        .policy
        .transforms
        .iter()
        .map(|transform| transform.id.as_str())
        .collect();
    policy_ids.sort_unstable();
    if recorded_ids != policy_ids {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "transform partition".into(),
        ));
    }

    let mut referenced_handles = BTreeSet::new();
    for applied in &report.applied {
        let Some(policy_transform) = policy_transforms.get(applied.transform_id.as_str()) else {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "unknown applied transform {}",
                applied.transform_id
            )));
        };
        if policy_transform.kind != applied.kind
            || policy_transform.target != applied.target
            || policy_transform.evidence.digest != applied.evidence_digest
        {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "applied transform {} differs from policy",
                applied.transform_id
            )));
        }
        if skip_reason(request, policy_transform, &request.payload.manifest).is_some() {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "applied transform {} is not eligible",
                applied.transform_id
            )));
        }
        if applied.span.target != applied.target {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "applied span target for {}",
                applied.transform_id
            )));
        }
        let expected_handle_id = format!("handle:{}", applied.transform_id);
        if applied.recovery_handle_id != expected_handle_id {
            return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
                applied.recovery_handle_id.clone(),
            ));
        }
        let Some(handle) = report
            .recovery_handles
            .iter()
            .find(|handle| handle.id == expected_handle_id)
        else {
            return Err(TokenPolicySelectorError::RecoveryHandleMissing(
                expected_handle_id,
            ));
        };
        if !referenced_handles.insert(handle.id.clone()) {
            return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
                handle.id.clone(),
            ));
        }
        if handle.transform_id != applied.transform_id
            || handle.kind != applied.kind
            || handle.target != applied.target
        {
            return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
                handle.id.clone(),
            ));
        }
        let Some(original_content) = target_content(&request.payload.manifest, &applied.target)
        else {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "original target missing for {}",
                applied.transform_id
            )));
        };
        let original_bytes = original_content.as_bytes();
        let original_digest = digest_bytes(original_bytes);
        let original_len = to_u64(original_bytes.len())?;
        if applied.span.before_digest != original_digest
            || applied.span.before_byte_length != original_len
        {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "before span for {}",
                applied.transform_id
            )));
        }
        if handle.original_digest != original_digest || handle.original_byte_length != original_len
        {
            return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
                handle.id.clone(),
            ));
        }
        let Some(final_content) = target_content(&report.sealed_payload.manifest, &applied.target)
        else {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "final target missing for {}",
                applied.transform_id
            )));
        };
        let final_bytes = final_content.as_bytes();
        let final_digest = digest_bytes(final_bytes);
        let final_len = to_u64(final_bytes.len())?;
        if applied.span.after_digest != final_digest || applied.span.after_byte_length != final_len
        {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "after span for {}",
                applied.transform_id
            )));
        }
        let expected_token = format!("[recovery:{expected_handle_id}]");
        if handle.token != expected_token {
            return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
                handle.id.clone(),
            ));
        }
        let token_ok = match handle.kind {
            TransformKind::RecoveryReference => final_content == handle.token.as_str(),
            TransformKind::CollapseWhitespace | TransformKind::DeduplicateLines => {
                final_content.contains(handle.token.as_str())
            }
        };
        if !token_ok {
            return Err(TokenPolicySelectorError::RecoveryHandleTokenMissing(
                handle.id.clone(),
            ));
        }
        let expected_content =
            apply_transform_content(handle.kind, original_content, &expected_token);
        if final_content != expected_content {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "transformed output for {}",
                applied.transform_id
            )));
        }
        let Some(expected_original) = find_retained_original(request, original_content) else {
            return Err(TokenPolicySelectorError::RecoveryHandleOriginalUnavailable(
                handle.id.clone(),
            ));
        };
        let Some(retained) = request
            .retained_originals
            .iter()
            .find(|original| original.id == handle.original_id)
        else {
            return Err(TokenPolicySelectorError::RecoveryHandleOriginalUnavailable(
                handle.id.clone(),
            ));
        };
        if handle.original_id != expected_original.id
            || retained.digest != handle.original_digest
            || retained.byte_length != handle.original_byte_length
            || retained.bytes.as_slice() != original_bytes
        {
            return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
                handle.id.clone(),
            ));
        }
    }
    if referenced_handles.len() != report.recovery_handles.len() {
        return Err(TokenPolicySelectorError::RecoveryHandleMismatch(
            "unreferenced recovery handle".into(),
        ));
    }

    for skipped in &report.skipped {
        let Some(policy_transform) = policy_transforms.get(skipped.transform_id.as_str()) else {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "unknown skipped transform {}",
                skipped.transform_id
            )));
        };
        if policy_transform.kind != skipped.kind
            || policy_transform.target != skipped.target
            || policy_transform.capability != skipped.capability
            || policy_transform.evidence.digest != skipped.evidence_digest
        {
            return Err(TokenPolicySelectorError::ReportMismatch(format!(
                "skipped transform {} differs from policy",
                skipped.transform_id
            )));
        }
        match skip_reason(request, policy_transform, &request.payload.manifest) {
            Some(reason) if reason == skipped.reason => {}
            _ => {
                return Err(TokenPolicySelectorError::ReportMismatch(format!(
                    "skipped reason for {}",
                    skipped.transform_id
                )));
            }
        }
    }
    Ok(())
}

/// Select eligible transforms, apply them before sealing the known payload,
/// and return the versioned comparison record.
pub fn select_token_policy(
    request: &TokenPolicySelectionRequest,
) -> Result<TokenPolicySelectionReport, TokenPolicySelectorError> {
    validate_request(request)?;

    let baseline_bytes = serialize_payload_manifest(&request.payload.manifest)?;
    let baseline_digest = digest_bytes(&baseline_bytes);
    let baseline_len = to_u64(baseline_bytes.len())?;

    let mut manifest = request.payload.manifest.clone();
    let mut applied = Vec::new();
    let mut skipped = Vec::new();
    let mut recovery_handles = Vec::new();
    let mut evidence_digests = Vec::new();

    let mut transforms: Vec<&TokenPolicyTransform> = request.policy.transforms.iter().collect();
    transforms.sort_by(|left, right| left.id.cmp(&right.id));

    for transform in transforms {
        evidence_digests.push(EvidenceDigestRecord {
            transform_id: transform.id.clone(),
            digest: transform.evidence.digest,
            strength: transform.evidence.strength,
        });
        if let Some(reason) = skip_reason(request, transform, &manifest) {
            skipped.push(SkippedTransform {
                transform_id: transform.id.clone(),
                kind: transform.kind,
                target: transform.target.clone(),
                capability: transform.capability.clone(),
                evidence_digest: transform.evidence.digest,
                reason,
            });
            continue;
        }
        let Some(original_content) =
            target_content(&manifest, &transform.target).map(str::to_owned)
        else {
            skipped.push(SkippedTransform {
                transform_id: transform.id.clone(),
                kind: transform.kind,
                target: transform.target.clone(),
                capability: transform.capability.clone(),
                evidence_digest: transform.evidence.digest,
                reason: TransformSkipReason::TargetNotFound,
            });
            continue;
        };
        let Some(original_id) =
            find_retained_original(request, &original_content).map(|original| original.id.clone())
        else {
            skipped.push(SkippedTransform {
                transform_id: transform.id.clone(),
                kind: transform.kind,
                target: transform.target.clone(),
                capability: transform.capability.clone(),
                evidence_digest: transform.evidence.digest,
                reason: TransformSkipReason::UnavailableOriginal,
            });
            continue;
        };

        let original_bytes = original_content.as_bytes();
        let original_digest = digest_bytes(original_bytes);
        let original_len = to_u64(original_bytes.len())?;
        let handle_id = format!("handle:{}", transform.id);
        let token = format!("[recovery:{handle_id}]");
        let new_content = apply_transform_content(transform.kind, &original_content, &token);
        let new_digest = digest_bytes(new_content.as_bytes());
        let new_len = to_u64(new_content.len())?;
        set_target_content(&mut manifest, &transform.target, new_content)?;

        recovery_handles.push(RecoveryHandle {
            id: handle_id.clone(),
            transform_id: transform.id.clone(),
            kind: transform.kind,
            target: transform.target.clone(),
            original_id,
            original_digest,
            original_byte_length: original_len,
            token,
        });
        applied.push(AppliedTransform {
            transform_id: transform.id.clone(),
            kind: transform.kind,
            target: transform.target.clone(),
            evidence_digest: transform.evidence.digest,
            span: AffectedSpan {
                target: transform.target.clone(),
                before_byte_length: original_len,
                after_byte_length: new_len,
                before_digest: original_digest,
                after_digest: new_digest,
            },
            recovery_handle_id: handle_id,
        });
    }

    let final_bytes = serialize_payload_manifest(&manifest)?;
    let final_digest = digest_bytes(&final_bytes);
    let final_len = to_u64(final_bytes.len())?;
    let tool_framing_digest = digest_tool_framing(&manifest.tool_framing)?;
    let checks_digest = digest_checks(&request.payload.checks)?;
    let sealed_payload = SealedPayload {
        manifest,
        serialized_bytes: final_bytes,
        byte_length: final_len,
        digest: final_digest,
        tool_framing_digest,
    };
    let report = TokenPolicySelectionReport {
        schema_version: request.schema_version,
        policy_id: request.policy.policy_id.clone(),
        policy_version: request.policy.policy_version.clone(),
        before: PayloadSummary {
            byte_length: baseline_len,
            digest: baseline_digest,
        },
        after: PayloadSummary {
            byte_length: final_len,
            digest: final_digest,
        },
        applied,
        skipped,
        recovery_handles,
        evidence_digests,
        checks_digest,
        inference: InferenceAttribution {
            baseline_calls: request.baseline_inference_calls,
            selected_calls: request.baseline_inference_calls,
            added_calls: 0,
        },
        sealed_payload,
    };
    recheck_final_serialization(request, &report)?;
    Ok(report)
}

/// Recompute final serialization bytes and digests, verify tool framing and
/// recovery handles, and re-validate identity, permission, data
/// classification, quota and headroom checks against the final payload.
pub fn recheck_final_serialization(
    request: &TokenPolicySelectionRequest,
    report: &TokenPolicySelectionReport,
) -> Result<FinalSerializationCheck, TokenPolicySelectorError> {
    validate_request(request)?;
    if report.schema_version != request.schema_version {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "schema version".into(),
        ));
    }
    if report.policy_id != request.policy.policy_id {
        return Err(TokenPolicySelectorError::ReportMismatch("policy id".into()));
    }
    if report.policy_version != request.policy.policy_version {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "policy version".into(),
        ));
    }

    let baseline_bytes = serialize_payload_manifest(&request.payload.manifest)?;
    let baseline_digest = digest_bytes(&baseline_bytes);
    let baseline_len = to_u64(baseline_bytes.len())?;
    if report.before.byte_length != baseline_len || report.before.digest != baseline_digest {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "before summary".into(),
        ));
    }

    let sealed = &report.sealed_payload;
    if report.after.byte_length != sealed.byte_length || report.after.digest != sealed.digest {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "after summary".into(),
        ));
    }
    let checks_digest = digest_checks(&request.payload.checks)?;
    if report.checks_digest != checks_digest {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "checks digest".into(),
        ));
    }

    let recomputed_bytes = serialize_payload_manifest(&sealed.manifest)?;
    let recomputed_len = to_u64(recomputed_bytes.len())?;
    if sealed.byte_length != recomputed_len {
        return Err(TokenPolicySelectorError::ByteLengthDrift {
            expected: recomputed_len,
            actual: sealed.byte_length,
        });
    }
    let recomputed_digest = digest_bytes(&recomputed_bytes);
    if sealed.digest != recomputed_digest || sealed.serialized_bytes != recomputed_bytes {
        return Err(TokenPolicySelectorError::SerializationDrift {
            expected: recomputed_digest,
            actual: sealed.digest,
        });
    }
    let tool_framing_digest = digest_tool_framing(&sealed.manifest.tool_framing)?;
    if sealed.tool_framing_digest != tool_framing_digest {
        return Err(TokenPolicySelectorError::ProtectedFieldChanged(
            "tool_framing".into(),
        ));
    }

    validate_all_checks(&sealed.manifest, &request.payload.checks, recomputed_len)?;
    validate_protected_fields(&request.payload.manifest, &sealed.manifest, &report.applied)?;
    verify_report_records(request, report)?;
    if report.inference.baseline_calls != request.baseline_inference_calls
        || report.inference.selected_calls != request.baseline_inference_calls
        || report.inference.added_calls != 0
    {
        return Err(TokenPolicySelectorError::ReportMismatch(
            "inference attribution".into(),
        ));
    }

    Ok(FinalSerializationCheck {
        payload_digest: recomputed_digest,
        byte_length: recomputed_len,
        tool_framing_digest,
        checks_digest,
        recovery_handles_verified: to_u32(report.recovery_handles.len())?,
        applied_count: to_u32(report.applied.len())?,
        skipped_count: to_u32(report.skipped.len())?,
    })
}
