//! Deterministic ordering of eligible static instructions and tool definitions,
//! append-only variable tails, and cache-aware boundary selection in
//! harness-owned prompts (roadmap P19.15).
//!
//! The module owns one pure request type. [`build_prompt_prefix_layout`]
//! validates the request fail-closed, filters components by eligibility,
//! sorts them deterministically, renders the static prefix, appends the
//! variable tails after the static boundary, and records privacy-safe
//! fingerprints (ids, kinds, digests, byte accounting) without retaining
//! raw prompt text in any serialized report.
//!
//! Ordering rules:
//! - Instructions are ordered by explicit precedence (developer, system,
//!   user), then descending priority, then ascending id. Precedence is never
//!   reordered.
//! - Tools are ordered by ascending order, then priority, then ascending id.
//! - Variable tails keep their given order and are appended after the static
//!   boundary; they can never be inserted before it.
//! - The cache boundary is the first legal (component-aligned) boundary at or
//!   after the stable static prefix. Components are never split, padded, or
//!   reordered to reach a threshold.
//!
//! Fail-closed validation rejects unsupported schema versions, duplicate or
//! blank ids, blank content, missing explicit instruction precedence, and
//! invalid boundaries or overflowing byte arithmetic.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{SchemaVersion, content_sha256};

// ---------------------------------------------------------------------------
// Kinds
// ---------------------------------------------------------------------------

/// Kind of one prompt component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ComponentKind {
    Instruction,
    ToolDefinition,
    VariableTail,
}

/// Explicit instruction precedence. Precedence is never reordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InstructionPrecedence {
    Developer,
    System,
    User,
}

/// Provider prompt caching support recorded for a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheSupportKind {
    Automatic,
    Explicit,
    Unavailable,
    Opaque,
}

/// Kind of the first changed component when two layouts are compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeKind {
    Timestamp,
    ToolOrder,
    Schema,
    Instruction,
    Scope,
    Policy,
    Tail,
}

/// Reason a cache comparison is not eligible for reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheMissReason {
    PrefixChanged,
    ScopeOrPolicyChanged,
    ToolChanged,
    Expired,
    ProviderSwitched,
    Unsupported,
    Unavailable,
    Opaque,
    Admission,
    TailChanged,
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

/// Versioned policy scope for a prompt layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptPolicy {
    pub version: u64,
    pub scope: String,
}

/// A static instruction candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticInstruction {
    pub id: String,
    /// Explicit precedence; missing precedence fails closed.
    pub precedence: Option<InstructionPrecedence>,
    pub priority: u32,
    pub scope: String,
    pub policy_version: u64,
    pub text: String,
    pub eligible: bool,
}

/// A static tool definition candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolDefinition {
    pub id: String,
    pub schema_version: SchemaVersion,
    pub schema_text: String,
    pub order: u32,
    pub priority: u32,
    pub scope: String,
    pub policy_version: u64,
    pub eligible: bool,
}

/// An append-only variable tail. Tails keep their order and are appended
/// after the static boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VariableTail {
    pub id: String,
    pub text: String,
}

/// Provider cache profile for a route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCacheProfile {
    pub support_kind: CacheSupportKind,
    pub route: String,
    pub provider: String,
    pub expiry_sequence: u64,
}

/// A provider switch event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSwitch {
    pub from: String,
    pub to: String,
}

/// Request for building a harness-owned prompt layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptPrefixLayoutRequest {
    pub schema_version: SchemaVersion,
    pub sequence: u64,
    pub policy: PromptPolicy,
    pub instructions: Vec<StaticInstruction>,
    pub tools: Vec<ToolDefinition>,
    pub tails: Vec<VariableTail>,
    pub provider: ProviderCacheProfile,
    pub admission_budget: Option<u64>,
}

/// Request for comparing a previous layout fingerprint against the current
/// layout for cache reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptPrefixLayoutComparisonRequest {
    pub schema_version: SchemaVersion,
    pub sequence: u64,
    pub policy: PromptPolicy,
    pub instructions: Vec<StaticInstruction>,
    pub tools: Vec<ToolDefinition>,
    pub tails: Vec<VariableTail>,
    pub provider: ProviderCacheProfile,
    pub previous: PromptPrefixLayout,
    pub provider_switch: Option<ProviderSwitch>,
    pub admission_budget: Option<u64>,
}

// ---------------------------------------------------------------------------
// Outputs
// ---------------------------------------------------------------------------

/// One rendered component with privacy-safe accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptLayoutComponent {
    pub id: String,
    pub kind: ComponentKind,
    pub offset: u64,
    pub byte_length: u64,
    pub digest: String,
}

/// Privacy-safe prompt layout report. Contains ids, kinds, digests and byte
/// accounting only; raw prompt text is never retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptPrefixLayout {
    pub sequence: u64,
    pub policy_version: u64,
    pub scope: String,
    pub provider: String,
    pub support_kind: CacheSupportKind,
    pub components: Vec<PromptLayoutComponent>,
    pub static_prefix_digest: String,
    pub boundary_offset: u64,
    pub total_bytes: u64,
}

/// Cache comparison record: whether reuse is eligible, the miss reason, the
/// first changed component kind, and the privacy-safe fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromptCacheComparison {
    pub reuse_eligible: bool,
    pub miss_reason: Option<CacheMissReason>,
    pub first_changed: Option<ChangeKind>,
    pub previous_static_prefix_digest: String,
    pub current_static_prefix_digest: String,
    pub current: PromptPrefixLayout,
}

// ---------------------------------------------------------------------------
// Error
// ---------------------------------------------------------------------------

/// Fail-closed error for the prompt prefix layout module.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PromptPrefixLayoutError {
    #[error("unsupported schema version {version}")]
    UnsupportedSchema { version: u32 },
    #[error("duplicate component id {id}")]
    DuplicateId { id: String },
    #[error("blank component id")]
    BlankId,
    #[error("blank content for component {id}")]
    BlankContent { id: String },
    #[error("missing explicit precedence for instruction {id}")]
    MissingPrecedence { id: String },
    #[error("invalid boundary offset {offset}")]
    InvalidBoundary { offset: u64 },
    #[error("prompt total {total} bytes exceed admission budget {budget}")]
    AdmissionBlocked { total: u64, budget: u64 },
    #[error("invalid provider switch event")]
    InvalidProviderSwitch,
    #[error("byte arithmetic overflowed")]
    Overflow,
    #[error("blank {field}")]
    BlankField { field: String },
}

// ---------------------------------------------------------------------------
// Internal rendering helpers
// ---------------------------------------------------------------------------

/// One rendered segment of prompt bytes.
struct Segment {
    id: String,
    kind: ComponentKind,
    bytes: Vec<u8>,
}

/// Intermediate render result.
struct RenderedLayout {
    static_prefix: Vec<u8>,
    segments: Vec<Segment>,
    components: Vec<PromptLayoutComponent>,
    boundary_offset: u64,
    total_bytes: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = content_sha256(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest.0 {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn precedence_rank(precedence: InstructionPrecedence) -> u8 {
    match precedence {
        InstructionPrecedence::Developer => 2,
        InstructionPrecedence::System => 1,
        InstructionPrecedence::User => 0,
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

fn validate_request(request: &PromptPrefixLayoutRequest) -> Result<(), PromptPrefixLayoutError> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(PromptPrefixLayoutError::UnsupportedSchema {
            version: request.schema_version.get(),
        });
    }
    if request.policy.scope.trim().is_empty() {
        return Err(PromptPrefixLayoutError::BlankField {
            field: "policy.scope".to_string(),
        });
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for instruction in &request.instructions {
        if instruction.id.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankId);
        }
        if !seen.insert(instruction.id.clone()) {
            return Err(PromptPrefixLayoutError::DuplicateId {
                id: instruction.id.clone(),
            });
        }
        if instruction.text.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankContent {
                id: instruction.id.clone(),
            });
        }
        if instruction.scope.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankField {
                field: "instructions[].scope".to_string(),
            });
        }
        if instruction.precedence.is_none() {
            return Err(PromptPrefixLayoutError::MissingPrecedence {
                id: instruction.id.clone(),
            });
        }
    }
    for tool in &request.tools {
        if tool.id.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankId);
        }
        if !seen.insert(tool.id.clone()) {
            return Err(PromptPrefixLayoutError::DuplicateId {
                id: tool.id.clone(),
            });
        }
        if tool.schema_version != SchemaVersion::V1 {
            return Err(PromptPrefixLayoutError::UnsupportedSchema {
                version: tool.schema_version.get(),
            });
        }
        if tool.schema_text.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankContent {
                id: tool.id.clone(),
            });
        }
        if tool.scope.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankField {
                field: "tools[].scope".to_string(),
            });
        }
    }
    for tail in &request.tails {
        if tail.id.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankId);
        }
        if !seen.insert(tail.id.clone()) {
            return Err(PromptPrefixLayoutError::DuplicateId {
                id: tail.id.clone(),
            });
        }
        if tail.text.trim().is_empty() {
            return Err(PromptPrefixLayoutError::BlankContent {
                id: tail.id.clone(),
            });
        }
    }
    if request.provider.provider.trim().is_empty() || request.provider.route.trim().is_empty() {
        return Err(PromptPrefixLayoutError::BlankField {
            field: "provider.provider".to_string(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ordering
// ---------------------------------------------------------------------------

fn sort_instructions(instructions: &mut Vec<&StaticInstruction>) {
    instructions.sort_by(|a, b| {
        let rank_a = precedence_rank(a.precedence.expect("validated precedence"));
        let rank_b = precedence_rank(b.precedence.expect("validated precedence"));
        rank_b
            .cmp(&rank_a)
            .then(b.priority.cmp(&a.priority))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn sort_tools(tools: &mut Vec<&ToolDefinition>) {
    tools.sort_by(|a, b| {
        a.order
            .cmp(&b.order)
            .then(a.priority.cmp(&b.priority))
            .then_with(|| a.id.cmp(&b.id))
    });
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn render_instruction_segment(instruction: &StaticInstruction) -> Segment {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"# instruction ");
    bytes.extend_from_slice(instruction.id.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(instruction.text.as_bytes());
    bytes.push(b'\n');
    Segment {
        id: instruction.id.clone(),
        kind: ComponentKind::Instruction,
        bytes,
    }
}

fn render_tool_segment(tool: &ToolDefinition) -> Segment {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"# tool ");
    bytes.extend_from_slice(tool.id.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(tool.schema_text.as_bytes());
    bytes.push(b'\n');
    Segment {
        id: tool.id.clone(),
        kind: ComponentKind::ToolDefinition,
        bytes,
    }
}

fn render_tail_segment(tail: &VariableTail) -> Segment {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"# tail ");
    bytes.extend_from_slice(tail.id.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(tail.text.as_bytes());
    bytes.push(b'\n');
    Segment {
        id: tail.id.clone(),
        kind: ComponentKind::VariableTail,
        bytes,
    }
}

fn select_boundary(
    components: &[PromptLayoutComponent],
    minimum: u64,
) -> Result<u64, PromptPrefixLayoutError> {
    let mut end: u64 = 0;
    if minimum == 0 {
        return Ok(0);
    }
    for component in components {
        end = end
            .checked_add(component.byte_length)
            .ok_or(PromptPrefixLayoutError::Overflow)?;
        if end >= minimum {
            return Ok(end);
        }
    }
    Err(PromptPrefixLayoutError::InvalidBoundary { offset: minimum })
}

fn render_layout(
    request: &PromptPrefixLayoutRequest,
) -> Result<RenderedLayout, PromptPrefixLayoutError> {
    let mut instructions: Vec<&StaticInstruction> = request
        .instructions
        .iter()
        .filter(|instruction| instruction.eligible)
        .collect();
    sort_instructions(&mut instructions);
    let mut tools: Vec<&ToolDefinition> =
        request.tools.iter().filter(|tool| tool.eligible).collect();
    sort_tools(&mut tools);

    let static_segments: Vec<Segment> = instructions
        .iter()
        .map(|instruction| render_instruction_segment(instruction))
        .chain(tools.iter().map(|tool| render_tool_segment(tool)))
        .collect();
    let tail_segments: Vec<Segment> = request.tails.iter().map(render_tail_segment).collect();

    let mut static_prefix: Vec<u8> = Vec::new();
    let mut components: Vec<PromptLayoutComponent> = Vec::new();
    for segment in &static_segments {
        let offset = static_prefix.len() as u64;
        let byte_length = segment.bytes.len() as u64;
        let digest = sha256_hex(&segment.bytes);
        components.push(PromptLayoutComponent {
            id: segment.id.clone(),
            kind: segment.kind,
            offset,
            byte_length,
            digest,
        });
        static_prefix.extend_from_slice(&segment.bytes);
    }
    let static_length = static_prefix.len() as u64;

    let mut total_bytes = static_length;
    for segment in &tail_segments {
        let byte_length = segment.bytes.len() as u64;
        let offset = total_bytes;
        total_bytes = total_bytes
            .checked_add(byte_length)
            .ok_or(PromptPrefixLayoutError::Overflow)?;
        let digest = sha256_hex(&segment.bytes);
        components.push(PromptLayoutComponent {
            id: segment.id.clone(),
            kind: ComponentKind::VariableTail,
            offset,
            byte_length,
            digest,
        });
    }

    let boundary_offset = select_boundary(&components, static_length)?;

    let mut segments: Vec<Segment> = Vec::new();
    segments.extend(static_segments);
    segments.extend(tail_segments);

    Ok(RenderedLayout {
        static_prefix,
        segments,
        components,
        boundary_offset,
        total_bytes,
    })
}

fn check_admission(
    request: &PromptPrefixLayoutRequest,
    total_bytes: u64,
) -> Result<(), PromptPrefixLayoutError> {
    if let Some(budget) = request.admission_budget
        && total_bytes > budget
    {
        return Err(PromptPrefixLayoutError::AdmissionBlocked {
            total: total_bytes,
            budget,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Build a harness-owned prompt layout for one request.
///
/// The returned layout is privacy-safe: it records component ids, kinds,
/// digests and byte accounting, never raw prompt text.
pub fn build_prompt_prefix_layout(
    request: &PromptPrefixLayoutRequest,
) -> Result<PromptPrefixLayout, PromptPrefixLayoutError> {
    validate_request(request)?;
    let rendered = render_layout(request)?;
    check_admission(request, rendered.total_bytes)?;
    Ok(PromptPrefixLayout {
        sequence: request.sequence,
        policy_version: request.policy.version,
        scope: request.policy.scope.clone(),
        provider: request.provider.provider.clone(),
        support_kind: request.provider.support_kind,
        components: rendered.components,
        static_prefix_digest: sha256_hex(&rendered.static_prefix),
        boundary_offset: rendered.boundary_offset,
        total_bytes: rendered.total_bytes,
    })
}

/// Render only the static prefix bytes (eligible instructions and tool
/// definitions, without the variable tails).
pub fn render_static_prefix_bytes(
    request: &PromptPrefixLayoutRequest,
) -> Result<Vec<u8>, PromptPrefixLayoutError> {
    validate_request(request)?;
    let rendered = render_layout(request)?;
    let mut bytes: Vec<u8> = Vec::new();
    for segment in &rendered.segments {
        if segment.kind == ComponentKind::VariableTail {
            break;
        }
        bytes.extend_from_slice(&segment.bytes);
    }
    Ok(bytes)
}

/// Render the full prompt bytes (static prefix plus variable tails) for a
/// request. This is the byte-level view used for golden comparisons.
pub fn render_prompt_bytes(
    request: &PromptPrefixLayoutRequest,
) -> Result<Vec<u8>, PromptPrefixLayoutError> {
    validate_request(request)?;
    let rendered = render_layout(request)?;
    check_admission(request, rendered.total_bytes)?;
    let mut bytes: Vec<u8> = Vec::new();
    for segment in &rendered.segments {
        bytes.extend_from_slice(&segment.bytes);
    }
    Ok(bytes)
}

/// Compare a previous layout fingerprint with the current layout and report
/// whether provider prompt cache reuse is eligible.
pub fn compare_prompt_prefix_layouts(
    request: &PromptPrefixLayoutComparisonRequest,
) -> Result<PromptCacheComparison, PromptPrefixLayoutError> {
    let build_request = PromptPrefixLayoutRequest {
        schema_version: request.schema_version,
        sequence: request.sequence,
        policy: request.policy.clone(),
        instructions: request.instructions.clone(),
        tools: request.tools.clone(),
        tails: request.tails.clone(),
        provider: request.provider.clone(),
        admission_budget: None,
    };
    let current = build_prompt_prefix_layout(&build_request)?;
    let previous = &request.previous;

    let mut miss_reason: Option<CacheMissReason> = None;
    if request.provider.support_kind == CacheSupportKind::Unavailable {
        miss_reason = Some(CacheMissReason::Unavailable);
    } else if request.provider.support_kind == CacheSupportKind::Opaque {
        miss_reason = Some(CacheMissReason::Opaque);
    }
    let provider_switched = match &request.provider_switch {
        Some(switch) => switch.from != previous.provider || switch.to != request.provider.provider,
        None => previous.provider != request.provider.provider,
    };
    if miss_reason.is_none() && provider_switched {
        miss_reason = Some(CacheMissReason::ProviderSwitched);
    }
    if miss_reason.is_none() && request.sequence > request.provider.expiry_sequence {
        miss_reason = Some(CacheMissReason::Expired);
    }

    let first_changed = first_changed_kind(previous, &current);
    if miss_reason.is_none() {
        match first_changed {
            None => {}
            Some(ChangeKind::Policy) | Some(ChangeKind::Scope) => {
                miss_reason = Some(CacheMissReason::ScopeOrPolicyChanged);
            }
            Some(ChangeKind::ToolOrder) | Some(ChangeKind::Schema) => {
                miss_reason = Some(CacheMissReason::ToolChanged);
            }
            Some(ChangeKind::Instruction) | Some(ChangeKind::Timestamp) => {
                miss_reason = Some(CacheMissReason::PrefixChanged);
            }
            Some(ChangeKind::Tail) => miss_reason = Some(CacheMissReason::TailChanged),
        }
    }

    let admission_ok = request
        .admission_budget
        .is_none_or(|budget| current.total_bytes <= budget);
    let reuse_eligible = miss_reason.is_none() && admission_ok;
    if !admission_ok && miss_reason.is_none() {
        miss_reason = Some(CacheMissReason::Admission);
    }

    Ok(PromptCacheComparison {
        reuse_eligible,
        miss_reason,
        first_changed,
        previous_static_prefix_digest: previous.static_prefix_digest.clone(),
        current_static_prefix_digest: current.static_prefix_digest.clone(),
        current,
    })
}

// ---------------------------------------------------------------------------
// Comparison analysis
// ---------------------------------------------------------------------------

fn classify_component_change(
    previous: &PromptLayoutComponent,
    current: &PromptLayoutComponent,
) -> ChangeKind {
    if previous.id != current.id || previous.kind != current.kind {
        return match current.kind {
            ComponentKind::ToolDefinition => ChangeKind::ToolOrder,
            ComponentKind::Instruction => ChangeKind::Instruction,
            ComponentKind::VariableTail => ChangeKind::Tail,
        };
    }
    match current.kind {
        ComponentKind::ToolDefinition => ChangeKind::Schema,
        ComponentKind::Instruction => ChangeKind::Timestamp,
        ComponentKind::VariableTail => ChangeKind::Tail,
    }
}

fn first_changed_kind(
    previous: &PromptPrefixLayout,
    current: &PromptPrefixLayout,
) -> Option<ChangeKind> {
    if previous.policy_version != current.policy_version {
        return Some(ChangeKind::Policy);
    }
    if previous.scope != current.scope {
        return Some(ChangeKind::Scope);
    }
    let previous_components = &previous.components;
    let current_components = &current.components;
    let shared = previous_components.len().min(current_components.len());
    for index in 0..shared {
        let previous_component = &previous_components[index];
        let current_component = &current_components[index];
        if previous_component.id != current_component.id
            || previous_component.kind != current_component.kind
            || previous_component.offset != current_component.offset
            || previous_component.byte_length != current_component.byte_length
            || previous_component.digest != current_component.digest
        {
            return Some(classify_component_change(
                previous_component,
                current_component,
            ));
        }
    }
    if previous_components.len() != current_components.len() {
        let missing = if current_components.len() > previous_components.len() {
            &current_components[previous_components.len()]
        } else {
            &previous_components[current_components.len()]
        };
        return Some(classify_component_change(missing, missing));
    }
    None
}
