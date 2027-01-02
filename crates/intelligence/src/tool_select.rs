//! Tool discovery and selection for context admission.
//!
//! Builds a catalog from built-in registry entries and reviewed MCP tool
//! descriptors, then selects only the schemas a task needs under permission and
//! cost constraints. Selection is auditable. Unavailable required tools become
//! an explicit fallback or a blocker — schemas never enter context silently.

use std::collections::{BTreeMap, BTreeSet};

use arma_domain::{Sha256Digest, content_sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Where a catalog entry originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSourceKind {
    Builtin,
    Mcp,
}

impl ToolSourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Mcp => "mcp",
        }
    }
}

/// Coarse permission class required to admit the tool schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolPermissionClass {
    Read,
    Write,
    Execute,
    Network,
    Publish,
    Spend,
}

impl ToolPermissionClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
            Self::Network => "network",
            Self::Publish => "publish",
            Self::Spend => "spend",
        }
    }
}

/// Relative cost hint used for budget gating (not billing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCostTier {
    Free,
    Low,
    Medium,
    High,
}

impl ToolCostTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Free => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
        }
    }
}

/// Coordinator-controlled pin registry binding tool IDs to reviewed descriptor
/// digests. Untrusted catalog JSON can never self-grant approval.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolPinRegistry {
    pins: BTreeMap<String, Sha256Digest>,
}

impl ToolPinRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin(&mut self, tool_id: impl Into<String>, digest: Sha256Digest) {
        self.pins.insert(tool_id.into(), digest);
    }

    pub fn pinned_digest(&self, tool_id: &str) -> Option<Sha256Digest> {
        self.pins.get(tool_id).copied()
    }

    pub fn approves(&self, entry: &ToolCatalogEntry) -> bool {
        entry.input_schema.is_object()
            && entry.digest_matches()
            && self.pins.get(&entry.id()) == Some(&entry.digest)
    }
}

/// One discoverable tool schema candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCatalogEntry {
    /// Provider source name (`builtin`, MCP server id, …).
    pub source: String,
    pub source_kind: ToolSourceKind,
    pub name: String,
    pub description: String,
    /// Capabilities this tool provides (e.g. `fs.read`, `search`, `http.fetch`).
    pub capabilities: BTreeSet<String>,
    pub permissions: BTreeSet<ToolPermissionClass>,
    pub cost: ToolCostTier,
    /// Digest of the reviewed descriptor / handler identity.
    pub digest: Sha256Digest,
    /// Sealed coordinator approval flag: NEVER deserialized from untrusted JSON.
    #[serde(skip)]
    approved: bool,
    /// False when the tool is approved but currently unreachable.
    pub available: bool,
    /// Optional fallback tool id (`source/name`) when this one is unavailable.
    pub fallback: Option<String>,
    /// Schema admitted into model context when selected.
    pub input_schema: Value,
}

impl ToolCatalogEntry {
    pub fn id(&self) -> String {
        format!("{}/{}", self.source, self.name)
    }

    /// True only when approved in-process by the coordinator pin registry or
    /// built-in discovery. Deserialized entries always start `false`.
    pub fn is_approved(&self) -> bool {
        self.approved
    }

    /// Apply coordinator approval using `pins`. Fails closed if unpinned,
    /// schema-less, or digest-mismatched.
    pub fn verify_with_pins(&mut self, pins: &ToolPinRegistry) -> bool {
        self.approved = pins.approves(self);
        self.approved
    }

    /// Canonical SHA-256 of the descriptor content a coordinator reviews.
    ///
    /// Source identity, name, description, capabilities, permissions, cost
    /// tier, fallback, and input schema are covered. Review state (`approved`),
    /// live `available` state, and the digest field itself are not descriptor
    /// content and are excluded.
    pub fn descriptor_digest(&self) -> Sha256Digest {
        #[derive(Serialize)]
        struct ReviewedDescriptor<'a> {
            source: &'a str,
            source_kind: ToolSourceKind,
            name: &'a str,
            description: &'a str,
            capabilities: &'a BTreeSet<String>,
            permissions: &'a BTreeSet<ToolPermissionClass>,
            cost: ToolCostTier,
            fallback: &'a Option<String>,
            input_schema: &'a Value,
        }
        let reviewed = ReviewedDescriptor {
            source: &self.source,
            source_kind: self.source_kind,
            name: &self.name,
            description: &self.description,
            capabilities: &self.capabilities,
            permissions: &self.permissions,
            cost: self.cost,
            fallback: &self.fallback,
            input_schema: &self.input_schema,
        };
        let bytes = serde_json::to_vec(&reviewed)
            .expect("tool descriptor fields are always JSON-serializable");
        content_sha256(&bytes)
    }

    fn digest_matches(&self) -> bool {
        self.digest == self.descriptor_digest()
    }
}

/// Aggregated discovery result from built-in and MCP sources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCatalog {
    pub entries: Vec<ToolCatalogEntry>,
}

impl ToolCatalog {
    pub fn from_entries(entries: impl IntoIterator<Item = ToolCatalogEntry>) -> Self {
        let mut catalog = Self {
            entries: entries.into_iter().collect(),
        };
        catalog.entries.sort_by_key(|entry| entry.id());
        catalog
    }

    pub fn get(&self, id: &str) -> Option<&ToolCatalogEntry> {
        self.entries.iter().find(|entry| entry.id() == id)
    }

    pub fn apply_pins(&mut self, pins: &ToolPinRegistry) {
        for entry in &mut self.entries {
            if entry.source_kind == ToolSourceKind::Mcp {
                entry.verify_with_pins(pins);
            }
        }
    }

    pub fn merge(&mut self, other: ToolCatalog) {
        self.entries.extend(other.entries);
        self.entries.sort_by_key(|entry| entry.id());
    }
}

/// Task-shaped request for tool schema selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSelectionRequest {
    pub task: String,
    /// Capabilities the task needs (must be covered by selected or fallback tools).
    pub required_capabilities: BTreeSet<String>,
    /// Optional capabilities that improve the task when cheap enough.
    pub optional_capabilities: BTreeSet<String>,
    /// Permissions the active subject holds.
    pub granted_permissions: BTreeSet<ToolPermissionClass>,
    /// Maximum cost tier allowed in context for this turn.
    pub max_cost: ToolCostTier,
    /// Hard cap on schemas injected into context.
    pub max_schemas: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSelectionAction {
    Selected,
    Fallback,
    Skipped,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSelectionStep {
    pub tool_id: String,
    pub action: ToolSelectionAction,
    pub detail: String,
}

/// Schema bundle ready for context admission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedToolSchema {
    pub tool_id: String,
    pub source: String,
    pub name: String,
    pub description: String,
    pub digest: Sha256Digest,
    pub cost: ToolCostTier,
    pub capabilities: BTreeSet<String>,
    pub input_schema: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSelectionEvidence {
    pub steps: Vec<ToolSelectionStep>,
    pub covered_capabilities: BTreeSet<String>,
    pub uncovered_required: BTreeSet<String>,
    pub blocked_tools: Vec<String>,
    pub unavailable_without_fallback: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchemaSelection {
    pub admitted: Vec<AdmittedToolSchema>,
    pub evidence: ToolSelectionEvidence,
    /// True when every required capability is covered by an admitted schema.
    pub complete: bool,
    /// True when incompleteness should stop the turn (no fallback covered it).
    pub blocked: bool,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ToolSelectError {
    #[error("{0}")]
    InvalidRequest(String),
}

/// Discover built-in project inspection tools as catalog entries.
/// Each entry's digest is verified against its canonical [`ToolCatalogEntry::descriptor_digest`].
pub fn discover_builtin_tools(_build_digest: Sha256Digest) -> ToolCatalog {
    let mut entries = vec![
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "read".into(),
            description: "Read a project file within the sandbox.".into(),
            capabilities: ["fs.read".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Read].into(),
            cost: ToolCostTier::Free,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "start_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "First 1-based line to return (inclusive). Defaults to 1."
                    },
                    "end_line": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional last 1-based line to return (inclusive). Must be >= start_line. When omitted, lines are returned from start_line until the response item/byte budget is reached."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "search".into(),
            description: "Search project text within the sandbox.".into(),
            capabilities: ["fs.search".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Read].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "directory": { "type": "string" },
                    "query": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "list".into(),
            description: "List a project directory within the sandbox.".into(),
            capabilities: ["fs.list".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Read].into(),
            cost: ToolCostTier::Free,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "directory": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "grep".into(),
            description: "Grep project text within the sandbox.".into(),
            capabilities: ["fs.grep".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Read].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["pattern"],
                "properties": {
                    "pattern": { "type": "string", "description": "Regular expression to match." },
                    "path": { "type": "string" },
                    "include": { "type": "string" },
                    "exclude": { "type": "string" },
                    "context_lines": { "type": "integer", "minimum": 0 },
                    "max_results": { "type": "integer", "minimum": 0 },
                    "case_sensitive": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "glob".into(),
            description: "Glob project paths within the sandbox.".into(),
            capabilities: ["fs.glob".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Read].into(),
            cost: ToolCostTier::Free,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["pattern"],
                "properties": {
                    "pattern": { "type": "string" },
                    "path": { "type": "string" },
                    "exclude": { "type": "string" },
                    "max_results": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "write".into(),
            description: "Write a project file within the sandbox.".into(),
            capabilities: ["fs.write".into(), "edit".into()].into(),
            permissions: [ToolPermissionClass::Write].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["path", "expected", "content"],
                "properties": {
                    "path": { "type": "string" },
                    "expected": {
                        "type": "object",
                        "description": "Absent or existing with a base digest.",
                        "properties": {
                            "kind": { "type": "string", "enum": ["absent", "existing"] },
                            "sha256": { "type": "string" }
                        },
                        "required": ["kind"]
                    },
                    "content": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "patch".into(),
            description: "Patch a project file within the sandbox.".into(),
            capabilities: ["fs.edit".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Write].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["path", "sha256", "edits"],
                "properties": {
                    "path": { "type": "string" },
                    "sha256": { "type": "string" },
                    "edits": { "type": "array" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "anchored_edit".into(),
            description: "Replace an anchored line range in a project file.".into(),
            capabilities: ["fs.edit".into(), "inspect".into()].into(),
            permissions: [ToolPermissionClass::Write].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["path", "sha256", "start_line", "end_line", "anchor_sha256", "replacement"],
                "properties": {
                    "path": { "type": "string" },
                    "sha256": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 },
                    "anchor_sha256": { "type": "string" },
                    "replacement": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "delete".into(),
            description: "Delete a project file within the sandbox.".into(),
            capabilities: ["fs.delete".into()].into(),
            permissions: [ToolPermissionClass::Write].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "sha256": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "rename".into(),
            description: "Rename a project path within the sandbox.".into(),
            capabilities: ["fs.rename".into()].into(),
            permissions: [ToolPermissionClass::Write].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["from", "to"],
                "properties": {
                    "from": { "type": "string" },
                    "source": { "type": "string" },
                    "to": { "type": "string" },
                    "destination": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "mkdir".into(),
            description: "Create a project directory within the sandbox.".into(),
            capabilities: ["fs.mkdir".into()].into(),
            permissions: [ToolPermissionClass::Write].into(),
            cost: ToolCostTier::Free,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "parents": { "type": "boolean" },
                    "recursive": { "type": "boolean" }
                },
                "additionalProperties": false
            }),
        },
        ToolCatalogEntry {
            source: "builtin".into(),
            source_kind: ToolSourceKind::Builtin,
            name: "shell".into(),
            description: "Run a sandboxed shell command within the project.".into(),
            capabilities: ["shell.exec".into()].into(),
            permissions: [ToolPermissionClass::Execute].into(),
            cost: ToolCostTier::Low,
            digest: Sha256Digest([0; 32]),
            approved: true,
            available: true,
            fallback: None,
            input_schema: serde_json::json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 0 },
                    "stdout_bytes": { "type": "integer", "minimum": 0 },
                    "stderr_bytes": { "type": "integer", "minimum": 0 }
                },
                "additionalProperties": false
            }),
        },
    ];
    for entry in &mut entries {
        entry.digest = entry.descriptor_digest();
    }
    ToolCatalog::from_entries(entries)
}

/// Load coordinator-pinned MCP tool descriptors into the catalog.
///
/// Entries are admitted ONLY if their exact `(id, descriptor_digest)` is
/// pinned in `pins`. Any JSON `"approved": true` claim is ignored.
pub fn discover_mcp_tools(
    source: &str,
    entries: impl IntoIterator<Item = ToolCatalogEntry>,
    pins: &ToolPinRegistry,
) -> ToolCatalog {
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    let mut accepted = Vec::new();
    for mut entry in entries {
        if entry.source_kind != ToolSourceKind::Mcp
            || entry.source != source
            || entry.name.is_empty()
        {
            continue;
        }
        let id = entry.id();
        if !seen.insert(id.clone()) {
            duplicates.insert(id);
            continue;
        }
        if entry.verify_with_pins(pins) {
            accepted.push(entry);
        }
    }
    accepted.retain(|entry| !duplicates.contains(&entry.id()));
    ToolCatalog::from_entries(accepted)
}

/// Select tool schemas for context from a discovered catalog.
pub fn select_tools(
    catalog: &ToolCatalog,
    request: &ToolSelectionRequest,
) -> Result<ToolSchemaSelection, ToolSelectError> {
    if request.max_schemas == 0 {
        return Err(ToolSelectError::InvalidRequest(
            "max_schemas must be at least 1 when selection is requested".into(),
        ));
    }

    let mut by_id: BTreeMap<String, &ToolCatalogEntry> = BTreeMap::new();
    for entry in &catalog.entries {
        let id = entry.id();
        if by_id.insert(id.clone(), entry).is_some() {
            return Err(ToolSelectError::InvalidRequest(format!(
                "duplicate tool id `{id}` in catalog"
            )));
        }
    }

    let mut state = SelectionState::default();

    // Required capabilities first, then optional, preferring cheaper approved tools.
    let mut needed: Vec<(String, bool)> = request
        .required_capabilities
        .iter()
        .map(|cap| (cap.clone(), true))
        .chain(
            request
                .optional_capabilities
                .iter()
                .filter(|cap| !request.required_capabilities.contains(*cap))
                .map(|cap| (cap.clone(), false)),
        )
        .collect();
    needed.sort_by(|left, right| right.1.cmp(&left.1).then(left.0.cmp(&right.0)));

    for (capability, required) in needed {
        if state.covered.contains(&capability) {
            continue;
        }
        if state.admitted.len() >= request.max_schemas {
            if required {
                state.steps.push(ToolSelectionStep {
                    tool_id: format!("capability:{capability}"),
                    action: ToolSelectionAction::Blocked,
                    detail: format!("schema budget exhausted before covering `{capability}`"),
                });
            } else {
                state.steps.push(ToolSelectionStep {
                    tool_id: format!("capability:{capability}"),
                    action: ToolSelectionAction::Skipped,
                    detail: format!("optional `{capability}` skipped — schema budget full"),
                });
            }
            continue;
        }

        let candidates = rank_candidates(catalog, &capability, request);
        if candidates.is_empty() {
            let detail = format!("no approved tool provides `{capability}` under permissions/cost");
            state.steps.push(ToolSelectionStep {
                tool_id: format!("capability:{capability}"),
                action: if required {
                    ToolSelectionAction::Blocked
                } else {
                    ToolSelectionAction::Skipped
                },
                detail,
            });
            continue;
        }

        let mut admitted_for_cap = false;
        for candidate in candidates {
            let id = candidate.id();
            if state.admitted_ids.contains(&id) {
                for cap in &candidate.capabilities {
                    state.covered.insert(cap.clone());
                }
                admitted_for_cap = true;
                break;
            }

            if !candidate.available {
                if let Some(fallback_id) = &candidate.fallback {
                    if let Some(fallback) = by_id.get(fallback_id.as_str()).copied()
                        && fallback.capabilities.contains(&capability)
                        && fallback.available
                        && can_admit(fallback, request)
                        && state.admit(
                            fallback,
                            ToolSelectionAction::Fallback,
                            &format!("primary `{id}` unavailable; fallback covers `{capability}`"),
                            request.max_schemas,
                        )
                    {
                        admitted_for_cap = true;
                        break;
                    }
                    state.steps.push(ToolSelectionStep {
                        tool_id: id.clone(),
                        action: ToolSelectionAction::Skipped,
                        detail: format!(
                            "unavailable; fallback `{fallback_id}` not admissible for `{capability}`"
                        ),
                    });
                    state.unavailable_without_fallback.push(id);
                    continue;
                }
                state.steps.push(ToolSelectionStep {
                    tool_id: id.clone(),
                    action: if required {
                        ToolSelectionAction::Blocked
                    } else {
                        ToolSelectionAction::Skipped
                    },
                    detail: format!("unavailable with no fallback for `{capability}`"),
                });
                state.unavailable_without_fallback.push(id);
                state.blocked_tools.push(candidate.id());
                continue;
            }

            if state.admit(
                candidate,
                ToolSelectionAction::Selected,
                &format!("covers `{capability}` within permissions and cost"),
                request.max_schemas,
            ) {
                admitted_for_cap = true;
                break;
            }
        }

        if required && !admitted_for_cap && !state.covered.contains(&capability) {
            state.steps.push(ToolSelectionStep {
                tool_id: format!("capability:{capability}"),
                action: ToolSelectionAction::Blocked,
                detail: format!("required capability `{capability}` uncovered"),
            });
        }
    }

    let uncovered_required: BTreeSet<String> = request
        .required_capabilities
        .iter()
        .filter(|cap| !state.covered.contains(*cap))
        .cloned()
        .collect();
    let complete = uncovered_required.is_empty();
    let blocked = !complete;

    Ok(ToolSchemaSelection {
        admitted: state.admitted,
        evidence: ToolSelectionEvidence {
            steps: state.steps,
            covered_capabilities: state.covered,
            uncovered_required,
            blocked_tools: state.blocked_tools,
            unavailable_without_fallback: state.unavailable_without_fallback,
        },
        complete,
        blocked,
    })
}

#[derive(Default)]
struct SelectionState {
    steps: Vec<ToolSelectionStep>,
    admitted: Vec<AdmittedToolSchema>,
    admitted_ids: BTreeSet<String>,
    covered: BTreeSet<String>,
    blocked_tools: Vec<String>,
    unavailable_without_fallback: Vec<String>,
}

impl SelectionState {
    fn admit(
        &mut self,
        entry: &ToolCatalogEntry,
        action: ToolSelectionAction,
        detail: &str,
        max_schemas: usize,
    ) -> bool {
        let id = entry.id();
        if self.admitted_ids.contains(&id) {
            for cap in &entry.capabilities {
                self.covered.insert(cap.clone());
            }
            return true;
        }
        if self.admitted.len() >= max_schemas {
            self.steps.push(ToolSelectionStep {
                tool_id: id,
                action: ToolSelectionAction::Skipped,
                detail: "schema budget full".into(),
            });
            return false;
        }
        self.admitted.push(AdmittedToolSchema {
            tool_id: id.clone(),
            source: entry.source.clone(),
            name: entry.name.clone(),
            description: entry.description.clone(),
            digest: entry.digest,
            cost: entry.cost,
            capabilities: entry.capabilities.clone(),
            input_schema: entry.input_schema.clone(),
        });
        self.admitted_ids.insert(id.clone());
        for cap in &entry.capabilities {
            self.covered.insert(cap.clone());
        }
        self.steps.push(ToolSelectionStep {
            tool_id: id,
            action,
            detail: detail.to_owned(),
        });
        true
    }
}

fn rank_candidates<'a>(
    catalog: &'a ToolCatalog,
    capability: &str,
    request: &ToolSelectionRequest,
) -> Vec<&'a ToolCatalogEntry> {
    let mut matches: Vec<_> = catalog
        .entries
        .iter()
        .filter(|entry| entry.capabilities.contains(capability))
        .filter(|entry| can_admit(entry, request))
        .collect();
    matches.sort_by(|left, right| {
        // Prefer available, then cheaper, then builtin over mcp, then name.
        right
            .available
            .cmp(&left.available)
            .then(left.cost.rank().cmp(&right.cost.rank()))
            .then(left.source_kind.cmp(&right.source_kind))
            .then(left.id().cmp(&right.id()))
    });
    matches
}

fn can_admit(entry: &ToolCatalogEntry, request: &ToolSelectionRequest) -> bool {
    if !entry.approved || !entry.input_schema.is_object() || !entry.digest_matches() {
        return false;
    }
    if entry.cost.rank() > request.max_cost.rank() {
        return false;
    }
    entry
        .permissions
        .iter()
        .all(|permission| request.granted_permissions.contains(permission))
}
