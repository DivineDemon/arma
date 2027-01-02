//! MCP 2024-11-05..2025-11-25 over stdio for trusted, coordinator-configured
//! servers. Server instructions and tool results are untrusted data. This
//! client does not offer client capabilities or register discovered tools
//! automatically.
//! <https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle>

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs, io,
    process::Command,
    time::{Duration, Instant},
};

use arma_domain::{Sha256Digest, ToolCallId};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    paths::ProjectRoot,
    permissions::{self, Denial, Effect, Subject, Tool},
    sandbox::{self, SandboxError},
    subprocess::Cancellation,
    tools::ToolContext,
};

mod stdio;
use stdio::StdioTransport;

pub const PROTOCOL_VERSION: &str = "2025-11-25";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const MAX_TOOLS: usize = 256;
const MAX_PAGES: usize = 8;
const MAX_CALLS: usize = 4096;
const MAX_DIAGNOSTIC_BYTES: usize = 512;

/// Coordinator review of the trusted server implementation for this pinned
/// descriptor. Never derive the effect classification from server annotations.
#[derive(Clone)]
pub enum ReviewedTool {
    /// Every accepted argument set requires only the Tool grant.
    ToolOnly(Sha256Digest),
    /// Concrete effects (e.g. publication or network) need an enforcement
    /// boundary that this generic stdio client cannot provide.
    RequiresAdditionalGrants(Sha256Digest),
}

pub struct Server {
    /// Owner-assigned source name in tool grants.
    pub source: String,
    pub command: permissions::Command,
    /// Allowlisted environment variables passed to the server process after
    /// validation against [`sandbox::validate_native_extra_env`].
    pub env: BTreeMap<String, String>,
    /// Approved tool names and fingerprints of their reviewed descriptors.
    pub allowlist: BTreeMap<String, ReviewedTool>,
}

impl Clone for Server {
    fn clone(&self) -> Self {
        Self {
            source: self.source.clone(),
            command: permissions::Command {
                executable: self.command.executable.clone(),
                working_dir: self.command.working_dir.clone(),
                args: self.command.args.clone(),
            },
            env: self.env.clone(),
            allowlist: self.allowlist.clone(),
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolDescriptor {
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
    pub description: Option<String>,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    #[serde(default)]
    pub annotations: Option<Value>,
    #[serde(default)]
    pub icons: Option<Value>,
    pub execution: Option<ToolExecution>,
    #[serde(rename = "_meta", default)]
    pub meta: Option<Value>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ToolExecution {
    pub task_support: Option<TaskSupport>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskSupport {
    Forbidden,
    Optional,
    Required,
}

struct DiscoveredTool {
    descriptor: ToolDescriptor,
    identity: Tool,
    input_validator: jsonschema::Validator,
    output_validator: Option<jsonschema::Validator>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallResult {
    pub content: Vec<Value>,
    pub structured_content: Option<Value>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(rename = "_meta", default)]
    pub meta: Option<Value>,
}

#[derive(Debug, Error)]
pub enum McpError {
    #[error(transparent)]
    Denied(#[from] Denial),
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error("invalid MCP server configuration")]
    Configuration,
    #[error("MCP session is closed")]
    Closed,
    #[error("MCP transport failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid MCP protocol message: {detail}")]
    Protocol { detail: String },
    #[error("unsupported MCP protocol version: {version}")]
    Version { version: String },
    #[error("MCP server has no tools capability")]
    NoTools,
    #[error("MCP discovery limit exceeded")]
    CatalogLimit,
    #[error("MCP message exceeds the frame limit")]
    FrameLimit,
    #[error("MCP request timed out")]
    Timeout,
    #[error("MCP request was cancelled")]
    Cancelled,
    #[error("MCP server returned JSON-RPC error {code}: {message}")]
    Remote { code: i64, message: String },
    #[error("MCP tool is absent, its catalog is stale, or it differs from the reviewed descriptor")]
    UnapprovedTool,
    #[error("MCP tool requires additional effect enforcement unavailable on this route")]
    EffectsUnavailable,
    #[error("MCP call identifier was already used")]
    DuplicateCall,
    #[error("MCP call limit exceeded")]
    CallLimit,
    #[error("MCP tool requires task-augmented execution")]
    TasksUnavailable,
    #[error("MCP tool schema is invalid or uses unsupported references: {detail}")]
    Schema { detail: String },
    #[error("MCP tool arguments do not satisfy the input schema: {detail}")]
    InvalidArguments { detail: String },
    #[error("MCP tool result does not satisfy the output schema: {detail}")]
    InvalidResult { detail: String },
}

/// Compute the canonical SHA-256 fingerprint for a raw JSON tool descriptor
/// (lexicographically sorted object keys, normalized whole-number floats,
/// compact UTF-8 encoding without insignificant whitespace).
pub fn pin_descriptor(raw: &Value) -> Result<Sha256Digest, McpError> {
    let mut out = Vec::new();
    canonical_json_bytes(raw, &mut out)?;
    Ok(Sha256Digest(Sha256::digest(&out).into()))
}

fn canonical_json_bytes(value: &Value, out: &mut Vec<u8>) -> Result<(), McpError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(f) = num.as_f64() {
                if !f.is_finite() {
                    return Err(McpError::Schema {
                        detail: "non-finite number in JSON descriptor".into(),
                    });
                }
                if f == 0.0 {
                    out.push(b'0');
                } else if f.fract() == 0.0 && f >= (i64::MIN as f64) && f < (i64::MAX as f64) {
                    out.extend_from_slice((f as i64).to_string().as_bytes());
                } else {
                    let encoded = serde_json::to_vec(value).map_err(|e| McpError::Protocol {
                        detail: sanitize_diagnostic(&e.to_string()),
                    })?;
                    out.extend_from_slice(&encoded);
                }
            } else {
                return Err(McpError::Schema {
                    detail: "unsupported numeric value in JSON descriptor".into(),
                });
            }
        }
        Value::String(_) => {
            let encoded = serde_json::to_vec(value).map_err(|e| McpError::Protocol {
                detail: sanitize_diagnostic(&e.to_string()),
            })?;
            out.extend_from_slice(&encoded);
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                canonical_json_bytes(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push(b'{');
            for (idx, (key, val)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let encoded_key = serde_json::to_vec(key).map_err(|e| McpError::Protocol {
                    detail: sanitize_diagnostic(&e.to_string()),
                })?;
                out.extend_from_slice(&encoded_key);
                out.push(b':');
                canonical_json_bytes(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

pub struct Client {
    transport: Option<StdioTransport>,
    server: Server,
    sandbox_scope: Option<sandbox::Scope>,
    subject: Subject,
    negotiated_version: Option<String>,
    catalog: BTreeMap<String, DiscoveredTool>,
    catalog_generation: u64,
    catalog_dirty: bool,
    list_changes: bool,
    next_request: u64,
    calls: BTreeSet<ToolCallId>,
    last_stderr: Vec<u8>,
}

impl Client {
    /// Launch a trusted server provisioned by the coordinator. The command
    /// must have an Execute grant and receives only allowlisted `server.env`.
    pub fn connect(
        server: Server,
        context: ToolContext<'_>,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<Self, McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
        validate_server(&server, context)?;
        deadline.remaining()?;
        let transport = spawn_direct(&server)?;
        let mut client = Self {
            transport: Some(transport),
            server,
            sandbox_scope: None,
            subject: context.subject,
            negotiated_version: None,
            catalog: BTreeMap::new(),
            catalog_generation: 0,
            catalog_dirty: false,
            list_changes: false,
            next_request: 1,
            calls: BTreeSet::new(),
            last_stderr: Vec::new(),
        };
        if let Err(err) = client.initialize_session(&deadline) {
            let _ = client.close_transport();
            return Err(err);
        }
        Ok(client)
    }

    /// Launch a trusted MCP server inside Arma's verified OS sandbox with an
    /// explicit [`sandbox::Scope`], allowlisted `server.env`, and bounded stderr.
    pub fn connect_sandboxed(
        server: Server,
        root: &ProjectRoot,
        scope: sandbox::Scope,
        context: ToolContext<'_>,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<Self, McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
        validate_server(&server, context)?;
        deadline.remaining()?;
        let transport = spawn_sandboxed(&server, root, &scope, context)?;
        let mut client = Self {
            transport: Some(transport),
            server,
            sandbox_scope: Some(scope),
            subject: context.subject,
            negotiated_version: None,
            catalog: BTreeMap::new(),
            catalog_generation: 0,
            catalog_dirty: false,
            list_changes: false,
            next_request: 1,
            calls: BTreeSet::new(),
            last_stderr: Vec::new(),
        };
        if let Err(err) = client.initialize_session(&deadline) {
            let _ = client.close_transport();
            return Err(err);
        }
        Ok(client)
    }

    /// Re-establish a direct MCP session while preserving the anti-replay
    /// `ToolCallId` set.
    pub fn reconnect(
        &mut self,
        context: ToolContext<'_>,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<(), McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
        if self.subject != context.subject {
            return Err(Denial::SubjectMismatch.into());
        }
        validate_server(&self.server, context)?;
        self.close_transport();
        self.reset_session_state();
        deadline.remaining()?;
        let transport = spawn_direct(&self.server)?;
        self.transport = Some(transport);
        self.sandbox_scope = None;
        if let Err(err) = self.initialize_session(&deadline) {
            let _ = self.close_transport();
            return Err(err);
        }
        Ok(())
    }

    /// Re-establish a sandboxed MCP session while preserving the anti-replay
    /// `ToolCallId` set.
    pub fn reconnect_sandboxed(
        &mut self,
        root: &ProjectRoot,
        context: ToolContext<'_>,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<(), McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
        if self.subject != context.subject {
            return Err(Denial::SubjectMismatch.into());
        }
        validate_server(&self.server, context)?;
        let scope = self.sandbox_scope.clone().ok_or(McpError::Configuration)?;
        self.close_transport();
        self.reset_session_state();
        deadline.remaining()?;
        let transport = spawn_sandboxed(&self.server, root, &scope, context)?;
        self.transport = Some(transport);
        if let Err(err) = self.initialize_session(&deadline) {
            let _ = self.close_transport();
            return Err(err);
        }
        Ok(())
    }

    /// Negotiated MCP protocol version once initialized.
    pub fn protocol_version(&self) -> Option<&str> {
        self.negotiated_version.as_deref()
    }

    /// Bounded stderr tail captured from the most recently closed transport.
    pub fn last_stderr(&self) -> &[u8] {
        &self.last_stderr
    }

    /// Gracefully close the active transport while keeping `self` available
    /// for [`Client::reconnect`] or inspection of [`Client::last_stderr`].
    pub fn disconnect(&mut self) -> Result<(), McpError> {
        match self.transport.take() {
            Some(transport) => match transport.close() {
                Ok(stderr) => {
                    self.last_stderr = stderr;
                    Ok(())
                }
                Err(err) => Err(err),
            },
            None => Ok(()),
        }
    }

    fn close_transport(&mut self) -> Option<McpError> {
        if let Some(transport) = self.transport.take() {
            match transport.close() {
                Ok(stderr) => {
                    self.last_stderr = stderr;
                    None
                }
                Err(err) => Some(err),
            }
        } else {
            None
        }
    }

    fn reset_session_state(&mut self) {
        self.negotiated_version = None;
        self.catalog.clear();
        self.catalog_dirty = false;
        self.list_changes = false;
        self.next_request = 1;
    }

    fn initialize_session(&mut self, deadline: &Deadline<'_>) -> Result<(), McpError> {
        let result = self.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                "clientInfo": {"name": "arma", "version": env!("CARGO_PKG_VERSION")}
            }),
            deadline,
        )?;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .ok_or_else(|| McpError::Protocol {
                detail: "missing protocolVersion in initialize result".into(),
            })?;
        if !SUPPORTED_PROTOCOL_VERSIONS.contains(&version) {
            return Err(McpError::Version {
                version: sanitize_diagnostic(version),
            });
        }
        let info = result.get("serverInfo").ok_or_else(|| McpError::Protocol {
            detail: "missing serverInfo in initialize result".into(),
        })?;
        if info.get("name").and_then(Value::as_str).is_none()
            || info.get("version").and_then(Value::as_str).is_none()
        {
            return Err(McpError::Protocol {
                detail: "serverInfo must contain string name and version".into(),
            });
        }
        if !result
            .pointer("/capabilities/tools")
            .is_some_and(Value::is_object)
        {
            return Err(McpError::NoTools);
        }
        self.negotiated_version = Some(version.to_owned());
        self.list_changes = result
            .pointer("/capabilities/tools/listChanged")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.transport()?.send(
            &json!({
                "jsonrpc": "2.0", "method": "notifications/initialized"
            }),
            deadline,
        )?;
        Ok(())
    }

    /// Return discovery data and its canonical grant identity to the trusted
    /// coordinator for review. All schemas are compiled and validated here.
    pub fn discover(
        &mut self,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<Vec<(Tool, ToolDescriptor)>, McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
        self.discover_before(&deadline)
    }

    fn discover_before(
        &mut self,
        deadline: &Deadline<'_>,
    ) -> Result<Vec<(Tool, ToolDescriptor)>, McpError> {
        self.catalog.clear();
        self.catalog_dirty = false;
        let generation = self.catalog_generation;
        let mut discovered = BTreeMap::new();
        let mut cursors = BTreeSet::new();
        let mut params = json!({});
        for _ in 0..MAX_PAGES {
            let page = self.request("tools/list", params, deadline)?;
            let tools =
                page.get("tools")
                    .and_then(Value::as_array)
                    .ok_or_else(|| McpError::Protocol {
                        detail: "tools/list result must contain a tools array".into(),
                    })?;
            for raw in tools {
                if discovered.len() == MAX_TOOLS {
                    return Err(McpError::CatalogLimit);
                }
                let descriptor: ToolDescriptor =
                    serde_json::from_value(raw.clone()).map_err(|e| McpError::Protocol {
                        detail: sanitize_diagnostic(&format!("invalid tool descriptor: {e}")),
                    })?;
                if descriptor.input_schema.get("type").and_then(Value::as_str) != Some("object") {
                    return Err(McpError::Schema {
                        detail: "inputSchema must be a JSON Schema object with type \"object\""
                            .into(),
                    });
                }
                let input_validator = validator(&descriptor.input_schema)?;
                let output_validator = match descriptor.output_schema.as_ref() {
                    Some(schema) => {
                        if schema.get("type").and_then(Value::as_str) != Some("object") {
                            return Err(McpError::Schema {
                                detail:
                                    "outputSchema must be a JSON Schema object with type \"object\""
                                        .into(),
                            });
                        }
                        Some(validator(schema)?)
                    }
                    None => None,
                };
                let digest = pin_descriptor(raw)?;
                let identity = Tool {
                    source: self.server.source.clone(),
                    name: descriptor.name.clone(),
                    digest,
                };
                if !identity.is_valid()
                    || identity.name.len() > 128
                    || !identity
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                {
                    return Err(McpError::Protocol {
                        detail: "invalid MCP tool name or identity".into(),
                    });
                }
                if discovered
                    .insert(
                        descriptor.name.clone(),
                        DiscoveredTool {
                            descriptor,
                            identity,
                            input_validator,
                            output_validator,
                        },
                    )
                    .is_some()
                {
                    return Err(McpError::Protocol {
                        detail: "duplicate tool name in tools/list response".into(),
                    });
                }
            }
            match page.get("nextCursor") {
                None | Some(Value::Null) => {
                    if generation != self.catalog_generation {
                        return Err(McpError::UnapprovedTool);
                    }
                    let metadata = discovered
                        .values()
                        .map(|tool| {
                            (
                                Tool {
                                    source: tool.identity.source.clone(),
                                    name: tool.identity.name.clone(),
                                    digest: tool.identity.digest,
                                },
                                tool.descriptor.clone(),
                            )
                        })
                        .collect();
                    self.catalog = discovered;
                    return Ok(metadata);
                }
                Some(Value::String(cursor))
                    if cursor.len() <= 4096 && cursors.insert(cursor.clone()) =>
                {
                    params = json!({"cursor": cursor});
                }
                _ => {
                    return Err(McpError::Protocol {
                        detail: "invalid or repeated pagination cursor in tools/list".into(),
                    });
                }
            }
        }
        Err(McpError::CatalogLimit)
    }

    pub fn call(
        &mut self,
        id: ToolCallId,
        name: &str,
        arguments: Map<String, Value>,
        context: ToolContext<'_>,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<CallResult, McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
        if self.subject != context.subject {
            return Err(Denial::SubjectMismatch.into());
        }
        self.transport()?;
        // Drain any unread server notifications (including
        // `notifications/tools/list_changed`) BEFORE checking approvals.
        self.drain_pending_messages(&deadline)?;
        if self.list_changes && self.server.allowlist.contains_key(name) {
            self.discover_before(&deadline)?;
        }
        let tool = self.approved_tool(name, context)?;
        if tool
            .descriptor
            .execution
            .as_ref()
            .and_then(|execution| execution.task_support)
            == Some(TaskSupport::Required)
        {
            return Err(McpError::TasksUnavailable);
        }
        let arguments = Value::Object(arguments);
        if let Err(err) = tool.input_validator.validate(&arguments) {
            return Err(McpError::InvalidArguments {
                detail: sanitize_schema_validation_error(&err),
            });
        }
        let has_output_validator = tool.output_validator.is_some();
        if self.calls.contains(&id) {
            return Err(McpError::DuplicateCall);
        }
        if self.calls.len() == MAX_CALLS {
            return Err(McpError::CallLimit);
        }
        deadline.remaining()?;
        self.calls.insert(id);
        let result = self.request(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
            &deadline,
        )?;
        let result: CallResult =
            serde_json::from_value(result).map_err(|e| McpError::Protocol {
                detail: sanitize_diagnostic(&format!("invalid tools/call result: {e}")),
            })?;
        if result
            .structured_content
            .as_ref()
            .is_some_and(|content| !content.is_object())
        {
            return Err(McpError::InvalidResult {
                detail: "structuredContent must be a JSON object".into(),
            });
        }
        if !result.is_error && has_output_validator {
            let tool = self.catalog.get(name).ok_or(McpError::UnapprovedTool)?;
            let output_validator = tool
                .output_validator
                .as_ref()
                .ok_or(McpError::UnapprovedTool)?;
            let content =
                result
                    .structured_content
                    .as_ref()
                    .ok_or_else(|| McpError::InvalidResult {
                        detail: "missing structuredContent required by outputSchema".into(),
                    })?;
            if let Err(err) = output_validator.validate(content) {
                return Err(McpError::InvalidResult {
                    detail: sanitize_schema_validation_error(&err),
                });
            }
        }
        Ok(result)
    }

    fn approved_tool(
        &self,
        name: &str,
        context: ToolContext<'_>,
    ) -> Result<&DiscoveredTool, McpError> {
        let tool = self.catalog.get(name).ok_or(McpError::UnapprovedTool)?;
        match self.server.allowlist.get(name) {
            Some(ReviewedTool::ToolOnly(pin)) if pin == &tool.identity.digest => {}
            Some(ReviewedTool::RequiresAdditionalGrants(pin)) if pin == &tool.identity.digest => {
                return Err(McpError::EffectsUnavailable);
            }
            _ => return Err(McpError::UnapprovedTool),
        }
        context
            .policy
            .authorize(context.subject, &[Effect::Tool(&tool.identity)])?;
        Ok(tool)
    }

    /// Close stdin and give the server time to exit before reaping its group.
    pub fn close(mut self) -> Result<(), McpError> {
        self.disconnect()
    }

    fn transport(&mut self) -> Result<&mut StdioTransport, McpError> {
        self.transport.as_mut().ok_or(McpError::Closed)
    }

    fn drain_pending_messages(&mut self, deadline: &Deadline<'_>) -> Result<(), McpError> {
        loop {
            deadline.remaining()?;
            let received = self.transport()?.try_receive_nonblocking();
            match received {
                Ok(Some(bytes)) => {
                    let message: Message =
                        serde_json::from_slice(&bytes).map_err(|e| McpError::Protocol {
                            detail: sanitize_diagnostic(&format!("malformed pending frame: {e}")),
                        })?;
                    if message.jsonrpc != "2.0" {
                        let _ = self.close_transport();
                        return Err(McpError::Protocol {
                            detail: "unexpected jsonrpc version".into(),
                        });
                    }
                    let Some(method) = message.method else {
                        let _ = self.close_transport();
                        return Err(McpError::Protocol {
                            detail: "unexpected unsolicited JSON-RPC response".into(),
                        });
                    };
                    self.handle_peer_message(&method, message.id, deadline)?;
                }
                Ok(None) => return Ok(()),
                Err(err) => {
                    let _ = self.close_transport();
                    return Err(err);
                }
            }
        }
    }

    fn handle_peer_message(
        &mut self,
        method: &str,
        peer_id: Option<Value>,
        deadline: &Deadline<'_>,
    ) -> Result<(), McpError> {
        if let Some(peer_id) = peer_id {
            if !peer_id.is_string() && !peer_id.is_i64() && !peer_id.is_u64() {
                return Err(McpError::Protocol {
                    detail: "peer request id must be string or integer".into(),
                });
            }
            let response = if method == "ping" {
                json!({"jsonrpc":"2.0", "id":peer_id, "result":{}})
            } else {
                json!({"jsonrpc":"2.0", "id":peer_id,
                    "error":{"code":-32601,"message":"Method not found"}})
            };
            self.transport()?.send(&response, deadline)?;
        } else if method == "notifications/tools/list_changed" {
            self.catalog.clear();
            self.catalog_dirty = true;
            self.catalog_generation = self
                .catalog_generation
                .checked_add(1)
                .ok_or(McpError::CallLimit)?;
        }
        Ok(())
    }

    fn request(
        &mut self,
        method: &str,
        params: Value,
        deadline: &Deadline<'_>,
    ) -> Result<Value, McpError> {
        deadline.remaining()?;
        let id = self.next_request;
        self.next_request = id.checked_add(1).ok_or(McpError::CallLimit)?;
        let sent = self.transport()?.send(
            &json!({
                "jsonrpc": "2.0", "id": id, "method": method, "params": params
            }),
            deadline,
        );
        let result = match sent {
            Ok(()) => {
                let result = self.response(id, deadline);
                if method != "initialize"
                    && matches!(result, Err(McpError::Cancelled | McpError::Timeout))
                    && let Some(transport) = &mut self.transport
                {
                    transport.notify_cancel(id);
                }
                result
            }
            Err(error) => Err(error),
        };
        if result.is_err() && !matches!(result, Err(McpError::Remote { .. })) {
            let _ = self.close_transport();
        }
        result
    }

    fn response(&mut self, id: u64, deadline: &Deadline<'_>) -> Result<Value, McpError> {
        loop {
            let bytes = self.transport()?.receive(deadline)?;
            let message: Message =
                serde_json::from_slice(&bytes).map_err(|e| McpError::Protocol {
                    detail: sanitize_diagnostic(&format!("malformed JSON-RPC frame: {e}")),
                })?;
            if message.jsonrpc != "2.0" {
                return Err(McpError::Protocol {
                    detail: "unexpected jsonrpc version".into(),
                });
            }
            if let Some(method) = message.method {
                if message.result.is_some() || message.error.is_some() {
                    return Err(McpError::Protocol {
                        detail: "peer message cannot combine method with result/error".into(),
                    });
                }
                self.handle_peer_message(&method, message.id, deadline)?;
                continue;
            }
            if message.id.as_ref().and_then(Value::as_u64) != Some(id) {
                return Err(McpError::Protocol {
                    detail: format!("response id did not match request {id}"),
                });
            }
            return match (message.result, message.error) {
                (Some(result), None) => Ok(result),
                (None, Some(error)) => Err(McpError::Remote {
                    code: error.code,
                    message: sanitize_diagnostic(&error.message),
                }),
                _ => Err(McpError::Protocol {
                    detail: "response must contain exactly one of result or error".into(),
                }),
            };
        }
    }
}

fn validate_server(server: &Server, context: ToolContext<'_>) -> Result<(), McpError> {
    context
        .policy
        .authorize(context.subject, &[Effect::Execute(&server.command)])?;
    if server.source.trim().is_empty()
        || server.source.chars().any(char::is_control)
        || server.allowlist.len() > MAX_TOOLS
        || fs::canonicalize(&server.command.executable)? != server.command.executable
        || fs::canonicalize(&server.command.working_dir)? != server.command.working_dir
    {
        return Err(McpError::Configuration);
    }
    let env_refs: Vec<(&str, &OsStr)> = server
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), OsStr::new(v.as_str())))
        .collect();
    sandbox::validate_native_extra_env(&env_refs).map_err(|_| McpError::Configuration)?;
    Ok(())
}

fn spawn_direct(server: &Server) -> Result<StdioTransport, McpError> {
    let mut command = Command::new(&server.command.executable);
    command
        .args(&server.command.args)
        .current_dir(&server.command.working_dir)
        .envs(&server.env);
    StdioTransport::spawn(command)
}

fn spawn_sandboxed(
    server: &Server,
    root: &ProjectRoot,
    scope: &sandbox::Scope,
    context: ToolContext<'_>,
) -> Result<StdioTransport, McpError> {
    let env_refs: Vec<(&str, &OsStr)> = server
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), OsStr::new(v.as_str())))
        .collect();
    let (process, stdin, stdout) = sandbox::spawn_sandboxed_piped(
        &server.command,
        scope,
        root,
        context.policy,
        context.subject,
        &env_refs,
    )?;
    StdioTransport::from_piped(process, stdin, stdout)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    jsonrpc: String,
    id: Option<Value>,
    method: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    params: Option<Value>,
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RpcError {
    code: i64,
    #[serde(default)]
    message: String,
    #[serde(default)]
    #[allow(dead_code)]
    data: Option<Value>,
}

fn validator(schema: &Value) -> Result<jsonschema::Validator, McpError> {
    jsonschema::options()
        .with_retriever(Offline)
        .build(schema)
        .map_err(|err| McpError::Schema {
            detail: sanitize_diagnostic(&err.to_string()),
        })
}

fn sanitize_schema_validation_error(err: &jsonschema::ValidationError<'_>) -> String {
    // Emit structural paths only — never echo untrusted raw argument values.
    let instance_path = err.instance_path().to_string();
    let schema_path = err.schema_path().to_string();
    let raw = if instance_path.is_empty() {
        format!("constraint {schema_path}")
    } else {
        format!("field {instance_path} failed constraint {schema_path}")
    };
    sanitize_diagnostic(&raw)
}

fn sanitize_diagnostic(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_DIAGNOSTIC_BYTES));
    for ch in input.chars() {
        let replacement = if ch.is_control() { ' ' } else { ch };
        if out.len() + replacement.len_utf8() > MAX_DIAGNOSTIC_BYTES {
            break;
        }
        out.push(replacement);
    }
    out
}

struct Offline;

impl jsonschema::Retrieve for Offline {
    fn retrieve(
        &self,
        _: &jsonschema::Uri<String>,
    ) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err(io::Error::other("external MCP schema references are disabled").into())
    }
}

struct Deadline<'a> {
    until: Instant,
    cancel: &'a Cancellation,
}

impl<'a> Deadline<'a> {
    fn new(timeout: Duration, cancel: &'a Cancellation) -> Result<Self, McpError> {
        let until = Instant::now()
            .checked_add(timeout)
            .ok_or(McpError::Configuration)?;
        Ok(Self { until, cancel })
    }

    fn remaining(&self) -> Result<Duration, McpError> {
        if self.cancel.is_cancelled() {
            return Err(McpError::Cancelled);
        }
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(McpError::Timeout);
        }
        Ok(left)
    }
}
