//! MCP 2025-11-25 over stdio for trusted, coordinator-configured servers.
//! Server instructions and tool results are untrusted data. This client does
//! not offer client capabilities or register discovered tools automatically.
//! <https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle>

use std::{
    collections::{BTreeMap, BTreeSet},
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
    permissions::{self, Denial, Effect, Subject, Tool},
    subprocess::Cancellation,
    tools::ToolContext,
};

mod stdio;
use stdio::StdioTransport;

pub const PROTOCOL_VERSION: &str = "2025-11-25";
const MAX_TOOLS: usize = 256;
const MAX_PAGES: usize = 8;
const MAX_CALLS: usize = 4096;

/// Coordinator review of the trusted server implementation for this pinned
/// descriptor. Never derive the effect classification from server annotations.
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
    /// Approved tool names and fingerprints of their reviewed descriptors.
    pub allowlist: BTreeMap<String, ReviewedTool>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDescriptor {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    pub execution: Option<ToolExecution>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallResult {
    pub content: Vec<Value>,
    pub structured_content: Option<Value>,
    #[serde(default)]
    pub is_error: bool,
}

#[derive(Debug, Error)]
pub enum McpError {
    #[error(transparent)]
    Denied(#[from] Denial),
    #[error("invalid MCP server configuration")]
    Configuration,
    #[error("MCP session is closed")]
    Closed,
    #[error("MCP transport failed: {0}")]
    Io(#[from] io::Error),
    #[error("invalid MCP protocol message")]
    Protocol,
    #[error("unsupported MCP protocol version")]
    Version,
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
    #[error("MCP server returned JSON-RPC error {0}")]
    Remote(i64),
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
    #[error("MCP tool schema is invalid or uses unsupported references")]
    Schema,
    #[error("MCP tool arguments do not satisfy the input schema")]
    InvalidArguments,
    #[error("MCP tool result does not satisfy the output schema")]
    InvalidResult,
}

pub struct Client {
    transport: Option<StdioTransport>,
    source: String,
    subject: Subject,
    allowlist: BTreeMap<String, ReviewedTool>,
    catalog: BTreeMap<String, DiscoveredTool>,
    catalog_generation: u64,
    list_changes: bool,
    next_request: u64,
    calls: BTreeSet<ToolCallId>,
}

impl Client {
    /// Launch only a trusted server provisioned by the coordinator. The
    /// command must have an Execute grant and receives an empty environment.
    pub fn connect(
        server: Server,
        context: ToolContext<'_>,
        timeout: Duration,
        cancel: &Cancellation,
    ) -> Result<Self, McpError> {
        let deadline = Deadline::new(timeout, cancel)?;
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
        deadline.remaining()?;
        let mut command = Command::new(&server.command.executable);
        command
            .args(server.command.args)
            .current_dir(server.command.working_dir);
        let mut client = Self {
            transport: Some(StdioTransport::spawn(command)?),
            source: server.source,
            subject: context.subject,
            allowlist: server.allowlist,
            catalog: BTreeMap::new(),
            catalog_generation: 0,
            list_changes: false,
            next_request: 1,
            calls: BTreeSet::new(),
        };
        let result = client.request(
            "initialize",
            json!({
                "protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                "clientInfo": {"name": "arma", "version": env!("CARGO_PKG_VERSION")}
            }),
            &deadline,
        )?;
        if result.get("protocolVersion").and_then(Value::as_str) != Some(PROTOCOL_VERSION) {
            return Err(McpError::Version);
        }
        let info = result.get("serverInfo").ok_or(McpError::Protocol)?;
        if info.get("name").and_then(Value::as_str).is_none()
            || info.get("version").and_then(Value::as_str).is_none()
        {
            return Err(McpError::Protocol);
        }
        if !result
            .pointer("/capabilities/tools")
            .is_some_and(Value::is_object)
        {
            return Err(McpError::NoTools);
        }
        client.list_changes = result
            .pointer("/capabilities/tools/listChanged")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        client.transport()?.send(
            &json!({
                "jsonrpc": "2.0", "method": "notifications/initialized"
            }),
            &deadline,
        )?;
        Ok(client)
    }

    /// Return discovery data and its grant identity to the trusted coordinator
    /// for review. Descriptions are server-supplied, even for pinned tools.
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
        let generation = self.catalog_generation;
        let mut discovered = BTreeMap::new();
        let mut cursors = BTreeSet::new();
        let mut params = json!({});
        for _ in 0..MAX_PAGES {
            let page = self.request("tools/list", params, deadline)?;
            let tools = page
                .get("tools")
                .and_then(Value::as_array)
                .ok_or(McpError::Protocol)?;
            for raw in tools {
                if discovered.len() == MAX_TOOLS {
                    return Err(McpError::CatalogLimit);
                }
                let descriptor: ToolDescriptor =
                    serde_json::from_value(raw.clone()).map_err(|_| McpError::Protocol)?;
                if descriptor.input_schema.get("type").and_then(Value::as_str) != Some("object")
                    || descriptor
                        .output_schema
                        .as_ref()
                        .is_some_and(|schema| !schema.is_object())
                {
                    return Err(McpError::Schema);
                }
                let bytes = serde_json::to_vec(raw).map_err(|_| McpError::Protocol)?;
                let identity = Tool {
                    source: self.source.clone(),
                    name: descriptor.name.clone(),
                    digest: Sha256Digest(Sha256::digest(bytes).into()),
                };
                if !identity.is_valid()
                    || identity.name.len() > 128
                    || !identity
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    || discovered
                        .insert(
                            descriptor.name.clone(),
                            DiscoveredTool {
                                descriptor,
                                identity,
                            },
                        )
                        .is_some()
                {
                    return Err(McpError::Protocol);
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
                _ => return Err(McpError::Protocol),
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
        self.approved_tool(name, context)?;
        if self.list_changes {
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
        if !validator(&tool.descriptor.input_schema)?.is_valid(&arguments) {
            return Err(McpError::InvalidArguments);
        }
        let output = tool
            .descriptor
            .output_schema
            .as_ref()
            .map(validator)
            .transpose()?;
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
        let result: CallResult = serde_json::from_value(result).map_err(|_| McpError::Protocol)?;
        if result
            .structured_content
            .as_ref()
            .is_some_and(|content| !content.is_object())
        {
            return Err(McpError::InvalidResult);
        }
        if !result.is_error
            && let Some(output) = output
            && !result
                .structured_content
                .as_ref()
                .is_some_and(|content| output.is_valid(content))
        {
            return Err(McpError::InvalidResult);
        }
        Ok(result)
    }

    fn approved_tool(
        &self,
        name: &str,
        context: ToolContext<'_>,
    ) -> Result<&DiscoveredTool, McpError> {
        let tool = self.catalog.get(name).ok_or(McpError::UnapprovedTool)?;
        match self.allowlist.get(name) {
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
        match self.transport.take() {
            Some(transport) => transport.close(),
            None => Ok(()),
        }
    }

    fn transport(&mut self) -> Result<&mut StdioTransport, McpError> {
        self.transport.as_mut().ok_or(McpError::Closed)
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
        if result.is_err()
            && !matches!(result, Err(McpError::Remote(_)))
            && let Some(transport) = self.transport.take()
        {
            let _ = transport.close();
        }
        result
    }

    fn response(&mut self, id: u64, deadline: &Deadline<'_>) -> Result<Value, McpError> {
        loop {
            let bytes = self.transport()?.receive(deadline)?;
            let message: Message =
                serde_json::from_slice(&bytes).map_err(|_| McpError::Protocol)?;
            if message.jsonrpc != "2.0" {
                return Err(McpError::Protocol);
            }
            if let Some(method) = message.method {
                if message.result.is_some() || message.error.is_some() {
                    return Err(McpError::Protocol);
                }
                if let Some(peer_id) = message.id {
                    if !peer_id.is_string() && !peer_id.is_i64() && !peer_id.is_u64() {
                        return Err(McpError::Protocol);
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
                    self.catalog_generation = self
                        .catalog_generation
                        .checked_add(1)
                        .ok_or(McpError::CallLimit)?;
                }
                continue;
            }
            if message.id.as_ref().and_then(Value::as_u64) != Some(id) {
                return Err(McpError::Protocol);
            }
            return match (message.result, message.error) {
                (Some(result), None) => Ok(result),
                (None, Some(error)) => Err(McpError::Remote(error.code)),
                _ => Err(McpError::Protocol),
            };
        }
    }
}

#[derive(Deserialize)]
struct Message {
    jsonrpc: String,
    id: Option<Value>,
    method: Option<String>,
    result: Option<Value>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
}

fn validator(schema: &Value) -> Result<jsonschema::Validator, McpError> {
    jsonschema::options()
        .with_retriever(Offline)
        .build(schema)
        .map_err(|_| McpError::Schema)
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
