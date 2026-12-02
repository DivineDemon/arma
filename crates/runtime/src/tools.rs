//! Typed dispatch for tools registered by the trusted runtime.

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

use arma_domain::{SchemaVersion, ToolCallId};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

use crate::permissions::{Denial, Effect, PermissionPolicy, Subject, Tool};

pub struct ToolRequest<'a> {
    pub id: ToolCallId,
    pub name: &'a str,
    pub schema_version: SchemaVersion,
    /// Raw JSON preserves duplicate keys for validation by the typed decoder.
    pub arguments: &'a [u8],
}

#[derive(Serialize)]
pub struct ToolResponse {
    id: ToolCallId,
    schema_version: SchemaVersion,
    result: serde_json::Value,
}

impl ToolResponse {
    pub fn id(&self) -> ToolCallId {
        self.id
    }

    pub fn result(&self) -> &serde_json::Value {
        &self.result
    }
}

#[derive(Clone, Copy)]
pub struct ToolContext<'a> {
    pub policy: &'a PermissionPolicy,
    pub subject: Subject,
}

pub type ToolFailure = Box<dyn std::error::Error + Send + Sync>;

/// Define concrete request and response types for each registered version.
/// Request types define their own field constraints and should reject unknown
/// fields. Handlers must authorize concrete effects through runtime boundaries
/// such as project paths or subprocess supervision.
pub trait ToolHandler: Send + Sync + 'static {
    type Request: DeserializeOwned;
    type Response: Serialize;

    fn invoke(
        &self,
        request: Self::Request,
        context: ToolContext<'_>,
    ) -> Result<Self::Response, ToolFailure>;
}

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid tool identity")]
    InvalidIdentity,
    #[error("a tool is already registered with that name")]
    DuplicateTool,
    #[error("unknown tool")]
    UnknownTool,
    #[error("unsupported tool schema version")]
    UnsupportedVersion,
    #[error(transparent)]
    Denied(#[from] Denial),
    #[error("tool call ID has already been used")]
    DuplicateCall,
    #[error("tool call tracking is unavailable")]
    Unavailable,
    #[error("malformed tool arguments")]
    InvalidArguments,
    #[error("tool execution failed")]
    Execution(#[source] ToolFailure),
    #[error("tool response could not be encoded")]
    InvalidResponse,
}

type Dispatch =
    dyn Fn(&[u8], ToolContext<'_>) -> Result<serde_json::Value, ToolError> + Send + Sync;

struct RegisteredTool {
    identity: Tool,
    schema_version: SchemaVersion,
    dispatch: Box<Dispatch>,
}

/// Keep one registry alive for the run. Admitted IDs remain consumed for its
/// lifetime, including when argument decoding or execution fails.
#[derive(Default)]
pub struct ToolRegistry {
    tools: HashMap<String, RegisteredTool>,
    calls: Mutex<HashSet<ToolCallId>>,
}

impl ToolRegistry {
    pub fn register<H: ToolHandler>(
        &mut self,
        identity: Tool,
        schema_version: SchemaVersion,
        handler: H,
    ) -> Result<(), ToolError> {
        if !identity.is_valid() {
            return Err(ToolError::InvalidIdentity);
        }
        let std::collections::hash_map::Entry::Vacant(slot) =
            self.tools.entry(identity.name.clone())
        else {
            return Err(ToolError::DuplicateTool);
        };
        slot.insert(RegisteredTool {
            identity,
            schema_version,
            dispatch: Box::new(move |arguments, context| {
                let request =
                    serde_json::from_slice(arguments).map_err(|_| ToolError::InvalidArguments)?;
                let response = handler
                    .invoke(request, context)
                    .map_err(ToolError::Execution)?;
                serde_json::to_value(response).map_err(|_| ToolError::InvalidResponse)
            }),
        });
        Ok(())
    }

    pub fn invoke(
        &self,
        request: ToolRequest<'_>,
        context: ToolContext<'_>,
    ) -> Result<ToolResponse, ToolError> {
        let tool = self.tools.get(request.name).ok_or(ToolError::UnknownTool)?;
        context
            .policy
            .authorize(context.subject, &[Effect::Tool(&tool.identity)])?;
        if request.schema_version != tool.schema_version {
            return Err(ToolError::UnsupportedVersion);
        }
        if !self
            .calls
            .lock()
            .map_err(|_| ToolError::Unavailable)?
            .insert(request.id)
        {
            return Err(ToolError::DuplicateCall);
        }
        let result = (tool.dispatch)(request.arguments, context)?;
        Ok(ToolResponse {
            id: request.id,
            schema_version: tool.schema_version,
            result,
        })
    }
}
