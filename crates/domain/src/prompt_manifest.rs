//! Provider-specific prompt manifests for exact known payload accounting.
//!
//! The sealed payload digest is the serialization used for counting and must
//! equal the bytes dispatched on the wire. Component digests audit structure
//! without retaining secret text in logs or Debug output.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ArtifactRef, InstructionLayer, ModelRoute, Provenance, SchemaVersion, Sha256Digest};

/// Tokenizer identity for a sealed prompt. Prefer a registry [`crate::TokenizerKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TokenizerRef {
    /// No verified tokenizer for this route.
    Unknown,
    Named {
        algorithm: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revision: Option<String>,
    },
}

/// Which wire serialization produced the sealed payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptWireKind {
    OpenrouterChatCompletions,
    CodexJsonrpcTurnStart,
    OpencodeAcpSessionPrompt,
    AntigravityUserEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromptMessageRole {
    System,
    User,
    Assistant,
    Tool,
}

/// Structural slice of the known payload. Digests only — no secret text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PromptComponent {
    Instruction {
        layer: InstructionLayer,
        content: ArtifactRef,
    },
    Message {
        role: PromptMessageRole,
        content: ArtifactRef,
    },
    ToolDefinitions {
        content: ArtifactRef,
    },
    ToolResult {
        /// Provider wire call id (not necessarily a harness [`crate::ToolCallId`]).
        tool_call_id: String,
        content: ArtifactRef,
    },
    AttachmentMeta {
        media_type: String,
        byte_length: u64,
        digest: Sha256Digest,
    },
}

/// Exact known serialized prompt for one dispatch. Debug omits payload bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptManifest {
    pub schema_version: SchemaVersion,
    pub route: ModelRoute,
    pub wire: PromptWireKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    pub tokenizer: TokenizerRef,
    pub payload_digest: Sha256Digest,
    pub payload_byte_length: u64,
    pub components: Vec<PromptComponent>,
    pub provenance: Provenance,
}

impl fmt::Debug for PromptManifest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PromptManifest")
            .field("schema_version", &self.schema_version)
            .field("route", &self.route)
            .field("wire", &self.wire)
            .field("protocol_version", &self.protocol_version)
            .field("tokenizer", &self.tokenizer)
            .field("payload_digest", &self.payload_digest)
            .field("payload_byte_length", &self.payload_byte_length)
            .field("components", &self.components.len())
            .field("provenance", &self.provenance)
            .finish()
    }
}

impl PromptManifest {
    /// Seal known payload bytes. Callers must pass the exact bytes that leave
    /// the process for this dispatch.
    pub fn seal(
        route: ModelRoute,
        wire: PromptWireKind,
        protocol_version: Option<String>,
        tokenizer: TokenizerRef,
        payload: &[u8],
        components: Vec<PromptComponent>,
        provenance: Provenance,
    ) -> Self {
        Self {
            schema_version: SchemaVersion::V1,
            route,
            wire,
            protocol_version,
            tokenizer,
            payload_digest: digest_payload(payload),
            payload_byte_length: payload.len() as u64,
            components,
            provenance,
        }
    }

    /// True when this manifest describes the supplied outgoing bytes.
    pub fn matches_payload(&self, payload: &[u8]) -> bool {
        self.payload_byte_length == payload.len() as u64
            && self.payload_digest == digest_payload(payload)
    }
}

/// SHA-256 of the known serialized payload used for counting and dispatch.
pub fn digest_payload(payload: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(payload).into())
}

/// Content-addressed artifact reference for a known component slice.
pub fn artifact_for_bytes(
    bytes: &[u8],
    media_type: impl Into<String>,
    provenance: Provenance,
) -> ArtifactRef {
    ArtifactRef {
        digest: digest_payload(bytes),
        byte_length: bytes.len() as u64,
        media_type: media_type.into(),
        provenance,
    }
}
