//! Wire transports for provider adapters. Sequence numbers identify received
//! frames within a response or subprocess. Provider IDs and duplicate frames
//! are preserved for protocol-specific correlation and replay handling.

mod http;
mod process;
mod reader;

use std::{io, num::NonZeroUsize, time::Duration};

pub use http::{HttpResponse, HttpTransport};
pub use process::{ProcessFormat, ProcessSender, ProcessTransport};
pub use reader::FrameReader;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Clone, Copy)]
pub struct TransportLimits {
    /// Maximum bytes per JSON body, JSON line, SSE line, or accumulated SSE data.
    pub frame_bytes: NonZeroUsize,
    /// Timeout per I/O operation, including reading all fragments of a frame.
    pub timeout: Duration,
}

#[derive(Debug, PartialEq, Eq)]
pub struct TransportFrame {
    /// One-based position of the decoded frame.
    pub sequence: u64,
    pub payload: WirePayload,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WirePayload {
    Json(Value),
    Sse(SseEvent),
}

#[derive(Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
    /// The most recent SSE event ID, including one set in an earlier block.
    pub last_event_id: Option<String>,
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("transport operation timed out")]
    Timeout,
    #[error("transport closed after an error or interrupted operation")]
    Closed,
    #[error("transport ended inside a frame")]
    TruncatedFrame,
    #[error("transport frame exceeds its byte limit")]
    FrameLimit,
    #[error("invalid JSON at line {line}, column {column}")]
    InvalidJson { line: usize, column: usize },
    #[error("invalid JSON-RPC 2.0 envelope")]
    InvalidJsonRpc,
    #[error("invalid UTF-8 in SSE stream")]
    InvalidSseEncoding,
    #[error("expected an HTTP text/event-stream response")]
    InvalidSseContentType,
    #[error("HTTP transport failed")]
    Http,
    #[error("HTTP URL must use HTTP or HTTPS without embedded credentials")]
    InvalidHttpUrl,
    #[error("transport I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("transport sequence exhausted")]
    SequenceOverflow,
}

fn invalid_json(error: serde_json::Error) -> TransportError {
    TransportError::InvalidJson {
        line: error.line(),
        column: error.column(),
    }
}

/// Non-secret diagnostics for the selected transport implementation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransportDiagnostics {
    pub transport: String,
    pub version: String,
    pub features: Vec<TransportFeature>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransportFeature {
    pub name: String,
    pub supported: bool,
    pub source: String,
}

pub fn diagnostics() -> TransportDiagnostics {
    TransportDiagnostics {
        transport: "arma-provider-transports".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        features: vec![
            TransportFeature {
                name: "http_json".into(),
                supported: true,
                source: "reqwest".into(),
            },
            TransportFeature {
                name: "http_sse".into(),
                supported: true,
                source: "reqwest + stream reader".into(),
            },
            TransportFeature {
                name: "stdio_json_rpc".into(),
                supported: true,
                source: "arma-runtime process supervision".into(),
            },
            TransportFeature {
                name: "jsonl_subprocess".into(),
                supported: true,
                source: "arma-runtime process supervision".into(),
            },
            TransportFeature {
                name: "transport_cancellation".into(),
                supported: true,
                source: "process group termination and async deadline".into(),
            },
            TransportFeature {
                name: "http_event_reconnect".into(),
                supported: false,
                source: "not implemented by this transport".into(),
            },
        ],
    }
}
