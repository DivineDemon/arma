//! Versioned events for one bounded adapter turn.

use std::{
    pin::Pin,
    task::{Context, Poll},
};

pub use arma_domain::FinishReason;
use arma_domain::{
    ArtifactRef, EventSequence, Observation, Quantity, SchemaVersion, SessionId, ToolCallId,
    UsageEvidence,
};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    adapter::{AdapterError, AdapterResult},
    failure::ProviderFailure,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEvent {
    pub schema_version: SchemaVersion,
    /// Contiguous, one-based position within this normalized turn.
    pub sequence: EventSequence,
    /// Ordered frame position within this turn's transport. Several events may
    /// come from one frame. Locally produced events may omit the position.
    pub transport_sequence: Option<u64>,
    pub native: Option<NativeEventIds>,
    /// References to retained, redacted evidence for this event.
    #[serde(default)]
    pub evidence: Vec<ArtifactRef>,
    pub payload: ProviderEventPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeEventIds {
    pub session: Option<String>,
    pub turn: Option<String>,
    pub item: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProviderEventPayload {
    /// The provider acknowledged a turn and assigned its native ID.
    Started,
    /// The provider compacted the active native context.
    ContextCompacted,
    TextDelta {
        text: String,
    },
    /// A complete call request (direct) or observation (native).
    ToolCall {
        id: ToolCallId,
        native_id: Option<String>,
        name: String,
        arguments: serde_json::Value,
    },
    ToolResult {
        id: ToolCallId,
        failed: bool,
        output: ArtifactRef,
    },
    Usage {
        observation: UsageEvidence,
    },
    /// Session-wide cost can span routes and child sessions.
    SessionCost {
        session: SessionId,
        cost: Observation<Quantity>,
    },
    /// Last event in a turn. Final usage and evidence must precede or accompany
    /// the terminal event, including when the provider sends them late.
    Finished {
        reason: FinishReason,
    },
    /// A terminal failure reported by the provider. Stream-level errors instead
    /// describe an interruption or a broken adapter contract.
    Error {
        code: Option<String>,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        failure: Option<ProviderFailure>,
    },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EventContractError {
    #[error("unsupported provider event schema version {0}")]
    UnsupportedVersion(u32),
    #[error("expected normalized event after position {previous}, got {actual}")]
    InvalidSequence { previous: u64, actual: u64 },
    #[error("transport position moved backwards from {previous} to {actual}")]
    ReorderedTransport { previous: u64, actual: u64 },
    #[error("provider emitted an event after the terminal event")]
    AfterTerminal,
    #[error("provider stream ended without a terminal event")]
    MissingTerminal,
}

/// Ordered turn stream. A clean EOF requires exactly one terminal event.
/// Drain to EOF to validate that no further events follow the terminal event.
pub struct TurnStream {
    inner: Pin<Box<dyn Stream<Item = AdapterResult<ProviderEvent>> + Send>>,
    sequence: u64,
    transport_sequence: Option<u64>,
    terminal: bool,
    done: bool,
}

impl TurnStream {
    pub fn new(stream: impl Stream<Item = AdapterResult<ProviderEvent>> + Send + 'static) -> Self {
        Self {
            inner: Box::pin(stream),
            sequence: 0,
            transport_sequence: None,
            terminal: false,
            done: false,
        }
    }

    fn accept(&mut self, event: &ProviderEvent) -> Result<(), EventContractError> {
        if self.terminal {
            return Err(EventContractError::AfterTerminal);
        }
        if event.schema_version != SchemaVersion::V1 {
            return Err(EventContractError::UnsupportedVersion(
                event.schema_version.get(),
            ));
        }
        let actual = event.sequence.get();
        if self.sequence.checked_add(1) != Some(actual) {
            return Err(EventContractError::InvalidSequence {
                previous: self.sequence,
                actual,
            });
        }
        if let Some(actual) = event.transport_sequence {
            if let Some(previous) = self.transport_sequence
                && actual < previous
            {
                return Err(EventContractError::ReorderedTransport { previous, actual });
            }
            self.transport_sequence = Some(actual);
        }
        self.sequence = actual;
        self.terminal = matches!(
            event.payload,
            ProviderEventPayload::Finished { .. } | ProviderEventPayload::Error { .. }
        );
        Ok(())
    }
}

impl Stream for TurnStream {
    type Item = AdapterResult<ProviderEvent>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.done {
            return Poll::Ready(None);
        }

        let result = match self.inner.as_mut().poll_next(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Some(Ok(event))) => self
                .accept(&event)
                .map(|()| event)
                .map_err(AdapterError::from),
            Poll::Ready(Some(Err(error))) => Err(error),
            Poll::Ready(None) if self.terminal => {
                self.done = true;
                return Poll::Ready(None);
            }
            Poll::Ready(None) => Err(EventContractError::MissingTerminal.into()),
        };
        self.done = result.is_err();
        Poll::Ready(Some(result))
    }
}
