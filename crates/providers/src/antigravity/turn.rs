//! Turn transport and outcome tracking for an initialized headless session.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use arma_domain::{
    EvidenceSource, ModelRoute, NativeSessionRef, PromptComponent, PromptManifest,
    PromptMessageRole, PromptWireKind, Provenance, ProviderAccountId, TokenizerRef, UtcTimestamp,
    artifact_for_bytes,
};
use arma_runtime::sandbox::{self, NativeAgentKind, NativeContainment, NativeWorkspaceAccess};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::transport::{ProcessTransport, TransportError, WirePayload};

#[derive(Debug, Error)]
pub enum TurnError {
    #[error("Antigravity native execution is unavailable without verified runtime containment")]
    PolicyDenied,
    #[error("Antigravity account-wide no-overage behavior could not be verified")]
    SpendingUnverified,
    #[error("Antigravity turn deadline must be positive and representable")]
    InvalidDeadline,
    #[error("Antigravity turn was cancelled before dispatch")]
    NotDispatched,
    #[error("Antigravity stream is detached")]
    Detached,
    #[error("Antigravity prompt exceeds the transport frame limit")]
    PromptTooLarge,
    #[error(
        "Antigravity cancellation requested after dispatch began; provider outcome is uncertain"
    )]
    Cancelled,
    #[error("Antigravity turn timed out after dispatch began; provider outcome is uncertain")]
    TimedOut,
    #[error(
        "Antigravity turn ended without a verified terminal result; provider outcome is uncertain"
    )]
    Uncertain,
}

/// Trusted coordinator attestation for one confined Antigravity workspace.
/// Init settings and `/usage` cannot establish containment or no-overage.
///
/// Fields are private so callers cannot forge containment without a
/// runtime-minted [`NativeContainment`] proof from Arma's verified OS sandbox:
///
/// ```compile_fail,E0451
/// use arma_domain::ProviderAccountId;
/// use arma_providers::antigravity::NativeExecutionEvidence;
/// use arma_runtime::sandbox::NativeContainment;
/// use tokio::time::Instant;
///
/// fn cannot_forge(containment: NativeContainment) -> NativeExecutionEvidence {
///     NativeExecutionEvidence {
///         account_id: ProviderAccountId::generate(),
///         containment,
///         valid_until: Instant::now(),
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeExecutionEvidence {
    account_id: ProviderAccountId,
    containment: NativeContainment,
    /// Expiry of the independent containment and no-overage observation.
    valid_until: Instant,
}

impl NativeExecutionEvidence {
    /// Mint a sealed turn-dispatch attestation from a runtime-minted
    /// Antigravity [`NativeContainment`] proof and an independent account
    /// no-overage observation window (`valid_until`).
    pub fn new(
        account_id: ProviderAccountId,
        containment: NativeContainment,
        valid_until: Instant,
    ) -> Result<Self, TurnError> {
        sandbox::require_native_execution().map_err(|_| TurnError::PolicyDenied)?;
        if containment.agent() != NativeAgentKind::Antigravity {
            return Err(TurnError::PolicyDenied);
        }
        Ok(Self {
            account_id,
            containment,
            valid_until,
        })
    }

    pub fn account_id(&self) -> ProviderAccountId {
        self.account_id
    }

    pub fn workspace(&self) -> &Path {
        self.containment.workspace()
    }

    pub fn account_home(&self) -> &Path {
        self.containment.account_home()
    }

    pub fn workspace_access(&self) -> NativeWorkspaceAccess {
        self.containment.workspace_access()
    }

    pub fn containment(&self) -> &NativeContainment {
        &self.containment
    }

    pub fn valid_until(&self) -> Instant {
        self.valid_until
    }

    pub(super) fn verify(
        &self,
        account: ProviderAccountId,
        session_containment: &NativeContainment,
    ) -> Result<(), TurnError> {
        self.containment
            .verify(
                NativeAgentKind::Antigravity,
                session_containment.workspace(),
                session_containment.account_home(),
                session_containment.workspace_access(),
            )
            .map_err(|_| TurnError::PolicyDenied)?;
        if &self.containment != session_containment {
            return Err(TurnError::PolicyDenied);
        }
        if self.account_id != account || Instant::now() >= self.valid_until {
            return Err(TurnError::SpendingUnverified);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct StepUpdate {
    pub conversation_id: String,
    pub step_index: u64,
    pub state: String,
    pub step_type: String,
    pub text_delta: Option<String>,
    pub tool_name: Option<String>,
    pub tool_info: Option<Value>,
    pub subagent_info: Option<Value>,
    pub duration_seconds: Option<f64>,
    pub usage: Option<Value>,
}

#[derive(Deserialize)]
pub struct TurnResult {
    pub conversation_id: String,
    pub status: TurnStatus,
    pub response: String,
    /// Provider-supplied content. Redact it before persisting or logging.
    pub error: Option<String>,
    pub finished_reason: Option<String>,
    pub structured_output: Option<Value>,
    pub duration_seconds: Option<f64>,
    /// The CLI reports cumulative turn counts and usage for the session.
    pub num_turns: u64,
    pub usage: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TurnStatus {
    Success,
    Error,
    Canceled,
    Interrupted,
    Invalid,
    Waiting,
    Running,
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    StepUpdate {
        step_update: StepUpdate,
    },
    Result {
        result: TurnResult,
    },
    Init,
    #[serde(other)]
    Other,
}

pub struct AntigravityTurnSession {
    native: NativeSessionRef,
    workspace: PathBuf,
    account_home: PathBuf,
    workspace_access: NativeWorkspaceAccess,
    transport: Option<ProcessTransport>,
    containment: Option<NativeContainment>,
    last_completed_turn: u64,
}

impl AntigravityTurnSession {
    pub(super) fn new(
        native: NativeSessionRef,
        workspace: PathBuf,
        account_home: PathBuf,
        transport: ProcessTransport,
        containment: Option<NativeContainment>,
        workspace_access: NativeWorkspaceAccess,
    ) -> Self {
        Self {
            native,
            workspace,
            account_home,
            workspace_access,
            transport: Some(transport),
            containment,
            last_completed_turn: 0,
        }
    }

    pub fn with_workspace_access(mut self, workspace_access: NativeWorkspaceAccess) -> Self {
        self.workspace_access = workspace_access;
        self
    }

    pub fn native_session(&self) -> &NativeSessionRef {
        &self.native
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    pub fn account_home(&self) -> &Path {
        &self.account_home
    }

    pub fn containment(&self) -> Option<&NativeContainment> {
        self.containment.as_ref()
    }

    /// Submit one prompt and call `on_step` for each correlated step as it
    /// arrives. Requires a verified OS native-containment backend, a confined
    /// session attachment, and a matching sealed [`NativeExecutionEvidence`]
    /// before any prompt byte is written. Keep the callback nonblocking so
    /// deadlines and cancellation can be observed. Dropping the future during
    /// I/O abandons the attachment.
    pub async fn run_turn(
        &mut self,
        prompt: &str,
        deadline: Duration,
        cancellation: &CancellationToken,
        evidence: &NativeExecutionEvidence,
        on_step: impl FnMut(StepUpdate),
    ) -> Result<TurnResult, TurnError> {
        sandbox::require_native_execution().map_err(|_| TurnError::PolicyDenied)?;
        let session_containment = self.containment.as_ref().ok_or(TurnError::PolicyDenied)?;
        session_containment
            .verify(
                NativeAgentKind::Antigravity,
                &self.workspace,
                &self.account_home,
                self.workspace_access,
            )
            .map_err(|_| TurnError::PolicyDenied)?;
        evidence.verify(self.native.account_id, session_containment)?;
        self.run_authorized_turn(prompt, deadline, cancellation, on_step)
            .await
    }

    async fn run_authorized_turn(
        &mut self,
        prompt: &str,
        deadline: Duration,
        cancellation: &CancellationToken,
        on_step: impl FnMut(StepUpdate),
    ) -> Result<TurnResult, TurnError> {
        if cancellation.is_cancelled() {
            return Err(TurnError::NotDispatched);
        }
        if deadline.is_zero() {
            return Err(TurnError::InvalidDeadline);
        }
        let deadline = Instant::now()
            .checked_add(deadline)
            .ok_or(TurnError::InvalidDeadline)?;
        // Owning the transport in this future prevents reuse after a partial
        // write/read, including when the caller drops the future.
        let mut transport = self.transport.take().ok_or(TurnError::Detached)?;
        let result = tokio::select! {
            biased;
            _ = cancellation.cancelled() => Err(TurnError::Cancelled),
            result = timeout_at(deadline, drive(
                &mut transport, prompt, &self.native.native_id, self.last_completed_turn, on_step,
            )) => result.unwrap_or(Err(TurnError::TimedOut)),
        };
        match &result {
            Ok(turn) if turn.status == TurnStatus::Success => {
                self.last_completed_turn = turn.num_turns;
                self.transport = Some(transport);
            }
            Err(TurnError::PromptTooLarge) => self.transport = Some(transport),
            _ => drop(transport),
        }
        result
    }
}

fn user_event(prompt: &str) -> Value {
    json!({"event":"user","message":{"content":prompt}})
}

/// Seal the JSON payload before the NDJSON transport appends its line delimiter.
pub fn seal_user_event_manifest(
    route: ModelRoute,
    prompt: &str,
    observed_at: UtcTimestamp,
) -> PromptManifest {
    let provenance = Provenance {
        source: EvidenceSource::LocallyDerived,
        method: "antigravity user event".into(),
        observed_at,
    };
    PromptManifest::seal(
        route,
        PromptWireKind::AntigravityUserEvent,
        Some("antigravity-ndjson".into()),
        TokenizerRef::Unknown,
        user_event(prompt).to_string().as_bytes(),
        vec![PromptComponent::Message {
            role: PromptMessageRole::User,
            content: artifact_for_bytes(prompt.as_bytes(), "text/plain", provenance.clone()),
        }],
        provenance,
    )
}

async fn drive(
    transport: &mut ProcessTransport,
    prompt: &str,
    conversation_id: &str,
    last_completed_turn: u64,
    mut on_step: impl FnMut(StepUpdate),
) -> Result<TurnResult, TurnError> {
    let (sender, receiver) = transport.split();
    sender
        .send(&user_event(prompt))
        .await
        .map_err(|error| match error {
            TransportError::FrameLimit => TurnError::PromptTooLarge,
            other => transport_failure(other),
        })?;

    loop {
        let frame = receiver
            .receive()
            .await
            .map_err(transport_failure)?
            .ok_or(TurnError::Uncertain)?;
        let WirePayload::Json(value) = frame.payload else {
            return Err(TurnError::Uncertain);
        };
        match serde_json::from_value(value).map_err(|_| TurnError::Uncertain)? {
            Event::StepUpdate { step_update } if step_update.conversation_id == conversation_id => {
                on_step(step_update);
            }
            Event::Result { result }
                if result.conversation_id == conversation_id
                    && !matches!(result.status, TurnStatus::Waiting | TurnStatus::Running)
                    && (result.status != TurnStatus::Success
                        || result.num_turns > last_completed_turn) =>
            {
                return Ok(result);
            }
            Event::Other => {}
            _ => return Err(TurnError::Uncertain),
        }
    }
}

fn transport_failure(error: TransportError) -> TurnError {
    match error {
        TransportError::Timeout => TurnError::TimedOut,
        _ => TurnError::Uncertain,
    }
}

#[cfg(test)]
mod tests;
