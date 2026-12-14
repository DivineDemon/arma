//! Account-bound contract shared by native agents and direct model routes.
//! The optional interface accessors also serve as capability discovery. Model
//! features (such as tool calls) are described separately in the catalog.

use std::{future::Future, pin::Pin};

use arma_domain::{
    AssembledContext, AttemptId, CatalogSnapshot, IdempotencyKey, ModelId, ModelRoute,
    NativeSessionRef, ProviderAccount, QuotaEvidence, ReasoningEffort, SessionId, UsageEvidence,
    UsageScope,
};
use arma_runtime::credentials::CredentialError;
use thiserror::Error;

pub type AdapterResult<T> = Result<T, AdapterError>;
pub type AdapterFuture<'a, T> = Pin<Box<dyn Future<Output = AdapterResult<T>> + Send + 'a>>;
pub use crate::event::TurnStream;
use crate::{event::EventContractError, failure::ProviderFailure};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionalOperation {
    Catalog,
    Quota,
    ResumeSession,
    CancelTurn,
    Usage,
    SelectSessionModel,
    /// Retarget model or effort on the same native session.
    ReconfigureSession,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HandoffReason {
    #[error("provider or account changed")]
    AccountChanged,
    #[error("native continuity for a different model is unverified")]
    ModelChanged,
    #[error("the provider could not verify the requested session selection")]
    SelectionUnverified,
}

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error(transparent)]
    EventContract(#[from] EventContractError),
    #[error(transparent)]
    Provider(#[from] Box<ProviderFailure>),
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error("unsupported provider operation: {0:?}")]
    Unsupported(OptionalOperation),
    #[error("session handoff required: {0}")]
    HandoffRequired(#[from] HandoffReason),
    /// The adapter supplies a redacted diagnostic.
    #[error("provider failure: {0}")]
    Failure(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthStatus {
    Authenticated,
    AuthenticationRequired,
    NoAuthenticationNeeded,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Healthy,
    Degraded,
    Unavailable,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct SessionRequest {
    pub id: SessionId,
    pub model: ModelId,
    pub reasoning: Option<ReasoningEffort>,
}

#[derive(Debug, Clone)]
pub struct OpenedSession {
    pub id: SessionId,
    /// Direct routes can keep only a harness session.
    pub native: Option<NativeSessionRef>,
}

pub struct TurnRequest {
    /// Model admitted for this turn. Verify against the bound session before sending.
    pub model: ModelId,
    pub idempotency_key: IdempotencyKey,
    pub session: SessionId,
    pub attempt: AttemptId,
    pub prompt: String,
}

impl TurnRequest {
    /// Prepare an admitted native turn using the assembled task context.
    pub fn from_context(
        model: ModelId,
        idempotency_key: IdempotencyKey,
        attempt: AttemptId,
        context: &AssembledContext<'_>,
    ) -> Self {
        Self {
            model,
            idempotency_key,
            session: context.session(),
            attempt,
            prompt: context.render_native_prompt(),
        }
    }
}

pub trait CatalogProvider: Send + Sync {
    fn catalog(&self) -> AdapterFuture<'_, CatalogSnapshot>;
}

pub trait QuotaProvider: Send + Sync {
    fn quota(&self) -> AdapterFuture<'_, Vec<QuotaEvidence>>;
}

pub trait SessionResumption: Send + Sync {
    /// Validate the native reference against this adapter's account before use.
    fn resume_session(
        &self,
        request: SessionRequest,
        native: NativeSessionRef,
    ) -> AdapterFuture<'_, OpenedSession>;
}

pub trait TurnCancellation: Send + Sync {
    fn cancel(&self, session: SessionId, attempt: AttemptId) -> AdapterFuture<'_, ()>;
}

pub trait SessionSelection: Send + Sync {
    /// Validate a selection against the idle native session before a new turn.
    /// The coordinator must independently authorize the route and reserve usage.
    fn select(
        &self,
        session: SessionId,
        target: ModelRoute,
        reasoning: Option<ReasoningEffort>,
    ) -> AdapterFuture<'_, OpenedSession>;
}

/// In-session model or effort change on an idle native session.
///
/// Absence of this capability means the coordinator must hand off to a fresh
/// session. A `true` answer from [`SessionReconfiguration::supports_reconfigure`]
/// is only valid for the same provider account; the engine still rejects a
/// different account before calling [`SessionReconfiguration::reconfigure_session`].
pub trait SessionReconfiguration: Send + Sync {
    fn supports_reconfigure(
        &self,
        session: SessionId,
        current: &ModelRoute,
        current_effort: Option<&ReasoningEffort>,
        target: &ModelRoute,
        target_effort: Option<&ReasoningEffort>,
    ) -> bool;

    /// Apply `target` on the open native session. Fail without mutating when
    /// the provider cannot keep the same native id.
    fn reconfigure_session(
        &self,
        session: SessionId,
        native: &NativeSessionRef,
        target: &ModelRoute,
        reasoning: Option<ReasoningEffort>,
    ) -> AdapterFuture<'_, OpenedSession>;
}

#[cfg(any(feature = "opencode", feature = "codex"))]
pub(crate) fn check_continuity(
    native: &NativeSessionRef,
    model: &ModelId,
    target: &ModelRoute,
) -> AdapterResult<()> {
    if target.provider_id != native.provider_id || target.account_id != native.account_id {
        return Err(HandoffReason::AccountChanged.into());
    }
    if &target.model_id != model {
        return Err(HandoffReason::ModelChanged.into());
    }
    Ok(())
}

pub trait UsageProvider: Send + Sync {
    fn usage(&self, scope: UsageScope) -> AdapterFuture<'_, Vec<UsageEvidence>>;
}

/// Required lifecycle. Each instance handles exactly one provider account.
/// An owned stream lets callers request cancellation while a turn is pending.
pub trait ProviderAdapter: Send + Sync {
    fn account(&self) -> &ProviderAccount;
    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus>;
    fn health(&self) -> AdapterFuture<'_, Health>;
    fn open_session(&self, request: SessionRequest) -> AdapterFuture<'_, OpenedSession>;
    /// A normalized error returned before the stream opens is definitive only
    /// when the provider outcome is known. After a possibly accepted request,
    /// adapters must report an uncertain outcome on loss of contact.
    fn stream_turn(&self, request: TurnRequest) -> AdapterFuture<'_, TurnStream>;
    fn close_session(&self, session: SessionId) -> AdapterFuture<'_, ()>;

    fn catalog_provider(&self) -> AdapterResult<&dyn CatalogProvider> {
        Err(AdapterError::Unsupported(OptionalOperation::Catalog))
    }

    fn quota_provider(&self) -> AdapterResult<&dyn QuotaProvider> {
        Err(AdapterError::Unsupported(OptionalOperation::Quota))
    }

    fn session_resumption(&self) -> AdapterResult<&dyn SessionResumption> {
        Err(AdapterError::Unsupported(OptionalOperation::ResumeSession))
    }

    fn turn_cancellation(&self) -> AdapterResult<&dyn TurnCancellation> {
        Err(AdapterError::Unsupported(OptionalOperation::CancelTurn))
    }

    fn usage_provider(&self) -> AdapterResult<&dyn UsageProvider> {
        Err(AdapterError::Unsupported(OptionalOperation::Usage))
    }

    fn session_selection(&self) -> AdapterResult<&dyn SessionSelection> {
        Err(AdapterError::Unsupported(
            OptionalOperation::SelectSessionModel,
        ))
    }

    fn session_reconfiguration(&self) -> AdapterResult<&dyn SessionReconfiguration> {
        Err(AdapterError::Unsupported(
            OptionalOperation::ReconfigureSession,
        ))
    }
}
