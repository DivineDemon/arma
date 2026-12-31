use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use arma_domain::{
    AdapterKind, ArtifactRef, AttemptId, FailureKind, ModelRoute, NativeSessionRef,
    ProviderAccount, SessionId,
};
use arma_runtime::sandbox::{NativeAgentKind, NativeContainment, NativeWorkspaceAccess};
use futures_util::stream;
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use super::{OpenCodeClient, OpenCodeError, turn};
use crate::{
    adapter::{
        AdapterError, AdapterFuture, AdapterResult, AuthStatus, HandoffReason, Health,
        OpenedSession, ProviderAdapter, SessionRequest, SessionResumption, SessionSelection,
        TurnCancellation, TurnRequest, TurnStream, check_continuity,
    },
    failure::ProviderFailure,
};

/// A native completion observation. Content is provider-supplied and may contain
/// workspace or credential data. The sink must redact before retaining it.
pub struct ToolOutcome<'a> {
    pub session: &'a NativeSessionRef,
    pub attempt: AttemptId,
    pub native_tool_id: &'a str,
    pub failed: bool,
    pub content: Option<&'a Value>,
    pub raw_output: Option<&'a Value>,
}

/// Stores tool outcome evidence at the trusted redaction boundary. Return a
/// reference only after storing the sanitized bytes.
pub type ToolEvidenceSink = dyn Fn(ToolOutcome<'_>) -> AdapterResult<ArtifactRef> + Send + Sync;

pub struct OpenCodeAdapter {
    account: ProviderAccount,
    workspace: PathBuf,
    account_home: PathBuf,
    containment: Option<NativeContainment>,
    workspace_access: NativeWorkspaceAccess,
    authorized_routes: HashSet<ModelRoute>,
    turn_timeout: Duration,
    evidence: Arc<ToolEvidenceSink>,
    state: Arc<AsyncMutex<State>>,
    active: Arc<Mutex<Option<ActiveTurn>>>,
    #[cfg(test)]
    fixture_execution: bool,
}

struct State {
    client: OpenCodeClient,
    sessions: HashMap<SessionId, SessionBinding>,
}

#[derive(Clone)]
pub(super) struct SessionBinding {
    pub(super) native: NativeSessionRef,
    pub(super) route: ModelRoute,
}

struct ActiveTurn {
    session: SessionId,
    attempt: AttemptId,
    cancel: Option<oneshot::Sender<()>>,
}

struct ResetActive(Arc<Mutex<Option<ActiveTurn>>>);

impl Drop for ResetActive {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.lock() {
            *active = None;
        }
    }
}

impl OpenCodeAdapter {
    /// Bind a trusted account's ACP connection and coordinator-authorized
    /// model routes. The native execution gate verifies both runtime
    /// containment availability and a matching runtime-minted
    /// [`NativeContainment`] proof at dispatch.
    pub fn new(
        account: ProviderAccount,
        client: OpenCodeClient,
        authorized_routes: HashSet<ModelRoute>,
        turn_timeout: Duration,
        evidence: Arc<ToolEvidenceSink>,
    ) -> AdapterResult<Self> {
        if account.adapter_kind != AdapterKind::NativeAgent || account.provider_id.0 != "opencode" {
            return Err(failure("OpenCode adapter account mismatch"));
        }
        if turn_timeout.is_zero() {
            return Err(failure("OpenCode requires a positive turn deadline"));
        }
        let workspace = PathBuf::from(client.workspace())
            .canonicalize()
            .unwrap_or_else(|_| PathBuf::from(client.workspace()));
        let account_home = client.account_home().to_path_buf();
        let containment = client.containment().cloned();
        // Default strictly to ReadOnly: callers MUST explicitly opt in to
        // WorkspaceWrite via `with_workspace_access`.
        let workspace_access = NativeWorkspaceAccess::ReadOnly;
        Ok(Self {
            account,
            workspace,
            account_home,
            containment,
            workspace_access,
            authorized_routes,
            turn_timeout,
            evidence,
            state: Arc::new(AsyncMutex::new(State {
                client,
                sessions: HashMap::new(),
            })),
            active: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            fixture_execution: false,
        })
    }

    /// Require an explicit workspace access mode (`ReadOnly` vs `WorkspaceWrite`)
    /// verified against the connection's runtime-minted [`NativeContainment`].
    pub fn with_workspace_access(mut self, workspace_access: NativeWorkspaceAccess) -> Self {
        self.workspace_access = workspace_access;
        self
    }

    fn require_execution(&self) -> AdapterResult<()> {
        #[cfg(test)]
        if self.fixture_execution {
            return Ok(());
        }
        arma_runtime::sandbox::require_native_execution()
            .map_err(|_| classified(FailureKind::PolicyDenied))?;
        let containment = self
            .containment
            .as_ref()
            .ok_or_else(|| classified(FailureKind::PolicyDenied))?;
        containment
            .verify(
                NativeAgentKind::OpenCode,
                &self.workspace,
                &self.account_home,
                self.workspace_access,
            )
            .map_err(|_| classified(FailureKind::PolicyDenied))
    }

    async fn bind_session(
        &self,
        request: SessionRequest,
        native: Option<NativeSessionRef>,
    ) -> AdapterResult<OpenedSession> {
        self.require_execution()?;
        let route = ModelRoute {
            provider_id: self.account.provider_id.clone(),
            account_id: self.account.id,
            model_id: request.model.clone(),
        };
        if !self.authorized_routes.contains(&route) {
            return Err(classified(FailureKind::PolicyDenied));
        }
        let mut state = self
            .state
            .try_lock()
            .map_err(|_| failure("OpenCode account is busy"))?;
        if state.sessions.contains_key(&request.id) {
            return Err(failure("OpenCode session is already bound"));
        }
        let session = if let Some(reference) = &native {
            if reference.provider_id != route.provider_id
                || reference.account_id != route.account_id
            {
                return Err(HandoffReason::AccountChanged.into());
            }
            if reference.native_id.trim().is_empty()
                || state
                    .sessions
                    .values()
                    .any(|entry| &entry.native == reference)
            {
                return Err(failure("OpenCode native session reference mismatch"));
            }
            let params = json!({
                "sessionId": reference.native_id,
                "cwd": state.client.workspace,
                "mcpServers": [],
                "additionalDirectories": [],
            });
            // Resume returns config and does not replay historical updates.
            let result: SessionOptions = state
                .client
                .connection
                .request("session/resume", params)
                .await
                .map_err(rpc_failure)?;
            if !matches_selection(&result.config_options, &request) {
                detach(&mut state.client, &reference.native_id).await?;
                return Err(HandoffReason::SelectionUnverified.into());
            }
            reference.clone()
        } else {
            let session = state.client.open_session().await.map_err(rpc_failure)?;
            let selected = select_model(&mut state.client, &session.session_id, &request).await;
            if let Err(error) = selected {
                let _ = state
                    .client
                    .connection
                    .request::<serde::de::IgnoredAny>(
                        "session/delete",
                        json!({"sessionId": session.session_id}),
                    )
                    .await;
                return Err(error);
            }
            NativeSessionRef {
                provider_id: route.provider_id.clone(),
                account_id: route.account_id,
                native_id: session.session_id,
            }
        };
        state.sessions.insert(
            request.id,
            SessionBinding {
                native: session.clone(),
                route,
            },
        );
        Ok(OpenedSession {
            id: request.id,
            native: Some(session),
        })
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct SessionOptions {
    config_options: Vec<Value>,
}

async fn select_model(
    client: &mut OpenCodeClient,
    native_id: &str,
    request: &SessionRequest,
) -> AdapterResult<()> {
    let variant = request
        .reasoning
        .as_ref()
        .map(|reasoning| reasoning.0.as_str());
    let value = match variant {
        Some(variant) => format!("{}/{variant}", request.model.0),
        None => request.model.0.clone(),
    };
    let params = json!({"sessionId": native_id, "configId": "model", "value": value});
    let selected: SessionOptions = client
        .connection
        .request("session/set_config_option", params)
        .await
        .map_err(rpc_failure)?;
    if !matches_selection(&selected.config_options, request) {
        return Err(failure("OpenCode effective model or variant mismatch"));
    }
    Ok(())
}

fn matches_selection(options: &[Value], request: &SessionRequest) -> bool {
    let matches = |name, expected, allow_absent| {
        let mut matches = options
            .iter()
            .filter(|option| option["id"].as_str() == Some(name));
        match matches.next() {
            Some(option) => {
                option["currentValue"].as_str() == Some(expected) && matches.next().is_none()
            }
            None => allow_absent,
        }
    };
    let effort = request
        .reasoning
        .as_ref()
        .map_or("default", |effort| effort.0.as_str());
    matches("model", request.model.0.as_str(), false)
        && matches("effort", effort, effort == "default")
}

async fn detach(client: &mut OpenCodeClient, session_id: &str) -> AdapterResult<()> {
    client
        .connection
        .request::<serde::de::IgnoredAny>("session/close", json!({"sessionId": session_id}))
        .await
        .map_err(rpc_failure)?;
    Ok(())
}

impl ProviderAdapter for OpenCodeAdapter {
    fn account(&self) -> &ProviderAccount {
        &self.account
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(async { Ok(AuthStatus::Unknown) })
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(async {
            let Ok(state) = self.state.try_lock() else {
                return Ok(Health::Unknown);
            };
            Ok(if state.client.connection.transport.is_some() {
                Health::Healthy
            } else {
                Health::Unavailable
            })
        })
    }

    fn open_session(&self, request: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(self.bind_session(request, None))
    }

    fn stream_turn(&self, request: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        Box::pin(async move {
            self.require_execution()?;
            let mut state = Arc::clone(&self.state)
                .try_lock_owned()
                .map_err(|_| failure("OpenCode account is busy"))?;
            let session = state
                .sessions
                .get(&request.session)
                .ok_or_else(|| failure("OpenCode session is unbound"))?
                .clone();
            if session.route.model_id != request.model {
                return Err(classified(FailureKind::PolicyDenied));
            }
            if state.client.connection.transport.is_none() {
                return Err(failure("OpenCode connection is closed"));
            }
            let (cancel, cancel_rx) = oneshot::channel();
            *self
                .active
                .lock()
                .map_err(|_| failure("OpenCode turn state is unavailable"))? = Some(ActiveTurn {
                session: request.session,
                attempt: request.attempt,
                cancel: Some(cancel),
            });
            let reset = ResetActive(Arc::clone(&self.active));
            let (events, receive) = mpsc::channel(128);
            let evidence = Arc::clone(&self.evidence);
            let deadline = self.turn_timeout;
            tokio::spawn(async move {
                let result = tokio::select! {
                    _ = events.closed() => Err(classified(FailureKind::UncertainOutcome)),
                    result = tokio::time::timeout(
                        deadline,
                        turn::drive(&mut state.client.connection, &session, request, cancel_rx, &events, evidence.as_ref(), deadline),
                    ) => result.unwrap_or_else(|_| Err(classified(FailureKind::UncertainOutcome))),
                };
                if result.is_err() {
                    state.client.connection.transport = None;
                }
                drop(reset);
                drop(state);
                let _ = events.send(result).await;
            });
            Ok(TurnStream::new(stream::unfold(
                receive,
                |mut receiver| async { receiver.recv().await.map(|result| (result, receiver)) },
            )))
        })
    }

    fn close_session(&self, session: SessionId) -> AdapterFuture<'_, ()> {
        Box::pin(async move {
            let mut state = self
                .state
                .try_lock()
                .map_err(|_| failure("OpenCode account is busy"))?;
            let Some(reference) = state.sessions.get(&session).cloned() else {
                return Ok(());
            };
            if state.client.connection.transport.is_some() {
                detach(&mut state.client, &reference.native.native_id).await?;
            }
            state.sessions.remove(&session);
            Ok(())
        })
    }

    fn session_resumption(&self) -> AdapterResult<&dyn SessionResumption> {
        Ok(self)
    }

    fn turn_cancellation(&self) -> AdapterResult<&dyn TurnCancellation> {
        Ok(self)
    }

    fn session_selection(&self) -> AdapterResult<&dyn SessionSelection> {
        Ok(self)
    }
}

impl SessionSelection for OpenCodeAdapter {
    fn select(
        &self,
        session: SessionId,
        target: ModelRoute,
        reasoning: Option<arma_domain::ReasoningEffort>,
    ) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(async move {
            self.require_execution()?;
            let mut state = self
                .state
                .try_lock()
                .map_err(|_| failure("OpenCode account is busy"))?;
            let binding = state
                .sessions
                .get(&session)
                .ok_or_else(|| failure("OpenCode session is unbound"))?
                .clone();
            check_continuity(&binding.native, &binding.route.model_id, &target)?;
            let request = SessionRequest {
                id: session,
                model: target.model_id,
                reasoning,
            };
            if select_model(&mut state.client, &binding.native.native_id, &request)
                .await
                .is_err()
            {
                // Selection may have changed remotely. A fresh attachment
                // must verify its settings before another prompt can run.
                state.sessions.remove(&session);
                state.client.connection.transport = None;
                return Err(HandoffReason::SelectionUnverified.into());
            }
            Ok(OpenedSession {
                id: session,
                native: Some(binding.native),
            })
        })
    }
}

impl SessionResumption for OpenCodeAdapter {
    fn resume_session(
        &self,
        request: SessionRequest,
        native: NativeSessionRef,
    ) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(self.bind_session(request, Some(native)))
    }
}

impl TurnCancellation for OpenCodeAdapter {
    fn cancel(&self, session: SessionId, attempt: AttemptId) -> AdapterFuture<'_, ()> {
        Box::pin(async move {
            let mut active = self
                .active
                .lock()
                .map_err(|_| failure("OpenCode turn state is unavailable"))?;
            let active = active
                .as_mut()
                .filter(|active| active.session == session && active.attempt == attempt)
                .ok_or_else(|| failure("OpenCode attempt is not active"))?;
            if let Some(cancel) = active.cancel.take() {
                cancel
                    .send(())
                    .map_err(|()| failure("OpenCode turn already ended"))?;
            }
            Ok(())
        })
    }
}

pub(super) fn classified(kind: FailureKind) -> AdapterError {
    AdapterError::Provider(Box::new(ProviderFailure::normalize(
        Some(kind),
        None,
        false,
        None,
        vec![],
    )))
}

fn rpc_failure(error: OpenCodeError) -> AdapterError {
    match error {
        OpenCodeError::AuthenticationRequired => classified(FailureKind::AuthRequired),
        error => AdapterError::Failure(error.to_string()),
    }
}

fn failure(message: &str) -> AdapterError {
    AdapterError::Failure(message.into())
}

#[cfg(test)]
mod tests;
