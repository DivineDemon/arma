use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use arma_domain::{
    AdapterKind, AttemptId, FailureKind, ModelId, ModelRoute, NativeSessionRef, ProviderAccount,
    ProviderFailure, ReasoningEffort, SessionId,
};
use futures_util::stream;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot};

use super::{
    CodexError,
    auth::CodexAccountConnection,
    profile::{CodexExecutionProfile, WorkspaceMode},
    turn,
};
use crate::adapter::{
    AdapterError, AdapterFuture, AdapterResult, AuthStatus, CatalogProvider, HandoffReason, Health,
    OpenedSession, ProviderAdapter, QuotaProvider, SessionRequest, SessionResumption,
    SessionSelection, TurnCancellation, TurnRequest, TurnStream, check_continuity,
};

pub struct CodexAdapter {
    account: ProviderAccount,
    workspace: PathBuf,
    account_home: PathBuf,
    containment: Option<arma_runtime::sandbox::NativeContainment>,
    profile: CodexExecutionProfile,
    #[cfg(test)]
    fixture_execution: bool,
    turn_timeout: Duration,
    state: Arc<AsyncMutex<State>>,
    active: Arc<Mutex<Option<ActiveTurn>>>,
}

struct State {
    client: CodexAccountConnection,
    sessions: HashMap<SessionId, SessionBinding>,
}

#[derive(Clone)]
pub(super) struct SessionBinding {
    pub(super) request: SessionRequest,
    pub(super) workspace: PathBuf,
    pub(super) mode: WorkspaceMode,
    account_generation: u64,
    pub(super) native: NativeSessionRef,
}

struct ActiveTurn {
    session: SessionId,
    attempt: AttemptId,
    interrupt: Option<oneshot::Sender<turn::InterruptReply>>,
}

struct ResetActive(Arc<Mutex<Option<ActiveTurn>>>);

impl Drop for ResetActive {
    fn drop(&mut self) {
        if let Ok(mut active) = self.0.lock() {
            *active = None;
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadResult {
    thread: ThreadId,
    model: ModelId,
    model_provider: String,
    cwd: PathBuf,
    approval_policy: String,
    sandbox: Value,
}

#[derive(Deserialize)]
struct ThreadId {
    id: String,
}

impl CodexAdapter {
    /// Bind an account for inspection. Native execution is gated by the
    /// runtime's containment availability and a matching runtime-minted
    /// [`arma_runtime::sandbox::NativeContainment`] before any thread or turn request.
    pub fn new(
        account: ProviderAccount,
        client: CodexAccountConnection,
        workspace: PathBuf,
        turn_timeout: Duration,
    ) -> AdapterResult<Self> {
        if account.adapter_kind != AdapterKind::NativeAgent
            || account.provider_id.0 != "codex"
            || account.id != client.account_id()
        {
            return Err(failure("Codex adapter account mismatch"));
        }
        if !workspace.is_absolute() || turn_timeout.is_zero() {
            return Err(failure("invalid Codex workspace or turn deadline"));
        }
        let workspace = workspace
            .canonicalize()
            .ok()
            .filter(|path| path.is_dir())
            .ok_or_else(|| failure("invalid Codex workspace"))?;
        let account_home = client.account_home().to_path_buf();
        let containment = client.containment().cloned();
        Ok(Self {
            account,
            workspace,
            account_home,
            containment,
            profile: CodexExecutionProfile::default(),
            #[cfg(test)]
            fixture_execution: false,
            turn_timeout,
            state: Arc::new(AsyncMutex::new(State {
                client,
                sessions: HashMap::new(),
            })),
            active: Arc::new(Mutex::new(None)),
        })
    }

    pub fn with_execution_profile(mut self, profile: CodexExecutionProfile) -> Self {
        self.profile = profile;
        self
    }

    fn require_execution(&self) -> AdapterResult<()> {
        #[cfg(test)]
        if self.fixture_execution {
            return Ok(());
        }
        let denied = || {
            AdapterError::Provider(Box::new(ProviderFailure::normalize(
                Some(FailureKind::PolicyDenied),
                None,
                false,
                None,
                vec![],
            )))
        };
        arma_runtime::sandbox::require_native_execution().map_err(|_| denied())?;
        let containment = self.containment.as_ref().ok_or_else(denied)?;
        containment
            .verify(
                arma_runtime::sandbox::NativeAgentKind::Codex,
                &self.workspace,
                &self.account_home,
                self.profile.workspace.native_workspace_access(),
            )
            .map_err(|_| denied())
    }

    async fn bind_session(
        &self,
        mut request: SessionRequest,
        native: Option<NativeSessionRef>,
    ) -> AdapterResult<OpenedSession> {
        self.require_execution()?;
        let mut state = self
            .state
            .try_lock()
            .map_err(|_| failure("Codex account is busy"))?;
        if state.sessions.contains_key(&request.id) {
            return Err(failure("Codex session is already bound"));
        }

        if let Some(reference) = &native {
            if reference.account_id != self.account.id
                || reference.provider_id != self.account.provider_id
            {
                return Err(HandoffReason::AccountChanged.into());
            }
            if reference.native_id.is_empty() {
                return Err(failure("Codex native session reference mismatch"));
            }
            if state
                .sessions
                .values()
                .any(|binding| binding.native == *reference)
            {
                return Err(failure("Codex native thread is already bound"));
            }
        }

        let generation = state.client.connection().rate_limits.account_generation();
        let catalog = state
            .client
            .discover_catalog_for(Some("openai"))
            .await
            .map_err(|error| AdapterError::Failure(error.to_string()))?;
        request.reasoning = Some(
            self.profile
                .select_effort(&self.account, &catalog, &request)
                .map_err(|error| AdapterError::Failure(error.to_string()))?,
        );
        if state.client.connection().rate_limits.account_generation() != generation {
            return Err(failure("Codex account changed during model selection"));
        }
        let mut params = json!({
            "model": request.model,
            "cwd": self.workspace,
            "approvalPolicy": "never",
            "sandbox": self.profile.workspace.thread_sandbox(),
            "modelProvider": "openai",
        });
        let method = match &native {
            Some(reference) => {
                // Inspect the resumed selection without substituting a new
                // model or provider into the saved thread.
                if let Some(settings) = params.as_object_mut() {
                    settings.remove("model");
                    settings.remove("modelProvider");
                }
                params["threadId"] = json!(reference.native_id);
                params["excludeTurns"] = json!(true);
                "thread/resume"
            }
            None => "thread/start",
        };
        let result = state
            .client
            .connection()
            .call(method, params)
            .await
            .map_err(rpc_failure)?;
        let Ok(response) = serde_json::from_value::<ThreadResult>(result) else {
            state.client.connection().transport = None;
            return Err(failure("invalid Codex thread response"));
        };
        if response.model != request.model || response.model_provider != "openai" {
            state.client.connection().transport = None;
            return Err(HandoffReason::SelectionUnverified.into());
        }
        if response.cwd != self.workspace
            || response.approval_policy != "never"
            || !self
                .profile
                .workspace
                .matches_thread_sandbox(&response.sandbox)
        {
            state.client.connection().transport = None;
            return Err(failure(
                "Codex effective thread settings differ from the execution profile",
            ));
        }
        if response.thread.id.is_empty()
            || native
                .as_ref()
                .is_some_and(|expected| expected.native_id != response.thread.id)
            || state
                .sessions
                .values()
                .any(|binding| binding.native.native_id == response.thread.id)
        {
            state.client.connection().transport = None;
            return Err(failure("Codex returned a mismatched thread ID"));
        }
        let native = native.unwrap_or_else(|| NativeSessionRef {
            provider_id: self.account.provider_id.clone(),
            account_id: self.account.id,
            native_id: response.thread.id,
        });
        let id = request.id;
        state.sessions.insert(
            id,
            SessionBinding {
                request,
                workspace: self.workspace.clone(),
                mode: self.profile.workspace,
                account_generation: generation,
                native: native.clone(),
            },
        );
        Ok(OpenedSession {
            id,
            native: Some(native),
        })
    }
}

impl ProviderAdapter for CodexAdapter {
    fn account(&self) -> &ProviderAccount {
        &self.account
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(async {
            let mut state = self
                .state
                .try_lock()
                .map_err(|_| failure("Codex account is busy"))?;
            state
                .client
                .read_account(false)
                .await
                .map(|account| account.status)
                .map_err(|error| AdapterError::Failure(error.to_string()))
        })
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(async {
            let Ok(mut state) = self.state.try_lock() else {
                return Ok(Health::Unknown);
            };
            if state.client.connection().transport.is_none() {
                return Ok(Health::Unavailable);
            }
            Ok(match state.client.read_account(false).await {
                Ok(_) => Health::Healthy,
                Err(_) => Health::Degraded,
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
                .map_err(|_| failure("Codex account is busy"))?;
            let binding = state
                .sessions
                .get(&request.session)
                .ok_or_else(|| failure("Codex session is unbound"))?
                .clone();
            if binding.request.model != request.model {
                return Err(AdapterError::Provider(Box::new(
                    ProviderFailure::normalize(
                        Some(FailureKind::PolicyDenied),
                        None,
                        false,
                        None,
                        vec![],
                    ),
                )));
            }
            let connection = state.client.connection();
            if connection.transport.is_none() {
                return Err(failure("Codex connection is closed"));
            }
            if connection.rate_limits.account_generation() != binding.account_generation {
                return Err(failure("Codex account changed after model selection"));
            }
            let (interrupt, interrupt_rx) = oneshot::channel();
            *self
                .active
                .lock()
                .map_err(|_| failure("Codex turn state is unavailable"))? = Some(ActiveTurn {
                session: request.session,
                attempt: request.attempt,
                interrupt: Some(interrupt),
            });
            let reset = ResetActive(Arc::clone(&self.active));
            let (events, receive) = mpsc::channel(128);
            let deadline = self.turn_timeout;
            tokio::spawn(async move {
                let connection = state.client.connection();
                let result = turn::drive(
                    connection,
                    binding,
                    request,
                    interrupt_rx,
                    &events,
                    deadline,
                )
                .await;
                if result.is_err() {
                    connection.transport = None;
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
                .map_err(|_| failure("Codex account is busy"))?;
            let Some(binding) = state.sessions.get(&session) else {
                return Ok(());
            };
            let params = json!({"threadId": binding.native.native_id});
            let connection = state.client.connection();
            if connection.transport.is_some() {
                let result = connection
                    .call("thread/unsubscribe", params)
                    .await
                    .map_err(rpc_failure)?;
                if !matches!(
                    result["status"].as_str(),
                    Some("unsubscribed" | "notLoaded" | "notSubscribed")
                ) {
                    return Err(failure("invalid Codex unsubscribe response"));
                }
            }
            state.sessions.remove(&session);
            Ok(())
        })
    }

    fn catalog_provider(&self) -> AdapterResult<&dyn CatalogProvider> {
        Ok(self)
    }

    fn quota_provider(&self) -> AdapterResult<&dyn QuotaProvider> {
        Ok(self)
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

impl SessionSelection for CodexAdapter {
    fn select(
        &self,
        session: SessionId,
        target: ModelRoute,
        reasoning: Option<ReasoningEffort>,
    ) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(async move {
            self.require_execution()?;
            let mut state = self
                .state
                .try_lock()
                .map_err(|_| failure("Codex account is busy"))?;
            let binding = state
                .sessions
                .get(&session)
                .ok_or_else(|| failure("Codex session is unbound"))?;
            check_continuity(&binding.native, &binding.request.model, &target)?;
            let generation = binding.account_generation;
            let mut request = SessionRequest {
                id: session,
                model: target.model_id,
                reasoning,
            };
            if state.client.connection().rate_limits.account_generation() != generation {
                return Err(HandoffReason::AccountChanged.into());
            }
            let catalog = state
                .client
                .discover_catalog_for(Some("openai"))
                .await
                .map_err(|_| HandoffReason::SelectionUnverified)?;
            if state.client.connection().rate_limits.account_generation() != generation {
                return Err(HandoffReason::AccountChanged.into());
            }
            request.reasoning = Some(
                self.profile
                    .select_effort(&self.account, &catalog, &request)
                    .map_err(|_| HandoffReason::SelectionUnverified)?,
            );
            let binding = state
                .sessions
                .get_mut(&session)
                .ok_or_else(|| failure("Codex session is unbound"))?;
            binding.request = request;
            Ok(OpenedSession {
                id: session,
                native: Some(binding.native.clone()),
            })
        })
    }
}

impl CatalogProvider for CodexAdapter {
    fn catalog(&self) -> AdapterFuture<'_, arma_domain::CatalogSnapshot> {
        Box::pin(async {
            let mut state = self
                .state
                .try_lock()
                .map_err(|_| failure("Codex account is busy"))?;
            state
                .client
                .discover_catalog()
                .await
                .map(|catalog| catalog.snapshot)
                .map_err(|error| AdapterError::Failure(error.to_string()))
        })
    }
}

impl QuotaProvider for CodexAdapter {
    fn quota(&self) -> AdapterFuture<'_, Vec<arma_domain::QuotaEvidence>> {
        Box::pin(async {
            let mut state = self
                .state
                .try_lock()
                .map_err(|_| failure("Codex account is busy"))?;
            state.client.read_rate_limits().await.map_err(rpc_failure)
        })
    }
}

impl SessionResumption for CodexAdapter {
    fn resume_session(
        &self,
        request: SessionRequest,
        native: NativeSessionRef,
    ) -> AdapterFuture<'_, OpenedSession> {
        Box::pin(self.bind_session(request, Some(native)))
    }
}

impl TurnCancellation for CodexAdapter {
    fn cancel(&self, session: SessionId, attempt: AttemptId) -> AdapterFuture<'_, ()> {
        Box::pin(async move {
            let interrupt = {
                let mut active = self
                    .active
                    .lock()
                    .map_err(|_| failure("Codex turn state is unavailable"))?;
                active
                    .as_mut()
                    .filter(|turn| turn.session == session && turn.attempt == attempt)
                    .and_then(|turn| turn.interrupt.take())
                    .ok_or_else(|| failure("no matching Codex turn awaiting interruption"))?
            };
            let (reply, received) = oneshot::channel();
            interrupt
                .send(reply)
                .map_err(|_| failure("Codex turn already ended"))?;
            received
                .await
                .map_err(|_| failure("Codex interruption outcome is unknown"))?
        })
    }
}

pub(super) fn failure(message: &str) -> AdapterError {
    AdapterError::Failure(message.into())
}

pub(super) fn rpc_failure(error: CodexError) -> AdapterError {
    AdapterError::Failure(error.to_string())
}

pub(super) fn parse_notification<T: serde::de::DeserializeOwned>(
    params: Option<Value>,
) -> AdapterResult<T> {
    serde_json::from_value(params.unwrap_or(Value::Null)).map_err(|_| turn::uncertain())
}

#[cfg(test)]
mod tests;
