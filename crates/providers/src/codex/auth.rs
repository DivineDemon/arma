//! Stable app-server authentication for a caller-provisioned Codex home.

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::Command,
};

use arma_domain::{ProviderAccountId, Secret};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{self, PermissionPolicy, Subject},
    sandbox::{self, NativeAgentKind, NativeAgentLaunch, NativeContainment},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use thiserror::Error;

use super::{CodexConnection, CodexError, CodexMessage, profile::WorkspaceMode};
use crate::{
    adapter::AuthStatus,
    registry::ProtocolVersion,
    transport::{ProcessFormat, ProcessTransport, TransportLimits},
};

#[derive(Debug, Error)]
pub enum CodexAuthError {
    #[error(transparent)]
    Connection(#[from] CodexError),
    #[error("Codex account home must be an existing absolute directory")]
    InvalidAccountHome,
    #[error("invalid Codex authentication response")]
    InvalidResponse,
    #[error("Codex reported an unsupported account type")]
    UnsupportedAccount,
}

/// Launch parameters for a host-sandboxed Codex app-server connection.
pub struct CodexConfinedLaunch<'a> {
    pub account_id: ProviderAccountId,
    pub executable: &'a Path,
    pub extra_args: &'a [String],
    pub account_home: &'a Path,
    pub workspace_mode: WorkspaceMode,
    pub requires_network: bool,
    pub extra_env: &'a [(&'a str, &'a OsStr)],
    pub limits: TransportLimits,
    pub accepted: &'a [ProtocolVersion],
}

pub struct AccountStatus {
    pub account_id: ProviderAccountId,
    pub status: AuthStatus,
    pub identity: Option<CodexIdentity>,
}

/// Identity fields are provider observations. Missing IDs stay absent and
/// should never be used to infer billing identity.
#[derive(PartialEq, Eq)]
pub enum CodexIdentity {
    ApiKey,
    ChatGpt {
        user_id: Option<String>,
        workspace_id: Option<String>,
        plan_type: String,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadAccount {
    requires_openai_auth: bool,
    account: Option<RemoteAccount>,
    user_id: Option<String>,
    workspace_routing: Option<WorkspaceRouting>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum RemoteAccount {
    ApiKey,
    #[serde(rename = "chatgpt")]
    ChatGpt {
        #[serde(rename = "planType")]
        plan_type: String,
    },
    #[serde(other)]
    Unsupported,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceRouting {
    chatgpt_account_id: String,
}

pub enum LoginMethod<'a> {
    ChatGptBrowser,
    ChatGptDeviceCode,
    ApiKey(&'a Secret),
}

#[derive(Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum LoginPrompt {
    #[serde(rename = "chatgpt")]
    Browser {
        login_id: String,
        auth_url: String,
    },
    #[serde(rename = "chatgptDeviceCode")]
    DeviceCode {
        login_id: String,
        verification_url: String,
        user_code: String,
    },
    ApiKey,
}

#[derive(Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CancelLoginStatus {
    Canceled,
    NotFound,
}

#[derive(Deserialize)]
struct CancelResponse {
    status: CancelLoginStatus,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginCompletion {
    pub login_id: Option<String>,
    pub success: bool,
}

pub enum AuthNotification {
    LoginCompleted(LoginCompletion),
    /// Invalidate observed identity. Read the account again before using it.
    AccountUpdated,
}

impl AuthNotification {
    /// Match managed login completions to the login ID returned by the prompt.
    /// API-key completions have no login ID. Raw server errors are discarded.
    pub fn from_message(message: &CodexMessage) -> Result<Option<Self>, CodexAuthError> {
        let CodexMessage::Notification { method, params } = message else {
            return Ok(None);
        };
        match method.as_str() {
            "account/login/completed" => {
                let params = params.as_ref().ok_or(CodexAuthError::InvalidResponse)?;
                LoginCompletion::deserialize(params)
                    .map(Self::LoginCompleted)
                    .map(Some)
                    .map_err(|_| CodexAuthError::InvalidResponse)
            }
            "account/updated" => Ok(Some(Self::AccountUpdated)),
            _ => Ok(None),
        }
    }
}

pub struct CodexAccountConnection {
    account_id: ProviderAccountId,
    account_home: PathBuf,
    connection: CodexConnection,
}

impl CodexAccountConnection {
    /// Build the exact command authorized in `Grants::execute` for
    /// [`Self::connect_confined`].
    pub fn launch_command(
        executable: &Path,
        workspace: &Path,
        extra_args: &[String],
    ) -> permissions::Command {
        let mut args = extra_args.to_vec();
        args.push("app-server".into());
        args.push("--listen".into());
        args.push("stdio://".into());
        permissions::Command {
            executable: executable.to_path_buf(),
            working_dir: workspace.to_path_buf(),
            args,
        }
    }

    /// The caller assigns a dedicated directory per account. The child
    /// receives CODEX_HOME explicitly and must report it at initialization.
    pub async fn connect(
        account_id: ProviderAccountId,
        home: &Path,
        mut command: Command,
        limits: TransportLimits,
        accepted: &[ProtocolVersion],
    ) -> Result<Self, CodexAuthError> {
        if !home.is_absolute() {
            return Err(CodexAuthError::InvalidAccountHome);
        }
        let home = home
            .canonicalize()
            .ok()
            .filter(|home| home.is_dir())
            .ok_or(CodexAuthError::InvalidAccountHome)?;
        command.env("CODEX_HOME", &home);
        let connection =
            CodexConnection::connect_with_home(command, limits, accepted, Some(&home)).await?;
        Ok(Self {
            account_id,
            account_home: home,
            connection,
        })
    }

    /// Launch Codex app-server strictly inside Arma's verified host OS sandbox,
    /// binding workspace confinement, disjoint `CODEX_HOME`, optional scoped
    /// network egress, and unforgeable [`NativeContainment`] proof.
    pub async fn connect_confined(
        launch: &CodexConfinedLaunch<'_>,
        root: &ProjectRoot,
        policy: &PermissionPolicy,
        subject: Subject,
    ) -> Result<Self, CodexAuthError> {
        if !launch.account_home.is_absolute() {
            return Err(CodexAuthError::InvalidAccountHome);
        }
        let command = Self::launch_command(launch.executable, root.path(), launch.extra_args);
        let launched = sandbox::spawn_native_agent(
            &NativeAgentLaunch {
                agent: NativeAgentKind::Codex,
                command: &command,
                account_home: launch.account_home,
                workspace_access: launch.workspace_mode.native_workspace_access(),
                requires_network: launch.requires_network,
                extra_env: launch.extra_env,
            },
            root,
            policy,
            subject,
        )
        .map_err(CodexError::Sandbox)?;
        let home = launched.containment.account_home().to_path_buf();
        let transport = ProcessTransport::from_piped(
            launched.process,
            launched.stdin,
            launched.stdout,
            ProcessFormat::JsonLines,
            launch.limits,
        )
        .map_err(CodexError::Transport)?;
        let connection = CodexConnection::connect_transport(
            transport,
            launch.limits,
            launch.accepted,
            Some(&home),
            Some(launched.containment),
        )
        .await?;
        Ok(Self {
            account_id: launch.account_id,
            account_home: home,
            connection,
        })
    }

    pub(super) fn account_id(&self) -> ProviderAccountId {
        self.account_id
    }

    pub fn account_home(&self) -> &Path {
        &self.account_home
    }

    pub fn containment(&self) -> Option<&NativeContainment> {
        self.connection.containment()
    }

    pub fn connection(&mut self) -> &mut CodexConnection {
        &mut self.connection
    }

    /// Ask Codex to refresh its managed credentials only when explicitly requested.
    pub async fn read_account(&mut self, refresh: bool) -> Result<AccountStatus, CodexAuthError> {
        let response: ReadAccount = self
            .call("account/read", json!({"refreshToken": refresh}))
            .await?;
        let (status, identity) = match response.account {
            None if response.requires_openai_auth => (AuthStatus::AuthenticationRequired, None),
            None => (AuthStatus::NoAuthenticationNeeded, None),
            Some(RemoteAccount::ApiKey) => (AuthStatus::Authenticated, Some(CodexIdentity::ApiKey)),
            Some(RemoteAccount::ChatGpt { plan_type }) => (
                AuthStatus::Authenticated,
                Some(CodexIdentity::ChatGpt {
                    user_id: response.user_id.filter(|id| !id.is_empty()),
                    workspace_id: response
                        .workspace_routing
                        .map(|routing| routing.chatgpt_account_id)
                        .filter(|id| !id.is_empty()),
                    plan_type,
                }),
            ),
            Some(RemoteAccount::Unsupported) => return Err(CodexAuthError::UnsupportedAccount),
        };
        Ok(AccountStatus {
            account_id: self.account_id,
            status,
            identity,
        })
    }

    pub async fn start_login(
        &mut self,
        method: LoginMethod<'_>,
    ) -> Result<LoginPrompt, CodexAuthError> {
        let params = match method {
            LoginMethod::ChatGptBrowser => json!({"type": "chatgpt"}),
            LoginMethod::ChatGptDeviceCode => json!({"type": "chatgptDeviceCode"}),
            LoginMethod::ApiKey(key) => json!({"type": "apiKey", "apiKey": key.expose()}),
        };
        let prompt = self.call("account/login/start", params).await?;
        if !matches!(
            (&method, &prompt),
            (LoginMethod::ChatGptBrowser, LoginPrompt::Browser { .. })
                | (
                    LoginMethod::ChatGptDeviceCode,
                    LoginPrompt::DeviceCode { .. }
                )
                | (LoginMethod::ApiKey(_), LoginPrompt::ApiKey)
        ) {
            return Err(CodexAuthError::InvalidResponse);
        }
        Ok(prompt)
    }

    pub async fn cancel_login(
        &mut self,
        login_id: &str,
    ) -> Result<CancelLoginStatus, CodexAuthError> {
        let response: CancelResponse = self
            .call("account/login/cancel", json!({"loginId": login_id}))
            .await?;
        Ok(response.status)
    }

    pub async fn logout(&mut self) -> Result<(), CodexAuthError> {
        let _: serde_json::Map<String, Value> = self.call("account/logout", Value::Null).await?;
        Ok(())
    }

    async fn call<T: DeserializeOwned>(
        &mut self,
        method: &str,
        params: Value,
    ) -> Result<T, CodexAuthError> {
        let response = self.connection.call(method, params).await?;
        serde_json::from_value(response).map_err(|_| CodexAuthError::InvalidResponse)
    }
}
