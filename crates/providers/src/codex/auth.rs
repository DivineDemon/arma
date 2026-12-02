//! Stable app-server authentication for a caller-provisioned Codex home.

use std::{path::Path, process::Command};

use arma_domain::{ProviderAccountId, Secret};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use thiserror::Error;

use super::{CodexConnection, CodexError, CodexMessage};
use crate::{adapter::AuthStatus, registry::ProtocolVersion, transport::TransportLimits};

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
    connection: CodexConnection,
}

impl CodexAccountConnection {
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
            connection,
        })
    }

    pub(super) fn account_id(&self) -> ProviderAccountId {
        self.account_id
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
