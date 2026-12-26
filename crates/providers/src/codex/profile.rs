//! Codex execution settings projected from coordinator-approved routes.

use std::{collections::HashSet, path::Path};

use arma_domain::{ModelRoute, ProviderAccount, ReasoningEffort};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use super::catalog::CodexCatalog;
use crate::adapter::SessionRequest;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    #[default]
    ReadOnly,
    WorkspaceWrite,
}

/// The coordinator supplies exact account/model routes from independent
/// authorization. Catalog data alone carries no authority to execute.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CodexExecutionProfile {
    pub workspace: WorkspaceMode,
    pub authorized_routes: HashSet<ModelRoute>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SelectionError {
    #[error("Codex model is unavailable or unauthorized for this account")]
    Model,
    #[error("Codex reasoning effort is unavailable for this model")]
    Reasoning,
}

impl CodexExecutionProfile {
    pub fn select_effort(
        &self,
        account: &ProviderAccount,
        catalog: &CodexCatalog,
        session: &SessionRequest,
    ) -> Result<ReasoningEffort, SelectionError> {
        if catalog.snapshot.account_id != account.id
            || catalog.snapshot.provider_id != account.provider_id
        {
            return Err(SelectionError::Model);
        }
        let model = catalog
            .authorized_models(&self.authorized_routes)
            .find(|model| {
                model.route.account_id == account.id
                    && model.route.provider_id == account.provider_id
                    && model.route.model_id == session.model
            })
            .ok_or(SelectionError::Model)?;
        let options = model.reasoning.as_ref().ok_or(SelectionError::Reasoning)?;
        session
            .reasoning
            .as_ref()
            .or(options.default.as_ref())
            .filter(|effort| options.offered.contains(effort))
            .cloned()
            .ok_or(SelectionError::Reasoning)
    }
}

impl WorkspaceMode {
    pub(super) fn thread_sandbox(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
        }
    }

    pub(super) fn matches_thread_sandbox(self, sandbox: &Value) -> bool {
        let expected = match self {
            Self::ReadOnly => "readOnly",
            Self::WorkspaceWrite => "workspaceWrite",
        };
        sandbox["type"].as_str() == Some(expected)
            && sandbox["networkAccess"].as_bool() == Some(false)
    }

    pub fn native_workspace_access(self) -> arma_runtime::sandbox::NativeWorkspaceAccess {
        match self {
            Self::ReadOnly => arma_runtime::sandbox::NativeWorkspaceAccess::ReadOnly,
            Self::WorkspaceWrite => arma_runtime::sandbox::NativeWorkspaceAccess::WorkspaceWrite,
        }
    }

    pub(super) fn turn_sandbox(self, root: &Path) -> Value {
        match self {
            Self::ReadOnly => json!({"type": "readOnly", "networkAccess": false}),
            Self::WorkspaceWrite => json!({
                "type": "workspaceWrite",
                "writableRoots": [root],
                "networkAccess": false,
                "excludeTmpdirEnvVar": true,
                "excludeSlashTmp": true
            }),
        }
    }
}
