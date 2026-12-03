//! Account-scoped observations from the Codex model picker.

use std::collections::HashSet;

use arma_domain::{
    CatalogSnapshot, ModelAvailability, ModelDescriptor, ModelId, ModelRoute, ProviderId,
    ReasoningEffort, ReasoningOptions,
};
use serde::Deserialize;
use serde_json::json;
use thiserror::Error;

use super::{
    CodexError,
    auth::{CodexAccountConnection, CodexAuthError},
};
use crate::adapter::AuthStatus;

const PAGE_SIZE: usize = 50;
const MAX_PAGES: usize = 32;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error(transparent)]
    Connection(#[from] CodexError),
    #[error(transparent)]
    Account(#[from] CodexAuthError),
    #[error("invalid Codex catalog response")]
    InvalidResponse,
    #[error("Codex catalog repeated a pagination cursor")]
    RepeatedCursor,
    #[error("Codex catalog exceeded the pagination limit")]
    PageLimit,
    #[error("Codex account state changed during catalog discovery")]
    AccountChanged,
}

pub struct CodexCatalog {
    pub snapshot: CatalogSnapshot,
    pub auth_status: AuthStatus,
}

impl CodexCatalog {
    /// Intersect observed options with routes independently authorized by the
    /// caller. Even a signed-in picker can contain cached or bundled entries.
    pub fn authorized_models<'a>(
        &'a self,
        authorized_routes: &'a HashSet<ModelRoute>,
    ) -> impl Iterator<Item = &'a ModelDescriptor> {
        self.snapshot.models.iter().filter(move |model| {
            self.auth_status == AuthStatus::Authenticated
                && authorized_routes.contains(&model.route)
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    data: Vec<Model>,
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Model {
    model: ModelId,
    display_name: String,
    hidden: bool,
    default_reasoning_effort: ReasoningEffort,
    supported_reasoning_efforts: Vec<Effort>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Effort {
    reasoning_effort: ReasoningEffort,
}

impl CodexAccountConnection {
    /// Discover picker-visible models for the default provider configured in
    /// this account home. Compare account state before and after pagination.
    pub async fn discover_catalog(&mut self) -> Result<CodexCatalog, CatalogError> {
        self.discover_catalog_for(None).await
    }

    pub(super) async fn discover_catalog_for(
        &mut self,
        model_provider: Option<&str>,
    ) -> Result<CodexCatalog, CatalogError> {
        let account = self.read_account(false).await?;
        let provider_id = ProviderId("codex".into());
        let mut models = Vec::new();
        let mut seen_models = HashSet::new();
        let mut seen_cursors = HashSet::new();
        let mut cursor = None;
        for _ in 0..MAX_PAGES {
            let mut params = json!({
                "cursor": cursor, "includeHidden": false, "limit": PAGE_SIZE
            });
            if let Some(provider) = model_provider {
                params["modelProvider"] = json!(provider);
            }
            let response = self.connection().call("model/list", params).await?;
            let page: Page =
                serde_json::from_value(response).map_err(|_| CatalogError::InvalidResponse)?;
            let provenance = crate::catalog::reported_catalog("model/list");
            for model in page.data.into_iter().filter(|model| !model.hidden) {
                if model.model.0.is_empty() || !seen_models.insert(model.model.clone()) {
                    return Err(CatalogError::InvalidResponse);
                }
                let offered: Vec<_> = model
                    .supported_reasoning_efforts
                    .into_iter()
                    .map(|effort| effort.reasoning_effort)
                    .collect();
                if model.default_reasoning_effort.0.is_empty()
                    || offered.iter().any(|effort| effort.0.is_empty())
                {
                    return Err(CatalogError::InvalidResponse);
                }
                models.push(ModelDescriptor {
                    route: ModelRoute {
                        provider_id: provider_id.clone(),
                        account_id: account.account_id,
                        model_id: model.model,
                    },
                    display_name: Some(model.display_name),
                    // model/list does not report context or output token limits.
                    context_window_tokens: None,
                    max_output_tokens: None,
                    input_modalities: None,
                    output_modalities: None,
                    capabilities: None,
                    reasoning: Some(ReasoningOptions {
                        default: offered
                            .contains(&model.default_reasoning_effort)
                            .then_some(model.default_reasoning_effort),
                        offered,
                    }),
                    prices: None,
                    availability: Some(ModelAvailability::Listed),
                    provenance: provenance.clone(),
                });
            }

            let Some(next) = page.next_cursor else {
                let current = self.read_account(false).await?;
                if account.status != current.status || account.identity != current.identity {
                    return Err(CatalogError::AccountChanged);
                }
                return Ok(CodexCatalog {
                    snapshot: CatalogSnapshot {
                        account_id: account.account_id,
                        provider_id,
                        models,
                    },
                    auth_status: account.status,
                });
            };
            if next.is_empty() || !seen_cursors.insert(next.clone()) {
                return Err(CatalogError::RepeatedCursor);
            }
            cursor = Some(next);
        }
        Err(CatalogError::PageLimit)
    }
}
