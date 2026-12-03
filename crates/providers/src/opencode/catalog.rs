//! OpenCode's account- and workspace-scoped model picker and native variants.

use std::{collections::HashSet, process::Command};

use arma_domain::{
    AdapterKind, CatalogSnapshot, ModelAvailability, ModelDescriptor, ModelId, ModelRoute,
    ProviderAccount, ReasoningEffort, ReasoningOptions,
};
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

use super::{OpenCodeClient, OpenCodeError, Session};
use crate::transport::TransportLimits;

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("catalog discovery requires an OpenCode native account")]
    WrongAccount,
    #[error(transparent)]
    Connection(#[from] OpenCodeError),
    #[error("OpenCode returned invalid or inconsistent model picker data")]
    InvalidPicker,
    #[error("OpenCode's visible catalog changed during discovery")]
    CatalogChanged,
    #[error("OpenCode could not delete the temporary catalog session")]
    Cleanup(#[source] OpenCodeError),
}

/// Provider families from OpenCode's route IDs. The variant does not establish
/// an upstream billing identity, which must be configured separately.
#[derive(Debug, PartialEq, Eq)]
pub enum ProviderRoute<'a> {
    Zen,
    Go,
    ConsoleConnection(&'a str),
    Independent(&'a str),
}

pub struct OpenCodeCatalog {
    pub snapshot: CatalogSnapshot,
}

impl OpenCodeCatalog {
    /// Replace a prior observation with this result only on success. Each call
    /// starts a fresh process using the trusted account's launch environment
    /// and project, and loads the current OpenCode picker without inference.
    pub async fn refresh(
        account: &ProviderAccount,
        command: Command,
        limits: TransportLimits,
    ) -> Result<Self, CatalogError> {
        if account.provider_id.0 != "opencode" || account.adapter_kind != AdapterKind::NativeAgent {
            return Err(CatalogError::WrongAccount);
        }
        let mut client = OpenCodeClient::connect(command, limits).await?;
        let session = client.open_session().await?;
        let result = read_models(&mut client, &session, account).await;
        let cleanup = client
            .connection
            .request::<serde::de::IgnoredAny>(
                "session/delete",
                json!({"sessionId": session.session_id}),
            )
            .await;
        let models = result?;
        cleanup.map_err(CatalogError::Cleanup)?;
        Ok(Self {
            snapshot: CatalogSnapshot {
                account_id: account.id,
                provider_id: account.provider_id.clone(),
                models,
            },
        })
    }

    /// Models in this snapshot were visible to this account/project. The
    /// coordinator supplies independent route authorization before dispatch.
    pub fn authorized_models<'a>(
        &'a self,
        authorized_routes: &'a HashSet<ModelRoute>,
    ) -> impl Iterator<Item = &'a ModelDescriptor> {
        self.snapshot
            .models
            .iter()
            .filter(|model| authorized_routes.contains(&model.route))
    }
}

pub fn provider_route(model: &ModelId) -> Option<ProviderRoute<'_>> {
    let (provider, model) = model.0.split_once('/')?;
    if provider.is_empty() || model.is_empty() {
        return None;
    }
    Some(match provider {
        "opencode" => ProviderRoute::Zen,
        "opencode-go" => ProviderRoute::Go,
        id if id.starts_with("console-") => ProviderRoute::ConsoleConnection(id),
        id => ProviderRoute::Independent(id),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Selection {
    current_value: String,
    options: Vec<Choice>,
}

#[derive(Deserialize, PartialEq, Eq)]
struct Choice {
    value: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    config_options: Vec<Value>,
}

async fn read_models(
    client: &mut OpenCodeClient,
    session: &Session,
    account: &ProviderAccount,
) -> Result<Vec<ModelDescriptor>, CatalogError> {
    let initial = session
        .config_options
        .as_deref()
        .ok_or(CatalogError::InvalidPicker)?;
    let picker = selection(initial, "model")?.ok_or(CatalogError::InvalidPicker)?;
    let mut seen = HashSet::new();
    let mut models = Vec::with_capacity(picker.options.len());
    let provenance = crate::catalog::reported_catalog("ACP model picker");
    for choice in &picker.options {
        let model_id = ModelId(choice.value.clone());
        if provider_route(&model_id).is_none() || !seen.insert(&choice.value) {
            return Err(CatalogError::InvalidPicker);
        }
        let reasoning = if choice.value == picker.current_value {
            variants(initial)?
        } else {
            let params = json!({
                "sessionId": session.session_id,
                "configId": "model",
                "value": choice.value,
            });
            let update: Update = client
                .connection
                .request("session/set_config_option", params)
                .await?;
            let selected =
                selection(&update.config_options, "model")?.ok_or(CatalogError::InvalidPicker)?;
            if selected.options != picker.options {
                return Err(CatalogError::CatalogChanged);
            }
            if selected.current_value != choice.value {
                return Err(CatalogError::InvalidPicker);
            }
            variants(&update.config_options)?
        };
        models.push(ModelDescriptor {
            route: ModelRoute {
                provider_id: account.provider_id.clone(),
                account_id: account.id,
                model_id,
            },
            display_name: Some(choice.name.clone()),
            context_window_tokens: None,
            max_output_tokens: None,
            input_modalities: None,
            output_modalities: None,
            capabilities: None,
            reasoning,
            prices: None,
            availability: Some(ModelAvailability::Listed),
            provenance: provenance.clone(),
        });
    }
    Ok(models)
}

fn selection(options: &[Value], id: &str) -> Result<Option<Selection>, CatalogError> {
    let mut matching = options
        .iter()
        .filter(|option| option["id"].as_str() == Some(id));
    let Some(option) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() || option["type"].as_str() != Some("select") {
        return Err(CatalogError::InvalidPicker);
    }
    serde_json::from_value(option.clone())
        .map(Some)
        .map_err(|_| CatalogError::InvalidPicker)
}

fn variants(options: &[Value]) -> Result<Option<ReasoningOptions>, CatalogError> {
    let Some(effort) = selection(options, "effort")? else {
        return Ok(None);
    };
    let mut seen = HashSet::new();
    let mut offered = Vec::with_capacity(effort.options.len());
    for choice in effort.options {
        if choice.value.is_empty() || !seen.insert(choice.value.clone()) {
            return Err(CatalogError::InvalidPicker);
        }
        offered.push(ReasoningEffort(choice.value));
    }
    // The picker includes "default" as a real selector. The current setting
    // can come from project preferences and need not be the provider default.
    let default = offered.iter().find(|value| value.0 == "default").cloned();
    Ok(Some(ReasoningOptions { offered, default }))
}
