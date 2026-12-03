//! Account-visible model selectors and explicit reasoning effort readback.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    process::Command,
};

use arma_domain::{
    CatalogSnapshot, ModelAvailability, ModelDescriptor, ModelId, ModelRoute, ProviderAccountId,
    ProviderId, ReasoningEffort,
};
use serde::Deserialize;
use thiserror::Error;

use super::{AntigravityError, NO_CREDITS, PROVIDER, account_command, probe_version, read_command};
use crate::transport::{TransportError, TransportLimits};

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error(transparent)]
    Cli(#[from] AntigravityError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("Antigravity model discovery failed; check sign-in with the same account home")]
    ListFailed,
    #[error("Antigravity returned an invalid model catalog")]
    InvalidCatalog,
    #[error("the selected model is absent from the account catalog")]
    MissingModel,
    #[error("Antigravity could not verify effort for the selected model")]
    InvalidEffort,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ModelEffort {
    Fixed,
    Adjustable {
        current: ReasoningEffort,
        offered: Vec<ReasoningEffort>,
        /// Family stem for a selector whose effort suffix matches the CLI readback.
        family: Option<ModelId>,
    },
}

impl ModelEffort {
    /// Whether the CLI exposes this tier for the model family. An explicit
    /// variant selector still pins its own tier.
    pub fn supports(&self, effort: &ReasoningEffort) -> bool {
        matches!(self, Self::Adjustable { offered, .. } if offered.contains(effort))
    }
}

pub struct AntigravityCatalog {
    snapshot: CatalogSnapshot,
    executable: PathBuf,
    account_home: PathBuf,
    workspace: PathBuf,
    limits: TransportLimits,
}

impl AntigravityCatalog {
    /// Refresh the account-visible catalog without running a model turn.
    pub async fn refresh(
        account: ProviderAccountId,
        executable: &Path,
        account_home: &Path,
        workspace: &Path,
        limits: TransportLimits,
    ) -> Result<Self, CatalogError> {
        let mut command = account_command(executable, account_home, workspace)?;
        probe_version(
            account_command(executable, account_home, workspace)?,
            limits,
        )
        .await?;
        command.arg("models");
        let (success, bytes) =
            read_command(command, limits.timeout, limits.frame_bytes.get()).await?;
        if !success {
            return Err(CatalogError::ListFailed);
        }
        Ok(Self {
            snapshot: read_models(account, &bytes)?,
            executable: executable.into(),
            account_home: account_home.into(),
            workspace: workspace.into(),
            limits,
        })
    }

    pub fn snapshot(&self) -> &CatalogSnapshot {
        &self.snapshot
    }

    /// Inspect the exact listed selector using the CLI's read-only slash command.
    pub async fn effort(&self, model: &ModelId) -> Result<ModelEffort, CatalogError> {
        if !self
            .snapshot
            .models
            .iter()
            .any(|entry| &entry.route.model_id == model)
        {
            return Err(CatalogError::MissingModel);
        }
        let command = || account_command(&self.executable, &self.account_home, &self.workspace);
        probe_version(command()?, self.limits).await?;
        let mut launch: Command = command()?;
        launch.args([
            "-p",
            "/effort",
            "--model",
            &model.0,
            "--output-format",
            "json",
            "--print-timeout",
            &format!("{}ms", self.limits.timeout.as_millis().max(1)),
            "--settings",
            NO_CREDITS,
        ]);
        let (success, bytes) =
            read_command(launch, self.limits.timeout, self.limits.frame_bytes.get()).await?;
        if !success {
            return Err(CatalogError::InvalidEffort);
        }
        read_effort(model, &bytes)
    }
}

fn read_models(
    account_id: ProviderAccountId,
    bytes: &[u8],
) -> Result<CatalogSnapshot, CatalogError> {
    let provider_id = ProviderId(PROVIDER.into());
    let text = str::from_utf8(bytes).map_err(|_| CatalogError::InvalidCatalog)?;
    let mut seen = HashSet::new();
    let mut models = Vec::new();
    let provenance = crate::catalog::reported_catalog("agy models");
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (id, label) = line.split_once('\t').ok_or(CatalogError::InvalidCatalog)?;
        let label = label.trim();
        if id.is_empty()
            || id.starts_with('-')
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-/".contains(&byte))
            || label.is_empty()
            || !seen.insert(id)
        {
            return Err(CatalogError::InvalidCatalog);
        }
        models.push(ModelDescriptor {
            route: ModelRoute {
                account_id,
                provider_id: provider_id.clone(),
                model_id: ModelId(id.into()),
            },
            display_name: Some(label.into()),
            reasoning: None,
            input_modalities: None,
            output_modalities: None,
            capabilities: None,
            context_window_tokens: None,
            max_output_tokens: None,
            prices: None,
            availability: Some(ModelAvailability::Listed),
            provenance: provenance.clone(),
        });
    }
    Ok(CatalogSnapshot {
        account_id,
        provider_id,
        models,
    })
}

#[derive(Deserialize)]
struct EffortResult {
    status: String,
    num_turns: u64,
    command: EffortCommand,
}

#[derive(Deserialize)]
struct EffortCommand {
    name: String,
    data: EffortData,
}

#[derive(Deserialize)]
struct EffortData {
    adjustable: bool,
    current: Option<ReasoningEffort>,
    #[serde(default)]
    available: Vec<ReasoningEffort>,
}

fn read_effort(model: &ModelId, bytes: &[u8]) -> Result<ModelEffort, CatalogError> {
    let result: EffortResult =
        serde_json::from_slice(bytes).map_err(|_| CatalogError::InvalidEffort)?;
    if result.status != "SUCCESS" || result.num_turns != 0 || result.command.name != "effort" {
        return Err(CatalogError::InvalidEffort);
    }
    let EffortData {
        adjustable,
        current,
        available,
    } = result.command.data;
    if !adjustable && current.is_none() && available.is_empty() {
        return Ok(ModelEffort::Fixed);
    }
    let Some(current) = current.filter(|value| adjustable && available.contains(value)) else {
        return Err(CatalogError::InvalidEffort);
    };
    let mut seen = HashSet::new();
    if !available
        .iter()
        .all(|effort| !effort.0.is_empty() && seen.insert(&effort.0))
    {
        return Err(CatalogError::InvalidEffort);
    }
    let family = match model.0.rsplit_once('-') {
        Some((stem, suffix))
            if matches!(suffix, "low" | "medium" | "high" | "xhigh" | "max")
                || available.iter().any(|effort| effort.0 == suffix) =>
        {
            if suffix != current.0 {
                return Err(CatalogError::InvalidEffort);
            }
            Some(ModelId(stem.into()))
        }
        _ => None,
    };
    Ok(ModelEffort::Adjustable {
        current,
        offered: available,
        family,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn normalizes_recorded_catalog_and_effort() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../../tests/fixtures/providers/antigravity/1.5.20/protocol.json"
        ))
        .unwrap();
        let rows = fixture["observed"]["models"]["rows"].as_array().unwrap();
        let mut table = String::new();
        for row in rows {
            table.push_str(row["id"].as_str().unwrap());
            table.push('\t');
            table.push_str(row["label"].as_str().unwrap());
            table.push('\n');
        }
        let account = ProviderAccountId::generate();
        let catalog = read_models(account, table.as_bytes()).unwrap();
        assert_eq!(catalog.models.len(), rows.len());
        assert!(
            catalog
                .models
                .iter()
                .all(|model| model.route.account_id == account)
        );
        for (model, row) in catalog.models.iter().zip(rows) {
            assert_eq!(model.route.model_id.0, row["id"]);
            assert_eq!(model.display_name.as_deref().unwrap(), row["label"]);
        }
        assert!(read_models(account, b"duplicate\tOne\nduplicate\tTwo\n").is_err());

        let model = ModelId("gemini-4-neon-low".into());
        let observed = &fixture["observed"];
        let effort = read_effort(
            &model,
            &serde_json::to_vec(&observed["effort"]["stdout"]).unwrap(),
        )
        .unwrap();
        assert!(
            matches!(&effort, ModelEffort::Adjustable { current, family: Some(family), .. }
            if current.0 == "low" && family.0 == "gemini-4-neon")
        );
        assert!(effort.supports(&ReasoningEffort("xhigh".into())));
        assert!(!effort.supports(&ReasoningEffort("max".into())));
        assert!(
            read_effort(
                &ModelId("gemini-4-neon-high".into()),
                &serde_json::to_vec(&observed["effort"]["stdout"]).unwrap(),
            )
            .is_err()
        );
        assert!(
            read_effort(
                &model,
                &serde_json::to_vec(&observed["conflictingEffort"]["stdout"]).unwrap()
            )
            .is_err()
        );

        let fixed = json!({
            "status": "SUCCESS", "num_turns": 0,
            "command": {"name": "effort", "data": {"adjustable": false}}
        });
        let effort = read_effort(
            &ModelId("gemini-pro-orchestrator".into()),
            &serde_json::to_vec(&fixed).unwrap(),
        )
        .unwrap();
        assert_eq!(effort, ModelEffort::Fixed);
        assert!(!effort.supports(&ReasoningEffort("low".into())));
    }
}
