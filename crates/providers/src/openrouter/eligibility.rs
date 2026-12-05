//! Preflight for a single public OpenRouter endpoint in zero-spend mode.

use std::num::NonZeroU64;

use arma_domain::{ModelRoute, ProviderAccountId};
use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;
use tokio::time::Instant;

use super::{Envelope, OpenRouterClient, OpenRouterError, decimal_pico};

/// The trusted coordinator supplies this evidence after independently
/// verifying the workspace excludes BYOK, private endpoints and paid extras.
/// A key's usage, credit balance, or price catalog cannot verify those settings.
pub struct PublicRoutingEvidence {
    pub account_id: ProviderAccountId,
    pub workspace_id: String,
    /// Expiry of the independent workspace policy observation.
    pub valid_until: Instant,
}

#[derive(Debug, Error)]
pub enum EligibilityError {
    #[error("current public-only OpenRouter workspace policy is unverified")]
    WorkspaceUnverified,
    #[error("OpenRouter model or endpoint selection is missing or ambiguous")]
    EndpointUnverified,
    #[error("OpenRouter endpoint pricing is unknown or nonzero")]
    PriceUnverified,
    #[error("OpenRouter endpoint does not verify the requested parameter support or output cap")]
    ParametersUnverified,
    #[error(transparent)]
    Discovery(#[from] OpenRouterError),
}

pub(super) struct EligibleEndpoint {
    pub model: String,
    pub provider: String,
}

#[derive(Deserialize)]
struct Endpoints {
    id: String,
    architecture: Architecture,
    endpoints: Vec<Endpoint>,
}

#[derive(Deserialize)]
struct Architecture {
    input_modalities: Vec<String>,
    output_modalities: Vec<String>,
}

#[derive(Deserialize)]
struct Endpoint {
    tag: String,
    model_id: String,
    provider_name: String,
    pricing: Option<Map<String, Value>>,
    supports_implicit_caching: Option<bool>,
    max_completion_tokens: Option<NonZeroU64>,
    supported_parameters: Option<Vec<String>>,
}

impl PublicRoutingEvidence {
    pub(super) fn check(&self, account: ProviderAccountId) -> Result<(), EligibilityError> {
        if self.account_id != account
            || self.workspace_id.trim().is_empty()
            || Instant::now() >= self.valid_until
        {
            return Err(EligibilityError::WorkspaceUnverified);
        }
        Ok(())
    }
}

impl OpenRouterClient {
    pub(super) async fn verify_zero_cost(
        &self,
        route: &ModelRoute,
        selector: &str,
        max_output_tokens: NonZeroU64,
        uses_tools: bool,
        uses_reasoning: bool,
        workspace: &PublicRoutingEvidence,
    ) -> Result<EligibleEndpoint, EligibilityError> {
        workspace.check(self.account.id)?;
        let model = &route.model_id.0;
        let (author, slug) = model
            .split_once('/')
            .ok_or(EligibilityError::EndpointUnverified)?;
        if !segment(author) || !segment(slug) || !selector.split('/').all(segment) {
            return Err(EligibilityError::EndpointUnverified);
        }
        let key = self.current_key().await?;
        if key.workspace_id.as_deref() != Some(workspace.workspace_id.as_str())
            || key.is_management_key != Some(false)
        {
            return Err(EligibilityError::WorkspaceUnverified);
        }
        // Build the URL from validated segments and fetch on every dispatch.
        let path = format!("models/{author}/{slug}/endpoints");
        let response: Envelope<Endpoints> = self.get(&path, &[]).await?;
        response.data.verify(
            model,
            selector,
            max_output_tokens,
            uses_tools,
            uses_reasoning,
        )
    }
}

impl Endpoints {
    fn verify(
        self,
        model: &str,
        selector: &str,
        limit: NonZeroU64,
        uses_tools: bool,
        uses_reasoning: bool,
    ) -> Result<EligibleEndpoint, EligibilityError> {
        if self.id != model
            || self
                .endpoints
                .iter()
                .any(|row| !row.tag.split('/').all(segment))
        {
            return Err(EligibilityError::EndpointUnverified);
        }
        if !self
            .architecture
            .input_modalities
            .iter()
            .any(|mode| mode == "text")
            || self.architecture.output_modalities != ["text"]
        {
            return Err(EligibilityError::ParametersUnverified);
        }
        let base = (!selector.contains('/')).then(|| format!("{selector}/"));
        let mut matches = self.endpoints.into_iter().filter(|row| {
            row.tag == selector
                || base
                    .as_ref()
                    .is_some_and(|prefix| row.tag.starts_with(prefix))
        });
        let endpoint = matches.next().ok_or(EligibilityError::EndpointUnverified)?;
        if endpoint.tag != selector
            || matches.next().is_some()
            || endpoint.model_id != model
            || endpoint.provider_name.trim().is_empty()
        {
            return Err(EligibilityError::EndpointUnverified);
        }
        endpoint.verify_prices()?;
        let supported = endpoint.supported_parameters.as_deref().unwrap_or_default();
        let supports = |name| supported.iter().any(|parameter| parameter == name);
        if endpoint.max_completion_tokens.is_none_or(|max| limit > max)
            || !(supports("max_tokens") || supports("max_completion_tokens"))
            || (uses_tools && !supports("tools"))
            || (uses_reasoning && !supports("reasoning"))
        {
            return Err(EligibilityError::ParametersUnverified);
        }
        Ok(EligibleEndpoint {
            model: self.id,
            provider: endpoint.provider_name,
        })
    }
}

impl Endpoint {
    fn verify_prices(&self) -> Result<(), EligibilityError> {
        let prices = self
            .pricing
            .as_ref()
            .ok_or(EligibilityError::PriceUnverified)?;
        let is_zero = |price: &Value| price.as_str().and_then(decimal_pico) == Some(0);
        // Prompt and completion must be present and zero. Any other priced
        // field (request, image, cache, …) may be omitted, but must be zero when
        // reported. discount is metadata and is ignored.
        let required = ["prompt", "completion"];
        if !required
            .iter()
            .all(|field| prices.get(*field).is_some_and(is_zero))
            || prices
                .iter()
                .any(|(field, price)| field != "discount" && !is_zero(price))
            || (self.supports_implicit_caching != Some(false)
                && !["input_cache_read", "input_cache_write"]
                    .iter()
                    .all(|field| prices.get(*field).is_some_and(is_zero)))
        {
            return Err(EligibilityError::PriceUnverified);
        }
        Ok(())
    }
}

fn segment(segment: &str) -> bool {
    !segment.is_empty()
        && !matches!(segment, "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.:".contains(&byte))
}
