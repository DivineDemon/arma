//! OpenRouter REST discovery. Account-scoped observations do not authorize inference.

use std::{
    collections::{BTreeMap, HashSet},
    num::NonZeroU64,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    AdapterKind, Capability, CatalogSnapshot, EvidenceSource, EvidenceUnit, Measurement, Modality,
    ModelAvailability, ModelDescriptor, ModelId, ModelRoute, Observation, PriceQuote, PriceUnit,
    Provenance, ProviderAccount, Quantity, QuotaEvidence, Secret, UtcTimestamp,
};
use reqwest::{
    Method, Request, Url,
    header::{AUTHORIZATION, CACHE_CONTROL, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Number, Value};
use thiserror::Error;

use crate::{
    adapter::{AdapterError, AdapterFuture, QuotaProvider},
    transport::{HttpTransport, TransportError, TransportLimits, WirePayload},
};

mod chat;
mod eligibility;
mod telemetry;
pub use chat::{
    ChatCompletion, ChatError, ChatEvent, ChatMessage, ChatMetadata, ChatRequest, ChatStream,
    ChatTool, ChatToolCall, ChatUsage, CompletionTokenDetails, PromptTokenDetails,
    build_chat_request_body, seal_chat_prompt_manifest,
};

pub use eligibility::{EligibilityError, PublicRoutingEvidence};
pub use telemetry::{GenerationUsage, LimitSource, RateSignal, ReconciledUsage, RetryAfter};

const BASE: &str = "https://openrouter.ai/api/v1/";

#[derive(Debug, Error)]
pub enum OpenRouterError {
    #[error("expected an OpenRouter direct-model account")]
    WrongAccount,
    #[error("OpenRouter requires an authorized API key")]
    AuthenticationRequired,
    #[error("invalid OpenRouter credential")]
    InvalidCredential,
    #[error("OpenRouter credits require an authorized management key")]
    ManagementKeyRequired,
    #[error("OpenRouter returned HTTP {0}")]
    Http(u16),
    #[error("OpenRouter returned HTTP {status}")]
    Limited { status: u16, limits: RateSignal },
    #[error("invalid OpenRouter discovery response")]
    InvalidResponse,
    #[error("OpenRouter catalog exceeded its page limit")]
    PageLimit,
    #[error(transparent)]
    Transport(#[from] TransportError),
}

/// Key observations are in USD unless otherwise specified. The creator and
/// workspace identify observed scope and cannot establish the upstream payer.
#[derive(Deserialize)]
pub struct KeyObservation {
    pub creator_user_id: Option<String>,
    pub organization_id: Option<String>,
    pub workspace_id: Option<String>,
    pub is_free_tier: Option<bool>,
    pub is_management_key: Option<bool>,
    pub include_byok_in_limit: Option<bool>,
    pub limit: Option<Number>,
    pub limit_remaining: Option<Number>,
    pub limit_reset: Option<String>,
    pub usage: Option<Number>,
    pub usage_daily: Option<Number>,
    pub usage_weekly: Option<Number>,
    pub usage_monthly: Option<Number>,
    pub byok_usage: Option<Number>,
    pub byok_usage_daily: Option<Number>,
    pub byok_usage_weekly: Option<Number>,
    pub byok_usage_monthly: Option<Number>,
    pub free_model_daily_requests: Option<FreeRequests>,
}

#[derive(Deserialize)]
pub struct FreeRequests {
    pub limit: Option<u64>,
    pub remaining: Option<u64>,
    pub used: Option<u64>,
}

#[derive(Deserialize)]
pub struct CreditObservation {
    pub total_credits: Option<Number>,
    pub total_usage: Option<Number>,
}

#[derive(Debug)]
pub struct ModelMetadata {
    pub canonical_slug: Option<String>,
    pub supported_parameters: Option<Vec<String>>,
}

pub struct OpenRouterCatalog {
    pub snapshot: CatalogSnapshot,
    pub metadata: BTreeMap<String, ModelMetadata>,
    /// True when the provider filtered the catalog using the authorized key.
    pub account_filtered: bool,
}

pub struct OpenRouterClient {
    account: ProviderAccount,
    authorization: Option<HeaderValue>,
    transport: HttpTransport,
    limits: TransportLimits,
    base: Url,
}

impl OpenRouterClient {
    /// Supply the independently authorized credential for this local account.
    /// Omitting it permits public discovery and does not establish entitlement.
    pub fn new(
        account: ProviderAccount,
        credential: Option<&Secret>,
        limits: TransportLimits,
    ) -> Result<Self, OpenRouterError> {
        if account.provider_id.0 != "openrouter" || account.adapter_kind != AdapterKind::DirectModel
        {
            return Err(OpenRouterError::WrongAccount);
        }
        let authorization = credential.map(bearer).transpose()?;
        Ok(Self {
            account,
            authorization,
            transport: HttpTransport::new()?,
            limits,
            base: Url::parse(BASE).expect("fixed OpenRouter origin"),
        })
    }

    pub async fn current_key(&self) -> Result<KeyObservation, OpenRouterError> {
        if self.authorization.is_none() {
            return Err(OpenRouterError::AuthenticationRequired);
        }
        Ok(self.get::<Envelope<KeyObservation>>("key", &[]).await?.data)
    }

    pub fn account(&self) -> &ProviderAccount {
        &self.account
    }

    pub async fn credits(&self) -> Result<CreditObservation, OpenRouterError> {
        if self.current_key().await?.is_management_key != Some(true) {
            return Err(OpenRouterError::ManagementKeyRequired);
        }
        Ok(self
            .get::<Envelope<CreditObservation>>("credits", &[])
            .await?
            .data)
    }

    pub async fn catalog(&self) -> Result<OpenRouterCatalog, OpenRouterError> {
        let account_filtered = self.authorization.is_some();
        let endpoint = if account_filtered {
            "models/user"
        } else {
            "models"
        };
        let mut models = Vec::new();
        let mut metadata = BTreeMap::new();
        let mut expected_total = None;
        for _ in 0..32 {
            let page: ModelPage = self
                .get(
                    endpoint,
                    &[("limit", "100"), ("offset", &models.len().to_string())],
                )
                .await?;
            let more = page
                .links
                .as_ref()
                .is_some_and(|links| links.next.is_some());
            if let Some(total) = page.total_count
                && expected_total
                    .replace(total)
                    .is_some_and(|previous| previous != total)
            {
                return Err(OpenRouterError::InvalidResponse);
            }
            if page.data.is_empty()
                && (more || expected_total.is_some_and(|total| models.len() < total))
            {
                return Err(OpenRouterError::InvalidResponse);
            }
            let provenance = crate::catalog::reported_catalog(endpoint);
            let availability = account_filtered.then_some(ModelAvailability::Listed);
            for model in page.data {
                let (descriptor, details) =
                    model.normalize(&self.account, availability, provenance.clone())?;
                if metadata
                    .insert(descriptor.route.model_id.0.clone(), details)
                    .is_some()
                {
                    return Err(OpenRouterError::InvalidResponse);
                }
                models.push(descriptor);
            }
            if expected_total
                .is_some_and(|total| models.len() > total || (more && models.len() == total))
            {
                return Err(OpenRouterError::InvalidResponse);
            }
            if !more && expected_total.is_none_or(|total| models.len() >= total) {
                return Ok(OpenRouterCatalog {
                    snapshot: CatalogSnapshot {
                        account_id: self.account.id,
                        provider_id: self.account.provider_id.clone(),
                        models,
                    },
                    metadata,
                    account_filtered,
                });
            }
        }
        Err(OpenRouterError::PageLimit)
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<T, OpenRouterError> {
        let mut request = self.request(Method::GET, path)?;
        request
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        if !query.is_empty() {
            request
                .url_mut()
                .query_pairs_mut()
                .extend_pairs(query.iter().copied());
        }
        let response = self.transport.open(request, self.limits).await?;
        match response.status().as_u16() {
            200 => {}
            401 => return Err(OpenRouterError::AuthenticationRequired),
            status @ (402 | 403 | 429) => {
                let mut limits = RateSignal::from_headers(response.headers());
                if let Ok(frame) = response.json().await
                    && let WirePayload::Json(body) = frame.payload
                {
                    limits.observe(body.pointer("/error/metadata"));
                }
                return Err(OpenRouterError::Limited { status, limits });
            }
            status => return Err(OpenRouterError::Http(status)),
        }
        let WirePayload::Json(body) = response.json().await?.payload else {
            return Err(OpenRouterError::InvalidResponse);
        };
        serde_json::from_value(body).map_err(|_| OpenRouterError::InvalidResponse)
    }
    fn request(&self, method: Method, path: &str) -> Result<Request, OpenRouterError> {
        let url = self
            .base
            .join(path)
            .map_err(|_| OpenRouterError::InvalidResponse)?;
        let mut request = Request::new(method, url);
        if let Some(header) = &self.authorization {
            request.headers_mut().insert(AUTHORIZATION, header.clone());
        }
        Ok(request)
    }
}

impl QuotaProvider for OpenRouterClient {
    fn quota(&self) -> AdapterFuture<'_, Vec<QuotaEvidence>> {
        Box::pin(async {
            let observed_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|duration| i64::try_from(duration.as_millis()).ok())
                .map(UtcTimestamp::from_unix_millis)
                .ok_or_else(|| AdapterError::Failure("invalid quota observation clock".into()))?;
            let key = self
                .current_key()
                .await
                .map_err(|error| AdapterError::Failure(error.to_string()))?;
            Ok(key
                .free_model_daily_requests
                .map(|meter| QuotaEvidence {
                    account_id: self.account.id,
                    bucket: "free_model_daily_requests".into(),
                    remaining: Observation {
                        provenance: Provenance {
                            source: EvidenceSource::ProviderReported,
                            method: "openrouter GET /key free_model_daily_requests".into(),
                            observed_at,
                        },
                        measurement: meter.remaining.map_or(Measurement::Unknown, |amount| {
                            Measurement::Exact {
                                value: Quantity {
                                    amount,
                                    unit: EvidenceUnit::Requests,
                                },
                            }
                        }),
                    },
                    resets_at: None,
                })
                .into_iter()
                .collect())
        })
    }
}

fn bearer(credential: &Secret) -> Result<HeaderValue, OpenRouterError> {
    let value = credential.expose();
    if value.is_empty() || value.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return Err(OpenRouterError::InvalidCredential);
    }
    let mut header = HeaderValue::from_str(&format!("Bearer {value}"))
        .map_err(|_| OpenRouterError::InvalidCredential)?;
    header.set_sensitive(true);
    Ok(header)
}

#[derive(Deserialize)]
struct Envelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct ModelPage {
    data: Vec<NativeModel>,
    total_count: Option<usize>,
    links: Option<PageLinks>,
}

#[derive(Deserialize)]
struct PageLinks {
    // Use only presence. Requests are rebuilt against the fixed origin.
    next: Option<String>,
}

#[derive(Deserialize)]
struct NativeModel {
    id: String,
    name: Option<String>,
    canonical_slug: Option<String>,
    context_length: Option<NonZeroU64>,
    top_provider: Option<TopProvider>,
    architecture: Option<Architecture>,
    supported_parameters: Option<Vec<String>>,
    pricing: Option<Value>,
}

#[derive(Default, Deserialize)]
struct Architecture {
    input_modalities: Option<Vec<Modality>>,
    output_modalities: Option<Vec<Modality>>,
}

#[derive(Deserialize)]
struct TopProvider {
    max_completion_tokens: Option<NonZeroU64>,
}

impl NativeModel {
    fn normalize(
        self,
        account: &ProviderAccount,
        availability: Option<ModelAvailability>,
        provenance: Option<Provenance>,
    ) -> Result<(ModelDescriptor, ModelMetadata), OpenRouterError> {
        if !valid_model_id(&self.id) {
            return Err(OpenRouterError::InvalidResponse);
        }
        let capabilities = self.supported_parameters.as_ref().map(|parameters| {
            let parameters: HashSet<_> = parameters.iter().map(String::as_str).collect();
            [
                ("tools", Capability::ToolCalls),
                ("structured_outputs", Capability::StructuredOutput),
            ]
            .into_iter()
            .filter_map(|(parameter, capability)| {
                parameters.contains(parameter).then_some(capability)
            })
            .collect()
        });
        let prices = self.pricing.as_ref().and_then(catalog_prices);
        let architecture = self.architecture.unwrap_or_default();
        Ok((
            ModelDescriptor {
                route: ModelRoute {
                    account_id: account.id,
                    provider_id: account.provider_id.clone(),
                    model_id: ModelId(self.id),
                },
                display_name: self.name,
                context_window_tokens: self.context_length,
                max_output_tokens: self
                    .top_provider
                    .and_then(|provider| provider.max_completion_tokens),
                input_modalities: architecture.input_modalities,
                output_modalities: architecture.output_modalities,
                capabilities,
                reasoning: None,
                prices,
                availability,
                provenance,
            },
            ModelMetadata {
                canonical_slug: self.canonical_slug,
                supported_parameters: self.supported_parameters,
            },
        ))
    }
}

/// A partially decoded table could make a payable model appear free.
fn catalog_prices(value: &Value) -> Option<Vec<PriceQuote>> {
    let prices = value.as_object()?;
    let units = [
        ("prompt", PriceUnit::InputToken),
        ("completion", PriceUnit::OutputToken),
        ("input_cache_read", PriceUnit::CacheReadToken),
        ("input_cache_write", PriceUnit::CacheWriteToken),
        ("request", PriceUnit::Request),
        ("image", PriceUnit::Image),
    ];
    // An unfamiliar zero-priced dimension adds no charge. A nonzero or
    // malformed one cannot be represented in the canonical quote.
    for (name, price) in prices {
        if name != "discount"
            && !units.iter().any(|(field, _)| field == name)
            && price.as_str().and_then(decimal_pico) != Some(0)
        {
            return None;
        }
    }
    units
        .into_iter()
        .filter_map(|(field, unit)| prices.get(field).map(|price| (unit, price)))
        .map(|(unit, price)| {
            Some(PriceQuote {
                unit,
                pico_usd: decimal_pico(price.as_str()?)?,
            })
        })
        .collect()
}

fn valid_model_id(id: &str) -> bool {
    id.split_once('/')
        .is_some_and(|(author, model)| !author.is_empty() && !model.is_empty())
        && !id.chars().any(|ch| ch.is_whitespace() || ch.is_control())
}

fn decimal_pico(value: &str) -> Option<u64> {
    if value.ends_with('.') {
        return None;
    }
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    let fraction = fraction.trim_end_matches('0');
    if whole.is_empty()
        || fraction.len() > 12
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let whole = whole.parse::<u64>().ok()?.checked_mul(1_000_000_000_000)?;
    let subunit = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<u64>().ok()? * 10_u64.pow(12 - fraction.len() as u32)
    };
    whole.checked_add(subunit)
}

#[cfg(test)]
mod tests;
