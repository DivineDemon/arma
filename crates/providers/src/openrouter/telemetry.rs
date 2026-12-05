//! Generation settlement observations and structured throttling signals.

use std::time::Duration;

use arma_domain::{Confidence, Measurement, ModelRoute, QuotaBucketKey, UtcTimestamp};
use reqwest::header::{HeaderMap, RETRY_AFTER};
use serde::Deserialize;
use serde_json::{Number, Value};
use time::{
    OffsetDateTime,
    format_description::well_known::{Rfc2822, Rfc3339},
};

use super::{ChatMetadata, ChatUsage, Envelope, FreeRequests, OpenRouterClient, OpenRouterError};
use crate::registry::{AdapterRegistry, RegistryError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitSource {
    SharedFreeMinute,
    SharedFreeDaily,
    UpstreamProvider,
    AccountCredits,
    KeyBudget,
    WorkspaceBudget,
    GuardrailBudget,
    InFlightBudget,
    Unknown,
}

impl LimitSource {
    pub fn shared_meter(self) -> Option<&'static str> {
        match self {
            Self::SharedFreeMinute => Some("free/minute"),
            Self::SharedFreeDaily => Some("free/daily"),
            _ => None,
        }
    }

    /// Resolve shared free windows by upstream payer, independent of key/model aliases.
    pub fn shared_bucket(
        self,
        registry: &AdapterRegistry,
        route: &ModelRoute,
    ) -> Result<Option<QuotaBucketKey>, RegistryError> {
        let Some(bucket) = self.shared_meter() else {
            return Ok(None);
        };
        let key = registry.quota_bucket(route, bucket)?;
        if key.billing.provider_id.0 != "openrouter" {
            return Err(RegistryError::UnresolvedBilling);
        }
        Ok(Some(key))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAfter {
    Delay(Duration),
    At(UtcTimestamp),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateSignal {
    pub source: LimitSource,
    pub retry_after: Option<RetryAfter>,
    pub limit: Option<u64>,
    pub remaining: Option<u64>,
    pub resets_at: Option<UtcTimestamp>,
}

impl RateSignal {
    pub(super) fn from_headers(headers: &HeaderMap) -> Self {
        let number = |name| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .and_then(decimal_integer::<u64>)
        };
        let retry_after = headers
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                let text = value.trim();
                let delay = if text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
                {
                    text.parse::<f64>()
                        .ok()
                        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
                } else {
                    None
                };
                delay.map(RetryAfter::Delay).or_else(|| {
                    date(OffsetDateTime::parse(text, &Rfc2822).ok()?).map(RetryAfter::At)
                })
            });
        Self {
            source: LimitSource::Unknown,
            retry_after,
            limit: number("x-ratelimit-limit"),
            remaining: number("x-ratelimit-remaining"),
            resets_at: number("x-ratelimit-reset")
                .and_then(|value| i64::try_from(value).ok())
                .map(UtcTimestamp::from_unix_millis),
        }
    }

    pub(super) fn observe(&mut self, metadata: Option<&Value>) {
        let Some(metadata) = metadata else { return };
        self.source = match metadata["limit_source"].as_str() {
            Some("openrouter_free_tier_per_minute") => LimitSource::SharedFreeMinute,
            Some("openrouter_free_tier_daily") => LimitSource::SharedFreeDaily,
            Some("upstream_provider_shared_pool") => LimitSource::UpstreamProvider,
            Some("openrouter_credits") => LimitSource::AccountCredits,
            Some("openrouter_key_limit") => LimitSource::KeyBudget,
            Some("openrouter_workspace_budget") => LimitSource::WorkspaceBudget,
            Some("openrouter_guardrail_budget") => LimitSource::GuardrailBudget,
            Some("openrouter_in_flight_budget") => LimitSource::InFlightBudget,
            None if metadata["reason"] == "in_flight_budget_exhausted" => {
                LimitSource::InFlightBudget
            }
            _ => LimitSource::Unknown,
        };
        if self.resets_at.is_none() {
            self.resets_at = metadata["resets_at"]
                .as_str()
                .and_then(|value| date(OffsetDateTime::parse(value, &Rfc3339).ok()?));
        }
    }
}

impl FreeRequests {
    pub fn shared_daily_bucket(
        &self,
        registry: &AdapterRegistry,
        route: &ModelRoute,
    ) -> Result<QuotaBucketKey, RegistryError> {
        LimitSource::SharedFreeDaily
            .shared_bucket(registry, route)?
            .ok_or(RegistryError::UnresolvedBilling)
    }
}

fn decimal_integer<T: std::str::FromStr>(value: &str) -> Option<T> {
    let value = value.trim();
    (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

fn date(value: OffsetDateTime) -> Option<UtcTimestamp> {
    i64::try_from(value.unix_timestamp_nanos().div_euclid(1_000_000))
        .ok()
        .map(UtcTimestamp::from_unix_millis)
}

#[derive(Deserialize)]
pub struct GenerationUsage {
    pub id: String,
    pub model: Option<String>,
    pub provider_name: Option<String>,
    pub tokens_prompt: Option<u64>,
    pub tokens_completion: Option<u64>,
    pub native_tokens_prompt: Option<u64>,
    pub native_tokens_completion: Option<u64>,
    pub native_tokens_cached: Option<u64>,
    pub native_tokens_reasoning: Option<u64>,
    pub total_cost: Option<Number>,
    pub upstream_inference_cost: Option<Number>,
    pub is_byok: Option<bool>,
    pub cancelled: Option<bool>,
}

pub struct ReconciledUsage {
    pub generation: GenerationUsage,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Measurement<u64>,
}

impl OpenRouterClient {
    /// Look up the previous generation using this client's authorized key.
    /// A missing generation remains unresolved. No inference is submitted.
    pub async fn reconcile_generation(
        &self,
        metadata: &ChatMetadata,
        usage: Option<&ChatUsage>,
    ) -> Result<ReconciledUsage, OpenRouterError> {
        if self.authorization.is_none() {
            return Err(OpenRouterError::AuthenticationRequired);
        }
        let id = metadata
            .generation_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .ok_or(OpenRouterError::InvalidResponse)?;
        let result: Envelope<GenerationUsage> = self.get("generation", &[("id", id)]).await?;
        let generation = result.data;
        if generation.id != id
            || matches!((&metadata.model, &generation.model), (Some(expected), Some(actual)) if expected != actual)
            || matches!((&metadata.provider, &generation.provider_name), (Some(expected), Some(actual)) if expected != actual)
        {
            return Err(OpenRouterError::InvalidResponse);
        }
        Ok(reconcile(generation, usage))
    }
}

fn reconcile(generation: GenerationUsage, usage: Option<&ChatUsage>) -> ReconciledUsage {
    let stream_prompt = usage.and_then(|usage| usage.prompt_tokens);
    let stream_completion = usage.and_then(|usage| usage.completion_tokens);
    let prompt_tokens = generation.tokens_prompt.or(stream_prompt);
    let completion_tokens = generation.tokens_completion.or(stream_completion);
    let consistent = |endpoint, stream| !matches!((endpoint, stream), (Some(a), Some(b)) if a != b);
    let reported_total = usage.and_then(|usage| usage.total_tokens).filter(|_| {
        consistent(generation.tokens_prompt, stream_prompt)
            && consistent(generation.tokens_completion, stream_completion)
    });
    let estimated_total = prompt_tokens
        .zip(completion_tokens)
        .and_then(|(prompt, completion)| prompt.checked_add(completion));
    let total_tokens = match (reported_total, estimated_total) {
        (Some(value), _) => Measurement::Exact { value },
        (None, Some(value)) => Measurement::Estimated {
            value,
            confidence: Confidence::Low,
        },
        _ => Measurement::Unknown,
    };
    ReconciledUsage {
        generation,
        prompt_tokens,
        completion_tokens,
        total_tokens,
    }
}
