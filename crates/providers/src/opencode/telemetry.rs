//! OpenCode prompt counters, session cost and public Go allowance meters.

use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    AttemptId, Confidence, EvidenceSource, EvidenceUnit, Measurement, ModelRoute, Observation,
    Provenance, Quantity, QuotaBucketKey, Secret, UsageEvidence, UsageScope, UtcTimestamp,
};
use reqwest::{Method, Request, Url, header};
use serde_json::Value;
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::{
    registry::{AdapterRegistry, RegistryError},
    transport::{HttpTransport, TransportError, TransportLimits, WirePayload},
};

const GO_USAGE_URL: &str = "https://opencode.ai/inference/go/v1/usage";
const GO_BUCKETS: [(&str, &str); 3] = [
    ("rolling", "go/rolling"),
    ("weekly", "go/weekly"),
    ("monthly", "go/monthly"),
];

pub(super) fn prompt_usage(
    value: &Value,
    route: &ModelRoute,
    attempt: AttemptId,
) -> impl Iterator<Item = UsageEvidence> {
    let provenance = reported("opencode.acp.session/prompt.usage");
    [
        ("inputTokens", EvidenceUnit::InputTokens),
        ("outputTokens", EvidenceUnit::OutputTokens),
        (
            "totalTokens",
            EvidenceUnit::Opaque {
                label: "total_tokens".into(),
            },
        ),
    ]
    .into_iter()
    .filter_map(move |(field, unit)| {
        let amount = value[field].as_u64()?;
        Some(UsageEvidence {
            route: route.clone(),
            scope: UsageScope::Attempt { id: attempt },
            usage: Observation {
                measurement: Measurement::Exact {
                    value: Quantity { amount, unit },
                },
                provenance: provenance.clone(),
            },
        })
    })
}

pub(super) fn session_cost(cost: &Value) -> Option<Observation<Quantity>> {
    if cost["currency"].as_str()? != "USD" {
        return None;
    }
    let usd = cost["amount"].as_f64()?;
    let pico = (usd * 1_000_000_000_000.0).round();
    if !usd.is_finite() || usd < 0.0 || pico >= u64::MAX as f64 {
        return None;
    }
    Some(Observation {
        measurement: Measurement::Estimated {
            value: Quantity {
                amount: pico as u64,
                unit: EvidenceUnit::PicoUsd,
            },
            confidence: Confidence::Low,
        },
        provenance: reported("opencode.acp.usage_update.session_and_children"),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct GoWindow {
    pub remaining: Observation<Quantity>,
    pub resets_at: Option<UtcTimestamp>,
}

#[derive(Debug, Error)]
pub enum GoQuotaError {
    #[error("the route is not an OpenCode Go model")]
    UnsupportedRoute,
    #[error(transparent)]
    Billing(#[from] RegistryError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("invalid OpenCode Go authorization header")]
    InvalidCredential,
    #[error("the OpenCode Go usage endpoint returned HTTP {0}")]
    Http(u16),
    #[error("invalid OpenCode Go usage response")]
    InvalidResponse,
}

/// Query documented allowance meters using an independently authorized Go key
/// for the route's resolved billing account. The canonical keys prevent model,
/// credential and adapter aliases from creating additional capacity.
pub async fn read_go_quota(
    registry: &AdapterRegistry,
    route: &ModelRoute,
    credential: &Secret,
    limits: TransportLimits,
) -> Result<HashMap<QuotaBucketKey, GoWindow>, GoQuotaError> {
    use super::catalog::{ProviderRoute, provider_route};
    if route.provider_id.0 != "opencode"
        || provider_route(&route.model_id) != Some(ProviderRoute::Go)
    {
        return Err(GoQuotaError::UnsupportedRoute);
    }
    registry.billing_identity(route)?;
    let url = Url::parse(GO_USAGE_URL).map_err(|_| GoQuotaError::InvalidResponse)?;
    let mut request = Request::new(Method::GET, url);
    let mut authorization =
        header::HeaderValue::from_str(&format!("Bearer {}", credential.expose()))
            .map_err(|_| GoQuotaError::InvalidCredential)?;
    authorization.set_sensitive(true);
    request
        .headers_mut()
        .insert(header::AUTHORIZATION, authorization);
    let response = HttpTransport::new()?.open(request, limits).await?;
    if !response.status().is_success() {
        return Err(GoQuotaError::Http(response.status().as_u16()));
    }
    let WirePayload::Json(body) = response.json().await?.payload else {
        return Err(GoQuotaError::InvalidResponse);
    };
    parse_go_windows(registry, route, &body)
}

fn parse_go_windows(
    registry: &AdapterRegistry,
    route: &ModelRoute,
    body: &Value,
) -> Result<HashMap<QuotaBucketKey, GoWindow>, GoQuotaError> {
    let usage = body["usage"]
        .as_object()
        .ok_or(GoQuotaError::InvalidResponse)?;
    let provenance = reported(GO_USAGE_URL);
    GO_BUCKETS
        .into_iter()
        .map(|(field, bucket)| {
            let meter = usage.get(field).unwrap_or(&Value::Null);
            let remaining = match meter["status"].as_str() {
                Some("rate-limited") => Measurement::Exact {
                    value: Quantity {
                        amount: 0,
                        unit: EvidenceUnit::FractionMillionths,
                    },
                },
                Some("ok") => meter["percent"]
                    .as_u64()
                    .filter(|percent| *percent <= 100)
                    .map_or(Measurement::Unknown, |used| Measurement::Estimated {
                        value: Quantity {
                            amount: (100 - used) * 10_000,
                            unit: EvidenceUnit::FractionMillionths,
                        },
                        confidence: Confidence::Low,
                    }),
                _ => Measurement::Unknown,
            };
            let resets_at = meter["resetsAt"]
                .as_str()
                .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
                .and_then(|date| {
                    i64::try_from(date.unix_timestamp_nanos().div_euclid(1_000_000)).ok()
                })
                .map(UtcTimestamp::from_unix_millis);
            Ok((
                registry.quota_bucket(route, bucket)?,
                GoWindow {
                    remaining: Observation {
                        measurement: remaining,
                        provenance: provenance.clone(),
                    },
                    resets_at,
                },
            ))
        })
        .collect()
}

fn reported(method: &str) -> Provenance {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or_default();
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: method.into(),
        observed_at: UtcTimestamp::from_unix_millis(millis),
    }
}

#[cfg(test)]
mod tests;
