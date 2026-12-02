use std::{
    collections::BTreeMap,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    Confidence, EvidenceSource, EvidenceUnit, Measurement, ModelRoute, Observation, Provenance,
    ProviderAccountId, Quantity, QuotaEvidence, SessionId, UsageEvidence, UsageScope, UtcTimestamp,
};
use serde::Deserialize;
use serde_json::Value;

use super::{CodexError, CodexMessage, auth::CodexAccountConnection};

#[derive(Default)]
pub(super) struct RateLimits {
    samples: BTreeMap<String, RateSample>,
    generation: u64,
}

struct RateSample {
    remaining: u64,
    resets_at: Option<UtcTimestamp>,
    provenance: Provenance,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RateLimitResponse {
    rate_limits: Option<Bucket>,
    rate_limits_by_limit_id: Option<BTreeMap<String, Bucket>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Bucket {
    limit_id: Option<String>,
    primary: Option<Window>,
    secondary: Option<Window>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Window {
    used_percent: Option<f64>,
    resets_at: Option<i64>,
}

impl RateLimits {
    pub(super) fn account_generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn observe(&mut self, message: &CodexMessage) {
        let CodexMessage::Notification { method, params } = message else {
            return;
        };
        match method.as_str() {
            "account/updated" => {
                self.samples.clear();
                self.generation = self.generation.wrapping_add(1);
            }
            "account/rateLimits/updated" => {
                if let Some(params) = params
                    && let Ok(response) = RateLimitResponse::deserialize(params)
                {
                    self.merge(
                        response,
                        provenance("codex account/rateLimits/updated"),
                        false,
                    );
                }
            }
            _ => {}
        }
    }

    fn merge(&mut self, response: RateLimitResponse, provenance: Provenance, read: bool) {
        if let Some(bucket) = response.rate_limits {
            self.merge_bucket("codex", bucket, &provenance, read);
        }
        for (key, bucket) in response.rate_limits_by_limit_id.unwrap_or_default() {
            self.merge_bucket(&key, bucket, &provenance, read);
        }
    }

    fn merge_bucket(&mut self, key: &str, bucket: Bucket, provenance: &Provenance, read: bool) {
        let id = bucket
            .limit_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .unwrap_or(key);
        if id.is_empty() {
            return;
        }
        for (name, window) in [("primary", bucket.primary), ("secondary", bucket.secondary)] {
            let Some(window) = window else { continue };
            let Some(percent) = window
                .used_percent
                .filter(|value| value.is_finite() && *value >= 0.0)
            else {
                continue;
            };
            let key = format!("{id}/{name}");
            let resets_at = window
                .resets_at
                .and_then(|seconds| seconds.checked_mul(1000))
                .map(UtcTimestamp::from_unix_millis);
            let mut resets_at = resets_at;
            if let Some(old) = self.samples.get(&key) {
                if matches!((resets_at, old.resets_at), (Some(new), Some(old)) if new < old) {
                    continue;
                }
                if read
                    && old.provenance.method.ends_with("/updated")
                    && old.provenance.observed_at >= provenance.observed_at
                    && !matches!((resets_at, old.resets_at), (Some(new), Some(old)) if new > old)
                {
                    continue;
                }
                resets_at = resets_at.or(old.resets_at);
            }
            self.samples.insert(
                key,
                RateSample {
                    remaining: ((100.0 - percent.min(100.0)) * 10_000.0).round() as u64,
                    resets_at,
                    provenance: provenance.clone(),
                },
            );
        }
    }

    fn evidence(&self, account_id: ProviderAccountId, now: UtcTimestamp) -> Vec<QuotaEvidence> {
        self.samples
            .iter()
            .filter(|(_, sample)| sample.resets_at.is_none_or(|reset| reset > now))
            .map(|(bucket, sample)| QuotaEvidence {
                account_id,
                bucket: bucket.clone(),
                resets_at: sample.resets_at,
                remaining: Observation {
                    measurement: Measurement::Estimated {
                        value: Quantity {
                            amount: sample.remaining,
                            unit: EvidenceUnit::FractionMillionths,
                        },
                        confidence: Confidence::Low,
                    },
                    provenance: sample.provenance.clone(),
                },
            })
            .collect()
    }
}

impl CodexAccountConnection {
    pub async fn read_rate_limits(&mut self) -> Result<Vec<QuotaEvidence>, CodexError> {
        let account = self.account_id();
        let started = provenance("codex account/rateLimits/read");
        let connection = self.connection();
        let generation = connection.rate_limits.generation;
        let response = connection
            .call("account/rateLimits/read", Value::Null)
            .await?;
        if generation != connection.rate_limits.generation {
            return Err(CodexError::RateLimitAccountChanged);
        }
        let response = serde_json::from_value(response).map_err(|_| CodexError::InvalidMessage)?;
        connection.rate_limits.merge(response, started, true);
        Ok(connection.rate_limits.evidence(account, now()))
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenCounts {
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    cached_input_tokens: Option<u64>,
    reasoning_output_tokens: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenUsage {
    total: Option<TokenCounts>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsageUpdate {
    thread_id: String,
    turn_id: String,
    token_usage: TokenUsage,
}

pub(super) struct TurnUsage {
    route: ModelRoute,
    session: SessionId,
    counts: [Option<(u64, Provenance)>; 4],
}

impl TurnUsage {
    pub(super) fn new(route: ModelRoute, session: SessionId) -> Self {
        Self {
            route,
            session,
            counts: Default::default(),
        }
    }

    pub(super) fn observe(&mut self, params: &Value, thread: &str, turn: &str) {
        let Ok(update) = UsageUpdate::deserialize(params) else {
            return;
        };
        if update.thread_id != thread || update.turn_id != turn {
            return;
        }
        let Some(total) = update.token_usage.total else {
            return;
        };
        let provenance = provenance("codex thread/tokenUsage/updated total");
        for (slot, count) in self.counts.iter_mut().zip([
            total.input_tokens,
            total.output_tokens,
            total.cached_input_tokens,
            total.reasoning_output_tokens,
        ]) {
            if let Some(value) = count
                && slot.as_ref().is_none_or(|(previous, _)| *previous <= value)
            {
                *slot = Some((value, provenance.clone()));
            }
        }
    }

    pub(super) fn observations(self) -> impl Iterator<Item = UsageEvidence> {
        self.counts
            .into_iter()
            .zip([
                EvidenceUnit::InputTokens,
                EvidenceUnit::OutputTokens,
                EvidenceUnit::CacheReadTokens,
                EvidenceUnit::ReasoningTokens,
            ])
            .filter_map(move |(sample, unit)| {
                let (amount, provenance) = sample?;
                Some(UsageEvidence {
                    route: self.route.clone(),
                    scope: UsageScope::SessionCumulative { id: self.session },
                    usage: Observation {
                        measurement: Measurement::Exact {
                            value: Quantity { amount, unit },
                        },
                        provenance,
                    },
                })
            })
    }
}

fn provenance(method: &str) -> Provenance {
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: method.into(),
        observed_at: now(),
    }
}

fn now() -> UtcTimestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or_default();
    UtcTimestamp::from_unix_millis(millis)
}
