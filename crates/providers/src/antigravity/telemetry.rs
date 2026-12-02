//! Versioned parsing for cumulative headless usage and account quota meters.

use std::{
    collections::HashSet,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    Confidence, EvidenceSource, EvidenceUnit, Measurement, Observation, Provenance,
    ProviderAccountId, Quantity, QuotaEvidence, UtcTimestamp,
};
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use super::{
    AntigravityError, NO_CREDITS, TurnResult, account_command, probe_version, read_command,
};
use crate::transport::{TransportError, TransportLimits};

#[derive(Debug, PartialEq, Eq)]
pub struct SessionTokenUsage {
    pub conversation_id: String,
    pub num_turns: u64,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
    pub thinking_tokens: Option<u64>,
    pub cache_read_tokens: Option<u64>,
    /// Provider-reported total, which overlaps the component counts.
    pub total_tokens: Option<u64>,
    pub provenance: Provenance,
}

impl TurnResult {
    /// Cumulative over the native conversation. Reconcile by conversation and
    /// turn count before deriving any attempt usage.
    pub fn token_usage(&self, observed_at: UtcTimestamp) -> Option<SessionTokenUsage> {
        let usage = self.usage.as_ref()?.as_object()?;
        let count = |key| usage.get(key).and_then(Value::as_u64);
        Some(SessionTokenUsage {
            conversation_id: self.conversation_id.clone(),
            num_turns: self.num_turns,
            input_tokens: count("input_tokens"),
            output_tokens: count("output_tokens"),
            thinking_tokens: count("thinking_tokens"),
            cache_read_tokens: count("cache_read_tokens"),
            total_tokens: count("total_tokens"),
            provenance: reported("antigravity.stream-json.result.usage/v1", observed_at),
        })
    }
}

#[derive(Debug)]
pub struct QuotaSnapshot {
    pub account_id: ProviderAccountId,
    pub groups: Vec<QuotaGroup>,
    /// The documented credit panel is interactive. Headless /usage does not
    /// expose a verified balance or credit unit.
    pub credit_balance: Observation<Quantity>,
}

#[derive(Debug)]
pub struct QuotaGroup {
    pub name: String,
    pub windows: Vec<QuotaWindow>,
}

#[derive(Debug)]
pub struct QuotaWindow {
    pub evidence: QuotaEvidence,
    pub window: Option<String>,
    pub disabled: Option<bool>,
}

#[derive(Debug, Error)]
pub enum UsageQueryError {
    #[error(transparent)]
    Cli(#[from] AntigravityError),
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("Antigravity usage query failed; check sign-in with the same account home")]
    QueryFailed,
    #[error("Antigravity returned invalid quota data")]
    InvalidResponse,
}

/// Query the fixed, read-only CLI command under the selected account profile.
/// Apply the no-credit setting and accept only a zero-turn usage response.
pub async fn read_usage(
    account_id: ProviderAccountId,
    executable: &Path,
    account_home: &Path,
    workspace: &Path,
    limits: TransportLimits,
) -> Result<QuotaSnapshot, UsageQueryError> {
    let mut command = account_command(executable, account_home, workspace)?;
    probe_version(
        account_command(executable, account_home, workspace)?,
        limits,
    )
    .await?;
    command.args([
        "-p",
        "/usage",
        "--output-format",
        "json",
        "--print-timeout",
        &format!("{}ms", limits.timeout.as_millis().max(1)),
        "--settings",
        NO_CREDITS,
    ]);
    let (success, bytes) = read_command(command, limits.timeout, limits.frame_bytes.get()).await?;
    if !success {
        return Err(UsageQueryError::QueryFailed);
    }
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_millis()).ok())
        .unwrap_or_default();
    parse_quota(account_id, &bytes, UtcTimestamp::from_unix_millis(millis))
}

#[derive(Deserialize)]
struct UsageResponse {
    status: String,
    num_turns: u64,
    command: UsageCommand,
}

#[derive(Deserialize)]
struct UsageCommand {
    name: String,
    data: UsageData,
}

#[derive(Deserialize)]
struct UsageData {
    groups: Vec<NativeGroup>,
}

#[derive(Deserialize)]
struct NativeGroup {
    name: String,
    buckets: Vec<NativeBucket>,
}

#[derive(Deserialize)]
struct NativeBucket {
    id: String,
    window: Option<String>,
    disabled: Option<bool>,
    remaining_fraction: Option<f64>,
    reset_time: Option<String>,
}

fn parse_quota(
    account_id: ProviderAccountId,
    bytes: &[u8],
    observed_at: UtcTimestamp,
) -> Result<QuotaSnapshot, UsageQueryError> {
    let response: UsageResponse =
        serde_json::from_slice(bytes).map_err(|_| UsageQueryError::InvalidResponse)?;
    if response.status != "SUCCESS" || response.num_turns != 0 || response.command.name != "usage" {
        return Err(UsageQueryError::InvalidResponse);
    }
    let provenance = reported("antigravity.cli.usage/v1", observed_at);
    let mut seen = HashSet::new();
    let mut groups = Vec::new();
    for group in response.command.data.groups {
        let mut windows = Vec::new();
        for bucket in group.buckets {
            if bucket.id.trim().is_empty() || !seen.insert(bucket.id.clone()) {
                return Err(UsageQueryError::InvalidResponse);
            }
            let measurement = bucket
                .remaining_fraction
                .filter(|fraction| bucket.disabled != Some(true) && (0.0..=1.0).contains(fraction))
                .map_or(Measurement::Unknown, |fraction| Measurement::Estimated {
                    value: Quantity {
                        amount: (fraction * 1_000_000.0).round() as u64,
                        unit: EvidenceUnit::FractionMillionths,
                    },
                    confidence: Confidence::Low,
                });
            let resets_at = bucket
                .reset_time
                .as_deref()
                .and_then(|text| OffsetDateTime::parse(text, &Rfc3339).ok())
                .and_then(|date| {
                    i64::try_from(date.unix_timestamp_nanos().div_euclid(1_000_000)).ok()
                })
                .map(UtcTimestamp::from_unix_millis);
            windows.push(QuotaWindow {
                evidence: QuotaEvidence {
                    account_id,
                    bucket: bucket.id,
                    remaining: Observation {
                        measurement,
                        provenance: provenance.clone(),
                    },
                    resets_at,
                },
                window: bucket.window,
                disabled: bucket.disabled,
            });
        }
        groups.push(QuotaGroup {
            name: group.name,
            windows,
        });
    }
    Ok(QuotaSnapshot {
        account_id,
        groups,
        credit_balance: Observation {
            measurement: Measurement::Unknown,
            provenance,
        },
    })
}

fn reported(method: &str, observed_at: UtcTimestamp) -> Provenance {
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: method.into(),
        observed_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../../tests/fixtures/providers/antigravity/1.5.20/protocol.json"
        ))
        .unwrap()
    }

    #[test]
    fn keeps_native_quota_windows_and_unknown_credit_balance() {
        let mut fixture = fixture();
        let response = &mut fixture["observed"]["quota"]["stdout"];
        let account = ProviderAccountId::generate();
        let observed = UtcTimestamp::from_unix_millis(123);
        let parse =
            |value: &Value| parse_quota(account, &serde_json::to_vec(value).unwrap(), observed);
        let snapshot = parse(response).unwrap();
        assert_eq!(snapshot.groups.len(), 2);
        assert_eq!(snapshot.credit_balance.measurement, Measurement::Unknown);
        let weekly = &snapshot.groups[0].windows[0];
        assert_eq!(weekly.evidence.bucket, "gemini-weekly");
        assert_eq!(weekly.evidence.account_id, account);
        assert_eq!(weekly.window.as_deref(), Some("weekly"));
        assert_eq!(weekly.disabled, None);
        assert_eq!(
            weekly.evidence.resets_at,
            Some(UtcTimestamp::from_unix_millis(946_684_800_000))
        );
        assert_eq!(
            weekly.evidence.remaining.provenance.method,
            "antigravity.cli.usage/v1"
        );
        assert_eq!(weekly.evidence.remaining.provenance.observed_at, observed);
        assert!(matches!(
            &weekly.evidence.remaining.measurement,
            Measurement::Estimated {
                value: Quantity {
                    amount: 500_000,
                    unit: EvidenceUnit::FractionMillionths
                },
                ..
            }
        ));
        let disabled = &snapshot.groups[0].windows[1];
        assert_eq!(disabled.disabled, Some(true));
        assert_eq!(
            disabled.evidence.remaining.measurement,
            Measurement::Unknown
        );
        assert_eq!(disabled.evidence.resets_at, None);

        response["command"]["data"]["groups"][0]["buckets"][0]
            .as_object_mut()
            .unwrap()
            .remove("remaining_fraction");
        let sparse = parse(response).unwrap();
        assert_eq!(
            sparse.groups[0].windows[0].evidence.remaining.measurement,
            Measurement::Unknown
        );

        response["num_turns"] = json!(1);
        assert!(matches!(
            parse(response),
            Err(UsageQueryError::InvalidResponse)
        ));
    }

    #[test]
    fn reports_cumulative_tokens_without_filling_in_missing_counts() {
        let mut result: TurnResult =
            serde_json::from_value(fixture()["documentationExample"]["result"].clone()).unwrap();
        let observed = UtcTimestamp::from_unix_millis(123);
        let usage = result.token_usage(observed).unwrap();
        assert_eq!(usage.conversation_id, result.conversation_id);
        assert_eq!(usage.num_turns, 1);
        assert_eq!(usage.thinking_tokens, Some(0));
        assert_eq!(usage.total_tokens, Some(102));
        assert_eq!(
            usage.provenance.method,
            "antigravity.stream-json.result.usage/v1"
        );
        result.usage = Some(json!({"input_tokens": 15, "output_tokens": -1}));
        let sparse = result.token_usage(observed).unwrap();
        assert_eq!(sparse.input_tokens, Some(15));
        assert_eq!(sparse.output_tokens, None);
        assert_eq!(sparse.total_tokens, None);
        result.usage = None;
        assert!(result.token_usage(observed).is_none());
    }
}
