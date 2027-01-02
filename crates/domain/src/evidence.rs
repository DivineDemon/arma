use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AttemptId, ModelRoute, ProviderAccountId, SessionId, UtcTimestamp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum EvidenceSource {
    ProviderReported,
    LocallyMeasured,
    LocallyDerived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub source: EvidenceSource,
    /// Supported interface or local measurement method that produced the observation.
    pub method: String,
    pub observed_at: UtcTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum Measurement<T> {
    Unknown,
    /// Exact within the method and scope described by the observation.
    Exact {
        value: T,
    },
    Estimated {
        value: T,
        confidence: Confidence,
    },
}

impl<T> Measurement<T> {
    pub fn exact_value(&self) -> Option<&T> {
        match self {
            Self::Exact { value } => Some(value),
            Self::Unknown | Self::Estimated { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation<T> {
    pub measurement: Measurement<T>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EvidenceUnit {
    Requests,
    InputTokens,
    OutputTokens,
    CacheReadTokens,
    CacheWriteTokens,
    ReasoningTokens,
    /// Millionths of a whole, so 100% is 1,000,000.
    FractionMillionths,
    /// A whole credit. An opaque label, including `"credits"`, is a different unit.
    Credits,
    PicoUsd,
    /// The label is scoped to its provider or billing identity by the caller.
    Opaque {
        label: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quantity {
    pub amount: u64,
    pub unit: EvidenceUnit,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum QuantityError {
    #[error("quantities have different units")]
    UnitMismatch,
    #[error("quantity addition overflowed")]
    Overflow,
}

impl Quantity {
    /// Callers must also establish that the quantities have compatible scopes
    /// and represent disjoint observations before summing them.
    pub fn checked_add(&self, other: &Self) -> Result<Self, QuantityError> {
        if self.unit != other.unit {
            return Err(QuantityError::UnitMismatch);
        }
        Ok(Self {
            amount: self
                .amount
                .checked_add(other.amount)
                .ok_or(QuantityError::Overflow)?,
            unit: self.unit.clone(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UsageScope {
    Attempt { id: AttemptId },
    SessionCumulative { id: SessionId },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEvidence {
    pub route: ModelRoute,
    pub scope: UsageScope,
    pub usage: Observation<Quantity>,
}

/// Context token counts apply to the selected route and session at capture time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextEvidence {
    pub route: ModelRoute,
    pub session_id: SessionId,
    pub occupied_tokens: Measurement<u64>,
    pub window_tokens: Measurement<u64>,
    pub provenance: Provenance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaEvidence {
    pub account_id: ProviderAccountId,
    /// Provider-native bucket name or ID within the account scope.
    pub bucket: String,
    pub remaining: Observation<Quantity>,
    /// Absent when the reset time is unknown. The window kind is
    /// [`crate::ResetWindowEvidence`], not this observation and not
    /// [`crate::BillingIdentity`].
    pub resets_at: Option<UtcTimestamp>,
}
