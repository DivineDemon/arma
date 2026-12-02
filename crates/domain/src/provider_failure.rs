//! Shared classification and retry semantics for provider failures.

use crate::{ArtifactRef, UtcTimestamp};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    AuthRequired,
    QuotaExhausted,
    RateLimited,
    ModelRemoved,
    ContextLimit,
    Transient,
    Permanent,
    PolicyDenied,
    UncertainOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryPolicy {
    AfterBackoff,
    AfterQuotaRefresh,
    AfterRemediation,
    ReconcileFirst,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResetHint {
    At(UtcTimestamp),
    AfterSeconds(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("provider failure: {kind:?}")]
pub struct ProviderFailure {
    pub kind: FailureKind,
    pub reset: Option<ResetHint>,
    /// References to the retained redacted provider response or transport evidence.
    pub evidence: Vec<ArtifactRef>,
}

impl ProviderFailure {
    /// Use documented semantic signals first. A transport failure after a
    /// potentially accepted request takes precedence over every retryable signal.
    pub fn normalize(
        reported: Option<FailureKind>,
        http_status: Option<u16>,
        outcome_uncertain: bool,
        reset: Option<ResetHint>,
        evidence: Vec<ArtifactRef>,
    ) -> Self {
        let kind = if outcome_uncertain {
            FailureKind::UncertainOutcome
        } else {
            reported.unwrap_or(match http_status {
                Some(401) => FailureKind::AuthRequired,
                Some(408 | 500 | 502 | 503 | 504) => FailureKind::Transient,
                Some(429) => FailureKind::RateLimited,
                _ => FailureKind::Permanent,
            })
        };
        Self {
            kind,
            reset,
            evidence,
        }
    }

    /// Retry policies still require the caller to check admission and budgets.
    pub fn retry_policy(&self) -> RetryPolicy {
        match self.kind {
            FailureKind::Transient | FailureKind::RateLimited => RetryPolicy::AfterBackoff,
            FailureKind::QuotaExhausted => RetryPolicy::AfterQuotaRefresh,
            FailureKind::AuthRequired | FailureKind::ModelRemoved | FailureKind::ContextLimit => {
                RetryPolicy::AfterRemediation
            }
            FailureKind::UncertainOutcome => RetryPolicy::ReconcileFirst,
            FailureKind::Permanent | FailureKind::PolicyDenied => RetryPolicy::Never,
        }
    }
}
