//! Token counter and context estimator with separated certainty dimensions.
//!
//! Known-exact counts come only from a verified tokenizer on a known serialized
//! payload. Provider reports are recorded separately. Hidden overhead and
//! framing cannot be labeled exact. Discrepancies are calibrated evidence and
//! never backfill the known-exact fact.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Confidence, EvidenceSource, Measurement, ModelRoute, Observation, PromptManifest, Provenance,
    Sha256Digest, TokenCount, TokenizerRef, UtcTimestamp,
};

/// Why an overhead claim is not part of the known serialized payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverheadKind {
    /// Calibrated framing outside the counted payload. Estimate only.
    CalibratedFraming,
    /// Injected or provider-private prompt text. Never exact from outside.
    HiddenInjectedPrompt,
    /// Undocumented tokenizer or framing rules.
    UndocumentedTokenizer,
    /// Opaque provider auto-compaction or hidden reasoning occupancy.
    HiddenProviderState,
}

/// Caller-supplied overhead. Exact measurements are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverheadClaim {
    pub kind: OverheadKind,
    pub measurement: Measurement<u64>,
    pub provenance: Provenance,
}

/// Known-exact count of the sealed serialized payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPayloadCount {
    pub count: TokenCount,
    pub payload_digest: Sha256Digest,
}

/// Provider-reported versus known-exact delta. Does not rewrite known-exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountDiscrepancy {
    pub known_exact: u64,
    pub provider_reported: u64,
    /// `provider_reported as i128 - known_exact as i128`.
    pub delta: i128,
}

/// Separated certainty dimensions for one context estimate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextDimensions {
    pub known_exact: Measurement<u64>,
    pub provider_reported: Measurement<u64>,
    pub estimated_overhead: Measurement<u64>,
    /// Hidden framing/injected prompt/provider state. Never [`Measurement::Exact`].
    pub hidden_framing: Measurement<u64>,
}

/// Context occupancy estimate for planning. Occupied is never exact when any
/// hidden or estimated dimension remains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextEstimate {
    pub route: ModelRoute,
    pub tokenizer: TokenizerRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_digest: Option<Sha256Digest>,
    /// Digest of the user text inside a sealed native turn. Native admission
    /// sees this text before the adapter adds its protocol envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_prompt_digest: Option<Sha256Digest>,
    pub dimensions: ContextDimensions,
    /// Planning occupancy requires a known payload count and a bound on additional context.
    pub occupied: Measurement<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discrepancy: Option<CountDiscrepancy>,
    pub provenance: Provenance,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum ContextAccountingError {
    #[error("hidden overhead or framing cannot be labeled exact")]
    ExactHiddenOverhead,
    #[error("calibrated overhead must be estimated, not exact or unknown with a value")]
    InvalidOverheadMeasurement,
    #[error("known payload digest does not match the prompt manifest")]
    PayloadDigestMismatch,
    #[error("prompt manifest belongs to a different route or tokenizer")]
    ManifestMismatch,
    #[error("known payload count requires an identified tokenizer")]
    UnknownTokenizer,
    #[error("token accounting overflowed")]
    Overflow,
}

/// Inputs for one estimate. Provider observations are optional evidence only.
pub struct ContextEstimateRequest<'a> {
    pub route: ModelRoute,
    pub known: Option<&'a KnownPayloadCount>,
    /// A prompt-token observation for this same candidate and route.
    pub provider_reported: Option<&'a Observation<u64>>,
    pub overhead: Option<&'a OverheadClaim>,
    pub manifest: Option<&'a PromptManifest>,
    pub observed_at: UtcTimestamp,
}

/// Build a dimensional context estimate. Never backfills known-exact from the
/// provider report.
pub fn estimate_context(
    request: ContextEstimateRequest<'_>,
) -> Result<ContextEstimate, ContextAccountingError> {
    if let Some(manifest) = request.manifest
        && let Some(known) = request.known
        && manifest.payload_digest != known.payload_digest
    {
        return Err(ContextAccountingError::PayloadDigestMismatch);
    }

    if let Some(manifest) = request.manifest
        && (manifest.route != request.route
            || request.known.is_some_and(|known| {
                manifest.tokenizer != TokenizerRef::Unknown
                    && manifest.tokenizer != known.count.tokenizer
            }))
    {
        return Err(ContextAccountingError::ManifestMismatch);
    }
    if request
        .known
        .is_some_and(|known| known.count.tokenizer == TokenizerRef::Unknown)
    {
        return Err(ContextAccountingError::UnknownTokenizer);
    }
    let (estimated_overhead, hidden_framing) = split_overhead(request.overhead)?;
    let known_exact = match request.known {
        Some(known) => Measurement::Exact {
            value: known.count.tokens,
        },
        None => Measurement::Unknown,
    };
    let provider_reported = match request.provider_reported {
        Some(observation) => observation.measurement.clone(),
        None => Measurement::Unknown,
    };

    let discrepancy = match (&known_exact, &provider_reported) {
        (Measurement::Exact { value: known }, Measurement::Exact { value: reported })
            if known != reported =>
        {
            Some(CountDiscrepancy {
                known_exact: *known,
                provider_reported: *reported,
                delta: i128::from(*reported) - i128::from(*known),
            })
        }
        _ => None,
    };

    // A count of serialized bytes says nothing about retained native history.
    // Without a bound for both the payload and additional context, fit is unknown.
    let occupied = match (
        &known_exact,
        request.overhead.map(|claim| &claim.measurement),
    ) {
        (
            Measurement::Exact { value: known },
            Some(Measurement::Estimated { value, confidence }),
        ) => {
            let projected = known
                .checked_add(*value)
                .ok_or(ContextAccountingError::Overflow)?;
            let (value, confidence) = match provider_reported {
                Measurement::Exact { value } => (projected.max(value), *confidence),
                Measurement::Estimated {
                    value,
                    confidence: reported,
                } if value >= projected => (value, weaker(*confidence, reported)),
                _ => (projected, *confidence),
            };
            Measurement::Estimated { value, confidence }
        }
        _ => Measurement::Unknown,
    };
    let tokenizer = request
        .known
        .map(|known| known.count.tokenizer.clone())
        .or_else(|| request.manifest.map(|manifest| manifest.tokenizer.clone()))
        .unwrap_or(TokenizerRef::Unknown);

    Ok(ContextEstimate {
        route: request.route,
        tokenizer,
        payload_digest: request
            .known
            .map(|known| known.payload_digest)
            .or_else(|| request.manifest.map(|manifest| manifest.payload_digest)),
        native_prompt_digest: request.manifest.and_then(|manifest| {
            use crate::{PromptComponent, PromptMessageRole, PromptWireKind};
            match (manifest.wire, manifest.components.as_slice()) {
                (
                    PromptWireKind::CodexJsonrpcTurnStart
                    | PromptWireKind::OpencodeAcpSessionPrompt
                    | PromptWireKind::AntigravityUserEvent,
                    [
                        PromptComponent::Message {
                            role: PromptMessageRole::User,
                            content,
                        },
                    ],
                ) => Some(content.digest),
                _ => None,
            }
        }),
        dimensions: ContextDimensions {
            known_exact,
            provider_reported,
            estimated_overhead,
            hidden_framing,
        },
        occupied,
        discrepancy,
        provenance: Provenance {
            source: EvidenceSource::LocallyDerived,
            method: "context dimensional estimate".into(),
            observed_at: request.observed_at,
        },
    })
}

fn split_overhead(
    overhead: Option<&OverheadClaim>,
) -> Result<(Measurement<u64>, Measurement<u64>), ContextAccountingError> {
    let Some(claim) = overhead else {
        return Ok((Measurement::Unknown, Measurement::Unknown));
    };
    if matches!(claim.measurement, Measurement::Exact { .. }) {
        return Err(ContextAccountingError::ExactHiddenOverhead);
    }
    Ok(match claim.kind {
        OverheadKind::CalibratedFraming => (claim.measurement.clone(), Measurement::Unknown),
        OverheadKind::HiddenInjectedPrompt
        | OverheadKind::UndocumentedTokenizer
        | OverheadKind::HiddenProviderState => (Measurement::Unknown, claim.measurement.clone()),
    })
}

fn weaker(left: Confidence, right: Confidence) -> Confidence {
    use Confidence::*;
    match (left, right) {
        (Low, _) | (_, Low) => Low,
        (Medium, _) | (_, Medium) => Medium,
        (High, High) => High,
    }
}
