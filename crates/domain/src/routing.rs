use std::{collections::BTreeSet, num::NonZeroU64};

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

use crate::{BillingAccountId, CredentialRefId, Provenance, ProviderAccountId, UtcTimestamp};

fn deserialize_non_blank_id<'de, D: Deserializer<'de>>(
    deserializer: D,
    field: &'static str,
) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(serde::de::Error::custom(format!(
            "{field} must be non-empty, not whitespace-only, and contain no control characters"
        )));
    }
    Ok(value)
}

/// Opaque adapter key, including keys registered by extensions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ProviderId(pub String);

impl<'de> Deserialize<'de> for ProviderId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_non_blank_id(deserializer, "provider_id").map(Self)
    }
}

/// Model identifier as reported by the selected provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ModelId(pub String);

impl<'de> Deserialize<'de> for ModelId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_non_blank_id(deserializer, "model_id").map(Self)
    }
}

/// Native variant name. Interpret it only in the context of its model route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ReasoningEffort(pub String);

impl<'de> Deserialize<'de> for ReasoningEffort {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_non_blank_id(deserializer, "reasoning_effort").map(Self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    NativeAgent,
    DirectModel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderAccount {
    pub id: ProviderAccountId,
    pub provider_id: ProviderId,
    pub adapter_kind: AdapterKind,
    pub credential_ref: Option<CredentialRefId>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoute {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub model_id: ModelId,
}

/// Canonical billing scope assigned by the trusted coordinator after identifying
/// the upstream payer. Reuse the same ID for aliases and across key rotation.
/// A reset window is [`crate::ResetWindowEvidence`], not a field of this identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingIdentity {
    pub provider_id: ProviderId,
    pub account_id: BillingAccountId,
}

/// Key for quota shared across all routes to this upstream bucket.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaBucketKey {
    pub billing: BillingIdentity,
    /// Canonical upstream bucket ID supplied by the adapter or policy.
    pub bucket: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ToolCalls,
    StructuredOutput,
    NativeSessionResume,
    UsageReporting,
    QuotaReporting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReasoningOptions {
    pub offered: Vec<ReasoningEffort>,
    pub default: Option<ReasoningEffort>,
}

/// Billing denominator for a USD quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PriceUnit {
    InputToken,
    OutputToken,
    CacheReadToken,
    CacheWriteToken,
    Request,
    Image,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceQuote {
    pub unit: PriceUnit,
    /// Exact fixed-point USD amount (one unit is 10^-12 USD).
    pub pico_usd: u64,
}

/// Wire names for model inputs and outputs. Preserve unfamiliar provider names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    Text,
    Image,
    Audio,
    Video,
    File,
    #[serde(untagged)]
    Other(String),
}

/// Availability in the descriptor's catalog scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelAvailability {
    Listed,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDescriptor {
    pub route: ModelRoute,
    pub display_name: Option<String>,
    pub context_window_tokens: Option<NonZeroU64>,
    pub max_output_tokens: Option<NonZeroU64>,
    /// Absent lists are unknown. Empty lists are known to offer no modalities.
    pub input_modalities: Option<Vec<Modality>>,
    pub output_modalities: Option<Vec<Modality>>,
    /// Unknown when absent. An empty list reports no supported capabilities in this contract.
    pub capabilities: Option<Vec<Capability>>,
    pub reasoning: Option<ReasoningOptions>,
    /// Missing quotes leave the corresponding price unknown.
    pub prices: Option<Vec<PriceQuote>>,
    pub availability: Option<ModelAvailability>,
    /// Source and capture time of the catalog observation.
    pub provenance: Option<Provenance>,
}

/// Hard requirements for one task on this model. Token counts include reserved output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRequirements {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub input_modalities: Vec<Modality>,
    pub output_modalities: Vec<Modality>,
    pub capabilities: Vec<Capability>,
    pub reasoning_effort: Option<ReasoningEffort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ModelCompatibilityError {
    #[error("model is unavailable")]
    Unavailable,
    #[error("model metadata is missing for {0}")]
    Unknown(&'static str),
    #[error("model does not support the required {0}")]
    Unsupported(&'static str),
    #[error("the task exceeds the model's {0}")]
    TokenLimit(&'static str),
    #[error("model reports duplicate price quotes for unit {0:?}")]
    DuplicatePriceUnit(PriceUnit),
}

impl ModelDescriptor {
    /// Age since the observation was captured. A missing or future timestamp
    /// yields unknown age.
    pub fn observation_age_ms(&self, now: UtcTimestamp) -> Option<u64> {
        let observed = self.provenance.as_ref()?.observed_at;
        (now >= observed).then(|| now.unix_millis().abs_diff(observed.unix_millis()))
    }

    /// Reject duplicate [`PriceUnit`] entries inside `self.prices`.
    pub fn validate_prices(&self) -> Result<(), ModelCompatibilityError> {
        if let Some(prices) = &self.prices {
            let mut seen = BTreeSet::new();
            for quote in prices {
                if !seen.insert(quote.unit) {
                    return Err(ModelCompatibilityError::DuplicatePriceUnit(quote.unit));
                }
            }
        }
        Ok(())
    }

    /// Reject requirements whose support is unknown or contradicted by the catalog.
    pub fn validate_task(&self, task: &ModelRequirements) -> Result<(), ModelCompatibilityError> {
        use ModelCompatibilityError::{TokenLimit, Unavailable, Unknown};

        match self.availability {
            Some(ModelAvailability::Listed) => {}
            Some(ModelAvailability::Unavailable) => return Err(Unavailable),
            None => return Err(Unknown("availability")),
        }
        self.validate_prices()?;

        let context_tokens = task
            .input_tokens
            .checked_add(task.output_tokens)
            .ok_or(TokenLimit("context window"))?;
        require_tokens(context_tokens, self.context_window_tokens, "context window")?;
        require_tokens(task.output_tokens, self.max_output_tokens, "output limit")?;

        require_supported(
            &task.input_modalities,
            self.input_modalities.as_deref(),
            "input modalities",
        )?;
        require_supported(
            &task.output_modalities,
            self.output_modalities.as_deref(),
            "output modalities",
        )?;
        require_supported(
            &task.capabilities,
            self.capabilities.as_deref(),
            "capabilities",
        )?;
        require_supported(
            task.reasoning_effort.as_slice(),
            self.reasoning
                .as_ref()
                .map(|options| options.offered.as_slice()),
            "reasoning effort",
        )
    }
}

fn require_tokens(
    tokens: u64,
    limit: Option<NonZeroU64>,
    field: &'static str,
) -> Result<(), ModelCompatibilityError> {
    if tokens == 0 {
        return Ok(());
    }
    let limit = limit.ok_or(ModelCompatibilityError::Unknown(field))?;
    if tokens > limit.get() {
        return Err(ModelCompatibilityError::TokenLimit(field));
    }
    Ok(())
}

fn require_supported<T: PartialEq>(
    requested: &[T],
    offered: Option<&[T]>,
    field: &'static str,
) -> Result<(), ModelCompatibilityError> {
    if requested.is_empty() {
        return Ok(());
    }
    let offered = offered.ok_or(ModelCompatibilityError::Unknown(field))?;
    if !requested.iter().all(|value| offered.contains(value)) {
        return Err(ModelCompatibilityError::Unsupported(field));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Classifier,
    RequirementsPlanner,
    AcceptancePlanner,
    Executor,
    Lead,
    Reviewer,
    Researcher,
    CouncilChair,
    Curator,
    Learner,
}

/// Per-role spend ceiling. Never raises the task [`SpendLimit`](crate::SpendLimit).
///
/// Missing config deserializes as [`RoleBudget::Inherit`]: the role has no
/// tighter number than the task. [`RolePolicy::effective_pico_usd`] is the
/// ceiling actually authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum RoleBudget {
    /// Use the task ceiling. That is `task_pico_usd` when the task is capped,
    /// and no paid spend when the task is free-only.
    ///
    /// A struct variant so unknown fields fail closed. Internally tagged unit
    /// variants ignore extra keys.
    Inherit {},
    /// Absolute pico-USD ceiling for this role (one unit is 10^-12 USD).
    /// Rejected when it exceeds the task ceiling, including any positive cap
    /// while the task is free-only.
    Capped { pico_usd: NonZeroU64 },
}

impl Default for RoleBudget {
    fn default() -> Self {
        Self::Inherit {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePolicy {
    pub role: Role,
    /// Preferred provider account and model. Reasoning effort requires this.
    pub preferred_route: Option<ModelRoute>,
    pub reasoning_effort: Option<ReasoningEffort>,
    /// Ordered explicitly configured alternatives.
    #[serde(default)]
    pub fallback_routes: Vec<ModelRoute>,
    /// Omitted budgets inherit the task cap and cannot raise it.
    #[serde(default)]
    pub budget: RoleBudget,
}

/// Playbook vocabulary for how work is organized.
///
/// An execution graph maps each [`crate::ExecutionStyle`] onto one of these
/// kinds. [`Self::CompetitiveExecution`] is [`crate::SwarmMode::Competitive`],
/// not a separate node style. Wire names are stable for playbook selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrategyKind {
    Solo,
    IterativeLoop,
    DependencyGraph,
    CollaborativeSwarm,
    HierarchicalTeam,
    CompetitiveExecution,
    DecisionCouncil,
}
