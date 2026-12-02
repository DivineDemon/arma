use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::{BillingAccountId, CredentialRefId, ProviderAccountId, RootTaskId};

/// Opaque adapter key, including keys registered by extensions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProviderId(pub String);

/// Model identifier as reported by the selected provider.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModelId(pub String);

/// Native variant name. Interpret it only in the context of its model route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReasoningEffort(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    NativeAgent,
    DirectModel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAccount {
    pub id: ProviderAccountId,
    pub provider_id: ProviderId,
    pub adapter_kind: AdapterKind,
    pub credential_ref: Option<CredentialRefId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ModelRoute {
    pub provider_id: ProviderId,
    pub account_id: ProviderAccountId,
    pub model_id: ModelId,
}

/// Canonical billing scope assigned by the trusted coordinator after identifying
/// the upstream payer. Reuse the same ID for aliases and across key rotation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BillingIdentity {
    pub provider_id: ProviderId,
    pub account_id: BillingAccountId,
}

/// Key for quota shared across all routes to this upstream bucket.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct QuotaBucketKey {
    pub billing: BillingIdentity,
    /// Canonical upstream bucket ID supplied by the adapter or policy.
    pub bucket: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ToolCalls,
    StructuredOutput,
    NativeSessionResume,
    UsageReporting,
    QuotaReporting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReasoningOptions {
    pub offered: Vec<ReasoningEffort>,
    pub default: Option<ReasoningEffort>,
}

/// Billing denominator for a USD quote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct PriceQuote {
    pub unit: PriceUnit,
    /// Exact fixed-point USD amount (one unit is 10^-12 USD).
    pub pico_usd: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDescriptor {
    pub route: ModelRoute,
    pub display_name: Option<String>,
    pub context_window_tokens: Option<NonZeroU64>,
    pub max_output_tokens: Option<NonZeroU64>,
    /// Unknown when absent. An empty list reports no supported capabilities in this contract.
    pub capabilities: Option<Vec<Capability>>,
    pub reasoning: Option<ReasoningOptions>,
    /// Missing quotes leave the corresponding price unknown.
    pub prices: Option<Vec<PriceQuote>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolePolicy {
    pub role: Role,
    pub preferred_route: Option<ModelRoute>,
    pub reasoning_effort: Option<ReasoningEffort>,
    /// Ordered explicitly configured alternatives.
    #[serde(default)]
    pub fallback_routes: Vec<ModelRoute>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyPlan {
    pub root_task_id: RootTaskId,
    pub kind: StrategyKind,
    pub roles: Vec<RolePolicy>,
}
