//! Normalized task feature vector for routing evaluation.
//!
//! Required categorical fields always deserialize. Optional numeric and list
//! fields may be absent without invalidating the vector. Unknown JSON fields
//! fail closed so the evaluation schema stays stable.

use serde::{Deserialize, Serialize};

use crate::{Complexity, DecompositionPotential, RiskLevel, TaskProfile, TaskType, Uncertainty};

/// Wire/schema version for [`TaskFeatureVector`]. Bump when columns change.
pub const TASK_FEATURE_SCHEMA_VERSION: u32 = 1;

/// Fixed evaluation column ids, in order. Callers index rows by these names.
pub const TASK_FEATURE_COLUMNS: &[&str] = &[
    "schema_version",
    "category",
    "complexity",
    "risk",
    "uncertainty",
    "parallelism",
    "estimated_input_tokens",
    "estimated_output_tokens",
    "context_file_count",
    "context_total_bytes",
    "context_dirty_file_count",
    "tool_count",
    "expected_rework_millionths",
    "expected_rework_rounds",
];

/// Estimated token demand for one task. Either side may be omitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenEstimate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
}

/// Workspace/context size signals used by routing fit checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextFeatures {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dirty_file_count: Option<u64>,
}

/// Tools already known to be available for the task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolFeatures {
    /// Tool ids (`source/name`). Empty means none known, not unknown.
    #[serde(default)]
    pub available: Vec<String>,
}

impl ToolFeatures {
    pub fn count(&self) -> u64 {
        self.available.len() as u64
    }
}

/// Expected rework intensity. Millionths use 1_000_000 = full redo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReworkEstimate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub millionths: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_rounds: Option<u32>,
}

/// Parallelism hint derived from decomposition potential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParallelismHint {
    None,
    Sequential,
    Parallel,
    Unclear,
}

impl ParallelismHint {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Sequential => "sequential",
            Self::Parallel => "parallel",
            Self::Unclear => "unclear",
        }
    }

    pub fn from_decomposition(value: DecompositionPotential) -> Self {
        match value {
            DecompositionPotential::Atomic => Self::None,
            DecompositionPotential::Sequential => Self::Sequential,
            DecompositionPotential::Parallel => Self::Parallel,
            DecompositionPotential::Unclear => Self::Unclear,
        }
    }
}

/// Normalized features for one task. Optional fields may be missing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskFeatureVector {
    /// Always [`TASK_FEATURE_SCHEMA_VERSION`] for writers of this crate.
    pub schema_version: u32,
    pub category: TaskType,
    pub complexity: Complexity,
    pub risk: RiskLevel,
    pub uncertainty: Uncertainty,
    pub parallelism: ParallelismHint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_tokens: Option<TokenEstimate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<ContextFeatures>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolFeatures>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_rework: Option<ReworkEstimate>,
}

/// Why a feature vector is not usable for evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeatureVectorError {
    UnsupportedSchemaVersion { found: u32, supported: u32 },
}

impl std::fmt::Display for FeatureVectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, supported } => {
                write!(
                    f,
                    "unsupported task feature schema version {found} (supported {supported})"
                )
            }
        }
    }
}

impl std::error::Error for FeatureVectorError {}

impl TaskFeatureVector {
    /// Build required fields from a classified profile. Optionals stay absent.
    pub fn from_profile(profile: &TaskProfile) -> Self {
        Self {
            schema_version: TASK_FEATURE_SCHEMA_VERSION,
            category: profile.task_type,
            complexity: profile.complexity,
            risk: profile.risk,
            uncertainty: profile.uncertainty,
            parallelism: ParallelismHint::from_decomposition(profile.decomposition),
            estimated_tokens: None,
            context: None,
            tools: None,
            expected_rework: None,
        }
    }

    /// Reject unknown schema versions. Missing optionals are valid.
    pub fn validate(&self) -> Result<(), FeatureVectorError> {
        if self.schema_version != TASK_FEATURE_SCHEMA_VERSION {
            return Err(FeatureVectorError::UnsupportedSchemaVersion {
                found: self.schema_version,
                supported: TASK_FEATURE_SCHEMA_VERSION,
            });
        }
        Ok(())
    }

    /// Stable evaluation row aligned with [`TASK_FEATURE_COLUMNS`].
    ///
    /// Missing optionals become `None` cells. Categorical fields use their
    /// snake_case wire names so offline matrices stay comparable.
    pub fn evaluation_row(&self) -> Vec<FeatureCell> {
        vec![
            FeatureCell::Number(u64::from(self.schema_version)),
            FeatureCell::Category(self.category.as_str()),
            FeatureCell::Category(self.complexity.as_str()),
            FeatureCell::Category(self.risk.as_str()),
            FeatureCell::Category(self.uncertainty.as_str()),
            FeatureCell::Category(self.parallelism.as_str()),
            FeatureCell::optional_u64(
                self.estimated_tokens
                    .and_then(|estimate| estimate.input_tokens),
            ),
            FeatureCell::optional_u64(
                self.estimated_tokens
                    .and_then(|estimate| estimate.output_tokens),
            ),
            FeatureCell::optional_u64(self.context.and_then(|ctx| ctx.file_count)),
            FeatureCell::optional_u64(self.context.and_then(|ctx| ctx.total_bytes)),
            FeatureCell::optional_u64(self.context.and_then(|ctx| ctx.dirty_file_count)),
            FeatureCell::optional_u64(self.tools.as_ref().map(ToolFeatures::count)),
            FeatureCell::optional_u64(self.expected_rework.and_then(|rework| rework.millionths)),
            FeatureCell::optional_u64(
                self.expected_rework
                    .and_then(|rework| rework.extra_rounds.map(u64::from)),
            ),
        ]
    }
}

/// One cell in an evaluation row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureCell {
    Number(u64),
    Category(&'static str),
    Missing,
}

impl FeatureCell {
    fn optional_u64(value: Option<u64>) -> Self {
        match value {
            Some(number) => Self::Number(number),
            None => Self::Missing,
        }
    }
}
