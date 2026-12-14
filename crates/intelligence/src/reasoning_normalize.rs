//! Native reasoning effort normalization.
//!
//! Logical levels map onto provider-advertised native strings only. Missing
//! support fails closed. This module never substitutes a nearby level.

use arma_domain::{ReasoningEffort, ReasoningOptions};
use serde::{Deserialize, Serialize};

/// Stable logical effort for routing policy (P13.05+).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogicalEffort {
    /// Explicitly disable adjustable reasoning when the surface offers it.
    None,
    Low,
    Medium,
    High,
    XHigh,
    Max,
    /// Codex-only ultra tier when advertised.
    Ultra,
}

impl LogicalEffort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
            Self::Ultra => "ultra",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "xhigh" => Some(Self::XHigh),
            "max" => Some(Self::Max),
            "ultra" => Some(Self::Ultra),
            _ => None,
        }
    }

    /// Ordering used for policy floors, ceilings, and escalation.
    pub fn rank(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::XHigh => 4,
            Self::Max => 5,
            Self::Ultra => 6,
        }
    }

    pub fn min(self, other: Self) -> Self {
        if other.rank() < self.rank() {
            other
        } else {
            self
        }
    }

    pub fn max(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    /// Next higher logical tier, if any.
    pub fn escalate(self) -> Option<Self> {
        match self {
            Self::None => Some(Self::Low),
            Self::Low => Some(Self::Medium),
            Self::Medium => Some(Self::High),
            Self::High => Some(Self::XHigh),
            Self::XHigh => Some(Self::Max),
            Self::Max => Some(Self::Ultra),
            Self::Ultra => None,
        }
    }
}

/// Provider family whose native effort vocabulary is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningFamily {
    Codex,
    #[serde(rename = "opencode")]
    OpenCode,
    Antigravity,
    #[serde(rename = "openrouter")]
    OpenRouter,
}

impl ReasoningFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Antigravity => "antigravity",
            Self::OpenRouter => "openrouter",
        }
    }
}

/// Advertised native reasoning surface for one model/endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReasoningSurface {
    pub family: ReasoningFamily,
    /// False when the model has no adjustable effort control.
    pub adjustable: bool,
    /// Exact native tokens the provider accepts. Empty means none verified.
    pub offered: Vec<ReasoningEffort>,
    /// Provider default when present (may be `default` for OpenCode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<ReasoningEffort>,
    /// OpenRouter endpoint `supported_parameters` (and similar) evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_parameters: Vec<String>,
}

impl NativeReasoningSurface {
    /// Build from catalog [`ReasoningOptions`]. Empty offered ⇒ not adjustable.
    pub fn from_options(family: ReasoningFamily, options: &ReasoningOptions) -> Self {
        Self {
            family,
            adjustable: !options.offered.is_empty(),
            offered: options.offered.clone(),
            default: options.default.clone(),
            supported_parameters: Vec::new(),
        }
    }

    /// OpenRouter endpoint view: reasoning is adjustable only when advertised.
    pub fn openrouter(supported_parameters: &[String], offered: Vec<ReasoningEffort>) -> Self {
        let supports = supported_parameters.iter().any(|name| name == "reasoning");
        Self {
            family: ReasoningFamily::OpenRouter,
            adjustable: supports && !offered.is_empty(),
            offered,
            default: None,
            supported_parameters: supported_parameters.to_vec(),
        }
    }

    /// Fixed / non-adjustable surface (no effort control).
    pub fn no_adjustable(family: ReasoningFamily) -> Self {
        Self {
            family,
            adjustable: false,
            offered: Vec::new(),
            default: None,
            supported_parameters: Vec::new(),
        }
    }

    pub fn offers(&self, native: &str) -> bool {
        self.offered.iter().any(|effort| effort.0 == native)
    }
}

/// Result of mapping a logical level onto a native surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum NormalizedReasoning {
    /// Exact native token selected.
    Exact { native: ReasoningEffort },
    /// No logical request; provider default used because it is offered.
    Default { native: ReasoningEffort },
    /// Surface has no adjustable effort; callers must omit the parameter.
    NoAdjustable,
}

/// Why normalization refused to invent a native value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReasoningNormalizeError {
    /// Requested logical level has no exact native token on this surface.
    Unsupported {
        logical: LogicalEffort,
        offered: Vec<ReasoningEffort>,
    },
    /// Caller supplied a label outside the logical vocabulary.
    UnknownLogical { label: String },
    /// Effort was requested but the surface is not adjustable.
    NotAdjustable { logical: LogicalEffort },
    /// OpenRouter (or similar) advertises reasoning without a verified effort list.
    UnverifiedEffortList { logical: LogicalEffort },
    /// No logical request and no usable default.
    MissingDefault,
}

/// Map `logical` onto `surface` without silent substitution.
///
/// - `None` logical request uses the advertised default when present and
///   offered, else [`NormalizedReasoning::NoAdjustable`] when not adjustable.
/// - A concrete logical level must match an exact native string (`none`,
///   `low`, …). OpenCode's native `default` is only selected as the no-request
///   default, never as a stand-in for `medium`/`high`.
pub fn normalize_reasoning(
    logical: Option<LogicalEffort>,
    surface: &NativeReasoningSurface,
) -> Result<NormalizedReasoning, ReasoningNormalizeError> {
    match logical {
        None => {
            if !surface.adjustable {
                return Ok(NormalizedReasoning::NoAdjustable);
            }
            if let Some(default) = &surface.default
                && surface.offers(&default.0)
            {
                return Ok(NormalizedReasoning::Default {
                    native: default.clone(),
                });
            }
            // OpenCode always offers a native "default" selector when adjustable.
            if surface.family == ReasoningFamily::OpenCode && surface.offers("default") {
                return Ok(NormalizedReasoning::Default {
                    native: ReasoningEffort("default".into()),
                });
            }
            Err(ReasoningNormalizeError::MissingDefault)
        }
        Some(level) => {
            if !surface.adjustable {
                // OpenRouter may list `reasoning` in supported_parameters with no
                // verified effort vocabulary. That is not silently inventable.
                if surface.family == ReasoningFamily::OpenRouter
                    && surface
                        .supported_parameters
                        .iter()
                        .any(|name| name == "reasoning")
                    && surface.offered.is_empty()
                {
                    return Err(ReasoningNormalizeError::UnverifiedEffortList { logical: level });
                }
                return Err(ReasoningNormalizeError::NotAdjustable { logical: level });
            }
            let token = level.as_str();
            if surface.offers(token) {
                return Ok(NormalizedReasoning::Exact {
                    native: ReasoningEffort(token.into()),
                });
            }
            Err(ReasoningNormalizeError::Unsupported {
                logical: level,
                offered: surface.offered.clone(),
            })
        }
    }
}

/// Fixture-facing helper: parse a logical label and normalize.
pub fn normalize_labeled(
    logical: Option<&str>,
    surface: &NativeReasoningSurface,
) -> Result<NormalizedReasoning, ReasoningNormalizeError> {
    let parsed = match logical {
        None | Some("") => None,
        Some(label) => Some(LogicalEffort::parse(label).ok_or_else(|| {
            ReasoningNormalizeError::UnknownLogical {
                label: label.to_string(),
            }
        })?),
    };
    normalize_reasoning(parsed, surface)
}
