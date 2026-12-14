//! Deadline-aware route scheduling and parallel throughput estimates.
//!
//! Scheduling never waives the quality floor to chase a deadline. Infeasible
//! routes are flagged; among quality-adequate feasible routes the faster ETA
//! wins. When nothing fits the remaining wall clock, the decision reports the
//! best available estimate and its assumption instead of silently picking a
//! slow or weak route.

use serde::{Deserialize, Serialize};

use crate::{
    DeadlineConstraint, EstimateKind, EtaEstimate, ParallelismHint, QualityFloor, RiskLevel,
};

/// Default conservative latency when no ETA or measured latency is available.
pub const DEFAULT_LATENCY_PRIOR_MS: u64 = 60_000;

/// Inputs for one deadline-aware schedule decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulePolicy {
    pub quality_floor: QualityFloor,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<DeadlineConstraint>,
    /// Used only when a candidate has neither ETA nor measured latency.
    #[serde(default = "default_latency_prior")]
    pub latency_prior_ms: u64,
}

fn default_latency_prior() -> u64 {
    DEFAULT_LATENCY_PRIOR_MS
}

impl SchedulePolicy {
    pub fn with_deadline(quality_floor: QualityFloor, remaining_ms: u64) -> Self {
        Self {
            quality_floor,
            deadline: Some(DeadlineConstraint { remaining_ms }),
            latency_prior_ms: DEFAULT_LATENCY_PRIOR_MS,
        }
    }
}

/// One route considered for deadline-aware selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleCandidate {
    pub candidate_id: String,
    pub risk_capability: RiskLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta: Option<EtaEstimate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_latency_ms: Option<u64>,
}

/// How the wall-clock number was derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleAssumption {
    /// Used [`EtaEstimate::high_ms`] for a conservative deadline check.
    EtaHighBound,
    /// Used [`EtaEstimate::point_ms`].
    EtaPoint,
    /// Used caller-supplied measured/projected latency.
    MeasuredLatency,
    /// No ETA/latency; used the policy prior.
    ConservativePrior,
    /// No usable number.
    Unknown,
}

impl ScheduleAssumption {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EtaHighBound => "eta_high_bound",
            Self::EtaPoint => "eta_point",
            Self::MeasuredLatency => "measured_latency",
            Self::ConservativePrior => "conservative_prior",
            Self::Unknown => "unknown",
        }
    }
}

/// Resolved wall-clock estimate for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteEstimate {
    pub candidate_id: String,
    pub estimated_ms: Option<u64>,
    pub assumption: ScheduleAssumption,
    pub meets_quality_floor: bool,
}

/// A quality-adequate route whose estimate exceeds the remaining deadline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlaggedInfeasible {
    pub candidate_id: String,
    pub estimated_ms: u64,
    pub remaining_ms: u64,
    pub assumption: ScheduleAssumption,
}

/// Outcome of deadline-aware selection among quality-adequate routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScheduleDecision {
    Selected {
        candidate_id: String,
        estimated_ms: u64,
        assumption: ScheduleAssumption,
        flagged_infeasible: Vec<FlaggedInfeasible>,
        reasons: Vec<String>,
    },
    /// Nothing quality-adequate fits the deadline; estimate/assumption reported.
    NoneFeasible {
        flagged_infeasible: Vec<FlaggedInfeasible>,
        best_estimate: Option<RouteEstimate>,
        reasons: Vec<String>,
    },
    NoEligible {
        reasons: Vec<String>,
    },
}

impl ScheduleDecision {
    pub fn selected_id(&self) -> Option<&str> {
        match self {
            Self::Selected { candidate_id, .. } => Some(candidate_id.as_str()),
            Self::NoneFeasible { .. } | Self::NoEligible { .. } => None,
        }
    }
}

/// Resolve a wall-clock estimate without claiming a guarantee.
pub fn resolve_route_estimate(
    candidate: &ScheduleCandidate,
    latency_prior_ms: u64,
    quality_floor: QualityFloor,
) -> RouteEstimate {
    let meets_quality_floor = candidate
        .risk_capability
        .satisfies_floor(quality_floor.min_risk);
    let (estimated_ms, assumption) = match &candidate.eta {
        Some(eta) if eta.kind == EstimateKind::Provisional => {
            if let Some(high) = eta.high_ms {
                (Some(high), ScheduleAssumption::EtaHighBound)
            } else if let Some(point) = eta.point_ms {
                (Some(point), ScheduleAssumption::EtaPoint)
            } else if let Some(latency) = candidate.estimated_latency_ms {
                (Some(latency), ScheduleAssumption::MeasuredLatency)
            } else {
                (
                    Some(latency_prior_ms),
                    ScheduleAssumption::ConservativePrior,
                )
            }
        }
        Some(_) | None => {
            if let Some(latency) = candidate.estimated_latency_ms {
                (Some(latency), ScheduleAssumption::MeasuredLatency)
            } else if candidate.eta.is_none() {
                (
                    Some(latency_prior_ms),
                    ScheduleAssumption::ConservativePrior,
                )
            } else {
                (None, ScheduleAssumption::Unknown)
            }
        }
    };
    RouteEstimate {
        candidate_id: candidate.candidate_id.clone(),
        estimated_ms,
        assumption,
        meets_quality_floor,
    }
}

/// Flag deadline-infeasible routes and select the fastest quality-adequate feasible one.
///
/// Correctness is never sacrificed: candidates below [`SchedulePolicy::quality_floor`]
/// are rejected before deadline ranking.
pub fn schedule_for_deadline(
    policy: &SchedulePolicy,
    candidates: &[ScheduleCandidate],
) -> ScheduleDecision {
    let mut reasons = Vec::new();
    let mut estimates = Vec::new();
    for candidate in candidates {
        let estimate =
            resolve_route_estimate(candidate, policy.latency_prior_ms, policy.quality_floor);
        if !estimate.meets_quality_floor {
            reasons.push(format!(
                "rejected {}: risk capability below floor {}",
                estimate.candidate_id,
                policy.quality_floor.min_risk.as_str()
            ));
            continue;
        }
        estimates.push(estimate);
    }

    if estimates.is_empty() {
        reasons.push("no quality-adequate candidate remains".into());
        return ScheduleDecision::NoEligible { reasons };
    }

    let Some(deadline) = policy.deadline else {
        // No deadline: pick the fastest quality-adequate estimate.
        estimates.sort_by(cmp_estimate);
        let best = estimates.remove(0);
        let Some(ms) = best.estimated_ms else {
            reasons.push(format!(
                "best quality candidate {} has unknown ETA ({})",
                best.candidate_id,
                best.assumption.as_str()
            ));
            return ScheduleDecision::NoneFeasible {
                flagged_infeasible: Vec::new(),
                best_estimate: Some(best),
                reasons,
            };
        };
        reasons.push(format!(
            "no deadline; selected fastest quality route {} at {ms}ms ({})",
            best.candidate_id,
            best.assumption.as_str()
        ));
        return ScheduleDecision::Selected {
            candidate_id: best.candidate_id,
            estimated_ms: ms,
            assumption: best.assumption,
            flagged_infeasible: Vec::new(),
            reasons,
        };
    };

    let remaining = deadline.remaining_ms;
    let mut flagged = Vec::new();
    let mut feasible = Vec::new();
    for estimate in estimates {
        match estimate.estimated_ms {
            Some(ms) if ms > remaining => {
                reasons.push(format!(
                    "flagged {}: estimated {ms}ms exceeds deadline {remaining}ms ({})",
                    estimate.candidate_id,
                    estimate.assumption.as_str()
                ));
                flagged.push(FlaggedInfeasible {
                    candidate_id: estimate.candidate_id.clone(),
                    estimated_ms: ms,
                    remaining_ms: remaining,
                    assumption: estimate.assumption,
                });
            }
            Some(ms) => {
                reasons.push(format!(
                    "feasible {}: estimated {ms}ms within {remaining}ms ({})",
                    estimate.candidate_id,
                    estimate.assumption.as_str()
                ));
                feasible.push(estimate);
            }
            None => {
                reasons.push(format!(
                    "unknown ETA for {}; not treated as deadline-feasible ({})",
                    estimate.candidate_id,
                    estimate.assumption.as_str()
                ));
            }
        }
    }

    if feasible.is_empty() {
        reasons.push(
            "no quality-adequate route fits the deadline; reporting best estimate/assumption"
                .into(),
        );
        let mut all = flagged
            .iter()
            .map(|flag| RouteEstimate {
                candidate_id: flag.candidate_id.clone(),
                estimated_ms: Some(flag.estimated_ms),
                assumption: flag.assumption,
                meets_quality_floor: true,
            })
            .collect::<Vec<_>>();
        // Prefer reporting the fastest infeasible quality route as the estimate.
        all.sort_by(cmp_estimate);
        let best_estimate = all.into_iter().next();
        return ScheduleDecision::NoneFeasible {
            flagged_infeasible: flagged,
            best_estimate,
            reasons,
        };
    }

    feasible.sort_by(cmp_estimate);
    let best = feasible.remove(0);
    let ms = best.estimated_ms.expect("feasible estimates have ms");
    reasons.push(format!(
        "selected fastest feasible quality route {} at {ms}ms ({})",
        best.candidate_id,
        best.assumption.as_str()
    ));
    ScheduleDecision::Selected {
        candidate_id: best.candidate_id,
        estimated_ms: ms,
        assumption: best.assumption,
        flagged_infeasible: flagged,
        reasons,
    }
}

fn cmp_estimate(left: &RouteEstimate, right: &RouteEstimate) -> std::cmp::Ordering {
    match (left.estimated_ms, right.estimated_ms) {
        (Some(a), Some(b)) => a
            .cmp(&b)
            .then_with(|| left.candidate_id.cmp(&right.candidate_id)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => left.candidate_id.cmp(&right.candidate_id),
    }
}

/// Parallel throughput estimate for a batch of similar work units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThroughputEstimate {
    pub units: u32,
    pub requested_concurrency: u32,
    pub effective_concurrency: u32,
    pub unit_ms: u64,
    /// Wall-clock duration for the batch under the effective concurrency.
    pub wall_ms: u64,
    /// Completions per hour in millionths (units × 3_600_000 / wall_ms).
    pub units_per_hour_millionths: u64,
    pub parallelism: ParallelismHint,
    pub assumption: ScheduleAssumption,
    pub reasons: Vec<String>,
}

/// Estimate batch wall-clock and throughput without claiming correctness tradeoffs.
///
/// Non-parallel hints force effective concurrency to 1. Zero concurrency or
/// units yields a zeroed report with an explicit reason.
pub fn estimate_parallel_throughput(
    parallelism: ParallelismHint,
    units: u32,
    concurrency: u32,
    unit_ms: u64,
) -> ThroughputEstimate {
    let mut reasons = Vec::new();
    if units == 0 {
        reasons.push("zero units; throughput undefined".into());
        return ThroughputEstimate {
            units,
            requested_concurrency: concurrency,
            effective_concurrency: 0,
            unit_ms,
            wall_ms: 0,
            units_per_hour_millionths: 0,
            parallelism,
            assumption: ScheduleAssumption::MeasuredLatency,
            reasons,
        };
    }
    if concurrency == 0 {
        reasons.push("zero concurrency; cannot schedule".into());
        return ThroughputEstimate {
            units,
            requested_concurrency: concurrency,
            effective_concurrency: 0,
            unit_ms,
            wall_ms: 0,
            units_per_hour_millionths: 0,
            parallelism,
            assumption: ScheduleAssumption::Unknown,
            reasons,
        };
    }

    let effective = match parallelism {
        ParallelismHint::Parallel => {
            reasons.push(format!(
                "parallel work; effective concurrency min(units={units}, concurrency={concurrency})"
            ));
            concurrency.min(units)
        }
        ParallelismHint::None | ParallelismHint::Sequential => {
            reasons.push(format!(
                "parallelism {}; forcing effective concurrency 1",
                parallelism.as_str()
            ));
            1
        }
        ParallelismHint::Unclear => {
            reasons.push("unclear parallelism; conservative effective concurrency 1".into());
            1
        }
    };

    let waves = u64::from(units.div_ceil(effective));
    let wall_ms = unit_ms.saturating_mul(waves);
    let units_per_hour_millionths = if wall_ms == 0 {
        0
    } else {
        u64::from(units)
            .saturating_mul(3_600_000)
            .saturating_div(wall_ms)
    };
    reasons.push(format!(
        "wall {wall_ms}ms over {waves} waves at effective concurrency {effective}"
    ));
    ThroughputEstimate {
        units,
        requested_concurrency: concurrency,
        effective_concurrency: effective,
        unit_ms,
        wall_ms,
        units_per_hour_millionths,
        parallelism,
        assumption: ScheduleAssumption::MeasuredLatency,
        reasons,
    }
}
