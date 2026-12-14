//! Deterministic candidate scoring for route selection.
//!
//! Estimates use conservative priors only. Missing optional features lower
//! success probability and raise uncertainty; they never invent optimistic
//! history. Ranking is totally ordered so ties resolve reproducibly.

use std::cmp::Reverse;

use serde::{Deserialize, Serialize};

use crate::{Complexity, ParallelismHint, RiskLevel, TaskFeatureVector, TaskType, Uncertainty};

/// Millionths scale: 1_000_000 = certainty / full redo / full cache hit.
pub const MILLIONTHS: u64 = 1_000_000;

/// Conservative prior tables. Values are intentionally cautious.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScorePriors {
    /// Base verified-success millionths when route risk capability meets the task.
    pub success_match_millionths: u64,
    /// Penalty when capability is only one tier above the floor (still adequate).
    pub success_thin_margin_penalty: u64,
    /// Floor applied when capability equals the task risk exactly under high uncertainty.
    pub success_uncertain_match: u64,
    /// Extra tokens assumed per complexity step when estimates are missing.
    pub tokens_per_complexity_step: u64,
    /// Baseline wall time (ms) per complexity step when latency is missing.
    pub time_ms_per_complexity_step: u64,
    /// Assumed rework millionths when the feature vector omits rework.
    pub default_rework_millionths: u64,
    /// Switching providers/models adds this cold-start overhead (ms).
    pub switch_overhead_ms: u64,
    /// Full cold cache overhead (ms) before applying cache-hit credit.
    pub cold_cache_overhead_ms: u64,
}

impl Default for ScorePriors {
    fn default() -> Self {
        Self {
            success_match_millionths: 780_000,
            success_thin_margin_penalty: 40_000,
            success_uncertain_match: 620_000,
            tokens_per_complexity_step: 4_000,
            time_ms_per_complexity_step: 90_000,
            default_rework_millionths: 180_000,
            switch_overhead_ms: 15_000,
            cold_cache_overhead_ms: 8_000,
        }
    }
}

/// One eligible route under scoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreCandidate {
    /// Stable id used only for deterministic tie-breaking.
    pub candidate_id: String,
    pub features: TaskFeatureVector,
    /// Highest task risk this route is rated to handle.
    pub risk_capability: RiskLevel,
    pub free: bool,
    /// Known pico-USD cost signal. Absent ⇒ unknown paid cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_pico_usd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_latency_ms: Option<u64>,
    /// Cache hit millionths (0 = cold, 1_000_000 = full hit). Absent ⇒ cold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_millionths: Option<u64>,
    /// True when selecting this route switches provider/model/session.
    pub switching: bool,
    /// Remaining shared quota in pico-USD. Absent ⇒ opportunity cost unknown/high.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_quota_pico_usd: Option<u64>,
}

/// How much of the score rests on priors vs observed inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreUncertainty {
    Low,
    Moderate,
    High,
}

impl ScoreUncertainty {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Moderate => 1,
            Self::High => 2,
        }
    }

    fn raise(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Full score breakdown for one candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateScore {
    pub candidate_id: String,
    /// Conservative P(verified success) in millionths.
    pub success_millionths: u64,
    pub expected_tokens: u64,
    pub expected_rework_millionths: u64,
    pub expected_time_ms: u64,
    pub quota_opportunity_cost_pico_usd: u64,
    pub switching_cache_overhead_ms: u64,
    /// Higher is better. Derived from the components with fixed weights.
    pub utility: i64,
    pub uncertainty: ScoreUncertainty,
    pub reasons: Vec<String>,
}

/// Totally ordered key for reproducible ranking (higher key wins; ties break
/// by lower uncertainty, then lower cost, then lower time, then lower tokens,
/// then ascending candidate id).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ScoreRankKey {
    pub utility: i64,
    /// Negated uncertainty rank so lower uncertainty sorts higher.
    pub certainty: i8,
    /// Negated opportunity cost.
    pub cheapness: i128,
    /// Negated expected time.
    pub speed: i128,
    /// Negated tokens.
    pub thrift: i128,
    /// Reverse so lexicographically smaller ids rank higher when tied.
    pub candidate_id: Reverse<String>,
}

impl CandidateScore {
    pub fn rank_key(&self) -> ScoreRankKey {
        ScoreRankKey {
            utility: self.utility,
            certainty: -(self.uncertainty.rank() as i8),
            cheapness: -(self.quota_opportunity_cost_pico_usd as i128),
            speed: -(self.expected_time_ms as i128),
            thrift: -(self.expected_tokens as i128),
            candidate_id: Reverse(self.candidate_id.clone()),
        }
    }
}

/// Score one candidate under conservative priors.
pub fn score_candidate(candidate: &ScoreCandidate, priors: &ScorePriors) -> CandidateScore {
    let mut reasons = Vec::new();
    let mut uncertainty = ScoreUncertainty::Low;

    let (success_millionths, success_uncertainty) =
        estimate_success(candidate, priors, &mut reasons);
    uncertainty = uncertainty.raise(success_uncertainty);

    let (expected_tokens, token_uncertainty) = estimate_tokens(candidate, priors, &mut reasons);
    uncertainty = uncertainty.raise(token_uncertainty);

    let (expected_rework_millionths, rework_uncertainty) =
        estimate_rework(candidate, priors, &mut reasons);
    uncertainty = uncertainty.raise(rework_uncertainty);

    let (expected_time_ms, time_uncertainty) = estimate_time(candidate, priors, &mut reasons);
    uncertainty = uncertainty.raise(time_uncertainty);

    let (quota_opportunity_cost_pico_usd, cost_uncertainty) =
        estimate_opportunity_cost(candidate, expected_rework_millionths, &mut reasons);
    uncertainty = uncertainty.raise(cost_uncertainty);

    let switching_cache_overhead_ms =
        estimate_switch_cache_overhead(candidate, priors, &mut reasons);

    let utility = compute_utility(
        success_millionths,
        expected_tokens,
        expected_rework_millionths,
        expected_time_ms,
        quota_opportunity_cost_pico_usd,
        switching_cache_overhead_ms,
    );
    reasons.push(format!("utility={utility}"));

    CandidateScore {
        candidate_id: candidate.candidate_id.clone(),
        success_millionths,
        expected_tokens,
        expected_rework_millionths,
        expected_time_ms,
        quota_opportunity_cost_pico_usd,
        switching_cache_overhead_ms,
        utility,
        uncertainty,
        reasons,
    }
}

/// Score and sort candidates. Best first. Ties are fully deterministic.
pub fn rank_candidates(candidates: &[ScoreCandidate], priors: &ScorePriors) -> Vec<CandidateScore> {
    let mut scored: Vec<CandidateScore> = candidates
        .iter()
        .map(|candidate| score_candidate(candidate, priors))
        .collect();
    scored.sort_by_cached_key(|candidate| Reverse(candidate.rank_key()));
    scored
}

/// Best candidate after ranking, if any.
pub fn select_best_candidate(
    candidates: &[ScoreCandidate],
    priors: &ScorePriors,
) -> Option<CandidateScore> {
    rank_candidates(candidates, priors).into_iter().next()
}

fn estimate_success(
    candidate: &ScoreCandidate,
    priors: &ScorePriors,
    reasons: &mut Vec<String>,
) -> (u64, ScoreUncertainty) {
    let task_risk = candidate.features.risk;
    let mut uncertainty = feature_uncertainty(&candidate.features);

    if !candidate.risk_capability.satisfies_floor(task_risk) {
        reasons.push(format!(
            "risk capability {} below task {}; success prior 120000",
            candidate.risk_capability.as_str(),
            task_risk.as_str()
        ));
        return (120_000, ScoreUncertainty::High);
    }

    let mut success = priors.success_match_millionths;
    if capability_margin(candidate.risk_capability, task_risk) == 0
        && matches!(
            candidate.features.uncertainty,
            Uncertainty::High | Uncertainty::Conflicting | Uncertainty::Moderate
        )
    {
        success = priors.success_uncertain_match;
        uncertainty = uncertainty.raise(ScoreUncertainty::Moderate);
        reasons.push("thin risk margin under task uncertainty uses cautious success prior".into());
    } else if capability_margin(candidate.risk_capability, task_risk) == 0 {
        success = success.saturating_sub(priors.success_thin_margin_penalty);
        reasons.push("exact risk match applies thin-margin penalty".into());
    } else {
        reasons.push("risk capability exceeds task floor".into());
    }

    match candidate.features.complexity {
        Complexity::High => {
            success = success.saturating_sub(50_000);
            reasons.push("high complexity subtracts 50000 success millionths".into());
        }
        Complexity::Unassessed => {
            success = success.saturating_sub(120_000);
            uncertainty = ScoreUncertainty::High;
            reasons.push("unassessed complexity heavily discounts success".into());
        }
        Complexity::Moderate => {
            success = success.saturating_sub(20_000);
        }
        Complexity::Trivial => {}
    }

    if matches!(
        candidate.features.category,
        TaskType::Migration | TaskType::Architecture
    ) {
        success = success.saturating_sub(30_000);
        reasons.push("migration/architecture subtracts 30000 success millionths".into());
    }

    if matches!(candidate.features.parallelism, ParallelismHint::Unclear) {
        success = success.saturating_sub(40_000);
        uncertainty = uncertainty.raise(ScoreUncertainty::Moderate);
        reasons.push("unclear parallelism discounts success".into());
    }

    (success.min(MILLIONTHS), uncertainty)
}

fn estimate_tokens(
    candidate: &ScoreCandidate,
    priors: &ScorePriors,
    reasons: &mut Vec<String>,
) -> (u64, ScoreUncertainty) {
    if let Some(tokens) = &candidate.features.estimated_tokens {
        let input = tokens.input_tokens.unwrap_or(0);
        let output = tokens.output_tokens.unwrap_or(0);
        if tokens.input_tokens.is_some() && tokens.output_tokens.is_some() {
            reasons.push(format!("using provided token estimates {input}+{output}"));
            return (input.saturating_add(output), ScoreUncertainty::Low);
        }
        let steps = complexity_steps(candidate.features.complexity);
        let pad = priors.tokens_per_complexity_step.saturating_mul(steps);
        let total = input.saturating_add(output).saturating_add(pad);
        reasons.push(format!(
            "partial token estimate padded with prior {pad} → {total}"
        ));
        return (total, ScoreUncertainty::Moderate);
    }
    let steps = complexity_steps(candidate.features.complexity).max(1);
    let total = priors.tokens_per_complexity_step.saturating_mul(steps);
    reasons.push(format!(
        "missing token estimate; conservative prior {total}"
    ));
    (total, ScoreUncertainty::High)
}

fn estimate_rework(
    candidate: &ScoreCandidate,
    priors: &ScorePriors,
    reasons: &mut Vec<String>,
) -> (u64, ScoreUncertainty) {
    if let Some(rework) = candidate.features.expected_rework {
        let millionths = rework.millionths.unwrap_or_else(|| {
            rework
                .extra_rounds
                .map(|rounds| u64::from(rounds).saturating_mul(200_000))
                .unwrap_or(priors.default_rework_millionths)
        });
        reasons.push(format!("using rework estimate {millionths} millionths"));
        let uncertainty = if rework.millionths.is_some() {
            ScoreUncertainty::Low
        } else {
            ScoreUncertainty::Moderate
        };
        return (millionths.min(MILLIONTHS), uncertainty);
    }
    reasons.push(format!(
        "missing rework estimate; conservative prior {}",
        priors.default_rework_millionths
    ));
    (priors.default_rework_millionths, ScoreUncertainty::High)
}

fn estimate_time(
    candidate: &ScoreCandidate,
    priors: &ScorePriors,
    reasons: &mut Vec<String>,
) -> (u64, ScoreUncertainty) {
    if let Some(latency) = candidate.estimated_latency_ms {
        let rounds = complexity_steps(candidate.features.complexity).max(1);
        let total = latency.saturating_mul(rounds);
        reasons.push(format!(
            "time from latency {latency}ms × {rounds} rounds = {total}ms"
        ));
        return (total, ScoreUncertainty::Low);
    }
    let steps = complexity_steps(candidate.features.complexity).max(1);
    let total = priors.time_ms_per_complexity_step.saturating_mul(steps);
    reasons.push(format!("missing latency; conservative prior {total}ms"));
    (total, ScoreUncertainty::High)
}

fn estimate_opportunity_cost(
    candidate: &ScoreCandidate,
    rework_millionths: u64,
    reasons: &mut Vec<String>,
) -> (u64, ScoreUncertainty) {
    if candidate.free {
        reasons.push("free route; opportunity cost 0".into());
        return (0, ScoreUncertainty::Low);
    }
    let Some(unit) = candidate.known_pico_usd else {
        reasons.push("unknown paid price; opportunity cost set high (10_000_000)".into());
        return (10_000_000, ScoreUncertainty::High);
    };
    // Conservative: pay for base round plus expected rework fraction.
    let rework_factor = MILLIONTHS.saturating_add(rework_millionths);
    let cost = unit
        .saturating_mul(rework_factor)
        .saturating_div(MILLIONTHS)
        .max(unit);
    if let Some(remaining) = candidate.remaining_quota_pico_usd {
        if cost > remaining {
            reasons.push(format!(
                "cost {cost} exceeds remaining quota {remaining}; opportunity cost amplified"
            ));
            return (cost.saturating_mul(2), ScoreUncertainty::Moderate);
        }
    } else {
        reasons.push("remaining quota unknown; paid cost used as opportunity cost".into());
        return (cost, ScoreUncertainty::Moderate);
    }
    reasons.push(format!("quota opportunity cost {cost} pico-USD"));
    (cost, ScoreUncertainty::Low)
}

fn estimate_switch_cache_overhead(
    candidate: &ScoreCandidate,
    priors: &ScorePriors,
    reasons: &mut Vec<String>,
) -> u64 {
    let mut overhead = 0u64;
    if candidate.switching {
        overhead = overhead.saturating_add(priors.switch_overhead_ms);
        reasons.push(format!(
            "switching adds {}ms overhead",
            priors.switch_overhead_ms
        ));
    }
    let hit = candidate.cache_hit_millionths.unwrap_or(0).min(MILLIONTHS);
    let cold = priors
        .cold_cache_overhead_ms
        .saturating_mul(MILLIONTHS.saturating_sub(hit))
        .saturating_div(MILLIONTHS);
    overhead = overhead.saturating_add(cold);
    if hit == 0 {
        reasons.push(format!(
            "cold cache overhead {}ms",
            priors.cold_cache_overhead_ms
        ));
    } else {
        reasons.push(format!(
            "cache hit {hit} millionths → cold overhead {cold}ms"
        ));
    }
    overhead
}

fn compute_utility(
    success_millionths: u64,
    expected_tokens: u64,
    expected_rework_millionths: u64,
    expected_time_ms: u64,
    quota_opportunity_cost_pico_usd: u64,
    switching_cache_overhead_ms: u64,
) -> i64 {
    // Fixed integer weights. Success dominates; costs subtract.
    let success = (success_millionths as i64).saturating_mul(1_000);
    let tokens = (expected_tokens as i64) / 10;
    let rework = (expected_rework_millionths as i64) / 100;
    let time = (expected_time_ms as i64) / 100;
    let cost = (quota_opportunity_cost_pico_usd as i64) / 10;
    let overhead = switching_cache_overhead_ms as i64;
    success
        .saturating_sub(tokens)
        .saturating_sub(rework)
        .saturating_sub(time)
        .saturating_sub(cost)
        .saturating_sub(overhead)
}

fn complexity_steps(complexity: Complexity) -> u64 {
    match complexity {
        Complexity::Trivial => 1,
        Complexity::Moderate => 2,
        Complexity::High => 4,
        Complexity::Unassessed => 3,
    }
}

fn feature_uncertainty(features: &TaskFeatureVector) -> ScoreUncertainty {
    let mut missing = 0u8;
    if features.estimated_tokens.is_none() {
        missing += 1;
    }
    if features.context.is_none() {
        missing += 1;
    }
    if features.tools.is_none() {
        missing += 1;
    }
    if features.expected_rework.is_none() {
        missing += 1;
    }
    match missing {
        0 => ScoreUncertainty::Low,
        1 | 2 => ScoreUncertainty::Moderate,
        _ => ScoreUncertainty::High,
    }
}

fn capability_margin(capability: RiskLevel, task: RiskLevel) -> i8 {
    fn concrete_rank(level: RiskLevel) -> Option<i8> {
        match level {
            RiskLevel::Low => Some(0),
            RiskLevel::Elevated => Some(1),
            RiskLevel::High => Some(2),
            RiskLevel::Critical => Some(3),
            RiskLevel::Unassessed => None,
        }
    }
    match (concrete_rank(capability), concrete_rank(task)) {
        (Some(cap), Some(need)) => cap - need,
        _ => 0,
    }
}
