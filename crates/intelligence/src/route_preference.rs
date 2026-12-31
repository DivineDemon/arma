//! Free-first / budgeted route preference with a protected premium reserve.
//!
//! Preference runs after eligibility and hard constraints. An explicit
//! [`QualityFloor`] is never waived for price. Free routes that meet the floor
//! win. Paid routes are used only when no free candidate meets the floor
//! (quality fallback may consume the premium reserve) or when discretionary
//! paid spend fits above the protected reserve.

use serde::{Deserialize, Serialize};

use crate::{
    CandidateScore, QualityFloor, ScoreCandidate, ScorePriors, rank_candidates, score_candidate,
};

/// Budget and floor inputs for one preference decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreferencePolicy {
    pub quality_floor: QualityFloor,
    /// Pico-USD that must remain unspent for later premium/verification work
    /// when paying is discretionary.
    pub premium_reserve_pico_usd: u64,
    /// Current remaining spend capacity (task/day/account ceiling already applied).
    pub remaining_spend_pico_usd: u64,
    #[serde(default)]
    pub priors: ScorePriorsWire,
}

/// Serde-friendly priors with the same defaults as [`ScorePriors`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScorePriorsWire {
    pub success_match_millionths: u64,
    pub success_thin_margin_penalty: u64,
    pub success_uncertain_match: u64,
    pub tokens_per_complexity_step: u64,
    pub time_ms_per_complexity_step: u64,
    pub default_rework_millionths: u64,
    pub switch_overhead_ms: u64,
    pub cold_cache_overhead_ms: u64,
}

impl Default for ScorePriorsWire {
    fn default() -> Self {
        ScorePriors::default().into()
    }
}

impl From<ScorePriors> for ScorePriorsWire {
    fn from(value: ScorePriors) -> Self {
        Self {
            success_match_millionths: value.success_match_millionths,
            success_thin_margin_penalty: value.success_thin_margin_penalty,
            success_uncertain_match: value.success_uncertain_match,
            tokens_per_complexity_step: value.tokens_per_complexity_step,
            time_ms_per_complexity_step: value.time_ms_per_complexity_step,
            default_rework_millionths: value.default_rework_millionths,
            switch_overhead_ms: value.switch_overhead_ms,
            cold_cache_overhead_ms: value.cold_cache_overhead_ms,
        }
    }
}

impl From<ScorePriorsWire> for ScorePriors {
    fn from(value: ScorePriorsWire) -> Self {
        Self {
            success_match_millionths: value.success_match_millionths,
            success_thin_margin_penalty: value.success_thin_margin_penalty,
            success_uncertain_match: value.success_uncertain_match,
            tokens_per_complexity_step: value.tokens_per_complexity_step,
            time_ms_per_complexity_step: value.time_ms_per_complexity_step,
            default_rework_millionths: value.default_rework_millionths,
            switch_overhead_ms: value.switch_overhead_ms,
            cold_cache_overhead_ms: value.cold_cache_overhead_ms,
        }
    }
}

impl PreferencePolicy {
    pub fn with_defaults(quality_floor: QualityFloor, remaining_spend_pico_usd: u64) -> Self {
        Self {
            quality_floor,
            premium_reserve_pico_usd: remaining_spend_pico_usd / 4,
            remaining_spend_pico_usd,
            priors: ScorePriorsWire::default(),
        }
    }

    fn priors(&self) -> ScorePriors {
        self.priors.into()
    }

    /// Discretionary paid ceiling that leaves the premium reserve intact.
    pub fn discretionary_paid_ceiling(&self) -> u64 {
        self.remaining_spend_pico_usd
            .saturating_sub(self.premium_reserve_pico_usd)
    }
}

/// Why a preference path was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreferencePath {
    /// A free candidate met the quality floor.
    FreeFirst,
    /// No free candidate met the floor; paid/stronger route used (may use reserve).
    PremiumQualityFallback,
    /// No free candidate met the floor; paid fit above the protected reserve.
    DiscretionaryPaid,
}

impl PreferencePath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreeFirst => "free_first",
            Self::PremiumQualityFallback => "premium_quality_fallback",
            Self::DiscretionaryPaid => "discretionary_paid",
        }
    }
}

/// Outcome of free-first preference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PreferenceDecision {
    Selected {
        path: PreferencePath,
        score: CandidateScore,
        reasons: Vec<String>,
    },
    NoneAvailable {
        reasons: Vec<String>,
    },
}

impl PreferenceDecision {
    pub fn selected_id(&self) -> Option<&str> {
        match self {
            Self::Selected { score, .. } => Some(score.candidate_id.as_str()),
            Self::NoneAvailable { .. } => None,
        }
    }
}

/// Prefer a route under free-first policy with an explicit quality floor.
///
/// Order:
/// 1. Drop candidates below [`PreferencePolicy::quality_floor`].
/// 2. Rank free survivors; pick the best (`FreeFirst`). Free survivors mean
///    paid is never chosen.
/// 3. Else rank paid survivors that fit above the protected reserve
///    (`DiscretionaryPaid`).
/// 4. Else rank paid survivors that fit remaining spend, allowing the reserve
///    to be consumed so the floor is still met (`PremiumQualityFallback`).
pub fn prefer_route(
    policy: &PreferencePolicy,
    candidates: &[ScoreCandidate],
) -> PreferenceDecision {
    let mut reasons = Vec::new();
    let priors = policy.priors();

    let (meeting, rejected): (Vec<&ScoreCandidate>, Vec<&ScoreCandidate>) =
        candidates.iter().partition(|candidate| {
            candidate
                .risk_capability
                .satisfies_floor(policy.quality_floor.min_risk)
        });

    for candidate in &rejected {
        reasons.push(format!(
            "rejected {}: risk capability {} below floor {}",
            candidate.candidate_id,
            candidate.risk_capability.as_str(),
            policy.quality_floor.min_risk.as_str()
        ));
    }

    if meeting.is_empty() {
        reasons.push("no candidate meets the quality floor".into());
        return PreferenceDecision::NoneAvailable { reasons };
    }

    let free: Vec<ScoreCandidate> = meeting
        .iter()
        .filter(|candidate| is_free_candidate(candidate))
        .map(|candidate| (*candidate).clone())
        .collect();
    let paid: Vec<ScoreCandidate> = meeting
        .iter()
        .filter(|candidate| !is_free_candidate(candidate))
        .map(|candidate| (*candidate).clone())
        .collect();

    if !free.is_empty() {
        let ranked = rank_candidates(&free, &priors);
        let best = ranked.into_iter().next().expect("free set non-empty");
        reasons.push(format!(
            "free-first selected {} meeting floor {}",
            best.candidate_id,
            policy.quality_floor.min_risk.as_str()
        ));
        return PreferenceDecision::Selected {
            path: PreferencePath::FreeFirst,
            score: best,
            reasons,
        };
    }

    reasons.push("no free candidate meets the quality floor; considering paid routes".into());

    // Prefer paid that leaves the premium reserve intact.
    let ceiling = policy.discretionary_paid_ceiling();
    reasons.push(format!(
        "discretionary ceiling {ceiling} (reserve {})",
        policy.premium_reserve_pico_usd
    ));
    let discretionary: Vec<ScoreCandidate> = paid
        .iter()
        .filter(|candidate| paid_fits(candidate, ceiling, &mut reasons))
        .cloned()
        .collect();
    if let Some(best) = rank_candidates(&discretionary, &priors).into_iter().next() {
        reasons.push(format!(
            "discretionary paid selected {} above protected reserve",
            best.candidate_id
        ));
        return PreferenceDecision::Selected {
            path: PreferencePath::DiscretionaryPaid,
            score: best,
            reasons,
        };
    }

    // Quality fallback: allow spending into the premium reserve so the floor holds.
    reasons.push("discretionary paid exhausted; allowing premium reserve for quality floor".into());
    let quality_paid: Vec<ScoreCandidate> = paid
        .iter()
        .filter(|candidate| paid_fits(candidate, policy.remaining_spend_pico_usd, &mut reasons))
        .cloned()
        .collect();
    if !quality_paid.is_empty() {
        let ranked = rank_candidates(&quality_paid, &priors);
        let best = ranked.into_iter().next().expect("paid set non-empty");
        reasons.push(format!(
            "premium quality fallback selected {} (reserve may be used for floor)",
            best.candidate_id
        ));
        return PreferenceDecision::Selected {
            path: PreferencePath::PremiumQualityFallback,
            score: best,
            reasons,
        };
    }

    reasons.push("no affordable paid candidate remains".into());
    PreferenceDecision::NoneAvailable { reasons }
}

/// A free flag without an independently known zero cost is treated as paid.
fn is_free_candidate(candidate: &ScoreCandidate) -> bool {
    candidate.free && candidate.known_pico_usd == Some(0)
}

fn paid_fits(candidate: &ScoreCandidate, ceiling: u64, reasons: &mut Vec<String>) -> bool {
    let Some(cost) = candidate.known_pico_usd else {
        reasons.push(format!(
            "skip {}: unknown paid price",
            candidate.candidate_id
        ));
        return false;
    };
    if cost == 0 {
        reasons.push(format!(
            "skip {}: paid route cannot use zero known price",
            candidate.candidate_id
        ));
        return false;
    }
    if cost > ceiling {
        reasons.push(format!(
            "skip {}: cost {cost} exceeds ceiling {ceiling}",
            candidate.candidate_id
        ));
        return false;
    }
    true
}

/// Score a single candidate under the policy priors (test/helper).
pub fn score_under_policy(policy: &PreferencePolicy, candidate: &ScoreCandidate) -> CandidateScore {
    score_candidate(candidate, &policy.priors())
}
