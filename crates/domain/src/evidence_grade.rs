//! Evidence quality grader and deterministic alternative comparison matrix.
//!
//! [`assess_evidence_grades`] ranks each [`DecisionEvidence`] item by its
//! admissible class and completeness. A [`Confidence`] claim never admits as
//! proof, including [`Confidence::High`]. [`assess_comparison_matrix`] scores
//! alternatives on the fixed axes requirements, benchmarks, reproducibility,
//! risk, complexity, and cost. Empty evidence leaves a cell unsupported.
//! The same inputs always yield the same grades, matrix cells, and ranking.
//!
//! This does not run a model. Chair synthesis is
//! [`crate::assess_chair_synthesis`]. Material ADR persistence is
//! [`crate::ArchitectureDecision`]. The
//! record has no field for private reasoning.
//!
//! # Score scale
//!
//! Quality and cell scores use millionths. [`EVIDENCE_SCORE_SCALE`] (`1_000_000`)
//! is the ceiling. Ranking walks axes in [`MATRIX_AXES`] order, then
//! alternative id, so ties break deterministically.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AdmissibleEvidenceClass, Alternative, AlternativeId, Confidence, ConfidenceClaimId,
    CriterionDimension, DecisionEvidence, DecisionEvidenceId, DecisionId, EvidenceKind,
    SCORE_SCALE, SchemaVersion,
};

/// Millionths scale for evidence quality and matrix cells (unified with [`SCORE_SCALE`]).
pub const EVIDENCE_SCORE_SCALE: u64 = SCORE_SCALE;

/// Fixed comparison axes in ranking order.
pub const MATRIX_AXES: [MatrixAxis; 7] = [
    MatrixAxis::Requirements,
    MatrixAxis::Benchmarks,
    MatrixAxis::Reproducibility,
    MatrixAxis::Security,
    MatrixAxis::Risk,
    MatrixAxis::Complexity,
    MatrixAxis::Cost,
];

/// Fixed axes for the council comparison matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatrixAxis {
    Requirements,
    Benchmarks,
    Reproducibility,
    Security,
    Risk,
    Complexity,
    Cost,
}

impl MatrixAxis {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requirements => "requirements",
            Self::Benchmarks => "benchmarks",
            Self::Reproducibility => "reproducibility",
            Self::Security => "security",
            Self::Risk => "risk",
            Self::Complexity => "complexity",
            Self::Cost => "cost",
        }
    }
}

impl From<CriterionDimension> for MatrixAxis {
    fn from(dimension: CriterionDimension) -> Self {
        match dimension {
            CriterionDimension::Requirements => Self::Requirements,
            CriterionDimension::Benchmarks => Self::Benchmarks,
            CriterionDimension::Reproducibility => Self::Reproducibility,
            CriterionDimension::Security => Self::Security,
            CriterionDimension::Risk => Self::Risk,
            CriterionDimension::Complexity => Self::Complexity,
            CriterionDimension::Cost => Self::Cost,
        }
    }
}

impl From<MatrixAxis> for CriterionDimension {
    fn from(axis: MatrixAxis) -> Self {
        match axis {
            MatrixAxis::Requirements => Self::Requirements,
            MatrixAxis::Benchmarks => Self::Benchmarks,
            MatrixAxis::Reproducibility => Self::Reproducibility,
            MatrixAxis::Security => Self::Security,
            MatrixAxis::Risk => Self::Risk,
            MatrixAxis::Complexity => Self::Complexity,
            MatrixAxis::Cost => Self::Cost,
        }
    }
}

impl fmt::Display for MatrixAxis {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Ordered evidence quality tier. Higher ordinal is stronger citation quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceQualityTier {
    /// A confidence label with no admissible citation. Not proof.
    ConfidenceOnly,
    /// Benchmark name without an artifact digest.
    BenchmarkNamed,
    /// Primary source locator and observation time.
    PrimarySource,
    /// Commit or version pin.
    CommitOrVersion,
    /// Inclusive quoted excerpt.
    QuotedExcerpt,
    /// Exact retained artifact digest.
    ArtifactDigest,
    /// Benchmark backed by an artifact digest.
    BenchmarkWithArtifact,
}

impl EvidenceQualityTier {
    /// True only for tiers that cite an admissible evidence class.
    pub fn admits_as_proof(self) -> bool {
        !matches!(self, Self::ConfidenceOnly)
    }

    /// Millionths score for this tier. Stable across calls.
    pub fn score(self) -> u64 {
        match self {
            Self::ConfidenceOnly => 0,
            Self::BenchmarkNamed => 200_000,
            Self::PrimarySource => 400_000,
            Self::CommitOrVersion => 550_000,
            Self::QuotedExcerpt => 700_000,
            Self::ArtifactDigest => 850_000,
            Self::BenchmarkWithArtifact => 1_000_000,
        }
    }
}

/// A confidence statement offered as if it were evidence. It is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfidenceClaim {
    pub id: ConfidenceClaimId,
    pub alternative_id: Option<AlternativeId>,
    pub confidence: Confidence,
    pub statement: String,
}

/// One alternative's declared score on one axis, with cited evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixCellInput {
    pub alternative_id: AlternativeId,
    pub axis: MatrixAxis,
    pub evidence_ids: Vec<DecisionEvidenceId>,
    /// Declared millionths score. Capped at [`EVIDENCE_SCORE_SCALE`].
    pub score: u64,
}

/// Input to the grader and comparison matrix.
///
/// There is no field for private reasoning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGradeRound {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    pub evidence: Vec<DecisionEvidence>,
    pub confidence_claims: Vec<ConfidenceClaim>,
    pub alternatives: Vec<Alternative>,
    pub cells: Vec<MatrixCellInput>,
}

/// Graded citation. Rank and score follow [`EvidenceQualityTier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GradedEvidence {
    pub id: DecisionEvidenceId,
    pub class: AdmissibleEvidenceClass,
    pub tier: EvidenceQualityTier,
    pub quality_score: u64,
    pub claim: String,
}

/// Confidence claim that was refused as proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GradedConfidence {
    pub id: ConfidenceClaimId,
    pub alternative_id: Option<AlternativeId>,
    pub confidence: Confidence,
    pub statement: String,
    pub tier: EvidenceQualityTier,
    pub quality_score: u64,
    /// Always false. Confidence is not proof.
    pub admits_as_proof: bool,
}

/// One matrix cell after grading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatrixCell {
    pub alternative_id: AlternativeId,
    pub axis: MatrixAxis,
    pub evidence_ids: Vec<DecisionEvidenceId>,
    pub declared_score: u64,
    /// Best cited evidence quality, or zero when unsupported.
    pub evidence_quality: u64,
    /// `min(declared_score, evidence_quality)` when supported; otherwise zero.
    pub effective_score: u64,
    /// False when the cell cites no evidence that admits as proof.
    pub supports_comparison: bool,
}

/// Deterministic alternative order after walking [`MATRIX_AXES`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlternativeRanking {
    pub alternative_id: AlternativeId,
    pub name: String,
    /// Effective scores in [`MATRIX_AXES`] order.
    pub axis_scores: Vec<u64>,
    pub rank: u32,
}

/// Graded evidence, refused confidence claims, matrix cells, and ranking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGradeReport {
    pub schema_version: SchemaVersion,
    pub decision_id: DecisionId,
    /// Citations ordered by descending quality, then evidence id.
    pub ranked_evidence: Vec<GradedEvidence>,
    pub confidence_claims: Vec<GradedConfidence>,
    pub cells: Vec<MatrixCell>,
    pub ranking: Vec<AlternativeRanking>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum EvidenceGradeError {
    #[error("unsupported evidence grade schema {0:?}")]
    UnsupportedSchema(SchemaVersion),
    #[error("evidence grade has no alternatives")]
    NoAlternatives,
    #[error("alternative {0} is listed more than once")]
    DuplicateAlternative(AlternativeId),
    #[error("alternative {0} has a blank name")]
    BlankAlternativeName(AlternativeId),
    #[error("alternative {0} has a blank summary")]
    BlankAlternativeSummary(AlternativeId),
    #[error("evidence {0} is listed more than once")]
    DuplicateEvidence(DecisionEvidenceId),
    #[error("evidence {0} has a blank claim")]
    BlankEvidenceClaim(DecisionEvidenceId),
    #[error("confidence claim {0} is listed more than once")]
    DuplicateConfidenceClaim(ConfidenceClaimId),
    #[error("confidence claim {0} is blank")]
    BlankConfidenceClaim(ConfidenceClaimId),
    #[error("confidence claim {claim} names unknown alternative {alternative}")]
    UnknownConfidenceAlternative {
        claim: ConfidenceClaimId,
        alternative: AlternativeId,
    },
    #[error("matrix cell for alternative {alternative} on {axis} is listed more than once")]
    DuplicateCell {
        alternative: AlternativeId,
        axis: MatrixAxis,
    },
    #[error("matrix cell names unknown alternative {0}")]
    UnknownCellAlternative(AlternativeId),
    #[error("matrix cell score {score} exceeds scale {scale}")]
    ScoreOutOfRange { score: u64, scale: u64 },
    #[error(
        "matrix cell for alternative {alternative} on {axis} cites unknown evidence {evidence}"
    )]
    UnknownCellEvidence {
        alternative: AlternativeId,
        axis: MatrixAxis,
        evidence: DecisionEvidenceId,
    },
    #[error("matrix cell for alternative {alternative} on {axis} repeats evidence {evidence}")]
    DuplicateCellEvidence {
        alternative: AlternativeId,
        axis: MatrixAxis,
        evidence: DecisionEvidenceId,
    },
}

/// Grade citations, refuse confidence-as-proof, and build the comparison matrix.
pub fn assess_evidence_grades(
    round: &EvidenceGradeRound,
) -> Result<EvidenceGradeReport, EvidenceGradeError> {
    if round.schema_version != SchemaVersion::V1 {
        return Err(EvidenceGradeError::UnsupportedSchema(round.schema_version));
    }
    let prepared = prepare(round)?;
    let ranked_evidence = rank_evidence(&prepared.evidence);
    let confidence_claims = grade_confidence(&prepared.confidence_claims);
    let cells = build_cells(&prepared, &ranked_evidence);
    let ranking = rank_alternatives(&prepared.alternatives, &cells);

    Ok(EvidenceGradeReport {
        schema_version: SchemaVersion::V1,
        decision_id: prepared.decision_id,
        ranked_evidence,
        confidence_claims,
        cells,
        ranking,
    })
}

/// Convenience alias used by later council tasks.
pub fn assess_comparison_matrix(
    round: &EvidenceGradeRound,
) -> Result<EvidenceGradeReport, EvidenceGradeError> {
    assess_evidence_grades(round)
}

struct PreparedRound {
    decision_id: DecisionId,
    evidence: Vec<DecisionEvidence>,
    confidence_claims: Vec<ConfidenceClaim>,
    alternatives: Vec<Alternative>,
    cells: Vec<MatrixCellInput>,
}

fn prepare(round: &EvidenceGradeRound) -> Result<PreparedRound, EvidenceGradeError> {
    if round.alternatives.is_empty() {
        return Err(EvidenceGradeError::NoAlternatives);
    }
    let mut alternatives = Vec::with_capacity(round.alternatives.len());
    let mut alternative_ids = BTreeSet::new();
    for item in &round.alternatives {
        if !alternative_ids.insert(item.id) {
            return Err(EvidenceGradeError::DuplicateAlternative(item.id));
        }
        if blank(&item.name) {
            return Err(EvidenceGradeError::BlankAlternativeName(item.id));
        }
        if blank(&item.summary) {
            return Err(EvidenceGradeError::BlankAlternativeSummary(item.id));
        }
        alternatives.push(Alternative {
            id: item.id,
            name: item.name.trim().to_owned(),
            summary: item.summary.trim().to_owned(),
        });
    }

    let mut evidence = Vec::with_capacity(round.evidence.len());
    let mut evidence_ids = BTreeSet::new();
    for item in &round.evidence {
        if !evidence_ids.insert(item.id) {
            return Err(EvidenceGradeError::DuplicateEvidence(item.id));
        }
        if blank(&item.claim) {
            return Err(EvidenceGradeError::BlankEvidenceClaim(item.id));
        }
        evidence.push(DecisionEvidence {
            id: item.id,
            source: item.source.clone(),
            claim: item.claim.trim().to_owned(),
        });
    }

    let mut confidence_claims = Vec::with_capacity(round.confidence_claims.len());
    let mut claim_ids = BTreeSet::new();
    for item in &round.confidence_claims {
        if !claim_ids.insert(item.id) {
            return Err(EvidenceGradeError::DuplicateConfidenceClaim(item.id));
        }
        if blank(&item.statement) {
            return Err(EvidenceGradeError::BlankConfidenceClaim(item.id));
        }
        if let Some(alternative_id) = item.alternative_id
            && !alternative_ids.contains(&alternative_id)
        {
            return Err(EvidenceGradeError::UnknownConfidenceAlternative {
                claim: item.id,
                alternative: alternative_id,
            });
        }
        confidence_claims.push(ConfidenceClaim {
            id: item.id,
            alternative_id: item.alternative_id,
            confidence: item.confidence,
            statement: item.statement.trim().to_owned(),
        });
    }

    let mut cells = Vec::with_capacity(round.cells.len());
    let mut cell_keys = BTreeSet::new();
    for cell in &round.cells {
        if !alternative_ids.contains(&cell.alternative_id) {
            return Err(EvidenceGradeError::UnknownCellAlternative(
                cell.alternative_id,
            ));
        }
        if !cell_keys.insert((cell.alternative_id, cell.axis)) {
            return Err(EvidenceGradeError::DuplicateCell {
                alternative: cell.alternative_id,
                axis: cell.axis,
            });
        }
        if cell.score > EVIDENCE_SCORE_SCALE {
            return Err(EvidenceGradeError::ScoreOutOfRange {
                score: cell.score,
                scale: EVIDENCE_SCORE_SCALE,
            });
        }
        let mut seen = BTreeSet::new();
        for evidence_id in &cell.evidence_ids {
            if !evidence_ids.contains(evidence_id) {
                return Err(EvidenceGradeError::UnknownCellEvidence {
                    alternative: cell.alternative_id,
                    axis: cell.axis,
                    evidence: *evidence_id,
                });
            }
            if !seen.insert(*evidence_id) {
                return Err(EvidenceGradeError::DuplicateCellEvidence {
                    alternative: cell.alternative_id,
                    axis: cell.axis,
                    evidence: *evidence_id,
                });
            }
        }
        cells.push(MatrixCellInput {
            alternative_id: cell.alternative_id,
            axis: cell.axis,
            evidence_ids: cell.evidence_ids.clone(),
            score: cell.score,
        });
    }

    Ok(PreparedRound {
        decision_id: round.decision_id,
        evidence,
        confidence_claims,
        alternatives,
        cells,
    })
}

fn rank_evidence(evidence: &[DecisionEvidence]) -> Vec<GradedEvidence> {
    let mut graded: Vec<GradedEvidence> = evidence
        .iter()
        .map(|item| {
            let tier = tier_for(&item.source);
            GradedEvidence {
                id: item.id,
                class: item.source.class(),
                tier,
                quality_score: tier.score(),
                claim: item.claim.clone(),
            }
        })
        .collect();
    graded.sort_by(|left, right| {
        right
            .quality_score
            .cmp(&left.quality_score)
            .then_with(|| left.id.cmp(&right.id))
    });
    graded
}

fn grade_confidence(claims: &[ConfidenceClaim]) -> Vec<GradedConfidence> {
    claims
        .iter()
        .map(|item| GradedConfidence {
            id: item.id,
            alternative_id: item.alternative_id,
            confidence: item.confidence,
            statement: item.statement.clone(),
            tier: EvidenceQualityTier::ConfidenceOnly,
            quality_score: EvidenceQualityTier::ConfidenceOnly.score(),
            admits_as_proof: false,
        })
        .collect()
}

fn build_cells(prepared: &PreparedRound, ranked: &[GradedEvidence]) -> Vec<MatrixCell> {
    let grades: BTreeMap<DecisionEvidenceId, &GradedEvidence> =
        ranked.iter().map(|item| (item.id, item)).collect();
    let mut cells = Vec::with_capacity(prepared.alternatives.len() * MATRIX_AXES.len());

    for alternative in &prepared.alternatives {
        for axis in MATRIX_AXES {
            let input = prepared
                .cells
                .iter()
                .find(|cell| cell.alternative_id == alternative.id && cell.axis == axis);
            let cell = match input {
                None => MatrixCell {
                    alternative_id: alternative.id,
                    axis,
                    evidence_ids: Vec::new(),
                    declared_score: 0,
                    evidence_quality: 0,
                    effective_score: 0,
                    supports_comparison: false,
                },
                Some(input) => {
                    let mut evidence_quality = 0u64;
                    let mut supports = false;
                    for evidence_id in &input.evidence_ids {
                        let grade = grades.get(evidence_id).expect("prepared evidence");
                        if grade.tier.admits_as_proof() {
                            supports = true;
                            evidence_quality = evidence_quality.max(grade.quality_score);
                        }
                    }
                    let effective_score = if supports {
                        input.score.min(evidence_quality)
                    } else {
                        0
                    };
                    MatrixCell {
                        alternative_id: alternative.id,
                        axis,
                        evidence_ids: input.evidence_ids.clone(),
                        declared_score: input.score,
                        evidence_quality,
                        effective_score,
                        supports_comparison: supports,
                    }
                }
            };
            cells.push(cell);
        }
    }

    cells
}

fn rank_alternatives(
    alternatives: &[Alternative],
    cells: &[MatrixCell],
) -> Vec<AlternativeRanking> {
    let mut rankings: Vec<AlternativeRanking> = alternatives
        .iter()
        .map(|alternative| {
            let axis_scores = MATRIX_AXES
                .iter()
                .map(|axis| {
                    cells
                        .iter()
                        .find(|cell| cell.alternative_id == alternative.id && cell.axis == *axis)
                        .map(|cell| cell.effective_score)
                        .unwrap_or(0)
                })
                .collect();
            AlternativeRanking {
                alternative_id: alternative.id,
                name: alternative.name.clone(),
                axis_scores,
                rank: 0,
            }
        })
        .collect();

    rankings.sort_by(|left, right| {
        for (left_score, right_score) in left.axis_scores.iter().zip(right.axis_scores.iter()) {
            match right_score.cmp(left_score) {
                std::cmp::Ordering::Equal => {}
                other => return other,
            }
        }
        left.alternative_id.cmp(&right.alternative_id)
    });

    for (index, item) in rankings.iter_mut().enumerate() {
        item.rank = u32::try_from(index + 1).unwrap_or(u32::MAX);
    }
    rankings
}

fn tier_for(source: &EvidenceKind) -> EvidenceQualityTier {
    match source {
        EvidenceKind::Benchmark {
            artifact: Some(_), ..
        } => EvidenceQualityTier::BenchmarkWithArtifact,
        EvidenceKind::Benchmark { artifact: None, .. } => EvidenceQualityTier::BenchmarkNamed,
        EvidenceKind::PrimarySource { .. } => EvidenceQualityTier::PrimarySource,
        EvidenceKind::CommitOrVersion { .. } => EvidenceQualityTier::CommitOrVersion,
        EvidenceKind::QuotedExcerpt { .. } => EvidenceQualityTier::QuotedExcerpt,
        EvidenceKind::ArtifactDigest { .. } => EvidenceQualityTier::ArtifactDigest,
    }
}

fn blank(value: &str) -> bool {
    value.trim().is_empty()
}

#[cfg(test)]
mod tests {
    use super::{EvidenceQualityTier, MATRIX_AXES, MatrixAxis};

    #[test]
    fn tiers_and_axes_are_totally_ordered() {
        assert!(EvidenceQualityTier::ConfidenceOnly < EvidenceQualityTier::BenchmarkNamed);
        assert!(EvidenceQualityTier::PrimarySource < EvidenceQualityTier::ArtifactDigest);
        assert!(!EvidenceQualityTier::ConfidenceOnly.admits_as_proof());
        assert!(EvidenceQualityTier::ArtifactDigest.admits_as_proof());
        assert_eq!(MATRIX_AXES[0], MatrixAxis::Requirements);
        assert_eq!(MATRIX_AXES[6], MatrixAxis::Cost);
        assert_eq!(MATRIX_AXES.len(), 7);
        assert_eq!(
            MatrixAxis::from(crate::CriterionDimension::Security),
            MatrixAxis::Security
        );
        assert_eq!(
            crate::CriterionDimension::from(MatrixAxis::Benchmarks),
            crate::CriterionDimension::Benchmarks
        );
    }
}
