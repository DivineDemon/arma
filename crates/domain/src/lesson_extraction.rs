//! Lesson extraction role (P19.07).
//!
//! [`extract_lessons`] turns observed outcomes and corrections — proposals
//! with harness attribution, body classification, consent, and lesson heads —
//! into concise, evidence-linked reusable patterns, project conventions, and
//! user preferences.
//!
//! The boundary judge first admits only proposals that carry a complete,
//! redacted, consented, version-linked payload and enough channel authority
//! for their learnable field. A proposal without that evidence is
//! hallucinated and never becomes a lesson.
//!
//! The extraction then fails closed unless every admitted lesson:
//!
//! - was recorded at or before the snapshot instant (not stale);
//! - preserves the protected snapshot objective when the field is a lesson
//!   statement (a statement that does not carry the protected objective is
//!   treated as claiming a new objective);
//! - is the first lesson for its `(field, scope)` key, with later lessons
//!   rejected as redundant (identical retained body) or contradictory
//!   (different retained body).
//!
//! Input structs use `serde` with `deny_unknown_fields`; validation is
//! fail-closed; arithmetic is checked; ordering is deterministic.

use serde::{Deserialize, Serialize};

use crate::{
    AdmittedLesson, AttributedProposal, BodyClassification, ConsentRecord, LearnableField,
    LearningBoundaryError, LearningBoundaryReport, LearningBoundaryRequest, LessonHead,
    LessonScope, ProtectedSnapshot, SchemaVersion, UtcTimestamp, judge_learning_boundary,
};

/// Reasons an extraction may fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum LessonRejectionReason {
    Hallucinated,
    Redundant,
    Stale,
    Contradictory,
    MissingSource,
    ScopeMismatch,
    ProvenanceMismatch,
    VersionMismatch,
    BlankSubject,
    BlankBody,
    UnknownField,
    NewObjective,
}

impl LessonRejectionReason {
    pub const ALL: [Self; 12] = [
        Self::Hallucinated,
        Self::Redundant,
        Self::Stale,
        Self::Contradictory,
        Self::MissingSource,
        Self::ScopeMismatch,
        Self::ProvenanceMismatch,
        Self::VersionMismatch,
        Self::BlankSubject,
        Self::BlankBody,
        Self::UnknownField,
        Self::NewObjective,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hallucinated => "hallucinated",
            Self::Redundant => "redundant",
            Self::Stale => "stale",
            Self::Contradictory => "contradictory",
            Self::MissingSource => "missing_source",
            Self::ScopeMismatch => "scope_mismatch",
            Self::ProvenanceMismatch => "provenance_mismatch",
            Self::VersionMismatch => "version_mismatch",
            Self::BlankSubject => "blank_subject",
            Self::BlankBody => "blank_body",
            Self::UnknownField => "unknown_field",
            Self::NewObjective => "new_objective",
        }
    }

    /// Whether this reason can apply to the field of a lesson.
    pub fn applies(field: &LearnableField) -> bool {
        // `NewObjective` only applies to lesson statements; every other
        // reason applies to any learnable field.
        match Self::NewObjective {
            Self::NewObjective => matches!(field, LearnableField::LessonStatement),
            _ => true,
        }
    }
}

/// Request containing observed outcomes/corrections and context.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LessonExtractionRequest {
    pub schema_version: SchemaVersion,
    pub as_of: UtcTimestamp,
    pub protected: ProtectedSnapshot,
    pub proposals: Vec<AttributedProposal>,
    pub classifications: Vec<BodyClassification>,
    pub consents: Vec<ConsentRecord>,
    pub heads: Vec<LessonHead>,
}

/// Main entry point: derive every lesson from the recorded roots/attempts/rows.
pub fn extract_lessons(
    request: &LessonExtractionRequest,
) -> Result<Vec<AdmittedLesson>, LessonRejectionReason> {
    validate_request(request)?;
    let boundary_request = LearningBoundaryRequest {
        schema_version: request.schema_version,
        as_of: request.as_of,
        protected: request.protected.clone(),
        proposals: request.proposals.clone(),
        classifications: request.classifications.clone(),
        consents: request.consents.clone(),
        heads: request.heads.clone(),
    };
    let report = judge_learning_boundary(&boundary_request).map_err(rejection_reason)?;
    if report.protected != request.protected {
        return Err(LessonRejectionReason::ProvenanceMismatch);
    }
    extract_admitted_lessons(&report, &request.protected, request.as_of)
}

fn validate_request(request: &LessonExtractionRequest) -> Result<(), LessonRejectionReason> {
    if request.schema_version != SchemaVersion::V1 {
        return Err(LessonRejectionReason::UnknownField);
    }
    if request.as_of == UtcTimestamp::from_unix_millis(0) {
        return Err(LessonRejectionReason::MissingSource);
    }
    Ok(())
}

fn rejection_reason(error: LearningBoundaryError) -> LessonRejectionReason {
    match error {
        LearningBoundaryError::UnsupportedSchema(_) => LessonRejectionReason::UnknownField,
        LearningBoundaryError::BlankProposalId => LessonRejectionReason::BlankSubject,
        LearningBoundaryError::DuplicateProposal(_) => LessonRejectionReason::MissingSource,
        LearningBoundaryError::DuplicateSubject(_) => LessonRejectionReason::MissingSource,
        LearningBoundaryError::InconsistentHead(_) => LessonRejectionReason::VersionMismatch,
        LearningBoundaryError::DuplicateClassification(_) => LessonRejectionReason::MissingSource,
        LearningBoundaryError::UnknownClassification(_) => LessonRejectionReason::MissingSource,
        LearningBoundaryError::BlankConsentSubject => LessonRejectionReason::MissingSource,
        LearningBoundaryError::BlankHeadSubject => LessonRejectionReason::MissingSource,
        LearningBoundaryError::DuplicateHead(_) => LessonRejectionReason::VersionMismatch,
    }
}

/// Derive the admitted lessons, failing closed on stale evidence,
/// lesson statements that claim a new objective, and duplicates or
/// contradictions for the same `(field, scope)` key.
fn extract_admitted_lessons(
    report: &LearningBoundaryReport,
    protected: &ProtectedSnapshot,
    as_of: UtcTimestamp,
) -> Result<Vec<AdmittedLesson>, LessonRejectionReason> {
    // Deterministic order regardless of the input order.
    let mut candidates: Vec<AdmittedLesson> = report.admitted.clone();
    candidates.sort_by(|left, right| left.id.cmp(&right.id));
    let mut seen: Vec<((LearnableField, LessonScope), AdmittedLesson)> = Vec::new();
    let mut lessons: Vec<AdmittedLesson> = Vec::new();
    for lesson in candidates {
        if lesson.provenance.recorded_at > as_of {
            // Stale: the evidence was recorded after the snapshot instant.
            return Err(LessonRejectionReason::Stale);
        }
        if lesson.field == LearnableField::LessonStatement
            && !preserves_objective(protected, &lesson)
        {
            // The lesson statement claims a new objective without
            // preserving the protected snapshot.
            return Err(LessonRejectionReason::NewObjective);
        }
        let key = (lesson.field, lesson.scope);
        if let Some((_, earlier)) = seen.iter().find(|(candidate, _)| *candidate == key) {
            // First lesson in id order wins; later lessons for the same
            // (field, scope) are redundant when identical and
            // contradictory when they disagree.
            if earlier.retained == lesson.retained {
                return Err(LessonRejectionReason::Redundant);
            }
            return Err(LessonRejectionReason::Contradictory);
        }
        seen.push((key, lesson.clone()));
        lessons.push(lesson);
    }
    Ok(lessons)
}

fn preserves_objective(protected: &ProtectedSnapshot, lesson: &AdmittedLesson) -> bool {
    let objective = protected.objective.trim();
    if objective.is_empty() {
        return true;
    }
    lesson.retained.contains(objective)
}
