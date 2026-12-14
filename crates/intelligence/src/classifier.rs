//! Deterministic task classifier. Local signals only; no model calls.
//!
//! Consumes an optional [`PreflightReport`](crate::PreflightReport) instead of
//! replacing preflight. Complexity describes the shape of the work. Repo size
//! and churn stay on risk. [`ClassifyDisposition::Assessed`] means the profile
//! is trustworthy. It is not a fast path.
//!
//! Uncertainty policy, applied in order:
//! - Conflicting signals escalate as [`ProfileGap::ConflictingSignals`].
//! - A missing preflight report escalates as [`ProfileGap::MissingSignals`].
//!   An empty repo is not invented, so risk cannot come out low.
//! - An unknown task type needs planning ([`ProfileGap::UnknownTaskType`]).
//! - High ambiguity needs planning ([`ProfileGap::HighAmbiguity`]).
//! - Any other low-confidence reading escalates as [`ProfileGap::LowConfidence`].
//!
//! Escalated profiles never use [`RiskLevel::Low`] or [`Complexity::Trivial`].
//! Conflict floors risk at [`RiskLevel::High`] when no stronger signal exists.

use arma_domain::Confidence;
use serde::{Deserialize, Serialize};

use crate::{
    PreflightReport, PreflightRoute, RiskKind, TaskCategory,
    preflight::{ObjectiveReading, objective_reading},
};

/// Objective plus the optional preflight report the classifier consumes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifyInput {
    pub objective: String,
    /// Local category, risk, areas, and prerequisites. Absent means those
    /// signals were not assessed.
    #[serde(default)]
    pub preflight: Option<PreflightReport>,
}

/// Shape of the work. [`Complexity::Unassessed`] is not a stand-in for trivial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Complexity {
    Trivial,
    Moderate,
    High,
    Unassessed,
}

impl Complexity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trivial => "trivial",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Unassessed => "unassessed",
        }
    }
}

/// Harm and blast radius. [`RiskLevel::Unassessed`] is not low risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Elevated,
    High,
    Critical,
    Unassessed,
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Critical => "critical",
            Self::Unassessed => "unassessed",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Elevated => 1,
            Self::High => 2,
            Self::Critical => 3,
            Self::Unassessed => 4,
        }
    }

    fn higher(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    /// Whether this capability rating meets a routing quality/risk floor.
    ///
    /// An [`Self::Unassessed`] floor imposes no requirement. An unassessed
    /// capability never satisfies a concrete floor.
    pub fn satisfies_floor(self, floor: Self) -> bool {
        match floor {
            Self::Unassessed => true,
            floor => match self {
                Self::Unassessed => false,
                capability => capability.rank() >= floor.rank(),
            },
        }
    }
}

/// How specifically the objective names the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ambiguity {
    Clear,
    Partial,
    High,
    Conflicting,
}

impl Ambiguity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Partial => "partial",
            Self::High => "high",
            Self::Conflicting => "conflicting",
        }
    }
}

/// Classifier task type. Migration and architecture refine preflight's category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskType {
    Mechanical,
    Docs,
    Test,
    Feature,
    Refactor,
    Migration,
    Architecture,
    Unknown,
}

impl TaskType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mechanical => "mechanical",
            Self::Docs => "docs",
            Self::Test => "test",
            Self::Feature => "feature",
            Self::Refactor => "refactor",
            Self::Migration => "migration",
            Self::Architecture => "architecture",
            Self::Unknown => "unknown",
        }
    }

    fn from_category(category: TaskCategory) -> Self {
        match category {
            TaskCategory::Mechanical => Self::Mechanical,
            TaskCategory::Docs => Self::Docs,
            TaskCategory::Test => Self::Test,
            TaskCategory::Feature => Self::Feature,
            TaskCategory::Refactor => Self::Refactor,
            TaskCategory::Unknown => Self::Unknown,
        }
    }

    fn is_narrow(self) -> bool {
        matches!(self, Self::Mechanical | Self::Docs | Self::Test)
    }
}

/// Why the profile cannot be treated as assessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileGap {
    MissingSignals,
    ConflictingSignals,
    UnknownTaskType,
    HighAmbiguity,
    LowConfidence,
}

impl ProfileGap {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingSignals => "missing_signals",
            Self::ConflictingSignals => "conflicting_signals",
            Self::UnknownTaskType => "unknown_task_type",
            Self::HighAmbiguity => "high_ambiguity",
            Self::LowConfidence => "low_confidence",
        }
    }
}

/// What the classifier asks the caller to do with the profile.
///
/// [`ClassifyDisposition::Assessed`] is a confident reading, including a
/// confident high-risk reading. [`ClassifyDisposition::NeedsPlanning`] and
/// [`ClassifyDisposition::Escalate`] are the uncertainty outcomes. Neither
/// assigns low risk or trivial complexity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ClassifyDisposition {
    Assessed,
    NeedsPlanning { reason: ProfileGap },
    Escalate { reason: ProfileGap },
}

impl ClassifyDisposition {
    pub fn gap(self) -> Option<ProfileGap> {
        match self {
            Self::Assessed => None,
            Self::NeedsPlanning { reason } | Self::Escalate { reason } => Some(reason),
        }
    }

    pub fn is_assessed(self) -> bool {
        matches!(self, Self::Assessed)
    }
}

/// A dependency the profile derived from preflight or the objective.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileDependency {
    pub kind: DependencyKind,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    Prerequisite,
    AffectedArea,
    Skill,
    Ordering,
    Unresolved,
}

impl DependencyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prerequisite => "prerequisite",
            Self::AffectedArea => "affected_area",
            Self::Skill => "skill",
            Self::Ordering => "ordering",
            Self::Unresolved => "unresolved",
        }
    }
}

/// Whether the work can be split, and how.
///
/// [`DecompositionPotential::Unclear`] is used whenever the profile is not
/// assessed, so a missing reading is not treated as one atomic step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecompositionPotential {
    Atomic,
    Sequential,
    Parallel,
    Unclear,
}

impl DecompositionPotential {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Atomic => "atomic",
            Self::Sequential => "sequential",
            Self::Parallel => "parallel",
            Self::Unclear => "unclear",
        }
    }
}

/// How much the signals disagree or fall short.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Uncertainty {
    Low,
    Moderate,
    High,
    Conflicting,
}

impl Uncertainty {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Conflicting => "conflicting",
        }
    }
}

/// Classified reading of one objective.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskProfile {
    pub complexity: Complexity,
    pub risk: RiskLevel,
    pub ambiguity: Ambiguity,
    pub task_type: TaskType,
    pub dependencies: Vec<ProfileDependency>,
    pub decomposition: DecompositionPotential,
    pub confidence: Confidence,
    pub uncertainty: Uncertainty,
    pub disposition: ClassifyDisposition,
    /// Stable reasons, in decision order.
    pub reasons: Vec<String>,
}

impl TaskProfile {
    /// Planning or escalation. An assessed profile is not a fast path.
    pub fn is_escalated(&self) -> bool {
        !self.disposition.is_assessed()
    }

    /// Escalated readings stay off the low-risk and trivial bands.
    /// Assessed readings are not low-confidence, unknown, or unassessed.
    pub fn respects_uncertainty_policy(&self) -> bool {
        if self.is_escalated() {
            return self.risk != RiskLevel::Low
                && self.complexity != Complexity::Trivial
                && self.confidence == Confidence::Low
                && self.decomposition == DecompositionPotential::Unclear;
        }
        self.confidence != Confidence::Low
            && self.uncertainty != Uncertainty::High
            && self.uncertainty != Uncertainty::Conflicting
            && self.ambiguity != Ambiguity::High
            && self.ambiguity != Ambiguity::Conflicting
            && self.task_type != TaskType::Unknown
            && self.risk != RiskLevel::Unassessed
            && self.complexity != Complexity::Unassessed
    }
}

const HEDGES: &[&str] = &[
    "maybe",
    "might",
    "not sure",
    "unsure",
    "unclear",
    "somehow",
    "figure out",
    "whatever",
    "tbd",
    "as needed",
    "if possible",
    "make it better",
    "improve it",
    "something",
    "do the thing",
    "fix it",
    "hand-wavy",
    "handwave",
];

const MIGRATION: &[&str] = &[
    "migration",
    "migrate",
    "cutover",
    "cut over",
    "schema change",
];

const ARCHITECTURE: &[&str] = &["architecture", "redesign", "rewrite the", "system design"];

/// Classify `input.objective` using preflight when it was supplied.
pub fn classify_task(input: &ClassifyInput) -> TaskProfile {
    let objective = input.objective.to_lowercase();
    let reading = objective_reading(&input.objective);
    let report = input.preflight.as_ref();
    let structural = structural_type(&objective);
    let category = report
        .map(|item| item.task_category)
        .unwrap_or(reading.category);
    let base_type = TaskType::from_category(category);
    let task_type = structural.unwrap_or(base_type);
    let risks: &[crate::RiskSignal] = match report {
        Some(item) => &item.risk_signals,
        None => &reading.risks,
    };
    let conflict = signals_conflict(report, &reading, base_type, structural.is_some());
    let unspecified =
        report.is_some_and(|item| item.affected_areas.iter().all(|area| area == "unspecified"));
    let ambiguity = ambiguity(&objective, unspecified, conflict, task_type);
    let mut gap = decide_gap(report.is_some(), conflict, task_type, ambiguity);
    let confidence = if gap.is_some() {
        Confidence::Low
    } else if ambiguity == Ambiguity::Partial {
        Confidence::Medium
    } else {
        Confidence::High
    };
    if gap.is_none() && confidence == Confidence::Low {
        gap = Some(ProfileGap::LowConfidence);
    }
    let assessed = gap.is_none();
    let disposition = disposition_from(gap);
    let mut risk = assign_risk(risks, conflict, assessed);
    let areas = scoped_areas(report);
    let mut complexity = assign_complexity(task_type, areas, assessed);
    let decomposition = if assessed {
        decomposition(task_type, areas, &objective)
    } else {
        DecompositionPotential::Unclear
    };
    if !assessed {
        if risk == RiskLevel::Low {
            risk = RiskLevel::Unassessed;
        }
        if complexity == Complexity::Trivial {
            complexity = Complexity::Unassessed;
        }
    }
    let uncertainty = uncertainty(conflict, confidence);
    let dependencies = dependencies(input, report, &objective);
    let reasons = reasons(
        task_type,
        base_type,
        structural,
        risks,
        conflict,
        disposition,
    );
    let profile = TaskProfile {
        complexity,
        risk,
        ambiguity,
        task_type,
        dependencies,
        decomposition,
        confidence,
        uncertainty,
        disposition,
        reasons,
    };
    debug_assert!(
        profile.respects_uncertainty_policy(),
        "classifier emitted a profile that breaks the uncertainty policy: {profile:?}"
    );
    profile
}

fn structural_type(objective: &str) -> Option<TaskType> {
    let migration = contains_any(objective, MIGRATION);
    let architecture = contains_any(objective, ARCHITECTURE);
    if migration {
        Some(TaskType::Migration)
    } else if architecture {
        Some(TaskType::Architecture)
    } else {
        None
    }
}

fn signals_conflict(
    report: Option<&PreflightReport>,
    reading: &ObjectiveReading,
    base_type: TaskType,
    structural: bool,
) -> bool {
    if structural && base_type.is_narrow() {
        return true;
    }
    let Some(report) = report else {
        return false;
    };
    if report.task_category != reading.category
        && report.task_category != TaskCategory::Unknown
        && reading.category != TaskCategory::Unknown
    {
        return true;
    }
    matches!(
        &report.route,
        PreflightRoute::FastPath
            if !report.risk_signals.is_empty() || report.task_category == TaskCategory::Unknown
    )
}

fn ambiguity(objective: &str, unspecified: bool, conflict: bool, task_type: TaskType) -> Ambiguity {
    if conflict {
        return Ambiguity::Conflicting;
    }
    let mut markers = HEDGES
        .iter()
        .filter(|hedge| objective.contains(*hedge))
        .count();
    if objective.contains('?') {
        markers += 1;
    }
    if unspecified {
        markers += 1;
    }
    if markers >= 2 || (markers >= 1 && task_type == TaskType::Unknown) {
        Ambiguity::High
    } else if markers == 1 || task_type == TaskType::Unknown {
        Ambiguity::Partial
    } else {
        Ambiguity::Clear
    }
}

fn decide_gap(
    has_preflight: bool,
    conflict: bool,
    task_type: TaskType,
    ambiguity: Ambiguity,
) -> Option<ProfileGap> {
    if conflict {
        Some(ProfileGap::ConflictingSignals)
    } else if !has_preflight {
        Some(ProfileGap::MissingSignals)
    } else if task_type == TaskType::Unknown {
        Some(ProfileGap::UnknownTaskType)
    } else if matches!(ambiguity, Ambiguity::High | Ambiguity::Conflicting) {
        Some(ProfileGap::HighAmbiguity)
    } else {
        None
    }
}

fn disposition_from(gap: Option<ProfileGap>) -> ClassifyDisposition {
    match gap {
        None => ClassifyDisposition::Assessed,
        Some(reason @ (ProfileGap::UnknownTaskType | ProfileGap::HighAmbiguity)) => {
            ClassifyDisposition::NeedsPlanning { reason }
        }
        Some(reason) => ClassifyDisposition::Escalate { reason },
    }
}

fn assign_risk(risks: &[crate::RiskSignal], conflict: bool, assessed: bool) -> RiskLevel {
    let severe = risks
        .iter()
        .filter(|signal| {
            matches!(
                signal.kind,
                RiskKind::Destructive | RiskKind::Auth | RiskKind::Irreversible
            )
        })
        .count();
    let structural = risks
        .iter()
        .any(|signal| matches!(signal.kind, RiskKind::HugeChurn | RiskKind::HugeRepo));
    let band = if severe >= 2 || (severe >= 1 && structural) {
        Some(RiskLevel::Critical)
    } else if severe >= 1 {
        Some(RiskLevel::High)
    } else if structural {
        Some(RiskLevel::Elevated)
    } else {
        None
    };
    match band {
        Some(level) if conflict => level.higher(RiskLevel::High),
        Some(level) => level,
        None if conflict => RiskLevel::High,
        None if assessed => RiskLevel::Low,
        None => RiskLevel::Unassessed,
    }
}

fn scoped_areas(report: Option<&PreflightReport>) -> usize {
    report
        .map(|item| {
            item.affected_areas
                .iter()
                .filter(|area| area.as_str() != "unspecified")
                .count()
        })
        .unwrap_or(0)
}

fn assign_complexity(task_type: TaskType, areas: usize, assessed: bool) -> Complexity {
    let level = match task_type {
        TaskType::Mechanical | TaskType::Docs | TaskType::Test => Complexity::Trivial,
        TaskType::Feature | TaskType::Refactor => Complexity::Moderate,
        TaskType::Migration | TaskType::Architecture => Complexity::High,
        TaskType::Unknown => Complexity::Unassessed,
    };
    let level = if areas >= 3 && level != Complexity::Unassessed {
        Complexity::High
    } else {
        level
    };
    if !assessed && level == Complexity::Trivial {
        Complexity::Unassessed
    } else {
        level
    }
}

fn decomposition(task_type: TaskType, areas: usize, objective: &str) -> DecompositionPotential {
    let ordering = contains_any(
        objective,
        &["then ", "after ", "before ", "first ", "next "],
    );
    let multi = areas >= 2;
    match task_type {
        TaskType::Migration => DecompositionPotential::Sequential,
        TaskType::Architecture if multi && !ordering => DecompositionPotential::Parallel,
        TaskType::Architecture => DecompositionPotential::Sequential,
        TaskType::Feature | TaskType::Refactor if multi && !ordering => {
            DecompositionPotential::Parallel
        }
        TaskType::Feature | TaskType::Refactor => DecompositionPotential::Sequential,
        TaskType::Mechanical | TaskType::Docs | TaskType::Test if ordering || multi => {
            DecompositionPotential::Sequential
        }
        TaskType::Mechanical | TaskType::Docs | TaskType::Test => DecompositionPotential::Atomic,
        TaskType::Unknown => DecompositionPotential::Unclear,
    }
}

fn uncertainty(conflict: bool, confidence: Confidence) -> Uncertainty {
    if conflict {
        Uncertainty::Conflicting
    } else {
        match confidence {
            Confidence::High => Uncertainty::Low,
            Confidence::Medium => Uncertainty::Moderate,
            Confidence::Low => Uncertainty::High,
        }
    }
}

fn dependencies(
    input: &ClassifyInput,
    report: Option<&PreflightReport>,
    objective: &str,
) -> Vec<ProfileDependency> {
    let mut dependencies = Vec::new();
    if let Some(report) = report {
        for item in &report.prerequisites {
            dependencies.push(ProfileDependency {
                kind: DependencyKind::Prerequisite,
                detail: item.clone(),
            });
        }
        for area in &report.affected_areas {
            if area == "unspecified" {
                dependencies.push(ProfileDependency {
                    kind: DependencyKind::Unresolved,
                    detail: "affected area is unspecified".into(),
                });
            } else {
                dependencies.push(ProfileDependency {
                    kind: DependencyKind::AffectedArea,
                    detail: area.clone(),
                });
            }
        }
        for skill in &report.available_skills {
            if objective.contains(&skill.to_lowercase()) {
                dependencies.push(ProfileDependency {
                    kind: DependencyKind::Skill,
                    detail: skill.clone(),
                });
            }
        }
    } else {
        dependencies.push(ProfileDependency {
            kind: DependencyKind::Unresolved,
            detail: "preflight signals are missing".into(),
        });
    }
    if let Some(detail) = ordering_detail(&input.objective) {
        dependencies.push(ProfileDependency {
            kind: DependencyKind::Ordering,
            detail,
        });
    }
    if dependencies.is_empty() {
        dependencies.push(ProfileDependency {
            kind: DependencyKind::Unresolved,
            detail: "no dependency could be derived".into(),
        });
    }
    dependencies
}

fn ordering_detail(objective: &str) -> Option<String> {
    let lower = objective.to_lowercase();
    for needle in ["depends on ", "blocked by ", "after ", "before "] {
        if let Some(index) = lower.find(needle) {
            let tail = lower[index..].trim();
            let detail: String = tail.chars().take(80).collect();
            return Some(detail);
        }
    }
    None
}

fn reasons(
    task_type: TaskType,
    base_type: TaskType,
    structural: Option<TaskType>,
    risks: &[crate::RiskSignal],
    conflict: bool,
    disposition: ClassifyDisposition,
) -> Vec<String> {
    let mut reasons = Vec::new();
    reasons.push(format!("task type {}", task_type.as_str()));
    if let Some(structural) = structural
        && structural != base_type
    {
        reasons.push(format!(
            "objective refines {} to {}",
            base_type.as_str(),
            structural.as_str()
        ));
    }
    if risks.is_empty() {
        reasons.push("no preflight risk signal".into());
    } else {
        let kinds: Vec<&str> = risks
            .iter()
            .map(|signal| match signal.kind {
                RiskKind::Destructive => "destructive",
                RiskKind::Auth => "auth",
                RiskKind::Irreversible => "irreversible",
                RiskKind::HugeChurn => "huge_churn",
                RiskKind::HugeRepo => "huge_repo",
            })
            .collect();
        reasons.push(format!("risk signals: {}", kinds.join(", ")));
    }
    if conflict {
        reasons.push("signals conflict; refusing a low-risk assessment".into());
    }
    match disposition {
        ClassifyDisposition::Assessed => reasons.push("profile assessed".into()),
        ClassifyDisposition::NeedsPlanning { reason } => {
            reasons.push(format!("needs planning: {}", reason.as_str()));
        }
        ClassifyDisposition::Escalate { reason } => {
            reasons.push(format!("escalated: {}", reason.as_str()));
        }
    }
    reasons
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}
