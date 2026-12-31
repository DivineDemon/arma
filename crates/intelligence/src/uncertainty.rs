//! Uncertainty-resolution policy. Local rules only; no model calls.
//!
//! Resolution order for each open gap:
//! 1. Apply matching code, docs, or research findings when they answer it.
//! 2. Record a reversible assumption and proceed when the gap is safe.
//! 3. Ask the user only when intent cannot be resolved safely.
//! 4. Block irreversible or authorization-gated actions until clarified.
//!
//! Assumptions and findings never authorize destructive, auth, or irreversible
//! work on their own. Those gates need an explicit user statement.

use serde::{Deserialize, Serialize};

use crate::{
    RequirementsContract, RiskKind,
    preflight::{ObjectiveReading, objective_reading},
};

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

const VAGUE_TARGETS: &[&str] = &[
    "old ",
    " temporary",
    "unused",
    "stale",
    "legacy",
    "obsolete",
    "unneeded",
    "whatever",
];

// Explicit authorization statements only. A request such as "please delete
// ..." names the destructive work; it is not authorization for that gate.
const AUTHORIZATION: &[&str] = &[
    "i authorize",
    "you may delete",
    "you are authorized",
    "explicitly authorized",
    "with my authorization",
    "approved to delete",
    "go ahead and delete",
    "remove these files",
    "delete these files",
];

const DEFAULT_MECHANICAL_ASSUMPTION: &str =
    "Preserve surrounding formatting, headings, and unrelated content.";

/// Exact block reason for consequential ambiguous deletion. Stable for tests.
pub const AMBIGUOUS_DELETION_REASON: &str = "blocked: consequential ambiguous data deletion; \
unresolved target set and irreversibility require user clarification";

/// Exact block reason when authorization is required and missing.
pub const MISSING_AUTHORIZATION_REASON: &str =
    "blocked: authorization-gated action lacks an explicit user authorization statement";

/// Exact block reason for irreversible work without a clear mandate.
pub const IRREVERSIBLE_GATE_REASON: &str =
    "blocked: irreversible change requires user clarification before proceeding";

/// Where a research finding came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    Code,
    Docs,
    Research,
}

impl FindingSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Docs => "docs",
            Self::Research => "research",
        }
    }
}

/// One finding already gathered from code, docs, or research.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResearchFinding {
    pub id: String,
    pub source: FindingSource,
    pub detail: String,
    /// Topic or gap id this finding answers, when known.
    #[serde(default)]
    pub resolves: Option<String>,
}

/// Why a hard gate fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateKind {
    AmbiguousDeletion,
    Authorization,
    Irreversible,
}

impl GateKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AmbiguousDeletion => "ambiguous_deletion",
            Self::Authorization => "authorization",
            Self::Irreversible => "irreversible",
        }
    }
}

/// One step the policy took while resolving uncertainty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResolutionStep {
    AppliedFinding {
        finding_id: String,
        topic: String,
        source: FindingSource,
    },
    Assumed {
        statement: String,
        topic: String,
    },
    Clarify {
        question: String,
        reason: String,
    },
    Block {
        gate: GateKind,
        reason: String,
    },
}

/// Whether work may continue after resolving open gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertaintyDisposition {
    /// Safe to continue. May include recorded reversible assumptions.
    Proceed,
    /// Needs a user answer before continuing; no irreversible action was taken.
    NeedsClarification,
    /// Hard stop until the user clarifies or authorizes.
    Blocked,
}

impl UncertaintyDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proceed => "proceed",
            Self::NeedsClarification => "needs_clarification",
            Self::Blocked => "blocked",
        }
    }

    pub fn allows_progress(self) -> bool {
        matches!(self, Self::Proceed)
    }
}

/// Scoped control-channel authorization witness. Cannot be forged via
/// deserialization or prose inside an untrusted objective string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlChannelAuthorization {
    gate: GateKind,
    sealed: bool,
}

impl ControlChannelAuthorization {
    /// Mint an explicit authorization witness for `gate` from the trusted
    /// user control channel.
    pub fn grant(gate: GateKind) -> Self {
        Self { gate, sealed: true }
    }

    pub fn gate(self) -> GateKind {
        self.gate
    }

    fn authorizes(self, gate: GateKind) -> bool {
        self.sealed && self.gate == gate
    }
}

/// Local inputs for one uncertainty-resolution pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncertaintyInput {
    pub objective: String,
    /// Optional accepted requirements. Existing assumptions are candidate
    /// reversible defaults only when the action stays safe.
    #[serde(default)]
    pub requirements: Option<RequirementsContract>,
    /// Findings already gathered from code, docs, or research.
    #[serde(default)]
    pub findings: Vec<ResearchFinding>,
    /// Explicit control-channel authorizations (never deserialized from JSON).
    #[serde(skip)]
    authorizations: Vec<ControlChannelAuthorization>,
}

impl UncertaintyInput {
    pub fn new(
        objective: impl Into<String>,
        requirements: Option<RequirementsContract>,
        findings: Vec<ResearchFinding>,
    ) -> Self {
        Self {
            objective: objective.into(),
            requirements,
            findings,
            authorizations: Vec::new(),
        }
    }

    pub fn with_authorization(mut self, auth: ControlChannelAuthorization) -> Self {
        self.authorizations.push(auth);
        self
    }

    pub fn authorizations(&self) -> &[ControlChannelAuthorization] {
        &self.authorizations
    }

    fn is_authorized(&self, gate: GateKind) -> bool {
        self.authorizations.iter().any(|auth| auth.authorizes(gate))
    }
}

/// Result of applying the uncertainty-resolution policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncertaintyDecision {
    pub disposition: UncertaintyDisposition,
    pub steps: Vec<ResolutionStep>,
    /// Exact primary reason when disposition is not [`UncertaintyDisposition::Proceed`].
    #[serde(default)]
    pub reason: Option<String>,
    pub recorded_assumptions: Vec<String>,
    pub applied_finding_ids: Vec<String>,
}

/// Resolve open uncertainty without calling a model.
///
/// Prefer findings, then reversible assumptions, then clarification. Gate
/// irreversible and authorization decisions even when assumptions exist.
pub fn resolve_uncertainty(input: &UncertaintyInput) -> UncertaintyDecision {
    let objective = input.objective.to_lowercase();
    let reading = objective_reading(&input.objective);
    let mut steps = Vec::new();
    let mut recorded_assumptions = Vec::new();
    let mut applied_finding_ids = Vec::new();

    if let Some(block) = hard_gate(input, &objective, &reading) {
        steps.push(ResolutionStep::Block {
            gate: block.0,
            reason: block.1.to_string(),
        });
        return UncertaintyDecision {
            disposition: UncertaintyDisposition::Blocked,
            steps,
            reason: Some(block.1.to_string()),
            recorded_assumptions,
            applied_finding_ids,
        };
    }

    let risk_free = reading.risks.is_empty();
    let open_topics = open_topics(&objective, input.requirements.as_ref());
    for topic in &open_topics {
        if let Some(finding) = matching_finding(&input.findings, topic) {
            steps.push(ResolutionStep::AppliedFinding {
                finding_id: finding.id.clone(),
                topic: topic.clone(),
                source: finding.source,
            });
            applied_finding_ids.push(finding.id.clone());
            continue;
        }

        if let Some(statement) =
            reversible_assumption(topic, input.requirements.as_ref(), risk_free)
        {
            steps.push(ResolutionStep::Assumed {
                statement: statement.clone(),
                topic: topic.clone(),
            });
            recorded_assumptions.push(statement);
            continue;
        }

        let question = clarification_question(topic);
        let reason = format!(
            "clarify: meaningful intent for '{topic}' cannot be resolved from code, docs, research, or a reversible assumption"
        );
        steps.push(ResolutionStep::Clarify {
            question,
            reason: reason.clone(),
        });
        return UncertaintyDecision {
            disposition: UncertaintyDisposition::NeedsClarification,
            steps,
            reason: Some(reason),
            recorded_assumptions,
            applied_finding_ids,
        };
    }

    if recorded_assumptions.is_empty()
        && applied_finding_ids.is_empty()
        && is_simple_mechanical(&objective, &reading)
    {
        let statement = DEFAULT_MECHANICAL_ASSUMPTION.to_string();
        steps.push(ResolutionStep::Assumed {
            statement: statement.clone(),
            topic: "default_style".into(),
        });
        recorded_assumptions.push(statement);
    }

    UncertaintyDecision {
        disposition: UncertaintyDisposition::Proceed,
        steps,
        reason: None,
        recorded_assumptions,
        applied_finding_ids,
    }
}

/// True only when `objective` contains an explicit authorization phrase that
/// is NOT preceded by a negation word (`not`, `never`, `don't`, `without`,
/// `no`, `cannot`, `do not`). Defense-in-depth helper; hard gates STILL
/// require a scoped [`ControlChannelAuthorization`] witness.
pub fn contains_non_negated_authorization(objective: &str) -> bool {
    let lower = objective.to_lowercase();
    const NEGATIONS: &[&str] = &[
        "do not", "don't", "never", "not ", "without", "cannot", "can't", "no ", "un",
    ];
    for phrase in AUTHORIZATION {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(phrase) {
            let start = search_from + rel;
            let prefix_start = lower[..start]
                .rfind(['.', ';', '!', '\n'])
                .map_or(0, |idx| idx + 1);
            let clause_prefix = &lower[prefix_start..start];
            let negated = NEGATIONS.iter().any(|neg| clause_prefix.contains(neg));
            if !negated {
                return true;
            }
            search_from = start + phrase.len();
        }
    }
    false
}

fn hard_gate(
    input: &UncertaintyInput,
    objective: &str,
    reading: &ObjectiveReading,
) -> Option<(GateKind, &'static str)> {
    let destructive = reading
        .risks
        .iter()
        .any(|signal| signal.kind == RiskKind::Destructive);
    let auth = reading
        .risks
        .iter()
        .any(|signal| signal.kind == RiskKind::Auth);
    let irreversible = reading
        .risks
        .iter()
        .any(|signal| signal.kind == RiskKind::Irreversible);
    let hedged = contains_any(objective, HEDGES);
    let vague_target = contains_any(objective, VAGUE_TARGETS);

    // Hard gates can ONLY be satisfied by a scoped control-channel witness,
    // never by prose inside the untrusted objective string.
    if destructive && (hedged || vague_target) && !input.is_authorized(GateKind::AmbiguousDeletion)
    {
        return Some((GateKind::AmbiguousDeletion, AMBIGUOUS_DELETION_REASON));
    }
    if auth && !input.is_authorized(GateKind::Authorization) {
        return Some((GateKind::Authorization, MISSING_AUTHORIZATION_REASON));
    }
    if irreversible && !input.is_authorized(GateKind::Irreversible) {
        return Some((GateKind::Irreversible, IRREVERSIBLE_GATE_REASON));
    }
    if destructive && !input.is_authorized(GateKind::Authorization) {
        return Some((GateKind::Authorization, MISSING_AUTHORIZATION_REASON));
    }
    None
}

fn open_topics(objective: &str, requirements: Option<&RequirementsContract>) -> Vec<String> {
    let mut topics = Vec::new();
    if contains_any(objective, HEDGES) {
        topics.push("hedged_intent".into());
    }
    if let Some(contract) = requirements {
        for assumption in &contract.assumptions {
            topics.push(format!("assumption:{}", assumption.id));
        }
    }
    if objective.contains("rename") && !objective.contains(" to ") {
        topics.push("rename_target".into());
    }
    topics
}

fn matching_finding<'a>(
    findings: &'a [ResearchFinding],
    topic: &str,
) -> Option<&'a ResearchFinding> {
    findings.iter().find(|finding| {
        finding
            .resolves
            .as_deref()
            .is_some_and(|resolves| resolves == topic)
            || finding
                .detail
                .to_lowercase()
                .contains(&topic.to_lowercase())
    })
}

fn reversible_assumption(
    topic: &str,
    requirements: Option<&RequirementsContract>,
    risk_free: bool,
) -> Option<String> {
    if let Some(id) = topic.strip_prefix("assumption:")
        && let Some(contract) = requirements
        && let Some(assumption) = contract.assumptions.iter().find(|item| item.id == id)
    {
        // Requirements assumptions are already recorded inferences. Reuse them
        // only as reversible defaults for non-gated topics.
        return Some(assumption.statement.clone());
    }
    match topic {
        "default_style" => Some(DEFAULT_MECHANICAL_ASSUMPTION.into()),
        "rename_target" => Some(
            "Rename only the symbol named in the objective; leave callers for a follow-up when unspecified."
                .into(),
        ),
        "hedged_intent" if risk_free => Some(
            "Interpret the hedged request as the smallest reversible change that matches the named subject."
                .into(),
        ),
        "hedged_intent" => None,
        _ => None,
    }
}

fn clarification_question(topic: &str) -> String {
    match topic {
        "hedged_intent" => "Which concrete outcome should this hedged request produce?".into(),
        "rename_target" => "What is the exact new name for the rename?".into(),
        other => format!("What should happen for '{other}'?"),
    }
}

fn is_simple_mechanical(objective: &str, reading: &ObjectiveReading) -> bool {
    reading.risks.is_empty()
        && matches!(
            reading.category,
            crate::TaskCategory::Mechanical | crate::TaskCategory::Docs | crate::TaskCategory::Test
        )
        && !contains_any(objective, HEDGES)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}
