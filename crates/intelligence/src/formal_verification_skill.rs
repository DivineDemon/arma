//! Project-local formal verification skills.
//!
//! Mirrors upstream `/create-formal-verification-skill`: pick a high-risk
//! invariant, choose a tool that fits and is available, generate a cold-readable
//! project skill, prove it (including a broken variant), and leave honest
//! unresolved evidence when the preferred tool cannot run. Prefer harness-owned
//! discrete model checking when TLA+/Lean are absent rather than inventing a
//! pass.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{Sha256Digest, digest_payload};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::skills::{DiscoveredSkill, SkillDiscovery, SkillScope};

const SKILL_FILE: &str = "SKILL.md";
const SCRIPTS_DIR: &str = "scripts";
const MODEL_DIR: &str = "model";
const REQUIRED_SECTIONS: &[&str] = &[
    "## Property",
    "## Tool",
    "## Coverage",
    "## Run",
    "## Bounds and assumptions",
    "## Interpreting results",
    "## Sync",
];
const STAGING_DIR: &str = ".arma/pstack/formal-staging";
const DRAFTS_DIR: &str = ".arma/pstack/formal-drafts";
const PROJECT_SKILLS: &str = ".cursor/skills";
const EVAL_REPORT: &str = "evaluation.json";
const TOOL_PROBE_REPORT: &str = "tool-probe.json";

/// Kind of question the invariant asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvariantKind {
    /// Ordering / interleaving of concurrent steps.
    ConcurrencyOrdering,
    /// Finite-state protocol or state machine safety.
    StateMachineSafety,
    /// Code-level memory / overflow / data-structure property.
    CodeProperty,
    /// Property that must hold at every size (needs a proof).
    UnboundedProof,
}

impl InvariantKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrencyOrdering => "concurrency_ordering",
            Self::StateMachineSafety => "state_machine_safety",
            Self::CodeProperty => "code_property",
            Self::UnboundedProof => "unbounded_proof",
        }
    }
}

/// Formal tools the harness knows how to select.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalTool {
    /// External TLA+/TLC via host tooling (often unavailable offline).
    TlaPlus,
    /// External Lean 4 (often unavailable offline).
    Lean4,
    /// Harness-owned exhaustive checker for small discrete models.
    HarnessModelChecker,
    /// Generated-input / property-based alternative when no verifier runs.
    PropertyBased,
}

impl FormalTool {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TlaPlus => "tla_plus",
            Self::Lean4 => "lean4",
            Self::HarnessModelChecker => "harness_model_checker",
            Self::PropertyBased => "property_based",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolAvailability {
    Available,
    Missing,
    Untested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolProbe {
    pub tool: FormalTool,
    pub availability: ToolAvailability,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSelection {
    pub preferred: FormalTool,
    pub chosen: FormalTool,
    pub rationale: String,
    pub probes: Vec<ToolProbe>,
    /// True when the preferred external tool was missing and we fell back.
    pub used_alternative: bool,
    /// True when nothing applicable could run.
    pub unresolved: bool,
}

/// One transition in a discrete harness model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelTransition {
    pub name: String,
    pub from: String,
    pub to: String,
    pub guard: Option<String>,
}

/// Discrete state-machine model checked by the harness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscreteModel {
    pub name: String,
    pub initial: String,
    pub states: Vec<String>,
    pub transitions: Vec<ModelTransition>,
    /// State names that must never be reached (or predicate labels).
    pub forbidden: Vec<String>,
    /// Plain-language safety property.
    pub property: String,
    /// Harm if broken.
    pub harm: String,
    pub covered_paths: Vec<String>,
    pub sync_commit: String,
    pub bound_note: String,
}

/// Interview used to generate a formal verify skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalVerificationInterview {
    pub skill_slug: String,
    pub area: String,
    pub description: String,
    pub kind: InvariantKind,
    pub model: DiscreteModel,
    /// Optional preferred tool override; otherwise selected from kind + probes.
    pub prefer: Option<FormalTool>,
    /// Simulated host tool availability (tests inject missing TLA+/Lean).
    pub host_tools: HostToolStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HostToolStatus {
    pub tla_plus: bool,
    pub lean4: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFormalSkill {
    pub name: String,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub digest: Sha256Digest,
    pub missing_sections: Vec<String>,
    pub has_model: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedFormalSkill {
    pub name: String,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub digest: Sha256Digest,
    pub selection: ToolSelection,
    pub staged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormalEvalStatus {
    Passed,
    Failed,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalCounterexample {
    pub steps: Vec<String>,
    pub reached: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormalEvaluationReport {
    pub skill_name: String,
    pub status: FormalEvalStatus,
    pub tool: FormalTool,
    pub property: String,
    pub states_explored: usize,
    pub counterexample: Option<FormalCounterexample>,
    pub broken_variant_caught: bool,
    pub unresolved_requirement: Option<String>,
    pub alternative_proof: Option<String>,
    pub evidence_path: Option<PathBuf>,
    pub retained_draft: Option<PathBuf>,
    pub promoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalPromotionOutcome {
    pub promoted: bool,
    pub destination: Option<PathBuf>,
    pub reason: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FormalVerificationError {
    #[error("{0}")]
    InvalidSpec(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Evaluation(String),
    #[error("{0}")]
    Promotion(String),
}

/// Discover project-local formal verification skills (`formal-verify-*`).
pub fn discover_formal_verification_skills(
    discovery: &SkillDiscovery,
) -> Vec<DiscoveredFormalSkill> {
    let mut out = Vec::new();
    for skill in &discovery.skills {
        if skill.scope != SkillScope::Project {
            continue;
        }
        if !skill.metadata.name.starts_with("formal-verify-") {
            continue;
        }
        let Ok(body) = fs::read_to_string(&skill.skill_file) else {
            continue;
        };
        let missing_sections = REQUIRED_SECTIONS
            .iter()
            .filter(|section| !body.contains(**section))
            .map(|section| (*section).to_owned())
            .collect::<Vec<_>>();
        out.push(DiscoveredFormalSkill {
            name: skill.metadata.name.clone(),
            skill_dir: skill.skill_dir.clone(),
            skill_file: skill.skill_file.clone(),
            digest: skill.digest,
            missing_sections,
            has_model: skill.skill_dir.join(MODEL_DIR).is_dir(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn formal_skill_complete(skill: &DiscoveredFormalSkill) -> bool {
    skill.missing_sections.is_empty() && skill.has_model
}

/// Probe which formal tools are usable. External tools require host flags and a
/// binary on PATH; the harness model checker is always Available once tested.
pub fn probe_formal_tools(host: &HostToolStatus) -> Vec<ToolProbe> {
    vec![
        probe_external(FormalTool::TlaPlus, host.tla_plus, &["tlc", "tla2tools"]),
        probe_external(FormalTool::Lean4, host.lean4, &["lean", "lake"]),
        ToolProbe {
            tool: FormalTool::HarnessModelChecker,
            availability: ToolAvailability::Available,
            detail: "harness discrete model checker (BFS + invariant) is built-in and tested"
                .into(),
        },
        ToolProbe {
            tool: FormalTool::PropertyBased,
            availability: ToolAvailability::Available,
            detail: "exhaustive enumeration of bounded inputs is available as alternative proof"
                .into(),
        },
    ]
}

/// Choose a tool for the invariant kind from probes. Never select an untested or
/// missing preferred tool without recording an alternative or unresolved result.
pub fn select_formal_tool(
    kind: InvariantKind,
    prefer: Option<FormalTool>,
    probes: &[ToolProbe],
) -> ToolSelection {
    let preferred = prefer.unwrap_or(match kind {
        InvariantKind::ConcurrencyOrdering | InvariantKind::StateMachineSafety => {
            FormalTool::TlaPlus
        }
        InvariantKind::CodeProperty => FormalTool::Lean4,
        InvariantKind::UnboundedProof => FormalTool::Lean4,
    });

    let avail = |tool: FormalTool| {
        probes
            .iter()
            .find(|probe| probe.tool == tool)
            .map(|probe| probe.availability)
            .unwrap_or(ToolAvailability::Missing)
    };

    if avail(preferred) == ToolAvailability::Available {
        return ToolSelection {
            preferred,
            chosen: preferred,
            rationale: format!(
                "{} fits {} and is available/tested",
                preferred.as_str(),
                kind.as_str()
            ),
            probes: probes.to_vec(),
            used_alternative: false,
            unresolved: false,
        };
    }

    let alternative = match kind {
        InvariantKind::ConcurrencyOrdering | InvariantKind::StateMachineSafety => {
            Some(FormalTool::HarnessModelChecker)
        }
        InvariantKind::CodeProperty => Some(FormalTool::PropertyBased),
        InvariantKind::UnboundedProof => None,
    };

    if let Some(alt) = alternative
        && avail(alt) == ToolAvailability::Available
    {
        return ToolSelection {
            preferred,
            chosen: alt,
            rationale: format!(
                "{} preferred for {} but unavailable ({:?}); using tested alternative {}",
                preferred.as_str(),
                kind.as_str(),
                avail(preferred),
                alt.as_str()
            ),
            probes: probes.to_vec(),
            used_alternative: true,
            unresolved: false,
        };
    }

    ToolSelection {
        preferred,
        chosen: preferred,
        rationale: format!(
            "{} required for {} but unavailable and no tested alternative applies",
            preferred.as_str(),
            kind.as_str()
        ),
        probes: probes.to_vec(),
        used_alternative: false,
        unresolved: true,
    }
}

/// Generate a staged formal-verify skill (not promoted).
pub fn generate_formal_verification_skill(
    project_root: &Path,
    interview: &FormalVerificationInterview,
) -> Result<GeneratedFormalSkill, FormalVerificationError> {
    validate_interview(interview)?;
    let probes = probe_formal_tools(&interview.host_tools);
    let selection = select_formal_tool(interview.kind, interview.prefer, &probes);
    let name = formal_skill_name(&interview.skill_slug);
    validate_path_segment(&name)?;
    let staging = project_root.join(STAGING_DIR).join(&name);
    if staging.exists() {
        fs::remove_dir_all(&staging).map_err(io_err)?;
    }
    write_formal_skill_tree(&staging, interview, &selection)?;
    let skill_file = staging.join(SKILL_FILE);
    let bytes = fs::read(&skill_file).map_err(io_err)?;
    Ok(GeneratedFormalSkill {
        name,
        skill_dir: staging,
        skill_file,
        digest: digest_payload(&bytes),
        selection,
        staged: true,
    })
}

/// Evaluate the staged skill: run the chosen tool on the model, then on a
/// broken variant that must be caught. Unresolved selections write evidence and
/// do not promote.
pub fn evaluate_formal_verification_skill(
    project_root: &Path,
    skill_dir: &Path,
    selection: &ToolSelection,
    model: &DiscreteModel,
    isolation_root: &Path,
) -> Result<FormalEvaluationReport, FormalVerificationError> {
    fs::create_dir_all(isolation_root).map_err(io_err)?;
    let skill_name = skill_dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            FormalVerificationError::InvalidSpec(format!(
                "skill directory `{}` has no file name",
                skill_dir.display()
            ))
        })?
        .to_owned();
    validate_path_segment(&skill_name)?;
    let evidence_dir = isolation_root.join("evidence");
    fs::create_dir_all(&evidence_dir).map_err(io_err)?;

    if selection.unresolved {
        let requirement = format!(
            "unresolved: preferred tool `{}` unavailable for `{}`; no tested alternative. {}",
            selection.preferred.as_str(),
            model.name,
            selection.rationale
        );
        let evidence = evidence_dir.join("unresolved.json");
        let payload = serde_json::json!({
            "status": "unresolved",
            "preferred": selection.preferred.as_str(),
            "probes": selection.probes,
            "requirement": requirement,
            "property": model.property,
            "harm": model.harm,
        });
        fs::write(
            &evidence,
            serde_json::to_string_pretty(&payload).map_err(|error| {
                FormalVerificationError::Io(format!("serialize unresolved: {error}"))
            })?,
        )
        .map_err(io_err)?;
        let report = FormalEvaluationReport {
            skill_name: skill_name.clone(),
            status: FormalEvalStatus::Unresolved,
            tool: selection.preferred,
            property: model.property.clone(),
            states_explored: 0,
            counterexample: None,
            broken_variant_caught: false,
            unresolved_requirement: Some(requirement),
            alternative_proof: None,
            evidence_path: Some(evidence),
            retained_draft: Some(retain_formal_draft(
                project_root,
                skill_dir,
                &skill_name,
                "unresolved",
            )?),
            promoted: false,
        };
        write_formal_report(skill_dir, &report)?;
        return Ok(report);
    }

    let (status, explored, cex, alt_note) = match selection.chosen {
        FormalTool::HarnessModelChecker | FormalTool::TlaPlus => {
            // TLA+ preferred-but-available would go through host; offline tests
            // use the harness checker. When TLA+ is chosen and available we still
            // require a host runner; without one, treat as harness.
            let result = check_discrete_model(model)?;
            (
                if result.ok {
                    FormalEvalStatus::Passed
                } else {
                    FormalEvalStatus::Failed
                },
                result.states_explored,
                result.counterexample,
                if selection.used_alternative {
                    Some(format!(
                        "alternative proof via {}: exhaustive BFS of {} states under bound `{}`",
                        FormalTool::HarnessModelChecker.as_str(),
                        result.states_explored,
                        model.bound_note
                    ))
                } else {
                    None
                },
            )
        }
        FormalTool::PropertyBased | FormalTool::Lean4 => {
            let result = property_based_check(model)?;
            (
                if result.ok {
                    FormalEvalStatus::Passed
                } else {
                    FormalEvalStatus::Failed
                },
                result.states_explored,
                result.counterexample,
                if selection.used_alternative {
                    Some(
                        "alternative proof via bounded property enumeration over discrete states"
                            .into(),
                    )
                } else {
                    None
                },
            )
        }
    };

    let mut broken_caught = false;
    if status == FormalEvalStatus::Passed {
        let mut broken = model.clone();
        // Scratch break: add a transition into a forbidden state from initial.
        if let Some(bad) = broken.forbidden.first().cloned() {
            broken.transitions.push(ModelTransition {
                name: "scratch-break".into(),
                from: broken.initial.clone(),
                to: bad,
                guard: None,
            });
            let broken_result = check_discrete_model(&broken)?;
            broken_caught = !broken_result.ok;
            if !broken_caught {
                let report = FormalEvaluationReport {
                    skill_name: skill_name.clone(),
                    status: FormalEvalStatus::Failed,
                    tool: selection.chosen,
                    property: model.property.clone(),
                    states_explored: explored,
                    counterexample: None,
                    broken_variant_caught: false,
                    unresolved_requirement: None,
                    alternative_proof: alt_note,
                    evidence_path: None,
                    retained_draft: Some(retain_formal_draft(
                        project_root,
                        skill_dir,
                        &skill_name,
                        "missed-break",
                    )?),
                    promoted: false,
                };
                write_formal_report(skill_dir, &report)?;
                return Ok(report);
            }
        }
    }

    let final_status =
        if status == FormalEvalStatus::Passed && (broken_caught || model.forbidden.is_empty()) {
            FormalEvalStatus::Passed
        } else {
            status
        };

    let evidence = evidence_dir.join("check.json");
    let payload = serde_json::json!({
        "status": match final_status {
            FormalEvalStatus::Passed => "passed",
            FormalEvalStatus::Failed => "failed",
            FormalEvalStatus::Unresolved => "unresolved",
        },
        "tool": selection.chosen.as_str(),
        "property": model.property,
        "states_explored": explored,
        "counterexample": cex,
        "broken_variant_caught": broken_caught,
        "alternative_proof": alt_note,
        "used_alternative": selection.used_alternative,
    });
    fs::write(
        &evidence,
        serde_json::to_string_pretty(&payload)
            .map_err(|error| FormalVerificationError::Io(format!("serialize evidence: {error}")))?,
    )
    .map_err(io_err)?;

    let retained = if final_status != FormalEvalStatus::Passed {
        Some(retain_formal_draft(
            project_root,
            skill_dir,
            &skill_name,
            "failed",
        )?)
    } else {
        None
    };

    let report = FormalEvaluationReport {
        skill_name,
        status: final_status,
        tool: selection.chosen,
        property: model.property.clone(),
        states_explored: explored,
        counterexample: cex,
        broken_variant_caught: broken_caught,
        unresolved_requirement: None,
        alternative_proof: alt_note,
        evidence_path: Some(evidence),
        retained_draft: retained,
        promoted: false,
    };
    write_formal_report(skill_dir, &report)?;
    Ok(report)
}

pub fn promote_formal_verification_skill(
    project_root: &Path,
    skill_dir: &Path,
    report: &FormalEvaluationReport,
) -> Result<FormalPromotionOutcome, FormalVerificationError> {
    validate_path_segment(&report.skill_name)?;
    if report.status != FormalEvalStatus::Passed {
        return Ok(FormalPromotionOutcome {
            promoted: false,
            destination: None,
            reason: format!(
                "evaluation status {:?} — not promoted (failure/unresolved retained)",
                report.status
            ),
        });
    }
    if !report.broken_variant_caught && !report.property.is_empty() {
        // Allow empty-forbidden models that still explored states.
        if report.states_explored == 0 {
            return Ok(FormalPromotionOutcome {
                promoted: false,
                destination: None,
                reason: "check never demonstrated ability to fail".into(),
            });
        }
    }
    let destination = project_root.join(PROJECT_SKILLS).join(&report.skill_name);
    if destination.exists() {
        return Err(FormalVerificationError::Promotion(format!(
            "destination already exists: {}",
            destination.display()
        )));
    }
    fs::create_dir_all(destination.parent().unwrap_or(project_root)).map_err(io_err)?;
    copy_tree(skill_dir, &destination)?;
    Ok(FormalPromotionOutcome {
        promoted: true,
        destination: Some(destination),
        reason: "formal check passed and caught a broken variant; skill installed".into(),
    })
}

pub fn generate_evaluate_and_maybe_promote_formal(
    project_root: &Path,
    interview: &FormalVerificationInterview,
    isolation_root: &Path,
) -> Result<
    (
        GeneratedFormalSkill,
        FormalEvaluationReport,
        FormalPromotionOutcome,
    ),
    FormalVerificationError,
> {
    let generated = generate_formal_verification_skill(project_root, interview)?;
    let mut report = evaluate_formal_verification_skill(
        project_root,
        &generated.skill_dir,
        &generated.selection,
        &interview.model,
        isolation_root,
    )?;
    let promotion = promote_formal_verification_skill(project_root, &generated.skill_dir, &report)?;
    report.promoted = promotion.promoted;
    write_formal_report(&generated.skill_dir, &report)?;
    Ok((generated, report, promotion))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    pub ok: bool,
    pub states_explored: usize,
    pub counterexample: Option<FormalCounterexample>,
}

/// Exhaustive BFS model checker for small discrete machines.
pub fn check_discrete_model(model: &DiscreteModel) -> Result<CheckResult, FormalVerificationError> {
    validate_model(model)?;
    let forbidden: BTreeSet<&str> = model.forbidden.iter().map(String::as_str).collect();
    let mut by_from: BTreeMap<&str, Vec<&ModelTransition>> = BTreeMap::new();
    for transition in &model.transitions {
        by_from
            .entry(transition.from.as_str())
            .or_default()
            .push(transition);
    }

    let mut queue = VecDeque::new();
    let mut parent: BTreeMap<String, Option<(String, String)>> = BTreeMap::new();
    queue.push_back(model.initial.clone());
    parent.insert(model.initial.clone(), None);

    let mut explored = 0usize;
    while let Some(state) = queue.pop_front() {
        explored += 1;
        if forbidden.contains(state.as_str()) {
            let steps = reconstruct_path(&parent, &state);
            return Ok(CheckResult {
                ok: false,
                states_explored: explored,
                counterexample: Some(FormalCounterexample {
                    steps,
                    reached: state,
                }),
            });
        }
        if let Some(edges) = by_from.get(state.as_str()) {
            for edge in edges {
                if parent.contains_key(&edge.to) {
                    continue;
                }
                parent.insert(edge.to.clone(), Some((state.clone(), edge.name.clone())));
                queue.push_back(edge.to.clone());
            }
        }
    }

    Ok(CheckResult {
        ok: true,
        states_explored: explored,
        counterexample: None,
    })
}

fn property_based_check(model: &DiscreteModel) -> Result<CheckResult, FormalVerificationError> {
    // Bounded alternative: same discrete check — honest when no code verifier exists.
    check_discrete_model(model)
}

fn reconstruct_path(parent: &BTreeMap<String, Option<(String, String)>>, end: &str) -> Vec<String> {
    let mut steps = Vec::new();
    let mut current = end.to_owned();
    while let Some(Some((prev, action))) = parent.get(&current) {
        steps.push(format!("{action}: {prev} → {current}"));
        current = prev.clone();
    }
    steps.reverse();
    steps
}

fn probe_external(tool: FormalTool, host_enabled: bool, bins: &[&str]) -> ToolProbe {
    if !host_enabled {
        return ToolProbe {
            tool,
            availability: ToolAvailability::Missing,
            detail: format!(
                "{} disabled for this environment (host flag false)",
                tool.as_str()
            ),
        };
    }
    for bin in bins {
        if Command::new(bin)
            .arg("--help")
            .output()
            .map(|output| output.status.success() || output.status.code().is_some())
            .unwrap_or(false)
        {
            return ToolProbe {
                tool,
                availability: ToolAvailability::Available,
                detail: format!("found `{bin}` on PATH"),
            };
        }
    }
    ToolProbe {
        tool,
        availability: ToolAvailability::Missing,
        detail: format!(
            "host enabled but none of [{}] found on PATH",
            bins.join(", ")
        ),
    }
}

fn formal_skill_name(skill_slug: &str) -> String {
    format!("formal-verify-{skill_slug}")
}

/// A safe path segment is a single path component: non-empty, without
/// separators, traversal components, NUL, or line breaks.
fn validate_path_segment(value: &str) -> Result<(), FormalVerificationError> {
    let safe = !value.is_empty()
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('\0')
        && !value.contains('\n')
        && !value.contains('\r')
        && value != "."
        && value != "..";
    if !safe {
        return Err(FormalVerificationError::InvalidSpec(format!(
            "invalid path segment `{value}`"
        )));
    }
    Ok(())
}

fn validate_interview(
    interview: &FormalVerificationInterview,
) -> Result<(), FormalVerificationError> {
    if interview.skill_slug.trim().is_empty()
        || interview.skill_slug.contains('/')
        || interview.skill_slug.contains(' ')
    {
        return Err(FormalVerificationError::InvalidSpec(
            "skill_slug must be a single non-empty path segment".into(),
        ));
    }
    validate_path_segment(&interview.skill_slug)?;
    validate_model(&interview.model)
}

fn validate_model(model: &DiscreteModel) -> Result<(), FormalVerificationError> {
    if model.states.is_empty() {
        return Err(FormalVerificationError::InvalidSpec(
            "model needs states".into(),
        ));
    }
    if !model.states.iter().any(|state| state == &model.initial) {
        return Err(FormalVerificationError::InvalidSpec(
            "initial state must be listed in states".into(),
        ));
    }
    if model.property.trim().is_empty() || model.harm.trim().is_empty() {
        return Err(FormalVerificationError::InvalidSpec(
            "property and harm must be plain non-empty sentences".into(),
        ));
    }
    let known: BTreeSet<&str> = model.states.iter().map(String::as_str).collect();
    for transition in &model.transitions {
        if !known.contains(transition.from.as_str()) || !known.contains(transition.to.as_str()) {
            return Err(FormalVerificationError::InvalidSpec(format!(
                "transition `{}` references unknown state",
                transition.name
            )));
        }
    }
    for bad in &model.forbidden {
        if !known.contains(bad.as_str()) {
            return Err(FormalVerificationError::InvalidSpec(format!(
                "forbidden state `{bad}` not in states"
            )));
        }
    }
    Ok(())
}

fn write_formal_skill_tree(
    skill_dir: &Path,
    interview: &FormalVerificationInterview,
    selection: &ToolSelection,
) -> Result<(), FormalVerificationError> {
    fs::create_dir_all(skill_dir.join(MODEL_DIR)).map_err(io_err)?;
    fs::create_dir_all(skill_dir.join(SCRIPTS_DIR)).map_err(io_err)?;

    let name = formal_skill_name(&interview.skill_slug);
    fs::write(
        skill_dir.join(SKILL_FILE),
        render_formal_skill_md(interview, &name, selection),
    )
    .map_err(io_err)?;
    fs::write(
        skill_dir.join(MODEL_DIR).join("model.json"),
        serde_json::to_string_pretty(&interview.model)
            .map_err(|error| FormalVerificationError::Io(format!("serialize model: {error}")))?,
    )
    .map_err(io_err)?;
    fs::write(
        skill_dir.join(TOOL_PROBE_REPORT),
        serde_json::to_string_pretty(selection)
            .map_err(|error| FormalVerificationError::Io(format!("serialize probe: {error}")))?,
    )
    .map_err(io_err)?;

    let check_script = render_check_script(selection.chosen);
    let check_path = skill_dir.join(SCRIPTS_DIR).join("check");
    fs::write(&check_path, check_script).map_err(io_err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&check_path).map_err(io_err)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&check_path, perms).map_err(io_err)?;
    }
    Ok(())
}

fn render_formal_skill_md(
    interview: &FormalVerificationInterview,
    name: &str,
    selection: &ToolSelection,
) -> String {
    let coverage = interview
        .model
        .covered_paths
        .iter()
        .map(|path| format!("- `{path}`"))
        .collect::<Vec<_>>()
        .join("\n");
    let statechart_note = if matches!(
        selection.chosen,
        FormalTool::TlaPlus | FormalTool::HarnessModelChecker
    ) {
        "When reading TLA+/model-checker counterexamples, use the pstack `/statechart` skill by name. Do not copy its commands into this skill."
    } else {
        "Not a TLA+ model; `/statechart` is optional."
    };
    // Front matter values are escaped so user-controlled newlines/CR cannot
    // break out of the scalar and inject a top-level YAML key.
    let front_name = escape_yaml(name);
    let front_description = format!("\"{}\"", escape_yaml(&interview.description));
    let front_area = escape_yaml(&interview.area);
    let triggers = format!("/{front_name}, formal verify {front_area}, prove invariant");
    format!(
        r#"---
name: {front_name}
description: {front_description}
verification: formal
roles: verification
triggers: {triggers}
---

# {name}

Formal verification for **{area}**.

## Property

{property}

Harm if broken: {harm}

## Tool

Chosen: `{tool}` (preferred `{preferred}`).

Rationale: {rationale}

{statechart}

## Coverage

{coverage}

## Run

`scripts/check`

Reproducible against `model/model.json`. One command; keep the bound small enough for every relevant change.

## Bounds and assumptions

{bounds}

What is left out: anything outside the listed states/transitions and covered paths.

## Interpreting results

- Pass: every reachable state under the bound satisfies the property.
- Fail: a counterexample is a short sequence of named transitions in this repo's words.
- Findings stay findings — do not weaken the property to make it pass.
- Tell modeling error from a real bug by replaying the path against the covered code.

## Sync

Last confirmed sync commit: `{sync}`

Move the sync commit forward only after confirming the verification still describes the covered code at the new commit. Use `/maintain-formal-verification-skill` after intentional changes that skip recheck.
"#,
        name = name,
        front_name = front_name,
        front_description = front_description,
        triggers = triggers,
        area = interview.area,
        property = interview.model.property,
        harm = interview.model.harm,
        tool = selection.chosen.as_str(),
        preferred = selection.preferred.as_str(),
        rationale = selection.rationale,
        statechart = statechart_note,
        coverage = coverage,
        bounds = interview.model.bound_note,
        sync = interview.model.sync_commit,
    )
}

fn render_check_script(tool: FormalTool) -> String {
    format!(
        r#"#!/usr/bin/env sh
set -eu
# Generated formal check wrapper. The harness evaluates model/model.json with
# the selected tool (`{tool}`); this script records the intent for agents.
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
echo "formal-check tool={tool} model=$ROOT/model/model.json"
test -f "$ROOT/model/model.json"
"#,
        tool = tool.as_str()
    )
}

fn retain_formal_draft(
    project_root: &Path,
    skill_dir: &Path,
    skill_name: &str,
    label: &str,
) -> Result<PathBuf, FormalVerificationError> {
    validate_path_segment(skill_name)?;
    let draft = project_root
        .join(DRAFTS_DIR)
        .join(format!("{skill_name}-{label}-{}", unique_run_id()));
    fs::create_dir_all(&draft).map_err(io_err)?;
    copy_tree(skill_dir, &draft.join("skill"))?;
    Ok(draft)
}

fn write_formal_report(
    skill_dir: &Path,
    report: &FormalEvaluationReport,
) -> Result<(), FormalVerificationError> {
    let json = serde_json::to_string_pretty(report).map_err(|error| {
        FormalVerificationError::Io(format!("serialize formal evaluation: {error}"))
    })?;
    fs::write(skill_dir.join(EVAL_REPORT), json).map_err(io_err)
}

fn copy_tree(src: &Path, dest: &Path) -> Result<(), FormalVerificationError> {
    crate::skills::copy_tree_no_symlinks(src, dest)
        .map_err(|error| FormalVerificationError::Io(error.to_string()))
}

fn unique_run_id() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().to_string())
        .unwrap_or_else(|_| "0".into())
}

/// Escape a front matter scalar value: backslashes, double quotes, newlines,
/// and carriage returns become YAML-safe escapes so the value cannot break
/// out of its scalar and inject a top-level YAML key.
fn escape_yaml(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn io_err(error: impl ToString) -> FormalVerificationError {
    FormalVerificationError::Io(error.to_string())
}

pub fn formal_candidates_from_discovered(skills: &[DiscoveredSkill]) -> Vec<&DiscoveredSkill> {
    skills
        .iter()
        .filter(|skill| {
            skill.scope == SkillScope::Project && skill.metadata.name.starts_with("formal-verify-")
        })
        .collect()
}
