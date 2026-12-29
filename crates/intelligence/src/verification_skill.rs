//! Project-local behavioral verification skills.
//!
//! Mirrors upstream `/create-verification-skill`: discover `verify-*` skills
//! with Launch/Doctor/Drive/Evidence/Cleanup sections, generate them from a
//! structured interview, evaluate one mapped feature in an isolated workspace,
//! and promote only after a passing run. Failures stay staged; they are never
//! auto-promoted into the project skill tree.

use std::{
    collections::BTreeMap,
    fs,
    num::NonZeroU32,
    path::{Component, Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId, Sha256Digest, digest_payload};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Command as RuntimeCommand, Grants, PermissionPolicy, Subject},
    sandbox::{self, Route, Scope},
    subprocess::{Cancellation, Limits, Outcome},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::skills::{DiscoveredSkill, SkillDiscovery, SkillScope};

const SKILL_FILE: &str = "SKILL.md";
const FEATURES_DIR: &str = "features";
const SCRIPTS_DIR: &str = "scripts";
const REQUIRED_SECTIONS: &[&str] = &[
    "## Launch",
    "## Doctor",
    "## Drive",
    "## Evidence",
    "## Cleanup",
    "## Helpers",
];
const FEATURE_SECTIONS: &[&str] = &[
    "## Sub-features",
    "## How to get to it (user POV)",
    "## Driving it with",
    "## Gotchas",
];
const STAGING_DIR: &str = ".arma/pstack/verify-staging";
const DRAFTS_DIR: &str = ".arma/pstack/verify-drafts";
const PROJECT_SKILLS: &str = ".cursor/skills";
const EVAL_REPORT: &str = "evaluation.json";
/// Wall-clock ceiling for one sandboxed helper script.
const SANDBOX_HELPER_TIMEOUT: Duration = Duration::from_secs(5);
/// Captured stdout/stderr bytes per sandboxed helper invocation.
const SANDBOX_IO_LIMIT: usize = 8 * 1024;

/// User-facing surface the verification skill drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationSurface {
    Cli,
    Web,
    Api,
    Desktop,
    Mobile,
    Library,
}

impl VerificationSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Web => "web",
            Self::Api => "api",
            Self::Desktop => "desktop",
            Self::Mobile => "mobile",
            Self::Library => "library",
        }
    }
}

/// Interview answers that ground generation (no placeholders).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationInterview {
    pub app_name: String,
    pub skill_slug: String,
    pub surface: VerificationSurface,
    pub description: String,
    pub launch_command: String,
    pub ready_signal: String,
    pub teardown_command: String,
    pub doctor_command: String,
    pub doctor_ok_signal: String,
    pub drive_harness: String,
    pub evidence_dir: String,
    pub evidence_standards: Vec<String>,
    pub cleanup_command: String,
    pub isolate_note: String,
    pub features: Vec<VerificationFeature>,
    /// Relative helper scripts under `scripts/` the skill documents.
    pub helpers: Vec<VerificationHelper>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationFeature {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub sub_features: Vec<(String, String)>,
    pub entry_points: Vec<String>,
    pub preconditions: Vec<String>,
    pub drive_steps: Vec<String>,
    pub gotchas: Vec<String>,
    /// Exact shell command the evaluator runs for this feature (must prove behavior).
    pub evaluate_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationHelper {
    pub name: String,
    pub relative_path: String,
    pub body: String,
    pub invocation: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredVerificationSkill {
    pub name: String,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub digest: Sha256Digest,
    pub features_dir: PathBuf,
    pub feature_ids: Vec<String>,
    pub has_scripts: bool,
    pub missing_sections: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedVerificationSkill {
    pub name: String,
    pub skill_dir: PathBuf,
    pub skill_file: PathBuf,
    pub features_dir: PathBuf,
    pub digest: Sha256Digest,
    pub staged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationPhase {
    Launch,
    Doctor,
    Drive,
    Evidence,
    Cleanup,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationStatus {
    Passed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseResult {
    pub phase: EvaluationPhase,
    pub status: EvaluationStatus,
    pub detail: String,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationReport {
    pub skill_name: String,
    pub feature_id: String,
    pub isolation_root: PathBuf,
    pub status: EvaluationStatus,
    pub phases: Vec<PhaseResult>,
    pub evidence_path: Option<PathBuf>,
    pub evidence_survived_cleanup: bool,
    pub retained_draft: Option<PathBuf>,
    pub promoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotionOutcome {
    pub promoted: bool,
    pub destination: Option<PathBuf>,
    pub reason: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerificationSkillError {
    #[error("{0}")]
    InvalidSpec(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Evaluation(String),
    #[error("{0}")]
    Promotion(String),
}

/// Discover project-local verification skills from a prior skill discovery pass.
///
/// Candidates are `verify-*` project skills. Missing required sections are
/// recorded; incomplete skills are still returned so maintainers can repair them.
pub fn discover_verification_skills(
    discovery: &SkillDiscovery,
) -> Vec<DiscoveredVerificationSkill> {
    let mut out = Vec::new();
    for skill in &discovery.skills {
        if skill.scope != SkillScope::Project {
            continue;
        }
        if !skill.metadata.name.starts_with("verify-") {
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
        let features_dir = skill.skill_dir.join(FEATURES_DIR);
        let feature_ids = list_feature_ids(&features_dir);
        out.push(DiscoveredVerificationSkill {
            name: skill.metadata.name.clone(),
            skill_dir: skill.skill_dir.clone(),
            skill_file: skill.skill_file.clone(),
            digest: skill.digest,
            features_dir,
            feature_ids,
            has_scripts: skill.scripts_present,
            missing_sections,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Generate a staged verification skill under `.arma/pstack/verify-staging/`.
///
/// Does not install into `.cursor/skills/`. Call [`promote_verification_skill`]
/// only after a passing [`evaluate_verification_skill`] report.
pub fn generate_verification_skill(
    project_root: &Path,
    interview: &VerificationInterview,
) -> Result<GeneratedVerificationSkill, VerificationSkillError> {
    validate_interview(interview)?;
    let name = format!("verify-{}", interview.skill_slug);
    let staging_root = project_root.join(STAGING_DIR).join(&name);
    if staging_root.exists() {
        fs::remove_dir_all(&staging_root).map_err(io_err)?;
    }
    write_skill_tree(&staging_root, interview)?;
    let skill_file = staging_root.join(SKILL_FILE);
    let bytes = fs::read(&skill_file).map_err(io_err)?;
    Ok(GeneratedVerificationSkill {
        name,
        skill_dir: staging_root.clone(),
        skill_file,
        features_dir: staging_root.join(FEATURES_DIR),
        digest: digest_payload(&bytes),
        staged: true,
    })
}

/// Run Launch → Doctor → Drive(one feature) → Evidence check → Cleanup in an
/// isolated directory. Evidence must survive cleanup. Failures are retained as
/// drafts and never promoted.
pub fn evaluate_verification_skill(
    project_root: &Path,
    skill_dir: &Path,
    feature_id: &str,
    isolation_root: &Path,
) -> Result<EvaluationReport, VerificationSkillError> {
    validate_path_segment(feature_id)?;
    let skill_name = skill_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("verify-unknown")
        .to_owned();
    fs::create_dir_all(isolation_root).map_err(io_err)?;

    let run_id = unique_run_id();
    let env_pairs = isolation_env(isolation_root, &run_id);
    let scripts = skill_dir.join(SCRIPTS_DIR);
    let evidence_dir = isolation_root.join("evidence").join(feature_id);
    fs::create_dir_all(&evidence_dir).map_err(io_err)?;

    let mut phases = Vec::new();
    let mut status = EvaluationStatus::Passed;

    for (script_name, args) in [
        ("launch", Vec::<String>::new()),
        ("doctor", Vec::new()),
        ("drive", vec![feature_id.to_owned()]),
    ] {
        if status == EvaluationStatus::Failed {
            break;
        }
        let result = run_helper(&scripts, script_name, &args, &env_pairs, isolation_root);
        if result.status == EvaluationStatus::Failed {
            status = EvaluationStatus::Failed;
        }
        phases.push(result);
    }

    let mut evidence_path = None;
    let mut evidence_survived = false;
    if status == EvaluationStatus::Passed {
        let marker = evidence_dir.join("proof.txt");
        let evidence_ok = marker.is_file()
            && fs::read_to_string(&marker)
                .map(|text| text.contains(feature_id) && text.contains("PASS"))
                .unwrap_or(false);
        let detail = if evidence_ok {
            format!("evidence retained at {}", marker.display())
        } else {
            "missing or incomplete proof.txt after drive".into()
        };
        let phase_status = if evidence_ok {
            EvaluationStatus::Passed
        } else {
            EvaluationStatus::Failed
        };
        if phase_status == EvaluationStatus::Failed {
            status = EvaluationStatus::Failed;
        } else {
            evidence_path = Some(marker.clone());
        }
        phases.push(PhaseResult {
            phase: EvaluationPhase::Evidence,
            status: phase_status,
            detail,
            exit_code: None,
        });
    }

    // Always cleanup after a started launch, including failed iterations.
    let cleanup = run_helper(&scripts, "cleanup", &[], &env_pairs, isolation_root);
    let cleanup_failed = cleanup.status == EvaluationStatus::Failed;
    phases.push(cleanup);
    if cleanup_failed {
        status = EvaluationStatus::Failed;
    }

    if let Some(path) = &evidence_path {
        evidence_survived = path.is_file();
        if !evidence_survived {
            status = EvaluationStatus::Failed;
            phases.push(PhaseResult {
                phase: EvaluationPhase::Evidence,
                status: EvaluationStatus::Failed,
                detail: "cleanup removed proof artifacts".into(),
                exit_code: None,
            });
        }
    }

    let retained_draft = if status == EvaluationStatus::Failed {
        Some(retain_failed_draft(
            project_root,
            skill_dir,
            &skill_name,
            feature_id,
            &phases,
        )?)
    } else {
        None
    };

    let report = EvaluationReport {
        skill_name,
        feature_id: feature_id.to_owned(),
        isolation_root: isolation_root.to_path_buf(),
        status,
        phases,
        evidence_path,
        evidence_survived_cleanup: evidence_survived,
        retained_draft,
        promoted: false,
    };
    write_evaluation_report(skill_dir, &report)?;
    Ok(report)
}

/// Promote a staged skill into `.cursor/skills/` only when evaluation passed.
pub fn promote_verification_skill(
    project_root: &Path,
    skill_dir: &Path,
    report: &EvaluationReport,
) -> Result<PromotionOutcome, VerificationSkillError> {
    validate_path_segment(&report.skill_name)?;
    if report.status != EvaluationStatus::Passed {
        return Ok(PromotionOutcome {
            promoted: false,
            destination: None,
            reason: format!(
                "evaluation status {:?} — failure retained, not promoted",
                report.status
            ),
        });
    }
    if !report.evidence_survived_cleanup {
        return Ok(PromotionOutcome {
            promoted: false,
            destination: None,
            reason: "evidence did not survive cleanup — not promoted".into(),
        });
    }
    let name = report.skill_name.clone();
    let destination = project_root.join(PROJECT_SKILLS).join(&name);
    if destination.exists() {
        return Err(VerificationSkillError::Promotion(format!(
            "destination already exists: {}",
            destination.display()
        )));
    }
    fs::create_dir_all(destination.parent().unwrap_or(project_root)).map_err(io_err)?;
    copy_tree(skill_dir, &destination)?;
    Ok(PromotionOutcome {
        promoted: true,
        destination: Some(destination),
        reason: "evaluation passed; skill installed for project discovery".into(),
    })
}

/// Convenience: generate, evaluate one feature, promote only on pass.
pub fn generate_evaluate_and_maybe_promote(
    project_root: &Path,
    interview: &VerificationInterview,
    feature_id: &str,
    isolation_root: &Path,
) -> Result<
    (
        GeneratedVerificationSkill,
        EvaluationReport,
        PromotionOutcome,
    ),
    VerificationSkillError,
> {
    let generated = generate_verification_skill(project_root, interview)?;
    let mut report = evaluate_verification_skill(
        project_root,
        &generated.skill_dir,
        feature_id,
        isolation_root,
    )?;
    let promotion = promote_verification_skill(project_root, &generated.skill_dir, &report)?;
    report.promoted = promotion.promoted;
    write_evaluation_report(&generated.skill_dir, &report)?;
    Ok((generated, report, promotion))
}

/// A safe path segment is a single path component: non-empty, without
/// separators, traversal components, NUL, or line breaks.
fn validate_path_segment(value: &str) -> Result<(), VerificationSkillError> {
    let safe = !value.is_empty()
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('\0')
        && !value.contains('\n')
        && !value.contains('\r')
        && value != "."
        && value != "..";
    if !safe {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid path segment `{value}`"
        )));
    }
    Ok(())
}

/// A relative path without `..` components (helper `relative_path` values).
fn validate_relative_path(value: &str) -> Result<(), VerificationSkillError> {
    if value.is_empty() || value.contains('\\') || Path::new(value).is_absolute() {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid relative path `{value}`"
        )));
    }
    if Path::new(value)
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid relative path `{value}`"
        )));
    }
    Ok(())
}

fn validate_interview(interview: &VerificationInterview) -> Result<(), VerificationSkillError> {
    if interview.skill_slug.trim().is_empty() {
        return Err(VerificationSkillError::InvalidSpec(
            "skill_slug must be non-empty".into(),
        ));
    }
    if interview.skill_slug.contains('/') || interview.skill_slug.contains(' ') {
        return Err(VerificationSkillError::InvalidSpec(
            "skill_slug must be a single path segment".into(),
        ));
    }
    validate_path_segment(&interview.skill_slug)?;
    if interview.features.is_empty() {
        return Err(VerificationSkillError::InvalidSpec(
            "at least one feature is required".into(),
        ));
    }
    for feature in &interview.features {
        validate_path_segment(&feature.id)?;
        if feature.id.trim().is_empty() || feature.evaluate_command.trim().is_empty() {
            return Err(VerificationSkillError::InvalidSpec(format!(
                "feature `{}` needs id and evaluate_command",
                feature.id
            )));
        }
    }
    if interview.helpers.is_empty() {
        return Err(VerificationSkillError::InvalidSpec(
            "helpers must include launch/doctor/drive/cleanup scripts".into(),
        ));
    }
    for helper in &interview.helpers {
        validate_relative_path(&helper.relative_path)?;
    }
    let names: BTreeMap<_, _> = interview
        .helpers
        .iter()
        .map(|helper| (helper.name.as_str(), ()))
        .collect();
    for required in ["launch", "doctor", "drive", "cleanup"] {
        if !names.contains_key(required) {
            return Err(VerificationSkillError::InvalidSpec(format!(
                "missing required helper `{required}`"
            )));
        }
    }
    Ok(())
}

fn write_skill_tree(
    skill_dir: &Path,
    interview: &VerificationInterview,
) -> Result<(), VerificationSkillError> {
    fs::create_dir_all(skill_dir.join(FEATURES_DIR)).map_err(io_err)?;
    fs::create_dir_all(skill_dir.join(SCRIPTS_DIR)).map_err(io_err)?;

    let name = format!("verify-{}", interview.skill_slug);
    let body = render_skill_md(interview, &name);
    fs::write(skill_dir.join(SKILL_FILE), body).map_err(io_err)?;
    fs::write(
        skill_dir.join(FEATURES_DIR).join("README.md"),
        render_features_readme(interview, &name),
    )
    .map_err(io_err)?;
    for feature in &interview.features {
        fs::write(
            skill_dir
                .join(FEATURES_DIR)
                .join(format!("{}.md", feature.id)),
            render_feature_md(feature, &interview.drive_harness),
        )
        .map_err(io_err)?;
    }
    for helper in &interview.helpers {
        let path = skill_dir.join(&helper.relative_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io_err)?;
        }
        fs::write(&path, &helper.body).map_err(io_err)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).map_err(io_err)?.permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).map_err(io_err)?;
        }
    }
    Ok(())
}

fn render_skill_md(interview: &VerificationInterview, name: &str) -> String {
    let standards = interview
        .evidence_standards
        .iter()
        .map(|line| format!("- {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let helpers = interview
        .helpers
        .iter()
        .map(|helper| format!("- `{}` — {}", helper.relative_path, helper.invocation))
        .collect::<Vec<_>>()
        .join("\n");
    // Front matter values are escaped so user-controlled newlines/CR cannot
    // break out of the quoted scalar and inject top-level YAML keys.
    let front_name = escape_yaml_scalar(name);
    let front_description = format!("\"{}\"", escape_yaml_scalar(&interview.description));
    let front_app = escape_yaml_scalar(&interview.app_name);
    let triggers = format!("/{front_name}, verify {front_app}, acceptance");
    format!(
        r#"---
name: {front_name}
description: {front_description}
verification: behavioral
roles: verification
triggers: {triggers}
---

# {name}

Project-local verification skill for **{app}** ({surface}). Drive the real user surface; do not use test-only shortcuts.

## Launch

Command: `{launch}`

Ready when: {ready}

Teardown: `{teardown}`

Isolation: {isolate}

## Doctor

Read-only health check before any drive:

`{doctor}`

Expect: {doctor_ok}

## Drive

Harness: `{harness}`

Use a feature file under `features/` for selectors and proof. Prefer stable handles. Doctor before the first drive and after any failed drive.

## Evidence

Store proof under `{evidence_dir}/<feature-id>/`. Proof standards:

{standards}

Capture the action and resulting state. Side effects must be observed, not assumed from names like dry-run.

## Cleanup

`{cleanup}`

Kill only what this run started. Remove scratch state. Never delete evidence under `{evidence_dir}/`.

## Helpers

{helpers}

After generation, run Launch → Doctor → Drive one feature → confirm evidence survives Cleanup before treating this skill as deliverable. Use `/maintain-verification-skill` to keep the map honest.
"#,
        name = name,
        front_name = front_name,
        front_description = front_description,
        triggers = triggers,
        app = interview.app_name,
        surface = interview.surface.as_str(),
        launch = interview.launch_command,
        ready = interview.ready_signal,
        teardown = interview.teardown_command,
        isolate = interview.isolate_note,
        doctor = interview.doctor_command,
        doctor_ok = interview.doctor_ok_signal,
        harness = interview.drive_harness,
        evidence_dir = interview.evidence_dir,
        standards = standards,
        cleanup = interview.cleanup_command,
        helpers = helpers,
    )
}

fn render_features_readme(interview: &VerificationInterview, name: &str) -> String {
    let links = interview
        .features
        .iter()
        .map(|feature| {
            format!(
                "- [{}](./{}.md) — {}",
                feature.title, feature.id, feature.summary
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"# {app} verification map

This directory is the maintained source for verifying user-facing behavior of {app}. Read the index before driving, then use the matching feature file.

## Baseline preconditions

- Follow `{name}` Launch and Doctor before any Drive.
- {isolate}
- Never drive an instance that was not started by this verification run.

## Features

{links}
"#,
        app = interview.app_name,
        name = name,
        isolate = interview.isolate_note,
        links = links,
    )
}

fn render_feature_md(feature: &VerificationFeature, harness: &str) -> String {
    let subs = feature
        .sub_features
        .iter()
        .map(|(id, line)| format!("- `{id}` {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let entries = feature
        .entry_points
        .iter()
        .map(|line| format!("- {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let pre = feature
        .preconditions
        .iter()
        .map(|line| format!("- {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let steps = feature
        .drive_steps
        .iter()
        .map(|line| format!("- {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    let gotchas = feature
        .gotchas
        .iter()
        .map(|line| format!("- {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        r#"# {title}

{summary}

## Sub-features

{subs}

## How to get to it (user POV)

{entries}

## Driving it with {harness}

Preconditions:

{pre}

{steps}

## Gotchas

{gotchas}
"#,
        title = feature.title,
        summary = feature.summary,
        subs = subs,
        entries = entries,
        harness = harness,
        pre = pre,
        steps = steps,
        gotchas = gotchas,
    )
}

fn list_feature_ids(features_dir: &Path) -> Vec<String> {
    let mut ids = Vec::new();
    let Ok(entries) = fs::read_dir(features_dir) else {
        return ids;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("md") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
            continue;
        };
        if stem.eq_ignore_ascii_case("README") {
            continue;
        }
        ids.push(stem.to_owned());
    }
    ids.sort();
    ids
}

fn run_helper(
    scripts: &Path,
    name: &str,
    args: &[String],
    env_pairs: &[(String, String)],
    cwd: &Path,
) -> PhaseResult {
    let phase = helper_phase(name);
    let script = scripts.join(name);
    if !script.is_file() {
        return PhaseResult {
            phase,
            status: EvaluationStatus::Failed,
            detail: format!("missing helper script {}", script.display()),
            exit_code: None,
        };
    }
    // Route helper execution through the OS sandbox when a sandbox workspace
    // can be built; otherwise fall back to direct execution.
    if let Some(result) = run_helper_in_sandbox(scripts, name, args, env_pairs, cwd) {
        return result;
    }
    let mut command = Command::new(&script);
    command.args(args).current_dir(cwd);
    for (key, value) in env_pairs {
        command.env(key, value);
    }
    match command.output() {
        Ok(output) => {
            let code = output.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let detail = format!(
                "exit={code}; stdout={}; stderr={}",
                trim_log(&stdout),
                trim_log(&stderr)
            );
            PhaseResult {
                phase,
                status: if output.status.success() {
                    EvaluationStatus::Passed
                } else {
                    EvaluationStatus::Failed
                },
                detail,
                exit_code: Some(code),
            }
        }
        Err(error) => PhaseResult {
            phase,
            status: EvaluationStatus::Failed,
            detail: format!("failed to spawn helper: {error}"),
            exit_code: None,
        },
    }
}

fn helper_phase(name: &str) -> EvaluationPhase {
    match name {
        "launch" => EvaluationPhase::Launch,
        "doctor" => EvaluationPhase::Doctor,
        "drive" => EvaluationPhase::Drive,
        "cleanup" => EvaluationPhase::Cleanup,
        _ => EvaluationPhase::Drive,
    }
}

/// Run one helper script through `arma_runtime::sandbox` with a timeout.
///
/// Returns `None` when the host cannot provide a sandbox workspace (for
/// example when the isolation paths are not inside the workspace), in which
/// case callers fall back to direct execution.
fn run_helper_in_sandbox(
    scripts: &Path,
    name: &str,
    args: &[String],
    env_pairs: &[(String, String)],
    cwd: &Path,
) -> Option<PhaseResult> {
    let skill_dir = scripts.parent()?;
    // The sandbox confines file access to its workspace, so the isolation
    // root and every path the helper needs must live inside that workspace.
    let workspace = sandbox_workspace_path()?;
    if !cwd.starts_with(&workspace) {
        return None;
    }
    for (_, value) in env_pairs {
        let path = Path::new(value);
        if !path.is_absolute() || !path.starts_with(&workspace) {
            return None;
        }
    }
    create_sandbox_workspace(skill_dir, &workspace)?;
    let phase = helper_phase(name);
    let result = run_helper_in_sandbox_workspace(&workspace, name, args, env_pairs, phase);
    let _ = fs::remove_dir_all(&workspace);
    result
}

/// Run the helper script inside the prepared sandbox workspace.
fn run_helper_in_sandbox_workspace(
    workspace: &Path,
    name: &str,
    args: &[String],
    env_pairs: &[(String, String)],
    phase: EvaluationPhase,
) -> Option<PhaseResult> {
    let subject = Subject {
        project_id: ProjectId::generate(),
        task_id: RootTaskId::generate(),
        attempt_id: AttemptId::generate(),
        lease_id: LeaseId::generate(),
    };
    let root = match ProjectRoot::discover(subject.project_id, workspace, Vec::new()) {
        Ok(root) => root,
        Err(_) => return None,
    };
    let bash = Path::new("/bin/bash")
        .canonicalize()
        .or_else(|_| Path::new("/usr/bin/bash").canonicalize())
        .ok()?;
    let script_path = workspace.join("skill").join(SCRIPTS_DIR).join(name);
    // bash -c prelude: export the isolation environment, then run the helper
    // script through bash (the sandbox only admits native tool executables).
    let mut prelude = String::new();
    for (key, value) in env_pairs {
        prelude.push_str(&format!(
            "export {}={}; ",
            shell_quote(key),
            shell_quote(value)
        ));
    }
    prelude.push_str("exec bash --noprofile --norc ");
    prelude.push_str(&shell_quote(&script_path.to_string_lossy()));
    for arg in args {
        prelude.push(' ');
        prelude.push_str(&shell_quote(arg));
    }
    let make_command = || RuntimeCommand {
        executable: bash.clone(),
        working_dir: root.path().to_path_buf(),
        args: vec![
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            prelude.clone(),
        ],
    };
    let policy = PermissionPolicy::new(
        NonZeroU32::MIN,
        subject,
        Grants {
            read: vec![root.path().join("skill")],
            execute: vec![make_command()],
            ..Grants::default()
        },
    )
    .ok()?;
    let scope = Scope {
        route: Route::LocalShell,
        read: vec![PathBuf::from("skill")],
        write: Vec::new(),
        requires_network: false,
    };
    let limits = Limits {
        timeout: SANDBOX_HELPER_TIMEOUT,
        stdout_bytes: SANDBOX_IO_LIMIT,
        stderr_bytes: SANDBOX_IO_LIMIT,
    };
    let cancel = Cancellation::default();
    let evidence = match sandbox::run(
        &make_command(),
        &scope,
        &root,
        &policy,
        subject,
        limits,
        &cancel,
    ) {
        Ok(evidence) => evidence,
        Err(_) => return None,
    };
    let stdout = String::from_utf8_lossy(evidence.stdout.content()).into_owned();
    let stderr = String::from_utf8_lossy(evidence.stderr.content()).into_owned();
    if evidence.outcome == Outcome::TimedOut {
        return Some(PhaseResult {
            phase,
            status: EvaluationStatus::Failed,
            detail: format!(
                "timed out after {}s; stdout={}; stderr={}",
                SANDBOX_HELPER_TIMEOUT.as_secs(),
                trim_log(&stdout),
                trim_log(&stderr)
            ),
            exit_code: None,
        });
    }
    let code = evidence
        .exit
        .as_ref()
        .and_then(|exit| exit.code)
        .unwrap_or(-1);
    let status = if code == 0 {
        EvaluationStatus::Passed
    } else {
        EvaluationStatus::Failed
    };
    let detail = format!(
        "exit={code}; stdout={}; stderr={}",
        trim_log(&stdout),
        trim_log(&stderr)
    );
    Some(PhaseResult {
        phase,
        status,
        detail,
        exit_code: Some(code),
    })
}

/// The path a sandbox workspace is created at.
fn sandbox_workspace_path() -> Option<PathBuf> {
    Some(std::env::temp_dir().join(format!(".arma-verify-sandbox-{}", unique_run_id())))
}

/// Create a sandbox workspace at `workspace` with a `.git` marker and a copy
/// of the skill tree under `skill/`.
fn create_sandbox_workspace(skill_dir: &Path, workspace: &Path) -> Option<()> {
    if fs::create_dir(workspace).is_err() {
        return None;
    }
    if fs::create_dir(workspace.join(".git")).is_err() {
        let _ = fs::remove_dir_all(workspace);
        return None;
    }
    if crate::skills::copy_tree_no_symlinks(skill_dir, &workspace.join("skill")).is_err() {
        let _ = fs::remove_dir_all(workspace);
        return None;
    }
    Some(())
}

/// Quote a value for a POSIX shell command line.
fn shell_quote(value: &str) -> String {
    let mut quoted = String::from("'");
    for character in value.chars() {
        if character == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(character);
        }
    }
    quoted.push('\'');
    quoted
}

fn isolation_env(isolation_root: &Path, run_id: &str) -> Vec<(String, String)> {
    vec![
        (
            "VERIFY_ISOLATION_ROOT".into(),
            isolation_root.display().to_string(),
        ),
        ("VERIFY_RUN_ID".into(), run_id.to_owned()),
        (
            "VERIFY_DATA_DIR".into(),
            isolation_root.join("data").display().to_string(),
        ),
        (
            "VERIFY_EVIDENCE_DIR".into(),
            isolation_root.join("evidence").display().to_string(),
        ),
        (
            "VERIFY_INSTANCE_DIR".into(),
            isolation_root.join("instance").display().to_string(),
        ),
    ]
}

fn retain_failed_draft(
    project_root: &Path,
    skill_dir: &Path,
    skill_name: &str,
    feature_id: &str,
    phases: &[PhaseResult],
) -> Result<PathBuf, VerificationSkillError> {
    let draft = project_root
        .join(DRAFTS_DIR)
        .join(format!("{skill_name}-{feature_id}-{}", unique_run_id()));
    fs::create_dir_all(&draft).map_err(io_err)?;
    copy_tree(skill_dir, &draft.join("skill"))?;
    let summary = serde_json::to_string_pretty(phases)
        .map_err(|error| VerificationSkillError::Io(format!("serialize draft phases: {error}")))?;
    fs::write(draft.join("failure-phases.json"), summary).map_err(io_err)?;
    Ok(draft)
}

fn write_evaluation_report(
    skill_dir: &Path,
    report: &EvaluationReport,
) -> Result<(), VerificationSkillError> {
    let json = serde_json::to_string_pretty(report)
        .map_err(|error| VerificationSkillError::Io(format!("serialize evaluation: {error}")))?;
    fs::write(skill_dir.join(EVAL_REPORT), json).map_err(io_err)
}

fn copy_tree(src: &Path, dest: &Path) -> Result<(), VerificationSkillError> {
    crate::skills::copy_tree_no_symlinks(src, dest)
        .map_err(|error| VerificationSkillError::Io(error.to_string()))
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
fn escape_yaml_scalar(value: &str) -> String {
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

fn trim_log(value: &str) -> String {
    let flat = value.replace('\n', "\\n");
    if flat.len() > 240 {
        // Truncate on a UTF-8 character boundary so multibyte content cannot
        // panic on a slice index.
        let mut end = 240;
        while end > 0 && !flat.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &flat[..end])
    } else {
        flat
    }
}

fn io_err(error: impl ToString) -> VerificationSkillError {
    VerificationSkillError::Io(error.to_string())
}

/// True when a discovered verification skill has every required section and a feature map.
pub fn verification_skill_complete(skill: &DiscoveredVerificationSkill) -> bool {
    skill.missing_sections.is_empty() && !skill.feature_ids.is_empty()
}

/// Inspect a skill body for the four feature-map H2 contracts (Driving prefix flexible).
pub fn feature_map_sections_present(body: &str) -> bool {
    FEATURE_SECTIONS
        .iter()
        .all(|section| body.contains(*section))
}

/// Re-export helper for tests that start from [`DiscoveredSkill`] lists.
pub fn verification_candidates_from_discovered(
    skills: &[DiscoveredSkill],
) -> Vec<&DiscoveredSkill> {
    skills
        .iter()
        .filter(|skill| {
            skill.scope == SkillScope::Project && skill.metadata.name.starts_with("verify-")
        })
        .collect()
}

#[cfg(test)]
mod trim_log_tests {
    use super::trim_log;

    #[test]
    fn trim_log_truncates_long_ascii_output_at_240_bytes() {
        let value = "a".repeat(300);
        let trimmed = trim_log(&value);
        assert_eq!(trimmed, format!("{}…", "a".repeat(240)));
    }

    #[test]
    fn trim_log_does_not_panic_on_multibyte_utf8_over_240_bytes() {
        // 119 two-byte characters (238 bytes) followed by one three-byte
        // character: the 240-byte cut lands inside the last character.
        let value = format!("{}\u{65e5}", "é".repeat(119));
        assert!(value.len() > 240);
        let trimmed = trim_log(&value);
        assert!(trimmed.ends_with('…'));
        // 238 bytes of `é` plus the three-byte ellipsis.
        assert_eq!(trimmed.len(), 238 + '…'.len_utf8());
        let body = &trimmed[..trimmed.len() - '…'.len_utf8()];
        assert!(body.chars().all(|character| character == 'é'));
        assert_eq!(body.len(), 238);
    }
}
