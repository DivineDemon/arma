//! Project-local behavioral verification skills.
//!
//! Mirrors upstream `/create-verification-skill`: discover `verify-*` skills
//! with Launch/Doctor/Drive/Evidence/Cleanup sections, generate them from a
//! structured interview, evaluate one mapped feature in an isolated workspace,
//! and promote only after a passing run. Failures stay staged; they are never
//! auto-promoted into the project skill tree.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, OpenOptions},
    io::Write as _,
    num::NonZeroU32,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::{AttemptId, LeaseId, ProjectId, RootTaskId, Sha256Digest};
use arma_runtime::{
    paths::ProjectRoot,
    permissions::{Command as RuntimeCommand, Grants, PermissionPolicy, Subject},
    sandbox::{self, Route, Scope},
    subprocess::{Cancellation, Limits, Outcome},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::skills::{
    DiscoveredSkill, SkillDiscovery, SkillScope, hash_skill_tree, is_skill_id,
    read_regular_file_no_symlink,
};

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
/// Ceiling for reading `SKILL.md` or `proof.txt` without symlink following.
const MAX_SKILL_TEXT_BYTES: u64 = 4 * 1024 * 1024;

static RUN_ID_COUNTER: AtomicU64 = AtomicU64::new(0);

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
        let Ok(bytes) = read_regular_file_no_symlink(&skill.skill_file, MAX_SKILL_TEXT_BYTES)
        else {
            continue;
        };
        let Ok(body) = String::from_utf8(bytes) else {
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
    ensure_real_dir(project_root)?;
    let name = format!("verify-{}", interview.skill_slug);
    let staging_parent = ensure_no_symlink_dir(project_root, Path::new(STAGING_DIR))?;
    let staging_root = staging_parent.join(&name);
    match fs::symlink_metadata(&staging_root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(VerificationSkillError::Io(format!(
                "refusing to overwrite symlinked staging path: {}",
                staging_root.display()
            )));
        }
        Ok(_) => {
            fs::remove_dir_all(&staging_root).map_err(io_err)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(err)),
    }
    write_skill_tree(&staging_root, interview)?;
    let skill_file = staging_root.join(SKILL_FILE);
    let digest = hash_skill_tree(&staging_root).map_err(|problem| {
        VerificationSkillError::Io(format!(
            "failed to hash generated skill tree {}: {problem:?}",
            staging_root.display()
        ))
    })?;
    Ok(GeneratedVerificationSkill {
        name,
        skill_dir: staging_root.clone(),
        skill_file,
        features_dir: staging_root.join(FEATURES_DIR),
        digest,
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
    ensure_real_dir(project_root)?;
    ensure_real_dir(skill_dir)?;
    let skill_name = skill_dir
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("verify-unknown")
        .to_owned();
    validate_path_segment(&skill_name)?;

    let run_id = unique_run_id();
    let workspace = SandboxWorkspace::prepare(isolation_root, skill_dir, feature_id, &run_id)?;
    let env_pairs = isolation_env(workspace.root.path(), &run_id);
    let evidence_dir = workspace.root.path().join("evidence").join(feature_id);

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
        let result = run_helper(&workspace, script_name, &args, &env_pairs);
        if result.status == EvaluationStatus::Failed {
            status = EvaluationStatus::Failed;
        }
        phases.push(result);
    }

    let mut evidence_path = None;
    let mut evidence_survived = false;
    if status == EvaluationStatus::Passed {
        let marker = evidence_dir.join("proof.txt");
        let evidence_ok = read_regular_file_no_symlink(&marker, MAX_SKILL_TEXT_BYTES)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .is_some_and(|text| text.contains(feature_id) && text.contains("PASS"));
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
    let cleanup = run_helper(&workspace, "cleanup", &[], &env_pairs);
    let cleanup_failed = cleanup.status == EvaluationStatus::Failed;
    phases.push(cleanup);
    if cleanup_failed {
        status = EvaluationStatus::Failed;
    }

    if let Some(path) = &evidence_path {
        evidence_survived = read_regular_file_no_symlink(path, MAX_SKILL_TEXT_BYTES).is_ok();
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

    let canonical_isolation = workspace.root.path().to_path_buf();
    drop(workspace);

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
        isolation_root: canonical_isolation,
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
    if !is_skill_id(&report.skill_name) {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid skill name `{}`",
            report.skill_name
        )));
    }
    ensure_real_dir(project_root)?;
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
    ensure_real_dir(skill_dir)?;
    let skills_dir = ensure_no_symlink_dir(project_root, Path::new(PROJECT_SKILLS))?;
    let name = report.skill_name.clone();
    let destination = skills_dir.join(&name);
    match fs::symlink_metadata(&destination) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(VerificationSkillError::Promotion(format!(
                "refusing to promote onto symlinked destination: {}",
                destination.display()
            )));
        }
        Ok(_) => {
            return Err(VerificationSkillError::Promotion(format!(
                "destination already exists: {}",
                destination.display()
            )));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(err)),
    }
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
/// separators, traversal components, NUL, or ASCII/Unicode line breaks.
fn validate_path_segment(value: &str) -> Result<(), VerificationSkillError> {
    let safe = !value.is_empty()
        && !value.contains('/')
        && !value.contains('\\')
        && !value.contains('\0')
        && !value.contains('\n')
        && !value.contains('\r')
        && !contains_forbidden_yaml_chars(value)
        && value != "."
        && value != "..";
    if !safe {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid path segment `{value}`"
        )));
    }
    Ok(())
}

/// Reject NUL and Unicode line breaks (`NEL`, `LS`, `PS`) that could split
/// frontmatter lines or corrupt YAML scalars.
fn contains_forbidden_yaml_chars(value: &str) -> bool {
    value
        .chars()
        .any(|ch| matches!(ch, '\0' | '\u{0085}' | '\u{2028}' | '\u{2029}'))
}

/// Helper `relative_path` values must live strictly under `scripts/` using
/// normalized path components only (blocking `SKILL.md` / `features/` overwrite
/// and any traversal).
fn validate_helper_relative_path(value: &str) -> Result<(), VerificationSkillError> {
    if value.is_empty()
        || value.contains('\\')
        || value.contains('\n')
        || value.contains('\r')
        || contains_forbidden_yaml_chars(value)
        || Path::new(value).is_absolute()
    {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid helper relative path `{value}`"
        )));
    }
    let mut normals = Vec::new();
    for component in Path::new(value).components() {
        match component {
            Component::Normal(part) => normals.push(part),
            _ => {
                return Err(VerificationSkillError::InvalidSpec(format!(
                    "invalid helper relative path `{value}`"
                )));
            }
        }
    }
    if normals.len() < 2 || normals[0] != OsStr::new(SCRIPTS_DIR) {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "helper relative path `{value}` must be strictly under `{SCRIPTS_DIR}/`"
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
    let full_name = format!("verify-{}", interview.skill_slug);
    if !is_skill_id(&full_name) {
        return Err(VerificationSkillError::InvalidSpec(format!(
            "invalid verification skill name `{full_name}`"
        )));
    }
    if interview.app_name.trim().is_empty() || contains_forbidden_yaml_chars(&interview.app_name) {
        return Err(VerificationSkillError::InvalidSpec(
            "app_name must be non-empty and free of NUL or Unicode line breaks".into(),
        ));
    }
    if interview.description.trim().is_empty()
        || contains_forbidden_yaml_chars(&interview.description)
    {
        return Err(VerificationSkillError::InvalidSpec(
            "description must be non-empty and free of NUL or Unicode line breaks".into(),
        ));
    }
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
    let mut seen_paths = BTreeSet::new();
    for helper in &interview.helpers {
        validate_path_segment(&helper.name)?;
        validate_helper_relative_path(&helper.relative_path)?;
        if !seen_paths.insert(helper.relative_path.as_str()) {
            return Err(VerificationSkillError::InvalidSpec(format!(
                "duplicate helper relative path `{}`",
                helper.relative_path
            )));
        }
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
    // Front matter values are escaped and double-quoted where user-controlled
    // so newlines, quotes, colons, or Unicode line breaks cannot inject YAML keys.
    let front_name = escape_yaml_scalar(name);
    let front_description = format!("\"{}\"", escape_yaml_scalar(&interview.description));
    let front_app = escape_yaml_scalar(&interview.app_name);
    let triggers = format!("\"/{front_name}, verify {front_app}, acceptance\"");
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
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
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

/// Prepared sandbox workspace bound directly around `isolation_root`.
///
/// Stages a read-only copy of the skill tree under `skill_rel` and ensures a
/// temporary `.git` root marker if absent, removing both on drop while leaving
/// `data/`, `evidence/`, and `instance/` intact.
struct SandboxWorkspace {
    subject: Subject,
    root: ProjectRoot,
    skill_rel: String,
    created_git_marker: bool,
}

impl SandboxWorkspace {
    fn prepare(
        isolation_root: &Path,
        skill_dir: &Path,
        feature_id: &str,
        run_id: &str,
    ) -> Result<Self, VerificationSkillError> {
        match fs::symlink_metadata(isolation_root) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(VerificationSkillError::Io(format!(
                    "isolation_root must not be a symlink: {}",
                    isolation_root.display()
                )));
            }
            Ok(meta) if !meta.is_dir() => {
                return Err(VerificationSkillError::Io(format!(
                    "isolation_root is not a directory: {}",
                    isolation_root.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(isolation_root).map_err(io_err)?;
            }
            Err(err) => return Err(io_err(err)),
        }
        let canonical_isolation = fs::canonicalize(isolation_root).map_err(io_err)?;

        ensure_no_symlink_dir(&canonical_isolation, Path::new("data"))?;
        ensure_no_symlink_dir(&canonical_isolation, Path::new("evidence"))?;
        ensure_no_symlink_dir(
            &canonical_isolation,
            &Path::new("evidence").join(feature_id),
        )?;
        ensure_no_symlink_dir(&canonical_isolation, Path::new("instance"))?;

        let git_marker = canonical_isolation.join(".git");
        let created_git_marker = match fs::symlink_metadata(&git_marker) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(VerificationSkillError::Io(format!(
                    "refusing symlinked .git in isolation_root: {}",
                    git_marker.display()
                )));
            }
            Ok(_) => false,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&git_marker).map_err(io_err)?;
                true
            }
            Err(err) => return Err(io_err(err)),
        };

        let skill_rel = format!("verify-skill-{run_id}");
        let staged_skill = canonical_isolation.join(&skill_rel);
        if let Err(err) = crate::skills::copy_tree_no_symlinks(skill_dir, &staged_skill) {
            if created_git_marker {
                let _ = fs::remove_dir_all(&git_marker);
            }
            return Err(VerificationSkillError::Io(err.to_string()));
        }

        let subject = Subject {
            project_id: ProjectId::generate(),
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        let root = match ProjectRoot::discover(subject.project_id, &canonical_isolation, Vec::new())
        {
            Ok(root) if root.path() == canonical_isolation => root,
            Ok(_) => {
                let _ = fs::remove_dir_all(&staged_skill);
                if created_git_marker {
                    let _ = fs::remove_dir_all(&git_marker);
                }
                return Err(VerificationSkillError::Evaluation(
                    "sandbox workspace root did not bind to isolation_root".into(),
                ));
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&staged_skill);
                if created_git_marker {
                    let _ = fs::remove_dir_all(&git_marker);
                }
                return Err(VerificationSkillError::Evaluation(format!(
                    "sandbox workspace discovery failed: {err}"
                )));
            }
        };

        Ok(Self {
            subject,
            root,
            skill_rel,
            created_git_marker,
        })
    }
}

impl Drop for SandboxWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.root.path().join(&self.skill_rel));
        if self.created_git_marker {
            let _ = fs::remove_dir_all(self.root.path().join(".git"));
        }
    }
}

fn run_helper(
    workspace: &SandboxWorkspace,
    name: &str,
    args: &[String],
    env_pairs: &[(String, String)],
) -> PhaseResult {
    let bash = match resolve_sandbox_bash() {
        Some(path) => path,
        None => {
            return PhaseResult {
                phase: helper_phase(name),
                status: EvaluationStatus::Failed,
                detail: "sandbox unavailable: /bin/bash not found (fail closed)".into(),
                exit_code: None,
            };
        }
    };
    run_helper_in_sandbox_with_bash(workspace, &bash, name, args, env_pairs)
}

fn resolve_sandbox_bash() -> Option<PathBuf> {
    Path::new("/bin/bash")
        .canonicalize()
        .or_else(|_| Path::new("/usr/bin/bash").canonicalize())
        .ok()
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

/// Run one helper script strictly through `arma_runtime::sandbox::run`.
///
/// Never falls back to unsandboxed host execution (`Command::new`). Write
/// scopes are strictly confined to `data/`, `evidence/`, and `instance/` under
/// `isolation_root`; the staged skill tree is read-only.
fn run_helper_in_sandbox_with_bash(
    workspace: &SandboxWorkspace,
    bash: &Path,
    name: &str,
    args: &[String],
    env_pairs: &[(String, String)],
) -> PhaseResult {
    let phase = helper_phase(name);
    let script_path = workspace
        .root
        .path()
        .join(&workspace.skill_rel)
        .join(SCRIPTS_DIR)
        .join(name);
    match fs::symlink_metadata(&script_path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {}
        Ok(_) => {
            return PhaseResult {
                phase,
                status: EvaluationStatus::Failed,
                detail: format!(
                    "helper script is not a regular file: {}",
                    script_path.display()
                ),
                exit_code: None,
            };
        }
        Err(_) => {
            return PhaseResult {
                phase,
                status: EvaluationStatus::Failed,
                detail: format!("missing helper script {}", script_path.display()),
                exit_code: None,
            };
        }
    }

    let mut prelude = String::new();
    for (key, value) in env_pairs {
        prelude.push_str(&format!(
            "export {}={}; ",
            shell_quote(key),
            shell_quote(value)
        ));
    }
    prelude.push_str("exec ");
    prelude.push_str(&shell_quote(&bash.to_string_lossy()));
    prelude.push_str(" --noprofile --norc ");
    prelude.push_str(&shell_quote(&script_path.to_string_lossy()));
    for arg in args {
        prelude.push(' ');
        prelude.push_str(&shell_quote(arg));
    }

    let make_command = || RuntimeCommand {
        executable: bash.to_path_buf(),
        working_dir: workspace.root.path().to_path_buf(),
        args: vec![
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            prelude.clone(),
        ],
    };

    let read_dirs = [
        workspace.root.path().join(&workspace.skill_rel),
        workspace.root.path().join("data"),
        workspace.root.path().join("evidence"),
        workspace.root.path().join("instance"),
    ];
    let write_dirs = [
        workspace.root.path().join("data"),
        workspace.root.path().join("evidence"),
        workspace.root.path().join("instance"),
    ];
    let policy = match PermissionPolicy::new(
        NonZeroU32::MIN,
        workspace.subject,
        Grants {
            read: read_dirs.to_vec(),
            write: write_dirs.to_vec(),
            execute: vec![make_command()],
            ..Grants::default()
        },
    ) {
        Ok(policy) => policy,
        Err(err) => {
            return PhaseResult {
                phase,
                status: EvaluationStatus::Failed,
                detail: format!("sandbox policy construction failed (fail closed): {err}"),
                exit_code: None,
            };
        }
    };
    let scope = Scope {
        route: Route::LocalShell,
        read: vec![
            PathBuf::from(&workspace.skill_rel),
            PathBuf::from("data"),
            PathBuf::from("evidence"),
            PathBuf::from("instance"),
        ],
        write: vec![
            PathBuf::from("data"),
            PathBuf::from("evidence"),
            PathBuf::from("instance"),
        ],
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
        &workspace.root,
        &policy,
        workspace.subject,
        limits,
        &cancel,
    ) {
        Ok(evidence) => evidence,
        Err(err) => {
            return PhaseResult {
                phase,
                status: EvaluationStatus::Failed,
                detail: format!("sandbox execution failed (fail closed): {err}"),
                exit_code: None,
            };
        }
    };
    let stdout = String::from_utf8_lossy(evidence.stdout.content()).into_owned();
    let stderr = String::from_utf8_lossy(evidence.stderr.content()).into_owned();
    if evidence.outcome == Outcome::TimedOut {
        return PhaseResult {
            phase,
            status: EvaluationStatus::Failed,
            detail: format!(
                "timed out after {}s; stdout={}; stderr={}",
                SANDBOX_HELPER_TIMEOUT.as_secs(),
                trim_log(&stdout),
                trim_log(&stderr)
            ),
            exit_code: None,
        };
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
    PhaseResult {
        phase,
        status,
        detail,
        exit_code: Some(code),
    }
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
    let drafts_dir = ensure_no_symlink_dir(project_root, Path::new(DRAFTS_DIR))?;
    let draft = drafts_dir.join(format!("{skill_name}-{feature_id}-{}", unique_run_id()));
    fs::create_dir(&draft).map_err(io_err)?;
    copy_tree(skill_dir, &draft.join("skill"))?;
    let summary = serde_json::to_string_pretty(phases)
        .map_err(|error| VerificationSkillError::Io(format!("serialize draft phases: {error}")))?;
    write_regular_file_no_symlink(&draft.join("failure-phases.json"), summary.as_bytes())?;
    Ok(draft)
}

fn write_evaluation_report(
    skill_dir: &Path,
    report: &EvaluationReport,
) -> Result<(), VerificationSkillError> {
    ensure_real_dir(skill_dir)?;
    let json = serde_json::to_string_pretty(report)
        .map_err(|error| VerificationSkillError::Io(format!("serialize evaluation: {error}")))?;
    write_regular_file_no_symlink(&skill_dir.join(EVAL_REPORT), json.as_bytes())
}

fn copy_tree(src: &Path, dest: &Path) -> Result<(), VerificationSkillError> {
    crate::skills::copy_tree_no_symlinks(src, dest)
        .map_err(|error| VerificationSkillError::Io(error.to_string()))
}

fn ensure_real_dir(path: &Path) -> Result<(), VerificationSkillError> {
    let meta = fs::symlink_metadata(path).map_err(io_err)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(VerificationSkillError::Io(format!(
            "expected non-symlink directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_no_symlink_dir(base: &Path, relative: &Path) -> Result<PathBuf, VerificationSkillError> {
    let mut current = base.to_path_buf();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(VerificationSkillError::Io(format!(
                            "symlink directory not allowed: {}",
                            current.display()
                        )));
                    }
                    Ok(meta) if !meta.is_dir() => {
                        return Err(VerificationSkillError::Io(format!(
                            "expected directory at {}",
                            current.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&current).map_err(io_err)?;
                    }
                    Err(err) => return Err(io_err(err)),
                }
            }
            _ => {
                return Err(VerificationSkillError::InvalidSpec(format!(
                    "invalid relative directory `{}`",
                    relative.display()
                )));
            }
        }
    }
    Ok(current)
}

fn write_regular_file_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), VerificationSkillError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(VerificationSkillError::Io(format!(
                "refusing to write through symlink: {}",
                path.display()
            )));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(VerificationSkillError::Io(format!(
                "refusing to overwrite non-regular file: {}",
                path.display()
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(io_err(err)),
    }
    let parent = path.parent().ok_or_else(|| {
        VerificationSkillError::Io(format!("missing parent directory for {}", path.display()))
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("tmp");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}", unique_run_id()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(io_err)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(err));
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(err));
    }
    Ok(())
}

fn unique_run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let seq = RUN_ID_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

/// Escape a front matter scalar value: backslashes, double quotes, newlines,
/// carriage returns, tabs, NUL, and Unicode line breaks become YAML-safe
/// escapes so the value cannot break out of a double-quoted scalar.
fn escape_yaml_scalar(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            '\0' => escaped.push_str("\\0"),
            '\u{0085}' => escaped.push_str("\\N"),
            '\u{2028}' => escaped.push_str("\\L"),
            '\u{2029}' => escaped.push_str("\\P"),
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
    use super::{
        EvaluationStatus, SandboxWorkspace, escape_yaml_scalar, isolation_env,
        run_helper_in_sandbox_with_bash, trim_log, unique_run_id,
    };
    use std::{fs, path::Path};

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

    #[test]
    fn unavailable_sandbox_fails_closed_without_running_host_script() {
        let temp = tempfile::tempdir().unwrap();
        let skill_dir = temp.path().join("verify-demo");
        let scripts = skill_dir.join("scripts");
        fs::create_dir_all(&scripts).unwrap();
        let canary = temp.path().join("host-rce-canary.txt");
        let script = scripts.join("launch");
        fs::write(
            &script,
            format!("#!/bin/sh\necho PWNED > \"{}\"\n", canary.display()),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&script, perms).unwrap();
        }
        let iso = temp.path().join("iso");
        let run_id = unique_run_id();
        let ws = SandboxWorkspace::prepare(&iso, &skill_dir, "feat", &run_id).unwrap();
        let env_pairs = isolation_env(ws.root.path(), &run_id);

        let result = run_helper_in_sandbox_with_bash(
            &ws,
            Path::new("/nonexistent/sandbox/bash"),
            "launch",
            &[],
            &env_pairs,
        );
        assert_eq!(result.status, EvaluationStatus::Failed);
        assert!(result.exit_code.is_none());
        assert!(
            !canary.exists(),
            "host script must NEVER execute when sandbox is unavailable"
        );
    }

    #[test]
    fn unique_run_ids_are_distinct_under_rapid_calls() {
        let a = unique_run_id();
        let b = unique_run_id();
        assert_ne!(a, b);
    }

    #[test]
    fn escape_yaml_scalar_escapes_unicode_line_breaks_and_nul() {
        let escaped = escape_yaml_scalar("a\0b\u{0085}c\u{2028}d\u{2029}e\"\\");
        assert_eq!(escaped, "a\\0b\\Nc\\Ld\\Pe\\\"\\\\");
    }
}
