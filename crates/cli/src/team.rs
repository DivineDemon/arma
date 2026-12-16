//! Dashboard-less inspection of a recovered team run.

use std::{
    ffi::OsString,
    path::Path,
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use arma_domain::{ArtifactRef, Role, Sha256Digest, UtcTimestamp};
use arma_store::{
    StateDirs, TeamEvidenceKind, TeamResumeAction, TeamRunView, TeamTaskStatus, TeamTaskView,
};

pub const USAGE: &str =
    "  arma team inspect [--json] <state-dir> <project-id> <root-task-id> <node-id>";

const HELP: &str = "\
Usage:
  arma team inspect [--json] <state-dir> <project-id> <root-task-id> <node-id>

Rebuild one team from its journal and print parent, employee, task, model,
effort, status, and linked evidence. Pass --json for the recovered view.
";

pub fn run(args: &[OsString]) -> ExitCode {
    match execute(args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("team: {error}");
            ExitCode::from(error.code())
        }
    }
}

fn execute(args: &[OsString]) -> Result<String, CliError> {
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        return Ok(HELP.to_owned());
    }
    let flags = parse_args(args)?;
    let project = parse_id(&flags.project, "project ID")?;
    let root = parse_id(&flags.root, "root-task ID")?;
    let node = parse_id(&flags.node, "node ID")?;
    let dirs = StateDirs::with_root(Path::new(&flags.state))
        .map_err(|error| CliError::Fail(error.to_string()))?;
    let store = dirs
        .open_project(project)
        .map_err(|error| CliError::Fail(error.to_string()))?;
    let now = UtcTimestamp::from_unix_millis(wall_ms()?);
    let view = store
        .recover_team_run(root, node, now)
        .map_err(|error| CliError::Fail(error.to_string()))?;
    if flags.json {
        view_json(&view)
    } else {
        render(&store, &view)
    }
}

struct Flags {
    json: bool,
    state: OsString,
    project: OsString,
    root: OsString,
    node: OsString,
}

fn parse_args(args: &[OsString]) -> Result<Flags, CliError> {
    let mut json = false;
    let mut saw_inspect = false;
    let mut position = Vec::new();
    for arg in args {
        if !saw_inspect {
            if arg == "inspect" {
                saw_inspect = true;
                continue;
            }
            return Err(CliError::Usage("team expects subcommand inspect".into()));
        }
        if arg == "--json" {
            if json {
                return Err(CliError::Usage(
                    "team inspect --json was given twice".into(),
                ));
            }
            json = true;
            continue;
        }
        if arg == "--help" || arg == "-h" {
            return Err(CliError::ShowHelp);
        }
        let text = arg
            .to_str()
            .ok_or_else(|| CliError::Usage("team inspect arguments must be UTF-8".into()))?;
        if text.starts_with('-') {
            return Err(CliError::Usage(format!(
                "unknown team inspect argument {text}"
            )));
        }
        position.push(arg.clone());
    }
    if !saw_inspect {
        return Err(CliError::Usage("team expects subcommand inspect".into()));
    }
    let [state, project, root, node] = position.as_slice() else {
        return Err(CliError::Usage(
            "team inspect expects a state directory, project, root task, and node".into(),
        ));
    };
    Ok(Flags {
        json,
        state: state.clone(),
        project: project.clone(),
        root: root.clone(),
        node: node.clone(),
    })
}

fn view_json(view: &TeamRunView) -> Result<String, CliError> {
    let members = view
        .members
        .iter()
        .map(|member| {
            Ok(serde_json::json!({
                "agent": member.agent,
                "manager": member.manager,
                "role": role_name(member.role)?,
            }))
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    let tasks = view
        .tasks
        .iter()
        .map(|task| {
            Ok(serde_json::json!({
                "parent": task.parent,
                "employee": task.employee,
                "role": role_name(task.role)?,
                "task": task.task,
                "objective": task.objective,
                "model": task.model,
                "effort": task.effort,
                "status": status_name(task.status),
                "evidence": task.evidence.iter().map(|item| serde_json::json!({
                    "attempt": item.attempt,
                    "late": item.late,
                    "kind": evidence_name(item.kind),
                    "artifacts": item.artifacts,
                })).collect::<Vec<_>>(),
                "resume": resume_json(task.resume),
            }))
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    let value = serde_json::json!({
        "root_task_id": view.root_task_id,
        "node_id": view.node_id,
        "lead": view.lead,
        "members": members,
        "tasks": tasks,
    });
    serde_json::to_string_pretty(&value).map_err(|error| CliError::Fail(error.to_string()))
}

fn resume_json(action: TeamResumeAction) -> serde_json::Value {
    match action {
        TeamResumeAction::Hold => serde_json::json!({"action": "hold"}),
        TeamResumeAction::Reassign(reason) => serde_json::json!({
            "action": "reassign",
            "reason": reason,
        }),
    }
}

fn render(store: &arma_store::Store, view: &TeamRunView) -> Result<String, CliError> {
    let mut output = format!(
        "Team run\nRoot: {}\nNode: {}\nLead: {}\n",
        view.root_task_id, view.node_id, view.lead
    );
    for member in &view.members {
        output.push_str(&format!(
            "Member: {} role {} parent {}\n",
            member.agent,
            role_name(member.role)?,
            parent_label(member.manager)
        ));
    }
    for task in &view.tasks {
        output.push_str(&format_task(task)?);
        for evidence in &task.evidence {
            let late = if evidence.late { ", late" } else { "" };
            output.push_str(&format!(
                "Evidence kind: {} attempt {}{late}\n",
                evidence_name(evidence.kind),
                evidence.attempt
            ));
            for artifact in &evidence.artifacts {
                verify(store, artifact, &mut output)?;
            }
        }
    }
    Ok(output)
}

fn format_task(task: &TeamTaskView) -> Result<String, CliError> {
    let model = match &task.model {
        Some(route) => format!("{} {}", route.provider_id.0, route.model_id.0),
        None => "unspecified".into(),
    };
    let effort = task
        .effort
        .as_ref()
        .map(|effort| effort.0.clone())
        .unwrap_or_else(|| "unspecified".into());
    Ok(format!(
        "Parent: {}\nEmployee: {} role {}\nTask: {} {}\nModel: {model}\nEffort: {effort}\nStatus: {}\nResume: {}\n",
        parent_label(task.parent),
        task.employee,
        role_name(task.role)?,
        task.task,
        task.objective,
        status_name(task.status),
        resume_name(task.resume),
    ))
}

fn verify(
    store: &arma_store::Store,
    artifact: &ArtifactRef,
    output: &mut String,
) -> Result<(), CliError> {
    let bytes = store
        .read_artifact(artifact)
        .map_err(|error| CliError::Fail(error.to_string()))?;
    output.push_str(&format!(
        "Evidence: {} ({}, {} bytes, verified)\n",
        hex(artifact.digest),
        artifact.media_type,
        artifact.byte_length
    ));
    let _ = bytes;
    Ok(())
}

fn parent_label(parent: Option<arma_domain::AgentId>) -> String {
    match parent {
        Some(agent) => agent.to_string(),
        None => "task authority".into(),
    }
}

fn role_name(role: Role) -> Result<String, CliError> {
    let encoded =
        serde_json::to_string(&role).map_err(|error| CliError::Fail(error.to_string()))?;
    Ok(encoded.trim_matches('"').to_owned())
}

fn status_name(status: TeamTaskStatus) -> &'static str {
    match status {
        TeamTaskStatus::Unassigned => "unassigned",
        TeamTaskStatus::Assigned => "assigned",
        TeamTaskStatus::Acknowledged => "acknowledged",
        TeamTaskStatus::Started => "started",
        TeamTaskStatus::FailedBeforeStart => "failed_before_start",
        TeamTaskStatus::Succeeded => "succeeded",
        TeamTaskStatus::Failed => "failed",
    }
}

fn evidence_name(kind: TeamEvidenceKind) -> &'static str {
    match kind {
        TeamEvidenceKind::Progress => "progress",
        TeamEvidenceKind::Result => "result",
        TeamEvidenceKind::Escalation => "escalation",
    }
}

fn resume_name(action: TeamResumeAction) -> String {
    match action {
        TeamResumeAction::Hold => "hold".into(),
        TeamResumeAction::Reassign(reason) => format!("reassign {reason:?}"),
    }
}

fn wall_ms() -> Result<i64, CliError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CliError::Fail("system clock is before the unix epoch".into()))?;
    i64::try_from(elapsed.as_millis())
        .map_err(|_| CliError::Fail("system clock is out of range".into()))
}

fn parse_id<T: std::str::FromStr>(raw: &OsString, label: &str) -> Result<T, CliError> {
    raw.to_str()
        .ok_or_else(|| CliError::Usage(format!("{label} must be UTF-8")))?
        .parse()
        .map_err(|_| CliError::Usage(format!("invalid {label}")))
}

fn hex(digest: Sha256Digest) -> String {
    digest.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

enum CliError {
    Usage(String),
    ShowHelp,
    Fail(String),
}

impl CliError {
    fn code(&self) -> u8 {
        match self {
            Self::Usage(_) | Self::ShowHelp => 2,
            Self::Fail(_) => 1,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(message) => write!(formatter, "{message}\n{HELP}"),
            Self::ShowHelp => write!(formatter, "{HELP}"),
            Self::Fail(message) => write!(formatter, "{message}"),
        }
    }
}
