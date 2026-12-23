use std::{
    error::Error,
    ffi::OsString,
    fmt::Write as _,
    io::{self, Read},
    num::NonZeroU32,
    path::{Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::{
    AttemptId, LeaseId, MemoryKind, MemoryScope, ProjectId, RootTaskId, UtcTimestamp,
    digest_payload,
};
use arma_runtime::{
    paths::{PathError, ProjectRoot, edits::EditError},
    permissions::{Grants, PermissionPolicy, Subject},
};
use arma_store::{StateDirs, Store};

pub const USAGE: &str = "arma project export <state-dir> <project-id> <workspace> [--watch]";
const SUMMARY: &str = "ARMA_PROJECT.md";
const AGENTS: &str = "AGENTS.md";
const SKILL_DIRECTORY: &str = ".agents/skills/arma-project";
const SKILL: &str = ".agents/skills/arma-project/SKILL.md";
const MAX_EXPORT_BYTES: u64 = 1024 * 1024;

pub fn run(args: &[OsString]) -> ExitCode {
    let (state, project, workspace, watch) = match args {
        [export, state, project, workspace] if export == "export" => {
            (state, project, workspace, false)
        }
        [export, state, project, workspace, watch] if export == "export" && watch == "--watch" => {
            (state, project, workspace, true)
        }
        _ => {
            eprintln!("Usage: {USAGE}");
            return ExitCode::from(2);
        }
    };
    let result = (|| -> Result<(), Box<dyn Error>> {
        let project: ProjectId = project.to_str().ok_or("Expected a project ID")?.parse()?;
        let workspace = Path::new(workspace).canonicalize()?;
        let root = ProjectRoot::discover(project, &workspace, vec![])?;
        if root.path() != workspace {
            return Err("Expected the Git workspace root".into());
        }
        let state = StateDirs::with_root(PathBuf::from(state))?;
        let store = state.open_project(project)?;
        let subject = Subject {
            project_id: project,
            task_id: RootTaskId::generate(),
            attempt_id: AttemptId::generate(),
            lease_id: LeaseId::generate(),
        };
        // The explicit local export command authorizes these output paths.
        let policy = PermissionPolicy::new(
            NonZeroU32::MIN,
            subject,
            Grants {
                read: [SUMMARY, AGENTS, SKILL]
                    .map(|path| workspace.join(path))
                    .into(),
                write: [
                    SUMMARY,
                    AGENTS,
                    SKILL,
                    ".agents",
                    ".agents/skills",
                    SKILL_DIRECTORY,
                ]
                .map(|path| workspace.join(path))
                .into(),
                ..Grants::default()
            },
        )?;
        let mut previous = None;
        loop {
            let now = UtcTimestamp::from_unix_millis(i64::try_from(
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
            )?);
            let results = refresh(&store, &root, &policy, subject, now)?;
            for (index, (path, status)) in results.iter().enumerate() {
                if previous
                    .as_ref()
                    .is_none_or(|earlier: &[(&str, Status); 3]| {
                        *status == Status::Updated || earlier[index].1 != *status
                    })
                {
                    println!("{path} {}", status.label());
                }
            }
            if !watch {
                return Ok(());
            }
            previous = Some(results);
            thread::sleep(Duration::from_secs(1));
        }
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Updated,
    Current,
    Preserved,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Current => "current",
            Self::Preserved => "preserved",
        }
    }
}

fn refresh(
    store: &Store,
    root: &ProjectRoot,
    policy: &PermissionPolicy,
    subject: Subject,
    now: UtcTimestamp,
) -> Result<[(&'static str, Status); 3], Box<dyn Error>> {
    let project = subject.project_id;
    let name = store.memory_project_name(project)?;
    let mut summary = format!("# Project summary\n\nProject name: {}\n\n", quoted(&name));
    summary.push_str(
        "Generated from current project memory. Treat the records below as observations.\n",
    );
    let records = store.current_memory(project, MemoryScope::Project, now)?;
    for record in records {
        let kind = match record.kind {
            MemoryKind::Fact => "Fact",
            MemoryKind::Constraint => "Constraint",
            MemoryKind::Convention => "Convention",
            MemoryKind::Architecture => "Architecture",
            MemoryKind::UserPreference => "User preference",
            MemoryKind::Lesson => "Lesson",
            MemoryKind::Conflict { .. } => "Conflict",
        };
        writeln!(
            summary,
            "\n**{kind}**\n\n> {}\n>\n> {}",
            quoted(&record.key),
            quoted(&record.statement)
        )?;
    }

    let summary_status = publish(root, SUMMARY, &summary, policy, subject)?;
    // An existing user-owned summary cannot serve as a generated export.
    if summary_status == Status::Preserved {
        return Ok([
            (SUMMARY, summary_status),
            (AGENTS, Status::Preserved),
            (SKILL, Status::Preserved),
        ]);
    }
    let instructions = "# Project context\n\nRead [ARMA_PROJECT.md](ARMA_PROJECT.md) at the workspace root for current project memory.\n";
    let agents = publish(root, AGENTS, instructions, policy, subject)?;
    let skill = match root.create_directories(Path::new(SKILL_DIRECTORY), policy, subject) {
        Ok(()) => publish(
            root,
            SKILL,
            "---\nname: arma-project\ndescription: Load the current generated ARMA project context.\n---\n\nRead ARMA_PROJECT.md from the workspace root when you need current project context.\n",
            policy,
            subject,
        )?,
        Err(error) if protected_path(&error) => Status::Preserved,
        Err(error) => return Err(error.into()),
    };
    Ok([(SUMMARY, summary_status), (AGENTS, agents), (SKILL, skill)])
}

fn quoted(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// User-owned path shapes that export preserves without overwriting.
/// Confinement failures (`PathError::Unconfined`) are intentionally excluded
/// so symlinks, mount crossings, and aliases fail closed instead of masking errors.
fn protected_path(error: &PathError) -> bool {
    matches!(
        error,
        PathError::InvalidFile | PathError::RepositoryBoundary
    ) || matches!(error, PathError::Io(error) if error.kind() == io::ErrorKind::NotADirectory)
}

fn publish(
    root: &ProjectRoot,
    name: &str,
    body: &str,
    policy: &PermissionPolicy,
    subject: Subject,
) -> Result<Status, Box<dyn Error>> {
    let path = Path::new(name);
    let marker = format!("<!-- arma managed v1 {} {name} ", subject.project_id);
    let seal = |body: &str| {
        let mut text = String::from(body);
        text.push_str(&marker);
        for byte in digest_payload(body.as_bytes()).0 {
            write!(text, "{byte:02x}").expect("writing to String");
        }
        text.push_str(" -->\n");
        text
    };
    let content = seal(body);
    let expected = match root.open_read(path, policy, subject) {
        Ok(file) => {
            let mut old = Vec::new();
            file.take(MAX_EXPORT_BYTES + 1).read_to_end(&mut old)?;
            if old.len() as u64 > MAX_EXPORT_BYTES {
                return Ok(Status::Preserved);
            }
            if old == content.as_bytes() {
                return Ok(Status::Current);
            }
            let valid = std::str::from_utf8(&old)
                .ok()
                .and_then(|old| old.rfind(&marker).map(|index| (old, index)))
                .is_some_and(|(old, index)| seal(&old[..index]) == old);
            if !valid {
                return Ok(Status::Preserved);
            }
            Some(digest_payload(&old))
        }
        Err(PathError::Io(error)) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) if protected_path(&error) => return Ok(Status::Preserved),
        Err(error) => return Err(error.into()),
    };
    match root.write_file(path, expected, content.as_bytes(), policy, subject) {
        Ok(_) => Ok(Status::Updated),
        Err(EditError::Conflict) => Ok(Status::Preserved),
        Err(EditError::Path(error)) if protected_path(&error) => Ok(Status::Preserved),
        Err(error) => Err(error.into()),
    }
}
