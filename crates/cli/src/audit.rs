use std::{ffi::OsString, io::Write, path::Path, process::ExitCode};

use arma_domain::{ArtifactRef, EventId, EventPayload, EvidenceKind, RootTaskId, Sha256Digest};
use arma_store::{StateDirs, Store};

pub const USAGE: &str = "  arma audit <state-dir> <project-id> handoff <root-task-id>\n  arma audit <state-dir> <project-id> event <event-id>\n  arma audit <state-dir> <project-id> evidence <sha256-hex>";

pub fn run(args: &[OsString]) -> ExitCode {
    let [state_dir, project, kind, id] = args else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let result = (|| {
        let project = project
            .to_str()
            .ok_or("project ID must be UTF-8")?
            .parse()
            .map_err(|_| "invalid project ID")?;
        let dirs = StateDirs::with_root(Path::new(state_dir)).map_err(|e| e.to_string())?;
        let store = dirs.open_project(project).map_err(|e| e.to_string())?;
        match kind.to_str() {
            Some("handoff") => handoffs(&store, id),
            Some("event") => event(&store, id),
            Some("evidence") => evidence(&store, id).and_then(|bytes| {
                // Evidence retrieval is byte exact. Metadata is sent to stderr so
                // stdout can be redirected directly to a file without alteration.
                eprintln!("Verified evidence bytes: {}", bytes.len());
                std::io::stdout()
                    .lock()
                    .write_all(&bytes)
                    .map_err(|error| format!("could not write evidence to stdout: {error}"))?;
                Ok(String::new())
            }),
            _ => Err(format!("unknown audit lookup\n{USAGE}")),
        }
    })();
    match result {
        Ok(output) => {
            print!("{output}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("audit: {error}");
            ExitCode::FAILURE
        }
    }
}

fn handoffs(store: &Store, raw: &OsString) -> Result<String, String> {
    let task: RootTaskId = parse_id(raw, "root-task ID")?;
    let mut output = String::new();
    let refs = store.list_artifact_metadata().map_err(|e| e.to_string())?;
    let mut count = 0;
    for reference in refs
        .iter()
        .filter(|reference| reference.media_type == arma_domain::HANDOFF_MEDIA_TYPE)
    {
        let bytes = store.read_artifact(reference).map_err(|e| e.to_string())?;
        let handoff =
            arma_domain::Handoff::decode(&bytes, reference.digest).map_err(|e| e.to_string())?;
        if handoff.target.project != store.project_id().ok_or("not a project store")?
            || handoff.target.root_task != task
        {
            continue;
        }
        count += 1;
        output.push_str(&format!(
            "Handoff {}\nTask: {}\nWork unit: {}\nAttempt: {}\nJournal position: {}\nObjective: {}\nCompleted units: {}\nPending units: {}\nRequirements: {}\nUnresolved issues: {}\nEvidence: {}\nWorkspace revision: {:?}\n",
            hex(reference.digest.0), handoff.target.root_task, handoff.target.work_unit,
            handoff.target.attempt, handoff.journal_position, handoff.task.objective,
            handoff.task.completed.len(), handoff.task.pending.len(),
            handoff.notes.requirements.len(), handoff.notes.unresolved_issues.len(),
            handoff.notes.evidence.len(), handoff.workspace.revision,
        ));
        output.push_str("Handoff JSON:\n");
        output.push_str(&String::from_utf8_lossy(&bytes));
        output.push('\n');
        let workspace_diff = match &handoff.workspace.changes {
            arma_domain::HandoffChanges::Clean => None,
            arma_domain::HandoffChanges::Diff { artifact } => Some(artifact),
        };
        for evidence in handoff
            .notes
            .evidence
            .iter()
            .chain(
                handoff
                    .task
                    .decisions
                    .iter()
                    .flat_map(|decision| &decision.evidence),
            )
            .chain(workspace_diff)
        {
            verify_and_print(store, evidence, &mut output)?;
        }
    }
    if count == 0 {
        return Err(format!("no retained handoff found for task {task}"));
    }
    Ok(output)
}

fn event(store: &Store, raw: &OsString) -> Result<String, String> {
    let id: EventId = parse_id(raw, "event ID")?;
    let found = store
        .replay_events()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|event| event.id == id)
        .ok_or_else(|| format!("event {id} not found in this project scope"))?;
    let encoded = serde_json::to_string_pretty(&found).map_err(|e| e.to_string())?;
    let mut output = format!("Event {id}\n{encoded}\n");
    for reference in payload_evidence(&found.payload) {
        verify_and_print(store, reference, &mut output)?;
    }
    Ok(output)
}

fn evidence(store: &Store, raw: &OsString) -> Result<Vec<u8>, String> {
    let digest = parse_digest(raw)?;
    let references = store.artifact_metadata(digest).map_err(|e| e.to_string())?;
    if references.is_empty() {
        return Err(format!(
            "evidence {} not found in this project scope",
            hex(digest.0)
        ));
    }
    store
        .read_artifact(&references[0])
        .map_err(|e| e.to_string())
}

fn payload_evidence(payload: &EventPayload) -> Vec<&ArtifactRef> {
    match payload {
        EventPayload::OutcomeRecorded(record) => record.evidence.iter().collect(),
        EventPayload::DecisionRecorded(record) => record.evidence.iter().collect(),
        EventPayload::ArchitectureDecisionRecorded(record) => record
            .sources
            .iter()
            .filter_map(|item| match &item.source {
                EvidenceKind::ArtifactDigest { artifact } => Some(artifact),
                EvidenceKind::Benchmark {
                    artifact: Some(artifact),
                    ..
                } => Some(artifact),
                _ => None,
            })
            .collect(),
        EventPayload::SkillRecorded { artifact, .. }
        | EventPayload::MemoryRecorded { artifact, .. }
        | EventPayload::PolicyVersionRecorded { artifact, .. } => vec![artifact],
        EventPayload::StructuredMemoryRecorded(record) => vec![&record.evidence.artifact],
        EventPayload::EvaluationCaseRecorded(record) => vec![&record.input],
        EventPayload::TranscriptCompacted(record) => std::iter::once(&record.summary)
            .chain(&record.archive_manifest)
            .collect(),
        _ => Vec::new(),
    }
}

fn verify_and_print(
    store: &Store,
    reference: &ArtifactRef,
    output: &mut String,
) -> Result<(), String> {
    let bytes = store.read_artifact(reference).map_err(|e| e.to_string())?;
    output.push_str(&format!(
        "Evidence {} ({}, {} bytes, verified SHA-256):\n",
        hex(reference.digest.0),
        reference.media_type,
        reference.byte_length
    ));
    output.push_str(&String::from_utf8_lossy(&bytes));
    if !bytes.ends_with(b"\n") {
        output.push('\n');
    }
    Ok(())
}

fn parse_id<T: std::str::FromStr>(raw: &OsString, label: &str) -> Result<T, String> {
    raw.to_str()
        .ok_or_else(|| format!("{label} must be UTF-8"))?
        .parse()
        .map_err(|_| format!("invalid {label}"))
}

fn parse_digest(raw: &OsString) -> Result<Sha256Digest, String> {
    let text = raw.to_str().ok_or("evidence ID must be UTF-8")?;
    if text.len() != 64 {
        return Err("evidence ID must be a 64-character SHA-256 hex digest".into());
    }
    let mut bytes = [0; 32];
    for (index, pair) in text.as_bytes().chunks_exact(2).enumerate() {
        let digit = |byte| match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        };
        bytes[index] = digit(pair[0])
            .zip(digit(pair[1]))
            .map(|(a, b)| a * 16 + b)
            .ok_or("evidence ID contains non-hexadecimal characters")?;
    }
    Ok(Sha256Digest(bytes))
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
