//! Canonical harness transcript, distinct from provider wire messages.
//!
//! Entries are coordinator-authorized facts: pinned instructions, user turns,
//! agent messages, and tool call/result pairs. Compaction creates a summary
//! artifact for navigation; it never replaces the archived authorized input.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    num::NonZeroU64,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    ArtifactRef, AttemptId, Provenance, RootTaskId, SessionId, Sha256Digest, ToolCallId,
    TranscriptEntryId,
};

/// Positive position within one session transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TranscriptSequence(NonZeroU64);

impl TranscriptSequence {
    pub const FIRST: Self = Self(NonZeroU64::MIN);

    pub const fn new(value: NonZeroU64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Instruction hierarchy layer for pinned constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionLayer {
    SystemPolicy,
    ProjectScope,
    TaskConstraint,
    ActivePlan,
}

/// One harness-owned transcript fact. Content lives in content-addressed artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum TranscriptEntryKind {
    InstructionPinned {
        layer: InstructionLayer,
        content: ArtifactRef,
    },
    UserTurn {
        content: ArtifactRef,
    },
    /// Authorized agent text. Not a provider wire delta stream.
    AgentMessage {
        content: ArtifactRef,
    },
    ToolCall {
        id: ToolCallId,
        name: String,
        arguments: ArtifactRef,
    },
    ToolResult {
        id: ToolCallId,
        output: ArtifactRef,
        #[serde(default)]
        failed: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptEntry {
    pub id: TranscriptEntryId,
    pub sequence: TranscriptSequence,
    pub session_id: SessionId,
    pub root_task_id: RootTaskId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<AttemptId>,
    pub kind: TranscriptEntryKind,
    /// When the coordinator authorized this content for the attempt.
    pub authorization: Provenance,
}

/// Compaction records a summary without deleting archived authorized input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptCompaction {
    pub id: TranscriptEntryId,
    pub session_id: SessionId,
    pub root_task_id: RootTaskId,
    pub summary: ArtifactRef,
    /// Inclusive sequence range covered by this compaction.
    pub archived_from: TranscriptSequence,
    pub archived_to: TranscriptSequence,
    /// One artifact per archived entry, in sequence order.
    pub archive_manifest: Vec<ArtifactRef>,
    /// First sequence that remains in the active window after compaction.
    pub active_from: TranscriptSequence,
}

/// Append-only transcript history for one session, including compaction markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum TranscriptRecord {
    Entry(TranscriptEntry),
    Compacted(TranscriptCompaction),
}

/// Exact authorized content reconstructed from artifacts. Independent of summaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizedItem {
    Instruction {
        layer: InstructionLayer,
        bytes: Vec<u8>,
    },
    User {
        bytes: Vec<u8>,
    },
    Agent {
        bytes: Vec<u8>,
    },
    ToolCall {
        id: ToolCallId,
        name: String,
        arguments: Vec<u8>,
    },
    ToolResult {
        id: ToolCallId,
        output: Vec<u8>,
        failed: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedTranscript {
    pub session_id: SessionId,
    pub root_task_id: RootTaskId,
    pub items: Vec<AuthorizedItem>,
}

#[derive(Debug, PartialEq, Eq, Error)]
pub enum TranscriptError {
    #[error("transcript is empty")]
    Empty,
    #[error("mixed session or root task ownership")]
    OwnershipMismatch,
    #[error("transcript sequence {attempted} must be greater than {last}")]
    NonIncreasingSequence { last: u64, attempted: u64 },
    #[error("duplicate transcript entry {0}")]
    DuplicateEntry(TranscriptEntryId),
    #[error("tool result {0} has no prior matching tool call")]
    OrphanToolResult(ToolCallId),
    #[error("duplicate tool call {0}")]
    DuplicateToolCall(ToolCallId),
    #[error("compaction archive range is empty or inverted")]
    InvalidArchiveRange,
    #[error("compaction active_from must follow archived_to")]
    InvalidActiveFrom,
    #[error("compaction manifest length does not match archived entries")]
    ManifestLengthMismatch,
    #[error("compaction manifest does not match archived entry content digests")]
    ManifestDigestMismatch,
    #[error("missing artifact for digest")]
    MissingArtifact(Sha256Digest),
    #[error("artifact bytes do not match their digest")]
    ArtifactDigestMismatch(Sha256Digest),
    #[error("artifact byte length does not match the reference")]
    ArtifactLengthMismatch(Sha256Digest),
}

/// Validate ordering and tool pairing without loading artifact bodies.
pub fn validate_transcript(records: &[TranscriptRecord]) -> Result<(), TranscriptError> {
    if records.is_empty() {
        return Err(TranscriptError::Empty);
    }
    let mut session = None;
    let mut root = None;
    let mut last_seq = None;
    let mut entry_ids = HashSet::new();
    let mut calls = HashMap::new();
    let mut entries_by_seq = BTreeMap::new();

    for record in records {
        match record {
            TranscriptRecord::Entry(entry) => {
                bind_owner(
                    &mut session,
                    &mut root,
                    entry.session_id,
                    entry.root_task_id,
                )?;
                if !entry_ids.insert(entry.id) {
                    return Err(TranscriptError::DuplicateEntry(entry.id));
                }
                check_sequence(&mut last_seq, entry.sequence)?;
                match &entry.kind {
                    TranscriptEntryKind::ToolCall { id, .. } => {
                        if calls.insert(*id, false).is_some() {
                            return Err(TranscriptError::DuplicateToolCall(*id));
                        }
                    }
                    TranscriptEntryKind::ToolResult { id, .. } => {
                        if calls.insert(*id, true) != Some(false) {
                            return Err(TranscriptError::OrphanToolResult(*id));
                        }
                    }
                    _ => {}
                }
                entries_by_seq.insert(entry.sequence, entry);
            }
            TranscriptRecord::Compacted(compaction) => {
                bind_owner(
                    &mut session,
                    &mut root,
                    compaction.session_id,
                    compaction.root_task_id,
                )?;
                if !entry_ids.insert(compaction.id) {
                    return Err(TranscriptError::DuplicateEntry(compaction.id));
                }
                if compaction.archived_from > compaction.archived_to {
                    return Err(TranscriptError::InvalidArchiveRange);
                }
                if Some(compaction.active_from.get()) != compaction.archived_to.get().checked_add(1)
                {
                    return Err(TranscriptError::InvalidActiveFrom);
                }
                let archived: Vec<_> = entries_by_seq
                    .range(compaction.archived_from..=compaction.archived_to)
                    .map(|(_, entry)| *entry)
                    .collect();
                if archived.first().map(|entry| entry.sequence) != Some(compaction.archived_from)
                    || archived.last().map(|entry| entry.sequence) != Some(compaction.archived_to)
                {
                    return Err(TranscriptError::InvalidArchiveRange);
                }
                if archived.len() != compaction.archive_manifest.len() {
                    return Err(TranscriptError::ManifestLengthMismatch);
                }
                for (entry, expected) in archived.iter().zip(&compaction.archive_manifest) {
                    let actual = content_ref(entry);
                    if actual.digest != expected.digest
                        || actual.byte_length != expected.byte_length
                    {
                        return Err(TranscriptError::ManifestDigestMismatch);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Reconstruct exact authorized input and ordered tool results.
///
/// Compaction summaries are ignored as content sources. Archived entries remain
/// required and are resolved through the artifact map.
pub fn reconstruct_authorized(
    records: &[TranscriptRecord],
    artifacts: &HashMap<Sha256Digest, Vec<u8>>,
) -> Result<AuthorizedTranscript, TranscriptError> {
    validate_transcript(records)?;
    let mut items = Vec::new();
    let mut session = None;
    let mut root = None;

    for record in records {
        let TranscriptRecord::Entry(entry) = record else {
            // Summaries are navigational only.
            continue;
        };
        bind_owner(
            &mut session,
            &mut root,
            entry.session_id,
            entry.root_task_id,
        )?;
        items.push(authorized_item(&entry.kind, artifacts)?);
    }

    Ok(AuthorizedTranscript {
        session_id: session.expect("validated non-empty transcript"),
        root_task_id: root.expect("validated non-empty transcript"),
        items,
    })
}

fn bind_owner(
    session: &mut Option<SessionId>,
    root: &mut Option<RootTaskId>,
    next_session: SessionId,
    next_root: RootTaskId,
) -> Result<(), TranscriptError> {
    match (*session, *root) {
        (None, None) => {
            *session = Some(next_session);
            *root = Some(next_root);
            Ok(())
        }
        (Some(session), Some(root)) if session == next_session && root == next_root => Ok(()),
        _ => Err(TranscriptError::OwnershipMismatch),
    }
}

fn check_sequence(
    last: &mut Option<TranscriptSequence>,
    attempted: TranscriptSequence,
) -> Result<(), TranscriptError> {
    if let Some(previous) = *last
        && attempted <= previous
    {
        return Err(TranscriptError::NonIncreasingSequence {
            last: previous.get(),
            attempted: attempted.get(),
        });
    }
    *last = Some(attempted);
    Ok(())
}

fn content_ref(entry: &TranscriptEntry) -> &ArtifactRef {
    match &entry.kind {
        TranscriptEntryKind::InstructionPinned { content, .. }
        | TranscriptEntryKind::UserTurn { content }
        | TranscriptEntryKind::AgentMessage { content } => content,
        TranscriptEntryKind::ToolCall { arguments, .. } => arguments,
        TranscriptEntryKind::ToolResult { output, .. } => output,
    }
}

fn load_bytes(
    artifact: &ArtifactRef,
    artifacts: &HashMap<Sha256Digest, Vec<u8>>,
) -> Result<Vec<u8>, TranscriptError> {
    let bytes = artifacts
        .get(&artifact.digest)
        .ok_or(TranscriptError::MissingArtifact(artifact.digest))?;
    if bytes.len() as u64 != artifact.byte_length {
        return Err(TranscriptError::ArtifactLengthMismatch(artifact.digest));
    }
    if crate::digest_payload(bytes) != artifact.digest {
        return Err(TranscriptError::ArtifactDigestMismatch(artifact.digest));
    }
    Ok(bytes.clone())
}

fn authorized_item(
    kind: &TranscriptEntryKind,
    artifacts: &HashMap<Sha256Digest, Vec<u8>>,
) -> Result<AuthorizedItem, TranscriptError> {
    Ok(match kind {
        TranscriptEntryKind::InstructionPinned { layer, content } => AuthorizedItem::Instruction {
            layer: *layer,
            bytes: load_bytes(content, artifacts)?,
        },
        TranscriptEntryKind::UserTurn { content } => AuthorizedItem::User {
            bytes: load_bytes(content, artifacts)?,
        },
        TranscriptEntryKind::AgentMessage { content } => AuthorizedItem::Agent {
            bytes: load_bytes(content, artifacts)?,
        },
        TranscriptEntryKind::ToolCall {
            id,
            name,
            arguments,
        } => AuthorizedItem::ToolCall {
            id: *id,
            name: name.clone(),
            arguments: load_bytes(arguments, artifacts)?,
        },
        TranscriptEntryKind::ToolResult { id, output, failed } => AuthorizedItem::ToolResult {
            id: *id,
            output: load_bytes(output, artifacts)?,
            failed: *failed,
        },
    })
}
