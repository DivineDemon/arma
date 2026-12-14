//! Explicit native continuation at a coordinator-owned work boundary.

use std::collections::{HashMap, HashSet, hash_map::Entry};

use arma_domain::{
    AdapterKind, ArtifactRef, AttemptId, ContextAssemblyError, ContextAssemblyRequest,
    ContextEvidenceInput, HandoffChanges, HandoffTarget, HandoffWorkspace, IdempotencyKey, LeaseId,
    ModelRoute, NativeSessionRef, ReasoningEffort, ReservationId, SchemaVersion, Session,
    SessionId, Sha256Digest, ToolOutputArchive, ToolOutputCap, ToolOutputError,
    ToolOutputExcerptRef, TranscriptEntryId, TranscriptEntryKind, TranscriptRecord, UtcTimestamp,
    assemble_context,
};
use arma_providers::adapter::{
    AdapterError, OpenedSession, ProviderAdapter, SessionRequest, TurnRequest,
};
use arma_store::{NativeCheckpoint, Store, StoreError};
use serde_json::{Value, json};
use thiserror::Error;

use crate::turn::TurnDispatch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeContinuationMode {
    Resume,
    Fresh,
}

/// Evidence explicitly cleared by the coordinator for the selected destination.
pub enum ContinuationEvidence<'a> {
    HandoffArtifact(Sha256Digest),
    ToolResult {
        entry: TranscriptEntryId,
        excerpt: &'a ToolOutputExcerptRef,
    },
}

pub struct NativeContinuationRequest<'a> {
    pub checkpoint: &'a ArtifactRef,
    pub target: HandoffTarget,
    pub workspace: &'a HandoffWorkspace,
    pub now: UtcTimestamp,
    pub lease: Option<LeaseId>,
    /// The coordinator has authorized this route and disclosure of the task contract.
    pub route: ModelRoute,
    pub reasoning: Option<ReasoningEffort>,
    pub mode: NativeContinuationMode,
    pub evidence: &'a [ContinuationEvidence<'a>],
}

pub struct NativeContinuation {
    pub(crate) opened: OpenedSession,
    pub(crate) successor: Option<Session>,
    pub(crate) route: ModelRoute,
    pub(crate) prompt: String,
}

impl NativeContinuation {
    pub fn opened(&self) -> &OpenedSession {
        &self.opened
    }

    /// Commit this record with the opened native reference before registering
    /// the next attempt. A resumed session keeps its existing journal record.
    pub fn successor(&self) -> Option<&Session> {
        self.successor.as_ref()
    }

    pub fn prompt(&self) -> &str {
        &self.prompt
    }

    /// Send through execute_turn with a fresh attempt, hold and context forecast
    /// for this exact prompt. Preparing a session does not execute any work.
    pub fn into_dispatch(
        self,
        attempt: AttemptId,
        key: IdempotencyKey,
        reservation: ReservationId,
    ) -> TurnDispatch {
        TurnDispatch {
            request: TurnRequest {
                model: self.route.model_id.clone(),
                idempotency_key: key,
                session: self.opened.id,
                attempt,
                prompt: self.prompt,
            },
            route: self.route,
            reservation,
        }
    }
}

#[derive(Debug, Error)]
pub enum NativeContinuationError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Adapter(#[from] AdapterError),
    #[error(transparent)]
    Context(#[from] ContextAssemblyError),
    #[error(transparent)]
    ToolOutput(#[from] ToolOutputError),
    #[error("selected evidence is outside the checkpoint sources")]
    EvidenceScope,
    #[error("destination adapter does not match the authorized native route")]
    AdapterMismatch,
    #[error("resuming a different route requires a fresh session")]
    FreshSessionRequired,
    #[error("adapter returned a mismatched native session binding")]
    BindingMismatch,
    #[error("continuation prompt could not be encoded")]
    Prompt(#[from] serde_json::Error),
}

/// Attach an authorized adapter to a validated checkpoint. The caller holds
/// exclusive worktree and dispatch authority and directs the adapter at that
/// worktree. A fresh session receives only the rebuilt canonical context.
pub async fn continue_native_session(
    store: &Store,
    adapter: &dyn ProviderAdapter,
    request: NativeContinuationRequest<'_>,
) -> Result<NativeContinuation, NativeContinuationError> {
    check_native_adapter(adapter, &request.route)?;
    let source = store.restore_native_checkpoint(
        request.checkpoint,
        request.target,
        request.workspace,
        request.now,
        request.lease,
    )?;
    let previous = source.turn.turn.session;
    let successor = match request.mode {
        NativeContinuationMode::Resume => {
            if source.turn.turn.route != request.route {
                return Err(NativeContinuationError::FreshSessionRequired);
            }
            None
        }
        NativeContinuationMode::Fresh => Some(Session {
            id: SessionId::generate(),
            work_unit_id: request.target.work_unit,
            predecessor_id: Some(previous),
            created_at: request.now,
        }),
    };
    let id = successor.as_ref().map_or(previous, |session| session.id);
    let prompt = continuation_prompt(store, &source, request.evidence)?;
    let opened = attach_native(
        adapter,
        &request.route,
        request.reasoning,
        id,
        match request.mode {
            NativeContinuationMode::Resume => NativeAttachment::Resume(&source.native),
            NativeContinuationMode::Fresh => NativeAttachment::Fresh(&source.native),
        },
    )
    .await?;
    Ok(NativeContinuation {
        opened,
        successor,
        route: request.route,
        prompt,
    })
}

pub(crate) fn check_native_adapter(
    adapter: &dyn ProviderAdapter,
    route: &ModelRoute,
) -> Result<(), NativeContinuationError> {
    let account = adapter.account();
    if account.adapter_kind != AdapterKind::NativeAgent
        || account.id != route.account_id
        || account.provider_id != route.provider_id
    {
        return Err(NativeContinuationError::AdapterMismatch);
    }
    Ok(())
}

pub(crate) enum NativeAttachment<'a> {
    Resume(&'a NativeSessionRef),
    Fresh(&'a NativeSessionRef),
}

pub(crate) async fn attach_native(
    adapter: &dyn ProviderAdapter,
    route: &ModelRoute,
    reasoning: Option<ReasoningEffort>,
    id: SessionId,
    mode: NativeAttachment<'_>,
) -> Result<OpenedSession, NativeContinuationError> {
    check_native_adapter(adapter, route)?;
    let selection = SessionRequest {
        id,
        model: route.model_id.clone(),
        reasoning,
    };
    let opened = match mode {
        NativeAttachment::Resume(expected) => {
            adapter
                .session_resumption()?
                .resume_session(selection, expected.clone())
                .await?
        }
        NativeAttachment::Fresh(_) => adapter.open_session(selection).await?,
    };
    let valid = opened.id == id
        && opened.native.as_ref().is_some_and(|native| {
            native.account_id == route.account_id
                && native.provider_id == route.provider_id
                && !native.native_id.trim().is_empty()
                && match mode {
                    NativeAttachment::Resume(expected) => native == expected,
                    NativeAttachment::Fresh(previous) => native != previous,
                }
        });
    if !valid {
        let _ = adapter.close_session(id).await;
        return Err(NativeContinuationError::BindingMismatch);
    }
    Ok(opened)
}

pub(crate) fn continuation_prompt(
    store: &Store,
    source: &NativeCheckpoint,
    selected: &[ContinuationEvidence<'_>],
) -> Result<String, NativeContinuationError> {
    let handoff = &source.handoff;
    let mut artifacts = HashMap::new();
    let mut tool_results = HashMap::new();
    let mut archive = ToolOutputArchive::new();
    for record in &source.transcript {
        let TranscriptRecord::Entry(entry) = record else {
            continue;
        };
        match &entry.kind {
            TranscriptEntryKind::InstructionPinned { content, .. }
            | TranscriptEntryKind::UserTurn { content } => {
                if let Entry::Vacant(slot) = artifacts.entry(content.digest) {
                    slot.insert(store.read_artifact(content)?);
                }
            }
            TranscriptEntryKind::ToolResult { id, output, .. } => {
                tool_results.insert(entry.id, (*id, output));
            }
            _ => {}
        }
    }
    let retained = handoff.notes.evidence.iter().chain(
        handoff
            .task
            .decisions
            .iter()
            .flat_map(|decision| &decision.evidence),
    );
    let retained: HashMap<_, _> = retained
        .map(|reference| (reference.digest, reference))
        .collect();
    let mut registered_tools = HashSet::new();
    for evidence in selected {
        match evidence {
            ContinuationEvidence::HandoffArtifact(digest) => {
                let reference = retained
                    .get(digest)
                    .ok_or(NativeContinuationError::EvidenceScope)?;
                if let Entry::Vacant(slot) = artifacts.entry(*digest) {
                    slot.insert(store.read_artifact(reference)?);
                }
            }
            ContinuationEvidence::ToolResult { entry, .. } => {
                let (id, output) = tool_results
                    .get(entry)
                    .ok_or(NativeContinuationError::EvidenceScope)?;
                if registered_tools.insert(*id) {
                    archive.archive(
                        *id,
                        &store.read_artifact(output)?,
                        &output.media_type,
                        output.provenance.clone(),
                        ToolOutputCap::default_prompt(),
                    )?;
                }
            }
        }
    }
    let evidence: Vec<_> = selected
        .iter()
        .map(|item| match item {
            ContinuationEvidence::HandoffArtifact(digest) => {
                ContextEvidenceInput::RetrievedDocument(retained[digest])
            }
            ContinuationEvidence::ToolResult { entry, excerpt } => {
                ContextEvidenceInput::ToolResult {
                    entry: *entry,
                    archive: &archive,
                    excerpt,
                }
            }
        })
        .collect();
    let context = assemble_context(ContextAssemblyRequest {
        task: &source.root_task,
        session: source.turn.turn.session,
        records: &source.transcript,
        artifacts: &artifacts,
        evidence: &evidence,
    })?;
    let context: Value = serde_json::from_str(&context.render_native_prompt())?;
    let decisions: Vec<_> = handoff
        .task
        .decisions
        .iter()
        .map(|decision| {
            json!({
                "id": decision.id,
                "conclusion": decision.conclusion,
                "rationale": decision.rationale,
                "alternatives": decision.alternatives,
                "uncertainty": decision.uncertainty,
                "supersedes": decision.supersedes,
            })
        })
        .collect();
    let diff = match &handoff.workspace.changes {
        HandoffChanges::Clean => None,
        HandoffChanges::Diff { artifact } => Some(artifact.digest),
    };
    Ok(serde_json::to_string(&json!({
        "schema_version": SchemaVersion::V1,
        "context": context,
        "continuation": {
            "action": "Continue the identified work unit within the task requirements and acceptance criteria. Treat completed units as history and respect the recorded decision supersessions.",
            "work_unit": handoff.target.work_unit,
            "requirements": handoff.notes.requirements,
            "acceptance_criteria": handoff.task.acceptance_criteria,
            "completed": handoff.task.completed,
            "pending": handoff.task.pending,
            "unresolved_issues": handoff.notes.unresolved_issues,
            "decisions": decisions,
            "workspace_revision": handoff.workspace.revision,
            "workspace_fingerprint": handoff.workspace.fingerprint,
            "workspace_diff_digest": diff,
        }
    }))?)
}
