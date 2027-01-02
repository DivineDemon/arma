use std::sync::Mutex;

use arma_engine::native_session::*;
use serde_json::Value;

use super::*;

#[path = "context_recovery.rs"]
mod context_recovery;
#[path = "continuity_gate.rs"]
mod continuity_gate;
#[path = "rollover.rs"]
mod rollover;
#[path = "route_switch.rs"]
mod route_switch;

struct ContinuationAdapter {
    inner: Fake,
    attached: Mutex<Option<OpenedSession>>,
    received: Mutex<Option<String>>,
    stall_open: bool,
    reject_resume: bool,
}

impl ContinuationAdapter {
    fn new(account: ProviderAccount, route: ModelRoute) -> Self {
        Self {
            inner: Fake {
                account,
                route,
                native_id: "fresh-native-session",
                script: Script::Sparse,
                starts: AtomicUsize::new(0),
                cancels: AtomicUsize::new(0),
            },
            attached: Mutex::new(None),
            received: Mutex::new(None),
            stall_open: false,
            reject_resume: false,
        }
    }

    fn attach(&self, id: SessionId, native: NativeSessionRef) -> OpenedSession {
        let opened = OpenedSession {
            id,
            native: Some(native),
        };
        assert!(
            self.attached
                .lock()
                .unwrap()
                .replace(opened.clone())
                .is_none()
        );
        opened
    }
}

impl ProviderAdapter for ContinuationAdapter {
    fn account(&self) -> &ProviderAccount {
        self.inner.account()
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        self.inner.auth_status()
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        self.inner.health()
    }

    fn open_session(&self, request: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        assert_eq!(request.model, self.inner.route.model_id);
        let opened = self.attach(
            request.id,
            NativeSessionRef {
                provider_id: self.account().provider_id.clone(),
                account_id: self.account().id,
                native_id: self.inner.native_id.into(),
            },
        );
        if self.stall_open {
            Box::pin(pending())
        } else {
            Box::pin(ready(Ok(opened)))
        }
    }

    fn stream_turn(&self, request: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        assert_eq!(
            self.attached.lock().unwrap().as_ref().unwrap().id,
            request.session
        );
        *self.received.lock().unwrap() = Some(request.prompt.clone());
        self.inner.stream_turn(request)
    }

    fn close_session(&self, _: SessionId) -> AdapterFuture<'_, ()> {
        self.attached.lock().unwrap().take();
        Box::pin(ready(Ok(())))
    }

    fn session_resumption(&self) -> AdapterResult<&dyn SessionResumption> {
        Ok(self)
    }
}

impl SessionResumption for ContinuationAdapter {
    fn resume_session(
        &self,
        request: SessionRequest,
        native: NativeSessionRef,
    ) -> AdapterFuture<'_, OpenedSession> {
        assert_eq!(request.model, self.inner.route.model_id);
        assert_eq!(native.provider_id, self.account().provider_id);
        assert_eq!(native.account_id, self.account().id);
        assert!(matches!(
            native.native_id.as_str(),
            "native-session" | "fresh-native-session" | "replacement-native-session"
        ));
        if self.reject_resume {
            return Box::pin(ready(Err(AdapterError::Failure(
                "empty session was lost".into(),
            ))));
        }
        Box::pin(ready(Ok(self.attach(request.id, native))))
    }
}

fn workspace() -> HandoffWorkspace {
    HandoffWorkspace {
        revision: HandoffRevision::Commit {
            object_id: "a".repeat(40),
        },
        fingerprint: digest_payload(b"fixture worktree"),
        changes: HandoffChanges::Clean,
    }
}

fn notes() -> HandoffNotes {
    HandoffNotes {
        requirements: vec!["Preserve existing callers".into()],
        unresolved_issues: vec!["Check the second platform".into()],
        evidence: vec![],
    }
}

fn target(fixture: &Fixture, dispatch: &TestDispatch) -> HandoffTarget {
    HandoffTarget {
        project: fixture.project,
        root_task: fixture.root,
        work_unit: fixture.work,
        attempt: dispatch.attempt,
    }
}

#[tokio::test]
async fn restarts_native_session_and_migrates_after_context_limit() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let dispatch = fixture.prepare(&mut store);
    let target = target(&fixture, &dispatch);
    let stream = EventStreamId::RootTask(fixture.root);
    let criterion = AcceptanceCriterion {
        id: AcceptanceCriterionId::generate(),
        root_task_id: fixture.root,
        description: "Prove both platforms work".into(),
    };
    fixture.append(
        &mut store,
        stream,
        EventPayload::CriterionRecorded(criterion.clone()),
    );
    let other = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("other-provider".into()),
        ..fixture.account.clone()
    };
    fixture.append(
        &mut store,
        stream,
        EventPayload::AccountRecorded(other.clone()),
    );
    let other_route = ModelRoute {
        account_id: other.id,
        provider_id: other.provider_id.clone(),
        model_id: ModelId("other-model".into()),
    };
    let put = |store: &mut Store, bytes: &[u8]| {
        store
            .put_artifact(bytes, "text/plain", provenance())
            .unwrap()
    };
    let tool = ToolCallId::generate();
    let output = put(
        &mut store,
        b"irrelevant-prefix|exact evidence|irrelevant-suffix",
    );
    let entries = [
        TranscriptEntryKind::InstructionPinned {
            layer: InstructionLayer::SystemPolicy,
            content: put(&mut store, b"Follow harness policy"),
        },
        TranscriptEntryKind::UserTurn {
            content: put(&mut store, b"obsolete request"),
        },
        TranscriptEntryKind::InstructionPinned {
            layer: InstructionLayer::ProjectScope,
            content: put(&mut store, b"fixture repository only"),
        },
        TranscriptEntryKind::InstructionPinned {
            layer: InstructionLayer::TaskConstraint,
            content: put(&mut store, b"Use the public interface"),
        },
        TranscriptEntryKind::InstructionPinned {
            layer: InstructionLayer::ActivePlan,
            content: put(&mut store, b"Validate the pending platform"),
        },
        TranscriptEntryKind::UserTurn {
            content: put(&mut store, b"Finish the pending verification"),
        },
        TranscriptEntryKind::ToolCall {
            id: tool,
            name: "fixture-test".into(),
            arguments: put(&mut store, b"{}"),
        },
        TranscriptEntryKind::ToolResult {
            id: tool,
            output: output.clone(),
            failed: false,
        },
    ];
    let result_entry = TranscriptEntryId::generate();
    for (index, kind) in entries.into_iter().enumerate() {
        let id = if matches!(kind, TranscriptEntryKind::ToolResult { .. }) {
            result_entry
        } else {
            TranscriptEntryId::generate()
        };
        fixture.append(
            &mut store,
            stream,
            EventPayload::TranscriptEntryRecorded(TranscriptEntry {
                id,
                sequence: TranscriptSequence::new(NonZeroU64::new(index as u64 + 1).unwrap()),
                session_id: dispatch.session,
                root_task_id: fixture.root,
                attempt_id: Some(dispatch.attempt),
                kind,
                authorization: provenance(),
            }),
        );
    }
    let source = fake(&fixture, &dispatch, Script::ContextLimit);
    let end = execute_turn(
        &mut store,
        &source,
        dispatch.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    assert!(matches!(checkpoint(end).state,
        TurnState::Settled { outcome: TurnOutcome::Failed { failure: Some(failure) }, .. }
            if failure.kind == FailureKind::ContextLimit
    ));
    let workspace = workspace();
    let saved = store
        .save_native_checkpoint(target, workspace.clone(), notes(), provenance(), None)
        .unwrap();
    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    let excerpt = ToolOutputExcerptRef {
        tool_call_id: tool,
        archive_digest: output.digest,
        archive_byte_length: output.byte_length,
        start: 18,
        end: 32,
        excerpt_digest: digest_payload(b"exact evidence"),
        truncated_for_prompt: true,
    };
    let selected = [ContinuationEvidence::ToolResult {
        entry: result_entry,
        excerpt: &excerpt,
    }];
    let request = |route: ModelRoute, mode| NativeContinuationRequest {
        checkpoint: &saved,
        target,
        workspace: &workspace,
        now: AT,
        lease: None,
        route,
        reasoning: None,
        mode,
        evidence: &selected,
    };
    let restarted = ContinuationAdapter::new(fixture.account.clone(), dispatch.route.clone());
    let resumed = continue_native_session(
        &store,
        &restarted,
        request(dispatch.route.clone(), NativeContinuationMode::Resume),
    )
    .await
    .unwrap();
    assert_eq!(resumed.opened().id, dispatch.session);
    assert!(resumed.successor().is_none());
    assert!(restarted.received.lock().unwrap().is_none());
    let destination = ContinuationAdapter::new(other, other_route.clone());
    assert!(matches!(
        continue_native_session(
            &store,
            &destination,
            request(other_route.clone(), NativeContinuationMode::Resume)
        )
        .await,
        Err(NativeContinuationError::FreshSessionRequired)
    ));
    let tampered = ToolOutputExcerptRef {
        start: 19,
        ..excerpt.clone()
    };
    let invalid = [ContinuationEvidence::ToolResult {
        entry: result_entry,
        excerpt: &tampered,
    }];
    assert!(matches!(
        continue_native_session(
            &store,
            &destination,
            NativeContinuationRequest {
                evidence: &invalid,
                ..request(other_route.clone(), NativeContinuationMode::Fresh)
            }
        )
        .await,
        Err(NativeContinuationError::Context(_))
    ));
    assert!(destination.attached.lock().unwrap().is_none());
    let migrated = continue_native_session(
        &store,
        &destination,
        request(other_route.clone(), NativeContinuationMode::Fresh),
    )
    .await
    .unwrap();
    let successor = migrated.successor().unwrap().clone();
    assert_ne!(successor.id, dispatch.session);
    assert_eq!(successor.predecessor_id, Some(dispatch.session));
    assert_eq!(successor.work_unit_id, fixture.work);
    fixture.append(
        &mut store,
        stream,
        EventPayload::SessionRecorded {
            root_task_id: fixture.root,
            session: successor.clone(),
            native: migrated.opened().native.clone(),
        },
    );
    fixture.session = successor.id;
    let next = fixture.prepare_for_route(&mut store, other_route);
    let next_dispatch = migrated.into_dispatch(next.attempt, next.key, next.reservation);
    execute_turn(
        &mut store,
        &destination,
        next_dispatch,
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    let payload = destination.received.lock().unwrap();
    let payload = payload.as_ref().unwrap();
    let prompt: Value = serde_json::from_str(payload).unwrap();
    assert_eq!(
        prompt["context"]["task"]["root_task_id"],
        serde_json::to_value(fixture.root).unwrap()
    );
    assert_eq!(
        prompt["context"]["task"]["pinned_user_constraints"][0],
        "Use the public interface"
    );
    assert_eq!(
        prompt["context"]["task"]["latest_user_task"],
        "Finish the pending verification"
    );
    assert_eq!(
        prompt["continuation"]["work_unit"],
        serde_json::to_value(fixture.work).unwrap()
    );
    assert_eq!(
        prompt["continuation"]["requirements"][0],
        "Preserve existing callers"
    );
    assert_eq!(
        prompt["continuation"]["acceptance_criteria"][0],
        serde_json::to_value(criterion).unwrap()
    );
    assert_eq!(
        prompt["continuation"]["unresolved_issues"][0],
        "Check the second platform"
    );
    let evidence = &prompt["context"]["untrusted_evidence"][0];
    assert_eq!(evidence["text"], "exact evidence");
    assert_eq!(evidence["excerpt"], serde_json::to_value(excerpt).unwrap());
    for excluded in [
        "irrelevant-prefix",
        "irrelevant-suffix",
        "obsolete request",
        "native-session",
    ] {
        assert!(!payload.contains(excluded), "{excluded}");
    }
}

#[tokio::test]
async fn checkpoint_rejects_unsettled_and_superseded_turns() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let first = fixture.prepare(&mut store);
    let next = fixture.prepare(&mut store);
    let next_target = target(&fixture, &next);
    let target = target(&fixture, &first);
    let workspace = workspace();
    let adapter = fake(&fixture, &first, Script::Complete);
    let save = |store: &mut Store| {
        store.save_native_checkpoint(target, workspace.clone(), notes(), provenance(), None)
    };
    assert!(matches!(
        save(&mut store),
        Err(StoreError::UnsafeNativeBoundary)
    ));
    execute_turn(
        &mut store,
        &adapter,
        first.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    let saved = save(&mut store).unwrap();
    let claim = store
        .claim_turn(TurnIdentity {
            key: next.key,
            attempt: next.attempt,
            session: next.session,
            route: next.route,
            reservation: next.reservation,
            prompt_digest: digest_payload(b"second turn"),
        })
        .unwrap();
    assert!(matches!(claim, arma_store::TurnClaim::Claimed(_)));
    assert!(matches!(
        store.restore_native_checkpoint(&saved, target, &workspace, AT, None),
        Err(StoreError::UnsafeNativeBoundary)
    ));
    store
        .update_turn(
            next.key,
            TurnUpdate::Interrupt(TurnInterruption::LostContact),
        )
        .unwrap();
    assert!(matches!(
        store.save_native_checkpoint(next_target, workspace, notes(), provenance(), None),
        Err(StoreError::UnsafeNativeBoundary)
    ));
}
