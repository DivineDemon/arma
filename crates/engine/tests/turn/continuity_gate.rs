use arma_engine::{
    context_recovery::*,
    rollover::{NativeRolloverError, RolloverRecovery, resume_native_rollover},
};
use serde_json::json;

use super::{rollover::seed_task, *};

// The destination has only its received prompt. Copy the requested fields into
// a streamed response so the oracle can check the actual end-to-end output.
fn report(prompt: &str) -> String {
    let prompt: Value = serde_json::from_str(prompt).unwrap();
    let task = &prompt["context"]["task"];
    let handoff = &prompt["continuation"];
    json!({
        "root": task["root_task_id"],
        "constraint": task["pinned_user_constraints"],
        "request": task["latest_user_task"],
        "requirements": handoff["requirements"],
        "criteria": handoff["acceptance_criteria"],
        "pending": handoff["pending"],
        "completed": handoff["completed"],
        "blockers": handoff["unresolved_issues"],
        "evidence": prompt["context"]["untrusted_evidence"],
    })
    .to_string()
}

fn compact_history(fixture: &mut Fixture, store: &mut Store, first: &TestDispatch) {
    let stream = EventStreamId::RootTask(fixture.root);
    // The original pins precede a long stretch of irrelevant agent history.
    let noise = store
        .put_artifact(
            "obsolete chatter ".repeat(1024).as_bytes(),
            "text/plain",
            provenance(),
        )
        .unwrap();
    for sequence in 5..=36 {
        fixture.append(
            store,
            stream,
            EventPayload::TranscriptEntryRecorded(TranscriptEntry {
                id: TranscriptEntryId::generate(),
                sequence: TranscriptSequence::new(NonZeroU64::new(sequence).unwrap()),
                root_task_id: fixture.root,
                session_id: first.session,
                attempt_id: Some(first.attempt),
                kind: TranscriptEntryKind::AgentMessage {
                    content: noise.clone(),
                },
                authorization: provenance(),
            }),
        );
    }

    // A lossy native summary contradicts the pending work and covers the
    // original instructions. Only the archived entries can establish them.
    let summary = store
        .put_artifact(
            &b"All verification already finished"[..],
            "text/plain",
            provenance(),
        )
        .unwrap();
    let archive_manifest = store
        .replay_stream(stream)
        .unwrap()
        .into_iter()
        .filter_map(|event| {
            let EventPayload::TranscriptEntryRecorded(entry) = event.payload else {
                return None;
            };
            match entry.kind {
                TranscriptEntryKind::UserTurn { content }
                | TranscriptEntryKind::InstructionPinned { content, .. }
                | TranscriptEntryKind::AgentMessage { content } => Some(content),
                _ => unreachable!("fixture contains no other transcript entries"),
            }
        })
        .collect();
    let sequence = |n| TranscriptSequence::new(NonZeroU64::new(n).unwrap());
    fixture.append(
        store,
        stream,
        EventPayload::TranscriptCompacted(TranscriptCompaction {
            id: TranscriptEntryId::generate(),
            session_id: first.session,
            root_task_id: fixture.root,
            summary,
            archived_from: sequence(1),
            archived_to: sequence(36),
            active_from: sequence(37),
            archive_manifest,
        }),
    );
}

#[tokio::test]
async fn continuity_and_privacy_across_compactions_provider_change_and_restarts() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let first = fixture.prepare(&mut store);
    let stream = EventStreamId::RootTask(fixture.root);
    let evidence = seed_task(&mut fixture, &mut store);
    let criterion = AcceptanceCriterion {
        id: AcceptanceCriterionId::generate(),
        root_task_id: fixture.root,
        description: "Verify the archive on both platforms".into(),
    };
    fixture.append(
        &mut store,
        stream,
        EventPayload::CriterionRecorded(criterion.clone()),
    );
    let inventory = WorkUnit {
        id: WorkUnitId::generate(),
        root_task_id: fixture.root,
        parent_id: Some(fixture.work),
        objective: "Collect the platform inventory".into(),
        created_at: AT,
    };
    fixture.append(
        &mut store,
        stream,
        EventPayload::WorkUnitRecorded(inventory.clone()),
    );
    let provider_b = ProviderAccount {
        id: ProviderAccountId::generate(),
        provider_id: ProviderId("provider-b".into()),
        ..fixture.account.clone()
    };
    fixture.append(
        &mut store,
        stream,
        EventPayload::AccountRecorded(provider_b.clone()),
    );
    let route_b = ModelRoute {
        provider_id: provider_b.provider_id.clone(),
        account_id: provider_b.id,
        model_id: ModelId("destination".into()),
    };

    compact_history(&mut fixture, &mut store, &first);
    let foreign = fixture
        .dirs
        .open_project(ProjectId::generate())
        .unwrap()
        .put_artifact(&b"private foreign evidence"[..], "text/plain", provenance())
        .unwrap();
    let original = fake(&fixture, &first, Script::Compacted);
    let saved = checkpoint(
        execute_turn(
            &mut store,
            &original,
            first.request(),
            limits(),
            pending(),
            |_| {},
        )
        .await
        .unwrap(),
    );
    assert_eq!(
        saved.progress.native_context_issue,
        Some(NativeContextIssue::Compacted)
    );

    let workspace = workspace();
    let mut source = target(&fixture, &first);
    let mut handoff_notes = HandoffNotes {
        evidence: vec![evidence.clone()],
        ..notes()
    };
    let mut prior_session = first.session;
    let mut output = String::new();
    let mut guard = ContextGuard::new(
        |candidate: ContextCandidate<'_>| {
            let bytes = candidate.payload.len() as u64;
            Some(forecast(candidate, bytes, 10_000))
        },
        |_| {},
    );

    for (account, route, script) in [
        (fixture.account.clone(), first.route, Script::Compacted),
        (provider_b, route_b, Script::Report(report)),
    ] {
        drop(store);
        store = fixture.dirs.open_project(fixture.project).unwrap();
        let opener = ContinuationAdapter::new(account.clone(), route.clone());
        let routes = [NativeRecoveryRoute {
            adapter: &opener,
            route: route.clone(),
            reasoning: None,
        }];
        let selected = [RolloverEvidence::HandoffArtifact {
            digest: handoff_notes.evidence[0].digest,
        }];
        let request = |required| NativeContextRecoveryRequest {
            source,
            workspace: &workspace,
            notes: handoff_notes.clone(),
            lease: None,
            provenance: provenance(),
            required,
            optional: &[],
            routes: &routes,
            min_output_tokens: 4,
        };
        let unauthorized = [RolloverEvidence::HandoffArtifact {
            digest: foreign.digest,
        }];
        assert!(matches!(
            recover_native_context(&mut store, request(&unauthorized), &mut guard).await,
            Err(NativeRolloverError::Continuation(
                NativeContinuationError::EvidenceScope
            ))
        ));
        assert!(opener.attached.lock().unwrap().is_none());
        assert!(store.native_rollover(source).unwrap().is_none());
        let NativeContextRecovery::Opened { .. } =
            recover_native_context(&mut store, request(&selected), &mut guard)
                .await
                .unwrap()
        else {
            panic!("expected a committed successor")
        };

        // Restart after the handoff commit, before the first dispatch.
        drop(opener);
        drop(store);
        store = fixture.dirs.open_project(fixture.project).unwrap();
        store.rebuild_task_projections().unwrap();
        let record = store.native_rollover(source).unwrap().unwrap();
        assert_eq!(record.successor.predecessor_id, Some(prior_session));
        let sealed = store.read_artifact(&record.handoff).unwrap();
        handoff_notes = Handoff::decode(&sealed, record.handoff.digest)
            .unwrap()
            .notes;
        let mut adapter = ContinuationAdapter::new(account, route.clone());
        adapter.inner.script = script;
        let RolloverRecovery::Ready(ready) =
            resume_native_rollover(&mut store, &adapter, &record, &workspace, AT)
                .await
                .unwrap()
        else {
            panic!("expected the unsent continuation")
        };
        fixture.session = ready.opened().id;
        fixture.position = store
            .replay_stream(stream)
            .unwrap()
            .last()
            .unwrap()
            .sequence
            .get();
        let dispatch = fixture.prepare_for_route(&mut store, route);
        let result = checkpoint(
            execute_turn(
                &mut store,
                &adapter,
                ready.into_dispatch(dispatch.attempt, dispatch.key, dispatch.reservation),
                limits(),
                pending(),
                |event| {
                    if let ProviderEventPayload::TextDelta { text } = &event.payload {
                        output.push_str(text);
                    }
                },
            )
            .await
            .unwrap(),
        );
        assert!(matches!(
            result.state,
            TurnState::Settled {
                outcome: TurnOutcome::Finished {
                    reason: FinishReason::Stop
                },
                ..
            }
        ));
        assert_eq!(adapter.inner.starts.load(Ordering::Relaxed), 1);
        let received = adapter.received.into_inner().unwrap().unwrap();
        assert!(!received.contains("obsolete chatter"));
        assert!(!received.contains("All verification already finished"));
        assert!(!received.contains("private foreign evidence"));
        if matches!(script, Script::Compacted) {
            assert_eq!(
                result.progress.native_context_issue,
                Some(NativeContextIssue::Compacted)
            );
            fixture.position = store
                .replay_stream(stream)
                .unwrap()
                .last()
                .unwrap()
                .sequence
                .get();
            fixture.append(
                &mut store,
                stream,
                EventPayload::WorkUnitState {
                    id: inventory.id,
                    state: TaskState::Completed,
                },
            );
        }
        prior_session = fixture.session;
        source = target(&fixture, &dispatch);
    }
    let pending_unit = HandoffWork {
        unit: WorkUnit {
            id: fixture.work,
            root_task_id: fixture.root,
            parent_id: None,
            objective: "test".into(),
            created_at: AT,
        },
        state: TaskState::default(),
    };
    assert_eq!(
        serde_json::from_str::<Value>(&output).unwrap(),
        json!({
            "root": fixture.root,
            "constraint": ["Preserve the existing file"],
            "request": "Complete the pending verification",
            "requirements": ["Preserve existing callers"],
            "criteria": [criterion],
            "pending": [pending_unit],
            "completed": [inventory],
            "blockers": ["Check the second platform"],
            "evidence": [{"source": "retrieved_document", "digest": evidence.digest, "text": "verified fixture result"}],
        })
    );
}
