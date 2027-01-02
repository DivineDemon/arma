use arma_engine::rollover::*;

use super::*;

pub(super) fn seed_task(fixture: &mut Fixture, store: &mut Store) -> ArtifactRef {
    let instructions = [
        (
            Some(InstructionLayer::SystemPolicy),
            "Follow harness policy",
        ),
        (
            Some(InstructionLayer::ProjectScope),
            "Only the fixture workspace",
        ),
        (
            Some(InstructionLayer::TaskConstraint),
            "Preserve the existing file",
        ),
        (
            Some(InstructionLayer::ActivePlan),
            "Finish the remaining edit",
        ),
        (None, "Complete the pending verification"),
    ];
    for (index, (layer, text)) in (1_u64..).zip(instructions) {
        let content = store
            .put_artifact(text.as_bytes(), "text/plain", provenance())
            .unwrap();
        let kind = match layer {
            Some(layer) => TranscriptEntryKind::InstructionPinned { layer, content },
            None => TranscriptEntryKind::UserTurn { content },
        };
        fixture.append(
            store,
            EventStreamId::RootTask(fixture.root),
            EventPayload::TranscriptEntryRecorded(TranscriptEntry {
                id: TranscriptEntryId::generate(),
                sequence: TranscriptSequence::new(NonZeroU64::new(index).unwrap()),
                session_id: fixture.session,
                root_task_id: fixture.root,
                attempt_id: None,
                kind,
                authorization: provenance(),
            }),
        );
    }
    store
        .put_artifact(&b"verified fixture result"[..], "text/plain", provenance())
        .unwrap()
}

#[tokio::test]
async fn rollover_recovers_the_old_or_new_checkpoint_at_each_boundary() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let initial = fixture.prepare(&mut store);
    let competing = fixture.prepare(&mut store);
    let target = target(&fixture, &initial);
    let workspace = workspace();
    let evidence = seed_task(&mut fixture, &mut store);
    let old = fake(&fixture, &initial, Script::Complete);
    let result = execute_turn(
        &mut store,
        &old,
        initial.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    let old_checkpoint = checkpoint(result);
    let account = fixture.account.clone();
    let route = initial.route.clone();
    let request = || NativeRolloverRequest {
        source: target,
        current: ContextCandidate {
            route: &route,
            session: Some(initial.session),
            payload: b"remaining edit and verification",
            min_output_tokens: 4,
        },
        workspace: &workspace,
        notes: HandoffNotes {
            evidence: vec![evidence.clone()],
            ..notes()
        },
        lease: None,
        provenance: provenance(),
        destination: route.clone(),
        reasoning: None,
        evidence: vec![RolloverEvidence::HandoffArtifact {
            digest: evidence.digest,
        }],
    };
    let mut adapter = ContinuationAdapter::new(account.clone(), route.clone());

    // Below the threshold there is no provider or journal activity.
    let mut fits = ContextGuard::new(|candidate| Some(forecast(candidate, 60, 100)), |_| {});
    assert!(matches!(
        rollover_native_if_needed(&mut store, &adapter, request(), &mut fits)
            .await
            .unwrap(),
        RolloverDecision::KeepCurrent
    ));
    assert!(adapter.attached.lock().unwrap().is_none());
    assert!(store.native_rollover(target).unwrap().is_none());

    // The handoff artifact can be durable while the fresh prompt still fails
    // admission. Reopening the store recovers exactly the old checkpoint.
    let mut blocked = ContextGuard::new(|candidate| Some(forecast(candidate, 95, 100)), |_| {});
    assert!(matches!(
        rollover_native_if_needed(&mut store, &adapter, request(), &mut blocked).await,
        Err(NativeRolloverError::Context(ContextDispatchError::Budget(
            PromptBudgetError::DispatchBlocked { .. }
        )))
    ));
    assert!(adapter.attached.lock().unwrap().is_none());
    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    assert!(store.native_rollover(target).unwrap().is_none());
    assert_eq!(
        store.turn_checkpoint(initial.key).unwrap(),
        Some(old_checkpoint.clone())
    );

    // A provider can allocate an empty session before its open reply is
    // observed. Losing the dispatcher here cannot publish or dispatch it.
    adapter.stall_open = true;
    let mut rolling = ContextGuard::new(
        |candidate: ContextCandidate<'_>| {
            let occupied = if candidate.session == Some(initial.session) {
                81
            } else {
                10
            };
            Some(forecast(candidate, occupied, 100))
        },
        |_| {},
    );
    let mut in_flight = Box::pin(rollover_native_if_needed(
        &mut store,
        &adapter,
        request(),
        &mut rolling,
    ));
    assert!(
        in_flight
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(in_flight);
    let orphan = adapter.attached.lock().unwrap().as_ref().unwrap().id;
    assert_eq!(adapter.inner.starts.load(Ordering::Relaxed), 0);
    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    assert!(store.native_rollover(target).unwrap().is_none());
    assert_eq!(
        store.turn_checkpoint(initial.key).unwrap(),
        Some(old_checkpoint)
    );

    let fresh = ContinuationAdapter::new(account.clone(), route.clone());
    let RolloverDecision::Opened(opened) =
        rollover_native_if_needed(&mut store, &fresh, request(), &mut rolling)
            .await
            .unwrap()
    else {
        panic!("expected committed rollover");
    };
    let record = store.native_rollover(target).unwrap().unwrap();
    assert_eq!(record.successor.id, opened.opened().id);
    assert_ne!(record.successor.id, orphan);
    assert_eq!(record.successor.predecessor_id, Some(initial.session));
    assert!(
        opened.successor().is_none(),
        "session is already in the journal"
    );
    assert_eq!(fresh.inner.starts.load(Ordering::Relaxed), 0);
    store
        .commit_native_rollover(&record, &workspace, AT, None)
        .unwrap();

    // Crash after commit and before dispatch. Rebuild from the journal, fence
    // the old session and attach only the already committed native successor.
    drop(opened);
    drop(fresh);
    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    store.rebuild_task_projections().unwrap();
    let mut restarted = ContinuationAdapter::new(account.clone(), route.clone());
    restarted.reject_resume = true;
    restarted.inner.native_id = "replacement-native-session";
    let RolloverDecision::Committed(existing) =
        rollover_native_if_needed(&mut store, &restarted, request(), &mut rolling)
            .await
            .unwrap()
    else {
        panic!("expected an idempotent commit lookup");
    };
    assert_eq!(*existing, record);
    assert!(restarted.attached.lock().unwrap().is_none());
    assert!(matches!(
        execute_turn(
            &mut store,
            &old,
            competing.request(),
            limits(),
            pending(),
            |_| {}
        )
        .await,
        Err(TurnExecutionError::Store(StoreError::SessionSuperseded))
    ));
    assert_eq!(old.starts.load(Ordering::Relaxed), 1);

    // A provider can lose an empty native session across restart. Publish the
    // replacement binding on the same harness successor, before any dispatch.
    let RolloverRecovery::Ready(replacement) =
        resume_native_rollover(&mut store, &restarted, &record, &workspace, AT)
            .await
            .unwrap()
    else {
        panic!("expected an empty replacement binding");
    };
    let rebound = store.native_rollover(target).unwrap().unwrap();
    assert_eq!(rebound.successor, record.successor);
    assert_eq!(rebound.handoff, record.handoff);
    assert_eq!(replacement.opened().native.as_ref(), Some(&rebound.native));
    assert_ne!(rebound.native, record.native);
    assert_eq!(restarted.inner.starts.load(Ordering::Relaxed), 0);
    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    store.rebuild_task_projections().unwrap();
    let mut restarted = ContinuationAdapter::new(account.clone(), route.clone());
    restarted.inner.script = Script::Pending;
    restarted.inner.native_id = "replacement-native-session";
    let events = store
        .replay_stream(EventStreamId::RootTask(fixture.root))
        .unwrap();
    fixture.position = events.last().unwrap().sequence.get();
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event.payload, EventPayload::NativeRolloverRecorded(_)))
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event.payload, EventPayload::NativeRolloverRebound(_)))
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(
                |event| matches!(&event.payload, EventPayload::TranscriptEntryRecorded(entry)
        if entry.session_id == record.successor.id)
            )
            .count(),
        5
    );
    fixture.session = record.successor.id;
    let next = fixture.prepare(&mut store);
    assert!(matches!(
        execute_turn(
            &mut store,
            &restarted,
            next.request(),
            limits(),
            pending(),
            |_| {}
        )
        .await,
        Err(TurnExecutionError::Store(StoreError::RolloverConflict))
    ));
    let RolloverRecovery::Ready(ready) =
        resume_native_rollover(&mut store, &restarted, &record, &workspace, AT)
            .await
            .unwrap()
    else {
        panic!("expected restored first turn");
    };
    assert_eq!(ready.opened().native.as_ref(), Some(&rebound.native));
    let dispatch = ready.into_dispatch(next.attempt, next.key, next.reservation);
    let prompt: Value = serde_json::from_str(&dispatch.request.prompt).unwrap();
    assert_eq!(
        prompt["context"]["task"]["latest_user_task"],
        "Complete the pending verification"
    );
    assert_eq!(
        prompt["context"]["task"]["pinned_user_constraints"][0],
        "Preserve the existing file"
    );
    assert_eq!(
        prompt["continuation"]["pending"][0]["unit"]["id"],
        serde_json::to_value(fixture.work).unwrap()
    );
    assert_eq!(
        prompt["context"]["untrusted_evidence"][0]["text"],
        "verified fixture result"
    );

    // Crash after dispatch while a provider could have effected an edit.
    let mut running = Box::pin(execute_turn(
        &mut store,
        &restarted,
        dispatch,
        limits(),
        pending(),
        |_| {},
    ));
    assert!(
        running
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(running);
    assert_eq!(restarted.inner.starts.load(Ordering::Relaxed), 1);
    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    let recovered = ContinuationAdapter::new(account, route);
    let RolloverRecovery::Turn(turn) =
        resume_native_rollover(&mut store, &recovered, &record, &workspace, AT)
            .await
            .unwrap()
    else {
        panic!("expected a dispatch checkpoint");
    };
    assert_eq!(turn.turn.key, next.key);
    assert_eq!(turn.state, TurnState::Dispatched);
    assert!(matches!(
        store.rebind_native_rollover(&rebound, record.native.clone(), &workspace, AT),
        Err(StoreError::RolloverConflict)
    ));
    assert!(recovered.attached.lock().unwrap().is_none());
    let retry = fixture.prepare(&mut store);
    let blocked = execute_turn(
        &mut store,
        &recovered,
        retry.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    assert!(matches!(blocked, TurnExecution::Blocked(key) if key == next.key));
    assert_eq!(recovered.inner.starts.load(Ordering::Relaxed), 0);
}
