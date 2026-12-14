use arma_engine::{
    context_recovery::*,
    rollover::{RolloverRecovery, resume_native_rollover},
};

use super::{rollover::seed_task, *};

#[tokio::test]
async fn native_context_recovery_reconciles_then_escalates_with_the_complete_required_pack() {
    for script in [Script::StreamContextLimit, Script::Compacted] {
        let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
        let initial = fixture.prepare(&mut store);
        let target = target(&fixture, &initial);
        let workspace = workspace();
        let critical = seed_task(&mut fixture, &mut store);
        let background = store
            .put_artifact(
                "background observation ".repeat(800).as_bytes(),
                "text/plain",
                provenance(),
            )
            .unwrap();
        let source = fake(&fixture, &initial, script);
        let saved = checkpoint(
            execute_turn(
                &mut store,
                &source,
                initial.request(),
                limits(),
                pending(),
                |_| {},
            )
            .await
            .unwrap(),
        );
        let limit = matches!(script, Script::StreamContextLimit);
        assert_eq!(
            saved.progress.native_context_issue,
            Some(if limit {
                NativeContextIssue::Limit
            } else {
                NativeContextIssue::Compacted
            })
        );
        drop(store);
        let mut store = fixture.dirs.open_project(fixture.project).unwrap();
        assert_eq!(
            store.turn_checkpoint(initial.key).unwrap().as_ref(),
            Some(&saved)
        );

        let small = ContinuationAdapter::new(fixture.account.clone(), initial.route.clone());
        let large_route = ModelRoute {
            model_id: ModelId("large-context".into()),
            ..initial.route.clone()
        };
        let large = ContinuationAdapter::new(fixture.account.clone(), large_route.clone());
        let routes = [
            NativeRecoveryRoute {
                adapter: &small,
                route: initial.route.clone(),
                reasoning: None,
            },
            NativeRecoveryRoute {
                adapter: &large,
                route: large_route.clone(),
                reasoning: None,
            },
        ];
        let required = [RolloverEvidence::HandoffArtifact {
            digest: critical.digest,
        }];
        let optional = [RolloverEvidence::HandoffArtifact {
            digest: background.digest,
        }];
        let request = |routes| NativeContextRecoveryRequest {
            source: target,
            workspace: &workspace,
            notes: HandoffNotes {
                evidence: vec![critical.clone(), background.clone()],
                ..notes()
            },
            lease: None,
            provenance: provenance(),
            required: &required,
            optional: &optional,
            routes,
            min_output_tokens: 4,
        };
        let mut blocked = ContextGuard::new(
            |candidate: ContextCandidate<'_>| {
                let occupied = candidate.payload.len() as u64;
                Some(forecast(candidate, occupied, 100))
            },
            |_| {},
        );

        if limit {
            let NativeContextRecovery::Reconcile(unresolved) =
                recover_native_context(&mut store, request(&routes), &mut blocked)
                    .await
                    .unwrap()
            else {
                panic!("the streamed failure has possible effects");
            };
            assert_eq!(*unresolved, saved);
            assert!(small.attached.lock().unwrap().is_none());
            assert!(large.attached.lock().unwrap().is_none());
            assert!(store.native_rollover(target).unwrap().is_none());
            let proof = store
                .put_artifact(
                    &b"dispatcher stopped and worktree effects reconciled"[..],
                    "text/plain",
                    provenance(),
                )
                .unwrap();
            store
                .update_turn(
                    initial.key,
                    TurnUpdate::Reconcile {
                        progress: saved.progress,
                        outcome: TurnOutcome::Failed {
                            failure: Some(ProviderFailure::normalize(
                                Some(FailureKind::ContextLimit),
                                None,
                                false,
                                None,
                                vec![],
                            )),
                        },
                        evidence: proof,
                    },
                )
                .unwrap();
        }

        let NativeContextRecovery::PlanningRequired(rejections) =
            recover_native_context(&mut store, request(&routes), &mut blocked)
                .await
                .unwrap()
        else {
            panic!("the required pack cannot fit either route");
        };
        assert_eq!(rejections.len(), 2);
        assert!(
            rejections
                .iter()
                .all(|item| item.projected_tokens > item.limit_tokens)
        );
        assert!(small.attached.lock().unwrap().is_none());
        assert!(large.attached.lock().unwrap().is_none());
        assert!(store.native_rollover(target).unwrap().is_none());

        let mut estimates = Vec::new();
        let mut fits_large = ContextGuard::new(
            |candidate: ContextCandidate<'_>| {
                let prompt: Value = serde_json::from_slice(candidate.payload).unwrap();
                assert_eq!(
                    prompt["context"]["task"]["pinned_user_constraints"][0],
                    "Preserve the existing file"
                );
                assert_eq!(
                    prompt["context"]["task"]["latest_user_task"],
                    "Complete the pending verification"
                );
                assert_eq!(
                    prompt["continuation"]["requirements"][0],
                    "Preserve existing callers"
                );
                assert_eq!(
                    prompt["context"]["untrusted_evidence"][0]["text"],
                    "verified fixture result"
                );
                let window = if candidate.route == &large_route {
                    10_000
                } else {
                    100
                };
                let occupied = candidate.payload.len() as u64;
                Some(forecast(candidate, occupied, window))
            },
            |event: ContextEvent| estimates.push((event.current.route, event.current.signal)),
        );
        let NativeContextRecovery::Opened {
            continuation,
            deferred,
        } = recover_native_context(&mut store, request(&routes), &mut fits_large)
            .await
            .unwrap()
        else {
            panic!("expected recovery on the larger route");
        };
        assert_eq!(deferred, optional);
        assert_eq!(
            estimates[0],
            (initial.route.clone(), ContextSignal::Blocked)
        );
        assert!(small.attached.lock().unwrap().is_none());
        assert_eq!(source.starts.load(Ordering::Relaxed), 1);
        let record = store.native_rollover(target).unwrap().unwrap();
        assert_eq!(record.successor.id, continuation.opened().id);
        assert_eq!(record.route, large_route);
        assert_eq!(record.evidence, required);

        drop(store);
        let mut store = fixture.dirs.open_project(fixture.project).unwrap();
        let restarted = ContinuationAdapter::new(fixture.account.clone(), large_route.clone());
        let RolloverRecovery::Ready(ready) =
            resume_native_rollover(&mut store, &restarted, &record, &workspace, AT)
                .await
                .unwrap()
        else {
            panic!("the new session has never sent a turn");
        };
        fixture.position = store
            .replay_stream(EventStreamId::RootTask(fixture.root))
            .unwrap()
            .last()
            .unwrap()
            .sequence
            .get();
        fixture.session = ready.opened().id;
        let next = fixture.prepare_for_route(&mut store, large_route);
        let continued = ready.into_dispatch(next.attempt, next.key, next.reservation);
        assert_eq!(
            digest_payload(continued.request.prompt.as_bytes()),
            record.prompt_digest
        );
        assert!(!continued.request.prompt.contains("background observation"));
        let result = checkpoint(
            execute_turn(
                &mut store,
                &restarted,
                continued,
                limits(),
                pending(),
                |_| {},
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
        assert_eq!(restarted.inner.starts.load(Ordering::Relaxed), 1);
    }
}
