use std::{
    collections::HashMap,
    future::{Future, pending, ready},
    num::NonZeroU64,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Waker},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use arma_domain::*;
use arma_engine::context::*;
use arma_engine::quota_refresh::{QuotaMeterBinding, QuotaRefreshError, refresh_adapter_quota};
use arma_engine::turn::*;
use arma_providers::{
    adapter::*,
    event::{NativeEventIds, ProviderEvent, ProviderEventPayload},
    registry::{
        AdapterContext, AdapterFactory, AdapterRegistry, BillingBinding, ConnectedAdapter,
        ProtocolVersion,
    },
};
use arma_store::{StateDirs, Store, StoreError, TurnUpdate};
use futures_util::stream;

#[path = "turn/native_session.rs"]
mod native_session;

const AT: UtcTimestamp = UtcTimestamp::from_unix_millis(1);

fn forecast(candidate: ContextCandidate<'_>, occupied: u64, window: u64) -> ContextForecast {
    ContextForecast {
        estimate: ContextEstimate {
            route: candidate.route.clone(),
            tokenizer: TokenizerRef::Unknown,
            native_prompt_digest: None,
            payload_digest: Some(digest_payload(candidate.payload)),
            dimensions: ContextDimensions {
                known_exact: Measurement::Unknown,
                provider_reported: Measurement::Unknown,
                estimated_overhead: Measurement::Unknown,
                hidden_framing: Measurement::Unknown,
            },
            occupied: Measurement::Exact { value: occupied },
            discrepancy: None,
            provenance: provenance(),
        },
        capacity: PromptCapacityBounds {
            context_window_tokens: NonZeroU64::new(window).unwrap(),
            auto_compaction_threshold_tokens: None,
            headroom_tokens: 0,
        },
        reserves: PromptReserves::default(),
        thresholds: PromptBudgetThresholds::default(),
    }
}

async fn execute_turn(
    store: &mut Store,
    adapter: &dyn ProviderAdapter,
    dispatch: TurnDispatch,
    limits: TurnLimits,
    cancellation: impl Future<Output = ()>,
    on_event: impl FnMut(&ProviderEvent),
) -> Result<TurnExecution, TurnExecutionError> {
    let mut context = ContextGuard::new(|candidate| Some(forecast(candidate, 10, 100)), |_| {});
    arma_engine::turn::execute_turn(
        store,
        adapter,
        dispatch,
        limits,
        &mut context,
        cancellation,
        on_event,
    )
    .await
}

#[test]
fn context_events_follow_capacity_and_the_predicted_next_step_across_model_switches() {
    let mut route = ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("wide".into()),
    };
    let mut events = Vec::new();
    let mut guard = ContextGuard::new(
        |candidate: ContextCandidate<'_>| {
            let window = if candidate.route.model_id.0 == "wide" {
                200
            } else {
                100
            };
            Some(forecast(candidate, 65, window))
        },
        |event| events.push(event),
    );
    for (model, output, allowed) in [
        ("wide", 10, true),
        ("small", 10, true),
        ("small", 20, true),
        ("small", 30, false),
        ("wide", 30, true),
    ] {
        route.model_id.0 = model.into();
        assert_eq!(
            guard
                .check(ContextCandidate {
                    route: &route,
                    session: None,
                    payload: b"prompt",
                    min_output_tokens: output,
                })
                .is_ok(),
            allowed
        );
    }
    assert_eq!(
        events
            .iter()
            .map(|event| event.current.signal)
            .collect::<Vec<_>>(),
        [
            ContextSignal::Fits,
            ContextSignal::Warn,
            ContextSignal::PrepareRollover,
            ContextSignal::Rollover,
            ContextSignal::Fits,
        ]
    );
    assert_eq!(events[1].previous.as_ref(), Some(&events[0].current));
    assert_eq!(events[3].plan.as_ref().unwrap().projected_tokens, 95);
}

#[tokio::test]
async fn blocked_native_context_settles_without_calling_the_adapter() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let attempt = fixture.prepare(&mut store);
    let adapter = fake(&fixture, &attempt, Script::Complete);
    let mut events = Vec::new();
    let mut guard = ContextGuard::new(
        |candidate| Some(forecast(candidate, 95, 100)),
        |event| events.push(event),
    );
    let result = arma_engine::turn::execute_turn(
        &mut store,
        &adapter,
        attempt.request(),
        limits(),
        &mut guard,
        pending(),
        |_| {},
    )
    .await;
    assert!(matches!(
        result,
        Err(TurnExecutionError::Context(ContextDispatchError::Budget(
            PromptBudgetError::DispatchBlocked {
                projected: 95,
                limit: 90
            }
        )))
    ));
    assert_eq!(events[0].current.signal, ContextSignal::Blocked);
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
    let replay = execute_turn(
        &mut store,
        &adapter,
        attempt.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(
        checkpoint(replay).state,
        TurnState::Settled {
            outcome: TurnOutcome::NotExecuted,
            reconciled_with: None,
        }
    );
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
}

struct Fixture {
    _temp: tempfile::TempDir,
    dirs: StateDirs,
    project: ProjectId,
    root: RootTaskId,
    work: WorkUnitId,
    session: SessionId,
    account: ProviderAccount,
    billing: BillingIdentity,
    budget: QuotaBudgetId,
    charges: Vec<QuotaCharge>,
    position: u64,
}

impl Fixture {
    fn new(kind: AdapterKind) -> (Self, Store) {
        let temp = tempfile::tempdir().unwrap();
        let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
        let project = ProjectId::generate();
        let root = RootTaskId::generate();
        let work = WorkUnitId::generate();
        let session = SessionId::generate();
        let account = ProviderAccount {
            id: ProviderAccountId::generate(),
            provider_id: ProviderId("fixture".into()),
            adapter_kind: kind,
            credential_ref: None,
        };
        let billing = BillingIdentity {
            provider_id: account.provider_id.clone(),
            account_id: BillingAccountId::generate(),
        };
        let mut registry = dirs.open_user().unwrap();
        let mut ledger = dirs.open_quota_ledger().unwrap();
        let budget = QuotaBudgetId::generate();
        let mut charges = Vec::new();
        for (name, unit, amount) in [
            ("requests", EvidenceUnit::Requests, 1),
            ("input", EvidenceUnit::InputTokens, 16),
            ("output", EvidenceUnit::OutputTokens, 8),
            ("spend", EvidenceUnit::PicoUsd, 0),
        ] {
            let key = ScopedQuotaBucketKey {
                scope: QuotaScope::SharedPool {
                    billing: billing.clone(),
                },
                bucket: name.into(),
            };
            registry
                .register_quota_bucket(&QuotaBucket {
                    key: key.clone(),
                    unit: unit.clone(),
                    reset: None,
                })
                .unwrap();
            ledger
                .set_capacity(
                    &key,
                    &Quantity {
                        unit: unit.clone(),
                        amount: amount * 16,
                    },
                    UtcTimestamp::from_unix_millis(i64::MAX),
                )
                .unwrap();
            charges.push(QuotaCharge {
                bucket: key,
                quantity: Quantity { amount, unit },
            });
        }
        ledger
            .register_budget(QuotaBudget {
                id: budget,
                parent: None,
                scope: None,
                limits: vec![],
            })
            .unwrap();
        let mut store = dirs.open_project(project).unwrap();
        let mut fixture = Self {
            _temp: temp,
            dirs,
            project,
            root,
            work,
            session,
            account,
            billing,
            budget,
            charges,
            position: 0,
        };
        fixture.append(
            &mut store,
            EventStreamId::Project(project),
            EventPayload::ProjectRecorded(Project {
                id: project,
                name: "test".into(),
                created_at: AT,
            }),
        );
        for payload in [
            EventPayload::RootTaskRecorded(RootTask {
                id: root,
                project_id: project,
                objective: "test".into(),
                created_at: AT,
            }),
            EventPayload::WorkUnitRecorded(WorkUnit {
                id: work,
                root_task_id: root,
                parent_id: None,
                objective: "test".into(),
                created_at: AT,
            }),
            EventPayload::SessionRecorded {
                root_task_id: root,
                session: Session {
                    id: session,
                    work_unit_id: work,
                    predecessor_id: None,
                    created_at: AT,
                },
                native: (kind == AdapterKind::NativeAgent).then(|| NativeSessionRef {
                    provider_id: fixture.account.provider_id.clone(),
                    account_id: fixture.account.id,
                    native_id: "native-session".into(),
                }),
            },
            EventPayload::AccountRecorded(fixture.account.clone()),
        ] {
            fixture.append(&mut store, EventStreamId::RootTask(root), payload);
        }
        (fixture, store)
    }

    fn append(&mut self, store: &mut Store, stream_id: EventStreamId, payload: EventPayload) {
        self.position += 1;
        store
            .append_event(&RunEvent {
                schema_version: SchemaVersion::V1,
                id: EventId::generate(),
                stream_id,
                sequence: sequence(self.position),
                idempotency_key: IdempotencyKey::generate(),
                correlation_id: CorrelationId::generate(),
                occurred_at: AT,
                payload,
            })
            .unwrap();
    }

    fn prepare(&mut self, store: &mut Store) -> TestDispatch {
        self.prepare_for_route(
            store,
            ModelRoute {
                provider_id: self.account.provider_id.clone(),
                account_id: self.account.id,
                model_id: ModelId("fixture-model".into()),
            },
        )
    }

    fn prepare_for_route(&mut self, store: &mut Store, route: ModelRoute) -> TestDispatch {
        let attempt = AttemptId::generate();
        let reservation = ReservationId::generate();
        self.append(
            store,
            EventStreamId::RootTask(self.root),
            EventPayload::AttemptRecorded {
                root_task_id: self.root,
                attempt: Attempt {
                    id: attempt,
                    work_unit_id: self.work,
                    session_id: Some(self.session),
                    created_at: AT,
                },
            },
        );
        let dispatch = TestDispatch {
            key: IdempotencyKey::generate(),
            attempt,
            reservation,
            session: self.session,
            route,
        };
        self.reserve(&dispatch, self.project, dispatch.route.clone());
        dispatch
    }
    fn reserve(&self, dispatch: &TestDispatch, project: ProjectId, route: ModelRoute) {
        self.dirs
            .open_quota_ledger()
            .unwrap()
            .reserve(
                QuotaReservation {
                    id: dispatch.reservation,
                    project,
                    attempt: dispatch.attempt,
                    round: 0,
                    route,
                    billing: self.billing.clone(),
                    budget: self.budget,
                    charges: self.charges.clone(),
                    admission: QuotaAdmissionClass::Ordinary,
                    attribution: UsageAttribution::default(),
                },
                AT,
            )
            .unwrap();
    }
}

fn held_reservation(id: ReservationId, account_id: ProviderAccountId) -> EventPayload {
    EventPayload::ReservationRecorded(Reservation {
        id,
        account_id,
        bucket: "requests".into(),
        amount: Quantity {
            amount: 1,
            unit: EvidenceUnit::Requests,
        },
        state: ReservationState::Held,
    })
}

struct TestDispatch {
    key: IdempotencyKey,
    attempt: AttemptId,
    reservation: ReservationId,
    session: SessionId,
    route: ModelRoute,
}

impl TestDispatch {
    fn request(&self) -> TurnDispatch {
        TurnDispatch {
            request: TurnRequest {
                model: self.route.model_id.clone(),
                idempotency_key: self.key,
                attempt: self.attempt,
                session: self.session,
                prompt: "private fixture prompt".into(),
            },
            route: self.route.clone(),
            reservation: self.reservation,
        }
    }
}

fn sequence(value: u64) -> EventSequence {
    EventSequence::new(NonZeroU64::new(value).unwrap())
}

#[derive(Clone, Copy)]
enum Script {
    Report(fn(&str) -> String),
    Complete,
    Sparse,
    Pending,
    RateLimit,
    InvalidModel,
    ContextLimit,
    StreamContextLimit,
    Compacted,
}

struct Fake {
    account: ProviderAccount,
    route: ModelRoute,
    native_id: &'static str,
    script: Script,
    starts: AtomicUsize,
    cancels: AtomicUsize,
}

impl ProviderAdapter for Fake {
    fn account(&self) -> &ProviderAccount {
        &self.account
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(ready(Ok(AuthStatus::NoAuthenticationNeeded)))
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(ready(Ok(Health::Healthy)))
    }

    fn open_session(&self, _: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        unreachable!("fixture already opened the session")
    }

    fn close_session(&self, _: SessionId) -> AdapterFuture<'_, ()> {
        Box::pin(ready(Ok(())))
    }

    fn turn_cancellation(&self) -> AdapterResult<&dyn TurnCancellation> {
        Ok(self)
    }

    fn quota_provider(&self) -> AdapterResult<&dyn QuotaProvider> {
        Ok(self)
    }

    fn stream_turn(&self, request: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        let rejection = match self.script {
            Script::RateLimit => Some(ProviderFailure::normalize(
                None,
                Some(429),
                false,
                Some(ResetHint::AfterSeconds(8)),
                vec![],
            )),
            Script::InvalidModel => Some(ProviderFailure::normalize(
                Some(FailureKind::ModelRemoved),
                None,
                false,
                None,
                vec![],
            )),
            Script::ContextLimit => Some(ProviderFailure::normalize(
                Some(FailureKind::ContextLimit),
                None,
                false,
                None,
                vec![],
            )),
            _ => None,
        };
        if let Some(failure) = rejection {
            return Box::pin(ready(Err(AdapterError::Provider(Box::new(failure)))));
        }
        let event = |seq, payload| ProviderEvent {
            schema_version: SchemaVersion::V1,
            sequence: sequence(seq),
            transport_sequence: Some(seq),
            native: (self.account.adapter_kind == AdapterKind::NativeAgent
                && !matches!(self.script, Script::Sparse))
            .then(|| NativeEventIds {
                session: Some(self.native_id.into()),
                turn: Some("native-turn".into()),
                item: None,
            }),
            evidence: vec![],
            payload,
        };
        if matches!(self.script, Script::StreamContextLimit | Script::Compacted) {
            let terminal = if matches!(self.script, Script::Compacted) {
                ProviderEventPayload::Finished {
                    reason: FinishReason::Stop,
                }
            } else {
                ProviderEventPayload::Error {
                    code: None,
                    message: "context limit".into(),
                    failure: Some(ProviderFailure::normalize(
                        Some(FailureKind::ContextLimit),
                        None,
                        false,
                        None,
                        vec![],
                    )),
                }
            };
            return Box::pin(ready(Ok(TurnStream::new(stream::iter([
                Ok(event(1, ProviderEventPayload::Started)),
                Ok(event(2, ProviderEventPayload::ContextCompacted)),
                Ok(event(3, terminal)),
            ])))));
        }
        let initial = stream::iter([Ok(event(
            1,
            ProviderEventPayload::TextDelta {
                text: match self.script {
                    Script::Report(report) => report(&request.prompt),
                    _ => "partial".into(),
                },
            },
        ))]);
        if matches!(self.script, Script::Sparse | Script::Report(_)) {
            use futures_util::StreamExt;
            let terminal = event(
                2,
                ProviderEventPayload::Finished {
                    reason: FinishReason::Stop,
                },
            );
            return Box::pin(ready(Ok(TurnStream::new(
                initial.chain(stream::iter([Ok(terminal)])),
            ))));
        }
        if matches!(self.script, Script::Complete) {
            use futures_util::StreamExt;
            let usage = event(
                2,
                ProviderEventPayload::Usage {
                    observation: UsageEvidence {
                        route: self.route.clone(),
                        scope: UsageScope::Attempt {
                            id: request.attempt,
                        },
                        usage: Observation {
                            measurement: Measurement::Exact {
                                value: Quantity {
                                    amount: 3,
                                    unit: EvidenceUnit::InputTokens,
                                },
                            },
                            provenance: provenance(),
                        },
                    },
                },
            );
            let terminal = event(
                3,
                ProviderEventPayload::Finished {
                    reason: FinishReason::Stop,
                },
            );
            Box::pin(ready(Ok(TurnStream::new(initial.chain(stream::iter([
                Ok(usage),
                Ok(terminal.clone()),
                Ok(terminal),
            ]))))))
        } else {
            use futures_util::StreamExt;
            Box::pin(ready(Ok(TurnStream::new(initial.chain(stream::pending())))))
        }
    }
}

impl TurnCancellation for Fake {
    fn cancel(&self, _: SessionId, _: AttemptId) -> AdapterFuture<'_, ()> {
        self.cancels.fetch_add(1, Ordering::Relaxed);
        Box::pin(ready(Ok(())))
    }
}

fn provenance() -> Provenance {
    Provenance {
        source: EvidenceSource::ProviderReported,
        method: "offline fixture".into(),
        observed_at: AT,
    }
}

fn limits() -> TurnLimits {
    TurnLimits {
        timeout: Duration::from_secs(2),
        cancel_timeout: Duration::from_millis(25),
    }
}

fn checkpoint(result: TurnExecution) -> TurnCheckpoint {
    match result {
        TurnExecution::Checkpoint(value) => *value,
        TurnExecution::Blocked(_) => panic!("expected persisted turn"),
    }
}

fn fake(fixture: &Fixture, dispatch: &TestDispatch, script: Script) -> Fake {
    Fake {
        account: fixture.account.clone(),
        route: dispatch.route.clone(),
        native_id: "native-session",
        script,
        starts: AtomicUsize::new(0),
        cancels: AtomicUsize::new(0),
    }
}

impl QuotaProvider for Fake {
    fn quota(&self) -> AdapterFuture<'_, Vec<QuotaEvidence>> {
        let ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        Box::pin(ready(Ok(vec![QuotaEvidence {
            account_id: self.route.account_id,
            bucket: "native-meter".into(),
            remaining: Observation {
                provenance: Provenance {
                    observed_at: UtcTimestamp::from_unix_millis(ms),
                    ..provenance()
                },
                measurement: Measurement::Exact {
                    value: Quantity {
                        amount: 4,
                        unit: EvidenceUnit::Requests,
                    },
                },
            },
            resets_at: None,
        }])))
    }
}

struct AlreadyConnected;

impl AdapterFactory for AlreadyConnected {
    fn connect<'a>(
        &'a self,
        _: AdapterContext<'a>,
        _: &'a [ProtocolVersion],
    ) -> AdapterFuture<'a, ConnectedAdapter> {
        unreachable!("test supplies a connected adapter")
    }
}

#[tokio::test]
async fn adapter_quota_refresh_uses_the_resolved_payer_and_checks_observation_account() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let dispatch = fixture.prepare(&mut store);
    let mut adapter = fake(&fixture, &dispatch, Script::Complete);
    let mut registry = AdapterRegistry::default();
    registry
        .register(
            fixture.account.clone(),
            BillingBinding::Fixed(fixture.billing.clone()),
            AlreadyConnected,
        )
        .unwrap();
    let bucket = &fixture.charges[0].bucket;
    let bindings = HashMap::from([(
        "native-meter".into(),
        QuotaMeterBinding {
            bucket: bucket.clone(),
            reset_kind: ResetWindowKind::Unknown,
        },
    )]);
    let mut ledger = fixture.dirs.open_quota_ledger().unwrap();
    adapter.route.account_id = ProviderAccountId::generate();
    assert!(matches!(
        refresh_adapter_quota(
            &mut ledger,
            &registry,
            &dispatch.route,
            &adapter,
            &bindings,
            Duration::from_secs(60),
        )
        .await,
        Err(QuotaRefreshError::ScopeMismatch)
    ));
    assert!(ledger.provider_quota(bucket).unwrap().is_none());

    adapter.route.account_id = fixture.account.id;
    let revisions = refresh_adapter_quota(
        &mut ledger,
        &registry,
        &dispatch.route,
        &adapter,
        &bindings,
        Duration::from_secs(60),
    )
    .await
    .unwrap();
    assert_eq!(revisions[0].0, *bucket);
    assert_eq!(revisions[0].1.reconciled_remaining, Some(3));
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn dispatch_requires_a_durable_hold_for_its_route_project_and_attempt() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::DirectModel);
    let mut dispatch = fixture.prepare(&mut store);
    let valid = dispatch.reservation;
    let adapter = fake(&fixture, &dispatch, Script::Complete);

    dispatch.reservation = ReservationId::generate();
    fixture.append(
        &mut store,
        EventStreamId::Project(fixture.project),
        held_reservation(dispatch.reservation, fixture.account.id),
    );
    let forged = dispatch.request();

    dispatch.reservation = ReservationId::generate();
    fixture.reserve(&dispatch, ProjectId::generate(), dispatch.route.clone());
    let wrong_project = dispatch.request();

    let mut other = fixture.prepare(&mut store);
    // Exercise the actual global hold for another attempt on the same route.
    other.attempt = dispatch.attempt;
    let wrong_attempt = other.request();

    // A different model cannot use a hold for the original model.
    dispatch.reservation = valid;
    let mut wrong_route = dispatch.request();
    wrong_route.route.model_id = ModelId("different-model".into());
    wrong_route.request.model = wrong_route.route.model_id.clone();
    for request in [forged, wrong_project, wrong_attempt, wrong_route] {
        assert!(matches!(
            execute_turn(&mut store, &adapter, request, limits(), pending(), |_| {}).await,
            Err(TurnExecutionError::Store(StoreError::InvalidTurnScope))
        ));
    }
    assert!(store.turn_checkpoint(dispatch.key).unwrap().is_none());
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);

    execute_turn(
        &mut store,
        &adapter,
        dispatch.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn timeout_requires_reconciliation_before_dispatching_a_new_attempt() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let first = fixture.prepare(&mut store);
    let second = fixture.prepare(&mut store);
    let adapter = fake(&fixture, &first, Script::Pending);
    let result = execute_turn(
        &mut store,
        &adapter,
        first.request(),
        TurnLimits {
            timeout: Duration::from_millis(150),
            ..limits()
        },
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    let saved = checkpoint(result);
    assert_eq!(saved.progress.native_turn.as_deref(), Some("native-turn"));
    assert_eq!(saved.progress.sequence, Some(sequence(1)));
    assert_eq!(
        saved.state,
        TurnState::Uncertain {
            cause: TurnInterruption::Timeout
        }
    );
    assert_eq!(adapter.cancels.load(Ordering::Relaxed), 1);

    drop(store);
    let mut store = fixture.dirs.open_project(fixture.project).unwrap();
    assert!(matches!(
        execute_turn(&mut store, &adapter, second.request(), limits(), pending(), |_| {}).await.unwrap(),
        TurnExecution::Blocked(key) if key == first.key
    ));
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 1);
    assert!(matches!(
        store.update_turn(
            first.key,
            TurnUpdate::Finish {
                progress: saved.progress.clone(),
                outcome: TurnOutcome::NotExecuted
            }
        ),
        Err(StoreError::InvalidTurnUpdate)
    ));
    let evidence = store
        .put_artifact(
            &b"offline fixture confirmed cancellation and reconciled effects"[..],
            "text/plain",
            provenance(),
        )
        .unwrap();
    store
        .update_turn(
            first.key,
            TurnUpdate::Reconcile {
                progress: saved.progress,
                outcome: TurnOutcome::Finished {
                    reason: FinishReason::Cancelled,
                },
                evidence,
            },
        )
        .unwrap();

    let adapter = fake(&fixture, &second, Script::Complete);
    let result = execute_turn(
        &mut store,
        &adapter,
        second.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    assert!(matches!(
        checkpoint(result).state,
        TurnState::Settled { .. }
    ));
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn duplicate_terminal_and_dispatch_return_one_immutable_settlement() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let dispatch = fixture.prepare(&mut store);
    let adapter = fake(&fixture, &dispatch, Script::Complete);
    let mut seen = Vec::new();
    let result = execute_turn(
        &mut store,
        &adapter,
        dispatch.request(),
        limits(),
        pending(),
        |event| seen.push(event.sequence),
    )
    .await
    .unwrap();
    let saved = checkpoint(result);
    assert_eq!(seen, [sequence(1), sequence(2), sequence(3)]);
    assert_eq!(saved.progress.usage.len(), 1);
    assert!(matches!(
        saved.state,
        TurnState::Settled {
            outcome: TurnOutcome::Finished {
                reason: FinishReason::Stop
            },
            ..
        }
    ));

    let mut reopened = fixture.dirs.open_project(fixture.project).unwrap();
    let replay = execute_turn(
        &mut reopened,
        &adapter,
        dispatch.request(),
        limits(),
        pending(),
        |_| panic!("duplicate delivery"),
    )
    .await
    .unwrap();
    assert_eq!(checkpoint(replay), saved);
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 1);
    let update = || TurnUpdate::Finish {
        progress: saved.progress.clone(),
        outcome: TurnOutcome::Finished {
            reason: FinishReason::Stop,
        },
    };
    assert_eq!(reopened.update_turn(dispatch.key, update()).unwrap(), saved);
    let count: i64 = reopened
        .connection()
        .query_row(
            "SELECT count(*) FROM provider_turns WHERE settled = 1 AND reservation_id = ?1",
            [dispatch.reservation.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);

    let mut changed = dispatch.request();
    changed.request.prompt.push_str(" changed");
    assert!(matches!(
        execute_turn(
            &mut reopened,
            &adapter,
            changed,
            limits(),
            pending(),
            |_| {}
        )
        .await,
        Err(TurnExecutionError::Store(StoreError::TurnConflict))
    ));
}

#[tokio::test]
async fn cancelling_before_dispatch_and_abandoning_after_dispatch_are_distinct() {
    for kind in [AdapterKind::NativeAgent, AdapterKind::DirectModel] {
        let (mut fixture, mut store) = Fixture::new(kind);
        let cancelled = fixture.prepare(&mut store);
        let abandoned = fixture.prepare(&mut store);
        let replacement = fixture.prepare(&mut store);
        let adapter = fake(&fixture, &cancelled, Script::Pending);
        let result = execute_turn(
            &mut store,
            &adapter,
            cancelled.request(),
            limits(),
            ready(()),
            |_| {},
        )
        .await
        .unwrap();
        assert!(matches!(
            checkpoint(result).state,
            TurnState::Settled {
                outcome: TurnOutcome::NotExecuted,
                ..
            }
        ));
        assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
        let user = fixture.dirs.open_user().unwrap();
        let settled: String = user
            .connection()
            .query_row(
                "SELECT settlement FROM quota_settlements WHERE reservation_id = ?1",
                [cancelled.reservation.to_string()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(settled, r#"{"kind":"not_executed"}"#);
        let mut execution = Box::pin(execute_turn(
            &mut store,
            &adapter,
            abandoned.request(),
            limits(),
            pending(),
            |_| {},
        ));
        assert!(
            execution
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let mut contender = fixture.dirs.open_project(fixture.project).unwrap();
        assert!(matches!(
            execute_turn(&mut contender, &adapter, replacement.request(), limits(), pending(), |_| {}).await.unwrap(),
            TurnExecution::Blocked(key) if key == abandoned.key
        ));
        drop(contender);
        drop(execution);
        drop(store);

        let mut reopened = fixture.dirs.open_project(fixture.project).unwrap();
        let saved = reopened.turn_checkpoint(abandoned.key).unwrap().unwrap();
        assert_eq!(saved.progress.sequence, Some(sequence(1)));
        assert_eq!(saved.state, TurnState::Dispatched);
        let settled: bool = user
            .connection()
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM quota_settlements WHERE reservation_id = ?1)",
                [abandoned.reservation.to_string()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!settled);
        assert!(
            matches!(execute_turn(&mut reopened, &adapter, replacement.request(), limits(), pending(), |_| {}).await.unwrap(),
        TurnExecution::Blocked(key) if key == abandoned.key)
        );
    }
}

#[tokio::test]
async fn cancellation_acknowledgement_does_not_settle_an_active_turn() {
    use std::{cell::Cell, future::poll_fn, task::Poll};

    for kind in [AdapterKind::NativeAgent, AdapterKind::DirectModel] {
        let (mut fixture, mut store) = Fixture::new(kind);
        let dispatch = fixture.prepare(&mut store);
        let adapter = fake(&fixture, &dispatch, Script::Pending);
        let requested = Cell::new(false);
        let cancellation = poll_fn(|_| {
            if requested.get() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        let saved = checkpoint(
            execute_turn(
                &mut store,
                &adapter,
                dispatch.request(),
                limits(),
                cancellation,
                |_| requested.set(true),
            )
            .await
            .unwrap(),
        );
        assert_eq!(saved.progress.sequence, Some(sequence(1)));
        assert_eq!(
            saved.state,
            TurnState::Uncertain {
                cause: TurnInterruption::CancelRequested
            }
        );
        assert_eq!(adapter.cancels.load(Ordering::Relaxed), 1);
    }
}

#[tokio::test]
async fn protocol_gate_preserves_outcomes_after_restart_for_both_adapter_kinds() {
    for kind in [AdapterKind::NativeAgent, AdapterKind::DirectModel] {
        for script in [
            Script::Complete,
            Script::Sparse,
            Script::RateLimit,
            Script::InvalidModel,
        ] {
            let (mut fixture, mut store) = Fixture::new(kind);
            let dispatch = fixture.prepare(&mut store);
            let adapter = fake(&fixture, &dispatch, script);
            let saved = checkpoint(
                execute_turn(
                    &mut store,
                    &adapter,
                    dispatch.request(),
                    limits(),
                    pending(),
                    |_| {},
                )
                .await
                .unwrap(),
            );
            match script {
                Script::Complete | Script::Sparse => {
                    assert!(matches!(
                        saved.state,
                        TurnState::Settled {
                            outcome: TurnOutcome::Finished {
                                reason: FinishReason::Stop
                            },
                            ..
                        }
                    ));
                    assert_eq!(
                        saved.progress.usage.len(),
                        usize::from(matches!(script, Script::Complete))
                    );
                    let native =
                        kind == AdapterKind::NativeAgent && matches!(script, Script::Complete);
                    assert_eq!(
                        saved.progress.native_turn.as_deref(),
                        native.then_some("native-turn")
                    );
                }
                Script::RateLimit | Script::InvalidModel => {
                    let TurnState::Settled {
                        outcome:
                            TurnOutcome::Failed {
                                failure: Some(failure),
                            },
                        ..
                    } = &saved.state
                    else {
                        panic!("expected definitive provider rejection")
                    };
                    let expected = match script {
                        Script::RateLimit => (
                            FailureKind::RateLimited,
                            RetryPolicy::AfterBackoff,
                            Some(ResetHint::AfterSeconds(8)),
                        ),
                        _ => (
                            FailureKind::ModelRemoved,
                            RetryPolicy::AfterRemediation,
                            None,
                        ),
                    };
                    assert_eq!(
                        (failure.kind, failure.retry_policy(), failure.reset),
                        expected
                    );
                }
                Script::Report(_)
                | Script::Pending
                | Script::ContextLimit
                | Script::StreamContextLimit
                | Script::Compacted => unreachable!(),
            }
            assert_eq!(adapter.starts.load(Ordering::Relaxed), 1);
            drop(store);
            let mut reopened = fixture.dirs.open_project(fixture.project).unwrap();
            let restarted = fake(&fixture, &dispatch, script);
            let replay = checkpoint(
                execute_turn(
                    &mut reopened,
                    &restarted,
                    dispatch.request(),
                    limits(),
                    pending(),
                    |_| panic!("replayed event"),
                )
                .await
                .unwrap(),
            );
            assert_eq!(replay, saved);
            assert_eq!(restarted.starts.load(Ordering::Relaxed), 0);
        }
    }
}

#[tokio::test]
async fn retry_repairs_a_failed_quota_settlement_without_redispatching() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let dispatch = fixture.prepare(&mut store);
    let adapter = fake(&fixture, &dispatch, Script::Complete);
    let user = fixture.dirs.open_user().unwrap();
    user.connection()
        .execute_batch(
            "CREATE TRIGGER fixture_settlement_error BEFORE INSERT ON quota_settlements
         BEGIN SELECT RAISE(ABORT, 'fixture quota write failed'); END;",
        )
        .unwrap();
    assert!(matches!(
        execute_turn(
            &mut store,
            &adapter,
            dispatch.request(),
            limits(),
            pending(),
            |_| {},
        )
        .await,
        Err(TurnExecutionError::Store(StoreError::Sqlite(_)))
    ));
    assert!(matches!(
        store.turn_checkpoint(dispatch.key).unwrap().unwrap().state,
        TurnState::Settled { .. }
    ));
    user.connection()
        .execute_batch("DROP TRIGGER fixture_settlement_error;")
        .unwrap();
    drop(store);
    let mut reopened = fixture.dirs.open_project(fixture.project).unwrap();
    execute_turn(
        &mut reopened,
        &adapter,
        dispatch.request(),
        limits(),
        pending(),
        |_| panic!("replayed provider event"),
    )
    .await
    .unwrap();
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 1);
    let record: String = user
        .connection()
        .query_row(
            "SELECT settlement FROM quota_settlements WHERE reservation_id = ?1",
            [dispatch.reservation.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert!(record.contains(r#""amount":3"#));
    assert!(record.contains("input_tokens"));
    let remaining: String = user.connection().query_row(
        "SELECT remaining FROM quota_capacity WHERE json_extract(bucket_key, '$.bucket') = 'input'",
        [], |row| row.get(0),
    ).unwrap();
    assert_eq!(remaining, "253");
}

#[test]
fn native_admission_matches_user_component_and_direct_admission_matches_full_payload() {
    let route = ModelRoute {
        provider_id: ProviderId("fixture".into()),
        account_id: ProviderAccountId::generate(),
        model_id: ModelId("fixture".into()),
    };
    let text = b"hello";
    let wire = br#"{"event":"user","message":{"content":"hello"}}"#;
    let manifest = PromptManifest::seal(
        route.clone(),
        PromptWireKind::AntigravityUserEvent,
        None,
        TokenizerRef::Unknown,
        wire,
        vec![PromptComponent::Message {
            role: PromptMessageRole::User,
            content: artifact_for_bytes(text, "text/plain", provenance()),
        }],
        provenance(),
    );
    let count = KnownPayloadCount {
        count: TokenCount {
            tokens: 10,
            tokenizer: TokenizerRef::Named {
                algorithm: "fixture".into(),
                revision: None,
            },
        },
        payload_digest: manifest.payload_digest,
    };
    let estimate = estimate_context(ContextEstimateRequest {
        route: route.clone(),
        known: Some(&count),
        manifest: Some(&manifest),
        provider_reported: None,
        overhead: Some(&OverheadClaim {
            kind: OverheadKind::HiddenProviderState,
            measurement: Measurement::Estimated {
                value: 8,
                confidence: Confidence::Low,
            },
            provenance: provenance(),
        }),
        observed_at: AT,
    })
    .unwrap();
    let mut guard = ContextGuard::new(
        |candidate| {
            let mut f = forecast(candidate, 0, 100);
            f.estimate = estimate.clone();
            Some(f)
        },
        |_| {},
    );
    let session = Some(SessionId::generate());
    for (payload, session, allowed) in [
        (text.as_slice(), session, true),
        (b"other".as_slice(), session, false),
        (wire.as_slice(), None, true),
        (text.as_slice(), None, false),
    ] {
        assert_eq!(
            guard
                .check(ContextCandidate {
                    route: &route,
                    session,
                    payload,
                    min_output_tokens: 2
                })
                .is_ok(),
            allowed
        );
    }
}
