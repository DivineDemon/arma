use std::{
    future::pending,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use arma_domain::*;
use arma_engine::route_switch::*;
use arma_intelligence::WorkBoundary;
use arma_providers::adapter::*;
use arma_store::{QuotaLedger, QuotaRoundBounds, Store, StoreError, TurnClaim};

use super::super::{AT, Fixture, Script, TestDispatch, execute_turn, fake, limits, provenance};
use super::{ContinuationAdapter, notes, target, workspace};

struct ReconfigAdapter {
    account: ProviderAccount,
    allow: bool,
    fail: bool,
    model: Mutex<ModelId>,
    effort: Mutex<Option<ReasoningEffort>>,
    reconfigs: AtomicUsize,
    starts: AtomicUsize,
    supports_calls: AtomicUsize,
    opens: AtomicUsize,
}

impl ReconfigAdapter {
    fn new(account: ProviderAccount, model: ModelId, allow: bool) -> Self {
        Self {
            account,
            allow,
            fail: false,
            model: Mutex::new(model),
            effort: Mutex::new(None),
            reconfigs: AtomicUsize::new(0),
            starts: AtomicUsize::new(0),
            supports_calls: AtomicUsize::new(0),
            opens: AtomicUsize::new(0),
        }
    }
}

impl ProviderAdapter for ReconfigAdapter {
    fn account(&self) -> &ProviderAccount {
        &self.account
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(std::future::ready(Ok(AuthStatus::NoAuthenticationNeeded)))
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(std::future::ready(Ok(Health::Healthy)))
    }

    fn open_session(&self, request: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        let account = self.account.clone();
        Box::pin(std::future::ready(Ok(OpenedSession {
            id: request.id,
            native: Some(NativeSessionRef {
                provider_id: account.provider_id,
                account_id: account.id,
                native_id: "reconfigured-native".into(),
            }),
        })))
    }

    fn stream_turn(&self, _: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        self.starts.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::ready(Err(AdapterError::Failure(
            "switch must not dispatch".into(),
        ))))
    }

    fn close_session(&self, _: SessionId) -> AdapterFuture<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn session_reconfiguration(&self) -> AdapterResult<&dyn SessionReconfiguration> {
        Ok(self)
    }
}

impl SessionReconfiguration for ReconfigAdapter {
    fn supports_reconfigure(
        &self,
        _: SessionId,
        current: &ModelRoute,
        _: Option<&ReasoningEffort>,
        route: &ModelRoute,
        _: Option<&ReasoningEffort>,
    ) -> bool {
        self.supports_calls.fetch_add(1, Ordering::Relaxed);
        self.allow
            && current.account_id == route.account_id
            && current.provider_id == route.provider_id
    }

    fn reconfigure_session(
        &self,
        session: SessionId,
        native: &NativeSessionRef,
        route: &ModelRoute,
        reasoning: Option<ReasoningEffort>,
    ) -> AdapterFuture<'_, OpenedSession> {
        if self.fail {
            return Box::pin(std::future::ready(Err(AdapterError::Failure(
                "reconfigure refused".into(),
            ))));
        }
        *self.model.lock().unwrap() = route.model_id.clone();
        *self.effort.lock().unwrap() = reasoning;
        self.reconfigs.fetch_add(1, Ordering::Relaxed);
        let native = native.clone();
        Box::pin(std::future::ready(Ok(OpenedSession {
            id: session,
            native: Some(native),
        })))
    }
}

struct Prepared {
    fixture: Fixture,
    store: Store,
    pending: TestDispatch,
    evidence: ArtifactRef,
    checkpoint: ArtifactRef,
    workspace: HandoffWorkspace,
    target: HandoffTarget,
    native: NativeSessionRef,
}

async fn prepared() -> Prepared {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let settled = fixture.prepare(&mut store);
    super::rollover::seed_task(&mut fixture, &mut store);
    let evidence = store
        .put_artifact(&b"prior route evidence"[..], "text/plain", provenance())
        .unwrap();
    let old = fake(&fixture, &settled, Script::Complete);
    execute_turn(
        &mut store,
        &old,
        settled.request(),
        limits(),
        pending(),
        |_| {},
    )
    .await
    .unwrap();
    let pending = fixture.prepare(&mut store);
    let mut handoff_notes = notes();
    handoff_notes.evidence = vec![evidence.clone()];
    let workspace = workspace();
    let handoff_target = target(&fixture, &settled);
    let checkpoint = store
        .save_native_checkpoint(
            handoff_target,
            workspace.clone(),
            handoff_notes,
            provenance(),
            None,
        )
        .unwrap();
    let native = NativeSessionRef {
        provider_id: fixture.account.provider_id.clone(),
        account_id: fixture.account.id,
        native_id: "native-session".into(),
    };
    Prepared {
        fixture,
        store,
        pending,
        evidence,
        checkpoint,
        workspace,
        target: handoff_target,
        native,
    }
}

fn hold(fixture: &Fixture, pending: &TestDispatch, route: ModelRoute) -> QuotaReservation {
    QuotaReservation {
        id: pending.reservation,
        project: fixture.project,
        attempt: pending.attempt,
        round: 0,
        route,
        billing: fixture.billing.clone(),
        budget: fixture.budget,
        charges: fixture.charges.clone(),
        admission: QuotaAdmissionClass::Ordinary,
        attribution: UsageAttribution::default(),
    }
}

fn switched_route(route: &ModelRoute) -> ModelRoute {
    let mut route = route.clone();
    route.model_id = ModelId("switched-model".into());
    route
}

fn destination_hold(current: &QuotaReservation, route: ModelRoute) -> QuotaReservation {
    let mut destination = current.clone();
    destination.id = ReservationId::generate();
    destination.attempt = AttemptId::generate();
    destination.route = route;
    destination
}

fn open_ledger(fixture: &Fixture) -> QuotaLedger {
    fixture.dirs.open_quota_ledger().unwrap()
}

fn bounds() -> QuotaRoundBounds {
    QuotaRoundBounds {
        output_tokens: 1,
        pico_usd: 0,
    }
}

#[tokio::test]
async fn fault_during_switch_reconciles_the_old_route_before_new_dispatch() {
    let Prepared {
        fixture,
        mut store,
        pending,
        evidence,
        checkpoint,
        workspace,
        target,
        native,
    } = prepared().await;
    let current = hold(&fixture, &pending, pending.route.clone());
    let destination = destination_hold(&current, switched_route(&pending.route));
    let rollover = [RolloverEvidence::HandoffArtifact {
        digest: evidence.digest,
    }];
    let evidence_refs = [evidence.clone()];
    let adapter = ContinuationAdapter::new(fixture.account.clone(), destination.route.clone());
    let RouteSwitchOutcome::Interrupted(interrupt) = switch_route(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        RouteSwitchRequest {
            boundary: WorkBoundary::SafeCheckpoint,
            root_task: fixture.root,
            work_unit: fixture.work,
            session: pending.session,
            native: &native,
            current: current.clone(),
            destination: destination.clone(),
            reasoning_from: None,
            reasoning_to: Some(ReasoningEffort("high".into())),
            reasons: vec!["repeated poor output".into()],
            evidence: &evidence_refs,
            now: AT,
            fault: RouteSwitchFault::CrashAfterTransfer,
            handoff: Some(RouteHandoff {
                target,
                checkpoint: &checkpoint,
                workspace: &workspace,
                evidence: &rollover,
                lease: None,
            }),
        },
    )
    .await
    .unwrap() else {
        panic!("expected a crash before the provider bind");
    };
    assert!(!interrupt.provider_bound);
    assert!(interrupt.opened_session.is_none());
    assert_eq!(adapter.inner.starts.load(Ordering::Relaxed), 0);
    let mut ledger = open_ledger(&fixture);
    assert!(ledger.inspect_hold(current.id).unwrap().unwrap().settled);
    assert_eq!(
        ledger
            .inspect_hold(destination.id)
            .unwrap()
            .unwrap()
            .valid_until_ms,
        0
    );
    assert!(
        ledger
            .authorize_round_at(&destination, bounds(), AT)
            .is_err()
    );
    assert!(store.native_rollover(target).unwrap().is_none());
    drop(ledger);

    let recovery = recover_route_switch(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        &interrupt,
        AT,
    )
    .await
    .unwrap();
    let RouteSwitchRecovery::OldRouteRestored {
        reservation,
        new_dispatch_authorized,
    } = recovery
    else {
        panic!("expected the old route");
    };
    assert_eq!(reservation, current.id);
    assert!(!new_dispatch_authorized);
    assert_eq!(adapter.inner.starts.load(Ordering::Relaxed), 0);
    let mut ledger = open_ledger(&fixture);
    assert!(ledger.inspect_hold(destination.id).unwrap().is_none());
    let restored = ledger.inspect_hold(current.id).unwrap().unwrap();
    assert!(!restored.settled && !restored.dispatched);
    assert!(restored.valid_until_ms > AT.unix_millis());
    assert_eq!(restored.request.route, current.route);
    assert!(
        ledger
            .authorize_round_at(&destination, bounds(), AT)
            .is_err()
    );
    drop(ledger);
    assert!(store.native_rollover(target).unwrap().is_none());
    let TurnClaim::Claimed(turn) = store
        .claim_turn(TurnIdentity {
            key: pending.key,
            attempt: pending.attempt,
            session: pending.session,
            route: current.route.clone(),
            reservation: current.id,
            prompt_digest: digest_payload(b"private fixture prompt"),
        })
        .unwrap()
    else {
        panic!("old route should accept the turn");
    };
    assert_eq!(turn.turn.route, current.route);
    assert_eq!(turn.turn.session, pending.session);
    assert!(matches!(
        store.claim_turn(TurnIdentity {
            key: IdempotencyKey::generate(),
            attempt: destination.attempt,
            session: pending.session,
            route: destination.route,
            reservation: destination.id,
            prompt_digest: digest_payload(b"new route"),
        }),
        Err(StoreError::InvalidTurnScope | StoreError::QuotaConflict | StoreError::TurnConflict)
    ));
    assert_eq!(adapter.inner.starts.load(Ordering::Relaxed), 0);
    assert_eq!(
        store.read_artifact(&evidence).unwrap(),
        b"prior route evidence"
    );
}

#[tokio::test]
async fn handoff_preserves_lineage_and_evidence_when_reconfigure_is_unsupported() {
    let Prepared {
        fixture,
        mut store,
        pending,
        evidence,
        checkpoint,
        workspace,
        target,
        native,
    } = prepared().await;
    let current = hold(&fixture, &pending, pending.route.clone());
    let destination = destination_hold(&current, switched_route(&pending.route));
    let rollover = [RolloverEvidence::HandoffArtifact {
        digest: evidence.digest,
    }];
    let evidence_refs = [evidence.clone()];
    let adapter = ContinuationAdapter::new(fixture.account.clone(), destination.route.clone());
    assert!(adapter.session_reconfiguration().is_err());
    let RouteSwitchOutcome::Committed(commit) = switch_route(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        RouteSwitchRequest {
            boundary: WorkBoundary::SafeCheckpoint,
            root_task: fixture.root,
            work_unit: fixture.work,
            session: pending.session,
            native: &native,
            current: current.clone(),
            destination: destination.clone(),
            reasoning_from: None,
            reasoning_to: Some(ReasoningEffort("high".into())),
            reasons: vec!["repeated poor output".into()],
            evidence: &evidence_refs,
            now: AT,
            fault: RouteSwitchFault::None,
            handoff: Some(RouteHandoff {
                target,
                checkpoint: &checkpoint,
                workspace: &workspace,
                evidence: &rollover,
                lease: None,
            }),
        },
    )
    .await
    .unwrap() else {
        panic!("expected a committed handoff");
    };
    assert_eq!(commit.path, SwitchPath::ContextHandoff);
    assert_eq!(commit.root_task, fixture.root);
    assert_eq!(commit.work_unit, fixture.work);
    assert_eq!(commit.predecessor, Some(pending.session));
    assert_ne!(commit.session, pending.session);
    assert!(commit.dispatch_authorized);
    assert!(commit.evidence.contains(&evidence.digest));
    assert_eq!(commit.reasons, ["repeated poor output"]);
    assert_eq!(adapter.inner.starts.load(Ordering::Relaxed), 0);
    let record = store.native_rollover(target).unwrap().unwrap();
    assert_eq!(record.successor.id, commit.session);
    assert_eq!(record.successor.predecessor_id, Some(pending.session));
    assert_eq!(record.successor.work_unit_id, fixture.work);
    assert_eq!(record.source.root_task, fixture.root);
    assert!(record.evidence.iter().any(|item| matches!(
        item,
        RolloverEvidence::HandoffArtifact { digest } if *digest == evidence.digest
    )));
    assert_eq!(
        store.read_artifact(&evidence).unwrap(),
        b"prior route evidence"
    );
    let ledger = open_ledger(&fixture);
    assert!(ledger.inspect_hold(current.id).unwrap().unwrap().settled);
    let moved = ledger.inspect_hold(destination.id).unwrap().unwrap();
    assert!(!moved.settled && moved.valid_until_ms > AT.unix_millis());
    assert_eq!(moved.request.route.model_id.0, "switched-model");
    drop(ledger);
    assert!(matches!(
        store.claim_turn(TurnIdentity {
            key: pending.key,
            attempt: pending.attempt,
            session: pending.session,
            route: current.route,
            reservation: current.id,
            prompt_digest: digest_payload(b"old"),
        }),
        Err(StoreError::SessionSuperseded)
    ));
    let TurnClaim::Claimed(turn) = store
        .claim_turn(TurnIdentity {
            key: IdempotencyKey::generate(),
            attempt: commit.attempt,
            session: commit.session,
            route: record.route.clone(),
            reservation: commit.reservation,
            prompt_digest: record.prompt_digest,
        })
        .unwrap()
    else {
        panic!("successor should accept the authorized hold");
    };
    assert_eq!(turn.turn.route.model_id.0, "switched-model");
    assert_eq!(turn.turn.session, commit.session);
}

#[tokio::test]
async fn in_session_reconfigure_preserves_lineage_and_evidence() {
    let Prepared {
        fixture,
        mut store,
        pending,
        evidence,
        target,
        native,
        ..
    } = prepared().await;
    let current = hold(&fixture, &pending, pending.route.clone());
    let destination = destination_hold(&current, switched_route(&pending.route));
    let evidence_refs = [evidence.clone()];
    let adapter = ReconfigAdapter::new(
        fixture.account.clone(),
        current.route.model_id.clone(),
        true,
    );
    let RouteSwitchOutcome::Committed(commit) = switch_route(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        RouteSwitchRequest {
            boundary: WorkBoundary::SafeCheckpoint,
            root_task: fixture.root,
            work_unit: fixture.work,
            session: pending.session,
            native: &native,
            current: current.clone(),
            destination: destination.clone(),
            reasoning_from: None,
            reasoning_to: Some(ReasoningEffort("high".into())),
            reasons: vec!["repeated poor output".into()],
            evidence: &evidence_refs,
            now: AT,
            fault: RouteSwitchFault::None,
            handoff: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected in-session reconfiguration");
    };
    assert_eq!(commit.path, SwitchPath::InSessionReconfigure);
    assert_eq!(commit.session, pending.session);
    assert_eq!(commit.predecessor, None);
    assert_eq!(commit.root_task, fixture.root);
    assert_eq!(commit.work_unit, fixture.work);
    assert!(commit.evidence.contains(&evidence.digest));
    assert!(commit.dispatch_authorized);
    assert_eq!(adapter.reconfigs.load(Ordering::Relaxed), 1);
    assert_eq!(adapter.opens.load(Ordering::Relaxed), 0);
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
    assert_eq!(adapter.model.lock().unwrap().0, "switched-model");
    assert_eq!(
        adapter
            .effort
            .lock()
            .unwrap()
            .as_ref()
            .map(|effort| effort.0.as_str()),
        Some("high")
    );
    assert!(store.native_rollover(target).unwrap().is_none());
    assert_eq!(
        store.read_artifact(&evidence).unwrap(),
        b"prior route evidence"
    );
    let ledger = open_ledger(&fixture);
    assert!(ledger.inspect_hold(current.id).unwrap().unwrap().settled);
    let moved = ledger.inspect_hold(destination.id).unwrap().unwrap();
    assert!(!moved.settled);
    assert_eq!(moved.request.route, destination.route);
    assert!(moved.valid_until_ms > AT.unix_millis());
}

#[tokio::test]
async fn in_flight_switch_is_refused_and_reconfigure_failure_restores_the_old_hold() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let pending = fixture.prepare(&mut store);
    let native = NativeSessionRef {
        provider_id: fixture.account.provider_id.clone(),
        account_id: fixture.account.id,
        native_id: "native-session".into(),
    };
    let current = hold(&fixture, &pending, pending.route.clone());
    let destination = destination_hold(&current, switched_route(&pending.route));
    let adapter = ReconfigAdapter::new(
        fixture.account.clone(),
        current.route.model_id.clone(),
        true,
    );
    let refused = switch_route(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        RouteSwitchRequest {
            boundary: WorkBoundary::InFlight,
            root_task: fixture.root,
            work_unit: fixture.work,
            session: pending.session,
            native: &native,
            current: current.clone(),
            destination: destination.clone(),
            reasoning_from: None,
            reasoning_to: Some(ReasoningEffort("high".into())),
            reasons: vec!["deadline".into()],
            evidence: &[],
            now: AT,
            fault: RouteSwitchFault::None,
            handoff: None,
        },
    )
    .await;
    assert!(matches!(refused, Err(RouteSwitchError::InFlight)));
    assert_eq!(adapter.supports_calls.load(Ordering::Relaxed), 0);
    assert!(
        open_ledger(&fixture)
            .inspect_hold(destination.id)
            .unwrap()
            .is_none()
    );

    store
        .claim_turn(TurnIdentity {
            key: pending.key,
            attempt: pending.attempt,
            session: pending.session,
            route: pending.route.clone(),
            reservation: pending.reservation,
            prompt_digest: digest_payload(b"private fixture prompt"),
        })
        .unwrap();
    let next = destination_hold(&current, switched_route(&pending.route));
    assert!(matches!(
        switch_route(
            &mut store,
            &mut open_ledger(&fixture),
            &adapter,
            RouteSwitchRequest {
                boundary: WorkBoundary::SafeCheckpoint,
                root_task: fixture.root,
                work_unit: fixture.work,
                session: pending.session,
                native: &native,
                current: current.clone(),
                destination: next.clone(),
                reasoning_from: None,
                reasoning_to: Some(ReasoningEffort("high".into())),
                reasons: vec!["deadline".into()],
                evidence: &[],
                now: AT,
                fault: RouteSwitchFault::None,
                handoff: None,
            },
        )
        .await,
        Err(RouteSwitchError::InFlight)
    ));
    assert!(
        open_ledger(&fixture)
            .inspect_hold(next.id)
            .unwrap()
            .is_none()
    );

    let Prepared {
        fixture,
        mut store,
        pending,
        native,
        ..
    } = prepared().await;
    let current = hold(&fixture, &pending, pending.route.clone());
    let destination = destination_hold(&current, switched_route(&pending.route));
    let mut adapter = ReconfigAdapter::new(
        fixture.account.clone(),
        current.route.model_id.clone(),
        true,
    );
    adapter.fail = true;
    assert!(matches!(
        switch_route(
            &mut store,
            &mut open_ledger(&fixture),
            &adapter,
            RouteSwitchRequest {
                boundary: WorkBoundary::SafeCheckpoint,
                root_task: fixture.root,
                work_unit: fixture.work,
                session: pending.session,
                native: &native,
                current: current.clone(),
                destination: destination.clone(),
                reasoning_from: None,
                reasoning_to: Some(ReasoningEffort("high".into())),
                reasons: vec!["deadline".into()],
                evidence: &[],
                now: AT,
                fault: RouteSwitchFault::None,
                handoff: None,
            },
        )
        .await,
        Err(RouteSwitchError::Adapter(_))
    ));
    assert_eq!(adapter.reconfigs.load(Ordering::Relaxed), 0);
    assert_eq!(adapter.model.lock().unwrap().0, current.route.model_id.0);
    let ledger = open_ledger(&fixture);
    let restored = ledger.inspect_hold(current.id).unwrap().unwrap();
    assert!(!restored.settled);
    assert_eq!(restored.request.route, current.route);
    assert!(ledger.inspect_hold(destination.id).unwrap().is_none());
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn reconfigure_crash_after_bind_restores_the_provider_and_the_old_hold() {
    let Prepared {
        fixture,
        mut store,
        pending,
        native,
        ..
    } = prepared().await;
    let current = hold(&fixture, &pending, pending.route.clone());
    let destination = destination_hold(&current, switched_route(&pending.route));
    let adapter = ReconfigAdapter::new(
        fixture.account.clone(),
        current.route.model_id.clone(),
        true,
    );
    let RouteSwitchOutcome::Interrupted(interrupt) = switch_route(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        RouteSwitchRequest {
            boundary: WorkBoundary::SafeCheckpoint,
            root_task: fixture.root,
            work_unit: fixture.work,
            session: pending.session,
            native: &native,
            current: current.clone(),
            destination: destination.clone(),
            reasoning_from: None,
            reasoning_to: Some(ReasoningEffort("high".into())),
            reasons: vec!["repeated poor output".into()],
            evidence: &[],
            now: AT,
            fault: RouteSwitchFault::CrashAfterBind,
            handoff: None,
        },
    )
    .await
    .unwrap() else {
        panic!("expected a crash after reconfigure");
    };
    assert!(interrupt.provider_bound);
    assert_eq!(adapter.model.lock().unwrap().0, "switched-model");
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
    let recovery = recover_route_switch(
        &mut store,
        &mut open_ledger(&fixture),
        &adapter,
        &interrupt,
        AT,
    )
    .await
    .unwrap();
    assert!(matches!(
        recovery,
        RouteSwitchRecovery::OldRouteRestored {
            new_dispatch_authorized: false,
            ..
        }
    ));
    assert_eq!(adapter.model.lock().unwrap().0, current.route.model_id.0);
    assert_eq!(adapter.starts.load(Ordering::Relaxed), 0);
    let ledger = open_ledger(&fixture);
    assert!(!ledger.inspect_hold(current.id).unwrap().unwrap().settled);
    assert!(ledger.inspect_hold(destination.id).unwrap().is_none());
}

#[tokio::test]
async fn a_different_account_requires_handoff_even_when_reconfigure_is_offered() {
    let (mut fixture, mut store) = Fixture::new(AdapterKind::NativeAgent);
    let pending = fixture.prepare(&mut store);
    let native = NativeSessionRef {
        provider_id: fixture.account.provider_id.clone(),
        account_id: fixture.account.id,
        native_id: "native-session".into(),
    };
    let current = hold(&fixture, &pending, pending.route.clone());
    let mut other = fixture.account.clone();
    other.id = ProviderAccountId::generate();
    let mut destination = destination_hold(&current, switched_route(&current.route));
    destination.route.account_id = other.id;
    let adapter = ReconfigAdapter::new(other, current.route.model_id.clone(), true);
    assert!(matches!(
        switch_route(
            &mut store,
            &mut open_ledger(&fixture),
            &adapter,
            RouteSwitchRequest {
                boundary: WorkBoundary::SafeCheckpoint,
                root_task: fixture.root,
                work_unit: fixture.work,
                session: pending.session,
                native: &native,
                current: current.clone(),
                destination,
                reasoning_from: None,
                reasoning_to: Some(ReasoningEffort("high".into())),
                reasons: vec!["provider change".into()],
                evidence: &[],
                now: AT,
                fault: RouteSwitchFault::None,
                handoff: None,
            },
        )
        .await,
        Err(RouteSwitchError::HandoffRequired)
    ));
    assert_eq!(adapter.supports_calls.load(Ordering::Relaxed), 0);
    assert_eq!(adapter.reconfigs.load(Ordering::Relaxed), 0);
    let ledger = open_ledger(&fixture);
    assert!(!ledger.inspect_hold(current.id).unwrap().unwrap().settled);
}
