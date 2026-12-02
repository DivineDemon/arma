mod support;

use std::{future::ready, sync::Mutex, time::Duration};

use arma_domain::{
    AdapterKind, ModelId, NativeSessionRef, ProviderAccount, ProviderAccountId, ProviderId,
    SessionId,
};
use arma_providers::{
    adapter::*,
    event::{FinishReason, ProviderEvent},
};
use futures_util::stream;
use support::{LifecycleCase, assert_lifecycle, load_redacted_events, run_live_if_opted_in};

const NATIVE: &str = include_str!("../../../tests/fixtures/providers/normalized/v1/native.jsonl");
const DIRECT: &str = include_str!("../../../tests/fixtures/providers/normalized/v1/direct.jsonl");

struct FixtureAdapter {
    account: ProviderAccount,
    session: Mutex<Option<SessionId>>,
    events: Vec<ProviderEvent>,
}

impl ProviderAdapter for FixtureAdapter {
    fn account(&self) -> &ProviderAccount {
        &self.account
    }

    fn auth_status(&self) -> AdapterFuture<'_, AuthStatus> {
        Box::pin(ready(Ok(AuthStatus::NoAuthenticationNeeded)))
    }

    fn health(&self) -> AdapterFuture<'_, Health> {
        Box::pin(ready(Ok(Health::Healthy)))
    }

    fn open_session(&self, request: SessionRequest) -> AdapterFuture<'_, OpenedSession> {
        assert!(self.session.lock().unwrap().replace(request.id).is_none());
        let native =
            (self.account.adapter_kind == AdapterKind::NativeAgent).then(|| NativeSessionRef {
                provider_id: self.account.provider_id.clone(),
                account_id: self.account.id,
                native_id: "session-1".into(),
            });
        Box::pin(ready(Ok(OpenedSession {
            id: request.id,
            native,
        })))
    }

    fn stream_turn(&self, request: TurnRequest) -> AdapterFuture<'_, TurnStream> {
        assert_eq!(*self.session.lock().unwrap(), Some(request.session));
        Box::pin(ready(Ok(TurnStream::new(stream::iter(
            self.events.clone().into_iter().map(Ok),
        )))))
    }

    fn close_session(&self, session: SessionId) -> AdapterFuture<'_, ()> {
        assert_eq!(self.session.lock().unwrap().take(), Some(session));
        Box::pin(ready(Ok(())))
    }
}

fn case(finish: FinishReason) -> LifecycleCase<'static> {
    LifecycleCase {
        model: ModelId("fixture-model".into()),
        prompt: "Report status.",
        finish,
        deadline: Duration::from_secs(2),
    }
}

#[tokio::test]
async fn native_and_direct_adapters_pass_the_same_lifecycle_checks_offline() {
    for (kind, fixture, finish) in [
        (AdapterKind::NativeAgent, NATIVE, FinishReason::Stop),
        (AdapterKind::DirectModel, DIRECT, FinishReason::ToolCalls),
    ] {
        let adapter = FixtureAdapter {
            account: ProviderAccount {
                id: ProviderAccountId::generate(),
                provider_id: ProviderId("fixture".into()),
                adapter_kind: kind,
                credential_ref: None,
            },
            session: Mutex::new(None),
            events: load_redacted_events(fixture).unwrap(),
        };
        assert_lifecycle(&adapter, case(finish)).await;
        assert!(adapter.session.lock().unwrap().is_none());
    }
}

#[test]
fn loader_rejects_bad_and_unsupported_records_with_only_the_line_number() {
    assert_eq!(load_redacted_events(""), Err(1));
    assert_eq!(load_redacted_events(&format!("{NATIVE}invalid")), Err(5));
    assert_eq!(
        load_redacted_events(&NATIVE.replacen("\"schema_version\":1", "\"schema_version\":2", 1)),
        Err(1)
    );
}

#[tokio::test]
async fn live_setup_stays_unpolled_without_opt_in() {
    let ran = run_live_if_opted_in(
        false,
        || async { panic!("unexpected live setup") },
        case(FinishReason::Stop),
    )
    .await;
    assert!(!ran);
}
