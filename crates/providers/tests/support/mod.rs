use std::time::Duration;

use arma_domain::{AttemptId, FinishReason, IdempotencyKey, ModelId, SchemaVersion, SessionId};
use arma_providers::{
    adapter::{ProviderAdapter, SessionRequest, TurnRequest},
    event::{ProviderEvent, ProviderEventPayload},
};
use futures_util::StreamExt;

/// Fixtures are reviewed and redacted before inclusion. Parse errors expose
/// only the record location so fixture contents stay out of test logs.
pub fn load_redacted_events(input: &str) -> Result<Vec<ProviderEvent>, usize> {
    let events: Vec<ProviderEvent> = input
        .lines()
        .enumerate()
        .map(|(index, line)| serde_json::from_str(line).map_err(|_| index + 1))
        .collect::<Result<_, _>>()?;
    if let Some(index) = events
        .iter()
        .position(|event| event.schema_version != SchemaVersion::V1)
    {
        return Err(index + 1);
    }
    if events.is_empty() {
        return Err(1);
    }
    Ok(events)
}

pub struct LifecycleCase<'a> {
    pub model: ModelId,
    pub prompt: &'a str,
    pub finish: FinishReason,
    pub deadline: Duration,
}

/// Shared successful-turn assertions for fixtures and explicitly authorized
/// live smoke calls. The caller supplies an admitted account and model.
pub async fn assert_lifecycle(adapter: &dyn ProviderAdapter, case: LifecycleCase<'_>) {
    let deadline = tokio::time::Instant::now() + case.deadline;
    let session = SessionId::generate();
    let opened = tokio::time::timeout_at(deadline, async {
        adapter
            .open_session(SessionRequest {
                id: session,
                model: case.model.clone(),
                reasoning: None,
            })
            .await
    })
    .await
    .expect("open session deadline")
    .unwrap_or_else(|_| panic!("open session failed"));

    let result = tokio::time::timeout_at(deadline, async {
        let mut events = adapter.stream_turn(TurnRequest {
            model: case.model,
            session,
            attempt: AttemptId::generate(),
            idempotency_key: IdempotencyKey::generate(),
            prompt: case.prompt.into(),
        }).await?;
        let mut text_seen = false;
        let mut last = None;
        while let Some(event) = events.next().await {
            let event = event?;
            text_seen |= matches!(&event.payload, ProviderEventPayload::TextDelta { text } if !text.is_empty());
            last = Some(event.payload);
        }
        Ok::<_, arma_providers::adapter::AdapterError>((text_seen, last))
    }).await;
    // Give cleanup its own bound even when the turn exhausted its deadline.
    let closed = tokio::time::timeout(case.deadline, async {
        adapter.close_session(opened.id).await
    })
    .await;

    assert_eq!(opened.id, session);
    if let Some(native) = opened.native {
        assert_eq!(native.account_id, adapter.account().id);
        assert_eq!(native.provider_id, adapter.account().provider_id);
        assert!(!native.native_id.is_empty());
    }
    let (text_seen, last) = result
        .expect("turn deadline")
        .unwrap_or_else(|_| panic!("valid event stream failed"));
    assert!(text_seen, "expected a nonempty text delta");
    assert!(
        matches!(last, Some(ProviderEventPayload::Finished { reason }) if reason == case.finish)
    );
    closed
        .expect("close session deadline")
        .unwrap_or_else(|_| panic!("close session failed"));
}

/// The factory remains lazy so a disabled live test never opens a connection.
/// Invoke from an ignored provider test with the provider's authorized setup.
pub async fn run_live_if_opted_in<F: Future<Output = Box<dyn ProviderAdapter>>>(
    opted_in: bool,
    connect: impl FnOnce() -> F,
    case: LifecycleCase<'_>,
) -> bool {
    if !opted_in {
        return false;
    }
    let adapter = tokio::time::timeout(case.deadline, connect())
        .await
        .expect("connect deadline");
    assert_lifecycle(adapter.as_ref(), case).await;
    true
}
