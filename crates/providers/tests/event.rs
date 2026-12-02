use std::{
    pin::Pin,
    task::{Context, Poll, Waker},
};

use arma_providers::{
    adapter::{AdapterError, AdapterResult},
    event::{EventContractError, FinishReason, ProviderEvent, ProviderEventPayload, TurnStream},
};
use futures_core::Stream;

const NATIVE: &str = include_str!("../../../tests/fixtures/providers/normalized/v1/native.jsonl");
const DIRECT: &str = include_str!("../../../tests/fixtures/providers/normalized/v1/direct.jsonl");

fn fixture(input: &str) -> Vec<ProviderEvent> {
    input
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

struct Replay(std::vec::IntoIter<ProviderEvent>);

impl Stream for Replay {
    type Item = AdapterResult<ProviderEvent>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.next().map(Ok))
    }
}

fn replay(events: Vec<ProviderEvent>) -> Vec<AdapterResult<ProviderEvent>> {
    let mut stream = TurnStream::new(Replay(events.into_iter()));
    let mut cx = Context::from_waker(Waker::noop());
    let mut output = Vec::new();
    loop {
        match Pin::new(&mut stream).poll_next(&mut cx) {
            Poll::Ready(Some(item)) => output.push(item),
            Poll::Ready(None) => return output,
            Poll::Pending => panic!("fixture is immediately ready"),
        }
    }
}

#[test]
fn replays_normalized_native_and_direct_fixtures() {
    for (input, reason, captured, artifact_length) in [
        (
            NATIVE,
            FinishReason::Stop,
            2,
            include_bytes!("../../../tests/fixtures/providers/normalized/v1/tool-output.json")
                .len(),
        ),
        (
            DIRECT,
            FinishReason::ToolCalls,
            3,
            include_bytes!("../../../tests/fixtures/providers/normalized/v1/direct-finish.json")
                .len(),
        ),
    ] {
        let expected = fixture(input);
        let events = replay(expected.clone())
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(events, expected);
        let encoded = serde_json::to_string(&events).unwrap();
        assert_eq!(
            serde_json::from_str::<Vec<ProviderEvent>>(&encoded).unwrap(),
            expected
        );
        assert!(matches!(
            events[0].payload,
            ProviderEventPayload::TextDelta { .. }
        ));
        assert_eq!(events[0].transport_sequence, events[1].transport_sequence);
        let ProviderEventPayload::ToolCall { id, .. } = events[1].payload else {
            panic!("expected tool call");
        };
        let artifact = &events[captured].evidence[0];
        assert_eq!(artifact.byte_length, artifact_length as u64);
        let is_native = reason == FinishReason::Stop;
        assert_eq!(
            events[0].native.as_ref().unwrap().session.is_some(),
            is_native
        );
        if is_native {
            assert!(
                matches!(&events[2].payload, ProviderEventPayload::ToolResult { id: result_id, output, .. } if *result_id == id && output == artifact)
            );
        } else {
            assert!(
                matches!(&events[2].payload, ProviderEventPayload::Usage { observation } if observation.usage.measurement.exact_value().unwrap().amount == 5)
            );
        }
        assert_eq!(events[3].payload, ProviderEventPayload::Finished { reason });
    }
}

#[test]
fn validates_order_and_terminal_events() {
    let mut failure = fixture(DIRECT);
    failure[3].payload = ProviderEventPayload::Error {
        code: Some("fixture_error".into()),
        message: "request failed".into(),
        failure: None,
    };
    assert!(replay(failure.clone()).iter().all(Result::is_ok));

    let mut duplicate = failure.clone();
    duplicate.push(duplicate[3].clone());

    let mut reordered = failure.clone();
    reordered[2].transport_sequence = Some(0);

    let mut gap = failure.clone();
    gap.remove(1);

    failure.pop();
    for (events, expected) in [
        (duplicate, EventContractError::AfterTerminal),
        (
            reordered,
            EventContractError::ReorderedTransport {
                previous: 1,
                actual: 0,
            },
        ),
        (
            gap,
            EventContractError::InvalidSequence {
                previous: 1,
                actual: 3,
            },
        ),
        (failure, EventContractError::MissingTerminal),
    ] {
        let output = replay(events);
        let (last, preceding) = output.split_last().unwrap();
        assert!(preceding.iter().all(Result::is_ok));
        assert!(matches!(last, Err(AdapterError::EventContract(error)) if *error == expected));
    }
}
