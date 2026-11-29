use std::time::Duration;

use arma_providers::fake::{
    FakeProvider, FakeTurnError, ModelResponse, ScriptedReply, ScriptedTurn, TurnOptions,
    VirtualClock,
};

const fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

fn response(delay: Duration, body: &str) -> ScriptedTurn {
    ScriptedTurn {
        delay,
        reply: ScriptedReply::Json(body.into()),
    }
}

#[test]
fn replays_offline_turn_fixture() {
    let options = TurnOptions {
        timeout: ms(10),
        cancel_after: None,
    };
    for _ in 0..3 {
        let mut clock = VirtualClock::default();
        let mut provider = FakeProvider::new([
            response(ms(2), r#"{"text":"first response"}"#),
            ScriptedTurn {
                delay: ms(3),
                reply: ScriptedReply::RateLimited {
                    retry_after: ms(25),
                },
            },
            response(ms(1), r#"{"text":"unfinished"#),
            response(ms(1), r#"{"text":42}"#),
            response(ms(20), r#"{"text":"late response"}"#),
            response(ms(20), r#"{"text":"cancelled response"}"#),
            response(ms(2), r#"{"text":"next response"}"#),
        ]);
        let scenarios = [
            (
                options,
                Ok(ModelResponse {
                    text: "first response".into(),
                }),
                ms(2),
            ),
            (
                options,
                Err(FakeTurnError::RateLimited {
                    retry_after: ms(25),
                }),
                ms(5),
            ),
            (options, Err(FakeTurnError::MalformedResponse), ms(6)),
            (options, Err(FakeTurnError::MalformedResponse), ms(7)),
            (options, Err(FakeTurnError::TimedOut), ms(17)),
            (
                TurnOptions {
                    cancel_after: Some(ms(4)),
                    ..options
                },
                Err(FakeTurnError::Cancelled),
                ms(21),
            ),
            (
                options,
                Ok(ModelResponse {
                    text: "next response".into(),
                }),
                ms(23),
            ),
            (options, Err(FakeTurnError::ScriptExhausted), ms(23)),
        ];

        for (options, expected, elapsed) in scenarios {
            assert_eq!(provider.run_turn(&mut clock, options), expected);
            assert_eq!(clock.elapsed(), elapsed);
        }
    }
}

#[test]
fn cancellation_and_timeout_take_priority_at_the_reply_deadline() {
    let mut clock = VirtualClock::default();
    let mut provider = FakeProvider::new([
        response(ms(5), r#"{"text":"first"}"#),
        response(ms(5), r#"{"text":"second"}"#),
    ]);
    let options = TurnOptions {
        timeout: ms(5),
        cancel_after: Some(ms(5)),
    };

    assert_eq!(
        provider.run_turn(&mut clock, options),
        Err(FakeTurnError::Cancelled)
    );
    assert_eq!(
        provider.run_turn(
            &mut clock,
            TurnOptions {
                cancel_after: None,
                ..options
            }
        ),
        Err(FakeTurnError::TimedOut)
    );
    assert_eq!(clock.elapsed(), ms(10));
}

#[test]
fn clock_overflow_preserves_the_scripted_turn() {
    let mut clock = VirtualClock::default();
    clock.advance(Duration::MAX).unwrap();
    let mut provider = FakeProvider::new([response(ms(1), r#"{"text":"first"}"#)]);
    let options = TurnOptions {
        timeout: ms(5),
        cancel_after: None,
    };

    assert_eq!(
        provider.run_turn(&mut clock, options),
        Err(FakeTurnError::ClockOverflow)
    );
    assert_eq!(clock.elapsed(), Duration::MAX);

    let mut fresh_clock = VirtualClock::default();
    assert_eq!(
        provider.run_turn(&mut fresh_clock, options),
        Ok(ModelResponse {
            text: "first".into()
        })
    );
    assert_eq!(fresh_clock.elapsed(), ms(1));
}
