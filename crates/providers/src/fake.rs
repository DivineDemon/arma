//! Scripted, in-memory turns driven by elapsed virtual time.

use std::{collections::VecDeque, time::Duration};

use serde::Deserialize;

#[derive(Debug, Default)]
pub struct VirtualClock {
    elapsed: Duration,
}

impl VirtualClock {
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    pub fn advance(&mut self, duration: Duration) -> Result<(), ClockOverflow> {
        self.elapsed = self.elapsed.checked_add(duration).ok_or(ClockOverflow)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockOverflow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptedTurn {
    pub delay: Duration,
    pub reply: ScriptedReply,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptedReply {
    Json(String),
    RateLimited { retry_after: Duration },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnOptions {
    pub timeout: Duration,
    /// Virtual time since the start of this turn.
    pub cancel_after: Option<Duration>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct ModelResponse {
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeTurnError {
    ScriptExhausted,
    ClockOverflow,
    RateLimited { retry_after: Duration },
    MalformedResponse,
    TimedOut,
    Cancelled,
}

pub struct FakeProvider {
    script: VecDeque<ScriptedTurn>,
}

impl FakeProvider {
    pub fn new(script: impl IntoIterator<Item = ScriptedTurn>) -> Self {
        Self {
            script: script.into_iter().collect(),
        }
    }

    /// Consumes one scripted step for each started turn, including interrupted turns.
    /// At equal times, cancellation takes priority over timeout, then the reply.
    /// A clock overflow leaves the script and clock unchanged.
    pub fn run_turn(
        &mut self,
        clock: &mut VirtualClock,
        options: TurnOptions,
    ) -> Result<ModelResponse, FakeTurnError> {
        let delay = self
            .script
            .front()
            .ok_or(FakeTurnError::ScriptExhausted)?
            .delay;
        let deadline = delay.min(options.timeout);
        let interruption = match options.cancel_after {
            Some(cancel_after) if cancel_after <= deadline => {
                Some((cancel_after, FakeTurnError::Cancelled))
            }
            _ if options.timeout <= delay => Some((options.timeout, FakeTurnError::TimedOut)),
            _ => None,
        };
        let elapsed = interruption.map_or(delay, |(elapsed, _)| elapsed);
        clock
            .advance(elapsed)
            .map_err(|_| FakeTurnError::ClockOverflow)?;

        let step = self
            .script
            .pop_front()
            .ok_or(FakeTurnError::ScriptExhausted)?;
        if let Some((_, error)) = interruption {
            return Err(error);
        }
        match step.reply {
            ScriptedReply::Json(body) => {
                serde_json::from_str(&body).map_err(|_| FakeTurnError::MalformedResponse)
            }
            ScriptedReply::RateLimited { retry_after } => {
                Err(FakeTurnError::RateLimited { retry_after })
            }
        }
    }
}
