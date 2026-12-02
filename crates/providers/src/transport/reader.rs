use std::{pin::Pin, time::Duration};

use serde_json::Value;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt},
    time::timeout,
};

use super::{
    ProcessFormat, SseEvent, TransportError, TransportFrame, TransportLimits, WirePayload,
    invalid_json,
};

pub(super) enum Format {
    Process(ProcessFormat),
    Sse,
}

enum State {
    Ready,
    Eof,
    Failed,
}

/// Common receiver for HTTP/SSE and both subprocess framing modes.
pub struct FrameReader {
    input: Pin<Box<dyn AsyncBufRead + Send>>,
    format: Format,
    limits: TransportLimits,
    sequence: u64,
    state: State,
    sse_first_line: bool,
    sse_skip_lf: bool,
    sse_id: Option<String>,
}

impl FrameReader {
    pub(super) fn new(
        input: impl AsyncBufRead + Send + 'static,
        format: Format,
        limits: TransportLimits,
    ) -> Self {
        Self {
            input: Box::pin(input),
            format,
            limits,
            state: State::Ready,
            sequence: 0,
            sse_first_line: true,
            sse_skip_lf: false,
            sse_id: None,
        }
    }

    /// Returns clean EOF as `None`. An interrupted, malformed or timed-out
    /// frame closes the reader, since bytes may already have been consumed.
    pub async fn receive(&mut self) -> Result<Option<TransportFrame>, TransportError> {
        self.receive_with_timeout(self.limits.timeout).await
    }

    pub(crate) async fn receive_with_timeout(
        &mut self,
        deadline: Duration,
    ) -> Result<Option<TransportFrame>, TransportError> {
        match self.state {
            State::Eof => return Ok(None),
            State::Failed => return Err(TransportError::Closed),
            State::Ready => self.state = State::Failed,
        }
        let payload = timeout(deadline, self.read_payload())
            .await
            .map_err(|_| TransportError::Timeout)??;
        let Some(payload) = payload else {
            self.state = State::Eof;
            return Ok(None);
        };
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(TransportError::SequenceOverflow)?;
        self.state = State::Ready;
        Ok(Some(TransportFrame {
            sequence: self.sequence,
            payload,
        }))
    }

    async fn read_payload(&mut self) -> Result<Option<WirePayload>, TransportError> {
        match self.format {
            Format::Sse => Ok(self.read_sse().await?.map(WirePayload::Sse)),
            Format::Process(format) => {
                let Some(line) = self.read_line(false).await? else {
                    return Ok(None);
                };
                let value = serde_json::from_slice(&line).map_err(invalid_json)?;
                if format == ProcessFormat::JsonRpc {
                    check_rpc(&value)?;
                }
                Ok(Some(WirePayload::Json(value)))
            }
        }
    }

    async fn read_line(&mut self, sse: bool) -> Result<Option<Vec<u8>>, TransportError> {
        let mut line = Vec::new();
        loop {
            tokio::task::consume_budget().await;
            let bytes = self.input.fill_buf().await.map_err(|error| {
                error
                    .downcast::<TransportError>()
                    .unwrap_or_else(TransportError::Io)
            })?;
            if bytes.is_empty() {
                return if line.is_empty() {
                    Ok(None)
                } else {
                    Err(TransportError::TruncatedFrame)
                };
            }
            if self.sse_skip_lf {
                self.sse_skip_lf = false;
                if bytes[0] == b'\n' {
                    self.input.consume(1);
                    continue;
                }
            }
            let end = bytes
                .iter()
                .position(|&byte| byte == b'\n' || (sse && byte == b'\r'));
            let count = end.unwrap_or(bytes.len());
            if count > self.limits.frame_bytes.get() - line.len() {
                return Err(TransportError::FrameLimit);
            }
            line.extend_from_slice(&bytes[..count]);
            if let Some(end) = end {
                self.sse_skip_lf = sse && bytes[end] == b'\r';
                self.input.consume(end + 1);
                return Ok(Some(line));
            }
            self.input.consume(count);
        }
    }

    async fn read_sse(&mut self) -> Result<Option<SseEvent>, TransportError> {
        let mut event = String::new();
        let mut data = String::new();
        let mut has_data = false;
        while let Some(line) = self.read_line(true).await? {
            let mut line =
                std::str::from_utf8(&line).map_err(|_| TransportError::InvalidSseEncoding)?;
            if self.sse_first_line {
                self.sse_first_line = false;
                line = line.strip_prefix('\u{feff}').unwrap_or(line);
            }
            if line.is_empty() {
                if has_data {
                    return Ok(Some(SseEvent {
                        event: if event.is_empty() {
                            "message".into()
                        } else {
                            event
                        },
                        data,
                        last_event_id: self.sse_id.clone(),
                    }));
                }
                event.clear();
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => event = value.to_owned(),
                "id" if !value.contains('\0') => self.sse_id = Some(value.to_owned()),
                "data" => {
                    let remaining = self.limits.frame_bytes.get() - data.len();
                    if value.len().saturating_add(usize::from(has_data)) > remaining {
                        return Err(TransportError::FrameLimit);
                    }
                    if has_data {
                        data.push('\n');
                    }
                    data.push_str(value);
                    has_data = true;
                }
                _ => {}
            }
        }
        if has_data {
            return Err(TransportError::TruncatedFrame);
        }
        Ok(None)
    }
}

pub(super) fn check_rpc(value: &Value) -> Result<(), TransportError> {
    let object = value.as_object().ok_or(TransportError::InvalidJsonRpc)?;
    let id = object.get("id");
    let id_valid =
        id.is_some_and(|value| value.is_null() || value.is_string() || value.is_number());
    let valid = if let Some(method) = object.get("method") {
        method.is_string()
            && (id.is_none() || id_valid)
            && object
                .get("params")
                .is_none_or(|value| value.is_array() || value.is_object())
            && !object.contains_key("result")
            && !object.contains_key("error")
    } else {
        id_valid
            && !object.contains_key("params")
            && match (object.get("result"), object.get("error")) {
                (Some(_), None) => true,
                (None, Some(error)) => {
                    error.get("code").and_then(Value::as_i64).is_some()
                        && error.get("message").is_some_and(Value::is_string)
                }
                _ => false,
            }
    };
    if object.get("jsonrpc").and_then(Value::as_str) == Some("2.0") && valid {
        Ok(())
    } else {
        Err(TransportError::InvalidJsonRpc)
    }
}
