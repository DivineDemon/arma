use std::process::Command;

use arma_runtime::subprocess::{PipedProcess, ProcessExit};
use serde_json::Value;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    process::{ChildStdin, ChildStdout},
    time::timeout,
};

use super::{
    FrameReader, TransportError, TransportLimits, invalid_json,
    reader::{Format, check_rpc},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessFormat {
    /// One JSON value per newline-delimited record.
    JsonLines,
    /// One JSON-RPC 2.0 request, notification or response per line.
    JsonRpc,
}

/// A duplex subprocess connection. Dropping it terminates the process group.
pub struct ProcessTransport {
    sender: ProcessSender,
    receiver: FrameReader,
    process: PipedProcess,
}

impl ProcessTransport {
    /// Launch an already authorized command from within a Tokio runtime.
    pub fn spawn(
        command: Command,
        format: ProcessFormat,
        limits: TransportLimits,
    ) -> Result<Self, TransportError> {
        let (process, input, output) = PipedProcess::spawn(command)?;
        Self::from_piped(process, input, output, format, limits)
    }

    /// Wrap an already-spawned [`PipedProcess`] (for example from
    /// `arma_runtime::sandbox::spawn_native_agent`) inside a Tokio runtime.
    pub fn from_piped(
        process: PipedProcess,
        input: std::process::ChildStdin,
        output: std::process::ChildStdout,
        format: ProcessFormat,
        limits: TransportLimits,
    ) -> Result<Self, TransportError> {
        let input = ChildStdin::from_std(input)?;
        let output = ChildStdout::from_std(output)?;
        Ok(Self {
            sender: ProcessSender {
                input: Some(input),
                format,
                limits,
            },
            receiver: FrameReader::new(BufReader::new(output), Format::Process(format), limits),
            process,
        })
    }

    /// Separate borrows allow send and receive to run concurrently.
    pub fn split(&mut self) -> (&mut ProcessSender, &mut FrameReader) {
        (&mut self.sender, &mut self.receiver)
    }

    /// Force-stop the process group and reap its leader.
    pub fn terminate(mut self) -> Result<ProcessExit, TransportError> {
        drop(self.sender);
        drop(self.receiver);
        Ok(self.process.terminate()?)
    }
}

pub struct ProcessSender {
    input: Option<ChildStdin>,
    format: ProcessFormat,
    limits: TransportLimits,
}

impl ProcessSender {
    pub async fn send(&mut self, value: &Value) -> Result<(), TransportError> {
        if self.input.is_none() {
            return Err(TransportError::Closed);
        }
        if self.format == ProcessFormat::JsonRpc {
            check_rpc(value)?;
        }
        let mut bytes = serde_json::to_vec(value).map_err(invalid_json)?;
        if bytes.len() > self.limits.frame_bytes.get() {
            return Err(TransportError::FrameLimit);
        }
        bytes.push(b'\n');

        // A dropped or failed write may leave a partial frame in the pipe.
        let mut input = self.input.take().ok_or(TransportError::Closed)?;
        timeout(self.limits.timeout, input.write_all(&bytes))
            .await
            .map_err(|_| TransportError::Timeout)??;
        self.input = Some(input);
        Ok(())
    }

    pub fn close_input(&mut self) {
        self.input.take();
    }
}
