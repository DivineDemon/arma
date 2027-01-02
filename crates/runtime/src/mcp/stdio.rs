use std::{
    io::{self, Read, Write},
    os::fd::AsFd,
    process::{ChildStdin, ChildStdout, Command},
    thread,
    time::{Duration, Instant},
};

use rustix::{
    event::{self, PollFd, PollFlags, Timespec},
    fs::{OFlags, fcntl_getfl, fcntl_setfl},
    io::Errno,
};

use super::{Cancellation, Deadline, McpError, Value};
use crate::subprocess::PipedProcess;

pub(super) const FRAME_BYTES: usize = 256 * 1024;
const MAX_BUFFERED_BYTES: usize = 4 * FRAME_BYTES;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const SHUTDOWN_GRACE: Duration = Duration::from_millis(100);

pub(super) struct StdioTransport {
    input: Option<ChildStdin>,
    output: ChildStdout,
    group: PipedProcess,
    buffer: Vec<u8>,
    stdout_eof: bool,
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        // Always drop stdin before the process group so servers receive EOF
        // promptly even on implicit drop.
        self.input.take();
    }
}

impl StdioTransport {
    pub(super) fn spawn(launch: Command) -> Result<Self, McpError> {
        let (group, input, output) = PipedProcess::spawn(launch)?;
        Self::from_piped(group, input, output)
    }

    pub(super) fn from_piped(
        group: PipedProcess,
        input: ChildStdin,
        output: ChildStdout,
    ) -> Result<Self, McpError> {
        for fd in [input.as_fd(), output.as_fd()] {
            fcntl_setfl(
                fd,
                fcntl_getfl(fd).map_err(io::Error::from)? | OFlags::NONBLOCK,
            )
            .map_err(io::Error::from)?;
        }
        Ok(Self {
            input: Some(input),
            output,
            group,
            buffer: Vec::new(),
            stdout_eof: false,
        })
    }

    /// Write a newline-delimited JSON-RPC frame while concurrently draining
    /// `stdout` into the bounded read-ahead buffer so full bidirectional OS
    /// pipes can never deadlock.
    pub(super) fn send(&mut self, value: &Value, deadline: &Deadline<'_>) -> Result<(), McpError> {
        let mut bytes = serde_json::to_vec(value).map_err(|e| McpError::Protocol {
            detail: format!("failed to serialize JSON-RPC frame: {e}"),
        })?;
        if bytes.len() > FRAME_BYTES {
            return Err(McpError::FrameLimit);
        }
        bytes.push(b'\n');
        let mut pending = bytes.as_slice();
        while !pending.is_empty() {
            let duration = deadline.remaining()?.min(POLL_INTERVAL);
            let timeout = Timespec::try_from(duration).map_err(io::Error::other)?;
            let Some(input) = self.input.as_ref() else {
                return Err(McpError::Closed);
            };
            let (in_events, out_events) = {
                let mut fds = [
                    PollFd::new(input, PollFlags::OUT),
                    PollFd::new(&self.output, PollFlags::IN),
                ];
                match event::poll(&mut fds, Some(&timeout)) {
                    Ok(0) | Err(Errno::INTR) => continue,
                    Ok(_) => (fds[0].revents(), fds[1].revents()),
                    Err(error) => return Err(io::Error::from(error).into()),
                }
            };

            if out_events.intersects(PollFlags::IN | PollFlags::HUP) && !self.stdout_eof {
                self.drain_stdout_nonblocking()?;
            }

            if in_events.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL) {
                return Err(McpError::Closed);
            }

            if in_events.contains(PollFlags::OUT) {
                let input = self.input.as_mut().ok_or(McpError::Closed)?;
                match input.write(pending) {
                    Ok(0) => return Err(McpError::Closed),
                    Ok(count) => pending = &pending[count..],
                    Err(error) if retry(&error) => {}
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                        return Err(McpError::Closed);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, deadline: &Deadline<'_>) -> Result<Vec<u8>, McpError> {
        let mut scanned = 0;
        loop {
            deadline.remaining()?;
            if let Some(frame) = self.pop_buffered_frame(&mut scanned)? {
                return Ok(frame);
            }
            if self.stdout_eof {
                return if self.buffer.is_empty() {
                    Err(McpError::Closed)
                } else {
                    Err(McpError::Protocol {
                        detail: "truncated MCP frame before EOF".into(),
                    })
                };
            }
            wait(&self.output, PollFlags::IN, deadline)?;
            self.drain_stdout_nonblocking()?;
        }
    }

    /// Drain any immediately available stdout bytes and return a complete
    /// frame if one is ready, without blocking.
    pub(super) fn try_receive_nonblocking(&mut self) -> Result<Option<Vec<u8>>, McpError> {
        if !self.stdout_eof {
            self.drain_stdout_nonblocking()?;
        }
        let mut scanned = 0;
        if let Some(frame) = self.pop_buffered_frame(&mut scanned)? {
            return Ok(Some(frame));
        }
        if self.stdout_eof {
            return if self.buffer.is_empty() {
                Err(McpError::Closed)
            } else {
                Err(McpError::Protocol {
                    detail: "truncated MCP frame before EOF".into(),
                })
            };
        }
        Ok(None)
    }

    fn drain_stdout_nonblocking(&mut self) -> Result<(), McpError> {
        let mut chunk = [0u8; 8192];
        loop {
            match self.output.read(&mut chunk) {
                Ok(0) => {
                    self.stdout_eof = true;
                    return Ok(());
                }
                Ok(count) => {
                    if self.buffer.len().saturating_add(count) > MAX_BUFFERED_BYTES {
                        return Err(McpError::FrameLimit);
                    }
                    self.buffer.extend_from_slice(&chunk[..count]);
                }
                Err(error) if retry(&error) => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn pop_buffered_frame(&mut self, scanned: &mut usize) -> Result<Option<Vec<u8>>, McpError> {
        if let Some(relative) = self.buffer[*scanned..]
            .iter()
            .position(|byte| *byte == b'\n')
        {
            let at = *scanned + relative;
            if at > FRAME_BYTES {
                return Err(McpError::FrameLimit);
            }
            let rest = self.buffer.split_off(at + 1);
            return Ok(Some(std::mem::replace(&mut self.buffer, rest)));
        }
        if self.buffer.len() > FRAME_BYTES {
            return Err(McpError::FrameLimit);
        }
        *scanned = self.buffer.len();
        Ok(None)
    }

    pub(super) fn notify_cancel(&mut self, id: u64) {
        let cancel = Cancellation::default();
        if let Ok(deadline) = Deadline::new(SHUTDOWN_GRACE, &cancel) {
            let _ = self.send(
                &serde_json::json!({
                    "jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": {"requestId": id}
                }),
                &deadline,
            );
        }
    }

    pub(super) fn close(mut self) -> Result<Vec<u8>, McpError> {
        self.input.take();
        let start = Instant::now();
        while start.elapsed() < SHUTDOWN_GRACE && !self.group.leader_exited()? {
            thread::sleep(POLL_INTERVAL);
        }
        let terminate_result = self.group.terminate();
        let stderr = self.group.stderr_tail().content().to_vec();
        terminate_result?;
        Ok(stderr)
    }
}

fn wait(fd: &impl AsFd, interest: PollFlags, deadline: &Deadline<'_>) -> Result<(), McpError> {
    loop {
        let duration = deadline.remaining()?.min(POLL_INTERVAL);
        let timeout = Timespec::try_from(duration).map_err(io::Error::other)?;
        match event::poll(&mut [PollFd::new(fd, interest)], Some(&timeout)) {
            Ok(0) | Err(Errno::INTR) => {}
            Ok(_) => return Ok(()),
            Err(error) => return Err(io::Error::from(error).into()),
        }
    }
}

fn retry(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}
