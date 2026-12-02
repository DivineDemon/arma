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
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const SHUTDOWN_GRACE: Duration = Duration::from_millis(100);

pub(super) struct StdioTransport {
    input: Option<ChildStdin>,
    output: ChildStdout,
    group: PipedProcess,
    buffer: Vec<u8>,
}

impl StdioTransport {
    pub(super) fn spawn(launch: Command) -> Result<Self, McpError> {
        let (group, input, output) = PipedProcess::spawn(launch)?;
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
        })
    }

    pub(super) fn send(&mut self, value: &Value, deadline: &Deadline<'_>) -> Result<(), McpError> {
        let mut bytes = serde_json::to_vec(value).map_err(|_| McpError::Protocol)?;
        if bytes.len() > FRAME_BYTES {
            return Err(McpError::FrameLimit);
        }
        bytes.push(b'\n');
        let input = self.input.as_mut().ok_or(McpError::Closed)?;
        let mut pending = bytes.as_slice();
        while !pending.is_empty() {
            wait(input, PollFlags::OUT, deadline)?;
            match input.write(pending) {
                Ok(0) => return Err(McpError::Closed),
                Ok(count) => pending = &pending[count..],
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(super) fn receive(&mut self, deadline: &Deadline<'_>) -> Result<Vec<u8>, McpError> {
        let mut scanned = 0;
        loop {
            deadline.remaining()?;
            if let Some(relative) = self.buffer[scanned..]
                .iter()
                .position(|byte| *byte == b'\n')
            {
                let at = scanned + relative;
                if at > FRAME_BYTES {
                    return Err(McpError::FrameLimit);
                }
                let rest = self.buffer.split_off(at + 1);
                return Ok(std::mem::replace(&mut self.buffer, rest));
            }
            if self.buffer.len() > FRAME_BYTES {
                return Err(McpError::FrameLimit);
            }
            scanned = self.buffer.len();
            wait(&self.output, PollFlags::IN, deadline)?;
            let mut chunk = [0; 8192];
            match self.output.read(&mut chunk) {
                Ok(0) if self.buffer.is_empty() => return Err(McpError::Closed),
                Ok(0) => return Err(McpError::Protocol),
                Ok(count) => self.buffer.extend_from_slice(&chunk[..count]),
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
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

    pub(super) fn close(mut self) -> Result<(), McpError> {
        self.input.take();
        let start = Instant::now();
        while start.elapsed() < SHUTDOWN_GRACE && !self.group.leader_exited()? {
            thread::sleep(POLL_INTERVAL);
        }
        self.group.terminate()?;
        Ok(())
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
