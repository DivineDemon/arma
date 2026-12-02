use std::{
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, ErrorCode, Transaction, TransactionBehavior};

use crate::StoreError;

const BUSY_LIMIT: Duration = Duration::from_secs(5);
const MAX_DELAY: Duration = Duration::from_millis(64);

/// Take SQLite's writer lock before reading mutable state. SQLite arbitrates
/// per database across connections and processes while WAL readers proceed.
pub(crate) fn begin_write(connection: &mut Connection) -> rusqlite::Result<Transaction<'_>> {
    connection.transaction_with_behavior(TransactionBehavior::Immediate)
}

pub(crate) fn configure_busy(connection: &mut Connection) -> rusqlite::Result<()> {
    let mut backoff = Backoff::new();
    connection.busy_handler(Some(move |attempt| {
        if attempt == 0 {
            backoff = Backoff::new();
        }
        backoff.wait()
    }))
}

pub(crate) fn ensure_wal(connection: &mut Connection) -> Result<(), StoreError> {
    // Changing journal mode may fail immediately during a lock upgrade.
    // Retry this idempotent pragma with one deadline and no nested busy handler.
    connection.busy_timeout(Duration::ZERO)?;
    let mut backoff = Backoff::new();
    loop {
        let mode =
            connection.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0));
        let mode = mode.and_then(|mode| {
            if mode == "wal" {
                Ok(mode)
            } else {
                connection.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            }
        });
        match mode {
            Ok(mode) if mode == "wal" => return Ok(configure_busy(connection)?),
            Ok(mode) => return Err(StoreError::JournalMode(mode)),
            Err(error)
                if error.sqlite_error_code() == Some(ErrorCode::DatabaseBusy) && backoff.wait() => {
            }
            Err(error) => return Err(error.into()),
        }
    }
}

struct Backoff {
    started: Instant,
    delay: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            delay: Duration::from_millis(1),
        }
    }

    fn wait(&mut self) -> bool {
        let remaining = BUSY_LIMIT.saturating_sub(self.started.elapsed());
        if remaining.is_zero() {
            return false;
        }
        thread::sleep(self.delay.min(remaining));
        self.delay = (self.delay * 2).min(MAX_DELAY);
        true
    }
}
