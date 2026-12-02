use std::{
    collections::HashSet,
    num::NonZeroU64,
    sync::Barrier,
    thread,
    time::{Duration, Instant},
};

use arma_domain::{
    CorrelationId, EventAdmissionError, EventId, EventPayload, EventSequence, EventStreamId,
    IdempotencyKey, RootTaskId, RunEvent, SchemaVersion, TaskState, UtcTimestamp,
};
use arma_store::{StateDirs, StoreError};
use rusqlite::ErrorCode;

fn event(root: RootTaskId, sequence: u64) -> RunEvent {
    RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: EventStreamId::RootTask(root),
        sequence: EventSequence::new(NonZeroU64::new(sequence).unwrap()),
        idempotency_key: IdempotencyKey::generate(),
        correlation_id: CorrelationId::generate(),
        occurred_at: UtcTimestamp::from_unix_millis(0),
        payload: EventPayload::RootTaskState {
            state: TaskState::Completed,
        },
    }
}

fn check_order(events: &[RunEvent]) {
    for (index, event) in events.iter().enumerate() {
        assert_eq!(event.sequence.get(), index as u64 + 1);
    }
}

#[test]
fn concurrent_cold_open_readers_and_writers_preserve_every_committed_sequence() {
    const WRITERS: usize = 4;
    const PER_WRITER: usize = 24;
    const TOTAL: usize = WRITERS * PER_WRITER;
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let root = RootTaskId::generate();
    let stream = EventStreamId::RootTask(root);
    let start = Barrier::new(WRITERS + 2);

    let committed = thread::scope(|scope| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    let mut store = dirs.open_user().unwrap();
                    let mut committed = Vec::new();
                    for _ in 0..PER_WRITER {
                        let mut entry = event(root, 1);
                        // Each sequence conflict means another writer advanced the
                        // stream. Reuse this event's ID and idempotency key.
                        for retry in 0..=TOTAL {
                            let events = store.replay_stream(stream).unwrap();
                            entry.sequence = EventSequence::new(
                                NonZeroU64::new(events.len() as u64 + 1).unwrap(),
                            );
                            match store.append_event(&entry) {
                                Ok(()) => {
                                    committed.push(entry.id);
                                    break;
                                }
                                Err(StoreError::EventAdmission(
                                    EventAdmissionError::NonIncreasingSequence { .. },
                                )) if retry < TOTAL => {}
                                Err(error) => panic!("append failed: {error:?}"),
                            }
                        }
                    }
                    committed
                })
            })
            .collect();
        let readers: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    let store = dirs.open_user().unwrap();
                    let mut previous = 0;
                    for _ in 0..TOTAL {
                        let events = store.replay_stream(stream).unwrap();
                        assert!(events.len() >= previous);
                        check_order(&events);
                        previous = events.len();
                        thread::yield_now();
                    }
                })
            })
            .collect();
        for reader in readers {
            reader.join().unwrap();
        }
        writers
            .into_iter()
            .flat_map(|writer| writer.join().unwrap())
            .collect::<HashSet<_>>()
    });

    let mut store = dirs.open_user().unwrap();
    let events = store.replay_events().unwrap();
    assert_eq!(events.len(), TOTAL);
    assert_eq!(committed.len(), TOTAL);
    check_order(&events);
    for entry in events {
        assert!(committed.contains(&entry.id));
        assert_eq!(
            store.consume_next_event("stress", |_, _| Ok(())).unwrap(),
            Some(entry.id)
        );
    }
    assert_eq!(
        store
            .consume_next_event("stress", |_, _| unreachable!())
            .unwrap(),
        None
    );
}

#[test]
fn active_writer_allows_new_readers_and_busy_write_can_be_retried() {
    let temp = tempfile::tempdir().unwrap();
    let dirs = StateDirs::with_root(temp.path().join("state")).unwrap();
    let mut holder = dirs.open_user().unwrap();
    let root = RootTaskId::generate();
    let first = event(root, 1);
    holder.append_event(&first).unwrap();
    holder
        .connection()
        .execute_batch("BEGIN IMMEDIATE")
        .unwrap();
    let started = Instant::now();
    let mut contender = dirs.open_user().unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "opening a migrated reader waited for a writer"
    );
    assert_eq!(
        contender.replay_events().unwrap(),
        std::slice::from_ref(&first)
    );

    let next = event(root, 2);
    let started = Instant::now();
    assert!(matches!(
        contender.append_event(&next),
        Err(StoreError::Sqlite(error)) if error.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)
    ));
    assert!(
        started.elapsed() >= Duration::from_secs(4),
        "contention should back off before failing"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "contention backoff should be bounded"
    );
    assert_eq!(
        contender.replay_events().unwrap(),
        std::slice::from_ref(&first)
    );
    holder.connection().execute_batch("COMMIT").unwrap();
    contender.append_event(&next).unwrap();
    assert_eq!(holder.replay_events().unwrap(), [first, next]);
}
