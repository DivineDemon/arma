use std::{
    num::{NonZeroU32, NonZeroU64},
    str::FromStr,
};

use arma_domain::{
    Attempt, CorrelationId, EventAdmissionError, EventId, EventPayload, EventSequence,
    EventStreamId, IdempotencyKey, RootTaskId, RunEvent, SchemaVersion, UtcTimestamp,
};
use rusqlite::{OptionalExtension, Params, Row, Transaction, params};

use crate::{Store, StoreError};

impl Store {
    /// Append one event. An immediate transaction serializes admission checks with
    /// the insert, including when other connections write to the same database.
    pub fn append_event(&mut self, event: &RunEvent) -> Result<(), StoreError> {
        event.validate_for_journal()?;
        if matches!(
            event.payload,
            EventPayload::NativeRolloverRecorded(_) | EventPayload::NativeRolloverRebound(_)
        ) {
            return Err(StoreError::RolloverConflict);
        }
        if matches!(
            event.payload,
            EventPayload::TeamTaskMessage(_) | EventPayload::TeamRunRecorded(_)
        ) {
            return Err(StoreError::TeamConflict);
        }
        if let arma_domain::EventPayload::StructuredMemoryRecorded(record) = &event.payload {
            self.verify_memory_evidence(record)?;
        }
        let transaction = crate::locking::begin_write(&mut self.connection)?;
        append(&transaction, event)?;
        transaction.commit()?;
        Ok(())
    }

    /// Journal an attempt on an existing session. Replaying the same attempt is a no-op.
    pub fn append_attempt(
        &mut self,
        root_task: RootTaskId,
        attempt: Attempt,
        now: UtcTimestamp,
    ) -> Result<(), StoreError> {
        let tx = crate::locking::begin_write(&mut self.connection)?;
        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT work_unit_id, session_id FROM attempts WHERE id = ?1 AND root_task_id = ?2",
                params![attempt.id.to_string(), root_task.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((work_unit, session)) = existing {
            let same = work_unit == attempt.work_unit_id.to_string()
                && session.as_deref() == attempt.session_id.map(|id| id.to_string()).as_deref();
            return if same {
                tx.commit()?;
                Ok(())
            } else {
                Err(StoreError::TurnConflict)
            };
        }
        append_next(
            &tx,
            EventStreamId::RootTask(root_task),
            CorrelationId::generate(),
            now,
            EventPayload::AttemptRecorded {
                root_task_id: root_task,
                attempt,
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Read all events in journal append order, including across streams.
    pub fn replay_events(&self) -> Result<Vec<RunEvent>, StoreError> {
        self.read_events("ORDER BY journal_position", [])
    }

    /// Read one stream in sequence order.
    pub fn replay_stream(&self, stream: EventStreamId) -> Result<Vec<RunEvent>, StoreError> {
        let (kind, id) = stream_parts(stream);
        self.read_events(
            "WHERE stream_kind = ?1 AND stream_id = ?2 ORDER BY stream_sequence",
            params![kind, id],
        )
    }

    /// Read the events for a correlation ID in journal append order.
    pub fn events_by_correlation(&self, id: CorrelationId) -> Result<Vec<RunEvent>, StoreError> {
        self.read_events(
            "WHERE correlation_id = ?1 ORDER BY journal_position",
            [id.to_string()],
        )
    }

    pub(crate) fn read_events(
        &self,
        filter_and_order: &str,
        params: impl Params,
    ) -> Result<Vec<RunEvent>, StoreError> {
        // The SQL suffix is fixed by each reader. Filter values are bound separately.
        let mut statement = self.connection.prepare(&format!(
            "SELECT event_id, stream_kind, stream_id, stream_sequence, idempotency_key,
                    correlation_id, schema_version, occurred_at_ms, payload_json
             FROM journal_events {filter_and_order}"
        ))?;
        let mut rows = statement.query(params)?;
        let mut events = Vec::new();
        while let Some(row) = rows.next()? {
            events.push(read_event(row)?);
        }
        Ok(events)
    }
}

pub(crate) fn append_next(
    tx: &Transaction<'_>,
    stream: EventStreamId,
    correlation_id: CorrelationId,
    now: UtcTimestamp,
    payload: EventPayload,
) -> Result<(), StoreError> {
    append_next_with_key(
        tx,
        stream,
        correlation_id,
        IdempotencyKey::generate(),
        now,
        payload,
    )?;
    Ok(())
}

pub(crate) fn append_next_with_key(
    tx: &Transaction<'_>,
    stream: EventStreamId,
    correlation_id: CorrelationId,
    idempotency_key: IdempotencyKey,
    now: UtcTimestamp,
    payload: EventPayload,
) -> Result<RunEvent, StoreError> {
    let (kind, id) = stream_parts(stream);
    let next = last_sequence(tx, kind, &id)?.map_or(1, |last| last.get().saturating_add(1));
    let event = RunEvent {
        schema_version: SchemaVersion::V1,
        id: EventId::generate(),
        stream_id: stream,
        sequence: EventSequence::new(NonZeroU64::new(next).expect("positive journal sequence")),
        idempotency_key,
        correlation_id,
        occurred_at: now,
        payload,
    };
    append(tx, &event)?;
    Ok(event)
}

pub(crate) fn event_with_key(
    tx: &Transaction<'_>,
    stream: EventStreamId,
    key: IdempotencyKey,
) -> Result<Option<RunEvent>, StoreError> {
    let (kind, id) = stream_parts(stream);
    let mut statement = tx.prepare(
        "SELECT event_id, stream_kind, stream_id, stream_sequence, idempotency_key,
                correlation_id, schema_version, occurred_at_ms, payload_json
         FROM journal_events WHERE stream_kind = ?1 AND stream_id = ?2 AND idempotency_key = ?3",
    )?;
    let mut rows = statement.query(params![kind, id, key.to_string()])?;
    rows.next()?.map(read_event).transpose()
}

pub(crate) fn event_by_id(
    tx: &Transaction<'_>,
    id: EventId,
) -> Result<Option<RunEvent>, StoreError> {
    let mut statement = tx.prepare(
        "SELECT event_id, stream_kind, stream_id, stream_sequence, idempotency_key,
                correlation_id, schema_version, occurred_at_ms, payload_json
         FROM journal_events WHERE event_id = ?1",
    )?;
    let mut rows = statement.query([id.to_string()])?;
    rows.next()?.map(read_event).transpose()
}

fn last_sequence(
    tx: &Transaction<'_>,
    kind: &str,
    id: &str,
) -> Result<Option<EventSequence>, StoreError> {
    tx.query_row(
        "SELECT stream_sequence FROM journal_events
         WHERE stream_kind = ?1 AND stream_id = ?2
         ORDER BY stream_sequence DESC LIMIT 1",
        params![kind, id],
        |row| row.get(0),
    )
    .optional()?
    .map(decode_sequence)
    .transpose()
}

fn append(transaction: &Transaction<'_>, event: &RunEvent) -> Result<(), StoreError> {
    event.validate_for_journal()?;
    let payload = serde_json::to_string(&event.payload)?;
    let (kind, stream_id) = stream_parts(event.stream_id);
    let event_id = event.id.to_string();
    let key = event.idempotency_key.to_string();

    let (event_exists, key_exists): (bool, bool) = transaction.query_row(
        "SELECT EXISTS(SELECT 1 FROM journal_events WHERE event_id = ?1),
                EXISTS(SELECT 1 FROM journal_events
                       WHERE stream_kind = ?2 AND stream_id = ?3 AND idempotency_key = ?4)",
        params![event_id, kind, stream_id, key],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if event_exists {
        return Err(EventAdmissionError::DuplicateEvent(event.id).into());
    }
    if key_exists {
        return Err(EventAdmissionError::DuplicateIdempotencyKey(event.idempotency_key).into());
    }

    let last = last_sequence(transaction, kind, &stream_id)?;
    if let Some(last) = last
        && event.sequence <= last
    {
        return Err(EventAdmissionError::NonIncreasingSequence {
            last,
            attempted: event.sequence,
        }
        .into());
    }

    transaction.execute(
        "INSERT INTO journal_events (
            journal_position, event_id, stream_kind, stream_id, stream_sequence, idempotency_key,
            correlation_id, schema_version, occurred_at_ms, payload_json
         ) VALUES (
            (SELECT coalesce(max(journal_position), 0) + 1 FROM journal_events),
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
         )",
        params![
            event_id,
            kind,
            stream_id,
            event.sequence.get().to_be_bytes(),
            key,
            event.correlation_id.to_string(),
            event.schema_version.get(),
            event.occurred_at.unix_millis(),
            payload,
        ],
    )?;
    crate::projections::apply(transaction, event)?;
    crate::account_projections::apply(transaction, event)?;
    if let arma_domain::EventPayload::StructuredMemoryRecorded(record) = &event.payload {
        crate::retention::ensure_retained(transaction, record.evidence.artifact.digest)?;
    }
    crate::audit_projections::apply(transaction, event)?;
    Ok(())
}

fn stream_parts(stream: EventStreamId) -> (&'static str, String) {
    match stream {
        EventStreamId::Project(id) => ("project", id.to_string()),
        EventStreamId::RootTask(id) => ("root_task", id.to_string()),
    }
}

fn decode_sequence(bytes: [u8; 8]) -> Result<EventSequence, StoreError> {
    NonZeroU64::new(u64::from_be_bytes(bytes))
        .map(EventSequence::new)
        .ok_or(StoreError::InvalidEventField("stream_sequence"))
}

pub(crate) fn read_event(row: &Row<'_>) -> Result<RunEvent, StoreError> {
    let stream_id = match row.get::<_, String>("stream_kind")?.as_str() {
        "project" => EventStreamId::Project(read_id(row, "stream_id")?),
        "root_task" => EventStreamId::RootTask(read_id(row, "stream_id")?),
        _ => return Err(StoreError::InvalidEventField("stream_kind")),
    };
    let schema_version = NonZeroU32::new(row.get("schema_version")?)
        .map(SchemaVersion::new)
        .ok_or(StoreError::InvalidEventField("schema_version"))?;
    let payload: String = row.get("payload_json")?;
    let event = RunEvent {
        schema_version,
        id: read_id(row, "event_id")?,
        stream_id,
        sequence: decode_sequence(row.get("stream_sequence")?)?,
        idempotency_key: read_id(row, "idempotency_key")?,
        correlation_id: read_id(row, "correlation_id")?,
        occurred_at: UtcTimestamp::from_unix_millis(row.get("occurred_at_ms")?),
        payload: serde_json::from_str(&payload)?,
    };
    event.validate_for_journal()?;
    Ok(event)
}

fn read_id<T: FromStr>(row: &Row<'_>, column: &'static str) -> Result<T, StoreError> {
    row.get::<_, String>(column)?
        .parse()
        .map_err(|_| StoreError::InvalidEventField(column))
}
