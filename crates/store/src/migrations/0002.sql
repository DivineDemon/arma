CREATE TABLE journal_events (
    journal_position INTEGER PRIMARY KEY CHECK (journal_position > 0),
    event_id TEXT NOT NULL UNIQUE,
    stream_kind TEXT NOT NULL CHECK (stream_kind IN ('project', 'root_task')),
    stream_id TEXT NOT NULL,
    -- Fixed-width big-endian bytes preserve the full unsigned sequence and its sort order.
    stream_sequence BLOB NOT NULL CHECK (length(stream_sequence) = 8 AND stream_sequence > zeroblob(8)),
    idempotency_key TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    schema_version INTEGER NOT NULL CHECK (schema_version BETWEEN 1 AND 4294967295),
    occurred_at_ms INTEGER NOT NULL,
    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
    UNIQUE (stream_kind, stream_id, stream_sequence),
    UNIQUE (stream_kind, stream_id, idempotency_key)
) STRICT, WITHOUT ROWID;

CREATE INDEX journal_events_correlation ON journal_events (correlation_id, journal_position);

-- Catch conflicts before SQLite can apply INSERT OR REPLACE, including on
-- connections where recursive triggers are disabled.
CREATE TRIGGER journal_events_append_only
BEFORE INSERT ON journal_events
WHEN NEW.journal_position <= (SELECT max(journal_position) FROM journal_events)
     OR EXISTS (SELECT 1 FROM journal_events WHERE event_id = NEW.event_id)
     OR EXISTS (
         SELECT 1 FROM journal_events
         WHERE stream_kind = NEW.stream_kind AND stream_id = NEW.stream_id
         AND idempotency_key = NEW.idempotency_key
     )
     OR EXISTS (
         SELECT 1 FROM journal_events
         WHERE stream_kind = NEW.stream_kind AND stream_id = NEW.stream_id
         AND stream_sequence >= NEW.stream_sequence
     )
BEGIN
    SELECT RAISE(ABORT, 'journal events are append-only');
END;

CREATE TRIGGER journal_events_no_update
BEFORE UPDATE ON journal_events
BEGIN
    SELECT RAISE(ABORT, 'journal events are append-only');
END;

CREATE TRIGGER journal_events_no_delete
BEFORE DELETE ON journal_events
BEGIN
    SELECT RAISE(ABORT, 'journal events are append-only');
END;
