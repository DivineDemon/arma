CREATE TABLE event_outbox (
    journal_position INTEGER PRIMARY KEY REFERENCES journal_events(journal_position)
) STRICT, WITHOUT ROWID;

INSERT INTO event_outbox (journal_position)
SELECT journal_position FROM journal_events;

CREATE TRIGGER enqueue_journal_event
AFTER INSERT ON journal_events
BEGIN
    INSERT INTO event_outbox (journal_position) VALUES (NEW.journal_position);
END;

CREATE TABLE outbox_consumers (
    name TEXT PRIMARY KEY,
    last_position INTEGER NOT NULL REFERENCES event_outbox(journal_position)
) STRICT, WITHOUT ROWID;

CREATE TABLE attempt_leases (
    attempt_id TEXT PRIMARY KEY REFERENCES attempts(id),
    lease_id TEXT NOT NULL UNIQUE,
    worker TEXT NOT NULL,
    acquired_at_ms INTEGER NOT NULL,
    heartbeat_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    CHECK (acquired_at_ms <= heartbeat_at_ms AND heartbeat_at_ms < expires_at_ms)
) STRICT, WITHOUT ROWID;
