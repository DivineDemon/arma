-- One non-idempotent tool or merge that may have written.
-- An open row survives a crash. The same attempt and key is not executed again
-- until recovery records that the artifact digest and workspace revision agree.
CREATE TABLE schedule_flights (
    id TEXT PRIMARY KEY,
    root_task_id TEXT NOT NULL REFERENCES root_tasks(id),
    node_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES attempts(id),
    lease_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('tool', 'merge')),
    idempotency_key TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 128),
    before_workspace_json TEXT NOT NULL,
    subject TEXT NOT NULL CHECK (length(subject) > 0),
    visible_digest BLOB,
    visible_bytes INTEGER,
    status TEXT NOT NULL CHECK (status IN ('open', 'committed', 'reconciled', 'divergent')),
    opened_at_ms INTEGER NOT NULL,
    CHECK ((visible_digest IS NULL) = (visible_bytes IS NULL)),
    CHECK (visible_digest IS NULL OR length(visible_digest) = 32),
    CHECK (visible_bytes IS NULL OR visible_bytes >= 0),
    UNIQUE (attempt_id, idempotency_key)
) STRICT;

CREATE INDEX schedule_flights_root ON schedule_flights(root_task_id, status);
