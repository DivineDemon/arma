-- Immutable architecture decisions. The journal event is the source of truth.
-- A later decision supersedes an earlier one by id. This row is not updated.
CREATE TABLE architecture_decisions (
    decision_id TEXT PRIMARY KEY NOT NULL,
    event_id TEXT NOT NULL UNIQUE REFERENCES journal_events(event_id),
    root_task_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL CHECK (policy_version BETWEEN 1 AND 4294967295),
    supersedes TEXT,
    record_json TEXT NOT NULL CHECK (json_valid(record_json))
) STRICT;

CREATE UNIQUE INDEX architecture_decision_successor
    ON architecture_decisions(supersedes)
    WHERE supersedes IS NOT NULL;

CREATE INDEX architecture_decisions_by_task
    ON architecture_decisions(root_task_id, decision_id);
