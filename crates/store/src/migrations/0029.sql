-- Durable team organization. The journal event is the source of truth.
-- This row must match that event so inspection can open the same run.
CREATE TABLE team_runs (
    root_task_id TEXT NOT NULL REFERENCES root_tasks(id),
    node_id TEXT NOT NULL,
    record_json TEXT NOT NULL CHECK (json_valid(record_json)),
    PRIMARY KEY (root_task_id, node_id)
) STRICT, WITHOUT ROWID;
