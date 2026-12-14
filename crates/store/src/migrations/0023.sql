CREATE TABLE task_plans (
    root_task_id TEXT PRIMARY KEY REFERENCES root_tasks(id),
    current_version_id TEXT NOT NULL CHECK (length(trim(current_version_id)) > 0),
    payload TEXT NOT NULL CHECK (json_valid(payload)),
    updated_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
