CREATE TABLE task_checkpoints (
    root_task_id TEXT PRIMARY KEY REFERENCES root_tasks(id),
    journal_position INTEGER NOT NULL REFERENCES journal_events(journal_position),
    state_json TEXT CHECK (state_json IS NULL OR json_valid(state_json)),
    artifacts_json TEXT NOT NULL CHECK (json_type(artifacts_json) = 'array'),
    native_sessions_json TEXT NOT NULL CHECK (json_type(native_sessions_json) = 'array')
) STRICT, WITHOUT ROWID;
