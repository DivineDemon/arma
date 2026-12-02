CREATE TABLE projects (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE root_tasks (
    id TEXT PRIMARY KEY NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(id),
    objective TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    state_json TEXT
) STRICT;

CREATE TABLE work_units (
    id TEXT PRIMARY KEY NOT NULL,
    root_task_id TEXT NOT NULL REFERENCES root_tasks(id),
    parent_id TEXT,
    objective TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    state_json TEXT,
    UNIQUE (root_task_id, id),
    FOREIGN KEY (root_task_id, parent_id) REFERENCES work_units(root_task_id, id),
    CHECK (id IS NOT parent_id)
) STRICT;

CREATE TABLE sessions (
    id TEXT PRIMARY KEY NOT NULL,
    work_unit_id TEXT NOT NULL,
    root_task_id TEXT NOT NULL,
    predecessor_id TEXT,
    created_at_ms INTEGER NOT NULL,
    native_ref_json TEXT,
    UNIQUE (work_unit_id, id),
    FOREIGN KEY (root_task_id, work_unit_id) REFERENCES work_units(root_task_id, id),
    FOREIGN KEY (work_unit_id, predecessor_id) REFERENCES sessions(work_unit_id, id),
    CHECK (id IS NOT predecessor_id)
) STRICT;

CREATE TABLE attempts (
    id TEXT PRIMARY KEY NOT NULL,
    work_unit_id TEXT NOT NULL,
    root_task_id TEXT NOT NULL,
    session_id TEXT,
    created_at_ms INTEGER NOT NULL,
    state_json TEXT,
    FOREIGN KEY (root_task_id, work_unit_id) REFERENCES work_units(root_task_id, id),
    FOREIGN KEY (work_unit_id, session_id) REFERENCES sessions(work_unit_id, id)
) STRICT;
