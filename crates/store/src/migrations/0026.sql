-- Versioned acceptance contract for one root task.
-- Revision 1 is the pin. A change request appends the next revision.
-- Completion reads the latest revision. Invalidated nodes are not done.
CREATE TABLE acceptance_revisions (
    root_task_id TEXT NOT NULL REFERENCES root_tasks(id),
    revision INTEGER NOT NULL CHECK (revision >= 1),
    supersedes INTEGER,
    change_request TEXT,
    contract_json TEXT NOT NULL CHECK (json_valid(contract_json) AND length(contract_json) > 2),
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (root_task_id, revision),
    CHECK (supersedes IS NULL OR (supersedes >= 1 AND supersedes = revision - 1)),
    CHECK ((revision = 1) = (supersedes IS NULL)),
    CHECK ((change_request IS NULL) = (revision = 1)),
    CHECK (change_request IS NULL OR length(trim(change_request)) > 0)
) STRICT, WITHOUT ROWID;

CREATE TABLE acceptance_invalidations (
    root_task_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    PRIMARY KEY (root_task_id, revision, node_id),
    FOREIGN KEY (root_task_id, revision)
        REFERENCES acceptance_revisions (root_task_id, revision)
) STRICT, WITHOUT ROWID;
