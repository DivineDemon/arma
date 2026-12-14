CREATE TABLE schedule_pools (
    root_task_id TEXT PRIMARY KEY REFERENCES root_tasks(id),
    capacity INTEGER NOT NULL CHECK (capacity >= 1),
    critical_reserve INTEGER NOT NULL CHECK (critical_reserve >= 0 AND critical_reserve <= capacity)
) STRICT, WITHOUT ROWID;

-- One observation per strategy node that has left pending.
-- Running rows hold a lease. Dispatched rows stay running across lease expiry.
CREATE TABLE schedule_nodes (
    root_task_id TEXT NOT NULL REFERENCES root_tasks(id),
    node_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('running', 'succeeded', 'failed', 'cancelled')),
    attempt_id TEXT REFERENCES attempts(id),
    lease_id TEXT,
    reservation_id TEXT,
    worker TEXT,
    dispatched INTEGER NOT NULL CHECK (dispatched IN (0, 1)),
    cancel_requested INTEGER NOT NULL CHECK (cancel_requested IN (0, 1)),
    critical INTEGER NOT NULL CHECK (critical IN (0, 1)),
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (root_task_id, node_id),
    CHECK (
        state != 'running'
        OR (
            attempt_id IS NOT NULL
            AND lease_id IS NOT NULL
            AND worker IS NOT NULL
        )
    )
) STRICT, WITHOUT ROWID;

-- The right to dispatch one attempt. Released rows stay for the audit trail.
CREATE TABLE dispatch_reservations (
    id TEXT PRIMARY KEY,
    root_task_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES attempts(id),
    lease_id TEXT NOT NULL,
    worker TEXT NOT NULL,
    critical INTEGER NOT NULL CHECK (critical IN (0, 1)),
    status TEXT NOT NULL CHECK (status IN ('reserved', 'dispatched', 'released')),
    created_at_ms INTEGER NOT NULL
) STRICT;

CREATE UNIQUE INDEX dispatch_reservations_live
ON dispatch_reservations(root_task_id, node_id)
WHERE status != 'released';
