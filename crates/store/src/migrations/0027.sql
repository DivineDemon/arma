-- Current and historical team assignments. Message content and correlation
-- are retained in the append-only root task journal.
CREATE TABLE team_attempts (
    attempt_id TEXT PRIMARY KEY REFERENCES attempts(id),
    work_unit_id TEXT NOT NULL REFERENCES work_units(id),
    is_current INTEGER NOT NULL CHECK (is_current IN (0, 1)),
    status_json TEXT NOT NULL CHECK (json_valid(status_json))
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX team_attempts_current ON team_attempts (work_unit_id)
WHERE is_current = 1;
