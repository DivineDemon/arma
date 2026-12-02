CREATE TABLE artifact_retention (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    retain_until_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE artifact_tombstones (
    digest BLOB PRIMARY KEY CHECK (length(digest) = 32),
    purged_at_ms INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (length(trim(reason)) > 0)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER artifact_tombstones_no_update
BEFORE UPDATE ON artifact_tombstones
BEGIN SELECT RAISE(ABORT, 'artifact tombstones are immutable'); END;

CREATE TRIGGER artifact_tombstones_no_delete
BEFORE DELETE ON artifact_tombstones
BEGIN SELECT RAISE(ABORT, 'artifact tombstones are immutable'); END;

CREATE TRIGGER artifact_tombstones_no_replace
BEFORE INSERT ON artifact_tombstones
WHEN EXISTS (SELECT 1 FROM artifact_tombstones WHERE digest = NEW.digest)
BEGIN SELECT RAISE(ABORT, 'artifact tombstones are immutable'); END;
