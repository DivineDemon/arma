CREATE TABLE memory_revisions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id),
    scope TEXT NOT NULL,
    memory_key TEXT NOT NULL,
    validated_at INTEGER NOT NULL,
    expires_at INTEGER,
    supersedes TEXT UNIQUE REFERENCES memory_revisions(id),
    evidence_digest BLOB NOT NULL CHECK (length(evidence_digest) = 32),
    payload TEXT NOT NULL
) STRICT;
CREATE INDEX memory_scope ON memory_revisions(project_id, scope, memory_key, validated_at);
CREATE UNIQUE INDEX memory_chain ON memory_revisions(project_id, scope, memory_key)
    WHERE supersedes IS NULL;
