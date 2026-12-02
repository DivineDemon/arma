CREATE TABLE decisions (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES journal_events(event_id),
    decision_id TEXT NOT NULL,
    root_task_id TEXT NOT NULL,
    record_json TEXT NOT NULL CHECK (json_valid(record_json))
) STRICT;
CREATE INDEX decisions_by_task ON decisions(root_task_id, decision_id);

CREATE TABLE acceptance_criteria (
    root_task_id TEXT NOT NULL,
    criterion_id TEXT NOT NULL,
    description TEXT NOT NULL,
    PRIMARY KEY (root_task_id, criterion_id)
) STRICT;

-- Historical verifications can precede criterion and attempt records.
CREATE TABLE verification_results (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES journal_events(event_id),
    verification_id TEXT NOT NULL,
    root_task_id TEXT NOT NULL,
    criterion_id TEXT NOT NULL,
    verifier_attempt_id TEXT NOT NULL,
    record_json TEXT NOT NULL CHECK (json_valid(record_json))
) STRICT;
CREATE INDEX verifications_by_criterion ON verification_results(root_task_id, criterion_id);

CREATE VIEW criterion_verification_artifacts AS
SELECT c.root_task_id, c.criterion_id, c.description,
       v.event_id, v.verification_id, v.verifier_attempt_id,
       artifact.value AS artifact_json
FROM acceptance_criteria AS c
JOIN verification_results AS v USING (root_task_id, criterion_id)
JOIN json_each(v.record_json, '$.evidence') AS artifact;

CREATE TABLE task_outcomes (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES journal_events(event_id),
    root_task_id TEXT NOT NULL,
    record_json TEXT NOT NULL CHECK (json_valid(record_json))
) STRICT;
CREATE INDEX outcomes_by_task ON task_outcomes(root_task_id);

CREATE TABLE skills (
    project_id TEXT NOT NULL,
    name TEXT NOT NULL,
    artifact_json TEXT NOT NULL CHECK (json_valid(artifact_json)),
    PRIMARY KEY (project_id, name)
) STRICT;

CREATE TABLE project_memory (
    project_id TEXT NOT NULL,
    memory_key TEXT NOT NULL,
    artifact_json TEXT NOT NULL CHECK (json_valid(artifact_json)),
    PRIMARY KEY (project_id, memory_key)
) STRICT;

CREATE TABLE policy_versions (
    project_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version BETWEEN 1 AND 4294967295),
    artifact_json TEXT NOT NULL CHECK (json_valid(artifact_json)),
    PRIMARY KEY (project_id, version)
) STRICT;

CREATE TABLE active_policies (
    project_id TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL,
    FOREIGN KEY (project_id, version) REFERENCES policy_versions(project_id, version)
) STRICT;
