-- A later audit of one architecture decision. The subject row is not updated.
-- The proposal is a new architecture_decisions row that names the subject.
CREATE TABLE convene_later_audits (
    audit_id TEXT PRIMARY KEY NOT NULL,
    event_id TEXT NOT NULL UNIQUE REFERENCES journal_events(event_id),
    subject_id TEXT NOT NULL UNIQUE REFERENCES architecture_decisions(decision_id),
    proposal_id TEXT NOT NULL UNIQUE REFERENCES architecture_decisions(decision_id),
    proposal_event_id TEXT NOT NULL UNIQUE REFERENCES journal_events(event_id),
    record_json TEXT NOT NULL CHECK (json_valid(record_json))
) STRICT;
