CREATE TABLE provider_turns (
    idempotency_key TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT UNIQUE NOT NULL,
    reservation_id TEXT UNIQUE NOT NULL,
    work_unit_id TEXT NOT NULL,
    settled INTEGER NOT NULL CHECK (settled IN (0, 1)),
    checkpoint_json TEXT NOT NULL CHECK (json_valid(checkpoint_json))
) STRICT;
CREATE UNIQUE INDEX one_unsettled_turn_per_work_unit
ON provider_turns(work_unit_id) WHERE settled = 0;
