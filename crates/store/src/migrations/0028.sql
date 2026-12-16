-- Nested team and swarm envelopes. The account row is the shared root.
-- Direct children debit the provider pool; deeper children spend the parent
-- remainder that was already charged to that pool.
CREATE TABLE orchestration_envelopes (
    id TEXT PRIMARY KEY NOT NULL,
    parent TEXT REFERENCES orchestration_envelopes(id),
    kind TEXT NOT NULL CHECK (kind IN ('account', 'team', 'swarm')),
    tokens_free TEXT NOT NULL,
    spend_free TEXT NOT NULL,
    attempts_free TEXT NOT NULL,
    time_ms TEXT NOT NULL,
    held_tokens TEXT NOT NULL,
    held_spend TEXT NOT NULL,
    held_attempts TEXT NOT NULL,
    recursion_free TEXT NOT NULL,
    recursion_cap TEXT NOT NULL,
    depth INTEGER NOT NULL CHECK (depth >= 0),
    members TEXT NOT NULL,
    max_depth TEXT NOT NULL,
    max_members TEXT NOT NULL,
    admission TEXT NOT NULL CHECK (admission IN ('ordinary', 'privileged')),
    token_bucket TEXT REFERENCES quota_buckets(bucket_key),
    spend_bucket TEXT REFERENCES quota_buckets(bucket_key),
    route_json TEXT CHECK (route_json IS NULL OR json_valid(route_json)),
    request_json TEXT NOT NULL CHECK (json_valid(request_json)),
    CHECK ((kind = 'account') = (parent IS NULL)),
    CHECK (kind != 'account' OR token_bucket IS NOT NULL),
    CHECK (kind != 'account' OR spend_bucket IS NOT NULL),
    CHECK (kind = 'account' OR route_json IS NOT NULL)
) STRICT;

CREATE INDEX orchestration_envelopes_parent ON orchestration_envelopes(parent);
