CREATE TABLE quota_rate_policies (
    bucket_key TEXT PRIMARY KEY NOT NULL REFERENCES quota_buckets(bucket_key),
    max_in_flight INTEGER NOT NULL CHECK (max_in_flight > 0),
    max_starts INTEGER NOT NULL CHECK (max_starts > 0),
    window_ms INTEGER NOT NULL CHECK (window_ms > 0),
    initial_backoff_ms INTEGER NOT NULL CHECK (initial_backoff_ms > 0),
    max_backoff_ms INTEGER NOT NULL CHECK (max_backoff_ms >= initial_backoff_ms),
    multiplier INTEGER NOT NULL CHECK (multiplier >= 2),
    max_jitter_ms INTEGER NOT NULL CHECK (max_jitter_ms >= 0)
) STRICT;

CREATE TABLE quota_rate_schedules (
    bucket_key TEXT PRIMARY KEY NOT NULL REFERENCES quota_buckets(bucket_key),
    backoff_attempt INTEGER NOT NULL DEFAULT 0 CHECK (backoff_attempt >= 0),
    not_before_ms INTEGER,
    generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0)
) STRICT;
