CREATE TABLE quota_capacity (
    bucket_key TEXT PRIMARY KEY NOT NULL REFERENCES quota_buckets(bucket_key),
    initial_amount TEXT NOT NULL,
    remaining TEXT NOT NULL,
    valid_until_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE quota_budgets (
    id TEXT PRIMARY KEY NOT NULL,
    parent TEXT REFERENCES quota_budgets(id),
    definition TEXT NOT NULL CHECK (json_valid(definition))
) STRICT;

CREATE TABLE quota_budget_limits (
    budget TEXT NOT NULL REFERENCES quota_budgets(id),
    bucket_key TEXT NOT NULL REFERENCES quota_buckets(bucket_key),
    remaining TEXT NOT NULL,
    PRIMARY KEY (budget, bucket_key)
) STRICT;

CREATE TABLE quota_holds (
    id TEXT PRIMARY KEY NOT NULL,
    project TEXT NOT NULL,
    attempt TEXT NOT NULL,
    round INTEGER NOT NULL CHECK (round >= 0),
    request TEXT NOT NULL CHECK (json_valid(request)),
    valid_until_ms INTEGER NOT NULL,
    dispatched INTEGER NOT NULL DEFAULT 0 CHECK (dispatched IN (0, 1)),
    UNIQUE (project, attempt, round)
) STRICT;
