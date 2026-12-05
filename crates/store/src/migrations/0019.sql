CREATE TABLE quota_premium_reserves (
    bucket_key TEXT PRIMARY KEY NOT NULL REFERENCES quota_buckets(bucket_key),
    fraction_millionths INTEGER NOT NULL CHECK (fraction_millionths BETWEEN 0 AND 1000000),
    allow_ordinary INTEGER NOT NULL DEFAULT 0 CHECK (allow_ordinary IN (0, 1)),
    reserved_units TEXT NOT NULL
) STRICT;
