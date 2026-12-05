CREATE TABLE quota_buckets (
    bucket_key TEXT PRIMARY KEY NOT NULL CHECK (json_valid(bucket_key)),
    definition TEXT NOT NULL CHECK (json_valid(definition))
) STRICT;
