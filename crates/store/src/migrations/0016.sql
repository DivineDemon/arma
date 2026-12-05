ALTER TABLE quota_settlements ADD COLUMN sequence INTEGER NOT NULL DEFAULT 0;
CREATE INDEX quota_settlement_sequence ON quota_settlements(sequence);

CREATE TABLE quota_provider_revisions (
    bucket_key TEXT NOT NULL REFERENCES quota_buckets(bucket_key),
    version INTEGER NOT NULL CHECK (version > 0),
    snapshot TEXT NOT NULL CHECK (json_valid(snapshot)),
    PRIMARY KEY (bucket_key, version)
) STRICT;
