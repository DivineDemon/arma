-- Earlier rows have no trustworthy observation time.
ALTER TABLE quota_holds ADD COLUMN dispatched_at_ms INTEGER;
ALTER TABLE quota_holds ADD COLUMN succeeded_at_ms INTEGER;
ALTER TABLE quota_settlements ADD COLUMN recorded_at_ms INTEGER;
CREATE TABLE quota_throttles (
    reservation_id TEXT NOT NULL REFERENCES quota_holds(id),
    bucket_key TEXT NOT NULL REFERENCES quota_buckets(bucket_key),
    observed_at_ms INTEGER NOT NULL,
    PRIMARY KEY (bucket_key, reservation_id)
) STRICT;
CREATE INDEX quota_throttles_by_time ON quota_throttles(bucket_key, observed_at_ms);
