CREATE TABLE quota_settlements (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES quota_holds(id),
    settlement TEXT NOT NULL CHECK (json_valid(settlement))
) STRICT;
