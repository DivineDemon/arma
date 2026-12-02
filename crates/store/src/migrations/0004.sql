CREATE TABLE provider_accounts (
    account_id TEXT PRIMARY KEY NOT NULL,
    provider_id TEXT NOT NULL,
    account_json TEXT NOT NULL CHECK (json_valid(account_json)),
    UNIQUE (account_id, provider_id)
) STRICT;

CREATE TABLE models (
    account_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    descriptor_json TEXT NOT NULL CHECK (json_valid(descriptor_json)),
    PRIMARY KEY (account_id, model_id),
    FOREIGN KEY (account_id, provider_id) REFERENCES provider_accounts(account_id, provider_id)
) STRICT;

CREATE TABLE usage_observations (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES journal_events(event_id),
    account_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    model_id TEXT NOT NULL,
    evidence_json TEXT NOT NULL CHECK (json_valid(evidence_json)),
    FOREIGN KEY (account_id, provider_id) REFERENCES provider_accounts(account_id, provider_id)
) STRICT;
CREATE INDEX usage_by_account ON usage_observations(account_id);

CREATE TABLE quota_observations (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES journal_events(event_id),
    account_id TEXT NOT NULL REFERENCES provider_accounts(account_id),
    bucket TEXT NOT NULL,
    evidence_json TEXT NOT NULL CHECK (json_valid(evidence_json))
) STRICT;
CREATE INDEX quota_by_account ON quota_observations(account_id, bucket);

CREATE TABLE reservations (
    reservation_id TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES provider_accounts(account_id),
    bucket TEXT NOT NULL,
    reservation_json TEXT NOT NULL CHECK (json_valid(reservation_json))
) STRICT;
CREATE INDEX reservations_by_account ON reservations(account_id, bucket);

CREATE TABLE catalog_snapshots (
    event_id TEXT PRIMARY KEY NOT NULL REFERENCES journal_events(event_id),
    account_id TEXT NOT NULL,
    provider_id TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    snapshot_json TEXT NOT NULL CHECK (json_valid(snapshot_json)),
    FOREIGN KEY (account_id, provider_id) REFERENCES provider_accounts(account_id, provider_id)
) STRICT;
CREATE INDEX catalogs_by_account ON catalog_snapshots(account_id, observed_at_ms);
