CREATE TABLE provider_smoke_claims (
    idempotency_key TEXT PRIMARY KEY NOT NULL,
    billing_provider TEXT NOT NULL,
    billing_account TEXT NOT NULL,
    claimed_at_ms INTEGER NOT NULL,
    verified_at_ms INTEGER CHECK (verified_at_ms >= claimed_at_ms)
) STRICT;

CREATE UNIQUE INDEX one_unverified_smoke_per_payer
ON provider_smoke_claims(billing_provider, billing_account) WHERE verified_at_ms IS NULL;
