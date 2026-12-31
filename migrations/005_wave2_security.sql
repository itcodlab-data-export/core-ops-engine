-- migration 005: Master Shift wave 2 security closure. Forward-only, double-apply safe. No contact data.

-- One job holds one idempotency key: a sent job forced back to QUEUED with another payload cannot be sent again.
CREATE UNIQUE INDEX IF NOT EXISTS idempotency_keys_job_id_uq ON idempotency_keys (job_id);

-- Failed control-API logins, counted per (tenant, operator fingerprint) and per trusted peer.
-- bucket_key is an HMAC-SHA256 hex digest: no token, no address is stored.
CREATE TABLE IF NOT EXISTS auth_lockout_buckets (
    bucket_kind        TEXT NOT NULL CHECK (bucket_kind IN ('operator', 'peer')),
    tenant_id          TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    bucket_key         TEXT NOT NULL CHECK (bucket_key ~ '^[0-9a-f]{64}$'),
    window_started_at  TIMESTAMPTZ NOT NULL,
    failures           INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    locked_until       TIMESTAMPTZ,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (bucket_kind, tenant_id, bucket_key)
);
CREATE INDEX IF NOT EXISTS auth_lockout_buckets_locked_idx ON auth_lockout_buckets (locked_until);

-- Last reading of each live signal. A reader treats a missing row as UNKNOWN and an old one as STALE.
CREATE TABLE IF NOT EXISTS telemetry_signals (
    signal         TEXT PRIMARY KEY CHECK (signal IN ('neon_cu', 'backup_drive', 'backup_r2', 'watchdog')),
    status         TEXT NOT NULL CHECK (status IN ('OK', 'WARN', 'FAIL', 'NOT_CONNECTED')),
    value_numeric  NUMERIC CHECK (value_numeric IS NULL OR value_numeric >= 0),
    detail         TEXT CHECK (detail IS NULL OR (length(detail) <= 200 AND detail !~ '[[:cntrl:]]')),
    observed_at    TIMESTAMPTZ NOT NULL,
    ttl_seconds    INTEGER NOT NULL CHECK (ttl_seconds BETWEEN 60 AND 604800),
    written_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
