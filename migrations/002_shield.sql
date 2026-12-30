-- core-ops-engine  migration 002  (shield pipeline)
-- Forward-only, double-apply safe. No PII: contacts are HMACs.

-- One row per sending account. No row = the shield BLOCKs the account.
CREATE TABLE IF NOT EXISTS account_shield_state (
    account_id          TEXT PRIMARY KEY REFERENCES account_pools (account_id),
    warmup_started_at   TIMESTAMPTZ,
    session_status      TEXT NOT NULL DEFAULT 'UNKNOWN'
                        CHECK (session_status IN ('UNKNOWN','VALID','EXPIRED','REVOKED')),
    session_checked_at  TIMESTAMPTZ,
    security_hold       BOOLEAN NOT NULL DEFAULT TRUE,
    is_canary           BOOLEAN NOT NULL DEFAULT FALSE,
    parent_account_id   TEXT,
    own_contact_hmac    TEXT,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append-only outcome history. Caps, strikes, freezes and backoff are computed from it.
CREATE TABLE IF NOT EXISTS account_events (
    event_id     BIGSERIAL PRIMARY KEY,
    account_id   TEXT NOT NULL,
    branch       TEXT NOT NULL,
    platform     TEXT NOT NULL,
    job_id       TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('ATTEMPT','ACCEPTED','UNKNOWN','CHALLENGE','CONTRACT_CHANGED',
                                               'SOFT_WARNING','DELIVERED','REPLIED','REJECTED')),
    latency_ms   INTEGER CHECK (latency_ms >= 0),
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (job_id, kind)
);
CREATE INDEX IF NOT EXISTS account_events_account_idx ON account_events (account_id, kind, occurred_at);
CREATE INDEX IF NOT EXISTS account_events_branch_idx ON account_events (branch, platform, kind, occurred_at);

CREATE TABLE IF NOT EXISTS branch_freezes (
    freeze_id   BIGSERIAL PRIMARY KEY,
    branch      TEXT NOT NULL,
    platform    TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('CANARY','CONTRACT')),
    frozen_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    cleared_at  TIMESTAMPTZ,
    cleared_by  TEXT,
    CHECK ((cleared_at IS NULL) = (cleared_by IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS branch_freezes_open_idx
    ON branch_freezes (branch, platform, kind) WHERE cleared_at IS NULL;

-- Rollout wave per branch + platform. No row = BLOCK.
CREATE TABLE IF NOT EXISTS branch_waves (
    branch           TEXT NOT NULL,
    platform         TEXT NOT NULL,
    wave             INTEGER NOT NULL DEFAULT 2 CHECK (wave IN (2, 5, 15, 50)),
    wave_started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (branch, platform)
);

-- Append-only audit: one row per shield run
CREATE TABLE IF NOT EXISTS shield_evaluations (
    evaluation_id  BIGSERIAL PRIMARY KEY,
    job_id         TEXT NOT NULL,
    stage          TEXT NOT NULL CHECK (stage IN ('AUTHORIZE','DISPATCH')),
    verdict        TEXT NOT NULL CHECK (verdict IN ('PASS','BLOCK')),
    blocked_json   JSONB NOT NULL DEFAULT '{}'::jsonb,
    evaluated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS shield_evaluations_job_idx ON shield_evaluations (job_id);

CREATE OR REPLACE TRIGGER account_events_append_only
    BEFORE UPDATE OR DELETE ON account_events
    FOR EACH ROW EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER account_events_no_truncate
    BEFORE TRUNCATE ON account_events
    FOR EACH STATEMENT EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER shield_evaluations_append_only
    BEFORE UPDATE OR DELETE ON shield_evaluations
    FOR EACH ROW EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER shield_evaluations_no_truncate
    BEFORE TRUNCATE ON shield_evaluations
    FOR EACH STATEMENT EXECUTE FUNCTION core_os_forbid_mutation();
