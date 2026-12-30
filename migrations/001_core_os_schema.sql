-- core-ops-engine  migration 001  (execution core)
-- Forward-only, double-apply safe: every object uses IF NOT EXISTS / OR REPLACE.
-- No DROP, no TRUNCATE, no data deletes. Plaintext PII never stored (contact_hmac only).

CREATE TABLE IF NOT EXISTS schema_migrations (
    version     TEXT PRIMARY KEY,
    checksum    TEXT NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Layer 3: account pools (schema only in PR #1)
CREATE TABLE IF NOT EXISTS account_pools (
    account_id        TEXT PRIMARY KEY,
    branch            TEXT NOT NULL,
    platform          TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'INACTIVE'
                      CHECK (status IN ('ACTIVE','INACTIVE','COOLDOWN','SUSPENDED','RETIRED')),
    track             TEXT NOT NULL DEFAULT 'T1',
    carrier           TEXT,
    trust_score       INTEGER NOT NULL DEFAULT 0 CHECK (trust_score BETWEEN 0 AND 100),
    cooldown_until    TIMESTAMPTZ,
    lease_owner       TEXT,
    lease_expires_at  TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS account_pools_branch_status_idx ON account_pools (branch, status);

-- Layer 3: MBC DB-backed queue with BBC monotonic fencing
CREATE TABLE IF NOT EXISTS mbc_jobs (
    job_id               TEXT PRIMARY KEY,
    branch               TEXT NOT NULL,
    account_id           TEXT NOT NULL,
    prospect_key         TEXT NOT NULL,
    contact_hmac         TEXT NOT NULL,
    jurisdiction         TEXT NOT NULL DEFAULT 'UNKNOWN',
    platform             TEXT NOT NULL DEFAULT 'mail',
    channel              TEXT NOT NULL DEFAULT 'mail' CHECK (channel IN ('api','mail','browser')),
    action               TEXT NOT NULL DEFAULT 'send',
    state                TEXT NOT NULL DEFAULT 'QUEUED'
                         CHECK (state IN ('QUEUED','CLAIMED','AUTHORIZED','DISPATCHING','ACCEPTED','CONFIRMED',
                                          'UNKNOWN','RECONCILIATION_REQUIRED','HELD','DENIED','ABORTED')),
    fencing_token        BIGINT NOT NULL DEFAULT 0,
    lease_generation_id  UUID,
    lease_owner          TEXT,
    lease_expires_at     TIMESTAMPTZ,
    payload_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
    scheduled_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS mbc_jobs_claim_idx ON mbc_jobs (state, scheduled_at);
CREATE INDEX IF NOT EXISTS mbc_jobs_lease_idx ON mbc_jobs (lease_expires_at);

-- Layer 5: global suppression + monotonic version counter
CREATE TABLE IF NOT EXISTS suppression_version_counter (
    id       SMALLINT PRIMARY KEY CHECK (id = 1),
    version  BIGINT NOT NULL CHECK (version >= 0)
);
INSERT INTO suppression_version_counter (id, version) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS global_suppression (
    suppression_id       BIGSERIAL PRIMARY KEY,
    contact_hmac         TEXT NOT NULL UNIQUE,
    reason               TEXT NOT NULL,
    source               TEXT NOT NULL,
    suppression_version  BIGINT NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS prospect_locks (
    prospect_key      TEXT PRIMARY KEY,
    locked_by_branch  TEXT NOT NULL,
    locked_by_job_id  TEXT NOT NULL,
    fencing_token     BIGINT NOT NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS prospect_locks_expiry_idx ON prospect_locks (expires_at);

-- Immutable audit: policy decisions
CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id          BIGSERIAL PRIMARY KEY,
    job_id               TEXT NOT NULL,
    decision             TEXT NOT NULL CHECK (decision IN ('ALLOW','DENY','HOLD')),
    rule_triggered       TEXT NOT NULL,
    jurisdiction         TEXT NOT NULL,
    suppression_version  BIGINT,
    permit_id            UUID,
    decided_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS policy_decisions_job_idx ON policy_decisions (job_id);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key  TEXT PRIMARY KEY,
    job_id           TEXT NOT NULL,
    state            TEXT NOT NULL,
    provider_msg_id  TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Immutable execution state transitions
CREATE TABLE IF NOT EXISTS execution_ledger (
    entry_id         BIGSERIAL PRIMARY KEY,
    job_id           TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    from_state       TEXT NOT NULL,
    to_state         TEXT NOT NULL,
    fencing_token    BIGINT NOT NULL,
    reason           TEXT NOT NULL DEFAULT '',
    recorded_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((from_state, to_state) IN (
        ('NEW','PENDING'),
        ('PENDING','DISPATCHING'),
        ('DISPATCHING','ACCEPTED'),
        ('ACCEPTED','CONFIRMED'),
        ('DISPATCHING','UNKNOWN'),
        ('UNKNOWN','RECONCILIATION_REQUIRED'),
        ('RECONCILIATION_REQUIRED','CONFIRMED'),
        ('RECONCILIATION_REQUIRED','ABORTED')
    ))
);
CREATE INDEX IF NOT EXISTS execution_ledger_job_idx ON execution_ledger (job_id);

-- Layer 7: transactional outbox + inbox dedup
CREATE TABLE IF NOT EXISTS transactional_outbox (
    outbox_id     BIGSERIAL PRIMARY KEY,
    event_id      TEXT NOT NULL UNIQUE,
    topic         TEXT NOT NULL,
    payload_json  JSONB NOT NULL,
    status        TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','PROCESSED','DLQ')),
    retry_count   INTEGER NOT NULL DEFAULT 0,
    dlq_reason    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    processed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS transactional_outbox_pending_idx ON transactional_outbox (status, outbox_id);

CREATE TABLE IF NOT EXISTS inbox_deduplication (
    event_id      TEXT PRIMARY KEY,
    source        TEXT NOT NULL,
    event_ts      TIMESTAMPTZ NOT NULL,
    processed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- RAW intake: provenance only (DPDP); contact stored as HMAC, never plaintext
CREATE TABLE IF NOT EXISTS raw_leads_intake (
    intake_id           BIGSERIAL PRIMARY KEY,
    prospect_key        TEXT NOT NULL,
    contact_hmac        TEXT NOT NULL,
    jurisdiction        TEXT NOT NULL DEFAULT 'UNKNOWN',
    source_name         TEXT NOT NULL,
    source_url          TEXT,
    collected_at        TIMESTAMPTZ NOT NULL,
    lawful_basis        TEXT,
    notice_ref          TEXT,
    consent_ref         TEXT,
    eligibility_status  TEXT NOT NULL DEFAULT 'PENDING'
                        CHECK (eligibility_status IN ('PENDING','ELIGIBLE','INELIGIBLE')),
    provenance_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS raw_leads_intake_prospect_idx ON raw_leads_intake (prospect_key);

CREATE TABLE IF NOT EXISTS branch_memories (
    memory_id   BIGSERIAL PRIMARY KEY,
    branch      TEXT NOT NULL,
    mem_key     TEXT NOT NULL,
    value_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (branch, mem_key)
);

-- DEV M: PR / CI ledger
CREATE TABLE IF NOT EXISTS dev_memory_events (
    event_id      BIGSERIAL PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('PR','CI','MERGE','NOTE')),
    ref           TEXT NOT NULL,
    commit_sha    TEXT,
    status        TEXT NOT NULL,
    details_json  JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Append-only enforcement for audit tables
CREATE OR REPLACE FUNCTION core_os_forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'append-only table %: % is forbidden', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$;

CREATE OR REPLACE TRIGGER policy_decisions_append_only
    BEFORE UPDATE OR DELETE ON policy_decisions
    FOR EACH ROW EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER policy_decisions_no_truncate
    BEFORE TRUNCATE ON policy_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER execution_ledger_append_only
    BEFORE UPDATE OR DELETE ON execution_ledger
    FOR EACH ROW EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER execution_ledger_no_truncate
    BEFORE TRUNCATE ON execution_ledger
    FOR EACH STATEMENT EXECUTE FUNCTION core_os_forbid_mutation();
