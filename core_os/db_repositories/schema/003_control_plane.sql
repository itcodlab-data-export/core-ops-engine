-- itcodlab-core-os  proposed migration 003: control plane tables
-- Lives here until Master Shift copies it into migrations/. Forward-only, double-apply safe.
-- No contact data: refs, HMACs and digests only.

-- Which tenant owns a branch. Every job and account belongs to a tenant through its branch.
CREATE TABLE IF NOT EXISTS tenant_branches (
    branch      TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tenant_branches_tenant_idx ON tenant_branches (tenant_id);

-- One switch for the whole system. No row = never set = shown as UNKNOWN.
CREATE TABLE IF NOT EXISTS control_kill_switch (
    id          SMALLINT PRIMARY KEY CHECK (id = 1),
    engaged     BOOLEAN NOT NULL,
    version     BIGINT NOT NULL DEFAULT 1,
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS control_channel_state (
    tenant_id  TEXT NOT NULL,
    channel    TEXT NOT NULL,
    paused     BOOLEAN NOT NULL,
    reason     TEXT NOT NULL,
    version    BIGINT NOT NULL DEFAULT 1,
    since      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, channel)
);

-- Answers of the provider sent check. Append-only evidence; operators can read it, never write it.
CREATE TABLE IF NOT EXISTS control_provider_checks (
    check_id         BIGSERIAL PRIMARY KEY,
    job_id           TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    result           TEXT NOT NULL CHECK (result IN ('SENT','NOT_SENT','UNKNOWN')),
    checked_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS control_provider_checks_job_idx ON control_provider_checks (job_id, check_id);

CREATE TABLE IF NOT EXISTS control_approval_tickets (
    ticket_id         TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL,
    trigger_name      TEXT NOT NULL CHECK (trigger_name IN (
                          'MANUAL_AUTH_RECONSENT','TWO_FACTOR_OWNER_VERIFY','COMPLIANCE_REVIEW_HOLD',
                          'UNKNOWN_SEND_RECONCILIATION','CONSENT_CONFLICT','ACCOUNT_OWNERSHIP_MISMATCH',
                          'REPEATED_SECURITY_FAILURES')),
    state             TEXT NOT NULL DEFAULT 'OPEN'
                      CHECK (state IN ('OPEN','IN_REVIEW','APPROVED','ABORTED','EXPIRED_AUTO_ABORT')),
    subject_ref       TEXT NOT NULL,
    action_key        TEXT NOT NULL,
    reviewer          TEXT,
    token_digest      TEXT,
    token_expires_at  TIMESTAMPTZ,
    opened_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    deadline          TIMESTAMPTZ NOT NULL,
    closed_at         TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS control_approval_tickets_live_idx
    ON control_approval_tickets (tenant_id, action_key) WHERE state IN ('OPEN','IN_REVIEW');

CREATE TABLE IF NOT EXISTS control_onboarding_requests (
    onboarding_id  TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL,
    channel        TEXT NOT NULL,
    account_ref    TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'PENDING_OWNER_AUTH'
                   CHECK (status IN ('PENDING_OWNER_AUTH','IN_PROGRESS','COMPLETED','REJECTED')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS control_onboarding_open_idx
    ON control_onboarding_requests (tenant_id, channel, account_ref)
    WHERE status IN ('PENDING_OWNER_AUTH','IN_PROGRESS');

-- Latest measurements written by system jobs. Old or missing = shown as unknown.
CREATE TABLE IF NOT EXISTS control_system_readings (
    reading      TEXT PRIMARY KEY CHECK (reading IN ('NEON','EAC','GATEWAY','KV')),
    value_json   JSONB NOT NULL,
    observed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS control_adapter_health (
    adapter     TEXT PRIMARY KEY,
    status      TEXT NOT NULL CHECK (status IN ('HEALTHY','DEGRADED','DOWN','UNKNOWN')),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS control_deliverability_results (
    tenant_id   TEXT NOT NULL,
    check_id    TEXT NOT NULL CHECK (check_id ~ '^CD-(0[1-9]|10)$'),
    name        TEXT,
    status      TEXT NOT NULL CHECK (status IN ('PASS','FAIL','UNKNOWN')),
    checked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, check_id)
);
CREATE TABLE IF NOT EXISTS control_backup_runs (
    run_id        BIGSERIAL PRIMARY KEY,
    system        TEXT NOT NULL CHECK (system IN ('AMB','BDB','HBC')),
    kind          TEXT NOT NULL CHECK (kind IN ('BACKUP','DRILL')),
    status        TEXT NOT NULL CHECK (status IN ('OK','FAILED','UNKNOWN')),
    performed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS control_backup_runs_idx ON control_backup_runs (system, kind, run_id);

-- Hash-chained admin audit, one chain per tenant.
CREATE TABLE IF NOT EXISTS admin_audit_log (
    tenant_id                  TEXT NOT NULL,
    seq                        BIGINT NOT NULL CHECK (seq > 0),
    actor_role                 TEXT NOT NULL CHECK (actor_role IN ('ADMIN','OPERATOR')),
    actor_token_sha256_prefix  TEXT NOT NULL CHECK (actor_token_sha256_prefix ~ '^[0-9a-f]{12}$'),
    action                     TEXT NOT NULL,
    target_id                  TEXT NOT NULL,
    reason                     TEXT NOT NULL,
    idempotency_key            TEXT NOT NULL,
    payload_hash               TEXT NOT NULL,
    prev_hash                  TEXT NOT NULL,
    entry_hash                 TEXT NOT NULL,
    created_at_utc             TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, seq),
    UNIQUE (tenant_id, action, idempotency_key)
);
CREATE TABLE IF NOT EXISTS admin_audit_heads (
    tenant_id   TEXT PRIMARY KEY,
    last_seq    BIGINT NOT NULL,
    last_hash   TEXT NOT NULL
);
