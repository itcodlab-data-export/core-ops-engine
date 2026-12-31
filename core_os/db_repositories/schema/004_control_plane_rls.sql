-- itcodlab-core-os  proposed migration 004: control role, row-level security, append-only and pause locks
-- The control plane runs as core_os_control: not an owner, no BYPASSRLS, so every policy applies to it.
-- The engine keeps running as the table owner and is not affected by these policies.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'core_os_control') THEN
        BEGIN
            CREATE ROLE core_os_control NOLOGIN NOINHERIT;
        EXCEPTION WHEN duplicate_object OR unique_violation THEN
            NULL;  -- another session created it at the same moment
        END;
    END IF;
    EXECUTE format('GRANT core_os_control TO %I', current_user);  -- lets the owner SET ROLE; repeat is a no-op
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO core_os_control', current_schema());
END;
$$;

CREATE OR REPLACE FUNCTION core_os_current_tenant() RETURNS TEXT
LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('app.current_tenant_id', TRUE), '') $$;

-- Tenant tables compare tenant_id. Core tables go through their branch or their job.
DO $$
DECLARE
    own    CONSTANT TEXT := 'tenant_id = core_os_current_tenant()';
    branch CONSTANT TEXT := 'EXISTS (SELECT 1 FROM tenant_branches t WHERE t.branch = %I.%I '
                            'AND t.tenant_id = core_os_current_tenant())';
    job    CONSTANT TEXT := 'EXISTS (SELECT 1 FROM mbc_jobs j WHERE j.job_id = %I.job_id)';
    item   RECORD;
    rule   TEXT;
BEGIN
    FOR item IN SELECT * FROM (VALUES
        ('tenant_branches', 'own', ''), ('control_channel_state', 'own', ''),
        ('control_approval_tickets', 'own', ''), ('control_onboarding_requests', 'own', ''),
        ('control_deliverability_results', 'own', ''), ('admin_audit_log', 'own', ''),
        ('admin_audit_heads', 'own', ''),
        ('mbc_jobs', 'branch', 'branch'), ('account_pools', 'branch', 'branch'),
        ('branch_waves', 'branch', 'branch'), ('account_events', 'branch', 'branch'),
        ('prospect_locks', 'branch', 'locked_by_branch'),
        ('policy_decisions', 'job', ''), ('execution_ledger', 'job', ''), ('idempotency_keys', 'job', ''),
        ('control_provider_checks', 'job', '')
    ) AS v(tbl, kind, col) LOOP
        rule := CASE item.kind WHEN 'own' THEN own WHEN 'branch' THEN format(branch, item.tbl, item.col)
                               ELSE format(job, item.tbl) END;
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', item.tbl);
        IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = current_schema()
                        AND tablename = item.tbl AND policyname = 'control_tenant') THEN
            EXECUTE format('CREATE POLICY control_tenant ON %I FOR ALL TO core_os_control USING (%s) WITH CHECK (%s)',
                           item.tbl, rule, rule);
        END IF;
    END LOOP;
    ALTER TABLE account_shield_state ENABLE ROW LEVEL SECURITY;
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = current_schema()
                    AND tablename = 'account_shield_state' AND policyname = 'control_tenant') THEN
        CREATE POLICY control_tenant ON account_shield_state FOR SELECT TO core_os_control USING (
            EXISTS (SELECT 1 FROM account_pools a WHERE a.account_id = account_shield_state.account_id));
    END IF;
END;
$$;

-- Least privilege. System-wide tables show no tenant rows and no contact data.
GRANT SELECT ON tenant_branches, mbc_jobs, account_pools, branch_waves, account_events, prospect_locks,
    policy_decisions, execution_ledger, idempotency_keys, account_shield_state, control_provider_checks,
    control_kill_switch, control_channel_state, control_approval_tickets, control_onboarding_requests,
    control_deliverability_results, control_system_readings, control_adapter_health, control_backup_runs,
    admin_audit_log, admin_audit_heads, dev_memory_events, inbox_deduplication, suppression_version_counter
    TO core_os_control;
GRANT SELECT (suppression_id, suppression_version) ON global_suppression TO core_os_control;
GRANT SELECT (outbox_id, event_id, topic, status, created_at, processed_at) ON transactional_outbox TO core_os_control;
GRANT INSERT ON transactional_outbox, execution_ledger, account_events, control_kill_switch, control_channel_state,
    control_onboarding_requests, admin_audit_log, admin_audit_heads TO core_os_control;
GRANT UPDATE ON control_kill_switch, control_channel_state, admin_audit_heads TO core_os_control;
GRANT UPDATE (state, fencing_token, updated_at) ON mbc_jobs TO core_os_control;
GRANT UPDATE (state, updated_at) ON idempotency_keys TO core_os_control;
GRANT UPDATE (lease_owner, lease_expires_at, updated_at) ON account_pools TO core_os_control;
GRANT UPDATE (state, reviewer, token_digest, token_expires_at, closed_at) ON control_approval_tickets TO core_os_control;
GRANT DELETE ON prospect_locks TO core_os_control;
GRANT USAGE ON SEQUENCE transactional_outbox_outbox_id_seq, execution_ledger_entry_id_seq,
    account_events_event_id_seq TO core_os_control;

CREATE OR REPLACE TRIGGER admin_audit_log_append_only BEFORE UPDATE OR DELETE ON admin_audit_log
    FOR EACH ROW EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER admin_audit_log_no_truncate BEFORE TRUNCATE ON admin_audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER control_provider_checks_append_only BEFORE UPDATE OR DELETE ON control_provider_checks
    FOR EACH ROW EXECUTE FUNCTION core_os_forbid_mutation();
CREATE OR REPLACE TRIGGER control_provider_checks_no_truncate BEFORE TRUNCATE ON control_provider_checks
    FOR EACH STATEMENT EXECUTE FUNCTION core_os_forbid_mutation();

-- A pause must stop sends, not just be displayed: no job of a paused channel can be authorized or
-- dispatched. UPE sees a database error and HOLDs. FOR SHARE makes a pause wait for a running gate.
CREATE OR REPLACE FUNCTION core_os_block_paused_channel() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    is_paused BOOLEAN;
BEGIN
    SELECT s.paused INTO is_paused FROM control_channel_state s
      JOIN tenant_branches t ON t.tenant_id = s.tenant_id
     WHERE t.branch = NEW.branch AND s.channel = NEW.platform FOR SHARE OF s;
    IF is_paused THEN
        RAISE EXCEPTION 'channel paused: % refused', NEW.state USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    RETURN NEW;
END;
$$;
CREATE OR REPLACE TRIGGER mbc_jobs_paused_channel BEFORE UPDATE OF state ON mbc_jobs
    FOR EACH ROW WHEN (NEW.state IN ('AUTHORIZED','DISPATCHING') AND NEW.state IS DISTINCT FROM OLD.state)
    EXECUTE FUNCTION core_os_block_paused_channel();
