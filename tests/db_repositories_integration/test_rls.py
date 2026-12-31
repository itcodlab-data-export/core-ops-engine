"""Tenant isolation, proven on the database itself."""
import psycopg
import pytest

from core_os.db_repositories import errors as e
from core_os.db_repositories.control_read_repo import ControlReadRepo
from core_os.tenant_guard.rls_context import MissingTenantContextError, TenantLeakError, tenant_transaction

from .conftest import ADMIN, OPERATOR
from .flows import execute, scalar, unknown_send

BAD = [None, "", " ", "A", "Tenant-A", "a b", "a;b", "x" * 64, "tenant-a'--", 7, "tenant-a\n"]


@pytest.fixture()
def both(db, eac, a, b, system):
    """One unknown send, ticket and paused channel per tenant."""
    jobs = {"a": unknown_send(db, eac, 1), "b": unknown_send(db, eac, 2, "mail-b2", "acct-2")}
    for t in ("a", "b"):
        system.open_ticket(f"tenant-{t}", "CONSENT_CONFLICT", jobs[t][0], f"act-{t}")
        system.record_deliverability(f"tenant-{t}", "CD-01", "SPF", True)
        system.record_provider_check(*jobs[t], "SENT")
    a.write.pause_or_resume_channel("mail", True, OPERATOR, "only tenant a")
    return jobs


@pytest.mark.parametrize("tenant", BAD)
def test_missing_or_invalid_tenant_never_opens_a_connection(conns, tenant, monkeypatch):
    monkeypatch.setattr(conns, "_open", lambda: pytest.fail("connected without a tenant"))
    with pytest.raises(MissingTenantContextError), conns.tenant(tenant):
        pass
    with pytest.raises(MissingTenantContextError):
        ControlReadRepo(conns, tenant).overview()


@pytest.mark.parametrize("table", [
    "tenant_branches", "mbc_jobs", "account_pools", "branch_waves", "account_events", "policy_decisions",
    "execution_ledger", "idempotency_keys", "account_shield_state", "control_provider_checks", "control_channel_state",
    "control_approval_tickets", "control_deliverability_results", "admin_audit_log", "admin_audit_heads"])
def test_every_tenant_table_shows_own_rows_only(conns, both, db, table):
    seen = {}
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        with conns.tenant(tenant) as conn:
            seen[tenant] = conn.execute(psycopg.sql.SQL("SELECT count(*) AS n FROM {}").format(
                psycopg.sql.Identifier(table))).fetchone()["n"]
    total = scalar(db, f"SELECT count(*) FROM {table}")
    assert seen["tenant-a"] > 0 and seen["tenant-c"] == 0
    assert seen["tenant-a"] + seen["tenant-b"] == total


def test_role_without_tenant_sees_nothing(conns, both):
    with conns.session() as conn:
        conn.execute("SET LOCAL ROLE core_os_control")
        for table in ("mbc_jobs", "admin_audit_log", "control_approval_tickets", "execution_ledger"):
            assert conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()["n"] == 0


def test_read_screens_never_mix_tenants(a, b, both):
    assert [q["job_id"] for q in a.read.reconciliation()["queue"]] == [both["a"][0]]
    assert [q["job_id"] for q in b.read.reconciliation()["queue"]] == [both["b"][0]]
    assert [t["subject_ref"] for t in b.read.approvals()] == [both["b"][0]]
    assert [c["account_ref"] for c in b.read.channels()["channels"]] == ["acct-2"]
    assert a.read.gates()["channels"][0]["paused"] is True and b.read.gates()["channels"][0]["paused"] is False


def test_other_tenants_rows_cannot_be_changed(a, b, both, db):
    ticket = scalar(db, "SELECT ticket_id FROM control_approval_tickets WHERE tenant_id = 'tenant-b'")
    with pytest.raises(e.NotFoundError, match="JOB_NOT_FOUND"):
        a.write.resolve_reconciliation(both["b"][0], "CONFIRM", both["b"][1], ADMIN, "not mine")
    with pytest.raises(e.NotFoundError, match="TICKET_NOT_FOUND"):
        a.write.record_approval_action(ticket, "ABORT_RELEASE_LOCKS", ADMIN, "not mine")
    assert a.write.provider_check(*both["b"]) == "UNKNOWN"
    assert scalar(db, "SELECT state FROM mbc_jobs WHERE job_id = %s", both["b"][0]) == "RECONCILIATION_REQUIRED"
    assert scalar(db, "SELECT state FROM control_approval_tickets WHERE ticket_id = %s", ticket) == "OPEN"


def test_raw_sql_across_tenants_is_blocked(conns, both):
    with conns.tenant("tenant-a") as conn:
        assert conn.execute("UPDATE mbc_jobs SET state = 'ABORTED' WHERE branch = 'mail-b2'").rowcount == 0
        assert conn.execute("UPDATE control_channel_state SET paused = TRUE WHERE tenant_id = 'tenant-b'").rowcount == 0
    for sql in ("INSERT INTO control_channel_state (tenant_id, channel, paused, reason) VALUES ('tenant-b','mail',TRUE,'x')",
                "INSERT INTO account_events (account_id, branch, platform, job_id, kind) "
                "VALUES ('acct-2','mail-b2','mail','j','REJECTED')"):
        with pytest.raises(e.RepositoryUnavailableError, match="InsufficientPrivilege"), conns.tenant("tenant-a") as conn:
            conn.execute(sql)


@pytest.mark.parametrize("sql", [
    "SELECT contact_hmac FROM global_suppression", "SELECT payload_json FROM transactional_outbox",
    "INSERT INTO control_provider_checks (job_id, idempotency_key, result) VALUES ('job-1','k','SENT')",
    "INSERT INTO tenant_branches (branch, tenant_id) VALUES ('mail-b7','tenant-a')",
    "UPDATE admin_audit_log SET reason = 'x'", "UPDATE mbc_jobs SET branch = 'mail-b2'", "DELETE FROM mbc_jobs",
    "UPDATE suppression_version_counter SET version = 0", "ALTER TABLE mbc_jobs DISABLE ROW LEVEL SECURITY"])
def test_control_role_privileges_are_minimal(conns, both, sql):
    with pytest.raises(e.RepositoryUnavailableError, match="InsufficientPrivilege"), conns.tenant("tenant-a") as conn:
        conn.execute(sql)


def test_one_reused_connection_never_leaks_a_tenant(db, both):
    with psycopg.connect(db._dsn, autocommit=True) as conn:
        for tenant, job in (("tenant-a", both["a"][0]), ("tenant-b", both["b"][0]), ("tenant-a", both["a"][0])):
            with tenant_transaction(conn, tenant):
                assert conn.execute("SELECT job_id FROM mbc_jobs").fetchall() == [(job,)]
            assert conn.execute("SELECT current_user = session_user, "
                                "COALESCE(current_setting('app.current_tenant_id', TRUE), '')").fetchone() == (True, "")
        with pytest.raises(ZeroDivisionError), tenant_transaction(conn, "tenant-a"):
            raise ZeroDivisionError
        assert conn.execute("SELECT COALESCE(current_setting('app.current_tenant_id', TRUE), '')").fetchone() == ("",)


def test_session_level_leak_closes_the_connection(db, conns):
    conn = psycopg.connect(db._dsn, autocommit=True)
    with pytest.raises(TenantLeakError), tenant_transaction(conn, "tenant-a"):
        conn.execute("SELECT set_config('app.current_tenant_id', 'tenant-b', FALSE)")
    assert conn.closed


def test_refuses_to_start_inside_a_transaction(db, conns):
    with psycopg.connect(db._dsn, autocommit=True) as conn, conn.transaction():
        with pytest.raises(TenantLeakError), tenant_transaction(conn, "tenant-a"):
            pass


def test_branch_cannot_move_to_another_tenant(system):
    system.assign_branch("mail-b1", "tenant-a")
    with pytest.raises(e.ConflictError, match="BRANCH_OWNED"):
        system.assign_branch("mail-b1", "tenant-b")


def test_engine_as_owner_is_not_limited(db, both):
    execute(db, "UPDATE mbc_jobs SET updated_at = now()")
    assert scalar(db, "SELECT count(*) FROM mbc_jobs") == 2
