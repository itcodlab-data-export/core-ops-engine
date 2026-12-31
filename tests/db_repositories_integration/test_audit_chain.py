"""Hash chain: valid passes, any change is found, no raw token is stored."""
import threading

import pytest

from core_os.tenant_guard import audit_verify
from core_os.tenant_guard.admin_audit_chain import AuditActor, AuditRejected, append_audit
from core_os.tenant_guard.audit_verify import verify_chain

from .conftest import ADMIN, RAW_TOKEN
from .flows import execute, scalar


def add(conns, n=1, tenant="tenant-a", **over):
    for i in range(n):
        fields = dict(action="CHANNEL_PAUSE", target_id="mail", reason=f"reason {i} é", payload={"i": i},
                      idempotency_key=over.pop("key", None) or f"{threading.get_ident()}-{i}") | over
        with conns.tenant(tenant) as conn:
            row = append_audit(conn, tenant, ADMIN, **fields)
    return row


def verify(conns, tenant="tenant-a", **kwargs):
    with conns.tenant(tenant) as conn:
        return verify_chain(conn, tenant, **kwargs)


def tamper(db, sql):
    execute(db, "ALTER TABLE admin_audit_log DISABLE TRIGGER USER")
    execute(db, sql)
    execute(db, "ALTER TABLE admin_audit_log ENABLE TRIGGER USER")


def test_valid_chain_across_batches(conns, monkeypatch):
    monkeypatch.setattr(audit_verify, "BATCH", 3)
    last = add(conns, 8)
    add(conns, 2, "tenant-b")
    report = verify(conns, expected_head=last.entry_hash)
    assert (report.ok, report.checked, report.head) == (True, 8, last.entry_hash)
    assert verify(conns, "tenant-b").checked == 2 and verify(conns, "tenant-c").ok


@pytest.mark.parametrize("change,seq,problem", [
    ("UPDATE admin_audit_log SET reason = overlay(reason placing 'X' from 1 for 1) WHERE seq = 3", 3, "ROW_CHANGED"),
    ("UPDATE admin_audit_log SET actor_role = 'OPERATOR' WHERE seq = 1", 1, "ROW_CHANGED"),
    ("UPDATE admin_audit_log SET created_at_utc = created_at_utc + interval '1 microsecond' WHERE seq = 2", 2, "ROW_CHANGED"),
    ("UPDATE admin_audit_log SET payload_hash = repeat('0', 64) WHERE seq = 5", 5, "ROW_CHANGED"),
    ("UPDATE admin_audit_log SET entry_hash = repeat('0', 64) WHERE seq = 4", 4, "ROW_CHANGED"),
    ("DELETE FROM admin_audit_log WHERE seq = 3", 3, "ROW_MISSING"),
    ("DELETE FROM admin_audit_log WHERE seq = 5", 5, "ROW_MISSING"),
    ("DELETE FROM admin_audit_log", 1, "ROW_MISSING")])
def test_any_tampering_is_found(conns, db, change, seq, problem):
    add(conns, 5)
    tamper(db, change)
    report = verify(conns)
    assert (report.ok, report.broken_seq, report.problem) == (False, seq, problem)


def test_removed_head_and_rolled_back_chain(conns, db):
    head = add(conns, 3).entry_hash
    tamper(db, "DELETE FROM admin_audit_log WHERE seq = 3")
    execute(db, "UPDATE admin_audit_heads SET last_seq = 2, last_hash = (SELECT entry_hash FROM admin_audit_log WHERE seq = 2)")
    assert verify(conns).ok  # consistent on its own: only an outside copy of the head shows it
    assert verify(conns, expected_head=head).problem == "HEAD_NOT_EXPECTED"
    execute(db, "DELETE FROM admin_audit_heads")
    assert verify(conns).problem == "HEAD_MISSING"


def test_rows_cannot_be_changed_even_by_the_owner(conns, db):
    add(conns)
    import psycopg
    for sql in ("UPDATE admin_audit_log SET reason = 'x'", "DELETE FROM admin_audit_log", "TRUNCATE admin_audit_log"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            execute(db, sql)


def test_no_raw_token_anywhere(conns, db):
    add(conns)
    stored = scalar(db, "SELECT row_to_json(a)::text FROM admin_audit_log a")
    assert RAW_TOKEN not in stored and "test-admin" not in stored and ADMIN.token_sha256_prefix in stored


@pytest.mark.parametrize("actor,over", [
    (AuditActor("ADMIN", RAW_TOKEN), {}), (AuditActor("ADMIN", ""), {}), (ADMIN, {"target_id": "person@mail.test"}),
    (ADMIN, {"reason": "for person@mail.test"}), (ADMIN, {"reason": "98765-43210 called"})])
def test_tokens_and_contact_data_are_refused(conns, db, actor, over):
    fields = dict(action="X", target_id="t", reason="r", idempotency_key="k", payload={}) | over
    with pytest.raises(AuditRejected), conns.tenant("tenant-a") as conn:
        append_audit(conn, "tenant-a", actor, **fields)
    assert scalar(db, "SELECT count(*) FROM admin_audit_log") == 0


def test_parallel_writers_keep_one_chain(conns):
    threads = [threading.Thread(target=add, args=(conns, 5)) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert (verify(conns).ok, verify(conns).checked) == (True, 25)
