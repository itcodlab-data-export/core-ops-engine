"""Service aggregator, reconcile guard, kill switch and worker adapters on real PostgreSQL."""
from __future__ import annotations

import types
from datetime import timedelta

import pytest

from core_os import inbound, shield
from core_os.control_bridge import ControlBridge, worker_adapters as w
from core_os.control_bridge.audit_store import Intent
from core_os.control_bridge.errors import BridgeError, Conflict, Expired, Forbidden, NotConnected, NotFound
from core_os.control_bridge.ports import BackupReading, EacReading
from core_os.db import Database
from core_os.eac import InMemoryEAC
from core_os.errors import EACUnavailable
from tests.helpers import seed_account

from .support import NOW, bridge, dispatch, one

ASK = Intent("RECONCILE_CONFIRM", "job-1", "control:admin", "ADMIN", "checked")


def test_nothing_wired_says_so_and_refuses():
    b = bridge()
    assert {v["connected"] for v in b.connections().values()} == {False}
    for call in (b.overview, b.gate_state, b.reconciliation, b.channels, b.ops, lambda: b.set_kill_switch(True, ASK)):
        with pytest.raises(NotConnected):
            call()
    assert b.push() is False


def test_a_dead_database_is_an_error_without_details():
    b = ControlBridge(Database("host=127.0.0.1 port=1 user=nobody dbname=none", connect_timeout=1))
    with pytest.raises(BridgeError) as exc:
        b.overview()
    assert str(exc.value) == "DATABASE_UNAVAILABLE" and exc.value.__cause__ is None


def test_core_works_while_external_ports_are_missing(db):
    seed_account(db)
    b = bridge(db)
    o = b.overview()
    assert (o["kill_switch"].engaged, o["neon_used_cu_hours"], o["eac"], o["watchdog"], o["kv_cache"]) == (False, None, None, None, "UNKNOWN")
    assert o["channels"] == {"active": 1, "paused": 0, "total": 1}
    assert [a.status for a in b.channels()["adapters"]] == ["UNKNOWN"] * 5
    assert [x.status for x in b.ops()["backups"]] == ["UNKNOWN"] * 3


def test_external_values_pass_through(db):
    b = bridge(db, eac_status=lambda: EacReading(5, 1.5), kv_status=lambda: "nonsense",
               backups=lambda: [BackupReading("BDB", "OK", NOW)])
    assert b.overview()["eac"] == EacReading(5, 1.5) and b.overview()["kv_cache"] == "UNKNOWN"
    assert [x.status for x in b.ops()["backups"]] == ["UNKNOWN", "OK", "UNKNOWN"]


def test_kill_switch_state_audit_and_push(db):
    eac = InMemoryEAC()
    b = bridge(db, sync_push=w.sync_push_port(db, eac))
    row = b.set_kill_switch(True, Intent("KILL_SWITCH_ON", "global", "control:admin", "ADMIN", "drill"))
    assert b.overview()["kill_switch"].engaged is True and eac.state.kill_switch is False
    assert b.push() is True and eac.state.kill_switch is True
    saved = one(db, "SELECT value_json FROM branch_memories WHERE mem_key = %s", row.audit_id)["value_json"]
    assert (saved["action"], saved["reason"]) == ("KILL_SWITCH_ON", "drill")
    b.set_kill_switch(False, ASK)
    assert b.overview()["kill_switch"].engaged is False and b.push() is True and eac.state.kill_switch is False


def test_kill_switch_change_and_audit_are_one_transaction(db):
    class Broken:
        def record(self, conn, intent):
            raise RuntimeError("no audit")
    b = ControlBridge(db, audit=Broken())
    with pytest.raises(RuntimeError):
        b.set_kill_switch(True, ASK)
    assert one(db, "SELECT count(*) AS n FROM transactional_outbox")["n"] == 0


def test_push_reports_failure_and_stuck_events(db):
    eac = types.SimpleNamespace(sync=lambda p: (_ for _ in ()).throw(EACUnavailable("down")))
    b = bridge(db, sync_push=w.sync_push_port(db, eac))
    b.set_kill_switch(True, ASK)
    assert b.push() is False
    with db.session() as conn:
        conn.execute("UPDATE transactional_outbox SET status = 'DLQ'")
    assert w.sync_push_port(db, InMemoryEAC())() is False


def test_unreadable_kill_switch_value_is_unknown(db):
    with db.session() as conn:
        conn.execute("INSERT INTO transactional_outbox (event_id, topic, payload_json) VALUES ('x','eac.kill_switch','{\"on\": \"yes\"}')")
    assert bridge(db).overview()["kill_switch"].engaged is None


def test_a_channel_is_paused_only_when_every_branch_is_frozen(db):
    seed_account(db, "a1", "mail-b1")
    seed_account(db, "a2", "mail-b2")
    with db.session() as conn:
        shield.freeze_branch(conn, "mail-b1", "mail", "CONTRACT")
    b = bridge(db)
    row = b.gate_state()["channels"][0]
    assert (row["paused"], row["reason"]) == (False, "FROZEN mail-b1:CONTRACT") and b.overview()["channels"]["active"] == 1
    with db.session() as conn:
        shield.freeze_branch(conn, "mail-b2", "mail", "CANARY")
    assert b.gate_state()["channels"][0]["paused"] is True and b.overview()["channels"]["active"] == 0


# ---------------- reconcile guard ----------------
@pytest.mark.parametrize("answer,action,code", [
    ("SENT", "SAFE_ABORT", "PROVIDER_CHECK_DISAGREES"), ("NOT_SENT", "CONFIRM", "PROVIDER_CHECK_DISAGREES"),
    ("UNKNOWN", "CONFIRM", "PROVIDER_CHECK_REQUIRED"), ("UNKNOWN", "SAFE_ABORT", "PROVIDER_CHECK_REQUIRED"),
    ("sent", "CONFIRM", "PROVIDER_CHECK_REQUIRED"), (True, "CONFIRM", "PROVIDER_CHECK_REQUIRED")])
def test_a_mismatch_changes_nothing(db, answer, action, code):
    key = dispatch(db, 1, TimeoutError())
    before = one(db, "SELECT (SELECT count(*) FROM execution_ledger) AS l, (SELECT fencing_token FROM mbc_jobs) AS f")
    with pytest.raises(Conflict, match=code):
        bridge(db, provider_check=lambda j, k: answer).resolve("job-1", key, action, ASK)
    assert one(db, "SELECT (SELECT count(*) FROM execution_ledger) AS l, (SELECT fencing_token FROM mbc_jobs) AS f") == before
    assert one(db, "SELECT state FROM mbc_jobs")["state"] == "RECONCILIATION_REQUIRED"


@pytest.mark.parametrize("port", [None, lambda j, k: 1 / 0])
def test_no_provider_answer_blocks_both_ways(db, port):
    key = dispatch(db, 1, TimeoutError())
    for action in ("CONFIRM", "SAFE_ABORT"):
        with pytest.raises(Conflict, match="PROVIDER_CHECK_REQUIRED"):
            bridge(db, provider_check=port).resolve("job-1", key, action, ASK)


@pytest.mark.parametrize("answer,action,etype,state", [("SENT", "CONFIRM", "provider_sent", "CONFIRMED"),
                                                       ("NOT_SENT", "SAFE_ABORT", "provider_not_sent", "ABORTED")])
def test_settling_leaves_the_same_trace_as_the_inbound_loop(db, answer, action, etype, state):
    keys = {n: dispatch(db, n, TimeoutError()) for n in (1, 2)}
    done = bridge(db, provider_check=lambda j, k: answer).resolve("job-1", keys[1], action, ASK)
    assert (done.state, done.replayed, done.audit.target) == (state, False, "job-1")
    with db.session() as conn:
        inbound.InboundProcessor(db, b"k" * 32)._handle(conn, etype, "mail", {"job_id": "job-2"})

    def trace(n):
        with db.session() as conn:
            return (conn.execute("SELECT state, fencing_token FROM mbc_jobs WHERE job_id = %s", (f"job-{n}",)).fetchone(),
                    conn.execute("SELECT state FROM idempotency_keys WHERE job_id = %s", (f"job-{n}",)).fetchone(),
                    conn.execute("SELECT from_state, to_state, fencing_token FROM execution_ledger WHERE job_id = %s "
                                 "ORDER BY entry_id", (f"job-{n}",)).fetchall(),
                    sorted(r["kind"] for r in conn.execute("SELECT kind FROM account_events WHERE job_id = %s", (f"job-{n}",))))
    assert trace(1) == trace(2)


def test_replay_wrong_key_unknown_job_and_opposite_choice(db):
    key, other = dispatch(db, 1, TimeoutError()), "ik_" + "0" * 64
    b = bridge(db, provider_check=lambda j, k: "SENT")
    with pytest.raises(Conflict, match="IDEMPOTENCY_KEY_MISMATCH"):
        b.resolve("job-1", other, "CONFIRM", ASK)
    first = b.resolve("job-1", key, "CONFIRM", ASK)
    again = b.resolve("job-1", key, "CONFIRM", ASK)
    assert again.replayed and again.audit == first.audit
    assert one(db, "SELECT count(*) AS n FROM branch_memories")["n"] == 1
    with pytest.raises(Conflict, match="ALREADY_RESOLVED"):
        b.resolve("job-1", key, "SAFE_ABORT", ASK)
    with pytest.raises(NotFound):
        b.resolve("job-9", key, "CONFIRM", ASK)


def test_only_a_job_that_waits_for_reconciliation_can_be_settled(db):
    key = dispatch(db, 1)  # accepted by the provider
    with pytest.raises(Conflict, match="NOT_RECONCILABLE"):
        bridge(db, provider_check=lambda j, k: "SENT").resolve("job-1", key, "CONFIRM", ASK)


def test_queue_asks_the_provider_and_hides_nothing_unknown(db):
    dispatch(db, 1, TimeoutError())
    dispatch(db, 2, TimeoutError())
    data = bridge(db, provider_check=lambda j, k: {"job-1": "SENT"}[j]).reconciliation()
    assert [(q["job_id"], q["provider_check"]) for q in data["queue"]] == [("job-1", "SENT"), ("job-2", "UNKNOWN")]
    assert len(data["policy_decisions"]) == 4 and data["execution_ledger"][0]["to_state"] == "RECONCILIATION_REQUIRED"


# ---------------- worker adapters ----------------
class Gate:
    """The public surface of core_os.hitl.HitlGate that the adapter uses."""
    def __init__(self, error=None):
        ticket = types.SimpleNamespace(ticket_id="t-1", trigger=types.SimpleNamespace(value="CONSENT_CONFLICT"),
                                       state=types.SimpleNamespace(value="OPEN"), subject_ref="job-1", opened_at=0.0,
                                       deadline=900.0, reviewer=None)
        self.audit = types.SimpleNamespace(events=[types.SimpleNamespace(event=e, ticket_id="t-1") for e in ("OPENED", "STATE_CHANGED")])
        self.get, self.error, self.pending = lambda i, tenant_id=None: ticket, error, ()

    def sweep(self):
        return ()

    def pending_releases(self):
        return self.pending

    def _act(self, *a, **k):
        if self.error:
            raise type(self.error, (Exception,), {})("secret detail")
        return "token"
    begin_review = approve = abort = _act


def test_hitl_adapter_lists_and_acts():
    gate = Gate()
    port = w.HitlApprovals(gate, tenant_id="tenant-1")
    assert [(t.ticket_id, t.deadline - t.opened_at) for t in port.tickets()] == [("t-1", timedelta(minutes=15))]
    assert port.request_token("t-1", "control:admin") == "token" and port.abort("t-1", "control:admin", "why") is True
    gate.pending = ("t-1",)
    assert port.abort("t-1", "control:admin", "why") is False


@pytest.mark.parametrize("name,kind", [("UnknownTicketError", NotFound), ("InvalidReviewToken", Forbidden),
                                       ("TicketExpiredError", Expired), ("InvalidTransitionError", Conflict), ("OSError2", BridgeError)])
def test_hitl_errors_become_codes(name, kind):
    with pytest.raises(kind) as exc:
        w.HitlApprovals(Gate(name), tenant_id="tenant-1").approve("t-1", "x", "control:admin")
    assert "secret" not in str(exc.value)


def test_watchdog_validator_backup_and_deliverability_adapters(tmp_path):
    ns = types.SimpleNamespace
    breaker = ns(state="HEALTHY", reason=None)
    report = ns(at=100.0, results=[ns(name="GATEWAY_ALIVE", ok=True, latency_ms=1.0)])
    got = w.watchdog_port(breaker, lambda: report, monotonic=lambda: 130.0, clock=lambda: NOW)()
    assert got.heartbeat_at == NOW - timedelta(seconds=30)
    assert w.watchdog_port(breaker, lambda: None)().heartbeat_at is None

    frozen = type("ChannelContractFrozenError", (Exception,), {"reason": "policy.yaml:lane: missing; policy.yaml:x: unknown key"})

    def load(folder):
        raise frozen()
    assert w.channel_validator(load)(tmp_path) == ["policy.yaml:lane: missing", "policy.yaml:x: unknown key"]
    assert w.channel_validator(lambda f: None)(tmp_path) == []
    with pytest.raises(OSError):
        w.channel_validator(lambda f: (_ for _ in ()).throw(OSError()))(tmp_path)

    good = w.backup_reading("AMB", ns(ok=True, backup_id="20261231T010203Z-aabbccdd"), [(ns(passed=False), NOW)])
    assert (good.status, good.last_backup_at.hour, good.drills) == ("OK", 1, (("FAILED", NOW),))
    assert w.backup_reading("AMB", None).status == "UNKNOWN" and w.backup_reading("AMB", ns(ok=False, backup_id=None)).status == "FAILED"
    results = [ns(check_id="CD-01", title="SPF", passed="yes")]
    assert w.deliverability_port(lambda: (ns(results=results), NOW))()[0].passed is False
    assert w.deliverability_port(lambda: None)() is None
