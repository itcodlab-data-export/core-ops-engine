"""Gate 1, isolation and ceilings: tenants under 32 workers, send caps, compute budget."""
from __future__ import annotations

import math
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

import pytest

from core_os import cu_guard, mbc, safety_guard, shield
from core_os.db_repositories.errors import NotFoundError
from core_os.hitl import AuditLog, HitlGate, HitlTrigger, ReviewTokenIssuer
from core_os.hitl.errors import UnknownTicketError
from core_os.tenant_guard.rls_context import MissingTenantContextError
from core_os.telemetry import cu_budget_guard
from tests import helpers
from tests.db_repositories_integration.conftest import ADMIN, OPERATOR

from .support import WORKERS

NAN, INF = float("nan"), float("inf")
WRONG = ["", " ", "\x00", "tenant-a\x00", "tenant-a ", "tenant-a\n", "TENANT-A", "tenant-b", "tenant-a' OR '1'='1", 0, False, []]


@pytest.fixture()
def hitl():
    gate = HitlGate(ReviewTokenIssuer(b"p2-review-key-" + b"k" * 32), audit=AuditLog())
    ticket = gate.open(HitlTrigger.CONSENT_CONFLICT, tenant_id="tenant-a", subject_ref="subj-1", action_key="act-1",
                       release_locks=lambda _t: None)
    return gate, ticket.ticket_id


def _calls(gate, ticket, tenant):
    return [lambda: gate.get(ticket, tenant_id=tenant), lambda: gate.begin_review(ticket, reviewer="r1", tenant_id=tenant),
            lambda: gate.approve(ticket, token="x", reviewer="r1", tenant_id=tenant),
            lambda: gate.abort(ticket, actor="r1", reason="x", tenant_id=tenant)]


@pytest.mark.parametrize("tenant", WRONG)
def test_hitl_ticket_of_another_tenant_reads_as_unknown(hitl, tenant):
    gate, ticket = hitl
    for real, ghost in zip(_calls(gate, ticket, tenant), _calls(gate, "hitl_ghost", tenant)):
        with pytest.raises(UnknownTicketError) as seen:
            real()
        with pytest.raises(UnknownTicketError) as unknown:
            ghost()
        assert str(seen.value).replace(ticket, "T") == str(unknown.value).replace("hitl_ghost", "T")  # no existence leak
    assert gate.get(ticket, tenant_id="tenant-a").state.value == "OPEN"  # nothing moved


@pytest.mark.parametrize("tenant", ["", " ", "\x00", "tenant-a\x00", "tenant-a\n", None, 5])
def test_hitl_view_needs_a_real_tenant(hitl, tenant):
    with pytest.raises(ValueError):
        hitl[0].for_tenant(tenant)


def test_32_workers_attack_one_hitl_gate(hitl):
    gate, ticket = hitl

    def attack(n: int) -> int:
        refused = 0
        for call in _calls(gate, ticket, f"tenant-{n}x"):
            try:
                call()
            except UnknownTicketError:
                refused += 1
        return refused
    with ThreadPoolExecutor(WORKERS) as pool:
        assert list(pool.map(attack, range(WORKERS))) == [4] * WORKERS
    assert gate.get(ticket).state.value == "OPEN"


def test_default_max_connections_is_in_force(rig):
    assert rig.sql("SHOW max_connections")[0]["max_connections"] == "100"
    assert rig.sql("SHOW server_version_num")[0]["server_version_num"].startswith("16")


def test_32_workers_under_rls_leak_no_row_and_no_existence(a, b, conns, db):
    for n in range(1, 9):
        helpers.make_job(db, n, branch="mail-b1" if n <= 5 else "mail-b2", account="acct-1" if n <= 5 else "acct-2")
    with db.session() as conn:
        conn.execute("INSERT INTO control_approval_tickets (ticket_id, tenant_id, trigger_name, subject_ref, action_key, "
                     "deadline) VALUES ('t-b', 'tenant-b', 'CONSENT_CONFLICT', 'job-6', 'act-1', now() + interval '1 hour')")
    own = {"tenant-a": {f"job-{n}" for n in range(1, 6)}, "tenant-b": {"job-6", "job-7", "job-8"}, "tenant-c": set()}

    def attack(w: int) -> list[str]:
        bad = []
        for i in range(8):
            tenant = sorted(own)[(w + i) % 3]
            with conns.tenant(tenant) as conn:
                seen = {r["job_id"] for r in conn.execute("SELECT job_id FROM mbc_jobs WHERE job_id LIKE 'job-%%' OR TRUE").fetchall()}
                stolen = conn.execute("UPDATE mbc_jobs SET updated_at = now() WHERE NOT (job_id = ANY(%s))", (list(own[tenant]),)).rowcount
                tickets = conn.execute("SELECT count(*) AS n FROM control_approval_tickets").fetchone()["n"]
            if seen != own[tenant] or stolen or tickets != (tenant == "tenant-b"):
                bad.append(tenant)
            codes = set()
            for ticket in ("t-b", "t-ghost"):  # tenant A asks for B's ticket and for one that does not exist
                for action in ("REQUEST_TOKEN", "APPROVE", "ABORT_RELEASE_LOCKS"):
                    try:
                        a.write.record_approval_action(ticket, action, OPERATOR, "attack")
                        bad.append("ACTED")
                    except NotFoundError as exc:
                        codes.add((type(exc).__name__, exc.code))
            if len(codes) != 1:
                bad.append("EXISTENCE_LEAK")
        return bad
    with ThreadPoolExecutor(WORKERS) as pool:
        assert [x for got in pool.map(attack, range(WORKERS)) for x in got] == []
    with db.session() as conn:
        assert conn.execute("SELECT state FROM control_approval_tickets").fetchone()["state"] == "OPEN"


@pytest.mark.parametrize("tenant", ["", " ", "\x00", "tenant-a\x00", "tenant-a\n", None, "tenant-a'; RESET ROLE; --"])
def test_no_tenant_no_session(conns, tenant):
    with pytest.raises(MissingTenantContextError), conns.tenant(tenant):
        pass


def test_operator_cannot_touch_the_global_kill_switch(a):
    from core_os.db_repositories.errors import ConflictError
    with pytest.raises(ConflictError, match="ROLE_NOT_ALLOWED"):
        a.write.toggle_kill_switch(False, OPERATOR, "attack")
    assert a.write.toggle_kill_switch(True, ADMIN, "drill").data["engaged"] is True


# ---------------- send ceilings ----------------
@pytest.mark.parametrize("cap,count,age,reason", [
    ("mail_hourly", 10, "10 minutes", "HOURLY_CAP"), ("mail_daily", 40, "3 hours", "DAILY_CAP"),
    ("mail_weekly", 200, "3 days", "WEEKLY_CAP"), ("mail_hourly", 10, "-10 minutes", "HOURLY_CAP")])
def test_send_ceiling_holds_and_future_rows_still_count(rig, cap, count, age, reason):
    """The last case: rows written by a host whose clock runs ahead are counted, not forgotten."""
    assert safety_guard.CEILINGS[cap] == count
    helpers.seed_account(rig.db)
    helpers.seed_sends(rig.db, count, age=age)
    status, rule = rig.attempt(rig.job())
    assert (status, rig.provider.sent) == ("HOLD", [])
    blocked = rig.sql("SELECT blocked_json FROM shield_evaluations ORDER BY evaluation_id DESC LIMIT 1")[0]["blocked_json"] \
        if rule.startswith("SHIELD") else {}
    assert blocked.get("SH-50") == reason


@pytest.mark.parametrize("bad", [None, NAN, -1, -INF, "0", True, 1.5])
@pytest.mark.parametrize("field", ["sent_1h", "sent_24h", "sent_7d", "pending"])
def test_a_count_that_is_not_a_count_blocks(field, bad):
    good = shield.Context(job=None, lane="mail", now=None, sent_1h=0, sent_24h=0, sent_7d=0, pending=0)
    assert shield.run_layer(safety_guard.LAYERS["SH-50"], good) is None
    assert shield.run_layer(safety_guard.LAYERS["SH-50"], replace(good, **{field: bad})) is not None


# ---------------- compute budget ----------------
@pytest.mark.parametrize("used,batch,budget", [
    (None, 10, 100.0), (NAN, 10, 100.0), (INF, 10, 100.0), (-1, 10, 100.0), (True, 10, 100.0), ("1", 10, 100.0),
    (50, 10, NAN), (50, 10, INF), (50, 10, 0), (50, 10, -5), (50, 10, None), (50, NAN, 100.0), (50, INF, 100.0),
    (50, -1, 100.0), (50, 2.5, 100.0), (50, None, 100.0), (1e308, 10, 100.0), (95, 10, 100.0)])
def test_compute_guard_hard_stops_on_bad_input(used, batch, budget):
    state = cu_guard.evaluate(used, batch, budget)
    assert (state.level, state.claim_limit, state.allow_new_claims, state.allow_inbound) == ("HARD_STOP", 0, False, False)


def test_an_exhausted_budget_claims_nothing(rig):
    helpers.make_job(rig.db)
    for used in (85, 95, NAN, None, -1):
        assert mbc.claim_batch(rig.db, "w1", 10**9, used_cu_hours=used) == []
    assert rig.state() == "QUEUED"


def test_schedule_111_6_is_blocked_and_15_6_passes():
    around_the_clock = cu_guard.check_schedule(600, 60)
    hourly = cu_guard.check_schedule(3600, 5)
    assert (around_the_clock.verdict, around_the_clock.projected_cu_hours) == ("HARD_BLOCK", 111.6)
    assert hourly.verdict == "PASS" and hourly.projected_cu_hours < 20


@pytest.mark.parametrize("used,verdict", [(111.6, "BLOCK"), (15.6, "ALLOW"), (NAN, "BLOCK"), (-1, "BLOCK"), (INF, "BLOCK")])
def test_monthly_usage_breaker(used, verdict):
    assert cu_budget_guard.evaluate(used, 0.1).verdict == verdict
    assert cu_guard.evaluate(used, 10).allow_new_claims is (verdict == "ALLOW")


@pytest.mark.parametrize("args,window", [
    ((0, 5), {}), ((-60, 5), {}), ((NAN, 5), {}), ((INF, 5), {}), ((3600, NAN), {}), ((3600, INF), {}), ((3600, -1), {}),
    ((3600, 5), {"from_hour": 20, "to_hour": 8}), ((3600, 5), {"to_hour": 25}), ((3600, 5), {"cu": NAN}), ((3600, 5), {"cu": 0})])
def test_a_malformed_schedule_is_blocked(args, window):
    assert cu_guard.check_schedule(*args, **window).verdict == "HARD_BLOCK"


@pytest.mark.parametrize("budget", [NAN, INF, -1, 0, None])
def test_a_malformed_budget_blocks_every_schedule(budget):
    assert cu_guard.check_schedule(3600, 5, budget_cu_hours=budget).verdict == "HARD_BLOCK"


def test_infinite_projection_is_reported_as_infinite():
    assert math.isinf(cu_guard.check_schedule(3600, INF).projected_cu_hours)
