"""Neon Idle-Zero-Poll: offline verifier rules, plus a real Postgres proof that short sessions
close (0 open connections) so Neon's 5-minute auto-suspend can trigger."""
import psycopg
import pytest
from psycopg.rows import dict_row

from core_os import mbc
from core_os.telemetry import idle_zero_poll as idle

from ..conftest import ADMIN_DSN
from ..helpers import make_job


def test_clean_idle_window_is_suspend_eligible():
    r = idle.verify_idle_window([(10, "connect"), (11, "query"), (12, "close")], 20, 20 + 300, 0)
    assert (r.ok, r.suspend_eligible, r.reason, r.activity_in_window) == (True, True, "IDLE_ZERO_POLL", 0)
    idle.assert_idle(r)


def test_short_idle_window_ok_but_not_suspend_eligible():
    r = idle.verify_idle_window([], 0, 299, 0)
    assert r.ok and not r.suspend_eligible


def test_poll_inside_window_fails():
    r = idle.verify_idle_window([(100, "poll")], 0, 400, 0)
    assert (r.ok, r.reason, r.activity_in_window) == (False, "POLLED_WHILE_IDLE", 1)
    with pytest.raises(idle.IdlePollViolation):
        idle.assert_idle(r)


def test_open_connection_fails():
    r = idle.verify_idle_window([], 0, 400, 1)
    assert (r.ok, r.reason) == (False, "CONNECTION_OPEN")


@pytest.mark.parametrize("conns,start,end", [(None, 0, 10), (-1, 0, 10), (True, 0, 10), (0, 10, 0)])
def test_unknown_telemetry_fails_closed(conns, start, end):
    r = idle.verify_idle_window([], start, end, conns)
    assert (r.ok, r.reason) == (False, "TELEMETRY_MISSING")


def test_unknown_event_kind_fails_closed():
    assert idle.verify_idle_window([(1, "listen")], 0, 10, 0).reason == "UNKNOWN_EVENT"


def _dbname(db):
    return psycopg.conninfo.conninfo_to_dict(db._dsn)["dbname"]


def test_real_postgres_sessions_close_after_claim_all_then_close(db):
    make_job(db, 1)
    with psycopg.connect(ADMIN_DSN, autocommit=True, row_factory=dict_row) as admin:
        with db.session():
            assert idle.live_connection_count(admin, _dbname(db)) == 1
        jobs = mbc.claim_batch(db, "w1", 5, used_cu_hours=0)
        assert [j.job_id for j in jobs] == ["job-1"]
        assert mbc.claim_batch(db, "w1", 5, used_cu_hours=0) == []    # empty claim: caller exits, no poll loop
        live = idle.settled_connection_count(admin, _dbname(db))
    report = idle.verify_idle_window([], 0, idle.AUTO_SUSPEND_S, live)
    assert live == 0 and report.ok and report.suspend_eligible


def test_live_count_reads_tuple_rows(db):
    with psycopg.connect(ADMIN_DSN, autocommit=True) as admin:
        assert idle.settled_connection_count(admin, _dbname(db)) == 0


def test_settled_count_still_reports_a_session_that_stays_open(db):
    """Waiting never hides a real leak: an open session is still counted after the deadline."""
    ticks = iter(range(100))
    with psycopg.connect(ADMIN_DSN, autocommit=True, row_factory=dict_row) as admin, db.session():
        assert idle.settled_connection_count(admin, _dbname(db), timeout_s=3, clock=lambda: next(ticks),
                                             sleep=lambda s: None) == 1
