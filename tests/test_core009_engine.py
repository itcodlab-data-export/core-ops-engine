"""CORE-009..CORE-013: shield engine, damage control and the safety lock."""
import json
import shutil
import threading
from datetime import datetime, timedelta, timezone

import psycopg
import pytest

from core_os import mbc, safety_guard, shield, upe
from core_os.errors import ProviderChallenge, ProviderContractChanged, StaleWorkerError
from core_os.inbound import InboundProcessor, sign

from .helpers import BRANCH_POLICY, TODAY, RecordingProvider, expire_lease, make_job, seed_account, seed_sends, set_shield
from .test_core001_rules import _copy, errors_for

KEY = b"s" * 32
T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)


def gate(db, eac):
    return upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)


def send(db, eac, n=1, provider=None, worker="w", **kw):
    make_job(db, n, **kw)
    [job] = mbc.claim_batch(db, worker, 1, used_cu_hours=0)
    d = gate(db, eac).authorize(job)
    return gate(db, eac).dispatch(job, d.permit, provider or RecordingProvider()) if d.permit else d


def one(db, sql, *args):
    with db.session() as conn:
        return conn.execute(sql, args).fetchone()


def inbound(db, etype, source, **payload):
    e = {"event_id": f"{etype}-{payload}", "type": etype, "source": source, "payload": payload,
         "event_ts": datetime.now(timezone.utc).isoformat()}
    e["signature"] = sign(e, KEY)
    return InboundProcessor(db, KEY).process(e).action


def blank_ctx(**kw):
    job = mbc.Job("j", "mail-b1", "a", "p", "h", "US", "mail", "mail", "send", "CLAIMED", 1, None, "w", {})
    return shield.Context(job=job, lane="mail", now=T0, **kw)


# ---------- CORE-009 engine ----------
def test_registry_is_complete_and_every_protective_layer_has_a_check():
    assert safety_guard.registry_error() is None and len(safety_guard.LAYERS) == 54
    protective = {i for i, x in safety_guard.LAYERS.items() if x.status == safety_guard.PROTECTIVE}
    assert set(shield.CHECKS) == protective and len(protective) == 20


def test_registry_and_ceilings_are_read_only():
    with pytest.raises(TypeError):
        safety_guard.LAYERS["SH-01"] = None
    with pytest.raises(TypeError):
        safety_guard.CEILINGS["mail_daily"] = 9999


def test_empty_context_blocks_every_applicable_layer():
    blocked = shield.run_gates(blank_ctx(), shield.DISPATCH).blocked
    # SH-12 reads only the payload, which is clean here
    assert set(blocked) == set(shield.CHECKS) - {"SH-12"}


@pytest.mark.parametrize("answer", [None, True, 1, "", "WHY", object()])
def test_only_the_pass_object_passes(monkeypatch, answer):
    monkeypatch.setitem(shield.CHECKS, "SH-12", lambda c: answer)
    assert "SH-12" in shield.run_gates(blank_ctx(), shield.AUTHORIZE).blocked


def test_missing_and_crashing_checks_block(monkeypatch):
    monkeypatch.setitem(shield.CHECKS, "SH-12", lambda c: 1 / 0)
    assert shield.run_gates(blank_ctx(), shield.AUTHORIZE).blocked["SH-12"] == "CHECK_ERROR_ZeroDivisionError"
    monkeypatch.delitem(shield.CHECKS, "SH-12")
    assert shield.run_gates(blank_ctx(), shield.AUTHORIZE).blocked["SH-12"] == "NO_CHECK"


def test_broken_registry_blocks(monkeypatch):
    monkeypatch.setattr(safety_guard, "LAYERS", dict(list(safety_guard.LAYERS.items())[:53]))
    assert shield.run_gates(blank_ctx(), shield.AUTHORIZE).blocked == {"REGISTRY": "REGISTRY_INCOMPLETE"}


def test_check_registration_is_strict():
    for bad in ("SH-55", "SH-01", "SH-12"):   # unknown, declined, already registered
        with pytest.raises(ValueError):
            shield.check(bad)(lambda c: shield.PASS)


def test_clean_mail_job_passes_and_is_audited(db, eac):
    assert send(db, eac).status == "ACCEPTED"
    with db.session() as conn:
        rows = conn.execute("SELECT stage, verdict FROM shield_evaluations ORDER BY evaluation_id").fetchall()
        kinds = [r["kind"] for r in conn.execute("SELECT kind FROM account_events ORDER BY event_id")]
    assert [(r["stage"], r["verdict"]) for r in rows] == [("AUTHORIZE", "PASS"), ("DISPATCH", "PASS")]
    assert kinds == ["ATTEMPT", "ACCEPTED"]
    assert one(db, "SELECT lease_owner FROM account_pools")["lease_owner"] is None


@pytest.mark.parametrize("channel", ["api", "browser"])
def test_social_jobs_are_denied_end_to_end(db, eac, channel):
    d = send(db, eac, channel=channel, platform="social", branch="social-b1", account="acct-s")
    assert d.verdict == "DENY" and mbc.get_job(db, "job-1").state == "DENIED"
    assert one(db, "SELECT count(*) AS n FROM prospect_locks")["n"] == 0


def test_shield_tables_missing_means_hold(db, eac):
    make_job(db, 1)
    with db.session() as conn:
        conn.execute("ALTER TABLE shield_evaluations RENAME TO gone")
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    assert gate(db, eac).authorize(job).rule == "NEON_UNAVAILABLE"


@pytest.mark.parametrize("table", ["account_events", "shield_evaluations"])
def test_shield_history_is_append_only(db, eac, table):
    send(db, eac)
    for verb in (f"DELETE FROM {table}", f"TRUNCATE {table}"):
        with pytest.raises(psycopg.errors.InsufficientPrivilege), db.session() as conn:
            conn.execute(verb)


# ---------- CORE-010 / CORE-011: state that changes between authorize and dispatch ----------
def test_block_between_authorize_and_dispatch_sends_nothing(db, eac):
    make_job(db, 1)
    [job] = mbc.claim_batch(db, "w", 1, used_cu_hours=0)
    d = gate(db, eac).authorize(job)
    set_shield(db, security_hold=True)
    p = RecordingProvider()
    r = gate(db, eac).dispatch(job, d.permit, p)
    assert (r.status, r.reason) == ("HOLD", "SHIELD:SH-52:NEEDS_HUMAN_VERIFY") and p.sent == []
    assert one(db, "SELECT count(*) AS n FROM idempotency_keys")["n"] == 0
    assert one(db, "SELECT count(*) AS n FROM account_events")["n"] == 0
    assert upe.retry(db, "job-1") is True


def test_concurrent_dispatches_never_pass_the_cap(db, eac):
    """5 authorized jobs, room for 1 more send in the hour: exactly 1 goes out."""
    for n in range(1, 6):
        make_job(db, n)
    seed_sends(db, 9, age="10 minutes")
    jobs = mbc.claim_batch(db, "w", 5, used_cu_hours=0)
    g, p = gate(db, eac), RecordingProvider()
    permits = [g.authorize(j).permit for j in jobs]
    barrier, results = threading.Barrier(5), []

    def run(job, permit):
        barrier.wait()
        results.append(g.dispatch(job, permit, p).status)

    ts = [threading.Thread(target=run, args=a) for a in zip(jobs, permits)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(results) == ["ACCEPTED"] + ["HOLD"] * 4 and len(p.sent) == 1


@pytest.mark.parametrize("days,cap", [(0, 0), (1.9, 0), (2.1, 2), (6.9, 2), (7.1, 5), (13.9, 5), (14.1, 40), (-1, 0)])
def test_warmup_ramp(days, cap):
    ctx = blank_ctx(state={"warmup_started_at": T0 - timedelta(days=days)})
    assert shield.warmup_cap(ctx) == cap


@pytest.mark.parametrize("score,cap", [(0, 0), (19, 0), (20, 8), (50, 20), (100, 40)])
def test_trust_cap(score, cap):
    assert shield.trust_cap(blank_ctx(account={"trust_score": score})) == cap


# ---------- CORE-012 damage control ----------
def test_cooldown_ladder():
    assert shield.cooldown_after([]) == (0, None)
    assert shield.cooldown_after([T0]) == (1, T0 + timedelta(hours=72))
    second = T0 + timedelta(days=10)
    assert shield.cooldown_after([second, T0]) == (2, second + timedelta(days=14))
    assert shield.cooldown_after([T0, second, second + timedelta(days=20)]) == (3, None)
    late = T0 + timedelta(days=60)
    assert shield.cooldown_after([T0, late]) == (1, late + timedelta(hours=72))


def test_challenge_is_never_retried_and_rests_the_account(db, eac):
    p = RecordingProvider(fail=ProviderChallenge("429"))
    assert send(db, eac, provider=p).status == "RECONCILIATION_REQUIRED"
    row = one(db, "SELECT status, cooldown_until - now() AS rest FROM account_pools")
    assert row["status"] == "ACTIVE" and timedelta(hours=71) < row["rest"] <= timedelta(hours=72)
    assert send(db, eac, 2).rule == "ACCOUNT_COOLDOWN"


def test_third_strike_retires_the_account(db, eac):
    seed_account(db)
    seed_sends(db, 1, age="35 days", kinds=("CHALLENGE",))
    seed_sends(db, 1, age="25 days", kinds=("CHALLENGE",))
    send(db, eac, provider=RecordingProvider(fail=ProviderChallenge()))
    assert one(db, "SELECT status FROM account_pools")["status"] == "RETIRED"


def test_two_canary_challenges_freeze_the_branch_until_a_person_clears_it(db, eac):
    for n, acct in ((1, "c1"), (2, "c2")):
        seed_account(db, acct)
        set_shield(db, acct, is_canary=True)
        send(db, eac, n, account=acct, provider=RecordingProvider(fail=ProviderChallenge()))
    assert send(db, eac, 3, account="fresh").rule == "SHIELD:SH-21:CANARY_FREEZE"
    with pytest.raises(ValueError):
        shield.clear_freeze(db, "mail-b1", "mail", "CANARY", "")
    assert shield.clear_freeze(db, "mail-b1", "mail", "CANARY", "operator") is True
    assert send(db, eac, 4, account="fresh").status == "ACCEPTED"


def test_contract_change_freezes_the_branch_at_once(db, eac):
    send(db, eac, provider=RecordingProvider(fail=ProviderContractChanged("selector")))
    assert send(db, eac, 2, account="other").rule == "SHIELD:SH-23:CONTRACT_FREEZE"


def test_dead_worker_blocks_the_account_until_the_outcome_is_known(db, eac):
    def die(job):
        expire_lease(db, job.job_id)
        mbc.reap_expired_dispatches(db)

    with pytest.raises(StaleWorkerError):
        send(db, eac, provider=RecordingProvider(before_send=die))
    assert send(db, eac, 2).rule == "SHIELD:SH-20:OUTCOME_NOT_RECORDED"
    assert inbound(db, "provider_sent", "provider_sent_check", job_id="job-1") == "confirmed"
    assert send(db, eac, 3).status == "ACCEPTED"


def test_wave_advances_only_after_48h_with_two_clean_canaries(db):
    for acct in ("c1", "c2"):
        seed_account(db, acct)
        set_shield(db, acct, is_canary=True)

    def start(age):
        with db.session() as conn:
            conn.execute("UPDATE branch_waves SET wave = 2, wave_started_at = now() - %s::interval", (age,))

    start("47 hours")
    seed_sends(db, 1, account_id="c1", age="46 hours")
    seed_sends(db, 1, account_id="c2", age="46 hours")
    assert shield.advance_wave(db, "mail-b1", "mail") is None          # too early
    start("49 hours")
    assert shield.advance_wave(db, "mail-b1", "mail") == 5
    assert shield.advance_wave(db, "mail-b1", "mail") is None          # clock restarted
    start("49 hours")
    seed_sends(db, 1, account_id="c1", age="1 hour", kinds=("CHALLENGE",))
    assert shield.advance_wave(db, "mail-b1", "mail") is None          # challenged
    assert shield.advance_wave(db, "nowhere", "mail") is None


def test_inbound_feedback_reaches_the_shield(db, eac):
    send(db, eac)
    contact = mbc.get_job(db, "job-1").contact_hmac
    inbound(db, "provider_sent", "provider_sent_check", job_id="job-1")
    inbound(db, "bounce", "mail_provider", contact_hmac=contact, kind="soft")
    inbound(db, "reply", "mail_provider", contact_hmac=contact)
    inbound(db, "opt_out", "mail_provider", contact_hmac=contact)
    inbound(db, "opt_out", "mail_provider", contact_hmac="never-contacted")
    with db.session() as conn:
        kinds = [r["kind"] for r in conn.execute("SELECT kind FROM account_events ORDER BY event_id")]
    assert kinds == ["ATTEMPT", "ACCEPTED", "DELIVERED", "SOFT_WARNING", "REPLIED", "REJECTED"]


def test_security_alert_puts_the_account_on_hold(db, eac):
    seed_account(db)
    assert inbound(db, "account_security_alert", "mail_provider", account_id="acct-1") == "account_held"
    assert inbound(db, "account_security_alert", "mail_provider", account_id="nope") == "unknown_account"
    assert send(db, eac).rule == "SHIELD:SH-52:NEEDS_HUMAN_VERIFY"


def test_workspace_is_wiped_even_after_an_error():
    with pytest.raises(RuntimeError), shield.wiped_workspace() as path:
        (path / "session").write_text("x")
        assert path.stat().st_mode & 0o777 == 0o700
        raise RuntimeError
    assert not path.exists()


# ---------- CORE-013 safety lock and CI guard ----------
def test_lock_detects_any_drift(tmp_path):
    repo = _copy(tmp_path)
    assert safety_guard.lock_error(repo) is None
    lock = repo / "contracts" / "safety_lock.json"
    for name in safety_guard.LOCKED_FILES:
        original = (repo / name).read_text()
        (repo / name).write_text(original + "\n")
        assert safety_guard.lock_error(repo) == "SAFETY_LOCK_MISMATCH"
        (repo / name).write_text(original)
    lock.write_text("{}")
    assert safety_guard.lock_error(repo) == "SAFETY_LOCK_UNREADABLE"
    lock.unlink()
    assert safety_guard.lock_error(repo) == "SAFETY_LOCK_UNREADABLE"


def relock(repo):
    (repo / "contracts" / "safety_lock.json").write_text(json.dumps({"sha256": safety_guard.current_hashes(repo)}))


@pytest.mark.parametrize("path,old,new,rule", [
    ("core_os/safety_guard.py", '"mail_daily": 40', '"mail_daily": 4000', "R10 safety ceilings"),
    ("core_os/safety_guard.py", '(50, 1, _P,', '(50, 1, _D,', "R10 shield registry"),
    ("core_os/safety_guard.py", '(1, 1, _D,', '(1, 1, _P,', "R10 shield registry"),
    ("core_os/safety_guard.py", ', "core_os/upe.py")', ')', "R10 the list of locked files"),
    ("core_os/upe.py", "shield.evaluate(conn, job, shield.DISPATCH)", "shield.ShieldResult('DISPATCH', {})", "R11"),
    ("core_os/upe.py", "shield.evaluate(conn, job, shield.AUTHORIZE)", "shield.ShieldResult('AUTHORIZE', {})", "R11"),
])
def test_ci_guard_catches_a_weakened_shield_even_with_a_refreshed_lock(tmp_path, path, old, new, rule):
    repo = _copy(tmp_path)
    text = (repo / path).read_text()
    assert text.count(old) == 1
    (repo / path).write_text(text.replace(old, new))
    assert any(e.startswith("R9") for e in errors_for(repo))
    relock(repo)
    errs = errors_for(repo)
    assert any(e.startswith(rule) for e in errs) and not any(e.startswith("R9") for e in errs)


@pytest.mark.parametrize("code,rule", [
    ("import smtplib\n", "R12 forbidden import smtplib"),
    ("from urllib.request import urlopen\n", "R12 forbidden import urllib"),
    ("from playwright.sync_api import sync_playwright\n", "R12 forbidden import playwright"),
    ("def go(provider, job):\n    fn = provider.send\n    fn(job, 'k')\n", "R12 outbound call outside UPE"),
    ("def go(p, job):\n    getattr(p, 'send')(job, 'k')\n", "R12 outbound call outside UPE"),
    ("from core_os import shield\nshield.CHECKS['SH-50'] = lambda c: shield.PASS\n", "R12 shield check table"),
    ("from core_os.shield import CHECKS\n", "R12 shield check table"),
])
def test_ci_guard_catches_a_branch_engine_that_bypasses_upe(tmp_path, code, rule):
    repo = _copy(tmp_path)
    (repo / "branches").mkdir()
    (repo / "branches" / "engine.py").write_text(code)
    assert any(e.startswith(rule) and "branches/engine.py" in e for e in errors_for(repo))
    shutil.rmtree(repo)
