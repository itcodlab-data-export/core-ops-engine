"""CORE-004: UPE + IDG fail-closed chokepoint and Dynamic Compliance Engine."""
from datetime import date

import psycopg
import pytest

from core_os import compliance, mbc, upe
from core_os.db import Database
from core_os.errors import BlindRetryRefused, DuplicateDispatchError
from core_os.inbound import suppress

from .helpers import BRANCH_POLICY, GOOD_MESSAGE, TODAY, RecordingProvider, make_job, seed_lead

PROV = {"eligibility_status": "ELIGIBLE", "source_name": "dir", "source_url": "ref-1", "collected_at": "2026-12-01T00:00:00+00:00",
        "lawful_basis": "legitimate_use", "notice_ref": "n1"}


# ---------- compliance engine (pure) ----------
@pytest.mark.parametrize("j", ["CA", "DE", "AE", "UNKNOWN", "", None, "FR", "ZZ"])
def test_unsupported_jurisdictions_fail_closed(j):
    r = compliance.check(j, "mail", "send", GOOD_MESSAGE, PROV, today=TODAY)
    assert not r.allowed and r.rule.startswith("JURISDICTION_BLOCKED")


def test_us_can_spam():
    assert compliance.check("US", "mail", "send", GOOD_MESSAGE, PROV, today=TODAY).allowed
    for missing in ("physical_address_present", "subject_not_deceptive", "has_opt_out", "sender_identified"):
        msg = {**GOOD_MESSAGE, missing: False}
        assert not compliance.check("US", "mail", "send", msg, PROV, today=TODAY).allowed, missing


def test_india_dpdp_before_and_after_may_2027():
    weak = {**PROV, "lawful_basis": None, "notice_ref": None}
    assert compliance.check("IN", "mail", "send", GOOD_MESSAGE, weak, today=date(2027, 5, 12)).allowed
    after = compliance.check("IN", "mail", "send", GOOD_MESSAGE, weak, today=date(2027, 5, 13))
    assert not after.allowed and after.rule == "DPDP_NO_LAWFUL_BASIS"
    consent = {**PROV, "lawful_basis": "consent"}
    assert compliance.check("IN", "mail", "send", GOOD_MESSAGE, consent,
                            today=date(2027, 6, 1)).rule == "DPDP_NO_CONSENT_RECORD"
    assert compliance.check("IN", "mail", "send", GOOD_MESSAGE, {**consent, "consent_ref": "c1"},
                            today=date(2027, 6, 1)).allowed


def test_uk_pecr_corporate_and_tps():
    corp = {**PROV, "subscriber_type": "corporate"}
    assert compliance.check("UK", "mail", "send", GOOD_MESSAGE, corp, today=TODAY).allowed
    assert compliance.check("GB", "mail", "send", GOOD_MESSAGE, corp, today=TODAY).allowed
    assert compliance.check("UK", "mail", "send", GOOD_MESSAGE, {**PROV, "subscriber_type": "individual"},
                            today=TODAY).rule == "PECR_NOT_CORPORATE"
    assert compliance.check("UK", "api", "call", GOOD_MESSAGE, corp, today=TODAY).rule == "PECR_TPS_CTPS"
    assert compliance.check("UK", "api", "call", GOOD_MESSAGE, {**corp, "tps_checked": True, "on_tps": False},
                            today=TODAY).allowed
    assert not compliance.check("UK", "api", "call", GOOD_MESSAGE, {**corp, "tps_checked": True, "on_tps": True},
                                today=TODAY).allowed


def test_missing_or_ineligible_provenance_denied():
    assert compliance.check("US", "mail", "send", GOOD_MESSAGE, None, today=TODAY).rule == "PROVENANCE_MISSING"
    assert compliance.check("US", "mail", "send", GOOD_MESSAGE, {**PROV, "eligibility_status": "PENDING"},
                            today=TODAY).rule == "LEAD_NOT_ELIGIBLE"


# ---------- UPE ----------
def _upe(db, eac):
    return upe.UPE(db, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)


def _claimed(db, n=1, **kw):
    make_job(db, n, **kw)
    [job] = [j for j in mbc.claim_batch(db, f"w{n}", 50, used_cu_hours=0) if j.job_id == f"job-{n}"]
    return job


def _decisions(db, job_id):
    with db.session() as conn:
        return [(r["decision"], r["rule_triggered"]) for r in conn.execute(
            "SELECT decision, rule_triggered FROM policy_decisions WHERE job_id = %s ORDER BY decision_id",
            (job_id,)).fetchall()]


def test_happy_path_authorize_dispatch_confirm_ready(db, eac):
    gate = _upe(db, eac)
    job = _claimed(db)
    d = gate.authorize(job)
    assert d.verdict == "ALLOW" and d.permit and d.permit.channel == "mail"
    assert eac.state.locks["p-1"]["fencing_token"] == job.fencing_token  # lock pushed through outbox
    prov = RecordingProvider()
    r = gate.dispatch(job, d.permit, prov)
    assert r.status == "ACCEPTED" and len(prov.sent) == 1
    assert mbc.get_job(db, "job-1").state == "ACCEPTED"
    with db.session() as conn:
        ledger = [(x["from_state"], x["to_state"]) for x in conn.execute(
            "SELECT from_state, to_state FROM execution_ledger WHERE job_id='job-1' ORDER BY entry_id")]
    assert ledger == [("NEW", "PENDING"), ("PENDING", "DISPATCHING"), ("DISPATCHING", "ACCEPTED")]
    assert _decisions(db, "job-1") == [("ALLOW", "ALL_GATES_PASSED"), ("ALLOW", "T1_REVALIDATED")]


def test_permit_ttls(db, eac):
    gate = _upe(db, eac)
    mail = gate.authorize(_claimed(db, 1))
    with db.session() as conn:
        now = conn.execute("SELECT now() AS t").fetchone()["t"]
    assert 55 <= (mail.permit.expires_at - now).total_seconds() <= 60
    assert upe.PERMIT_TTL_S == {"api": 60, "mail": 60, "browser": 180}
    # Since PR #2 the shield denies automated social sending, so no browser permit is issued.
    browser = gate.authorize(_claimed(db, 2, channel="browser", platform="social", branch="social-b1",
                                      account="acct-s"))
    assert browser.verdict == "DENY" and browser.permit is None and "DECLINED_LAYER" in browser.rule


def test_idempotency_key_is_deterministic(db):
    make_job(db, 1)
    a = mbc.get_job(db, "job-1")
    b = mbc.get_job(db, "job-1")
    assert upe.idempotency_key(a) == upe.idempotency_key(b)
    b.payload = {**b.payload, "template": "t2"}
    assert upe.idempotency_key(a) != upe.idempotency_key(b)


def test_suppressed_contact_denied(db, eac):
    job = _claimed(db)
    with db.session() as conn:
        suppress(conn, job.contact_hmac, "OPT_OUT", "operator")
    d = _upe(db, eac).authorize(job)
    assert (d.verdict, d.rule) == ("DENY", "SUPPRESSED")
    assert mbc.get_job(db, "job-1").state == "DENIED"


@pytest.mark.parametrize("jur", ["CA", "DE", "AE", "UNKNOWN"])
def test_blocked_jurisdiction_denied_and_audited(db, eac, jur):
    job = _claimed(db, jurisdiction=jur)
    d = _upe(db, eac).authorize(job)
    assert d.verdict == "DENY" and d.rule == f"JURISDICTION_BLOCKED:{jur}"
    assert _decisions(db, "job-1") == [("DENY", d.rule)]


def test_account_and_branch_checks(db, eac):
    gate = _upe(db, eac)
    job = _claimed(db, 1)
    with db.session() as conn:
        conn.execute("UPDATE account_pools SET status = 'SUSPENDED' WHERE account_id = 'acct-1'")
    assert gate.authorize(job).rule == "ACCOUNT_SUSPENDED"

    job2 = _claimed(db, 2, account="acct-cool")
    with db.session() as conn:
        conn.execute("UPDATE account_pools SET cooldown_until = now() + interval '1 hour' "
                     "WHERE account_id = 'acct-cool'")
    assert gate.authorize(job2).rule == "ACCOUNT_COOLDOWN"

    job3 = _claimed(db, 3, account="acct-other")
    with db.session() as conn:
        conn.execute("UPDATE account_pools SET branch = 'social-b1' WHERE account_id = 'acct-other'")
    assert gate.authorize(job3).rule == "ACCOUNT_NOT_OWNED"

    strict = upe.UPE(db, eac, branch_policy={}, today=lambda: TODAY)
    assert strict.authorize(_claimed(db, 4)).rule == "BRANCH_UNAUTHORIZED"


def test_ineligible_lead_denied(db, eac):
    make_job(db, 1, seed=True)
    with db.session() as conn:
        conn.execute("UPDATE raw_leads_intake SET eligibility_status = 'INELIGIBLE'")
    [job] = mbc.claim_batch(db, "w", 5, used_cu_hours=0)
    assert _upe(db, eac).authorize(job).rule == "LEAD_NOT_ELIGIBLE"


def test_prospect_lock_blocks_second_job_same_prospect(db, eac):
    gate = _upe(db, eac)
    job1 = _claimed(db, 1)
    assert gate.authorize(job1).verdict == "ALLOW"
    mbc.enqueue(db, job_id="job-dup", branch="mail-b1", account_id="acct-1", prospect_key="p-1",
                contact_hmac=job1.contact_hmac, jurisdiction="US", payload={"message": GOOD_MESSAGE})
    [dup] = mbc.claim_batch(db, "w9", 5, used_cu_hours=0)
    d = gate.authorize(dup)
    assert (d.verdict, d.rule) == ("HOLD", "PROSPECT_LOCKED")


def test_neon_down_means_hold(eac):
    dead = Database("host=127.0.0.1 port=1 user=nobody dbname=none", connect_timeout=1)
    job = mbc.Job("j", "mail-b1", "a", "p", "h", "US", "mail", "mail", "send", "CLAIMED", 1, None, "w", {})
    gate = upe.UPE(dead, eac, branch_policy=BRANCH_POLICY, today=lambda: TODAY)
    assert gate.authorize(job).verdict == "HOLD"
    permit = upe.Permit("x", "j", 1, 0, "mail", "p", "h", None)
    prov = RecordingProvider()
    assert gate.dispatch(job, permit, prov).status == "HOLD" and prov.sent == []


def test_expired_permit_holds(db, eac):
    gate = _upe(db, eac)
    job = _claimed(db)
    d = gate.authorize(job)
    from dataclasses import replace
    from datetime import timedelta
    stale = replace(d.permit, expires_at=d.permit.expires_at - timedelta(seconds=61))
    prov = RecordingProvider()
    r = gate.dispatch(job, stale, prov)
    assert (r.status, r.reason) == ("HOLD", "PERMIT_EXPIRED") and prov.sent == []


def test_duplicate_dispatch_refused(db, eac):
    gate = _upe(db, eac)
    job = _claimed(db)
    d = gate.authorize(job)
    prov = RecordingProvider()
    with db.session() as conn:  # a key already exists for this exact job content
        conn.execute("INSERT INTO idempotency_keys (idempotency_key, job_id, state) VALUES (%s,'job-1','ACCEPTED')",
                     (upe.idempotency_key(job),))
    with pytest.raises(DuplicateDispatchError):
        gate.dispatch(job, d.permit, prov)
    assert prov.sent == [] and mbc.get_job(db, "job-1").state == "AUTHORIZED"


def test_retry_engine_refuses_unknown_and_requeues_held(db, eac):
    gate = _upe(db, eac)
    job = _claimed(db, 1)
    d = gate.authorize(job)
    r = gate.dispatch(job, d.permit, RecordingProvider(fail=TimeoutError()))
    assert r.status == "RECONCILIATION_REQUIRED"
    with pytest.raises(BlindRetryRefused):
        upe.retry(db, "job-1")

    job2 = _claimed(db, 2, jurisdiction="US")
    eac.fault = "unreachable"
    d2 = gate.authorize(job2)  # Neon fine, EAC push fails -> still ALLOW in Neon
    r2 = gate.dispatch(job2, d2.permit, RecordingProvider())
    assert (r2.status, r2.reason) == ("HOLD", "EAC_UNAVAILABLE")
    assert upe.retry(db, "job-2") is True and mbc.get_job(db, "job-2").state == "QUEUED"


def test_provider_send_only_in_upe():
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent / "core_os"
    users = [p.name for p in root.glob("*.py") if ".send(" in p.read_text()]
    assert users == ["upe.py"]
