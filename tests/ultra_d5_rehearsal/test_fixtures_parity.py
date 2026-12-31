"""Wave 3: synthetic C3-safe fixtures and the cross-contract parity verifier."""
import re

import pytest

from core_os.reconciliation_fixtures import SyntheticFactory, is_reserved, verify_parity

from .support import F, NOW

AT = chr(64)


@pytest.mark.parametrize("host,ok", [("a.example", True), ("x.y.test", True), ("z.invalid", True),
                                     ("example.com", True), ("mail.example.org", True), ("EXAMPLE.NET.", True),
                                     ("gmail.com", False), ("example.co", False), ("notexample.com", False),
                                     ("example.com.evil", False)])
def test_is_reserved(host, ok):
    assert is_reserved(host) is ok


@pytest.mark.parametrize("n", range(10))
def test_identities_are_reserved_and_deterministic(n):
    a, b = F.identity(n), SyntheticFactory("d5-ultra").identity(n)
    assert a == b and is_reserved(a.domain) and a.email.endswith(AT + a.domain)
    assert re.fullmatch(r"pk_[0-9a-f]{40}", a.prospect_key) and a.account_ref.startswith("acct-")


@pytest.mark.parametrize("suffix", [".example", ".test", ".invalid"])
def test_every_reserved_suffix(suffix):
    assert SyntheticFactory("s", suffix).domain(1).endswith(suffix)


def test_different_seeds_differ_and_batch_is_unique():
    assert SyntheticFactory("a").identity(1) != SyntheticFactory("b").identity(1)
    emails = [i.email for i in F.batch(500)]
    assert len(set(emails)) == 500


@pytest.mark.parametrize("bad", [dict(seed="", suffix=".example"), dict(seed="s", suffix=".com"),
                                 dict(seed="s", suffix=".io")])
def test_factory_guards(bad):
    with pytest.raises(ValueError):
        SyntheticFactory(**bad)


def test_factory_refuses_real_domains():
    for call in (lambda: F.email(1, domain="gmail.com"), lambda: F.message_id(1, domain="corp.io"),
                 lambda: F.batch(0), lambda: F.batch(10_001)):
        with pytest.raises(ValueError):
            call()


def test_keys_and_ids_match_contract_patterns():
    assert re.fullmatch(r"ik_[0-9a-f]{64}", F.idempotency_key(3)) and F.idempotency_key(3) != F.idempotency_key(4)
    assert re.fullmatch(r"<[0-9a-f]{32}@org[0-9a-f]{8}\.example>", F.message_id(3))
    assert re.fullmatch(r"job-[0-9a-f]{12}", F.job_id(3))


def verdict(status="PROVIDER_CONFIRMED_SENT", **over):
    v = {"job_id": F.job_id(1), "idempotency_key": F.idempotency_key(1), "channel": "mail",
         "provider": "imap_sent_folder", "status": status, "reason": "FOUND_IN_SENT", "escalate": False,
         "checked_at": NOW.isoformat(), "evidence_ref": "abc", "signature": "f" * 64}
    v.update(over)
    return v


def event(etype="provider_sent", **over):
    e = {"event_id": "recon:1", "source": "provider_sent_check", "event_ts": NOW.isoformat(), "type": etype,
         "payload": {"job_id": F.job_id(1)}, "signature": "e" * 64}
    e.update(over)
    return e


def resolve(action="CONFIRM", **over):
    r = {"action": action, "idempotency_key": F.idempotency_key(1), "reason": "operator reconciliation"}
    r.update(over)
    return r


@pytest.mark.parametrize("status,etype,action", [
    ("PROVIDER_CONFIRMED_SENT", "provider_sent", "CONFIRM"),
    ("PROVIDER_CONFIRMED_ABSENT", "provider_not_sent", "SAFE_ABORT")])
def test_aligned_contracts_pass(status, etype, action):
    rep = verify_parity(verdict(status), event(etype), resolve(action))
    assert rep.ok and rep.problems == ()


def test_unknown_verdict_allows_no_event_and_no_action():
    v = verdict("RECONCILIATION_REQUIRED", reason="PROBE_FAILED:TimeoutError", escalate=True)
    assert verify_parity(v, None, None).ok
    assert "EVENT_TYPE_VS_VERDICT" in verify_parity(v, event(), None).problems
    for action in ("CONFIRM", "SAFE_ABORT"):
        assert "RESOLVE_ACTION_NOT_ALLOWED" in verify_parity(v, None, resolve(action)).problems


@pytest.mark.parametrize("v,e,r,problem", [
    (verdict(), event(), resolve("SAFE_ABORT"), "RESOLVE_ACTION_NOT_ALLOWED"),
    (verdict("PROVIDER_CONFIRMED_ABSENT"), event("provider_not_sent"), resolve("CONFIRM"),
     "RESOLVE_ACTION_NOT_ALLOWED"),
    (verdict(), event("provider_not_sent"), None, "EVENT_TYPE_VS_VERDICT"),
    (verdict(), event(payload={"job_id": "job-other"}), None, "EVENT_JOB_MISMATCH"),
    (verdict(), event(source="mail_provider"), None, "EVENT_SOURCE"),
    (verdict(), event(event_ts="2026-12-30T12:00:00"), None, "EVENT_TIME_NAIVE"),
    (verdict(), {**event(), "extra": 1}, None, "EVENT_SHAPE"),
    (verdict(), None, None, "EVENT_MISSING"),
    (verdict(), event(), resolve(idempotency_key="ik_" + "0" * 64), "RESOLVE_IKEY_MISMATCH"),
    (verdict(), event(), resolve(reason="x"), "RESOLVE_REASON_LENGTH"),
    (verdict(), event(), {**resolve(), "force": True}, "RESOLVE_SHAPE"),
    (verdict(signature=""), event(), None, "VERDICT_UNSIGNED"),
    (verdict(idempotency_key="ik_short"), event(), None, "VERDICT_IKEY_PATTERN"),
    (verdict(checked_at="not-a-time"), event(), None, "VERDICT_TIME_NAIVE"),
    (verdict(status="DONE"), None, None, "VERDICT_STATUS_UNKNOWN"),
    ({k: v for k, v in verdict().items() if k != "evidence_ref"}, event(), None, "VERDICT_SHAPE"),
    (verdict("RECONCILIATION_REQUIRED", reason="PROBE_FAILED:X", escalate=False), None, None,
     "PROBE_FAILURE_NOT_ESCALATED")])
def test_tamper_and_mismatch_cases(v, e, r, problem):
    rep = verify_parity(v, e, r)
    assert not rep.ok and problem in rep.problems
