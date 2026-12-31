"""D5-MEGA: cross-channel cooldowns, same-company P1/P2 lock, Gmail canonical dedup, tenant isolation."""
from datetime import timedelta

import pytest

from core_os.errors import DuplicateDispatchError
from core_os.replay_guard import CooldownActiveError, CooldownMatrix, ReplayGuard, Touch, canonical_email, root_domain
from core_os.replay_guard.cooldown_matrix import REGION_RULES, RegionRule

from .fakes import AT, KEY, NOW


def touch(**over) -> Touch:
    base = dict(tenant_id="t1", prospect_key="p1", company_key="acme", channel="mail", region="US",
                at=NOW - timedelta(days=1))
    base.update(over)
    return Touch(**base)


PLANNED = touch(channel="linkedin", at=NOW)


@pytest.mark.parametrize("region,days_ok", [("US", 5), ("IN", 7), ("UK", 7)])
def test_cross_channel_cooldown_is_region_scoped(region, days_ok):
    m = CooldownMatrix()
    planned = touch(channel="linkedin", region=region, at=NOW)
    with pytest.raises(CooldownActiveError) as exc:
        m.check(planned, [touch(region=region, at=NOW - timedelta(days=days_ok - 1))], NOW)
    assert exc.value.reasons == ["CROSS_CHANNEL"] and exc.value.until > NOW
    assert m.check(planned, [touch(region=region, at=NOW - timedelta(days=days_ok, minutes=1))], NOW) == NOW


@pytest.mark.parametrize("region,days", [("US", 7), ("IN", 10), ("UK", 10)])
def test_same_company_p1_to_p2_lock(region, days):
    m = CooldownMatrix()
    p2 = touch(prospect_key="p2", channel="mail", region=region, at=NOW)
    p1 = touch(prospect_key="p1", region=region, at=NOW - timedelta(days=days - 1))
    with pytest.raises(CooldownActiveError) as exc:
        m.check(p2, [p1], NOW)
    assert exc.value.reasons == ["SAME_COMPANY_P1_P2"]
    assert m.check(p2, [touch(prospect_key="p1", region=region, at=NOW - timedelta(days=days + 1))], NOW) == NOW
    assert m.check(touch(prospect_key="p3", company_key="other", at=NOW), [p1], NOW) == NOW


def test_exhausted_sequence_cooldown_90_days_and_atomic_reasons():
    m = CooldownMatrix()
    with pytest.raises(CooldownActiveError) as exc:
        m.check(PLANNED, [touch(at=NOW - timedelta(days=2), exhausted=True)], NOW)
    assert exc.value.reasons == ["CROSS_CHANNEL", "SEQUENCE_EXHAUSTED"]
    assert exc.value.until == NOW - timedelta(days=2) + timedelta(days=90)
    with pytest.raises(CooldownActiveError):
        m.check(touch(channel="mail", at=NOW), [touch(at=NOW - timedelta(days=89), exhausted=True)], NOW)
    assert m.check(touch(channel="mail", at=NOW), [touch(at=NOW - timedelta(days=91), exhausted=True)], NOW) == NOW


def test_cooldown_fails_closed_and_isolates_tenants():
    m = CooldownMatrix()
    for planned, hist, reason in ((PLANNED, [touch(at=None)], "TOUCH_TIMESTAMP_MISSING"),
                                  (touch(region="DE", at=NOW), [], "REGION_NOT_SUPPORTED:DE"),
                                  (PLANNED, [touch(at=NOW.replace(tzinfo=None))], "TOUCH_TIMESTAMP_MISSING")):
        with pytest.raises(CooldownActiveError) as exc:
            m.check(planned, hist, NOW)
        assert exc.value.reasons == [reason]
    assert m.check(PLANNED, [touch(tenant_id="t2")], NOW) == NOW  # another tenant's touch never blocks
    with pytest.raises(ValueError):
        CooldownMatrix({**REGION_RULES, "US": RegionRule(timedelta(days=1), timedelta(days=7), timedelta(days=90))})


def test_lock_row_matches_prospect_locks_shape():
    row = CooldownMatrix().lock_row(PLANNED, [], NOW, "job-7", "branch-a")
    assert row == {"prospect_key": "p1", "locked_by_branch": "branch-a", "locked_by_job_id": "job-7",
                   "expires_at": NOW + timedelta(days=5)}


def test_canonical_email_gmail_dots_plus_tags_and_root_domain():
    g = "jane.doe+promo" + AT + "googlemail.com"
    assert canonical_email(g) == "janedoe" + AT + "gmail.com"
    assert canonical_email(" J.A.N.E.D.O.E" + AT + "GMAIL.com ") == "janedoe" + AT + "gmail.com"
    assert canonical_email("jane.doe+x" + AT + "acme.example") == "jane.doe" + AT + "acme.example"  # dots kept
    assert root_domain("a" + AT + "mail.sales.acme.example") == "acme.example"
    assert root_domain("shop.acme.co.in") == "acme.co.in"
    for bad in ("nope", "+tag" + AT + "acme.example"):
        with pytest.raises(ValueError):
            canonical_email(bad)


def test_replay_guard_blocks_duplicates_across_adapters_with_tenant_isolation():
    g = ReplayGuard(KEY, timedelta(days=7))
    first = g.admit("t1", "jane.doe" + AT + "gmail.com", "seq-1/step-1", NOW)
    with pytest.raises(DuplicateDispatchError):
        g.admit("t1", "janedoe+other" + AT + "googlemail.com", "seq-1/step-1", NOW + timedelta(hours=1))
    assert g.admit("t2", "jane.doe" + AT + "gmail.com", "seq-1/step-1", NOW) != first  # other tenant
    assert g.admit("t1", "jane.doe" + AT + "gmail.com", "seq-1/step-2", NOW)  # other action
    assert g.admit("t1", "jane.doe" + AT + "gmail.com", "seq-1/step-1", NOW + timedelta(days=8)) == first
    assert "vvvv" not in repr(g)
    for args in (("", "a" + AT + "b.example", "x"), ("t|1", "a" + AT + "b.example", "x")):
        with pytest.raises(ValueError):
            g.fingerprint(*args)
    with pytest.raises(ValueError):
        ReplayGuard(b"short", timedelta(days=1))
