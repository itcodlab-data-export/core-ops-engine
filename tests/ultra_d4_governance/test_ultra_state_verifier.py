"""Wave 2: onboarding transitions, DNS readiness and the 14-day warm-up (read-only)."""
from __future__ import annotations

import dataclasses

import pytest

from core_os import safety_guard
from core_os.channel_governance.catalog import FULL_PIPELINE, SOCIAL_PIPELINE
from core_os.onboarding_verifier.state_verifier import (REJECTED, ramp_cap, verify_dns, verify_readiness,
                                                        verify_transitions, verify_warmup)

from .helpers_ultra import DAY, NOW, good_dns

R = REJECTED


@pytest.mark.parametrize("n", range(1, len(FULL_PIPELINE) + 1))
def test_mail_prefixes_are_legal(n):
    v = verify_transitions("mail", FULL_PIPELINE[:n])
    assert v.ok and v.state == FULL_PIPELINE[n - 1] and v.complete == (n == len(FULL_PIPELINE))


@pytest.mark.parametrize("n", range(1, len(SOCIAL_PIPELINE) + 1))
def test_social_prefixes_are_legal(n):
    v = verify_transitions("social", SOCIAL_PIPELINE[:n])
    assert v.ok and v.complete == (n == len(SOCIAL_PIPELINE))


@pytest.mark.parametrize("n", range(1, len(FULL_PIPELINE) + 1))
def test_rejection_is_terminal_at_every_step(n):
    v = verify_transitions("mail", FULL_PIPELINE[:n] + (R,))
    assert v.ok and not v.complete and v.state == R


@pytest.mark.parametrize("lane,history,needle", [
    ("mail", ["DNS_DELIVERABILITY_CHECK"], "start at INIT"),
    ("mail", ["INIT", "HITL_OAUTH_APPROVAL"], "skipped"),
    ("mail", ["INIT", "INIT"], "repeated"),
    ("mail", ["INIT", "DNS_DELIVERABILITY_CHECK", "INIT"], "out of order"),
    ("mail", list(FULL_PIPELINE) + ["WARMUP_14D_ENROLLED"], "past the final"),
    ("mail", ["INIT", R, "DNS_DELIVERABILITY_CHECK"], "after terminal"),
    ("mail", ["INIT", R, R], "after terminal"),
    ("social", ["INIT", "DNS_DELIVERABILITY_CHECK"], "skipped"),
    ("social", list(SOCIAL_PIPELINE) + ["WARMUP_14D_ENROLLED"], "past the final"),
    ("mail", [], "empty"),
    ("mail", "INIT", "empty or malformed"),
    ("mail", ["INIT", 3], "malformed"),
    ("sms", ["INIT"], "lane: unknown"),
])
def test_illegal_histories(lane, history, needle):
    v = verify_transitions(lane, history)
    assert not v.ok and v.state == R and needle in v.problems[0]


def test_transitions_do_not_mutate():
    hist = ["INIT", "DNS_DELIVERABILITY_CHECK"]
    verify_transitions("mail", hist)
    assert hist == ["INIT", "DNS_DELIVERABILITY_CHECK"]


def test_good_dns():
    assert verify_dns(good_dns(), "example.org", "_spf.example.net") == ()


@pytest.mark.parametrize("change,needle", [
    ({"domain": "nodot"}, "malformed"),
    ({"domain": 5}, "malformed"),
    ({"ownership_txt": ()}, "ownership"),
    ({"ownership_txt": ("verification=short",)}, "ownership"),
    ({"spf": ()}, "exactly one"),
    ({"spf": ("v=spf1 -all", "v=spf1 ~all")}, "exactly one"),
    ({"spf": ("v=spf1 include:_spf.example.net +all",)}, "never pass all"),
    ({"spf": ("v=spf1 include:_spf.example.net ?all",)}, "never pass all"),
    ({"spf": ("v=spf1 include:_spf.example.net",)}, "never pass all"),
    ({"mx": ()}, "mx"),
    ({"mx": ("10 nodot",)}, "mx"),
    ({"mx": ("",)}, "mx"),
    ({"mx": (None,)}, "mx"),
    ({"dkim": ()}, "dkim"),
    ({"dkim": ("v=DKIM1; k=rsa; p=",)}, "dkim"),
    ({"dmarc": ()}, "exactly one"),
    ({"dmarc": ("v=DMARC1; p=none",)}, "quarantine or reject"),
    ({"dmarc": ("v=DMARC1; p=reject; pct=50",)}, "pct"),
    ({"dmarc": ("v=DMARC1; p=reject", "v=DMARC1; p=quarantine")}, "exactly one"),
])
def test_dns_problems(change, needle):
    p = verify_dns(dataclasses.replace(good_dns(), **change))
    assert any(needle in x for x in p), p


def test_dmarc_reject_ok():
    assert verify_dns(dataclasses.replace(good_dns(), dmarc=("v=DMARC1; p=reject",))) == ()


@pytest.mark.parametrize("primary", ["send.example.com", "example.com", "SEND.EXAMPLE.COM", "a.send.example.com"])
def test_dns_isolation(primary):
    assert "isolated" in " ".join(verify_dns(good_dns(), primary))


@pytest.mark.parametrize("primary", ["example.org", "other.example.net", None, ""])
def test_dns_isolated_domains_pass(primary):
    assert verify_dns(good_dns(), primary) == ()


def test_dns_provider_include_missing():
    assert "provider include" in " ".join(verify_dns(good_dns(), None, "_spf.example.org"))


def test_dns_problems_carry_no_values():
    text = " ".join(verify_dns(dataclasses.replace(good_dns(), dkim=(), spf=("v=spf1 +all",))))
    assert "example" not in text and "+all" not in text.replace("never pass all", "")


@pytest.mark.parametrize("day,cap", [(0, 0), (1, 0), (2, 2), (6, 2), (7, 5), (13, 5), (14, 40), (30, 40)])
def test_ramp_caps_follow_pinned_ramp(day, cap):
    assert ramp_cap(day) == cap
    assert safety_guard.WARMUP_RAMP == ((2, 0), (7, 2), (14, 5))


def full_log(days=15):
    return [ramp_cap(i) for i in range(days)]


def test_warmup_complete_after_14_days():
    v = verify_warmup(NOW - 14 * DAY, NOW, full_log())
    assert v.ok and v.complete and v.state == "WARMUP_DAY_14"


def test_warmup_in_progress():
    v = verify_warmup(NOW - 5 * DAY, NOW, full_log(6))
    assert v.ok and not v.complete and v.state == "WARMUP_DAY_5"


@pytest.mark.parametrize("day", [0, 1, 2, 7, 14])
def test_warmup_over_cap(day):
    log = full_log()
    log[day] += 1
    v = verify_warmup(NOW - 14 * DAY, NOW, log)
    assert not v.ok and not v.complete and v.problems == (f"warmup[{day}]: over the day cap",)


@pytest.mark.parametrize("bad", [-1, True, 1.0, "2", None])
def test_warmup_malformed_count(bad):
    log = full_log()
    log[3] = bad
    assert verify_warmup(NOW - 14 * DAY, NOW, log).problems == ("warmup[3]: malformed count",)


@pytest.mark.parametrize("start,now,log", [
    (NOW + 1, NOW, []), (True, NOW, []), (NOW - DAY, NOW, [0, 0, 0]), (NOW - DAY, NOW, "00"),
    (NOW - DAY, NOW, None),
])
def test_warmup_malformed_inputs(start, now, log):
    v = verify_warmup(start, now, log)
    assert not v.ok and not v.complete


def test_warmup_does_not_mutate():
    log = full_log()
    verify_warmup(NOW - 14 * DAY, NOW, log)
    assert log == full_log()


def done_warmup():
    return verify_warmup(NOW - 14 * DAY, NOW, full_log())


def test_mail_readiness_ok():
    v = verify_readiness("mail", FULL_PIPELINE, good_dns(), done_warmup(), "example.org")
    assert v.ok and v.complete and v.state == "WARMUP_14D_ENROLLED"


def test_social_readiness_needs_no_dns():
    assert verify_readiness("social", SOCIAL_PIPELINE).ok


@pytest.mark.parametrize("kwargs,needle", [
    ({"history": FULL_PIPELINE[:4]}, "not complete"),
    ({"dns": None}, "dns: records missing"),
    ({"warmup": None}, "warm-up not complete"),
    ({"warmup": verify_warmup(NOW - 3 * DAY, NOW, [0, 0, 2, 2])}, "warm-up not complete"),
    ({"dns": dataclasses.replace(good_dns(), dmarc=("v=DMARC1; p=none",))}, "dmarc"),
    ({"history": list(FULL_PIPELINE[:2]) + [REJECTED]}, "not complete"),
])
def test_mail_readiness_fails_closed(kwargs, needle):
    args = {"history": FULL_PIPELINE, "dns": good_dns(), "warmup": done_warmup(), **kwargs}
    v = verify_readiness("mail", args["history"], args["dns"], args["warmup"])
    assert not v.ok and v.state == REJECTED and any(needle in p for p in v.problems)
