"""CORE-022: DNS deliverability, domain isolation and the 14-day warm-up tiers."""
from datetime import timedelta

import pytest

from core_os import safety_guard
from core_os.onboarding import dns_check, warmup
from core_os.onboarding.models import OnboardingRejected, State

from .helpers_d4 import START, VERIFY, Probe, good_records, request


DNS_CASES = [
    ({"sending_domain": "example.com"}, None, "isolated"),
    ({"sending_domain": "Outreach.Example.NET"}, None, "valid"),
    ({"primary_domain": "mail.outreach.example.net"}, None, "isolated"),
    ({"sending_domain": "not a domain"}, None, "valid"),
    ({}, {"txt": ("v=spf1 ~all",)}, "ownership"),
    ({}, {"txt": (f"core-ops-verify={VERIFY}",)}, "SPF"),
    ({}, {"txt": (f"core-ops-verify={VERIFY}", "v=spf1 a ~all", "v=spf1 mx ~all")}, "SPF"),
    ({}, {"txt": (f"core-ops-verify={VERIFY}", "v=spf1 include:spf.provider.example +all")}, "-all"),
    ({}, {"txt": (f"core-ops-verify={VERIFY}", "v=spf1 include:other.example ~all")}, "provider"),
    ({}, {"mx": ()}, "MX"),
    ({}, {"dkim": {}}, "DKIM"),
    ({}, {"dkim": {"s1": "v=DKIM1; k=rsa"}}, "DKIM"),
    ({}, {"dmarc": None}, "DMARC"),
    ({}, {"dmarc": "v=DMARC1; p=allow"}, "DMARC"),
]


@pytest.mark.parametrize("req_kw,rec_kw,needle", DNS_CASES)
def test_dns_check_rejects_fail_closed(make, domains, req_kw, rec_kw, needle):
    p = make(request(**req_kw))
    p.begin()
    with pytest.raises(OnboardingRejected):
        p.check_dns(Probe(good_records(**(rec_kw or {}))))
    assert p.state is State.REJECTED_FAIL_CLOSED and domains.owner(p.request.sending_domain) is None
    assert needle in p.reason


def test_dns_probe_error_rejects(make):
    p = make()
    p.begin()
    with pytest.raises(OnboardingRejected):
        p.check_dns(Probe(fail=True))
    assert "TimeoutError" in p.reason


def test_warmup_tiers_follow_shield_ramp():
    plan = warmup.schedule(START)
    assert [d.daily_cap for d in plan] == [0, 0, 2, 2, 2, 2, 2, 5, 5, 5, 5, 5, 5, 5]
    assert [d.day for d in plan] == list(range(1, 15)) and plan[-1].on == START + timedelta(days=13)
    assert [(t.first_day, t.last_day, t.daily_cap) for t in warmup.tiers(START)] == [(1, 2, 0), (3, 7, 2),
                                                                                     (8, 14, 5)]
    assert warmup.graduation_date(START) == START + timedelta(days=14)
    assert warmup.cap_for_day(14) == safety_guard.CEILINGS["mail_daily"] and warmup.cap_for_day(-1) == 0


def test_warmup_refuses_a_falling_or_too_high_ramp(monkeypatch):
    monkeypatch.setattr(safety_guard, "WARMUP_RAMP", ((2, 5), (7, 2), (14, 5)))
    with pytest.raises(ValueError):
        warmup.schedule(START)
    monkeypatch.setattr(safety_guard, "WARMUP_RAMP", ((2, 0), (7, 2), (14, 99)))
    with pytest.raises(ValueError):
        warmup.schedule(START)


def test_isolation_helper_and_registry():
    assert dns_check.check_isolation("outreach.example.net", "example.com") == []
    assert dns_check.check_isolation("example.com", "mail.example.com")
    reg = dns_check.DomainRegistry()
    assert reg.claim("d.example", "w1") and reg.claim("d.example", "w1") and not reg.claim("d.example", "w2")
    reg.release("d.example", "w2")
    assert reg.owner("d.example") == "w1"
    reg.release("d.example", "w1")
    assert reg.owner("d.example") is None
    assert isinstance(Probe(), dns_check.DnsProbe)
