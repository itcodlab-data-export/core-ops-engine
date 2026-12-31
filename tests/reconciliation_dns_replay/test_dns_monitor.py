"""D5-MEGA: CD-09 DNS drift sentinel, Cloudflare orange-cloud block, CD-05/06 reputation gate."""
from dataclasses import replace
from datetime import timedelta

import pytest

from core_os.dns_monitor import BlacklistGuard, MonitoredDomain, detect_drift, take_snapshot
from core_os.dns_monitor.cloudflare import cname_is_proxied, ip_is_proxied

from .fakes import NOW, Boom, Reputation, Resolver, dkim_record

DOM = "outreach.example"
MD = MonitoredDomain(domain=DOM, dkim_selectors=("s1",), mailboxes=("acct-1", "acct-2", "acct-3"), region="US",
                     tracking_host=f"t.{DOM}", mail_hosts=(f"news.{DOM}",))


@pytest.fixture(scope="module")
def keys():
    return {"strong": dkim_record(2048), "weak": dkim_record(1024)}


@pytest.fixture()
def zone(keys):
    r = Resolver(
        txt={DOM: ["v=spf1 include:_spf.mailhost.example ip4:192.0.2.10 -all"],
             "_spf.mailhost.example": ["v=spf1 ip4:198.51.100.0/24 ~all"],
             f"s1._domainkey.{DOM}": [keys["strong"]], f"_dmarc.{DOM}": ["v=DMARC1; p=quarantine"]},
        cname={f"t.{DOM}": ["tracking.mailhost.example"]},
        a={"mx1.mailhost.example": ["192.0.2.25"], f"news.{DOM}": ["192.0.2.30"]},
        mx={DOM: ["mx1.mailhost.example"]})
    return r, take_snapshot(r, MD, NOW - timedelta(days=3))


def _codes(report):
    return {f.code for f in report.findings if f.severity == "CRITICAL"}


def test_clean_zone_has_no_drift_and_no_directive(zone):
    r, base = zone
    assert base.spf_lookups == 1 and base.dkim_bits == {"s1": 2048} and base.dmarc_policy == "quarantine"
    report = detect_drift(r, MD, base, NOW)
    assert not report.critical and report.directive is None


def test_spf_ten_lookups_is_permerror_block(zone):
    r, base = zone
    r.data["txt"][DOM] = ["v=spf1 " + " ".join(f"include:i{n}.example" for n in range(10)) + " -all"]
    for n in range(10):
        r.data["txt"][f"i{n}.example"] = ["v=spf1 ip4:203.0.113.1 -all"]
    report = detect_drift(r, MD, base, NOW)
    assert "SPF_LOOKUP_LIMIT" in _codes(report) and report.directive["type"] == "DNS_DRIFT_CRITICAL"
    r.data["txt"][DOM] = ["v=spf1 include:loop.example -all"]
    r.data["txt"]["loop.example"] = ["v=spf1 include:loop.example -all"]
    assert "SPF_PERMERROR" in _codes(detect_drift(r, MD, base, NOW))


@pytest.mark.parametrize("mutate,code", [
    (lambda r: r.data["a"].__setitem__("mx1.mailhost.example", ["104.16.5.5"]), "CLOUDFLARE_PROXIED_MAIL_A"),
    (lambda r: r.data["a"].__setitem__(f"news.{DOM}", ["2606:4700::1"]), "CLOUDFLARE_PROXIED_MAIL_A"),
    (lambda r: r.data["cname"].__setitem__(f"news.{DOM}", [f"news.{DOM}.cdn.cloudflare.net"]),
     "CLOUDFLARE_PROXIED_MAIL_CNAME"),
    (lambda r: r.data["txt"].__setitem__(DOM, ["v=spf1 ip4:104.16.0.0/16 -all"]), "CLOUDFLARE_RANGE_IN_SPF")])
def test_cloudflare_orange_cloud_on_mail_records_pauses_domain(zone, mutate, code):
    r, base = zone
    mutate(r)
    report = detect_drift(r, MD, base, NOW)
    assert code in _codes(report)
    assert report.directive["action"] == "PAUSE" and report.directive["accounts"] == ["acct-1", "acct-2", "acct-3"]


@pytest.mark.parametrize("mutate,code", [
    (lambda r, k: r.data["txt"].__setitem__(f"_dmarc.{DOM}", ["v=DMARC1; p=none"]), "DMARC_MISSING_OR_WEAK"),
    (lambda r, k: r.data["txt"].__setitem__(f"_dmarc.{DOM}", []), "DMARC_MISSING_OR_WEAK"),
    (lambda r, k: r.data["txt"].__setitem__(f"s1._domainkey.{DOM}", [k["weak"]]), "DKIM_WEAK_OR_MISSING"),
    (lambda r, k: r.data["mx"].__setitem__(DOM, ["mx9.elsewhere.example"]), "MX_CHANGED"),
    (lambda r, k: r.data["cname"].__setitem__(f"t.{DOM}", ["other.example"]), "TRACKING_CNAME_CHANGED"),
    (lambda r, k: r.data["txt"].__setitem__(DOM, TimeoutError("resolver down")), "SNAPSHOT_FAILED")])
def test_weakened_auth_or_changed_records_are_critical(zone, keys, mutate, code):
    r, base = zone
    mutate(r, keys)
    assert code in _codes(detect_drift(r, MD, base, NOW))


def test_dmarc_reject_to_quarantine_counts_as_weakened(zone):
    r, base = zone
    strict = replace(base, dmarc_policy="reject")
    assert "DMARC_WEAKENED" in _codes(detect_drift(r, MD, strict, NOW))


def test_weekly_baseline_and_harmless_change_is_warning_only(zone):
    r, base = zone
    assert "BASELINE_STALE" in _codes(detect_drift(r, MD, replace(base, taken_at=NOW - timedelta(days=8)), NOW))
    assert "NO_BASELINE" in _codes(detect_drift(r, MD, None, NOW))
    r.data["a"][f"news.{DOM}"] = ["192.0.2.31"]
    report = detect_drift(r, MD, base, NOW)
    assert not report.critical and report.directive is None
    assert [f.code for f in report.findings] == ["DNS_CHANGED"]


def test_cloudflare_helpers():
    assert ip_is_proxied("172.67.1.1") and ip_is_proxied("104.16.0.0/16") and not ip_is_proxied("192.0.2.1")
    assert not ip_is_proxied("not-an-ip") and cname_is_proxied("x.cdn.cloudflare.net.")


CLEAN = ({"spamhaus_dbl": False, "spamhaus_zen": False, "surbl": False}, 0.02)
STANDBY = [MonitoredDomain("standby-us.example", ("s1",), ("acct-9",), "US"),
           MonitoredDomain("standby-us-dirty.example", ("s1",), ("acct-8",), "US"),
           MonitoredDomain("standby-in.example", ("s1",), ("acct-7",), "IN")]


def _guard(row):
    return BlacklistGuard(Reputation({DOM: row, "standby-us.example": CLEAN, "standby-in.example": CLEAN,
                                      "standby-us-dirty.example": ({**CLEAN[0], "surbl": True}, 0.01)}))


def test_reputation_healthy_domain_keeps_running():
    d = _guard(CLEAN).evaluate(MD, STANDBY, NOW)
    assert d.status == "HEALTHY" and d.quarantine == () and d.review_request is None


@pytest.mark.parametrize("row,reason", [
    (({**CLEAN[0], "spamhaus_dbl": True}, 0.01), "LISTED:spamhaus_dbl"),
    (({**CLEAN[0], "surbl": True}, 0.01), "LISTED:surbl"),
    ((CLEAN[0], 0.10), "SPAM_RATE_AT_OR_ABOVE_0.10PCT"),
    ((CLEAN[0], float("nan")), "SPAM_RATE_AT_OR_ABOVE_0.10PCT"),
    (({"spamhaus_dbl": False}, 0.01), "MISSING_ANSWER:surbl"),
    (Boom(), "REPUTATION_CHECK_FAILED:Boom")])
def test_degraded_domain_quarantines_only_its_mailboxes_and_asks_human(row, reason):
    d = _guard(row).evaluate(MD, STANDBY, NOW)
    assert d.status == "QUARANTINED" and reason in d.reasons
    assert d.quarantine == ("acct-1", "acct-2", "acct-3")  # blast radius = this domain only
    req = d.review_request
    assert req["trigger"] == "NEEDS_HUMAN_VERIFY" and req["auto_swap"] is False
    assert req["standby_candidates"] == ["standby-us.example"]  # same region, itself clean
    with pytest.raises(ValueError):
        BlacklistGuard(Reputation({}), ceiling_pct=0.5)
