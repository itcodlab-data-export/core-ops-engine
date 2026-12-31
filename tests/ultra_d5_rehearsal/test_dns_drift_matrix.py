"""Wave 2: multi-domain DNS drift matrix with blast-radius containment."""
import pytest

from core_os.deliverability_rehearsal import DomainRecords, evaluate_matrix
from core_os.deliverability_rehearsal.dns_drift_matrix import judge, proxied

GOOD = DomainRecords("a.example", spf_lookups=3, dmarc_policy="quarantine", mail_targets=("192.0.2.25",),
                     spf_networks=("198.51.100.0/24",))


def rec(**over):
    data = dict(domain="a.example", spf_lookups=3, dmarc_policy="quarantine", mail_targets=("192.0.2.25",),
                spf_networks=("198.51.100.0/24",))
    data.update(over)
    return DomainRecords(**data)


def test_healthy_domain_ok():
    assert judge(GOOD, GOOD) == ()


@pytest.mark.parametrize("n,code", [(9, None), (10, "SPF_LOOKUP_LIMIT"), (11, "SPF_LOOKUP_LIMIT"),
                                    (None, "SPF_PERMERROR"), (0, None)])
def test_spf_lookup_ceiling(n, code):
    codes = judge(GOOD, rec(spf_lookups=n))
    assert (code in codes) if code else codes == ()


@pytest.mark.parametrize("base,cur,code", [
    ("quarantine", "none", "DMARC_MISSING_OR_WEAK"), ("reject", "none", "DMARC_MISSING_OR_WEAK"),
    ("quarantine", None, "DMARC_MISSING_OR_WEAK"), ("reject", "quarantine", "DMARC_REGRESSED"),
    ("quarantine", "weird", "DMARC_MISSING_OR_WEAK"), ("reject", "REJECT", None),
    ("quarantine", "reject", None), ("none", "quarantine", None)])
def test_dmarc_policy_regressions(base, cur, code):
    codes = judge(rec(dmarc_policy=base), rec(dmarc_policy=cur))
    assert (code in codes) if code else codes == ()


@pytest.mark.parametrize("target,hit", [
    ("104.16.1.1", True), ("172.67.10.10", True), ("162.158.0.1", True), ("2606:4700::6810:1", True),
    ("mail.a.example.cdn.cloudflare.net", True), ("MAIL.A.EXAMPLE.CDN.CLOUDFLARE.NET.", True),
    ("192.0.2.25", False), ("198.51.100.7", False), ("2001:db8::1", False), ("mx.mailhost.example", False),
    ("not-an-address", False)])
def test_cloudflare_orange_cloud_mail_records(target, hit):
    codes = judge(GOOD, rec(mail_targets=(target,)))
    assert ("CLOUDFLARE_PROXIED_MAIL_RECORD" in codes) is hit
    assert proxied(target) is hit


@pytest.mark.parametrize("net,hit", [("104.16.0.0/16", True), ("104.0.0.0/8", True), ("203.0.113.0/24", False)])
def test_cloudflare_ranges_in_spf(net, hit):
    assert ("CLOUDFLARE_RANGE_IN_SPF" in judge(GOOD, rec(spf_networks=(net,)))) is hit


def test_missing_records_and_baseline():
    assert judge(GOOD, None) == ("RECORDS_UNAVAILABLE",)
    assert judge(None, GOOD) == ("NO_BASELINE",)


def test_matrix_pauses_only_bad_domains():
    base = {d: rec(domain=d) for d in ("a.example", "b.example", "c.example")}
    cur = {"a.example": rec(domain="a.example"), "b.example": rec(domain="b.example", spf_lookups=12),
           "c.example": rec(domain="c.example", mail_targets=("104.16.2.2",))}
    m = evaluate_matrix(base, cur)
    assert m.paused() == ["b.example", "c.example"]
    assert m.summary == {"domains": 3, "paused": 2, "ok": 1}
    assert [r.domain for r in m.rows] == sorted(base)


def test_matrix_handles_new_and_vanished_domains():
    m = evaluate_matrix({"old.example": GOOD}, {"new.example": rec(domain="new.example")})
    assert {r.domain: r.codes for r in m.rows} == {"new.example": ("NO_BASELINE",),
                                                    "old.example": ("RECORDS_UNAVAILABLE",)}


def test_matrix_multiple_codes_on_one_domain():
    bad = rec(spf_lookups=None, dmarc_policy="none", mail_targets=("104.16.3.3",), spf_networks=("172.64.0.0/13",))
    codes = judge(GOOD, bad)
    assert set(codes) == {"SPF_PERMERROR", "DMARC_MISSING_OR_WEAK", "CLOUDFLARE_PROXIED_MAIL_RECORD",
                          "CLOUDFLARE_RANGE_IN_SPF"}


def test_matrix_is_deterministic():
    base = {f"d{i}.example": rec(domain=f"d{i}.example") for i in range(20)}
    cur = {k: (rec(domain=k, spf_lookups=10) if i % 3 == 0 else v) for i, (k, v) in enumerate(sorted(base.items()))}
    assert evaluate_matrix(base, cur) == evaluate_matrix(dict(reversed(list(base.items()))), cur)
    assert evaluate_matrix(base, cur).summary["paused"] == 7
