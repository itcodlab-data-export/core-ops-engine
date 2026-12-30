"""CORE-021: CD-01..CD-05, one dedicated test per check (mocked DNS)."""
from dataclasses import replace

from core_os.deliverability import REGISTRY, graduation_allowed, run_all

from .conftest import COLD, PRIMARY, _ok


def test_healthy_domain_passes_all_ten_and_may_graduate(healthy):
    p, r = healthy
    report = run_all(p, r)
    assert [x.check_id for x in report.results] == [f"CD-{n:02d}" for n in range(1, 11)] == list(REGISTRY)
    assert report.failed == [] and graduation_allowed(report)


def test_cd01_spf_lookup_count_and_strict_all(healthy):
    p, r = healthy
    assert _ok("CD-01", p, r)
    many = " ".join(f"include:i{n}.example" for n in range(10))
    r.data["txt"][COLD] = [f"v=spf1 {many} -all"]
    for n in range(10):
        r.data["txt"][f"i{n}.example"] = ["v=spf1 ip4:203.0.113.1 -all"]
    assert not _ok("CD-01", p, r)  # 10 lookups: not < 10
    r.data["txt"][COLD] = ["v=spf1 include:i0.example +all"]
    assert not _ok("CD-01", p, r)
    r.data["txt"][COLD] = ["v=spf1 -all", "v=spf1 ~all"]
    assert not _ok("CD-01", p, r)


def test_cd02_dkim_needs_2048_bit_selector(healthy, keys):
    p, r = healthy
    assert _ok("CD-02", p, r)
    r.data["txt"][f"s1._domainkey.{COLD}"] = [keys["weak"]]
    assert not _ok("CD-02", p, r)
    r.data["txt"][f"s1._domainkey.{COLD}"] = []
    assert not _ok("CD-02", p, r)
    assert not _ok("CD-02", replace(p, dkim_selectors=()), r)


def test_cd03_dmarc_quarantine_or_reject_gate(healthy):
    p, r = healthy
    assert _ok("CD-03", p, r)
    r.data["txt"][f"_dmarc.{COLD}"] = ["v=DMARC1; p=reject"]
    assert _ok("CD-03", p, r)
    r.data["txt"][f"_dmarc.{COLD}"] = ["v=DMARC1; p=none"]
    assert not _ok("CD-03", p, r)
    r.data["txt"][f"_dmarc.{COLD}"] = ["v=DMARC1; p=quarantine; pct=50"]
    assert not _ok("CD-03", p, r)


def test_cd04_cold_vs_bulk_subdomain_split(healthy):
    p, r = healthy
    assert _ok("CD-04", p, r)
    assert not _ok("CD-04", replace(p, bulk_domains=(COLD,)), r)
    assert not _ok("CD-04", replace(p, bulk_domains=(f"news.{COLD}",)), r)
    assert not _ok("CD-04", replace(p, bulk_domains=(f"promo.{PRIMARY}",)), r)
    assert not _ok("CD-04", replace(p, cold_domain=f"mail.{COLD}"), r)


def test_cd05_custom_tracking_cname(healthy):
    p, r = healthy
    assert _ok("CD-05", p, r)
    r.data["cname"][f"t.{COLD}"] = []
    assert not _ok("CD-05", p, r)
    assert not _ok("CD-05", replace(p, tracking_host="t.other.example"), r)
    assert not _ok("CD-05", replace(p, tracking_host=None), r)
    assert _ok("CD-05", replace(p, tracking_host=None, extra={"tracking": "disabled"}), r)
