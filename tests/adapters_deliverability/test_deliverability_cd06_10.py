"""CORE-021: CD-06..CD-10, one dedicated test per check, plus the fail-closed runner."""
from dataclasses import replace
from datetime import timedelta

from core_os.deliverability import graduation_allowed, run_all
from core_os.deliverability.registry import run_one

from .conftest import COLD, NOW, PRIMARY, _ok


def test_cd06_forward_confirmed_reverse_dns(healthy):
    p, r = healthy
    assert _ok("CD-06", p, r)
    r.data["a"]["out1.mailhost.example"] = ["192.0.2.99"]
    assert not _ok("CD-06", p, r)
    r.data["ptr"]["192.0.2.10"] = []
    assert not _ok("CD-06", p, r)
    assert not _ok("CD-06", replace(p, sending_ips=()), r)


def test_cd07_mta_sts_and_tls_rpt(healthy):
    p, r = healthy
    assert _ok("CD-07", p, r)
    r.data["txt"][f"_smtp._tls.{COLD}"] = []
    assert not _ok("CD-07", p, r)
    r.data["txt"][f"_mta-sts.{COLD}"] = ["v=STSv1"]
    assert not _ok("CD-07", p, r)


def test_cd08_mx_present_and_resolving(healthy):
    p, r = healthy
    assert _ok("CD-08", p, r)
    r.data["a"]["mx1.mailhost.example"] = []
    assert not _ok("CD-08", p, r)
    r.data["mx"][COLD] = ["."]
    assert not _ok("CD-08", p, r)
    r.data["mx"][COLD] = []
    assert not _ok("CD-08", p, r)


def test_cd09_weekly_drift_and_cloudflare_proxy_blocker(healthy):
    p, r = healthy
    assert _ok("CD-09", p, r)
    r.data["a"][f"news.{COLD}"] = ["104.16.1.1"]  # orange-clouded mail host
    assert not _ok("CD-09", p, r)
    r.data["a"][f"news.{COLD}"] = []
    assert not _ok("CD-09", replace(p, baseline_taken_at=NOW - timedelta(days=8)), r)
    assert not _ok("CD-09", replace(p, baseline=None), r)
    r.data["txt"][f"_dmarc.{COLD}"] = ["v=DMARC1; p=none"]
    detail = run_one("CD-09", p, r).detail
    assert "drift" in detail and f"_dmarc.{COLD}" in detail


def test_cd10_strict_cold_domain_isolation(healthy, keys):
    p, r = healthy
    assert _ok("CD-10", p, r)
    assert not _ok("CD-10", replace(p, cold_domain=f"go.{PRIMARY}"), r)
    assert not _ok("CD-10", replace(p, tracking_target=f"links.{PRIMARY}"), r)
    assert not _ok("CD-10", replace(p, primary_domain=""), r)
    r.data["txt"][f"s1._domainkey.{COLD}"] = [keys["primary"]]
    assert not _ok("CD-10", p, r)  # DKIM key reused from the primary domain


def test_registry_fails_closed_when_resolver_errors(healthy):
    p, r = healthy
    r.data["txt"][COLD] = TimeoutError("resolver down")
    result = run_one("CD-01", p, r)
    assert not result.passed and "could not run" in result.detail
    assert not graduation_allowed(run_all(p, r))
