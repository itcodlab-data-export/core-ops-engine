"""Shared mocked-DNS fixtures for the CD-01..CD-10 tests."""
import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from core_os.deliverability import DomainProfile
from core_os.deliverability.checks_drift import snapshot
from core_os.deliverability.registry import run_one

from .fakes import FakeResolver

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
COLD, PRIMARY = "outreach-brand.example", "brand.example"


def _dkim(bits: int) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return f"v=DKIM1; k=rsa; p={base64.b64encode(der).decode()}"


@pytest.fixture(scope="module")
def keys():
    return {"strong": _dkim(2048), "weak": _dkim(1024), "primary": _dkim(2048)}


@pytest.fixture()
def healthy(keys):
    r = FakeResolver(
        txt={COLD: ["v=spf1 include:_spf.mailhost.example ip4:192.0.2.10 -all"],
             "_spf.mailhost.example": ["v=spf1 ip4:198.51.100.0/24 ~all"],
             f"s1._domainkey.{COLD}": [keys["strong"]], f"s1._domainkey.{PRIMARY}": [keys["primary"]],
             f"_dmarc.{COLD}": ["v=DMARC1; p=quarantine; rua=mailto:dmarc@reports.example"],
             f"_mta-sts.{COLD}": ["v=STSv1; id=20261230"],
             f"_smtp._tls.{COLD}": ["v=TLSRPTv1; rua=mailto:tls@reports.example"]},
        cname={f"t.{COLD}": ["tracking.mailhost.example"]},
        a={"mx1.mailhost.example": ["192.0.2.25"], "out1.mailhost.example": ["192.0.2.10"],
           f"news.{COLD}": [], f"mail.{COLD}": []},
        mx={COLD: ["mx1.mailhost.example"], PRIMARY: ["mx1.mailhost.example"]},
        ptr={"192.0.2.10": ["out1.mailhost.example"]})
    p = DomainProfile(cold_domain=COLD, primary_domain=PRIMARY, dkim_selectors=("s1",),
                      bulk_domains=(f"news.{PRIMARY}",), tracking_host=f"t.{COLD}",
                      tracking_target="tracking.mailhost.example", sending_ips=("192.0.2.10",),
                      baseline_taken_at=NOW - timedelta(days=2), now=NOW)
    return replace(p, baseline=snapshot(p, r)), r


def _ok(check_id, p, r):
    return run_one(check_id, p, r).passed
