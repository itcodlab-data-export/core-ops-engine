"""Shared helpers for the D4 suites: a breakable copy of channels/ and synthetic onboarding inputs."""
from __future__ import annotations

import base64
import os
import shutil
from datetime import date
from pathlib import Path

from core_os.cluster.channel_loader import CHANNELS_DIR
from core_os.onboarding import dns_check
from core_os.onboarding.models import HumanApproval, OAuthGrant, OnboardingRequest

ALL_CHANNELS = ("_plugin_template", "email", "linkedin_official_api", "meta_official_api", "x_official_api")


def copy_channels(tmp_path: Path) -> Path:
    root = tmp_path / "channels"
    shutil.copytree(CHANNELS_DIR, root)
    return root


def edit(root: Path, channel: str, file: str, old: str, new: str) -> None:
    path = root / channel / file
    text = path.read_text(encoding="utf-8")
    assert old in text, f"{old!r} not in {channel}/{file}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


def enable(root: Path, channel: str) -> None:
    edit(root, channel, "policy.yaml", "enabled: false", "enabled: true")


ACCESS = "test-access-" + base64.urlsafe_b64encode(os.urandom(18)).decode()
REFRESH = "test-refresh-" + base64.urlsafe_b64encode(os.urandom(18)).decode()
SEED = "TESTSEEDJBSWY3DPEHPK3PXP"
VERIFY = "verify-placeholder-001"
START = date(2026, 12, 30)


def good_records(**kw) -> dns_check.DnsRecords:
    base = dict(txt=(f"core-ops-verify={VERIFY}", "v=spf1 include:spf.provider.example ~all"),
                mx=("10 mx.provider.example",), dkim={"s1": "v=DKIM1; k=rsa; p=MIIBIjANBgkq"},
                dmarc="v=DMARC1; p=quarantine; rua=mailto:dmarc@example.net")
    base.update(kw)
    return dns_check.DnsRecords(**base)


class Probe:
    def __init__(self, records=None, fail=False):
        self.records, self.fail, self.calls = records or good_records(), fail, []

    def lookup(self, domain):
        self.calls.append(domain)
        if self.fail:
            raise TimeoutError("dns timeout")
        return self.records


def request(**kw) -> OnboardingRequest:
    base = dict(workspace_id="ws-1", account_id="acct-ws-1", branch="mail-b1", channel="email",
                provider="google_workspace", sending_domain="outreach.example.net", primary_domain="example.com",
                verification_token=VERIFY, owner_authorized=True, spf_include="spf.provider.example")
    base.update(kw)
    return OnboardingRequest(**base)


def approval(**kw):
    return HumanApproval(**{"approver_id": "owner", "approved": True, "ticket_ref": "HITL-1", **kw})


def grant(**kw):
    base = dict(provider="google_workspace", scopes=("mail.send", "mail.read"), access_token=ACCESS,
                refresh_token=REFRESH, totp_seed=SEED)
    base.update(kw)
    return OAuthGrant(**base)


def run_all(p, probe=None, g=None, a=None):
    p.begin()
    p.check_dns(probe or Probe())
    p.approve(a or approval(), g or grant())
    p.enroll_warmup(START)


