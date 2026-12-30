"""Test doubles: a recording HTTP transport and an in-memory DNS resolver. No network."""
from __future__ import annotations

from core_os.adapters.base import EndpointConfig, TransportResponse
from core_os.mbc import Job

ENV = {"MAIL_ENGINE_BASE_URL": "https://mail-engine.example.test", "MAIL_ENGINE_TOKEN": "test-mail-token",
       "SIGNAL_BASE_URL": "https://leads.example.test/api", "SIGNAL_TOKEN": "test-signal-token",
       "ANALYTICS_BASE_URL": "https://graph.example.test/v1", "ANALYTICS_TOKEN": "test-analytics-token",
       "MEDIA_ENGINE_BASE_URL": "https://media.example.test", "MEDIA_ENGINE_TOKEN": "test-media-token",
       "A10_WEBHOOK_SECRET": "test-a10-webhook-secret-0123456789abcdef"}
KEY = b"k" * 32
SIGN_KEY = b"s" * 32


def cfg(prefix: str) -> EndpointConfig:
    return EndpointConfig.from_env(prefix, ENV)


class FakeTransport:
    def __init__(self, *responses: TransportResponse) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict, dict | None]] = []

    def request(self, method, url, *, headers, json_body=None):
        self.calls.append((method, url, dict(headers), json_body))
        if not self.responses:
            raise AssertionError("unexpected transport call")
        return self.responses.pop(0)


def resp(code: int, **body) -> TransportResponse:
    return TransportResponse(code, body)


def job(**over) -> Job:
    base = dict(job_id="job-1", branch="b1", account_id="acct-1", prospect_key="pk_1", contact_hmac="c" * 64,
                jurisdiction="US", platform="mail", channel="mail", action="send_email", state="DISPATCHING",
                fencing_token=3, lease_generation_id=None, lease_owner="w1",
                payload={"template_ref": "tpl-1", "safety_flags": {f"L{n}": True for n in range(1, 10)}})
    base.update(over)
    return Job(**base)


class FakeResolver:
    def __init__(self, txt=None, cname=None, a=None, mx=None, ptr=None) -> None:
        self.data = {"txt": dict(txt or {}), "cname": dict(cname or {}), "a": dict(a or {}),
                     "mx": dict(mx or {}), "ptr": dict(ptr or {})}

    def _get(self, kind, name):
        value = self.data[kind].get(name.lower().rstrip("."), [])
        if isinstance(value, Exception):
            raise value
        return list(value)

    def txt(self, name):
        return self._get("txt", name)

    def cname(self, name):
        return self._get("cname", name)

    def a(self, name):
        return self._get("a", name)

    def mx(self, name):
        return self._get("mx", name)

    def ptr(self, ip):
        return self._get("ptr", ip)
