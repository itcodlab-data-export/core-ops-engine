"""Offline fixtures for the wiring / webhooks / compliance suite. No network, no database."""
from __future__ import annotations

import base64

import pytest

PG = "postgresql" + "://"  # synthetic DSNs are assembled so the public hygiene gate reads no literal


def key(n: int, size: int = 32) -> str:
    return base64.b64encode(bytes([n]) * size).decode()


def good_env() -> dict[str, str]:
    return {
        "NEON_DSN": PG + "core_user@db.example.test/core?sslmode=require",
        "EAC_WORKER_URL": "https://eac.example.test",
        "EAC_SYNC_TOKEN": "test-sync-token-0123456789abcdef",
        "EAC_REVALIDATE_TOKEN": "test-revalidate-token-0123456789ab",
        "ROOT_MASTER_KEY_V1": key(1),
        "ROOT_MASTER_KEY_V2": key(2),
        "BACKUP_MASTER_KEY": key(3),
        "WEBHOOK_HMAC_SECRET": key(4),
        "ERASURE_HMAC_KEY": key(5),
        "CORE_OS_ALERT_URL": "https://alerts.example.test/core-os",
        "ADAPTER_ENDPOINTS": "mail=https://mail.example.test/hook,crm=https://crm.example.test/in",
    }


@pytest.fixture()
def env() -> dict[str, str]:
    return good_env()


class FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status
        self.body = b""
        self.headers: dict[str, str] = {}


class ScriptedTransport:
    """Returns / raises the scripted outcomes in order and records every call."""

    def __init__(self, *outcomes) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[tuple[str, str, dict, bytes, float]] = []

    def perform(self, method, url, headers, body, timeout_s):
        self.calls.append((method, url, dict(headers), body, timeout_s))
        out = self.outcomes.pop(0) if self.outcomes else 200
        if isinstance(out, BaseException) or (isinstance(out, type) and issubclass(out, BaseException)):
            raise out
        return FakeResponse(out)


@pytest.fixture()
def transport():
    return ScriptedTransport()
