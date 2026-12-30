"""Shared fixtures for the HITL gate tests: a controllable clock and a lock-release recorder."""
from __future__ import annotations

import secrets

import pytest

from core_os.hitl import AuditLog, HitlGate, HitlTrigger, ReviewTokenIssuer


class FakeClock:
    def __init__(self, start: float = 1_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class ReleaseRecorder:
    """Stands in for the account lease + prospect lock release. Can be told to fail N times."""

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.fail_next = 0

    def __call__(self, ticket) -> None:
        if self.fail_next:
            self.fail_next -= 1
            raise RuntimeError("lock store unavailable")
        self.calls.append(ticket.ticket_id)


@pytest.fixture()
def fake_clock():
    return FakeClock()


@pytest.fixture()
def issuer(fake_clock):
    return ReviewTokenIssuer(secrets.token_bytes(32), clock=fake_clock)


@pytest.fixture()
def gate(issuer, fake_clock):
    return HitlGate(issuer, audit=AuditLog(), clock=fake_clock)


@pytest.fixture()
def release():
    return ReleaseRecorder()


@pytest.fixture()
def open_ticket(gate, release):
    def _open(trigger=HitlTrigger.CONSENT_CONFLICT, action_key="act-1", tenant_id="tenant-a"):
        return gate.open(trigger, tenant_id=tenant_id, subject_ref="subj-hmac-01", action_key=action_key,
                         release_locks=release)
    return _open
