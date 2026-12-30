"""Fakes for the CORE-017 / CORE-018 tests. No network, no real clock waits."""
from __future__ import annotations

from core_os.transport import HTTPResponse, TransportNetworkError, TransportTimeout


class ScriptedTransport:
    """Returns (or raises) the scripted outcomes in order and records every call."""

    def __init__(self, *outcomes) -> None:
        self.outcomes = list(outcomes)
        self.calls: list = []

    def perform(self, request, *, timeout_s, egress):
        self.calls.append((request, timeout_s, egress))
        item = self.outcomes.pop(0) if self.outcomes else 200
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, HTTPResponse):
            return item
        return HTTPResponse(int(item))


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Sleeps:
    def __init__(self) -> None:
        self.delays: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


class FlagProbe:
    def __init__(self, name: str, ok: bool = True, boom: bool = False) -> None:
        self.name, self.ok, self.boom = name, ok, boom

    def check(self) -> bool:
        if self.boom:
            raise RuntimeError("probe crashed")
        return self.ok


class RecordingPoster:
    def __init__(self, fail: bool = False) -> None:
        self.posts: list = []
        self.fail = fail

    def __call__(self, url, body, headers) -> None:
        if self.fail:
            raise ConnectionError("down")
        self.posts.append((url, body, dict(headers)))


TIMEOUT = TransportTimeout("t")
NETWORK = TransportNetworkError("n")
