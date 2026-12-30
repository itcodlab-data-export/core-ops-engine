"""Real-network adapter protocols and the Neon pool policy.

core_os never imports an HTTP library here (gate R12). A concrete transport is injected
by the deployment; tests inject fakes. The Neon policy keeps the free-tier compute able
to auto-suspend after 5 idle minutes: Idle-Zero-Poll + Claim-All-Then-Close.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping, Protocol, TypeVar

from ..errors import CoreOSError

NEON_AUTOSUSPEND_S = 300
T = TypeVar("T")


class BindingError(CoreOSError):
    """A network binding or pool policy is unsafe. Fail closed: do not start."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)


class HttpTransport(Protocol):
    """Performs one HTTP request. Raises TimeoutError on timeout, OSError on network failure."""

    def perform(self, method: str, url: str, headers: Mapping[str, str], body: bytes,
                timeout_s: float) -> HttpResponse: ...


class AlertSink(Protocol):
    """Posts one short operator alert (for example to an ntfy topic). Zero PII in text."""

    def post(self, title: str, text: str) -> None: ...


class HttpAlertSink:
    """AlertSink over an injected transport; the URL comes from settings, never hardcoded."""

    def __init__(self, transport: HttpTransport, url: str, timeout_s: float = 5.0) -> None:
        self._transport = transport
        self._url = url
        self._timeout = timeout_s

    def __repr__(self) -> str:
        return "HttpAlertSink(url=[REDACTED])"

    def post(self, title: str, text: str) -> None:
        safe_title = " ".join(title.split())[:120]  # no CR/LF header injection
        resp = self._transport.perform("POST", self._url, {"title": safe_title},
                                       text[:1000].encode("utf-8"), self._timeout)
        if not 200 <= resp.status < 300:
            raise BindingError(f"alert sink answered {resp.status}")


@dataclass(frozen=True)
class NeonPoolPolicy:
    """Bounded, idle-zero pool policy. min_size must be 0 so Neon can auto-suspend."""

    min_size: int = 0
    max_size: int = 4
    max_idle_s: int = 60
    connect_timeout_s: int = 10
    idle_poll: bool = False  # Idle-Zero-Poll: no query while the queue is empty

    def validate(self) -> "NeonPoolPolicy":
        if self.min_size != 0:
            raise BindingError("pool min_size must be 0 (idle connections block Neon auto-suspend)")
        if not 1 <= self.max_size <= 10:
            raise BindingError("pool max_size must be 1..10")
        if not 0 < self.max_idle_s < NEON_AUTOSUSPEND_S:
            raise BindingError("pool max_idle_s must be below the 300 s Neon auto-suspend window")
        if not 1 <= self.connect_timeout_s <= 30:
            raise BindingError("connect_timeout_s must be 1..30")
        if self.idle_poll:
            raise BindingError("idle polling keeps Neon awake; use wake-on-work instead")
        return self


class SessionFactory(Protocol):
    def session(self): ...  # context manager yielding one connection (core_os.db.Database)


def claim_all_then_close(db: SessionFactory, claim: Callable[[object], Iterable[T]],
                         work: Callable[[T], None]) -> int:
    """Claim the whole batch in one short session, close it, then run external work.

    No connection stays open while work() talks to the network.
    """
    with db.session() as conn:
        batch = list(claim(conn))
    for item in batch:
        work(item)
    return len(batch)


def should_poll(queue_hint: int | None) -> bool:
    """Idle-Zero-Poll: only touch Neon when a wake hint says work exists."""
    return bool(queue_hint and queue_hint > 0)
