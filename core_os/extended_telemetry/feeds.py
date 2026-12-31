"""All seven feeds, wired. A source that is not given or fails gives a "not connected" envelope for its feed only."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from ..db import Database
from . import gate_and_quota_feeds as gates
from . import pg_source, strike_ladder
from . import watchdog_and_suppression_feeds as ws
from . import yaml_validator
from .envelope import SOURCE_FAILED, feed, not_connected

Envelope = dict[str, Any]


@dataclass(frozen=True)
class TelemetryFeeds:
    db: Database | None = None
    channels_dir: Path | None = None
    channel_enforcer: Callable[[Path], Sequence[str]] | None = None
    deliverability: Callable[[], Mapping[str, Mapping[str, Any]]] | None = None
    watchdog_reading: Callable[[], Mapping[str, Any]] | None = None
    tenant_rows: Callable[[str, tuple[int, int] | None, int], Sequence[Mapping[str, Any]]] | None = None
    issue_review_token: Callable[[str, str], str] | None = None  # (ticket_id, actor) -> one-time token
    review_bind: tuple[str, int] | None = None
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)

    def _pg(self, read: Callable[..., Any], *args: Any) -> Callable[[], Any] | None:
        return None if self.db is None else lambda: read(self.db, *args)

    def channel_validation(self) -> Envelope:
        return feed(None if self.channels_dir is None else lambda: yaml_validator.build(self.channels_dir, self.channel_enforcer),
                    lambda data: data, self.clock())

    def strikes(self, after: str = "", limit: int = 100) -> Envelope:
        return feed(self._pg(pg_source.strikes, after, limit), lambda got: strike_ladder.build(got[0], got[2], got[1]), self.clock())

    def gate_matrix(self, hours: int = 24) -> Envelope:
        checks: Mapping[str, Any] | None = None
        failed = False
        if self.deliverability is not None:
            try:
                checks = self.deliverability()
            except Exception:  # noqa: BLE001 - the matrix stays useful without the ten checks
                failed = True
        out = feed(self._pg(pg_source.runs, hours), lambda rows: gates.gate_matrix(rows, hours, checks), self.clock())
        if failed and out["data"]:
            out["data"]["deliverability"]["code"] = SOURCE_FAILED
        return out

    def rate_limits(self, after: str = "", limit: int = 100) -> Envelope:
        return feed(self._pg(pg_source.usage, after, limit), lambda got: gates.rate_limits(*got), self.clock())

    def watchdog(self) -> Envelope:
        now = self.clock()
        return feed(self.watchdog_reading, lambda r: ws.watchdog(r, now), now)

    def suppression(self, cursor: str | None = None, limit: int = 50, tenant_ref: str | None = None) -> Envelope:
        before = ws.decode_cursor(cursor)  # a bad cursor is the caller's mistake and raises ValueError
        if tenant_ref is None:
            return feed(self._pg(pg_source.suppression, before, limit), lambda got: ws.suppression(
                got[0], limit, scope="global", version=got[1], total=got[2]), self.clock())
        port = self.tenant_rows
        return feed(None if port is None else lambda: port(tenant_ref, before, limit + 1),
                    lambda rows: ws.suppression(rows, limit, scope="tenant", tenant_ref=tenant_ref), self.clock())

    def review_link(self, ticket_id: str, actor: str) -> Envelope:
        """The address is checked before a token is made. A public address raises, it is never just "not connected"."""
        now, port = self.clock(), self.issue_review_token
        if port is None or self.review_bind is None:
            return not_connected(now)
        host, number = ws.check_bind(*self.review_bind)
        return feed(lambda: port(ticket_id, actor), lambda token: ws.review_link(ticket_id, token, host, number, now), now)
