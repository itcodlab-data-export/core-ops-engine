"""The seven extended feeds behind one facade. Every feed answers the same envelope:

  {"connected": bool, "code": str | None, "generated_at": datetime, "data": {...} | None}

Not connected means data is None and code says why. Nothing is estimated.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Callable

from . import feed_accounts, feed_channels, feed_gates, feed_suppression, feed_watchdog, review_links
from .errors import BridgeError, InvalidInput, NotConnected
from .ports import NOT_CONNECTED, PORT_DATA_INVALID, WatchdogReading, read_port
from .service_aggregator import ControlBridge

Envelope = dict[str, Any]
MAX_PAGE = 200


@dataclass(frozen=True)
class ExtendedFeeds:
    bridge: ControlBridge

    def _wrap(self, data: Any = None, code: str | None = None) -> Envelope:
        return {"connected": code is None, "code": code, "generated_at": self.bridge.clock(), "data": data}

    def _core(self, read: Callable[..., Any], *args: Any) -> Envelope:
        """A feed over core tables. No database wired = not connected; a database error = 503."""
        try:
            with self.bridge.core() as db:
                return self._wrap(read(db, *args))
        except NotConnected:
            return self._wrap(code=NOT_CONNECTED)

    @staticmethod
    def _limit(limit: int) -> int:
        if isinstance(limit, bool) or not 1 <= limit <= MAX_PAGE:
            raise InvalidInput("LIMIT_INVALID")
        return limit

    def channel_validation(self) -> Envelope:
        if not self.bridge.channels_dir.is_dir():
            return self._wrap(code=NOT_CONNECTED)
        try:
            return self._wrap(feed_channels.read(self.bridge.channels_dir, self.bridge.external.channel_validator))
        except OSError:
            raise BridgeError("CHANNEL_FILES_UNREADABLE") from None

    def strike_ladder(self, after: str = "", limit: int = 100) -> Envelope:
        return self._core(feed_accounts.strikes, after, self._limit(limit))

    def gate_matrix(self, hours: int = 24) -> Envelope:
        if isinstance(hours, bool) or not 1 <= hours <= feed_gates.MAX_HOURS:
            raise InvalidInput("WINDOW_INVALID")
        return self._core(feed_gates.read, hours, read_port(self.bridge.external.deliverability))

    def rate_limits(self, after: str = "", limit: int = 100) -> Envelope:
        return self._core(feed_accounts.usage, after, self._limit(limit))

    def watchdog(self) -> Envelope:
        got = read_port(self.bridge.external.watchdog)
        if not got.connected:
            return self._wrap(code=got.code)
        if not isinstance(got.value, WatchdogReading) or (got.value.heartbeat_at and not got.value.heartbeat_at.tzinfo):
            return self._wrap(code=PORT_DATA_INVALID)
        return self._wrap(feed_watchdog.read(got.value, self.bridge.clock()))

    def suppression(self, scope: str = "global", tenant_ref: str | None = None, cursor: str | None = None,
                    limit: int = 50) -> Envelope:
        limit, before = self._limit(limit), feed_suppression.decode_cursor(cursor)
        if scope == "global" and tenant_ref is None:
            def read(db: Any) -> Any:
                rows, version, total = feed_suppression.global_rows(db, before, limit + 1)
                return feed_suppression.page("global", rows, limit, version, total)
            return self._core(read)
        if scope != "tenant" or not tenant_ref or not review_links.REF.fullmatch(tenant_ref):
            raise InvalidInput("SCOPE_INVALID")
        got = read_port(self.bridge.external.tenant_suppression, tenant_ref, before, limit + 1)
        if not got.connected:
            return self._wrap(code=got.code)
        return self._wrap(feed_suppression.page("tenant", [asdict(r) for r in got.value], limit, None, None))

    def review_link(self, ticket_id: str, actor: str) -> Envelope:
        """Issues a fresh token, which cancels the previous one. The address is checked before that happens."""
        approvals, bind = self.bridge.external.approvals, self.bridge.review_bind
        if approvals is None or bind is None:
            return self._wrap(code=NOT_CONNECTED)
        review_links.check_bind(*bind)
        issued = self.bridge.clock()
        link = review_links.build(ticket_id, approvals.request_token(ticket_id, actor), bind, issued)
        return self._wrap({"ticket_id": link.ticket_id, "url": link.url, "expires_at": link.expires_at})
