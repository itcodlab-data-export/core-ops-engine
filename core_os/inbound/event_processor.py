"""Layer 7 closed inbound return loop: validate -> dedup -> one atomic state change + outbox.

Event classes and what each one does (contacts are HMACs, never raw addresses):
  REPLY                     suppress (REPLIED), stop the sequence, release the prospect lock
  OPT_OUT                   suppress (OPT_OUT), release the prospect lock
  HARD_BOUNCE_5XX           suppress at once (HARD_BOUNCE)
  SOFT_BOUNCE_4XX           strike 1/2/3 -> next eligible +4 h / +24 h / +72 h; strike 4 suppresses
  SECURITY_ALERT            hold the account
  PROVIDER_SENT_RECONCILED  resolve an UNKNOWN / RECONCILIATION_REQUIRED execution (the only way)

Every suppression bumps a monotonic `suppression_version` and queues a suppression push. The
handler works on a deep copy; the copy replaces the live state and the outbox drafts commit only
after every step succeeded, so a failure leaves state and outbox exactly as they were.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from ..errors import InboundRejected
from .event_handlers import (ALLOWED_SOURCES, HANDLERS, HARD, MAX_AGE, MAX_FUTURE_SKEW, OPT_OUT, RECONCILED,
                             REPLY, SECURITY, SOFT, SOFT_BOUNCE_BACKOFF, InboundState)
from .transactional_outbox import OutboxStore, validate_draft

__all__ = ["ALLOWED_SOURCES", "HARD", "OPT_OUT", "RECONCILED", "REPLY", "SECURITY", "SOFT", "SOFT_BOUNCE_BACKOFF",
           "EventProcessor", "InboundResult", "InboundState", "canonical", "sign"]


def canonical(event: Mapping[str, Any]) -> bytes:
    body = {k: event.get(k) for k in ("event_id", "source", "event_ts", "type", "payload")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign(event: Mapping[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical(event), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class InboundResult:
    status: str               # PROCESSED | DUPLICATE
    action: str
    outbox_ids: tuple[int, ...] = ()


class EventProcessor:
    def __init__(self, source_keys: Mapping[str, bytes], *, outbox: OutboxStore | None = None,
                 state: InboundState | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        if not source_keys or any(len(k) < 32 for k in source_keys.values()):
            raise ValueError("every source signing key must be at least 32 bytes")
        self._keys = dict(source_keys)
        self.outbox = outbox if outbox is not None else OutboxStore()
        self.state = state if state is not None else InboundState()
        self.clock = clock

    def __repr__(self) -> str:
        return f"EventProcessor(sources={sorted(self._keys)}, keys=[REDACTED])"

    def validate(self, event: Mapping[str, Any]) -> datetime:
        etype, source = event.get("type"), event.get("source")
        if etype not in ALLOWED_SOURCES:
            raise InboundRejected("unknown event type")
        if source not in ALLOWED_SOURCES[etype] or source not in self._keys:
            raise InboundRejected("source not allowed for this event type")
        if not isinstance(event.get("event_id"), str) or not event["event_id"]:
            raise InboundRejected("missing event_id")
        if not isinstance(event.get("payload"), dict):
            raise InboundRejected("payload must be an object")
        sig = event.get("signature")
        if not isinstance(sig, str) or not hmac.compare_digest(sig, sign(event, self._keys[source])):
            raise InboundRejected("bad signature")
        try:
            ts = datetime.fromisoformat(str(event.get("event_ts")))
        except ValueError:
            raise InboundRejected("bad event_ts") from None
        if ts.tzinfo is None:
            raise InboundRejected("event_ts needs a timezone")
        now = self.clock()
        if ts > now + MAX_FUTURE_SKEW or ts < now - MAX_AGE:
            raise InboundRejected("event_ts outside the accepted skew window")
        return ts

    def process(self, event: Mapping[str, Any]) -> InboundResult:
        ts = self.validate(event)
        eid = event["event_id"]
        if eid in self.state.seen_events:
            return InboundResult("DUPLICATE", "none")
        staged, drafts = copy.deepcopy(self.state), []
        action = HANDLERS[event["type"]](staged, drafts, event["payload"], ts, eid)
        staged.seen_events.add(eid)
        for d in drafts:
            validate_draft(d)
        self.state = staged                     # commit point: state and outbox land together
        return InboundResult("PROCESSED", action, tuple(self.outbox.commit(drafts)))
