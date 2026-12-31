"""Deterministic freeze / hold directives for the owner's own accounts.

Input: verification events (OTP, 2FA, secret-broker) keyed by an HMAC account reference, never a raw
address. Output: one Directive per account. A secret-broker failure FREEZEs until a person reviews
it; OTP / 2FA failures are strikes, using the shield's pinned strike thresholds (1 = 72 h hold,
2 = 336 h hold, 3 in the window = RETIRE). Malformed input fails closed (FREEZE). Directives are
data only: applying them is the owner's runbook, nothing here changes an account.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Iterable

from .. import safety_guard
from ..channel_governance.catalog import canonical

KINDS = frozenset({"otp", "2fa", "secret_broker"})
NONE, HOLD, FREEZE, RETIRE = "NONE", "HOLD", "FREEZE", "RETIRE"
HOUR_MS = 3600 * 1000
_REF = re.compile(r"^[0-9a-f]{64}$")
_C = safety_guard.CEILINGS


@dataclass(frozen=True)
class VerificationEvent:
    account_ref: str
    channel: str
    kind: str
    ok: bool
    at_ms: int


@dataclass(frozen=True)
class Directive:
    account_ref: str
    action: str
    until_ms: int | None
    strikes: int
    reason: str
    directive_id: str = ""

    @property
    def blocks_activity(self) -> bool:
        return self.action != NONE


def _seal(ref: str, action: str, until: int | None, strikes: int, reason: str) -> Directive:
    body = json.dumps({"a": action, "r": ref, "s": strikes, "u": until, "w": reason},
                      sort_keys=True, separators=(",", ":"))
    return Directive(ref, action, until, strikes, reason, hashlib.sha256(body.encode()).hexdigest())


def _valid(e: object, now_ms: int) -> bool:
    return (isinstance(e, VerificationEvent) and isinstance(e.account_ref, str) and bool(_REF.match(e.account_ref))
            and canonical(e.channel) == e.channel and e.kind in KINDS and type(e.ok) is bool
            and type(e.at_ms) is int and 0 <= e.at_ms <= now_ms)


def evaluate(account_ref: str, events: Iterable[VerificationEvent], now_ms: int,
             extra_strikes: int = 0) -> Directive:
    """Directive for one account. extra_strikes lets the shield add its own delivery strikes."""
    if not isinstance(account_ref, str) or not _REF.match(account_ref):
        raise ValueError("account_ref must be a 64-hex HMAC reference, never a raw address")
    if type(now_ms) is not int or type(extra_strikes) is not int or extra_strikes < 0:
        return _seal(account_ref, FREEZE, None, 0, "malformed evaluation input")
    mine = [e for e in events if getattr(e, "account_ref", None) == account_ref]
    if not all(_valid(e, now_ms) for e in mine):
        return _seal(account_ref, FREEZE, None, 0, "malformed verification event")
    mine.sort(key=lambda e: (e.at_ms, e.kind, e.channel, e.ok))
    if any(e.kind == "secret_broker" and not e.ok for e in mine):
        return _seal(account_ref, FREEZE, None, 0, "secret broker verification failed")
    window_start = now_ms - _C["strike_window_days"] * 24 * HOUR_MS
    fails = [e for e in mine if not e.ok and e.at_ms >= window_start]
    strikes = len(fails) + extra_strikes
    if strikes >= _C["strikes_to_retire"]:
        return _seal(account_ref, RETIRE, None, strikes, "strike threshold reached")
    if strikes == 0:
        return _seal(account_ref, NONE, None, 0, "verified")
    hours = _C["strike_1_hours"] if strikes == 1 else _C["strike_2_hours"]
    last = max((e.at_ms for e in fails), default=now_ms)
    until = last + hours * HOUR_MS
    if until <= now_ms:
        return _seal(account_ref, NONE, None, strikes, "hold served; strikes stay in the window")
    return _seal(account_ref, HOLD, until, strikes, f"strike {strikes} hold")


def evaluate_all(events: Iterable[VerificationEvent], now_ms: int) -> list[Directive]:
    """One directive per referenced account, ordered by account_ref. One bad reference fails the batch."""
    evs = list(events)
    refs = {getattr(e, "account_ref", None) for e in evs}
    if not all(isinstance(r, str) and _REF.match(r) for r in refs):
        raise ValueError("every event needs a 64-hex HMAC account reference")
    return [evaluate(r, evs, now_ms) for r in sorted(refs)]
