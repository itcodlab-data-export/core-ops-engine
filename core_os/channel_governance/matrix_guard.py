"""Fail-closed channel enablement matrix.

email is on by default. meta / x / linkedin stay FROZEN until an explicit, sealed, unexpired owner
sign-off names the channel and actions; it only lifts the matrix freeze (shield + UPE still decide).
Unknown channel = BLOCK. A run-time freeze is sticky and beats any sign-off.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Mapping

from .catalog import ACTIONS, CHANNELS, DEFAULT_ENABLED, MAIL, canonical

ALLOW, FROZEN, BLOCK = "ALLOW", "FROZEN", "BLOCK"
APPROVER = "human_owner"
MAX_SIGNOFF_TTL_MS = 30 * 24 * 3600 * 1000
_TICKET = re.compile(r"^[A-Z]{2,10}-\d{1,6}$")
_REASON = re.compile(r"^[a-z][a-z0-9_ ]{0,59}$")


@dataclass(frozen=True)
class SignOff:
    channel: str
    approver: str
    ticket: str
    issued_at_ms: int
    expires_at_ms: int
    actions: tuple
    seal: str = ""

    def payload(self) -> str:
        return json.dumps({"a": sorted(self.actions), "c": self.channel, "e": self.expires_at_ms,
                           "i": self.issued_at_ms, "p": self.approver, "t": self.ticket},
                          sort_keys=True, separators=(",", ":"))

    def sealed(self) -> "SignOff":
        return SignOff(self.channel, self.approver, self.ticket, self.issued_at_ms, self.expires_at_ms,
                       tuple(sorted(self.actions)), hashlib.sha256(self.payload().encode()).hexdigest())

    def problem(self, now_ms: int) -> str | None:
        """None when the sign-off is valid at now_ms; else a sanitized reason."""
        ch = canonical(self.channel)
        if ch is None or ch != self.channel:
            return "sign-off names an unknown channel"
        if self.approver != APPROVER:
            return "sign-off approver is not the human owner"
        if not isinstance(self.ticket, str) or not _TICKET.match(self.ticket):
            return "sign-off ticket malformed"
        if not all(type(t) is int for t in (self.issued_at_ms, self.expires_at_ms, now_ms)):
            return "sign-off times malformed"
        if not 0 < self.expires_at_ms - self.issued_at_ms <= MAX_SIGNOFF_TTL_MS:
            return "sign-off lifetime outside bounds"
        if now_ms < self.issued_at_ms:
            return "sign-off not yet valid"
        if now_ms >= self.expires_at_ms:
            return "sign-off expired"
        a = self.actions
        if not isinstance(a, tuple) or not a or len(set(a)) != len(a) or not set(a) <= ACTIONS[CHANNELS[ch]]:
            return "sign-off actions not allowed for lane"
        if self.seal != hashlib.sha256(self.payload().encode()).hexdigest():
            return "sign-off seal mismatch"
        return None


@dataclass(frozen=True)
class Decision:
    channel: str
    state: str
    reason: str

    @property
    def allowed(self) -> bool:
        return self.state == ALLOW


class MatrixGuard:
    def __init__(self, enabled: frozenset = DEFAULT_ENABLED) -> None:
        enabled = frozenset(enabled)
        if not enabled <= DEFAULT_ENABLED:
            raise ValueError("only default-enabled channels may be enabled without a sign-off")
        self._enabled = enabled
        self._signoffs: dict[str, SignOff] = {}
        self._frozen: dict[str, str] = {}

    def grant(self, signoff: SignOff, now_ms: int) -> Decision:
        err = signoff.problem(now_ms)
        if err:
            return Decision(str(canonical(signoff.channel) or "unknown"), FROZEN, err)
        if CHANNELS[signoff.channel] == MAIL:
            return Decision(signoff.channel, FROZEN, "mail lane is governed by the default matrix")
        self._signoffs[signoff.channel] = signoff
        return self.decide(signoff.channel, now_ms)

    def revoke(self, channel: str) -> None:
        self._signoffs.pop(canonical(channel) or "", None)

    def freeze(self, channel: str, reason: str = "frozen") -> None:
        ch = canonical(channel)
        if ch is None:
            raise ValueError("unknown channel")
        self._frozen[ch] = reason if isinstance(reason, str) and _REASON.match(reason) else "frozen"

    def decide(self, channel: object, now_ms: int, action: str | None = None) -> Decision:
        ch = canonical(channel)
        if ch is None:
            return Decision("unknown", BLOCK, "unknown channel")
        lane = CHANNELS[ch]
        if ch in self._frozen:
            return Decision(ch, FROZEN, self._frozen[ch])
        if action is not None and action not in ACTIONS[lane]:
            return Decision(ch, BLOCK, "action not allowed for lane")
        if lane == MAIL:
            return Decision(ch, ALLOW, "default matrix") if ch in self._enabled \
                else Decision(ch, FROZEN, "disabled by matrix")
        so = self._signoffs.get(ch)
        if so is None:
            return Decision(ch, FROZEN, "awaiting owner sign-off")
        err = so.problem(now_ms)
        if err:
            return Decision(ch, FROZEN, err)
        if action is not None and action not in so.actions:
            return Decision(ch, FROZEN, "action outside sign-off scope")
        return Decision(ch, ALLOW, "owner sign-off; shield still decides")

    def snapshot(self, now_ms: int) -> dict[str, str]:
        return {ch: self.decide(ch, now_ms).state for ch in sorted(CHANNELS)}

    def digest(self, now_ms: int) -> str:
        return hashlib.sha256(json.dumps(self.snapshot(now_ms), sort_keys=True).encode()).hexdigest()

    def audit_policies(self, policies: Mapping[str, Mapping], now_ms: int) -> list[str]:
        """Find policy.yaml docs that claim enabled: true where the matrix does not allow it."""
        out: list[str] = []
        for key in sorted(policies):
            doc, ch = policies[key], canonical(key)
            if ch is None or not isinstance(doc, Mapping):
                out.append(f"policy.yaml:{ch or 'unknown'}: unknown channel or bad document")
                continue
            if doc.get("channel") != ch:
                out.append(f"policy.yaml:{ch}:channel: does not match the matrix key")
            enabled = doc.get("enabled")
            if type(enabled) is not bool:
                out.append(f"policy.yaml:{ch}:enabled: wrong type, want bool")
            elif enabled and not self.decide(ch, now_ms).allowed:
                out.append(f"policy.yaml:{ch}:enabled: true without matrix authorization")
        return out
