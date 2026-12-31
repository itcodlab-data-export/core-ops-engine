"""Read-only onboarding verifier: transitions, DNS / SPF / DKIM / DMARC readiness, 14-day warm-up.

Pure functions over immutable inputs; they return verdicts and never touch production channel
state. Fail closed: anything unrecognised is a problem. Problems are sanitized (no record values).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

from .. import safety_guard
from ..channel_governance.catalog import MAIL, PIPELINES

REJECTED = "REJECTED_FAIL_CLOSED"
DAY_MS = 24 * 3600 * 1000
WARMUP_DAYS = 14
_HOST = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_OWNERSHIP = re.compile(r"^[a-z0-9-]{2,40}-verification=[A-Za-z0-9_-]{16,128}$")


@dataclass(frozen=True)
class Verdict:
    ok: bool
    complete: bool
    state: str
    problems: tuple = ()


def verify_transitions(lane: str, history: Sequence[str]) -> Verdict:
    """A legal history follows the lane pipeline in order; REJECTED_FAIL_CLOSED may end it, nothing after."""
    pipe = PIPELINES.get(lane)
    if pipe is None:
        return Verdict(False, False, REJECTED, ("lane: unknown",))
    hist = tuple(history) if isinstance(history, (list, tuple)) else ()
    if not hist or not all(isinstance(s, str) for s in hist):
        return Verdict(False, False, REJECTED, ("history: empty or malformed",))
    if hist[0] != pipe[0]:
        return Verdict(False, False, REJECTED, ("history: must start at INIT",))
    for i, s in enumerate(hist):
        if s == REJECTED:
            if i != len(hist) - 1:
                return Verdict(False, False, REJECTED, ("history: transition after terminal rejection",))
            return Verdict(True, False, REJECTED, ())
        if i >= len(pipe):
            return Verdict(False, False, REJECTED, ("history: transition past the final state",))
        if s != pipe[i]:
            return Verdict(False, False, REJECTED, (f"history[{i}]: state skipped, repeated or out of order",))
    return Verdict(True, len(hist) == len(pipe), hist[-1], ())


@dataclass(frozen=True)
class DnsRecords:
    domain: str
    ownership_txt: tuple = ()
    spf: tuple = ()
    mx: tuple = ()
    dkim: tuple = ()
    dmarc: tuple = ()


def verify_dns(rec: DnsRecords, primary_domain: str | None = None, provider_include: str | None = None) -> tuple:
    p: list[str] = []
    d = rec.domain.lower() if isinstance(rec.domain, str) else ""
    if not _HOST.match(d):
        return ("domain: malformed",)
    pd = primary_domain.lower() if isinstance(primary_domain, str) else ""
    if pd and (d == pd or pd.endswith("." + d) or d.endswith("." + pd)):  # same, parent or child: shared fate
        p.append("domain: must be isolated from the primary domain")
    if not any(isinstance(t, str) and _OWNERSHIP.match(t) for t in rec.ownership_txt):
        p.append("ownership_txt: no verification record")
    spf = [s for s in rec.spf if isinstance(s, str) and s.startswith("v=spf1")]
    if len(spf) != 1:
        p.append("spf: need exactly one v=spf1 record")
    else:
        terms = spf[0].split()
        if terms[-1] not in ("-all", "~all") or any(t in ("+all", "?all", "all") for t in terms):
            p.append("spf: must end with -all or ~all and never pass all")
        if provider_include and f"include:{provider_include}" not in terms:
            p.append("spf: provider include missing")
    if not rec.mx or not all(isinstance(m, str) and m.split() and _HOST.match(m.split()[-1].rstrip(".").lower())
                             for m in rec.mx):
        p.append("mx: missing or malformed")
    if not any(isinstance(k, str) and "v=DKIM1" in k and re.search(r"\bp=[A-Za-z0-9+/=]{16,}", k) for k in rec.dkim):
        p.append("dkim: no published key")
    dm = [r for r in rec.dmarc if isinstance(r, str) and r.startswith("v=DMARC1")]
    if len(dm) != 1:
        p.append("dmarc: need exactly one v=DMARC1 record")
    else:
        tags = dict(t.strip().split("=", 1) for t in dm[0].split(";") if "=" in t)
        if tags.get("p") not in ("quarantine", "reject"):
            p.append("dmarc: policy must be quarantine or reject")
        if tags.get("pct", "100") != "100":
            p.append("dmarc: pct must be 100")
    return tuple(p)


def ramp_cap(day: int) -> int:
    """Max sends on warm-up day `day` (0-based), from the shield's pinned ramp, then mail_daily."""
    for below, cap in safety_guard.WARMUP_RAMP:
        if day < below:
            return cap
    return safety_guard.CEILINGS["mail_daily"]


def verify_warmup(started_at_ms: int, now_ms: int, daily_sends: Sequence[int]) -> Verdict:
    if not all(type(t) is int for t in (started_at_ms, now_ms)) or now_ms < started_at_ms:
        return Verdict(False, False, "WARMUP", ("warmup: start time malformed or in the future",))
    sends = tuple(daily_sends) if isinstance(daily_sends, (list, tuple)) else None
    elapsed = (now_ms - started_at_ms) // DAY_MS
    if sends is None or len(sends) > elapsed + 1:
        return Verdict(False, False, "WARMUP", ("warmup: send log malformed or covers future days",))
    p = [f"warmup[{i}]: over the day cap" if type(n) is int and n >= 0 else f"warmup[{i}]: malformed count"
         for i, n in enumerate(sends) if not (type(n) is int and 0 <= n <= ramp_cap(i))]
    return Verdict(not p, not p and elapsed >= WARMUP_DAYS, f"WARMUP_DAY_{min(elapsed, WARMUP_DAYS)}", tuple(p))


def verify_readiness(lane: str, history: Sequence[str], dns: DnsRecords | None = None,
                     warmup: Verdict | None = None, primary_domain: str | None = None) -> Verdict:
    """Ready = complete legal history; mail also needs clean DNS and a finished 14-day warm-up."""
    t = verify_transitions(lane, history)
    probs = list(t.problems) + ([] if t.complete else ["history: onboarding not complete"])
    if lane == MAIL:
        probs += list(verify_dns(dns, primary_domain)) if dns is not None else ["dns: records missing"]
        if warmup is None or not warmup.complete:
            probs.append("warmup: 14-day warm-up not complete")
    return Verdict(not probs, not probs, t.state if not probs else REJECTED, tuple(probs))
