"""Layer 6 shield: the fail-closed 4-gate engine and the protective layers.

Gate 1 pre-flight, Gate 2 mid-flight, Gate 3 post-flight, Gate 4 hash lock.
UPE.authorize runs gates 4, 1, 3; UPE.dispatch runs all four again inside its final
transaction, just before the send. Gate 3 also has a write side: record_* below stores the
outcome of a send, and later runs read it.

A layer passes only when its check returns the PASS object. A missing check, any other return
value, or an exception is a BLOCK. Checks are pure functions over one Context, loaded in the
caller's transaction with the account row locked.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median
from typing import Any, Callable, Iterator, Mapping

import psycopg

from . import safety_guard as guard
from .db import Database
from .mbc import Job

AUTHORIZE, DISPATCH = "AUTHORIZE", "DISPATCH"
STAGE_GATES = {AUTHORIZE: (4, 1, 3), DISPATCH: (4, 1, 2, 3)}
OUTCOMES = ("ACCEPTED", "UNKNOWN", "CHALLENGE", "CONTRACT_CHANGED")
_DISPATCH_LOCK = 0x534849  # advisory lock key: slot and wave counts are taken one at a time


class _Pass:
    def __repr__(self) -> str:
        return "PASS"


PASS = _Pass()


@dataclass
class Context:
    """Everything the checks read. Defaults are the blocking values."""
    job: Job
    lane: str
    now: datetime
    lock_error: str | None = "NOT_CHECKED"
    account: Mapping[str, Any] | None = None   # account_pools row
    state: Mapping[str, Any] | None = None     # account_shield_state row
    parent: Mapping[str, Any] | None = None    # parent account_pools row
    parent_on_hold: bool = True
    lease_held: bool = False
    own_contact: bool = True
    suppressed: bool = True
    prospect_lock_ok: bool = False
    sent_1h: int | None = None
    sent_24h: int | None = None
    sent_7d: int | None = None
    pending: int | None = None
    open_attempts: int | None = None           # sends whose outcome was never recorded
    strikes: list[datetime] | None = None
    settled: int | None = None                 # sends 1-7 days old
    delivered: int | None = None
    recent: int | None = None                  # sends in the last 14 days
    rejected: int | None = None
    accepted_by_people: int | None = None
    latencies: list[int] | None = None         # newest first
    soft_warnings_24h: int | None = None
    slots_in_use: int | None = None
    freezes: frozenset[str] | None = None
    canary_strikes: int | None = None
    wave: int | None = None
    wave_accounts: int | None = None           # other accounts that sent in the last 24 h


Check = Callable[[Context], object]
CHECKS: dict[str, Check] = {}


def check(layer_id: str) -> Callable[[Check], Check]:
    """Register the one check of a protective layer. Declined layers can never get one."""
    def register(fn: Check) -> Check:
        layer = guard.LAYERS.get(layer_id)
        if layer is None:
            raise ValueError(f"{layer_id} is not in the registry")
        if layer.status != guard.PROTECTIVE:
            raise ValueError(f"{layer_id} is declined and cannot have a check")
        if layer_id in CHECKS:
            raise ValueError(f"{layer_id} already has a check")
        CHECKS[layer_id] = fn
        return fn
    return register


@dataclass(frozen=True)
class ShieldResult:
    stage: str
    blocked: Mapping[str, str]

    @property
    def ok(self) -> bool:
        return not self.blocked

    @property
    def verdict(self) -> str:
        """DENY when a declined layer blocks (waiting won't help), else HOLD."""
        declined = any(i in guard.LAYERS and guard.LAYERS[i].status == guard.DECLINED for i in self.blocked)
        return "ALLOW" if self.ok else "DENY" if declined else "HOLD"

    @property
    def rule(self) -> str:
        if self.ok:
            return "SHIELD_PASS"
        first = next(iter(self.blocked))
        return f"SHIELD:{first}:{self.blocked[first]}"


def lane_of(job: Job) -> str:
    return guard.MAIL if job.platform == "mail" and job.channel == "mail" else guard.SOCIAL


def run_layer(layer: guard.Layer, ctx: Context) -> str | None:
    """None = PASS, else the block reason."""
    if layer.status != guard.PROTECTIVE:
        return "DECLINED_LAYER"
    fn = CHECKS.get(layer.layer_id)
    if fn is None:
        return "NO_CHECK"
    try:
        out = fn(ctx)
    except Exception as exc:
        return f"CHECK_ERROR_{type(exc).__name__}"
    if out is PASS:
        return None
    return out if isinstance(out, str) and out else "NOT_PASS"


def run_gates(ctx: Context, stage: str) -> ShieldResult:
    err = guard.registry_error()
    if err:
        return ShieldResult(stage, {"REGISTRY": err})
    blocked: dict[str, str] = {}
    for gate in STAGE_GATES[stage]:
        for layer in guard.LAYERS.values():
            if layer.gate == gate and layer.applies_to(ctx.lane):
                reason = run_layer(layer, ctx)
                if reason is not None:
                    blocked[layer.layer_id] = reason
    return ShieldResult(stage, blocked)


# ---------------- Gate 1: pre-flight ----------------
_SECRET_KEY = re.compile(r"passw|pwd|cookie|totp|secret|session|credential|api[_-]?key|token|private[_-]?key|authori[sz]ation|bearer", re.I)


def _has_secret(value: Any) -> bool:
    if isinstance(value, Mapping):
        return any(_SECRET_KEY.search(str(k)) or _has_secret(v) for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return any(_has_secret(v) for v in value)
    return False


@check("SH-12")
def _no_plaintext_credentials(c: Context) -> object:
    return "CREDENTIAL_IN_PAYLOAD" if _has_secret(c.job.payload) else PASS


@check("SH-13")
def _no_auto_relogin(c: Context) -> object:
    return PASS if c.state["session_status"] == "VALID" else f"SESSION_{c.state['session_status']}"


@check("SH-32")
def _delivery_drop(c: Context) -> object:
    if c.settled < guard.CEILINGS["min_sample"]:
        return PASS
    return PASS if c.delivered * 100 >= c.settled * guard.CEILINGS["min_delivery_pct"] else "DELIVERY_DROP"


@check("SH-49")
def _account_lease(c: Context) -> object:
    return PASS if c.lease_held is True else "ACCOUNT_IN_USE"


@check("SH-50")
def _window_caps(c: Context) -> object:
    if any(type(n) is not int or n < 0 for n in (c.sent_1h, c.sent_24h, c.sent_7d, c.pending)):
        return "COUNT_INVALID"  # NaN and negative numbers are below every cap
    for window, used in (("hourly", c.sent_1h), ("daily", c.sent_24h), ("weekly", c.sent_7d)):
        if used >= guard.CEILINGS[f"{c.lane}_{window}"]:
            return f"{window.upper()}_CAP"
    return PASS if c.pending < guard.CEILINGS["pending"] else "PENDING_CAP"


@check("SH-52")
def _security_hold(c: Context) -> object:
    return PASS if c.state["security_hold"] is False else "NEEDS_HUMAN_VERIFY"


# ---------------- Gate 2: mid-flight ----------------
def warmup_cap(c: Context) -> int:
    started = c.state["warmup_started_at"]
    if started is None or started > c.now:
        return 0
    for days, cap in guard.WARMUP_RAMP:
        if c.now - started < timedelta(days=days):
            return cap
    return guard.CEILINGS[f"{c.lane}_daily"]


def trust_cap(c: Context) -> int:
    score = int(c.account["trust_score"])
    if score < guard.CEILINGS["min_trust_score"]:
        return 0
    return guard.CEILINGS[f"{c.lane}_daily"] * min(score, 100) // 100


def degraded(c: Context) -> bool:
    """Newest 3 sends at least twice as slow as the earlier median, or a soft warning today."""
    if c.soft_warnings_24h > 0:
        return True
    if len(c.latencies) < 8:
        return False
    return median(c.latencies[:3]) >= guard.CEILINGS["backoff_latency_ratio"] * max(median(c.latencies[3:]), 1)


@check("SH-15")
def _warmup(c: Context) -> object:
    return PASS if c.sent_24h < warmup_cap(c) else "WARMUP_CAP"


@check("SH-19")
def _slots(c: Context) -> object:
    kind = "browser_slots" if c.job.channel == "browser" else "api_slots"
    return PASS if c.slots_in_use < guard.CEILINGS[kind] else "SLOTS_FULL"


@check("SH-37")
def _backoff(c: Context) -> object:
    if not degraded(c):
        return PASS
    cap = min(warmup_cap(c), trust_cap(c)) * (100 - guard.CEILINGS["backoff_cut_pct"]) // 100
    return PASS if c.sent_24h < cap else "BACKOFF_CAP"


@check("SH-46")
def _friction(c: Context) -> object:
    if c.recent < guard.CEILINGS["min_sample"]:
        return PASS
    if c.rejected * 100 > c.recent * guard.CEILINGS["max_mail_reject_pct"]:
        return "REJECT_RATE_HIGH"
    if c.lane != guard.MAIL and c.accepted_by_people * 100 < c.recent * guard.CEILINGS["min_social_accept_pct"]:
        return "ACCEPT_RATE_LOW"
    return PASS


@check("SH-47")
def _trust(c: Context) -> object:
    return PASS if c.sent_24h < trust_cap(c) else "TRUST_CAP"


# ---------------- Gate 3: post-flight state ----------------
def cooldown_after(strikes: list[datetime]) -> tuple[int, datetime | None]:
    """(strike level, rest until). A strike within 14 days of the last rest climbs the ladder."""
    level, until = 0, None
    window = timedelta(days=guard.CEILINGS["strike_window_days"])
    for at in sorted(strikes):
        level = level + 1 if until is not None and at - until <= window else 1
        if level >= guard.CEILINGS["strikes_to_retire"]:
            return level, None
        until = at + timedelta(hours=guard.CEILINGS[f"strike_{level}_hours"])
    return level, until


@check("SH-20")
def _one_strike(c: Context) -> object:
    if c.open_attempts != 0:
        return "OUTCOME_NOT_RECORDED"
    rest = timedelta(hours=guard.CEILINGS["strike_1_hours"])
    return "ACCOUNT_CHALLENGED" if any(c.now - s < rest for s in c.strikes) else PASS


@check("SH-21")
def _canary_freeze(c: Context) -> object:
    if "CANARY" in c.freezes or c.canary_strikes >= guard.CEILINGS["canary_strikes_to_freeze"]:
        return "CANARY_FREEZE"
    return PASS


@check("SH-22")
def _wave(c: Context) -> object:
    if c.wave not in guard.WAVES:
        return "NO_WAVE"
    if c.wave == guard.WAVES[0] and c.state["is_canary"] is not True:
        return "CANARY_WAVE_ONLY"
    return PASS if c.wave_accounts < c.wave else "WAVE_FULL"


@check("SH-23")
def _contract_freeze(c: Context) -> object:
    return "CONTRACT_FREEZE" if "CONTRACT" in c.freezes else PASS


@check("SH-24")
def _parent_and_ring(c: Context) -> object:
    if c.own_contact is not False:
        return "OWN_ACCOUNT_RECIPIENT"
    if c.state["parent_account_id"] is None:
        return "PARENT_MISSING" if c.job.platform == "threads" else PASS
    if c.parent is None:
        return "PARENT_MISSING"
    cooling = c.parent["cooldown_until"] is not None and c.parent["cooldown_until"] > c.now
    return "PARENT_PAUSED" if c.parent["status"] != "ACTIVE" or cooling or c.parent_on_hold else PASS


@check("SH-25")
def _recipient(c: Context) -> object:
    if c.suppressed is not False:
        return "SUPPRESSED"
    return PASS if c.prospect_lock_ok is True else "PROSPECT_NOT_LOCKED"


@check("SH-36")
def _session_age(c: Context) -> object:
    at = c.state["session_checked_at"]
    fresh = at is not None and at <= c.now <= at + timedelta(days=guard.CEILINGS["session_max_age_days"])
    return PASS if fresh else "SESSION_STALE"


@check("SH-48")
def _ladder(c: Context) -> object:
    level, until = cooldown_after(c.strikes)
    if level >= guard.CEILINGS["strikes_to_retire"]:
        return "RETIRED"
    return f"STRIKE_{level}_REST" if until is not None and c.now < until else PASS


# ---------------- Gate 4: hash lock ----------------
@check("SH-26")
def _safety_lock(c: Context) -> object:
    return PASS if c.lock_error is None else c.lock_error


# ---------------- database side ----------------
def acquire_account(conn: psycopg.Connection, job: Job) -> bool:
    """Take or renew the account lease for this worker. Locks the account row for the transaction."""
    if not job.lease_owner:
        return False
    cur = conn.execute(
        "UPDATE account_pools SET lease_owner = %s, lease_expires_at = now() + make_interval(secs => %s), "
        "updated_at = now() WHERE account_id = %s "
        "AND (lease_owner IS NULL OR lease_owner = %s OR lease_expires_at IS NULL OR lease_expires_at < now())",
        (job.lease_owner, guard.CEILINGS["account_lease_s"], job.account_id, job.lease_owner))
    return cur.rowcount == 1


def release_account(conn: psycopg.Connection, job: Job) -> None:
    """Free the lease unless this worker still has another send in flight on the account."""
    conn.execute(
        "UPDATE account_pools SET lease_owner = NULL, lease_expires_at = NULL, updated_at = now() "
        "WHERE account_id = %s AND lease_owner = %s AND NOT EXISTS ("
        "  SELECT 1 FROM mbc_jobs WHERE account_id = %s AND job_id <> %s AND state = 'DISPATCHING' "
        "  AND lease_expires_at > now())",
        (job.account_id, job.lease_owner, job.account_id, job.job_id))


_ACCOUNT_SQL = """
WITH ev AS (
    SELECT job_id, kind, occurred_at FROM account_events WHERE account_id = %(acct)s AND job_id <> %(job)s
), sent AS (
    SELECT s.job_id, s.occurred_at AS at,
           EXISTS (SELECT 1 FROM ev o WHERE o.job_id = s.job_id AND o.kind = ANY(%(outcomes)s)) AS closed,
           EXISTS (SELECT 1 FROM ev o WHERE o.job_id = s.job_id AND o.kind IN ('DELIVERED','REPLIED')) AS delivered,
           EXISTS (SELECT 1 FROM ev o WHERE o.job_id = s.job_id AND o.kind = 'REPLIED') AS replied,
           EXISTS (SELECT 1 FROM ev o WHERE o.job_id = s.job_id AND o.kind = 'REJECTED') AS rejected
      FROM ev s WHERE s.kind = 'ATTEMPT'
)
SELECT now() AS now,
  count(*) FILTER (WHERE at > now() - interval '1 hour')   AS sent_1h,
  count(*) FILTER (WHERE at > now() - interval '24 hours') AS sent_24h,
  count(*) FILTER (WHERE at > now() - interval '7 days')   AS sent_7d,
  count(*) FILTER (WHERE at > now() - make_interval(days => %(pending_days)s)
                     AND NOT delivered AND NOT rejected)   AS pending,
  count(*) FILTER (WHERE at BETWEEN now() - interval '7 days' AND now() - interval '24 hours') AS settled,
  count(*) FILTER (WHERE at BETWEEN now() - interval '7 days' AND now() - interval '24 hours'
                     AND delivered) AS delivered,
  count(*) FILTER (WHERE at > now() - interval '14 days') AS recent,
  count(*) FILTER (WHERE at > now() - interval '14 days' AND rejected) AS rejected,
  count(*) FILTER (WHERE at > now() - interval '14 days' AND replied) AS accepted_by_people,
  count(*) FILTER (WHERE NOT closed AND NOT EXISTS (
      SELECT 1 FROM mbc_jobs j WHERE j.job_id = sent.job_id AND j.state = 'DISPATCHING'
         AND j.lease_expires_at > now())) AS open_attempts,
  (SELECT count(*) FROM ev WHERE kind = 'SOFT_WARNING' AND occurred_at > now() - interval '24 hours')
      AS soft_warnings_24h,
  ARRAY(SELECT occurred_at FROM ev WHERE kind = 'CHALLENGE' ORDER BY occurred_at) AS strikes
FROM sent
"""

_CANARY_SQL = """
SELECT count(DISTINCT e.account_id) AS n
  FROM account_events e JOIN account_shield_state s ON s.account_id = e.account_id AND s.is_canary
 WHERE e.branch = %(branch)s AND e.platform = %(platform)s AND e.kind = 'CHALLENGE'
   AND e.occurred_at > now() - make_interval(hours => %(hours)s)
   AND e.occurred_at > COALESCE((SELECT max(cleared_at) FROM branch_freezes WHERE branch = %(branch)s
                                  AND platform = %(platform)s AND kind = 'CANARY'), '-infinity')
"""


def _canary_strikes(conn: psycopg.Connection, branch: str, platform: str) -> int:
    return conn.execute(_CANARY_SQL, {"branch": branch, "platform": platform,
                                      "hours": guard.CEILINGS["canary_window_hours"]}).fetchone()["n"]


def load_context(conn: psycopg.Connection, job: Job, stage: str) -> Context:
    if stage == DISPATCH:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_DISPATCH_LOCK,))
    lease_held = acquire_account(conn, job)
    agg = conn.execute(_ACCOUNT_SQL, {"acct": job.account_id, "job": job.job_id, "outcomes": list(OUTCOMES),
                                      "pending_days": guard.CEILINGS["pending_days"]}).fetchone()
    ctx = Context(job=job, lane=lane_of(job), now=agg.pop("now"), lock_error=guard.lock_error(),
                  lease_held=lease_held, **agg)
    ctx.account = conn.execute("SELECT * FROM account_pools WHERE account_id = %s", (job.account_id,)).fetchone()
    ctx.state = conn.execute("SELECT * FROM account_shield_state WHERE account_id = %s",
                             (job.account_id,)).fetchone()
    if ctx.state and ctx.state["parent_account_id"]:
        parent = ctx.state["parent_account_id"]
        ctx.parent = conn.execute("SELECT * FROM account_pools WHERE account_id = %s", (parent,)).fetchone()
        hold = conn.execute("SELECT security_hold FROM account_shield_state WHERE account_id = %s",
                            (parent,)).fetchone()
        ctx.parent_on_hold = hold is None or hold["security_hold"]
    row = conn.execute(
        "SELECT EXISTS (SELECT 1 FROM account_shield_state WHERE own_contact_hmac = %(c)s) AS own_contact, "
        "EXISTS (SELECT 1 FROM global_suppression WHERE contact_hmac = %(c)s) AS suppressed, "
        "EXISTS (SELECT 1 FROM prospect_locks WHERE prospect_key = %(p)s AND locked_by_job_id = %(j)s "
        "        AND fencing_token = %(f)s AND expires_at > now()) AS prospect_lock_ok, "
        "(SELECT count(*) FROM mbc_jobs WHERE state = 'DISPATCHING' AND lease_expires_at > now() "
        "  AND job_id <> %(j)s AND (channel = 'browser') = %(b)s) AS slots_in_use, "
        "(SELECT wave FROM branch_waves WHERE branch = %(br)s AND platform = %(pl)s) AS wave, "
        "(SELECT count(DISTINCT account_id) FROM account_events WHERE branch = %(br)s AND platform = %(pl)s "
        "  AND kind = 'ATTEMPT' AND occurred_at > now() - interval '24 hours' "
        "  AND account_id <> %(a)s) AS wave_accounts",
        {"c": job.contact_hmac, "p": job.prospect_key, "j": job.job_id, "f": job.fencing_token,
         "b": job.channel == "browser", "br": job.branch, "pl": job.platform, "a": job.account_id}).fetchone()
    for key, value in row.items():
        setattr(ctx, key, value)
    ctx.latencies = [r["latency_ms"] for r in conn.execute(
        "SELECT latency_ms FROM account_events WHERE account_id = %s AND kind = 'ACCEPTED' "
        "AND latency_ms IS NOT NULL ORDER BY occurred_at DESC, event_id DESC LIMIT 50", (job.account_id,))]
    ctx.freezes = frozenset(r["kind"] for r in conn.execute(
        "SELECT kind FROM branch_freezes WHERE branch = %s AND platform = %s AND cleared_at IS NULL",
        (job.branch, job.platform)))
    ctx.canary_strikes = _canary_strikes(conn, job.branch, job.platform)
    return ctx


def evaluate(conn: psycopg.Connection, job: Job, stage: str) -> ShieldResult:
    return run_gates(load_context(conn, job, stage), stage)


def audit(conn: psycopg.Connection, job: Job, result: ShieldResult) -> None:
    conn.execute("INSERT INTO shield_evaluations (job_id, stage, verdict, blocked_json) VALUES (%s,%s,%s,%s)",
                 (job.job_id, result.stage, "PASS" if result.ok else "BLOCK", json.dumps(dict(result.blocked))))


# ---------------- Gate 3 write side ----------------
def record_event(conn: psycopg.Connection, *, account_id: str, branch: str, platform: str, job_id: str,
                 kind: str, latency_ms: int | None = None) -> bool:
    return conn.execute(
        "INSERT INTO account_events (account_id, branch, platform, job_id, kind, latency_ms) "
        "VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (job_id, kind) DO NOTHING",
        (account_id, branch, platform, job_id, kind, latency_ms)).rowcount == 1


def record_attempt(conn: psycopg.Connection, job: Job) -> None:
    """Written before the send, so a crash still counts against every cap."""
    record_event(conn, account_id=job.account_id, branch=job.branch, platform=job.platform,
                 job_id=job.job_id, kind="ATTEMPT")


def freeze_branch(conn: psycopg.Connection, branch: str, platform: str, kind: str) -> None:
    conn.execute("INSERT INTO branch_freezes (branch, platform, kind) VALUES (%s,%s,%s) "
                 "ON CONFLICT (branch, platform, kind) WHERE cleared_at IS NULL DO NOTHING", (branch, platform, kind))


def record_outcome(conn: psycopg.Connection, job: Job, kind: str, latency_ms: int | None = None) -> None:
    """Store how a send ended, apply the strike ladder or a freeze, then free the account."""
    if kind not in OUTCOMES:
        raise ValueError(f"unknown outcome {kind}")
    record_event(conn, account_id=job.account_id, branch=job.branch, platform=job.platform,
                 job_id=job.job_id, kind=kind, latency_ms=latency_ms)
    if kind == "CONTRACT_CHANGED":
        freeze_branch(conn, job.branch, job.platform, "CONTRACT")
    if kind == "CHALLENGE":
        strikes = [r["occurred_at"] for r in conn.execute(
            "SELECT occurred_at FROM account_events WHERE account_id = %s AND kind = 'CHALLENGE'",
            (job.account_id,))]
        level, until = cooldown_after(strikes)
        retired = level >= guard.CEILINGS["strikes_to_retire"]
        conn.execute("UPDATE account_pools SET status = CASE WHEN %s THEN 'RETIRED' ELSE status END, "
                     "cooldown_until = GREATEST(cooldown_until, %s), updated_at = now() WHERE account_id = %s",
                     (retired, until, job.account_id))
        if _canary_strikes(conn, job.branch, job.platform) >= guard.CEILINGS["canary_strikes_to_freeze"]:
            freeze_branch(conn, job.branch, job.platform, "CANARY")
    release_account(conn, job)


def record_feedback(conn: psycopg.Connection, kind: str, *, job_id: str | None = None,
                    contact_hmac: str | None = None) -> bool:
    """Attach recipient or provider feedback to the newest send it can belong to."""
    row = conn.execute(
        "SELECT e.account_id, e.branch, e.platform, e.job_id FROM account_events e "
        "JOIN mbc_jobs j ON j.job_id = e.job_id WHERE e.kind = 'ATTEMPT' AND (e.job_id = %s OR j.contact_hmac = %s) "
        "ORDER BY e.occurred_at DESC, e.event_id DESC LIMIT 1", (job_id, contact_hmac)).fetchone()
    return row is not None and record_event(conn, kind=kind, **row)


def close_attempt(conn: psycopg.Connection, job_id: str) -> None:
    """A provider sent check settled this job: close it if its worker died before Gate 3."""
    done = conn.execute("SELECT 1 FROM account_events WHERE job_id = %s AND kind = ANY(%s)",
                        (job_id, list(OUTCOMES))).fetchone()
    if done is None:
        record_feedback(conn, "UNKNOWN", job_id=job_id)


# ---------------- operator actions ----------------
def set_security_hold(conn: psycopg.Connection, account_id: str) -> bool:
    return conn.execute("UPDATE account_shield_state SET security_hold = TRUE, updated_at = now() "
                        "WHERE account_id = %s", (account_id,)).rowcount == 1


def clear_freeze(db: Database, branch: str, platform: str, kind: str, cleared_by: str) -> bool:
    if not cleared_by:
        raise ValueError("cleared_by is required")
    with db.session() as conn:
        return conn.execute(
            "UPDATE branch_freezes SET cleared_at = now(), cleared_by = %s "
            "WHERE branch = %s AND platform = %s AND kind = %s AND cleared_at IS NULL",
            (cleared_by, branch, platform, kind)).rowcount == 1


def advance_wave(db: Database, branch: str, platform: str) -> int | None:
    """Move to the next wave after 48 h with 2 canaries sending and no challenge. None = refused."""
    with db.session() as conn:
        row = conn.execute("SELECT wave, wave_started_at <= now() - make_interval(hours => %s) AS aged "
                           "FROM branch_waves WHERE branch = %s AND platform = %s FOR UPDATE",
                           (guard.CEILINGS["canary_window_hours"], branch, platform)).fetchone()
        if row is None or not row["aged"] or row["wave"] == guard.WAVES[-1]:
            return None
        ok = conn.execute(
            "SELECT NOT EXISTS (SELECT 1 FROM branch_freezes WHERE branch = %(b)s AND platform = %(p)s "
            "                   AND cleared_at IS NULL) "
            "AND NOT EXISTS (SELECT 1 FROM account_events WHERE branch = %(b)s AND platform = %(p)s "
            "                AND kind = 'CHALLENGE' AND occurred_at > now() - make_interval(hours => %(h)s)) "
            "AND (SELECT count(DISTINCT e.account_id) FROM account_events e "
            "     JOIN account_shield_state s ON s.account_id = e.account_id AND s.is_canary "
            "     JOIN branch_waves w ON w.branch = e.branch AND w.platform = e.platform "
            "     WHERE e.branch = %(b)s AND e.platform = %(p)s AND e.kind = 'ACCEPTED' "
            "       AND e.occurred_at >= w.wave_started_at) >= 2 AS ok",
            {"b": branch, "p": platform, "h": guard.CEILINGS["canary_window_hours"]}).fetchone()["ok"]
        if not ok:
            return None
        nxt = guard.WAVES[guard.WAVES.index(row["wave"]) + 1]
        conn.execute("UPDATE branch_waves SET wave = %s, wave_started_at = now() WHERE branch = %s AND platform = %s",
                     (nxt, branch, platform))
        return nxt


@contextmanager
def wiped_workspace() -> Iterator[Path]:
    """SH-12: a private temp folder that is always removed, also after an error."""
    path = Path(tempfile.mkdtemp(prefix="core_os_"))
    os.chmod(path, 0o700)
    try:
        yield path
    finally:
        shutil.rmtree(path)
