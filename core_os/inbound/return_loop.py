"""Closed inbound return loop.

validate (source allow-list + HMAC signature + timestamp window)
  -> one Postgres transaction: inbox_deduplication (event_id) + state change
     (suppression bump / UNKNOWN resolution / lock release) + transactional_outbox
  -> optional synchronous outbox push to EAC.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

import psycopg

from .. import outbox, shield
from ..db import Database
from ..eac import EACClient
from ..errors import InboundRejected
from ..upe import record_transition

ALLOWED_SOURCES: dict[str, set[str]] = {
    "opt_out": {"mail_provider", "social_provider", "website_a10", "operator"},
    "bounce": {"mail_provider"},
    "reply": {"mail_provider", "social_provider"},
    "a10_lead": {"website_a10"},
    "account_security_alert": {"mail_provider", "social_provider", "operator"},
    "provider_sent": {"provider_sent_check"},
    "provider_not_sent": {"provider_sent_check"},
}
MAX_FUTURE = timedelta(minutes=5)
MAX_AGE = timedelta(days=7)
# Contact references are opaque ids or HMACs only (same rule as hitl.models.check_ref): never an address,
# a phone number, NUL or free text.
_CONTACT_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,127}$")


def canonical(event: Mapping[str, Any]) -> bytes:
    body = {k: event.get(k) for k in ("event_id", "source", "event_ts", "type", "payload")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def sign(event: Mapping[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical(event), hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class InboundResult:
    status: str  # PROCESSED | DUPLICATE
    action: str


def suppress(conn: psycopg.Connection, contact_hmac: str, reason: str, source: str) -> int | None:
    """Add to global suppression and bump the monotonic version (same transaction)."""
    check_contact_ref(contact_hmac)
    cur = conn.execute(
        "INSERT INTO global_suppression (contact_hmac, reason, source, suppression_version) "
        "VALUES (%s,%s,%s,0) ON CONFLICT (contact_hmac) DO NOTHING", (contact_hmac, reason, source))
    if cur.rowcount == 0:
        return None  # already suppressed: no bump, idempotent
    version = conn.execute("UPDATE suppression_version_counter SET version = version + 1 WHERE id = 1 "
                           "RETURNING version").fetchone()["version"]
    conn.execute("UPDATE global_suppression SET suppression_version = %s WHERE contact_hmac = %s",
                 (version, contact_hmac))
    outbox.emit(conn, "eac.suppress", {"contact_hmac": contact_hmac, "suppression_version": int(version)},
                event_id=f"eac.suppress:{contact_hmac}")
    return int(version)


class InboundProcessor:
    def __init__(self, db: Database, signing_key: bytes, *, eac: EACClient | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 form_source: str = "inbound_form/a10") -> None:
        if len(signing_key) < 32:
            raise ValueError("inbound signing key must be at least 32 bytes")
        self.db = db
        self._key = signing_key
        self.eac = eac
        self.clock = clock
        self.form_source = form_source  # deployment label, from private config

    def __repr__(self) -> str:
        return "InboundProcessor(signing_key=[REDACTED])"

    def validate(self, event: Mapping[str, Any]) -> datetime:
        if not isinstance(event, Mapping):
            raise InboundRejected("event must be an object")
        etype, source = event.get("type"), event.get("source")
        if not isinstance(etype, str) or not isinstance(source, str):  # types first: a list is never compared
            raise InboundRejected("type and source must be text")
        if etype not in ALLOWED_SOURCES:
            raise InboundRejected(f"unknown type {etype!r}")
        if source not in ALLOWED_SOURCES[etype]:
            raise InboundRejected(f"source {source!r} not allowed for {etype}")
        if not isinstance(event.get("event_id"), str) or not event["event_id"]:
            raise InboundRejected("missing event_id")
        if not isinstance(event.get("payload"), dict):
            raise InboundRejected("payload must be an object")
        sig = event.get("signature")
        if not isinstance(sig, str) or not sig.isascii() or not hmac.compare_digest(sig, sign(event, self._key)):
            raise InboundRejected("bad signature")
        try:
            ts = datetime.fromisoformat(str(event.get("event_ts")))
        except ValueError:
            raise InboundRejected("bad event_ts") from None
        if ts.tzinfo is None:
            raise InboundRejected("event_ts needs a timezone")
        now = self.clock()
        if ts > now + MAX_FUTURE or ts < now - MAX_AGE:
            raise InboundRejected("event_ts outside the accepted window")
        return ts

    def process(self, event: Mapping[str, Any], *, flush: bool = True) -> InboundResult:
        ts = self.validate(event)
        p = event["payload"]
        with self.db.session() as conn:
            cur = conn.execute("INSERT INTO inbox_deduplication (event_id, source, event_ts) VALUES (%s,%s,%s) "
                               "ON CONFLICT (event_id) DO NOTHING", (event["event_id"], event["source"], ts))
            if cur.rowcount == 0:
                return InboundResult("DUPLICATE", "none")
            action = self._handle(conn, event["type"], event["source"], p)
        if flush and self.eac is not None:
            outbox.run_once(self.db, self.eac)
        return InboundResult("PROCESSED", action)

    def _handle(self, conn: psycopg.Connection, etype: str, source: str, p: Mapping[str, Any]) -> str:
        if etype == "account_security_alert":  # SH-52
            return "account_held" if shield.set_security_hold(conn, _need(p, "account_id")) else "unknown_account"
        if etype in ("opt_out", "reply"):
            shield.record_feedback(conn, "REJECTED" if etype == "opt_out" else "REPLIED",
                                   contact_hmac=_need(p, "contact_hmac"))
            v = suppress(conn, _need(p, "contact_hmac"), "OPT_OUT" if etype == "opt_out" else "REPLIED", source)
            return "suppressed" if v else "already_suppressed"
        if etype == "bounce":
            hard = p.get("kind") == "hard"
            if p.get("contact_hmac") is not None:
                check_contact_ref(p["contact_hmac"])
            shield.record_feedback(conn, "REJECTED" if hard else "SOFT_WARNING", contact_hmac=p.get("contact_hmac"))
            if not hard:
                return "soft_bounce_recorded"
            v = suppress(conn, _need(p, "contact_hmac"), "HARD_BOUNCE", source)
            return "suppressed" if v else "already_suppressed"
        if etype == "a10_lead":
            conn.execute(
                "INSERT INTO raw_leads_intake (prospect_key, contact_hmac, jurisdiction, source_name, collected_at, "
                "eligibility_status, provenance_json) VALUES (%s,%s,%s,%s, now(), 'INELIGIBLE', %s)",
                (_need(p, "prospect_key"), _need(p, "contact_hmac"), str(p.get("jurisdiction", "UNKNOWN")).upper(),
                 self.form_source,
                 json.dumps({"channel": "website_form"})))
            v = suppress(conn, p["contact_hmac"], "INBOUND_LEAD", source)
            return "inbound_lead_suppressed" if v else "already_suppressed"
        # provider sent checks resolve UNKNOWN / ACCEPTED
        job_id = _need(p, "job_id")
        row = conn.execute("SELECT state, fencing_token FROM mbc_jobs WHERE job_id = %s FOR UPDATE",
                           (job_id,)).fetchone()
        if row is None:
            return "unknown_job"
        key = conn.execute("SELECT idempotency_key FROM idempotency_keys WHERE job_id = %s", (job_id,)).fetchone()
        if key is None:
            return "no_dispatch_record"
        state, token, ikey = row["state"], int(row["fencing_token"]), key["idempotency_key"]
        if etype == "provider_sent" and state in ("ACCEPTED", "RECONCILIATION_REQUIRED"):
            new = "CONFIRMED"
        elif etype == "provider_not_sent" and state == "RECONCILIATION_REQUIRED":
            new = "ABORTED"
        else:
            return f"ignored_in_{state.lower()}"
        cur = conn.execute("UPDATE mbc_jobs SET state = %s, fencing_token = fencing_token + 1, updated_at = now() "
                           "WHERE job_id = %s AND fencing_token = %s", (new, job_id, token))
        if cur.rowcount != 1:
            raise RuntimeError("fenced resolve failed")
        record_transition(conn, job_id, ikey, state, new, token + 1, f"inbound {etype}")
        conn.execute("UPDATE idempotency_keys SET state = %s, provider_msg_id = COALESCE(%s, provider_msg_id), "
                     "updated_at = now() WHERE idempotency_key = %s", (new, p.get("provider_msg_id"), ikey))
        shield.close_attempt(conn, job_id)
        if new == "CONFIRMED":
            shield.record_feedback(conn, "DELIVERED", job_id=job_id)
        return new.lower()


def _need(p: Mapping[str, Any], key: str) -> str:
    v = p.get(key)
    if not isinstance(v, str) or not v:
        raise InboundRejected(f"payload missing {key}")
    if key == "contact_hmac":
        check_contact_ref(v)
    return v


def check_contact_ref(value: Any) -> str:
    """Raise InboundRejected unless value is an opaque contact reference."""
    if not isinstance(value, str) or not _CONTACT_REF.fullmatch(value):
        raise InboundRejected("contact reference must be an opaque id")
    return value
