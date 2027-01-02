"""UPE + IDG: the one universal, fail-closed execution chokepoint.

Queued != Authorized | Authorized != Executed | Executed != Confirmed.

authorize():  suppression -> compliance -> account/eligibility/branch -> prospect lock
              -> shield gates 4, 1, 3 -> short-lived permit (60 s API/mail, 180 s browser).
              Audit row always.
dispatch():   permit TTL -> Neon pre-check -> EAC T-1s revalidate -> Neon final gate
              (job unchanged, shield gates 1-4, kill switch, idempotency key, PENDING -> DISPATCHING) -> provider.send -> ACCEPTED,
              or UNKNOWN -> RECONCILIATION_REQUIRED with zero blind retries.
Any Neon or EAC failure -> HOLD, 0 outbound actions. provider.send is called only here.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Callable, Mapping, Protocol

import psycopg

from . import compliance, mbc, outbox, shield
from .db import Database
from .eac import EACClient, verdict_of
from .errors import (BlindRetryRefused, DuplicateDispatchError, EACUnavailable, ProviderChallenge,
                     ProviderContractChanged, StaleWorkerError)
from .mbc import Job

PERMIT_TTL_S = {"api": 60, "mail": 60, "browser": 180}
LOCK_GRACE_S = 60
NO_RETRY_STATES = {"DISPATCHING", "ACCEPTED", "CONFIRMED", "UNKNOWN", "RECONCILIATION_REQUIRED"}


class Provider(Protocol):
    def send(self, job: Job, idempotency_key: str) -> str:
        """Perform the outbound action. Returns the provider message id."""


@dataclass(frozen=True)
class Permit:
    permit_id: str
    job_id: str
    fencing_token: int
    suppression_version: int
    channel: str
    prospect_key: str
    contact_hmac: str
    expires_at: datetime


@dataclass(frozen=True)
class Decision:
    verdict: str  # ALLOW | DENY | HOLD
    rule: str
    permit: Permit | None = None


@dataclass(frozen=True)
class DispatchResult:
    status: str  # ACCEPTED | HOLD | DENY | RECONCILIATION_REQUIRED
    reason: str
    provider_msg_id: str | None = None


def idempotency_key(job: Job) -> str:
    """Deterministic: same job + same content -> same key, across workers and retries."""
    body = json.dumps(job.payload, sort_keys=True, separators=(",", ":"))
    material = "|".join([job.branch, job.account_id, job.prospect_key, job.action, job.job_id,
                         hashlib.sha256(body.encode()).hexdigest()])
    return "ik_" + hashlib.sha256(material.encode()).hexdigest()


def record_transition(conn: psycopg.Connection, job_id: str, ikey: str, frm: str, to: str,
                      token: int, reason: str = "") -> None:
    conn.execute(
        "INSERT INTO execution_ledger (job_id, idempotency_key, from_state, to_state, fencing_token, reason) "
        "VALUES (%s,%s,%s,%s,%s,%s)", (job_id, ikey, frm, to, token, reason))


def _audit(conn: psycopg.Connection, job: Job, verdict: str, rule: str, version: int | None,
           permit_id: str | None = None) -> None:
    conn.execute(
        "INSERT INTO policy_decisions (job_id, decision, rule_triggered, jurisdiction, suppression_version, permit_id) "
        "VALUES (%s,%s,%s,%s,%s,%s)",
        (job.job_id, verdict, rule, compliance.normalize(job.jurisdiction), version, permit_id))


def _current_version(conn: psycopg.Connection, lock: bool = False) -> int:
    sql = "SELECT version FROM suppression_version_counter WHERE id = 1" + (" FOR SHARE" if lock else "")
    return int(conn.execute(sql).fetchone()["version"])


def _is_suppressed(conn: psycopg.Connection, contact_hmac: str) -> bool:
    return conn.execute("SELECT 1 FROM global_suppression WHERE contact_hmac = %s",
                        (contact_hmac,)).fetchone() is not None


class UPE:
    def __init__(self, db: Database, eac: EACClient, *, branch_policy: Mapping[str, set[str]],
                 today: Callable[[], date] = date.today) -> None:
        self.db = db
        self.eac = eac
        self.branch_policy = branch_policy
        self.today = today

    # ---------------- authorize ----------------
    def authorize(self, job: Job) -> Decision:
        try:
            decision = self._authorize_tx(job)
        except StaleWorkerError:
            raise
        except psycopg.Error:
            return Decision("HOLD", "NEON_UNAVAILABLE")
        if decision.verdict == "ALLOW":
            try:
                outbox.run_once(self.db, self.eac)  # push the new lock to EAC now
            except psycopg.Error:
                pass  # EAC lacks the lock -> T-1s revalidate HOLDs; still fail closed
        return decision

    def _authorize_tx(self, job: Job) -> Decision:
        with self.db.session() as conn:
            mbc.assert_fence(conn, job.job_id, job.fencing_token)
            version = _current_version(conn)

            def stop(verdict: str, rule: str) -> Decision:
                _audit(conn, job, verdict, rule, version)
                mbc.fenced_set_state(conn, job.job_id, job.fencing_token,
                                     "DENIED" if verdict == "DENY" else "HELD",
                                     mbc.PRE_DISPATCH_STATES, require_live_lease=False)
                return Decision(verdict, rule)

            # 0. the worker's copy must still be the stored job
            if not mbc.unchanged(conn, job):
                return stop("DENY", "JOB_CHANGED")
            # 1. global suppression
            if _is_suppressed(conn, job.contact_hmac):
                return stop("DENY", "SUPPRESSED")
            # 2. dynamic compliance
            row = conn.execute(
                "SELECT * FROM raw_leads_intake WHERE prospect_key = %s AND contact_hmac = %s "
                "ORDER BY intake_id DESC LIMIT 1", (job.prospect_key, job.contact_hmac)).fetchone()
            prov = None
            if row is not None:
                prov = dict(row.get("provenance_json") or {})
                prov.update({k: row[k] for k in ("source_name", "lawful_basis", "notice_ref",
                                                 "consent_ref", "eligibility_status", "source_url")})
                prov["collected_at"] = row["collected_at"].isoformat()
            result = compliance.check(job.jurisdiction, job.channel, job.action,
                                      job.payload.get("message", {}), prov, today=self.today())
            if not result.allowed:
                return stop("DENY", result.rule)
            if compliance.normalize(row["jurisdiction"]) != result.jurisdiction:  # the lead decides, not the job label
                return stop("DENY", "JURISDICTION_MISMATCH")
            domain = prov.get("email_domain_hmac")
            if domain is not None and _is_suppressed(conn, str(domain)):
                return stop("DENY", "SUPPRESSED_DOMAIN")
            # 3. account ownership + branch authorization
            if job.action not in self.branch_policy.get(job.branch, set()):
                return stop("DENY", "BRANCH_UNAUTHORIZED")
            acct = conn.execute("SELECT *, (cooldown_until IS NOT NULL AND cooldown_until > now()) AS cooling "
                                "FROM account_pools WHERE account_id = %s", (job.account_id,)).fetchone()
            if acct is None or acct["branch"] != job.branch or acct["platform"] != job.platform:
                return stop("DENY", "ACCOUNT_NOT_OWNED")
            if acct["status"] != "ACTIVE":
                return stop("HOLD", f"ACCOUNT_{acct['status']}")
            if acct["cooling"]:
                return stop("HOLD", "ACCOUNT_COOLDOWN")
            # 4. per-prospect lock + short-lived permit
            ttl = PERMIT_TTL_S[job.channel]
            lock = conn.execute(
                """INSERT INTO prospect_locks (prospect_key, locked_by_branch, locked_by_job_id, fencing_token, expires_at)
                   VALUES (%s,%s,%s,%s, now() + make_interval(secs => %s))
                   ON CONFLICT (prospect_key) DO UPDATE
                      SET locked_by_branch = EXCLUDED.locked_by_branch, locked_by_job_id = EXCLUDED.locked_by_job_id,
                          fencing_token = EXCLUDED.fencing_token, expires_at = EXCLUDED.expires_at
                    WHERE prospect_locks.expires_at < now()
                       OR prospect_locks.locked_by_job_id = EXCLUDED.locked_by_job_id
                   RETURNING (extract(epoch FROM expires_at) * 1000)::bigint AS exp_ms""",
                (job.prospect_key, job.branch, job.job_id, job.fencing_token, ttl + LOCK_GRACE_S)).fetchone()
            if lock is None:
                return stop("HOLD", "PROSPECT_LOCKED")
            # 5. shield gates 4, 1 and 3 (fail closed)
            result = shield.evaluate(conn, job, shield.AUTHORIZE)
            shield.audit(conn, job, result)
            if not result.ok:
                conn.execute("DELETE FROM prospect_locks WHERE prospect_key = %s AND locked_by_job_id = %s",
                             (job.prospect_key, job.job_id))
                shield.release_account(conn, job)
                return stop(result.verdict, result.rule)
            permit_id = str(uuid.uuid4())
            expires_at = conn.execute("SELECT now() + make_interval(secs => %s) AS t", (ttl,)).fetchone()["t"]
            mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "AUTHORIZED",
                                 mbc.PRE_DISPATCH_STATES, require_live_lease=True)
            outbox.emit(conn, "eac.lock", {"prospect_key": job.prospect_key, "job_id": job.job_id,
                                           "fencing_token": job.fencing_token, "expires_at_ms": int(lock["exp_ms"])})
            _audit(conn, job, "ALLOW", "ALL_GATES_PASSED", version, permit_id)
            return Decision("ALLOW", "ALL_GATES_PASSED", Permit(
                permit_id, job.job_id, job.fencing_token, version, job.channel,
                job.prospect_key, job.contact_hmac, expires_at))

    # ---------------- dispatch ----------------
    def _stop_dispatch(self, job: Job, verdict: str, rule: str, version: int | None,
                       result: shield.ShieldResult | None = None) -> DispatchResult:
        try:
            with self.db.session() as conn:
                if result is not None:
                    shield.audit(conn, job, result)
                _audit(conn, job, verdict, rule, version)
                mbc.fenced_set_state(conn, job.job_id, job.fencing_token,
                                     "DENIED" if verdict == "DENY" else "HELD",
                                     ("AUTHORIZED",), require_live_lease=False)
                shield.release_account(conn, job)
        except psycopg.Error:
            pass  # Neon down: nothing was sent, job stays AUTHORIZED and its lease expires
        return DispatchResult(verdict, rule)

    def dispatch(self, job: Job, permit: Permit, provider: Provider) -> DispatchResult:
        if permit.job_id != job.job_id or permit.fencing_token != job.fencing_token:
            raise StaleWorkerError(job.job_id, job.fencing_token)
        # a) Neon pre-check (permit TTL, fence, suppression, version)
        try:
            with self.db.session() as conn:
                mbc.assert_fence(conn, job.job_id, job.fencing_token)
                expired = conn.execute("SELECT now() >= %s AS x", (permit.expires_at,)).fetchone()["x"]
                suppressed = _is_suppressed(conn, job.contact_hmac)
                version = _current_version(conn)
        except psycopg.Error:
            return DispatchResult("HOLD", "NEON_UNAVAILABLE")
        if expired:
            return self._stop_dispatch(job, "HOLD", "PERMIT_EXPIRED", version)
        if suppressed:
            return self._stop_dispatch(job, "DENY", "SUPPRESSED", version)
        if version != permit.suppression_version:
            return self._stop_dispatch(job, "HOLD", "SUPPRESSION_VERSION_CHANGED", version)
        # b) EAC T-1s revalidation (fail closed)
        try:
            answer = self.eac.revalidate({"job_id": job.job_id, "prospect_key": job.prospect_key,
                                          "contact_hmac": job.contact_hmac, "fencing_token": job.fencing_token,
                                          "suppression_version": permit.suppression_version})
            verdict, reason = verdict_of(answer)
            rule = f"EAC:{reason}"
        except EACUnavailable:
            verdict, rule = "HOLD", "EAC_UNAVAILABLE"
        if verdict != "ALLOW":
            return self._stop_dispatch(job, verdict, rule, version)
        # c) Neon final gate: serialises with opt-outs on the counter row
        ikey = idempotency_key(job)
        try:
            with self.db.session() as conn:
                v_now = _current_version(conn, lock=True)
                mbc.assert_fence(conn, job.job_id, job.fencing_token)
                if v_now != permit.suppression_version or _is_suppressed(conn, job.contact_hmac):
                    raise _FinalGateHold(v_now)
                if not mbc.unchanged(conn, job):
                    raise _FinalGateHold(v_now, "JOB_CHANGED")
                result = shield.evaluate(conn, job, shield.DISPATCH)
                if not result.ok:
                    raise _ShieldBlock(v_now, result)
                # FOR SHARE: a switch-on either waits for this commit or is already visible here. Asked after the shield,
                # which queues senders one at a time: a queue of waiting senders must never hold this row.
                switch = conn.execute("SELECT engaged FROM control_kill_switch WHERE id = 1 FOR SHARE").fetchone()
                if switch is not None and switch["engaged"] is not False:
                    raise _FinalGateHold(v_now, "KILL_SWITCH_ON")
                shield.audit(conn, job, result)
                shield.record_attempt(conn, job)
                cur = conn.execute("INSERT INTO idempotency_keys (idempotency_key, job_id, state) "
                                   "VALUES (%s,%s,'DISPATCHING') ON CONFLICT DO NOTHING", (ikey, job.job_id))
                if cur.rowcount == 0:
                    raise DuplicateDispatchError(f"idempotency key exists for job {job.job_id}")
                record_transition(conn, job.job_id, ikey, "NEW", "PENDING", job.fencing_token)
                record_transition(conn, job.job_id, ikey, "PENDING", "DISPATCHING", job.fencing_token)
                mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "DISPATCHING",
                                     ("AUTHORIZED",), require_live_lease=True)
                _audit(conn, job, "ALLOW", "T1_REVALIDATED", v_now, permit.permit_id)
        except _FinalGateHold as hold:
            return self._stop_dispatch(job, "HOLD", hold.rule, hold.version)
        except _ShieldBlock as block:
            return self._stop_dispatch(job, block.result.verdict, block.result.rule, block.version, block.result)
        except psycopg.Error:
            return DispatchResult("HOLD", "NEON_UNAVAILABLE")
        # d) the only outbound side effect in the codebase
        started = time.monotonic()
        try:
            msg_id = provider.send(job, ikey)
        except Exception as exc:  # timeout, crash, network, challenge: outcome unknown, never retried
            return self._mark_unknown(job, ikey, exc)
        latency_ms = int((time.monotonic() - started) * 1000)
        # e) record acceptance (fenced: a reaped worker gets StaleWorkerError here)
        with self.db.session() as conn:
            mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "ACCEPTED", ("DISPATCHING",),
                                 require_live_lease=False)
            record_transition(conn, job.job_id, ikey, "DISPATCHING", "ACCEPTED", job.fencing_token)
            conn.execute("UPDATE idempotency_keys SET state = 'ACCEPTED', provider_msg_id = %s, updated_at = now() "
                         "WHERE idempotency_key = %s", (msg_id, ikey))
            conn.execute("DELETE FROM prospect_locks WHERE prospect_key = %s AND locked_by_job_id = %s",
                         (job.prospect_key, job.job_id))
            outbox.emit(conn, "eac.unlock", {"prospect_key": job.prospect_key, "job_id": job.job_id})
            shield.record_outcome(conn, job, "ACCEPTED", latency_ms)
        return DispatchResult("ACCEPTED", "PROVIDER_ACCEPTED", msg_id)

    def _mark_unknown(self, job: Job, ikey: str, exc: Exception) -> DispatchResult:
        why = type(exc).__name__
        outcome = ("CHALLENGE" if isinstance(exc, ProviderChallenge) else
                   "CONTRACT_CHANGED" if isinstance(exc, ProviderContractChanged) else "UNKNOWN")
        try:
            with self.db.session() as conn:
                mbc.fenced_set_state(conn, job.job_id, job.fencing_token, "RECONCILIATION_REQUIRED",
                                     ("DISPATCHING",), require_live_lease=False)
                record_transition(conn, job.job_id, ikey, "DISPATCHING", "UNKNOWN", job.fencing_token, why)
                record_transition(conn, job.job_id, ikey, "UNKNOWN", "RECONCILIATION_REQUIRED",
                                  job.fencing_token, "awaiting provider sent check")
                conn.execute("UPDATE idempotency_keys SET state = 'RECONCILIATION_REQUIRED', updated_at = now() "
                             "WHERE idempotency_key = %s", (ikey,))
                shield.record_outcome(conn, job, outcome)
        except (psycopg.Error, StaleWorkerError):
            # The reaper moves an expired DISPATCHING job to RECONCILIATION_REQUIRED, and SH-20
            # blocks the account until the missing outcome is settled.
            pass
        return DispatchResult("RECONCILIATION_REQUIRED", f"UNKNOWN:{why}")


class _FinalGateHold(Exception):
    def __init__(self, version: int, rule: str = "SUPPRESSION_VERSION_CHANGED") -> None:
        super().__init__("final gate hold")
        self.version, self.rule = version, rule


class _ShieldBlock(Exception):
    def __init__(self, version: int, result: shield.ShieldResult) -> None:
        super().__init__("shield block")
        self.version = version
        self.result = result


def retry(db: Database, job_id: str) -> bool:
    """Retry engine. Refuses anything that may already have been sent."""
    with db.session() as conn:
        row = conn.execute("SELECT state, fencing_token FROM mbc_jobs WHERE job_id = %s FOR UPDATE",
                           (job_id,)).fetchone()
        if row is None:
            return False
        has_key = conn.execute("SELECT 1 FROM idempotency_keys WHERE job_id = %s", (job_id,)).fetchone()
        if row["state"] in NO_RETRY_STATES or has_key:
            raise BlindRetryRefused(f"job {job_id} is {row['state']}: reconcile first")
        if row["state"] != "HELD":
            return False
        cur = conn.execute("UPDATE mbc_jobs SET state = 'QUEUED', fencing_token = fencing_token + 1, "
                           "lease_owner = NULL, lease_expires_at = NULL, updated_at = now() "
                           "WHERE job_id = %s AND fencing_token = %s AND state = 'HELD'",
                           (job_id, row["fencing_token"]))
        return cur.rowcount == 1
