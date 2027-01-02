"""Test helpers (seeding, providers)."""
from __future__ import annotations

from datetime import date

from core_os import mbc
from core_os.db import Database

GOOD_MESSAGE = {"sender_identified": True, "has_opt_out": True,
                "physical_address_present": True, "subject_not_deceptive": True}
BRANCH_POLICY = {"mail-b1": {"send"}, "social-b1": {"send"}}
TODAY = date(2026, 12, 30)


def seed_account(db: Database, account_id: str = "acct-1", branch: str = "mail-b1",
                 platform: str = "mail", status: str = "ACTIVE") -> None:
    with db.session() as conn:
        conn.execute("INSERT INTO account_pools (account_id, branch, platform, status, trust_score) "
                     "VALUES (%s,%s,%s,%s,50) ON CONFLICT (account_id) DO NOTHING",
                     (account_id, branch, platform, status))
        conn.execute("INSERT INTO account_shield_state (account_id, warmup_started_at, session_status, "
                     "session_checked_at, security_hold) VALUES (%s, now() - interval '30 days', 'VALID', now(), FALSE) "
                     "ON CONFLICT DO NOTHING", (account_id,))
        conn.execute("INSERT INTO branch_waves (branch, platform, wave) VALUES (%s,%s,50) ON CONFLICT DO NOTHING",
                     (branch, platform))


def seed_lead(db: Database, prospect_key: str, contact_hmac: str, jurisdiction: str = "US",
              **extra) -> None:
    import json
    prov = extra.pop("provenance", {})
    with db.session() as conn:
        conn.execute(
            "INSERT INTO raw_leads_intake (prospect_key, contact_hmac, jurisdiction, source_name, source_url, collected_at, "
            "lawful_basis, notice_ref, consent_ref, eligibility_status, provenance_json) "
            "VALUES (%s,%s,%s,%s,%s, now(), %s,%s,%s,%s,%s)",
            (prospect_key, contact_hmac, jurisdiction, extra.get("source_name", "public-directory"),
             extra.get("source_url", "source-ref-1"),
             extra.get("lawful_basis", "legitimate_use"), extra.get("notice_ref", "notice-1"),
             extra.get("consent_ref"), extra.get("eligibility_status", "ELIGIBLE"), json.dumps(prov)))


def make_job(db: Database, n: int = 1, *, jurisdiction: str = "US", channel: str = "mail",
             platform: str = "mail", branch: str = "mail-b1", account: str = "acct-1",
             message: dict | None = None, seed: bool = True) -> str:
    job_id = f"job-{n}"
    prospect, contact = f"p-{n}", f"h-{n:064d}"[-64:]
    if seed:
        seed_account(db, account, branch, platform)
        seed_lead(db, prospect, contact, jurisdiction)
    mbc.enqueue(db, job_id=job_id, branch=branch, account_id=account, prospect_key=prospect,
                contact_hmac=contact, jurisdiction=jurisdiction, platform=platform, channel=channel,
                payload={"message": message if message is not None else GOOD_MESSAGE, "template": "t1"})
    return job_id


def expire_lease(db: Database, job_id: str) -> None:
    """Simulate time passing: the lease is now in the past (test helper only)."""
    with db.session() as conn:
        conn.execute("UPDATE mbc_jobs SET lease_expires_at = now() - interval '1 second' "
                     "WHERE job_id = %s", (job_id,))
        conn.execute("UPDATE account_pools SET lease_expires_at = now() - interval '1 second' "
                     "WHERE account_id = (SELECT account_id FROM mbc_jobs WHERE job_id = %s)", (job_id,))


class RecordingProvider:
    def __init__(self, fail: Exception | None = None, before_send=None) -> None:
        self.sent: list[tuple[str, str]] = []
        self.fail = fail
        self.before_send = before_send

    def send(self, job, idempotency_key):
        if self.before_send:
            self.before_send(job)
        if self.fail:
            raise self.fail
        self.sent.append((job.job_id, idempotency_key))
        return f"msg-{len(self.sent)}"


def seed_sends(db: Database, count: int, *, account_id: str = "acct-1", age: str = "3 days", branch: str = "mail-b1",
               platform: str = "mail", kinds=("ACCEPTED", "DELIVERED"), latency_ms: int = 100) -> None:
    """Past sends of one account, each with its outcome events."""
    import uuid
    with db.session() as conn:
        for _ in range(count):
            job = f"past-{uuid.uuid4()}"
            for kind in ("ATTEMPT", *kinds):
                conn.execute("INSERT INTO account_events (account_id, branch, platform, job_id, kind, latency_ms, "
                             "occurred_at) VALUES (%s,%s,%s,%s,%s,%s, now() - %s::interval)",
                             (account_id, branch, platform, job, kind, latency_ms, age))


def set_shield(db: Database, account_id: str = "acct-1", **columns) -> None:
    from psycopg import sql
    with db.session() as conn:
        for name, value in columns.items():
            conn.execute(sql.SQL("UPDATE account_shield_state SET {} = %s WHERE account_id = %s")
                         .format(sql.Identifier(name)), (value, account_id))
