"""Stop an aborted action and free what it holds."""
from __future__ import annotations

import psycopg

from core_os import outbox


def release_action(conn: psycopg.Connection, subject_ref: str) -> bool:
    """subject_ref is the job id. True = nothing is held any more. False = the job is mid-send, so its
    locks must stay until the send is settled. Runs in the caller's transaction; safe to repeat."""
    job = conn.execute("SELECT job_id, state, fencing_token, account_id, prospect_key, lease_owner FROM mbc_jobs "
                       "WHERE job_id = %s FOR UPDATE", (subject_ref,)).fetchone()
    if job is None:
        return True  # the ticket is not about a job (an account re-consent, for example)
    if job["state"] == "DISPATCHING":
        return False
    if job["state"] in ("QUEUED", "CLAIMED", "AUTHORIZED", "HELD"):
        # the new fencing token makes a worker that still holds this job fail before any send
        conn.execute("UPDATE mbc_jobs SET state = 'ABORTED', fencing_token = fencing_token + 1, updated_at = now() "
                     "WHERE job_id = %s AND fencing_token = %s", (job["job_id"], job["fencing_token"]))
    freed = conn.execute("DELETE FROM prospect_locks WHERE prospect_key = %s AND locked_by_job_id = %s",
                         (job["prospect_key"], job["job_id"])).rowcount
    if freed:
        outbox.emit(conn, "eac.unlock", {"prospect_key": job["prospect_key"], "job_id": job["job_id"]})
    if job["lease_owner"] is not None:
        conn.execute(
            "UPDATE account_pools SET lease_owner = NULL, lease_expires_at = NULL, updated_at = now() "
            "WHERE account_id = %s AND lease_owner = %s AND NOT EXISTS (SELECT 1 FROM mbc_jobs WHERE account_id = %s "
            "AND job_id <> %s AND state IN ('CLAIMED','AUTHORIZED','DISPATCHING') AND lease_expires_at > now())",
            (job["account_id"], job["lease_owner"], job["account_id"], job["job_id"]))
    return True
