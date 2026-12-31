"""Drives the real queue and UPE into the states the tests need."""
from __future__ import annotations

from core_os import mbc
from core_os.upe import UPE
from tests import helpers as h


def upe(db, eac):
    return UPE(db, eac, branch_policy={"mail-b1": {"send"}, "mail-b2": {"send"}}, today=lambda: h.TODAY)


def job_for(db, n, branch="mail-b1", account="acct-1"):
    job_id = h.make_job(db, n, branch=branch, account=account)
    jobs = mbc.claim_batch(db, f"worker-{n}", 10, used_cu_hours=1.0)
    return next(j for j in jobs if j.job_id == job_id)


def unknown_send(db, eac, n=1, branch="mail-b1", account="acct-1"):
    """A send whose outcome is unknown. Returns (job_id, idempotency_key)."""
    job, engine = job_for(db, n, branch, account), upe(db, eac)
    decision = engine.authorize(job)
    assert decision.verdict == "ALLOW", decision.rule
    result = engine.dispatch(job, decision.permit, h.RecordingProvider(fail=TimeoutError()))
    assert result.status == "RECONCILIATION_REQUIRED"
    return job.job_id, scalar(db, "SELECT idempotency_key FROM idempotency_keys WHERE job_id = %s", job.job_id)


def scalar(db, sql, *params):
    with db.session() as conn:
        row = conn.execute(sql, params).fetchone()
    return next(iter(row.values())) if row else None


def execute(db, sql, *params):
    with db.session() as conn:
        conn.execute(sql, params)
